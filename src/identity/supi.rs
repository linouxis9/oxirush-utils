/*
   OxiRush
   Copyright 2025-2026 Valentin D'Emmanuele

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

   http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/

//! The SUPI and its types.

use super::{Error, Fault};
#[cfg(feature = "alloc")]
use {super::Imsi, super::numbers::decimal, alloc::string::String, core::fmt, core::str::FromStr};

/// The type of a SUPI.
///
/// NAS and the text form of a SUCI number the types differently:
///
/// | Type | [`type_number`](Self::type_number) | [`nas_format`](Self::nas_format) |
/// |------|------|------|
/// | IMSI | 0 | 0 |
/// | Network specific identifier | 1 | 1 |
/// | GLI | 2 | 3 |
/// | GCI | 3 | 2 |
///
/// ```
/// use oxirush_utils::identity::SupiType;
///
/// assert_eq!((SupiType::Gci.nas_format(), SupiType::Gci.type_number()), (2, 3));
/// assert_eq!(SupiType::from_nas_format(3)?, SupiType::Gli);
/// assert_eq!(SupiType::from_type_number(3)?, SupiType::Gci);
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SupiType {
    /// An IMSI.
    Imsi,
    /// A network specific identifier, such as `user@example.com`.
    NetworkSpecific,
    /// A global line identifier.
    Gli,
    /// A global cable identifier.
    Gci,
}

impl SupiType {
    /// Returns the number used in the text form of a SUCI (TS 23.003 clause
    /// 2.2B).
    pub fn type_number(self) -> u8 {
        match self {
            Self::Imsi => 0,
            Self::NetworkSpecific => 1,
            Self::Gli => 2,
            Self::Gci => 3,
        }
    }

    /// Returns the type for a [`type_number`](Self::type_number).
    ///
    /// # Errors
    ///
    /// `number` is above 3.
    pub fn from_type_number(number: u8) -> Result<Self, Error> {
        match number {
            0 => Ok(Self::Imsi),
            1 => Ok(Self::NetworkSpecific),
            2 => Ok(Self::Gli),
            3 => Ok(Self::Gci),
            given => Err(Error::new(
                "supi-type",
                Fault::Range {
                    given: given.into(),
                    max: 3,
                },
            )),
        }
    }

    /// Returns the number used in a 5GS mobile identity (TS 24.501 clause
    /// 9.11.3.4).
    pub fn nas_format(self) -> u8 {
        match self {
            Self::Imsi => 0,
            Self::NetworkSpecific => 1,
            Self::Gci => 2,
            Self::Gli => 3,
        }
    }

    /// Returns the type for a [`nas_format`](Self::nas_format).
    ///
    /// # Errors
    ///
    /// `format` is above 3.
    pub fn from_nas_format(format: u8) -> Result<Self, Error> {
        match format {
            0 => Ok(Self::Imsi),
            1 => Ok(Self::NetworkSpecific),
            2 => Ok(Self::Gci),
            3 => Ok(Self::Gli),
            given => Err(Error::new(
                "supi-format",
                Fault::Range {
                    given: given.into(),
                    max: 3,
                },
            )),
        }
    }

    /// Returns the prefix of the text form: `imsi-`, `nai-`, `gli-` or `gci-`.
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Imsi => "imsi-",
            Self::NetworkSpecific => "nai-",
            Self::Gli => "gli-",
            Self::Gci => "gci-",
        }
    }
}

// A username and a realm of 253 octets each, and `@`.
#[cfg(feature = "alloc")]
const LONGEST_NAI: usize = 253 + 1 + 253;

/// A SUPI: an IMSI, or an identifier of the form `username@realm` (TS 23.003
/// clause 2.2A).
///
/// The text form starts with the type, as in the service-based interfaces:
/// `imsi-208930000000001`, `nai-user@example.com`.
///
/// Only the length, the `@` and the presence of a realm are checked. Use
/// [`nai::check_username`](super::nai_suci::check_username) and
/// [`nai::check_realm`](super::nai_suci::check_realm) to check the grammar.
///
/// ```
/// use oxirush_utils::identity::{Supi, SupiType};
///
/// let supi = Supi::parse("imsi-208930000000001")?;
/// assert_eq!((supi.supi_type(), supi.identity()), (SupiType::Imsi, "208930000000001"));
/// assert_eq!(supi.as_imsi().unwrap().plmn(2)?.to_string(), "208-93");
///
/// let nai = Supi::network_specific("user@example.com")?;
/// assert_eq!(nai.to_string(), "nai-user@example.com");
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Supi {
    kind: SupiType,
    // With the prefix.
    text: String,
}

#[cfg(feature = "alloc")]
impl Supi {
    /// Creates a SUPI from the digits of an IMSI.
    ///
    /// # Errors
    ///
    /// `imsi` is not 6 to 15 decimal digits.
    pub fn imsi(imsi: &str) -> Result<Self, Error> {
        decimal("imsi", imsi, 6, 15)?;
        Ok(Self::of(SupiType::Imsi, imsi))
    }

    /// Creates a SUPI from a network specific identifier.
    ///
    /// # Errors
    ///
    /// `nai` is longer than 507 octets, or is not of the form `username@realm`.
    pub fn network_specific(nai: &str) -> Result<Self, Error> {
        Self::nai(SupiType::NetworkSpecific, nai)
    }

    /// Creates a SUPI from a global line identifier.
    ///
    /// # Errors
    ///
    /// Same as [`network_specific`](Self::network_specific).
    pub fn gli(nai: &str) -> Result<Self, Error> {
        Self::nai(SupiType::Gli, nai)
    }

    /// Creates a SUPI from a global cable identifier.
    ///
    /// # Errors
    ///
    /// Same as [`network_specific`](Self::network_specific).
    pub fn gci(nai: &str) -> Result<Self, Error> {
        Self::nai(SupiType::Gci, nai)
    }

    fn of(kind: SupiType, identity: &str) -> Self {
        let prefix = kind.prefix();
        let mut text = String::with_capacity(prefix.len() + identity.len());
        text.push_str(prefix);
        text.push_str(identity);
        Self { kind, text }
    }

    fn nai(kind: SupiType, nai: &str) -> Result<Self, Error> {
        if nai.len() > LONGEST_NAI {
            return Err(Error::length("nai", "octets", nai.len(), 3, LONGEST_NAI));
        }
        match nai.rsplit_once('@') {
            Some((_, realm)) if !realm.is_empty() => Ok(Self::of(kind, nai)),
            _ => {
                let expected = "a username and a realm, such as user@example.com";
                Err(Error::new("nai", Fault::Form { expected }))
            }
        }
    }

    /// Parses a SUPI in its text form.
    ///
    /// # Errors
    ///
    /// `text` does not start with `imsi-`, `nai-`, `gli-` or `gci-`, or the
    /// rest is not valid for that type.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let kinds = [
            SupiType::Imsi,
            SupiType::NetworkSpecific,
            SupiType::Gli,
            SupiType::Gci,
        ];
        for kind in kinds {
            if let Some(identity) = text.strip_prefix(kind.prefix()) {
                return match kind {
                    SupiType::Imsi => Self::imsi(identity),
                    kind => Self::nai(kind, identity),
                };
            }
        }
        let expected = "imsi-, nai-, gci- or gli- and the identity, such as imsi-208930000000001";
        Err(Error::new("supi", Fault::Form { expected }))
    }

    /// Returns the type of the SUPI.
    pub fn supi_type(&self) -> SupiType {
        self.kind
    }

    /// Returns the identity without its prefix.
    ///
    /// This is the SUPI that the derivation of K_AMF takes.
    pub fn identity(&self) -> &str {
        &self.text[self.kind.prefix().len()..]
    }

    /// Returns the IMSI, or `None` for another type of SUPI.
    pub fn as_imsi(&self) -> Option<Imsi> {
        match self.kind {
            SupiType::Imsi => Imsi::new(self.identity()).ok(),
            _ => None,
        }
    }
}

#[cfg(feature = "alloc")]
impl From<Imsi> for Supi {
    fn from(imsi: Imsi) -> Self {
        Self::of(SupiType::Imsi, imsi.as_str())
    }
}

#[cfg(feature = "alloc")]
impl fmt::Display for Supi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.text)
    }
}

#[cfg(feature = "alloc")]
impl fmt::Debug for Supi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Supi({self})")
    }
}

#[cfg(feature = "alloc")]
impl FromStr for Supi {
    type Err = Error;

    /// Same as [`Supi::parse`].
    fn from_str(text: &str) -> Result<Self, Error> {
        Self::parse(text)
    }
}
