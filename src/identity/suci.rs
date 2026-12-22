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

//! The SUCI, its routing indicator and its protection scheme.

#[cfg(feature = "alloc")]
use super::nai_suci::{MAC_TAG, NaiSuci, PROFILE_A_KEY, PROFILE_B_KEY, home_network_domain};
use super::numbers::decimal;
#[cfg(feature = "alloc")]
use super::numbers::decimal_count;
use super::plmn::FILLER;
#[cfg(feature = "alloc")]
use super::text::{Text, is_plain, pad, write_hex};
use super::{Error, Fault};
#[cfg(feature = "alloc")]
use super::{Faults, Imsi, Plmn, SupiType, Tolerated, tbcd};
#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};
use core::fmt;
use core::str::FromStr;

/// The protection scheme of a SUCI (TS 33.501 annex C.1).
///
/// | Identifier | Scheme |
/// |------------|--------|
/// | 0 | Null: the identity is not concealed |
/// | 1 | ECIES profile A |
/// | 2 | ECIES profile B |
/// | 3 to 11 | Reserved |
/// | 12 to 15 | Defined by the home operator |
///
/// ```
/// use oxirush_utils::identity::ProtectionScheme;
///
/// assert_eq!(ProtectionScheme::PROFILE_A.identifier(), 1);
/// assert!(ProtectionScheme::new(0)?.is_null());
/// assert!(ProtectionScheme::new(12)?.is_of_the_operator());
/// assert!(ProtectionScheme::new(3).is_err());
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtectionScheme(u8);

impl ProtectionScheme {
    /// The null scheme: the identity is not concealed.
    pub const NULL: Self = Self(0);
    /// ECIES profile A.
    pub const PROFILE_A: Self = Self(1);
    /// ECIES profile B.
    pub const PROFILE_B: Self = Self(2);

    /// Creates a scheme from its identifier.
    ///
    /// # Errors
    ///
    /// `identifier` is 3 to 11, or above 15.
    pub fn new(identifier: u8) -> Result<Self, Error> {
        let member = "protection-scheme";
        match identifier {
            0..=2 | 12..=15 => Ok(Self(identifier)),
            3..=11 => {
                let expected = "0 to 2 or 12 to 15";
                let given = identifier.into();
                Err(Error::new(member, Fault::Value { given, expected }))
            }
            given => {
                let (given, max) = (given.into(), 15);
                Err(Error::new(member, Fault::Range { given, max }))
            }
        }
    }

    /// Returns the identifier.
    pub fn identifier(self) -> u8 {
        self.0
    }

    /// Returns `true` for the null scheme.
    pub fn is_null(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` for a scheme of the home operator (12 to 15).
    pub fn is_of_the_operator(self) -> bool {
        self.0 >= 12
    }
}

impl fmt::Debug for ProtectionScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            0 => "null",
            1 => "profile A",
            2 => "profile B",
            _ => "of the operator",
        };
        write!(f, "ProtectionScheme({}: {name})", self.0)
    }
}

/// A routing indicator of 1 to 4 decimal digits.
///
/// Leading zeros count: `012` is not `12`. The default is `0`, which means that
/// no routing indicator is configured.
///
/// ```
/// use oxirush_utils::identity::RoutingIndicator;
///
/// let indicator = RoutingIndicator::new("678")?;
/// assert_eq!(indicator.to_nas_octets(), [0x76, 0xf8]);
/// assert_eq!(RoutingIndicator::default().to_nas_octets(), [0xf0, 0xff]);
/// assert_ne!(RoutingIndicator::new("012")?, RoutingIndicator::new("12")?);
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoutingIndicator {
    // ASCII, padded with `0`.
    digits: [u8; 4],
    length: u8,
}

impl RoutingIndicator {
    /// Creates a routing indicator from its digits.
    ///
    /// # Errors
    ///
    /// `digits` is not 1 to 4 decimal digits.
    pub fn new(digits: &str) -> Result<Self, Error> {
        decimal("routing-indicator", digits, 1, 4)?;
        let mut all = [b'0'; 4];
        all[..digits.len()].copy_from_slice(digits.as_bytes());
        Ok(Self {
            digits: all,
            length: digits.len() as u8,
        })
    }

    /// Returns the digits.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.digits[..usize::from(self.length)]).unwrap_or_default()
    }

    /// Encodes the routing indicator as a 5GS mobile identity does.
    ///
    /// Missing digits are written as `0xf`.
    pub fn to_nas_octets(&self) -> [u8; 2] {
        let half = |index: usize| match index < usize::from(self.length) {
            true => self.digits[index] - b'0',
            false => FILLER,
        };
        [half(1) << 4 | half(0), half(3) << 4 | half(2)]
    }

    /// Decodes a routing indicator from a 5GS mobile identity.
    ///
    /// # Errors
    ///
    /// There is no digit, a half octet is neither a digit nor `0xf`, or a digit
    /// comes after `0xf`.
    pub fn from_nas_octets(octets: [u8; 2]) -> Result<Self, Error> {
        let member = "routing-indicator";
        let halves = [
            octets[0] & 0x0f,
            octets[0] >> 4,
            octets[1] & 0x0f,
            octets[1] >> 4,
        ];
        let length = halves.iter().take_while(|half| **half <= 9).count();
        if length == 0 {
            return Err(Error::new(member, Fault::Digit { given: halves[0] }));
        }
        if let Some(given) = halves[length..].iter().find(|half| **half != FILLER) {
            return Err(Error::new(member, Fault::EndMark { given: *given }));
        }
        let mut digits = [b'0'; 4];
        for (digit, half) in digits.iter_mut().zip(&halves[..length]) {
            *digit = b'0' + half;
        }
        Ok(Self {
            digits,
            length: length as u8,
        })
    }
}

impl Default for RoutingIndicator {
    /// Returns `0`: no routing indicator is configured.
    fn default() -> Self {
        Self {
            digits: [b'0'; 4],
            length: 1,
        }
    }
}

impl fmt::Display for RoutingIndicator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl fmt::Debug for RoutingIndicator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RoutingIndicator({self})")
    }
}

impl FromStr for RoutingIndicator {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Self::new(text)
    }
}

/// The SUCI of an IMSI (TS 23.003 clause 2.2B).
///
/// With the null scheme it holds the MSIN in clear. With any other scheme it
/// holds the output of the scheme, which only the home network can decrypt.
/// This crate does not encrypt or decrypt.
///
/// The text form is that of the service-based interfaces, such as
/// `suci-0-208-93-0-0-0-0000000001`.
///
/// For a SUPI that is not an IMSI, see [`NaiSuci`].
///
/// ```
/// use oxirush_utils::identity::{ImsiSuci, Plmn, RoutingIndicator};
///
/// // IMSI 234150999999999 with routing indicator 678
/// let plmn = Plmn::new("234", "15")?;
/// let suci = ImsiSuci::null(plmn, RoutingIndicator::new("678")?, "0999999999")?;
/// assert_eq!(suci.to_string(), "suci-0-234-15-678-0-0-0999999999");
/// assert_eq!(suci.imsi().unwrap().as_str(), "234150999999999");
///
/// let octets = suci.to_nas_octets();
/// assert_eq!(octets, [0x01, 0x32, 0xf4, 0x51, 0x76, 0xf8, 0x00, 0x00, 0x90, 0x99, 0x99, 0x99, 0x99]);
/// assert_eq!(ImsiSuci::from_nas_octets(&octets)?, suci);
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImsiSuci {
    plmn: Plmn,
    routing_indicator: RoutingIndicator,
    scheme: ProtectionScheme,
    key_id: u8,
    // The MSIN in ASCII, or the output of the scheme.
    output: Vec<u8>,
}

#[cfg(feature = "alloc")]
impl ImsiSuci {
    /// Creates a SUCI with the null scheme, which leaves the MSIN in clear.
    ///
    /// # Errors
    ///
    /// `msin` is empty, is not decimal digits, or makes the IMSI longer than 15
    /// digits.
    pub fn null(
        plmn: Plmn,
        routing_indicator: RoutingIndicator,
        msin: &str,
    ) -> Result<Self, Error> {
        Self::of_msin(plmn, routing_indicator, msin.into())
    }

    fn of_msin(
        plmn: Plmn,
        routing_indicator: RoutingIndicator,
        msin: String,
    ) -> Result<Self, Error> {
        decimal("msin", &msin, 1, 15 - plmn.digits().len())?;
        Ok(Self {
            plmn,
            routing_indicator,
            scheme: ProtectionScheme::NULL,
            key_id: 0,
            output: msin.into_bytes(),
        })
    }

    /// Creates a SUCI from the output of a protection scheme.
    ///
    /// `key_id` identifies the public key of the home network. For an ECIES
    /// profile, `output` is the ephemeral public key, the ciphertext and the
    /// MAC tag, in that order.
    ///
    /// This function does not encrypt anything.
    ///
    /// # Errors
    ///
    /// - `scheme` is the null scheme.
    /// - `key_id` is 0 or 255.
    /// - `output` has the wrong length for `scheme`.
    pub fn concealed(
        plmn: Plmn,
        routing_indicator: RoutingIndicator,
        scheme: ProtectionScheme,
        key_id: u8,
        output: Vec<u8>,
    ) -> Result<Self, Error> {
        let suci = Self::of_any_output(plmn, routing_indicator, scheme, key_id, output)?;
        match suci.output_length() {
            Some(fault) => Err(fault),
            None => Ok(suci),
        }
    }

    fn of_any_output(
        plmn: Plmn,
        routing_indicator: RoutingIndicator,
        scheme: ProtectionScheme,
        key_id: u8,
        output: Vec<u8>,
    ) -> Result<Self, Error> {
        if scheme.is_null() {
            let expected = "1, 2 or 12 to 15 for a scheme that conceals";
            return Err(Error::new(
                "protection-scheme",
                Fault::Value { given: 0, expected },
            ));
        }
        concealing_key(key_id)?;
        Ok(Self {
            plmn,
            routing_indicator,
            scheme,
            key_id,
            output,
        })
    }

    // The input of a scheme is the MSIN, two digits an octet (TS 33.501 annex
    // C.3.1).
    fn output_length(&self) -> Option<Error> {
        output_length(self.plmn, self.scheme, self.output.len())
    }

    /// Returns the PLMN of the home network.
    pub fn plmn(&self) -> Plmn {
        self.plmn
    }

    /// Returns the routing indicator.
    pub fn routing_indicator(&self) -> RoutingIndicator {
        self.routing_indicator
    }

    /// Returns the protection scheme.
    pub fn protection_scheme(&self) -> ProtectionScheme {
        self.scheme
    }

    /// Returns the identifier of the home network public key, 0 with the null
    /// scheme.
    pub fn home_network_public_key_identifier(&self) -> u8 {
        self.key_id
    }

    /// Returns the MSIN, or `None` if it is concealed.
    pub fn msin(&self) -> Option<&str> {
        match self.scheme.is_null() {
            true => core::str::from_utf8(&self.output).ok(),
            false => None,
        }
    }

    /// Returns the output of the scheme, or `None` with the null scheme.
    pub fn concealed_output(&self) -> Option<&[u8]> {
        (!self.scheme.is_null()).then_some(&self.output[..])
    }

    /// Returns the IMSI, or `None` if it is concealed.
    pub fn imsi(&self) -> Option<Imsi> {
        let mut digits = String::from(self.plmn.digits());
        digits.push_str(self.msin()?);
        Imsi::new(&digits).ok()
    }

    /// Encodes the SUCI as a 5GS mobile identity (TS 24.501 clause 9.11.3.4).
    pub fn to_nas_octets(&self) -> Vec<u8> {
        let mut octets = Vec::with_capacity(8 + self.output.len());
        octets.push(0x01);
        octets.extend_from_slice(&self.plmn.to_nas_octets());
        octets.extend_from_slice(&self.routing_indicator.to_nas_octets());
        octets.extend_from_slice(&[self.scheme.0, self.key_id]);
        match self.msin() {
            // Each octet holds two digits, as in `tbcd::encode`.
            Some(msin) => octets.extend(msin.as_bytes().chunks(2).map(|pair| {
                let high = pair.get(1).map_or(FILLER, |digit| digit - b'0');
                high << 4 | (pair[0] - b'0')
            })),
            None => octets.extend_from_slice(&self.output),
        }
        octets
    }

    /// Decodes the SUCI of an IMSI from a 5GS mobile identity.
    ///
    /// # Errors
    ///
    /// - `octets` is shorter than 9 octets.
    /// - The first octet is not `0x01`.
    /// - The PLMN, the routing indicator or the MSIN is invalid.
    /// - The scheme is reserved, or a spare bit is set.
    /// - The key identifier or the length of the output does not match the
    ///   scheme.
    pub fn from_nas_octets(octets: &[u8]) -> Result<Self, Error> {
        let (suci, faults) = Self::from_nas_octets_tolerant(octets)?;
        match faults.first() {
            Some(fault) => Err(*fault),
            None => Ok(suci),
        }
    }

    /// Decodes like [`from_nas_octets`](Self::from_nas_octets), but accepts
    /// some known errors.
    ///
    /// These are reported in the list of errors:
    ///
    /// - a spare bit set in the first octet or in the octet of the scheme
    /// - a reserved SUPI format (4 to 7), read as an IMSI
    /// - an output of the wrong length for its scheme
    ///
    /// # Errors
    ///
    /// `octets` is not the SUCI of an IMSI, or one of its parts is invalid.
    pub fn from_nas_octets_tolerant(octets: &[u8]) -> Result<Tolerated<Self>, Error> {
        let mut faults = Faults::new();
        let Read {
            plmn,
            routing_indicator,
            scheme,
            key_id,
            output,
        } = Read::of(octets, &mut faults)?;
        let suci = match scheme.is_null() {
            true => {
                null_key(key_id)?;
                let msin = tbcd::characters(output).map_err(|error| error.of("msin"))?;
                Self::of_msin(plmn, routing_indicator, msin)?
            }
            false => {
                let output = output.to_vec();
                let suci = Self::of_any_output(plmn, routing_indicator, scheme, key_id, output)?;
                // Only the home network can judge the output, so a wrong length
                // is not an error.
                if let Some(fault) = suci.output_length() {
                    faults.push(fault);
                }
                suci
            }
        };
        Ok((suci, faults))
    }

    /// Checks octets like
    /// [`from_nas_octets_tolerant`](Self::from_nas_octets_tolerant), without
    /// creating the SUCI.
    ///
    /// This does not allocate.
    ///
    /// # Errors
    ///
    /// Same as [`from_nas_octets_tolerant`](Self::from_nas_octets_tolerant).
    pub fn check_nas_octets_tolerant(octets: &[u8]) -> Result<Faults, Error> {
        let mut faults = Faults::new();
        let read = Read::of(octets, &mut faults)?;
        match read.scheme.is_null() {
            true => {
                null_key(read.key_id)?;
                let (mut length, mut other) = (0, None);
                tbcd::each(read.output, |character| {
                    length += 1;
                    if !character.is_ascii_digit() && other.is_none() {
                        other = Some(character);
                    }
                })
                .map_err(|error| error.of("msin"))?;
                let longest = 15 - read.plmn.digits().len();
                decimal_count("msin", other, length, 1, longest)?;
            }
            false => {
                concealing_key(read.key_id)?;
                let length = read.output.len();
                if let Some(fault) = output_length(read.plmn, read.scheme, length) {
                    faults.push(fault);
                }
            }
        }
        Ok(faults)
    }
}

#[cfg(feature = "alloc")]
struct Read<'a> {
    plmn: Plmn,
    routing_indicator: RoutingIndicator,
    scheme: ProtectionScheme,
    key_id: u8,
    output: &'a [u8],
}

#[cfg(feature = "alloc")]
impl<'a> Read<'a> {
    fn of(octets: &'a [u8], faults: &mut Faults) -> Result<Self, Error> {
        let member = "suci";
        let [first, p1, p2, p3, r1, r2, scheme, key_id, output @ ..] = octets else {
            return Err(Error::length(member, "octets", octets.len(), 9, usize::MAX));
        };
        if output.is_empty() {
            return Err(Error::length(member, "octets", octets.len(), 9, usize::MAX));
        }
        let (format, kind) = ((first >> 4) & 0x07, first & 0x07);
        if kind != 1 || matches!(format, 1..=3) {
            let fault = Fault::Octet {
                given: *first,
                expected: 0x01,
            };
            return Err(Error::new(member, fault));
        }
        if format != 0 {
            let expected = "0 for an IMSI";
            let given = format.into();
            faults.push(Error::new("supi-format", Fault::Value { given, expected }));
        }
        if first & 0x88 != 0 {
            faults.push(Error::new(member, Fault::Spare { given: *first }));
        }
        if scheme & 0xf0 != 0 {
            faults.push(Error::new(
                "protection-scheme",
                Fault::Spare { given: *scheme },
            ));
        }
        Ok(Self {
            plmn: Plmn::from_nas_octets([*p1, *p2, *p3])?,
            routing_indicator: RoutingIndicator::from_nas_octets([*r1, *r2])?,
            scheme: ProtectionScheme::new(scheme & 0x0f)?,
            key_id: *key_id,
            output,
        })
    }
}

#[cfg(feature = "alloc")]
fn null_key(key_id: u8) -> Result<(), Error> {
    if key_id != 0 {
        let expected = "0 for the null scheme";
        let given = key_id.into();
        let fault = Fault::Value { given, expected };
        return Err(Error::new("home-network-public-key-identifier", fault));
    }
    Ok(())
}

#[cfg(feature = "alloc")]
fn concealing_key(key_id: u8) -> Result<(), Error> {
    if matches!(key_id, 0 | 255) {
        let expected = "1 to 254 for a scheme that conceals";
        let given = key_id.into();
        let fault = Fault::Value { given, expected };
        return Err(Error::new("home-network-public-key-identifier", fault));
    }
    Ok(())
}

#[cfg(feature = "alloc")]
fn output_length(plmn: Plmn, scheme: ProtectionScheme, length: usize) -> Option<Error> {
    let input = (15 - plmn.digits().len()).div_ceil(2);
    let (shortest, longest) = match scheme {
        ProtectionScheme::PROFILE_A => {
            (PROFILE_A_KEY + 1 + MAC_TAG, PROFILE_A_KEY + input + MAC_TAG)
        }
        ProtectionScheme::PROFILE_B => {
            (PROFILE_B_KEY + 1 + MAC_TAG, PROFILE_B_KEY + input + MAC_TAG)
        }
        _ => (1, 3000 + input),
    };
    let unit = "octets";
    (!(shortest..=longest).contains(&length))
        .then(|| Error::length("scheme-output", unit, length, shortest, longest))
}

#[cfg(feature = "alloc")]
impl fmt::Display for ImsiSuci {
    /// Writes the text form of the service-based interfaces (`SupiOrSuci` in TS
    /// 29.571).
    ///
    /// The scheme is one hexadecimal digit, and the key identifier is decimal.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = Text::<40>::new();
        for part in ["suci-0-", self.plmn.mcc(), "-", self.plmn.mnc(), "-"] {
            text.push(part);
        }
        text.push(self.routing_indicator.as_str());
        text.push("-");
        text.push_hex(self.scheme.0.into(), 1);
        text.push("-");
        match self.msin() {
            Some(msin) => {
                text.push("0-");
                text.push(msin);
                text.write(f)
            }
            None if !is_plain(f) => pad(f, self),
            None => {
                f.write_str(text.as_str())?;
                write!(f, "{}-", self.key_id)?;
                write_hex(f, &self.output)
            }
        }
    }
}

#[cfg(feature = "alloc")]
impl fmt::Debug for ImsiSuci {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ImsiSuci({self})")
    }
}

#[cfg(feature = "alloc")]
impl FromStr for ImsiSuci {
    type Err = Error;

    /// Parses the text form that [`Display`](fmt::Display) writes.
    ///
    /// Hexadecimal digits may be in either case.
    fn from_str(text: &str) -> Result<Self, Error> {
        let expected = "the form of suci-0-208-93-0-0-0-0000000001";
        let form = Error::new("suci", Fault::Form { expected });
        let rest = text.strip_prefix("suci-0-").ok_or(form)?;
        let mut parts = rest.splitn(6, '-');
        let mut part = || parts.next().ok_or(form);
        let plmn = Plmn::new(part()?, part()?)?;
        let routing_indicator = RoutingIndicator::new(part()?)?;
        let scheme = match part()?.as_bytes() {
            [digit] => (*digit as char).to_digit(16).ok_or(form)?,
            _ => return Err(form),
        };
        let scheme = ProtectionScheme::new(scheme as u8)?;
        // Rejects a leading zero, so that each number has one text form.
        let key_id = part()?;
        let decimal = key_id.bytes().all(|digit| digit.is_ascii_digit())
            && (key_id == "0" || !key_id.starts_with('0'));
        let key_id = match decimal {
            true => key_id.parse::<u8>().map_err(|_| form)?,
            false => return Err(form),
        };
        let output = part()?;
        if scheme.is_null() {
            if key_id != 0 {
                let expected = "0 for the null scheme";
                let given = key_id.into();
                let fault = Fault::Value { given, expected };
                return Err(Error::new("home-network-public-key-identifier", fault));
            }
            return Self::null(plmn, routing_indicator, output);
        }
        let hexadecimal =
            output.len() % 2 == 0 && output.bytes().all(|digit| digit.is_ascii_hexdigit());
        if !hexadecimal {
            return Err(form);
        }
        let octets = (0..output.len()).step_by(2);
        let octets = octets.map(|at| u8::from_str_radix(&output[at..at + 2], 16).map_err(|_| form));
        Self::concealed(
            plmn,
            routing_indicator,
            scheme,
            key_id,
            octets.collect::<Result<_, _>>()?,
        )
    }
}

/// A SUCI of any type of SUPI.
///
/// The text form is that of the service-based interfaces, such as
/// `suci-0-208-93-0-0-0-0000000001`. It cannot be parsed: a realm and a username
/// can both contain hyphens, so two SUCIs can have the same text. Parse an
/// [`ImsiSuci`] or a [`NaiSuci`] instead.
///
/// The service-based interfaces have no text for an IMSI in NAI format. This
/// text has the realm in the place of the MCC and the MNC, because the realm
/// does not say whether the MNC has two or three digits. Create an [`ImsiSuci`]
/// to have the MCC and the MNC.
///
/// ```
/// use oxirush_utils::identity::{ImsiSuci, NaiSuci, Plmn, RoutingIndicator, Suci, SupiType};
///
/// let plmn = Plmn::new("208", "93")?;
/// let suci = Suci::Imsi(ImsiSuci::null(plmn, RoutingIndicator::default(), "0000000001")?);
/// assert_eq!(suci.to_string(), "suci-0-208-93-0-0-0-0000000001");
///
/// // The first octet says whether it is an IMSI or an NAI
/// let nai: NaiSuci = "type1.rid678.schid0.useriduser17@example.com".parse()?;
/// let read = Suci::from_nas_octets(&nai.to_nas_octets()?)?;
/// assert_eq!(read.supi_type(), SupiType::NetworkSpecific);
/// assert_eq!(read.to_string(), "suci-1-example.com-678-0-0-user17");
///
/// // The same SUCI as an NAI
/// assert_eq!(
///     suci.to_nai()?.to_string(),
///     "type0.rid0.schid0.userid0000000001@5gc.mnc093.mcc208.3gppnetwork.org"
/// );
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Suci {
    /// The SUCI of an IMSI.
    Imsi(ImsiSuci),
    /// A SUCI in NAI format.
    Nai(NaiSuci),
}

#[cfg(feature = "alloc")]
impl Suci {
    /// Returns the type of the SUPI.
    pub fn supi_type(&self) -> SupiType {
        match self {
            Self::Imsi(_) => SupiType::Imsi,
            Self::Nai(suci) => suci.supi_type(),
        }
    }

    /// Returns the routing indicator.
    pub fn routing_indicator(&self) -> RoutingIndicator {
        match self {
            Self::Imsi(suci) => suci.routing_indicator(),
            Self::Nai(suci) => suci.routing_indicator(),
        }
    }

    /// Returns the protection scheme.
    pub fn protection_scheme(&self) -> ProtectionScheme {
        match self {
            Self::Imsi(suci) => suci.protection_scheme(),
            Self::Nai(suci) => suci.protection_scheme(),
        }
    }

    /// Returns the identifier of the home network public key, 0 with the null
    /// scheme.
    pub fn home_network_public_key_identifier(&self) -> u8 {
        match self {
            Self::Imsi(suci) => suci.home_network_public_key_identifier(),
            Self::Nai(suci) => suci.home_network_public_key_identifier(),
        }
    }

    /// Encodes the SUCI as a 5GS mobile identity (TS 24.501 clause 9.11.3.4).
    ///
    /// # Errors
    ///
    /// The SUCI is the NAI form of an IMSI. See [`NaiSuci::to_nas_octets`].
    pub fn to_nas_octets(&self) -> Result<Vec<u8>, Error> {
        match self {
            Self::Imsi(suci) => Ok(suci.to_nas_octets()),
            Self::Nai(suci) => suci.to_nas_octets(),
        }
    }

    /// Decodes a SUCI from a 5GS mobile identity.
    ///
    /// The SUPI format in the first octet selects the variant.
    ///
    /// # Errors
    ///
    /// Same as [`ImsiSuci::from_nas_octets`] or [`NaiSuci::from_nas_octets`].
    pub fn from_nas_octets(octets: &[u8]) -> Result<Self, Error> {
        let (suci, faults) = Self::from_nas_octets_tolerant(octets)?;
        match faults.first() {
            Some(fault) => Err(*fault),
            None => Ok(suci),
        }
    }

    /// Decodes like [`from_nas_octets`](Self::from_nas_octets), but accepts
    /// some known errors.
    ///
    /// See [`ImsiSuci::from_nas_octets_tolerant`] and
    /// [`NaiSuci::from_nas_octets_tolerant`] for what is accepted.
    ///
    /// # Errors
    ///
    /// `octets` is not a SUCI.
    pub fn from_nas_octets_tolerant(octets: &[u8]) -> Result<Tolerated<Self>, Error> {
        match octets.first().map(|first| (first >> 4) & 0x07) {
            Some(1..=3) => {
                let (suci, faults) = NaiSuci::from_nas_octets_tolerant(octets)?;
                Ok((Self::Nai(suci), faults))
            }
            _ => {
                let (suci, faults) = ImsiSuci::from_nas_octets_tolerant(octets)?;
                Ok((Self::Imsi(suci), faults))
            }
        }
    }

    /// Checks octets like
    /// [`from_nas_octets_tolerant`](Self::from_nas_octets_tolerant), without
    /// returning the SUCI.
    ///
    /// This does not allocate for the SUCI of an IMSI.
    ///
    /// ```
    /// use oxirush_utils::identity::Suci;
    ///
    /// // PLMN 208-93 and MSIN 0000000001, with the null scheme
    /// let octets = [0x01, 0x02, 0xf8, 0x39, 0xf0, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10];
    /// assert!(Suci::check_nas_octets_tolerant(&octets)?.is_empty());
    /// # Ok::<(), oxirush_utils::identity::Error>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Same as [`from_nas_octets_tolerant`](Self::from_nas_octets_tolerant).
    pub fn check_nas_octets_tolerant(octets: &[u8]) -> Result<Faults, Error> {
        match octets.first().map(|first| (first >> 4) & 0x07) {
            Some(1..=3) => NaiSuci::from_nas_octets_tolerant(octets).map(|(_, faults)| faults),
            _ => ImsiSuci::check_nas_octets_tolerant(octets),
        }
    }

    /// Converts the SUCI to NAI format.
    ///
    /// The realm of the SUCI of an IMSI comes from its PLMN.
    ///
    /// # Errors
    ///
    /// The scheme output has the wrong length. Only a SUCI from
    /// [`from_nas_octets_tolerant`](Self::from_nas_octets_tolerant) can have
    /// one.
    pub fn to_nai(&self) -> Result<NaiSuci, Error> {
        let suci = match self {
            Self::Nai(suci) => return Ok(suci.clone()),
            Self::Imsi(suci) => suci,
        };
        let realm = home_network_domain(suci.plmn);
        let (routing, scheme, key_id) = (suci.routing_indicator, suci.scheme, suci.key_id);
        match suci.msin() {
            Some(msin) => NaiSuci::null(SupiType::Imsi, routing, msin, &realm),
            None => {
                let output = suci.output.clone();
                NaiSuci::concealed(SupiType::Imsi, routing, scheme, key_id, output, &realm)
            }
        }
    }
}

#[cfg(feature = "alloc")]
impl From<ImsiSuci> for Suci {
    fn from(suci: ImsiSuci) -> Self {
        Self::Imsi(suci)
    }
}

#[cfg(feature = "alloc")]
impl From<NaiSuci> for Suci {
    fn from(suci: NaiSuci) -> Self {
        Self::Nai(suci)
    }
}

#[cfg(feature = "alloc")]
impl fmt::Display for Suci {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let suci = match self {
            Self::Imsi(suci) => return suci.fmt(f),
            Self::Nai(_) if !is_plain(f) => return pad(f, self),
            Self::Nai(suci) => suci,
        };
        let (kind, realm) = (suci.supi_type().type_number(), suci.realm());
        let (routing, scheme) = (suci.routing_indicator(), suci.protection_scheme());
        let (scheme, key) = (
            scheme.identifier(),
            suci.home_network_public_key_identifier(),
        );
        write!(f, "suci-{kind}-{realm}-{routing}-{scheme:x}-{key}-")?;
        match (suci.clear(), suci.concealed_output()) {
            (Some(clear), _) => f.write_str(clear),
            (None, output) => write_hex(f, output.unwrap_or_default()),
        }
    }
}

#[cfg(feature = "alloc")]
impl fmt::Debug for Suci {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Suci({self})")
    }
}
