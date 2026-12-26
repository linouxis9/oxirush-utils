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

//! The tracking area identities of 5GS and EPS.

use super::text::{Text, hexadecimal};
use super::{Error, Fault, Plmn};
use core::fmt;
use core::str::FromStr;

// The PLMN, a hyphen and the TAC.
fn write_tai(f: &mut fmt::Formatter<'_>, plmn: Plmn, tac: u32, digits: usize) -> fmt::Result {
    let mut text = Text::<14>::new();
    let (mcc, mnc) = plmn.parts();
    for part in [mcc, b"-", mnc, b"-"] {
        text.push(part);
    }
    text.push_hex(tac.into(), digits);
    text.write(f)
}

fn read_tai(text: &str, digits: usize, expected: &'static str) -> Result<(Plmn, u64), Error> {
    let form = Error::new("tai", Fault::Form { expected });
    let (plmn, tac) = text.rsplit_once('-').ok_or(form)?;
    let tac = hexadecimal(tac, digits).ok_or(form)?;
    Ok((plmn.parse()?, tac))
}

/// A 5GS tracking area identity: a PLMN and a 24-bit tracking area code.
///
/// The text form is the PLMN, a hyphen and 6 hexadecimal digits.
///
/// ```
/// use oxirush_utils::identity::{Plmn, Tai5gs};
///
/// let tai = Tai5gs::new(Plmn::new("208", "93")?, 1)?;
/// assert_eq!(tai.to_nas_octets(), [0x02, 0xf8, 0x39, 0x00, 0x00, 0x01]);
/// assert_eq!(tai.to_string(), "208-93-000001");
/// assert_eq!("208-93-000001".parse::<Tai5gs>()?, tai);
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tai5gs {
    plmn: Plmn,
    tac: u32,
}

impl Tai5gs {
    /// Returns whether a network can assign this TAC (TS 23.003 clause 28.6).
    ///
    /// [`Self::new`] also accepts reserved codes found in received identities.
    pub const fn is_assignable_tac(tac: u32) -> bool {
        matches!(tac, 1..=0xff_fffd | 0xff_ffff)
    }

    /// Creates a tracking area identity.
    ///
    /// # Errors
    ///
    /// `tac` does not fit in 24 bits.
    pub fn new(plmn: Plmn, tac: u32) -> Result<Self, Error> {
        if tac > 0xff_ffff {
            let fault = Fault::Range {
                given: tac.into(),
                max: 0xff_ffff,
            };
            return Err(Error::new("tac", fault));
        }
        Ok(Self { plmn, tac })
    }

    /// Creates a tracking area identity from the 3 octets of its code, in
    /// network byte order.
    ///
    /// ```
    /// use oxirush_utils::identity::{Plmn, Tai5gs};
    ///
    /// let tai = Tai5gs::from_tac_octets(Plmn::new("208", "93")?, [0x00, 0x00, 0x01]);
    /// assert_eq!(tai.to_string(), "208-93-000001");
    /// # Ok::<(), oxirush_utils::identity::Error>(())
    /// ```
    pub fn from_tac_octets(plmn: Plmn, tac: [u8; 3]) -> Self {
        let [t1, t2, t3] = tac;
        Self {
            plmn,
            tac: u32::from_be_bytes([0, t1, t2, t3]),
        }
    }

    /// Returns the PLMN.
    pub fn plmn(&self) -> Plmn {
        self.plmn
    }

    /// Returns the tracking area code (24 bits).
    pub fn tac(&self) -> u32 {
        self.tac
    }

    /// Encodes the identity as NAS does (TS 24.501 clause 9.11.3.8).
    pub fn to_nas_octets(&self) -> [u8; 6] {
        let [p1, p2, p3] = self.plmn.to_nas_octets();
        let [_, t1, t2, t3] = self.tac.to_be_bytes();
        [p1, p2, p3, t1, t2, t3]
    }

    /// Decodes a tracking area identity from a NAS message.
    ///
    /// # Errors
    ///
    /// The PLMN is invalid.
    pub fn from_nas_octets(octets: [u8; 6]) -> Result<Self, Error> {
        let [p1, p2, p3, t1, t2, t3] = octets;
        let plmn = Plmn::from_nas_octets([p1, p2, p3])?;
        Ok(Self::from_tac_octets(plmn, [t1, t2, t3]))
    }
}

impl fmt::Display for Tai5gs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_tai(f, self.plmn, self.tac, 6)
    }
}

impl fmt::Debug for Tai5gs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tai5gs({self})")
    }
}

impl FromStr for Tai5gs {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let (plmn, tac) = read_tai(text, 6, "the form of 208-93-000001")?;
        Self::new(plmn, tac as u32)
    }
}

/// An EPS tracking area identity: a PLMN and a 16-bit tracking area code.
///
/// The text form is the PLMN, a hyphen and 4 hexadecimal digits.
///
/// ```
/// use oxirush_utils::identity::{Plmn, TaiEps};
///
/// let tai = TaiEps::new(Plmn::new("208", "93")?, 1);
/// assert_eq!(tai.to_nas_octets(), [0x02, 0xf8, 0x39, 0x00, 0x01]);
/// assert_eq!(tai.to_string(), "208-93-0001");
/// assert_eq!("208-93-0001".parse::<TaiEps>()?, tai);
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaiEps {
    plmn: Plmn,
    tac: u16,
}

impl TaiEps {
    /// Returns whether a network can assign this TAC (TS 23.003 clause 19.4.2.3).
    ///
    /// [`Self::new`] also accepts reserved codes found in received identities.
    pub const fn is_assignable_tac(tac: u16) -> bool {
        !matches!(tac, 0 | 0xfffe)
    }

    /// Creates a tracking area identity.
    pub fn new(plmn: Plmn, tac: u16) -> Self {
        Self { plmn, tac }
    }

    /// Returns the PLMN.
    pub fn plmn(&self) -> Plmn {
        self.plmn
    }

    /// Returns the tracking area code.
    pub fn tac(&self) -> u16 {
        self.tac
    }

    /// Encodes the identity as NAS does (TS 24.301 clause 9.9.3.32).
    pub fn to_nas_octets(&self) -> [u8; 5] {
        let [p1, p2, p3] = self.plmn.to_nas_octets();
        let [t1, t2] = self.tac.to_be_bytes();
        [p1, p2, p3, t1, t2]
    }

    /// Decodes a tracking area identity from a NAS message.
    ///
    /// # Errors
    ///
    /// The PLMN is invalid.
    pub fn from_nas_octets(octets: [u8; 5]) -> Result<Self, Error> {
        let [p1, p2, p3, t1, t2] = octets;
        let plmn = Plmn::from_nas_octets([p1, p2, p3])?;
        Ok(Self::new(plmn, u16::from_be_bytes([t1, t2])))
    }
}

impl fmt::Display for TaiEps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_tai(f, self.plmn, self.tac.into(), 4)
    }
}

impl fmt::Debug for TaiEps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TaiEps({self})")
    }
}

impl FromStr for TaiEps {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let (plmn, tac) = read_tai(text, 4, "the form of 208-93-0001")?;
        Ok(Self::new(plmn, tac as u16))
    }
}
