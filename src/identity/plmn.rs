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

//! The PLMN identity.

use super::numbers::decimal;
use super::text::{Text, hexadecimal};
use super::{Error, Fault};
use core::fmt;
use core::str::FromStr;

pub(crate) const FILLER: u8 = 0x0f;

/// A PLMN: a mobile country code (MCC) of 3 digits and a mobile network code
/// (MNC) of 2 or 3 digits.
///
/// The text form is `208-93`. `208-93` and `208-093` are different PLMNs.
///
/// NAS and NGAP/S1AP order the digits of a 3-digit MNC differently, so there
/// are two encodings:
///
/// | Method | Used by | 208-93 | 310-410 |
/// |--------|---------|--------|---------|
/// | [`to_nas_octets`](Self::to_nas_octets) | NAS | `02 f8 39` | `13 00 14` |
/// | [`to_ap_octets`](Self::to_ap_octets) | NGAP, S1AP | `02 f8 39` | `13 40 01` |
///
/// ```
/// use oxirush_utils::identity::Plmn;
///
/// let plmn: Plmn = "310-410".parse()?;
/// assert_eq!((plmn.mcc(), plmn.mnc()), ("310", "410"));
///
/// // NAS and NGAP use different orders
/// assert_eq!(plmn.to_nas_octets(), [0x13, 0x00, 0x14]);
/// assert_eq!(plmn.to_ap_octets(), [0x13, 0x40, 0x01]);
/// assert_eq!(Plmn::from_ap_octets([0x13, 0x40, 0x01])?, plmn);
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Plmn {
    // ASCII, padded with `0`.
    digits: [u8; 6],
    mnc_length: u8,
}

impl Plmn {
    /// Creates a PLMN from the digits of its MCC and MNC.
    ///
    /// # Errors
    ///
    /// `mcc` is not 3 decimal digits, or `mnc` is not 2 or 3 decimal digits.
    pub fn new(mcc: &str, mnc: &str) -> Result<Self, Error> {
        decimal("mcc", mcc, 3, 3)?;
        decimal("mnc", mnc, 2, 3)?;
        let mut all = [b'0'; 6];
        all[..3].copy_from_slice(mcc.as_bytes());
        all[3..3 + mnc.len()].copy_from_slice(mnc.as_bytes());
        Ok(Self {
            digits: all,
            mnc_length: mnc.len() as u8,
        })
    }

    /// Creates a PLMN from digits given as numbers from 0 to 9.
    ///
    /// # Errors
    ///
    /// `mnc` does not have 2 or 3 digits, or a digit is above 9.
    pub fn from_digits(mcc: [u8; 3], mnc: &[u8]) -> Result<Self, Error> {
        if !(2..=3).contains(&mnc.len()) {
            return Err(Error::length("mnc", "digits", mnc.len(), 2, 3));
        }
        let mut all = [b'0'; 6];
        let members = ["mcc", "mcc", "mcc", "mnc", "mnc", "mnc"];
        for (index, digit) in mcc.iter().chain(mnc).enumerate() {
            if *digit > 9 {
                let fault = Fault::Digit { given: *digit };
                return Err(Error::new(members[index], fault));
            }
            all[index] = b'0' + digit;
        }
        Ok(Self {
            digits: all,
            mnc_length: mnc.len() as u8,
        })
    }

    /// Returns the MCC: 3 digits.
    pub fn mcc(&self) -> &str {
        core::str::from_utf8(&self.digits[..3]).unwrap_or_default()
    }

    /// Returns the MNC: 2 or 3 digits.
    pub fn mnc(&self) -> &str {
        let digits = &self.digits[3..3 + usize::from(self.mnc_length)];
        core::str::from_utf8(digits).unwrap_or_default()
    }

    /// Returns the MCC and MNC as one string, such as `20893`.
    pub fn digits(&self) -> &str {
        let digits = &self.digits[..3 + usize::from(self.mnc_length)];
        core::str::from_utf8(digits).unwrap_or_default()
    }

    // The MCC and the MNC in ASCII.
    pub(super) fn parts(&self) -> (&[u8], &[u8]) {
        let (mcc, mnc) = self.digits.split_at(3);
        (mcc, &mnc[..usize::from(self.mnc_length)])
    }

    // The largest number of digits of an MSIN.
    #[cfg(feature = "alloc")]
    pub(super) fn msin_length(&self) -> usize {
        12 - usize::from(self.mnc_length)
    }

    fn digit(&self, index: usize) -> u8 {
        self.digits[index] - b'0'
    }

    /// Encodes the PLMN as NAS does (TS 24.008 clause 10.5.1.3).
    pub fn to_nas_octets(self) -> [u8; 3] {
        let mnc_3 = match self.mnc_length {
            3 => self.digit(5),
            _ => FILLER,
        };
        [
            self.digit(1) << 4 | self.digit(0),
            mnc_3 << 4 | self.digit(2),
            self.digit(4) << 4 | self.digit(3),
        ]
    }

    /// Decodes a PLMN encoded by [`to_nas_octets`](Self::to_nas_octets).
    ///
    /// # Errors
    ///
    /// A half octet is not a decimal digit. The third digit of the MNC may also
    /// be the filler `0xf`.
    pub fn from_nas_octets(octets: [u8; 3]) -> Result<Self, Error> {
        let [first, second, third] = octets;
        let mcc = [first & 0x0f, first >> 4, second & 0x0f];
        let mnc = [third & 0x0f, third >> 4, second >> 4];
        match mnc[2] {
            FILLER => Self::from_digits(mcc, &mnc[..2]),
            _ => Self::from_digits(mcc, &mnc),
        }
    }

    /// Encodes the PLMN as NGAP and S1AP do (TS 38.413 clause 9.3.3.5).
    pub fn to_ap_octets(self) -> [u8; 3] {
        let [d4, d5, d6] = match self.mnc_length {
            3 => [self.digit(3), self.digit(4), self.digit(5)],
            _ => [FILLER, self.digit(3), self.digit(4)],
        };
        [
            self.digit(1) << 4 | self.digit(0),
            d4 << 4 | self.digit(2),
            d6 << 4 | d5,
        ]
    }

    /// Decodes a PLMN encoded by [`to_ap_octets`](Self::to_ap_octets).
    ///
    /// # Errors
    ///
    /// A half octet is not a decimal digit. The half octet before a 2-digit MNC
    /// may also be the filler `0xf`.
    pub fn from_ap_octets(octets: [u8; 3]) -> Result<Self, Error> {
        let [first, second, third] = octets;
        let mcc = [first & 0x0f, first >> 4, second & 0x0f];
        let mnc = [second >> 4, third & 0x0f, third >> 4];
        match mnc[0] {
            FILLER => Self::from_digits(mcc, &mnc[1..]),
            _ => Self::from_digits(mcc, &mnc),
        }
    }
}

impl fmt::Display for Plmn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = Text::<7>::new();
        let (mcc, mnc) = self.parts();
        text.push(mcc);
        text.push("-");
        text.push(mnc);
        text.write(f)
    }
}

impl FromStr for Plmn {
    type Err = Error;

    /// Parses `208-93`.
    fn from_str(text: &str) -> Result<Self, Error> {
        let expected = "an MCC and an MNC, such as 208-93";
        let (mcc, mnc) = text
            .split_once('-')
            .ok_or(Error::new("plmn", Fault::Form { expected }))?;
        Self::new(mcc, mnc)
    }
}

// The text of an identity in a PLMN: the PLMN, a hyphen and `digits` hexadecimal digits.
pub(super) fn write_in_plmn(
    f: &mut fmt::Formatter<'_>,
    plmn: Plmn,
    number: u32,
    digits: usize,
) -> fmt::Result {
    let mut text = Text::<14>::new();
    let (mcc, mnc) = plmn.parts();
    for part in [mcc, b"-", mnc, b"-"] {
        text.push(part);
    }
    text.push_hex(number.into(), digits);
    text.write(f)
}

// Reads the text of `write_in_plmn`.
pub(super) fn read_in_plmn(
    member: &'static str,
    text: &str,
    digits: usize,
    expected: &'static str,
) -> Result<(Plmn, u32), Error> {
    let form = Error::new(member, Fault::Form { expected });
    let (plmn, number) = text.rsplit_once('-').ok_or(form)?;
    let number = hexadecimal(number, digits).ok_or(form)?;
    Ok((plmn.parse()?, number as u32))
}
