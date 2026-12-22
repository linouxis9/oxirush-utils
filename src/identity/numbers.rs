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

//! Decimal digits packed two to an octet, and the IMSI, IMEI and IMEISV.

use super::{Error, Fault, Plmn};
#[cfg(feature = "alloc")]
use super::{Faults, Tolerated, plmn::FILLER};
#[cfg(feature = "alloc")]
use alloc::{string::String, vec::Vec};
use core::fmt;
use core::str::FromStr;

/// Encodes and decodes TBCD strings (TS 29.002).
///
/// Each octet holds two characters, the first in the low half. The characters
/// are `0` to `9`, `*`, `#`, `a`, `b` and `c`.
///
/// ```
/// use oxirush_utils::identity::tbcd;
///
/// assert_eq!(tbcd::encode("12345")?, [0x21, 0x43, 0xf5]);
/// assert_eq!(tbcd::decode(&[0x21, 0x43, 0xf5])?, "12345");
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod tbcd {
    use super::*;

    // Indexed by half octet.
    const CHARACTERS: &[u8; 15] = b"0123456789*#abc";

    /// Encodes `text` as a TBCD string.
    ///
    /// # Errors
    ///
    /// `text` has a character that TBCD cannot hold.
    pub fn encode(text: &str) -> Result<Vec<u8>, Error> {
        let half = |character: char| {
            let known = CHARACTERS
                .iter()
                .position(|known| char::from(*known) == character);
            let expected = "digits, *, #, a, b or c";
            let fault = Fault::Character {
                given: character,
                expected,
            };
            known
                .map(|half| half as u8)
                .ok_or(Error::new("tbcd", fault))
        };
        let mut octets = Vec::with_capacity(text.len().div_ceil(2));
        let mut characters = text.chars();
        while let Some(first) = characters.next() {
            let second = match characters.next() {
                Some(second) => half(second)?,
                None => FILLER,
            };
            octets.push(second << 4 | half(first)?);
        }
        Ok(octets)
    }

    /// Decodes a TBCD string.
    ///
    /// # Errors
    ///
    /// A filler (`0xf`) is not in the high half of the last octet.
    pub fn decode(octets: &[u8]) -> Result<String, Error> {
        characters(octets).map_err(|_| {
            let expected = "a half octet from 0 to 14";
            let given = FILLER.into();
            Error::new("tbcd", Fault::Value { given, expected })
        })
    }

    pub(crate) fn characters(octets: &[u8]) -> Result<String, Error> {
        let mut text = Vec::with_capacity(2 * octets.len());
        each(octets, |character| text.push(character))?;
        Ok(ascii(text))
    }

    pub(crate) fn each(octets: &[u8], mut take: impl FnMut(u8)) -> Result<(), Error> {
        for (index, octet) in octets.iter().enumerate() {
            let (low, high) = (octet & 0x0f, octet >> 4);
            let last = index + 1 == octets.len();
            if low == FILLER || (high == FILLER && !last) {
                return Err(Error::new("tbcd", Fault::Digit { given: FILLER }));
            }
            take(CHARACTERS[usize::from(low)]);
            if high != FILLER {
                take(CHARACTERS[usize::from(high)]);
            }
        }
        Ok(())
    }
}

/// Encodes the digits of an IMSI, IMEI or IMEISV as a mobile identity (TS
/// 24.008 clause 10.5.1.4).
///
/// `type_of_identity` goes into the three low bits of the first octet. Its number
/// depends on the information element: an IMEI is 3 in a 5GS or an EPS mobile
/// identity, and 2 in the mobile identity of TS 24.008. Take it from the type of the
/// element, such as `IdentityType::Imei.into()`.
///
/// # Errors
///
/// - `type_of_identity` is above 7.
/// - `digits` is empty or has a character that is not a decimal digit.
///
/// # Examples
///
/// ```
/// use oxirush_utils::identity::digits;
///
/// // An IMSI of 15 digits. 1 is the type of identity
/// let octets = digits::encode(1, "208930000000001")?;
/// assert_eq!(octets, [0x29, 0x80, 0x39, 0x00, 0x00, 0x00, 0x00, 0x10]);
/// assert_eq!(digits::decode(&octets)?, (1, "208930000000001".to_string()));
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn encode(type_of_identity: u8, digits: &str) -> Result<Vec<u8>, Error> {
    if type_of_identity > 7 {
        let fault = Fault::Range {
            given: type_of_identity.into(),
            max: 7,
        };
        return Err(Error::new("type-of-identity", fault));
    }
    decimal("identity-digits", digits, 1, usize::MAX)?;
    Ok(pack(type_of_identity, digits.as_bytes()))
}

#[cfg(feature = "alloc")]
fn pack(type_of_identity: u8, digits: &[u8]) -> Vec<u8> {
    let odd = (digits.len() as u8 & 1) << 3;
    let mut octets = Vec::with_capacity(1 + digits.len() / 2);
    octets.push((digits[0] - b'0') << 4 | odd | type_of_identity);
    for pair in digits[1..].chunks(2) {
        let high = pair.get(1).map_or(FILLER, |digit| digit - b'0');
        octets.push(high << 4 | (pair[0] - b'0'));
    }
    octets
}

/// Decodes a mobile identity into its type of identity and its digits.
///
/// # Errors
///
/// - `octets` is empty, or has one octet but announces an even number of
///   digits.
/// - A half octet is not a decimal digit.
/// - The end mark after an even number of digits is not `0xf`.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn decode(octets: &[u8]) -> Result<(u8, String), Error> {
    let (read, faults) = decode_tolerant(octets)?;
    match faults.first() {
        Some(fault) => Err(*fault),
        None => Ok(read),
    }
}

/// Decodes like [`decode`], but accepts any end mark.
///
/// A wrong end mark is reported in the list of errors.
///
/// # Errors
///
/// Same as [`decode`], except for the end mark.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub fn decode_tolerant(octets: &[u8]) -> Result<Tolerated<(u8, String)>, Error> {
    let mut digits = Vec::with_capacity(octets.len() * 2);
    let mut faults = Faults::new();
    let kind = each(octets, &mut faults, |digit| digits.push(digit))?;
    Ok(((kind, ascii(digits)), faults))
}

// Several times faster than pushing each character to a `String`.
#[cfg(feature = "alloc")]
fn ascii(text: Vec<u8>) -> String {
    String::from_utf8(text).unwrap_or_default()
}

// Passes each digit in ASCII to `take` and returns the type of identity.
#[cfg(feature = "alloc")]
fn each(octets: &[u8], faults: &mut Faults, mut take: impl FnMut(u8)) -> Result<u8, Error> {
    let member = "identity-digits";
    let Some((first, rest)) = octets.split_first() else {
        return Err(Error::length(member, "octets", 0, 1, usize::MAX));
    };
    let digit = |half: u8| match half {
        0..=9 => Ok(b'0' + half),
        given => Err(Error::new(member, Fault::Digit { given })),
    };
    let (odd, kind) = (first & 0x08 != 0, first & 0x07);
    take(digit(first >> 4)?);
    if !odd && rest.is_empty() {
        return Err(Error::length(member, "octets", 1, 2, usize::MAX));
    }
    for (index, octet) in rest.iter().enumerate() {
        let (low, high) = (octet & 0x0f, octet >> 4);
        take(digit(low)?);
        if odd || index + 1 < rest.len() {
            take(digit(high)?);
        } else if high != FILLER {
            faults.push(Error::new(member, Fault::EndMark { given: high }));
        }
    }
    Ok(kind)
}

// Rejects a character that is not a digit before it counts the digits.
pub(crate) fn decimal(
    member: &'static str,
    text: &str,
    min: usize,
    max: usize,
) -> Result<(), Error> {
    let other = match text.bytes().all(|octet| octet.is_ascii_digit()) {
        true => None,
        false => text.chars().find(|character| !character.is_ascii_digit()),
    };
    decimal_count(member, other, text.len(), min, max)
}

pub(crate) fn decimal_count(
    member: &'static str,
    other: Option<char>,
    length: usize,
    min: usize,
    max: usize,
) -> Result<(), Error> {
    if let Some(given) = other {
        let expected = "decimal digits";
        return Err(Error::new(member, Fault::Character { given, expected }));
    }
    match (min..=max).contains(&length) {
        true => Ok(()),
        false => Err(Error::length(member, "digits", length, min, max)),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Decimal<const N: usize> {
    digits: [u8; N],
    length: u8,
}

impl<const N: usize> Decimal<N> {
    fn new(member: &'static str, text: &str, min: usize) -> Result<Self, Error> {
        decimal(member, text, min, N)?;
        let mut digits = [b'0'; N];
        digits[..text.len()].copy_from_slice(text.as_bytes());
        Ok(Self {
            digits,
            length: text.len() as u8,
        })
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.digits[..usize::from(self.length)]).unwrap_or_default()
    }
}

#[cfg(feature = "alloc")]
fn read<const N: usize>(
    member: &'static str,
    type_of_identity: u8,
    octets: &[u8],
    min: usize,
    faults: &mut Faults,
) -> Result<Decimal<N>, Error> {
    let (mut digits, mut length) = ([b'0'; N], 0);
    let kind = each(octets, faults, |digit| {
        if let Some(place) = digits.get_mut(length) {
            *place = digit;
        }
        length += 1;
    })
    .map_err(|error| error.of(member))?;
    let expected = type_of_identity & 0x07;
    if kind != expected {
        let fault = Fault::Value {
            given: kind.into(),
            expected: ["0", "1", "2", "3", "4", "5", "6", "7"][usize::from(expected)],
        };
        return Err(Error::new("type-of-identity", fault));
    }
    decimal_count(member, None, length, min, N)?;
    let length = length as u8;
    Ok(Decimal { digits, length })
}

// An identity that can have an even number of digits, and so an end mark.
macro_rules! tolerant_identity {
    ($name:ident, $member:literal, $what:literal, $min:literal) => {
        impl $name {
            /// Decodes like [`from_nas_octets`](Self::from_nas_octets), but
            /// accepts any end mark.
            ///
            /// A wrong end mark is reported in the list of errors.
            ///
            /// # Errors
            #[doc = concat!("`octets` is not an ", $what, ".")]
            #[cfg(feature = "alloc")]
            #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
            pub fn from_nas_octets_tolerant(
                type_of_identity: impl Into<u8>,
                octets: &[u8],
            ) -> Result<Tolerated<Self>, Error> {
                let mut faults = Faults::new();
                let digits = read($member, type_of_identity.into(), octets, $min, &mut faults)?;
                Ok((Self(digits), faults.of($member)))
            }
        }
    };
}

macro_rules! digits_identity {
    ($name:ident, $member:literal, $what:literal, $min:literal) => {
        impl $name {
            #[doc = concat!("Returns the digits of the ", $what, ".")]
            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }

            #[doc = concat!("Encodes the ", $what, " as a mobile")]
            /// identity ([`digits::encode`](encode)).
            ///
            /// `type_of_identity` is the number that the information element
            /// uses for this identity. Write a variant of
            /// [`MobileIdentityType5gs`](super::MobileIdentityType5gs),
            /// [`MobileIdentityTypeEps`](super::MobileIdentityTypeEps) or
            /// [`IdentityType`](super::IdentityType), because the numbers
            /// differ. Only its three low bits are used.
            #[cfg(feature = "alloc")]
            #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
            pub fn to_nas_octets(&self, type_of_identity: impl Into<u8>) -> Vec<u8> {
                pack(type_of_identity.into() & 0x07, self.as_str().as_bytes())
            }

            #[doc = concat!("Decodes an ", $what, " from a")]
            /// mobile identity.
            ///
            /// `type_of_identity` is the same as in
            /// [`to_nas_octets`](Self::to_nas_octets).
            ///
            /// # Errors
            ///
            /// - [`digits::decode`](decode) fails.
            /// - The type of identity is not `type_of_identity`.
            /// - The number of digits is wrong.
            #[cfg(feature = "alloc")]
            #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
            pub fn from_nas_octets(
                type_of_identity: impl Into<u8>,
                octets: &[u8],
            ) -> Result<Self, Error> {
                let mut faults = Faults::new();
                let digits = read($member, type_of_identity.into(), octets, $min, &mut faults)?;
                match faults.first() {
                    Some(fault) => Err(fault.of($member)),
                    None => Ok(Self(digits)),
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.pad(self.as_str())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = Error;

            fn from_str(text: &str) -> Result<Self, Error> {
                Self::new(text)
            }
        }
    };
}

/// An IMSI of 6 to 15 digits.
///
/// The digits do not say whether the MNC has two or three digits, so
/// [`plmn`](Self::plmn) and [`msin`](Self::msin) ask for it.
///
/// ```
/// use oxirush_utils::identity::{Imsi, MobileIdentityTypeEps};
///
/// let imsi = Imsi::new("208930000000001")?;
/// assert_eq!(imsi.plmn(2)?.to_string(), "208-93");
/// assert_eq!(imsi.msin(2)?, "0000000001");
///
/// // In an EPS mobile identity
/// # #[cfg(feature = "alloc")]
/// assert_eq!(
///     imsi.to_nas_octets(MobileIdentityTypeEps::Imsi),
///     [0x29, 0x80, 0x39, 0x00, 0x00, 0x00, 0x00, 0x10],
/// );
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Imsi(Decimal<15>);

impl Imsi {
    /// Creates an IMSI from its digits.
    ///
    /// # Errors
    ///
    /// `digits` is not 6 to 15 decimal digits.
    pub fn new(digits: &str) -> Result<Self, Error> {
        Decimal::new("imsi", digits, 6).map(Self)
    }

    /// Returns the PLMN, given the number of digits of the MNC.
    ///
    /// # Errors
    ///
    /// `mnc_digits` is not 2 or 3.
    pub fn plmn(&self, mnc_digits: usize) -> Result<Plmn, Error> {
        if !(2..=3).contains(&mnc_digits) {
            return Err(Error::length("mnc", "digits", mnc_digits, 2, 3));
        }
        let digits = self.as_str();
        Plmn::new(&digits[..3], &digits[3..3 + mnc_digits])
    }

    /// Returns the MSIN, given the number of digits of the MNC.
    ///
    /// # Errors
    ///
    /// `mnc_digits` is not 2 or 3.
    pub fn msin(&self, mnc_digits: usize) -> Result<&str, Error> {
        self.plmn(mnc_digits)?;
        Ok(&self.as_str()[3 + mnc_digits..])
    }
}

digits_identity!(Imsi, "imsi", "IMSI", 6);
tolerant_identity!(Imsi, "imsi", "IMSI", 6);

/// An IMEI of 15 digits: the type allocation code (8), the serial number (6)
/// and a last digit.
///
/// A mobile sends 0 as the last digit. The IMEI printed on a device has a check
/// digit there.
///
/// ```
/// use oxirush_utils::identity::Imei;
///
/// let sent = Imei::with_spare_digit("49015420323751")?;
/// assert_eq!(sent.as_str(), "490154203237510");
/// assert_eq!(Imei::with_check_digit("49015420323751")?.as_str(), "490154203237518");
/// assert_eq!((sent.tac(), sent.snr()), ("49015420", "323751"));
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Imei(Decimal<15>);

impl Imei {
    /// Creates an IMEI from its 15 digits. The last digit is not checked.
    ///
    /// # Errors
    ///
    /// `digits` is not 15 decimal digits.
    pub fn new(digits: &str) -> Result<Self, Error> {
        Decimal::new("imei", digits, 15).map(Self)
    }

    /// Creates an IMEI from its first 14 digits, with 0 as the last digit.
    ///
    /// This is the form that a mobile sends.
    ///
    /// # Errors
    ///
    /// `tac_snr` is not 14 decimal digits.
    pub fn with_spare_digit(tac_snr: &str) -> Result<Self, Error> {
        Self::with_last(tac_snr, |_| 0)
    }

    /// Creates an IMEI from its first 14 digits and computes the check digit.
    ///
    /// # Errors
    ///
    /// `tac_snr` is not 14 decimal digits.
    pub fn with_check_digit(tac_snr: &str) -> Result<Self, Error> {
        Self::with_last(tac_snr, check_digit)
    }

    fn with_last(tac_snr: &str, last: impl FnOnce(&[u8]) -> u8) -> Result<Self, Error> {
        decimal("tac-snr", tac_snr, 14, 14)?;
        let mut digits = [b'0'; 15];
        digits[..14].copy_from_slice(tac_snr.as_bytes());
        digits[14] = b'0' + last(tac_snr.as_bytes());
        Ok(Self(Decimal { digits, length: 15 }))
    }

    /// Returns the type allocation code: the first 8 digits.
    pub fn tac(&self) -> &str {
        &self.as_str()[..8]
    }

    /// Returns the serial number: 6 digits.
    pub fn snr(&self) -> &str {
        &self.as_str()[8..14]
    }

    /// Returns `true` if the last digit is the correct check digit.
    pub fn has_check_digit(&self) -> bool {
        let digits = self.as_str().as_bytes();
        digits[14] - b'0' == check_digit(&digits[..14])
    }
}

// The Luhn digit (TS 23.003 annex B).
fn check_digit(tac_snr: &[u8]) -> u8 {
    let mut sum = 0;
    for (index, digit) in tac_snr.iter().enumerate() {
        let digit = digit - b'0';
        sum += match index % 2 {
            0 => digit,
            _ => digit * 2 / 10 + digit * 2 % 10,
        };
    }
    (10 - sum % 10) % 10
}

digits_identity!(Imei, "imei", "IMEI", 15);

/// An IMEISV of 16 digits: the type allocation code (8), the serial number (6)
/// and the software version number (2).
///
/// ```
/// use oxirush_utils::identity::Imeisv;
///
/// let imeisv = Imeisv::new("4901542032375101")?;
/// assert_eq!((imeisv.tac(), imeisv.snr(), imeisv.svn()), ("49015420", "323751", "01"));
///
/// // In a 5GS mobile identity, 5 means IMEISV
/// # #[cfg(feature = "alloc")] {
/// let octets = imeisv.to_nas_octets(5);
/// assert_eq!(octets, [0x45, 0x09, 0x51, 0x24, 0x30, 0x32, 0x57, 0x01, 0xf1]);
/// # }
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Imeisv(Decimal<16>);

impl Imeisv {
    /// Creates an IMEISV from its 16 digits.
    ///
    /// # Errors
    ///
    /// `digits` is not 16 decimal digits.
    pub fn new(digits: &str) -> Result<Self, Error> {
        Decimal::new("imeisv", digits, 16).map(Self)
    }

    /// Returns the type allocation code: the first 8 digits.
    pub fn tac(&self) -> &str {
        &self.as_str()[..8]
    }

    /// Returns the serial number: 6 digits.
    pub fn snr(&self) -> &str {
        &self.as_str()[8..14]
    }

    /// Returns the software version number: the last 2 digits.
    pub fn svn(&self) -> &str {
        &self.as_str()[14..]
    }
}

digits_identity!(Imeisv, "imeisv", "IMEISV", 16);
tolerant_identity!(Imeisv, "imeisv", "IMEISV", 16);
