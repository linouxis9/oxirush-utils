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

//! Errors for text or octets that are not a valid identity.

use core::fmt;

/// An invalid identity: which part is wrong, and why.
///
/// ```
/// use oxirush_utils::identity::{Fault, Plmn};
///
/// let error = Plmn::new("208", "9").unwrap_err();
/// assert_eq!(error.member, "mnc");
/// assert!(matches!(error.fault, Fault::Length { given: 1, min: 2, max: 3, .. }));
/// assert_eq!(error.to_string(), "`mnc` has 1 digit, and must have 2 or 3");
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// The part at fault, in lower case with hyphens: `mnc`, `amf-set-id`.
    pub member: &'static str,
    /// What is wrong with it.
    pub fault: Fault,
}

/// The reason that a part of an identity is invalid.
///
/// ```
/// use oxirush_utils::identity::{Fault, Plmn};
///
/// let error = Plmn::new("310", "4").unwrap_err();
/// assert_eq!(error.member, "mnc");
/// assert_eq!(error.fault, Fault::Length { given: 1, min: 2, max: 3, unit: "digits" });
/// assert_eq!(error.to_string(), "`mnc` has 1 digit, and must have 2 or 3");
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The wrong number of digits, octets or characters.
    Length {
        /// The number given.
        given: usize,
        /// The minimum.
        min: usize,
        /// The maximum.
        max: usize,
        /// The unit, such as `digits` or `octets`.
        unit: &'static str,
    },
    /// A number that is too large.
    Range {
        /// The number given.
        given: u64,
        /// The largest valid number.
        max: u64,
    },
    /// A number that has no meaning for this part.
    Value {
        /// The number given.
        given: u64,
        /// A description of the valid values.
        expected: &'static str,
    },
    /// An invalid character.
    Character {
        /// The character given.
        given: char,
        /// The valid characters, such as `decimal digits`.
        expected: &'static str,
    },
    /// A half octet that is not a decimal digit.
    Digit {
        /// The half octet.
        given: u8,
    },
    /// A half octet that is not `0xf` where a filler or an end mark is
    /// expected.
    EndMark {
        /// The half octet.
        given: u8,
    },
    /// An octet that must have a fixed value.
    Octet {
        /// The octet given.
        given: u8,
        /// The value that the octet must have.
        expected: u8,
    },
    /// A spare bit that is set.
    Spare {
        /// The octet that holds the bit.
        given: u8,
    },
    /// Text that is not in the format of the identity.
    Form {
        /// The format, with an example.
        expected: &'static str,
    },
}

impl Error {
    pub(crate) const fn new(member: &'static str, fault: Fault) -> Self {
        Self { member, fault }
    }

    pub(crate) const fn length(
        member: &'static str,
        unit: &'static str,
        given: usize,
        min: usize,
        max: usize,
    ) -> Self {
        let fault = Fault::Length {
            given,
            min,
            max,
            unit,
        };
        Self::new(member, fault)
    }

    #[cfg(feature = "alloc")]
    pub(crate) const fn of(mut self, member: &'static str) -> Self {
        self.member = member;
        self
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let member = self.member;
        match self.fault {
            Fault::Length {
                given,
                min,
                max,
                unit,
            } => {
                let one = unit.strip_suffix('s').unwrap_or(unit);
                let counted = if given == 1 { one } else { unit };
                write!(f, "`{member}` has {given} {counted}, and must have ")?;
                match (min, max) {
                    (min, usize::MAX) => write!(f, "{min} at least"),
                    (min, max) if min == max => write!(f, "{min}"),
                    (min, max) if min + 1 == max => write!(f, "{min} or {max}"),
                    (min, max) => write!(f, "{min} to {max}"),
                }
            }
            Fault::Range { given, max } => {
                write!(f, "`{member}` is {given}, and must be {max} at most")
            }
            Fault::Value { given, expected } => {
                write!(f, "`{member}` is {given}, and must be {expected}")
            }
            Fault::Character { given, expected } => {
                write!(
                    f,
                    "`{member}` has the character `{given}`, and must have {expected}"
                )
            }
            Fault::Digit { given } => {
                write!(
                    f,
                    "`{member}` has the half octet {given:#x} where a digit is, and a digit is 0 to 9"
                )
            }
            Fault::EndMark { given } => {
                write!(
                    f,
                    "`{member}` has the half octet {given:#x} where its end mark is, and the end mark is 0xf"
                )
            }
            Fault::Octet { given, expected } => {
                write!(
                    f,
                    "`{member}` has the octet {given:#04x}, and must have {expected:#04x} there"
                )
            }
            Fault::Spare { given } => {
                write!(
                    f,
                    "`{member}` has a spare bit set in the octet {given:#04x}, and a spare bit is 0"
                )
            }
            Fault::Form { expected } => write!(f, "`{member}` is written as {expected}"),
        }
    }
}

impl core::error::Error for Error {}

/// The deviations that a tolerant decoder found, in the order of the octets.
///
/// Dereferences to a slice of [`Error`]. The strict decoder returns the first
/// of these errors. Holding the list needs no allocation.
///
/// ```
/// use oxirush_utils::identity::{Fault, Guti5g};
///
/// // The spare bit 4 of the first octet is 1
/// let octets = [0xfa, 0x02, 0xf8, 0x39, 0xca, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x01];
/// let (guti, faults) = Guti5g::from_nas_octets_tolerant(&octets)?;
/// assert_eq!(faults.len(), 1);
/// assert_eq!(faults[0].fault, Fault::Spare { given: 0xfa });
/// assert_eq!(guti.to_nas_octets()[0], 0xf2);
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy)]
pub struct Faults {
    faults: [Error; Self::MOST],
    length: u8,
}

impl Faults {
    // No decoder tolerates more deviations than this.
    const MOST: usize = 4;

    pub(crate) const fn new() -> Self {
        let unused = Error::new("", Fault::Form { expected: "" });
        Self {
            faults: [unused; Self::MOST],
            length: 0,
        }
    }

    pub(crate) fn push(&mut self, fault: Error) {
        debug_assert!(usize::from(self.length) < Self::MOST);
        if let Some(place) = self.faults.get_mut(usize::from(self.length)) {
            *place = fault;
            self.length += 1;
        }
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn of(mut self, member: &'static str) -> Self {
        for fault in &mut self.faults {
            *fault = fault.of(member);
        }
        self
    }

    /// Returns the deviations as a slice.
    pub fn as_slice(&self) -> &[Error] {
        &self.faults[..usize::from(self.length)]
    }
}

impl core::ops::Deref for Faults {
    type Target = [Error];

    fn deref(&self) -> &[Error] {
        self.as_slice()
    }
}

impl fmt::Debug for Faults {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(f)
    }
}

impl PartialEq for Faults {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Faults {}

impl<const N: usize> PartialEq<[Error; N]> for Faults {
    fn eq(&self, other: &[Error; N]) -> bool {
        self.as_slice() == other
    }
}
