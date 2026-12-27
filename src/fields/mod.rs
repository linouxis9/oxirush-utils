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

//! Building blocks for the values of a TLV protocol.
//!
//! Use [`fqdn_of`] to encode an APN or DNN as length-prefixed labels.
//! [`check_apn`] accepts a network identifier alone. [`check_full_apn`]
//! requires an operator identifier too. [`apn_network`] borrows the
//! network labels in either form.
//!
//! The macros generate code for other information elements:
//!
//! - [`bits!`](crate::bits) writes accessors for bit fields.
//! - [`named_values!`](crate::named_values) writes an enum for a table of
//!   values.
//! - With `tables`, `layout!` writes a struct and its codec from a list of fields.
//!
//! The
//! [README](https://github.com/linouxis9/oxirush-utils#describe-bit-fields) has
//! an example of the first two.
#![cfg_attr(
    feature = "tables",
    doc = "The [`tables`](crate::tables) module demonstrates [`layout!`](crate::layout)."
)]

use core::fmt;

mod kinds;
mod list;
mod macros;
mod octets;

pub use kinds::*;
pub use list::{IntoIter, List};
pub use octets::{Borrowing, Copying, Extra, MakeOctets, Octets, OwnedOctets, together};

/// What the accessor of an IE returns.
///
/// An IE with one value returns the value: a `u32` for the number of a rule, for example.
/// Any other IE returns a reference to itself. The type of an IE says which, as `Value` in
/// its implementation of this trait.
///
/// The macros implement it. The value is the field of a [`bits!`](crate::bits) struct that
/// has only one, or the field that `read` names in `layout!`.
pub trait Read {
    /// The type that the accessor returns.
    type Value<'a>
    where
        Self: 'a;
    /// Returns the value of the IE.
    fn read(&self) -> Self::Value<'_>;
}

/// Converts a value that borrows its octets into one that owns them.
///
/// Decoded values borrow the buffer that they were read from. Call `into_owned`
/// to keep one longer than the buffer. To keep only a part of a value, use
/// `part.clone().into_owned()`.
///
/// Types with a lifetime also have an `into_owned` method of their own, so you
/// rarely need to import this trait.
pub trait IntoOwned {
    /// The owned form of the type.
    type Owned: 'static;
    /// Copies what is borrowed and returns the owned value.
    fn into_owned(self) -> Self::Owned;
}

impl<T: IntoOwned> IntoOwned for Option<T> {
    type Owned = Option<T::Owned>;
    #[inline]
    fn into_owned(self) -> Self::Owned {
        self.map(T::into_owned)
    }
}

impl<T: IntoOwned> IntoOwned for alloc::vec::Vec<T> {
    type Owned = alloc::vec::Vec<T::Owned>;
    #[inline]
    fn into_owned(self) -> Self::Owned {
        self.into_iter().map(T::into_owned).collect()
    }
}

impl<T: IntoOwned> IntoOwned for alloc::boxed::Box<T> {
    type Owned = alloc::boxed::Box<T::Owned>;
    #[inline]
    fn into_owned(self) -> Self::Owned {
        alloc::boxed::Box::new(T::into_owned(*self))
    }
}

impl<const N: usize> IntoOwned for [u8; N] {
    type Owned = [u8; N];
    #[inline(always)]
    fn into_owned(self) -> [u8; N] {
        self
    }
}

/// Implements [`IntoOwned`] for types that borrow nothing.
#[macro_export]
macro_rules! owned_as_itself {
    ($($ty:ty),* $(,)?) => {$(
        impl $crate::fields::IntoOwned for $ty {
            type Owned = $ty;
            #[inline(always)]
            fn into_owned(self) -> $ty {
                self
            }
        }
    )*};
}

crate::owned_as_itself!(
    bool,
    u8,
    u16,
    u32,
    u64,
    u128,
    i8,
    i16,
    i32,
    i64,
    (),
    core::net::Ipv4Addr,
    core::net::Ipv6Addr,
);

/// Octets that hold bit fields: a single octet, an array or [`Octets`].
pub trait Storage {
    /// The number of octets, if fixed. The `bits!` macro rejects storage
    /// too short for the declared fields.
    const OCTETS: Option<usize> = None;
    /// Returns the octet at index `at`, or 0 if there is none.
    fn octet(&self, at: usize) -> u8;
    /// Sets the octet at index `at`.
    fn set_octet(&mut self, at: usize, value: u8);
}

impl<const N: usize> Storage for [u8; N] {
    const OCTETS: Option<usize> = Some(N);

    #[inline]
    fn octet(&self, at: usize) -> u8 {
        self.get(at).copied().unwrap_or_default()
    }

    #[inline]
    fn set_octet(&mut self, at: usize, value: u8) {
        if let Some(octet) = self.get_mut(at) {
            *octet = value;
        }
    }
}

/// Only index 0 exists. Writing any other index does nothing.
impl Storage for u8 {
    const OCTETS: Option<usize> = Some(1);

    #[inline]
    fn octet(&self, at: usize) -> u8 {
        if at == 0 { *self } else { 0 }
    }

    #[inline]
    fn set_octet(&mut self, at: usize, value: u8) {
        if at == 0 {
            *self = value;
        }
    }
}

// Refuses to compile if the storage of `bits!` has fewer than `N` octets.
#[doc(hidden)]
#[inline(always)]
pub const fn storage_holds<S: Storage, const N: usize>(_: &S) {
    const {
        if let Some(octets) = S::OCTETS {
            assert!(
                octets >= N,
                "the storage has fewer octets than the bit fields need"
            );
        }
    }
}

// Adds the bits of a field to the mask of an integer of `size` bits, for the
// macros. In a constant, a failed assertion is an error of the compiler.
#[doc(hidden)]
pub const fn mask_with(mask: u64, low: u32, width: u32, size: u32) -> u64 {
    assert!(
        low >= 1 && width >= 1,
        "a bit field has at least 1 bit, from bit 1"
    );
    assert!(
        low + width - 1 <= size,
        "a bit field goes past the last bit"
    );
    let bits = ((1 << width) - 1) << (low - 1);
    assert!(mask & bits == 0, "two bit fields use the same bit");
    mask | bits
}

/// Fails to compile if two fields, rows or values have the same name for a tree, which
/// compares only letters and digits. A path would find the first of them.
#[doc(hidden)]
pub const fn check_names(names: &[&str]) {
    let mut at = 1;
    while at < names.len() {
        let mut before = 0;
        while before < at {
            assert!(
                !crate::names::clash(names[before], names[at]),
                "two fields, rows or values have the same name"
            );
            before += 1;
        }
        at += 1;
    }
}

/// Returns `width`. Fails to compile if a named value of `E` does not fit in it.
#[doc(hidden)]
pub const fn width_for<E: Narrowable>(width: u32) -> u32 {
    assert!(
        (E::LARGEST as u32) < 1 << width,
        "a named value does not fit in the bits of its field"
    );
    width
}

/// Returns `width` bits of an octet, starting at bit `low`.
///
/// Bit 1 is the lowest bit. `low` is at least 1, and `low + width` at most 9.
#[inline]
pub fn get_bits(storage: &impl Storage, octet: usize, low: u8, width: u8) -> u8 {
    let mask = ((1u16 << width) - 1) as u8;
    (storage.octet(octet) >> (low - 1)) & mask
}

/// Sets `width` bits of an octet, starting at bit `low`.
///
/// Bit 1 is the lowest bit. `low` is at least 1, and `low + width` at most 9.
/// Higher bits of `value` are ignored.
#[inline]
pub fn set_bits(storage: &mut impl Storage, octet: usize, low: u8, width: u8, value: u8) {
    let mask = (((1u16 << width) - 1) as u8) << (low - 1);
    let octets = (storage.octet(octet) & !mask) | ((value << (low - 1)) & mask);
    storage.set_octet(octet, octets);
}

#[doc(hidden)]
pub use pastey as __pastey;

/// The tree member that holds octets after the last known field.
pub const UNKNOWN_OCTETS: &str = "unknown octets";

/// The reason that a value cannot be encoded.
///
/// A protocol translates each variant into its own error, so a new one is a
/// breaking change of this crate.
///
/// ```
/// use oxirush_utils::fields::FieldError;
///
/// let error = FieldError::Length { ie: "Priority", field: "Level" };
/// assert_eq!(error.to_string(), "invalid Priority: Level is too large to encode");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldError {
    /// A field is too large: a number for its bits, or octets for their length
    /// field.
    Length {
        /// The IE.
        ie: &'static str,
        /// The field.
        field: &'static str,
    },
    /// A field contradicts the flags or the other fields of its value.
    Inconsistent {
        /// The IE.
        ie: &'static str,
        /// The field.
        field: &'static str,
        /// The clause that defines the value.
        clause: &'static str,
    },
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { ie, field } => write!(f, "invalid {ie}: {field} is too large to encode"),
            Self::Inconsistent { ie, field, clause } => {
                let finding = Finding::Inconsistent { field };
                write!(f, "invalid {ie}: {finding} ({clause})")
            }
        }
    }
}

impl core::error::Error for FieldError {}

/// A value that is too large for the bits of its field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutOfRange {
    /// The field.
    pub field: &'static str,
    /// The value given.
    pub value: u32,
    /// The largest value that fits.
    pub max: u32,
}

impl OutOfRange {
    /// Checks that `value` fits in `width` bits. Every value fits in 32 or more.
    ///
    /// # Errors
    ///
    /// `value` does not fit.
    #[inline]
    pub fn check(field: &'static str, value: u32, width: u32) -> Result<(), Self> {
        let max = match width {
            0..32 => (1 << width) - 1,
            _ => u32::MAX,
        };
        match value <= max {
            true => Ok(()),
            false => Err(Self { field, value, max }),
        }
    }
}

impl fmt::Display for OutOfRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid {}: expected at most {}, found {}",
            self.field, self.max, self.value
        )
    }
}

impl core::error::Error for OutOfRange {}

/// A problem that a check found in a value.
///
/// A protocol translates each variant into its own error, so a new one is a
/// breaking change of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    /// Spare bits are set.
    SpareBits,
    /// A spare or unknown value. The receiver ignores it.
    SpareValue {
        /// The value.
        value: u32,
    },
    /// A reserved value. The receiver treats the IE as incorrect.
    ReservedValue {
        /// The value.
        value: u32,
    },
    /// A value that a sender should not use, and that the receiver reads as
    /// another.
    ReadAs {
        /// The value.
        value: u32,
        /// The value that the receiver uses instead.
        read: u32,
    },
    /// A field contradicts the flags or the other fields of its value.
    Inconsistent {
        /// The field.
        field: &'static str,
    },
    /// A broken rule, in words.
    Rule(&'static str),
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SpareBits => f.write_str("spare bits are set"),
            Self::SpareValue { value } => write!(f, "spare value {value}"),
            Self::ReservedValue { value } => write!(f, "reserved value {value}"),
            Self::ReadAs { value, read } => write!(f, "value {value} is read as {read}"),
            Self::Inconsistent { field } => {
                write!(f, "{field} contradicts the flags or the other fields")
            }
            Self::Rule(rule) => f.write_str(rule),
        }
    }
}

/// Returns the field if there is exactly one.
#[doc(hidden)]
#[inline]
pub const fn one(fields: &'static [&'static str]) -> Option<&'static str> {
    match fields {
        [field] => Some(field),
        _ => None,
    }
}

/// Returns `N` consecutive values, starting at `from`.
#[doc(hidden)]
#[inline]
pub const fn values_from<const N: usize>(from: u8) -> [u8; N] {
    let mut values = [0; N];
    let mut at = 0;
    while at < N {
        values[at] = from + at as u8;
        at += 1;
    }
    values
}

/// Turns a [`Finding`] into the error type of a protocol.
pub trait Deviate {
    /// Creates the error for a finding.
    ///
    /// `path` is where the IE is. `clause` is `None` for spare bits.
    fn found(path: &Path<'_>, clause: Option<&'static str>, finding: Finding) -> Self;
}

/// The place of an IE in its message.
#[derive(Debug, Clone, Copy)]
pub enum Path<'a> {
    /// The message, or a path that is already text.
    Root(&'a str),
    /// An IE inside a parent.
    Row {
        /// The parent.
        parent: &'a Path<'a>,
        /// The name of the IE.
        row: &'static str,
        /// The index, if the IE can repeat.
        nth: Option<usize>,
    },
}

impl fmt::Display for Path<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Root(path) => f.write_str(path),
            Self::Row {
                parent,
                row,
                nth: Some(nth),
            } => write!(f, "{parent}/{}/{nth}", Segment(row)),
            Self::Row {
                parent,
                row,
                nth: None,
            } => write!(f, "{parent}/{}", Segment(row)),
        }
    }
}

/// A name escaped for a JSON pointer: `~` becomes `~0` and `/` becomes `~1`.
pub struct Segment<'a>(pub &'a str);

impl fmt::Display for Segment<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut rest = self.0;
        while let Some(at) = rest.find(['~', '/']) {
            f.write_str(&rest[..at])?;
            f.write_str(if rest[at..].starts_with('~') {
                "~0"
            } else {
                "~1"
            })?;
            rest = &rest[at + 1..];
        }
        f.write_str(rest)
    }
}

/// Returns the tree of an APN, DNN or Network Instance.
///
/// This is the name as text. If the octets are not a name, it is an object with
/// the member `member`, which has the octets in hexadecimal.
#[cfg(feature = "tree")]
#[inline]
pub fn name_tree(octets: &[u8], member: &'static str) -> crate::tree::Value {
    match fqdn_name(octets) {
        Some(name) => crate::tree::text(name),
        None => crate::tree::alternative(member, crate::tree::octets(octets)),
    }
}

/// Reads the octets back from the tree of [`name_tree`].
///
/// A name has at most 253 octets, in labels of 1 to 63 octets.
#[cfg(feature = "tree")]
#[inline]
pub fn name_from_tree(
    value: &crate::tree::Value,
    reading: &mut crate::tree::Reading,
    member: &'static str,
) -> Result<alloc::vec::Vec<u8>, crate::tree::Refused> {
    if let Some(name) = value.as_str() {
        return fqdn_of(name)
            .ok_or_else(|| reading.mismatch("a domain name such as internet.example.com", value));
    }
    octets_from_tree(value, reading, member)
}

/// Returns the tree of a UTF-8 string.
///
/// This is the text. If the octets are not UTF-8, it is an object with the
/// member `member`, which has the octets in hexadecimal.
#[cfg(feature = "tree")]
#[inline]
pub fn text_tree(octets: &[u8], member: &'static str) -> crate::tree::Value {
    match core::str::from_utf8(octets) {
        Ok(text) => crate::tree::text(alloc::string::String::from(text)),
        Err(_) => crate::tree::alternative(member, crate::tree::octets(octets)),
    }
}

/// Reads the octets back from the tree of [`text_tree`].
///
/// `member` is the name of the member that holds octets that are not UTF-8.
/// The text can be a secret, so an error shows only the type of the value.
#[cfg(feature = "tree")]
#[inline]
pub fn text_from_tree(
    value: &crate::tree::Value,
    reading: &mut crate::tree::Reading,
    member: &'static str,
) -> Result<alloc::vec::Vec<u8>, crate::tree::Refused> {
    reading.secret(|reading| match value.as_str() {
        Some(text) => Ok(text.as_bytes().to_vec()),
        None => octets_from_tree(value, reading, member),
    })
}

// Reads the octets of `{"octets": ...}`, where a string was possible too.
#[cfg(feature = "tree")]
pub(crate) fn octets_from_tree(
    value: &crate::tree::Value,
    reading: &mut crate::tree::Reading,
    member: &'static str,
) -> Result<alloc::vec::Vec<u8>, crate::tree::Refused> {
    let octets = value
        .as_object()
        .filter(|members| members.len() == 1)
        .and_then(|members| crate::tree::member(members, member));
    match octets {
        Some((_, octets)) => {
            reading.within(member, octets, |octets, reading| reading.octets(octets))
        }
        None => {
            let expected = alloc::format!("a string or {{\"{member}\": ...}}");
            Err(reading.mismatch(&expected, value))
        }
    }
}

/// What the macros refuse to compile. The first code has no mistake.
///
/// ```
/// oxirush_utils::named_values! { pub enum Gate "Table 1" bits 2 { 3 Closed "CLOSED" } }
/// struct Flags(u8);
/// oxirush_utils::bits! {
///     impl Flags (0) "1.2.3" octets 1 { a "A": 0 1 4, b "B": 0 5 4 }
/// }
/// Flags(0).set_b(1).unwrap();
/// ```
///
/// Two fields with the same bit:
/// ```compile_fail,E0080
/// struct Flags(u8);
/// oxirush_utils::bits! {
///     impl Flags (0) "1.2.3" octets 1 { a "A": 0 1 4, b "B": 0 4 4 }
/// }
/// ```
///
/// A field past bit 8:
/// ```compile_fail,E0080
/// struct Flags(u8);
/// oxirush_utils::bits! {
///     impl Flags (0) "1.2.3" octets 1 { a "A": 0 5 5 }
/// }
/// ```
///
/// More octets than the storage has:
/// ```compile_fail,E0080
/// struct Flags(u8);
/// oxirush_utils::bits! {
///     impl Flags (0) "1.2.3" octets 2 { a "A": 0 1 4, b "B": 1 1 4 }
/// }
/// Flags(0).set_b(1).unwrap();
/// ```
///
/// Two fields, or two values, with the same name:
/// ```compile_fail,E0080
/// struct Flags(u8);
/// oxirush_utils::bits! {
///     impl Flags (0) "1.2.3" octets 1 { a "Flow A": 0 1 4, b "flow-a": 0 5 4 }
/// }
/// ```
/// ```compile_fail,E0080
/// oxirush_utils::named_values! { pub enum Gate "Table 1" bits 2 { 0 Low "spare", 1 High "spare" } }
/// ```
///
/// A field that is too narrow for a named value:
/// ```compile_fail,E0080
/// oxirush_utils::named_values! { pub enum Gate "Table 1" bits 2 { 3 Closed "CLOSED" } }
/// struct Flags(u8);
/// oxirush_utils::bits! {
///     impl Flags (0) "1.2.3" octets 1 { gate "Gate": 0 1 1 as Gate }
/// }
/// ```
///
/// A number that does not fit in the bits of its enum:
/// ```compile_fail,E0080
/// oxirush_utils::named_values! { pub enum Gate "Table 1" bits 2 { 4 Closed "CLOSED" } }
/// ```
#[cfg(doctest)]
pub struct WhatTheMacrosRefuse;
