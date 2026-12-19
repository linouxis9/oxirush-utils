/*
   OxiRush
   Copyright 2026 Valentin D'Emmanuele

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
//! Octets that are borrowed from what was decoded, or owned.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::ops::Deref;

/// The octets of a value: borrowed from the octets that they were decoded from, or
/// owned.
///
/// A decoder borrows: the APN of a message is a slice of the message, and reading it
/// allocates nothing. A value that is built owns its octets, or borrows them from the
/// caller. [`into_owned`](Self::into_owned) makes a value that borrows nothing, which
/// is kept after the octets that it was decoded from are gone.
///
/// ```
/// use oxirush_utils::fields::Octets;
///
/// // Borrowed, and owned
/// let received = [0x08, 0x69, 0x6e];
/// let borrowed = Octets::from(&received[..]);
/// let owned = Octets::from(vec![0x08, 0x69, 0x6e]);
/// assert_eq!(borrowed, owned);
///
/// // It reads as a slice
/// assert_eq!(borrowed.len(), 3);
/// assert_eq!(borrowed[0], 0x08);
/// assert_eq!(borrowed, [0x08, 0x69, 0x6e]);
///
/// // Kept after `received` is gone
/// let kept: Octets<'static> = borrowed.into_owned();
/// assert_eq!(format!("{kept:?}"), "08696e");
/// ```
#[derive(Clone, Default)]
pub struct Octets<'a>(Cow<'a, [u8]>);

impl<'a> Octets<'a> {
    /// No octet.
    pub const EMPTY: Self = Self(Cow::Borrowed(&[]));

    /// Octets that are borrowed.
    pub const fn borrowed(octets: &'a [u8]) -> Self {
        Self(Cow::Borrowed(octets))
    }

    /// Octets that are owned.
    pub const fn owned(octets: Vec<u8>) -> Octets<'static> {
        Octets(Cow::Owned(octets))
    }

    /// The octets.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Whether the octets are borrowed.
    pub fn is_borrowed(&self) -> bool {
        matches!(self.0, Cow::Borrowed(_))
    }

    /// The octets for as long as what they are borrowed from, when they are borrowed:
    /// the slice outlives this value.
    pub fn as_borrowed(&self) -> Option<&'a [u8]> {
        match self.0 {
            Cow::Borrowed(octets) => Some(octets),
            Cow::Owned(_) => None,
        }
    }

    /// The same octets, owned and kept as long as they are needed: `Octets<'static>`
    /// is the type to write in a struct. They are copied when they were borrowed.
    #[doc(alias("to_owned", "owned", "keep"))]
    pub fn into_owned(self) -> Octets<'static> {
        Octets(Cow::Owned(self.0.into_owned()))
    }

    /// The octets as a vector: they are copied when they were borrowed.
    pub fn into_vec(self) -> Vec<u8> {
        self.0.into_owned()
    }

    /// The octets, to change them: they are copied first when they were borrowed.
    pub fn to_mut(&mut self) -> &mut Vec<u8> {
        self.0.to_mut()
    }
}

impl Deref for Octets<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Octets<'_> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<'a> From<&'a [u8]> for Octets<'a> {
    fn from(octets: &'a [u8]) -> Self {
        Self(Cow::Borrowed(octets))
    }
}

impl<'a, const N: usize> From<&'a [u8; N]> for Octets<'a> {
    fn from(octets: &'a [u8; N]) -> Self {
        Self(Cow::Borrowed(octets))
    }
}

impl<'a> From<&'a Vec<u8>> for Octets<'a> {
    fn from(octets: &'a Vec<u8>) -> Self {
        Self(Cow::Borrowed(octets))
    }
}

impl From<Vec<u8>> for Octets<'_> {
    fn from(octets: Vec<u8>) -> Self {
        Self(Cow::Owned(octets))
    }
}

impl<const N: usize> From<[u8; N]> for Octets<'_> {
    fn from(octets: [u8; N]) -> Self {
        Self(Cow::Owned(octets.to_vec()))
    }
}

impl<'a> From<Cow<'a, [u8]>> for Octets<'a> {
    fn from(octets: Cow<'a, [u8]>) -> Self {
        Self(octets)
    }
}

impl<'a> From<Octets<'a>> for Vec<u8> {
    fn from(octets: Octets<'a>) -> Self {
        octets.into_vec()
    }
}

impl PartialEq for Octets<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Octets<'_> {}

impl PartialOrd for Octets<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Octets<'_> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl core::hash::Hash for Octets<'_> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl PartialEq<[u8]> for Octets<'_> {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[u8]> for Octets<'_> {
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_slice() == *other
    }
}

impl PartialEq<Vec<u8>> for Octets<'_> {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> PartialEq<[u8; N]> for Octets<'_> {
    fn eq(&self, other: &[u8; N]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<Octets<'_>> for [u8] {
    fn eq(&self, other: &Octets<'_>) -> bool {
        self == other.as_slice()
    }
}

impl PartialEq<Octets<'_>> for Vec<u8> {
    fn eq(&self, other: &Octets<'_>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

/// An absent octet reads 0, and writing one past the end adds octets of 0 up to it.
impl super::Storage for Octets<'_> {
    #[inline]
    fn octet(&self, at: usize) -> u8 {
        self.get(at).copied().unwrap_or(0)
    }

    #[inline]
    fn set_octet(&mut self, at: usize, value: u8) {
        let octets = self.to_mut();
        if octets.len() <= at {
            octets.resize(at + 1, 0);
        }
        octets[at] = value;
    }
}

impl super::IntoOwned for Octets<'_> {
    type Owned = Octets<'static>;

    #[inline]
    fn into_owned(self) -> Octets<'static> {
        Octets::into_owned(self)
    }
}

/// The octets in hexadecimal, in lower case.
impl fmt::Debug for Octets<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for octet in self.as_slice() {
            write!(formatter, "{octet:02x}")?;
        }
        Ok(())
    }
}

/// The octets after the fields of a value, which a later release adds and a receiver
/// ignores: none in almost every value, so that they take the size of a pointer in the
/// value and nothing of the heap until there are some.
///
/// ```
/// use oxirush_utils::fields::Extra;
///
/// let none = Extra::default();
/// assert!(none.is_empty());
/// assert_eq!(core::mem::size_of::<Extra>(), core::mem::size_of::<usize>());
///
/// // It reads as a slice
/// let some = Extra::from(&[0x01, 0x02][..]);
/// assert_eq!(some, [0x01, 0x02]);
/// assert_eq!(format!("{some:?}"), "0102");
/// ```
// The box keeps the value one pointer wide, where a `Vec` takes three.
#[allow(clippy::box_collection)]
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Extra(Option<Box<Vec<u8>>>);

impl Extra {
    /// No octet.
    pub const EMPTY: Self = Self(None);

    /// The octets.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_deref().map_or(&[], Vec::as_slice)
    }

    /// The octets, to change them.
    pub fn to_mut(&mut self) -> &mut Vec<u8> {
        self.0.get_or_insert_with(Default::default)
    }
}

impl Deref for Extra {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for Extra {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// No octet is held as none: an `Extra` of no octet allocates nothing.
impl From<Vec<u8>> for Extra {
    #[inline]
    fn from(octets: Vec<u8>) -> Self {
        Self((!octets.is_empty()).then(|| Box::new(octets)))
    }
}

impl From<&[u8]> for Extra {
    #[inline]
    fn from(octets: &[u8]) -> Self {
        Self((!octets.is_empty()).then(|| Box::new(octets.to_vec())))
    }
}

impl<const N: usize> From<[u8; N]> for Extra {
    fn from(octets: [u8; N]) -> Self {
        Self::from(&octets[..])
    }
}

impl From<Octets<'_>> for Extra {
    fn from(octets: Octets<'_>) -> Self {
        Self::from(Vec::from(octets))
    }
}

impl PartialEq<[u8]> for Extra {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[u8]> for Extra {
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_slice() == *other
    }
}

impl PartialEq<Vec<u8>> for Extra {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> PartialEq<[u8; N]> for Extra {
    fn eq(&self, other: &[u8; N]) -> bool {
        self.as_slice() == other
    }
}

crate::owned_as_itself!(Extra);

/// The octets in hexadecimal, in lower case.
impl fmt::Debug for Extra {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for octet in self.as_slice() {
            write!(formatter, "{octet:02x}")?;
        }
        Ok(())
    }
}

/// The bits of an octet of two values of disjoint bits, each in its place: those of the
/// fields of a header, of a value and its spare bits, of a type and a length.
#[inline]
pub const fn together(high: u8, low: u8) -> u8 {
    high | low
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    #[test]
    fn octets_are_borrowed_or_owned_and_compare_by_what_they_hold() {
        let received = vec![1u8, 2, 3];
        let borrowed = Octets::from(&received);
        assert!(borrowed.is_borrowed());
        let owned = Octets::from(vec![1u8, 2, 3]);
        assert!(!owned.is_borrowed());
        assert_eq!(borrowed, owned);
        assert_eq!(borrowed, [1, 2, 3]);
        assert_eq!(borrowed, vec![1, 2, 3]);
        assert_eq!(borrowed, &[1u8, 2, 3][..]);
        assert_eq!(received, borrowed);
        let (less, more) = (Octets::from([1u8, 2]), Octets::from([1u8, 3]));
        assert!(less < more);
        assert_eq!(Octets::EMPTY.len(), 0);
        assert_eq!(Octets::default(), Octets::EMPTY);

        let kept: Octets<'static> = borrowed.clone().into_owned();
        assert!(!kept.is_borrowed());
        assert_eq!(kept.clone().into_vec(), [1, 2, 3]);
        assert_eq!(Vec::from(kept), [1, 2, 3]);

        let mut changed = borrowed;
        changed.to_mut().push(4);
        assert_eq!(changed, [1, 2, 3, 4]);
        assert_eq!(format!("{changed:?}"), "01020304");
    }

    #[test]
    fn a_borrowed_octet_that_is_set_is_copied_first() {
        use crate::fields::Storage;
        let received = [1u8, 2];
        let mut octets = Octets::from(&received);
        octets.set_octet(0, 9);
        octets.set_octet(3, 4);
        assert_eq!(octets, [9, 2, 0, 4]);
        assert_eq!(received, [1, 2]);
        assert_eq!(octets.octet(7), 0);
    }
}
