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

/// How many owned octets are kept in place, without an allocation.
const INLINE: usize = 22;

/// The octets of a value: borrowed from the octets that they were decoded from, or
/// owned: in place up to 22 octets, and on the heap above.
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
#[derive(Clone)]
pub struct Octets<'a>(Repr<'a>);

#[derive(Clone)]
enum Repr<'a> {
    Borrowed(&'a [u8]),
    Inline { length: u8, octets: [u8; INLINE] },
    Heap(Box<[u8]>),
}

/// [`Octets`] that borrow nothing, to keep in a struct.
pub type OwnedOctets = Octets<'static>;

impl Default for Octets<'_> {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl<'a> Octets<'a> {
    /// No octet, owned: it borrows nothing, and is the default.
    pub const EMPTY: Self = Self(Repr::Inline {
        length: 0,
        octets: [0; INLINE],
    });

    /// Octets that are borrowed.
    pub const fn borrowed(octets: &'a [u8]) -> Self {
        Self(Repr::Borrowed(octets))
    }

    /// Octets that are owned.
    pub fn owned(octets: Vec<u8>) -> Octets<'static> {
        if octets.len() <= INLINE {
            return copied(&octets);
        }
        Octets(Repr::Heap(octets.into_boxed_slice()))
    }

    /// The octets.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match &self.0 {
            Repr::Borrowed(octets) => octets,
            Repr::Inline { length, octets } => &octets[..usize::from(*length)],
            Repr::Heap(octets) => octets,
        }
    }

    /// Whether the octets are borrowed: false for owned octets, the empty default
    /// included.
    pub fn is_borrowed(&self) -> bool {
        matches!(self.0, Repr::Borrowed(_))
    }

    /// The octets for as long as what they are borrowed from, when they are borrowed:
    /// the slice outlives this value.
    pub fn as_borrowed(&self) -> Option<&'a [u8]> {
        match self.0 {
            Repr::Borrowed(octets) => Some(octets),
            _ => None,
        }
    }

    /// The same octets, owned and kept as long as they are needed: `Octets<'static>`
    /// is the type to write in a struct. They are copied when they were borrowed, in
    /// place up to 22 octets.
    #[doc(alias("to_owned", "owned", "keep"))]
    pub fn into_owned(self) -> Octets<'static> {
        match self.0 {
            Repr::Borrowed(octets) => copied(octets),
            Repr::Inline { length, octets } => Octets(Repr::Inline { length, octets }),
            Repr::Heap(octets) => Octets(Repr::Heap(octets)),
        }
    }

    /// The octets as a vector: they are copied unless they are on the heap.
    pub fn into_vec(self) -> Vec<u8> {
        match self.0 {
            Repr::Heap(octets) => octets.into_vec(),
            _ => self.as_slice().to_vec(),
        }
    }

    /// The octets, to change them in place: they are copied first when they were
    /// borrowed.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        if let Repr::Borrowed(octets) = self.0 {
            *self = copied(octets);
        }
        match &mut self.0 {
            Repr::Borrowed(_) => &mut [],
            Repr::Inline { length, octets } => &mut octets[..usize::from(*length)],
            Repr::Heap(octets) => octets,
        }
    }
}

/// How a decode makes the octets of the values that it reads, from the octets `'i` that
/// it reads, for values of `'o`: [`Borrowing`] borrows them, and [`Copying`] copies each
/// as it reads it, in place up to 22 octets, for a value that borrows nothing. A decode
/// is one function, generic over this choice: a value decoded by `Copying` is the value
/// that `Borrowing` gives, made owned, without the value that borrows.
pub trait MakeOctets<'i, 'o> {
    /// The octets of a value, which the decode reads in `octets`.
    fn octets(octets: &'i [u8]) -> Octets<'o>;
}

/// A decode that borrows the octets of its values from the octets that it reads.
#[derive(Debug, Clone, Copy)]
pub enum Borrowing {}

impl<'a> MakeOctets<'a, 'a> for Borrowing {
    #[inline]
    fn octets(octets: &'a [u8]) -> Octets<'a> {
        Octets::borrowed(octets)
    }
}

/// A decode that copies the octets of its values as it reads them: its values borrow
/// nothing.
#[derive(Debug, Clone, Copy)]
pub enum Copying {}

impl<'i> MakeOctets<'i, 'static> for Copying {
    #[inline]
    fn octets(octets: &'i [u8]) -> Octets<'static> {
        copied(octets)
    }
}

#[inline]
fn copied(octets: &[u8]) -> Octets<'static> {
    if octets.len() <= INLINE {
        let mut inline = [0; INLINE];
        inline[..octets.len()].copy_from_slice(octets);
        return Octets(Repr::Inline {
            length: octets.len() as u8,
            octets: inline,
        });
    }
    Octets(Repr::Heap(octets.into()))
}

impl Deref for Octets<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for Octets<'_> {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<'a> From<&'a [u8]> for Octets<'a> {
    fn from(octets: &'a [u8]) -> Self {
        Self::borrowed(octets)
    }
}

impl<'a, const N: usize> From<&'a [u8; N]> for Octets<'a> {
    fn from(octets: &'a [u8; N]) -> Self {
        Self::borrowed(octets)
    }
}

impl<'a> From<&'a Vec<u8>> for Octets<'a> {
    fn from(octets: &'a Vec<u8>) -> Self {
        Self::borrowed(octets)
    }
}

impl From<Vec<u8>> for Octets<'_> {
    fn from(octets: Vec<u8>) -> Self {
        Octets::owned(octets)
    }
}

impl<const N: usize> From<[u8; N]> for Octets<'_> {
    fn from(octets: [u8; N]) -> Self {
        copied(&octets)
    }
}

impl<'a> From<Cow<'a, [u8]>> for Octets<'a> {
    fn from(octets: Cow<'a, [u8]>) -> Self {
        match octets {
            Cow::Borrowed(octets) => Self::borrowed(octets),
            Cow::Owned(octets) => Octets::owned(octets),
        }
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
        if at < self.len() {
            self.as_mut_slice()[at] = value;
            return;
        }
        let mut octets = core::mem::take(self).into_vec();
        octets.resize(at + 1, 0);
        octets[at] = value;
        *self = Octets::owned(octets);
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
///
/// Two `Extra` compare and hash by their octets: one that holds an empty vector, after
/// [`to_mut`](Self::to_mut), equals the default.
#[derive(Clone, Default)]
pub struct Extra(Option<Box<Vec<u8>>>);

impl PartialEq for Extra {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for Extra {}

impl PartialOrd for Extra {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Extra {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl core::hash::Hash for Extra {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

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
        assert!(!Octets::default().is_borrowed());
        assert!(Octets::from(&[][..]).is_borrowed());

        let kept: Octets<'static> = borrowed.clone().into_owned();
        assert!(!kept.is_borrowed());
        assert_eq!(kept.clone().into_vec(), [1, 2, 3]);
        assert_eq!(Vec::from(kept), [1, 2, 3]);

        let mut changed = borrowed;
        changed.as_mut_slice()[2] = 4;
        assert_eq!(changed, [1, 2, 4]);
        assert_eq!(format!("{changed:?}"), "010204");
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

    #[test]
    fn an_extra_compares_and_hashes_by_its_octets() {
        extern crate std;
        use core::hash::BuildHasher;
        let mut touched = Extra::default();
        touched.to_mut();
        assert_eq!(touched, Extra::default());
        assert_eq!(touched.cmp(&Extra::EMPTY), core::cmp::Ordering::Equal);
        let state = std::hash::RandomState::new();
        let hash = |extra: &Extra| state.hash_one(extra);
        assert_eq!(hash(&touched), hash(&Extra::default()));
        assert_eq!(
            Extra::from(vec![1]).cmp(&Extra::from(vec![2])),
            core::cmp::Ordering::Less
        );
    }

    #[test]
    fn the_inline_form_takes_24_octets() {
        // What a `Cow` takes on a target of 64 bits; on one of 32, a `Cow` takes 12
        assert_eq!(core::mem::size_of::<Octets<'_>>(), 24);
        if cfg!(target_pointer_width = "64") {
            assert_eq!(core::mem::size_of::<Cow<'_, [u8]>>(), 24);
        }
    }

    #[test]
    fn owned_octets_of_22_are_in_place_and_more_on_the_heap() {
        assert!(matches!(
            Octets::owned(vec![1; 22]).0,
            Repr::Inline { length: 22, .. }
        ));
        assert!(matches!(Octets::owned(vec![1; 23]).0, Repr::Heap(_)));
        let received = [1u8, 2, 3];
        let kept = Octets::from(&received).into_owned();
        assert!(matches!(kept.0, Repr::Inline { length: 3, .. }));
        assert_eq!(kept, [1, 2, 3]);
    }

    #[test]
    fn a_borrowed_octet_that_is_changed_is_copied_first() {
        let received = [1u8, 2, 3];
        let mut octets = Octets::from(&received);
        octets.as_mut_slice()[0] = 9;
        assert_eq!(octets, [9, 2, 3]);
        assert_eq!(received, [1, 2, 3]);
        assert!(!octets.is_borrowed());
    }
}
