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
use alloc::vec;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt;
use core::ops::{Deref, DerefMut};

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
pub struct Octets<'a>(Repr<'a>);

enum Repr<'a> {
    Borrowed(&'a [u8]),
    Inline {
        length: u8,
        octets: [u8; INLINE],
    },
    /// The first `octets.len() - spare` of `octets`: the others are room for what is
    /// added, and none while nothing is.
    Heap {
        spare: u32,
        octets: Box<[u8]>,
    },
}

/// Octets on the heap, at their exact length.
fn heap(octets: Box<[u8]>) -> Octets<'static> {
    Octets(Repr::Heap { spare: 0, octets })
}

/// [`Octets`] that borrow nothing, to keep in a struct.
pub type OwnedOctets = Octets<'static>;

/// Owned octets are copied without the room that is kept for more.
impl Clone for Octets<'_> {
    #[inline]
    fn clone(&self) -> Self {
        match &self.0 {
            Repr::Borrowed(octets) => Self(Repr::Borrowed(octets)),
            &Repr::Inline { length, octets } => Self(Repr::Inline { length, octets }),
            Repr::Heap { .. } => heap(self.as_slice().into()),
        }
    }
}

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
        heap(octets.into_boxed_slice())
    }

    /// The octets.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match &self.0 {
            Repr::Borrowed(octets) => octets,
            Repr::Inline { length, octets } => &octets[..usize::from(*length)],
            Repr::Heap { spare, octets } => &octets[..octets.len() - *spare as usize],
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
            Repr::Heap { spare, octets } => Octets(Repr::Heap { spare, octets }),
        }
    }

    /// The octets as a vector: they are copied unless they are on the heap.
    pub fn into_vec(self) -> Vec<u8> {
        match self.0 {
            Repr::Heap { spare, octets } => {
                let mut octets = octets.into_vec();
                octets.truncate(octets.len() - spare as usize);
                octets
            }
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
            Repr::Heap { spare, octets } => {
                let length = octets.len() - *spare as usize;
                &mut octets[..length]
            }
        }
    }

    /// Make the value `length` octets long, which is no less than it is, and give the
    /// octets that are added, for the caller to write. Octets on the heap that are too
    /// many for their room get twice their room, as those of a vector.
    fn lengthen(&mut self, length: usize) -> &mut [u8] {
        let current = self.len();
        let in_place = match &self.0 {
            Repr::Borrowed(_) => false,
            Repr::Inline { .. } => length <= INLINE,
            Repr::Heap { octets, .. } => length <= octets.len(),
        };
        if !in_place {
            self.0 = match length <= INLINE {
                true => copied(self).0,
                false => {
                    let room = match self.is_borrowed() {
                        true => length,
                        false => length.max(current.saturating_mul(2)),
                    };
                    let mut octets = vec![0; room.min(length.saturating_add(u32::MAX as usize))];
                    octets[..current].copy_from_slice(self);
                    Repr::Heap {
                        spare: 0,
                        octets: octets.into_boxed_slice(),
                    }
                }
            };
        }
        match &mut self.0 {
            Repr::Borrowed(_) => &mut [],
            Repr::Inline {
                length: held,
                octets,
            } => {
                *held = length as u8;
                &mut octets[current..length]
            }
            Repr::Heap { spare, octets } => {
                *spare = (octets.len() - length) as u32;
                &mut octets[current..length]
            }
        }
    }

    /// Add an octet at the end. Borrowed octets are copied first, as for each method
    /// that writes.
    pub fn push(&mut self, octet: u8) {
        self.lengthen(self.len() + 1).fill(octet);
    }

    /// Add octets at the end.
    pub fn extend_from_slice(&mut self, more: &[u8]) {
        self.lengthen(self.len() + more.len()).copy_from_slice(more);
    }

    /// Make the value `length` octets long: octets beyond are taken off, as
    /// [`truncate`](Self::truncate) does, and `octet` fills what is missing.
    pub fn resize(&mut self, length: usize, octet: u8) {
        match length < self.len() {
            true => self.truncate(length),
            false => self.lengthen(length).fill(octet),
        }
    }

    /// Keep the first `length` octets: a value that is shorter is left as it is. A
    /// borrowed value stays borrowed.
    pub fn truncate(&mut self, length: usize) {
        if self.len() <= length {
            return;
        }
        match &mut self.0 {
            Repr::Borrowed(octets) => *octets = &octets[..length],
            Repr::Inline { length: held, .. } => *held = length as u8,
            Repr::Heap { spare, octets } => match u32::try_from(octets.len() - length) {
                Ok(room) if length > INLINE => *spare = room,
                _ => *self = copied(&octets[..length]),
            },
        }
    }

    /// Take every octet off: the value is the empty default.
    pub fn clear(&mut self) {
        *self = Self::EMPTY;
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
fn copied(slice: &[u8]) -> Octets<'static> {
    let length = slice.len();
    if length > INLINE {
        return heap(slice.into());
    }
    // A few octets are copied as one or two groups of a constant length, which
    // overlap: a copy of a length that is not known when this is compiled is a call,
    // which costs more than the octets.
    let mut octets = [0; INLINE];
    if length >= 16 {
        octets[..16].copy_from_slice(&slice[..16]);
        octets[length - 16..length].copy_from_slice(&slice[length - 16..]);
    } else if length >= 8 {
        octets[..8].copy_from_slice(&slice[..8]);
        octets[length - 8..length].copy_from_slice(&slice[length - 8..]);
    } else if length >= 4 {
        octets[..4].copy_from_slice(&slice[..4]);
        octets[length - 4..length].copy_from_slice(&slice[length - 4..]);
    } else if length >= 2 {
        octets[..2].copy_from_slice(&slice[..2]);
        octets[length - 2..length].copy_from_slice(&slice[length - 2..]);
    } else if length == 1 {
        octets[0] = slice[0];
    }
    Octets(Repr::Inline {
        length: length as u8,
        octets,
    })
}

impl Deref for Octets<'_> {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// Writing through it copies borrowed octets first.
impl DerefMut for Octets<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for Octets<'_> {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Borrow<[u8]> for Octets<'_> {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<'s> IntoIterator for &'s Octets<'_> {
    type Item = &'s u8;
    type IntoIter = core::slice::Iter<'s, u8>;

    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

/// Owned octets, in place up to 22.
impl FromIterator<u8> for Octets<'_> {
    fn from_iter<I: IntoIterator<Item = u8>>(octets: I) -> Self {
        let mut octets = octets.into_iter();
        let mut inline = [0; INLINE];
        for length in 0..INLINE {
            match octets.next() {
                Some(octet) => inline[length] = octet,
                None => return copied(&inline[..length]),
            }
        }
        match octets.next() {
            None => copied(&inline),
            Some(next) => {
                let mut all = inline.to_vec();
                all.push(next);
                all.extend(octets);
                Octets::owned(all)
            }
        }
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

impl From<Box<[u8]>> for Octets<'_> {
    fn from(octets: Box<[u8]>) -> Self {
        match octets.len() <= INLINE {
            true => copied(&octets),
            false => heap(octets),
        }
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

impl<const N: usize> PartialEq<&[u8; N]> for Octets<'_> {
    fn eq(&self, other: &&[u8; N]) -> bool {
        self.as_slice() == *other
    }
}

impl PartialEq<Octets<'_>> for &[u8] {
    fn eq(&self, other: &Octets<'_>) -> bool {
        *self == other.as_slice()
    }
}

impl<const N: usize> PartialEq<Octets<'_>> for [u8; N] {
    fn eq(&self, other: &Octets<'_>) -> bool {
        self == other.as_slice()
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
        if self.len() <= at {
            self.resize(at + 1, 0);
        }
        self.as_mut_slice()[at] = value;
    }
}

impl super::IntoOwned for Octets<'_> {
    type Owned = Octets<'static>;

    #[inline]
    fn into_owned(self) -> Octets<'static> {
        Octets::into_owned(self)
    }
}

/// The octets in hexadecimal, in lower case, and `[]` for none.
impl fmt::Debug for Octets<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        hexadecimal(self, formatter)
    }
}

/// `octets` in hexadecimal, in lower case, and `[]` when there is none, so that a
/// struct never shows a field without a value.
fn hexadecimal(octets: &[u8], formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    if octets.is_empty() {
        return formatter.write_str("[]");
    }
    (octets.iter()).try_for_each(|octet| write!(formatter, "{octet:02x}"))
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

/// The octets in hexadecimal, in lower case, and `[]` for none.
impl fmt::Debug for Extra {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        hexadecimal(self, formatter)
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
        assert!(matches!(
            Octets::owned(vec![1; 23]).0,
            Repr::Heap { spare: 0, .. }
        ));
        let received = [1u8, 2, 3];
        let kept = Octets::from(&received).into_owned();
        assert!(matches!(kept.0, Repr::Inline { length: 3, .. }));
        assert_eq!(kept, [1, 2, 3]);
    }

    #[test]
    fn octets_are_written_as_a_vector_is_and_a_borrowed_value_is_copied_first() {
        let received = [1u8, 2, 3];
        let mut octets = Octets::from(&received);
        octets.push(4);
        assert!(!octets.is_borrowed());
        assert_eq!(octets, [1, 2, 3, 4]);
        octets.extend_from_slice(&[5; 18]);
        assert!(matches!(octets.0, Repr::Inline { length: 22, .. }));
        octets.push(6);
        assert!(matches!(octets.0, Repr::Heap { .. }));
        assert_eq!(octets.len(), 23);
        octets.resize(2, 0);
        assert_eq!(octets, [1, 2]);
        octets.resize(4, 7);
        assert_eq!(octets, [1, 2, 7, 7]);
        octets[3] = 8;
        assert_eq!(octets, [1, 2, 7, 8]);
        octets.truncate(9);
        assert_eq!(octets, [1, 2, 7, 8]);
        octets.truncate(1);
        assert_eq!(octets, [1]);
        octets.clear();
        assert_eq!(octets, Octets::EMPTY);
        assert_eq!(format!("{octets:?} {:?}", Extra::default()), "[] []");
        assert_eq!(received, [1, 2, 3]);

        // Truncated, a borrowed value stays borrowed
        let mut borrowed = Octets::from(&received);
        borrowed.truncate(2);
        assert!(borrowed.is_borrowed());
        assert_eq!(borrowed, [1, 2]);

        // Collected, as many octets as a slice
        for length in [0, 1, 7, 22, 23, 300] {
            let collected: Octets<'_> = (0..length).map(|octet| octet as u8).collect();
            assert_eq!(collected.len(), length);
            assert!(
                collected
                    .iter()
                    .enumerate()
                    .all(|(at, &octet)| octet == at as u8)
            );
            assert_eq!(
                Octets::from(collected.to_vec().into_boxed_slice()),
                collected
            );
        }
    }

    #[test]
    fn octets_that_grow_on_the_heap_have_room_for_more() {
        let mut octets = Octets::EMPTY;
        let mut moves = 0;
        for at in 0..64_000usize {
            let before = octets.as_ptr();
            octets.push(at as u8);
            moves += usize::from(at >= INLINE && octets.as_ptr() != before);
        }
        // 22 octets doubled up to 64,000, where a `Vec` moves as often
        assert!(moves <= 12, "{moves}");
        let expected: Vec<u8> = (0..64_000usize).map(|at| at as u8).collect();
        assert_eq!(octets, expected);
        // A copy and a vector have the octets alone
        assert!(matches!(octets.clone().0, Repr::Heap { spare: 0, .. }));
        assert_eq!(octets.clone(), octets);
        assert_eq!(octets.clone().into_owned().into_vec(), expected);
        assert_eq!(octets.as_mut_slice().len(), 64_000);
        octets.truncate(30);
        assert_eq!(octets, expected[..30]);
        // The room holds nothing that was there before
        octets.extend_from_slice(&[1; 40]);
        octets.resize(80, 9);
        assert_eq!(octets[30..70], [1; 40]);
        assert_eq!(octets[70..], [9; 10]);
        // Fewer octets on the heap stay where they are
        let before = octets.as_ptr();
        octets.truncate(23);
        assert_eq!(octets.as_ptr(), before);
        assert_eq!(octets, expected[..23]);
        octets.truncate(22);
        assert!(matches!(octets.0, Repr::Inline { length: 22, .. }));
    }

    #[test]
    fn octets_of_each_length_up_to_22_are_copied_in_place() {
        let all: Vec<u8> = (1..=30).collect();
        for length in 0..=30 {
            let kept = Octets::from(&all[..length]).into_owned();
            assert_eq!(kept, all[..length]);
            assert_eq!(matches!(kept.0, Repr::Inline { .. }), length <= INLINE);
        }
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
