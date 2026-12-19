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

//! A list that holds its first value in place.

use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, DerefMut};

/// A list that holds its first value in place, and its values on the heap from the
/// second: a row that is a list of small values, which most messages give one value,
/// takes nothing of the heap for it.
///
/// It reads as a slice, and is built as a `Vec` is.
///
/// ```
/// use oxirush_utils::fields::List;
///
/// let mut list = List::new();
/// list.push(7u32);
/// assert_eq!(list, [7]);
/// assert_eq!(list.capacity(), 0);
///
/// list.push(8);
/// assert_eq!(list.len(), 2);
/// assert_eq!(list[1], 8);
/// assert_eq!(list.iter().sum::<u32>(), 15);
///
/// let collected: List<u32> = (1..=3).collect();
/// assert_eq!(collected, vec![1, 2, 3]);
/// assert_eq!(format!("{collected:?}"), "[1, 2, 3]");
/// ```
#[derive(Clone)]
pub struct List<T>(Repr<T>);

#[derive(Clone)]
enum Repr<T> {
    One(Option<T>),
    Many(Vec<T>),
}

impl<T> List<T> {
    /// No value.
    pub const fn new() -> Self {
        Self(Repr::One(None))
    }

    /// The values, in their order.
    #[inline]
    pub fn as_slice(&self) -> &[T] {
        match &self.0 {
            Repr::One(one) => one.as_slice(),
            Repr::Many(many) => many,
        }
    }

    /// The values, to change them.
    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [T] {
        match &mut self.0 {
            Repr::One(one) => one.as_mut_slice(),
            Repr::Many(many) => many,
        }
    }

    /// The values that the heap holds room for: none while the list holds one value or
    /// none.
    #[inline]
    pub fn capacity(&self) -> usize {
        match &self.0 {
            Repr::One(_) => 0,
            Repr::Many(many) => many.capacity(),
        }
    }

    /// The values in a `Vec`, which the heap holds from the first.
    fn many(&mut self, additional: usize) -> &mut Vec<T> {
        if let Repr::One(one) = &mut self.0 {
            let mut many = Vec::with_capacity(usize::from(one.is_some()) + additional);
            many.extend(one.take());
            self.0 = Repr::Many(many);
        }
        match &mut self.0 {
            Repr::Many(many) => many,
            Repr::One(_) => unreachable!(),
        }
    }

    /// Add a value at the end.
    #[inline]
    pub fn push(&mut self, value: T) {
        match &mut self.0 {
            Repr::One(one @ None) => *one = Some(value),
            Repr::Many(many) => many.push(value),
            Repr::One(Some(_)) => self.many(1).push(value),
        }
    }

    /// Take the last value.
    pub fn pop(&mut self) -> Option<T> {
        match &mut self.0 {
            Repr::One(one) => one.take(),
            Repr::Many(many) => many.pop(),
        }
    }

    /// Put a value at `index`, before the value that was there.
    ///
    /// # Panics
    ///
    /// `index` is past the end of the list.
    pub fn insert(&mut self, index: usize, value: T) {
        match &mut self.0 {
            Repr::One(one @ None) if index == 0 => *one = Some(value),
            _ => self.many(1).insert(index, value),
        }
    }

    /// Take the value at `index`, and move those after it back.
    ///
    /// # Panics
    ///
    /// `index` is past the last value.
    pub fn remove(&mut self, index: usize) -> T {
        match &mut self.0 {
            Repr::One(one) if index == 0 && one.is_some() => one.take().unwrap(),
            Repr::One(_) => panic!("index {index} past the end of a list of {}", self.len()),
            Repr::Many(many) => many.remove(index),
        }
    }

    /// Keep the values that `keep` is true of.
    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        match &mut self.0 {
            Repr::One(one) => {
                if one.as_ref().is_some_and(|value| !keep(value)) {
                    *one = None;
                }
            }
            Repr::Many(many) => many.retain(keep),
        }
    }

    /// Keep the first `length` values.
    pub fn truncate(&mut self, length: usize) {
        match &mut self.0 {
            Repr::One(one) if length == 0 => *one = None,
            Repr::One(_) => {}
            Repr::Many(many) => many.truncate(length),
        }
    }

    /// Remove every value. A list that the heap held values of keeps its room.
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    /// Make room on the heap for `additional` values beside those of the list, where it
    /// holds more than one then.
    pub fn reserve_exact(&mut self, additional: usize) {
        match &mut self.0 {
            Repr::One(one) if usize::from(one.is_some()) + additional <= 1 => {}
            Repr::One(_) => {
                self.many(additional);
            }
            Repr::Many(many) => many.reserve_exact(additional),
        }
    }
}

impl<T> Default for List<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Deref for List<T> {
    type Target = [T];

    #[inline]
    fn deref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T> DerefMut for List<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        self.as_mut_slice()
    }
}

impl<T> AsRef<[T]> for List<T> {
    fn as_ref(&self) -> &[T] {
        self.as_slice()
    }
}

impl<T> From<Vec<T>> for List<T> {
    fn from(mut values: Vec<T>) -> Self {
        match values.len() {
            0 | 1 => Self(Repr::One(values.pop())),
            _ => Self(Repr::Many(values)),
        }
    }
}

impl<T, const N: usize> From<[T; N]> for List<T> {
    fn from(values: [T; N]) -> Self {
        values.into_iter().collect()
    }
}

impl<T> From<List<T>> for Vec<T> {
    fn from(list: List<T>) -> Self {
        match list.0 {
            Repr::One(one) => one.into_iter().collect(),
            Repr::Many(many) => many,
        }
    }
}

impl<T> FromIterator<T> for List<T> {
    fn from_iter<I: IntoIterator<Item = T>>(values: I) -> Self {
        let mut list = Self::new();
        list.extend(values);
        list
    }
}

impl<T> Extend<T> for List<T> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, values: I) {
        let mut values = values.into_iter();
        if let Repr::One(None) = self.0 {
            match values.next() {
                Some(value) => self.0 = Repr::One(Some(value)),
                None => return,
            }
        }
        let mut values = values.peekable();
        if values.peek().is_some() {
            let more = values.size_hint().0;
            self.many(more).extend(values);
        }
    }
}

/// The values of a list, which it gives up.
pub struct IntoIter<T>(Inner<T>);

enum Inner<T> {
    One(core::option::IntoIter<T>),
    Many(alloc::vec::IntoIter<T>),
}

impl<T> Iterator for IntoIter<T> {
    type Item = T;

    #[inline]
    fn next(&mut self) -> Option<T> {
        match &mut self.0 {
            Inner::One(one) => one.next(),
            Inner::Many(many) => many.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Inner::One(one) => one.size_hint(),
            Inner::Many(many) => many.size_hint(),
        }
    }
}

impl<T> DoubleEndedIterator for IntoIter<T> {
    fn next_back(&mut self) -> Option<T> {
        match &mut self.0 {
            Inner::One(one) => one.next_back(),
            Inner::Many(many) => many.next_back(),
        }
    }
}

impl<T> ExactSizeIterator for IntoIter<T> {}

impl<T> IntoIterator for List<T> {
    type Item = T;
    type IntoIter = IntoIter<T>;

    fn into_iter(self) -> IntoIter<T> {
        IntoIter(match self.0 {
            Repr::One(one) => Inner::One(one.into_iter()),
            Repr::Many(many) => Inner::Many(many.into_iter()),
        })
    }
}

impl<'l, T> IntoIterator for &'l List<T> {
    type Item = &'l T;
    type IntoIter = core::slice::Iter<'l, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.as_slice().iter()
    }
}

impl<'l, T> IntoIterator for &'l mut List<T> {
    type Item = &'l mut T;
    type IntoIter = core::slice::IterMut<'l, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.as_mut_slice().iter_mut()
    }
}

impl<T: PartialEq<U>, U> PartialEq<List<U>> for List<T> {
    fn eq(&self, other: &List<U>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<T: Eq> Eq for List<T> {}

impl<T: PartialEq<U>, U> PartialEq<[U]> for List<T> {
    fn eq(&self, other: &[U]) -> bool {
        self.as_slice() == other
    }
}

impl<T: PartialEq<U>, U> PartialEq<&[U]> for List<T> {
    fn eq(&self, other: &&[U]) -> bool {
        self.as_slice() == *other
    }
}

impl<T: PartialEq<U>, U> PartialEq<Vec<U>> for List<T> {
    fn eq(&self, other: &Vec<U>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<T: PartialEq<U>, U, const N: usize> PartialEq<[U; N]> for List<T> {
    fn eq(&self, other: &[U; N]) -> bool {
        self.as_slice() == other
    }
}

impl<T: PartialEq<U>, U> PartialEq<List<U>> for Vec<T> {
    fn eq(&self, other: &List<U>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<T: PartialOrd> PartialOrd for List<T> {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        self.as_slice().partial_cmp(other.as_slice())
    }
}

impl<T: Ord> Ord for List<T> {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl<T: core::hash::Hash> core::hash::Hash for List<T> {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

/// The values, as a slice prints them.
impl<T: fmt::Debug> fmt::Debug for List<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(formatter)
    }
}

impl<T: super::IntoOwned> super::IntoOwned for List<T> {
    type Owned = List<T::Owned>;

    #[inline]
    fn into_owned(self) -> List<T::Owned> {
        List(match self.0 {
            Repr::One(one) => Repr::One(one.map(T::into_owned)),
            Repr::Many(many) => Repr::Many(many.into_iter().map(T::into_owned).collect()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn one_value_takes_nothing_of_the_heap() {
        let mut list = List::new();
        list.push(1u8);
        assert_eq!((list.capacity(), list.as_slice()), (0, &[1][..]));
        list.push(2);
        list.push(3);
        assert_eq!(list, [1, 2, 3]);
        assert_eq!(list.remove(0), 1);
        list.insert(1, 4);
        assert_eq!(list, [2, 4, 3]);
        list.retain(|value| *value != 4);
        assert_eq!(list.pop(), Some(3));
        assert_eq!(Vec::from(list), vec![2]);
    }

    #[test]
    fn a_list_of_one_or_none_changes_in_place() {
        let mut list: List<u8> = List::from(vec![5]);
        assert_eq!(list.capacity(), 0);
        list.retain(|value| *value != 5);
        assert!(list.is_empty());
        list.insert(0, 6);
        list.reserve_exact(0);
        assert_eq!((list.capacity(), list.remove(0)), (0, 6));
        list.reserve_exact(2);
        assert_eq!(list.capacity(), 2);
        list.extend([1, 2, 3]);
        list.truncate(1);
        assert_eq!(list.into_iter().rev().collect::<Vec<_>>(), vec![1]);
        let empty: List<u8> = core::iter::empty().collect();
        assert_eq!(empty, List::<u8>::new());
    }
}
