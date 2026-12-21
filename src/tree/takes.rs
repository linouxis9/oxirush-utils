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

//! A description of the trees that a type accepts.

use alloc::vec::Vec;

use super::same_name;

/// Describes the trees that a type accepts.
///
/// It is a constant of a type. Paths and editors use it to know the members of
/// a value that is absent.
///
/// ```
/// use oxirush_utils::tree::Takes;
///
/// // Two flags, and a number that can be written without its member name.
/// const FLAGS: Takes = Takes::Members(None, &[("V4", &Takes::Flag), ("V6", &Takes::Flag)]);
/// const RATE: Takes = Takes::Members(
///     Some("value"),
///     &[("value", &Takes::Number(7)), ("Spare", &Takes::Number(255))],
/// );
/// assert_eq!(FLAGS.member("v4"), Some(&Takes::Flag));
/// assert_eq!(FLAGS.member("V5"), None);
/// assert_eq!(RATE.scalar(), Some("value"));
/// assert_eq!(RATE.names(), ["value", "Spare"]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Takes {
    /// `true` or `false`.
    Flag,
    /// A number from 0 to this maximum.
    Number(u64),
    /// A number between these limits, inclusive.
    Signed(i64, i64),
    /// One of these names.
    Named(&'static [&'static str]),
    /// Hexadecimal octets, with a fixed size if it is `Some`.
    Octets(Option<usize>),
    /// Any text.
    Text,
    /// A name of labels separated by dots, such as an APN or an FQDN.
    Name,
    /// Decimal digits, such as an IMSI.
    Digits,
    /// An IPv4 address.
    Ipv4,
    /// An IPv6 address.
    Ipv6,
    /// A PLMN, such as `208-93`.
    Plmn,
    /// A complete message of the same protocol.
    Message,
    /// A list with entries of this kind.
    List(&'static Takes),
    /// An object with these members.
    ///
    /// The first field is the member that a plain value stands for, if there is
    /// one.
    Members(
        Option<&'static str>,
        &'static [(&'static str, &'static Takes)],
    ),
    /// One of these forms. The first that matches is used.
    OneOf(&'static [&'static Takes]),
}

type Object = (
    Option<&'static str>,
    &'static [(&'static str, &'static Takes)],
);

impl Takes {
    // Searches the value, each form of `OneOf` and the entries of a list.
    fn find_object<T>(&self, found: &mut impl FnMut(Object) -> Option<T>) -> Option<T> {
        match *self {
            Self::Members(is, members) => found((is, members)),
            Self::OneOf(forms) => forms.iter().find_map(|form| form.find_object(found)),
            Self::List(entry) => entry.find_object(found),
            _ => None,
        }
    }

    /// Returns `true` if the value, or an entry of it, can be an object.
    pub fn is_object(&self) -> bool {
        self.find_object(&mut |_| Some(())).is_some()
    }

    /// Returns the member that a plain value stands for.
    pub fn scalar(&self) -> Option<&'static str> {
        self.find_object(&mut |(is, _)| is)
    }

    /// Returns the names of all members.
    pub fn names(&self) -> Vec<&'static str> {
        let mut names: Vec<&'static str> = Vec::new();
        self.find_object(&mut |(_, members)| {
            for (name, _) in members {
                if !names.contains(name) {
                    names.push(name);
                }
            }
            None::<()>
        });
        names
    }

    /// Returns what the member `name` accepts, or `None` if there is no such
    /// member.
    ///
    /// Names match by [`same_name`].
    pub fn member(&self, name: &str) -> Option<&'static Takes> {
        self.find_object(&mut |(_, members)| {
            (members.iter())
                .find(|(member, _)| same_name(member, name))
                .map(|(_, takes)| *takes)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_members_of_every_form_are_found() {
        const ADDRESS: Takes = Takes::OneOf(&[
            &Takes::Ipv4,
            &Takes::Members(None, &[("FQDN", &Takes::Name)]),
            &Takes::Members(
                Some("Address"),
                &[("Address", &Takes::Octets(None)), ("FQDN", &Takes::Text)],
            ),
        ]);
        assert!(ADDRESS.is_object());
        assert_eq!(ADDRESS.member("fqdn"), Some(&Takes::Name));
        assert_eq!(ADDRESS.member("address"), Some(&Takes::Octets(None)));
        assert_eq!(ADDRESS.scalar(), Some("Address"));
        assert_eq!(ADDRESS.names(), ["FQDN", "Address"]);
        let list = Takes::List(&ADDRESS);
        assert_eq!(list.member("FQDN"), Some(&Takes::Name));
        assert!(!Takes::List(&Takes::Ipv4).is_object());
        assert_eq!(Takes::Flag.member("x"), None);
        assert_eq!(Takes::Flag.names(), Vec::<&str>::new());
    }
}
