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

//! The list of IE types of a protocol.

use super::{Protocol, Table};

/// The form of an IE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// Fixed fields and a fixed size.
    Fixed,
    /// Fixed fields and a variable size.
    Variable,
    /// Fields that a later release may add to.
    Extendable,
    /// A grouped IE, which contains other IEs.
    Grouped,
}

/// An IE type.
#[derive(Debug)]
pub struct IeTypeInfo<P: Protocol> {
    /// The number of the type.
    pub ie_type: u16,
    /// The name.
    pub name: &'static str,
    /// The form.
    pub form: Form,
    /// The number of fixed octets, if the specification gives it.
    pub fixed: Option<u16>,
    /// The clause or table that defines the IE.
    pub clause: &'static str,
    /// Whether the value has a [secret field](crate::fields::Field::SECRET), such
    /// as a [`SecretLv8`](crate::fields::SecretLv8), or an IE that has one.
    pub secret: bool,
    /// The members that the tree of a value can have.
    ///
    /// Empty for a grouped IE, and for a value whose tree is its octets.
    pub members: &'static [&'static str],
    /// The field that the tree shows directly, if the value has only one.
    pub scalar: Option<&'static str>,
    /// The tables of a grouped IE: one for each kind of parent.
    pub tables: &'static [&'static Table<P>],
}

impl<P: Protocol> Clone for IeTypeInfo<P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: Protocol> Copy for IeTypeInfo<P> {}

/// The IE types of a protocol. [`ies!`](crate::ies) implements it.
pub trait Registry: Protocol {
    /// Returns the IE types, sorted by number.
    fn ie_types() -> &'static [IeTypeInfo<Self>];
}

/// The message types of a protocol. [`messages!`](crate::messages) implements
/// it.
pub trait Messages: Protocol {
    /// Returns the message types.
    fn message_types() -> &'static [MessageTypeInfo<Self>];
}

/// Returns an IE type, or `None` if the number is unknown.
pub(super) fn ie_type_info<P: Registry>(ie_type: u16) -> Option<&'static IeTypeInfo<P>> {
    let types = P::ie_types();
    let at = types.binary_search_by_key(&ie_type, |info| info.ie_type);
    at.ok().map(|at| &types[at])
}

/// Returns `true` if IEs of this type may contain a secret, such as a key.
///
/// These are the IEs with a [secret value](IeTypeInfo::secret), and those of
/// [`Protocol::holds_secret`]. Errors and the `Debug` of a
/// [`RawIe`](super::RawIe) do not show their content.
///
/// This works by IE type. If the length of an IE is wrong, a part of a secret can
/// be read as another IE, and `Debug` shows it.
pub fn holds_secret<P: Registry>(ie_type: u16) -> bool {
    P::holds_secret(ie_type) || ie_type_info::<P>(ie_type).is_some_and(|info| info.secret)
}

/// The trees of the IE types. [`ies!`](crate::ies) implements it.
#[cfg(feature = "tree")]
pub trait RegistryTree: Registry {
    /// Describes the trees of an IE type, or returns `None` for a grouped IE.
    fn takes_of(ie_type: u16) -> Option<&'static crate::tree::Takes>;
    /// Returns the tree of an encoded value, or `None` if it does not decode.
    ///
    /// `table` selects the content of a grouped IE.
    fn value_tree(
        ie_type: u16,
        table: Option<&'static Table<Self>>,
        octets: &[u8],
    ) -> Option<crate::tree::Value>;
}

#[cfg(feature = "tree")]
impl<P: RegistryTree> IeTypeInfo<P> {
    /// Describes the trees of this IE type.
    ///
    /// Returns `None` for a grouped IE. Its tree follows its
    /// [`tables`](Self::tables).
    pub fn takes(&self) -> Option<&'static crate::tree::Takes> {
        P::takes_of(self.ie_type)
    }

    /// Decodes a value and returns its tree.
    ///
    /// For a grouped IE, `table` is one of [`tables`](Self::tables), or `None`
    /// for the first.
    ///
    /// Returns `None` if the octets do not decode, or if `table` belongs to
    /// another IE.
    pub fn tree_of(
        &self,
        octets: &[u8],
        table: Option<&'static Table<P>>,
    ) -> Option<crate::tree::Value> {
        P::value_tree(self.ie_type, table, octets)
    }
}

/// A message type.
#[derive(Debug)]
pub struct MessageTypeInfo<P: Protocol> {
    /// The number of the type.
    pub message_type: u8,
    /// The interfaces that use the message.
    pub interfaces: P::Interfaces,
    /// The table of its IEs.
    pub table: &'static Table<P>,
}

impl<P: Protocol> Clone for MessageTypeInfo<P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: Protocol> Copy for MessageTypeInfo<P> {}

impl<P: Protocol> MessageTypeInfo<P> {
    /// Returns the name of the message.
    pub fn name(&self) -> &'static str {
        self.table.name
    }
}
