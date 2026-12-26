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

//! Macros that write the codec of a TLV protocol from its tables of IEs.
//!
//! You describe each message and grouped IE as a table: which IEs it has,
//! whether they are mandatory, and how often they can repeat. The macros write
//! the structs, the codec, the checks and the trees.
//!
//! | Macro | Writes |
//! |-------|--------|
//! | [`ies!`](crate::ies) | The list of IE types |
//! | [`layout!`](crate::layout), [`bits!`](crate::bits) | The value of an IE |
//! | [`table!`](crate::table) | A message or a grouped IE |
//! | [`messages!`](crate::messages) | The list of messages |
//! | [`interfaces!`](crate::interfaces) | The links that the protocol runs on, such as N4, if a table differs between them |
//!
//! You implement [`Protocol`] and [`Checking`] for a type of your own. A
//! *scope* is a message or a grouped IE: something that contains IEs.
//!
//! # A complete protocol
//!
//! ```toml
//! [dependencies]
//! oxirush-utils = { git = "https://github.com/linouxis9/oxirush-utils", features = ["tables", "tree"] }
//! ```
//!
#![cfg_attr(feature = "tree", doc = "```")]
#![cfg_attr(not(feature = "tree"), doc = "```ignore")]
//! use std::fmt;
//!
//! use oxirush_utils::fields::{Borrowing, FieldError, Text, TextLv8};
//! use oxirush_utils::tables::{
//!     self, AnyInterface, Checking, Deviation, IeFault, Protocol, RawIe, Table, TableFinding,
//! };
//! use oxirush_utils::tree::{Tree, Value};
//! use oxirush_utils::{bits, ies, layout, messages, table, tree};
//!
//! /// The protocol. An IE has a type of 1 octet and a length of 1 octet.
//! #[derive(Debug, Clone, Copy, PartialEq, Eq)]
//! pub struct Demo;
//!
//! /// The error of encoding.
//! #[derive(Debug, PartialEq, Eq)]
//! pub enum Error {
//!     /// An IE is too long for its header.
//!     TooLong { ie_type: u16 },
//!     /// A field of a value is invalid.
//!     Field(FieldError),
//! }
//!
//! impl From<FieldError> for Error {
//!     fn from(error: FieldError) -> Self {
//!         Self::Field(error)
//!     }
//! }
//!
//! // 1. How an IE looks on the wire.
//! impl Protocol for Demo {
//!     type Key = u16;
//!     type Raw<'a> = RawIe<'a, Self>;
//!     type Error = Error;
//!     type Interfaces = AnyInterface;
//!
//!     const HEADER: usize = 2;
//!     const ROOT: &'static str = "/demo";
//!
//!     fn next_ie<'a>(octets: &mut &'a [u8]) -> Result<(u16, &'a [u8]), IeFault> {
//!         let [ie_type, length, rest @ ..] = *octets else {
//!             return Err(IeFault::HeaderCut { octets: octets.len() });
//!         };
//!         let (ie_type, length) = (u16::from(*ie_type), u16::from(*length));
//!         let Some((content, rest)) = rest.split_at_checked(length.into()) else {
//!             return Err(IeFault::Length { key: ie_type, length, available: rest.len() });
//!         };
//!         *octets = rest;
//!         Ok((ie_type, content))
//!     }
//!
//!     fn write_header(ie_type: u16, ie: &mut [u8]) -> Result<(), Error> {
//!         let length = ie.len() - Self::HEADER;
//!         ie[0] = ie_type as u8;
//!         ie[1] = u8::try_from(length).map_err(|_| Error::TooLong { ie_type })?;
//!         Ok(())
//!     }
//! }
//!
//! // 2. How a check reports what is wrong.
//! impl Checking for Demo {
//!     type Deviation = Deviation<u16>;
//!     type Context = AnyInterface;
//!
//!     fn context(interfaces: AnyInterface) -> AnyInterface {
//!         interfaces
//!     }
//!
//!     fn interfaces(context: AnyInterface) -> AnyInterface {
//!         context
//!     }
//!
//!     fn deviation(
//!         path: &dyn fmt::Display,
//!         _table: &'static Table<Self>,
//!         finding: TableFinding<u16>,
//!         _context: AnyInterface,
//!     ) -> Deviation<u16> {
//!         Deviation::new(path, finding)
//!     }
//! }
//!
//! // 3. The IE types.
//! ies! {
//!     protocol: Demo, tree: true;
//!     1 "Name" variable "Clause 7.1" => Name<'a>;
//!     2 "Priority" fixed(1) "Clause 7.2" => Priority;
//!     3 "Flow" grouped "Table 7.3" => Flow<'a>;
//! }
//!
//! layout! {
//!     protocol: Demo, tree: true;
//!     /// The name of a client.
//!     pub struct Name<'a> "Clause 7.1" {
//!         fields { name "Name": TextLv8<'a>, comment "Comment": Text<'a> }
//!     }
//! }
//!
//! bits! {
//!     protocol: Demo, tree: true;
//!     /// The priority of a flow.
//!     pub struct Priority "Clause 7.2" octets 1 {
//!         level "Level": 0 1 4,
//!         urgent "Urgent": 0 8 1,
//!     }
//! }
//!
//! // 4. The tables.
//! table! {
//!     protocol: Demo, tree: true;
//!     /// A flow.
//!     group Flow = 3, "Flow", "Table 7.3" {
//!         priority: "Priority" M Priority,
//!         name: "Name" C Name<'a>
//!             if |flow| flow.priority.as_ref().is_some_and(|priority| priority.urgent),
//!     }
//! }
//!
//! table! {
//!     protocol: Demo, tree: true;
//!     /// Asks for flows.
//!     message FlowRequest = 1, "Flow Request", "Table 6.1" {
//!         name: "Name" M Name<'a>,
//!         flows: "Flow" O*8 Flow<'a>,
//!     }
//! }
//!
//! // 5. A message: the header and the IEs.
//! pub struct Message<'a> {
//!     pub sequence: u8,
//!     pub body: Body<'a>,
//! }
//!
//! messages! {
//!     protocol: Demo, tree: true;
//!     1 FlowRequest,
//! }
//!
//! impl<'a> Message<'a> {
//!     pub fn decode(octets: &'a [u8]) -> Result<Self, IeFault> {
//!         let [message_type, sequence, ies @ ..] = octets else {
//!             return Err(IeFault::HeaderCut { octets: octets.len() });
//!         };
//!         let body = Body::decode::<Borrowing>(*message_type, ies)?;
//!         Ok(Self { sequence: *sequence, body })
//!     }
//!
//!     pub fn encode(&self) -> Result<Vec<u8>, Error> {
//!         let mut octets = Vec::with_capacity(2 + self.body.encoded_len());
//!         octets.extend([self.body.message_type(), self.sequence]);
//!         self.body.encode(&mut octets)?;
//!         Ok(octets)
//!     }
//!
//!     pub fn check(&self) -> Vec<Deviation<u16>> {
//!         self.body.check(AnyInterface)
//!     }
//!
//!     pub fn to_tree(&self) -> Value {
//!         tree!({
//!             "message": self.body.name(),
//!             "header": {"sequence": self.sequence},
//!             "ies": self.body.ies_tree(),
//!         })
//!     }
//!
//!     pub fn from_tree(tree: &Value) -> Result<Message<'static>, tree::Error> {
//!         tree::read(tree, "message", |value, reading| {
//!             let members = reading.members(value, &["message", "header", "ies"])?;
//!
//!             // `kind` is an index in `MESSAGE_TYPES`
//!             let names: Vec<&str> = MESSAGE_TYPES.iter().map(|message| message.name()).collect();
//!             let kind = reading.member(&members, "message", |value, reading| {
//!                 reading.named(value, &names)
//!             })?;
//!
//!             let sequence = reading.member(&members, "header", |value, reading| {
//!                 let header = reading.members(value, &["sequence"])?;
//!                 reading.member(&header, "sequence", u8::from_tree)
//!             })?;
//!
//!             let body = reading.member(&members, "ies", |value, reading| {
//!                 Body::from_ies_tree(Ok(kind), value, reading)
//!             })?;
//!             Ok(Message { sequence, body })
//!         })
//!     }
//! }
//!
//! impl tables::TreeProtocol for Demo {
//!     const HEADER_MEMBERS: &'static [&'static str] = &["sequence"];
//! }
//!
//! fn main() {
//!     // Create a message and encode it
//!     let flow = Flow::new(Priority { level: 3, ..Default::default() });
//!     let name = Name { name: "ue".into(), ..Default::default() };
//!     let request = FlowRequest::new(name).with_flows(flow);
//!     let octets = Message { sequence: 42, body: request.into() }.encode().unwrap();
//!     assert_eq!(octets, [1, 42, 1, 3, 2, b'u', b'e', 3, 3, 2, 1, 0x03]);
//!
//!     // Decode it and check it against its table
//!     let message = Message::decode(&octets).unwrap();
//!     let request = message.as_flow_request().unwrap();
//!     assert_eq!(request.name().unwrap().name.text(), Some("ue"));
//!     assert_eq!(request.flows[0].priority().unwrap().level, 3);
//!     assert!(message.check().is_empty());
//!
//!     // Read and edit its tree
//!     let mut tree = message.to_tree();
//!     let level = tables::select::<Demo>(&tree, "/demo/Flow/0/Priority/Level").unwrap();
//!     assert_eq!(level, [&tree!(3)]);
//!     tables::set::<Demo>(&mut tree, "/demo/Flow/0/Priority/Urgent", true).unwrap();
//!
//!     // Read the message back. An urgent flow needs a name
//!     let edited = Message::from_tree(&tree).unwrap();
//!     let found = edited.check();
//!     assert_eq!(found[0].to_string(), "missing conditional IE type 1 at /demo/Flow/0/Name");
//! }
//! ```
//!
//! [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp) is a large
//! protocol written this way.
//!
//! Most users need only the macros, [`Protocol`], [`Checking`], [`TreeProtocol`],
//! [`select`], [`set`], [`remove`] and [`located`].
//!
//! # Unexpected IEs
//!
//! Decoding accepts messages that break their table, and encoding gives the
//! same octets back:
//!
//! - The order of the IEs is kept.
//! - An IE that is empty, unknown, malformed or repeated too often is kept as
//!   octets.
//! - If an IE is absent, its accessor returns [`Missing`].
//!
//! `check` reports a missing IE that is mandatory or whose condition holds, and
//! every IE kept as octets except an empty optional one. It does not report the
//! order.
//!
//! # Without trees
//!
//! Write `tree: false`, leave out `TreeProtocol`, and turn off the feature
//! `tree`. If your crate has a feature for its trees, write the name of that
//! feature, such as `tree: "json"`.

use alloc::vec::Vec;
use core::fmt::Debug;

use crate::fields::Path;

mod check;
mod macros;
#[cfg(feature = "tree")]
mod paths;
mod registry;

#[cfg(feature = "tree")]
pub use paths::{
    Of, Paths, RowAt, SpareMember, TreeProtocol, TreeScope, field_tree, located, read_field,
    remove, row_at, scope_from_tree, scope_to_tree, select, set,
};

pub use check::{
    Checking, Deviation, Problem, TableFinding, as_read, check_field, check_scope,
    condition_absent, condition_missing, kept_path, presence, taken,
};
#[cfg(feature = "tree")]
pub use registry::RegistryTree;
pub use registry::{Form, IeTypeInfo, MessageTypeInfo, Messages, Registry, holds_secret};
#[doc(hidden)]
pub use registry::{info_at, places, places_len};

/// The framing of a protocol, and the types that its tables use.
///
/// See the [module](self) for a complete protocol.
pub trait Protocol: Debug + Sized + 'static {
    /// `u16`, or `(u16, u8)` if IEs have a type and an instance.
    type Key: Key;
    /// An IE kept as octets. Usually [`RawIe`].
    type Raw<'a>: Raw<'a, Key = Self::Key, Error = Self::Error>;
    /// The error of encoding.
    type Error: From<crate::fields::FieldError> + Debug;
    /// A set written by [`interfaces!`](crate::interfaces), or
    /// [`AnyInterface`].
    type Interfaces: Interfaces;

    /// The size of the header of an IE, in octets: at most 16.
    const HEADER: usize;
    /// The path of the IEs of a message, such as `/pfcp`. It starts with a `/`.
    const ROOT: &'static str;

    /// Splits the first IE off `octets`, which are not empty, and returns its
    /// key and its content.
    ///
    /// # Errors
    ///
    /// `octets` do not contain the whole IE.
    #[allow(clippy::type_complexity)]
    fn next_ie<'a>(octets: &mut &'a [u8]) -> Result<(Self::Key, &'a [u8]), IeFault<Self::Key>>;

    /// Fills in the header of an IE.
    ///
    /// `ie` is the whole IE. Its first [`HEADER`](Self::HEADER) octets are 0.
    ///
    /// # Errors
    ///
    /// The header has no room for the key or the length.
    fn write_header(key: Self::Key, ie: &mut [u8]) -> Result<(), Self::Error>;

    /// Returns `false` if an IE must be kept as octets, even if its scope has a
    /// row for it.
    ///
    /// By default, only an empty IE is kept.
    #[inline]
    fn placeable(key: Self::Key, content: &[u8]) -> bool {
        let _ = key;
        !content.is_empty()
    }

    /// Returns the key of the row for an IE, without the spare bits of its header.
    ///
    /// Use it if the header of an IE has spare bits, which a receiver ignores.
    /// Then [`next_ie`](Self::next_ie) returns the key with these bits,
    /// `placeable` returns `false` for it, and
    /// [`write_header`](Self::write_header) writes them. Such an IE is decoded
    /// into its field, and its key is kept in the order of the scope. So it
    /// encodes to the same octets.
    ///
    /// The [`IeFault`] of `next_ie` has the key without these bits. For the tree,
    /// `TreeProtocol::raw_tree` and `read_raw` must write and read them.
    ///
    /// By default, this is `key`.
    #[inline]
    fn row_key(key: Self::Key) -> Self::Key {
        key
    }

    /// Returns `true` if IEs of this type contain a secret, such as a key,
    /// although they have no value in [`ies!`](crate::ies).
    ///
    /// Errors and the `Debug` of a [`RawIe`] do not show their content. For an
    /// IE with a value, use a secret field instead, such as a
    /// [`SecretLv8`](crate::fields::SecretLv8). The `Debug` of the value then
    /// hides it too.
    ///
    /// By default, this is `false`. [`holds_secret`](holds_secret()) has the
    /// answer for every IE.
    fn holds_secret(ie_type: u16) -> bool {
        let _ = ie_type;
        false
    }
}

/// Identifies an IE in its scope.
///
/// This is `u16` for a type, and `(u16, u8)` for a type and an instance.
pub trait Key: Copy + Ord + Debug + 'static {
    /// Whether the type alone identifies an IE.
    const BY_TYPE: bool;
    /// Returns the type of the IE.
    fn ie_type(self) -> u16;
    /// Returns the key of a type, with instance 0.
    fn of_type(ie_type: u16) -> Self;
    /// Returns the instance, or `None` if the type alone identifies an IE.
    #[inline]
    fn instance(self) -> Option<u8> {
        None
    }
}

impl Key for u16 {
    const BY_TYPE: bool = true;
    #[inline]
    fn ie_type(self) -> u16 {
        self
    }
    #[inline]
    fn of_type(ie_type: u16) -> Self {
        ie_type
    }
}

impl Key for (u16, u8) {
    const BY_TYPE: bool = false;
    #[inline]
    fn ie_type(self) -> u16 {
        self.0
    }
    #[inline]
    fn of_type(ie_type: u16) -> Self {
        (ie_type, 0)
    }
    #[inline]
    fn instance(self) -> Option<u8> {
        Some(self.1)
    }
}

/// Returns the IEs in `octets`. Stops after the first error.
#[allow(clippy::type_complexity)]
#[inline]
pub fn ies<P: Protocol>(
    octets: &[u8],
) -> impl Iterator<Item = Result<(P::Key, &[u8]), IeFault<P::Key>>> {
    let mut rest = octets;
    core::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let ie = P::next_ie(&mut rest);
        if ie.is_err() {
            rest = &[];
        }
        Some(ie)
    })
}

// The largest `Protocol::HEADER`.
const MAX_HEADER: usize = 16;

/// Writes an IE: `content` writes what follows the header.
///
/// # Errors
///
/// The errors of `content` and of [`Protocol::write_header`].
#[inline]
pub fn write_ie<P: Protocol>(
    key: P::Key,
    out: &mut Vec<u8>,
    content: impl FnOnce(&mut Vec<u8>) -> Result<(), P::Error>,
) -> Result<(), P::Error> {
    let start = out.len();
    out.extend_from_slice(const { [0; MAX_HEADER].split_at(P::HEADER).0 });
    content(out)?;
    P::write_header(key, &mut out[start..])
}

/// The error of octets that are not a list of IEs. `K` is the [`Key`](Protocol::Key) of the
/// protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IeFault<K = u16> {
    /// Too few octets are left for the header of an IE.
    HeaderCut {
        /// The number of octets left.
        octets: usize,
    },
    /// An IE is longer than the octets left.
    Length {
        /// The key of the IE.
        key: K,
        /// The length in its header.
        length: u16,
        /// The number of octets after its header.
        available: usize,
    },
}

impl<K: Key> core::fmt::Display for IeFault<K> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::HeaderCut { octets } => {
                let s = if *octets == 1 { "" } else { "s" };
                write!(
                    f,
                    "invalid IE header: expected a whole header, found {octets} octet{s}"
                )
            }
            Self::Length {
                key,
                length,
                available,
            } => {
                write!(f, "invalid length of IE type {}", key.ie_type())?;
                if let Some(instance) = key.instance() {
                    write!(f, ", instance {instance}")?;
                }
                write!(f, ": expected at most {available}, found {length}")
            }
        }
    }
}

impl<K: Key> core::error::Error for IeFault<K> {}

/// An IE kept as octets, because its scope does not know it or cannot decode
/// it.
///
/// Use [`RawIe`], unless your protocol must keep more than the key and the
/// content.
pub trait Raw<'a>: Sized {
    /// The key of the IE.
    type Key;
    /// The error of encoding.
    type Error;
    /// Creates the IE. `M` chooses whether it borrows the content.
    fn new_with<'i, M: crate::fields::MakeOctets<'i, 'a>>(
        key: Self::Key,
        content: &'i [u8],
    ) -> Self;
    /// Returns the key of its row, see [`Protocol::row_key`].
    fn key(&self) -> Self::Key;
    /// Returns the key with the spare bits of the header.
    #[inline]
    fn header_key(&self) -> Self::Key {
        self.key()
    }
    /// Returns the content without the header.
    fn content(&self) -> &[u8];
    /// Writes the IE with its header.
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Self::Error>;
    /// Returns the size with the header.
    fn encoded_len(&self) -> usize;
    /// Returns `false` if the IE has a wrong length on purpose, for a test.
    #[inline]
    fn has_true_length(&self) -> bool {
        true
    }
    /// Corrects a wrong length.
    #[inline]
    fn correct_length(&mut self) {}
}

/// An IE kept as octets, because its scope does not know it or cannot decode
/// it.
///
/// `Debug` hides the content of an IE that [may contain a
/// secret](holds_secret()), and of an IE whose type is unknown.
pub struct RawIe<'a, P: Protocol> {
    /// The key of the IE, with the spare bits of its header.
    pub key: P::Key,
    /// The content without the header.
    pub octets: crate::fields::Octets<'a>,
}

impl<P: Protocol> Clone for RawIe<'_, P> {
    fn clone(&self) -> Self {
        Self {
            key: self.key,
            octets: self.octets.clone(),
        }
    }
}

impl<P: Protocol> PartialEq for RawIe<'_, P> {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.octets == other.octets
    }
}

impl<P: Protocol> Eq for RawIe<'_, P> {}

impl<P: Registry> Debug for RawIe<'_, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut debug = f.debug_struct("RawIe");
        debug.field("key", &self.key);
        let ie_type = P::row_key(self.key).ie_type();
        match P::ie_type_info(ie_type).is_none() || holds_secret::<P>(ie_type) {
            true => debug.field("octets", &format_args!("{} octets", self.octets.len())),
            false => debug.field("octets", &self.octets),
        };
        debug.finish()
    }
}

impl<P: Protocol> crate::fields::IntoOwned for RawIe<'_, P> {
    type Owned = RawIe<'static, P>;
    fn into_owned(self) -> RawIe<'static, P> {
        RawIe {
            key: self.key,
            octets: self.octets.into_owned(),
        }
    }
}

impl<'a, P: Protocol> Raw<'a> for RawIe<'a, P> {
    type Key = P::Key;
    type Error = P::Error;
    fn new_with<'i, M: crate::fields::MakeOctets<'i, 'a>>(key: P::Key, content: &'i [u8]) -> Self {
        Self {
            key,
            octets: M::octets(content),
        }
    }
    fn key(&self) -> P::Key {
        P::row_key(self.key)
    }
    fn header_key(&self) -> P::Key {
        self.key
    }
    fn content(&self) -> &[u8] {
        &self.octets
    }
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), P::Error> {
        write_ie::<P>(self.key, out, |out| {
            out.extend_from_slice(&self.octets);
            Ok(())
        })
    }
    fn encoded_len(&self) -> usize {
        P::HEADER + self.octets.len()
    }
}

/// The original order of the IEs of a scope. See [`Placed`].
pub type Order<P> = Vec<Placed<<P as Protocol>::Key>>;

/// What [`ies!`](crate::ies) writes for the type of a value: its IE type.
pub trait IeType {
    /// The number of the IE type.
    const IE_TYPE: u16;
    /// The name of the IE type.
    const TYPE_NAME: &'static str;
    /// The size in octets, if the specification fixes it.
    const FIXED: Option<u16> = None;
}

/// The value of an IE: how it is decoded, encoded and checked.
///
/// [`layout!`](crate::layout) and [`bits!`](crate::bits) implement it for a
/// value, and [`table!`](crate::table) for a grouped IE. Implement it yourself
/// for a value that they cannot describe, together with `Clone`, `Debug`,
/// `PartialEq`, `Eq`, [`IntoOwned`](crate::fields::IntoOwned),
/// [`Read`](crate::fields::Read) with [`reads_itself!`](crate::reads_itself) and,
/// for trees, [`Tree`](crate::tree::Tree). If its tree is an object, write the
/// names of its members in [`MEMBERS`](Self::MEMBERS).
///
/// Its tree cannot be a list or an object with the member `octets`. In the tree of
/// a message, these are several IEs, and an IE kept as octets.
pub trait Codec<'a>: Sized {
    /// The protocol.
    type P: Checking;

    /// The names of the fields.
    const FIELDS: &'static [&'static str] = &[];
    /// The names of the members that the tree of a value can have.
    const MEMBERS: &'static [&'static str] = &[];
    /// Describes the tree of a value. By default, this is hexadecimal octets.
    #[cfg(feature = "tree")]
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Octets(None);
    #[doc(hidden)]
    const LAYOUT: Option<&'static crate::fields::Layout> = None;
    /// Whether the value may contain a secret, such as a key.
    ///
    /// The macros write `true` if a field or an IE of the value has one. If you
    /// write the codec by hand, set it yourself. See [`holds_secret`].
    const SECRET: bool = false;

    /// Decodes the content of an IE. `M` chooses whether the value borrows it.
    ///
    /// Returns `None` if the octets are not a value. The IE is then kept as
    /// octets.
    fn decode_with<'i, M: crate::fields::MakeOctets<'i, 'a>>(octets: &'i [u8]) -> Option<Self>;

    /// Decodes the content of an IE and borrows it.
    ///
    /// Returns `None` if the octets are not a value.
    #[inline]
    fn decode(octets: &'a [u8]) -> Option<Self> {
        Self::decode_with::<crate::fields::Borrowing>(octets)
    }

    /// Writes the content of the IE.
    ///
    /// # Errors
    ///
    /// The fields of the value contradict each other.
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), <Self::P as Protocol>::Error>;

    /// Returns the size of the content.
    fn encoded_len(&self) -> usize;

    /// Adds what is wrong with the value to `found`. By default, nothing.
    fn check(&self, path: &Path<'_>, found: &mut Vec<<Self::P as Checking>::Deviation>) {
        let _ = (path, found);
    }

    /// Adds what is wrong with the value in this table, by its number.
    ///
    /// By default, nothing.
    fn check_placed(
        &self,
        table: &'static str,
        path: &Path<'_>,
        found: &mut Vec<<Self::P as Checking>::Deviation>,
    ) {
        let _ = (table, path, found);
    }

    /// Checks the value on its own and returns what is wrong with it.
    ///
    /// The paths start below the value. A grouped IE is checked for all
    /// interfaces of its table.
    fn deviations(&self) -> Vec<<Self::P as Checking>::Deviation> {
        let mut found = Vec::new();
        self.check(&Path::Root(""), &mut found);
        found
    }

    // A grouped IE overrides the rest.

    #[doc(hidden)]
    const TABLE: Option<&'static Table<Self::P>> = None;

    #[doc(hidden)]
    #[inline]
    fn decode_into<'i, M: crate::fields::MakeOctets<'i, 'a>>(
        slot: &mut Option<Self>,
        octets: &'i [u8],
    ) -> bool {
        *slot = Self::decode_with::<M>(octets);
        slot.is_some()
    }

    #[doc(hidden)]
    #[inline]
    fn decode_push<'i, M: crate::fields::MakeOctets<'i, 'a>>(
        list: &mut impl Entries<Self>,
        octets: &'i [u8],
    ) -> bool {
        match Self::decode_with::<M>(octets) {
            Some(value) => {
                list.push(value);
                true
            }
            None => false,
        }
    }

    #[doc(hidden)]
    #[inline]
    fn heap_size(&self) -> usize {
        0
    }

    #[doc(hidden)]
    #[inline]
    fn check_in(
        &self,
        path: &Path<'_>,
        context: <Self::P as Checking>::Context,
        found: &mut Vec<<Self::P as Checking>::Deviation>,
    ) {
        let _ = context;
        self.check(path, found);
    }

    #[doc(hidden)]
    #[inline]
    fn is_plain(&self) -> bool {
        self.encoded_len() > 0
    }
}

/// Whether a sender must include an IE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    /// `M`: always.
    Mandatory,
    /// `C`: if a condition holds.
    Conditional,
    /// `CO`: if a condition holds, but a receiver treats the IE as optional.
    ConditionalOptional,
    /// `O`: if the sender wants to.
    Optional,
}

impl Presence {
    /// Returns `true` for a mandatory IE.
    #[inline]
    pub const fn is_mandatory(self) -> bool {
        matches!(self, Self::Mandatory)
    }

    // From the strongest to the weakest, as a receiver sees them.
    #[inline]
    fn rank(self) -> u8 {
        match self {
            Self::Mandatory => 0,
            Self::Conditional => 1,
            Self::ConditionalOptional | Self::Optional => 2,
        }
    }
}

/// A set of interfaces.
///
/// Use [`interfaces!`](crate::interfaces) to write one, or [`AnyInterface`].
pub trait Interfaces: Copy + Eq + Debug {
    /// The empty set.
    const NONE: Self;
    /// All interfaces.
    const ALL: Self;
    /// Returns `true` if the sets have an interface in common.
    fn has(self, other: Self) -> bool;
    /// Returns `true` if this set contains all of `other`.
    fn covers(self, other: Self) -> bool;
    /// Returns the union of the sets.
    fn union(self, other: Self) -> Self;
    /// Returns each interface of the set.
    fn each(self) -> impl Iterator<Item = Self>;
}

/// The interfaces of a protocol whose tables are the same on every interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnyInterface;

impl Interfaces for AnyInterface {
    const NONE: Self = Self;
    const ALL: Self = Self;
    #[inline]
    fn has(self, _other: Self) -> bool {
        true
    }
    #[inline]
    fn covers(self, _other: Self) -> bool {
        true
    }
    #[inline]
    fn union(self, _other: Self) -> Self {
        Self
    }
    #[inline]
    fn each(self) -> impl Iterator<Item = Self> {
        core::iter::once(self)
    }
}

/// How often an IE may appear in a scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repeat {
    /// Once. A receiver uses the first and ignores the others.
    Once,
    /// Any number of times.
    Any,
    /// Up to this many times.
    AtMost(u8),
}

impl Repeat {
    /// Returns `true` if `count` IEs are allowed.
    pub const fn allows(self, count: usize) -> bool {
        match self {
            Self::Once => count <= 1,
            Self::Any => true,
            Self::AtMost(most) => count <= most as usize,
        }
    }
}

/// A row of a table: an IE that a scope can have.
///
/// The specification sometimes has several rows with the same IE type. Those
/// are one `Row` with several [roles](Self::roles).
#[derive(Debug)]
pub struct Row<P: Protocol> {
    /// The name of the IE.
    pub name: &'static str,
    /// The key of the IE.
    pub key: P::Key,
    /// The rows of the specification that this row stands for, usually one.
    pub roles: &'static [Role<P>],
    /// The table of a grouped IE, or `None` for any other value.
    pub content: Option<&'static Table<P>>,
    /// Whether a check evaluates the condition of this row.
    pub checked: bool,
}

/// A row as the specification writes it.
#[derive(Debug)]
pub struct Role<P: Protocol> {
    /// The name in the specification.
    pub name: &'static str,
    /// The presence.
    pub presence: Presence,
    /// How often the IE may appear.
    pub repeat: Repeat,
    /// The interfaces that have the row.
    pub interfaces: P::Interfaces,
}

/// The table of a message or a grouped IE.
#[derive(Debug)]
pub struct Table<P: Protocol> {
    /// The table or clause in the specification, such as `Table 6-1`.
    pub id: &'static str,
    /// The name of the message or IE.
    pub name: &'static str,
    /// The message type or IE type.
    pub code: u16,
    /// The rows, in the order of the specification.
    pub rows: &'static [Row<P>],
    /// The interfaces with a constructor of their own. Empty if there is only
    /// `new()`.
    pub constructors: P::Interfaces,
}

/// The rules for a row on some interfaces, from `Row::on`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct On {
    /// The weakest presence, or `None` if one of the interfaces lacks the row.
    pub presence: Option<Presence>,
    /// The minimum number of IEs.
    pub needed: usize,
    /// The maximum number of IEs.
    pub most: Repeat,
}

/// Fails to compile if two rows of a table have the same key.
#[doc(hidden)]
pub const fn check_keys(keys: &[(u16, Option<u8>)]) {
    let mut at = 1;
    while at < keys.len() {
        let mut before = 0;
        while before < at {
            let ((a, a_instance), (b, b_instance)) = (keys[before], keys[at]);
            let same = match (a_instance, b_instance) {
                (Some(a), Some(b)) => a == b,
                (None, None) => true,
                _ => false,
            };
            assert!(a != b || !same, "two rows have the same IE type");
            before += 1;
        }
        at += 1;
    }
}

/// Fails to compile if a member of a tree is named `octets`: an object with it is an IE
/// kept as octets.
#[doc(hidden)]
pub const fn check_members(names: &[&str]) {
    let mut at = 0;
    while at < names.len() {
        assert!(
            !crate::names::same(names[at], "octets"),
            "a field or a row cannot have the name `Octets`: an object with it is an IE kept as octets"
        );
        at += 1;
    }
}

/// Fails to compile if `table!` has another number than `ies!` or `messages!`.
#[doc(hidden)]
pub const fn check_number(table: u16, list: u16) {
    assert!(
        table == list,
        "`table!` has another number than `ies!` or `messages!`"
    );
}

/// Returns how many IEs the roles allow together, `usize::MAX` for any number.
#[doc(hidden)]
pub const fn capacity<P: Protocol>(roles: &[Role<P>]) -> usize {
    let mut at = 0;
    let mut most = 0usize;
    while at < roles.len() {
        most = most.saturating_add(match roles[at].repeat {
            Repeat::Once => 1,
            Repeat::AtMost(at_most) => at_most as usize,
            Repeat::Any => usize::MAX,
        });
        at += 1;
    }
    most
}

impl<P: Protocol> Row<P> {
    /// Returns the rules for this row on some interfaces.
    ///
    /// Returns `None` if none of them has the row. With several interfaces, the
    /// rules are the least strict ones.
    pub fn on(&self, interfaces: P::Interfaces) -> Option<On> {
        // Fast path: most rows have one role.
        match self.roles {
            [role] if role.interfaces.has(interfaces) => {
                let each = role.interfaces.covers(interfaces);
                Some(On {
                    presence: each.then_some(role.presence),
                    needed: usize::from(each && role.presence.is_mandatory()),
                    most: match role.repeat {
                        Repeat::AtMost(1) => Repeat::Once,
                        repeat => repeat,
                    },
                })
            }
            roles => on_roles(roles, interfaces),
        }
    }

    /// Returns the minimum number of IEs on some interfaces.
    ///
    /// This is the [`needed`](On::needed) of [`on`](Self::on), or 0 if none of
    /// the interfaces has the row.
    #[inline]
    pub fn needed(&self, interfaces: P::Interfaces) -> usize {
        match self.roles {
            [role] => {
                let needed = role.presence.is_mandatory() && role.interfaces.covers(interfaces);
                usize::from(needed && role.interfaces.has(interfaces))
            }
            roles => on_roles(roles, interfaces).map_or(0, |on| on.needed),
        }
    }

    /// Returns `true` if the row is a list in the tree of its scope.
    pub fn is_list(&self) -> bool {
        match self.roles {
            [role] => role.repeat != Repeat::Once,
            _ => true,
        }
    }
}

/// Same as [`Row::on`], for a list of roles.
#[doc(hidden)]
pub fn on_roles<P: Protocol>(roles: &[Role<P>], interfaces: P::Interfaces) -> Option<On> {
    if !roles.iter().any(|role| role.interfaces.has(interfaces)) {
        return None;
    }
    let rank = |presence: &Presence| presence.rank();
    // Per interface: the weakest presence, and the number of mandatory IEs.
    let each = interfaces.each().map(|one| {
        let there = roles.iter().filter(move |role| role.interfaces.has(one));
        let presence = there.clone().map(|role| role.presence).max_by_key(rank);
        let needed = there.filter(|role| role.presence.is_mandatory());
        (presence, needed.count())
    });
    let (presence, needed) = each
        .reduce(|(was, before), (presence, needed)| {
            let weakest = was
                .zip(presence)
                .map(|(was, presence)| core::cmp::max_by_key(was, presence, rank));
            (weakest, before.min(needed))
        })
        .unwrap_or_default();
    let most = roles
        .iter()
        .filter(|role| role.interfaces.has(interfaces))
        .try_fold(0usize, |most, role| match role.repeat {
            Repeat::Once => Some(most + 1),
            Repeat::AtMost(at) => Some(most + usize::from(at)),
            Repeat::Any => None,
        });
    let most = match most.map(u8::try_from) {
        Some(Ok(1)) => Repeat::Once,
        Some(Ok(most)) => Repeat::AtMost(most),
        _ => Repeat::Any,
    };
    Some(On {
        presence,
        needed,
        most,
    })
}

impl<P: Protocol> Table<P> {
    /// Returns the interfaces that at least one row has.
    pub fn interfaces(&self) -> P::Interfaces {
        let roles = self.rows.iter().flat_map(|row| row.roles.iter());
        roles.fold(P::Interfaces::NONE, |all, role| all.union(role.interfaces))
    }

    /// Returns the row for a key.
    pub fn row_of(&self, key: P::Key) -> Option<&'static Row<P>> {
        let rows: &'static [Row<P>] = self.rows;
        rows.iter().find(|row| row.key == key)
    }
}

/// A field of a scope: one value or a list.
pub trait FieldValues<T> {
    /// Returns the values.
    fn values(&self) -> &[T];
    /// Returns the first value.
    #[inline(always)]
    fn first(&self) -> Option<&T> {
        self.values().first()
    }
    /// Sets the value, or appends it to the list.
    fn add(&mut self, value: T);
}

impl<T> FieldValues<T> for Option<T> {
    #[inline(always)]
    fn values(&self) -> &[T] {
        self.as_slice()
    }
    #[inline]
    fn add(&mut self, value: T) {
        *self = Some(value);
    }
}

impl<T> FieldValues<T> for Option<alloc::boxed::Box<T>> {
    #[inline(always)]
    fn values(&self) -> &[T] {
        match self {
            Some(value) => core::slice::from_ref(&**value),
            None => &[],
        }
    }
    #[inline]
    fn add(&mut self, value: T) {
        *self = Some(alloc::boxed::Box::new(value));
    }
}

impl<T> FieldValues<T> for Vec<T> {
    #[inline(always)]
    fn values(&self) -> &[T] {
        self
    }
    #[inline]
    fn add(&mut self, value: T) {
        self.push(value);
    }
}

impl<T> FieldValues<T> for crate::fields::List<T> {
    #[inline(always)]
    fn values(&self) -> &[T] {
        self
    }
    #[inline]
    fn add(&mut self, value: T) {
        self.push(value);
    }
}

/// A list of IEs: a [`List`](crate::fields::List) or a `Vec`.
pub trait Entries<T>:
    Default + core::ops::Deref<Target = [T]> + core::ops::DerefMut + FieldValues<T>
{
    /// Appends a value.
    fn push(&mut self, value: T);
    /// Removes the last value and returns it.
    fn pop(&mut self) -> Option<T>;
    /// Returns the number of values that fit in the heap allocation.
    fn capacity(&self) -> usize;
    /// Reserves capacity for `additional` more values.
    fn reserve_exact(&mut self, additional: usize);
}

impl<T> Entries<T> for Vec<T> {
    #[inline]
    fn push(&mut self, value: T) {
        Vec::push(self, value);
    }
    #[inline]
    fn pop(&mut self) -> Option<T> {
        Vec::pop(self)
    }
    #[inline]
    fn capacity(&self) -> usize {
        Vec::capacity(self)
    }
    #[inline]
    fn reserve_exact(&mut self, additional: usize) {
        Vec::reserve_exact(self, additional);
    }
}

impl<T> Entries<T> for crate::fields::List<T> {
    #[inline]
    fn push(&mut self, value: T) {
        crate::fields::List::push(self, value);
    }
    #[inline]
    fn pop(&mut self) -> Option<T> {
        crate::fields::List::pop(self)
    }
    #[inline]
    fn capacity(&self) -> usize {
        crate::fields::List::capacity(self)
    }
    #[inline]
    fn reserve_exact(&mut self, additional: usize) {
        crate::fields::List::reserve_exact(self, additional);
    }
}

/// The next IE in the original order of a decoded scope.
///
/// A scope records the order when it differs from the table, a header has
/// spare bits or a repeated row has an IE kept as octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placed<K> {
    /// The next value of the field with this key. If the header of the IE had spare
    /// bits, the key has them too: see [`Protocol::row_key`].
    Field(K),
    /// The next IE kept as octets.
    Raw,
}

/// What happened to an IE while decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placing {
    /// It was stored in the field of the row with this index.
    Placed(usize),
    /// Its row already has the maximum number of values.
    Repeated,
    /// It does not decode as the type of its row.
    Malformed,
    /// The table has no row for it, or it is empty.
    Unexpected,
}

/// A message or a grouped IE. The [`table!`](crate::table) macro implements it.
pub trait Scope<'a>: Default {
    /// The protocol.
    type P: Checking;
    /// The table.
    const TABLE: &'static Table<Self::P>;
    /// The rows with a mandatory role, as the bits of [`present`](Self::present).
    const MANDATORY: u128 = mandatory_rows(Self::TABLE);
    /// Returns the index of the row for a key.
    fn position(key: <Self::P as Protocol>::Key) -> Option<usize>;
    /// Whether an IE of the scope has a [secret value](Codec::SECRET).
    const HOLDS_SECRET: bool;
    /// Whether decoding reserves the lists before it fills them.
    const PRESIZE: bool;
    /// Reserves the lists for the IEs in `octets`.
    fn presize(&mut self, octets: &[u8]);
    /// Decodes an IE into its field.
    fn place<'i, M: crate::fields::MakeOctets<'i, 'a>>(
        &mut self,
        key: <Self::P as Protocol>::Key,
        body: &'i [u8],
    ) -> Placing;
    /// Writes value `nth` of a field. Returns `false` if there is none.
    fn emit(
        &self,
        key: <Self::P as Protocol>::Key,
        nth: usize,
        out: &mut Vec<u8>,
    ) -> Result<bool, <Self::P as Protocol>::Error>;
    /// Returns the size of all IEs with their headers.
    fn encoded_len(&self) -> usize;
    /// Writes all fields in the order of the table.
    fn encode_fields(&self, out: &mut Vec<u8>) -> Result<(), <Self::P as Protocol>::Error>;
    /// Returns the size of the allocations of the lists, the boxes and the IEs
    /// kept as octets.
    fn heap_size(&self) -> usize;
    /// Returns the number of values of a field.
    fn count(&self, key: <Self::P as Protocol>::Key) -> usize;
    /// Returns a bit for each row of the table, the first row in the lowest
    /// bit. It is 1 if the field of the row has a value.
    fn present(&self) -> u128;
    /// Removes the values of a field, but not the IEs kept as octets.
    fn clear(&mut self, key: <Self::P as Protocol>::Key);
    /// Returns `true` if `octets` decode as a value of the field.
    fn decodes(&self, key: <Self::P as Protocol>::Key, octets: &[u8]) -> bool;
    /// Returns `true` if decoding the encoded scope gives the same scope and no
    /// IE is kept as octets.
    fn is_plain(&self) -> bool;
    /// Returns `true` if there are no IEs.
    fn is_empty(&self) -> bool;
    /// Returns the IEs kept as octets.
    fn raw(&self) -> &[<Self::P as Protocol>::Raw<'a>];
    /// Returns the IEs kept as octets, to change them.
    fn raw_mut(&mut self) -> &mut Vec<<Self::P as Protocol>::Raw<'a>>;
    /// Returns the original order, or an empty slice if the table suffices.
    /// See [`Placed`].
    fn order(&self) -> &[Placed<<Self::P as Protocol>::Key>];
    /// Returns the original order, to change it.
    fn order_mut(&mut self) -> &mut Order<Self::P>;
    /// Encodes the scope and decodes it again into an owned scope.
    ///
    /// Returns `None` if either step fails.
    fn reread(&self) -> Option<Self>;
    /// Checks the values of the fields and the conditions of the rows.
    ///
    /// Use [`check_scope`] to check the whole scope.
    fn check_values(
        &self,
        path: &Path<'_>,
        context: <Self::P as Checking>::Context,
        found: &mut Vec<<Self::P as Checking>::Deviation>,
    );
}

const fn mandatory_rows<P: Protocol>(table: &Table<P>) -> u128 {
    let (mut rows, mut at) = (0, 0);
    while at < table.rows.len() {
        let (roles, mut role) = (table.rows[at].roles, 0);
        while role < roles.len() {
            if roles[role].presence.is_mandatory() {
                rows |= 1 << at;
            }
            role += 1;
        }
        at += 1;
    }
    rows
}

/// The error of an accessor: the message does not have the IE, or the IE has no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Missing {
    /// The name of the message or grouped IE.
    pub scope: &'static str,
    /// The number of its table or clause.
    pub id: &'static str,
    /// The name of the IE.
    pub row: &'static str,
    /// Whether the table says that the IE is mandatory.
    pub mandatory: bool,
    /// The length of the IE if it is there without a value: it has length 0, does not
    /// decode, or comes from a tree with its octets. `None` if it is absent.
    pub length: Option<usize>,
}

/// The error for an IE that the accessor cannot return.
#[doc(hidden)]
#[cold]
pub fn missing<'a, S: Scope<'a>>(
    scope: &S,
    key: KeyOf<'a, S>,
    row: &'static str,
    mandatory: bool,
) -> Missing {
    let kept = scope.raw().iter().find(|ie| ie.key() == key);
    Missing {
        scope: S::TABLE.name,
        id: S::TABLE.id,
        row,
        mandatory,
        length: kept.map(|ie| ie.content().len()),
    }
}

impl core::fmt::Display for Missing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mandatory = if self.mandatory { "mandatory " } else { "" };
        let (row, scope, id) = (self.row, self.scope, self.id);
        let what = match self.length {
            None => "missing",
            Some(0) => "empty",
            Some(_) => "undecoded",
        };
        write!(f, "{what} {mandatory}{row} in {scope} ({id})")?;
        match self.length {
            None | Some(0) => Ok(()),
            Some(1) => write!(f, ": 1 octet"),
            Some(length) => write!(f, ": {length} octets"),
        }
    }
}

impl core::error::Error for Missing {}

/// The error of an accessor when a message has another type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrongMessage {
    /// The name of the expected message.
    pub expected: &'static str,
    /// The name of the actual message, or `None` if its type is unknown.
    pub found: Option<&'static str>,
}

impl core::fmt::Display for WrongMessage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.found {
            Some(found) => write!(f, "expected {}, found {found}", self.expected),
            None => write!(
                f,
                "expected {}, found an unknown message type",
                self.expected
            ),
        }
    }
}

impl core::error::Error for WrongMessage {}

type KeyOf<'a, S> = <<S as Scope<'a>>::P as Protocol>::Key;
type Error<'a, S> = <<S as Scope<'a>>::P as Protocol>::Error;

/// Writes value `nth` of a field. Returns `false` if there is none.
#[doc(hidden)]
#[inline]
pub fn emit_field<'v, P: Protocol, T: Codec<'v>, F: FieldValues<T>>(
    key: P::Key,
    field: &F,
    nth: usize,
    out: &mut Vec<u8>,
) -> Result<bool, P::Error>
where
    T::P: Protocol<Error = P::Error>,
{
    match field.values().get(nth) {
        Some(value) => write_ie::<P>(key, out, |out| value.encode(out)).map(|()| true),
        None => Ok(false),
    }
}

/// Decodes a grouped IE into `slot`.
///
/// Returns `false` and leaves `slot` empty if the octets do not decode.
#[doc(hidden)]
pub fn decode_boxed<'i, 'a, M: crate::fields::MakeOctets<'i, 'a>, S: Scope<'a>>(
    slot: &mut Option<alloc::boxed::Box<S>>,
    octets: &'i [u8],
) -> bool {
    let scope = slot.insert(alloc::boxed::Box::default());
    if decode_scope_sized::<M, S>(&mut **scope, octets, false).is_err() {
        *slot = None;
        return false;
    }
    true
}

/// Decodes a scope. `M` chooses whether it borrows the octets.
pub fn decode_scope<'i, 'a, M: crate::fields::MakeOctets<'i, 'a>, S: Scope<'a>>(
    octets: &'i [u8],
) -> Result<S, IeFault<<S::P as Protocol>::Key>> {
    let mut scope = S::default();
    decode_scope_sized::<M, S>(&mut scope, octets, false)?;
    Ok(scope)
}

/// Decodes a scope into `scope`, which must be empty.
///
/// `presize` reserves the lists with an extra pass over the IEs. This pays off
/// for messages, not for grouped IEs.
pub fn decode_scope_sized<'i, 'a, M: crate::fields::MakeOctets<'i, 'a>, S: Scope<'a>>(
    scope: &mut S,
    octets: &'i [u8],
    presize: bool,
) -> Result<(), IeFault<<S::P as Protocol>::Key>> {
    if presizes::<S>(presize) {
        scope.presize(octets);
    }
    // The usual case needs no copy of the order.
    let mut order: Option<Vec<Placed<KeyOf<'a, S>>>> = None;
    let mut last = 0;
    // A receiver uses the first IE of a row, even if it is empty or malformed.
    let mut kept_first: Vec<KeyOf<'a, S>> = Vec::new();
    let mut rest = octets;
    while !rest.is_empty() {
        let (header_key, body) = <S::P as Protocol>::next_ie(&mut rest)?;
        let mut key = header_key;
        let placing = match !<S::P as Protocol>::placeable(key, body) {
            true => {
                key = <S::P as Protocol>::row_key(header_key);
                let placing = place_with_spare::<M, S>(scope, header_key, body, &kept_first);
                if let Placing::Placed(_) = placing {
                    // Only the order keeps the spare bits, so the scope has one now.
                    let placed = Placed::Field(header_key);
                    match &mut order {
                        Some(order) => order.push(placed),
                        None => order = Some(order_until(scope, placed)),
                    }
                    continue;
                }
                placing
            }
            false if !kept_first.is_empty() && kept_first.contains(&key) => Placing::Repeated,
            false => scope.place::<M>(key, body),
        };
        // Fast path: a value after those before it.
        if let Placing::Placed(row) = placing
            && order.is_none()
            && rank(row, false) >= last
        {
            last = rank(row, false);
            continue;
        }
        if unread(placing, body) && once::<S>(key) && !kept_first.contains(&key) {
            kept_first.push(key);
        }
        let (placed, at) = match placing {
            Placing::Placed(row) => (Placed::Field(key), rank(row, false)),
            _ => {
                let raw = <S::P as Protocol>::Raw::new_with::<M>(header_key, body);
                scope.raw_mut().push(raw);
                let row = S::position(key).unwrap_or(MAX_ROWS);
                (Placed::Raw, rank(row, true))
            }
        };
        if let Some(order) = &mut order {
            order.push(placed);
            continue;
        }
        // A later append must follow even an empty or malformed IE of its row.
        let kept_in_list = matches!(placed, Placed::Raw) && is_list::<S>(key);
        if at >= last && !kept_in_list {
            last = at;
            continue;
        }
        // The first IE out of order: fill in the order of those before it.
        order = Some(order_until(scope, placed));
    }
    *scope.order_mut() = order.unwrap_or_default();
    Ok(())
}

// The order up to `last`, which was just placed: that of the table, then `last`.
fn order_until<'a, S: Scope<'a>>(
    scope: &S,
    last: Placed<KeyOf<'a, S>>,
) -> Vec<Placed<KeyOf<'a, S>>> {
    let raws = scope.raw();
    let (before, field) = match last {
        Placed::Raw => (&raws[..raws.len() - 1], None),
        Placed::Field(key) => (raws, Some(<S::P as Protocol>::row_key(key))),
    };
    let count = |key| scope.count(key) - usize::from(field == Some(key));
    let mut order = in_table_order(S::TABLE, before, count);
    order.push(last);
    order
}

// Decodes an IE into its field if only the spare bits of its header prevent it.
#[cold]
#[inline(never)]
fn place_with_spare<'i, 'a, M: crate::fields::MakeOctets<'i, 'a>, S: Scope<'a>>(
    scope: &mut S,
    header_key: KeyOf<'a, S>,
    body: &'i [u8],
    kept_first: &[KeyOf<'a, S>],
) -> Placing {
    let key = <S::P as Protocol>::row_key(header_key);
    if key == header_key || !<S::P as Protocol>::placeable(key, body) {
        return Placing::Unexpected;
    }
    match kept_first.contains(&key) {
        true => Placing::Repeated,
        false => scope.place::<M>(key, body),
    }
}

fn presizes<'a, S: Scope<'a>>(presize: bool) -> bool {
    presize && S::PRESIZE
}

fn unread(placing: Placing, body: &[u8]) -> bool {
    placing == Placing::Malformed || body.is_empty()
}

fn once<'a, S: Scope<'a>>(key: KeyOf<'a, S>) -> bool {
    S::TABLE.row_of(key).is_some_and(|row| !row.is_list())
}

fn is_list<'a, S: Scope<'a>>(key: KeyOf<'a, S>) -> bool {
    S::position(key).is_some_and(|at| S::TABLE.rows[at].is_list())
}

// IEs kept as octets come after the values of their row; unknown IEs come last.
fn rank(row: usize, kept: bool) -> usize {
    2 * row + usize::from(kept)
}

fn in_table_order<P: Protocol>(
    table: &Table<P>,
    raws: &[P::Raw<'_>],
    count: impl Fn(P::Key) -> usize,
) -> Vec<Placed<P::Key>> {
    let kept = |key: P::Key| raws.iter().filter(|ie| ie.key() == key).count();
    let mut order = Vec::new();
    for row in table.rows {
        order.extend(core::iter::repeat_n(Placed::Field(row.key), count(row.key)));
        order.extend(core::iter::repeat_n(Placed::Raw, kept(row.key)));
    }
    let of_no_row = raws.iter().filter(|ie| table.row_of(ie.key()).is_none());
    order.extend(core::iter::repeat_n(Placed::Raw, of_no_row.count()));
    order
}

/// Sets the order of a scope, unless the table alone suffices.
#[doc(hidden)]
pub fn keep_order<'a, S: Scope<'a>>(scope: &mut S, order: Vec<Placed<KeyOf<'a, S>>>) {
    if scope.raw().iter().any(|ie| is_list::<S>(ie.key())) {
        *scope.order_mut() = order;
        return;
    }
    let table = S::TABLE;
    let ordered = in_table_order(table, scope.raw(), |key| scope.count(key));
    // The order must also be kept if the raw IEs are not grouped by row.
    let position =
        |ie: &<S::P as Protocol>::Raw<'a>| table.rows.iter().position(|row| row.key == ie.key());
    let raws = scope.raw();
    let grouped = raws.windows(2).all(|pair| {
        position(&pair[0]).unwrap_or(usize::MAX) <= position(&pair[1]).unwrap_or(usize::MAX)
    });
    *scope.order_mut() = if order == ordered && grouped {
        Vec::new()
    } else {
        order
    };
}

/// Removes the IEs of a type that are kept as octets, and their places in the order.
///
/// `cleared` says that the field is empty now, so its places go too. Otherwise its value is
/// new, and has no spare bits in its header.
#[doc(hidden)]
#[inline]
pub fn remove_kept<'a, S: Scope<'a>>(scope: &mut S, key: KeyOf<'a, S>, cleared: bool) {
    let has_spare = |placed: &Placed<_>| match *placed {
        Placed::Field(of) => of != key && <S::P as Protocol>::row_key(of) == key,
        Placed::Raw => false,
    };
    if !scope.raw().is_empty()
        || !scope.order().is_empty() && (cleared || scope.order().iter().any(has_spare))
    {
        remove_kept_ies(scope, key, cleared);
    }
}

#[cold]
#[inline(never)]
fn remove_kept_ies<'a, S: Scope<'a>>(scope: &mut S, key: KeyOf<'a, S>, cleared: bool) {
    let mut order = core::mem::take(scope.order_mut());
    let mut raws = scope.raw().iter();
    order.retain_mut(|placed| match placed {
        Placed::Field(of) if <S::P as Protocol>::row_key(*of) == key => {
            *of = key;
            !cleared
        }
        Placed::Field(_) => true,
        Placed::Raw => raws.next().is_none_or(|ie| ie.key() != key),
    });
    scope.raw_mut().retain(|ie| ie.key() != key);
    keep_order(scope, order);
}

/// Adds an IE of length 0, in place of the IE of its type unless that can repeat.
#[doc(hidden)]
pub fn push_null<'a, S: Scope<'a>>(scope: &mut S, key: KeyOf<'a, S>) {
    if once::<S>(key) {
        scope.clear(key);
        remove_kept(scope, key, true);
    }
    let null = <S::P as Protocol>::Raw::new_with::<crate::fields::Copying>(key, &[]);
    scope.raw_mut().push(null);
}

/// Whether an IE of a type has length 0.
#[doc(hidden)]
pub fn has_null<'a, S: Scope<'a>>(scope: &S, key: KeyOf<'a, S>) -> bool {
    let mut raws = scope.raw().iter();
    raws.any(|ie| ie.key() == key && ie.content().is_empty())
}

/// An entry of a row in the tree of a scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// A value, with its index in the field.
    Value(usize),
    /// An IE kept as octets, with its index in the raw IEs.
    Kept(usize),
}

/// Calls `each` for every entry of a row, in the order of the tree.
pub fn each_entry<'a, S: Scope<'a>>(scope: &S, key: KeyOf<'a, S>, mut each: impl FnMut(Entry)) {
    let (raws, count) = (scope.raw(), scope.count(key));
    // Fast path: no IE is kept as octets.
    if raws.is_empty() {
        return (0..count).for_each(|nth| each(Entry::Value(nth)));
    }
    let (mut values, mut kept) = (0, 0);
    for placed in scope.order() {
        match *placed {
            Placed::Field(of) if <S::P as Protocol>::row_key(of) == key && values < count => {
                each(Entry::Value(values));
                values += 1;
            }
            Placed::Raw => {
                if raws.get(kept).is_some_and(|ie| ie.key() == key) {
                    each(Entry::Kept(kept));
                }
                kept += 1;
            }
            Placed::Field(_) => {}
        }
    }
    (values..count).for_each(|nth| each(Entry::Value(nth)));
    for (at, ie) in raws.iter().enumerate().skip(kept) {
        if ie.key() == key {
            each(Entry::Kept(at));
        }
    }
}

/// Returns the index of value `nth` in the tree.
///
/// It differs from `nth` if the row has IEs kept as octets.
pub fn place<'a, S: Scope<'a>>(scope: &S, key: KeyOf<'a, S>, nth: usize) -> usize {
    let kept = scope.raw().iter().any(|ie| ie.key() == key);
    match S::TABLE.row_of(key).filter(|_| kept) {
        Some(row) => value_positions(scope, row).get(nth).copied().unwrap_or(nth),
        None => nth,
    }
}

/// Returns the index in the tree of each value of a row.
pub fn value_positions<'a, S: Scope<'a>>(scope: &S, row: &Row<S::P>) -> Vec<usize> {
    let mut positions = Vec::new();
    positions_of(scope, row, |entry, position| {
        if let Entry::Value(_) = entry {
            positions.push(position);
        }
    });
    positions
}

/// A value of a scope whose IE has spare bits in its header.
#[derive(Debug)]
pub struct WithSpare<P: Protocol + 'static> {
    /// The row of the value.
    pub row: &'static Row<P>,
    /// The key with the spare bits.
    pub header_key: P::Key,
    /// The index of the value in its field.
    pub nth: usize,
    /// The index of the value in the tree.
    pub position: usize,
}

/// Returns the values whose IEs have spare bits in their headers, see
/// [`Protocol::row_key`].
pub fn with_spare<'a, S: Scope<'a>>(scope: &S) -> Vec<WithSpare<S::P>> {
    let mut found = Vec::new();
    let has_spare = |placed: &Placed<_>| match *placed {
        Placed::Field(key) => <S::P as Protocol>::row_key(key) != key,
        Placed::Raw => false,
    };
    if !scope.order().iter().any(has_spare) {
        return found;
    }
    // For each row with values: how many were seen, and their positions.
    let mut rows: alloc::collections::BTreeMap<usize, (usize, Vec<usize>)> = Default::default();
    for placed in scope.order() {
        let Placed::Field(header_key) = *placed else {
            continue;
        };
        let key = <S::P as Protocol>::row_key(header_key);
        let Some(at) = S::position(key) else {
            continue;
        };
        let row = &S::TABLE.rows[at];
        let seen = rows.entry(at);
        let (nth, positions) = seen.or_insert_with(|| (0, value_positions(scope, row)));
        if header_key != key
            && let Some(&position) = positions.get(*nth)
        {
            found.push(WithSpare {
                row,
                header_key,
                nth: *nth,
                position,
            });
        }
        *nth += 1;
    }
    found
}

/// Returns the index in the tree of each IE kept as octets.
///
/// This is `None` for the only IE of an unknown type, and for the only entry of a row
/// that is not a list.
pub fn kept_positions<'a, S: Scope<'a>>(scope: &S) -> Vec<Option<usize>> {
    let raws = scope.raw();
    let mut positions = alloc::vec![None; raws.len()];
    // One pass for all rows, and one for all unknown types: a message has room for
    // thousands of empty IEs.
    // Distinguish zero, one and several kept IEs per row.
    let (mut of_rows, mut unknown) = ([0u8; MAX_ROWS], Vec::new());
    for (at, ie) in raws.iter().enumerate() {
        match S::position(ie.key()) {
            Some(row) => of_rows[row] = of_rows[row].saturating_add(1),
            None => unknown.push(at),
        }
    }
    // The original index breaks ties, so an in-place sort preserves wire order.
    unknown.sort_unstable_by_key(|&at| (raws[at].key(), at));
    let same_type = |one: &usize, other: &usize| raws[*one].key() == raws[*other].key();
    for of_type in unknown.chunk_by(same_type).filter(|ies| ies.len() > 1) {
        for (nth, &at) in of_type.iter().enumerate() {
            positions[at] = Some(nth);
        }
    }
    for (row, kept) in S::TABLE.rows.iter().zip(of_rows) {
        if kept == 0 || (kept == 1 && !row.is_list() && scope.count(row.key) == 0) {
            continue;
        }
        positions_of(scope, row, |entry, position| {
            if let Entry::Kept(at) = entry {
                positions[at] = Some(position);
            }
        });
    }
    positions
}

fn positions_of<'a, S: Scope<'a>>(scope: &S, row: &Row<S::P>, mut each: impl FnMut(Entry, usize)) {
    let mut position = 0;
    each_entry(scope, row.key, |entry| {
        each(entry, position);
        position += 1;
    });
}

// The index of the row of a key, which can have the spare bits of a header.
#[inline]
fn position_of<'a, S: Scope<'a>>(key: KeyOf<'a, S>) -> Option<usize> {
    S::position(key).or_else(|| S::position(<S::P as Protocol>::row_key(key)))
}

/// The maximum number of rows in a table.
pub const MAX_ROWS: usize = 128;

/// Writes the IEs of a scope.
///
/// They are written in their original order, if the scope has one. Otherwise
/// they follow the table: the values of each row, its IEs kept as octets, and
/// the unknown IEs last.
///
/// Appended values follow the last received IE of their row. A new row
/// precedes the first received row that comes later in the table.
///
/// # Errors
///
/// An IE does not encode, or does not fit in its header.
pub fn encode_scope<'a, S: Scope<'a>>(scope: &S, out: &mut Vec<u8>) -> Result<(), Error<'a, S>> {
    let order = scope.order();
    let table = S::TABLE;
    if order.is_empty() {
        let raws = scope.raw();
        let of_row = |ie: &&<S::P as Protocol>::Raw<'a>| table.row_of(ie.key()).is_some();
        match raws.iter().any(|ie| of_row(&ie)) {
            false => scope.encode_fields(out)?,
            true => {
                for row in table.rows {
                    let mut nth = 0;
                    while scope.emit(row.key, nth, out)? {
                        nth += 1;
                    }
                    for ie in raws.iter().filter(|ie| ie.key() == row.key) {
                        ie.encode(out)?;
                    }
                }
            }
        }
        for ie in raws.iter().filter(|ie| !of_row(ie)) {
            ie.encode(out)?;
        }
        return Ok(());
    }
    // A row can occur on both sides of a later row. Only a row with no
    // recorded position can go straight to its place in the table.
    let mut last = [0usize; MAX_ROWS];
    let mut raw = scope.raw().iter();
    for (index, placed) in order.iter().enumerate() {
        let at = match *placed {
            Placed::Field(key) => position_of::<S>(key),
            Placed::Raw => raw.next().and_then(|ie| S::position(ie.key())),
        };
        if let Some(at) = at {
            last[at] = index + 1;
        }
    }
    let tail = |at: usize, mut nth: usize, out: &mut Vec<u8>| -> Result<(), Error<'a, S>> {
        while scope.emit(table.rows[at].key, nth, out)? {
            nth += 1;
        }
        Ok(())
    };
    let mut next = 0;
    let mut new_rows = |before: usize, out: &mut Vec<u8>| -> Result<(), Error<'a, S>> {
        while next < before {
            if last[next] == 0 {
                tail(next, 0, out)?;
            }
            next += 1;
        }
        Ok(())
    };
    let mut emitted = [0u32; MAX_ROWS];
    let mut raw = scope.raw().iter();
    for (index, placed) in order.iter().enumerate() {
        let at = match *placed {
            Placed::Field(key) => {
                let Some(at) = position_of::<S>(key) else {
                    continue;
                };
                new_rows(at, out)?;
                let (start, row) = (out.len(), table.rows[at].key);
                // Restore spare bits only on the received occurrence.
                if scope.emit(row, emitted[at] as usize, out)? && row != key {
                    let ie = &mut out[start..];
                    ie[..<S::P as Protocol>::HEADER].fill(0);
                    <S::P as Protocol>::write_header(key, ie)?;
                }
                emitted[at] += 1;
                at
            }
            Placed::Raw => {
                let Some(ie) = raw.next() else {
                    continue;
                };
                let Some(at) = S::position(ie.key()) else {
                    ie.encode(out)?;
                    continue;
                };
                new_rows(at, out)?;
                ie.encode(out)?;
                at
            }
        };
        if last[at] == index + 1 {
            tail(at, emitted[at] as usize, out)?;
        }
    }
    new_rows(table.rows.len(), out)?;
    for ie in raw {
        ie.encode(out)?;
    }
    Ok(())
}
