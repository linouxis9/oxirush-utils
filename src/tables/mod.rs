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

//! Tools for writing the codec of a TLV protocol from its tables of IEs.
//!
//! You describe each message and grouped IE as a table: which IEs it has,
//! whether they are mandatory, and how often they may repeat. The macros write
//! the structs, the codec, the checks and the trees:
//!
//! - [`ies!`](crate::ies) lists the IE types.
//! - [`table!`](crate::table) writes a message or a grouped IE.
//! - [`messages!`](crate::messages) lists the message types.
//!
//! A protocol crate implements [`Protocol`] and calls the macros. The macros
//! refer to modules of that crate, so read
//! [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp) for a complete
//! example.
//!
//! A *scope* is a message or a grouped IE: something that contains IEs.

use alloc::vec::Vec;
use core::fmt::Debug;

mod check;
mod macros;
#[cfg(feature = "tree")]
mod paths;
mod registry;

#[cfg(feature = "tree")]
pub use paths::{
    Of, Paths, RowAt, TreeProtocol, TreeScope, field_tree, located, read_field, row_at,
    scope_from_tree, scope_to_tree, select, set,
};

pub use check::{
    Checking, TableFinding, as_read, check_row, check_scope, check_values, condition_absent,
    condition_missing, kept_path, presence, taken,
};
#[cfg(feature = "tree")]
pub use registry::RegistryTree;
pub use registry::{Form, IeTypeInfo, MessageTypeInfo};

/// A TLV protocol.
pub trait Protocol: Debug + Sized + 'static {
    /// Identifies an IE in its scope: its type, or its type and instance.
    type Key: Copy + Eq + Debug;
    /// An IE kept as octets.
    type Raw<'a>: Raw<Key = Self::Key, Error = Self::Error>;
    /// The error of encoding.
    type Error;
    /// The error of an IE whose length is wrong.
    type Fault;
    /// The type for "mandatory", "optional" and so on.
    type Presence: Presence;
    /// An interface, or a set of interfaces.
    type Interfaces: Interfaces;

    /// Splits octets into IEs. Stops after the first IE whose length is wrong.
    fn ies(octets: &[u8]) -> impl Iterator<Item = Result<(Self::Key, &[u8]), Self::Fault>>;
    /// Returns `false` if an IE must be kept as octets, whatever its row.
    fn placeable(key: Self::Key, content: &[u8]) -> bool;
    /// Creates an IE kept as octets.
    fn raw<'i, 'o, M: crate::fields::MakeOctets<'i, 'o>>(
        key: Self::Key,
        content: &'i [u8],
    ) -> Self::Raw<'o>;
}

/// An IE kept as octets, because its scope does not know it or cannot decode
/// it.
pub trait Raw {
    /// The key of the IE.
    type Key;
    /// The error of encoding.
    type Error;
    /// Returns the key.
    fn key(&self) -> Self::Key;
    /// Writes the IE with its header.
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Self::Error>;
    /// Returns the size with the header.
    fn encoded_len(&self) -> usize;
    /// Returns the content without the header.
    fn content(&self) -> &[u8];
}

/// Whether a sender must include an IE.
pub trait Presence: Copy + Eq + Debug {
    /// The presence of an optional IE.
    const OPTIONAL: Self;
    /// Returns `true` if a sender always includes the IE.
    fn is_mandatory(self) -> bool;
    /// Orders presences from the strongest (lowest) to the weakest.
    fn rank(self) -> u8;
}

/// An interface, or a set of interfaces.
pub trait Interfaces: Copy + Eq + Debug {
    /// The empty set.
    const NONE: Self;
    /// Returns `true` if the sets have an interface in common.
    fn has(self, other: Self) -> bool;
    /// Returns `true` if this set contains all of `other`.
    fn covers(self, other: Self) -> bool;
    /// Returns the union of the sets.
    fn union(self, other: Self) -> Self;
    /// Returns each interface of the set.
    fn each(self) -> impl Iterator<Item = Self>;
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
    pub ie_type: P::Key,
    /// The rows of the specification that this row stands for, usually one.
    pub roles: &'static [Role<P>],
    /// The table of a grouped IE, if its content depends on the parent.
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
    pub presence: P::Presence,
    /// How often the IE may appear.
    pub repeat: Repeat,
    /// The interfaces that have the row.
    pub interfaces: P::Interfaces,
}

/// The table of a message or a grouped IE.
#[derive(Debug)]
pub struct Table<P: Protocol> {
    /// The number of the table in the specification.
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

/// The rules for a row on some interfaces. See [`Row::on`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct On<P: Protocol> {
    /// The weakest presence, or `None` if one of the interfaces lacks the row.
    pub presence: Option<P::Presence>,
    /// The minimum number of IEs.
    pub needed: usize,
    /// The maximum number of IEs.
    pub most: Repeat,
}

/// Returns how many IEs the roles allow together, `usize::MAX` for any number.
#[allow(dead_code)]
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
    pub fn on(&self, interfaces: P::Interfaces) -> Option<On<P>> {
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
pub fn on_roles<P: Protocol>(roles: &[Role<P>], interfaces: P::Interfaces) -> Option<On<P>> {
    if !roles.iter().any(|role| role.interfaces.has(interfaces)) {
        return None;
    }
    let rank = |presence: &P::Presence| presence.rank();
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
    pub fn row_of(&self, ie_type: P::Key) -> Option<&'static Row<P>> {
        let rows: &'static [Row<P>] = self.rows;
        rows.iter().find(|row| row.ie_type == ie_type)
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
/// A scope keeps this order only if it differs from the order of its table. It
/// lets a decoded message encode back to the same octets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placed<K> {
    /// The next value of the field with this key.
    Field(K),
    /// The next IE kept as octets.
    Raw,
}

/// What happened to an IE while decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placing {
    /// It was stored in its field.
    Placed,
    /// Its row already has the maximum number of values.
    Repeated,
    /// It does not decode as the type of its row.
    Malformed,
    /// The table has no row for it.
    Unexpected,
}

/// A message or a grouped IE. The [`table!`](crate::table) macro implements it.
pub trait Scope<'a>: Default {
    /// The protocol.
    type P: Protocol;
    /// Returns the table.
    fn table() -> &'static Table<Self::P>;
    /// Returns the index of the row for a key.
    fn position(ie_type: <Self::P as Protocol>::Key) -> Option<usize>;
    /// Whether decoding reserves the lists before it fills them.
    const PRESIZE: bool;
    /// Reserves the lists for the IEs in `octets`.
    fn presize(&mut self, octets: &[u8]);
    /// Decodes an IE into its field.
    fn place<'i, M: crate::fields::MakeOctets<'i, 'a>>(
        &mut self,
        ie_type: <Self::P as Protocol>::Key,
        body: &'i [u8],
    ) -> Placing;
    /// Writes value `nth` of a field. Returns `false` if there is none.
    fn emit(
        &self,
        ie_type: <Self::P as Protocol>::Key,
        nth: usize,
        out: &mut Vec<u8>,
    ) -> Result<bool, <Self::P as Protocol>::Error>;
    /// Returns the size of all IEs with their headers.
    fn encoded_len(&self) -> usize;
    /// Writes all fields in the order of the table.
    fn encode_fields(&self, out: &mut Vec<u8>) -> Result<(), <Self::P as Protocol>::Error>;
    /// Returns the heap memory in use, or 0 if the crate does not measure it.
    fn held(&self) -> usize {
        0
    }
    /// Returns the number of values of a field.
    fn count(&self, ie_type: <Self::P as Protocol>::Key) -> usize;
    /// Removes the values of a field.
    fn clear(&mut self, ie_type: <Self::P as Protocol>::Key);
    /// Returns `true` if `octets` decode as a value of the field.
    fn decodes(&self, ie_type: <Self::P as Protocol>::Key, octets: &[u8]) -> bool;
    /// Returns `true` if encoding and decoding the scope would give the same
    /// scope.
    fn plain(&self) -> bool;
    /// Returns `true` if there are no IEs.
    fn is_empty(&self) -> bool;
    /// Returns the IEs kept as octets.
    fn raw(&self) -> &[<Self::P as Protocol>::Raw<'a>];
    /// Returns the IEs kept as octets, to change them.
    fn raw_mut(&mut self) -> &mut Vec<<Self::P as Protocol>::Raw<'a>>;
    /// Returns the original order, or an empty slice if it is that of the
    /// table.
    fn order(&self) -> &[Placed<<Self::P as Protocol>::Key>];
    /// Returns the original order, to change it.
    fn order_mut(&mut self) -> &mut Vec<Placed<<Self::P as Protocol>::Key>>;
    /// Encodes the scope and decodes it again into an owned scope.
    ///
    /// Returns `None` if either step fails.
    fn reread(&self) -> Option<Self>;
}

/// The error of an accessor when a mandatory IE is missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Missing {
    /// The name of the message or grouped IE.
    pub scope: &'static str,
    /// The number of its table or clause.
    pub id: &'static str,
    /// The name of the missing IE.
    pub row: &'static str,
    /// Whether the table says that the IE is mandatory.
    pub mandatory: bool,
}

impl core::fmt::Display for Missing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let what = if self.id.contains('-') {
            "Table "
        } else {
            "§"
        };
        let mandatory = if self.mandatory { "mandatory " } else { "" };
        write!(
            f,
            "missing {mandatory}{} in {} ({what}{})",
            self.row, self.scope, self.id
        )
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

type Key<'a, S> = <<S as Scope<'a>>::P as Protocol>::Key;
type Error<'a, S> = <<S as Scope<'a>>::P as Protocol>::Error;
type Fault<'a, S> = <<S as Scope<'a>>::P as Protocol>::Fault;

/// Decodes a grouped IE into `slot`.
///
/// Returns `false` and leaves `slot` empty if the octets do not decode.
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
) -> Result<S, Fault<'a, S>> {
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
) -> Result<(), Fault<'a, S>> {
    if presizes::<S>(presize) {
        scope.presize(octets);
    }
    // Stays `None` while the IEs follow the order of the table.
    let mut order: Option<Vec<Placed<Key<'a, S>>>> = None;
    let mut last = (0, false);
    // A receiver uses the first IE of a row, even if it is empty or malformed.
    let mut kept_first: Vec<Key<'a, S>> = Vec::new();
    for ie in <S::P as Protocol>::ies(octets) {
        let (ie_type, body) = ie?;
        let placing = match !<S::P as Protocol>::placeable(ie_type, body) {
            true => Placing::Unexpected,
            false if kept_first.contains(&ie_type) => Placing::Repeated,
            false => scope.place::<M>(ie_type, body),
        };
        if unread(placing, body) && once::<S>(ie_type) && !kept_first.contains(&ie_type) {
            kept_first.push(ie_type);
        }
        let placed = match placing {
            Placing::Placed => Placed::Field(ie_type),
            _ => {
                scope
                    .raw_mut()
                    .push(<S::P as Protocol>::raw::<M>(ie_type, body));
                Placed::Raw
            }
        };
        if let Some(order) = &mut order {
            order.push(placed);
            continue;
        }
        let at = rank::<S>(ie_type, placed == Placed::Raw);
        if at >= last {
            last = at;
            continue;
        }
        // The first IE out of order: fill in the order of those before it.
        let raws = scope.raw();
        let before = match placed {
            Placed::Raw => &raws[..raws.len() - 1],
            Placed::Field(_) => raws,
        };
        let count = |ie_type| scope.count(ie_type) - usize::from(placed == Placed::Field(ie_type));
        let mut kept = in_table_order(S::table(), before, count);
        kept.push(placed);
        order = Some(kept);
    }
    *scope.order_mut() = order.unwrap_or_default();
    Ok(())
}

fn presizes<'a, S: Scope<'a>>(presize: bool) -> bool {
    presize && S::PRESIZE
}

fn unread(placing: Placing, body: &[u8]) -> bool {
    placing == Placing::Malformed || body.is_empty()
}

fn once<'a, S: Scope<'a>>(ie_type: Key<'a, S>) -> bool {
    S::table().row_of(ie_type).is_some_and(|row| !row.is_list())
}

// IEs kept as octets come after the values of their row; unknown IEs come last.
fn rank<'a, S: Scope<'a>>(ie_type: Key<'a, S>, kept: bool) -> (usize, bool) {
    (S::position(ie_type).unwrap_or(usize::MAX), kept)
}

fn in_table_order<P: Protocol>(
    table: &Table<P>,
    raws: &[P::Raw<'_>],
    count: impl Fn(P::Key) -> usize,
) -> Vec<Placed<P::Key>> {
    let kept = |ie_type: P::Key| raws.iter().filter(|ie| ie.key() == ie_type).count();
    let mut order = Vec::new();
    for row in table.rows {
        order.extend(core::iter::repeat_n(
            Placed::Field(row.ie_type),
            count(row.ie_type),
        ));
        order.extend(core::iter::repeat_n(Placed::Raw, kept(row.ie_type)));
    }
    let of_no_row = raws.iter().filter(|ie| table.row_of(ie.key()).is_none());
    order.extend(core::iter::repeat_n(Placed::Raw, of_no_row.count()));
    order
}

/// Sets the order of a scope, unless it is that of the table.
pub fn keep_order<'a, S: Scope<'a>>(scope: &mut S, order: Vec<Placed<Key<'a, S>>>) {
    let table = S::table();
    let ordered = in_table_order(table, scope.raw(), |ie_type| scope.count(ie_type));
    // The order must also be kept if the raw IEs are not grouped by row.
    let position = |ie: &<S::P as Protocol>::Raw<'a>| {
        table.rows.iter().position(|row| row.ie_type == ie.key())
    };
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

/// An entry of a row in the tree of a scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// A value, with its index in the field.
    Value(usize),
    /// An IE kept as octets, with its index in the raw IEs.
    Kept(usize),
}

/// Calls `each` for every entry of a row, in the order of the tree.
pub fn each_entry<'a, S: Scope<'a>>(scope: &S, ie_type: Key<'a, S>, mut each: impl FnMut(Entry)) {
    let (raws, count) = (scope.raw(), scope.count(ie_type));
    let (mut values, mut kept) = (0, 0);
    for placed in scope.order() {
        match *placed {
            Placed::Field(of) if of == ie_type && values < count => {
                each(Entry::Value(values));
                values += 1;
            }
            Placed::Raw => {
                if raws.get(kept).is_some_and(|ie| ie.key() == ie_type) {
                    each(Entry::Kept(kept));
                }
                kept += 1;
            }
            Placed::Field(_) => {}
        }
    }
    (values..count).for_each(|nth| each(Entry::Value(nth)));
    for (at, ie) in raws.iter().enumerate().skip(kept) {
        if ie.key() == ie_type {
            each(Entry::Kept(at));
        }
    }
}

/// Returns the index of value `nth` in the tree.
///
/// It differs from `nth` if the row has IEs kept as octets.
pub fn place<'a, S: Scope<'a>>(scope: &S, ie_type: Key<'a, S>, nth: usize) -> usize {
    let kept = scope.raw().iter().any(|ie| ie.key() == ie_type);
    match S::table().row_of(ie_type).filter(|_| kept) {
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

/// Returns the index in the tree of each IE kept as octets.
///
/// This is `None` for an unknown IE, and for the only entry of a row that is not a
/// list.
pub fn kept_positions<'a, S: Scope<'a>>(scope: &S) -> Vec<Option<usize>> {
    let raws = scope.raw();
    let mut positions = alloc::vec![None; raws.len()];
    let kept = |row: &&Row<S::P>| raws.iter().any(|ie| ie.key() == row.ie_type);
    for row in S::table().rows.iter().filter(kept) {
        let mut of_row = Vec::new();
        let entries = positions_of(scope, row, |entry, position| {
            if let Entry::Kept(at) = entry {
                of_row.push((at, position));
            }
        });
        let listed = row.is_list() || entries > 1;
        for (at, position) in of_row {
            positions[at] = listed.then_some(position);
        }
    }
    positions
}

fn positions_of<'a, S: Scope<'a>>(
    scope: &S,
    row: &Row<S::P>,
    mut each: impl FnMut(Entry, usize),
) -> usize {
    let mut entries = 0;
    each_entry(scope, row.ie_type, |entry| {
        each(entry, entries);
        entries += 1;
    });
    entries
}

/// The maximum number of rows in a table.
pub const MAX_ROWS: usize = 128;

/// Writes the IEs of a scope.
///
/// They are written in their original order, if the scope has one. Otherwise
/// they follow the table: the values of each row, its IEs kept as octets, and
/// the unknown IEs last.
pub fn encode_scope<'a, S: Scope<'a>>(scope: &S, out: &mut Vec<u8>) -> Result<(), Error<'a, S>> {
    let order = scope.order();
    let table = S::table();
    if order.is_empty() {
        let raws = scope.raw();
        let of_row = |ie: &&<S::P as Protocol>::Raw<'a>| table.row_of(ie.key()).is_some();
        match raws.iter().any(|ie| of_row(&ie)) {
            false => scope.encode_fields(out)?,
            true => {
                for row in table.rows {
                    let mut nth = 0;
                    while scope.emit(row.ie_type, nth, out)? {
                        nth += 1;
                    }
                    for ie in raws.iter().filter(|ie| ie.key() == row.ie_type) {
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
    // Values beyond these counts were added after decoding.
    let mut ordered = [0u16; MAX_ROWS];
    for placed in order {
        if let Placed::Field(ie_type) = placed
            && let Some(at) = S::position(*ie_type)
        {
            ordered[at] = ordered[at].saturating_add(1);
        }
    }
    let mut next_added = 0;
    let mut emit_added = |before: usize, out: &mut Vec<u8>| -> Result<(), Error<'a, S>> {
        while next_added < table.rows.len() && next_added < before {
            let ie_type = table.rows[next_added].ie_type;
            let mut nth = usize::from(ordered[next_added]);
            while scope.emit(ie_type, nth, out)? {
                nth += 1;
            }
            next_added += 1;
        }
        Ok(())
    };
    let mut emitted = [0u16; MAX_ROWS];
    let mut raw = scope.raw().iter();
    for placed in order {
        match placed {
            Placed::Field(ie_type) => {
                let at = S::position(*ie_type).unwrap_or(table.rows.len());
                emit_added(at, out)?;
                scope.emit(*ie_type, usize::from(emitted[at]), out)?;
                emitted[at] = emitted[at].saturating_add(1);
            }
            Placed::Raw => {
                if let Some(ie) = raw.next() {
                    ie.encode(out)?;
                }
            }
        }
    }
    emit_added(usize::MAX, out)?;
    for ie in raw {
        ie.encode(out)?;
    }
    Ok(())
}
