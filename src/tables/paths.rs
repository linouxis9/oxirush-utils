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

//! The trees of the scopes of a protocol and the paths of the tree of its messages, which
//! `select` reads and `set` edits.
//!
//! A scope is an object whose members are its IEs by the names of its table, in the order
//! of the table; a row that is a list is a list, in the order of the wire. A path writes a
//! `/` of a name `~1`, as a JSON pointer does. An IE that the scope keeps as octets is
//! `{"octets": ...}` under the name of its row, of its type, or its number, with the
//! members that the protocol gives it.
//!
//! A tree is the message in the order of its tables: a message whose IEs came in another
//! order has the same tree as one in the order of its tables, and from any tree, in
//! whatever order its rows are written, the scope encodes the latter. The octets keep the
//! order of the wire: decoding and encoding them is byte-exact.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use crate::tree::{
    self, Absent, Edit, ErrorKind, Map, Next, Place, Reading, Refused, Root, Step, Takes, Value,
};

use super::{
    Entry, FieldValues, Form, IeTypeInfo, MessageTypeInfo, Placed, Protocol, Raw, RegistryTree,
    Row, Scope, Table, each_entry, keep_order,
};

/// The key of an IE of a scope's protocol.
type Key<'a, S> = <<S as Scope<'a>>::P as Protocol>::Key;

/// What a protocol gives the trees and the paths of its messages.
pub trait TreeProtocol: RegistryTree {
    /// The name that a path gives the IEs of a message: `pfcp` for `/pfcp`.
    const ROOT: &'static str;
    /// The members of the tree of a message.
    const MESSAGE_MEMBERS: &'static [&'static str];
    /// The fields of the header in the tree of a message.
    const HEADER_MEMBERS: &'static [&'static str];
    /// What an IE that a scope keeps as its octets takes, and each entry of a list of them.
    const KEPT: &'static Takes;
    /// Whether the key of an IE is its type alone: the IEs of a type that a row has then go
    /// by the name of the row, which a name of the type is refused for. A protocol whose
    /// key has more (an instance) refuses an IE written under the name of its type whose
    /// key is a row's, once it is read.
    const BY_TYPE: bool = true;
    /// Whether the tree of a scope writes its rows in the order of the wire, each where
    /// its first IE is, and a scope read from a tree keeps the order that the tree writes:
    /// of a protocol whose senders write the IEs of a scope in orders of their own, whose
    /// trees then encode back to their octets. Otherwise a tree is in the order of the
    /// table, and a scope read from it encodes in that order.
    const WIRE_ORDER: bool = false;
    /// Its IE types, in the order of their numbers.
    fn ie_types() -> &'static [IeTypeInfo<Self>];
    /// Its message types.
    fn message_types() -> &'static [MessageTypeInfo<Self>];
    /// The IE type of a key.
    fn ie_type(key: Self::Key) -> u16;
    /// The key of an IE of `ie_type` of no row, as a path names it by its type.
    fn key_of(ie_type: u16) -> Self::Key;
    /// Whether an IE of `ie_type` may hold a key, at any depth: its tree is read as a
    /// secret.
    fn holds_secret(ie_type: u16) -> bool;
    /// The name of an IE in the tree of a scope of `table`: the name of its row, of its
    /// type, or its number.
    fn tree_name(key: Self::Key, table: Option<&Table<Self>>) -> String;
    /// The tree of an IE that a scope keeps as octets.
    fn raw_tree(ie: &Self::Raw<'_>) -> Value;
    /// The IE of `ie_type` that a scope keeps as octets, from its tree.
    fn read_raw<'a>(
        ie_type: u16,
        value: &Value,
        reading: &mut Reading,
    ) -> Result<Self::Raw<'a>, Refused>;
}

/// The row of a table at a path and the IE type of its IEs, as [`row_at`] gives them.
pub type RowAt<P> = Option<(&'static Row<P>, &'static IeTypeInfo<P>)>;

/// The IE type of `ie_type` of the protocol.
fn info<P: TreeProtocol>(ie_type: u16) -> Option<&'static IeTypeInfo<P>> {
    let types = P::ie_types();
    types
        .binary_search_by_key(&ie_type, |info| info.ie_type)
        .ok()
        .map(|at| &types[at])
}

/// The row of `table` of `ie_type`, of any instance.
fn row_of_type<P: TreeProtocol>(table: &Table<P>, ie_type: u16) -> Option<&'static Row<P>> {
    let rows: &'static [Row<P>] = table.rows;
    rows.iter().find(|row| P::ie_type(row.ie_type) == ie_type)
}

/// Whether `name` is a field of the header of a message.
fn is_header_field<P: TreeProtocol>(name: &str) -> bool {
    P::HEADER_MEMBERS
        .iter()
        .any(|field| tree::same_name(field, name))
}

/// The tree hook of a scope, which the table macro writes.
pub trait TreeScope<'a>: Scope<'a> {
    /// The tree of the `nth` value of the field of `ie_type`.
    fn field_tree(&self, ie_type: Key<'a, Self>, nth: usize) -> Option<Value>;
    /// Read a value of the field of `ie_type` from its tree, and add it to the field.
    fn read_field(
        &mut self,
        ie_type: Key<'a, Self>,
        value: &Value,
        reading: &mut Reading,
    ) -> Result<(), Refused>;
}

/// The tree of the `nth` value of a field.
pub fn field_tree<T: tree::Tree, F: FieldValues<T>>(field: &F, nth: usize) -> Option<Value> {
    field.values().get(nth).map(tree::Tree::to_tree)
}

/// Read a value of a field from its tree, and add it to the field.
pub fn read_field<T: tree::Tree, F: FieldValues<T>>(
    field: &mut F,
    value: &Value,
    reading: &mut Reading,
) -> Result<(), Refused> {
    field.add(T::from_tree(value, reading)?);
    Ok(())
}

/// Put `value` under `name`: a list for a row that is a list, and for an IE that is
/// there more times than its row allows.
fn put(members: &mut Map, name: Cow<'static, str>, list: bool, value: Value) {
    match members.get_mut(&name) {
        Some(Value::Array(entries)) => entries.push(value),
        Some(single) => {
            let first = core::mem::take(single);
            *single = Value::Array(alloc::vec![first, value]);
        }
        None => {
            let value = if list {
                Value::Array(alloc::vec![value])
            } else {
                value
            };
            members.insert(name, value);
        }
    }
}

/// The tree of a scope, in the order of its table. The values of a row, and the IEs of
/// its type that the scope keeps as octets, keep the order of the wire among themselves
/// among themselves; the IEs of no row come last, in the order of the wire.
pub fn scope_to_tree<'a, P: TreeProtocol, S: TreeScope<'a> + Scope<'a, P = P>>(scope: &S) -> Value {
    let table = S::table();
    let raws = scope.raw();
    let mut members = Map::new();
    for row in table.rows {
        let list = row.is_list();
        each_entry(scope, row.ie_type, |entry| {
            let value = match entry {
                Entry::Value(nth) => scope.field_tree(row.ie_type, nth),
                Entry::Kept(at) => Some(P::raw_tree(&raws[at])),
            };
            if let Some(value) = value {
                put(&mut members, row.name.into(), list, value);
            }
        });
    }
    for ie in raws.iter().filter(|ie| table.row_of(ie.key()).is_none()) {
        put(
            &mut members,
            P::tree_name(ie.key(), Some(table)).into(),
            false,
            P::raw_tree(ie),
        );
    }
    if P::WIRE_ORDER && !scope.order().is_empty() {
        return Value::Object(in_wire_order::<P, S>(scope, members));
    }
    Value::Object(members)
}

/// The members of the tree of a scope in the order of the wire: each where its first IE
/// is.
#[cold]
fn in_wire_order<'a, P: TreeProtocol, S: Scope<'a, P = P>>(scope: &S, members: Map) -> Map {
    let table = S::table();
    let raws = scope.raw();
    let mut names: Vec<Cow<'static, str>> = Vec::new();
    let mut kept = 0;
    for placed in scope.order() {
        let key = match placed {
            Placed::Field(key) => *key,
            Placed::Raw => {
                let Some(ie) = raws.get(kept) else { continue };
                kept += 1;
                ie.key()
            }
        };
        let name: Cow<'static, str> = match table.row_of(key) {
            Some(row) => row.name.into(),
            None => P::tree_name(key, Some(table)).into(),
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    let mut rest: Vec<(Cow<'static, str>, Value)> = members.into_iter().collect();
    let mut ordered = Map::new();
    for name in names {
        if let Some(at) = rest.iter().position(|(written, _)| *written == name) {
            let (name, value) = rest.remove(at);
            ordered.push(name, value);
        }
    }
    for (name, value) in rest {
        ordered.push(name, value);
    }
    ordered
}

/// Whether an entry is written as octets.
fn is_octets(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|members| tree::member(members, "octets").is_some())
}

/// What a reading names an IE of no row by: the name of its type, or `IE` for a type of
/// no release.
fn label_of<P: TreeProtocol>(ie_type: u16) -> &'static str {
    info::<P>(ie_type).map_or("IE", |info| info.name)
}

/// The error of `from_value` of a message in `tree`, at the path of the place that it
/// refuses, which [`select`] takes: each name as the tree writes it, a `/` of it as `~1`,
/// and the protocol's root (`/pfcp`) for the IEs of the message. A reading names what it
/// reads by the names of the types, joined by `/`, which are matched with the names of the
/// tree one by one.
pub fn located<P: TreeProtocol>(tree: &Value, error: tree::Error) -> tree::Error {
    let mut path = String::new();
    let (mut place, mut rest) = (Some(tree), error.at());
    while !rest.is_empty() {
        // The longest of the names that the rest starts with, that the place has.
        let ends = rest
            .match_indices('/')
            .map(|(end, _)| end)
            .chain([rest.len()]);
        let named = |end: usize| -> Option<(String, &Value)> {
            let label = &rest[..end];
            match place? {
                Value::Object(members) => members
                    .iter()
                    .find(|(name, _)| names::<P>(name, label))
                    .map(|(name, held)| (String::from(name), held)),
                Value::Array(entries) => {
                    Some((label.into(), entries.get(label.parse::<usize>().ok()?)?))
                }
                _ => None,
            }
        };
        let found = ends
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .find_map(|end| Some((end, named(end)?)));
        let Some((end, (name, held))) = found else {
            // What the tree does not have, as a member that is missing: the names as read.
            for name in rest.split('/') {
                path.push('/');
                path.push_str(&tree::escape(name));
            }
            break;
        };
        match path.is_empty() && tree::same_name(&name, "ies") {
            true => {
                path.push('/');
                path.push_str(P::ROOT);
            }
            false => {
                path.push('/');
                path.push_str(&tree::escape(&name));
            }
        }
        place = Some(held);
        rest = rest[end..].strip_prefix('/').unwrap_or_default();
    }
    tree::Error::new(error.kind(), path, error.reason())
}

/// Whether the member `name` of a tree is what a reading names `label`: the same name, or
/// an IE of no row by its number or the name of its type.
fn names<P: TreeProtocol>(name: &str, label: &str) -> bool {
    tree::same_name(name, label)
        || type_of_name::<P>(name).is_some_and(|ie_type| label_of::<P>(ie_type) == label)
}

/// The IE type that a name is, where its scope has no row of that name: the name of an IE
/// type of the table of IE types, or a number.
fn type_of_name<P: TreeProtocol>(name: &str) -> Option<u16> {
    if let Ok(number) = name.parse::<u16>() {
        return Some(number);
    }
    P::ie_types()
        .iter()
        .find(|info| tree::same_name(info.name, name))
        .map(|info| info.ie_type)
}

/// A scope from its tree, which encodes in the order of its table whatever the order in
/// which the tree writes its rows: the values of a row, and the IEs of its type written
/// as octets, in the order written; the IEs of no row last.
pub fn scope_from_tree<'a, P: TreeProtocol, S: TreeScope<'a> + Scope<'a, P = P>>(
    value: &Value,
    reading: &mut Reading,
) -> Result<S, Refused> {
    let Some(members) = value.as_object() else {
        return Err(reading.mismatch("an object of IEs", value));
    };
    let table = S::table();
    let names: Vec<&str> = table.rows.iter().map(|row| row.name).collect();
    let mut scope = S::default();
    // Each IE where its row puts it: the position of the row, or after them all.
    let mut placed: Vec<(usize, Placed<P::Key>)> = Vec::new();
    let mut kept: Vec<(usize, P::Raw<'a>)> = Vec::new();
    let mut rows_written: Vec<(usize, &str)> = Vec::new();
    for (index, (written, held)) in members.iter().enumerate() {
        let (at, ie_type) = written_ie::<P>(table, &names, written, &mut rows_written, reading)?;
        let row = at.map(|at| &table.rows[at]);
        let octets = match held {
            Value::Array(entries) => entries.iter().all(is_octets),
            held => is_octets(held),
        };
        let label = row.map_or_else(|| label_of::<P>(ie_type), |row| row.name);
        let read = reading.within(label, held, |held, reading| {
            if row.is_none() && !octets {
                let why = alloc::format!(
                    "{written:?} is an IE of no row of {}, which is written by its octets: {{\"octets\": ...}}",
                    table.name
                );
                return Err(reading.refuse(ErrorKind::Value, why));
            }
            // An IE that may hold a key, at any depth, is read as a secret: a refusal
            // shows nothing that is written of it.
            match P::holds_secret(ie_type) {
                true => reading.secret(|reading| read_ies(&mut scope, row, ie_type, held, reading)),
                false => read_ies(&mut scope, row, ie_type, held, reading),
            }
        })?;
        // Where the tree writes it, of a protocol that keeps the order of the tree.
        let position = match P::WIRE_ORDER {
            true => index,
            false => at.unwrap_or(usize::MAX),
        };
        for ie in read {
            match ie {
                Some(ie) => {
                    kept.push((position, ie));
                    placed.push((position, Placed::Raw));
                }
                None => {
                    if let Some(row) = row {
                        placed.push((position, Placed::Field(row.ie_type)));
                    }
                }
            }
        }
    }
    // The order of the table; within a row, and after the rows, the order written.
    placed.sort_by_key(|(position, _)| *position);
    kept.sort_by_key(|(position, _)| *position);
    scope.raw_mut().extend(kept.into_iter().map(|(_, ie)| ie));
    keep_order(
        &mut scope,
        placed.into_iter().map(|(_, placed)| placed).collect(),
    );
    Ok(scope)
}

/// The row, by its position, and the IE type that a name of the tree of a scope writes:
/// the name of a row, written once, or of an IE type of no row, or its number.
fn written_ie<'w, P: TreeProtocol>(
    table: &Table<P>,
    names: &[&str],
    written: &'w str,
    rows_written: &mut Vec<(usize, &'w str)>,
    reading: &mut Reading,
) -> Result<(Option<usize>, u16), Refused> {
    let at = tree::named(names, written);
    let Some(ie_type) = at
        .map(|at| P::ie_type(table.rows[at].ie_type))
        .or_else(|| type_of_name::<P>(written))
    else {
        return Err(reading.refuse(
            ErrorKind::NoSuchMember,
            no_such_ie::<P>(table, names, written),
        ));
    };
    match at {
        Some(at) => {
            if let Some((_, before)) = rows_written.iter().find(|(row, _)| *row == at) {
                let row = table.rows[at].name;
                let why = alloc::format!("{written:?} and {before:?} are both the row {row}");
                return Err(reading.refuse(ErrorKind::Value, why));
            }
            rows_written.push((at, written));
        }
        None if P::BY_TYPE => {
            if let Some(row) = row_of_type::<P>(table, ie_type) {
                let why = alloc::format!(
                    "{written:?} is the IE type of the row {}, which goes by its name",
                    row.name
                );
                return Err(reading.refuse(ErrorKind::NoSuchMember, why));
            }
        }
        None => {}
    }
    Ok((at, ie_type))
}

/// The IEs that a tree writes under the name of `row`, or of an IE type of no row, in the
/// order written: `None` for a value, which the scope takes, and the IEs written as octets.
fn read_ies<'a, P: TreeProtocol, S: TreeScope<'a> + Scope<'a, P = P>>(
    scope: &mut S,
    row: Option<&Row<P>>,
    ie_type: u16,
    held: &Value,
    reading: &mut Reading,
) -> Result<Vec<Option<P::Raw<'a>>>, Refused> {
    let list = row.is_some_and(Row::is_list);
    let mut read = Vec::new();
    let mut entry = |value: &Value, reading: &mut Reading| -> Result<(), Refused> {
        if is_octets(value) || row.is_none() {
            let raw = P::read_raw(ie_type, value, reading)?;
            if row.is_none()
                && let Some(row) = S::table().rows.iter().find(|row| row.ie_type == raw.key())
            {
                let why = alloc::format!(
                    "its key is that of the row {}, which goes by its name",
                    row.name
                );
                return Err(reading.refuse(ErrorKind::Value, why));
            }
            read.push(Some(raw));
            return Ok(());
        }
        // A row that is there once has one value; the IEs of its type that the scope keeps
        // as octets come before or after it.
        if !list && read.iter().any(Option::is_none) {
            return Err(reading.refuse(
                ErrorKind::Value,
                "its table has it once: a repetition is written by its octets",
            ));
        }
        if let Some(row) = row {
            scope.read_field(row.ie_type, value, reading)?;
        }
        read.push(None);
        Ok(())
    };
    match held {
        Value::Array(_) => {
            reading.list(held, &mut entry)?;
        }
        _ if list => return Err(reading.mismatch("a list", held)),
        single => entry(single, reading)?,
    }
    Ok(read)
}

/// Why a name is no IE of a table: the nearest names, or the row whose role it is.
fn no_such_ie<P: TreeProtocol>(table: &Table<P>, names: &[&str], written: &str) -> String {
    if let Some(row) = table.rows.iter().find(|row| {
        row.roles
            .iter()
            .any(|role| tree::same_name(role.name, written))
    }) {
        return alloc::format!(
            "{written:?} is a row that the wire does not tell apart from the others of {}: they are written as {}",
            row.name,
            row.name
        );
    }
    let near = tree::nearest(names, written, 3);
    alloc::format!(
        "{written:?} is no IE of {}{}",
        table.name,
        if near.is_empty() {
            String::new()
        } else {
            alloc::format!(": the nearest are {}", near.join(", "))
        }
    )
}

/// What the tree of the field `name` of a value of `info` may hold below it.
fn below_member<P: TreeProtocol>(info: &IeTypeInfo<P>, name: &str) -> &'static Takes {
    (info.takes())
        .and_then(|takes| takes.member(name))
        .unwrap_or(&Takes::Octets(None))
}

/// The rules of the paths of a protocol, which `select` and `set` share: its root is short for
/// the IEs of the message, and each segment is checked against the tables and the members
/// of the trees of the values (`IeTypeInfo::members`), then the tree is walked by the
/// plain rule. A row that a scope lacks, an IE of no row by its number or the name of its
/// type, and a member that a value lacks, select nothing, where another name is an error;
/// below what is not there, nothing is selected, whatever the path names. A value or a
/// field that its tree writes as a scalar has the member that the scalar is, and the
/// others of its object, which select nothing; `set` writes the object to give one of them
/// a value.
pub struct Paths<P>(core::marker::PhantomData<P>);

impl<P> Paths<P> {
    /// The rules of the paths of `P`.
    pub const fn new() -> Self {
        Self(core::marker::PhantomData)
    }
}

impl<P> Clone for Paths<P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P> Copy for Paths<P> {}

impl<P> Default for Paths<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P> core::fmt::Debug for Paths<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str("Paths")
    }
}

/// What [`Paths`] knows of a place of the tree of a message: the tables of the IEs that it
/// holds, or the members of the value that it is.
pub enum Of<P: Protocol + 'static> {
    /// Nothing: a place of the plain rule.
    Nothing,
    /// A message.
    Message(&'static MessageTypeInfo<P>),
    /// The header of a message: its fields, which are scalars.
    Header,
    /// The IEs of a message or of a grouped IE, of the table of their place.
    Ies(&'static Table<P>),
    /// The values of a row, as a row that is a list has them, and one that is there more
    /// times than it allows.
    List(&'static Row<P>),
    /// A value of an IE type that is no grouped IE: the members that its tree may have.
    Value(&'static IeTypeInfo<P>),
    /// A field of a value, or of the header, an entry of a list of them, or a member of a
    /// field: what its tree may hold below it.
    Takes(&'static Takes),
}

impl<P: Protocol> Clone for Of<P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: Protocol> Copy for Of<P> {}

// A derived Default would bound `P`.
#[allow(clippy::derivable_impls)]
impl<P: Protocol> Default for Of<P> {
    fn default() -> Self {
        Self::Nothing
    }
}

impl<P: TreeProtocol> core::fmt::Debug for Of<P> {
    /// The names of the tables and the types, not their rows.
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match self {
            Self::Nothing => f.write_str("Nothing"),
            Self::Message(info) => f.debug_tuple("Message").field(&info.name()).finish(),
            Self::Header => f.write_str("Header"),
            Self::Ies(table) => f.debug_tuple("Ies").field(&table.id).finish(),
            Self::List(row) => f.debug_tuple("List").field(&row.name).finish(),
            Self::Value(info) => f.debug_tuple("Value").field(&info.name).finish(),
            Self::Takes(takes) => f.debug_tuple("Takes").field(takes).finish(),
        }
    }
}

/// The row of `name` of `table`, as the tree names it.
fn row_named<P: TreeProtocol>(table: &'static Table<P>, name: &str) -> Option<&'static Row<P>> {
    table
        .rows
        .iter()
        .find(|row| tree::same_name(row.name, name))
}

/// What `value` is, of a row: the list of its values, or its value.
fn of_row<P: TreeProtocol>(row: &'static Row<P>, value: Option<&Value>) -> Of<P> {
    match value.map_or(row.is_list(), Value::is_array) {
        true => Of::List(row),
        false => of_value::<P>(row, value),
    }
}

/// What `value` is, of a row: the IEs of a grouped IE, of the table of its place, or a
/// value with the flags and fields of its figure. An IE that the scope keeps as its octets
/// has none of them.
fn of_value<P: TreeProtocol>(row: &'static Row<P>, value: Option<&Value>) -> Of<P> {
    let Some(info) = info::<P>(P::ie_type(row.ie_type)) else {
        return Of::Nothing;
    };
    match row.content {
        _ if value.is_some_and(is_octets) => Of::Takes(P::KEPT),
        Some(table) => Of::Ies(table),
        None => Of::Value(info),
    }
}

/// The IE type of no row of `table` that `name` writes, as [`scope_from_tree`] reads it:
/// its number, or the name of its type.
fn of_no_row<P: TreeProtocol>(table: &Table<P>, name: &str) -> Option<u16> {
    let ie_type = type_of_name::<P>(name)?;
    row_of_type::<P>(table, ie_type)
        .is_none()
        .then_some(ie_type)
}

impl<P: TreeProtocol> Paths<P> {
    /// At a value or a field that its tree writes as a scalar: the member that the scalar
    /// is selects it, another member of its object selects nothing, or, for an edit, has
    /// the scalar opened into its object, with the scalar as its member, and another name
    /// is none, in the words of the reading of a message from its tree.
    fn at_scalar<'v>(
        &self,
        place: &Place<'v, Of<P>>,
        scalar: &Value,
        segment: &str,
        next: &mut Next<'v, Of<P>>,
    ) -> Result<Step<Of<P>>, tree::Error> {
        let of = *place.shape();
        let (is, member) = match of {
            Of::Value(info) => {
                let known = info
                    .members
                    .iter()
                    .any(|member| tree::same_name(member, segment));
                (info.scalar, known.then(|| below_member::<P>(info, segment)))
            }
            Of::Takes(takes) if takes.is_object() => (takes.scalar(), takes.member(segment)),
            _ => return Ok(Step::Plain),
        };
        let Some(member) = member else {
            let reason = no_such_member::<P>(of, segment).unwrap_or_default();
            return Err(tree::Error::new(ErrorKind::NoSuchMember, "", reason));
        };
        if is.is_some_and(|is| tree::same_name(is, segment)) {
            next.stay(place, Of::Takes(member));
        } else if next.edit() == Some(Edit::Open) {
            let mut members = Map::new();
            if let Some(is) = is {
                members.insert(is.into(), scalar.clone());
            }
            next.open(place, Value::Object(members));
        }
        Ok(Step::Taken)
    }
}

impl<P: TreeProtocol> tree::Family for Paths<P> {
    type Shape = Of<P>;

    fn root(&self) -> Root<'_> {
        Root::new(P::ROOT, &["ies"], false)
    }

    /// What is not there selects nothing, whatever the path names below it: a row or a
    /// member that a value lacks, `null`, an entry past the end of a list. An edit has
    /// nothing to edit there: it opens the rows and the entries on its way (`room`), and
    /// writes a value that a message lacks whole. At a scalar, as `Paths::at_scalar` has
    /// it.
    fn step<'v>(
        &self,
        place: &Place<'v, Of<P>>,
        segment: &str,
        next: &mut Next<'v, Of<P>>,
    ) -> Result<Step<Of<P>>, tree::Error> {
        let shape = *place.shape();
        let list = place.value().is_some_and(Value::is_array);
        if next.edit() == Some(Edit::Open)
            && let Some(opened) = room::<P>(place.value(), shape, list, segment)
        {
            next.open(place, opened);
            return Ok(Step::Taken);
        }
        let Some(value) = place.value().filter(|value| !value.is_null()) else {
            if next.edit() != Some(Edit::Set) {
                return Ok(Step::Taken);
            }
            let reason = "the path goes on below what the tree does not have: a value that a \
                          message lacks is written whole";
            return Err(tree::Error::new(ErrorKind::NothingSelected, "", reason));
        };
        match shape {
            // An IE of no row, by its number or the name of its type: each member that
            // names it so, or the name that the tree prints, where `set` adds it.
            Of::Ies(table) if row_named::<P>(table, segment).is_none() => {
                let Some(ie_type) = of_no_row::<P>(table, segment) else {
                    return Ok(Step::Plain);
                };
                let mut found = false;
                for (written, value) in value.as_object().into_iter().flatten() {
                    if row_named::<P>(table, written).is_none()
                        && of_no_row::<P>(table, written) == Some(ie_type)
                    {
                        next.member(written, value, Of::Takes(P::KEPT));
                        found = true;
                    }
                }
                if !found {
                    let name = P::tree_name(P::key_of(ie_type), Some(table));
                    next.absent(&name, Of::Nothing);
                }
                Ok(Step::Taken)
            }
            _ if !value.is_object() && !value.is_array() => {
                self.at_scalar(place, value, segment, next)
            }
            _ => Ok(Step::Plain),
        }
    }

    /// The message of the name that the tree says: a message type of no table, which the
    /// tree says by its number, has its IEs as octets.
    fn start(&self, tree: &Value, _rooted: bool) -> Of<P> {
        let name = tree
            .as_object()
            .and_then(|members| tree::member(members, "message"))
            .and_then(|(_, kind)| kind.as_str());
        let info = name.and_then(|name| {
            P::message_types()
                .iter()
                .find(|info| tree::same_name(info.name(), name))
        });
        info.map_or(Of::Nothing, Of::Message)
    }

    fn member(&self, shape: &Of<P>, name: &str, value: Option<&Value>) -> Of<P> {
        if let Of::Ies(table) = *shape
            && let Some(row) = row_named::<P>(table, name)
        {
            return of_row::<P>(row, value);
        }
        match *shape {
            Of::Message(info) if tree::same_name(name, "ies") => Of::Ies(info.table),
            Of::Message(_) if tree::same_name(name, "header") => Of::Header,
            // The name of the message and the fields of the header are scalars.
            Of::Message(_) => Of::Takes(&Takes::Text),
            Of::Header if is_header_field::<P>(name) => Of::Takes(&Takes::Number(u64::MAX)),
            Of::Ies(_) => Of::Takes(P::KEPT),
            Of::Value(info)
                if info
                    .members
                    .iter()
                    .any(|member| tree::same_name(member, name)) =>
            {
                Of::Takes(below_member::<P>(info, name))
            }
            Of::Takes(takes) => takes.member(name).map_or(Of::Nothing, Of::Takes),
            _ => Of::Nothing,
        }
    }

    fn entry(&self, shape: &Of<P>, value: Option<&Value>) -> Of<P> {
        match *shape {
            Of::List(row) => of_value::<P>(row, value),
            // An entry of a list of a field is of the kind of the field.
            Of::Takes(Takes::List(entry)) => Of::Takes(entry),
            Of::Takes(takes) => Of::Takes(takes),
            _ => Of::Nothing,
        }
    }

    fn absent(&self, shape: &Of<P>, name: &str) -> Absent<Of<P>> {
        let there = match *shape {
            Of::Message(_) => P::MESSAGE_MEMBERS
                .iter()
                .any(|member| tree::same_name(member, name)),
            Of::Header => is_header_field::<P>(name),
            Of::Ies(table) => row_named::<P>(table, name).is_some(),
            Of::Value(info) => info
                .members
                .iter()
                .any(|member| tree::same_name(member, name)),
            Of::Takes(takes) => takes.member(name).is_some(),
            _ => false,
        };
        match (there, no_such_member::<P>(*shape, name)) {
            (true, _) => Absent::Optional(self.member(shape, name, None)),
            (false, Some(reason)) => {
                Absent::Refused(tree::Error::new(ErrorKind::NoSuchMember, "", reason))
            }
            (false, None) => Absent::Unknown,
        }
    }
}

/// Why `name` is nothing at a place of `of`, in the words of
/// the reading of a message from its tree: the row whose IE type it is, which
/// goes by its name, the nearest names of the table, or the members of the value. `None`
/// for a place that the paths know nothing of.
fn no_such_member<P: TreeProtocol>(of: Of<P>, name: &str) -> Option<String> {
    let members = |members: &[&str]| match members {
        [] => alloc::format!("{name:?} is not a member that its type has: it has none"),
        _ => alloc::format!(
            "{name:?} is not a member that its type has: it has {}",
            members.join(", ")
        ),
    };
    Some(match of {
        Of::Ies(table) => {
            if let Some(row) = type_of_name::<P>(name)
                .and_then(|ie_type| row_of_type::<P>(table, ie_type))
                .filter(|_| P::BY_TYPE)
            {
                return Some(alloc::format!(
                    "{name:?} is the IE type of the row {}, which goes by its name",
                    row.name
                ));
            }
            let names: Vec<&str> = table.rows.iter().map(|row| row.name).collect();
            no_such_ie::<P>(table, &names, name)
        }
        Of::Message(_) => members(P::MESSAGE_MEMBERS),
        Of::Header => members(P::HEADER_MEMBERS),
        Of::Value(info) => members(info.members),
        Of::Takes(takes) if takes.is_object() => members(&takes.names()),
        _ => return None,
    })
}

/// What an edit opens at a place so that `segment` goes into it: a list with one more
/// entry for the position of its length, empty, and a message without IEs or without a
/// header, or an object of IEs without the list or the grouped IE of the row, or with it
/// `null`, with them empty. `None` where the place has what the segment names, or is not there to open, as
/// its holder is opened first.
fn room<P: TreeProtocol>(
    value: Option<&Value>,
    of: Of<P>,
    list: bool,
    segment: &str,
) -> Option<Value> {
    let lacks = |members: &Map, name: &str| {
        tree::member(members, name).is_none_or(|(_, held)| held.is_null())
    };
    match (value?, of) {
        (Value::Array(entries), _) if list && tree::position(segment) == Some(entries.len()) => {
            // An IE is an object that the edit fills; a field, a value that it writes.
            let entry = match of {
                Of::List(_) => Value::Object(Map::new()),
                _ => Value::Null,
            };
            let mut grown = entries.clone();
            grown.push(entry);
            Some(Value::Array(grown))
        }
        (Value::Object(members), Of::Message(_)) => {
            let opened = ["ies", "header"].into_iter();
            let member = opened
                .filter(|member| lacks(members, member))
                .find(|member| tree::same_name(segment, member))?;
            let name = tree::member(members, member)
                .map_or(member.into(), |(name, _)| Cow::Owned(String::from(name)));
            let mut members = members.clone();
            members.insert(name, Value::Object(Map::new()));
            Some(Value::Object(members))
        }
        (Value::Object(members), Of::Ies(table)) if lacks(members, segment) => {
            let row = row_named::<P>(table, segment)?;
            let empty = match (row.is_list(), info::<P>(P::ie_type(row.ie_type))?.form) {
                (false, Form::Grouped) => Value::Object(Map::new()),
                (false, _) => return None,
                _ => Value::Array(Vec::new()),
            };
            let name = tree::member(members, segment)
                .map_or(row.name.into(), |(name, _)| Cow::Owned(String::from(name)));
            let mut members = members.clone();
            members.insert(name, empty);
            Some(Value::Object(members))
        }
        _ => None,
    }
}

/// The values at `path` in the tree of a message. A row of a table that a message or a
/// grouped IE lacks, an IE of no row by its number or the name of its type, as
/// the reading of a message from its tree reads it, and a member that a value
/// or the header lacks of those that its tree may have, select nothing; a name that is
/// none of them is an error. Below what is not there, and below an entry past the end of
/// a list, nothing is selected, whatever the path names: a misspelt name there is not
/// told. A value or a field whose tree is a scalar or an object takes the same names in
/// either form.
///
/// # Errors
///
/// Those of `oxirush_utils::tree::select_in`: `NoSuchMember` for a name that the value at
/// its place does not have and that its table or the members of its tree do not name
/// either.
pub fn select<'v, P: TreeProtocol>(
    tree: &'v Value,
    path: &str,
) -> Result<Vec<&'v Value>, tree::Error> {
    tree::select_in(&Paths::<P>::new(), tree, path)
}

/// The row of a table and the IE type of the IE at `path` in the tree of a message, or of
/// the list of them that a row is: the row that the tables of the message name at the
/// path, which the message may lack, as may the grouped IEs above it. `None` for a path of
/// the header, of a member of a value, or of an IE of no row.
///
///
/// # Errors
///
/// Those of [`select`].
pub fn row_at<P: TreeProtocol>(tree: &Value, path: &str) -> Result<RowAt<P>, tree::Error> {
    select::<P>(tree, path)?;
    let row = match tree::Family::start(&Paths::<P>::new(), tree, true) {
        Of::Message(info) => row_of_path::<P>(info.table, &tree::segments(path)?),
        _ => None,
    };
    Ok(row.and_then(|row| Some((row, info::<P>(P::ie_type(row.ie_type))?))))
}

/// The row that `segments` name from the message of `table`: of the IEs of the message,
/// the protocol's root or `/ies`, then a row of each table on the way, an entry of a list or `*` after
/// a row, and a row of the table of its place after a grouped IE.
fn row_of_path<P: TreeProtocol>(
    mut table: &'static Table<P>,
    segments: &[String],
) -> Option<&'static Row<P>> {
    let (ies, segments) = segments.split_first()?;
    if !tree::same_name(ies, P::ROOT) && !tree::same_name(ies, "ies") {
        return None;
    }
    let (mut row, mut entry): (Option<&'static Row<P>>, bool) = (None, false);
    for segment in segments {
        let entered = segment == "*" || tree::position(segment).is_some();
        match row {
            Some(_) if entered && !entry => entry = true,
            Some(at) => {
                table = at.content?;
                row = Some(row_named::<P>(table, segment)?);
                entry = false;
            }
            None => row = Some(row_named::<P>(table, segment)?),
        }
    }
    row
}

/// Give the place at `path` the value `value`: a path that [`select`] takes, with the rows
/// of grouped IEs and the lists that it lacks on the way added, an entry of a list at the
/// position of its length too. A member of the object of a value or a field that the tree
/// writes as a scalar writes the object, with the scalar as its member if it is one:
/// `{"value": "minute", "Spare": 8}` from `"minute"`. The tree is left as it was when the
/// edit fails.
///
/// A value that a message lacks is written whole: a path below it is refused
/// (`set(&mut tree, ".../Maximum Bitrate", tree!({"UL MBR": 5, "DL MBR": 6}))`). `set`
/// checks the names of the path, and not the value, which
/// the reading of a message from its tree reads.
///
/// # Errors
///
/// Those of `oxirush_utils::tree::set_in`: `NoSuchMember` for a name that [`select`]
/// refuses, the last of the path too, and `NothingSelected` for a path below what the tree
/// does not have.
pub fn set<P: TreeProtocol>(
    tree: &mut Value,
    path: &str,
    value: impl Into<Value>,
) -> Result<(), tree::Error> {
    let mut edited = tree.clone();
    tree::open_in(&Paths::<P>::new(), &mut edited, path)?;
    tree::set_in(&Paths::<P>::new(), &mut edited, path, value)?;
    *tree = edited;
    Ok(())
}
