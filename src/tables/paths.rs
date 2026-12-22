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

//! The JSON trees of messages, and paths into them.
//!
//! A scope is an object. Its members are the IEs, named as in its table and in
//! the order of the table. A row that may repeat is a list. An IE kept as
//! octets is `{"octets": ...}`, under the name of its row or type, or its
//! number.
//!
//! A path is a JSON pointer, so a `/` in a name is written `~1`.
//!
//! The tree does not keep the original order of the IEs, unless the protocol
//! asks for it with [`TreeProtocol::WIRE_ORDER`].

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;

use crate::tree::{
    self, Absent, AsPath, Edit, ErrorKind, Map, Next, Place, Reading, Refused, Root, Step, Takes,
    Value,
};

use super::registry::{holds_secret, ie_type_info};
use super::{
    Checking, Entry, FieldValues, Form, IeTypeInfo, Key as _, MessageTypeInfo, Messages, Placed,
    Protocol, Raw, RegistryTree, Row, Scope, Table, each_entry, keep_order,
};
use crate::fields::Copying;

type Key<'a, S> = <<S as Scope<'a>>::P as Protocol>::Key;

/// A protocol whose messages have a tree.
///
/// The defaults suit a message with the members `message`, `header` and `ies`.
pub trait TreeProtocol: RegistryTree + Messages + Checking {
    /// The members of the tree of a message.
    const MESSAGE_MEMBERS: &'static [&'static str] = &["message", "header", "ies"];
    /// The members of the tree of a header.
    const HEADER_MEMBERS: &'static [&'static str] = &[];
    /// Describes the tree of an IE kept as octets.
    const KEPT: &'static Takes = &Takes::Members(None, &[("octets", &Takes::Octets(None))]);
    /// Whether trees keep the original order of the IEs.
    ///
    /// If `false`, trees and the messages read from them use the order of the
    /// table.
    const WIRE_ORDER: bool = false;
    /// Returns the tree of an IE kept as octets.
    ///
    /// By default, this is `{"octets": ...}`.
    fn raw_tree(ie: &Self::Raw<'_>) -> Value {
        tree::alternative("octets", tree::octets(ie.content()))
    }
    /// Reads an IE kept as octets from its tree.
    fn read_raw<'a>(
        ie_type: u16,
        value: &Value,
        reading: &mut Reading,
    ) -> Result<Self::Raw<'a>, Refused> {
        let read = reading.members(value, &["octets"])?;
        let octets = reading.member(&read, "octets", |value, reading| reading.octets(value))?;
        let key = <Self::Key as super::Key>::of_type(ie_type);
        Ok(Raw::new_with::<Copying>(key, &octets))
    }
}

/// The row and the IE type at a path. See [`row_at`].
pub type RowAt<P> = Option<(&'static Row<P>, &'static IeTypeInfo<P>)>;

fn row_of_type<P: TreeProtocol>(table: &Table<P>, ie_type: u16) -> Option<&'static Row<P>> {
    let rows: &'static [Row<P>] = table.rows;
    rows.iter().find(|row| row.ie_type.ie_type() == ie_type)
}

fn is_header_field<P: TreeProtocol>(name: &str) -> bool {
    P::HEADER_MEMBERS
        .iter()
        .any(|field| tree::same_name(field, name))
}

/// A scope that has a tree. The [`table!`](crate::table) macro implements it.
pub trait TreeScope<'a>: Scope<'a> {
    /// Returns the tree of value `nth` of a field.
    fn field_tree(&self, ie_type: Key<'a, Self>, nth: usize) -> Option<Value>;
    /// Reads a value from its tree and adds it to its field.
    fn read_field(
        &mut self,
        ie_type: Key<'a, Self>,
        value: &Value,
        reading: &mut Reading,
    ) -> Result<(), Refused>;
}

/// Returns the tree of value `nth` of a field.
#[doc(hidden)]
pub fn field_tree<T: tree::Tree, F: FieldValues<T>>(field: &F, nth: usize) -> Option<Value> {
    field.values().get(nth).map(tree::Tree::to_tree)
}

/// Reads a value from its tree and adds it to a field.
#[doc(hidden)]
pub fn read_field<T: tree::Tree, F: FieldValues<T>>(
    field: &mut F,
    value: &Value,
    reading: &mut Reading,
) -> Result<(), Refused> {
    field.add(T::from_tree(value, reading)?);
    Ok(())
}

// An IE that repeats more often than its row allows is a list too.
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

/// Returns the tree of a scope.
///
/// Unknown IEs come last.
pub fn scope_to_tree<'a, P: TreeProtocol, S: TreeScope<'a> + Scope<'a, P = P>>(scope: &S) -> Value {
    let table = S::TABLE;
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
            P::ie_name(ie.key(), Some(table)).into(),
            false,
            P::raw_tree(ie),
        );
    }
    if P::WIRE_ORDER && !scope.order().is_empty() {
        return Value::Object(in_wire_order::<P, S>(scope, members));
    }
    Value::Object(members)
}

#[cold]
fn in_wire_order<'a, P: TreeProtocol, S: Scope<'a, P = P>>(scope: &S, members: Map) -> Map {
    let table = S::TABLE;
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
            None => P::ie_name(key, Some(table)).into(),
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

// Whether this is a grouped IE with members, whose IEs are read one by one.
fn read_by_ie<P: TreeProtocol>(ie_type: u16, held: &Value) -> bool {
    let members = |value: &Value| value.is_object() && !is_octets(value);
    ie_type_info::<P>(ie_type).is_some_and(|info| info.form == Form::Grouped)
        && match held {
            Value::Array(entries) => entries.iter().all(members),
            held => members(held),
        }
}

fn is_octets(value: &Value) -> bool {
    value
        .as_object()
        .is_some_and(|members| tree::member(members, "octets").is_some())
}

fn label_of<P: TreeProtocol>(ie_type: u16) -> &'static str {
    ie_type_info::<P>(ie_type).map_or("IE", |info| info.name)
}

/// Adds the full path to an error of [`tree::from_value`].
///
/// You can pass that path to [`select`].
pub fn located<P: TreeProtocol>(tree: &Value, error: tree::Error) -> tree::Error {
    let Ok(labels) = tree::segments(error.at()) else {
        return error;
    };
    let mut path = String::new();
    let mut place = Some(tree);
    for label in labels {
        let found = place.and_then(|place| match place {
            Value::Object(members) => members.iter().find(|(name, _)| names::<P>(name, &label)),
            Value::Array(entries) => {
                let entry = entries.get(label.parse::<usize>().ok()?)?;
                Some((label.as_str(), entry))
            }
            _ => None,
        });
        // The rest is not in the tree, such as a missing member.
        let name = found.map_or(label.as_str(), |(name, _)| name);
        path.push('/');
        match path.len() == 1 && found.is_some() && tree::same_name(name, "ies") {
            true => path.push_str(&P::ROOT[1..]),
            false => path.push_str(&tree::escape(name)),
        }
        place = found.map(|(_, held)| held);
    }
    error.moved(path)
}

fn names<P: TreeProtocol>(name: &str, label: &str) -> bool {
    tree::same_name(name, label)
        || type_of_name::<P>(name).is_some_and(|ie_type| label_of::<P>(ie_type) == label)
}

fn type_of_name<P: TreeProtocol>(name: &str) -> Option<u16> {
    if let Ok(number) = name.parse::<u16>() {
        return Some(number);
    }
    P::ie_types()
        .iter()
        .find(|info| tree::same_name(info.name, name))
        .map(|info| info.ie_type)
}

/// Reads a scope from its tree.
///
/// The IEs are encoded in the order of the table, whatever the order of the
/// tree. Unknown IEs come last. [`TreeProtocol::WIRE_ORDER`] changes this.
pub fn scope_from_tree<'a, P: TreeProtocol, S: TreeScope<'a> + Scope<'a, P = P>>(
    value: &Value,
    reading: &mut Reading,
) -> Result<S, Refused> {
    let Some(members) = value.as_object() else {
        return reading.secret_if(S::HOLDS_SECRET, |reading| {
            Err(reading.mismatch("an object of IEs", value))
        });
    };
    let table = S::TABLE;
    let names: Vec<&str> = table.rows.iter().map(|row| row.name).collect();
    let mut scope = S::default();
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
                    "expected {{\"octets\": ...}} for an IE that is not in {}",
                    table.name
                );
                return Err(reading.refuse(ErrorKind::Value, why));
            }
            // An error must not show a secret.
            let secret = P::holds_secret(ie_type)
                || !read_by_ie::<P>(ie_type, held) && holds_secret::<P>(ie_type);
            reading.secret_if(secret, |reading| {
                read_ies(&mut scope, row, ie_type, held, reading)
            })
        })?;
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
    // A stable sort: the entries of a row keep their order.
    placed.sort_by_key(|(position, _)| *position);
    kept.sort_by_key(|(position, _)| *position);
    scope.raw_mut().extend(kept.into_iter().map(|(_, ie)| ie));
    keep_order(
        &mut scope,
        placed.into_iter().map(|(_, placed)| placed).collect(),
    );
    Ok(scope)
}

fn written_ie<'w, P: TreeProtocol>(
    table: &Table<P>,
    names: &[&str],
    written: &'w str,
    rows_written: &mut Vec<(usize, &'w str)>,
    reading: &mut Reading,
) -> Result<(Option<usize>, u16), Refused> {
    let at = tree::named(names, written);
    let Some(ie_type) = at
        .map(|at| table.rows[at].ie_type.ie_type())
        .or_else(|| type_of_name::<P>(written))
    else {
        return Err(reading.refuse(
            ErrorKind::NoSuchMember,
            match reading.is_secret() {
                true => alloc::format!("unknown IE in {}", table.name),
                false => no_such_ie::<P>(table, names, written),
            },
        ));
    };
    match at {
        Some(at) => {
            if let Some((_, before)) = rows_written.iter().find(|(row, _)| *row == at) {
                let row = table.rows[at].name;
                let why =
                    alloc::format!("duplicate IE {row}, written as {before:?} and {written:?}");
                return Err(reading.refuse(ErrorKind::Value, why));
            }
            rows_written.push((at, written));
        }
        None if P::Key::BY_TYPE => {
            if let Some(row) = row_of_type::<P>(table, ie_type) {
                let why = alloc::format!(
                    "expected the name {}, found the IE type {written:?}",
                    row.name
                );
                return Err(reading.refuse(ErrorKind::NoSuchMember, why));
            }
        }
        None => {}
    }
    Ok((at, ie_type))
}

// `None` stands for a value, `Some` for an IE kept as octets.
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
                && let Some(row) = S::TABLE.rows.iter().find(|row| row.ie_type == raw.key())
            {
                let why = alloc::format!("expected the name {} for an IE of this type", row.name);
                return Err(reading.refuse(ErrorKind::Value, why));
            }
            read.push(Some(raw));
            return Ok(());
        }
        // A row that cannot repeat has one value, but may also have IEs kept as
        // octets.
        if !list && read.iter().any(Option::is_none) {
            return Err(reading.refuse(
                ErrorKind::Value,
                "expected one value, and {\"octets\": ...} for each repetition",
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

fn no_such_ie<P: TreeProtocol>(table: &Table<P>, names: &[&str], written: &str) -> String {
    if let Some(row) = table.rows.iter().find(|row| {
        row.roles
            .iter()
            .any(|role| tree::same_name(role.name, written))
    }) {
        return alloc::format!("expected the name {}, found its role {written:?}", row.name);
    }
    let near = tree::nearest(names, written, 3);
    alloc::format!(
        "unknown IE {written:?} in {}{}",
        table.name,
        if near.is_empty() {
            String::new()
        } else {
            alloc::format!(", expected a name such as {}", near.join(", "))
        }
    )
}

fn below_member<P: TreeProtocol>(info: &IeTypeInfo<P>, name: &str) -> &'static Takes {
    (info.takes())
        .and_then(|takes| takes.member(name))
        .unwrap_or(&Takes::Octets(None))
}

/// The path rules of a protocol, used by [`select`] and [`set`].
pub struct Paths<P>(core::marker::PhantomData<P>);

impl<P> Paths<P> {
    /// Creates the rules.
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

/// What a place in the tree of a message holds.
pub enum Of<P: Protocol + 'static> {
    /// A place without rules of its own.
    Nothing,
    /// A message.
    Message(&'static MessageTypeInfo<P>),
    /// The header of a message.
    Header,
    /// The IEs of a message or a grouped IE.
    Ies(&'static Table<P>),
    /// The values of a row.
    List(&'static Row<P>),
    /// A value.
    Value(&'static IeTypeInfo<P>),
    /// A field of a value or of the header.
    Takes(&'static Takes),
}

impl<P: Protocol> Clone for Of<P> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<P: Protocol> Copy for Of<P> {}

// `derive(Default)` would require `P: Default`.
#[allow(clippy::derivable_impls)]
impl<P: Protocol> Default for Of<P> {
    fn default() -> Self {
        Self::Nothing
    }
}

impl<P: TreeProtocol> core::fmt::Debug for Of<P> {
    /// Writes the names of the tables and types only.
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

fn row_named<P: TreeProtocol>(table: &'static Table<P>, name: &str) -> Option<&'static Row<P>> {
    table
        .rows
        .iter()
        .find(|row| tree::same_name(row.name, name))
}

fn of_row<P: TreeProtocol>(row: &'static Row<P>, value: Option<&Value>) -> Of<P> {
    match value.map_or(row.is_list(), Value::is_array) {
        true => Of::List(row),
        false => of_value::<P>(row, value),
    }
}

fn of_value<P: TreeProtocol>(row: &'static Row<P>, value: Option<&Value>) -> Of<P> {
    let Some(info) = ie_type_info::<P>(row.ie_type.ie_type()) else {
        return Of::Nothing;
    };
    match row.content {
        _ if value.is_some_and(is_octets) => Of::Takes(P::KEPT),
        Some(table) => Of::Ies(table),
        None => Of::Value(info),
    }
}

fn of_no_row<P: TreeProtocol>(table: &Table<P>, name: &str) -> Option<u16> {
    let ie_type = type_of_name::<P>(name)?;
    row_of_type::<P>(table, ie_type)
        .is_none()
        .then_some(ie_type)
}

impl<P: TreeProtocol> Paths<P> {
    // A path may name a member of a value that the tree shows as a scalar. An
    // edit turns the scalar into an object first.
    fn at_scalar<'v>(
        &self,
        place: &Place<'v, Of<P>>,
        scalar: &Value,
        segment: &str,
        next: &mut Next<'v, Of<P>>,
    ) -> Result<Step<Of<P>>, tree::Error> {
        let of = *place.shape();
        let (is, member) = match of {
            Of::Value(info) if !info.members.is_empty() => {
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
                members.insert(is, scalar.clone());
            }
            next.open(place, Value::Object(members));
        }
        Ok(Step::Taken)
    }
}

impl<P: TreeProtocol> tree::Family for Paths<P> {
    type Shape = Of<P>;

    fn root(&self) -> Root<'_> {
        Root::new(&P::ROOT[1..], &["ies"], false)
    }

    // A valid name that is absent selects nothing. An edit creates the rows on
    // its way.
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
            let reason = "the value is absent: set it whole, not one of its members";
            return Err(tree::Error::new(ErrorKind::NothingSelected, "", reason));
        };
        match shape {
            // An unknown IE, by its number or the name of its type.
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
                    let name = P::ie_name(P::Key::of_type(ie_type), Some(table));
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

    // A message of an unknown type has its IEs as octets.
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

// Uses the same words as reading a message from its tree.
fn no_such_member<P: TreeProtocol>(of: Of<P>, name: &str) -> Option<String> {
    let members = |members: &[&str]| tree::not_a_member(name, members);
    Some(match of {
        Of::Ies(table) => {
            if let Some(row) = type_of_name::<P>(name)
                .and_then(|ie_type| row_of_type::<P>(table, ie_type))
                .filter(|_| P::Key::BY_TYPE)
            {
                return Some(alloc::format!(
                    "expected the name {}, found the IE type {name:?}",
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

// Returns what an edit creates at a place, or `None` if nothing is missing
// there.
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
            let entry = match of {
                Of::List(row) if row.content.is_some() => Value::Object(Map::new()),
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
            let empty = match (
                row.is_list(),
                ie_type_info::<P>(row.ie_type.ie_type())?.form,
            ) {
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

/// Returns the values at `path` in the tree of a message.
///
/// An IE or a member that is valid but absent selects nothing. Names below it
/// are not checked.
///
/// An IE without a row is named by its number or the name of its type.
///
/// # Errors
///
/// Same as [`tree::select_in`].
pub fn select<'v, P: TreeProtocol>(
    tree: &'v Value,
    path: &(impl AsPath + ?Sized),
) -> Result<Vec<&'v Value>, tree::Error> {
    tree::select_in(&Paths::<P>::new(), tree, path)
}

/// Returns the row and the IE type at `path`, whether or not the message has
/// the IE.
///
/// Returns `None` for the header, a member of a value, or an IE without a row.
///
/// # Errors
///
/// Same as [`select`].
pub fn row_at<P: TreeProtocol>(
    tree: &Value,
    path: &(impl AsPath + ?Sized),
) -> Result<RowAt<P>, tree::Error> {
    let path = &*path.as_path()?;
    select::<P>(tree, path)?;
    let row = match tree::Family::start(&Paths::<P>::new(), tree, true) {
        Of::Message(info) => row_of_path::<P>(info.table, path.segments()),
        _ => None,
    };
    Ok(row.and_then(|row| Some((row, ie_type_info::<P>(row.ie_type.ie_type())?))))
}

fn row_of_path<P: TreeProtocol>(
    mut table: &'static Table<P>,
    segments: &[String],
) -> Option<&'static Row<P>> {
    let (ies, segments) = segments.split_first()?;
    if !tree::same_name(ies, &P::ROOT[1..]) && !tree::same_name(ies, "ies") {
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

/// Sets the value at `path` in the tree of a message.
///
/// Missing grouped IEs and lists on the way are created. An index equal to the
/// length of a list appends to it. A value that is absent must be set as a
/// whole, not member by member.
///
/// `set` checks the path, not the value. The value is checked when the message
/// is read from the tree.
///
/// # Errors
///
/// The tree does not change if `set` fails.
///
/// Same as [`tree::select_in`], and:
///
/// - `Path`: the path is empty.
/// - `NothingSelected`: the path goes below a value that is absent.
pub fn set<P: TreeProtocol>(
    tree: &mut Value,
    path: &(impl AsPath + ?Sized),
    value: impl Into<Value>,
) -> Result<(), tree::Error> {
    let path = &*path.as_path()?;
    let mut edited = tree.clone();
    tree::open_in(&Paths::<P>::new(), &mut edited, path)?;
    tree::set_in(&Paths::<P>::new(), &mut edited, path, value)?;
    *tree = edited;
    Ok(())
}
