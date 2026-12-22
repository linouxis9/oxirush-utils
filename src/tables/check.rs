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

//! Checks a scope against its table.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use super::registry::ie_type_info;
use super::{
    Codec, FieldValues, IeFault, IeType, Key, On, Presence, Protocol, Raw, Registry, Row, Scope,
    Table, ies, kept_positions, value_positions,
};
use crate::fields::{Deviate, Finding, Path, Segment};

/// A problem found in a scope. Each variant has the key of the IE.
///
/// A protocol translates each variant into its own error, so a new one is a
/// breaking change of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableFinding<K> {
    /// A mandatory IE is missing.
    MandatoryMissing(K),
    /// A mandatory IE does not decode.
    MandatoryIncorrect(K),
    /// A conditional IE is missing although its condition holds.
    ConditionalMissing(K),
    /// A required IE is empty.
    NullLength(K),
    /// A conditional IE does not decode.
    ConditionalIncorrect(K),
    /// An optional IE does not decode.
    Incorrect(K),
    /// An IE appears too often.
    Repeated(K),
    /// An IE is present although its condition forbids it.
    Excluded(K),
    /// The IE does not exist on this interface.
    NotOnInterface(K),
    /// A response that rejects a request may not carry this IE.
    WithRejection(K),
    /// The length of the IE is wrong.
    InvalidLength(K),
    /// The table has no row for the IE.
    Unexpected(K),
}

impl<K: Key> fmt::Display for TableFinding<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (before, key, after) = match self {
            Self::MandatoryMissing(key) => ("missing mandatory IE", key, ""),
            Self::MandatoryIncorrect(key) => ("invalid mandatory IE", key, ""),
            Self::ConditionalMissing(key) => ("missing conditional IE", key, ""),
            Self::NullLength(key) => ("required IE", key, " is empty"),
            Self::ConditionalIncorrect(key) => ("invalid conditional IE", key, ""),
            Self::Incorrect(key) => ("invalid optional IE", key, ""),
            Self::Repeated(key) => ("IE", key, " is repeated too often"),
            Self::Excluded(key) => ("unexpected IE", key, ": its condition forbids it"),
            Self::NotOnInterface(key) => {
                ("unexpected IE", key, ": this interface does not have it")
            }
            Self::WithRejection(key) => {
                ("unexpected IE", key, ": the response rejects the request")
            }
            Self::InvalidLength(key) => ("invalid length of IE", key, ""),
            Self::Unexpected(key) => ("unexpected IE", key, ""),
        };
        write!(f, "{before} type {}", key.ie_type())?;
        if let Some(instance) = key.instance() {
            write!(f, ", instance {instance}")?;
        }
        f.write_str(after)
    }
}

/// How a protocol reports what is wrong with a scope.
///
/// Only the two types, `context`, `interfaces` and `deviation` are required. The
/// others adapt the checks to the specification of a protocol.
pub trait Checking: Registry {
    /// What a check reports. Usually [`Deviation`].
    type Deviation: Deviate + core::fmt::Debug;
    /// What a check must know about the message, such as its interface.
    ///
    /// Usually the [`Interfaces`](Protocol::Interfaces) of the protocol.
    type Context: Copy;

    /// Returns the context of a message on these interfaces.
    fn context(interfaces: Self::Interfaces) -> Self::Context;
    /// Returns the interfaces of a context.
    fn interfaces(context: Self::Context) -> Self::Interfaces;

    /// Creates the report of a finding at `path`.
    fn deviation(
        path: &dyn fmt::Display,
        table: &'static Table<Self>,
        finding: TableFinding<Self::Key>,
        context: Self::Context,
    ) -> Self::Deviation;

    /// Returns the report of an unknown message type, or `None` to accept it.
    fn unknown_message(message_type: u8) -> Option<Self::Deviation> {
        let _ = message_type;
        None
    }

    /// Returns the report of an IE that has no row in the table, or `None` to
    /// accept it.
    ///
    /// By default, this is [`TableFinding::Unexpected`].
    fn unexpected(
        path: &str,
        table: &'static Table<Self>,
        ie: &Self::Raw<'_>,
        context: Self::Context,
    ) -> Option<Self::Deviation> {
        let finding = TableFinding::Unexpected(ie.key());
        Some(Self::deviation(&path, table, finding, context))
    }

    /// Returns the context of the IEs in a grouped IE with this presence.
    ///
    /// By default, this is the context of the grouped IE.
    #[inline]
    fn within(context: Self::Context, presence: Presence) -> Self::Context {
        let _ = presence;
        context
    }

    /// Returns how many IEs of a row are required.
    ///
    /// By default, this is one for each mandatory role on the interface. It must
    /// be 0 for a row without a mandatory role.
    #[inline]
    fn mandatory(row: &Row<Self>, context: Self::Context) -> usize {
        row.needed(Self::interfaces(context))
    }

    /// Returns `true` if a message that rejects a request must not have these
    /// `count` IEs of a row.
    ///
    /// By default, this is `false`.
    #[inline]
    fn rejected(
        table: &'static str,
        row: &Row<Self>,
        count: usize,
        context: Self::Context,
    ) -> bool {
        let _ = (table, row, count, context);
        false
    }

    /// Adds checks of a row. By default, there are none.
    #[inline]
    fn check_row_more(
        table: &'static str,
        row: &Row<Self>,
        count: usize,
        path: &Path<'_>,
        context: Self::Context,
        found: &mut Vec<Self::Deviation>,
    ) {
        let _ = (table, row, count, path, context, found);
    }

    /// Adds checks of a value. `found[from..]` is what its own check found.
    ///
    /// By default, this reports a value with a wrong size as
    /// [`TableFinding::InvalidLength`].
    #[inline]
    fn check_value_more<'a, T: Codec<'a, P = Self> + IeType>(
        value: &T,
        table: &'static Table<Self>,
        row: &'static Row<Self>,
        path: &Path<'_>,
        context: Self::Context,
        found: &mut Vec<Self::Deviation>,
        from: usize,
    ) {
        let _ = from;
        if T::FIXED.is_some_and(|fixed| value.encoded_len() != usize::from(fixed)) {
            let finding = TableFinding::InvalidLength(row.ie_type);
            found.push(Self::deviation(path, table, finding, context));
        }
    }

    /// Adds checks of a scope. `found[from..]` is what the others found.
    ///
    /// By default, there are none.
    #[inline]
    fn check_scope_more<'a, S: Scope<'a, P = Self>>(
        scope: &S,
        path: &Path<'_>,
        context: Self::Context,
        found: &mut Vec<Self::Deviation>,
        from: usize,
    ) {
        let _ = (scope, path, context, found, from);
    }

    /// Returns the name of an IE in the tree of its scope, and in a path.
    ///
    /// By default, this is the name of its row or of its type. It is the number
    /// of the type if there is no name, or if a row of another type has a
    /// similar name.
    fn ie_name(key: Self::Key, table: Option<&Table<Self>>) -> String {
        if let Some(row) = table.and_then(|table| table.row_of(key)) {
            return row.name.into();
        }
        let ie_type = key.ie_type();
        let letters = |name: &'static str| {
            name.bytes()
                .filter(u8::is_ascii_alphanumeric)
                .map(|letter| letter.to_ascii_lowercase())
        };
        let mut rows = table.into_iter().flat_map(|table| table.rows);
        match ie_type_info::<Self>(ie_type).map(|info| info.name) {
            Some(name) if !rows.any(|row| letters(row.name).eq(letters(name))) => name.into(),
            _ => ie_type.to_string(),
        }
    }
}

/// What is wrong with a message, for a protocol that needs no report of its
/// own.
///
/// ```
/// use oxirush_utils::tables::{Deviation, TableFinding};
///
/// let deviation = Deviation::new(&"/demo/Name", TableFinding::MandatoryMissing(1));
/// assert_eq!(deviation.to_string(), "missing mandatory IE type 1 at /demo/Name");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deviation<K> {
    /// The path of the IE or the field, such as `/demo/Name`.
    pub path: String,
    /// What is wrong there.
    pub problem: Problem<K>,
}

/// What is wrong at the [`path`](Deviation::path) of a [`Deviation`].
///
/// A protocol translates each variant into its own error, so a new one is a
/// breaking change of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem<K> {
    /// An IE does not follow the table.
    Table(TableFinding<K>),
    /// A value does not follow its clause.
    Value(Finding),
}

impl<K: Key> fmt::Display for Problem<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Table(finding) => finding.fmt(f),
            Self::Value(finding) => finding.fmt(f),
        }
    }
}

impl<K: Key> fmt::Display for Deviation<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.problem, self.path)
    }
}

impl<K: Key> core::error::Error for Deviation<K> {}

impl<K> Deviation<K> {
    /// Creates a deviation from a finding, as
    /// [`Checking::deviation`] needs it.
    pub fn new(path: &dyn fmt::Display, finding: TableFinding<K>) -> Self {
        Self {
            path: path.to_string(),
            problem: Problem::Table(finding),
        }
    }
}

impl<K> Deviate for Deviation<K> {
    fn found(path: &Path<'_>, _clause: Option<&'static str>, finding: Finding) -> Self {
        Self {
            path: path.to_string(),
            problem: Problem::Value(finding),
        }
    }
}

type KeyOf<'a, S> = <<S as Scope<'a>>::P as Protocol>::Key;
type Context<'a, S> = <<S as Scope<'a>>::P as Checking>::Context;
type Found<'a, S> = Vec<<<S as Scope<'a>>::P as Checking>::Deviation>;

/// Returns the presence of a row. It is `Optional` if one of the interfaces does
/// not have the row.
pub fn presence<P: Checking>(row: &Row<P>, context: P::Context) -> Presence {
    row.on(P::interfaces(context))
        .and_then(|on| on.presence)
        .unwrap_or(Presence::Optional)
}

/// Checks that a row may have `count` IEs.
///
/// Returns `true` if the interface has the row.
#[inline]
pub fn check_row<P: Checking>(
    table: &'static Table<P>,
    row: &Row<P>,
    count: usize,
    path: &Path<'_>,
    context: P::Context,
    found: &mut Vec<P::Deviation>,
) -> bool {
    row_on(table, row, count, path, context, found).is_some()
}

// As `check_row`. Returns the rules of the row, if the interface has it.
#[inline]
fn row_on<P: Checking>(
    table: &'static Table<P>,
    row: &Row<P>,
    count: usize,
    path: &Path<'_>,
    context: P::Context,
    found: &mut Vec<P::Deviation>,
) -> Option<On> {
    let rejected = P::rejected(table.id, row, count, context);
    let on = row.on(P::interfaces(context));
    // A receiver discards an IE that its interface does not have.
    let off = on.is_none();
    let over = on.is_some_and(|on| !on.most.allows(count));
    if rejected || off || over {
        row_deviations(table, row, [rejected, off, over], path, context, found);
    }
    if !off {
        P::check_row_more(table.id, row, count, path, context, found);
    }
    on
}

#[cold]
#[inline(never)]
fn row_deviations<P: Checking>(
    table: &'static Table<P>,
    row: &Row<P>,
    [rejected, off, over]: [bool; 3],
    path: &Path<'_>,
    context: P::Context,
    found: &mut Vec<P::Deviation>,
) {
    let here = Path::Row {
        parent: path,
        row: row.name,
        nth: None,
    };
    let key = row.ie_type;
    for (there, finding) in [
        (rejected, TableFinding::WithRejection(key)),
        (off, TableFinding::NotOnInterface(key)),
        (over, TableFinding::Repeated(key)),
    ] {
        if there {
            found.push(P::deviation(&here, table, finding, context));
        }
    }
}

/// Checks the row at index `at` and each of its values.
#[inline(always)]
pub fn check_field<'a, 'v, T, F, S>(
    scope: &S,
    at: usize,
    field: &F,
    path: &Path<'_>,
    context: Context<'a, S>,
    found: &mut Found<'a, S>,
) where
    T: Codec<'v, P = S::P> + IeType,
    F: FieldValues<T>,
    S: Scope<'a>,
{
    let values = field.values();
    if values.is_empty() {
        return;
    }
    let table = S::TABLE;
    let row = &table.rows[at];
    let Some(on) = row_on(table, row, values.len(), path, context, found) else {
        return;
    };
    let kept = scope.raw().iter().any(|ie| ie.key() == row.ie_type);
    let positions = match kept {
        false => Vec::new(),
        true => value_positions(scope, row),
    };
    let presence = on.presence.unwrap_or(Presence::Optional);
    for (nth, value) in values.iter().enumerate() {
        let nth = match kept {
            false => row.is_list().then_some(nth),
            true => Some(positions[nth]),
        };
        let here = Path::Row {
            parent: path,
            row: row.name,
            nth,
        };
        let from = found.len();
        value.check_in(&here, <S::P as Checking>::within(context, presence), found);
        value.check_placed(table.id, &here, found);
        <S::P as Checking>::check_value_more(value, table, row, &here, context, found, from);
    }
}

/// Checks a scope against its table, and the values of its fields.
pub fn check_scope<'a, S: Scope<'a>>(
    scope: &S,
    path: &Path<'_>,
    context: Context<'a, S>,
    found: &mut Found<'a, S>,
) {
    let from = found.len();
    let table = S::TABLE;
    let mut mandatory = S::MANDATORY;
    while mandatory != 0 {
        let row = &table.rows[mandatory.trailing_zeros() as usize];
        mandatory &= mandatory - 1;
        let needed = <S::P as Checking>::mandatory(row, context);
        if needed > 0 && scope.count(row.ie_type) < needed {
            mandatory_missing(scope, row, needed, path, context, found);
        }
    }
    if !scope.raw().is_empty() {
        raw_deviations(scope, path, context, found);
    }
    scope.check_values(path, context, found);
    <S::P as Checking>::check_scope_more(scope, path, context, found, from);
}

#[cold]
#[inline(never)]
fn mandatory_missing<'a, S: Scope<'a>>(
    scope: &S,
    row: &Row<S::P>,
    needed: usize,
    path: &Path<'_>,
    context: Context<'a, S>,
    found: &mut Found<'a, S>,
) {
    let mut kept = scope.raw().iter().filter(|ie| ie.key() == row.ie_type);
    // `raw_deviations` reports a wrong length.
    if kept
        .clone()
        .any(|ie| !ie.has_true_length() || unframed_within::<S::P>(row, ie).is_some())
    {
        return;
    }
    let null = |ie: &<S::P as Protocol>::Raw<'a>| ie.content().is_empty();
    let (nulls, incorrect) = match row.is_list() {
        false => match kept.next() {
            Some(ie) if null(ie) => (1, false),
            Some(_) => (0, true),
            None => (0, false),
        },
        _ => kept.fold((0, false), |(nulls, incorrect), ie| match null(ie) {
            true => (nulls + 1, incorrect),
            false => (nulls, incorrect || !decodes(scope, ie)),
        }),
    };
    let at = Path::Row {
        parent: path,
        row: row.name,
        nth: None,
    };
    let finding = match () {
        _ if scope.count(row.ie_type) + nulls >= needed => TableFinding::NullLength(row.ie_type),
        _ if incorrect => TableFinding::MandatoryIncorrect(row.ie_type),
        _ => TableFinding::MandatoryMissing(row.ie_type),
    };
    found.push(<S::P as Checking>::deviation(
        &at,
        S::TABLE,
        finding,
        context,
    ));
}

// The IE with a wrong length inside a grouped IE: a receiver cannot read the
// IEs after it.
fn unframed_within<P: Checking>(row: &Row<P>, ie: &P::Raw<'_>) -> Option<P::Key> {
    row.content?;
    ies::<P>(ie.content()).find_map(|ie| match ie.err()? {
        IeFault::Length { ie_type, .. } => Some(P::Key::of_type(ie_type)),
        IeFault::HeaderCut { .. } => Some(row.ie_type),
    })
}

fn decodes<'a, S: Scope<'a>>(scope: &S, ie: &<S::P as Protocol>::Raw<'a>) -> bool {
    scope.decodes(ie.key(), ie.content())
}

// Checks the IEs kept as octets. An empty IE is not an error here.
#[cold]
#[inline(never)]
fn raw_deviations<'a, S: Scope<'a>>(
    scope: &S,
    path: &Path<'_>,
    context: Context<'a, S>,
    found: &mut Found<'a, S>,
) {
    let table = S::TABLE;
    let raws = scope.raw();
    let positions = kept_positions(scope);
    let mut handled: Vec<KeyOf<'a, S>> = Vec::new();
    for (at, ie) in raws.iter().enumerate() {
        let Some(row) = table.row_of(ie.key()) else {
            let here = kept_path(scope, &positions, at, path);
            if !ie.has_true_length() {
                let finding = TableFinding::InvalidLength(ie.key());
                found.push(<S::P as Checking>::deviation(
                    &here, table, finding, context,
                ));
                continue;
            }
            if let Some(deviation) = <S::P as Checking>::unexpected(&here, table, ie, context) {
                found.push(deviation);
            }
            continue;
        };
        let alone = !handled.contains(&row.ie_type) && scope.count(row.ie_type) == 0;
        if !handled.contains(&row.ie_type) {
            handled.push(row.ie_type);
        }
        if alone {
            check_row(table, row, 0, path, context, found);
        }
        let here = Path::Row {
            parent: path,
            row: row.name,
            nth: positions[at],
        };
        // With a wrong length, a receiver misreads every IE after it.
        if !ie.has_true_length() {
            let finding = TableFinding::InvalidLength(row.ie_type);
            found.push(<S::P as Checking>::deviation(
                &here, table, finding, context,
            ));
            continue;
        }
        // A receiver discards an IE that its interface does not have.
        if row.on(<S::P as Checking>::interfaces(context)).is_none() {
            continue;
        }
        let null = ie.content().is_empty();
        let first = match row.is_list() {
            false => alone,
            true => !null && !decodes(scope, ie),
        };
        if let Some(inner) = first.then(|| unframed_within::<S::P>(row, ie)).flatten() {
            let finding = TableFinding::InvalidLength(inner);
            found.push(<S::P as Checking>::deviation(
                &here, table, finding, context,
            ));
            continue;
        }
        let finding = match (first, null) {
            // An empty IE is judged by its row.
            (true, true) => continue,
            (true, false)
                if <S::P as Checking>::mandatory(row, context) > scope.count(row.ie_type) =>
            {
                continue;
            }
            // A receiver treats a malformed optional IE as absent, any other as
            // invalid.
            (true, false) => {
                let key = row.ie_type;
                let presence = presence(row, context);
                match (presence.is_mandatory(), presence.rank()) {
                    (true, _) => TableFinding::MandatoryIncorrect(key),
                    (false, rank) if rank < Presence::Optional.rank() => {
                        TableFinding::ConditionalIncorrect(key)
                    }
                    _ => TableFinding::Incorrect(key),
                }
            }
            (false, true) if row.is_list() => continue,
            (false, _) => TableFinding::Repeated(row.ie_type),
        };
        found.push(<S::P as Checking>::deviation(
            &here, table, finding, context,
        ));
    }
}

/// Returns the scope as a receiver would decode it.
///
/// Returns `None` if [`Scope::is_plain`] is `true`. IEs with a wrong length are
/// reported in `found` and read with the correct length.
#[doc(hidden)]
pub fn as_read<'a, S: Scope<'a> + Clone>(
    scope: &S,
    path: &Path<'_>,
    context: Context<'a, S>,
    found: &mut Found<'a, S>,
) -> Option<S> {
    if scope.is_plain() {
        return None;
    }
    if let Some(read) = scope.reread() {
        return Some(read);
    }
    unframed(scope, path, context, found);
    let mut cleared = scope.clone();
    for ie in cleared.raw_mut() {
        ie.correct_length();
    }
    Some(cleared.reread().unwrap_or(cleared))
}

fn unframed<'a, S: Scope<'a>>(
    scope: &S,
    path: &Path<'_>,
    context: Context<'a, S>,
    found: &mut Found<'a, S>,
) {
    let positions = kept_positions(scope);
    for (at, ie) in scope.raw().iter().enumerate() {
        if !ie.has_true_length() {
            let here = kept_path(scope, &positions, at, path);
            let finding = TableFinding::InvalidLength(ie.key());
            found.push(<S::P as Checking>::deviation(
                &here,
                S::TABLE,
                finding,
                context,
            ));
        }
    }
}

/// Returns the path of an IE kept as octets.
///
/// `positions` is the result of [`kept_positions`].
pub fn kept_path<'a, S: Scope<'a>>(
    scope: &S,
    positions: &[Option<usize>],
    at: usize,
    path: &Path<'_>,
) -> String {
    let (table, ie) = (S::TABLE, &scope.raw()[at]);
    if let Some(row) = table.row_of(ie.key()) {
        let here = Path::Row {
            parent: path,
            row: row.name,
            nth: positions[at],
        };
        return format!("{here}");
    }
    let name = <S::P as Checking>::ie_name(ie.key(), Some(table));
    let name = Segment(&name);
    match positions[at] {
        None => format!("{path}/{name}"),
        Some(nth) => format!("{path}/{name}/{nth}"),
    }
}

/// Returns a copy without some rows, or `None` if `off` is 0.
///
/// `off` has one bit per row to remove, by index.
pub fn taken<'a, S: Scope<'a> + Clone>(scope: &S, off: u128) -> Option<S> {
    if off == 0 {
        return None;
    }
    let mut taken = scope.clone();
    let rows = S::TABLE.rows.iter().enumerate();
    for (_, row) in rows.filter(|(at, _)| off >> at & 1 == 1) {
        taken.clear(row.ie_type);
    }
    Some(taken)
}

fn on_each<P: Checking>(row: &Row<P>, context: P::Context) -> bool {
    row.on(P::interfaces(context))
        .is_some_and(|on| on.presence.is_some())
}

/// Reports a conditional IE that is missing although its condition holds.
#[doc(hidden)]
pub fn condition_missing<'a, S: Scope<'a>>(
    scope: &S,
    at: usize,
    path: &Path<'_>,
    context: Context<'a, S>,
    found: &mut Found<'a, S>,
) {
    let table = S::TABLE;
    let row = &table.rows[at];
    let mut kept = scope.raw().iter().filter(|ie| ie.key() == row.ie_type);
    let null = match kept.next() {
        _ if scope.count(row.ie_type) > 0 || !on_each(row, context) => return,
        Some(ie) if ie.content().is_empty() => true,
        Some(_) => return,
        None => false,
    };
    let finding = match null {
        true => TableFinding::NullLength(row.ie_type),
        false => TableFinding::ConditionalMissing(row.ie_type),
    };
    let here = Path::Row {
        parent: path,
        row: row.name,
        nth: None,
    };
    found.push(<S::P as Checking>::deviation(
        &here, table, finding, context,
    ));
}

/// Reports an IE that is present although its condition forbids it.
#[doc(hidden)]
pub fn condition_absent<'a, S: Scope<'a>>(
    scope: &S,
    at: usize,
    path: &Path<'_>,
    context: Context<'a, S>,
    found: &mut Found<'a, S>,
) {
    let table = S::TABLE;
    let row = &table.rows[at];
    let there =
        scope.count(row.ie_type) > 0 || scope.raw().iter().any(|ie| ie.key() == row.ie_type);
    if !there || row.on(<S::P as Checking>::interfaces(context)).is_none() {
        return;
    }
    let here = Path::Row {
        parent: path,
        row: row.name,
        nth: None,
    };
    let finding = TableFinding::Excluded(row.ie_type);
    found.push(<S::P as Checking>::deviation(
        &here, table, finding, context,
    ));
}
