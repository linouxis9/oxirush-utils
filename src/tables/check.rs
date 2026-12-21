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
use alloc::string::String;
use alloc::vec::Vec;

use super::{Presence, Protocol, Raw, Row, Scope, Table, kept_positions, value_positions};
use crate::fields::{Path, Segment};

/// A problem found in a scope. Each variant has the key of the IE.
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
}

/// A protocol whose scopes can be checked.
pub trait Checking: Protocol {
    /// The error type of the checks.
    type Deviation;
    /// The context of a check, such as the interface.
    type Context: Copy;

    /// Returns the interfaces of a context.
    fn interfaces(context: Self::Context) -> Self::Interfaces;
    /// Creates the error for a finding at `path`.
    fn deviation(
        path: &dyn core::fmt::Display,
        table: &'static Table<Self>,
        finding: TableFinding<Self::Key>,
        context: Self::Context,
    ) -> Self::Deviation;
    /// Returns how many IEs of a row are required.
    fn mandatory(row: &Row<Self>, context: Self::Context) -> usize;
    /// Returns `true` if a rejection may not have `count` IEs of this row.
    fn rejected(table: &'static str, row: &Row<Self>, count: usize, context: Self::Context)
    -> bool;
    /// Adds checks of a row that are specific to the protocol.
    fn check_row_more(
        table: &'static str,
        row: &Row<Self>,
        count: usize,
        path: &Path<'_>,
        context: Self::Context,
        found: &mut Vec<Self::Deviation>,
    );
    /// Returns the error for an unknown IE, or `None` to accept it.
    fn of_no_row(
        path: &str,
        table: &'static Table<Self>,
        ie: &Self::Raw<'_>,
    ) -> Option<Self::Deviation>;
    /// Returns `true` if the length of the IE is 0.
    fn is_null(ie: &Self::Raw<'_>) -> bool;
    /// Returns `true` if the length of the IE matches its content.
    fn frames(ie: &Self::Raw<'_>) -> bool;
    /// Corrects the length of the IE.
    fn clear_length(ie: &mut Self::Raw<'_>);
    /// Returns the name of an IE in the tree of its scope.
    fn name_of(key: Self::Key, table: Option<&Table<Self>>) -> String;
    /// Finds the first IE with a wrong length inside a grouped IE.
    ///
    /// Returns `None` if `ie` does not belong to `row` or all lengths are
    /// correct.
    fn unframed_within(row: &Row<Self>, ie: &Self::Raw<'_>) -> Option<Self::Key>;
}

type Key<'a, S> = <<S as Scope<'a>>::P as Protocol>::Key;

/// Returns the presence of a row, which is optional if the interface lacks the
/// row.
pub fn presence<P: Checking>(row: &Row<P>, context: P::Context) -> P::Presence {
    row.on(P::interfaces(context))
        .and_then(|on| on.presence)
        .unwrap_or(P::Presence::OPTIONAL)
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
    !off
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
pub fn check_values<'a, S: Scope<'a>, T>(
    scope: &S,
    at: usize,
    values: &[T],
    path: &Path<'_>,
    context: <S::P as Checking>::Context,
    found: &mut Vec<<S::P as Checking>::Deviation>,
    mut check: impl FnMut(
        &T,
        &Path<'_>,
        <S::P as Protocol>::Presence,
        &mut Vec<<S::P as Checking>::Deviation>,
    ),
) where
    S::P: Checking,
{
    if values.is_empty() {
        return;
    }
    let table = S::table();
    let row = &table.rows[at];
    if !check_row(table, row, values.len(), path, context, found) {
        return;
    }
    let kept = scope.raw().iter().any(|ie| ie.key() == row.ie_type);
    let positions = match kept {
        false => Vec::new(),
        true => value_positions(scope, row),
    };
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
        check(value, &here, presence(row, context), found);
    }
}

/// Checks a scope against its table.
///
/// `values` checks the values of the fields.
pub fn check_scope<'a, S: Scope<'a>>(
    scope: &S,
    path: &Path<'_>,
    context: <S::P as Checking>::Context,
    found: &mut Vec<<S::P as Checking>::Deviation>,
    values: impl FnOnce(
        &S,
        &Path<'_>,
        <S::P as Checking>::Context,
        &mut Vec<<S::P as Checking>::Deviation>,
    ),
) where
    S::P: Checking,
{
    let table = S::table();
    for row in table.rows {
        let needed = <S::P as Checking>::mandatory(row, context);
        if scope.count(row.ie_type) < needed {
            mandatory_missing(scope, row, needed, path, context, found);
        }
    }
    if !scope.raw().is_empty() {
        raw_deviations(scope, path, context, found);
    }
    values(scope, path, context, found);
}

#[cold]
#[inline(never)]
fn mandatory_missing<'a, S: Scope<'a>>(
    scope: &S,
    row: &Row<S::P>,
    needed: usize,
    path: &Path<'_>,
    context: <S::P as Checking>::Context,
    found: &mut Vec<<S::P as Checking>::Deviation>,
) where
    S::P: Checking,
{
    let mut kept = scope.raw().iter().filter(|ie| ie.key() == row.ie_type);
    // `raw_deviations` reports a wrong length.
    if kept.clone().any(|ie| {
        !<S::P as Checking>::frames(ie) || <S::P as Checking>::unframed_within(row, ie).is_some()
    }) {
        return;
    }
    let null = |ie| <S::P as Checking>::is_null(ie);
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
        S::table(),
        finding,
        context,
    ));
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
    context: <S::P as Checking>::Context,
    found: &mut Vec<<S::P as Checking>::Deviation>,
) where
    S::P: Checking,
{
    let table = S::table();
    let raws = scope.raw();
    let positions = kept_positions(scope);
    let mut handled: Vec<Key<'a, S>> = Vec::new();
    for (at, ie) in raws.iter().enumerate() {
        let Some(row) = table.row_of(ie.key()) else {
            let here = kept_path(scope, &positions, at, path);
            if !<S::P as Checking>::frames(ie) {
                let finding = TableFinding::InvalidLength(ie.key());
                found.push(<S::P as Checking>::deviation(
                    &here, table, finding, context,
                ));
                continue;
            }
            if let Some(deviation) = <S::P as Checking>::of_no_row(&here, table, ie) {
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
        if !<S::P as Checking>::frames(ie) {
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
        let null = <S::P as Checking>::is_null(ie);
        let first = match row.is_list() {
            false => alone,
            true => !null && !decodes(scope, ie),
        };
        if let Some(inner) = first
            .then(|| <S::P as Checking>::unframed_within(row, ie))
            .flatten()
        {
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
                    (false, rank) if rank < <S::P as Protocol>::Presence::OPTIONAL.rank() => {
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
/// Returns `None` if that is the scope itself. IEs with a wrong length are
/// reported in `found` and read with the correct length.
pub fn as_read<'a, S: Scope<'a> + Clone>(
    scope: &S,
    path: &Path<'_>,
    context: <S::P as Checking>::Context,
    found: &mut Vec<<S::P as Checking>::Deviation>,
) -> Option<S>
where
    S::P: Checking,
{
    if scope.plain() {
        return None;
    }
    if let Some(read) = scope.reread() {
        return Some(read);
    }
    unframed(scope, path, context, found);
    let mut cleared = scope.clone();
    for ie in cleared.raw_mut() {
        <S::P as Checking>::clear_length(ie);
    }
    Some(cleared.reread().unwrap_or(cleared))
}

fn unframed<'a, S: Scope<'a>>(
    scope: &S,
    path: &Path<'_>,
    context: <S::P as Checking>::Context,
    found: &mut Vec<<S::P as Checking>::Deviation>,
) where
    S::P: Checking,
{
    let positions = kept_positions(scope);
    for (at, ie) in scope.raw().iter().enumerate() {
        if !<S::P as Checking>::frames(ie) {
            let here = kept_path(scope, &positions, at, path);
            let finding = TableFinding::InvalidLength(ie.key());
            found.push(<S::P as Checking>::deviation(
                &here,
                S::table(),
                finding,
                context,
            ));
        }
    }
}

/// Returns the path of an IE kept as octets.
pub fn kept_path<'a, S: Scope<'a>>(
    scope: &S,
    positions: &[Option<usize>],
    at: usize,
    path: &Path<'_>,
) -> String
where
    S::P: Checking,
{
    let (table, raws) = (S::table(), scope.raw());
    let ie = &raws[at];
    if let Some(row) = table.row_of(ie.key()) {
        let here = Path::Row {
            parent: path,
            row: row.name,
            nth: positions[at],
        };
        return format!("{here}");
    }
    let name = <S::P as Checking>::name_of(ie.key(), Some(table));
    let same = |other: &&<S::P as Protocol>::Raw<'a>| other.key() == ie.key();
    let name = Segment(&name);
    match raws.iter().filter(same).count() {
        1 => format!("{path}/{name}"),
        _ => format!("{path}/{name}/{}", raws[..at].iter().filter(same).count()),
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
    let rows = S::table().rows.iter().enumerate();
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
pub fn condition_missing<'a, S: Scope<'a>>(
    scope: &S,
    at: usize,
    path: &Path<'_>,
    context: <S::P as Checking>::Context,
    found: &mut Vec<<S::P as Checking>::Deviation>,
) where
    S::P: Checking,
{
    let table = S::table();
    let row = &table.rows[at];
    let mut kept = scope.raw().iter().filter(|ie| ie.key() == row.ie_type);
    let null = match kept.next() {
        _ if scope.count(row.ie_type) > 0 || !on_each(row, context) => return,
        Some(ie) if <S::P as Checking>::is_null(ie) => true,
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
pub fn condition_absent<'a, S: Scope<'a>>(
    scope: &S,
    at: usize,
    path: &Path<'_>,
    context: <S::P as Checking>::Context,
    found: &mut Vec<<S::P as Checking>::Deviation>,
) where
    S::P: Checking,
{
    let table = S::table();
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
