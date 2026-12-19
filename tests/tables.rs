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

//! The checks of a table on a scope of a protocol written here, of one-octet keys: the
//! IEs that a scope keeps as octets, and the error of a missing mandatory row.

#![cfg(feature = "tables")]

use oxirush_utils::fields::{Copying, MakeOctets, Path};
use oxirush_utils::tables::{
    self, Checking, Missing, Placed, Placing, Protocol, Raw, Row, Scope, Table, TableFinding,
    WrongMessage,
};

/// A protocol of one-octet keys, whose IEs are a key, a length and octets.
#[derive(Debug)]
struct Toy;

/// An IE kept as octets, with the Length that it was written with.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ToyRaw {
    key: u8,
    length: usize,
    octets: Vec<u8>,
}

impl Raw for ToyRaw {
    type Key = u8;
    type Error = ();

    fn key(&self) -> u8 {
        self.key
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), ()> {
        out.push(self.key);
        out.push(self.octets.len() as u8);
        out.extend_from_slice(&self.octets);
        Ok(())
    }

    fn encoded_len(&self) -> usize {
        2 + self.octets.len()
    }

    fn content(&self) -> &[u8] {
        &self.octets
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToyPresence {
    Mandatory,
    Optional,
}

impl tables::Presence for ToyPresence {
    const OPTIONAL: Self = Self::Optional;

    fn is_mandatory(self) -> bool {
        self == Self::Mandatory
    }

    fn rank(self) -> u8 {
        u8::from(self == Self::Optional)
    }
}

/// One interface, which every row is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ToyInterfaces;

impl tables::Interfaces for ToyInterfaces {
    const NONE: Self = Self;

    fn has(self, _other: Self) -> bool {
        true
    }

    fn covers(self, _other: Self) -> bool {
        true
    }

    fn union(self, _other: Self) -> Self {
        Self
    }

    fn each(self) -> impl Iterator<Item = Self> {
        core::iter::once(self)
    }
}

impl Protocol for Toy {
    type Key = u8;
    type Raw<'a> = ToyRaw;
    type Error = ();
    type Fault = ();
    type Presence = ToyPresence;
    type Interfaces = ToyInterfaces;

    fn ies(octets: &[u8]) -> impl Iterator<Item = Result<(u8, &[u8]), ()>> {
        octets.chunks(2).map(|ie| Ok((ie[0], &ie[1..])))
    }

    fn placeable(_key: u8, _content: &[u8]) -> bool {
        true
    }

    fn raw<'i, 'o, M: MakeOctets<'i, 'o>>(key: u8, content: &'i [u8]) -> ToyRaw {
        ToyRaw {
            key,
            length: content.len(),
            octets: content.to_vec(),
        }
    }
}

impl Checking for Toy {
    /// The path, the table and what was found.
    type Deviation = String;
    type Context = ();

    fn interfaces((): ()) -> ToyInterfaces {
        ToyInterfaces
    }

    fn deviation(
        path: &dyn core::fmt::Display,
        table: &'static Table<Self>,
        finding: TableFinding<u8>,
        (): (),
    ) -> String {
        format!("{path} of {}: {finding:?}", table.name)
    }

    fn mandatory(_row: &Row<Self>, (): ()) -> usize {
        0
    }

    fn rejected(_table: &'static str, _row: &Row<Self>, _count: usize, (): ()) -> bool {
        false
    }

    fn check_row_more(
        _table: &'static str,
        _row: &Row<Self>,
        _count: usize,
        _path: &Path<'_>,
        (): (),
        _found: &mut Vec<String>,
    ) {
    }

    fn of_no_row(path: &str, table: &'static Table<Self>, ie: &ToyRaw) -> Option<String> {
        // Of the even keys alone, which the toy protocol knows of
        ie.key
            .is_multiple_of(2)
            .then(|| format!("{path} of {}: IE {} of no row", table.name, ie.key))
    }

    fn is_null(ie: &ToyRaw) -> bool {
        ie.octets.is_empty()
    }

    fn frames(ie: &ToyRaw) -> bool {
        ie.length == ie.octets.len()
    }

    fn clear_length(ie: &mut ToyRaw) {
        ie.length = ie.octets.len();
    }

    fn name_of(key: u8, _table: Option<&Table<Self>>) -> String {
        key.to_string()
    }

    fn unframed_within(_row: &Row<Self>, _ie: &ToyRaw) -> Option<u8> {
        None
    }
}

/// The table of a scope of no rows.
static EMPTY: Table<Toy> = Table {
    id: "1-1",
    name: "Toy Message",
    code: 1,
    rows: &[],
    constructors: ToyInterfaces,
};

/// A scope of no rows, which keeps every IE as octets.
#[derive(Debug, Default)]
struct Bare {
    raw: Vec<ToyRaw>,
    order: Vec<Placed<u8>>,
}

impl<'a> Scope<'a> for Bare {
    type P = Toy;
    const PRESIZE: bool = false;

    fn table() -> &'static Table<Toy> {
        &EMPTY
    }

    fn position(_ie_type: u8) -> Option<usize> {
        None
    }

    fn presize(&mut self, _octets: &[u8]) {}

    fn place<'i, M: MakeOctets<'i, 'a>>(&mut self, _ie_type: u8, _body: &'i [u8]) -> Placing {
        Placing::Unexpected
    }

    fn emit(&self, _ie_type: u8, _nth: usize, _out: &mut Vec<u8>) -> Result<bool, ()> {
        Ok(false)
    }

    fn encoded_len(&self) -> usize {
        self.raw.iter().map(Raw::encoded_len).sum()
    }

    fn encode_fields(&self, _out: &mut Vec<u8>) -> Result<(), ()> {
        Ok(())
    }

    fn count(&self, _ie_type: u8) -> usize {
        0
    }

    fn clear(&mut self, _ie_type: u8) {}

    fn decodes(&self, _ie_type: u8, _octets: &[u8]) -> bool {
        false
    }

    fn plain(&self) -> bool {
        self.order.is_empty()
    }

    fn is_empty(&self) -> bool {
        self.raw.is_empty()
    }

    fn raw(&self) -> &[ToyRaw] {
        &self.raw
    }

    fn raw_mut(&mut self) -> &mut Vec<ToyRaw> {
        &mut self.raw
    }

    fn order(&self) -> &[Placed<u8>] {
        &self.order
    }

    fn order_mut(&mut self) -> &mut Vec<Placed<u8>> {
        &mut self.order
    }

    fn reread(&self) -> Option<Self> {
        let mut octets = Vec::new();
        tables::encode_scope(self, &mut octets).ok()?;
        tables::decode_scope::<Copying, _>(&octets).ok()
    }
}

/// The IEs that a scope keeps as octets, of no row of its table: each that the protocol
/// tells by `of_no_row`, which has the table, and each whose Length is not that of its
/// content, at its path.
#[test]
fn the_ies_of_no_row_that_a_scope_keeps_are_checked() {
    let raw = |key, length, octets: &[u8]| ToyRaw {
        key,
        length,
        octets: octets.to_vec(),
    };
    let scope = Bare {
        raw: vec![raw(2, 1, &[7]), raw(3, 1, &[8]), raw(5, 4, &[9])],
        order: Vec::new(),
    };
    let mut found = Vec::new();
    tables::check_scope(&scope, &Path::Root("/toy"), (), &mut found, |_, _, _, _| {});
    assert_eq!(
        found,
        [
            "/toy/2 of Toy Message: IE 2 of no row",
            "/toy/5 of Toy Message: InvalidLength(5)",
        ]
    );
    // A scope that keeps nothing breaks nothing
    let mut found = Vec::new();
    tables::check_scope(
        &Bare::default(),
        &Path::Root("/toy"),
        (),
        &mut found,
        |_, _, _, _| {},
    );
    assert!(found.is_empty());
}

/// The error of a mandatory row that a scope lacks names the row, the scope and its table:
/// a table by its number, and a clause by its section.
#[test]
fn a_missing_row_is_named_with_its_table() {
    let missing = Missing {
        scope: "Create Session Request",
        id: "7.2.1-1",
        row: "RAT Type",
        mandatory: true,
    };
    assert_eq!(
        missing.to_string(),
        "the mandatory RAT Type of the Create Session Request (Table 7.2.1-1) is missing"
    );
    let missing = Missing {
        scope: "PFCP Version Not Supported Response",
        id: "7.4.4.7",
        row: "Cause",
        mandatory: true,
    };
    assert_eq!(
        missing.to_string(),
        "the mandatory Cause of the PFCP Version Not Supported Response (§7.4.4.7) is missing"
    );
    // A row of another presence, which a reader requires
    let missing = Missing {
        scope: "Create Session Response",
        id: "7.2.2-1",
        row: "PAA",
        mandatory: false,
    };
    assert_eq!(
        missing.to_string(),
        "the PAA of the Create Session Response (Table 7.2.2-1) is missing"
    );
}

/// The error of a message of another type than the one asked for names both.
#[test]
fn a_wrong_message_names_both() {
    let wrong = WrongMessage {
        expected: "Create Session Response",
        found: Some("Echo Request"),
    };
    assert_eq!(
        wrong.to_string(),
        "the message is the Echo Request, not the Create Session Response"
    );
    let wrong = WrongMessage {
        expected: "Create Session Response",
        found: None,
    };
    assert_eq!(
        wrong.to_string(),
        "the message is of no table, not the Create Session Response"
    );
}
