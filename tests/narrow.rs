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

//! A protocol whose header has spare bits beside the IE type, and that keeps the default
//! functions of `TreeProtocol`.

use core::fmt;
use oxirush_utils::fields::{Borrowing, FieldError, Path};
use oxirush_utils::tables::{
    self, AnyInterface, Checking, Deviation, IeFault, Protocol, RawIe, Row, Table, TableFinding,
};
use oxirush_utils::{bits, ies, messages, table, tree};

#[derive(Debug, PartialEq, Eq)]
pub struct Failed(FieldError);

impl From<FieldError> for Failed {
    fn from(error: FieldError) -> Self {
        Self(error)
    }
}

/// The header of an IE has an octet with 4 spare bits and the type, the instance, and the length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Demo;

impl Protocol for Demo {
    type Key = (u16, u8);
    type Raw<'a> = RawIe<'a, Self>;
    type Error = Failed;
    type Interfaces = AnyInterface;

    const HEADER: usize = 3;
    const ROOT: &'static str = "/demo";

    fn next_ie<'a>(octets: &mut &'a [u8]) -> Result<((u16, u8), &'a [u8]), IeFault<(u16, u8)>> {
        let [ie_type, instance, length, rest @ ..] = *octets else {
            return Err(IeFault::HeaderCut {
                octets: octets.len(),
            });
        };
        let key = (u16::from(*ie_type), *instance);
        let Some((content, rest)) = rest.split_at_checked(usize::from(*length)) else {
            return Err(IeFault::Length {
                key,
                length: u16::from(*length),
                available: rest.len(),
            });
        };
        *octets = rest;
        Ok((key, content))
    }

    fn write_header(key: (u16, u8), ie: &mut [u8]) -> Result<(), Failed> {
        let length = (ie.len() - Self::HEADER) as u8;
        ie[..3].copy_from_slice(&[key.0 as u8, key.1, length]);
        Ok(())
    }

    fn placeable((ie_type, _): (u16, u8), content: &[u8]) -> bool {
        ie_type <= 0x0f && !content.is_empty()
    }

    fn row_key((ie_type, instance): (u16, u8)) -> (u16, u8) {
        (ie_type & 0x0f, instance)
    }

    fn holds_secret(ie_type: u16) -> bool {
        ie_type == 8
    }
}

impl Checking for Demo {
    type Deviation = Deviation<(u16, u8)>;
    type Context = AnyInterface;

    fn context(interfaces: AnyInterface) -> AnyInterface {
        interfaces
    }

    fn interfaces(context: AnyInterface) -> AnyInterface {
        context
    }

    /// Against its documentation, 1 for the Pair, which is optional.
    fn mandatory(row: &Row<Self>, context: AnyInterface) -> usize {
        row.needed(context).max(usize::from(row.key.0 == 3))
    }

    fn deviation(
        path: &dyn fmt::Display,
        _table: &'static Table<Self>,
        finding: TableFinding<(u16, u8)>,
        _context: AnyInterface,
    ) -> Deviation<(u16, u8)> {
        Deviation::new(path, finding)
    }
}

impl tables::TreeProtocol for Demo {}

ies! {
    protocol: Demo, tree: true;
    1 "Num" fixed(1) "2.1" => Num;
    2 "Group" grouped "Table 2" => Group<'a>;
    3 "Pair" fixed(2) "2.3" => Pair;
    8 "Key" variable "2.8";
}

bits! {
    protocol: Demo, tree: true;
    /// A number.
    pub struct Num "2.1" octets 1 { value "Value": 0 1 8 }
}

bits! {
    protocol: Demo, tree: true;
    /// Two numbers.
    pub struct Pair "2.3" octets 2 { first "First": 0 1 8, second "Second": 1 1 8 }
}

table! {
    protocol: Demo, tree: true;
    /// A grouped IE.
    group Group = 2, "Group", "Table 2" {
        num: "Num" O Num 0,
    }
}

table! {
    protocol: Demo, tree: true;
    /// A message.
    message Request = 1, "Request", "Table 1" {
        num: "Num" M Num 0,
        second: "Second Num" O Num 1,
        group: "Group" O Group<'a> 0,
        pair: "Pair" O Pair 0,
    }
}

messages! {
    protocol: Demo, tree: true;
    1 Request,
}

#[allow(dead_code)]
pub struct Message<'a> {
    body: Body<'a>,
}

fn request(octets: &[u8]) -> Request<'_> {
    tables::decode_scope::<Borrowing, _>(octets).unwrap()
}

fn found(octets: &[u8]) -> Vec<String> {
    let mut found = Vec::new();
    let path = Path::Root("/demo");
    tables::check_scope(&request(octets), &path, AnyInterface, &mut found);
    found.iter().map(ToString::to_string).collect()
}

/// The Pair is optional in the table. `mandatory`, which returns 1 for it, changes nothing: only
/// a malformed Pair has a deviation, not one that is absent or empty.
#[test]
fn a_wrong_rule_hides_no_malformed_ie() {
    assert_eq!(found(&[1, 0, 1, 7]), Vec::<String>::new());
    assert_eq!(found(&[1, 0, 1, 7, 3, 0, 0]), Vec::<String>::new());
    let malformed = found(&[1, 0, 1, 7, 3, 0, 1, 9]);
    assert_eq!(malformed.len(), 1, "{malformed:?}");
    assert!(malformed[0].contains("IE type 3"), "{malformed:?}");
}

/// The IE type of an error has no spare bits.
#[test]
fn a_wrong_length_in_a_group_names_the_ie_type() {
    // The Num in the Group has a length of 9
    for num in [0x01, 0x21] {
        let found = found(&[1, 0, 1, 7, 2, 0, 4, num, 0, 9, 7]);
        let expected = "invalid length of IE type 1, instance 0 at /demo/Group";
        assert_eq!(found, [expected]);
    }
}

/// `Debug` hides a key, also if its header has spare bits, and what an unknown IE has.
#[test]
fn debug_hides_an_ie_with_spare_bits() {
    let octets = |ie_type| {
        let ie = RawIe::<Demo> {
            key: (ie_type, 0),
            octets: b"secret"[..].into(),
        };
        format!("{ie:?}")
    };
    for ie_type in [0x08, 0x18, 0x09, 0x19] {
        let text = octets(ie_type);
        assert!(text.ends_with("octets: 6 octets }"), "{text}");
    }
    for ie_type in [0x01, 0x11] {
        assert!(octets(ie_type).contains("736563726574"));
    }
}

/// An IE that a tree has as octets is that of its row, also in a row of another instance.
#[test]
fn octets_under_the_name_of_a_row_have_its_key() {
    let ies = tree!({"Num": 7, "Second Num": {"octets": "09"}});
    let body = tree::read(&ies, "ies", |value, reading| {
        Body::from_ies_tree(Ok(0), value, reading)
    });
    let Body::Request(request) = body.unwrap() else {
        panic!("another message");
    };
    let mut encoded = Vec::new();
    tables::encode_scope(&*request, &mut encoded).unwrap();
    assert_eq!(encoded, [1, 0, 1, 7, 1, 1, 1, 9]);
    // It is not decoded, although it could be
    let error = request.second().unwrap_err().to_string();
    assert_eq!(error, "undecoded Second Num in Request (Table 1): 1 octet");
}
