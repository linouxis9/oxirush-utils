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

//! The tables of a small protocol with 1-octet headers and its own type for raw IEs.

#![cfg(feature = "tables")]
// For the table of 128 rows.
#![recursion_limit = "512"]

use oxirush_utils::fields::{
    Borrowing, FieldError, Finding, MakeOctets, Octets, Path, Rest, SecretTextLv8, U24, check_names,
};
use oxirush_utils::message::{MessageBody, WrongMessage};
use oxirush_utils::tables::{
    self, Checking, Codec, Deviation, IeFault, Missing, Presence, Protocol, Raw, Repeat, Role, Row,
    Table, TableFinding,
};
use oxirush_utils::{bits, ies, interfaces, layout, messages, table};

/// A protocol whose IEs have 4 bits of type and 4 bits of length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Toy;

/// An IE kept as octets, which can have a false length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToyRaw<'a> {
    key: u16,
    length: usize,
    octets: Octets<'a>,
}

std::thread_local! {
    /// How many times this thread has read the key of an IE kept as octets.
    static KEYS_READ: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

fn raw(key: u16, length: usize, octets: &[u8]) -> ToyRaw<'static> {
    ToyRaw {
        key,
        length,
        octets: octets.to_vec().into(),
    }
}

impl oxirush_utils::fields::IntoOwned for ToyRaw<'_> {
    type Owned = ToyRaw<'static>;

    fn into_owned(self) -> ToyRaw<'static> {
        ToyRaw {
            key: self.key,
            length: self.length,
            octets: self.octets.into_owned(),
        }
    }
}

impl<'a> Raw<'a> for ToyRaw<'a> {
    type Key = u16;
    type Error = ToyError;

    fn new_with<'i, M: MakeOctets<'i, 'a>>(key: u16, content: &'i [u8]) -> Self {
        Self {
            key,
            length: content.len(),
            octets: M::octets(content),
        }
    }

    fn key(&self) -> u16 {
        KEYS_READ.set(KEYS_READ.get() + 1);
        self.key
    }

    fn content(&self) -> &[u8] {
        &self.octets
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), ToyError> {
        out.push((self.key as u8) << 4 | self.length as u8);
        out.extend_from_slice(&self.octets);
        Ok(())
    }

    fn encoded_len(&self) -> usize {
        1 + self.octets.len()
    }

    fn has_true_length(&self) -> bool {
        self.length == self.octets.len()
    }

    fn correct_length(&mut self) {
        self.length = self.octets.len();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToyError {
    TooLong(u16),
    Field(FieldError),
}

impl From<FieldError> for ToyError {
    fn from(error: FieldError) -> Self {
        Self::Field(error)
    }
}

interfaces! {
    /// The interfaces.
    pub struct Interfaces(u8) {
        /// The first.
        A,
        /// The second.
        B,
        /// The third.
        C,
    }
}

impl Protocol for Toy {
    type Key = u16;
    type Raw<'a> = ToyRaw<'a>;
    type Error = ToyError;
    type Interfaces = Interfaces;

    const HEADER: usize = 1;
    const ROOT: &'static str = "/toy";

    fn next_ie<'a>(octets: &mut &'a [u8]) -> Result<(u16, &'a [u8]), IeFault> {
        let (&header, rest) = octets.split_first().expect("the octets are not empty");
        let (ie_type, length) = (u16::from(header >> 4), u16::from(header & 0x0f));
        let Some((content, rest)) = rest.split_at_checked(length.into()) else {
            return Err(IeFault::Length {
                key: ie_type,
                length,
                available: rest.len(),
            });
        };
        *octets = rest;
        Ok((ie_type, content))
    }

    fn write_header(key: u16, ie: &mut [u8]) -> Result<(), ToyError> {
        match ie.len() - Self::HEADER {
            length @ 0..16 => ie[0] = (key as u8) << 4 | length as u8,
            _ => return Err(ToyError::TooLong(key)),
        }
        Ok(())
    }
}

impl Checking for Toy {
    type Deviation = Deviation<u16>;
    type Context = Interfaces;

    fn context(interfaces: Interfaces) -> Interfaces {
        interfaces
    }

    fn interfaces(context: Interfaces) -> Interfaces {
        context
    }

    fn deviation(
        path: &dyn core::fmt::Display,
        _table: &'static Table<Self>,
        finding: TableFinding<u16>,
        _context: Interfaces,
    ) -> Deviation<u16> {
        Deviation::new(path, finding)
    }
}

ies! {
    protocol: Toy, tree: false;
    1 "Flags" fixed(1) "2.1" => Flags;
    2 "Limits" variable "2.2" => Limits;
    3 "Text" variable "2.3" => Text<'a>;
    4 "Pair" grouped "Table 2-1" => Pair<'a>;
    5 "Old" variable "2.4";
    10 "Login" variable "2.5" => Login<'a>;
}

bits! {
    protocol: Toy, tree: false;
    /// Two flags.
    pub struct Flags "2.1" octets 1 {
        first "First": 0 1 1,
        level "Level": 0 5 3,
    }
}

layout! {
    protocol: Toy, tree: false;
    /// Optional limits.
    pub struct Limits "2.2" {
        flags(u8) { has_up "UP": 1, has_down "DOWN": 2 }
        up "Uplink": U24 if has_up,
        down "Downlink": u16 if has_down,
    }

    /// Any octets.
    pub struct Text<'a> "2.3" {
        fields { text "Text": Rest<'a> }
    }

    /// A secret.
    pub struct Login<'a> "2.5" {
        flags(u8) { has_password "PWD": 1 }
        password "Password": SecretTextLv8<'a> if has_password,
    }
}

table! {
    protocol: Toy, raw: ToyRaw, tree: false;
    /// A flag and a text.
    group Pair = 4, "Pair", "Table 2-1" {
        flags: "Flags" M Flags,
        text: "Text" C Text<'a> if |pair| pair.flags.as_ref().is_some_and(|flags| flags.first),
    }
}

table! {
    protocol: Toy, raw: ToyRaw, tree: false;
    /// A message with constructors for each interface.
    message Request = 1, "Request", "Table 1-1" by [A B] {
        flags: "Flags" M Flags,
        pairs: "Pair" M*2 Pair<'a> [A],
        limits: "Limits" M Limits [B C],
        text: "Text" O* Text<'a>,
    }
}

table! {
    protocol: Toy, raw: ToyRaw, tree: false;
    /// A message without rows.
    message Bare = 2, "Bare", "1.2" {}
}

pub struct Message<'a> {
    body: Body<'a>,
}

messages! {
    protocol: Toy, tree: false;
    1 Request,
    2 Bare [A],
}

fn deviations(octets: &[u8], interface: Interfaces) -> Vec<(String, tables::Problem<u16>)> {
    let body = Body::decode::<Borrowing>(1, octets).unwrap();
    let found = body.check(interface).into_iter();
    found.map(|found| (found.path, found.problem)).collect()
}

/// A message keeps its octets, and its size counts headers of 1 octet.
#[test]
fn a_message_keeps_its_octets() {
    let octets: &[u8] = &[
        0x32, b'h', b'i', // Text before the flags
        0x11, 0x71, // Flags
        0x43, 0x11, 0x00, 0x30, // Pair: Flags, an empty Text
        0x51, 9,    // Old: kept as octets
        0x90, // unknown
        0x26, 3, 0, 0, 1, 0, 2, // Limits
    ];
    let message = Message {
        body: Body::decode::<Borrowing>(1, octets).unwrap(),
    };
    let request = message.body::<Request>().unwrap();
    assert_eq!(request.flags().unwrap().level, 7);
    assert_eq!(request.text[0].text.0.as_ref(), b"hi");
    assert_eq!(request.limits().unwrap().up, Some(U24(1)));
    assert_eq!(request.raw, [raw(5, 1, &[9]), raw(9, 0, &[])]);
    let mut out = Vec::new();
    message.body.encode(&mut out).unwrap();
    assert_eq!(out, octets);
    assert_eq!(message.body.encoded_len(), octets.len());
    assert_eq!(message.body.clone().into_owned(), message.body);
}

/// Each interface has a constructor with its mandatory IEs.
#[test]
fn a_constructor_takes_the_mandatory_ies_of_its_interface() {
    let flags = Flags {
        level: 2,
        ..Default::default()
    };
    let on_a = Request::new_a(flags.clone(), [Pair::new(flags.clone())]);
    let on_b = Request::new_b(flags, Limits::default());
    assert!(on_a.check_on(Interfaces::A).is_empty());
    assert!(on_b.check_on(Interfaces::B).is_empty());
    assert!(!on_b.check_on(Interfaces::A).is_empty());
}

impl Request<'_> {
    fn check_on(&self, interface: Interfaces) -> Vec<Deviation<u16>> {
        Body::from(self.clone()).check(interface)
    }
}

/// The checks report the rows and the values at their paths.
#[test]
fn the_checks_report_rows_and_values() {
    use tables::Problem::Table as Row;
    let path = |path: &str| path.to_string();
    // No Flags, a Pair whose first flag needs a Text, and an unknown IE
    assert_eq!(
        deviations(&[0x42, 0x11, 0x01, 0x90], Interfaces::A),
        [
            (path("/toy/Flags"), Row(TableFinding::MandatoryMissing(1))),
            (path("/toy/9"), Row(TableFinding::Unexpected(9))),
            (
                path("/toy/Pair/0/Text"),
                Row(TableFinding::ConditionalMissing(3))
            ),
        ]
    );
    // Limits are not on interface A, and two octets are too many for Flags
    let found = deviations(&[0x12, 0x01, 0, 0x42, 0x11, 0x00, 0x21, 0], Interfaces::A);
    assert_eq!(
        found,
        [
            (path("/toy/Flags"), Row(TableFinding::InvalidLength(1))),
            (path("/toy/Limits"), Row(TableFinding::NotOnInterface(2))),
        ]
    );
}

/// A length that the header has no room for, and one that is past the end.
#[test]
fn a_length_that_does_not_fit_is_an_error() {
    let text = Text {
        text: Rest(vec![0; 16].into()),
        ..Default::default()
    };
    let request = Request::default().with_text(text);
    let mut out = Vec::new();
    assert_eq!(
        Body::from(request).encode(&mut out),
        Err(ToyError::TooLong(3))
    );
    assert_eq!(
        Body::decode::<Borrowing>(1, &[0x32, 0]),
        Err(IeFault::Length {
            key: 3,
            length: 2,
            available: 1
        })
    );
}

/// The checks report the IEs that a scope keeps as octets, and the false lengths.
#[test]
fn the_ies_of_no_row_that_a_scope_keeps_are_checked() {
    let scope = Bare {
        raw: vec![raw(5, 1, &[7]), raw(6, 1, &[8]), raw(7, 4, &[9])],
        order: Vec::new(),
    };
    let found = |scope: Bare| -> Vec<String> {
        let found = Body::from(scope).check(Interfaces::A).into_iter();
        found
            .map(|found| format!("{} {:?}", found.path, found.problem))
            .collect()
    };
    assert_eq!(
        found(scope),
        [
            "/toy/7 Table(InvalidLength(7))",
            "/toy/Old Table(Unexpected(5))",
            "/toy/6 Table(Unexpected(6))",
            "/toy/7 Table(Unexpected(7))",
        ]
    );
    assert_eq!(found(Bare::default()), [""; 0]);
}

/// The paths of repeated unknown IEs have their index among those of their type. The time
/// that this takes does not grow with the square of their number.
#[test]
fn many_unknown_ies_have_paths_in_linear_time() {
    let paths = |octets: &[u8]| -> Vec<String> {
        let found = deviations(octets, Interfaces::A).into_iter();
        found.map(|(path, _)| path).collect()
    };
    assert_eq!(
        paths(&[0x11, 0, 0x42, 0x11, 0, 0x90, 0x80, 0x91, 1, 0x70, 0x90]),
        ["/toy/9/0", "/toy/8", "/toy/9/1", "/toy/7", "/toy/9/2"]
    );

    let keys_read = |ies: usize| {
        let before = KEYS_READ.get();
        assert!(paths(&vec![0x90; ies]).contains(&format!("/toy/9/{}", ies - 1)));
        KEYS_READ.get() - before
    };
    let (some, twice) = (keys_read(500), keys_read(1000));
    assert!(
        twice < 3 * some,
        "{some} keys for 500 IEs, {twice} for 1000"
    );
}

#[test]
fn raw_singletons_have_an_index_only_in_a_list() {
    let positions = |octets: &[u8]| tables::kept_positions(&request(octets));
    assert_eq!(positions(&[0x10]), [None]);
    assert_eq!(positions(&[0x40]), [Some(0)]);
    assert_eq!(positions(&[0x11, 0x01, 0x10]), [Some(1)]);
    assert_eq!(positions(&[0x10, 0x11, 0x01]), [Some(0), Some(1)]);
    assert_eq!(
        positions(&[0x10; 512]),
        (0..512).map(Some).collect::<Vec<_>>()
    );
}

/// Sorting unknown keys also preserves the order of occurrences in a shuffled list.
#[test]
fn shuffled_unknown_ies_keep_their_occurrence_numbers() {
    let count_keys = |count: usize| {
        let mut scope = Bare::default();
        for index in 0..count {
            let key = (index as u16).wrapping_mul(40503);
            scope.raw.push(raw(key, 0, &[]));
        }
        let before = KEYS_READ.get();
        assert_eq!(tables::kept_positions(&scope), vec![None; count]);
        let reads = KEYS_READ.get() - before;

        for index in (0..count).rev() {
            scope.raw.push(scope.raw[index].clone());
        }
        let positions = tables::kept_positions(&scope);
        assert_eq!(positions[..count], vec![Some(0); count]);
        assert_eq!(positions[count..], vec![Some(1); count]);
        reads
    };
    let (some, twice) = (count_keys(1024), count_keys(2048));
    assert!(
        twice < 3 * some,
        "{some} keys for 1024 IEs, {twice} for 2048"
    );
}

/// More IEs of one row than a `u16` counts, before a row of the table that comes first.
#[test]
fn many_ies_out_of_order_keep_their_octets() {
    let octets = [[0x31, b'a'].repeat(70_000), vec![0x11, 0x71]].concat();
    assert_eq!(encoded(&request(&octets)), octets);
}

fn encoded(request: &Request) -> Vec<u8> {
    let mut octets = Vec::new();
    Body::from(request.clone()).encode(&mut octets).unwrap();
    octets
}

fn request(octets: &[u8]) -> Request<'_> {
    tables::decode_scope::<Borrowing, _>(octets).unwrap()
}

/// An appended value follows every received occurrence of its row.
#[test]
fn appended_ies_keep_their_priority() {
    let a = &[0x42, 0x11, 0x10][..];
    let b = &[0x42, 0x11, 0x20][..];
    let c = &[0x42, 0x11, 0x30][..];
    let text = &[0x31, b'x'][..];
    let unknown = &[0x91, 0x23][..];
    let malformed = &[0x41, 0x15][..];
    let empty = &[0x40][..];
    let flags = &[0x11, 0x01][..];
    for (before, after) in [
        // A later row comes first.
        ([text, a].concat(), [text, a, c].concat()),
        // A row with no previous occurrence follows the table.
        ([text, flags].concat(), [c, text, flags].concat()),
        // A row with empty or malformed IEs keeps those in place.
        (
            [a, text, empty, flags].concat(),
            [a, text, empty, c, flags].concat(),
        ),
        (
            [a, malformed, empty, text].concat(),
            [a, malformed, empty, c, text].concat(),
        ),
        (
            [unknown, empty, a, malformed, flags].concat(),
            [unknown, empty, a, malformed, c, flags].concat(),
        ),
        (
            [text, malformed, unknown].concat(),
            [text, malformed, c, unknown].concat(),
        ),
    ] {
        let mut edited = request(&before);
        assert_eq!(encoded(&edited), before);
        edited.push_pairs(Pair::new(Flags {
            level: 3,
            ..Default::default()
        }));
        let sent = encoded(&edited);
        assert_eq!(sent, after, "{before:02x?}");
        let reread = request(&sent);
        assert_eq!(reread.pairs, edited.pairs);
        assert_eq!(reread.raw, edited.raw);
        assert_eq!(
            tables::kept_positions(&reread),
            tables::kept_positions(&edited)
        );
    }
    // Pair allows two occurrences. The third stays in place as raw octets.
    let before = [a, text, b, flags].concat();
    let mut edited = request(&before);
    edited.pairs.push(Pair::new(Flags {
        level: 3,
        ..Default::default()
    }));
    let sent = encoded(&edited);
    assert_eq!(sent, [a, text, b, c, flags].concat());
    assert_eq!(request(&sent).raw, [raw(4, 2, &[0x11, 0x30])]);

    // Text has no occurrence limit.
    let before = [text, a, &[0x31, b'y'], flags].concat();
    let mut edited = request(&before);
    edited.push_text(Text {
        text: Rest(vec![b'z'].into()),
        ..Default::default()
    });
    let sent = encoded(&edited);
    assert_eq!(
        sent,
        [text, a, &[0x31, b'y'], &[0x31, b'z'], flags].concat()
    );
    assert_eq!(request(&sent).text, edited.text);
}

/// `clear_` leaves no IE of its type: a receiver would read a second one, which it ignored
/// before.
#[test]
fn clear_removes_the_ies_kept_as_octets() {
    // Flags twice, then an empty one, around a Text
    let mut twice = request(&[0x11, 0x71, 0x31, b'a', 0x11, 0x01, 0x90, 0x10]);
    assert_eq!(twice.raw.len(), 3);
    twice.clear_flags();
    assert_eq!(encoded(&twice), [0x31, b'a', 0x90]);
    assert_eq!(twice, request(&[0x31, b'a', 0x90]));

    // A malformed Pair between two others, in the order of the table and out of it
    for text in [&[][..], &[0x31, b'a']] {
        let pairs = [0x42, 0x11, 0x00, 0x41, 0x15, 0x42, 0x11, 0x01];
        let octets = [text, &pairs[..], &[0x11, 0x71]].concat();
        let mut request = request(&octets);
        assert_eq!((request.pairs.len(), request.raw.len()), (2, 1));
        request.clear_pairs();
        assert_eq!(encoded(&request), [text, &[0x11, 0x71]].concat());
        assert_eq!(request, self::request(&encoded(&request)));
    }
}

/// `set_` and `with_` replace the IEs of their type that are kept as octets: a receiver
/// reads the first one.
#[test]
fn set_replaces_the_ies_kept_as_octets() {
    let limits = || Limits {
        has_down: true,
        down: Some(7),
        ..Default::default()
    };
    // An empty Limits, or a malformed one, before IEs that are not in the order of the table
    for first in [&[0x20][..], &[0x21, 1]] {
        let octets = [first, &[0x31, b'a', 0x90, 0x11, 0x71]].concat();
        let mut set = request(&octets);
        assert!(set.limits().is_err());
        set.set_limits(limits());
        let sent = encoded(&set);
        assert_eq!(request(&sent).limits(), Ok(&limits()));
        assert_eq!(request(&sent).raw, [raw(9, 0, &[])]);
        assert_eq!(encoded(&request(&octets).with_limits(limits())), sent);
    }
    // A list keeps its malformed IE: only `clear_` removes it
    let mut list = request(&[0x11, 0, 0x41, 0x15]);
    list.push_pairs(Pair::new(Flags {
        level: 2,
        ..Default::default()
    }));
    assert_eq!(encoded(&list), [0x11, 0, 0x41, 0x15, 0x42, 0x11, 0x20]);
}

/// An IE of length 0 is written, and found when it is received.
#[test]
fn an_ie_of_length_0_can_be_written_and_found() {
    let octets = [0x11, 0x71, 0x31, b'a'];
    let mut request = request(&octets);
    assert!(!request.has_null(1) && !request.has_null(2));
    request.push_null(2);
    assert_eq!(encoded(&request), [0x11, 0x71, 0x20, 0x31, b'a']);
    assert!(request.has_null(2) && request.limits().is_err());

    // It replaces a value, and a value replaces it
    request.push_null(1).push_null(1);
    assert_eq!(encoded(&request), [0x10, 0x20, 0x31, b'a']);
    request.set_flags(Flags::default());
    assert_eq!(encoded(&request), [0x11, 0, 0x20, 0x31, b'a']);
    assert!(!request.has_null(1));

    // An IE that can repeat keeps its values
    request.push_null(3);
    assert_eq!(encoded(&request), [0x11, 0, 0x20, 0x31, b'a', 0x30]);
    let received = encoded(&request);
    assert!(self::request(&received).has_null(3));
    assert_eq!(self::request(&received).text().unwrap().len(), 1);
}

/// A value has its own checks, without a message.
#[test]
fn a_value_has_its_own_checks() {
    let value = Limits {
        has_up: true,
        ..Default::default()
    };
    assert_eq!(value.deviations().len(), 1);
    assert_eq!(<Text<'_> as tables::IeType>::IE_TYPE, 3);
    assert_eq!(
        Interfaces::A | Interfaces::B | Interfaces::C,
        Interfaces::ALL
    );
    assert_eq!(MESSAGE_TYPES[1].interfaces, Interfaces::A);
}

/// Each error and each finding of a check has a text.
#[test]
fn an_error_and_a_finding_have_a_text() {
    use tables::Problem;
    for (finding, text) in [
        (Finding::SpareBits, "spare bits are set"),
        (Finding::SpareValue { value: 5 }, "spare value 5"),
        (Finding::ReservedValue { value: 9 }, "reserved value 9"),
        (
            Finding::ReadAs { value: 3, read: 1 },
            "value 3 is read as 1",
        ),
        (
            Finding::Inconsistent { field: "Uplink" },
            "Uplink contradicts the flags or the other fields",
        ),
        (Finding::Rule("no digit"), "no digit"),
    ] {
        assert_eq!(finding.to_string(), text);
        let deviation = Deviation::<u16> {
            path: "/toy/Limits".into(),
            problem: Problem::Value(finding),
        };
        assert_eq!(deviation.to_string(), format!("{text} at /toy/Limits"));
    }
    for (finding, text) in [
        (
            TableFinding::MandatoryMissing(1),
            "missing mandatory IE type 1",
        ),
        (
            TableFinding::MandatoryIncorrect(1),
            "invalid mandatory IE type 1",
        ),
        (
            TableFinding::ConditionalMissing(1),
            "missing conditional IE type 1",
        ),
        (TableFinding::NullLength(1), "required IE type 1 is empty"),
        (
            TableFinding::ConditionalIncorrect(1),
            "invalid conditional IE type 1",
        ),
        (TableFinding::Incorrect(1), "invalid optional IE type 1"),
        (TableFinding::Repeated(1), "IE type 1 is repeated too often"),
        (
            TableFinding::Excluded(1),
            "unexpected IE type 1: its condition forbids it",
        ),
        (
            TableFinding::NotOnInterface(1),
            "unexpected IE type 1: this interface does not have it",
        ),
        (
            TableFinding::WithRejection(1),
            "unexpected IE type 1: the response rejects the request",
        ),
        (
            TableFinding::InvalidLength(1),
            "invalid length of IE type 1",
        ),
        (TableFinding::Unexpected(1), "unexpected IE type 1"),
    ] {
        assert_eq!(finding.to_string(), text);
        let deviation = Deviation::new(&"/toy/Flags", finding);
        assert_eq!(deviation.to_string(), format!("{text} at /toy/Flags"));
    }
    let with_instance = TableFinding::NullLength((87, 1));
    assert_eq!(
        with_instance.to_string(),
        "required IE type 87, instance 1 is empty"
    );
    let (ie, field) = ("Limits", "Uplink");
    assert_eq!(
        FieldError::Length { ie, field }.to_string(),
        "invalid Limits: Uplink is too large to encode"
    );
    let clause = "Clause 2.2";
    assert_eq!(
        FieldError::Inconsistent { ie, field, clause }.to_string(),
        "invalid Limits: Uplink contradicts the flags or the other fields (Clause 2.2)"
    );
    assert_eq!(
        IeFault::<u16>::HeaderCut { octets: 1 }.to_string(),
        "invalid IE header: expected a whole header, found 1 octet"
    );
    let (key, length, available) = ((87, 3), 9, 1);
    assert_eq!(
        IeFault::Length {
            key,
            length,
            available
        }
        .to_string(),
        "invalid length of IE type 87, instance 3: expected at most 1, found 9"
    );
}

/// No error and no finding shows a secret.
#[test]
fn an_error_and_a_finding_show_no_secret() {
    let (mark, long) = ("s3cret", "s3cret".repeat(50));
    let password = |text: &str| Some(SecretTextLv8(text.as_bytes().to_vec().into()));
    let mut shown = 0;
    for login in [
        // Too long for its length field
        Login {
            has_password: true,
            password: password(&long),
            ..Default::default()
        },
        // A password without its flag, and a spare bit
        Login {
            password: password(mark),
            spare: 0x80,
            ..Default::default()
        },
        // Octets after the last field
        Login {
            has_password: true,
            password: password(mark),
            extra: mark.as_bytes().into(),
            ..Default::default()
        },
    ] {
        let mut texts = Vec::new();
        if let Err(ToyError::Field(error)) = login.encode(&mut Vec::new()) {
            texts.push(format!("{error} {error:?}"));
        }
        for deviation in login.deviations() {
            texts.push(format!("{deviation} {deviation:?}"));
            texts.push(format!("{}", deviation.problem));
        }
        for text in &texts {
            assert!(!text.contains("s3c"), "{text}");
        }
        shown += texts.len();
    }
    assert!(shown >= 7, "{shown}");
}

/// The error of a row that a scope lacks names the row, the scope and its table, as the
/// table is written in `table!`.
#[test]
fn a_missing_row_is_named_with_its_table() {
    let missing = Missing {
        scope: "Create Session Request",
        id: "Table 7.2.1-1",
        row: "RAT Type",
        mandatory: true,
        length: None,
    };
    assert_eq!(
        missing.to_string(),
        "missing mandatory RAT Type in Create Session Request (Table 7.2.1-1)"
    );
    // A row of another presence, which a reader requires
    let missing = Missing {
        scope: "Create Session Response",
        id: "Clause 7.2.2",
        row: "PAA",
        mandatory: false,
        length: None,
    };
    assert_eq!(
        missing.to_string(),
        "missing PAA in Create Session Response (Clause 7.2.2)"
    );
    let error = Pair::default().flags().unwrap_err().to_string();
    assert_eq!(error, "missing mandatory Flags in Pair (Table 2-1)");
}

/// The error for an IE that is there and has no value does not call it missing.
#[test]
fn an_ie_that_does_not_decode_is_not_called_missing() {
    // Flags of no octet, Limits without the Uplink that its flag promises, and a Pair whose
    // IE is longer than the Pair
    let octets = [0x10, 0x21, 0x01, 0x42, 0x13, 0];
    let request: Request = tables::decode_scope::<Borrowing, _>(&octets).unwrap();
    let flags = request.flags().unwrap_err();
    assert_eq!(flags.length, Some(0));
    let errors = [
        flags,
        request.limits().unwrap_err(),
        request.pairs().unwrap_err(),
        request.text().unwrap_err(),
    ];
    assert_eq!(
        errors.map(|error| error.to_string()),
        [
            "empty mandatory Flags in Request (Table 1-1)",
            "undecoded mandatory Limits in Request (Table 1-1): 1 octet",
            "undecoded mandatory Pair in Request (Table 1-1): 2 octets",
            "missing Text in Request (Table 1-1)",
        ]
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
        "expected Create Session Response, found Echo Request"
    );
    let wrong = WrongMessage {
        expected: "Create Session Response",
        found: None,
    };
    assert_eq!(
        wrong.to_string(),
        "expected Create Session Response, found an unknown message type"
    );
}

/// `body` and `body_mut` return the message of the type that the caller names, and
/// the struct has the message type of the list.
#[test]
fn a_body_is_read_and_changed_by_its_type() {
    fn number<B: MessageBody<MessageType = u8>>() -> u8 {
        B::MESSAGE_TYPE
    }
    let mut message = Message {
        body: Bare::default().into(),
    };
    assert_eq!(message.body::<Bare>(), Ok(&Bare::default()));
    assert!(message.body_mut::<Bare>().is_ok());
    let wrong = WrongMessage {
        expected: "Request",
        found: Some("Bare"),
    };
    assert_eq!(message.body::<Request>().unwrap_err(), wrong);
    assert_eq!(message.body_mut::<Request>().unwrap_err(), wrong);
    assert_eq!((number::<Request>(), number::<Bare>()), (1, 2));
    // An unknown message type has no name
    let octets = Octets::from(&[0u8][..]);
    let message_type = 9;
    let body = Body::Other {
        message_type,
        octets,
    };
    assert_eq!(Message { body }.body::<Bare>().unwrap_err().found, None);
}

/// A protocol whose IEs have a type and an instance, with the largest table.
mod instances {
    use super::*;
    use oxirush_utils::tables::{AnyInterface, RawIe};

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Wide;

    impl Protocol for Wide {
        type Key = (u16, u8);
        type Raw<'a> = RawIe<'a, Self>;
        type Error = ToyError;
        type Interfaces = AnyInterface;

        const HEADER: usize = 3;
        const ROOT: &'static str = "/wide";

        fn next_ie<'a>(octets: &mut &'a [u8]) -> Result<((u16, u8), &'a [u8]), IeFault<(u16, u8)>> {
            let [ie_type, instance, length, rest @ ..] = *octets else {
                return Err(IeFault::HeaderCut {
                    octets: octets.len(),
                });
            };
            let (content, rest) = rest.split_at(usize::from(*length));
            *octets = rest;
            Ok(((u16::from(*ie_type), *instance), content))
        }

        fn write_header(key: (u16, u8), ie: &mut [u8]) -> Result<(), ToyError> {
            let length = (ie.len() - Self::HEADER) as u8;
            ie[..3].copy_from_slice(&[key.0 as u8, key.1, length]);
            Ok(())
        }
    }

    impl Checking for Wide {
        type Deviation = Deviation<(u16, u8)>;
        type Context = AnyInterface;

        fn context(interfaces: AnyInterface) -> AnyInterface {
            interfaces
        }

        fn interfaces(context: AnyInterface) -> AnyInterface {
            context
        }

        fn deviation(
            path: &dyn core::fmt::Display,
            _table: &'static Table<Self>,
            finding: TableFinding<(u16, u8)>,
            _context: AnyInterface,
        ) -> Deviation<(u16, u8)> {
            Deviation::new(path, finding)
        }
    }

    ies! {
        protocol: Wide, tree: false;
        1 "Octet" fixed(1) "1.1" => Octet;
    }

    bits! {
        protocol: Wide, tree: false;
        /// An octet.
        pub struct Octet "1.1" octets 1 { value "Value": 0 1 8 }
    }

    macro_rules! wide {
        ($($field:ident $instance:literal)*) => {
            table! {
                protocol: Wide, tree: false;
                /// A table with as many rows as possible.
                message Largest = 1, "Largest", "1.2" {
                    $($field: "Octet" O Octet $instance),*
                }
            }
        };
    }

    #[rustfmt::skip]
    wide! {
        r0 0 r1 1 r2 2 r3 3 r4 4 r5 5 r6 6 r7 7 r8 8 r9 9
        r10 10 r11 11 r12 12 r13 13 r14 14 r15 15 r16 16 r17 17 r18 18 r19 19
        r20 20 r21 21 r22 22 r23 23 r24 24 r25 25 r26 26 r27 27 r28 28 r29 29
        r30 30 r31 31 r32 32 r33 33 r34 34 r35 35 r36 36 r37 37 r38 38 r39 39
        r40 40 r41 41 r42 42 r43 43 r44 44 r45 45 r46 46 r47 47 r48 48 r49 49
        r50 50 r51 51 r52 52 r53 53 r54 54 r55 55 r56 56 r57 57 r58 58 r59 59
        r60 60 r61 61 r62 62 r63 63 r64 64 r65 65 r66 66 r67 67 r68 68 r69 69
        r70 70 r71 71 r72 72 r73 73 r74 74 r75 75 r76 76 r77 77 r78 78 r79 79
        r80 80 r81 81 r82 82 r83 83 r84 84 r85 85 r86 86 r87 87 r88 88 r89 89
        r90 90 r91 91 r92 92 r93 93 r94 94 r95 95 r96 96 r97 97 r98 98 r99 99
        r100 100 r101 101 r102 102 r103 103 r104 104 r105 105 r106 106 r107 107 r108 108 r109 109
        r110 110 r111 111 r112 112 r113 113 r114 114 r115 115 r116 116 r117 117 r118 118 r119 119
        r120 120 r121 121 r122 122 r123 123 r124 124 r125 125 r126 126 r127 127
    }

    /// Every row has its place, up to the last of `MAX_ROWS`, in any order.
    #[test]
    fn a_table_has_up_to_max_rows() {
        assert_eq!(Largest::table().rows.len(), tables::MAX_ROWS);
        let ies = |instances: &mut dyn Iterator<Item = u8>| -> Vec<u8> {
            instances.flat_map(|at| [1, at, 1, at]).collect()
        };
        // An unknown instance in the middle, then all rows backwards
        let octets = ies(&mut (0..64).rev().chain([200]).chain((64..128).rev()));
        let largest: Largest = tables::decode_scope::<Borrowing, _>(&octets).unwrap();
        assert_eq!(largest.r127.as_ref().map(|octet| octet.value), Some(127));
        assert_eq!(largest.raw[0].key, (1, 200));
        let mut out = Vec::new();
        tables::encode_scope(&largest, &mut out).unwrap();
        assert_eq!(out, octets);
        let mut found = Vec::new();
        tables::check_scope(&largest, &Path::Root("/wide"), AnyInterface, &mut found);
        assert_eq!(found.len(), 1, "{found:?}");
    }
}

/// `table!` calls these at compile time.
#[test]
fn a_table_does_not_compile_with_a_wrong_number() {
    let refused = |check: fn()| std::panic::catch_unwind(check).is_err();
    assert!(refused(|| tables::check_keys(&[
        (1, None),
        (2, None),
        (1, None)
    ])));
    assert!(refused(|| tables::check_keys(&[
        (1, Some(0)),
        (1, Some(0))
    ])));
    tables::check_keys(&[(1, None), (2, None)]);
    tables::check_keys(&[(1, Some(0)), (1, Some(1)), (2, Some(0))]);
    assert!(refused(|| tables::check_number(9, 2)));
    assert!(refused(|| tables::check_members(&["Flags", "Octets"])));
    tables::check_members(&["Octet", "Octets of the user", "unknown octets"]);
    assert!(refused(|| check_names(&["Flags", "Cause", "Flags"])));
    // One name for a tree
    assert!(refused(|| check_names(&["Flow A", "flow-a"])));
    assert!(refused(|| check_names(&["-", "+", "-"])));
    check_names(&["Flags", "Flag", "Flags 2", "-", "+"]);
    tables::check_number(2, 2);
}

/// `present` has a bit for each row with a value, and `MANDATORY` one for each
/// row that some interface requires.
#[test]
fn the_rows_of_a_scope_are_bits() {
    use tables::Scope;

    assert_eq!(Request::MANDATORY, 0b0111);
    assert_eq!(Pair::MANDATORY, 0b01);
    assert_eq!(Bare::MANDATORY, 0);
    let mut request = Request::default();
    assert_eq!(request.present(), 0);
    request.push_text(Text::default());
    request.push_text(Text::default());
    request.set_limits(Limits::default());
    assert_eq!(request.present(), 0b1100);
    request.clear_text();
    request.push_pairs(Pair::default());
    // An IE that is kept as octets is no value of its row.
    request.raw.push(raw(1, 0, &[]));
    assert_eq!(request.present(), 0b0110);
}

/// `needed` of a row is the one of its rules on the interfaces.
#[test]
fn a_row_says_how_many_ies_an_interface_needs() {
    use Interfaces as I;

    let sets = [I::A, I::B, I::C, I::A | I::B, I::B | I::C, I::ALL];
    for row in Request::table().rows.iter().chain(Pair::table().rows) {
        for set in sets {
            let rules = row.on(set).map_or(0, |on| on.needed);
            assert_eq!(row.needed(set), rules, "{} on {set:?}", row.name);
        }
    }
    let needed = |set| Request::table().rows.iter().map(move |row| row.needed(set));
    assert_eq!(needed(I::A).collect::<Vec<_>>(), [1, 1, 0, 0]);
    assert_eq!(needed(I::B).collect::<Vec<_>>(), [1, 0, 1, 0]);

    // A row that stands for two of the specification: mandatory on A, optional everywhere
    let role = |presence, interfaces| Role {
        name: "Flags",
        presence,
        repeat: Repeat::Once,
        interfaces,
    };
    let roles = [
        role(Presence::Mandatory, I::A),
        role(Presence::Optional, I::ALL),
    ];
    let row = Row::<Toy> {
        name: "Flags",
        key: 1,
        roles: Box::leak(Box::new(roles)),
        content: None,
        checked: false,
    };
    for set in sets {
        assert_eq!(row.needed(set), row.on(set).unwrap().needed, "{set:?}");
    }
    assert_eq!([I::A, I::B, I::ALL].map(|set| row.needed(set)), [1, 0, 0]);
}

/// Each mandatory IE that is missing is reported, not only the first one.
#[test]
fn every_missing_mandatory_ie_is_reported() {
    use tables::Problem::Table as Row;
    let missing = |path: &str, ie_type| {
        let finding = TableFinding::MandatoryMissing(ie_type);
        (path.to_string(), Row(finding))
    };
    let (flags, pair) = (missing("/toy/Flags", 1), missing("/toy/Pair", 4));
    let limits = missing("/toy/Limits", 2);
    assert_eq!(
        deviations(&[], Interfaces::A),
        [flags.clone(), pair.clone()]
    );
    assert_eq!(deviations(&[], Interfaces::B), [flags, limits.clone()]);
    assert_eq!(deviations(&[0x11, 0], Interfaces::A), [pair]);
    assert_eq!(deviations(&[0x11, 0], Interfaces::B), [limits]);
}

/// A receiver uses the first IE of a row, also one that has no value.
#[test]
fn an_ie_after_one_without_a_value_is_kept_as_octets() {
    // An empty Limits, or a malformed one, before one that decodes
    for first in [&[0x20][..], &[0x21, 1]] {
        let octets = [first, &[0x21, 0]].concat();
        let request = request(&octets);
        assert!(request.limits().is_err());
        assert_eq!(request.raw.len(), 2);
        assert_eq!(encoded(&request), octets);
    }
    // Every Text is used
    let texts = request(&[0x30, 0x31, b'a']);
    assert_eq!((texts.text.len(), texts.raw.len()), (1, 1));
}

/// The table of numbers that `ies!` writes finds what a search finds.
#[test]
fn an_ie_type_is_found_by_its_number() {
    use tables::Registry;

    /// The types of `Toy`, without the table of `ies!`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Searched;

    impl Protocol for Searched {
        type Key = u16;
        type Raw<'a> = tables::RawIe<'a, Self>;
        type Error = ToyError;
        type Interfaces = Interfaces;

        const HEADER: usize = 1;
        const ROOT: &'static str = "/searched";

        fn next_ie<'a>(octets: &mut &'a [u8]) -> Result<(u16, &'a [u8]), IeFault> {
            Toy::next_ie(octets)
        }

        fn write_header(key: u16, ie: &mut [u8]) -> Result<(), ToyError> {
            Toy::write_header(key, ie)
        }
    }

    impl Registry for Searched {
        fn ie_types() -> &'static [tables::IeTypeInfo<Self>] {
            static TYPES: std::sync::OnceLock<Vec<tables::IeTypeInfo<Searched>>> =
                std::sync::OnceLock::new();
            TYPES.get_or_init(|| {
                let types = Toy::ie_types().iter();
                let types = types.map(|info| tables::IeTypeInfo {
                    ie_type: info.ie_type,
                    name: info.name,
                    form: info.form,
                    fixed: info.fixed,
                    clause: info.clause,
                    secret: info.secret,
                    members: info.members,
                    scalar: info.scalar,
                    tables: &[],
                });
                types.collect()
            })
        }
    }

    for number in 0..=u16::MAX {
        let listed = Toy::ie_types().iter().find(|info| info.ie_type == number);
        let name = listed.map(|info| info.name);
        assert_eq!(Toy::ie_type_info(number).map(|info| info.name), name);
        assert_eq!(Searched::ie_type_info(number).map(|info| info.name), name);
    }
    // Numbers too high for a table are searched.
    assert_eq!(tables::places_len(&[1, 4095]), 4096);
    assert_eq!(tables::places_len(&[1, 4096]), 0);
    assert_eq!(tables::places(&[1, 4096]), [0; 0]);
    assert_eq!(tables::places_len(&[]), 0);
}

/// Any message of up to four IEs keeps its octets. In table order,
/// messages of typed values need no record of that order.
#[test]
fn every_order_of_ies_is_kept() {
    // Of each row a value, an empty IE and one that does not decode, and two IEs
    // without a row, by the place that each has in the order of the table.
    let ies: [(usize, &[u8]); 10] = [
        (0, &[0x11, 0x71]),
        (0, &[0x10]),
        (2, &[0x42, 0x11, 0x71]),
        (2, &[0x40]),
        (4, &[0x21, 0]),
        (4, &[0x20]),
        (6, &[0x31, b'a']),
        (6, &[0x30]),
        (9, &[0x51, 9]),
        (9, &[0x90]),
    ];
    let count = ies.len();
    for length in 0..=4u32 {
        for number in 0..count.pow(length) {
            let chosen = (0..length).map(|at| ies[number / count.pow(at) % count]);
            let octets: Vec<u8> = chosen.clone().flat_map(|(_, ie)| ie).copied().collect();
            let request: Request = tables::decode_scope::<Borrowing, _>(&octets).unwrap();
            let mut out = Vec::new();
            tables::encode_scope(&request, &mut out).unwrap();
            assert_eq!(out, octets);
            let places: Vec<_> = chosen.map(|(place, _)| place).collect();
            if !places.is_sorted() {
                assert!(!request.order.is_empty(), "{octets:02x?}");
            }
            let kept = request.raw.iter().any(|ie| ie.key < 5);
            if places.is_sorted() && !kept {
                assert!(request.order.is_empty(), "{octets:02x?}");
            }
        }
    }
}
