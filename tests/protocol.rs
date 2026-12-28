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

//! The trees of a small protocol: what an error and a `Debug` hide, and edits by path.

use core::fmt;
use oxirush_utils::fields::{
    Borrowing, Copying, Each, FieldError, Narrow, SecretLv8, SecretTextLv8, TextLv8,
};
use oxirush_utils::tables::{
    self, AnyInterface, Checking, Deviation, IeFault, Protocol, RawIe, Table, TableFinding,
};
use oxirush_utils::tree::{Reading, Refused, Takes, Value};
use oxirush_utils::{ies, layout, messages, named_values, table, tree};

/// A common alias, which the macros must not take for the `Result` of `core`.
pub type Result<T> = core::result::Result<T, Error>;

/// A protocol whose IEs have a type and a length of one octet each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Small;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    TooLong,
    Field(FieldError),
}

impl From<FieldError> for Error {
    fn from(error: FieldError) -> Self {
        Self::Field(error)
    }
}

impl Protocol for Small {
    type Key = u16;
    type Raw<'a> = RawIe<'a, Self>;
    type Error = Error;
    type Interfaces = AnyInterface;

    const HEADER: usize = 2;
    const ROOT: &'static str = "/small";

    fn next_ie<'a>(octets: &mut &'a [u8]) -> core::result::Result<(u16, &'a [u8]), IeFault> {
        let [ie_type, length, rest @ ..] = *octets else {
            return Err(IeFault::HeaderCut {
                octets: octets.len(),
            });
        };
        let (ie_type, length) = (u16::from(*ie_type), u16::from(*length));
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

    fn write_header(ie_type: u16, ie: &mut [u8]) -> Result<()> {
        ie[0] = ie_type as u8;
        ie[1] = u8::try_from(ie.len() - Self::HEADER).map_err(|_| Error::TooLong)?;
        Ok(())
    }

    // Has no value, so that its key is known here alone.
    fn holds_secret(ie_type: u16) -> bool {
        ie_type == 6
    }
}

impl Checking for Small {
    type Deviation = Deviation<u16>;
    type Context = AnyInterface;

    fn context(interfaces: AnyInterface) -> AnyInterface {
        interfaces
    }

    fn interfaces(context: AnyInterface) -> AnyInterface {
        context
    }

    fn deviation(
        path: &dyn fmt::Display,
        _table: &'static Table<Self>,
        finding: TableFinding<u16>,
        _context: AnyInterface,
    ) -> Deviation<u16> {
        Deviation::new(path, finding)
    }
}

/// An IE kept as octets has a second member, which a tree may leave out.
impl tables::TreeProtocol for Small {
    const WIRE_ORDER: bool = true;
    const KEPT: &'static Takes = &Takes::Members(
        None,
        &[
            ("octets", &Takes::Octets(None)),
            ("Length", &Takes::Number(255)),
        ],
    );

    fn raw_tree(ie: &RawIe<'_, Self>) -> Value {
        tree!({"octets": tree::octets(&ie.octets), "Length": ie.octets.len()})
    }

    fn read_raw<'a>(
        ie_type: u16,
        value: &Value,
        reading: &mut Reading,
    ) -> core::result::Result<RawIe<'a, Self>, Refused> {
        let members = reading.members(value, &["octets", "Length"])?;
        let octets = reading.member(&members, "octets", |value, reading| reading.octets(value))?;
        let length = octets.len() as u64;
        reading.optional(&members, "Length", |value, reading| {
            reading.unsigned(value, length, length)
        })?;
        Ok(tables::Raw::new_with::<Copying>(ie_type, &octets))
    }
}

ies! {
    protocol: Small, tree: true;
    1 "Name" variable "Clause 7.1" => Name<'a>;
    2 "Login" variable "Clause 7.2" => Login<'a>;
    3 "Session" grouped "Table 7.3" => Session<'a>;
    4 "Flow" grouped "Table 7.4" => Flow<'a>;
    5 "Group" grouped "Table 7.5" => Group<'a>;
    6 "Key" variable "Clause 7.6";
    7 "Proof" variable "Clause 7.7" => Proof<'a>;
    8 "Ports" variable "Clause 7.8" => Ports;
    9 "Mode" variable "Clause 7.9" => Mode;
    10 "Route" variable "Clause 7.10" => Route;
    11 "M" variable "Clause 7.11" => M<'a>;
    12 "Row" grouped "Table 7.12" => Row<'a>;
    13 "Wide" variable "Clause 7.13" => Wide;
}

named_values! {
    /// How a value is sent.
    pub enum Sent "Table 7.9" bits 4 { 0 Never "never", 1 Once "once" }
}

named_values! {
    /// A type with the name of a parameter that a macro could have.
    pub enum D "Table 7.11" bits 4 { 0 Low "low", 1 High "high" }
}

layout! {
    protocol: Small, tree: true;
    /// A name.
    pub struct Name<'a> "Clause 7.1" {
        fields {
            /// It has 255 octets at most.
            name "Name": TextLv8<'a>
        }
    }

    /// A name and its password.
    pub struct Login<'a> "Clause 7.2" {
        fields { level "Level": u8, password "Password": SecretTextLv8<'a> }
    }

    /// The ports of an application.
    pub struct Ports "Clause 7.8" {
        fields { ports "Port": Each<u16> }
    }

    /// A value with spare bits above it.
    pub struct Mode "Clause 7.9" {
        fields { sent "Sent": Narrow<Sent> }
    }

    /// A named value beside a flag.
    pub struct Route "Clause 7.10" {
        flags(u8) {
            sent "Sent": 1 / 2 as Sent,
            /// Whether there is a port.
            has_port "HAS": 3
        }
        /// The port of the peer.
        port "Port": u16 if has_port,
    }

    /// Fields in a word of 64 bits.
    pub struct Wide "Clause 7.13" {
        flags(u64) { low "Low": 1, priority "Priority": 37 / 6, sent "Sent": 62 / 2 as Sent }
    }

    /// A type with the name of a parameter that a macro could have.
    pub struct M<'a> "Clause 7.11" {
        fields { d "D": Narrow<D>, k "K": TextLv8<'a> }
    }

    /// A secret between other fields.
    pub struct Proof<'a> "Clause 7.7" {
        fields { method "Method": u16, user "User": TextLv8<'a>, secret "Secret": SecretLv8<'a> }
        flags(u8) { has_port "HAS": 1 }
        port "Port": u16 if has_port,
        realm "Realm": TextLv8<'a>,
    }
}

table! {
    protocol: Small, tree: true;
    /// Contains a login.
    group Session = 3, "Session", "Table 7.3" {
        name: "Name" O Name<'a>,
        login: "Login" O Login<'a>,
        flows: "Flow" O* Flow<'a>,
    }
}

table! {
    protocol: Small, tree: true;
    /// Contains no secret.
    group Flow = 4, "Flow", "Table 7.4" {
        name: "Name" O Name<'a>,
    }
}

table! {
    protocol: Small, tree: true;
    /// Contains a login two levels down.
    group Group = 5, "Group", "Table 7.5" {
        name: "Name" O Name<'a>,
        session: "Session" O Session<'a>,
        proofs: "Proof" O* Proof<'a>,
    }
}

table! {
    protocol: Small, tree: true;
    /// A type with the name of one that a macro could have.
    group Row = 12, "Row", "Table 7.12" {
        m: "M" M M<'a>,
    }
}

table! {
    protocol: Small, tree: true;
    /// A request.
    message Request = 1, "Request", "Table 6.1" {
        name: "Name" O Name<'a>,
        login: "Login" O Login<'a>,
        session: "Session" O Session<'a>,
        flows: "Flow" O* Flow<'a>,
        groups: "Group" O* Group<'a>,
        proof: "Proof" O Proof<'a>,
        ports: "Ports" O Ports,
        mode: "Mode" O Mode,
        route: "Route" O Route,
        m: "M" O M<'a>,
        rows: "Row" O* Row<'a>,
    }
}

/// `with_name("a")` creates the IE from its value.
impl<'a> From<&'a str> for Name<'a> {
    fn from(name: &'a str) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }
}

pub struct Message<'a> {
    pub body: Body<'a>,
}

messages! {
    protocol: Small, tree: true;
    1 Request,
}

fn read(ies: &Value) -> core::result::Result<Body<'static>, tree::Error> {
    tree::read(ies, "ies", |value, reading| {
        Body::from_ies_tree(Ok(0), value, reading)
    })
}

fn encoded(body: &Body<'_>) -> Vec<u8> {
    let mut octets = Vec::new();
    body.encode(&mut octets).unwrap();
    octets
}

/// An IE that repeats more often than its row allows is an entry beside the value.
#[test]
fn the_tree_of_a_repeated_ie_has_its_value_and_its_octets() {
    let octets = [1, 2, 1, b'a', 1, 2, 1, b'b'];
    let body = Body::decode::<Borrowing>(1, &octets).unwrap();
    let ies = tree!({"Name": ["a", {"octets": "0162", "Length": 2}]});
    assert_eq!(body.ies_tree(), ies);
    assert_eq!(encoded(&read(&ies).unwrap()), octets);
}

/// A row that can repeat takes each value of a list. Another one takes one value.
#[test]
fn only_an_ie_that_can_repeat_has_two_values() {
    let ies = tree!({"Flow": [{"Name": "a"}, {"Name": "b"}]});
    let octets = [4, 4, 1, 2, 1, b'a', 4, 4, 1, 2, 1, b'b'];
    assert_eq!(encoded(&read(&ies).unwrap()), octets);
    assert_eq!(
        read(&tree!({"Name": ["a", "b"]})).unwrap_err().to_string(),
        "invalid ies: expected one value, and {\"octets\": ...} for each repetition at /Name/1"
    );
}

/// A field can stand anywhere in 64 bits of flags.
#[test]
fn flags_of_64_bits_have_fields_of_several_bits() {
    use oxirush_utils::tables::Codec as _;
    let octets = [0x20, 0, 0x02, 0xb0, 0, 0, 0, 0x01];
    let wide = Wide::decode(&octets).unwrap();
    assert_eq!((wide.low, wide.priority, wide.spare), (true, 0x2b, 0));
    assert_eq!(wide.sent, Sent::Once);
    let mut encoded = Vec::new();
    wide.encode(&mut encoded).unwrap();
    assert_eq!(encoded, octets);
}

/// The IEs are encoded in the order of the tree, for a protocol that asks for it.
#[test]
fn a_tree_gives_its_order_to_the_ies() {
    let ies = tree!({
        "Mode": {"Sent": "once"},
        "Name": {"Name": "a"},
        "Flow": [{"Name": {"Name": "b"}}],
    });
    let octets = [9, 1, 1, 1, 2, 1, b'a', 4, 4, 1, 2, 1, b'b'];
    assert_eq!(encoded(&read(&ies).unwrap()), octets);
}

/// Two members that name the same row.
#[test]
fn an_ie_that_a_tree_has_twice_is_an_error() {
    let error = |ies: Value| read(&ies).unwrap_err().to_string();
    assert_eq!(
        error(tree!({"Login": null, "Ports": null, "ports": null})),
        "invalid ies: duplicate IE Ports, written as \"Ports\" and \"ports\""
    );
    assert_eq!(
        error(tree!({"name": null, "Mode": null, "NAME": null})),
        "invalid ies: duplicate IE Name, written as \"name\" and \"NAME\""
    );
    // The error returns the name that the tree has.
    let member = |ies: Value| read(&ies).unwrap_err().member().map(String::from);
    let repeated = tree!({"Ports": null, "ports": null});
    assert_eq!(member(repeated).as_deref(), Some("ports"));
    assert_eq!(member(tree!({"Bogus": 1})).as_deref(), Some("Bogus"));
}

/// `octets` is found without regard to case and punctuation, as every name.
#[test]
fn the_name_of_the_octets_can_be_written_in_other_ways() {
    for name in ["octets", "Octets", "-octets", "_OCTETS_"] {
        let body = read(&tree!({"Name": {name: "0161"}})).unwrap();
        assert_eq!(encoded(&body), [1, 2, 1, b'a'], "{name}");
    }
}

/// An IE that may hold a secret, alone or in a grouped IE.
#[test]
fn an_ie_with_a_secret_field_holds_a_secret() {
    let secret = |ie_type| tables::holds_secret::<Small>(ie_type);
    let held: Vec<u16> = (0..=12).filter(|ie_type| secret(*ie_type)).collect();
    // The login, the session and the group that contain one, the key and the proof
    assert_eq!(held, [2, 3, 5, 6, 7]);
}

/// `{"octets": ..}` and a malformed IE hide a secret too.
#[test]
fn an_ie_with_a_secret_is_hidden_when_it_is_octets() {
    let mark = "s3cret";
    let hidden = |ies: Value| {
        let error = read(&ies).unwrap_err();
        let texts = format!("{error} {error:?}");
        assert!(!texts.contains("s3c"), "{ies}: {texts}");
        error.to_string()
    };
    let found = "expected octets of two hexadecimal digits each, found a string";
    for (name, at) in [
        ("Login", "/Login/octets"),
        ("Session", "/Session/octets"),
        ("Key", "/Key/octets"),
        ("6", "/6/octets"),
    ] {
        let error = hidden(tree!({name: {"octets": mark}}));
        assert!(error.contains(found) && error.ends_with(at), "{error}");
    }
    // Inside a grouped IE that is written as an object
    hidden(tree!({"Session": {"Login": {"octets": mark}}}));
    hidden(tree!({"Group": [{"Session": {"octets": mark}}]}));
    // In the place of an object or a list
    for name in ["Login", "Session", "Group"] {
        hidden(tree!({name: mark}));
        hidden(tree!({name: [mark]}));
    }
    // The octets of the IEs as text, in the place of the IEs
    hidden(tree!(mark));
    hidden(tree!({"Flow": [mark]}));
    // The other fields of the value, which may be the misplaced secret
    hidden(tree!({"Login": {"Level": mark, "Password": "x"}}));
    hidden(tree!({"Login": {"Level": 1, "Password": 1, "Unknown": mark}}));

    // An IE that holds none is shown, also beside one that does
    for (ies, at) in [
        (tree!({"Name": {"octets": mark}}), "/Name/octets"),
        (tree!({"Flow": [{"octets": mark}]}), "/Flow/0/octets"),
        (
            tree!({"Session": {"Name": {"octets": mark}}}),
            "/Session/Name/octets",
        ),
    ] {
        let error = read(&ies).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "invalid ies: expected octets of two hexadecimal digits each, found \"s3cret\" at {at}"
            )
        );
    }
}

/// A message in the wrong place, or something else in the place of one of its members.
#[test]
fn an_error_of_a_message_shows_no_ie() {
    let secret = tree!({"Key": {"octets": "s3cret"}});
    let message = tree!({"message": "Request", "header": {"Sequence": 1}, "ies": secret.clone()});
    for written in [
        tree!([message.clone()]),
        tree!({"message": message.clone()}),
        tree!({"message": "Request", "header": [message.clone()], "ies": {}}),
        tree!({"message": "Request", "header": {"Sequence": message.clone()}, "ies": {}}),
        tree!({"message": "Request", "header": {"Sequence": 1}, "ies": [secret.clone()]}),
        tree!({"message": "Request", "header": {"Sequence": 1}, "ies": "s3cret"}),
        tree!({"message": "Request", "header": {"Sequence": 1}, "ies": {"Name": secret.clone()}}),
        tree!({"message": "Request", "header": {"Sequence": 1}, "ies": {"Name": [secret.clone()]}}),
    ] {
        let error = tree::read(&written, "message", |value, reading| {
            let members = reading.members(value, &["message", "header", "ies"])?;
            let kind = reading.member(&members, "message", |value, reading| {
                reading.named(value, &["Request"])
            })?;
            reading.member(&members, "header", |value, reading| {
                let header = reading.members(value, &["Sequence"])?;
                reading.member(&header, "Sequence", |value, reading| {
                    reading.unsigned(value, 0, 255)
                })
            })?;
            reading.member(&members, "ies", |value, reading| {
                Body::from_ies_tree(Ok(kind), value, reading)
            })
        })
        .unwrap_err();
        for error in [error.clone(), tables::located::<Small>(&written, error)] {
            let texts = format!("{error} {error:?}");
            assert!(!texts.contains("s3c"), "{written}: {texts}");
        }
    }
}

/// The `Debug` of a decoded message shows no secret, whether its IEs decode or not.
#[test]
fn debug_hides_a_secret_that_is_kept_as_octets() {
    // The length of the password is wrong, so each login is kept as octets.
    let login = b"\x02\x08\x01\x09s3cret";
    let mut octets = login.to_vec();
    octets.extend([3, login.len() as u8]);
    octets.extend(login);
    // A repeated session is kept as octets, and so is the key.
    octets.extend([3, login.len() as u8]);
    octets.extend(login);
    octets.extend(b"\x06\x06s3cret");
    octets.extend(b"\x01\x05shown");
    let body = Body::decode::<Borrowing>(1, &octets).unwrap();
    let text = format!("{body:?}");
    let marked = |mark: &[u8]| {
        mark.iter()
            .map(|octet| format!("{octet:02x}"))
            .collect::<String>()
    };
    assert!(
        !text.contains(&marked(b"s3c")) && !text.contains("s3c"),
        "{text}"
    );
    assert!(text.contains(&marked(b"shown")), "{text}");
    let mut encoded = Vec::new();
    body.encode(&mut encoded).unwrap();
    assert_eq!(encoded, octets);
}

/// A message of an unknown type can have a secret.
#[test]
fn an_unknown_message_shows_no_octets() {
    let body = Body::decode::<Borrowing>(9, b"\x06\x06s3cret").unwrap();
    assert_eq!(
        format!("{body:?}"),
        "Other { message_type: 9, octets: 8 octets }"
    );
    for written in [
        tree!({"octets": "s3cret"}),
        tree!("s3cret"),
        tree!({"s3cret": 1}),
    ] {
        let error = tree::read(&written, "ies", |value, reading| {
            Body::from_ies_tree(Err(9), value, reading)
        });
        let error = error.unwrap_err();
        assert!(!format!("{error} {error:?}").contains("s3c"), "{error}");
    }
}

/// A password whose length is too small: its last octets are after the last field.
#[test]
fn debug_hides_the_octets_after_a_secret() {
    let login = <Login as tables::Codec>::decode(b"\x01\x01s3cret").unwrap();
    assert_eq!(login.extra[..], *b"3cret");
    assert_eq!(
        format!("{login:?}"),
        "Login { level: 1, password: SecretTextLv8(1 octets), extra: 5 octets }"
    );
}

/// With a wrong length, the other fields of a value have octets of its secret.
#[test]
fn debug_hides_the_fields_that_a_secret_can_move_to() {
    let debug = |octets: &[u8]| {
        let proof = <Proof as tables::Codec>::decode(octets).unwrap();
        let mut encoded = Vec::new();
        tables::Codec::encode(&proof, &mut encoded).unwrap();
        assert_eq!(encoded, octets);
        format!("{proof:?}")
    };
    // The secret is 0x01 to 0x06
    let right = b"\x00\x09\x02me\x06\x01\x02\x03\x04\x05\x06\x01\x00\x50\x02io";
    assert_eq!(
        debug(right),
        "Proof { method: 9, user: 3 octets, secret: SecretLv8(6 octets), has_port: true, \
         spare: 0, port: 2 octets, realm: 3 octets, extra: 0 octets }"
    );
    // The length of the secret is 1: the port and the realm have the rest of it
    let short = b"\x00\x09\x02me\x01\x01\x01\x03\x04\x02\x05\x06\x01\x00";
    assert_eq!(
        debug(short),
        "Proof { method: 9, user: 3 octets, secret: SecretLv8(1 octets), has_port: true, \
         spare: 0, port: 2 octets, realm: 3 octets, extra: 2 octets }"
    );
}

/// The members of a tree, each as its path and its value, from the leaves up.
fn places(value: &Value, at: &str, found: &mut Vec<(String, Value)>) {
    match value {
        Value::Object(members) => members
            .iter()
            .for_each(|(name, value)| places(value, &format!("{at}/{name}"), found)),
        Value::Array(entries) => entries
            .iter()
            .enumerate()
            .for_each(|(index, value)| places(value, &format!("{at}/{index}"), found)),
        _ => {}
    }
    found.push((at.into(), value.clone()));
}

/// Each error that a tree with a secret can give, for a secret at its place or in a wrong
/// form of the IEs around it.
#[test]
fn no_error_of_a_table_shows_a_secret() {
    // As a text, as octets and as a number
    let marks = ["s3cret", "733363726574", "987654321"];
    let ies = tree!({
        "Name": "n",
        "Login": {"Level": 1, "Password": "s3cret"},
        "Session": {
            "Name": "n",
            "Login": {"Level": 1, "Password": "s3cret"},
            "Flow": [{"Name": "f"}],
        },
        "Flow": [{"Name": "f"}],
        "Group": [{"Name": "g", "Session": {"Login": {"Level": 1, "Password": "s3cret"}}}],
        "Proof": {"Method": 1, "User": "u", "Secret": "733363726574", "Realm": "r"},
        "Key": {"octets": "733363726574"},
    });
    read(&ies).unwrap();
    let shows = |text: &str| marks.iter().any(|mark| text.contains(&mark[..5]));
    let mut found = Vec::new();
    places(&ies, "", &mut found);
    found.retain(|(_, value)| shows(&value.to_string()));
    assert_eq!(found.len(), 15);
    let mut errors = 0;
    for (at, was) in &found {
        let mut forms = vec![
            tree!([was.clone()]),
            tree!([[was.clone()]]),
            tree!([was.clone(), was.clone()]),
            tree!([was.clone(), 1]),
            tree!({"octets": was.clone()}),
            tree!([{"octets": was.clone()}]),
            tree!({"octets": was.clone(), "length": 1}),
            tree!({"Bogus": was.clone()}),
            tree!({"9": was.clone()}),
            tree!({"Name": was.clone()}),
            tree!({"Flow": was.clone()}),
            tree!({"Session": [was.clone()]}),
            tree!({"unknown octets": was.clone()}),
            tree!(was.to_string()),
        ];
        // The value itself, with one member more or with a member of a wrong form
        if let Value::Object(members) = was {
            for (name, value) in [
                ("Bogus", tree!(1)),
                ("Level", tree!(987_654_321)),
                ("Method", tree!("s3cret")),
                ("Name", tree!(1)),
                ("Flow", tree!({"Name": "f"})),
                ("9", tree!({"octets": "01"})),
                ("Spare", tree!(987_654_321)),
                ("unknown octets", tree!("s3cret")),
            ] {
                let mut members = members.clone();
                members.insert(name, value);
                forms.push(Value::Object(members));
            }
        }
        for mark in marks {
            forms.push(tree!(mark));
            forms.push(tree!([mark]));
            forms.push(tree!({"octets": mark}));
            forms.push(tree!({"Password": mark}));
            // Longer than each length
            forms.push(tree!(mark.repeat(60)));
        }
        forms.extend([
            tree!(987_654_321),
            tree!([987_654_321]),
            tree!(-1),
            tree!(true),
        ]);
        for form in forms {
            let mut written = ies.clone();
            match at.is_empty() {
                true => written = form,
                false => tree::set(&mut written, at, form).unwrap(),
            }
            let Err(error) = read(&written) else { continue };
            errors += 1;
            for text in [
                error.to_string(),
                format!("{error:?}"),
                error.reason().into(),
            ] {
                assert!(!shows(&text), "{at} as {written}: {text}");
            }
        }
    }
    assert!(errors > 200, "{errors}");
}

/// The errors of an edit and of a selection at the places of a secret.
#[test]
fn no_error_of_a_path_shows_a_secret() {
    let login = tree!({"Level": 1, "Password": "s3cret"});
    let message = tree!({"message": "Request", "ies": {"Login": login.clone(), "Group": [{"Session": {"Login": login}}]}});
    let mut errors = 0;
    for place in ["/small/Login", "/small/Group/0/Session", "/small/Group"] {
        for below in [
            "/x",
            "/0",
            "/0/x",
            "/Password/x",
            "/Password/0",
            "/Login/Password/x/y",
            "/-",
            "/*/x",
        ] {
            let path = format!("{place}{below}");
            let mut edited = message.clone();
            let results = [
                tables::select::<Small>(&message, &path).map(|_| ()),
                tables::set::<Small>(&mut edited, &path, "s3cret"),
            ];
            for error in results.into_iter().filter_map(core::result::Result::err) {
                errors += 1;
                assert!(
                    !format!("{error} {error:?}").contains("s3c"),
                    "{path}: {error}"
                );
            }
        }
    }
    assert!(errors > 20, "{errors}");
}

/// A new entry of a list is set member by member. Another absent value is set as a whole.
#[test]
fn an_edit_creates_a_value_from_one_member_in_a_list_only() {
    let mut message = tree!({"message": "Request", "ies": {}});
    for path in ["/small/Login/Level", "/small/Group/0/Session/Login/Level"] {
        let error = tables::set::<Small>(&mut message, path, 5).unwrap_err();
        assert_eq!(error.kind(), tree::ErrorKind::NothingSelected, "{error}");
    }
    assert_eq!(message["ies"], tree!({}));
    for (path, value) in [
        ("/small/Group/0/Name", tree!("a")),
        ("/small/Group/0/Proof/0/Method", tree!(5)),
        ("/small/Group/0/Proof/0/User", tree!("b")),
        ("/small/Group/0/Proof/1/Method", tree!(6)),
    ] {
        tables::set::<Small>(&mut message, path, value).unwrap();
    }
    assert_eq!(
        message["ies"],
        tree!({"Group": [{"Name": "a", "Proof": [{"Method": 5, "User": "b"}, {"Method": 6}]}]})
    );
}

/// An edit that fails removes the grouped IEs and the lists that it created.
#[test]
fn an_edit_that_fails_changes_nothing() {
    let message = tree!({"message": "Request", "ies": {"Name": "a"}});
    let mut edited = message.clone();
    for path in [
        "/small/Group/0/Session/Login/Level",
        "/small/Group/0/Session/Flow/1",
        "/small/Group/1",
    ] {
        let error = tables::set::<Small>(&mut edited, path, "b").unwrap_err();
        assert_eq!(edited, message, "{path}: {error}");
    }
}

/// An IE of one value is created from the value, or given as it is.
#[test]
fn an_ie_is_created_from_its_value() {
    let mut request = Request::default().with_name("a");
    request.push_flows(Flow::default().with_name("b"));
    assert_eq!(request.name().unwrap().name.text(), Some("a"));
    request.set_name(Name::from("c"));
    assert_eq!(request.name().unwrap().name.text(), Some("c"));
    assert_eq!(request.flows[0].name, Some("b".into()));
}

/// `remove` takes an IE, a member of its value, an entry of a list or the whole list.
#[test]
fn an_ie_is_removed_by_its_path() {
    let mut message = tree!({"message": "Request", "ies": {
        "Name": "a",
        "Group": [{"Name": "b", "Proof": [{"Method": 1}, {"Method": 2}]}, {"Name": "c"}],
    }});
    let missing = tables::remove::<Small>(&mut message, "/small/Login").unwrap_err();
    assert_eq!(missing.kind(), tree::ErrorKind::NothingSelected);
    for path in ["/small/Group/0/Proof/0", "/small/Group/1", "/small/Name"] {
        tables::remove::<Small>(&mut message, path).unwrap();
    }
    assert_eq!(
        message["ies"],
        tree!({"Group": [{"Name": "b", "Proof": [{"Method": 2}]}]})
    );
    tables::remove::<Small>(&mut message, "/small/Group").unwrap();
    assert_eq!(message["ies"], tree!({}));
}

/// The octets of a request come back from its tree.
fn through_the_tree(octets: &[u8]) -> Value {
    let request: Request = tables::decode_scope::<Borrowing, _>(octets).unwrap();
    let written = tables::scope_to_tree::<Small, _>(&request);
    let mut again = Vec::new();
    read(&written).unwrap().encode(&mut again).unwrap();
    assert_eq!(again, octets, "{written}");
    written
}

/// A value with one field has the tree of that field, but not if a reader of the message
/// would take that tree for something else.
#[test]
fn a_value_comes_back_from_its_tree() {
    for (octets, ies) in [
        (&[1, 3, 2, b'a', b'b'][..], tree!({"Name": "ab"})),
        // Not UTF-8
        (
            &[1, 3, 2, 0xff, 0xfe],
            tree!({"Name": {"Name": {"octets": "fffe"}}}),
        ),
        (&[8, 4, 0, 1, 0, 2], tree!({"Ports": {"Port": [1, 2]}})),
        (
            &[10, 3, 0b101, 0, 80],
            tree!({"Route": {"Sent": "once", "HAS": true, "Port": 80}}),
        ),
        (&[11, 3, 1, 1, b'a'], tree!({"M": {"D": "high", "K": "a"}})),
        (
            &[12, 5, 11, 3, 0, 1, b'b'],
            tree!({"Row": [{"M": {"D": "low", "K": "b"}}]}),
        ),
        (&[8, 0], tree!({"Ports": {"octets": "", "Length": 0}})),
        // Kept as octets: a list of ports that is too short, and an IE without a row
        (&[8, 1, 7], tree!({"Ports": {"octets": "07", "Length": 1}})),
        (
            &[6, 2, 1, 2],
            tree!({"Key": {"octets": "0102", "Length": 2}}),
        ),
        (&[9, 1, 1], tree!({"Mode": "once"})),
        (
            &[9, 1, 0xf1],
            tree!({"Mode": {"Sent": {"value": "once", "Spare": 240}}}),
        ),
    ] {
        assert_eq!(through_the_tree(octets), ies);
    }
}

/// A tree has the IEs in the order of the message. The IEs of one type are together, also
/// those of a type without a row.
#[test]
fn a_tree_has_the_ies_in_the_order_of_the_message() {
    let octets = [
        99, 1, 1, 3, 3, 1, 1, b'a', 98, 1, 2, 1, 2, 1, b'b', 99, 1, 3, 2, 0,
    ];
    let request: Request = tables::decode_scope::<Borrowing, _>(&octets).unwrap();
    let tree = tables::scope_to_tree::<Small, _>(&request);
    let names: Vec<&str> = tree.as_object().unwrap().keys().collect();
    assert_eq!(names, ["99", "Session", "98", "Name", "Login"]);
    let kept = |octets: &'static str| tree!({"octets": octets, "Length": 1});
    assert_eq!(tree["99"], tree!([kept("01"), kept("03")]));
    assert_eq!(tree["98"], kept("02"));
}

/// The IEs of each type without a row are one member, however many types there are.
#[test]
fn many_ie_types_without_a_row_have_a_member_each() {
    let types = 100..4_000_u16;
    let mut request = Request::default();
    for ie_type in types.clone().chain(types.clone()) {
        let octets = ie_type.to_be_bytes();
        let ie = tables::Raw::new_with::<Copying>(ie_type, &octets);
        request.raw.push(ie);
    }
    let tree = tables::scope_to_tree::<Small, _>(&request);
    let members = tree.as_object().unwrap();
    assert_eq!(members.len(), types.len());
    for (ie_type, (name, value)) in types.zip(members) {
        let octets = tree::octets(&ie_type.to_be_bytes());
        assert_eq!(name, ie_type.to_string());
        assert_eq!([&value[0]["octets"], &value[1]["octets"]], [&octets; 2]);
    }
}

/// `null` is an absent IE, as it is an absent member of a value.
#[test]
fn null_is_an_absent_ie() {
    let absent: Option<&str> = None;
    let ies = tree!({"Name": absent, "Login": null, "Flow": null, "Mode": "once"});
    let mut octets = Vec::new();
    read(&ies).unwrap().encode(&mut octets).unwrap();
    assert_eq!(octets, [9, 1, 1]);

    let error = read(&tree!({"Naem": null})).unwrap_err();
    assert_eq!(error.kind(), tree::ErrorKind::NoSuchMember, "{error}");
}

/// The path of an error is that of the wrong IE, also when no IE of the message has a
/// name.
#[test]
fn an_error_has_the_path_of_the_wrong_ie() {
    let message = tree!({
        "message": "Request",
        "ies": {"99": {"octets": "01"}, "98": {"octets": "xx"}},
    });
    let error = tree::read(&message, "Request", |message, reading| {
        reading.within("ies", &message["ies"], |ies, reading| {
            Body::from_ies_tree(Ok(0), ies, reading)
        })
    });
    let error = error.unwrap_err();
    assert_eq!(error.at(), "/ies/98/octets");
    let error = tables::located::<Small>(&message, error);
    assert_eq!(error.at(), "/small/98/octets");
    assert_eq!(
        tables::select::<Small>(&message, error.at()).unwrap(),
        [&tree!("xx")]
    );
}
