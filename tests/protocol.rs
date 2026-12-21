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
use oxirush_utils::fields::{Borrowing, FieldError, SecretTextLv8, TextLv8};
use oxirush_utils::tables::{
    self, AnyInterface, Checking, Deviation, IeFault, Protocol, RawIe, Table, TableFinding,
};
use oxirush_utils::tree::Value;
use oxirush_utils::{ies, layout, messages, table, tree};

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
                ie_type,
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

impl tables::TreeProtocol for Small {}

ies! {
    protocol: Small, tree: true;
    1 "Name" variable "Clause 7.1" => Name<'a>;
    2 "Login" variable "Clause 7.2" => Login<'a>;
    3 "Session" grouped "Table 7.3" => Session<'a>;
    4 "Flow" grouped "Table 7.4" => Flow<'a>;
    5 "Group" grouped "Table 7.5" => Group<'a>;
    6 "Key" variable "Clause 7.6";
}

layout! {
    protocol: Small, tree: true;
    /// A name.
    pub struct Name<'a> "Clause 7.1" {
        fields { name "Name": TextLv8<'a> }
    }

    /// A name and its password.
    pub struct Login<'a> "Clause 7.2" {
        fields { level "Level": u8, password "Password": SecretTextLv8<'a> }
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

/// An IE that may hold a secret, alone or in a grouped IE.
#[test]
fn an_ie_with_a_secret_field_holds_a_secret() {
    let secret = |ie_type| tables::holds_secret::<Small>(ie_type);
    let held: Vec<u16> = (0..=8).filter(|ie_type| secret(*ie_type)).collect();
    // The login, the session and the group that contain one, and the key
    assert_eq!(held, [2, 3, 5, 6]);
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
        ("6", "/Key/octets"),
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
