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

//! No error and no `Debug` output shows the content of a secret.

#![cfg(all(feature = "tree", feature = "fields"))]

use oxirush_utils::fields::{self, FieldTree};
use oxirush_utils::tree::{self, ErrorKind, Reading, Refused, Value};

/// The secret of every tree below: a text, hexadecimal digits and a number.
const MARKS: [&str; 3] = ["s3cret", "465b5ce8b199b49faa5f0a2ee238a6bc", "987654321"];

/// Trees that hold a mark in every place that a reader looks at.
fn trees() -> Vec<Value> {
    let mut trees = Vec::new();
    for mark in MARKS {
        let mut values = vec![Value::String(mark.into())];
        values.extend(mark.parse::<u64>().map(tree::unsigned));
        for value in values {
            trees.push(oxirush_utils::tree!([value.clone()]));
            trees.push(oxirush_utils::tree!([value.clone(), 7]));
            for name in ["octets", "value", "length", "a", "b", "Spare", "unknown"] {
                trees.push(tree::alternative(name, value.clone()));
                trees.push(oxirush_utils::tree!({name: value.clone(), "other": 1}));
                trees.push(tree::alternative(
                    name,
                    oxirush_utils::tree!([value.clone()]),
                ));
            }
            trees.push(oxirush_utils::tree!({"value": value.clone(), "length": value.clone()}));
            trees.push(value);
        }
        trees.push(tree::alternative(mark, tree::unsigned(1)));
        trees.push(oxirush_utils::tree!({mark: 1, "a": 2}));
        trees.push(Value::Array(vec![Value::String(mark.into()); 300]));
    }
    // A long value of each form
    for mark in MARKS {
        trees.push(Value::String(mark.repeat(12_000).into()));
        trees.push(tree::alternative(
            "octets",
            Value::String(mark.repeat(12_000).into()),
        ));
    }
    trees
}

/// `read` shows no mark in the error, for any tree.
fn shows_nothing<T>(what: &str, read: impl Fn(&Value, &mut Reading) -> Result<T, Refused>) {
    let mut refused = 0;
    for value in trees() {
        if let Err(error) = tree::read(&value, "Type", &read) {
            refused += 1;
            for shown in [
                error.to_string(),
                format!("{error:?}"),
                error.reason().into(),
                error.member().unwrap_or_default().into(),
            ] {
                for mark in MARKS {
                    // Half of the mark is a leak too
                    let half = &mark[..mark.len() / 2];
                    assert!(!shown.contains(half), "{what}: {shown}");
                }
                assert!(!shown.contains(", such as"), "{what}: {shown}");
            }
        }
    }
    assert!(refused > 0, "{what} takes every tree");
}

/// The same inside `Reading::secret`.
fn hidden<T>(what: &str, read: impl Fn(&Value, &mut Reading) -> Result<T, Refused>) {
    shows_nothing(what, |value, reading| {
        reading.secret(|reading| read(value, reading))
    });
}

#[test]
fn each_method_of_a_reading_hides_a_secret() {
    const NAMES: &[&str] = &["a", "b"];
    // So many that an error suggests the closest names. That would tell what
    // the secret looks like.
    const MANY: &[&str] = &[
        "secret", "szcret", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9", "n10", "n11", "n12",
    ];
    for names in [NAMES, MANY, &[]] {
        hidden("members", |value, reading| {
            reading.members(value, names).map(|_| ())
        });
        hidden("alternative", |value, reading| {
            reading.alternative(value, names).map(|_| ())
        });
        hidden("named", |value, reading| reading.named(value, names));
    }
    hidden("member", |value, reading| {
        let read = reading.members(value, NAMES)?;
        reading.member(&read, "a", |value, reading| reading.boolean(value))
    });
    hidden("optional", |value, reading| {
        let read = reading.members(value, NAMES)?;
        reading.optional(&read, "a", |value, reading| reading.null(value))
    });
    hidden("list", |value, reading| {
        reading.list(value, |value, reading| reading.unsigned(value, 0, 7))
    });
    hidden("within", |value, reading| {
        reading.within("a", value, |value, reading| reading.octets(value))
    });
    hidden("boolean", |value, reading| reading.boolean(value));
    hidden("null", |value, reading| reading.null(value));
    hidden("text", |value, reading| reading.text(value).map(|_| ()));
    hidden("unsigned", |value, reading| reading.unsigned(value, 0, 7));
    hidden("signed", |value, reading| reading.signed(value, -7, 7));
    hidden("octets", |value, reading| reading.octets(value));
    hidden("octet_array", |value, reading| {
        reading.octet_array::<3>(value)
    });
    hidden("octets_sized", |value, reading| {
        reading.octets_sized(value, 3)
    });
    hidden("bits", |value, reading| reading.bits(value));
    hidden("mismatch", |value, reading| {
        Err::<(), _>(reading.mismatch("something else", value))
    });
    hidden("shown", |value, reading| {
        let why = reading.shown(value);
        Err::<(), _>(reading.refuse(tree::ErrorKind::Value, why))
    });
}

#[test]
fn each_kind_of_field_hides_a_secret() {
    fn kind<'a, T: FieldTree<'a>>(what: &str) {
        hidden(what, T::from_tree);
    }
    kind::<u8>("u8");
    kind::<u16>("u16");
    kind::<u32>("u32");
    kind::<u64>("u64");
    kind::<i32>("i32");
    kind::<i64>("i64");
    kind::<fields::U24>("U24");
    kind::<fields::U40>("U40");
    kind::<fields::SixBits>("SixBits");
    kind::<fields::Number<6>>("Number");
    kind::<fields::Percent>("Percent");
    kind::<fields::Spare>("Spare");
    kind::<fields::PlmnId>("PlmnId");
    kind::<fields::Ipv4Address>("Ipv4Address");
    kind::<fields::Ipv6Address>("Ipv6Address");
    kind::<core::net::Ipv4Addr>("Ipv4Addr");
    kind::<core::net::Ipv6Addr>("Ipv6Addr");
    kind::<[u8; 16]>("[u8; 16]");
    kind::<fields::Lv8>("Lv8");
    kind::<fields::Lv16>("Lv16");
    kind::<fields::Rest>("Rest");
    kind::<fields::Fqdn>("Fqdn");
    kind::<fields::Digits>("Digits");
    kind::<fields::DigitsLv8>("DigitsLv8");
    kind::<fields::Text>("Text");
    kind::<fields::TextLv8>("TextLv8");
    kind::<fields::TextLv16>("TextLv16");
    kind::<fields::Counted<fields::Lv8>>("Counted");
    kind::<fields::Each<fields::Lv8>>("Each");
    kind::<fields::Entries16<fields::Lv8>>("Entries16");
    hidden("name_from_tree", |value, reading| {
        fields::name_from_tree(value, reading, "octets")
    });
}

/// These hide it without `Reading::secret`.
#[test]
fn a_kind_for_secrets_hides_its_value() {
    fn kind<'a, T: FieldTree<'a>>(what: &str) {
        assert!(T::SECRET, "{what}");
        shows_nothing(what, T::from_tree);
    }
    kind::<fields::SecretLv8>("SecretLv8");
    kind::<fields::SecretRest>("SecretRest");
    kind::<fields::SecretTextLv8>("SecretTextLv8");
    kind::<fields::Counted<fields::SecretLv8>>("Counted");
    kind::<fields::Each<fields::SecretLv8>>("Each");
    kind::<fields::Entries16<fields::SecretLv8>>("Entries16");
    shows_nothing("text_from_tree", |value, reading| {
        fields::text_from_tree(value, reading, "octets")
    });
}

/// The error names the type of what it found.
#[test]
fn an_error_of_a_text_gives_the_type_of_the_value() {
    for (value, found) in [
        (oxirush_utils::tree!({"octet": "s3cret"}), "an object"),
        (oxirush_utils::tree!(1234), "a number"),
        (oxirush_utils::tree!(["s3cret"]), "a list"),
        (oxirush_utils::tree!(true), "a boolean"),
        (oxirush_utils::tree!(null), "null"),
    ] {
        let error = tree::read(&value, "Password", |value, reading| {
            fields::text_from_tree(value, reading, "octets")
        });
        assert_eq!(
            error.unwrap_err().reason(),
            format!("expected a string or {{\"octets\": ...}}, found {found}")
        );
    }
    let value = oxirush_utils::tree!({"octets": "s3cret"});
    let error = tree::read(&value, "Password", |value, reading| {
        fields::text_from_tree(value, reading, "octets")
    });
    assert_eq!(
        error.unwrap_err().reason(),
        "expected octets of two hexadecimal digits each, found a string"
    );
}

/// Outside a secret, an error shows the value: a number where a string is
/// expected, for example.
#[test]
fn a_number_in_place_of_a_text_is_shown() {
    fn kind<'a, T: FieldTree<'a>>() -> String {
        let error = tree::read(&oxirush_utils::tree!(12), "Type", T::from_tree);
        error.err().unwrap().reason().into()
    }
    for reason in [
        kind::<fields::Text>(),
        kind::<fields::TextLv8>(),
        kind::<fields::TextLv16>(),
        kind::<fields::Fqdn>(),
        kind::<fields::Digits>(),
        kind::<fields::DigitsLv8>(),
    ] {
        assert_eq!(reason, "expected a string or {\"octets\": ...}, found 12");
    }
}

/// `Debug` of the members of an object gives their names.
#[test]
fn the_members_of_a_secret_are_not_printed() {
    let value = oxirush_utils::tree!({"a": "s3cret", "b": null});
    tree::read(&value, "Type", |value, reading| {
        let read = reading.members(value, &["a", "b"])?;
        assert_eq!(format!("{read:?}"), "Read{\"a\"}");
        Ok(())
    })
    .unwrap();
}

/// `Error::member` returns the name that the tree has, but a secret has none to show.
#[test]
fn an_error_returns_the_name_of_the_member() {
    let error_of = |value: Value, secret: bool| {
        tree::read(&value, "Type", |value, reading| {
            reading.secret_if(secret, |reading| {
                let members = reading.members(value, &["a", "b"])?;
                reading.member(&members, "a", |value, reading| reading.boolean(value))
            })
        })
        .unwrap_err()
    };
    for (value, kind, name) in [
        (
            oxirush_utils::tree!({"c": 1}),
            ErrorKind::NoSuchMember,
            Some("c"),
        ),
        (
            oxirush_utils::tree!({"a": true, "A": true}),
            ErrorKind::Value,
            Some("A"),
        ),
        (oxirush_utils::tree!({"a": 1}), ErrorKind::Value, None),
    ] {
        let error = error_of(value.clone(), false);
        assert_eq!((error.kind(), error.member()), (kind, name));
        assert_eq!(error_of(value, true).member(), None);
    }
    // The name of a missing member is the one of the type.
    for secret in [false, true] {
        let error = error_of(oxirush_utils::tree!({"b": 1}), secret);
        assert_eq!(error.kind(), ErrorKind::MissingMember);
        assert_eq!((error.member(), error.at()), (Some("a"), "/a"));
    }
}
