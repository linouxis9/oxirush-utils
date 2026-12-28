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

//! IEs whose headers have spare bits, which a receiver ignores.

use core::fmt;
use oxirush_utils::fields::{Borrowing, Copying, FieldError, MakeOctets, Path};
use oxirush_utils::tables::{
    self, AnyInterface, Checking, Deviation, IeFault, Protocol, Raw, RawIe, SpareMember, Table,
    TableFinding,
};
use oxirush_utils::tree::{Reading, Refused, Tree, Value};
use oxirush_utils::{bits, ies, layout, messages, owned_as_itself, reads_itself, table, tree};

#[derive(Debug, PartialEq, Eq)]
pub struct Failed(FieldError);

impl From<FieldError> for Failed {
    fn from(error: FieldError) -> Self {
        Self(error)
    }
}

/// Defines a protocol. The header of an IE has its type, an octet with 4 spare bits and the
/// instance, and its length.
macro_rules! protocol {
    ($name:ident, $wire_order:literal, $spare:expr) => {
        mod $name {
            use super::*;

            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub struct Toy;

            impl Protocol for Toy {
                type Key = (u16, u8);
                type Raw<'a> = RawIe<'a, Self>;
                type Error = Failed;
                type Interfaces = AnyInterface;

                const HEADER: usize = 3;
                const ROOT: &'static str = "/toy";

                fn next_ie<'a>(
                    octets: &mut &'a [u8],
                ) -> Result<((u16, u8), &'a [u8]), IeFault<(u16, u8)>> {
                    let [ie_type, octet, length, rest @ ..] = *octets else {
                        return Err(IeFault::HeaderCut {
                            octets: octets.len(),
                        });
                    };
                    let key = (u16::from(*ie_type), *octet);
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
                    assert_eq!(ie[..3], [0; 3]);
                    ie[..3].copy_from_slice(&[key.0 as u8, key.1, length]);
                    Ok(())
                }

                fn placeable((_, octet): (u16, u8), content: &[u8]) -> bool {
                    octet <= 0x0f && !content.is_empty()
                }

                fn row_key((ie_type, octet): (u16, u8)) -> (u16, u8) {
                    (ie_type, octet & 0x0f)
                }
            }

            impl Checking for Toy {
                type Deviation = Deviation<(u16, u8)>;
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
                    finding: TableFinding<(u16, u8)>,
                    _context: AnyInterface,
                ) -> Deviation<(u16, u8)> {
                    Deviation::new(path, finding)
                }
            }

            impl tables::TreeProtocol for Toy {
                const WIRE_ORDER: bool = $wire_order;
                const SPARE: Option<SpareMember<Self>> = $spare;

                fn raw_tree(ie: &RawIe<'_, Self>) -> Value {
                    tree!({"octets": tree::octets(&ie.octets), "octet": ie.key.1})
                }

                fn read_raw<'a>(
                    (ie_type, _): (u16, u8),
                    value: &Value,
                    reading: &mut Reading,
                ) -> Result<RawIe<'a, Self>, Refused> {
                    let members = reading.members(value, &["octets", "octet"])?;
                    let octets =
                        reading.member(&members, "octets", |value, reading| reading.octets(value))?;
                    let octet = reading.member(&members, "octet", |value, reading| {
                        reading.unsigned(value, 0, 255)
                    })?;
                    Ok(Raw::new_with::<Copying>((ie_type, octet as u8), &octets))
                }
            }

            ies! {
                protocol: Toy, tree: true;
                1 "Level" fixed(1) "2.1" => Level;
                2 "Group" grouped "Table 2" => Group<'a>;
                3 "Pair" fixed(2) "2.3" => Pair;
                4 "Digit" fixed(1) "2.4" => Digit;
            }

            layout! {
                protocol: Toy, tree: true;
                /// Two numbers.
                pub struct Pair "2.3" { fields { first "First": u8, second "Second": u8 } }
            }

            /// A digit, whose tree has no member for it.
            #[derive(Debug, Clone, PartialEq, Eq)]
            pub struct Digit(pub char);
            owned_as_itself!(Digit);
            reads_itself!(Digit);

            impl<'a> tables::Codec<'a> for Digit {
                type P = Toy;

                fn decode_with<'i, M: MakeOctets<'i, 'a>>(octets: &'i [u8]) -> Option<Self> {
                    let [digit @ b'0'..=b'9'] = octets else {
                        return None;
                    };
                    Some(Self(char::from(*digit)))
                }
                fn encode(&self, out: &mut Vec<u8>) -> Result<(), Failed> {
                    out.push(self.0 as u8);
                    Ok(())
                }
                fn encoded_len(&self) -> usize {
                    1
                }
            }

            impl Tree for Digit {
                const NAME: &'static str = "Digit";

                fn to_tree(&self) -> Value {
                    self.0.to_string().into()
                }
                fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
                    match reading.text(value)?.chars().next() {
                        Some(digit) => Ok(Self(digit)),
                        None => Err(reading.mismatch("a digit", value)),
                    }
                }
            }

            bits! {
                protocol: Toy, tree: true;
                /// A level.
                pub struct Level "2.1" octets 1 { value "Value": 0 1 8 }
            }

            table! {
                protocol: Toy, tree: true;
                /// A grouped IE.
                group Group = 2, "Group", "Table 2" {
                    level: "Level" M Level 0,
                }
            }

            table! {
                protocol: Toy, tree: true;
                /// A message.
                message Request = 1, "Request", "Table 1" {
                    level: "Level" M Level 0,
                    second: "Second Level" O Level 1,
                    levels: "Levels" O* Level 2,
                    groups: "Groups" O* Group<'a> 0,
                    pair: "Pair" O Pair 0,
                    digit: "Digit" O Digit 0,
                }
            }

            messages! {
                protocol: Toy, tree: true;
                1 Request,
            }

            #[allow(dead_code)]
            pub struct Message<'a> {
                body: Body<'a>,
            }

            pub fn request(octets: &[u8]) -> Request<'_> {
                tables::decode_scope::<Borrowing, _>(octets).unwrap()
            }

            pub fn encoded(request: &Request<'_>) -> Vec<u8> {
                let mut octets = Vec::new();
                tables::encode_scope(request, &mut octets).unwrap();
                octets
            }

            pub fn found(request: &Request<'_>) -> Vec<String> {
                let mut found = Vec::new();
                tables::check_scope(request, &Path::Root("/toy"), AnyInterface, &mut found);
                found.iter().map(ToString::to_string).collect()
            }

            pub fn read(ies: &Value) -> Request<'static> {
                let body = tree::read(ies, "ies", |value, reading| {
                    Body::from_ies_tree(Ok(0), value, reading)
                });
                match body.unwrap() {
                    Body::Request(request) => *request,
                    other => panic!("{other:?}"),
                }
            }

            /// The receiver reads the same values with the spare bits and without them, and
            /// neither the octets nor the tree lose the bits.
            pub fn check_one(octets: &[u8]) {
                println!("{octets:02x?}");
                let request = request(octets);
                assert_eq!(encoded(&request), octets);

                let mut plain = Vec::new();
                for ie in tables::ies::<Toy>(octets) {
                    let ((ie_type, octet), content) = ie.unwrap();
                    plain.extend([ie_type as u8, octet & 0x0f, content.len() as u8]);
                    // The IE of a group too
                    match (ie_type, content) {
                        (2, [first, octet, rest @ ..]) => {
                            plain.extend([*first, octet & 0x0f]);
                            plain.extend(rest);
                        }
                        _ => plain.extend(content),
                    }
                }
                let plain = self::request(&plain);
                assert_eq!((&request.level, &request.second), (&plain.level, &plain.second));
                assert_eq!(request.levels, plain.levels);
                let levels = |request: &Request| -> Vec<_> {
                    request.groups.iter().map(|group| group.level.clone()).collect()
                };
                assert_eq!(levels(&request), levels(&plain));
                assert_eq!(request.raw.len(), plain.raw.len());
                assert_eq!(found(&request), found(&plain));

                let tree = Body::from(request.clone()).ies_tree();
                let again = read(&tree);
                // The tree puts the IEs of one name together.
                let mut keys: Vec<_> = tables::ies::<Toy>(octets)
                    .map(|ie| Toy::row_key(ie.unwrap().0))
                    .collect();
                keys.dedup();
                let together = (1..keys.len()).all(|at| !keys[..at].contains(&keys[at]));
                if $wire_order && together {
                    assert_eq!(again, request, "{tree}");
                    assert_eq!(encoded(&again), octets, "{tree}");
                } else {
                    assert_eq!(Body::from(again).ies_tree(), tree);
                }
            }
        }
    };
}

/// Spare bits beside the IEs or the fields of an IE.
macro_rules! beside {
    () => {
        Some(SpareMember {
            name: "Header Spare",
            max: 15,
            bits: |(_, octet)| (octet >> 4).into(),
            with: |(ie_type, octet), bits| (ie_type, octet | (bits as u8) << 4),
        })
    };
}

protocol!(in_wire_order, true, None);
protocol!(in_table_order, false, None);
protocol!(beside_in_wire_order, true, beside!());
protocol!(beside_in_table_order, false, beside!());

fn check_one(octets: &[u8]) {
    in_wire_order::check_one(octets);
    in_table_order::check_one(octets);
    beside_in_wire_order::check_one(octets);
    beside_in_table_order::check_one(octets);
}

/// Every message of up to 3 IEs, each with and without spare bits.
#[test]
fn spare_bits_change_no_value() {
    let ies: [&[u8]; 17] = [
        // A Level of each instance, also of one that the table does not have
        &[1, 0x00, 1, 7],
        &[1, 0x10, 1, 8],
        &[1, 0xf1, 1, 9],
        &[1, 0x02, 1, 1],
        &[1, 0x32, 1, 2],
        &[1, 0x33, 1, 3],
        // Empty, and too short a group
        &[1, 0x10, 0],
        &[1, 0x00, 0],
        // Groups: the bits in the header of the group, and in that of its Level
        &[2, 0x00, 4, 1, 0x00, 1, 4],
        &[2, 0x20, 4, 1, 0x00, 1, 5],
        &[2, 0x00, 4, 1, 0x40, 1, 6],
        // A group that does not decode
        &[2, 0x20, 2, 1, 0x00],
        // A group with a Level that is longer than the group
        &[2, 0x20, 4, 1, 0x40, 9, 6],
        // An unknown type
        &[9, 0x00, 1, 0],
        &[9, 0x10, 1, 0],
        // A value with two fields, and one without a member
        &[3, 0x10, 2, 1, 2],
        &[4, 0x10, 1, b'7'],
    ];
    for first in ies {
        check_one(first);
        for second in ies {
            for third in ies.into_iter().chain([&[][..]]) {
                let octets = [first, second, third].concat();
                check_one(&octets);
            }
        }
    }
}

/// Without a member for the bits, the tree shows the octets of such an IE, and the values around it as they are.
#[test]
fn a_tree_shows_the_spare_bits() {
    use in_wire_order::*;
    let octets = [1, 0x10, 1, 8, 1, 0x02, 1, 1, 1, 0x32, 1, 2];
    let request = request(&octets);
    assert_eq!(request.level().unwrap(), 8);
    assert!(request.raw.is_empty() && found(&request).is_empty());
    let expected =
        r#"{"Level":{"octets":"08","octet":16},"Levels":[1,{"octets":"02","octet":50}]}"#;
    assert_eq!(Body::from(request.clone()).ies_tree().to_string(), expected);
}

/// The spare bits of a header are beside the value, and a path goes into it.
#[test]
fn a_value_has_the_spare_bits_of_its_header_beside_it() {
    use beside_in_wire_order::*;
    let octets = [1, 0x10, 1, 8, 1, 0x02, 1, 1, 1, 0x32, 1, 2];
    let pair = [3, 0x20, 2, 5, 6, 4, 0x30, 1, b'7'];
    let octets = [&octets[..], &pair].concat();
    let ies = Body::from(request(&octets)).ies_tree();
    let expected = tree!({
        "Level": {"Value": 8, "Header Spare": 1},
        "Levels": [1, {"Value": 2, "Header Spare": 3}],
        "Pair": {"First": 5, "Second": 6, "Header Spare": 2},
        "Digit": {"value": "7", "Header Spare": 3},
    });
    assert_eq!(ies, expected);
    assert_eq!(encoded(&read(&ies)), octets);

    // The path of a value is the same with the bits and without them
    let plain =
        tree!({"Level": 8, "Levels": [1, 2], "Pair": {"First": 5, "Second": 6}, "Digit": "7"});
    for ies in [ies, plain] {
        let mut message = tree!({"message": "Request", "header": {}, "ies": ies});
        for (path, value) in [
            ("/toy/Level/Value", tree!(8)),
            ("/toy/Levels/1/Value", tree!(2)),
            ("/toy/Pair/Second", tree!(6)),
            ("/toy/Digit/value", tree!("7")),
        ] {
            assert_eq!(
                tables::select::<Toy>(&message, path).unwrap(),
                [&value],
                "{path}"
            );
        }
        assert!(tables::select::<Toy>(&message, "/toy/Digit/Header Spare").is_ok());
        assert!(tables::select::<Toy>(&message, "/toy/Digit/Spare").is_err());
        assert!(tables::select::<Toy>(&message, "/toy/Level/values").is_err());

        // An edit keeps the value, and the bits that it does not name
        for (name, bits) in [("Level", 4), ("Levels/1", 0), ("Pair", 5), ("Digit", 6)] {
            let path = format!("/toy/{name}/Header Spare");
            tables::set::<Toy>(&mut message, &path, bits).unwrap();
        }
        tables::set::<Toy>(&mut message, "/toy/Pair/First", 9).unwrap();
        let first = [1, 0x40, 1, 8, 1, 0x02, 1, 1, 1, 0x02, 1, 2];
        let pair = [3, 0x50, 2, 9, 6, 4, 0x60, 1, b'7'];
        assert_eq!(
            encoded(&read(&message["ies"])),
            [&first[..], &pair].concat()
        );
    }
}

/// A grouped IE can have the spare bits of its header beside its IEs. Then a path goes into it.
#[test]
fn a_grouped_ie_has_its_spare_bits_beside_its_ies() {
    let octets = [2, 0x20, 4, 1, 0x00, 1, 5, 2, 0x00, 4, 1, 0x40, 1, 6];
    let as_octets =
        r#"{"Groups":[{"octets":"01000105","octet":32},{"Level":{"octets":"06","octet":64}}]}"#;
    let ies = in_wire_order::Body::from(in_wire_order::request(&octets)).ies_tree();
    assert_eq!(ies.to_string(), as_octets);

    use beside_in_wire_order::*;
    let ies = Body::from(request(&octets)).ies_tree();
    let expected =
        r#"{"Groups":[{"Level":5,"Header Spare":2},{"Level":{"Value":6,"Header Spare":4}}]}"#;
    assert_eq!(ies.to_string(), expected);
    assert_eq!(encoded(&read(&ies)), octets);

    let mut message = tree!({"message": "Request", "header": {}, "ies": ies});
    let select = |message: &Value, path: &str| -> Vec<String> {
        let found = tables::select::<Toy>(message, path).unwrap();
        found.iter().map(|value| value.to_string()).collect()
    };
    assert_eq!(select(&message, "/toy/Groups/0/Level"), ["5"]);
    assert_eq!(select(&message, "/toy/Groups/*/Header Spare"), ["2"]);
    tables::set::<Toy>(&mut message, "/toy/Groups/1/Header Spare", 15).unwrap();
    tables::set::<Toy>(&mut message, "/toy/Groups/0/header spare", 0).unwrap();
    let changed = [2, 0x00, 4, 1, 0x00, 1, 5, 2, 0xf0, 4, 1, 0x40, 1, 6];
    assert_eq!(encoded(&read(&message["ies"])), changed);

    // `null` is no member
    let no_bits = tree!({"Groups": [{"Level": 5, "Header Spare": null}]});
    assert_eq!(encoded(&read(&no_bits)), [2, 0x00, 4, 1, 0x00, 1, 5]);

    // More than 4 bits, the bits of no IE, and an IE of another row
    let refused = |ies: &Value| {
        let body = tree::read(ies, "ies", |value, reading| {
            Body::from_ies_tree(Ok(0), value, reading)
        });
        body.unwrap_err().to_string()
    };
    let error = refused(&tree!({"Groups": [{"Level": 5, "Header Spare": 16}]}));
    assert!(
        error.ends_with("found 16 at /Groups/0/Header Spare"),
        "{error}"
    );
    let error = refused(&tree!({"Level": 5, "Header Spare": 1}));
    assert!(error.contains("unknown IE \"Header Spare\""), "{error}");
    let error = refused(&tree!({"Second Level": {"octets": "", "octet": 2}}));
    let expected = "expected the key (1, 1) of Second Level, found (1, 2)";
    assert!(error.contains(expected), "{error}");
}

/// A new value has no spare bits, and the others keep theirs.
#[test]
fn a_new_value_has_no_spare_bits() {
    use in_wire_order::*;
    let octets = [1, 0x10, 1, 8, 1, 0x32, 1, 2];
    let mut changed = request(&octets);
    changed.level.as_mut().unwrap().value = 9;
    assert_eq!(encoded(&changed), [1, 0x10, 1, 9, 1, 0x32, 1, 2]);
    changed.set_level(Level {
        value: 3,
        ..Default::default()
    });
    assert_eq!(encoded(&changed), [1, 0x00, 1, 3, 1, 0x32, 1, 2]);
    changed.clear_levels();
    assert_eq!(encoded(&changed), [1, 0x00, 1, 3]);
}

/// Appending an IE leaves the spare bits on their original occurrences.
#[test]
fn appended_ies_keep_received_spare_bits() {
    use in_wire_order::*;
    let group = &[2, 0x20, 4, 1, 0x00, 1, 5][..];
    let level = &[1, 0x32, 1, 2][..];
    let empty = &[1, 0x62, 0][..];
    let unknown = &[9, 0x10, 1, 7][..];
    let received = [group, level, empty, unknown].concat();
    let mut edited = request(&received);
    edited.push_levels(Level {
        value: 3,
        ..Default::default()
    });
    let sent = encoded(&edited);
    assert_eq!(sent, [group, level, empty, &[1, 2, 1, 3], unknown].concat());
    assert_eq!(request(&sent).levels, edited.levels);
}
