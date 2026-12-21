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

//! The operations that the benchmarks measure. See `benches/README.md`.

use oxirush_utils::identity::{Guti5g, Imsi, ImsiSuci, Plmn};
use oxirush_utils::tree::{self, Family, Map, Next, Place, Step, Value};
use std::hint::black_box;

/// One operation: a row of `benches/README.md`.
pub struct Operation {
    pub group: &'static str,
    pub implementation: &'static str,
    /// Whether a call takes milliseconds.
    pub long: bool,
    pub call: Box<dyn FnMut()>,
}

/// The tree of an NGAP INITIAL CONTEXT SETUP REQUEST.
pub const MESSAGE: &str = r#"{"message":"InitialContextSetupRequest","ies":[{"AMF-UE-NGAP-ID":3},{"RAN-UE-NGAP-ID":2},{"GUAMI":{"pLMNIdentity":"208-93","aMFRegionID":202,"aMFSetID":1020,"aMFPointer":1}},{"PDUSessionResourceSetupListCxtReq":[{"pDUSessionID":1,"s-NSSAI":{"sST":1,"sD":"0000ff"},"pDUSessionResourceSetupRequestTransfer":{"PDUSessionAggregateMaximumBitRate":{"pDUSessionAggregateMaximumBitRateDL":1000000000,"pDUSessionAggregateMaximumBitRateUL":1000000000}}}]},{"AllowedNSSAI":[{"s-NSSAI":{"sST":1,"sD":"0000ff"}}]},{"UESecurityCapabilities":{"nRencryptionAlgorithms":{"value":"e000","length":16},"nRintegrityProtectionAlgorithms":{"value":"e000","length":16},"eUTRAencryptionAlgorithms":{"value":"e000","length":16},"eUTRAintegrityProtectionAlgorithms":{"value":"e000","length":16}}},{"SecurityKey":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"},{"NAS-PDU":"7e02a3b4c5d6017e0042010177000bf202f8394001ca00006cf15400"}]}"#;

/// The number of members of the large object.
pub const MEMBERS: usize = 4096;

/// The number of entries of the long list.
pub const ENTRIES: usize = 65_535;

/// Selects list entries by their `tag`, as a protocol crate does with IEs.
struct Tags;

impl Family for Tags {
    type Shape = ();

    fn step<'v>(
        &self,
        place: &Place<'v, ()>,
        segment: &str,
        next: &mut Next<'v, ()>,
    ) -> Result<Step<()>, tree::Error> {
        match place.value() {
            Some(Value::Array(entries)) if segment != "*" => {
                for (position, entry) in entries.iter().enumerate() {
                    if entry["tag"].as_str() == Some(segment) {
                        next.entry(position, entry, ());
                    }
                }
            }
            Some(Value::Object(members)) => match members.get(segment) {
                Some(value) => next.member(segment, value, ()),
                None => next.absent_once(segment, ()),
            },
            _ => return Ok(Step::Plain),
        }
        Ok(Step::Taken)
    }
}

/// A list of [`ENTRIES`] entries. Only the first half has a member `sd`.
pub fn long_list() -> Value {
    let entry = |at: usize| {
        let mut entry = Map::new();
        entry.insert("tag".into(), ["a", "b"][at % 2].into());
        if at < ENTRIES / 2 {
            entry.insert("sd".into(), "0000ff".into());
        }
        Value::Object(entry)
    };
    Value::Array((0..ENTRIES).map(entry).collect())
}

/// A 5G-GUTI from Open5GS.
pub const GUTI: [u8; 11] = [
    0xf2, 0x02, 0xf8, 0x39, 0x02, 0x00, 0x40, 0xc0, 0x00, 0x06, 0xcf,
];

/// A SUCI from PacketRusher, with the null scheme.
pub const SUCI: [u8; 13] = [
    0x01, 0x02, 0xf8, 0x39, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Returns all operations.
pub fn operations() -> Vec<Operation> {
    let mut operations = Vec::new();
    let mut add = |group, implementation, long, call: Box<dyn FnMut()>| {
        operations.push(Operation {
            group,
            implementation,
            long,
            call,
        })
    };

    // A message.
    add(
        "read-tree",
        "oxirush-utils",
        false,
        Box::new(|| {
            black_box(black_box(MESSAGE).parse::<Value>().unwrap());
        }),
    );
    add(
        "read-tree",
        "serde_json",
        false,
        Box::new(|| {
            black_box(serde_json::from_str::<serde_json::Value>(black_box(MESSAGE)).unwrap());
        }),
    );
    let read: Value = MESSAGE.parse().unwrap();
    let json: serde_json::Value = serde_json::from_str(MESSAGE).unwrap();
    let (tree, value) = (read.clone(), json.clone());
    add(
        "write-tree",
        "oxirush-utils",
        false,
        Box::new(move || {
            black_box(black_box(&tree).to_string());
        }),
    );
    add(
        "write-tree",
        "serde_json",
        false,
        Box::new(move || {
            black_box(black_box(&value).to_string());
        }),
    );
    add(
        "select",
        "oxirush-utils",
        false,
        Box::new(move || {
            black_box(tree::select(black_box(&read), "/ies/2/GUAMI/aMFSetID").unwrap());
        }),
    );
    add(
        "select",
        "serde_json",
        false,
        Box::new(move || {
            black_box(black_box(&json).pointer("/ies/2/GUAMI/aMFSetID").unwrap());
        }),
    );

    // A large object.
    let names: Vec<String> = (0..MEMBERS).map(|index| format!("m{index}")).collect();
    let ours = names.clone();
    add(
        "put-4096-members",
        "oxirush-utils",
        true,
        Box::new(move || {
            let mut map = Map::new();
            for name in &ours {
                map.insert(name.clone().into(), Value::Null);
            }
            black_box(map);
        }),
    );
    let pushed = names.clone();
    add(
        "push-4096-members",
        "oxirush-utils",
        true,
        Box::new(move || {
            let mut map = Map::new();
            for name in &pushed {
                map.push(name.clone().into(), Value::Null);
            }
            black_box(map);
        }),
    );
    let theirs = names.clone();
    add(
        "put-4096-members",
        "serde_json",
        true,
        Box::new(move || {
            let mut map = serde_json::Map::new();
            for name in &theirs {
                map.insert(name.clone(), serde_json::Value::Null);
            }
            black_box(map);
        }),
    );
    let wide = wide(&names);
    let ours = wide.clone();
    add(
        "read-4096-members",
        "oxirush-utils",
        true,
        Box::new(move || {
            black_box(black_box(&ours).parse::<Value>().unwrap());
        }),
    );
    add(
        "read-4096-members",
        "serde_json",
        true,
        Box::new(move || {
            black_box(serde_json::from_str::<serde_json::Value>(black_box(&wide)).unwrap());
        }),
    );

    // A long list. The edits work on a copy, so the copy is measured too.
    let list = long_list();
    let selected = list.clone();
    add(
        "select-in-65535-entries",
        "oxirush-utils",
        true,
        Box::new(move || {
            let values = tree::select_in(&Tags, black_box(&selected), "/*/sd").unwrap();
            assert_eq!(black_box(values).len(), ENTRIES / 2);
        }),
    );
    let copied = list.clone();
    add(
        "copy-65535-entries",
        "oxirush-utils",
        true,
        Box::new(move || {
            black_box(black_box(&copied).clone());
        }),
    );
    let set = list.clone();
    add(
        "set-in-65535-entries",
        "oxirush-utils",
        true,
        Box::new(move || {
            let mut list = black_box(&set).clone();
            tree::set_in(&Tags, &mut list, "/*/sd", "000001").unwrap();
            assert_eq!(black_box(list)[ENTRIES - 1]["sd"], Value::from("000001"));
        }),
    );
    let removed = list.clone();
    add(
        "remove-half-of-65535-entries",
        "oxirush-utils",
        true,
        Box::new(move || {
            let mut list = black_box(&removed).clone();
            tree::remove_in(&Tags, &mut list, "/a").unwrap();
            assert_eq!(black_box(list).as_array().unwrap().len(), ENTRIES / 2);
        }),
    );
    add(
        "insert-before-65535-entries",
        "oxirush-utils",
        true,
        Box::new(move || {
            let mut list = black_box(&list).clone();
            tree::insert(&mut list, "/*", Value::Null).unwrap();
            assert_eq!(black_box(list).as_array().unwrap().len(), 2 * ENTRIES);
        }),
    );

    // Hexadecimal text.
    for (length, write, read) in [
        (32, "hex-32", "unhex-32"),
        (285, "hex-285", "unhex-285"),
        (1500, "hex-1500", "unhex-1500"),
    ] {
        let octets: Vec<u8> = (0..length).map(|place| (place * 37) as u8).collect();
        let text = tree::hex(&octets);
        add(
            write,
            "oxirush-utils",
            false,
            Box::new(move || {
                black_box(tree::hex(black_box(&octets)));
            }),
        );
        add(
            read,
            "oxirush-utils",
            false,
            Box::new(move || {
                black_box(tree::unhex(black_box(&text)).unwrap());
            }),
        );
    }

    // Identities.
    add(
        "plmn-from-text",
        "oxirush-utils",
        false,
        Box::new(|| {
            black_box(black_box("208-93").parse::<Plmn>().unwrap());
        }),
    );
    add(
        "imsi-from-text",
        "oxirush-utils",
        false,
        Box::new(|| {
            black_box(Imsi::new(black_box("208930000000001")).unwrap());
        }),
    );
    add(
        "guti-from-nas",
        "oxirush-utils",
        false,
        Box::new(|| {
            black_box(Guti5g::from_nas_octets(black_box(&GUTI)).unwrap());
        }),
    );
    add(
        "suci-from-nas",
        "oxirush-utils",
        false,
        Box::new(|| {
            black_box(ImsiSuci::from_nas_octets(black_box(&SUCI)).unwrap());
        }),
    );
    let plmn = Plmn::new("208", "93").unwrap();
    add(
        "plmn-to-ap",
        "oxirush-utils",
        false,
        Box::new(move || {
            black_box(black_box(plmn).to_ap_octets());
        }),
    );
    operations
}

/// JSON of an object with these members, all 0.
pub fn wide(names: &[String]) -> String {
    let members: Vec<String> = names.iter().map(|name| format!("\"{name}\":0")).collect();
    format!("{{{}}}", members.join(","))
}
