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

//! The code of the fuzz targets.
//!
//! - [`identity`] parses octets and text as each identity.
//! - [`paths`] selects and edits values of any tree.
//! - [`forms`] reads any JSON as plain values.

use oxirush_utils::identity::{
    Guti5g, GutiEps, IdentityType, Imei, Imeisv, Imsi, ImsiSuci, MobileIdentityType5gs,
    MobileIdentityTypeEps, NaiSuci, Plmn, RoutingIndicator, STmsi5g, STmsiEps, Supi, Tai5gs,
    TaiEps, TypeOf, digits, nai, tbcd,
};
use oxirush_utils::tree::Value;
use oxirush_utils::tree::{self, Family, Next, Place, Root, Step};

fn imeisv<E: TypeOf<Imeisv>>(octets: &[u8]) {
    if let Ok((imeisv, faults)) = Imeisv::from_nas_octets_tolerant::<E>(octets) {
        let canonical = imeisv.to_nas_octets::<E>();
        assert_eq!(Imeisv::from_nas_octets::<E>(&canonical), Ok(imeisv));
        assert_eq!(
            Imeisv::from_nas_octets::<E>(octets).is_ok(),
            faults.is_empty()
        );
    }
}

fn imei<E: TypeOf<Imei>>(octets: &[u8]) {
    if let Ok(imei) = Imei::from_nas_octets::<E>(octets) {
        assert_eq!(imei.to_nas_octets::<E>(), octets);
    }
}

/// Parses the input as each identity.
///
/// A value must write the octets that it was read from. A tolerant reader must
/// accept what the strict one accepts.
pub fn identity(octets: &[u8]) {
    if let Ok(three) = <[u8; 3]>::try_from(octets) {
        if let Ok(plmn) = Plmn::from_nas_octets(three) {
            assert_eq!(plmn.to_nas_octets(), three);
            assert_eq!(plmn.to_string().parse(), Ok(plmn));
        }
        if let Ok(plmn) = Plmn::from_ap_octets(three) {
            assert_eq!(plmn.to_ap_octets(), three);
            assert_eq!(Plmn::new(plmn.mcc(), plmn.mnc()), Ok(plmn));
        }
    }
    if let Ok(text) = tbcd::decode(octets) {
        assert_eq!(tbcd::encode(&text).unwrap(), octets);
    }
    // A tolerant reader accepts everything that the strict one accepts.
    let strict = digits::decode(octets);
    match digits::decode_tolerant(octets) {
        Ok(((kind, text), faults)) => {
            assert_eq!(strict.is_ok(), faults.is_empty());
            let canonical = digits::encode(kind, &text).unwrap();
            assert_eq!(digits::decode(&canonical).unwrap(), (kind, text));
            assert_eq!(faults.is_empty(), canonical == octets);
        }
        Err(_) => assert!(strict.is_err()),
    }
    imeisv::<MobileIdentityType5gs>(octets);
    imeisv::<IdentityType>(octets);
    imei::<MobileIdentityType5gs>(octets);
    imei::<IdentityType>(octets);
    if let Ok(imsi) = Imsi::from_nas_octets::<MobileIdentityTypeEps>(octets) {
        assert_eq!(imsi.to_nas_octets::<MobileIdentityTypeEps>(), octets);
    }
    // Temporary identities.
    let strict = Guti5g::from_nas_octets(octets);
    match Guti5g::from_nas_octets_tolerant(octets) {
        Ok((guti, faults)) => {
            assert_eq!(strict.is_ok(), faults.is_empty());
            assert_eq!(Guti5g::from_nas_octets(&guti.to_nas_octets()), Ok(guti));
            assert_eq!(faults.is_empty(), guti.to_nas_octets() == octets);
            assert_eq!(guti.to_string().parse(), Ok(guti));
        }
        Err(_) => assert!(strict.is_err()),
    }
    let strict = STmsi5g::from_nas_octets(octets);
    match STmsi5g::from_nas_octets_tolerant(octets) {
        Ok((s_tmsi, faults)) => {
            assert_eq!(strict.is_ok(), faults.is_empty());
            assert_eq!(STmsi5g::from_u64(s_tmsi.to_u64()), Ok(s_tmsi));
            assert_eq!(s_tmsi.to_string().parse(), Ok(s_tmsi));
            assert_eq!(faults.is_empty(), s_tmsi.to_nas_octets() == octets);
        }
        Err(_) => assert!(strict.is_err()),
    }
    if let Ok(guti) = GutiEps::from_nas_octets(octets) {
        assert_eq!(guti.to_nas_octets(), octets);
        assert_eq!(guti.to_string().parse(), Ok(guti));
        assert_eq!(guti.s_tmsi().to_string().parse(), Ok(guti.s_tmsi()));
    }
    // The tolerant reader keeps a scheme output of the wrong length, and
    // reports it.
    let strict = ImsiSuci::from_nas_octets(octets);
    match ImsiSuci::from_nas_octets_tolerant(octets) {
        Ok((suci, faults)) => {
            assert_eq!(strict.is_ok(), faults.is_empty());
            let canonical = suci.to_nas_octets();
            let kept = faults.iter().any(|fault| fault.member == "scheme-output");
            let of_the_output = faults.iter().all(|fault| fault.member == "scheme-output");
            assert_eq!(of_the_output, canonical == octets);
            match kept {
                false => {
                    assert_eq!(ImsiSuci::from_nas_octets(&canonical).as_ref(), Ok(&suci));
                    assert_eq!(suci.to_string().parse().as_ref(), Ok(&suci));
                }
                true => {
                    let (again, faults) = ImsiSuci::from_nas_octets_tolerant(&canonical).unwrap();
                    assert_eq!(again, suci);
                    let members: Vec<_> = faults.iter().map(|fault| fault.member).collect();
                    assert_eq!(members, ["scheme-output"]);
                    assert!(suci.to_string().parse::<ImsiSuci>().is_err());
                }
            }
            assert_eq!(suci.msin().is_some(), suci.concealed_output().is_none());
            assert_eq!(suci.msin().is_some(), suci.imsi().is_some());
        }
        Err(_) => assert!(strict.is_err()),
    }
    // A SUCI in NAI format.
    let strict = NaiSuci::from_nas_octets(octets);
    match NaiSuci::from_nas_octets_tolerant(octets) {
        Ok((suci, faults)) => {
            assert_eq!(strict.is_ok(), faults.is_empty());
            let canonical = suci.to_nas_octets().unwrap();
            assert_eq!(NaiSuci::from_nas_octets(&canonical).as_ref(), Ok(&suci));
            assert_eq!(suci.clear().is_some(), suci.concealed_output().is_none());
        }
        Err(_) => assert!(strict.is_err()),
    }
    if let Ok(two) = <[u8; 2]>::try_from(octets)
        && let Ok(indicator) = RoutingIndicator::from_nas_octets(two)
    {
        assert_eq!(indicator.to_nas_octets(), two);
        assert_eq!(indicator.as_str().parse(), Ok(indicator));
    }
    if let Ok(six) = <[u8; 6]>::try_from(octets)
        && let Ok(tai) = Tai5gs::from_nas_octets(six)
    {
        assert_eq!(tai.to_nas_octets(), six);
        assert_eq!(tai.to_string().parse(), Ok(tai));
    }
    if let Ok(five) = <[u8; 5]>::try_from(octets)
        && let Ok(tai) = TaiEps::from_nas_octets(five)
    {
        assert_eq!(tai.to_nas_octets(), five);
        assert_eq!(tai.to_string().parse(), Ok(tai));
    }
    // Text prints as it was written, except for the case of hexadecimal digits.
    let Ok(text) = core::str::from_utf8(octets) else {
        return;
    };
    if let Ok(plmn) = text.parse::<Plmn>() {
        assert_eq!(plmn.to_string(), text);
    }
    if let Ok(guti) = text.parse::<Guti5g>() {
        assert_eq!(guti.to_string(), text.to_ascii_lowercase());
    }
    if let Ok(guti) = text.parse::<GutiEps>() {
        assert_eq!(guti.to_string(), text.to_ascii_lowercase());
    }
    for printed in [
        text.parse::<STmsi5g>().map(|s_tmsi| s_tmsi.to_string()),
        text.parse::<STmsiEps>().map(|s_tmsi| s_tmsi.to_string()),
        text.parse::<Tai5gs>().map(|tai| tai.to_string()),
        text.parse::<TaiEps>().map(|tai| tai.to_string()),
    ] {
        if let Ok(printed) = printed {
            assert_eq!(printed, text.to_ascii_lowercase());
        }
    }
    for digits in [
        Imsi::new(text).map(|imsi| imsi.to_string()),
        Imei::new(text).map(|imei| imei.to_string()),
    ] {
        if let Ok(digits) = digits {
            assert_eq!(digits, text);
        }
    }
    if let Ok(imei) = Imei::with_check_digit(text) {
        assert!(imei.has_check_digit());
    }
    if let Ok(supi) = text.parse::<Supi>() {
        assert_eq!(supi.to_string(), text);
        assert_eq!(supi.as_imsi().is_some(), text.starts_with("imsi-"));
    }
    if let Ok(suci) = text.parse::<ImsiSuci>() {
        assert_eq!(suci.to_string(), text.to_ascii_lowercase());
        assert_eq!(ImsiSuci::from_nas_octets(&suci.to_nas_octets()), Ok(suci));
    }
    // Hexadecimal digits print in lower case.
    if let Ok(suci) = text.parse::<NaiSuci>() {
        assert_eq!(suci.to_string().parse().as_ref(), Ok(&suci));
        if !text.bytes().any(|c| c.is_ascii_uppercase()) {
            assert_eq!(suci.to_string(), text);
        }
        if let Ok(octets) = suci.to_nas_octets() {
            assert_eq!(NaiSuci::from_nas_octets(&octets).as_ref(), Ok(&suci));
        }
        assert_eq!(nai::check_realm(suci.realm()), Ok(()));
    }
    if let Some((username, realm)) = text.rsplit_once('@')
        && nai::check_realm(realm).is_ok()
        && nai::check_username(username).is_ok()
    {
        assert!(!username.is_empty() && !realm.is_empty());
    }
}

/// A family with a root, whose list entries can be selected by `id`.
struct ById;

impl Family for ById {
    type Shape = ();

    fn root(&self) -> Root<'_> {
        Root::new("t", &[], true)
    }

    fn step<'v>(
        &self,
        place: &Place<'v, ()>,
        segment: &str,
        next: &mut Next<'v, ()>,
    ) -> Result<Step<()>, tree::Error> {
        let Some(entries) = place.value().and_then(Value::as_array) else {
            return Ok(Step::Plain);
        };
        let named = |entry: &Value| entry.get("id").and_then(Value::as_str) == Some(segment);
        if !entries.iter().any(named) {
            return Ok(Step::Plain);
        }
        for (position, entry) in entries.iter().enumerate().filter(|(_, entry)| named(entry)) {
            next.entry(position, entry, ());
        }
        Ok(Step::Taken)
    }
}

/// Returns `true` if a member is named `*`. No path can select it.
fn has_a_star(tree: &Value) -> bool {
    match tree {
        Value::Object(members) => members
            .iter()
            .any(|(name, member)| name == "*" || has_a_star(member)),
        Value::Array(entries) => entries.iter().any(has_a_star),
        _ => false,
    }
}

/// Selects, lists and edits values. A zero octet separates the path, the tree
/// and the new value.
pub fn paths(octets: &[u8]) {
    let mut parts = octets.splitn(3, |octet| *octet == 0);
    let (Some(path), Some(tree), value) = (parts.next(), parts.next(), parts.next()) else {
        return;
    };
    let path = String::from_utf8_lossy(path);
    let Ok(tree) = serde_json::from_slice::<Value>(tree) else {
        return;
    };
    let value = value.and_then(|value| serde_json::from_slice::<Value>(value).ok());
    let value = value.unwrap_or(Value::Bool(true));

    // Each listed path selects its value.
    let plain = !has_a_star(&tree);
    for (listed, held) in tree::paths(&tree) {
        if plain && listed.len() <= 4096 {
            let selected = tree::select(&tree, &listed).unwrap();
            assert!(selected.contains(&held), "{listed}");
        }
    }
    for (listed, _) in tree::paths_in(&ById, &tree) {
        assert!(listed.starts_with("/t"), "{listed}");
    }
    // A path may fail, but never selects more values than allowed.
    if let Ok(selected) = tree::select(&tree, &path) {
        assert!(selected.len() <= 65_536);
        assert!(selected.iter().all(|value| !value.is_null()));
    }
    let _ = tree::select_in(&ById, &tree, &path);

    // A failed edit leaves the tree unchanged.
    let mut edited = tree.clone();
    match tree::set(&mut edited, &path, value.clone()) {
        // The new value is the one selected.
        Ok(()) if !value.is_null() && plain && path.ends_with("/-") => {
            let parents = tree::select(&edited, &path[..path.len() - 2]).unwrap();
            let written = parents.into_iter().filter_map(|held| match held {
                // `-` is the end of a list.
                Value::Array(entries) => Some(entries.last() == Some(&value)),
                // In an object it is a name, which also finds `_`.
                Value::Object(_) => Some(tree::select(held, "/-").unwrap() == [&value]),
                // After `*`, `set` skips a value that is neither.
                _ => None,
            });
            let written: Vec<bool> = written.collect();
            assert!(!written.is_empty() && !written.contains(&false), "{path}");
        }
        Ok(()) if !value.is_null() && plain => {
            let selected = tree::select(&edited, &path).unwrap();
            assert!(
                !selected.is_empty() && selected.iter().all(|held| **held == value),
                "{path}"
            );
        }
        Ok(()) => {}
        Err(_) => assert_eq!(edited, tree),
    }
    let mut edited = tree.clone();
    if tree::remove(&mut edited, &path).is_err() {
        assert_eq!(edited, tree);
    }
    let mut edited = tree.clone();
    if tree::insert(&mut edited, &path, value.clone()).is_err() {
        assert_eq!(edited, tree);
    }
    for edit in 0..3 {
        let mut edited = tree.clone();
        let done = match edit {
            0 => tree::set_in(&ById, &mut edited, &path, value.clone()),
            1 => tree::remove_in(&ById, &mut edited, &path),
            _ => tree::insert_in(&ById, &mut edited, &path, value.clone()),
        };
        if done.is_err() {
            assert_eq!(edited, tree);
        }
    }
}

/// A type with one member for each reader of [`tree::Reading`].
#[derive(Debug, PartialEq)]
struct Every {
    flag: bool,
    nothing: Option<()>,
    text: String,
    choice: usize,
    small: u64,
    signed: i64,
    octets: Vec<u8>,
    array: Option<[u8; 3]>,
    bits: Option<(Vec<u8>, usize)>,
    list: Vec<u64>,
    alternative: (usize, u64),
    key: Option<Vec<u8>>,
}

/// A bit string.
struct Bits(Vec<u8>, usize);

impl tree::Tree for Bits {
    const NAME: &'static str = "Bits";

    fn to_tree(&self) -> Value {
        tree::bits(&self.0, self.1)
    }

    fn from_tree(value: &Value, reading: &mut tree::Reading) -> Result<Self, tree::Refused> {
        let (octets, length) = reading.bits(value)?;
        Ok(Self(octets, length))
    }
}

const CHOICES: &[&str] = &["first", "second-one", "3rd"];
const ALTERNATIVES: &[&str] = &["a-number", "another"];
const MEMBERS: &[&str] = &[
    "flag",
    "nothing",
    "text",
    "choice",
    "small",
    "signed",
    "octets",
    "array",
    "bits",
    "list",
    "alternative",
    "key",
];

impl tree::Tree for Every {
    const NAME: &'static str = "Every";

    fn to_tree(&self) -> Value {
        let mut members = tree::Members::new();
        members.put("flag", Value::Bool(self.flag));
        members.put_optional("nothing", self.nothing.map(|()| Value::Null));
        members.put("text", tree::text(self.text.clone()));
        members.put("choice", tree::text(CHOICES[self.choice]));
        members.put("small", tree::unsigned(self.small));
        members.put("signed", tree::signed(self.signed));
        members.put("octets", tree::octets(&self.octets));
        members.put_optional("array", self.array.map(|array| tree::octets(&array)));
        members.put_optional(
            "bits",
            self.bits
                .as_ref()
                .map(|(octets, length)| tree::bits(octets, *length)),
        );
        members.put(
            "list",
            Value::Array(
                self.list
                    .iter()
                    .map(|entry| tree::unsigned(*entry))
                    .collect(),
            ),
        );
        let (alternative, inner) = self.alternative;
        members.put(
            "alternative",
            tree::alternative(ALTERNATIVES[alternative], tree::unsigned(inner)),
        );
        members.put_optional("key", self.key.as_ref().map(|key| tree::octets(key)));
        members.finish()
    }

    fn from_tree(value: &Value, reading: &mut tree::Reading) -> Result<Self, tree::Refused> {
        let read = reading.members(value, MEMBERS)?;
        Ok(Self {
            flag: reading.member(&read, "flag", |value, reading| reading.boolean(value))?,
            nothing: reading.optional(&read, "nothing", |value, reading| reading.null(value))?,
            text: reading.member(&read, "text", |value, reading| {
                reading.text(value).map(str::to_owned)
            })?,
            choice: reading.member(&read, "choice", |value, reading| {
                reading.named(value, CHOICES)
            })?,
            small: reading.member(&read, "small", |value, reading| {
                reading.unsigned(value, 3, 300)
            })?,
            signed: reading.member(&read, "signed", |value, reading| {
                reading.signed(value, -5, 5)
            })?,
            octets: reading.member(&read, "octets", |value, reading| reading.octets(value))?,
            array: reading.optional(&read, "array", |value, reading| reading.octet_array(value))?,
            bits: reading.optional(&read, "bits", |value, reading| reading.bits(value))?,
            list: reading.member(&read, "list", |value, reading| {
                reading.list(value, |entry, reading| reading.unsigned(entry, 0, u64::MAX))
            })?,
            alternative: reading.member(&read, "alternative", |value, reading| {
                let (alternative, inner) = reading.alternative(value, ALTERNATIVES)?;
                let inner =
                    reading.within(ALTERNATIVES[alternative], inner, |inner, reading| {
                        reading.unsigned(inner, 0, 9)
                    })?;
                Ok((alternative, inner))
            })?,
            key: reading.optional(&read, "key", |value, reading| {
                reading.secret(|reading| reading.octets(value))
            })?,
        })
    }
}

/// Checks hexadecimal, names, path segments and bit strings, then reads any
/// JSON.
///
/// A value that is read must convert to a tree and back. An error in a secret
/// must not show the secret.
pub fn forms(octets: &[u8]) {
    let (text, json) = match octets.iter().position(|octet| *octet == 0) {
        Some(at) => (&octets[..at], &octets[at + 1..]),
        None => (octets, &[][..]),
    };
    let text = String::from_utf8_lossy(text);

    // Hexadecimal
    assert_eq!(
        tree::unhex(&tree::hex(text.as_bytes())).as_deref(),
        Some(text.as_bytes())
    );
    match tree::unhex(&text) {
        Some(read) => {
            assert_eq!(tree::hex(&read), text.to_ascii_lowercase(), "{text:?}");
        }
        None => assert!(
            text.len() % 2 == 1 || !text.bytes().all(|digit| digit.is_ascii_hexdigit()),
            "{text:?}"
        ),
    }

    // Segments, escapes and positions
    let pieces: Vec<&str> = text.split('\u{1}').take(8).collect();
    let path: String = pieces
        .iter()
        .map(|piece| format!("/{}", tree::escape(piece)))
        .collect();
    if path.len() <= 4096 {
        let read = tree::segments(&path).unwrap_or_else(|error| panic!("{path:?}: {error}"));
        assert_eq!(read, pieces, "{path:?}");
    }
    let plain = text == "0"
        || (!text.is_empty()
            && !text.starts_with('0')
            && text.bytes().all(|digit| digit.is_ascii_digit()));
    match tree::position(&text) {
        Some(number) => assert!(plain && number.to_string() == *text, "{text:?}"),
        None => assert!(!plain || text.parse::<usize>().is_err(), "{text:?}"),
    }

    // Names
    let names: Vec<&str> = pieces.iter().copied().skip(1).collect();
    if let Some(name) = pieces.first() {
        for other in &names {
            assert_eq!(
                tree::same_name(name, other),
                tree::same_name(other, name),
                "{name:?} {other:?}"
            );
        }
        // An exact match wins, then one that differs only in case and
        // separators, then the first of the same name
        let separator = |c: u8| matches!(c, b'-' | b'_' | b' ');
        let alike = |a: &str, b: &str| {
            a.len() == b.len()
                && (a.bytes().zip(b.bytes()))
                    .all(|(a, b)| a.eq_ignore_ascii_case(&b) || (separator(a) && separator(b)))
        };
        let first = |is: &dyn Fn(&str) -> bool| names.iter().position(|known| is(known));
        let expected = first(&|known| known == *name)
            .or_else(|| first(&|known| alike(known, name)))
            .or_else(|| first(&|known| tree::same_name(known, name)));
        assert_eq!(tree::named(&names, name), expected, "{name:?} {names:?}");
    }

    // Bits: the octets of the text with the bits after the length cleared
    let bytes = text.as_bytes();
    if !bytes.is_empty() {
        let length = 8 * bytes.len() - usize::from(bytes[0] % 8);
        let mut cleared = bytes.to_vec();
        if !length.is_multiple_of(8) {
            *cleared.last_mut().expect("an octet") &= 0xffu8 << (8 - length % 8);
        }
        let read = tree::from_value::<Bits>(&tree::bits(&cleared, length));
        assert!(
            read.as_ref()
                .is_ok_and(|Bits(octets, bits)| *octets == cleared && *bits == length),
            "{cleared:02x?} {length}"
        );
    }

    // The readers on any JSON
    let Ok(value) = serde_json::from_slice::<Value>(json) else {
        return;
    };
    match tree::from_value::<Every>(&value) {
        Ok(every) => {
            let written = tree::Tree::to_tree(&every);
            let again: Every =
                tree::from_value(&written).unwrap_or_else(|error| panic!("{written}: {error}"));
            assert_eq!(again, every, "{written}");
            assert_eq!(tree::Tree::to_tree(&again), written);
        }
        Err(error) => {
            let said = error.to_string();
            if let Some(Value::String(key)) = value.get("key")
                && key.len() >= 6
                && error.at().contains("key")
            {
                assert!(
                    !said.contains(&**key),
                    "a refusal of a secret says it: {said}"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs the target `paths`. A failed test prints the input.
    fn run(path: &str, tree: &str, value: &str) {
        println!("path {path:?}, tree {tree}, value {value}");
        paths(format!("{path}\0{tree}\0{value}").as_bytes());
    }

    /// Every form of the last segment that `set` accepts, with the tree after it sets `true`.
    #[test]
    fn set_accepts_these_last_segments() {
        let table = [
            // The end of a list, an index and every entry
            ("/-", "[]", "[true]"),
            ("/-", "[1]", "[1,true]"),
            ("/1", "[1]", "[1,true]"),
            ("/0", "[1]", "[true]"),
            ("/*", "[1,2]", "[true,true]"),
            ("/a/-", r#"{"a":[1]}"#, r#"{"a":[1,true]}"#),
            ("/A/1", r#"{"a":[1]}"#, r#"{"a":[1,true]}"#),
            (
                "/*/-",
                r#"[[1],{"_":0},{},2]"#,
                r#"[[1,true],{"_":true},{"-":true},2]"#,
            ),
            // A new member
            ("/-", "{}", r#"{"-":true}"#),
            ("/_", "{}", r#"{"_":true}"#),
            ("/", "{}", r#"{"":true}"#),
            ("/0", "{}", r#"{"0":true}"#),
            ("/a", r#"{"b":0}"#, r#"{"b":0,"a":true}"#),
            // A member with the same name
            ("/-", r#"{"-":0}"#, r#"{"-":true}"#),
            ("/a-b", r#"{"a-b":0,"a_b":1}"#, r#"{"a-b":true,"a_b":1}"#),
            ("/*", r#"{"a":0,"b":1}"#, r#"{"a":true,"b":true}"#),
            // A member with another separator, in another case, or without its separators
            ("/-", r#"{"_":0}"#, r#"{"_":true}"#),
            ("/_", r#"{"-":0}"#, r#"{"-":true}"#),
            ("/-", r#"{" ":0}"#, r#"{" ":true}"#),
            ("/-", r#"{"_":0,"-":1}"#, r#"{"_":0,"-":true}"#),
            ("/A_B", r#"{"a-b":0}"#, r#"{"a-b":true}"#),
            ("/a.b", r#"{"AB":0}"#, r#"{"AB":true}"#),
            // An escaped name
            ("/~0", r#"{"~":0}"#, r#"{"~":true}"#),
            ("/~1-", r#"{"/-":0}"#, r#"{"/-":true}"#),
            ("/a/~1-", r#"{"a":{}}"#, r#"{"a":{"/-":true}}"#),
        ];
        for (path, before, after) in table {
            let mut tree: Value = serde_json::from_str(before).unwrap();
            tree::set(&mut tree, path, Value::Bool(true)).unwrap();
            assert_eq!(tree.to_string(), after, "{path} in {before}");
            run(path, before, "true");
        }
    }

    /// The target passes with each last segment in each small tree, at the root and below it.
    #[test]
    fn the_target_accepts_every_small_edit() {
        let names = [
            "", "-", "_", " ", ".", "0", "1", "01", "a", "A", "a-b", "a_b", "AB", "a.b", "~", "/-",
        ];
        let trees = ["[]", "[1]", "[null]", "[[1],2]", "{}", "1", "null"];
        let mut trees: Vec<String> = trees.map(String::from).to_vec();
        for (at, one) in names.iter().enumerate() {
            trees.push(format!(r#"{{"{one}":0}}"#));
            trees.push(format!(r#"{{"{one}":null,"b":[1]}}"#));
            let other = names[(at + 1) % names.len()];
            trees.push(format!(r#"{{"{one}":0,"{other}":[1]}}"#));
        }
        let mut segments: Vec<String> =
            names.iter().map(|name| tree::escape(name).into()).collect();
        segments.extend(["*", "2", "+1", "~", "~2"].map(String::from));
        for tree in &trees {
            for segment in &segments {
                for value in ["true", "null", r#"[{"-":0}]"#] {
                    run(&format!("/{segment}"), tree, value);
                    for path in ["/*", "/0", "/-"] {
                        run(
                            &format!("{path}/{segment}"),
                            &format!(r#"[{tree},[1],{{}}]"#),
                            value,
                        );
                    }
                    for path in ["/X-Y", "/*"] {
                        run(
                            &format!("{path}/{segment}"),
                            &format!(r#"{{"x_y":{tree}}}"#),
                            value,
                        );
                    }
                }
            }
        }
    }
}
