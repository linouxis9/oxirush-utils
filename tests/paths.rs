//! Paths on trees: the grammar, the plain rule, and two families that stand for those of
//! the crates of messages.
//!
//! `Nas` has the rules of a view of a NAS message: a root that every path has, each
//! information element as a member that is `null` when the message does not have it,
//! with its `value` and its `octets`. `Ap` has those of a view of an NGAP or S1AP PDU: a
//! root that is short for the list of the IEs, an IE that its name or `@id=N` selects,
//! a segment that is taken in the value of an IE. The tests of oxirush-nas and of
//! oxirush-ngap on paths are ported here on trees that are written out, so that the
//! engine holds them without a codec.

use oxirush_utils::tree;
use oxirush_utils::tree::Value;
use oxirush_utils::tree::{
    Absent, Edit, Error, ErrorKind, Family, Listed, Next, Place, Removal, Root, Step,
};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Copies the values that `tree::paths` borrows from the tree.
fn owned(paths: Vec<(String, &Value)>) -> Vec<(String, Value)> {
    let copy = |(path, value): (String, &Value)| (path, value.clone());
    paths.into_iter().map(copy).collect()
}

// ── A family with the rules of a view of a NAS message ──────────────────────

struct Nas;

/// What `Nas` knows of a place.
#[derive(Clone, Default)]
enum InNas {
    /// The view: the names of the IEs that its message can have, when it says which
    /// message it is of.
    View(Option<&'static [&'static str]>),
    /// An information element: `{"value", "octets"}`, or `null`.
    Ie,
    /// Anything in the value of one.
    #[default]
    Inside,
}

/// The IEs of the one message that the tests know.
const REGISTRATION_REQUEST: &[&str] = &[
    "extended-protocol-discriminator",
    "security-header-type",
    "message-type",
    "5gs-registration-type",
    "ngksi",
    "5gs-mobile-identity",
    "5gmm-capability",
    "ue-security-capability",
    "requested-nssai",
    "mico-indication",
];

impl Family for Nas {
    type Shape = InNas;

    fn root(&self) -> Root<'_> {
        Root::new("nas", &[], true)
    }

    fn start(&self, view: &Value, _rooted: bool) -> InNas {
        let kind = view["message-type"]["value"].as_str();
        InNas::View((kind == Some("registration-request")).then_some(REGISTRATION_REQUEST))
    }

    fn member(&self, shape: &InNas, _name: &str, _value: Option<&Value>) -> InNas {
        match shape {
            InNas::View(_) => InNas::Ie,
            _ => InNas::Inside,
        }
    }

    fn absent(&self, shape: &InNas, name: &str) -> Absent<InNas> {
        match shape {
            InNas::View(Some(names)) if tree::named(names, name).is_none() => {
                let reason = format!("`{name}` is no IE of a message `registration-request`");
                Absent::Refused(Error::new(ErrorKind::NoSuchMember, "", reason))
            }
            InNas::View(Some(_)) => Absent::Optional(InNas::Ie),
            _ => Absent::Unknown,
        }
    }

    fn step<'v>(
        &self,
        place: &Place<'v, InNas>,
        segment: &str,
        next: &mut Next<'v, InNas>,
    ) -> Result<Step<InNas>, Error> {
        let of_an_ie = ["value", "octets"]
            .iter()
            .find(|name| tree::same_name(name, segment));
        let (InNas::Ie, Some(name), true) = (place.shape(), of_an_ie, next.is_last()) else {
            return Ok(Step::Plain);
        };
        match next.edit() {
            Some(Edit::Remove) => {
                let reason = "an IE is removed, not its value or its octets";
                Err(Error::new(ErrorKind::Refused, "", reason))
            }
            // An IE that the message does not have becomes one when its value or its
            // octets are set.
            Some(Edit::Set) if place.value().is_none_or(Value::is_null) => {
                next.absent(name, InNas::Inside);
                Ok(Step::Taken)
            }
            _ => Ok(Step::Plain),
        }
    }

    fn removal(&self, shape: &InNas) -> Removal {
        match shape {
            // The view keeps the name of an IE that is taken out.
            InNas::Ie => Removal::Null,
            _ => Removal::Take,
        }
    }
}

/// The view of a REGISTRATION REQUEST with a requested NSSAI of one slice, as
/// oxirush-nas shows `7e004179000d0102f8390000000000000010022e02e0e02f020101`.
fn registration_request() -> Value {
    tree!({
        "extended-protocol-discriminator": {"value": "5gmm"},
        "security-header-type": {"value": "plain"},
        "message-type": {"value": "registration-request"},
        "5gs-registration-type": {"value": {"follow-on-request": true, "type": "initial"}, "octets": "9"},
        "ngksi": {"value": {"tsc": "native", "identifier": 7}, "octets": "7"},
        "5gs-mobile-identity": {
            "value": {"suci": {"imsi": {
                "plmn": "208-93", "routing-indicator": "0", "protection-scheme": "null",
                "home-network-public-key-identifier": 0, "msin": "0000000120",
            }}},
            "octets": "0102f8390000000000000010",
        },
        "5gmm-capability": null,
        "ue-security-capability": {"value": {"ea": ["5g-ea0", "128-5g-ea1", "128-5g-ea2"]}, "octets": "e0e0"},
        "requested-nssai": {"value": [{"sst": 1}], "octets": "0101"},
        "mico-indication": null,
    })
}

/// oxirush-nas `a_path_names_an_ie_however_it_is_written_and_what_is_not_there_is_nothing`.
#[test]
fn a_path_names_an_ie_however_it_is_written_and_what_is_not_there_is_nothing() {
    let tree = registration_request();
    let select = |path: &str| tree::select_in(&Nas, &tree, path);
    for path in [
        "/nas/5gs-mobile-identity/value/suci/imsi/msin",
        "/nas/5GS Mobile Identity/value/SUCI/IMSI/MSIN",
        "/nas/5gs_mobile_identity/value/suci/imsi/msin",
        "/NAS/5gsMobileIdentity/Value/suci/imsi/msin",
    ] {
        assert_eq!(select(path), Ok(vec![&tree!("0000000120")]), "{path}");
    }
    assert_eq!(
        select("/nas/requested-nssai/value/*/sst"),
        Ok(vec![&tree!(1)])
    );
    assert_eq!(select("/nas"), Ok(vec![&tree]));
    // An optional IE that the message does not have, and an entry past the end.
    assert_eq!(select("/nas/5gmm-capability/value/s1-mode"), Ok(vec![]));
    assert_eq!(select("/nas/requested-nssai/value/1/sst"), Ok(vec![]));
    // The IE itself selects nothing either, and no path of it is listed.
    assert_eq!(select("/nas/5gmm-capability"), Ok(vec![]));
    let listed = owned(tree::paths_in(&Nas, &tree));
    assert!(
        !listed
            .iter()
            .any(|(path, _)| path.contains("5gmm-capability"))
    );
    // A view says what message it is of: the name of an IE that the message cannot have
    // is refused when it is set, and the view is as it was.
    let mut edited = tree.clone();
    let timer = tree!({"value": 60});
    let error = tree::set_in(&Nas, &mut edited, "/nas/t3512-value", timer.clone()).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("`t3512-value` is no IE of a message"),
        "{error}"
    );
    assert_eq!(edited, tree);
    tree::set_in(
        &Nas,
        &mut edited,
        "/nas/5gmm-capability",
        tree!({"octets": "00"}),
    )
    .unwrap();
    // One that does not say takes any name.
    let mut alone = tree!({});
    tree::set_in(&Nas, &mut alone, "/nas/t3512-value", timer.clone()).unwrap();
    assert_eq!(alone, tree!({"t3512-value": timer}));
    for (path, kind, reason) in [
        (
            "/nas/no-such-ie/value",
            ErrorKind::NoSuchMember,
            "`no-such-ie` is no IE of a message",
        ),
        (
            "/nas/requested-nssai/value/0/misspelled",
            ErrorKind::NoSuchMember,
            "unknown member \"misspelled\", expected sst",
        ),
        (
            "/nas/requested-nssai/value/first",
            ErrorKind::NotAList,
            "expected an index or \"*\", found \"first\"",
        ),
        (
            "/nas/requested-nssai/octets/deeper",
            ErrorKind::Scalar,
            "expected an object or a list, found a string",
        ),
        (
            "/message/requested_nssai",
            ErrorKind::Path,
            "expected a path that starts with /nas",
        ),
        (
            "nas/requested-nssai",
            ErrorKind::Path,
            "expected a path that starts with \"/\"",
        ),
    ] {
        let error = select(path).unwrap_err();
        assert_eq!(error.kind(), kind, "{path}: {error}");
        assert!(error.to_string().contains(reason), "{path}: {error}");
    }
}

/// oxirush-nas `a_view_is_edited_at_its_paths`, on the view: what the message makes of
/// an edited view is that crate's.
#[test]
fn a_view_is_edited_at_its_paths() {
    let request = registration_request();
    // A member of a value, an entry of a list, and the octets of an IE.
    let mut tree = request.clone();
    tree::set_in(
        &Nas,
        &mut tree,
        "/nas/Requested NSSAI/value/0/sst",
        tree!(2),
    )
    .unwrap();
    let last = tree!({"sst": 3, "sd": "0000ff"});
    tree::insert_in(&Nas, &mut tree, "/nas/requested-nssai/value/-", last).unwrap();
    tree::insert_in(
        &Nas,
        &mut tree,
        "/nas/requested-nssai/value/0",
        tree!({"sst": 1}),
    )
    .unwrap();
    tree::set_in(
        &Nas,
        &mut tree,
        "/nas/ue-security-capability/octets",
        tree!("f0f0"),
    )
    .unwrap();
    assert_eq!(
        tree["requested-nssai"]["value"],
        tree!([{"sst": 1}, {"sst": 2}, {"sst": 3, "sd": "0000ff"}])
    );
    assert_eq!(tree["ue-security-capability"]["octets"], tree!("f0f0"));
    // An optional IE is added by its value or its octets, and one is taken out.
    let mut tree = request.clone();
    tree::set_in(
        &Nas,
        &mut tree,
        "/nas/mico-indication/value",
        tree!({"raai": true}),
    )
    .unwrap();
    tree::set_in(&Nas, &mut tree, "/nas/5gmm-capability/octets", tree!("01")).unwrap();
    tree::remove_in(&Nas, &mut tree, "/nas/requested-nssai").unwrap();
    tree::remove_in(&Nas, &mut tree, "/nas/ue-security-capability").unwrap();
    assert_eq!(tree["mico-indication"], tree!({"value": {"raai": true}}));
    assert_eq!(tree["5gmm-capability"], tree!({"octets": "01"}));
    // The view still names the IE that was taken out, which is added again.
    assert!(tree["requested-nssai"].is_null() && tree["ue-security-capability"].is_null());
    assert_eq!(
        tree.as_object().unwrap().len(),
        request.as_object().unwrap().len()
    );
    tree::set_in(
        &Nas,
        &mut tree,
        "/nas/requested-nssai/value",
        tree!([{"sst": 5}]),
    )
    .unwrap();
    assert_eq!(tree["requested-nssai"], tree!({"value": [{"sst": 5}]}));
    // What selects nothing is refused, and the view is as it was.
    let mut tree = request.clone();
    for (edit, kind, reason) in [
        (
            tree::set_in(&Nas, &mut tree, "/nas/no-such-ie/value", tree!(1)),
            ErrorKind::NoSuchMember,
            "`no-such-ie` is no IE of a message `registration-request`",
        ),
        (
            tree::set_in(
                &Nas,
                &mut tree,
                "/nas/requested-nssai/value/4/sst",
                tree!(1),
            ),
            ErrorKind::NothingSelected,
            "the path selects nothing",
        ),
        (
            tree::set_in(&Nas, &mut tree, "/nas/requested-nssai/value", Value::Null),
            ErrorKind::Refused,
            "an IE is removed",
        ),
        (
            tree::remove_in(&Nas, &mut tree, "/nas/requested-nssai/octets"),
            ErrorKind::Refused,
            "an IE is removed",
        ),
        (
            tree::remove_in(&Nas, &mut tree, "/nas/mico-indication"),
            ErrorKind::NothingSelected,
            "the path selects nothing",
        ),
        (
            tree::insert_in(&Nas, &mut tree, "/nas/requested-nssai", tree!(1)),
            ErrorKind::NotAList,
            "a place in a list",
        ),
        (
            tree::set_in(&Nas, &mut tree, "/nas", tree!({})),
            ErrorKind::Path,
            "below the root",
        ),
    ] {
        let error = edit.unwrap_err();
        assert_eq!(error.kind(), kind, "{error}");
        assert!(error.to_string().contains(reason), "{error}");
    }
    assert_eq!(tree, request);
}

/// oxirush-nas `a_path_takes_a_name_by_its_letters_and_a_position_as_decimal_writes_it`.
#[test]
fn a_path_takes_a_name_by_its_letters_and_a_position_as_decimal_writes_it() {
    let tree = registration_request();
    let sst = tree::select_in(&Nas, &tree, "/nas/requested-nssai/value/0/sst").unwrap();
    for path in [
        "/NAS/Requested NSSAI/Value/0/SST",
        "/nas/requested_nssai/value/0/sst",
        "/nas/requestednssai/value/0/sst",
        "/nas/requested.nssai/value/0/sst",
    ] {
        assert_eq!(tree::select_in(&Nas, &tree, path).unwrap(), sst, "{path}");
    }
    for path in [
        "/nas/requested-nssai/value/+0/sst",
        "/nas/requested-nssai/value/00/sst",
    ] {
        let error = tree::select_in(&Nas, &tree, path).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotAList, "{path}: {error}");
        assert_eq!(error.at(), path);
    }
    // The spelling of an identifier of Rust for `5g` is no name of the specification.
    let error = tree::select_in(&Nas, &tree, "/nas/fgs_mobile_identity/value").unwrap_err();
    assert!(
        error.to_string().contains("`fgs_mobile_identity` is no IE"),
        "{error}"
    );
}

/// A path read once selects as its text does, with the root that the family gives it,
/// reports the same errors, and edits as its text does.
#[test]
fn a_path_read_once_selects_and_edits_as_its_text() {
    let tree = registration_request();
    let listed = owned(tree::paths_in(&Nas, &tree));
    let texts = (listed.iter().map(|(path, _)| path.as_str())).chain([
        "/nas/*",
        "/nas",
        "",
        "/nas/fgs_mobile_identity/value",
        "/other",
    ]);
    for text in texts {
        let path = tree::Path::new(text).unwrap();
        assert_eq!(path.as_str(), text);
        assert_eq!(
            tree::select_in(&Nas, &tree, &path),
            tree::select_in(&Nas, &tree, text),
            "{text}"
        );
    }
    let plain = tree!({"slices": [{"sst": 1}]});
    let (mut by_text, mut by_path) = (plain.clone(), plain);
    tree::set(&mut by_text, "/slices/0/sd", tree!("0000ff")).unwrap();
    let path: tree::Path = "/slices/0/sd".parse().unwrap();
    tree::set(&mut by_path, &path, tree!("0000ff")).unwrap();
    assert_eq!(by_path, by_text);
    // Any text is a path.
    let text = String::from("/slices/0/sd");
    let cow = std::borrow::Cow::Borrowed("/slices/0/sd");
    assert_eq!(tree::select(&by_path, &text), tree::select(&by_path, &path));
    assert_eq!(tree::select(&by_path, &cow), tree::select(&by_path, &path));
    assert_eq!(
        tree::Path::new("slices").unwrap_err(),
        tree::segments("slices").unwrap_err()
    );
}

/// oxirush-nas `every_path_of_every_fixture_selects_its_value`, and the same of
/// oxirush-ngap, on the trees of this file.
#[test]
fn every_path_that_is_listed_selects_its_value() {
    let tree = registration_request();
    let paths = owned(tree::paths_in(&Nas, &tree));
    assert!(paths.len() > 12, "{paths:#?}");
    for (path, value) in &paths {
        assert!(path.starts_with("/nas/"), "{path}");
        assert_eq!(
            tree::select_in(&Nas, &tree, path),
            Ok(vec![value]),
            "{path}"
        );
    }
    // In the order of the view, which is that of the message.
    let first: Vec<&str> = paths
        .iter()
        .take(4)
        .map(|(path, _)| path.as_str())
        .collect();
    assert_eq!(
        first,
        [
            "/nas/extended-protocol-discriminator/value",
            "/nas/security-header-type/value",
            "/nas/message-type/value",
            "/nas/5gs-registration-type/value/follow-on-request",
        ]
    );
    // A list of plain values is one value.
    assert!(paths.contains(&(
        "/nas/ue-security-capability/value/ea".to_string(),
        tree!(["5g-ea0", "128-5g-ea1", "128-5g-ea2"])
    )));
    let pdu = initial_ue_message();
    let paths = owned(tree::paths_in(&Ap, &pdu));
    for (path, value) in &paths {
        assert_eq!(tree::select_in(&Ap, &pdu, path), Ok(vec![value]), "{path}");
    }
    let plain = tree!({"a": [{"b": 1}, [2, 3]], "c/d": {"~": true}, "e": {}, "f": []});
    let paths = owned(tree::paths(&plain));
    assert_eq!(
        paths,
        [
            ("/a/0/b".to_string(), tree!(1)),
            ("/a/1".to_string(), tree!([2, 3])),
            ("/c~1d/~0".to_string(), tree!(true)),
            ("/e".to_string(), tree!({})),
            ("/f".to_string(), tree!([])),
        ]
    );
    for (path, value) in &paths {
        assert_eq!(tree::select(&plain, path), Ok(vec![value]), "{path}");
    }
    // A member without a name is at "/", as a JSON pointer has it, and a tree that is one
    // value is at the empty path: what the `paths` fuzz target found unsaid.
    let unnamed = tree!({"": 1});
    assert_eq!(owned(tree::paths(&unnamed)), [("/".to_string(), tree!(1))]);
    assert_eq!(tree::select(&unnamed, "/"), Ok(vec![&tree!(1)]));
    assert_eq!(owned(tree::paths(&tree!(5))), [(String::new(), tree!(5))]);
    assert_eq!(tree::select(&tree!(5), ""), Ok(vec![&tree!(5)]));
    assert!(owned(tree::paths(&Value::Null)).is_empty());
    let with_nulls = tree!([null, {"a": null, "b": 1}]);
    assert_eq!(tree::paths(&with_nulls), [("/1/b".to_string(), &tree!(1))]);
    // A family with a root has no path without it.
    let error = tree::select_in(&Nas, &unnamed, "").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Path);
}

// ── A family with the rules of a view of an NGAP or S1AP PDU ────────────────

struct Ap;

/// What `Ap` knows of a place.
#[derive(Clone, Default, PartialEq)]
enum InAp {
    #[default]
    Unknown,
    /// The view of a PDU, and whether the path starts with the root.
    Pdu(bool),
    Message(bool),
    /// The list of the IEs of a message, whose entries a name selects when the path
    /// starts with the root.
    Ies(bool),
    /// An entry of that list, `{"id", "criticality", "value"}`, with its identifier.
    Ie(bool, Option<u64>),
    /// The value of the NAS-PDU IE: octets.
    Octets,
}

/// The IEs that the tests know, by the name that ASN.1 gives them after `id-`.
const IES: &[(&str, u64)] = &[
    ("AMF-UE-NGAP-ID", 10),
    ("Cause", 15),
    ("NAS-PDU", 38),
    ("RAN-UE-NGAP-ID", 85),
    ("UserLocationInformation", 121),
];

fn ie_id(segment: &str) -> Option<u64> {
    match segment.strip_prefix("@id=") {
        Some(id) => id.parse::<u16>().ok().map(u64::from),
        None => {
            let names: Vec<&str> = IES.iter().map(|(name, _)| *name).collect();
            tree::named(&names, segment).map(|position| IES[position].1)
        }
    }
}

impl Family for Ap {
    type Shape = InAp;

    fn root(&self) -> Root<'_> {
        Root::new("ngap", &["message", "protocolIEs"], false)
    }

    fn start(&self, _view: &Value, rooted: bool) -> InAp {
        InAp::Pdu(rooted)
    }

    fn member(&self, shape: &InAp, name: &str, _value: Option<&Value>) -> InAp {
        match (shape, name) {
            (InAp::Pdu(rooted), "message") => InAp::Message(*rooted),
            (InAp::Message(rooted), "protocolIEs") => InAp::Ies(*rooted),
            // The value of the NAS-PDU IE is octets.
            (InAp::Ie(_, Some(38)), "value") => InAp::Octets,
            _ => InAp::Unknown,
        }
    }

    fn entry(&self, shape: &InAp, value: Option<&Value>) -> InAp {
        match shape {
            InAp::Ies(rooted) => InAp::Ie(*rooted, value.and_then(|entry| entry["id"].as_u64())),
            _ => InAp::Unknown,
        }
    }

    fn step<'v>(
        &self,
        place: &Place<'v, InAp>,
        segment: &str,
        next: &mut Next<'v, InAp>,
    ) -> Result<Step<InAp>, Error> {
        match (place.shape(), place.value()) {
            // An IE of the list, by its name or by `@id=N`.
            (InAp::Ies(named), Some(Value::Array(entries))) => {
                let by_id = segment.starts_with("@id=");
                let Some(id) = ie_id(segment).filter(|_| *named || by_id) else {
                    return match by_id {
                        true => {
                            let reason = format!("{segment:?} is not the identifier of an IE");
                            Err(Error::new(ErrorKind::Path, "", reason))
                        }
                        false => Ok(Step::Plain),
                    };
                };
                let mut found = false;
                for (position, entry) in entries.iter().enumerate() {
                    if entry["id"].as_u64() == Some(id) {
                        next.entry(position, entry, InAp::Ie(*named, Some(id)));
                        found = true;
                    }
                }
                // An IE that is not there: what follows is still one of its paths.
                if !found {
                    next.absent(segment, InAp::Ie(*named, Some(id)));
                }
                Ok(Step::Taken)
            }
            (InAp::Ie(named, _), Some(Value::Object(entry))) => {
                if segment == "*" || tree::member(entry, segment).is_some() {
                    return Ok(Step::Plain);
                }
                // The name of the IE that the entry is stays on the entry.
                if *named && ie_id(segment).is_some() {
                    return match ie_id(segment) == entry["id"].as_u64() {
                        true => {
                            next.stay(place, place.shape().clone());
                            Ok(Step::Taken)
                        }
                        false => {
                            let reason = format!("{segment:?} is not the IE that this entry is");
                            Err(Error::new(ErrorKind::NoSuchMember, "", reason))
                        }
                    };
                }
                // A segment that names no member of an IE is taken in its value.
                let of_value = match entry["id"].as_u64() {
                    Some(38) => InAp::Octets,
                    _ => InAp::Unknown,
                };
                Ok(Step::Through("value".into(), of_value))
            }
            _ => Ok(Step::Plain),
        }
    }

    fn listed(&self, shape: &InAp, name: &str) -> Listed {
        match (shape, name) {
            (_, name) if name.starts_with('_') => Listed::Hidden,
            (InAp::Message(_), "protocolIEs") => Listed::Root,
            _ => Listed::Member,
        }
    }

    fn entry_names(&self, shape: &InAp, list: &[Value]) -> Option<Vec<Option<String>>> {
        if !matches!(shape, InAp::Ies(_)) {
            return None;
        }
        // One pass counts each identifier, and one names the entries.
        let mut counts: HashMap<u64, usize> = HashMap::new();
        for entry in list {
            *counts
                .entry(entry["id"].as_u64().unwrap_or(u64::MAX))
                .or_default() += 1;
        }
        let name = |entry: &Value| {
            let id = entry["id"].as_u64()?;
            let (name, _) = IES.iter().find(|(_, known)| *known == id)?;
            (counts[&id] == 1).then(|| name.to_string())
        };
        Some(list.iter().map(name).collect())
    }

    fn edited(&self, view: &mut Value, at: &[tree::Key], _shape: &InAp, _edit: Edit) {
        // What a view keeps of what was received is no longer what it says.
        if let [
            tree::Key::Name(message),
            tree::Key::Name(ies),
            tree::Key::Position(position),
            ..,
        ] = at
            && let Some(entry) = view[message.as_str()][ies.as_str()][*position].as_object_mut()
        {
            entry.shift_remove("_raw_value");
        }
    }
}

/// The view of an INITIAL UE MESSAGE, as oxirush-ngap shows one.
fn initial_ue_message() -> Value {
    tree!({
        "kind": "initiatingMessage",
        "procedureCode": 15,
        "criticality": "ignore",
        "message": {"protocolIEs": [
            {"id": 85, "criticality": "reject", "value": 7, "_raw_value": "40010007"},
            {"id": 38, "criticality": "reject", "value": "7e004179000d0102f839", "_raw_value": "0a7e004179000d0102f839"},
            {"id": 121, "criticality": "reject", "value": {"userLocationInformationNR": {
                "nR-CGI": {"pLMNIdentity": "02f839", "nRCellIdentity": "000000010"},
                "tAI": {"pLMNIdentity": "02f839", "tAC": "000001"},
            }}},
            {"id": 65000, "criticality": "ignore", "value": "00"},
        ]},
    })
}

/// oxirush-ngap `the_ies_of_a_message_have_paths_by_their_names`,
/// `a_segment_that_names_no_member_of_an_ie_is_taken_in_its_value` and
/// `the_name_of_the_ie_that_an_entry_is_stays_on_the_entry`.
#[test]
fn an_ie_is_selected_by_its_name_and_a_segment_is_taken_in_its_value() {
    let pdu = initial_ue_message();
    let select = |path: &str| tree::select_in(&Ap, &pdu, path);
    // The root is short for the list of the IEs, where a name selects an IE.
    for path in [
        "/ngap/RAN-UE-NGAP-ID/value",
        "/ngap/ran_ue_ngap_id/value",
        "/NGAP/RanUeNgapId/Value",
        "/ngap/@id=85/value",
        "/ngap/0/value",
        "/message/protocolIEs/0/value",
        "/message/protocolIEs/@id=85/value",
        // The name of the IE that an entry is stays on the entry.
        "/ngap/0/RAN-UE-NGAP-ID/value",
    ] {
        assert_eq!(select(path), Ok(vec![&tree!(7)]), "{path}");
    }
    // A segment that names no member of an IE is taken in its value.
    for path in [
        "/ngap/UserLocationInformation/value/userLocationInformationNR/tAI/tAC",
        "/ngap/UserLocationInformation/userLocationInformationNR/tAI/tAC",
        "/ngap/user location information/user_location_information_nr/tai/tac",
        "/ngap/2/userLocationInformationNR/tAI/tAC",
    ] {
        assert_eq!(select(path), Ok(vec![&tree!("000001")]), "{path}");
    }
    assert_eq!(select("/ngap/*/id").unwrap().len(), 4);
    assert_eq!(
        select("/ngap/UserLocationInformation/value/*/*/pLMNIdentity")
            .unwrap()
            .len(),
        2
    );
    // An IE that the message does not have selects nothing, and what follows is still a
    // path of it.
    assert_eq!(select("/ngap/Cause"), Ok(vec![]));
    assert_eq!(select("/ngap/Cause/value/radioNetwork"), Ok(vec![]));
    assert_eq!(select("/ngap/@id=7"), Ok(vec![]));
    // Without the root, a name is no IE: the list has positions.
    let error = select("/message/protocolIEs/RAN-UE-NGAP-ID").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotAList, "{error}");
    let error = select("/ngap/0/Cause").unwrap_err();
    assert!(
        error
            .to_string()
            .contains("\"Cause\" is not the IE that this entry is"),
        "{error}"
    );
    let error = select("/ngap/@id=x").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Path, "{error}");
    let error =
        select("/ngap/UserLocationInformation/userLocationInformationNR/tAI/tAc/x").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Scalar, "{error}");
}

/// oxirush-ngap `the_ies_of_a_message_have_paths_by_their_names`: an IE goes by its name
/// under the root, and by its position when it has no name or its identifier is there
/// twice. What a view keeps of what was received is not listed.
#[test]
fn the_ies_of_a_message_are_listed_by_their_names_under_the_root() {
    let pdu = initial_ue_message();
    let paths: Vec<String> = owned(tree::paths_in(&Ap, &pdu))
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert_eq!(
        paths,
        [
            "/kind",
            "/procedureCode",
            "/criticality",
            "/ngap/RAN-UE-NGAP-ID/id",
            "/ngap/RAN-UE-NGAP-ID/criticality",
            "/ngap/RAN-UE-NGAP-ID/value",
            "/ngap/NAS-PDU/id",
            "/ngap/NAS-PDU/criticality",
            "/ngap/NAS-PDU/value",
            "/ngap/UserLocationInformation/id",
            "/ngap/UserLocationInformation/criticality",
            "/ngap/UserLocationInformation/value/userLocationInformationNR/nR-CGI/pLMNIdentity",
            "/ngap/UserLocationInformation/value/userLocationInformationNR/nR-CGI/nRCellIdentity",
            "/ngap/UserLocationInformation/value/userLocationInformationNR/tAI/pLMNIdentity",
            "/ngap/UserLocationInformation/value/userLocationInformationNR/tAI/tAC",
            "/ngap/3/id",
            "/ngap/3/criticality",
            "/ngap/3/value",
        ]
    );
    // An identifier that is there twice names no entry alone.
    let mut twice = pdu.clone();
    let again = tree!({"id": 85, "criticality": "reject", "value": 8});
    tree::insert_in(&Ap, &mut twice, "/ngap/-", again).unwrap();
    let paths = owned(tree::paths_in(&Ap, &twice));
    assert!(paths.contains(&("/ngap/0/value".to_string(), tree!(7))));
    assert!(paths.contains(&("/ngap/4/value".to_string(), tree!(8))));
    assert_eq!(
        tree::select_in(&Ap, &twice, "/ngap/RAN-UE-NGAP-ID/value")
            .unwrap()
            .len(),
        2
    );
    // A message without an IE says so.
    let empty = tree!({"message": {"protocolIEs": []}});
    assert_eq!(
        owned(tree::paths_in(&Ap, &empty)),
        [("/ngap".to_string(), tree!([]))]
    );
}

#[test]
fn a_family_edits_what_it_selects_and_says_what_else_changes() {
    let mut pdu = initial_ue_message();
    tree::set_in(&Ap, &mut pdu, "/ngap/RAN-UE-NGAP-ID/value", tree!(9)).unwrap();
    // The octets that were received are no longer those of the IE.
    assert_eq!(
        pdu["message"]["protocolIEs"][0],
        tree!({"id": 85, "criticality": "reject", "value": 9})
    );
    // A member of the value of an IE, through the IE.
    tree::set_in(
        &Ap,
        &mut pdu,
        "/ngap/UserLocationInformation/userLocationInformationNR/tAI/tAC",
        tree!("000002"),
    )
    .unwrap();
    assert_eq!(
        tree::select_in(&Ap, &pdu, "/ngap/2/value/userLocationInformationNR/tAI/tAC"),
        Ok(vec![&tree!("000002")])
    );
    tree::remove_in(&Ap, &mut pdu, "/ngap/NAS-PDU").unwrap();
    let ids = tree::select_in(&Ap, &pdu, "/ngap/*/id").unwrap();
    assert_eq!(ids, [&tree!(85), &tree!(121), &tree!(65000)]);
    // An IE that is not there is nothing to set a member of.
    let before = pdu.clone();
    let error = tree::set_in(&Ap, &mut pdu, "/ngap/Cause/value", tree!(1)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NothingSelected, "{error}");
    assert_eq!(pdu, before);
}

// ── The plain rule ──────────────────────────────────────────────────────────

#[test]
fn a_path_is_the_segments_of_a_json_pointer_within_its_limits() {
    assert_eq!(
        tree::segments("/a/b~1c/~0~1/").unwrap(),
        ["a", "b/c", "~/", ""]
    );
    assert_eq!(tree::segments("/").unwrap(), [""]);
    // The empty path is that of the tree itself.
    assert!(tree::segments("").unwrap().is_empty());
    for (path, kind, reason) in [
        (
            "a",
            ErrorKind::Path,
            "expected a path that starts with \"/\" at a",
        ),
        ("a/b", ErrorKind::Path, "starts with \"/\" at a/b"),
        ("/a~2b", ErrorKind::Path, "expected 0 or 1 after \"~\""),
        ("/a~", ErrorKind::Path, "expected 0 or 1 after \"~\""),
    ] {
        let error = tree::segments(path).unwrap_err();
        assert_eq!((error.kind(), error.at()), (kind, path));
        assert!(error.to_string().contains(reason), "{error}");
    }
    // 4096 octets and 64 segments are taken, and one more is not.
    let longest = format!("/{}", "a".repeat(4095));
    assert_eq!(tree::segments(&longest).unwrap().len(), 1);
    let error = tree::segments(&format!("{longest}a")).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Limit);
    assert_eq!(
        error.reason(),
        "expected a path of at most 4096 octets, found 4097"
    );
    assert_eq!(tree::segments(&"/a".repeat(64)).unwrap().len(), 64);
    let error = tree::segments(&"/a".repeat(65)).unwrap_err();
    assert_eq!(
        (error.kind(), error.reason()),
        (ErrorKind::Limit, "expected a path of at most 64 segments")
    );
    for (segment, position) in [
        ("0", Some(0)),
        ("10", Some(10)),
        ("01", None),
        ("-1", None),
        ("1.0", None),
        ("", None),
        ("१", None),
    ] {
        assert_eq!(tree::position(segment), position, "{segment:?}");
    }
    assert_eq!(tree::position("99999999999999999999999999"), None);
}

#[test]
fn the_plain_rule_selects_members_entries_and_each_of_them() {
    let tree = tree!({
        "list": [{"a": 1, "b": null}, {"a": 2, "c": [10, 20]}, 5],
        "name/with": {"~tilde": "x"},
        "nothing": null,
    });
    let select = |path: &str| tree::select(&tree, path);
    assert_eq!(select(""), Ok(vec![&tree]));
    assert_eq!(select("/list/1/a"), Ok(vec![&tree!(2)]));
    assert_eq!(select("/list/1/c/1"), Ok(vec![&tree!(20)]));
    assert_eq!(select("/name~1with/~0tilde"), Ok(vec![&tree!("x")]));
    // `*` is each member or each entry: what one does not have, another may.
    assert_eq!(select("/list/*/a"), Ok(vec![&tree!(1), &tree!(2)]));
    assert_eq!(select("/list/*/c/*"), Ok(vec![&tree!(10), &tree!(20)]));
    assert_eq!(select("/*/0/a"), Ok(vec![&tree!(1)]));
    // A name that none of them has is an error, and so is a path into a plain value.
    assert_eq!(
        select("/list/*/z").unwrap_err().kind(),
        ErrorKind::NoSuchMember
    );
    // The error gives the type of that value alone, which may be a secret.
    for (value, found) in [
        (tree!(987654321), "a number"),
        (tree!("s3cret"), "a string"),
        (tree!(true), "a boolean"),
    ] {
        for last in ["a", "0", "*"] {
            let path = format!("/a/{last}");
            let error = tree::select(&tree!({"a": value.clone()}), &path).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Scalar);
            assert_eq!(
                error.to_string(),
                format!("expected an object or a list, found {found} at {path}")
            );
        }
    }
    // What is null is not there: it selects nothing, and nothing under it.
    assert_eq!(select("/nothing"), Ok(vec![]));
    assert_eq!(select("/nothing/any/thing"), Ok(vec![]));
    assert_eq!(select("/list/0/b"), Ok(vec![]));
    assert_eq!(select("/list/7"), Ok(vec![]));
    assert_eq!(select("/list/*/b"), Ok(vec![]));
    // `-` is the end of a list for an edit alone.
    assert_eq!(select("/list/-").unwrap_err().kind(), ErrorKind::NotAList);
}

#[test]
fn an_edit_is_done_whole_or_not_at_all() {
    let before = tree!({"list": [{"a": 1}, {"a": 2}, {"a": 3}], "kept": true});
    let mut tree = before.clone();
    // Each entry, the last first: positions stay those of the path.
    tree::remove(&mut tree, "/list/*/a").unwrap();
    assert_eq!(tree["list"], tree!([{}, {}, {}]));
    let mut tree = before.clone();
    tree::remove(&mut tree, "/list/*").unwrap();
    assert_eq!(tree["list"], tree!([]));
    let mut tree = before.clone();
    tree::insert(&mut tree, "/list/*", tree!(0)).unwrap();
    assert_eq!(tree["list"], tree!([0, {"a": 1}, 0, {"a": 2}, 0, {"a": 3}]));
    let mut tree = before.clone();
    tree::set(&mut tree, "/list/*/b", tree!("new")).unwrap();
    assert_eq!(tree["list"][2], tree!({"a": 3, "b": "new"}));
    // An entry is set at its position, or added at the length of its list, and no
    // further: the tree is as it was.
    let mut entries = tree!({"list": [1, 2]});
    tree::set(&mut entries, "/list/1", tree!(20)).unwrap();
    tree::set(&mut entries, "/list/2", tree!(3)).unwrap();
    assert_eq!(entries, tree!({"list": [1, 20, 3]}));
    assert!(tree::set(&mut entries, "/list/5", tree!(6)).is_err());
    assert_eq!(entries, tree!({"list": [1, 20, 3]}));
    // `null` takes a member or an entry out, as `remove` does.
    tree::set(&mut tree, "/list/0", Value::Null).unwrap();
    tree::set(&mut tree, "/kept", Value::Null).unwrap();
    assert_eq!(
        tree,
        tree!({"list": [{"a": 2, "b": "new"}, {"a": 3, "b": "new"}]})
    );
    // What an edit cannot do leaves the tree as it was.
    let mut tree = before.clone();
    for (edit, kind) in [
        (
            tree::set(&mut tree, "/list/4/a", tree!(1)),
            ErrorKind::NothingSelected,
        ),
        (
            tree::set(&mut tree, "/list/x", tree!(1)),
            ErrorKind::NotAList,
        ),
        (tree::set(&mut tree, "/kept/x", tree!(1)), ErrorKind::Scalar),
        (tree::remove(&mut tree, "/missing"), ErrorKind::NoSuchMember),
        (
            tree::remove(&mut tree, "/list/9"),
            ErrorKind::NothingSelected,
        ),
        (
            tree::insert(&mut tree, "/list/4", tree!(1)),
            ErrorKind::NothingSelected,
        ),
        (
            tree::insert(&mut tree, "/kept", tree!(1)),
            ErrorKind::NotAList,
        ),
        (
            tree::insert(&mut tree, "/kept/-", tree!(1)),
            ErrorKind::Scalar,
        ),
        (tree::set(&mut tree, "", tree!(1)), ErrorKind::Path),
        (tree::remove(&mut tree, ""), ErrorKind::Path),
        (tree::set(&mut tree, "list", tree!(1)), ErrorKind::Path),
    ] {
        assert_eq!(edit.unwrap_err().kind(), kind);
        assert_eq!(tree, before);
    }
}

/// Only the last segment of a path of `set` can be new: a member, or an entry at the length of
/// a list. A value on the way that is absent or `null` is an error, and the tree does not change.
#[test]
fn set_adds_a_member_or_an_entry_at_the_length_of_a_list() {
    let mut tree = tree!({"list": [1, 2], "empty": [], "objects": [{"a": 1}], "null": null});
    tree::set(&mut tree, "/list/2", tree!(3)).unwrap();
    tree::set(&mut tree, "/empty/0", tree!("x")).unwrap();
    tree::set(&mut tree, "/objects/0/b", tree!(2)).unwrap();
    tree::set(&mut tree, "/null", tree!(4)).unwrap();
    let after = tree!({
        "list": [1, 2, 3], "empty": ["x"], "objects": [{"a": 1, "b": 2}], "null": 4
    });
    assert_eq!(tree, after);

    let before = tree!({"list": [1, 2], "empty": [], "objects": [{"a": 1}], "null": null});
    let mut tree = before.clone();
    for path in [
        "/list/4",
        // The entry before the last segment is not there
        "/empty/0/a",
        "/empty/0/0",
        "/objects/1/a",
        "/objects/3/a",
        // `null` is an absent member
        "/null/0",
        "/null/a",
        "/null/0/a",
        "/absent/0",
        "/absent/a",
    ] {
        for value in [tree!(0), tree!(null), tree!({"a": 1})] {
            assert!(tree::set(&mut tree, path, value).is_err(), "{path}");
            assert_eq!(tree, before, "{path}");
        }
    }
    assert!(tree::set(&mut tree, "/list/*/x/0", tree!(0)).is_err());
    assert_eq!(tree, before);

    // Each place of `*`: an entry added to the empty list, the first entry of the other
    let mut tree = tree!({"lists": [{"a": []}, {"a": [7]}]});
    tree::set(&mut tree, "/lists/*/a/0", tree!(1)).unwrap();
    assert_eq!(tree, tree!({"lists": [{"a": [1]}, {"a": [1]}]}));
}

/// The end of a list is `-` or its length, for `insert` and for `set`.
#[test]
fn the_end_of_a_list_has_two_names() {
    for edit in [
        tree::insert::<str> as fn(&mut Value, &str, Value) -> _,
        tree::set::<str>,
    ] {
        let mut tree = tree!({"list": [1], "lists": [[], [7]]});
        edit(&mut tree, "/list/-", tree!(2)).unwrap();
        edit(&mut tree, "/list/2", tree!(3)).unwrap();
        edit(&mut tree, "/lists/*/-", tree!(8)).unwrap();
        let after = tree!({"list": [1, 2, 3], "lists": [[8], [7, 8]]});
        assert_eq!(tree, after);
        for path in ["/list/4", "/list/-/0", "/list/0/-"] {
            assert!(edit(&mut tree, path, tree!(0)).is_err(), "{path}");
            assert_eq!(tree, after);
        }
    }
    // The list can be the whole tree
    let mut tree = tree!([1]);
    tree::set(&mut tree, "/-", tree!(true)).unwrap();
    assert_eq!(tree, tree!([1, true]));
    assert!(tree::select(&tree, "/-").is_err());
    // Only an edit has an end, and there is nothing to remove there.
    let mut tree = tree!({"list": [1]});
    assert!(tree::remove(&mut tree, "/list/-").is_err());
    assert!(tree::set(&mut tree, "/list/-", Value::Null).is_err());
    assert_eq!(tree, tree!({"list": [1]}));
}

/// A family that refuses an edit of an entry whose `locked` is true, in its step,
/// before anything of the tree changes.
struct Locked;

impl Family for Locked {
    type Shape = ();

    fn step<'v>(
        &self,
        place: &Place<'v, ()>,
        _segment: &str,
        next: &mut Next<'v, ()>,
    ) -> Result<Step<()>, Error> {
        let locked = place.value().and_then(|value| value.get("locked"));
        match (locked, next.edit()) {
            (Some(Value::Bool(true)), Some(_)) => {
                Err(Error::new(ErrorKind::Refused, "", "this entry is locked").with_code(7))
            }
            _ => Ok(Step::Plain),
        }
    }
}

/// A family with a fault: `*` on a list also selects a member that a list cannot have,
/// before its entries, which the edit takes last and cannot do once the entries took it.
struct Faulty;

impl Family for Faulty {
    type Shape = ();

    fn step<'v>(
        &self,
        place: &Place<'v, ()>,
        segment: &str,
        next: &mut Next<'v, ()>,
    ) -> Result<Step<()>, Error> {
        let Some(entries) = place.value().and_then(Value::as_array) else {
            return Ok(Step::Plain);
        };
        if segment != "*" {
            return Ok(Step::Plain);
        }
        next.absent("extra", ());
        for (position, entry) in entries.iter().enumerate() {
            next.entry(position, entry, ());
        }
        Ok(Step::Taken)
    }
}

#[test]
fn an_edit_in_the_place_of_the_tree_is_put_back_whole() {
    let before = tree!({"list": [
        {"a": 1, "b": 1},
        {"a": 2, "b": 2},
        {"a": 3, "b": 3, "locked": false},
    ], "last": {"x": 0, "y": 0}});
    // Each place of an edit, the last first, and a removal that keeps the order.
    for (edit, after) in [
        (
            "remove /list/*/a",
            tree!([{"b": 1}, {"b": 2}, {"b": 3, "locked": false}]),
        ),
        (
            "set /list/*/c",
            tree!([{"a": 1, "b": 1, "c": 0}, {"a": 2, "b": 2, "c": 0}, {"a": 3, "b": 3, "locked": false, "c": 0}]),
        ),
        (
            "insert /list/*",
            tree!([0, {"a": 1, "b": 1}, 0, {"a": 2, "b": 2}, 0, {"a": 3, "b": 3, "locked": false}]),
        ),
    ] {
        let mut tree = before.clone();
        let (operation, path) = edit.split_once(' ').unwrap();
        match operation {
            "remove" => tree::remove_in(&Locked, &mut tree, path).unwrap(),
            "set" => tree::set_in(&Locked, &mut tree, path, tree!(0)).unwrap(),
            _ => tree::insert_in(&Locked, &mut tree, path, tree!(0)).unwrap(),
        }
        assert_eq!(tree["list"], after, "{edit}");
    }
    let mut tree = before.clone();
    tree::remove(&mut tree, "/last/x").unwrap();
    tree::set(&mut tree, "/last/x", tree!(1)).unwrap();
    assert_eq!(tree["last"].to_string(), r#"{"y":0,"x":1}"#);

    // An entry that the family refuses: nothing changes, and the code that the family
    // gave its error is carried as it is.
    let mut locked = before.clone();
    locked["list"][1]["locked"] = tree!(true);
    for edit in ["remove /list/*/a", "set /list/*/a"] {
        let mut tree = locked.clone();
        let (operation, path) = edit.split_once(' ').unwrap();
        let error = match operation {
            "remove" => tree::remove_in(&Locked, &mut tree, path),
            _ => tree::set_in(&Locked, &mut tree, path, tree!(9)),
        }
        .unwrap_err();
        assert_eq!(
            (error.kind(), error.code()),
            (ErrorKind::Refused, Some(7)),
            "{edit}"
        );
        assert_eq!(tree.to_string(), locked.to_string(), "{edit}");
    }

    // A place that cannot take the edit once the places after it took it: what they
    // changed is put back, the members in their order and the entries in their places.
    // The entries took the value, the last first, before the member that a list cannot
    // have; a removal and an insertion leave out a place without a value.
    let mut tree = before.clone();
    let error = tree::set_in(&Faulty, &mut tree, "/list/*", tree!(9)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NothingSelected);
    assert_eq!(tree.to_string(), before.to_string());
}

/// A family whose `each` selects a member that a list cannot have, then the member `a`,
/// then the member `b` in a member that is absent. The last one is edited first.
struct Three;

impl Family for Three {
    type Shape = ();

    fn step<'v>(
        &self,
        place: &Place<'v, ()>,
        segment: &str,
        next: &mut Next<'v, ()>,
    ) -> Result<Step<()>, Error> {
        let (Some(Value::Object(members)), "each") = (place.value(), segment) else {
            return Ok(Step::Plain);
        };
        next.through(place, "list", (), |inside, next| {
            next.member("extra", inside.value().unwrap(), ());
        });
        next.member("a", &members["a"], ());
        next.through(place, "new", (), |_, next| next.absent("b", ()));
        Ok(Step::Taken)
    }

    fn removal(&self, _: &()) -> Removal {
        Removal::Null
    }
}

/// The edit of the first place fails after the others took it: a member that was
/// replaced has its value again, and one that was added on the way is gone.
#[test]
fn members_are_put_back_when_another_place_fails() {
    let before = tree!({"list": [], "a": {"x": 1}, "z": 2});
    let mut tree = before.clone();
    let error = tree::set_in(&Three, &mut tree, "/each", tree!(9)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NothingSelected);
    assert_eq!(tree.to_string(), before.to_string());
    let error = tree::remove_in(&Three, &mut tree, "/each").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NothingSelected);
    assert_eq!(tree.to_string(), before.to_string());
}

/// `*` at the end of a path replaces every entry.
#[test]
fn every_entry_of_a_list_is_set() {
    let mut tree = tree!({"list": [1, {"a": 2}, null], "other": [4]});
    tree::set(&mut tree, "/list/*", tree!(7)).unwrap();
    assert_eq!(tree, tree!({"list": [7, 7, 7], "other": [4]}));
}

/// A family that takes a segment that names no member of an entry in the `value` of
/// the entry, with its own rule there, and words what the value refuses as its own
/// error; and that selects by its types where a list has no entry.
struct InValue;

impl Family for InValue {
    type Shape = u8;

    fn step<'v>(
        &self,
        place: &Place<'v, u8>,
        segment: &str,
        next: &mut Next<'v, u8>,
    ) -> Result<Step<u8>, Error> {
        match place.value() {
            Some(Value::Object(entry))
                if entry.contains_key("value") && tree::member(entry, segment).is_none() =>
            {
                next.through(place, "value", 1, |inside, next| {
                    match inside.value().and_then(|value| value.get(segment)) {
                        Some(value) => {
                            next.member(segment, value, 2);
                            Ok(Step::Taken)
                        }
                        None => {
                            let reason = format!(
                                "{segment:?} is a member of neither the entry nor its value"
                            );
                            Err(Error::new(ErrorKind::NoSuchMember, "", reason))
                        }
                    }
                })
            }
            Some(Value::Array(_)) if segment == "?" => {
                // Two types, each once whatever names it.
                next.absent_once("a", 9);
                next.absent_once("b", 9);
                next.absent_once("c", 8);
                Ok(Step::Taken)
            }
            _ => Ok(Step::Plain),
        }
    }
}

#[test]
fn a_family_takes_a_segment_in_a_member_with_its_own_rule() {
    let mut tree = tree!({"ie": {"id": 5, "value": {"cause": 3}}, "list": []});
    assert_eq!(
        tree::select_in(&InValue, &tree, "/ie/cause"),
        Ok(vec![&tree!(3)])
    );
    assert_eq!(
        tree::select_in(&InValue, &tree, "/ie/id"),
        Ok(vec![&tree!(5)])
    );
    let error = tree::select_in(&InValue, &tree, "/ie/timer").unwrap_err();
    assert_eq!(
        error.to_string(),
        "\"timer\" is a member of neither the entry nor its value at /ie/timer"
    );
    // An edit there is under the member.
    tree::set_in(&InValue, &mut tree, "/ie/cause", tree!(4)).unwrap();
    assert_eq!(tree["ie"], tree!({"id": 5, "value": {"cause": 4}}));
    let places = tree::places_in(&InValue, &tree, "/list/?").unwrap();
    let shapes: Vec<u8> = places.iter().map(|place| *place.shape()).collect();
    assert_eq!(shapes, [9, 8]);
}

/// A family whose texts hold numbers, which it opens: `open_in` shows each as an object
/// with the number, on the way of the path, and puts every one back after an error.
struct Numbers;

impl Family for Numbers {
    type Shape = ();

    fn step<'v>(
        &self,
        place: &Place<'v, ()>,
        segment: &str,
        next: &mut Next<'v, ()>,
    ) -> Result<Step<()>, Error> {
        let text = place.value().and_then(Value::as_str);
        match (text, segment, next.edit()) {
            (Some(text), "number", Some(Edit::Open)) => match text.parse::<u64>() {
                Ok(number) => {
                    next.open(place, tree!({"number": number}));
                    Ok(Step::Taken)
                }
                Err(_) => Err(Error::new(ErrorKind::Refused, "", "these are no digits")),
            },
            (Some(_), "number", _) => {
                Err(Error::new(ErrorKind::Refused, "", "the text is not opened"))
            }
            _ => Ok(Step::Plain),
        }
    }
}

#[test]
fn a_family_opens_the_values_on_the_way_of_a_path() {
    let before = tree!({"timers": ["60", "3600", {"number": 1}], "name": "t3512"});
    let mut tree = before.clone();
    tree::open_in(&Numbers, &mut tree, "/timers/*/number").unwrap();
    assert_eq!(
        tree,
        tree!({"timers": [{"number": 60}, {"number": 3600}, {"number": 1}], "name": "t3512"})
    );
    assert_eq!(
        tree::select_in(&Numbers, &tree, "/timers/*/number").unwrap(),
        [&tree!(60), &tree!(3600), &tree!(1)]
    );
    // A path into a value that was not opened says so, and opening it again changes
    // nothing.
    let error = tree::select_in(&Numbers, &before, "/timers/0/number").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused);
    let opened = tree.clone();
    tree::open_in(&Numbers, &mut tree, "/timers/*/number").unwrap();
    assert_eq!(tree, opened);
    // A path that selects nothing opens nothing, and is no error.
    let mut tree = before.clone();
    tree::open_in(&Numbers, &mut tree, "/timers/7/number").unwrap();
    assert_eq!(tree, before);
    // What cannot be opened leaves every value as it was, those opened before it too.
    let mut tree = tree!({"timers": ["60", "x"]});
    let error = tree::open_in(&Numbers, &mut tree, "/timers/*/number").unwrap_err();
    assert_eq!(error.reason(), "these are no digits");
    assert_eq!(tree, tree!({"timers": ["60", "x"]}));
    // A family that opens a value where the edit is no opening has a fault.
    let mut tree = before.clone();
    struct Opens;
    impl Family for Opens {
        type Shape = ();
        fn step<'v>(
            &self,
            place: &Place<'v, ()>,
            _: &str,
            next: &mut Next<'v, ()>,
        ) -> Result<Step<()>, Error> {
            next.open(place, tree!(0));
            Ok(Step::Taken)
        }
    }
    let error = tree::set_in(&Opens, &mut tree, "/name", tree!(1)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused);
    assert_eq!(tree, before);
}

/// `open_in` opened one value a turn and took the path again from the tree for the next,
/// a time that grew as the square of the values (10 s for the 4,096 containers of a
/// HANDOVER REQUIRED).
/// A turn opens every place of a segment now: the family is asked of each place once a
/// turn, and a path has a turn for each segment that opens, and one more.
#[test]
fn open_asks_of_each_place_once_a_turn() {
    struct Counted(std::cell::Cell<usize>);
    impl Family for Counted {
        type Shape = ();
        fn step<'v>(
            &self,
            place: &Place<'v, ()>,
            segment: &str,
            next: &mut Next<'v, ()>,
        ) -> Result<Step<()>, Error> {
            self.0.set(self.0.get() + 1);
            Numbers.step(place, segment, next)
        }
    }
    for count in [1024, 4096, 65_536] {
        let texts: Vec<String> = (0..count).map(|number| number.to_string()).collect();
        let mut tree = tree!({"name": "t3512", "timers": texts});
        let counted = Counted(std::cell::Cell::new(0));
        let started = Instant::now();
        tree::open_in(&counted, &mut tree, "/timers/*/number").unwrap();
        let elapsed = started.elapsed();
        // Two turns: the one that opens, and the one that finds nothing more to open; each
        // asks of the root, of the list and of each entry.
        assert_eq!(counted.0.get(), 2 * (count + 2));
        assert!(elapsed < Duration::from_secs(5), "{count}: {elapsed:?}");
        assert_eq!(tree["timers"][count - 1], tree!({"number": count - 1}));
        assert_eq!(
            tree::select_in(&Numbers, &tree, "/timers/*/number").map(|values| values.len()),
            Ok(count)
        );
    }
}

// ── NULL ────────────────────────────────────────────────────────────────────

/// What a family knows of the type of a place: `pLMNWide` and `noReporting` are of the type
/// NULL of ASN.1, alternatives of a CHOICE whose one value is `null`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum Type {
    #[default]
    Other,
    Null,
}

struct Typed;

impl Family for Typed {
    type Shape = Type;

    fn member(&self, _: &Type, name: &str, _: Option<&Value>) -> Type {
        match name {
            "pLMNWide" | "noReporting" => Type::Null,
            _ => Type::Other,
        }
    }

    fn null_is_value(&self, shape: &Type) -> bool {
        *shape == Type::Null
    }
}

/// An alternative of the type NULL (`{"pLMNWide": null}`) was read as absent, so that no
/// path listed or selected it. It is a value where the family says that the type of the
/// place is NULL, and `null` is still read as absent elsewhere.
#[test]
fn null_is_a_value_where_the_type_of_the_place_is_null() {
    let mut tree = tree!({
        "areaScope": {"pLMNWide": null},
        "reporting": {"noReporting": null},
        "t3512": null,
    });
    // Listed and selected, by its name and by `*`.
    assert_eq!(
        owned(tree::paths_in(&Typed, &tree)),
        [
            ("/areaScope/pLMNWide".to_string(), Value::Null),
            ("/reporting/noReporting".to_string(), Value::Null),
        ]
    );
    assert_eq!(
        tree::select_in(&Typed, &tree, "/areaScope/pLMNWide"),
        Ok(vec![&Value::Null])
    );
    assert_eq!(
        tree::select_in(&Typed, &tree, "/*/*"),
        Ok(vec![&Value::Null, &Value::Null])
    );
    // A null of another type is absent: it selects nothing, and nothing lists it.
    assert_eq!(tree::select_in(&Typed, &tree, "/t3512"), Ok(vec![]));
    assert_eq!(
        tree::select_in(&Typed, &tree, "/*").map(|values| values.len()),
        Ok(2)
    );
    // The plain family knows no type, and reads every null as absent.
    assert_eq!(owned(tree::paths(&tree)), []);
    assert_eq!(tree::select(&tree, "/areaScope/pLMNWide"), Ok(vec![]));
    // A null that is set where the type is NULL is the value; elsewhere it takes the
    // member out, as it did.
    tree::set_in(&Typed, &mut tree, "/areaScope", tree!({"cellBased": 1})).unwrap();
    tree::set_in(&Typed, &mut tree, "/areaScope/pLMNWide", Value::Null).unwrap();
    assert_eq!(tree["areaScope"], tree!({"cellBased": 1, "pLMNWide": null}));
    tree::set_in(&Typed, &mut tree, "/areaScope/cellBased", Value::Null).unwrap();
    assert_eq!(tree["areaScope"], tree!({"pLMNWide": null}));
    // And `remove` takes it out.
    tree::remove_in(&Typed, &mut tree, "/reporting/noReporting").unwrap();
    assert_eq!(tree["reporting"], tree!({}));
}

/// The places of a path, with what the family knows of each: a family that reads its
/// own tables there takes those where a value could be and is not.
#[test]
fn the_places_of_a_path_have_what_the_family_knows_of_them() {
    let mut view = registration_request();
    view.as_object_mut()
        .unwrap()
        .shift_remove("mico-indication");
    // An IE that the message can have and the view has not: a place without a value.
    let places = tree::places_in(&Nas, &view, "/nas/mico-indication").unwrap();
    assert_eq!(places.len(), 1);
    assert!(places[0].value().is_none());
    assert!(matches!(places[0].shape(), InNas::Ie));
    assert_eq!(
        tree::select_in(&Nas, &view, "/nas/mico-indication"),
        Ok(vec![])
    );
    let places = tree::places_in(&Nas, &view, "/nas/ngksi").unwrap();
    assert!(matches!(places[0].shape(), InNas::Ie));
    assert_eq!(places[0].value(), Some(&view["ngksi"]));
}

// ── The order of the members ────────────────────────────────────────────────

/// The members of a tree keep the order in which they were written, whatever their
/// names, without a feature of `serde_json`: a tree is a [`Value`] of the crate, and an
/// edit keeps the order.
#[test]
fn the_members_keep_the_order_in_which_they_are_written() {
    let mut members = tree::Members::new();
    for name in ["startTimeStamp", "endTimeStamp", "message", "ies", "a"] {
        members.put(name, tree!(1));
    }
    let mut tree = members.finish();
    let order = |tree: &Value| -> Vec<String> {
        tree.as_object()
            .unwrap()
            .keys()
            .map(str::to_string)
            .collect()
    };
    assert_eq!(
        order(&tree),
        ["startTimeStamp", "endTimeStamp", "message", "ies", "a"]
    );
    assert_eq!(
        tree.to_string(),
        r#"{"startTimeStamp":1,"endTimeStamp":1,"message":1,"ies":1,"a":1}"#
    );
    let listed: Vec<String> = owned(tree::paths(&tree))
        .into_iter()
        .map(|(path, _)| path)
        .collect();
    assert_eq!(
        listed,
        ["/startTimeStamp", "/endTimeStamp", "/message", "/ies", "/a"]
    );
    // A member that goes leaves the others where they were, and a new one is the last.
    tree::remove(&mut tree, "/endTimeStamp").unwrap();
    tree::set(&mut tree, "/b", tree!(2)).unwrap();
    tree::set(&mut tree, "/message", tree!(3)).unwrap();
    assert_eq!(order(&tree), ["startTimeStamp", "message", "ies", "a", "b"]);
    // Text that is read keeps the order in which it is written, too.
    let read: Value = serde_json::from_str(r#"{"z":1,"y":{"b":1,"a":2},"x":3}"#).unwrap();
    assert_eq!(read.to_string(), r#"{"z":1,"y":{"b":1,"a":2},"x":3}"#);
    assert_eq!(tree::select(&read, "/*").unwrap().len(), 3);
    assert_eq!(owned(tree::paths(&read))[1].0, "/y/b");
}

/// The feature `tree` turned on `serde_json/preserve_order`, which changed every
/// `serde_json::Map` of the program that used the crate. It turns on no feature of
/// `serde_json` that orders a map now: in this build, which has every feature of the
/// crate, a `serde_json::Map` is still in the order of its names, and a tree keeps its own
/// order when it goes through one.
#[test]
fn the_crate_leaves_the_order_of_the_json_of_the_program_alone() {
    let mut map = serde_json::Map::new();
    for name in ["z", "a", "m"] {
        map.insert(name.into(), serde_json::Value::Null);
    }
    assert_eq!(map.keys().collect::<Vec<_>>(), ["a", "m", "z"]);
    let tree = tree!({"z": 1, "a": 2});
    let json = serde_json::Value::from(tree.clone());
    assert_eq!(json.to_string(), r#"{"a":2,"z":1}"#);
    assert_eq!(tree.to_string(), r#"{"z":1,"a":2}"#);
    assert_eq!(Value::from(json), tree);
    assert_eq!(serde_json::to_string(&tree).unwrap(), r#"{"z":1,"a":2}"#);
}

/// A name written twice in an object of JSON was read as its last value. A tree that is
/// read refuses it, and an object that is collected gives the name its last value at the
/// place of the first.
#[test]
fn a_name_written_twice_in_an_object_is_refused() {
    let error =
        serde_json::from_str::<Value>(r#"{"sst": 1, "sd": "000001", "sst": 2}"#).unwrap_err();
    assert_eq!(
        error.to_string(),
        "duplicate member \"sst\" at line 1 column 36"
    );
    let error = serde_json::from_str::<Value>(r#"[{"a": {"b": 1, "b": 1}}]"#).unwrap_err();
    assert!(
        error.to_string().starts_with("duplicate member \"b\""),
        "{error}"
    );
    // Twice in two objects is no repetition.
    let read: Value = serde_json::from_str(r#"[{"a": 1}, {"a": 2}]"#).unwrap();
    assert_eq!(read, tree!([{"a": 1}, {"a": 2}]));
    // In an object of as many members as one that is read has
    let wide = (0..4095)
        .map(|index| format!("\"m{index}\":{index}"))
        .collect::<Vec<_>>()
        .join(",");
    let started = Instant::now();
    let read: Value = serde_json::from_str::<Value>(&format!("{{{wide},\"m7\":0}}"))
        .map_or_else(|error| tree!(error.to_string()), |_| tree!("read"));
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        read.as_str()
            .map(|text| text.starts_with("duplicate member \"m7\"")),
        Some(true)
    );
    let members: tree::Map = [("a", 1), ("b", 2), ("a", 3)]
        .into_iter()
        .map(|(name, value)| (name.into(), tree!(value)))
        .collect();
    assert_eq!(Value::Object(members).to_string(), r#"{"a":3,"b":2}"#);
}

// ── Size, depth and time ────────────────────────────────────────────────────

/// `paths()` of 65,535 IEs of one identifier took minutes, as each was counted for each.
/// Here a family names the entries of a list once, and
/// each operation takes a time that grows with the tree and no faster.
#[test]
fn the_operations_are_linear_in_the_size_of_the_tree() {
    const MOST: usize = 65_535;
    let ie = |id: u64, value: usize| tree!({"id": id, "criticality": "reject", "value": value});
    let same: Vec<Value> = (0..MOST).map(|index| ie(10, index)).collect();
    let mut pdu = tree!({"message": {"protocolIEs": same}});
    let started = Instant::now();
    let paths = owned(tree::paths_in(&Ap, &pdu));
    assert_eq!(paths.len(), 3 * MOST);
    assert_eq!(
        paths[3 * MOST - 1],
        (format!("/ngap/{}/value", MOST - 1), tree!(MOST - 1))
    );
    let last = format!("/ngap/{}/value", MOST - 1);
    assert_eq!(
        tree::select_in(&Ap, &pdu, &last),
        Ok(vec![&tree!(MOST - 1)])
    );
    tree::set_in(&Ap, &mut pdu, &last, tree!(0)).unwrap();
    tree::remove_in(&Ap, &mut pdu, "/ngap/0").unwrap();
    tree::insert_in(&Ap, &mut pdu, "/ngap/-", ie(15, 0)).unwrap();
    assert_eq!(
        tree::select_in(&Ap, &pdu, "/ngap/Cause/value"),
        Ok(vec![&tree!(0)])
    );
    // A path selects as many values as the longest list of the protocols has (the 65,536
    // connections of an NG RESET), and more are an error, which is told at once.
    let selected = tree::select_in(&Ap, &pdu, "/ngap/AMF-UE-NGAP-ID/value").unwrap();
    assert_eq!(selected.len(), MOST - 1);
    assert_eq!(
        tree::select(&pdu, "/message/protocolIEs/*/value").map(|values| values.len()),
        Ok(MOST)
    );
    tree::insert_in(&Ap, &mut pdu, "/ngap/-", ie(10, 0)).unwrap();
    assert_eq!(
        tree::select(&pdu, "/message/protocolIEs/*/value").map(|values| values.len()),
        Ok(65_536)
    );
    tree::insert_in(&Ap, &mut pdu, "/ngap/-", ie(10, 0)).unwrap();
    let error = tree::select(&pdu, "/message/protocolIEs/*/value").unwrap_err();
    assert_eq!(
        (error.kind(), error.reason()),
        (
            ErrorKind::Limit,
            "expected a path that selects at most 65536 values"
        )
    );
    // A plain tree of as many members as an object that is read has.
    let members: tree::Map = (0..4096)
        .map(|index| (format!("m{index}").into(), tree!(index)))
        .collect();
    let wide = Value::Object(members);
    assert_eq!(owned(tree::paths(&wide)).len(), 4096);
    assert_eq!(tree::select(&wide, "/M4095"), Ok(vec![&tree!(4095)]));
    let elapsed = started.elapsed();
    // A count for each entry would be four thousand million steps: minutes.
    assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
}

/// A path has 64 segments at most: a tree that is nested deeper is one value at the
/// deepest path, and every path that is listed is one that is taken.
#[test]
fn a_tree_is_listed_as_deep_as_a_path_goes() {
    let mut deep = tree!("leaf");
    for _ in 0..200 {
        deep = tree!({"a": deep});
    }
    let paths = owned(tree::paths(&deep));
    assert_eq!(paths.len(), 1);
    let (path, value) = &paths[0];
    assert_eq!(path, &"/a".repeat(64));
    assert!(value.is_object());
    assert_eq!(tree::select(&deep, path), Ok(vec![value]));
    // With a root, the root is one of the 64.
    let view = tree!({"x": deep});
    let paths = owned(tree::paths_in(&Nas, &view));
    assert_eq!(paths[0].0, format!("/nas/x{}", "/a".repeat(62)));
    assert_eq!(
        tree::select_in(&Nas, &view, &paths[0].0),
        Ok(vec![&paths[0].1])
    );
    // Lists nest as objects do.
    let mut lists = tree!(1);
    for _ in 0..100 {
        lists = tree!([[lists]]);
    }
    let paths = owned(tree::paths(&lists));
    assert_eq!(paths[0].0, "/0".repeat(64));
}

/// A member that is listed in the place of the value that holds it lists what it holds
/// there, and nothing when it is an object or a list with nothing in it: its own value
/// is not one at that place.
#[test]
fn a_member_listed_through_its_holder_lists_what_it_holds_there() {
    struct Through;
    impl tree::Family for Through {
        type Shape = ();
        fn listed(&self, _: &(), name: &str) -> tree::Listed {
            match name {
                "value" => tree::Listed::Through,
                _ => tree::Listed::Member,
            }
        }
    }
    let tree = tree!({
        "a": {"value": {"b": 1, "c": {"d": 2}}},
        "e": {"value": {}},
        "f": {"value": []},
        "g": {"value": 3},
        "h": {"value": [{"i": 4}]},
    });
    let paths: Vec<(String, Value)> = owned(tree::paths_in(&Through, &tree));
    let expected = [
        ("/a/b", tree!(1)),
        ("/a/c/d", tree!(2)),
        ("/g", tree!(3)),
        ("/h/0/i", tree!(4)),
    ];
    let expected: Vec<(String, Value)> = expected
        .into_iter()
        .map(|(path, value)| (path.to_string(), value))
        .collect();
    assert_eq!(paths, expected);
}

/// A family is told which segment is the last of its path, and steps into a null that is
/// a value as into any other value without members.
#[test]
fn a_family_knows_the_last_segment_and_a_null_value_has_no_member() {
    struct Lasts(std::cell::RefCell<Vec<bool>>);
    impl Family for Lasts {
        type Shape = ();
        fn step<'v>(
            &self,
            _: &Place<'v, ()>,
            _: &str,
            next: &mut Next<'v, ()>,
        ) -> Result<Step<()>, Error> {
            self.0.borrow_mut().push(next.is_last());
            Ok(Step::Plain)
        }
    }
    let lasts = Lasts(Default::default());
    let tree = tree!({"a": {"b": 1}});
    assert_eq!(tree::select_in(&lasts, &tree, "/a/b"), Ok(vec![&tree!(1)]));
    assert_eq!(lasts.0.into_inner(), [false, true]);

    // A NULL of ASN.1 has no member, as a number has none; a null elsewhere is absent
    let tree = tree!({"areaScope": {"pLMNWide": null}, "t3512": null});
    let error = tree::select_in(&Typed, &tree, "/areaScope/pLMNWide/x").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Scalar);
    assert_eq!(tree::select_in(&Typed, &tree, "/t3512/x"), Ok(vec![]));
}

/// A family knows where each segment is in the path as it is written, so that it can say
/// which path the tree has without one that it refuses: the root is the first segment,
/// and what it stands for has no place.
#[test]
fn a_family_knows_where_a_segment_is_in_the_path_as_it_is_written() {
    struct Indices(
        Root<'static>,
        std::cell::RefCell<Vec<(String, Option<usize>)>>,
    );
    impl Family for Indices {
        type Shape = ();
        fn root(&self) -> Root<'_> {
            self.0
        }
        fn step<'v>(
            &self,
            place: &Place<'v, ()>,
            segment: &str,
            next: &mut Next<'v, ()>,
        ) -> Result<Step<()>, Error> {
            self.1
                .borrow_mut()
                .push((segment.to_string(), next.index()));
            // A segment that the tree has under `ies` is taken in it: the same segment, at
            // the same place of the path.
            let ies = place.value().and_then(|value| value.get("ies"));
            match ies.and_then(|ies| ies.get(segment)) {
                Some(_) => Ok(Step::Through("ies".into(), ())),
                None => Ok(Step::Plain),
            }
        }
    }
    let indices = |root, tree: &Value, path| {
        let family = Indices(root, Default::default());
        tree::select_in(&family, tree, path).unwrap();
        family.1.into_inner()
    };
    let at = |segment: &str, index| (segment.to_string(), index);
    let ap = Root::new("ap", &["message", "ies"], false);
    let tree = tree!({"message": {"ies": {"cause": {"nas": 3}}}});
    assert_eq!(
        indices(ap, &tree, "/ap/cause/nas"),
        [
            at("message", None),
            at("ies", None),
            at("cause", Some(1)),
            at("nas", Some(2))
        ]
    );
    // From the tree itself, each segment is where the path writes it.
    assert_eq!(
        indices(ap, &tree, "/message/cause/nas"),
        [
            at("message", Some(0)),
            at("cause", Some(1)),
            at("cause", Some(1)),
            at("nas", Some(2))
        ]
    );
    // A root that stands for the tree itself is the first segment.
    let nas = Root::new("nas", &[], true);
    let tree = tree!({"cause": {"nas": 3}});
    assert_eq!(
        indices(nas, &tree, "/nas/cause/nas"),
        [at("cause", Some(1)), at("nas", Some(2))]
    );
}

/// An edit of a place that the edit of another place took out first is refused, and the
/// tree is as it was.
#[test]
fn an_edit_of_a_place_that_is_gone_is_refused_and_undone() {
    struct Twice;
    impl Family for Twice {
        type Shape = ();
        fn step<'v>(
            &self,
            place: &Place<'v, ()>,
            _: &str,
            next: &mut Next<'v, ()>,
        ) -> Result<Step<()>, Error> {
            match place.value() {
                Some(Value::Array(entries)) => {
                    next.entry(1, &entries[1], ());
                    next.entry(1, &entries[1], ());
                }
                Some(Value::Object(members)) => {
                    next.member("a", &members["a"], ());
                    next.member("a", &members["a"], ());
                }
                _ => return Ok(Step::Plain),
            }
            Ok(Step::Taken)
        }
    }
    let before = tree!(["a", "b"]);
    let mut tree = before.clone();
    let error = tree::remove_in(&Twice, &mut tree, "/1").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NothingSelected);
    assert_eq!(tree, before);
    // A member taken out is put back at its place, before the others
    let before = tree!({"a": 1, "b": 2});
    let mut tree = before.clone();
    let error = tree::remove_in(&Twice, &mut tree, "/a").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NothingSelected);
    assert_eq!(tree.to_string(), before.to_string());
}

/// A name that an object does not have is refused with its names: twelve at most, and of
/// more the nearest to it, or the first eight.
#[test]
fn a_missing_name_is_refused_with_twelve_names_at_most() {
    let object = |count: usize| {
        let mut members = tree::Map::new();
        for name in 0..count {
            members.insert(format!("m{name}"), tree!(1));
        }
        Value::Object(members)
    };
    let reason = |count, name: &str| {
        tree::select(&object(count), &format!("/{name}"))
            .unwrap_err()
            .reason()
            .to_string()
    };
    assert!(
        reason(12, "zzzz")
            .ends_with("expected one of m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11"),
        "{}",
        reason(12, "zzzz")
    );
    assert!(
        reason(13, "zzzz").ends_with("expected one of m0, m1, m2, m3, m4, m5, m6, m7 and 5 more"),
        "{}",
        reason(13, "zzzz")
    );
    assert!(
        reason(13, "m111").ends_with("expected one of 13, such as m11, m1, m10"),
        "{}",
        reason(13, "m111")
    );
}

/// A family that takes a segment through members without an end is refused.
#[test]
fn a_family_that_goes_through_members_without_an_end_is_refused() {
    struct Endless;
    impl Family for Endless {
        type Shape = ();
        fn step<'v>(
            &self,
            _: &Place<'v, ()>,
            _: &str,
            _: &mut Next<'v, ()>,
        ) -> Result<Step<()>, Error> {
            Ok(Step::Through("inner".into(), ()))
        }
    }
    let error = tree::select_in(&Endless, &tree!({"a": 1}), "/a").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused);
}

/// A family whose list holds each value under a name, as the information elements of a
/// message, `[{"Cause": …, "criticality": …}]`: a name selects the value of each entry
/// that holds one under it, in one segment, and an edit there edits the value and keeps
/// the entry, whose other members stay; after the value, `criticality` is the member
/// beside it.
#[test]
fn a_segment_goes_through_an_entry_to_the_value_that_it_holds_by_a_name() {
    struct Elements;
    impl Family for Elements {
        /// Whether the place is the value of an element.
        type Shape = bool;
        fn step<'v>(
            &self,
            place: &Place<'v, bool>,
            segment: &str,
            next: &mut Next<'v, bool>,
        ) -> Result<Step<bool>, Error> {
            if *place.shape() && segment == "criticality" {
                next.beside(place, segment, false);
                return Ok(Step::Taken);
            }
            let Some(Value::Array(entries)) = place.value() else {
                return Ok(Step::Plain);
            };
            if segment.parse::<usize>().is_ok() || segment == "*" || segment == "-" {
                return Ok(Step::Plain);
            }
            for (position, entry) in entries.iter().enumerate() {
                let Some(members) = entry.as_object() else {
                    continue;
                };
                if let Some(name) = members.keys().find(|name| tree::same_name(name, segment)) {
                    next.entry_member(position, members, name, true);
                }
            }
            Ok(Step::Taken)
        }
    }
    let mut message = tree!({"ies": [
        {"AMF-UE-NGAP-ID": 42},
        {"Cause": {"radioNetwork": "user-inactivity"}, "criticality": "ignore"},
        {"Cause": {"nas": "normal-release"}},
    ]});
    fn select<'v>(message: &'v Value, path: &str) -> Vec<&'v Value> {
        tree::select_in(&Elements, message, path).unwrap()
    }
    assert_eq!(select(&message, "/ies/amf-ue-ngap-id"), [&tree!(42)]);
    assert_eq!(
        select(&message, "/ies/Cause"),
        [
            &tree!({"radioNetwork": "user-inactivity"}),
            &tree!({"nas": "normal-release"})
        ]
    );
    assert_eq!(
        select(&message, "/ies/Cause/nas"),
        [&tree!("normal-release")]
    );
    assert!(select(&message, "/ies/TimeToWait").is_empty());
    // Beside the value, a member of its entry, which the entry may not have.
    assert_eq!(
        select(&message, "/ies/Cause/criticality"),
        [&tree!("ignore")]
    );
    let mut beside = message.clone();
    let path = "/ies/AMF-UE-NGAP-ID/criticality";
    tree::set_in(&Elements, &mut beside, path, tree!("reject")).unwrap();
    assert_eq!(
        beside["ies"][0],
        tree!({"AMF-UE-NGAP-ID": 42, "criticality": "reject"})
    );
    tree::remove_in(&Elements, &mut beside, "/ies/Cause/criticality").unwrap();
    assert_eq!(
        beside["ies"][1],
        tree!({"Cause": {"radioNetwork": "user-inactivity"}})
    );

    // An edit of the value keeps the entry and its criticality.
    let cause = tree!({"radioNetwork": "unspecified"});
    tree::set_in(&Elements, &mut message, "/ies/Cause", cause).unwrap();
    tree::set_in(&Elements, &mut message, "/ies/AMF-UE-NGAP-ID", tree!(7)).unwrap();
    assert_eq!(
        message,
        tree!({"ies": [
            {"AMF-UE-NGAP-ID": 7},
            {"Cause": {"radioNetwork": "unspecified"}, "criticality": "ignore"},
            {"Cause": {"radioNetwork": "unspecified"}},
        ]})
    );
    // Taken out, the value leaves the other members of the entry.
    tree::remove_in(&Elements, &mut message, "/ies/Cause").unwrap();
    assert_eq!(
        message,
        tree!({"ies": [{"AMF-UE-NGAP-ID": 7}, {"criticality": "ignore"}, {}]})
    );
}

// ── A family that knows the names of a type ─────────────────────────────────

/// The members of a slice, as its type has them.
const SLICE: &[&str] = &["sst", "sd", "mapped-hplmn-sst", "mapped-hplmn-sd"];

/// The timers of a type of many members.
const TIMERS: &[&str] = &[
    "t3324",
    "t3346",
    "t3348",
    "t3396",
    "t3402",
    "t3412",
    "t3412-extended",
    "t3442",
    "t3447",
    "t3448",
    "t3502",
    "t3512",
    "t3540",
];

/// A family whose entries of a list are slices, whose names it knows.
struct Slices;

impl Family for Slices {
    /// Whether the place is a slice.
    type Shape = bool;

    fn entry(&self, _: &bool, _: Option<&Value>) -> bool {
        true
    }

    fn names(&self, slice: &bool) -> Option<Vec<&str>> {
        slice.then(|| SLICE.to_vec())
    }
}

/// A slice as a type, which reads the members of `SLICE`.
#[derive(Debug)]
struct Slice;

impl tree::Tree for Slice {
    const NAME: &'static str = "S-NSSAI";

    fn to_tree(&self) -> Value {
        tree!({})
    }

    fn from_tree(value: &Value, reading: &mut tree::Reading) -> Result<Self, tree::Refused> {
        reading.members(value, SLICE)?;
        Ok(Self)
    }
}

/// A type of the members of `TIMERS`.
#[derive(Debug)]
struct Timers;

impl tree::Tree for Timers {
    const NAME: &'static str = "Timers";

    fn to_tree(&self) -> Value {
        tree!({})
    }

    fn from_tree(value: &Value, reading: &mut tree::Reading) -> Result<Self, tree::Refused> {
        reading.members(value, TIMERS)?;
        Ok(Self)
    }
}

/// The refusal of a name that a value does not have says the same in a path and in
/// `from_tree`, where the family knows the names of the type, and says the members of the
/// value where it does not; of many names, it says the nearest.
#[test]
fn a_name_that_a_value_has_not_is_refused_in_one_wording() {
    let read = |tree: Value| {
        let error = tree::from_value::<Slice>(&tree).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NoSuchMember);
        error.reason().to_string()
    };
    let slices = tree!({"slices": [{"sst": 1}]});
    let path = tree::select_in(&Slices, &slices, "/slices/0/sts").unwrap_err();
    assert_eq!(path.kind(), ErrorKind::NoSuchMember);
    assert_eq!(path.reason(), read(tree!({"sst": 1, "sts": 2})));
    assert_eq!(
        path.reason(),
        "unknown member \"sts\", expected one of sst, sd, mapped-hplmn-sst, mapped-hplmn-sd"
    );
    // The plain family knows no type: the members that the value has.
    let plain = tree::select(&slices, "/slices/0/sts").unwrap_err();
    assert_eq!(plain.reason(), "unknown member \"sts\", expected sst");
    assert_eq!(
        tree::select(&tree!({"slices": {}}), "/slices/sst")
            .unwrap_err()
            .reason(),
        "unknown member \"sst\": the object has no members"
    );

    // Of many names, the nearest, or the first eight when none is near.
    let timers = tree::from_value::<Timers>(&tree!({"t35122": 1})).unwrap_err();
    assert_eq!(
        timers.reason(),
        "unknown member \"t35122\", expected one of 13, such as t3512, t3412, t3502"
    );
    let object = Value::Object(
        TIMERS
            .iter()
            .map(|name| ((*name).into(), tree!(1)))
            .collect(),
    );
    assert_eq!(
        tree::select(&object, "/t35122").unwrap_err().reason(),
        "unknown member \"t35122\", expected one of 13, such as t3512, t3412, t3502"
    );
    assert_eq!(
        tree::select(&object, "/cause").unwrap_err().reason(),
        "unknown member \"cause\", expected one of t3324, t3346, t3348, t3396, t3402, t3412, t3412-extended, t3442 and 5 more"
    );
}

// ── Many places of one list ─────────────────────────────────────────────────

/// `absent_once` adds a valueless place only if no valueless place of the same shape
/// exists yet, whichever method added the existing one, and however many places with a
/// value come before it.
#[test]
fn a_place_without_a_value_is_added_once_for_a_shape() {
    /// Selects a member of an entry by name, with the shape given by the entry's
    /// `shape` member. A missing member is a valueless place, added with `absent` if
    /// the entry has an `each` member and with `absent_once` otherwise.
    struct Typed;
    impl Family for Typed {
        type Shape = u64;
        fn step<'v>(
            &self,
            place: &Place<'v, u64>,
            segment: &str,
            next: &mut Next<'v, u64>,
        ) -> Result<Step<u64>, Error> {
            let Some(Value::Object(entry)) = place.value() else {
                return Ok(Step::Plain);
            };
            let Some(shape) = entry.get("shape").and_then(Value::as_u64) else {
                return Ok(Step::Plain);
            };
            match (entry.get(segment), entry.get("each")) {
                (Some(value), _) => next.member(segment, value, shape),
                (None, Some(_)) => next.absent(segment, shape),
                (None, None) => next.absent_once(segment, shape),
            }
            Ok(Step::Taken)
        }
    }
    let places = |tree: &Value| -> Vec<(Option<Value>, u64)> {
        let places = tree::places_in(&Typed, tree, "/*/x").unwrap();
        let place = |place: &Place<'_, u64>| (place.value().cloned(), *place.shape());
        places.iter().map(place).collect()
    };
    let before = tree!([
        {"shape": 1, "x": "a"},
        {"shape": 1},
        {"shape": 1},
        {"shape": 2},
        {"shape": 1, "x": "b"},
        {"shape": 2, "each": true},
        {"shape": 2},
        {"shape": 3, "each": true},
        {"shape": 3},
        {"shape": 1},
    ]);
    assert_eq!(
        places(&before),
        [
            (Some(tree!("a")), 1),
            (None, 1),
            (None, 2),
            (Some(tree!("b")), 1),
            (None, 2),
            (None, 3),
        ]
    );
    assert_eq!(
        tree::select_in(&Typed, &before, "/*/x").unwrap(),
        [&tree!("a"), &tree!("b")]
    );
    // An edit keeps the keys of each place: the member that one entry lacks is not the
    // member that another lacks, and `set` gives it to each of them.
    let mut tree = before.clone();
    tree::set_in(&Typed, &mut tree, "/*/x", tree!("new")).unwrap();
    for at in 0..10 {
        assert_eq!(tree[at]["x"], tree!("new"), "entry {at}");
    }

    // The same on a list of 65,535 entries whose first half has the member. This is the
    // worst case for a linear scan of the places found so far.
    const MOST: usize = 65_535;
    let entry = |at: usize| match at < MOST / 2 {
        true => tree!({"shape": 1, "x": at}),
        false => tree!({"shape": 1}),
    };
    let mut long = Value::Array((0..MOST).map(entry).collect());
    let found = places(&long);
    assert_eq!(found.len(), MOST / 2 + 1);
    assert_eq!(found[MOST / 2 - 1], (Some(tree!(MOST / 2 - 1)), 1));
    assert_eq!(found[MOST / 2], (None, 1));
    assert_eq!(
        tree::select_in(&Typed, &long, "/*/x").map(|values| values.len()),
        Ok(MOST / 2)
    );
    tree::set_in(&Typed, &mut long, "/*/x", tree!("new")).unwrap();
    let set = |at: usize| long[at]["x"] == tree!("new");
    assert_eq!((0..MOST).filter(|at| set(*at)).count(), MOST);
}

/// A family whose objects take any member, and where a member that an object lacks is a
/// place without a value added with `absent_once`, as the protocol crates add an
/// optional member of a type.
struct Optional;

impl Family for Optional {
    type Shape = ();

    fn step<'v>(
        &self,
        place: &Place<'v, ()>,
        segment: &str,
        next: &mut Next<'v, ()>,
    ) -> Result<Step<()>, Error> {
        match place.value() {
            Some(Value::Object(members)) if segment != "*" => {
                match tree::member(members, segment) {
                    Some((name, value)) => next.member(name, value, ()),
                    None => next.absent_once(segment, ()),
                }
                Ok(Step::Taken)
            }
            _ => Ok(Step::Plain),
        }
    }
}

/// `select`, `set`, `remove` and `insert` through `*` at a member that some entries lack:
/// what is not there selects nothing and is neither taken out nor inserted into, and
/// `set` gives the member to every entry that lacks it, as to one.
#[test]
fn an_edit_through_each_entry_edits_every_entry_that_lacks_the_member() {
    let slices = tree!({"slices": [
        {"sst": 1, "sd": "000001", "tacs": [1]},
        {"sst": 2},
        {"sst": 3, "sd": "000003"},
        {"sst": 4, "tacs": [4]},
        {"sst": 5},
        {"sst": 6, "sd": "000006"},
        {"sst": 7},
    ]});
    let select = |tree: &Value, path: &str| -> Vec<Value> {
        let values = tree::select_in(&Optional, tree, path).unwrap();
        values.into_iter().cloned().collect()
    };
    assert_eq!(
        select(&slices, "/slices/*/sd"),
        [tree!("000001"), tree!("000003"), tree!("000006")]
    );

    let mut set = slices.clone();
    tree::set_in(&Optional, &mut set, "/slices/*/sd", tree!("0000ff")).unwrap();
    assert_eq!(select(&set, "/slices/*/sd"), vec![tree!("0000ff"); 7]);
    assert_eq!(
        select(&set, "/slices/*/sst"),
        select(&slices, "/slices/*/sst")
    );
    // Each entry is as `set` at its own position leaves it.
    for at in 0..7 {
        let mut one = slices.clone();
        let path = format!("/slices/{at}/sd");
        tree::set_in(&Optional, &mut one, &path, tree!("0000ff")).unwrap();
        assert_eq!(set["slices"][at], one["slices"][at], "{path}");
    }

    // Taken out of the entries that have it; the others are left alone.
    let mut removed = slices.clone();
    tree::remove_in(&Optional, &mut removed, "/slices/*/sd").unwrap();
    assert_eq!(select(&removed, "/slices/*/sd"), Vec::<Value>::new());
    for at in [1, 3, 4, 6] {
        assert_eq!(removed["slices"][at], slices["slices"][at]);
    }
    // `set` with `null` takes it out as `remove` does.
    let mut nulled = slices.clone();
    tree::set_in(&Optional, &mut nulled, "/slices/*/sd", Value::Null).unwrap();
    assert_eq!(nulled, removed);

    // Inserted into the lists that are there, and into no list that is not.
    let mut inserted = slices.clone();
    tree::insert_in(&Optional, &mut inserted, "/slices/*/tacs/-", tree!(9)).unwrap();
    tree::insert_in(&Optional, &mut inserted, "/slices/*/tacs/0", tree!(0)).unwrap();
    assert_eq!(
        select(&inserted, "/slices/*/tacs"),
        [tree!([0, 1, 9]), tree!([0, 4, 9])]
    );
    for at in [1, 2, 4, 5, 6] {
        assert_eq!(inserted["slices"][at], slices["slices"][at]);
    }

    // Through every entry of a long list, of which only the first half has the member.
    const MOST: usize = 65_535;
    let entry = |at: usize| match at < MOST / 2 {
        true => tree!({"sst": 1, "sd": at}),
        false => tree!({"sst": 1}),
    };
    let mut long = tree!({"slices": Value::Array((0..MOST).map(entry).collect())});
    tree::set_in(&Optional, &mut long, "/slices/*/sd", tree!("0000ff")).unwrap();
    assert_eq!(select(&long, "/slices/*/sd"), vec![tree!("0000ff"); MOST]);
}

/// A family that selects the entries of a list by their `tag` member: a segment selects
/// every entry whose tag it names.
struct Tagged;

impl Family for Tagged {
    type Shape = ();

    fn step<'v>(
        &self,
        place: &Place<'v, ()>,
        segment: &str,
        next: &mut Next<'v, ()>,
    ) -> Result<Step<()>, Error> {
        let Some(Value::Array(entries)) = place.value() else {
            return Ok(Step::Plain);
        };
        if matches!(segment, "*" | "-") || tree::position(segment).is_some() {
            return Ok(Step::Plain);
        }
        for (position, entry) in entries.iter().enumerate() {
            if entry["tag"].as_str() == Some(segment) {
                next.entry(position, entry, ());
            }
        }
        Ok(Step::Taken)
    }
}

/// A list with one entry per letter of `tags`, tagged with that letter.
fn tagged(tags: &str) -> Value {
    let entry = |(n, tag): (usize, char)| tree!({"tag": tag.to_string(), "n": n});
    Value::Array(tags.chars().enumerate().map(entry).collect())
}

/// Removing or inserting at many entries of a list gives the same tree as editing each
/// selected entry separately, from the last to the first, whichever entries the path
/// selects and in every list it selects entries from.
#[test]
fn an_edit_of_many_entries_of_a_list_is_the_edit_of_each_from_the_last() {
    let mut patterns: Vec<String> = ["", "a", "b", "aa", "ab", "ba", "aab", "abb", "bab", "aba"]
        .iter()
        .map(|pattern| pattern.to_string())
        .collect();
    patterns.extend(["a".repeat(33), "ab".repeat(17), "b".repeat(9) + "a"]);
    patterns.push("a".to_string() + &"b".repeat(9));
    patterns.push("a".repeat(8) + &"b".repeat(8));
    patterns.push("b".repeat(8) + &"a".repeat(8));
    // Pseudo-random patterns of three tags.
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    for length in 3..40 {
        let mut tags = String::new();
        for _ in 0..length {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            tags.push(['a', 'b', 'c'][(state >> 33) as usize % 3]);
        }
        patterns.push(tags);
    }
    let added = tree!({"added": true});
    for (first, second) in patterns.iter().zip(patterns.iter().rev()) {
        let before = tree!({
            "kept": true,
            "lists": [{"list": tagged(first)}, {"list": tagged(second), "kept": [1, 2]}],
        });
        let positions = |tags: &str| -> Vec<usize> {
            let tagged = tags.chars().enumerate().filter(|(_, tag)| *tag == 'a');
            tagged.map(|(position, _)| position).collect()
        };
        let (in_first, in_second) = (positions(first), positions(second));
        let any = !in_first.is_empty() || !in_second.is_empty();
        // The reference: each selected entry edited separately by position, last first.
        let each = |edit: &dyn Fn(&mut Value, &str)| {
            let mut tree = before.clone();
            for (list, positions) in [(1, &in_second), (0, &in_first)] {
                for position in positions.iter().rev() {
                    edit(&mut tree, &format!("/lists/{list}/list/{position}"));
                }
            }
            tree
        };
        let name = format!("{first} and {second}");

        let mut removed = before.clone();
        let done = tree::remove_in(&Tagged, &mut removed, "/lists/*/list/a");
        let alone = each(&|tree, path| tree::remove(tree, path).unwrap());
        assert_eq!(done.is_ok(), any, "{name}");
        assert_eq!(removed.to_string(), alone.to_string(), "{name}");

        let mut inserted = before.clone();
        let done = tree::insert_in(&Tagged, &mut inserted, "/lists/*/list/a", added.clone());
        let alone = each(&|tree, path| tree::insert(tree, path, added.clone()).unwrap());
        assert_eq!(done.is_ok(), any, "{name}");
        assert_eq!(inserted.to_string(), alone.to_string(), "{name}");
        if !any {
            let kind = done.unwrap_err().kind();
            assert_eq!(kind, ErrorKind::NothingSelected, "{name}");
        }

        // Every entry of one list, selected with `*` by the plain rule.
        let all: Vec<usize> = (0..first.len()).collect();
        let each = |edit: &dyn Fn(&mut Value, &str)| {
            let mut tree = before.clone();
            for position in all.iter().rev() {
                edit(&mut tree, &format!("/lists/0/list/{position}"));
            }
            tree
        };
        let mut removed = before.clone();
        let done = tree::remove(&mut removed, "/lists/0/list/*");
        let alone = each(&|tree, path| tree::remove(tree, path).unwrap());
        assert_eq!(done.is_ok(), !all.is_empty(), "{name}");
        assert_eq!(removed.to_string(), alone.to_string(), "{name}");
        let mut inserted = before.clone();
        let done = tree::insert(&mut inserted, "/lists/0/list/*", added.clone());
        let alone = each(&|tree, path| tree::insert(tree, path, added.clone()).unwrap());
        assert_eq!(done.is_ok(), !all.is_empty(), "{name}");
        assert_eq!(inserted.to_string(), alone.to_string(), "{name}");
    }
}

/// When a later step of an edit fails, entries removed or inserted in a single pass are
/// restored. Entries that a family reports in descending order, or twice, are still
/// edited one at a time.
#[test]
fn an_edit_of_many_entries_is_put_back_whole() {
    // Inserting at the member fails after the insertions in the two lists succeeded.
    let before = tree!({"member": {"m": 1}, "list": [1, 2, 3], "after": [4]});
    let mut tree = before.clone();
    let error = tree::insert(&mut tree, "/*/*", tree!(0)).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotAList);
    assert_eq!(tree.to_string(), before.to_string());

    /// A family whose `*` selects the single entry of a one-entry list twice, and the
    /// entries of a four-entry list in descending order.
    struct Again;
    impl Family for Again {
        type Shape = ();
        fn step<'v>(
            &self,
            place: &Place<'v, ()>,
            segment: &str,
            next: &mut Next<'v, ()>,
        ) -> Result<Step<()>, Error> {
            match (place.value(), segment) {
                (Some(Value::Array(entries)), "*") if entries.len() == 1 => {
                    next.entry(0, &entries[0], ());
                    next.entry(0, &entries[0], ());
                }
                (Some(Value::Array(entries)), "*") if entries.len() == 4 => {
                    for (position, entry) in entries.iter().enumerate().rev() {
                        next.entry(position, entry, ());
                    }
                }
                _ => return Ok(Step::Plain),
            }
            Ok(Step::Taken)
        }
    }
    // The entry selected twice no longer exists the second time, after the three
    // entries of the other list were removed: everything is restored.
    let before = tree!({"one": ["x"], "list": [{"a": 1}, {"b": 2}, {"c": 3}]});
    let mut tree = before.clone();
    let error = tree::remove_in(&Again, &mut tree, "/*/*").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NothingSelected);
    assert_eq!(tree.to_string(), before.to_string());
    let mut tree = before.clone();
    tree::insert_in(&Again, &mut tree, "/*/*", tree!(0)).unwrap();
    assert_eq!(
        tree,
        tree!({"one": [0, 0, "x"], "list": [0, {"a": 1}, 0, {"b": 2}, 0, {"c": 3}]})
    );

    // In descending order, each position is resolved against the list as the previous
    // edits left it. Removal: entry 0 goes, then entry 1 of the remaining three, then
    // position 2 does not exist in the remaining two. Insertion: an entry is inserted at
    // positions 0, 1, 2 and 3 in turn.
    let before = tree!({"list": ["a", "b", "c", "d"]});
    let mut tree = before.clone();
    let error = tree::remove_in(&Again, &mut tree, "/list/*").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NothingSelected);
    assert_eq!(tree, before);
    let mut tree = before.clone();
    tree::insert_in(&Again, &mut tree, "/list/*", tree!(0)).unwrap();
    assert_eq!(tree["list"], tree!([0, 0, 0, 0, "a", "b", "c", "d"]));
}

/// Edits of many entries of a 65,535-entry list: remove every other entry, insert
/// before every other entry, insert before every entry, and remove every entry.
#[test]
fn an_edit_of_many_entries_of_a_long_list() {
    const MOST: usize = 65_535;
    let tags: String = (0..MOST).map(|at| ['a', 'b'][at % 2]).collect();
    let before = tree!({"list": tagged(&tags)});
    let mut tree = before.clone();
    tree::remove_in(&Tagged, &mut tree, "/list/a").unwrap();
    let left = tree["list"].as_array().unwrap();
    assert_eq!(left.len(), MOST / 2);
    for (at, entry) in left.iter().enumerate() {
        assert_eq!(*entry, before["list"][2 * at + 1]);
    }

    let mut tree = before.clone();
    tree::insert_in(&Tagged, &mut tree, "/list/a", tree!("new")).unwrap();
    let grown = tree["list"].as_array().unwrap();
    assert_eq!(grown.len(), MOST + MOST / 2 + 1);
    assert_eq!(grown[0], tree!("new"));
    assert_eq!(grown[1], before["list"][0]);
    assert_eq!(grown[2], before["list"][1]);
    assert_eq!(grown[grown.len() - 2], tree!("new"));
    assert_eq!(grown[grown.len() - 1], before["list"][MOST - 1]);

    let mut tree = before.clone();
    tree::insert(&mut tree, "/list/*", tree!("new")).unwrap();
    let grown = tree["list"].as_array().unwrap();
    assert_eq!(grown.len(), 2 * MOST);
    for (at, entry) in grown.iter().enumerate() {
        match at % 2 {
            0 => assert_eq!(*entry, tree!("new")),
            _ => assert_eq!(*entry, before["list"][at / 2]),
        }
    }
    let mut tree = before.clone();
    tree::remove(&mut tree, "/list/*").unwrap();
    assert_eq!(tree, tree!({"list": []}));
}

#[test]
fn listed_paths_select_only_the_value_they_describe() {
    let mut plain = tree!({"*": 1, "b": 2});
    assert_eq!(tree::paths(&plain), [(String::new(), &plain)]);
    assert_eq!(tree::select(&plain, "/*").unwrap(), [&tree!(1), &tree!(2)]);
    assert!(tree::remove(&mut plain, "").is_err());
    assert_eq!(plain, tree!({"*": 1, "b": 2}));

    let mut nested = tree!({"a/b": {"b": 1, "*": 2}, "~": {"x": 3}, "long": {"y": 4}});
    nested["long"]["x".repeat(4096).as_str()] = tree!(5);
    let paths = tree::paths(&nested);
    assert_eq!(
        paths,
        [
            ("/a~1b".into(), &nested["a/b"]),
            ("/~0/x".into(), &tree!(3)),
            ("/long".into(), &nested["long"]),
        ]
    );
    for (path, value) in paths {
        assert_eq!(tree::select(&nested, &path), Ok(vec![value]));
        let mut edited = nested.clone();
        tree::set(&mut edited, &path, 8).unwrap();
        assert_eq!(tree::select(&edited, &path), Ok(vec![&tree!(8)]));
    }
    // Count the escaped length of a name, including the leading slash.
    for (name, exact) in [
        ("x".repeat(4095), true),
        ("x".repeat(4096), false),
        (format!("{}x", "~".repeat(2047)), true),
        ("/".repeat(2048), false),
    ] {
        let mut tree = tree!({});
        tree[name.as_str()] = tree!(42);
        let paths = tree::paths(&tree);
        assert_eq!(paths.len(), 1);
        let (path, value) = &paths[0];
        assert_eq!(!path.is_empty(), exact);
        assert_eq!(tree::select(&tree, path).unwrap(), [*value]);
    }
}
/// A wildcard over an oversized list can fail before it visits any entry.
#[test]
fn a_wildcard_stops_at_the_selection_limit() {
    use std::cell::Cell;
    struct Visits(Cell<usize>);
    impl Family for Visits {
        type Shape = ();
        fn entry(&self, _: &(), _: Option<&Value>) {
            self.0.set(self.0.get() + 1);
        }
    }
    const MAX: usize = 65_536;
    let visits = Visits(Cell::new(0));
    for size in [MAX - 1, MAX, MAX + 1, 3 * MAX] {
        let mut list = Value::Array(vec![tree!(1); size]);
        visits.0.set(0);
        let selected = tree::select_in(&visits, &list, "/*");
        if size <= MAX {
            assert_eq!(selected.unwrap().len(), size);
            assert_eq!(visits.0.get(), size);
        } else {
            assert_eq!(selected.unwrap_err().kind(), ErrorKind::Limit);
            assert_eq!(visits.0.get(), 0);
            let error = tree::remove_in(&visits, &mut list, "/*").unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Limit);
            assert_eq!(visits.0.get(), 0);
            assert_eq!(list, Value::Array(vec![tree!(1); size]));
        }
    }
    let list = Value::Array(vec![tree!([1]), Value::Array(vec![tree!(1); MAX])]);
    visits.0.set(0);
    let error = tree::select_in(&visits, &list, "/*/*").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Limit);
    assert_eq!(visits.0.get(), 3);
}

/// Only accepted entries count toward the limit, including in family-specific selectors.
#[test]
fn a_filtered_selection_retains_at_most_the_limit() {
    use std::{cell::Cell, rc::Rc};
    struct Even {
        shape: Rc<()>,
        peak: Cell<usize>,
    }
    impl Family for Even {
        type Shape = Rc<()>;
        fn step<'v>(
            &self,
            place: &Place<'v, Self::Shape>,
            segment: &str,
            next: &mut Next<'v, Self::Shape>,
        ) -> Result<Step<Self::Shape>, Error> {
            assert_eq!(segment, "even");
            let entries = place.value().unwrap().as_array().unwrap();
            for index in (0..entries.len()).step_by(2) {
                next.entry(index, &entries[index], self.shape.clone());
                let retained = Rc::strong_count(&self.shape) - 1;
                self.peak.set(self.peak.get().max(retained));
            }
            Ok(Step::Taken)
        }
    }
    const MAX: usize = 65_536;
    let even = Even {
        shape: Rc::new(()),
        peak: Cell::new(0),
    };
    let list = Value::Array(vec![tree!(1); 2 * MAX]);
    assert_eq!(tree::select_in(&even, &list, "/even").unwrap().len(), MAX);
    let list = Value::Array(vec![tree!(1); 3 * MAX]);
    let error = tree::select_in(&even, &list, "/even").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Limit);
    assert_eq!(even.peak.get(), MAX);
}

#[test]
fn an_object_wildcard_preserves_skipped_members_and_calls_the_family_in_order() {
    use std::cell::RefCell;
    struct Keep(RefCell<Vec<String>>);
    impl Family for Keep {
        type Shape = bool;
        fn member(&self, _: &bool, name: &str, _: Option<&Value>) -> bool {
            name == "null-me"
        }
        fn listed(&self, _: &bool, name: &str) -> Listed {
            if name == "keep" {
                Listed::Hidden
            } else {
                Listed::Member
            }
        }
        fn removal(&self, as_null: &bool) -> Removal {
            if *as_null {
                Removal::Null
            } else {
                Removal::Take
            }
        }
        fn edited(&self, _: &mut Value, at: &[tree::Key], _: &bool, _: Edit) {
            if let Some(tree::Key::Name(name)) = at.last() {
                self.0.borrow_mut().push(name.clone());
            }
        }
    }
    let family = Keep(RefCell::new(Vec::new()));
    let mut tree = tree!({"a": {"b": 1, "keep": 2, "c": 3, "null-me": 4, "d": null}});
    tree::remove_in(&family, &mut tree, "/a/*").unwrap();
    assert_eq!(
        tree.to_string(),
        r#"{"a":{"keep":2,"null-me":null,"d":null}}"#
    );
    assert_eq!(*family.0.borrow(), ["b", "c", "null-me"]);
    family.0.borrow_mut().clear();
    tree::set_in(&family, &mut tree, "/a/*", tree!({"x": 7})).unwrap();
    assert_eq!(
        tree.to_string(),
        r#"{"a":{"keep":2,"null-me":{"x":7},"d":{"x":7}}}"#
    );
    assert_eq!(*family.0.borrow(), ["null-me", "d"]);

    // Members of different objects must be edited independently.
    let mut list = tree!([{"x": 1, "y": 2}, {"x": 3, "y": 4}]);
    tree::set(&mut list, "/*/*", 5).unwrap();
    assert_eq!(list, tree!([{"x": 5, "y": 5}, {"x": 5, "y": 5}]));
    tree::remove(&mut list, "/*/*").unwrap();
    assert_eq!(list, tree!([{}, {}]));
}

/// Every distinct IE type of a 16-bit protocol can have a member in one object.
#[test]
fn an_object_wildcard_edits_the_largest_supported_object() {
    let names = (0..=u16::MAX).map(|id| format!(r#""{id}":0"#));
    let json = format!("{{{}}}", names.collect::<Vec<_>>().join(","));
    let mut object = json.parse::<Value>().unwrap();
    tree::set(&mut object, "/*", 7).unwrap();
    let members = object.as_object().unwrap();
    assert_eq!(members.len(), 65_536);
    assert!(members.values().all(|value| value.as_u64() == Some(7)));
    tree::remove(&mut object, "/*").unwrap();
    assert!(object.as_object().unwrap().is_empty());
}
