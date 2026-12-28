//! The forms of the plain values of a tree, the writer of members and their reader.

use oxirush_utils::tree;
use oxirush_utils::tree::{ErrorKind, Members, Reading, Refused, Tree, Value};

/// Numbers that look random, the same in every run.
struct Numbers(u64);

impl Numbers {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

#[test]
fn octets_are_hexadecimal_in_lower_case_and_are_read_in_either() {
    assert_eq!(tree::hex(&[]), "");
    assert_eq!(
        tree::hex(&[0x00, 0x9a, 0xbc, 0xde, 0xf0, 0xff]),
        "009abcdef0ff"
    );
    assert_eq!(tree::octets(&[0x02, 0xf8, 0x39]), tree!("02f839"));
    for text in ["02f839", "02F839", "02f8 39".replace(' ', "").as_str()] {
        assert_eq!(tree::unhex(text), Some(vec![0x02, 0xf8, 0x39]), "{text}");
    }
    // One spelling: no prefix, no separator, and two digits for each octet.
    for text in [
        "0x02f839",
        "02 f8 39",
        "02:f8:39",
        "2f839",
        "02f83g",
        "０２",
        "02f8\u{0}9",
    ] {
        assert_eq!(tree::unhex(text), None, "{text:?}");
    }
    let mut numbers = Numbers(1);
    for length in 0..300 {
        let octets: Vec<u8> = (0..length).map(|_| numbers.next() as u8).collect();
        let text = tree::hex(&octets);
        assert!(
            text.bytes()
                .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
        );
        assert_eq!(tree::unhex(&text).as_deref(), Some(&octets[..]));
        assert_eq!(
            tree::unhex(&text.to_uppercase()).as_deref(),
            Some(&octets[..])
        );
        assert_eq!(text, hex::encode(&octets));
    }
}

/// The octets of `text` read one character at a time, as `unhex` reads them eight at a
/// time.
fn unhex_by_character(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = text
        .chars()
        .map(|character| character.to_digit(16).map(|digit| digit as u8))
        .collect::<Option<_>>()?;
    let (pairs, rest) = digits.as_chunks::<2>();
    rest.is_empty()
        .then(|| pairs.iter().map(|[high, low]| high << 4 | low).collect())
}

/// `count` digits, in either case.
fn digits_of(count: usize) -> String {
    "0123456789abcdefABCDEF"
        .chars()
        .cycle()
        .take(count)
        .collect()
}

#[test]
fn octets_are_read_as_one_character_at_a_time_reads_them() {
    // Every string of two characters of ASCII, and of each with a character outside it.
    let others = ['\u{80}', 'é', '０', '€', '\u{10ffff}'];
    let characters: Vec<char> = (0..128u8).map(char::from).chain(others).collect();
    for first in &characters {
        for second in &characters {
            let text = String::from_iter([first, second]);
            assert_eq!(tree::unhex(&text), unhex_by_character(&text), "{text:?}");
        }
    }
    // Each length up to five times eight digits, with one character that is no digit, or
    // one outside ASCII, at each place.
    let mut numbers = Numbers(2);
    for length in 0..40 {
        let digits: String = (0..length)
            .map(|_| b"0123456789abcdefABCDEF"[numbers.next() as usize % 22] as char)
            .collect();
        assert_eq!(
            tree::unhex(&digits),
            unhex_by_character(&digits),
            "{digits}"
        );
        for place in 0..length {
            for other in ['g', 'G', ':', '/', '@', '`', '\0', 'é', '€'] {
                let mut text: Vec<char> = digits.chars().collect();
                text[place] = other;
                let text = String::from_iter(text);
                assert_eq!(tree::unhex(&text), None, "{text:?}");
            }
        }
    }
    // Characters outside ASCII whose octets the comparisons of eight characters at once
    // take for digits or letters, but for their high bit: 'ð' is c3 b0, 'ù' c3 b9, 'Ű'
    // c5 b0 and 'ᰰ' e1 b0 b0. After and before digits, at each place.
    for other in ['ð', 'ù', 'Ű', 'ᰰ'] {
        for before in 0..12 {
            for after in 0..12 {
                let text = format!("{}{other}{}", digits_of(before), digits_of(after));
                assert_eq!(tree::unhex(&text), None, "{text:?}");
            }
        }
    }
    // Strings that look random, of digits with now and then another character.
    for _ in 0..200_000 {
        let length = numbers.next() as usize % 48;
        let text: String = (0..length)
            .map(|_| match numbers.next() % 64 {
                0 => {
                    ['g', 'Z', ' ', '~', '\u{7f}', 'é', '０', 'ð', 'ᰰ'][numbers.next() as usize % 9]
                }
                _ => b"0123456789abcdefABCDEF"[numbers.next() as usize % 22] as char,
            })
            .collect();
        assert_eq!(tree::unhex(&text), unhex_by_character(&text), "{text:?}");
    }
}

/// oxirush-ngap `a_name_is_the_same_whatever_its_case_and_what_is_between_its_letters`,
/// and the names of oxirush-nas without its spelling of `5g` as `fg`.
#[test]
fn a_name_is_its_letters_and_its_digits() {
    for (a, b) in [
        ("AMF-UE-NGAP-ID", "amf_ue ngap.id"),
        ("pLMNIdentity", "plmnidentity"),
        ("5GMM cause", "5gmm_cause"),
        ("5gmm-cause", "5GMMCause"),
        ("non-3gpp", "Non 3GPP"),
    ] {
        assert!(tree::same_name(a, b) && tree::same_name(b, a), "{a} {b}");
    }
    for (a, b) in [
        ("pLMNIdentity", "plmn"),
        ("-", "_"),
        ("", ""),
        ("a", "ä"),
        ("fgmm-cause", "5gmm-cause"),
        ("tac", "tac2"),
    ] {
        assert!(!tree::same_name(a, b), "{a:?} {b:?}");
    }
    // Among names with the same letters: the name itself, then one written alike.
    let names = ["sNSSAI", "s-nssai", "snssai", "S NSSAI"];
    for (written, position) in [
        ("snssai", 2),
        ("s-nssai", 1),
        ("S_NSSAI", 1),
        ("s nssai", 1),
        ("SNSSAI", 0),
        ("s.n.s.s.a.i", 0),
    ] {
        assert_eq!(tree::named(&names, written), Some(position), "{written}");
    }
    assert_eq!(tree::named(&names, "nssai"), None);
    assert_eq!(tree::named(&["ab"], "abc"), None);
    assert_eq!(tree::named(&["a-b"], "axb"), None);
    assert_eq!(tree::named::<&str>(&[], "x"), None);
    let object = tree!({"5gmm-cause": 1, "5GMM Cause": 2});
    let members = object.as_object().unwrap();
    assert_eq!(
        tree::member(members, "5gmm_cause"),
        Some(("5gmm-cause", &tree!(1)))
    );
    assert_eq!(
        tree::member(members, "5GMM Cause"),
        Some(("5GMM Cause", &tree!(2)))
    );
    assert_eq!(tree::member(members, "cause"), None);
}

/// Each octet of a name is a letter, a digit, or an octet that does not matter.
#[test]
fn a_name_compares_by_each_of_its_characters() {
    let folded = |c: char| Some(c.to_ascii_lowercase()).filter(char::is_ascii_alphanumeric);
    for a in '\0'..='\u{17f}' {
        for b in '\0'..='\u{17f}' {
            let names = (format!("x{a}y"), format!("X{b}Y"));
            assert_eq!(
                tree::same_name(&names.0, &names.1),
                folded(a) == folded(b),
                "{names:?}"
            );
        }
    }
}

/// A value with each kind of member.
#[derive(Debug, PartialEq)]
struct Sample {
    count: u64,
    offset: i64,
    flag: bool,
    kind: usize,
    name: String,
    payload: Vec<u8>,
    fixed: [u8; 3],
    mask: (Vec<u8>, usize),
    either: Either,
    list: Vec<u64>,
    maybe: Option<u64>,
}

#[derive(Debug, PartialEq)]
enum Either {
    Nothing,
    Number(u64),
}

const KINDS: &[&str] = &["plmn-not-allowed", "congestion", "5gs-services-not-allowed"];
const MEMBERS: &[&str] = &[
    "count", "offset", "flag", "kind", "name", "payload", "fixed", "mask", "either", "list",
    "maybe",
];

impl Tree for Sample {
    const NAME: &'static str = "Sample";

    fn to_tree(&self) -> Value {
        let mut members = Members::new();
        members.put("count", tree::unsigned(self.count));
        members.put("offset", tree::signed(self.offset));
        members.put("flag", tree!(self.flag));
        members.put("kind", tree::text(KINDS[self.kind]));
        members.put("name", tree::text(self.name.clone()));
        members.put("payload", tree::octets(&self.payload));
        members.put("fixed", tree::octets(&self.fixed));
        members.put("mask", tree::bits(&self.mask.0, self.mask.1));
        members.put(
            "either",
            match self.either {
                Either::Nothing => tree::text("nothing"),
                Either::Number(number) => tree::alternative("number", tree::unsigned(number)),
            },
        );
        members.put(
            "list",
            self.list
                .iter()
                .map(|entry| tree::unsigned(*entry))
                .collect::<Value>(),
        );
        members.put_optional("maybe", self.maybe.map(tree::unsigned));
        members.finish()
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        let of = reading.members(value, MEMBERS)?;
        Ok(Self {
            count: reading.member(&of, "count", |value, reading| {
                reading.unsigned(value, 0, u64::MAX)
            })?,
            offset: reading.member(&of, "offset", |value, reading| reading.signed(value, -8, 7))?,
            flag: reading.member(&of, "flag", |value, reading| reading.boolean(value))?,
            kind: reading.member(&of, "kind", |value, reading| reading.named(value, KINDS))?,
            name: reading
                .member(&of, "name", |value, reading| reading.text(value))?
                .into(),
            payload: reading.member(&of, "payload", |value, reading| reading.octets(value))?,
            fixed: reading.member(&of, "fixed", |value, reading| reading.octet_array(value))?,
            mask: reading.member(&of, "mask", |value, reading| reading.bits(value))?,
            either: reading.member(&of, "either", |value, reading| match value {
                Value::String(_) => reading.named(value, &["nothing"]).map(|_| Either::Nothing),
                value => {
                    let (_, content) = reading.alternative(value, &["number"])?;
                    let read = |value, reading: &mut Reading| reading.unsigned(value, 0, 9);
                    reading.within("number", content, read).map(Either::Number)
                }
            })?,
            list: reading.member(&of, "list", |value, reading| {
                reading.list(value, |entry, reading| reading.unsigned(entry, 0, 255))
            })?,
            maybe: reading.optional(&of, "maybe", |value, reading| {
                reading.unsigned(value, 0, 255)
            })?,
        })
    }
}

fn sample() -> Sample {
    Sample {
        count: u64::MAX,
        offset: -8,
        flag: true,
        kind: 2,
        name: "C0".into(),
        payload: vec![0xc0, 0xff],
        fixed: [0x02, 0xf8, 0x39],
        mask: (vec![0xc0], 3),
        either: Either::Number(7),
        list: vec![1, 2, 3],
        maybe: None,
    }
}

#[test]
fn a_value_is_written_with_its_members_in_their_order_and_read_back() {
    let written = sample().to_tree();
    assert_eq!(
        written.to_string(),
        r#"{"count":18446744073709551615,"offset":-8,"flag":true,"kind":"5gs-services-not-allowed","name":"C0","payload":"c0ff","fixed":"02f839","mask":{"value":"c0","length":3},"either":{"number":7},"list":[1,2,3]}"#
    );
    assert_eq!(tree::from_value::<Sample>(&written), Ok(sample()));
    // A name however it is written, octets in either case, a member that is null, a
    // string of bits as its octets alone, an alternative without content.
    let other = tree!({
        "Count": 0, "OFFSET": 7, "flag": false, "kind": "PLMN not allowed", "name": "",
        "payload": "C0FF", "fixed": "02F839", "mask": "c0", "either": "Nothing", "list": [],
        "maybe": null,
    });
    let read: Sample = tree::from_value(&other).unwrap();
    assert_eq!((read.count, read.offset, read.kind), (0, 7, 0));
    assert_eq!(
        (read.payload, read.fixed),
        (vec![0xc0, 0xff], [0x02, 0xf8, 0x39])
    );
    assert_eq!(
        (read.mask, read.either, read.maybe),
        ((vec![0xc0], 8), Either::Nothing, None)
    );
    let mut with = written.clone();
    with["maybe"] = tree!(255);
    assert_eq!(tree::from_value::<Sample>(&with).unwrap().maybe, Some(255));
}

#[test]
fn a_refusal_says_the_member_and_why() {
    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut tree = sample().to_tree();
        edit(&mut tree);
        let error = tree::from_value::<Sample>(&tree).unwrap_err();
        assert_eq!(error.type_name(), Some("Sample"));
        (
            error.kind(),
            error.at().to_string(),
            error.reason().to_string(),
        )
    };
    let value = |at: &str, why: &str| (ErrorKind::Value, at.to_string(), why.to_string());
    // One spelling for each plain value.
    assert_eq!(
        refused(&|tree| tree["count"] = tree!("7")),
        value(
            "/count",
            "expected a number from 0 to 18446744073709551615, found \"7\""
        )
    );
    assert_eq!(
        refused(&|tree| tree["count"] = tree!(1.0)),
        value(
            "/count",
            "expected a number from 0 to 18446744073709551615, found 1.0"
        )
    );
    assert_eq!(
        refused(&|tree| tree["count"] = tree!(-1)),
        value(
            "/count",
            "expected a number from 0 to 18446744073709551615, found -1"
        )
    );
    assert_eq!(
        refused(&|tree| tree["offset"] = tree!(8)),
        value("/offset", "expected a number from -8 to 7, found 8")
    );
    assert_eq!(
        refused(&|tree| tree["flag"] = tree!("true")),
        value("/flag", "expected true or false, found \"true\"")
    );
    assert_eq!(
        refused(&|tree| tree["payload"] = tree!("0xc0ff")),
        value(
            "/payload",
            "expected octets of two hexadecimal digits each, found \"0xc0ff\""
        )
    );
    assert_eq!(
        refused(&|tree| tree["payload"] = tree!([192, 255])),
        value(
            "/payload",
            "expected octets of two hexadecimal digits each, found a list"
        )
    );
    assert_eq!(
        refused(&|tree| tree["fixed"] = tree!("02f8")),
        value("/fixed", "expected 3 octets, found 2")
    );
    assert_eq!(
        refused(&|tree| tree["kind"] = tree!("congestio")),
        value(
            "/kind",
            "unknown name \"congestio\", expected one of plmn-not-allowed, congestion, 5gs-services-not-allowed"
        )
    );
    assert_eq!(
        refused(&|tree| tree["kind"] = tree!(1)),
        value("/kind", "expected a name, found 1")
    );
    // `false` is a name only where the type has it
    assert_eq!(
        refused(&|tree| tree["kind"] = tree!(false)),
        value("/kind", "expected a name, found false")
    );
    // A string of bits has the octets of its length, and zero bits after it.
    assert_eq!(
        refused(&|tree| tree["mask"] = tree!({"value": "c0", "length": 9})),
        value("/mask", "expected 2 octets for 9 bits, found 1")
    );
    assert_eq!(
        refused(&|tree| tree["mask"] = tree!({"value": "c1", "length": 3})),
        value("/mask", "expected zeros after bit 3")
    );
    // The four bits after 12, whichever of them is set
    for last in ["fff8", "ffe2"] {
        assert_eq!(
            refused(&|tree| tree["mask"] = tree!({"value": last, "length": 12})),
            value("/mask", "expected zeros after bit 12"),
            "{last}"
        );
    }
    // Where in a list, and in an alternative.
    assert_eq!(
        refused(&|tree| tree["list"] = tree!([1, 256, 3])),
        value("/list/1", "expected a number from 0 to 255, found 256")
    );
    assert_eq!(
        refused(&|tree| tree["either"] = tree!({"number": 10})),
        value("/either/number", "expected a number from 0 to 9, found 10")
    );
    assert_eq!(
        refused(&|tree| tree["either"] = tree!({"number": 1, "other": 2})),
        value(
            "/either",
            "expected an object with one member, found 2 members"
        )
    );
    // A member that the type has not, one that is missing, one that is there twice.
    let (kind, at, why) = refused(&|tree| tree["cuont"] = tree!(1));
    assert_eq!((kind, at.as_str()), (ErrorKind::NoSuchMember, ""));
    assert!(
        why.starts_with("unknown member \"cuont\", expected one of count, offset, "),
        "{why}"
    );
    assert_eq!(
        refused(&|tree| drop(tree.as_object_mut().unwrap().shift_remove("flag"))),
        (
            ErrorKind::MissingMember,
            "/flag".into(),
            "missing member".into()
        )
    );
    assert_eq!(
        refused(&|tree| tree["FLAG"] = tree!(true)),
        value("", "duplicate member \"flag\"")
    );
    let (_, _, why) = refused(&|tree| *tree = tree!([1, 2]));
    assert_eq!(why, "expected an object, found a list");
    let (_, _, why) = refused(&|tree| tree["either"] = tree!(7));
    assert_eq!(why, "expected an object with one member, found 7");
    // A long text is cut.
    let (_, _, why) = refused(&|tree| tree["count"] = tree!("x".repeat(100)));
    assert_eq!(
        why,
        format!(
            "expected a number from 0 to 18446744073709551615, found \"{}…",
            "x".repeat(39)
        )
    );
}

/// A refusal of a misspelled name of an ENUMERATED listed every name of its 68: a type of
/// more than 12 names says the nearest of them, or its first, and the count.
#[test]
fn a_name_that_a_type_has_not_is_refused_with_the_nearest_of_many() {
    use oxirush_utils::tree::{Reading, Refused, Tree, Value, nearest};

    struct Many(usize);
    const NAMES: [&str; 14] = [
        "unspecified",
        "user-inactivity",
        "radio-connection-with-ue-lost",
        "interaction-with-other-procedure",
        "unknown-PDU-session-ID",
        "handover-cancelled",
        "partial-handover",
        "cell-not-available",
        "radio-resources-not-available",
        "ue-in-rrc-inactive-state-not-reachable",
        "redirection",
        "resources-not-available",
        "unknown-local-UE-NGAP-ID",
        "inconsistent-remote-UE-NGAP-ID",
    ];
    impl Tree for Many {
        const NAME: &'static str = "CauseRadioNetwork";
        fn to_tree(&self) -> Value {
            oxirush_utils::tree::text(NAMES[self.0])
        }
        fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
            reading.named(value, &NAMES).map(Many)
        }
    }
    let refused = |name: &str| {
        oxirush_utils::tree::from_value::<Many>(&Value::String(name.to_string().into()))
            .err()
            .unwrap()
            .to_string()
    };
    assert_eq!(
        refused("user-inactive"),
        "invalid CauseRadioNetwork: unknown name \"user-inactive\", expected one of 14, such as user-inactivity"
    );
    assert_eq!(
        refused("resource-not-available"),
        "invalid CauseRadioNetwork: unknown name \"resource-not-available\", expected one of 14, such as resources-not-available, radio-resources-not-available"
    );
    assert_eq!(
        refused("x"),
        "invalid CauseRadioNetwork: unknown name \"x\", expected one of unspecified, user-inactivity, radio-connection-with-ue-lost, interaction-with-other-procedure, unknown-PDU-session-ID, handover-cancelled, partial-handover, cell-not-available and 6 more"
    );
    assert_eq!(nearest(&NAMES, "partial handover", 3), ["partial-handover"]);
}

/// A value that is `null`, as the NULL of ASN.1 is written, is read from `null` alone.
#[test]
fn a_null_is_read_from_null_alone() {
    #[derive(Debug, PartialEq)]
    struct Nothing;
    impl Tree for Nothing {
        const NAME: &'static str = "Nothing";
        fn to_tree(&self) -> Value {
            Value::Null
        }
        fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
            reading.null(value).map(|()| Nothing)
        }
    }
    assert_eq!(tree::from_value::<Nothing>(&Value::Null).unwrap(), Nothing);
    for written in [tree!(0), tree!(false), tree!({}), tree!("null")] {
        let error = tree::from_value::<Nothing>(&written).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Value, "{written}");
        assert!(error.reason().contains("expected null"), "{error}");
    }
}

/// A name is near another by the letters that are added, taken out or changed: three
/// taken out of a name of six are too many.
#[test]
fn letters_taken_out_at_the_start_count_as_edits() {
    assert_eq!(tree::nearest(&["abc"], "xxabc", 1), ["abc"]);
    assert!(tree::nearest(&["abc"], "xxxabc", 1).is_empty());
}

/// A member is read by its name: a type that reads one that it does not list is wrong,
/// and is told so at once, where a position would have read another member.
#[test]
#[should_panic(expected = "a member that its type lists")]
fn a_type_that_reads_a_member_that_it_does_not_list_is_told_so() {
    struct Misread;
    impl Tree for Misread {
        const NAME: &'static str = "Misread";
        fn to_tree(&self) -> Value {
            Members::new().finish()
        }
        fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
            let of = reading.members(value, &["sst", "sd"])?;
            reading.optional(&of, "st", |_, _| Ok(()))?;
            Ok(Self)
        }
    }
    let _ = tree::from_value::<Misread>(&tree!({"sst": 1}));
}

#[test]
fn a_tree_is_read_with_a_function_as_a_value_of_a_type_of_a_name() {
    let read = |value: &Value| {
        tree::read(value, "Timer", |value, reading| {
            let of = reading.members(value, &["seconds"])?;
            reading.member(&of, "seconds", |value, reading| {
                reading.unsigned(value, 0, 59)
            })
        })
    };
    assert_eq!(read(&tree!({"seconds": 7})), Ok(7));
    let refused = read(&tree!({"seconds": 60})).unwrap_err();
    assert_eq!(
        refused.to_string(),
        tree::from_value::<Seconds>(&tree!({"seconds": 60}))
            .unwrap_err()
            .to_string()
    );
}

/// A type that reads what the function of the test above reads.
#[derive(Debug)]
struct Seconds;

impl Tree for Seconds {
    const NAME: &'static str = "Timer";

    fn to_tree(&self) -> Value {
        Value::Null
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        let of = reading.members(value, &["seconds"])?;
        reading.member(&of, "seconds", |value, reading| {
            reading.unsigned(value, 0, 59)
        })?;
        Ok(Self)
    }
}

#[test]
fn octets_of_a_size_that_no_type_says_are_read_as_an_array_of_it() {
    let read = |value: &Value, size| {
        tree::read(value, "Octets", |value, reading| {
            reading.octets_sized(value, size)
        })
    };
    assert_eq!(read(&tree!("02f839"), 3), Ok(vec![0x02, 0xf8, 0x39]));
    let refused = read(&tree!("02f8"), 3).unwrap_err();
    assert_eq!(refused.kind(), ErrorKind::Value);
    assert_eq!(
        refused.to_string(),
        "invalid Octets: expected 3 octets, found 2"
    );
    // As an array of three octets refuses them.
    let array = tree::read(&tree!("02f8"), "Octets", |value, reading| {
        reading.octet_array::<3>(value)
    });
    assert_eq!(array.unwrap_err(), refused);
}
