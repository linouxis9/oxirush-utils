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

//! The accessors that `bits!` writes over the octets of a value, and the forms of
//! `named_values!`, as a protocol's crate writes them.

#![cfg(feature = "fields")]

use oxirush_utils::fields::{Narrowable, Octets, OutOfRange};
use oxirush_utils::{bits, named_values};

/// A protocol's row of a field: what `row!` writes.
#[derive(Debug, PartialEq, Eq)]
struct Row {
    ident: &'static str,
    name: &'static str,
    octet: usize,
    low: u8,
    width: u8,
    second: Option<(usize, u8, u8)>,
    values: Option<&'static [(u8, &'static str)]>,
}

macro_rules! row {
    ($field:ident, $name:literal, $octet:literal, $low:literal, $width:tt, [$($octet2:literal $low2:literal $width2:tt)?], [$($kind:ident)?]) => {
        Row {
            ident: stringify!($field),
            name: $name,
            octet: $octet,
            low: $low,
            width: $width,
            second: row!(@second $($octet2 $low2 $width2)?),
            values: row!(@values $($kind)?),
        }
    };
    (@second) => { None };
    (@second $octet:literal $low:literal $width:tt) => { Some(($octet, $low, $width)) };
    (@values) => { None };
    (@values $kind:ident) => { Some(<$kind>::NAMES) };
}

named_values! {
    /// The type of a registration, whose other values are read as the first.
    pub enum Kind "Table 1" bits 3 others as 1 {
        1 Initial "initial registration" tree "initial-registration",
        2 Mobility "mobility registration updating" tree "mobility-registration-updating",
    }

    /// A value of two bits, two of whose values are read as another.
    pub enum Level "Table 2" bits 2 read [2 ..= 3 as 1] {
        0 Low "low",
        1 High "high",
    }
}

/// A value of one octet: a flag, a value of a table and a spare bit.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct OneOctet(u8);

bits! {
    over [Row, row]
    impl OneOctet (0) "1.1" octets 1 {
        follow "Follow-on request pending": 0 4 1,
        kind "Registration type": 0 1 3 as Kind,
    }
}

/// A value of octets that it may borrow: a number of two parts and a number in a
/// second octet.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Several<'a>(Octets<'a>);

bits! {
    over [Row, row]
    impl Several<'_> (0) "1.2" octets 3 {
        split "Split": 0 1 4 + 1 5 4,
        count "Count": 2 1 3,
    }
}

#[test]
fn accessors_over_one_octet() {
    let mut value = OneOctet(0b1010);
    assert!(value.follow());
    assert_eq!(value.kind(), Kind::Mobility);
    assert_eq!(value.kind_raw(), 2);
    value.set_follow(false).set_kind(Kind::Initial).unwrap();
    assert_eq!(value.0, 0b0001);
    // A value of the table that the bits do not hold is refused, and nothing is written
    let refused = value.set_kind(Kind::Other(8)).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid Registration type: expected at most 7, found 8"
    );
    assert_eq!(value.0, 0b0001);
    value.set_kind(Kind::Other(7)).unwrap();
    assert_eq!(value.0, 0b0111);
    // The setter of bits writes those that the field has
    value.set_kind_raw(0xf9);
    assert_eq!(value.0, 0b0001, "only the bits of the field are written");
    assert_eq!(OneOctet::MASKS, [0b1111]);
    assert!(value.spare_bits_are_zero());
    assert!(!OneOctet(0x80).spare_bits_are_zero());
    assert_eq!(OneOctet::FIELDS.len(), 2);
    assert_eq!(
        OneOctet::FIELDS[1],
        Row {
            ident: "kind",
            name: "Registration type",
            octet: 0,
            low: 1,
            width: 3,
            second: None,
            values: Some(Kind::NAMES)
        }
    );
    assert_eq!(OneOctet::LAYOUT.bits.len(), 2);
}

#[test]
fn a_layout_is_compared_with_its_figure() {
    use oxirush_utils::fields::FigureCell;
    let cell = |octet, name: &str, bit, width| FigureCell {
        octet,
        name: name.into(),
        bit,
        width,
    };
    let figure = [
        cell(0, "Follow-on request pending", 4, 1),
        cell(0, "Registration type", 1, 3),
    ];
    assert!(OneOctet::LAYOUT.differences(&figure).is_empty());
    let moved = [
        cell(0, "Follow-on request pending", 5, 1),
        cell(0, "registration type", 1, 3),
    ];
    assert_eq!(
        OneOctet::LAYOUT.differences(&moved),
        [
            "Follow-on request pending is at octet 0, bit 4, 1 bits, where the figure has octet 0, bit 5, 1 bits"
        ]
    );
    let more = [cell(0, "Registration type", 1, 3), cell(0, "Spare", 5, 4)];
    assert_eq!(
        OneOctet::LAYOUT.differences(&more),
        [
            "Spare (octet 0, bit 5, 4 bits) is not laid out",
            "Follow-on request pending (octet 0, bit 4, 1 bits) is not in the figure"
        ]
    );
}

#[test]
fn accessors_over_octets() {
    // An absent octet reads 0, and a setter adds octets of 0 up to its own
    let mut value = Several(Octets::from([0x0a]));
    assert_eq!(value.split(), 0xa0);
    assert_eq!(value.count(), 0);
    value.set_count(5).unwrap();
    assert_eq!(&*value.0, [0x0a, 0x00, 0x05]);
    value.set_split(0x3c).unwrap();
    assert_eq!(&*value.0, [0x03, 0xc0, 0x05]);
    // A number that the bits do not hold is refused, the most that they hold is written
    assert_eq!(
        value.set_count(8).unwrap_err(),
        OutOfRange {
            field: "Count",
            value: 8,
            max: 7
        }
    );
    assert_eq!(value.set_split(0x100).unwrap_err().max, 0xff);
    value.set_split(0xff).unwrap();
    assert_eq!(&*value.0, [0x0f, 0xf0, 0x05]);
    value.set_split(0x3c).unwrap();
    value.set_count_raw(0x0d);
    assert_eq!(
        &*value.0,
        [0x03, 0xc0, 0x05],
        "the bits of the field are written"
    );
    assert_eq!(value.split_raw(), 0x3c);
    assert_eq!(Several::FIELDS[0].second, Some((1, 5, 4)));
    assert_eq!(Several::MASKS, [0x0f, 0xf0, 0x07]);
    assert_eq!(
        Several::LAYOUT.bits.len(),
        3,
        "a field of two parts has a cell for each"
    );
    assert!(!Several(Octets::from([0x10])).spare_bits_are_zero());
    // The getters read octets that the value borrows
    let received = [0x03, 0xc0, 0x05];
    let borrowed = Several(Octets::from(&received[..]));
    assert_eq!((borrowed.split(), borrowed.count()), (0x3c, 5));
}

#[test]
fn named_values_with_tree_names_and_others() {
    assert_eq!(Kind::Initial.name(), Some("initial registration"));
    assert_eq!(Kind::Initial.tree_name(), Some("initial-registration"));
    assert_eq!(Kind::from_value(7).effective(), Kind::Initial);
    assert_eq!(Kind::from_value(2).effective(), Kind::Mobility);
    assert_eq!(Kind::OTHERS_AS, Some(1));
    assert_eq!(Level::from_value(3).effective(), Level::High);
    assert_eq!(Level::OTHERS_AS, None);
    assert_eq!(<Kind as Narrowable>::from_value(2), Kind::Mobility);
    assert_eq!(Kind::named(2), Some(Kind::Mobility));
    assert_eq!(Kind::named(7), None, "a value that the table does not name");
    assert_eq!(Kind::from_value(7), Kind::Other(7));
}

#[cfg(feature = "tree")]
#[test]
fn a_tree_name_is_what_the_tree_writes_and_reads() {
    use oxirush_utils::fields::FieldTree;
    use oxirush_utils::tree;
    assert_eq!(
        FieldTree::to_tree(&Kind::Mobility),
        tree!("mobility-registration-updating")
    );
    let read = tree::read(
        &tree!("Initial Registration"),
        "Kind",
        <Kind as FieldTree>::from_tree,
    );
    assert_eq!(read.ok(), Some(Kind::Initial));
}

/// The macros name what they write by absolute paths: a crate's own `Result` of one
/// parameter, in scope where they expand, changes nothing.
/// A table of the crate alone.
mod private {
    oxirush_utils::named_values! {
        /// A table that its crate keeps to itself.
        pub(crate) enum Hidden "Table 4" bits 1 {
            1 One "one",
        }
    }

    #[test]
    fn a_table_takes_its_visibility() {
        assert_eq!(Hidden::named(1), Some(Hidden::One));
    }
}

mod shadowed {
    #[allow(dead_code)]
    type Result<T> = core::result::Result<T, ()>;

    oxirush_utils::named_values! {
        /// A table of one value.
        pub enum One "Table 3" bits 1 {
            0 Zero "zero",
        }
    }

    #[test]
    fn the_macros_expand_beside_a_result_of_one_parameter() {
        assert_eq!(One::from_value(0).name(), Some("zero"));
    }
}

/// The field kinds read their octets in place, from the octets of the value, and
/// `into_owned()` gives the same field, which outlives them, under its `Owned` alias.
mod borrowed {
    use oxirush_utils::fields::{
        Borrowing, Copying, Counted, Extra, Field, IntoOwned, List, Lv8, Octets, OwnedLv8,
        OwnedOctets, OwnedTextLv16, TextLv16,
    };

    #[test]
    fn a_kind_borrows_what_it_reads_and_its_owned_form_outlives_it() {
        let received = vec![3, b'a', b'b', b'c', 0, 2, b'h', b'i', 0xff];
        let mut rest = &received[..];
        let label = Lv8::read(&mut rest).unwrap();
        let text = TextLv16::read(&mut rest).unwrap();
        assert!(label.0.is_borrowed() && text.0.is_borrowed());
        assert_eq!(rest, [0xff]);
        let kept: (OwnedLv8, OwnedTextLv16) = (label.into_owned(), text.into_owned());
        drop(received);
        assert!(!kept.0.0.is_borrowed());
        assert_eq!((&kept.0.0[..], &kept.1.0[..]), (&b"abc"[..], &b"hi"[..]));
    }

    #[test]
    fn a_kind_read_by_copying_borrows_nothing() {
        let received = vec![3, b'a', b'b', b'c', 2, 1, 7, 2, 8, 9];
        let mut rest = &received[..];
        let label: OwnedLv8 = Lv8::read_with::<Copying>(&mut rest).unwrap();
        let counted: Counted<OwnedLv8> = Counted::read_with::<Copying>(&mut rest).unwrap();
        assert!(rest.is_empty());
        drop(received);
        assert!(!label.0.is_borrowed() && counted.0.iter().all(|label| !label.0.is_borrowed()));
        assert_eq!(
            (&label.0[..], &counted.0[1].0[..]),
            (&b"abc"[..], &[8, 9][..])
        );
        // Borrowing reads as `read` does
        let received = [1, 5];
        assert!(
            Lv8::read_with::<Borrowing>(&mut &received[..])
                .unwrap()
                .0
                .is_borrowed()
        );
    }

    #[test]
    fn a_list_of_kinds_and_the_containers_make_each_owned() {
        let received = vec![2, 1, 7, 2, 8, 9];
        let counted = Counted::<Lv8>::read(&mut &received[..]).unwrap();
        assert!(counted.0.iter().all(|label| label.0.is_borrowed()));
        let kept = (
            counted.into_owned(),
            Some(Octets::from(&received[..2])).into_owned(),
            Box::new(Octets::from(&received[2..])).into_owned(),
            List::from([Octets::from(&received[..1])]).into_owned(),
        );
        drop(received);
        assert_eq!(kept.0.0.len(), 2);
        assert_eq!(kept.0.0[1].0, [8, 9]);
        let octets: &OwnedOctets = kept.1.as_ref().unwrap();
        assert_eq!(
            (&octets[..], &kept.2[..], &kept.3[0][..]),
            (&[2, 1][..], &[7, 2, 8, 9][..], &[2][..])
        );
        assert_eq!(Extra::default().into_owned(), Extra::EMPTY);
    }
}

/// A width of 32 bits or more holds every value.
#[test]
fn every_value_fits_in_32_bits() {
    for width in [32, 33, u32::MAX] {
        assert_eq!(OutOfRange::check("Field", u32::MAX, width), Ok(()));
    }
    let error = OutOfRange::check("Field", u32::MAX, 31).unwrap_err();
    assert_eq!(error.max, u32::MAX >> 1);
    assert!(OutOfRange::check("Field", 1, 0).is_err());
}

/// The storage of `bits!` can be an array. A field reads and writes its octet.
#[test]
fn an_array_of_octets_holds_bit_fields() {
    #[derive(Debug, Default, PartialEq, Eq)]
    struct Pair([u8; 2]);
    bits! {
        impl Pair (0) "1.2.3" octets 2 { first "First": 0 8 1, last "Last": 1 1 7 }
    }
    let mut pair = Pair::default();
    pair.set_first(true).set_last(0x7f).unwrap();
    assert_eq!(pair, Pair([0x80, 0x7f]));
    assert!(pair.first() && pair.last() == 0x7f && pair.spare_bits_are_zero());
}

/// A value of octets or of a text is created from what a program has: borrowed or owned.
#[test]
fn values_are_created_from_octets_and_from_text() {
    use oxirush_utils::fields::{
        Fqdn, Lv8, Lv16, Rest, SecretLv8, SecretRest, SecretTextLv8, Text, TextLv8, TextLv16,
    };

    let octets = [1, 2];
    assert_eq!(Lv8::from(&octets[..]), Lv8::from(octets.to_vec()));
    assert_eq!(Lv16::from(&octets[..]), Lv16::from(octets.to_vec()));
    assert_eq!(Rest::from(&octets[..]), Rest::from(octets.to_vec()));
    assert_eq!(
        SecretLv8::from(&octets[..]),
        SecretLv8::from(octets.to_vec())
    );
    assert_eq!(
        SecretRest::from(&octets[..]),
        SecretRest::from(octets.to_vec())
    );
    let name = format!("smf-{}", 1);
    assert_eq!(Text::from(name.as_str()), Text::from(name.clone()));
    assert_eq!(TextLv8::from(name.as_str()), TextLv8::from(name.clone()));
    assert_eq!(TextLv16::from(name.as_str()), TextLv16::from(name.clone()));
    let secret = SecretTextLv8::from(name.clone());
    assert_eq!(secret, SecretTextLv8::from(name.as_str()));
    assert_eq!(secret.text(), Some("smf-1"));
    assert_eq!(SecretTextLv8::from(name.as_str()).text(), Some(&*name));
    assert_eq!(Fqdn::new("smf.set").unwrap().name().unwrap(), "smf.set");
    assert_eq!(
        Fqdn::new("smf..set").unwrap_err().to_string(),
        "invalid domain-name: expected a name of at most 253 octets, with labels of 1 to 63 octets"
    );
}

/// TS 23.003 clauses 9 and 9A count the length octet of every label.
#[test]
fn a_full_apn_has_two_valid_identifiers() {
    use oxirush_utils::fields::{fqdn_broken, fqdn_of, is_full_apn};
    let full = |name: &str| {
        let labels = fqdn_of(name).unwrap();
        assert_eq!(fqdn_broken(&labels), None);
        is_full_apn(&labels)
    };
    for name in [
        "internet.mnc093.mcc208.gprs",
        "i-ms.network.OPERATOR.example.GPRS",
        "ims.nid000007ed9d5.mnc093.mcc208.gprs",
    ] {
        assert!(full(name), "{name}");
    }
    for name in [
        "bad_label.mnc093.mcc208.gprs",
        "ims.-bad.example.gprs",
        "bad-.operator.example.gprs",
        "Racetrack.operator.example.gprs",
        "LAC.operator.example.gprs",
        "sgsn-x.operator.example.gprs",
        "rNc42.operator.example.gprs",
        "ims.GPRS.operator.example.gprs",
        "mnc093.mcc208.gprs",
        "internet",
    ] {
        assert!(!full(name), "{name}");
    }
    for (length, valid) in [(62, true), (63, false)] {
        let network = "a".repeat(length);
        assert_eq!(full(&format!("{network}.a.b.gprs")), valid);
        assert_eq!(
            full(&format!("{network}.nid000007ed9d5.mnc093.mcc208.gprs")),
            valid
        );
    }
    for (length, valid) in [(29, true), (30, false)] {
        let name = format!("{}.{}.b.gprs", "a".repeat(62), "b".repeat(length));
        assert_eq!(fqdn_of(&name).unwrap().len(), length + 71);
        assert_eq!(full(&name), valid);
    }
}

/// A two-digit MNC needs its leading zero in the default Operator
/// Identifier (TS 23.003 clause 9.1.2).
#[test]
fn the_numeric_operator_codes_have_three_digits_each() {
    use oxirush_utils::fields::{apn_network, check_apn, check_full_apn, fqdn_of, is_full_apn};
    let service = fqdn_of("ims").unwrap();
    for name in [
        "ims.mnc093.mcc208.gprs",
        "ims.operator.example.gprs",
        "ims.mnc-lab.mcc-office.gprs",
        "ims.nid000007ed9d5.MNC093.mcc208.GPRS",
    ] {
        let wire = fqdn_of(name).unwrap();
        assert!(is_full_apn(&wire), "{name}");
        assert_eq!(apn_network(&wire).unwrap(), service);
    }
    for name in [
        "ims.mnc93.mcc208.gprs",
        "ims.mnc093.mcc20.gprs",
        "ims.mnc0093.mcc208.gprs",
        "ims.MNC093.MCC0208.GPRS",
        "ims.nid000007ed9d5.mnc93.mcc208.gprs",
    ] {
        let wire = fqdn_of(name).unwrap();
        assert!(!is_full_apn(&wire), "{name}");
        let reason = check_apn(&wire).unwrap_err();
        assert_eq!(reason, check_full_apn(&wire).unwrap_err());
        assert_eq!(reason, apn_network(&wire).unwrap_err());
        assert!(reason.contains("three digits"), "{reason}");
    }
}

#[test]
fn the_apn_network_borrows_the_service_labels_only() {
    use oxirush_utils::fields::{apn_network, check_apn, fqdn_of};

    for (name, network) in [
        ("ims", "ims"),
        ("Data.Public", "Data.Public"),
        ("ims.lab.mnc093.mcc208.gprs", "ims.lab"),
        ("Data.lab.operator.example.GPRS", "Data.lab"),
        ("ims.lab.NID000007ed9d5.MNC093.MCC208.GPRS", "ims.lab"),
        (
            "ims.nid000007ed9d5.operator.example.gprs",
            "ims.nid000007ed9d5",
        ),
        ("ims.nid123.mnc093.mcc208.gprs", "ims.nid123"),
    ] {
        let labels = fqdn_of(name).unwrap();
        let borrowed = apn_network(&labels).unwrap();
        assert_eq!(borrowed, fqdn_of(network).unwrap(), "{name}");
        assert_eq!(borrowed.as_ptr(), labels.as_ptr());
    }
    for invalid in [
        vec![2, b'x'],
        fqdn_of("x.-bad.example.gprs").unwrap(),
        fqdn_of(&"a".repeat(63)).unwrap(),
    ] {
        assert_eq!(
            apn_network(&invalid).unwrap_err(),
            check_apn(&invalid).unwrap_err()
        );
    }
}

#[test]
fn an_apn_can_omit_its_operator_on_some_interfaces() {
    use oxirush_utils::fields::{check_apn, check_full_apn, fqdn_name, fqdn_of};
    let missing = "no Operator Identifier in the APN/DNN, such as mnc001.mcc001.gprs";
    for name in ["internet", "a.b", &"a".repeat(62)] {
        let labels = fqdn_of(name).unwrap();
        assert_eq!(check_apn(&labels), Ok(()));
        assert_eq!(check_full_apn(&labels), Err(missing));
        assert_eq!(fqdn_name(&labels).as_deref(), Some(name));
    }
    for name in ["ims.mnc093.mcc208.gprs", "data.network.example.gprs"] {
        let labels = fqdn_of(name).unwrap();
        assert_eq!(check_apn(&labels), Ok(()));
        assert_eq!(check_full_apn(&labels), Ok(()));
    }
    for name in [
        "rAc1",
        "gprs",
        "a-b.gprs",
        "*.example",
        "a_b",
        &"x".repeat(63),
    ] {
        assert!(check_apn(&fqdn_of(name).unwrap()).is_err(), "{name}");
    }
    let labels = fqdn_of("bad_label.mnc093.mcc208.gprs").unwrap();
    assert_ne!(check_full_apn(&labels).unwrap_err(), missing);
    for malformed in [
        &[][..],
        &[0],
        &[2, b'x'],
        &[1, b'a', 0],
        &[64],
        b"ims.example.com",
    ] {
        assert!(check_apn(malformed).is_err());
        assert!(check_full_apn(malformed).is_err());
        assert_eq!(fqdn_name(malformed), None);
    }
}
