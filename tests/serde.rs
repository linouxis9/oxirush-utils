//! `Serialize` and `Deserialize` through the tree: the same form in JSON and in another
//! format that describes itself.

use oxirush_utils::tree::{self, Members, Reading, Refused, Tree, Value};
use serde_json::json;

#[derive(Debug, PartialEq)]
struct Slice {
    sst: u8,
    sd: Option<[u8; 3]>,
}

impl Tree for Slice {
    const NAME: &'static str = "S-NSSAI";

    fn to_tree(&self) -> Value {
        let mut members = Members::new();
        members.put("sst", tree::unsigned(self.sst.into()));
        members.put_optional("sd", self.sd.map(|sd| tree::octets(&sd)));
        members.finish()
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        let of = reading.members(value, &["sst", "sd"])?;
        Ok(Self {
            sst: reading.member(&of, "sst", |value, reading| reading.unsigned(value, 0, 255))?
                as u8,
            sd: reading.optional(&of, "sd", |value, reading| reading.octet_array(value))?,
        })
    }
}

#[derive(Debug, PartialEq)]
struct Request {
    slices: Vec<Slice>,
    cause: String,
}

impl Tree for Request {
    const NAME: &'static str = "Request";

    fn to_tree(&self) -> Value {
        let mut members = Members::new();
        // Not the order of the alphabet: that of the type.
        members.put(
            "slices",
            self.slices.iter().map(Tree::to_tree).collect::<Value>(),
        );
        members.put("cause", tree::text(self.cause.clone()));
        members.finish()
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        let of = reading.members(value, &["slices", "cause"])?;
        Ok(Self {
            slices: reading.member(&of, "slices", |value, reading| {
                reading.list(value, Slice::from_tree)
            })?,
            cause: reading
                .member(&of, "cause", |value, reading| reading.text(value))?
                .into(),
        })
    }
}

oxirush_utils::impl_serde!(Slice, Request);

/// A name that borrows its text, as the bindings of a protocol borrow their octets: a
/// value of any lifetime is deserialized, which owns its text.
#[derive(Debug, PartialEq)]
struct Name<'a>(std::borrow::Cow<'a, str>);

impl Tree for Name<'_> {
    const NAME: &'static str = "Name";

    fn to_tree(&self) -> Value {
        tree::text(self.0.to_string())
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        Ok(Self(reading.text(value)?.to_string().into()))
    }
}

oxirush_utils::impl_serde!(Name<'a>);

#[test]
fn a_type_with_a_lifetime_is_written_and_read_through_its_tree() {
    let text = String::from("gnb-1");
    let name = Name(text.as_str().into());
    let written = serde_json::to_string(&name).unwrap();
    assert_eq!(written, r#""gnb-1""#);
    let read: Name<'static> = serde_json::from_str(&written).unwrap();
    assert_eq!(read, name);
}

fn request() -> Request {
    Request {
        slices: vec![
            Slice { sst: 1, sd: None },
            Slice {
                sst: 2,
                sd: Some([0, 0, 0xff]),
            },
        ],
        cause: "congestion".into(),
    }
}

#[test]
fn json_carries_the_tree() {
    let text = serde_json::to_string(&request()).unwrap();
    assert_eq!(
        text,
        r#"{"slices":[{"sst":1},{"sst":2,"sd":"0000ff"}],"cause":"congestion"}"#
    );
    assert_eq!(serde_json::from_str::<Request>(&text).unwrap(), request());
    assert_eq!(
        Value::from(serde_json::to_value(request()).unwrap()),
        request().to_tree()
    );
    let read: Request =
        serde_json::from_value(json!({"Cause": "x", "SLICES": [{"SD": "0000FF", "sst": 9}]}))
            .unwrap();
    assert_eq!(
        read.slices,
        [Slice {
            sst: 9,
            sd: Some([0, 0, 0xff])
        }]
    );
}

/// YAML is what a scenario is written in: it has the same members in the same order,
/// octets as the same text, and the refusals of the tree.
#[test]
fn yaml_carries_the_same_tree() {
    let text = serde_norway::to_string(&request()).unwrap();
    assert_eq!(
        text,
        "slices:\n- sst: 1\n- sst: 2\n  sd: 0000ff\ncause: congestion\n"
    );
    assert_eq!(serde_norway::from_str::<Request>(&text).unwrap(), request());
    // A number may be written in hexadecimal in YAML, which reads it as a number.
    let read: Slice = serde_norway::from_str("{SST: 0x10, sd: '0000FF'}").unwrap();
    assert_eq!(
        read,
        Slice {
            sst: 16,
            sd: Some([0, 0, 0xff])
        }
    );
    let error = serde_norway::from_str::<Request>("{slices: [{sst: 256}], cause: x}").unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid Request: expected a number from 0 to 255, found 256 at /slices/0/sst"
    );
    let error = serde_norway::from_str::<Slice>("{sst: 1, sd: 255}").unwrap_err();
    assert!(error.to_string().contains("expected octets"), "{error}");
    let error = serde_json::from_str::<Slice>(r#"{"sst":1,"sd":"0000ff","x":1}"#).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unknown member \"x\", expected one of sst, sd"),
        "{error}"
    );
}

/// `GW-Context-Release-Indication ::= ENUMERATED { true, ... }`, one of the ENUMERATED types
/// of NGAP and S1AP that have a value named `true`.
#[derive(Debug, PartialEq)]
struct Indication(usize);

impl Tree for Indication {
    const NAME: &'static str = "GW-Context-Release-Indication";

    fn to_tree(&self) -> Value {
        tree::text(["true", "false"][self.0])
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        reading.named(value, &["true", "false"]).map(Self)
    }
}

oxirush_utils::impl_serde!(Indication);

/// A YAML author writes the name `true` of an ENUMERATED unquoted, which YAML reads as a
/// boolean, and it was refused: a boolean is the name `true` or `false` of a type that has
/// the name, and nothing else.
#[test]
fn a_boolean_is_the_name_true_or_false_where_the_type_has_it() {
    assert_eq!(
        serde_norway::from_str::<Indication>("true").unwrap(),
        Indication(0)
    );
    assert_eq!(
        serde_norway::from_str::<Indication>("false").unwrap(),
        Indication(1)
    );
    assert_eq!(
        serde_json::from_str::<Indication>("\"true\"").unwrap(),
        Indication(0)
    );
    assert_eq!(serde_norway::to_string(&Indication(0)).unwrap(), "'true'\n");
    // Where the type has no such name, a boolean is no name.
    struct Only;
    impl Tree for Only {
        const NAME: &'static str = "Only";
        fn to_tree(&self) -> Value {
            tree::text("yes")
        }
        fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
            reading.named(value, &["yes"]).map(|_| Only)
        }
    }
    let error = tree::from_value::<Only>(&Value::Bool(true)).err().unwrap();
    assert_eq!(
        error.to_string(),
        "invalid Only: expected a name, found true"
    );
}

/// A key, which a refusal shows nothing of: the error of a tree that wrote a K_gNB in a
/// wrong form showed 16 of its octets.
struct Key([u8; 32]);

impl Tree for Key {
    const NAME: &'static str = "SecurityKey";

    fn to_tree(&self) -> Value {
        tree::octets(&self.0)
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        reading
            .secret(|reading| reading.octet_array(value))
            .map(Self)
    }
}

#[test]
fn a_refusal_of_a_secret_shows_nothing_of_what_is_written() {
    let key = "5a".repeat(32);
    for (written, why) in [
        (
            oxirush_utils::tree!({ "key": key.clone() }),
            "expected octets of two hexadecimal digits each, found an object",
        ),
        (
            Value::String(format!("{key}5").into()),
            "expected octets of two hexadecimal digits each, found a string",
        ),
        (
            Value::String("5a".repeat(31).into()),
            "expected 32 octets, found 31",
        ),
    ] {
        let error = tree::from_value::<Key>(&written).err().unwrap().to_string();
        assert_eq!(error, format!("invalid SecurityKey: {why}"));
    }
    // Outside the secret, a refusal shows what is written.
    let error = tree::from_value::<Slice>(&oxirush_utils::tree!({"sst": "5a5a"})).unwrap_err();
    assert!(error.to_string().contains("found \"5a5a\""), "{error}");
    assert_eq!(
        tree::from_value::<Key>(&Value::String(key.into()))
            .unwrap()
            .0,
        [0x5a; 32]
    );
}

/// A format that writes a value as `deserialize_any` gives it: whole numbers of 128
/// bits, which a tree holds when 64 bits do, and an option as such, as RON writes one.
#[test]
fn a_tree_reads_the_numbers_of_128_bits_and_the_options_of_a_format() {
    use serde_core::Deserialize;
    use serde_core::de::value::{BytesDeserializer, Error};
    use serde_core::de::{IntoDeserializer, Visitor};

    let read = |number: i128| Value::deserialize(number.into_deserializer());
    assert_eq!(read(-5).unwrap(), oxirush_utils::tree!(-5));
    assert_eq!(
        read(u64::MAX.into()).unwrap(),
        oxirush_utils::tree!(u64::MAX)
    );
    for wide in [i128::from(u64::MAX) + 1, i128::from(i64::MIN) - 1] {
        let error: Error = read(wide).unwrap_err();
        assert_eq!(
            error.to_string(),
            "number out of range: expected at most 64 bits"
        );
    }
    let read = |number: u128| Value::deserialize(number.into_deserializer());
    assert_eq!(read(7).unwrap(), oxirush_utils::tree!(7));
    let error: Error = read(u128::from(u64::MAX) + 1).unwrap_err();
    assert_eq!(
        error.to_string(),
        "number out of range: expected at most 64 bits"
    );

    struct Optional(Option<i64>);
    impl<'de> serde_core::Deserializer<'de> for Optional {
        type Error = Error;
        fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
            match self.0 {
                None => visitor.visit_none(),
                Some(number) => visitor.visit_some(number.into_deserializer()),
            }
        }
        serde_core::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes
            byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct map
            struct enum identifier ignored_any
        }
    }
    assert_eq!(Value::deserialize(Optional(None)).unwrap(), Value::Null);
    assert_eq!(
        Value::deserialize(Optional(Some(3))).unwrap(),
        oxirush_utils::tree!(3)
    );
    // What no tree holds is refused, with what a tree is
    let error: Error = Value::deserialize(BytesDeserializer::new(b"ab")).unwrap_err();
    assert!(
        error.to_string().ends_with("expected a JSON value"),
        "{error}"
    );
}

/// An identity is its text in a tree and in serde, and an error has its place.
#[test]
fn an_identity_is_its_text() {
    use oxirush_utils::identity::{
        Guami, Gummei, Guti5g, GutiEps, Imei, Imeisv, Imsi, ImsiSuci, NaiSuci, Plmn,
        RoutingIndicator, STmsi5g, STmsiEps, Supi, Tai5gs, TaiEps,
    };

    fn there_and_back<T>(text: &str)
    where
        T: Tree + PartialEq + std::fmt::Debug + std::str::FromStr<Err: std::fmt::Debug>,
        T: serde_core::Serialize + serde_core::de::DeserializeOwned,
    {
        let value: T = text.parse().unwrap();
        assert_eq!(value.to_tree(), tree::text(text.to_string()));
        assert_eq!(tree::from_value::<T>(&value.to_tree()).unwrap(), value);
        let json = serde_json::to_string(&value).unwrap();
        assert_eq!(json, format!("\"{text}\""));
        assert_eq!(serde_json::from_str::<T>(&json).unwrap(), value);
    }
    there_and_back::<Plmn>("208-93");
    there_and_back::<Imsi>("208930000000001");
    there_and_back::<Imei>("490154203237518");
    there_and_back::<Imeisv>("4901542032375101");
    there_and_back::<Supi>("imsi-208930000000001");
    there_and_back::<RoutingIndicator>("678");
    there_and_back::<ImsiSuci>("suci-0-208-93-0-0-0-0000000001");
    there_and_back::<NaiSuci>("type1.rid678.schid0.useriduser17@example.com");
    there_and_back::<Guami>("208-93-caff81");
    there_and_back::<Gummei>("208-93-000201");
    there_and_back::<Guti5g>("5g-guti-20893caff81deadbeef");
    there_and_back::<GutiEps>("4g-guti-20893000201deadbeef");
    there_and_back::<STmsi5g>("5g-s-tmsi-ff81deadbeef");
    there_and_back::<STmsiEps>("s-tmsi-01deadbeef");
    there_and_back::<Tai5gs>("208-93-000001");
    there_and_back::<TaiEps>("208-93-0001");

    let error = tree::from_value::<Plmn>(&tree::text("208-9")).unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid PLMN: invalid mnc: expected 2 or 3 digits, found 1"
    );
    let error = tree::from_value::<Imsi>(&tree::unsigned(1)).unwrap_err();
    assert_eq!(
        error.to_string(),
        "invalid IMSI: expected a string, found 1"
    );
}

/// The names of the rates keep the two directions apart in a tree and in serde too.
#[test]
fn the_rates_are_an_object() {
    use oxirush_utils::identity::Rates;

    let rates = Rates {
        uplink: 100_000,
        downlink: 200_000,
    };
    let tree = oxirush_utils::tree!({"dl-kbps": 200_000, "ul-kbps": 100_000});
    assert_eq!(rates.to_tree(), tree);
    assert_eq!(tree::from_value(&tree), Ok(rates));
    let json = r#"{"dl-kbps":200000,"ul-kbps":100000}"#;
    assert_eq!(serde_json::to_string(&rates).unwrap(), json);
    assert_eq!(serde_json::from_str::<Rates>(json).unwrap(), rates);
    let one = oxirush_utils::tree!({"dl-kbps": 1});
    let error = tree::from_value::<Rates>(&one).unwrap_err();
    assert_eq!(error.member(), Some("ul-kbps"));
}

/// serde_json gives a number as an object with one member if a crate of the build enables
/// its feature `arbitrary_precision`.
#[test]
fn a_number_of_any_precision_is_a_number() {
    let read = |text: &str| {
        let member = [("$serde_json::private::Number", text)];
        let object = serde_core::de::value::MapDeserializer::new(member.into_iter());
        <Value as serde_core::Deserialize>::deserialize(object)
            .map_err(|error: serde_core::de::value::Error| error.to_string())
    };
    assert_eq!(read("4.50"), Ok(Value::from(4.5)));
    assert_eq!(read("18446744073709551615"), Ok(Value::from(u64::MAX)));
    assert_eq!(read("-3"), Ok(Value::from(-3)));
    assert_eq!(
        read("1e999"),
        Err("number out of range: expected at most 64 bits".into())
    );
}

#[test]
fn the_serde_json_number_object_is_reserved_in_json_and_yaml() {
    let literal = r#"{"$serde_json::private::Number":"4.50"}"#;
    let number = Value::from(4.5);
    assert_eq!(literal.parse::<Value>().unwrap(), number);
    assert_eq!(serde_norway::from_str::<Value>(literal).unwrap(), number);
    let ordinary = r#"{"$serde_json::private::Number":"4.50","x":1}"#;
    assert!(ordinary.parse::<Value>().unwrap().is_object());
    assert!(
        serde_norway::from_str::<Value>(ordinary)
            .unwrap()
            .is_object()
    );

    let large = "18446744073709551616";
    assert_eq!(
        large.parse::<Value>().unwrap(),
        Value::from(18_446_744_073_709_551_616_f64)
    );
    let invalid = r#"{"$serde_json::private::Number":"hello"}"#;
    assert!(invalid.parse::<Value>().is_err());
    assert!(serde_norway::from_str::<Value>(invalid).is_err());
}
