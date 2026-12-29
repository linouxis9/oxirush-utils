# oxirush-utils

[![Crates.io](https://img.shields.io/crates/v/oxirush-utils.svg)](https://crates.io/crates/oxirush-utils)
[![Documentation](https://docs.rs/oxirush-utils/badge.svg)](https://docs.rs/oxirush-utils)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Read and write 4G and 5G identities in Rust. You can also edit message
trees and build binary codecs from tables of information elements.

With a three-digit mobile network code (MNC), NAS and NGAP place the digits
in different orders. Use `to_nas_octets()` for NAS and `to_ap_octets()` for
NGAP or S1AP.

```rust
use oxirush_utils::identity::{Guami, Guti5g, Plmn};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let plmn: Plmn = "310-410".parse()?;
    // The AMF by its region, set and pointer, and a 5G-TMSI
    let guti = Guti5g::new(Guami::new(plmn, 0xca, 0x3fe, 0x01)?, 0xdead_beef);

    assert_eq!(plmn.to_string(), "310-410");
    assert_eq!(plmn.to_nas_octets(), [0x13, 0x00, 0x14]);
    assert_eq!(plmn.to_ap_octets(), [0x13, 0x40, 0x01]);

    // A 5G-GUTI as text and as NAS octets
    assert_eq!(guti.to_string(), "5g-guti-310410caff81deadbeef");
    let octets = [0xf2, 0x13, 0x00, 0x14, 0xca, 0xff, 0x81, 0xde, 0xad, 0xbe, 0xef];
    assert_eq!(guti.to_nas_octets(), octets);
    Ok(())
}
```

- **Identities**: PLMN, IMSI, IMEI, SUCI, GUTI and TAI, as NAS octets and as text. A
  SUPI, a GUAMI and a GUMMEI as text, and a PLMN also as NGAP/S1AP octets.
- **Trees**: messages as JSON, with paths to select and edit values.
- **Codecs**: macros that write the codec of a message from its table of fields.
- `no_std`, no `unsafe`, and no dependency unless you enable a feature.

## Terms

| Term | Meaning |
|------|---------|
| 5GS, EPS | The 5G system and the 4G system |
| PLMN | A mobile network: a country code (MCC) and a network code (MNC) |
| IMSI, SUPI | The permanent identity of a subscriber. The IMSI is the PLMN and the number of the subscriber (MSIN). In 5G, the SUPI is an IMSI or an NAI such as `user@example.com` |
| SUCI | A SUPI as a phone sends it over the radio in 5G. The phone can encrypt it for its home network |
| GUTI | A temporary identity that the network gives to a phone |
| GUAMI, GUMMEI | The identity of an AMF or an MME, the node of the core network that gives the GUTI |
| IMEI, IMEISV | The identity of the phone itself |
| TAI | A tracking area: a group of cells that the network searches to reach a phone |
| S-NSSAI | A network slice: a type (SST) and an optional number (SD) |
| NAS | The protocol between a phone and the core network |
| NGAP, S1AP | The protocols between a base station and the core network, in 5G and 4G |
| IE | An information element: one field of a message |
| TLV | An encoding of IEs as type, length and value |

## Installation

The example above needs no features. The following dependency uses the public
Git branch of the unreleased 0.6 series.

```toml
[dependencies]
oxirush-utils = { git = "https://github.com/linouxis9/oxirush-utils", features = ["tables", "tree"] }
# For the example of a tree in JSON and YAML
serde_json = "1"
serde_norway = "0.9"
```

For local documentation, run `cargo doc --all-features --open` in a checkout.

If a protocol crate already re-exports `identity` or `tree`, use that module.
For a direct dependency, copy the `git` and `rev` of its `oxirush-utils`
dependency. Omitting `rev` can create a second copy with distinct Rust types
even at the same commit. Check with `cargo tree -d`.

| Feature | Adds | Needs |
|---------|------|-------|
| none | PLMN, IMSI, IMEI, IMEISV, GUAMI, GUMMEI, GUTI, TAI | Nothing |
| `alloc` | SUPI, SUCI, TBCD strings, and the NAS octets of an IMSI, IMEI and IMEISV | An allocator |
| `tree` | JSON trees, paths, and serde support | `alloc` |
| `fields` | APN and DNN checks, bit fields and named values | `alloc` |
| `tables` | Macros for messages and grouped IEs | `fields` |
| `idna` | Checks of internationalized realms and usernames | `alloc` |

No feature is enabled by default. The minimum supported Rust version is 1.88.

## Convert an identity

Enable `alloc` for the SUPI and SUCI in this example. Identity constructors
check the format. The number of MNC digits matters.
The networks `208-93` and `208-093` are different.

A tracking area identity can contain a reserved tracking area code (TAC).
Before assigning a TAC, call `TaiEps::is_assignable_tac` or `Tai5gs::is_assignable_tac`.

```rust
use oxirush_utils::identity::{Guami, Guti5g, Imsi, ImsiSuci, Plmn, RoutingIndicator, Supi};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Split an IMSI whose MNC has three digits
    let imsi = Imsi::new("310410123456789")?;
    let (plmn, msin) = (imsi.plmn(3)?, imsi.msin(3)?);
    assert_eq!((plmn.to_string(), msin.to_string()), ("310-410".into(), "123456789".into()));

    // Create its SUCI with the null scheme, which does not encrypt
    let suci = ImsiSuci::null(plmn, RoutingIndicator::default(), msin)?;
    assert_eq!(suci.to_string(), "suci-0-310-410-0-0-0-123456789");
    assert_eq!(
        suci.to_nas_octets(),
        [0x01, 0x13, 0x00, 0x14, 0xf0, 0xff, 0x00, 0x00, 0x21, 0x43, 0x65, 0x87, 0xf9],
    );

    // Get the SUPI back from the SUCI
    let supi = Supi::from(suci.imsi().ok_or("a concealed MSIN")?);
    assert_eq!(supi.to_string(), "imsi-310410123456789");

    // An AMF by its region, set and pointer, and a 5G-GUTI that it gives
    let amf = Guami::new(plmn, 0xca, 0x3fe, 0x01)?;
    let guti = Guti5g::new(amf, 0xdead_beef);
    let read = Guti5g::from_nas_octets(&guti.to_nas_octets())?;
    assert_eq!(read.s_tmsi().to_string(), "5g-s-tmsi-ff81deadbeef");

    // An error names the wrong part
    let error = Plmn::new("208", "9").unwrap_err();
    assert_eq!(error.to_string(), "invalid mnc: expected 2 or 3 digits, found 1");
    Ok(())
}
```

`to_nas_octets()` returns the value of a NAS IE, for
[oxirush-nas](https://github.com/linouxis9/oxirush-nas). `to_ap_octets()` returns
the PLMN identity of [oxirush-ngap](https://github.com/linouxis9/oxirush-ngap)
and [oxirush-s1ap](https://github.com/linouxis9/oxirush-s1ap).

## Use IMEI and EPS identities

```rust
use oxirush_utils::identity::{
    Gummei, GutiEps, Imei, Imeisv, Imsi, MobileIdentityTypeEps, Plmn, Tai5gs, TaiEps,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // An IMSI in a mobile identity of EPS
    let imsi = Imsi::new("208930000000001")?;
    assert_eq!(
        imsi.to_nas_octets::<MobileIdentityTypeEps>(),
        [0x29, 0x80, 0x39, 0x00, 0x00, 0x00, 0x00, 0x10],
    );

    // An IMEI as a mobile sends it, and with its check digit
    assert_eq!(Imei::with_spare_digit("49015420323751")?.to_string(), "490154203237510");
    assert_eq!(Imei::with_check_digit("49015420323751")?.to_string(), "490154203237518");

    // The software version of an IMEISV
    assert_eq!(Imeisv::new("4901542032375101")?.svn().to_string(), "01");

    // An MME by its group and code, and a GUTI that it gives
    let plmn = Plmn::new("208", "93")?;
    let mme = Gummei::new(plmn, 0x0002, 0x01);
    let guti = GutiEps::new(mme, 0xc000_04f4);
    assert_eq!(guti.to_string(), "4g-guti-20893000201c00004f4");

    // The tracking areas of 5GS and EPS
    assert_eq!(Tai5gs::new(plmn, 1)?.to_string(), "208-93-000001");
    assert_eq!(TaiEps::new(plmn, 1).to_string(), "208-93-0001");
    Ok(())
}
```

## Read a SUCI in NAI format

A subscriber without an IMSI has an NAI, such as `user17@example.com`. Its SUCI
is an NAI too.

```rust
use oxirush_utils::identity::{NaiSuci, nai};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A SUCI with the null scheme, so the username is readable
    let suci: NaiSuci = "type1.rid678.schid0.useriduser17@example.com".parse()?;
    assert_eq!(format!("{:?}", suci.supi_type()), "NetworkSpecific");
    assert_eq!((suci.clear(), suci.realm()), (Some("user17"), "example.com"));

    // As NAS octets. The first octet holds the SUPI format
    assert_eq!(suci.to_nas_octets()?[0], 0x11);

    // A realm needs at least two labels
    assert_eq!(
        nai::check_realm("example").unwrap_err().to_string(),
        "invalid realm: expected at least two labels, such as example.com",
    );
    Ok(())
}
```

Enable the `idna` feature to check internationalized realms and usernames.

## Which function to use

A NAS identity has two decoders:

| Function | Use it |
|----------|--------|
| `from_nas_octets` | To reject errors in the encoded identity |
| `from_nas_octets_tolerant` | To accept the deviations listed for that decoder and inspect them alongside the identity |

```rust
use oxirush_utils::identity::{Imeisv, MobileIdentityType5gs};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The simulator PacketRusher ends an IMEISV with 0 instead of 0xf
    let sent = [0x15, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let fault = "invalid imeisv: expected the end mark 0xf, found 0x0";
    let error = Imeisv::from_nas_octets::<MobileIdentityType5gs>(&sent).unwrap_err();
    assert_eq!(error.to_string(), fault);

    let (imeisv, faults) = Imeisv::from_nas_octets_tolerant::<MobileIdentityType5gs>(&sent)?;
    assert_eq!(imeisv.to_string(), "1110000000000000");
    assert_eq!(faults[0].to_string(), fault);
    Ok(())
}
```

## Convert a type to a tree

A tree is a JSON value. Octets are lower-case hexadecimal, and members keep their
order. Implement `Tree` for your type, then use `impl_serde!` to get `Serialize`
and `Deserialize`.

```rust
use oxirush_utils::{tree, tree::{Members, Reading, Refused, Tree, Value}};

#[derive(Debug, PartialEq)]
struct Slice {
    sst: u8,
    sd: Option<[u8; 3]>,
}

impl Tree for Slice {
    const NAME: &'static str = "S-NSSAI";

    fn to_tree(&self) -> Value {
        let mut members = Members::new();
        members.put("sst", self.sst);
        members.put_optional("sd", self.sd.map(|sd| tree::octets(&sd)));
        members.finish()
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        let members = reading.members(value, &["sst", "sd"])?;
        Ok(Self {
            sst: reading.member(&members, "sst", u8::from_tree)?,
            sd: reading.optional(&members, "sd", |value, reading| reading.octet_array(value))?,
        })
    }
}

// Implements `Serialize` and `Deserialize`
oxirush_utils::impl_serde!(Slice);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let slice = Slice { sst: 1, sd: Some([0, 0, 0xff]) };
    assert_eq!(slice.to_tree().to_string(), r#"{"sst":1,"sd":"0000ff"}"#);

    // Names and hexadecimal digits may be upper or lower case
    let read: Slice = tree::from_value(&tree!({"SST": 2, "sd": "0000FF"}))?;
    assert_eq!(read, Slice { sst: 2, sd: Some([0, 0, 0xff]) });

    // An error says where and why
    assert_eq!(
        tree::from_value::<Slice>(&tree!({"sst": 256})).unwrap_err().to_string(),
        "invalid S-NSSAI: expected a number from 0 to 255, found 256 at /sst",
    );

    // Any self-describing serde format works, such as JSON or YAML
    assert_eq!(serde_norway::to_string(&slice)?, "sst: 1\nsd: 0000ff\n");
    assert_eq!(serde_json::from_str::<Slice>(r#"{"SST": 1, "sd": "0000ff"}"#)?, slice);
    Ok(())
}
```

## Select and edit values by path

A path is a JSON pointer, such as `/slices/0/sst`. Use `*` for every entry of a
list and `-` to insert at the end. Parse a path once with `tree::Path::new`
if you use it repeatedly.

A tree can contain sensitive data. Report a failed edit by its error and
path. Keep the tree out of logs.

```rust
// Imports the module `tree` and the macro `tree!`
use oxirush_utils::tree;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // To read JSON text: `let mut message: tree::Value = text.parse()?`
    let mut message = tree!({
        "message-type": "registration-request",
        "requested-nssai": [{"sst": 1}, {"sst": 2, "sd": "0000ff"}],
        "requested-t3512-value": null,
    });

    // Case, spaces and hyphens in a name do not matter
    let types = tree::Path::new("/Requested NSSAI/*/sst")?;
    assert_eq!(tree::select(&message, &types)?, [&tree!(1), &tree!(2)]);

    // A null value selects nothing
    assert!(tree::select(&message, "/requested-t3512-value/unit")?.is_empty());

    // A name that the value does not have is an error
    assert_eq!(
        tree::select(&message, "/requested-nssai/0/sts").unwrap_err().to_string(),
        r#"unknown member "sts", expected sst at /requested-nssai/0/sts"#,
    );

    // List every value with its path
    let paths: Vec<String> = (tree::paths(&message).into_iter())
        .map(|(path, value)| format!("{path} = {value}"))
        .collect();
    assert_eq!(
        paths,
        [
            r#"/message-type = "registration-request""#,
            "/requested-nssai/0/sst = 1",
            "/requested-nssai/1/sst = 2",
            r#"/requested-nssai/1/sd = "0000ff""#,
        ],
    );

    // Edit. A new last name adds a member. If an edit fails, the message is unchanged
    tree::set(&mut message, "/requested-nssai/0/sd", tree!("000001"))?;
    tree::insert(&mut message, "/requested-nssai/-", tree!({"sst": 3}))?;
    tree::remove(&mut message, "/requested-nssai/1")?;
    assert_eq!(tree::select(&message, &types)?, [&tree!(1), &tree!(3)]);
    assert_eq!(message["requested-nssai"], tree!([{"sst": 1, "sd": "000001"}, {"sst": 3}]));
    Ok(())
}
```

## Check an APN or DNN

Enable `fields`. Use `fields::check_apn` where a network identifier alone is
valid. Use `check_full_apn` when the message requires an operator identifier too.
Both functions take length-prefixed labels. `apn_network` checks the same
labels and returns the service name without the operator part. In a numeric
operator identifier, write a two-digit MNC such as 93 as `mnc093`.

```rust
use oxirush_utils::fields::{apn_network, check_apn, check_full_apn, fqdn_of};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let network = fqdn_of("internet").ok_or("a label is empty or too long")?;
    assert!(check_apn(&network).is_ok());
    assert!(check_full_apn(&network).is_err());

    let full = fqdn_of("internet.mnc093.mcc208.gprs").ok_or("a label is empty or too long")?;
    assert!(check_full_apn(&full).is_ok());
    assert_eq!(apn_network(&full)?, network);
    Ok(())
}
```

## Describe bit fields

`named_values!` creates an enum from a table of values. `bits!` creates a getter
and a setter for each field, from its octet, its lowest bit and its width. The
setter of a number returns an error if the value does not fit.

```rust
use oxirush_utils::{bits, named_values};

named_values! {
    /// The registration type (TS 24.501 table 9.11.3.7.1)
    pub enum RegistrationType "Table 9.11.3.7.1" bits 3 others as 1 {
        1 Initial "initial registration",
        2 Mobility "mobility registration updating",
        3 Periodic "periodic registration updating",
        4 Emergency "emergency registration",
        5 SnpnOnboarding "SNPN onboarding registration",
        6 DisasterMobility "disaster roaming mobility registration updating",
        7 DisasterInitial "disaster roaming initial registration",
    }
}

/// The 5GS registration type IE, one octet
#[derive(Debug)]
struct Registration(u8);

// `(0)` is the member that holds the octets. `"9.11.3.7"` is the clause
bits! {
    impl Registration (0) "9.11.3.7" octets 1 {
        // Octet 0, from bit 4 (bit 1 is the lowest), 1 bit wide
        follow_on "Follow-on request bit": 0 4 1,
        kind "5GS registration type value": 0 1 3 as RegistrationType,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Octet 0x09: the follow-on bit is set, and the type is 1
    let mut value = Registration(0x09);
    assert!(value.follow_on());
    assert_eq!(value.kind(), RegistrationType::Initial);

    value.set_follow_on(false).set_kind(RegistrationType::Periodic)?;
    assert_eq!(value.0, 0x03);

    // 0 is unused. A receiver reads it as an initial registration (`others as 1`)
    value.set_kind_raw(0);
    assert_eq!(value.kind(), RegistrationType::Other(0));
    assert_eq!(value.kind().effective(), RegistrationType::Initial);

    // 8 does not fit in 3 bits
    let refused = value.set_kind(RegistrationType::Other(8)).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "invalid 5GS registration type value: expected at most 7, found 8",
    );
    Ok(())
}
```

## Write a TLV codec

The [complete protocol](src/tables/mod.rs#L35) defines the headers, values
and messages. Enable `tables` and `tree` to build it.

### One message table from the complete codec

This fragment uses `Demo`, `Name` and `Flow` from that example.

```rust,ignore
table! {
    protocol: Demo, tree: true;
    /// Asks for flows.
    message FlowRequest = 1, "Flow Request", "Table 6.1" {
        // M: mandatory. O*8: optional, up to 8 times
        name: "Name" M Name<'a>,
        flows: "Flow" O*8 Flow<'a>,
    }
}
```

The macro generates a struct, a decoder, an encoder, a table check and
a JSON tree. For a larger example, see
[oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp).

Edit a decoded struct directly to preserve the positions of interleaved IEs.
The tree groups repeated IEs by name. Call `into_owned()` before reusing
the input buffer if you need to keep a borrowed value.

## Limits

- No protocol is included. Each protocol has its own crate.
- A SUCI is not concealed here. Use
  [oxirush-security](https://github.com/linouxis9/oxirush-security).
- `Supi` does not check the grammar of an NAI. Use `nai::check_realm` and
  `nai::check_username`.
- `Suci` has no tree and no serde, because its text can be ambiguous. Use `ImsiSuci` or
  `NaiSuci`.
- When reading JSON or YAML, the tree treats a single string member named
  `$serde_json::private::Number` as a number. This form is reserved by serde_json.
- The `tree` feature enables `serde_json/float_roundtrip` for your build.
  Parsing a floating-point number can take longer.

## Performance

[Benchmarks](benches/README.md) compare trees with `serde_json::Value`
and measure allocations for borrowed and owned values. The published figures
describe an earlier revision.

## License

Copyright 2025-2026 Valentin D'Emmanuele. Licensed under the Apache License,
Version 2.0: see [LICENSE](LICENSE).

## Related crates

- [oxirush-nas](https://github.com/linouxis9/oxirush-nas) decodes NAS messages for 4G and 5G.
- [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp) uses the table macros for PFCP.
- [oxirush-gtpv2c](https://github.com/linouxis9/oxirush-gtpv2c) uses them for GTPv2-C.

See [OxiRush](https://github.com/linouxis9/oxirush) for the full list.
