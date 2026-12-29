# Changelog

## 0.6.0 - unreleased

Decoded values borrow the received octets, so decoding copies less.

If several of your dependencies use oxirush-utils, update them together. Types of
0.5 and 0.6 do not mix. To write a protocol with the macros of `tables`, start from the
[complete protocol](src/tables/mod.rs): the macros and the traits differ from 0.5.

### Added

- `identity::Direction`: uplink or downlink, for every protocol crate.
- `identity::PduSessionId`, `EpsBearerId` and `Pti`: a type for each number, so that the
  compiler refuses one in the place of another. Their default is 0, which is for none. The
  macro `tree!` takes them as numbers.
- `identity::Rates { uplink, downlink }`: a bit rate for each direction, in kbps. In a tree
  and in serde it is `{"dl-kbps": .., "ul-kbps": ..}`.
- `identity::Guami` and `Gummei`: the identity of an AMF and of an MME. `guti.guami()` and
  `guti.gummei()` return it.
- `message::MessageBody`: the struct of a message, with its message type and its name. The
  macro `messages!` implements it for each message.
- `with_<flag>(value)`: the macro `bits!` writes it for each field of one bit.
- `TaiEps::is_assignable_tac` and `Tai5gs::is_assignable_tac` tell assignable tracking
  area codes from reserved ones.
- `Tai5gs`, `TaiEps`, `STmsi5g` and `STmsiEps` can be parsed from their text. With the
  feature `tree`, every identity but `Suci` implements `Tree` and serde.
- `ImsiSuci::check_msin` and `NaiSuci::check_null` check a clear identity without
  making a SUCI.
- `fields::check_apn` and `check_full_apn` check an APN or DNN, without and with a
  required operator identifier. They also check the characters, the reserved names, the
  lengths and the three digits of the MNC and MCC.
- `into_owned()` on decoded values, and an `OwnedX` alias for each type `X` that
  borrows. Use them to keep a value after its buffer is gone.
- `fields::List`: a list that stores its first value without an allocation.
- `fields::Octets` has `push`, `extend_from_slice`, `resize`, `truncate` and `clear`.
- `tree::Path`: a parsed path, for paths that you use often. Every path function
  accepts a `Path` or text.
- `tree::Error::member()` returns the name that is missing, unknown or repeated, and
  `type_name()` the type that was read. `ErrorKind` has `MissingMember` and `OctetsOnly`.
- `tables::remove` removes an IE from the tree of a message, by its path.

### Changed

- **Breaking:** decoded types have a lifetime: `Octets<'a>`, `Lv8<'a>`. See [Migration
  from 0.5](#migration-from-05).
- **Breaking:** `message.body::<T>()` and `body_mut::<T>()` replace the methods
  `as_<message>()` and `as_<message>_mut()` that `messages!` wrote for `Message` and `Body`.
- **Breaking:** `WrongMessage` is in the module `message`, not in `tables`.
- **Breaking:** only the last segment of a path of `tree::set` can be new. Set a missing
  object or list as a whole.
- **Breaking:** an absent required member has the kind `MissingMember`, not `Value`.
- **Breaking:** `tree::Error::at()` is a path, `/slices/0/sst`, for `from_value` too, and
  `reason()` no longer starts with the name of the type.
- **Breaking:** `tree::paths` and `paths_in` borrow the values from the tree.
- **Breaking:** `Map::insert`, `Map::push`, `Members::put` and `Entry::or_insert` convert
  the name and the value. Remove `.into()` from both.
- **Breaking:** `to_nas_octets` and `from_nas_octets` of `Imsi`, `Imei` and `Imeisv` take
  the information element as a type. `Imei::from_nas_octets_tolerant` is gone:
  `from_nas_octets` accepts the same octets.
- **Breaking:** `Guti5g::new` takes a `Guami` and the 5G-TMSI, and no longer fails.
  `GutiEps::new` takes a `Gummei` and the M-TMSI.
- **Breaking:** `Debug` of an identity prints its text, without the name of the type:
  `208-93`, not `Plmn(208-93)`.
- **Breaking:** `Algorithm::try_from` returns an `identity::Error`, not the number, and
  `MobileIdentityType5gs::of` the type, not a `Result`.
- **Breaking:** `Fqdn::new` returns a `Result` with the reason. `fields::base64`, `url`,
  `sip_uri`, `http_field_name` and `http_field_value` are now `is_base64`, `is_url`, and
  so on.
- An object of JSON text or serde has at most 16,384 members, and a path selects at most
  65,536 values.

### Fixed

- A path goes into the value of an IE whose header has spare bits.
- An error or `Debug` could show a part of a secret. Both now give only its type or
  its size.
- `set_<ie>()` and `clear_<ie>()` left the IEs of the same type that a received message
  keeps as octets, so that the next receiver could read one of them.
- `check()` and the tree of a message took time in the square of the number of unknown
  IEs.
- `null` for an IE is an absent IE. It was refused.
- A SUCI in NAI format rejects an MSIN that makes the IMSI longer than 15 digits.
- `Imsi::plmn` with a large number of digits panicked in a debug build.

### Migration from 0.5

The examples use types of [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp).

| 0.5 | 0.6 |
|-----|-----|
| `HeartbeatRequest` in a struct or a return type | `OwnedHeartbeatRequest`, or `HeartbeatRequest<'a>` |
| `Octets`, `Lv8`, `Rest` in a struct or a return type | `OwnedOctets`, `OwnedLv8`, `OwnedRest`, or the type with a lifetime |
| `Octets::copied(slice)` | `Octets::from(slice.to_vec())` |
| `Octets::from(&slice)`, to keep a copy | `Octets::from(slice.to_vec())` |
| `TextLv8::from(text)`, to keep a copy | `TextLv8::from(text).into_owned()` |
| `extra: Octets::default()` | `extra: Extra::default()` |
| `message.as_heartbeat_request()?` | `message.body::<HeartbeatRequest>()?` |
| `message.as_heartbeat_request_mut()?` | `message.body_mut::<HeartbeatRequest>()?` |
| `body.as_heartbeat_request()`, an `Option` | `match body { Body::HeartbeatRequest(request) => .. }` |
| `tables::WrongMessage` | `message::WrongMessage` |
| `scope.urr_id = vec![id]` | `scope.urr_id = [id].into()` |
| `fields::full_apn(&labels)` | `fields::check_full_apn(&labels).is_ok()` |
| `imei.to_nas_octets(2)` | `imei.to_nas_octets::<IdentityType>()` |
| `Guti5g::new(plmn, region, set, pointer, tmsi)?` | `Guti5g::new(Guami::new(plmn, region, set, pointer)?, tmsi)` |
| `GutiEps::new(plmn, group, code, m_tmsi)` | `GutiEps::new(Gummei::new(plmn, group, code), m_tmsi)` |
| `Supi::parse(text)`, `NaiSuci::parse(text)` | `text.parse()` |
| `identity::digits::Imsi`, `identity::nai::NaiSuci` | `identity::Imsi`, `identity::NaiSuci` |

## 0.5.0 - 2026-11-29

### Added

- `as_<message>()` and `as_<message>_mut()` on a message: they return the message of
  that type, or `WrongMessage`.
- `fields::Read`: what the accessor of an IE returns. Write `reads_itself!` for a type
  of your own.

### Changed

- **Breaking:** every IE has an accessor, not only the mandatory ones. An IE with one
  field returns the value of that field.
- **Breaking:** `Missing` has the field `mandatory`.

## 0.4.0 - 2026-11-29

### Added

- `set_<ie>()`, `push_<ie>()` and `clear_<ie>()` on the structs of `table!`.
- `as_<message>()` and `as_<message>_mut()` on the body of a message.
- An accessor for each mandatory IE. It returns `Missing` if a received message
  lacks the IE.

### Changed

- **Breaking:** `new()` takes a list for a repeated IE. `new(pdr, far)` becomes
  `new([pdr], [far])`.
- **Breaking:** `Checking::of_no_row()` has one more argument, the table.

## 0.3.0 - 2026-11-16

### Added

- The feature `fields`: the macros `bits!`, `layout!` and `named_values!`, and the
  types of common fields.
- The feature `tables`: the macros `table!`, `ies!` and `messages!`, which write the
  codec, the checks and the trees of a protocol.
- `tree::Takes`: a description of the trees that a type accepts.
- `tree::read`: reads a tree with a function instead of the `Tree` trait.
- `Reading::octets_sized`: reads octets of a size known at run time.
- `Map::push`: adds a member without searching for its name.
- `tools/docx_tables.py`: reads the tables and figures of a 3GPP document.

### Changed

- **Breaking:** names and strings of a tree are a `Cow<'static, str>`. A
  `&'static str` is no longer copied.
- `tree::unhex` is up to twice as fast.

### Fixed

- `set` through `*` adds a missing member to every entry. It added the member to the
  first entry only.
- Paths that select many entries of one list no longer take quadratic time.

### Migration from 0.2

| 0.2 | 0.3 |
|-----|-----|
| `tree::text(name)`, `members.put(name, value)`, `tree::alternative(name, value)` with a `&str` that is not `'static` | `tree::text(name.to_owned())`, `members.put(name.to_owned(), value)`, `tree::alternative(name.to_owned(), value)` |
| `map.insert(name, value)` with a `String` | `map.insert(name.into(), value)` |
| `Value::String(string)` | `Value::String(string.into())` |
| `if let Value::String(text) = value` then `text.as_str()` | `&**text` |
| `map.keys()`, `map.iter()` giving `&String` | they give `&str` |

## 0.2.2 - 2026-11-09

### Added

- `Tai5gs::from_tac_octets`: creates a TAI from the three octets of its TAC.
- `Family::names`: the names that a type allows, for error messages.
- `Next::index`: the index of a segment in the path.

### Changed

- Paths and `Reading::members` report an unknown name in the same words. With more
  than twelve names, the error suggests the closest ones.

## 0.2.1 - 2026-11-08

### Added

- `Next::entry_member` and `Next::beside`, for lists whose entries hold a value under
  a name, such as `[{"Cause": 3}]`.

### Changed

- `set` appends an entry if the index equals the length of the list. It also creates
  a list where the value is `null`.

## 0.2.0 - 2026-11-07

### Added

- `identity::Suci`: a SUCI in IMSI or NAI format.
- `identity::Algorithm`: the identity of a security algorithm.
- `Guti5g::to_mapped_eps` and `GutiEps::to_mapped_5g`.

### Changed

- **Breaking:** the feature `serde` is part of `tree`.
- **Breaking:** `Supi` owns its text and needs the feature `alloc`.
- **Breaking:** `Reading::member` and `Reading::optional` take the name of a member,
  not its position.
- **Breaking:** `Value::get` takes the name of a member.
- **Breaking:** `to_nas_octets` of `Imsi`, `Imei` and `Imeisv` no longer returns a
  `Result`.
- A parsed object has at most 4096 members.

### Removed

- `Value::pointer`, `pointer_mut`, `take`, `as_null`, `is_u64`, `is_i64`, `is_f64`,
  the trait `tree::Index`, and comparisons of a tree with other types.
- `Map::remove`, `Map::shift_insert`, `Entry::or_insert_with`, `Entry::or_default`.
- `tree::to_value`, `tree::written_as`, `tree::select_forms_in`, `tree::Form`,
  `Family::form`, and the constants `MAX_OCTETS`, `MAX_SEGMENTS`, `MAX_SELECTED`.
- `bits()` of the types of identity, `ImsiSuci::of`, `Guti5g::of`,
  `STmsiEps::to_u64`, `Supi::into_owned`.

### Migration from 0.1

| 0.1 | 0.2 |
|-----|-----|
| `features = ["serde"]` | `features = ["tree"]` |
| `Supi<'a>`, `supi.into_owned()` | `Supi`, `supi` |
| `reading.member(&members, 0, ..)` | `reading.member(&members, "sst", ..)` |
| `tree::to_value(&x)` | `x.to_tree()` |
| `value.pointer("/a/0")` | `tree::select(&value, "/a/0")`, or `value["a"][0]` |
| `value.get(0)` | `value[0]`, or `value.as_array()?.get(0)` |
| `value.take()` | `core::mem::take(&mut value)` |
| `assert_eq!(value, 1)`, `value == json` | `assert_eq!(value, tree!(1))`, `value == Value::from(json)` |
| `map.remove(name)` | `map.shift_remove(name)` |
| `entry.or_default()` | `entry.or_insert(Value::Null)` |
| `kind.bits()` | `u8::from(kind)` |
| `imsi.to_nas_octets(1)?` | `imsi.to_nas_octets(1)` |
| `ImsiSuci::of(imsi, 2)` | `ImsiSuci::null(imsi.plmn(2)?, RoutingIndicator::default(), imsi.msin(2)?)` |
| `Guti5g::of(plmn, region, s_tmsi)` | `Guti5g::new(plmn, region, s_tmsi.amf_set_id(), s_tmsi.amf_pointer(), s_tmsi.tmsi())?` |

## 0.1.0 - 2026-10-24

First release.

- `identity`: PLMN, IMSI, IMEI, SUPI, SUCI, GUTI and TAI, in NAS, NGAP/S1AP and text
  form.
- `tree`: JSON trees with paths, and serde support.
- `no_std`, no `unsafe`, Rust 1.88 or later.
