# Changelog

## 0.6.0 - unreleased

Decoded values now borrow the received octets, so decoding copies less.

If several of your dependencies use oxirush-utils, update them together. Types of
0.5 and 0.6 do not mix.

### Added

- `TaiEps::is_assignable_tac` and `Tai5gs::is_assignable_tac` distinguish assignable
  tracking area codes from reserved ones.
- `ImsiSuci::check_msin` and `NaiSuci::check_null` check a clear identity
  without making a temporary SUCI. `ImsiSuci::imsi` no longer allocates.
- `fields::check_apn` checks an APN or DNN with an optional operator identifier.
  Use `check_full_apn` where the operator identifier is mandatory.
- `into_owned()` on decoded values, and an `OwnedX` alias for each type `X` that
  borrows. Use them to keep a value after its buffer is gone.
- `fields::List`: a list that stores its first value without an allocation.
- `fields::Octets` has the methods of a `Vec<u8>`: `push`, `extend_from_slice`,
  `resize`, `truncate` and `clear`.
- `tree::Path`: a parsed path, for paths that you use often. Every path function
  accepts a `Path` or text.
- `check_nas_octets_tolerant` of `Suci` and `ImsiSuci`: checks a SUCI without
  returning it.
- `Tai5gs`, `TaiEps`, `STmsi5g` and `STmsiEps` can be parsed from their text.
- `FieldError`, `Finding`, `TableFinding`, `Problem` and `tables::Deviation` can be
  printed: `missing mandatory IE type 1 at /demo/Name`.
- `fields::Text`, a text up to the end of the IE, and `fields::Ipv6Address`, an IPv6
  address with a default.
- `tables::holds_secret` and `IeTypeInfo::secret` say which IEs may contain a secret.
- `fields::MakeOctets`: lets one decoder either borrow or copy its octets.
- `bits!` accepts a type that borrows its octets: `impl Type<'_> (field)`.
- `tables` has the code that each protocol had to write: `Codec`, `IeType`,
  `Presence`, `RawIe`, `Deviation`, `IeFault` and the macro `interfaces!`. The module
  has a complete protocol as an example.
- With the feature `tree`, identities implement `Tree` and serde: they are their text.
- `Display` of an identity takes a width: `{plmn:>12}`.
- `for fault in &faults`, and `From<ImsiSuci>` and `From<NaiSuci>` for `Suci`.
- `Lv8`, `Lv16`, `Rest`, `SecretLv8` and `SecretRest` are created from a slice or a
  `Vec<u8>`. `Text`, `TextLv8`, `TextLv16` and `SecretTextLv8` are created from a `&str`
  or a `String`.
- `SecretTextLv8::text()`.
- `fields::PlmnId::new("208", "93")?`, and `"208-93".parse::<PlmnId>()?`.
- `tables::remove`: removes an IE from the tree of a message, by its path.
- `bits!` and `layout!` accept `///` lines before a field, for its documentation.
- `tree::Reading::within` also takes a name that is a `String`.
- `u8`, `u16`, `u32` and `u64` implement `Tree`:
  `reading.member(&members, "sst", u8::from_tree)?`.
- `Protocol::row_key`: an IE with spare bits in its header is decoded into its field.
  `TreeProtocol::SPARE` shows these bits in the tree of a grouped IE.
- `fields::U40` is created from a `u32`: `rate = 128.into()`.
- `bits!` accepts an array: `struct Flags([u8; 2])`.
- **Breaking:** a struct of `bits!` with a single field that is not a flag implements
  `From` for the value of the field. Remove your own `From` for it.
- `tree::insert` and `tree::set` both take `-` and the length of a list as its end.
- `push_null(type)` and `has_null(type)` on the structs of `table!`: they write and find
  an IE of length 0, which removes a parameter in some protocols.
- `tree::Error::type_name()`: the type that was read, such as `S-NSSAI`.
- `tree::Read::values()`: the members in the order of the names, without a search
  for each one.

### Changed

- `tree::set` and `tree::remove` now edit the members of one object selected
  by `*` without searching the object again for every member.
- **Breaking:** decoded types have a lifetime: `Octets<'a>`, `Lv8<'a>`,
  `HeartbeatRequest<'a>`. Use the `Owned` alias in your own structs.
- **Breaking:** `Octets::from(&slice)` borrows. It copied the octets before. Use
  `Octets::from(slice.to_vec())` to copy.
- **Breaking:** a repeated IE whose type borrows nothing is a `List`, not a `Vec`.
  Write `[id].into()` instead of `vec![id]`.
- **Breaking:** `TextLv8::from(text)` and `TextLv16::from(text)` borrow the text. Use
  `TextLv8::from(text).into_owned()` to copy.
- **Breaking:** `extra` is an `Extra`, not an `Octets`. Write `Extra::default()` or
  `Extra::from(vec)`.
- **Breaking:** the traits `Field`, `FieldTree`, `Scope`, `TreeScope` and the
  `Raw` type of `Protocol` have a lifetime. See [Migration from
  0.5](#migration-from-05).
- **Breaking:** the macros of `tables`, `layout!` and `bits!` start with
  `protocol: Type, tree: true;`, not with the modules of your crate. The traits
  `Protocol`, `Checking` and `TreeProtocol` have defaults for most items.
- **Breaking:** `tree: ...` decides whether a macro writes trees. A macro no longer
  reads the feature `tree` of your crate, which gave a warning and no trees.
- **Breaking:** `Finding::Rule` has other texts: "value too large for its bits", "too
  many octets for the length field" and "too many values for the count field".
- `Missing` prints the table as `table!` has it. Write `"Table 6-1"`, not `"6-1"`.
- **Breaking:** only the last segment of a path of `tree::set` can be new. `/a/0/c` in
  `{"a": []}` and `/a/0` in `{"a": null}` are now errors. Set `/a` as a whole.
- `table!` does not compile if two rows have the same IE type, or if its number is not
  the one in `ies!` or `messages!`.
- **Breaking:** `Imei::from_nas_octets_tolerant` is gone. It accepted the same octets
  as `from_nas_octets`.
- **Breaking:** `Algorithm::try_from` returns an `identity::Error`, not the number.
  Write `Algorithm::try_from(n)?` instead of `Algorithm::try_from(n).map_err(...)?`.
  The number is in `error.fault`.
- **Breaking:** `MobileIdentityType5gs::of` returns the type, not a `Result`.
- **Breaking:** `to_nas_octets` and `from_nas_octets` of `Imsi`, `Imei` and `Imeisv` take
  the information element as a type, not the number of the identity. Write
  `imei.to_nas_octets::<IdentityType>()`, not `imei.to_nas_octets(2)`. An identity that
  the element cannot have does not compile.
- **Breaking:** `Imsi`, `Imei`, `Imeisv`, `tbcd` and `NaiSuci` are only in `identity`,
  no longer also in `identity::digits` and `identity::nai`.
- **Breaking:** `Map::insert`, `Map::push`, `Members::put` and `Entry::or_insert` convert
  the name and the value: `map.insert("sst", 1)`. Remove `.into()` from both, and write
  `collect::<Value>()`.
- **Breaking:** `fields::base64`, `url`, `sip_uri`, `http_field_name`, `http_field_value`
  and `full_apn` are now `is_base64`, `is_url`, and so on.
- **Breaking:** `Fqdn::new` returns a `Result` with the reason, not an `Option`.
- **Breaking:** `OutOfRange::most` is now `max`, as in `Fault::Range`.
- **Breaking:** `IeFault` can get new variants. Add an arm `_` to a `match`.
- **Breaking:** `TableFinding` has the variant `Unexpected`: an IE that the table does
  not have.
- `bits!`, `layout!` and `named_values!` do not compile if two fields use the same bit, or
  if a field or a number does not fit.
- `over [...]` is optional in `bits!`. Without it, there is no `FIELDS`.
- **Breaking:** `at()` of an error of `tree::from_value` is a path: `/slices/0/sst`,
  not `slices/0/sst`. Do not add a `/` before you pass it to `tree::select`.
- **Breaking:** `tree::Error::reason()` no longer starts with the name of the type.
  Use `type_name()`, or `to_string()` for the whole message.
- **Breaking:** `tree::read` takes a `&'static str` as the name of the type.
- **Breaking:** `tree::paths` and `paths_in` borrow the values from the tree. They
  return a `Vec<(String, &Value)>`.
- **Breaking:** `fields::name_tree`, `name_from_tree` and `text_tree` take the name of
  the member, not a list with one name.
- **Breaking:** `Supi::parse` and `NaiSuci::parse` are gone. Write `text.parse()`, as for
  every identity.
- **Breaking:** the key of a `tables::Row` is `key`, not `ie_type`. Write `row.key`, or
  `row.key.ie_type()` for the number.
- **Breaking:** `tables::IeFault` has the key of the IE too, as `IeFault<Key>`: the error of
  a protocol with instances names the instance. `IeFault` alone is `IeFault<u16>`.
- **Breaking:** the error of an accessor, `tables::Missing`, says when the IE is there but
  is empty or not decoded. Its field `length` is the length of that IE.
- **Breaking:** `Checking::mandatory` must return 0 for a row without a mandatory role.
  `check_scope` asks only for the others. Report an IE that such a row needs in
  `check_scope_more`.
- **Breaking:** `TreeProtocol::read_raw` takes the key of the row, not the type. If your
  key has an instance, write `key: Self::Key` instead of `ie_type: u16`. An IE kept as
  octets under the name of a row must have the key of that row.
- **Breaking:** `new`, `with_`, `set_` and `push_` of `table!` take `impl Into<T>`, so that
  an IE of one value is created from the value. Write the type instead of `.into()` or
  `Default::default()` in their arguments.
- The macros that write trees do not compile if a field or a row has the name `Octets`:
  its tree could not be told from an IE kept as octets.
- The macros do not compile if two fields, rows or named values have the same name.
  Names are compared as in a tree: `"Flow A"` and `"flow-a"` are the same. Give a second
  `"spare"` another name for the tree: `tree "spare 2"`.
- A field `as` an enum does not compile if a named value does not fit in its bits.
- **Breaking:** the tree of a `layout!` value with one field has the name of the field if
  the field itself is an object or a list: `{"Ports": {"Port": [1, 2]}}`. Without the
  name, it was read as an IE kept as octets or as several IEs.
- The path of an error in an IE without a row is the name in the tree, such as
  `/99/octets`, not that of its type or `/IE/octets`.
- Error messages are shorter and have one form:
  `invalid mnc: expected 2 or 3 digits, found 1`.
- `Debug` of a `tree::Error` shows the message: `Error("expected ... at /sst")`.
- `tree::Error` is one pointer (it was 56 octets), so a `Result` of it is smaller.
- `Debug` of an empty `Octets` prints `[]` instead of nothing.
- Identities are faster. `to_string()` of a SUPI, a GUTI, a TAI or the SUCI of an IMSI
  with the null scheme allocates once and takes 55 to 85 % fewer instructions.
  Decoding the SUCI of an IMSI allocates once, and decoding an IMSI or an IMEISV does
  not allocate.
- `tree::set`, `remove` and `insert` take about 20 % fewer instructions, and `set` and
  `remove` 60 % fewer for a path to each entry of a list. `Map::insert` into a large
  object takes less than half as many.
- `Reading::members` does not allocate for a type with up to 8 members.
- Messages of `tables` take fewer instructions to decode, encode and check, and so do
  their trees.
- **Breaking:** a `Scope` written by hand needs the method `present`, and its
  `Placing::Placed` the index of the row.

### Fixed

- A path stops collecting matches at 65,536 values. Oversized array wildcards
  fail before visiting the entries.
- `tree::paths` lists the enclosing object or list if a child needs a literal
  `*` or a path longer than 4096 octets.
- Appending an empty slice to `Octets` or resizing it to its current length
  no longer copies borrowed octets.
- A SUCI in NAI format rejects an MSIN that would make the IMSI longer than
  15 digits, even when the realm includes a network identifier.
- `Fault::SupiTypeMismatch` reports a mismatch between the SUPI type in the NAI
  and the format in the NAS header. Encoding an IMSI NAI still returns `Fault::Value`.
- `is_full_apn` now checks the label characters, reserved network names and
  encoded lengths of APNs and DNNs. The numeric operator identifier requires
  three digits for each of the MNC and MCC, including the leading zero of
  a two-digit MNC.
- Appending a repeated IE preserves the order of earlier occurrences, including
  empty and malformed IEs. A new value could precede the first one on the wire.
- The size of a scope (`encoded_len`) counted 4 octets for each IE header. It now
  counts the header of the protocol.
- A table can have 128 rows. The limit was 127.
- `OutOfRange::check` with a width of 32 or more, and `Imsi::plmn` with a large number
  of digits, panicked in a debug build.
- An error could show a secret that was read as a tree: as the name of a member, or
  where a value of `layout!` with a secret field had the wrong form. An error of a
  secret now gives only the type of the value, such as `found a string`.
- An error showed the start of an object or a list that was in the wrong place, and a
  secret can be in it. It now gives only the type: `found a list`.
- `set_<ie>()`, `with_<ie>()` and `clear_<ie>()` left the IEs of the same type that a
  received message keeps as octets, such as a second one. The next receiver could read
  that IE in place of the new value, or although the IE was removed.
- `check()` and the tree of a message took time in the square of the number of unknown
  IEs.
- `tables::set` copied the whole message for each edit.
- `null` for an IE is an absent IE, as it is an absent member of a value. It was refused.
- A number in JSON or YAML was an object if another crate of the build enabled the
  feature `arbitrary_precision` of serde_json.
- A scope with more than 65,535 IEs of one row, out of the order of the table, did not
  encode to the same octets.
- `table!` and `messages!` did not compile in a module with a `type Result<T>`, and the
  macros not with a type of the protocol named `M`, `D` or `Row`.
- An object with more than 4,096 members could not be parsed, and the tree of a message
  can have more. The limit is now 65,536.
- `Debug` of a message of an unknown type showed its octets, which can have a secret. It
  now gives their number. An error for them gives only the type, `found a string`, or
  says `unknown alternative` without the name. `Debug` of a `RawIe` of an unknown type
  gives the number of its octets too.
- An IE with a secret field is hidden when it is kept as octets, in errors and in
  `Debug`. `Protocol::holds_secret` only had to name it: delete these types from it.
- `Debug` of a `layout!` value with a secret field could show a part of the secret. A
  wrong length moves it to another field, or after the last one. `Debug` now gives the
  size of each such field: `user: 3 octets`.

### Migration from 0.5

The examples use types of [oxirush-pfcp](https://github.com/linouxis9/oxirush-pfcp).

If you use decoded values:

| 0.5 | 0.6 |
|-----|-----|
| `HeartbeatRequest` in a struct or a return type | `OwnedHeartbeatRequest`, or `HeartbeatRequest<'a>` |
| `Octets`, `Lv8`, `Rest` in a struct or a return type | `OwnedOctets`, `OwnedLv8`, `OwnedRest`, or the type with a lifetime |
| `Octets::copied(slice)` | `Octets::from(slice.to_vec())` |
| `Octets::from(&slice)`, to keep a copy | `Octets::from(slice.to_vec())` |
| `extra: Octets::default()` | `extra: Extra::default()` |
| `scope.urr_id = vec![id]` | `scope.urr_id = [id].into()` |

If you write a protocol with the macros:

| 0.5 | 0.6 |
|-----|-----|
| `[crate::ie::Codec, ...]` in `bits!` and `layout!` | `protocol: Pfcp, tree: true;` |
| `{proto: Pfcp, table: table, ...}` in `table!`, `ies!` and `messages!` | `protocol: Pfcp, tree: true;` |
| A feature `tree` in your crate, read by the macros | `tree: "tree"` |
| `ctors: ...` in `table!` | Nothing: the macro writes the constructors of `by [...]` |
| `Interfaces` written by hand | `interfaces! { pub struct Interfaces(u8) { SXA, SXB } }` |
| `pub struct SdfFilter "8.2.5" { ... TextLv16 if fd }` in `layout!` | `pub struct SdfFilter<'a> "8.2.5" { ... TextLv16<'a> if fd }` |
| `O NetworkInstance [N4]` in `table!` | `O NetworkInstance<'a> [N4]` |
| `=> CreatePdr;` in `ies!` | `=> CreatePdr<'a>;` |
| `reads_itself!(crate::values::Imsi)` | `reads_itself!(Imsi<'a>)`, with `Imsi` imported |
| A value type of your own in `table!` or `layout!` | Add `impl IntoOwned for X<'_>`, or `owned_as_itself!(X)` if it borrows nothing |
| The `Message` and `Body` types of the protocol | `Message<'a>` and `Body<'a>`. `messages!` writes the alias `OwnedBody` |

If you implement the traits yourself:

| 0.5 | 0.6 |
|-----|-----|
| Your own `Codec` trait | `impl<'a> tables::Codec<'a> for X<'a>`, with `type P = Pfcp;`. Create octets with `M::octets(slice)` in `decode_with` |
| `impl Rules for X` | The methods `check` and `check_placed` of `Codec` |
| `impl Field for X { fn read(octets: &mut &[u8]) -> Option<Self> }` | `impl<'a> Field<'a> for X { fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> }`. Read inner fields with `read_with::<M>` |
| `type Raw = RawIe;`, `fn raw(key, content: &[u8]) -> RawIe` | `type Raw<'a> = RawIe<'a>;`, with `impl<'a> tables::Raw<'a> for RawIe<'a>`, or `tables::RawIe<'a, Pfcp>` |
| `type Key = u8` | `u16`, or `(u16, u8)` for a type and an instance |
| `type Error` of `Protocol`, any type | Add `impl From<FieldError>` |
| `type Deviation` of `Checking`, any type | Add `impl Deviate`, or use `tables::Deviation` |
| `ROOT` and `holds_secret` of `TreeProtocol` | The same names in `Protocol` |
| `ie_types`, `message_types`, `BY_TYPE`, `ie_type` and `key_of` of `TreeProtocol` | Nothing: `ies!`, `messages!` and `Key` have them |
| `tree_name` of `TreeProtocol` | `Checking::ie_name` |
| No `Checking::context`, no `Interfaces::ALL` | Write both |
| `Protocol::ies(octets)` | `Protocol::next_ie(&mut octets)`, `HEADER` and `write_header` |
| `Presence`, `Fault` and `Body` as types of the protocol | `tables::Presence` and `tables::IeFault` |
| `check_scope(scope, path, context, found, more)` | `Checking::check_value_more` instead of `more` |
| `Checking::of_no_row`, `name_of`, `is_null`, `frames`, `clear_length` | `Checking::unexpected`, `Checking::ie_name`, and `has_true_length` and `correct_length` of `Raw` |
| `Checking::unframed_within` | Nothing |
| `Scope::table()`, `Scope::plain()`, `Scope::held()` | `Scope::TABLE`, `Scope::is_plain()`, `Scope::heap_size()` |
| `tables::check_values` | `tables::check_field` |
| `tables::check_row` | Nothing: `check_field` and `check_scope` check the row too |
| `fn decode_push(list: &mut Vec<Self>, octets: &[u8]) -> bool` | `fn decode_push<'i, M: MakeOctets<'i, 'a>>(list: &mut impl Entries<Self>, octets: &'i [u8]) -> bool` |
| `tables::decode_scope(octets)` | `decode_scope::<Borrowing, _>(octets)`, or `Copying` for a scope that borrows nothing |
| `tables::decode_scope_into(&mut scope, octets)` | `decode_scope_sized::<M, _>(&mut scope, octets, false)` |
| `tables::reread(&scope)` | `scope.reread()` |
| `impl FieldTree for X`, `impl TreeScope for X` | `impl<'a> FieldTree<'a> for X`, `impl<'a> TreeScope<'a> for X<'a>` |
| `fn f<S: Scope>(scope: &S)` | `fn f<'a, S: Scope<'a>>(scope: &S)` |
| `&Self::Raw` in `Checking` and `TreeProtocol` | `&Self::Raw<'_>` |
| `fn read_raw(ie_type, ...) -> Result<Self::Raw, Refused>` | `fn read_raw<'a>(key, ...) -> Result<Self::Raw<'a>, Refused>` |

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
