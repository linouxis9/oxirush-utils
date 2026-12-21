# Changelog

All notable changes to `oxirush-utils` are recorded here.

## 0.6.0 - unreleased

### Added

- `Suci::check_nas_octets_tolerant` and `ImsiSuci::check_nas_octets_tolerant`: the faults
  and the error of `from_nas_octets_tolerant`, without the SUCI. That of an IMSI is
  checked without an allocation, where its read allocates the MSIN twice.
- `tree::Path`, a path read once, and `tree::AsPath`: each function of a path
  (`select`, `select_in`, `places_in`, `set`, `set_in`, `remove`, `remove_in`, `insert`,
  `insert_in`, `open_in`) takes the text of a path, anything that is `AsRef<str>`, or a
  `Path`, which it does not read again.
- `fields::IntoOwned`: a value that borrows nothing, of `'static`, from one that borrows
  the octets that it was decoded from. `bits!`, `layout!`, `table!` and `messages!` write
  it. For a type with a lifetime they also write an inherent `into_owned()`, which needs
  no import, and an alias of its owned form, `OwnedX` of `X`; a type without one has the
  trait's `into_owned()` alone, as `owned_as_itself!` writes it for a type that borrows
  nothing. To keep a part of a decoded value, `part.clone().into_owned()`: the clone of
  borrowed octets copies none, and `into_owned()` of a `Vec` or a `List` keeps its
  allocation.
- `fields::MakeOctets`, with `Borrowing` and `Copying`: how a decode makes the octets of
  the values that it reads. `Field::read_with`, the `Codec::decode_with` of a protocol,
  `Scope::place`, `Protocol::raw` and `tables::decode_scope` take it, so that one decode
  either borrows the octets or copies each as it reads it, into a value of `'static`
  without a value that borrows. `Scope::reread` decodes so.
- `fields::Octets` is written as a `Vec<u8>` is: `push`, `extend_from_slice`, `resize`,
  `truncate`, `clear`, `DerefMut`, and `FromIterator<u8>`, with `Borrow<[u8]>` and
  `From<Box<[u8]>>`. A method that writes copies borrowed octets first, in place up to
  22 octets; `truncate` of borrowed octets borrows fewer. Octets that grow on the heap
  get twice their room, as those of a `Vec` do: 64,000 pushes move them 12 times.
- `bits!` with `over` writes the accessors of a type that borrows its octets, as
  `impl Type<'_> (field)`.
- `fields::List`: a list that holds its first value in place, and the others on the
  heap from the second, with the methods of a `Vec` that do not need its values in one
  allocation, and `tables::Entries`, what a `Vec` and a `List` have in common for a row.

### Changed

- Breaking: `fields::Octets<'a>` is borrowed from the octets that a value is decoded
  from, or owned as in 0.5: in place up to 22 octets, and on the heap above, at their
  exact length until some are added. `into_owned()` copies borrowed octets in place up to 22, so keeping a
  decoded value allocates only for its longer octet strings. `Octets::copied` is gone:
  `Octets::from(slice)` borrows, and `Octets::from(slice.to_vec())` or
  `Octets::from([..])` owns. `OwnedOctets` names `Octets<'static>`. `Octets::EMPTY` and
  the default are owned, and `is_borrowed()` is false for them. In oxirush-pfcp, a
  Session Establishment Request with 16 PDRs, decoded then made owned, takes 23
  allocations, against 57 with the octets on the heap and 70 in its 0.1.
- `Debug` of `fields::Octets` without octets writes `[]`, where it wrote nothing.
- Breaking: a value decodes from `&'a [u8]` and borrows its octets: `Field<'a>`,
  `FieldTree<'a>`, and the octet kinds (`Lv8<'a>`, `Lv16<'a>`, `Rest<'a>`, `Fqdn<'a>`,
  `TextLv8<'a>`, `DigitsLv8<'a>` and the others) have a lifetime. The codec trait that a
  protocol gives `bits!` and `layout!` is named with it (`crate::ie::Codec<'a>`). Every
  struct of `table!` has one, as its `raw` keeps the IEs of no row borrowed
  (`HeartbeatRequest<'a>`, `Pdi<'a>`), and so does a struct of `layout!` that holds
  octets. Each type that a row of `table!` names, and each field kind of a `layout!` that
  has a lifetime, implements `IntoOwned`.
- Breaking: `messages!` writes `Message<'a>` and `Body<'a>` of a protocol, whose
  `Message` has a lifetime, and the alias `OwnedBody`; the octets of `Body::Other`
  borrow.
- Breaking: `FieldTree<'a>` has the lifetime of `Field<'a>`. `TreeScope<'a>` and the
  functions of `tables` over a scope take `S: Scope<'a>`. The methods of `Checking` and
  `TreeProtocol` that read an IE of no row take `&Self::Raw<'_>`, and `read_raw` gives a
  `Self::Raw<'a>`. `reads_itself!` takes the name of a type and its lifetime
  (`Imsi<'a>`), and no longer a path.
- Breaking: `tables::Protocol::Raw<'a>` and `Scope<'a>` have the lifetime of the octets
  that a scope is decoded from, and a scope gives `reread()`, which the free function
  `tables::reread` was.
- Breaking: `extra`, the octets that a later release adds after the fields of a value of
  `bits!` or `layout!`, is an `Extra` in place of an `Octets<'static>`. It takes the size
  of a pointer, and nothing of the heap when there are none, which is almost always: each
  value is 16 octets smaller. Two `Extra` compare and hash by their octets. A Session
  Establishment Request of oxirush-pfcp with 16 PDRs takes 48,336 octets decoded in place
  of 62,584.
- Breaking: a row of `table!` that is a list of a type without a lifetime, a value that
  borrows nothing (`urr_id: "URR ID" C* UrrId [N4]`), is a `List` in place of a `Vec`.
  Most messages give such a row one value, which the `List` holds in place: a Session
  Establishment Request of oxirush-pfcp with 16 PDRs decodes with 13 allocations in
  place of 61. A list of a type with a lifetime stays a `Vec`. The protocol's
  `Listed::decode_push` takes `&mut impl Entries<Self>`.

### Migration from 0.5

| 0.5 | 0.6 |
|-----|-----|
| `bits! { [crate::ie::Codec, ...] ... }`, `layout!` likewise | `[crate::ie::Codec<'a>, ...]` |
| `pub struct SdfFilter "8.2.5" { ... flow_description "...": TextLv16 if fd, }` in `layout!` | `pub struct SdfFilter<'a> "8.2.5" { ... flow_description "...": TextLv16<'a> if fd, }` |
| a row `network_instance: "Network Instance" O NetworkInstance [N4],` in `table!` | `... O NetworkInstance<'a> [N4],` |
| `1 "Create PDR" grouped "7.5.2.2-1" => CreatePdr;` in `ies!` | `... => CreatePdr<'a>;` |
| `impl Codec for X { fn decode(octets: &[u8]) ... }`, the trait of the values of a protocol, which `bits!`, `layout!` and `table!` implement | `impl<'a> Codec<'a> for X<'a> { fn decode_with<'i, M: MakeOctets<'i, 'a>>(octets: &'i [u8]) ... }`, its octets made by `M::octets(slice)`; the trait has `decode(octets: &'a [u8])`, which calls `decode_with::<Borrowing>` |
| `impl Field for X { fn read(octets: &mut &[u8]) -> Option<Self> }` | `impl<'a> Field<'a> for X { fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> }`, the fields that it holds read with `read_with::<M>`; `read` is provided |
| `type Raw = RawIe;` and `fn raw(key, content: &[u8]) -> RawIe` of a `Protocol` | `type Raw<'a> = RawIe<'a>;` and `fn raw<'i, 'o, M: MakeOctets<'i, 'o>>(key, content: &'i [u8]) -> RawIe<'o>` |
| `fn decode_push(list: &mut Vec<Self>, octets: &[u8]) -> bool` and `decode_into` of the protocol's trait `Listed` | `fn decode_push<'i, M: MakeOctets<'i, 'a>>(list: &mut impl Entries<Self>, octets: &'i [u8]) -> bool`, `decode_into` likewise |
| `tables::decode_scope(octets)`, `decode_scope_into(&mut scope, octets)`, `decode_scope_sized(...)` | `decode_scope::<Borrowing, _>(octets)`, or `Copying` for a scope that borrows nothing; `decode_scope_sized::<M, _>(&mut scope, octets, false)` |
| `tables::reread(&scope)` | `scope.reread()` |
| `Octets::copied(slice)` | `Octets::from(slice)`, or `Octets::from(slice.to_vec())` to own |
| `Octets::from(&slice)`, which copied | the same, which borrows `slice`: `Octets::from(slice.to_vec())`, or `.into_owned()`, to keep the octets after `slice` |
| a field or a return of type `Octets`, `Lv8`, `Rest` or another octet kind in a type of your own | `OwnedOctets`, `OwnedLv8`, `OwnedRest` to keep it, or `Octets<'a>`, `Lv8<'a>`, `Rest<'a>` with the lifetime of the type |
| `extra: Octets::default()`, `extra: Octets::from(vec)` of a value | `extra: Extra::default()`, `extra: Extra::from(vec)` |
| `scope.urr_id = vec![id];` of a list of values that borrow nothing | `scope.urr_id = [id].into();`, or `vec![id].into()` |
| a value type of your own in a row of `table!`, or a field kind of your own in a `layout!` | `impl IntoOwned for X<'_>`, or `owned_as_itself!(X)` for one that borrows nothing |
| `impl FieldTree for X` | `impl<'a> FieldTree<'a> for X` |
| `fn f<S: Scope>(scope: &S)`, `impl TreeScope for X` | `fn f<'a, S: Scope<'a>>(scope: &S)`, `impl<'a> TreeScope<'a> for X<'a>` |
| `fn is_null(ie: &Self::Raw)` and the other methods of `Checking` and `TreeProtocol` on an IE of no row; `fn read_raw(...) -> Result<Self::Raw, Refused>` | `fn is_null(ie: &Self::Raw<'_>)`; `fn read_raw<'a>(...) -> Result<Self::Raw<'a>, Refused>` |
| `reads_itself!(crate::values::Imsi, Apn)` | `reads_itself!(Imsi<'a>, Apn<'a>)`, invoked where the types are in scope |
| the `Message` of a protocol, which `messages!` writes the items of | `Message<'a>`, beside the `Body<'a>` and `OwnedBody` that `messages!` writes; an alias `OwnedMessage` of the protocol's own |
| `struct HeartbeatRequest`, a struct of `table!` named in a field or a return | `HeartbeatRequest<'a>`, or its alias `OwnedHeartbeatRequest` |

Every crate of a program that takes oxirush-utils moves to 0.6 at once: with 0.5 and 0.6
in one build, two `tree::Value` types and two `identity` types do not mix, and the crates
pass them between them.

## 0.5.0 - 2026-11-29

### Added

- `fields::Read`: what the accessor of a row gives of its IE. `bits!` writes it for each
  value, `layout!` for each value and, with `read FIELD: TYPE`, as that field, `table!`
  for each scope, and `reads_itself!` for a value written by hand.
- `tables::WrongMessage`, and `as_<message>()` and `as_<message>_mut()` of the message
  that `messages!` writes beside its body: the message of a type, or `WrongMessage`,
  which names the type asked for and the type of the message.

### Changed

- Breaking: every row of a scope that `table!` writes has an accessor named as its field,
  not only the mandatory ones, and the accessor of a row there once gives what `Read`
  gives: the value of an IE of one field (a `CauseValue`, a number), or the IE.
- Breaking: `Missing` has `mandatory`, and says "the mandatory" only of a mandatory row.

## 0.4.0 - 2026-11-29

### Added

- The scope that `table!` writes has `set_<row>()`, which gives a row there once its value
  in place, `push_<row>()`, which adds one to a list, and `clear_<row>()`, which removes
  the row; the body that `messages!` writes has `as_<message>()` and
  `as_<message>_mut()`, the message that it is or `None`.
- The scope that `table!` writes has an accessor of each mandatory row, named as its
  field: `request.rat_type()` gives the value, or the values of a list, or `Missing`,
  which names the row, the scope and its table, as a received message may lack it. The
  field stays an `Option` (or a list).

### Changed

- Breaking: `Checking::of_no_row()` takes the table of the scope, beside the path and the
  IE, so that a protocol tells an IE of no row by the rows that the table has: GTPv2-C
  tells an IE whose spare bits are set by its instance. An implementation that does not
  need the table ignores it.
- Breaking: the `new()` of a scope that `table!` writes takes a mandatory row that is a
  list as its values, in any collection or iterator (`[bearer]`, `vec![a, b]`,
  `iter.map(...)`), where it took one value. A call that passed one value passes it in
  an array: `new(pdr, far)` becomes `new([pdr], [far])`.

## 0.3.0 - 2026-11-16

### Added

- The feature `fields`: the fields that the codecs of a protocol of type, length and
  value lay out their values on. They are numbers, narrow values of a few bits, octets
  after a length, lists, addresses, PLMNs, FQDNs, text, digits (also a TBCD string up to
  the end of an IE) and secrets, each with its tree and what its tree takes. `put`
  refuses a field too long for its length. A check reports a `Finding`, which the
  protocol turns into its own deviation (`Deviate`). `Layout` is the layout of a value,
  and `Layout::differences` compares it with the cells of the figure of its clause.
- The macros of `fields`, which write a value from its description: `bits!` (flags and
  fields by octet, lowest bit and width), `layout!` (fields that are always there, an
  octet of flags, fields that the flags make present, and unknown octets) and
  `named_values!` (a table of named values, with the tree name of a value and the value
  that the others are read as). Each writes the codec, the check, the tree and what the
  tree takes, on the traits that the protocol's crate names. `bits!` with `over` writes
  the accessors of the fields over the octets of an existing value: a getter and a
  setter for each field, and a getter and a setter of its bits (`_raw`). The setter
  refuses a value that the bits of its field cannot hold (`OutOfRange`: "8 is more than
  7, the most that its bits hold"); the setter of bits writes them as they are given.
- The feature `tables`: the tables of the IEs of a protocol of type, length and value
  (`Row`, `Role`, `Table`, `Repeat`, `On`), over what the protocol gives through
  `Protocol`: the key of an IE in its scope, its framing, the IEs that a scope keeps as
  octets, its presences and its interfaces. A typed scope of a message or a grouped IE
  (`Scope`) decodes, encodes in the order of the wire or of the table, and gives the
  entries of a row. A row may name its IE's instance after its type, for a protocol
  whose key is a type and an instance, as GTPv2-C's. A table has 127 rows at most.
- The macros of `tables`: `table!` writes the scope of a table from its rows (the
  struct, its builders and constructors, its codec, its check and its tree), `ies!` a
  protocol's IE types (`IeTypeInfo`, `Form`, what their trees take and the trees of
  their values), and `messages!` its message types (`MessageTypeInfo`) and the body of a
  message.
- With `tables` and `tree`: the trees of the scopes and the paths of the tree of a
  message (`select`, `set`, `row_at`, `located`), over what the protocol gives through
  `TreeProtocol`. With `TreeProtocol::WIRE_ORDER`, the trees keep the order of the wire,
  for a protocol whose senders order their IEs as they like, and encode back to the same
  octets.
- `tree::Takes` says what the tree of a value takes: a flag, a number, names, octets, a
  text, a name, digits, an address, a PLMN, the tree of a message, a list, an object of
  members each with what it takes, or one of several forms. A type describes its tree
  once, for whoever writes a value and for a path that is checked without a value.
- `tree::read` reads a tree with a function as a value of a named type, and refuses it as
  `from_value` does: for a type that a table describes and that has no `Tree`.
- `Reading::octets_sized` reads octets of a size given at run time, as `octet_array` does
  for a size given as a type parameter, with the same refusal.
- `Map::push` adds a member at the end without searching the object for its name, for a
  name that the object does not have, such as the members that the tree of a type writes
  one after the other. A debug build panics on a name that is there. Pushing
  4096 members takes 145 µs, where `insert` takes 18 ms; in the tree of a NAS
  REGISTRATION ACCEPT of 23 members, pushing them instead of inserting them takes 3 %
  off the time to build it.
- `tools/docx_tables.py` reads the paragraphs, tables and figures of a 3GPP specification
  in .docx, for the tests that compare a crate's tables with its document: the cells of a
  figure by their widths or their grid columns, the label of a row on its left or its
  right, and the octets that a label of the NAS specifications names.

### Changed

- Breaking: the name of a member of a `Map` and the text of a `Value::String` are a
  `Cow<'static, str>`. A name or an enumerated value that the program has as a
  `&'static str` goes into a tree without a copy, and a copy of the tree copies none of
  them. `Value::from(&'static str)`, `tree::text`, `tree::alternative`, `Members::put`
  and `Map::entry` take a `&'static str` or a `String` as it is; shorter-lived text is
  made a `String` first. `Map::insert`, `Map::push`, `FromIterator` and `Extend` take a
  `Cow<'static, str>`. `Map::iter`, `keys`, `get_key_value`, `retain` and the iterators
  of a `&Map` give the names as `&str`. Copying a list of 65,535 entries written with
  `tree!` takes 65,536 allocations instead of 262,140, and 2.6 ms instead of 8.4 ms.
- `tree::unhex` reads eight digits at a time in a `u64`: 32 octets in 26 ns, where
  it took 37 ns, 285 octets in 138 ns (246 ns) and 1500 octets in 564 ns (1130 ns).
  What it reads and refuses is unchanged.

### Removed

- `readme/`, the repository's package that compared the output of each README block
  with the text under it. The blocks check their results with `assert_eq!` and run as
  documentation tests.

### Fixed

- Paths that select many entries of one list no longer take quadratic time. Results,
  errors and the state of the tree after a refused edit are unchanged.
  - `Next::absent_once` no longer scans every place found so far on each call. It
    keeps an index of the valueless places, one per shape. Selecting a member that
    half of the 65,535 entries of a list lack went from 315 ms to 1.5 ms.
  - `remove` and `insert` (and `set` with `null`) remove or insert a run of entries
    of the same list in a single pass, instead of one `Vec::remove` or
    `Vec::insert` per entry. Copying a 65,535-entry list and removing every other
    entry went from 200 ms to 11 ms; copying it and inserting an entry before each
    one went from 1.7 s to 15 ms.
- `set` through `*` gives a member to every entry that lacks it. It gave the member to
  the first such entry only: with 7 entries of which 3 have `sd`, `set` at
  `/slices/*/sd` changed 4. `remove` and `insert` are unchanged: they act only where the
  member is there.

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

- `Tai5gs::from_tac_octets`, the tracking area identity of a PLMN and the three
  octets of a tracking area code, which cannot fail (3GPP TS 38.413 clause 9.3.3.10).
- `Family::names`, the names that the type of a value has, where the family knows
  them: a path refuses a name that the value does not have with them, as
  `Reading::members` refuses it, without an `Absent::Refused` of the family's own.
- `Next::index`, the position of a segment in the path as it is written: a family
  that refuses a segment can say which path the tree has without it, as the paths
  of a NAS message and of an NGAP or S1AP PDU say for `value` after the name of an
  information element.

### Changed

- A name that a value does not have is refused in one wording by the paths and by
  `Reading::members`: `"sts" is not a member that its type has: it has sst, sd`, or
  `of this value` and the members that it has where the family does not know its
  type. Of more than twelve names, both say the nearest to it, or the first eight
  and how many more, as `Reading::named` does: `Reading::members` listed every name,
  and the paths the first twelve and `…`.

## 0.2.1 - 2026-11-08

### Added

- `Next::entry_member`, for a family whose list holds each value under a name, as
  the information elements of a message, `[{"Cause": …}]`: one segment selects the
  value that an entry holds under that name, and an edit there edits the value and
  keeps the entry and its other members. `Next::beside` goes from that value to
  another member of its entry, as the criticality beside an information element.

### Changed

- `set` adds an entry at the position of the length of a list, and makes a list of a
  place that is `null` for the entry at position 0; below an entry that it adds, it
  takes a member as of an empty object, or the entry at position 0. A position past the
  length still selects nothing.

## 0.2.0 - 2026-11-07

### Added

- `identity::Suci`, the SUCI of either form (`Imsi(ImsiSuci)` or `Nai(NaiSuci)`),
  read from a 5GS mobile identity by its SUPI format, with its parts, the NAI form
  of the SUCI of an IMSI, and the text of the service-based interfaces.
- `identity::Algorithm`, the identity of a security algorithm, which ciphering and
  integrity share in 5GS and EPS.
- `Guti5g::to_mapped_eps` and `GutiEps::to_mapped_5g` (3GPP TS 23.003 clause 2.10.2).

### Changed

- The feature `serde` is part of `tree`.
- `Supi` owns its text and needs the feature `alloc`.
- `Reading::member` and `Reading::optional` take the name of the member, not its
  position; a name that the type does not list panics.
- `Value::get` takes the name of a member.
- `to_nas_octets` of `Imsi`, `Imei` and `Imeisv` cannot fail: it takes the three low
  bits of the type of identity.
- An object of a tree is a list without an index; one that is read has 4096 members
  at most.

### Removed

- `Value::pointer`, `pointer_mut`, `take`, `as_null`, `is_u64`, `is_i64`, `is_f64`,
  the trait `tree::Index`, and the comparisons of a tree with a `serde_json::Value`,
  a number or a string.
- `Map::remove` and `Map::shift_insert`, `Entry::or_insert_with`,
  `Entry::or_default`.
- `tree::to_value`, `tree::written_as`, `tree::select_forms_in`, `tree::Form` and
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

The first version.

- `identity`: the PLMN with its NAS and AP codings, TBCD strings, `Imsi`, `Imei`,
  `Imeisv`, `Supi` and `SupiType`, `ImsiSuci` and `NaiSuci` with `RoutingIndicator`
  and `ProtectionScheme`, `Guti5g`, `STmsi5g`, `GutiEps`, `STmsiEps`, `Tai5gs`,
  `TaiEps`, the types of identity, and the grammar of a NAI (`nai::check_realm`,
  `nai::check_username`, with the feature `idna` for internationalized names).
  Values are checked when they are made and print whole; readers of octets are
  canonical, and those named `_tolerant` take what other implementations send.
- `tree`, with the feature `tree`: a JSON tree that keeps the order of its members,
  `tree!`, `Tree` with `Members` and `Reading`, paths with `select`, `paths`, `set`,
  `remove` and `insert`, and `Family` for the rules of a family of messages.
- `tree::serde`, with the feature `serde`: `Serialize` and `Deserialize` through the
  tree, by `impl_serde!`.
- `no_std`, no `unsafe`, no dependency without a feature; MSRV 1.88.
