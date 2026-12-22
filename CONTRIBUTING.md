# Contributing to oxirush-utils

## Pull requests

Add a test for what you change. Sign off your commits with `git commit -s`: this
means that you agree to the
[Developer Certificate of Origin](https://developercertificate.org/).

## Tests

```sh
cargo test --all-features
cargo test --features alloc
```

## Fuzzing

```sh
cargo +nightly fuzz run identity -- -max_total_time=60 -max_len=64
cargo +nightly fuzz run paths -- -max_total_time=60 -max_len=512
cargo +nightly fuzz run forms -- -max_total_time=60
```

| Target | Tests |
|--------|-------|
| `identity` | Parsing of every identity, from octets and from text |
| `paths` | Paths and edits on any tree |
| `forms` | Reading of any JSON as a value |

CI runs each target for a minute on every push, and for longer on most nights. An input
that made a target fail is in `fuzz/seeds/`. After a change of a target, run its tests with
`cargo test --lib --manifest-path fuzz/Cargo.toml`.

## Benchmarks

See [`benches/README.md`](benches/README.md).

## 3GPP documents

`tools/docx_tables.py` reads the tables and figures of a 3GPP specification in
.docx format. The protocol crates use it to compare their tables with the
specification.
