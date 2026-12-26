# Benchmarks of oxirush-utils

The tree benchmarks use JSON shaped like NGAP and S1AP Initial Context Setup
Requests. Both implementations read the same input and select the same value.
The trees are synthetic inputs for JSON operations.

## Run them

```sh
cd benches
cargo bench --bench tree          # times, with criterion
cargo bench --bench allocations   # allocations of one call
```

Add part of a name to run fewer benchmarks: `cargo bench --bench tree -- read-tree`.

## Cases

- `read-tree` and `read-eps` parse the NGAP and S1AP examples of 925 and 866 octets.
- `select` parses the path on every call. `select-parsed` reuses it.
  `serde_json::Value::pointer` returns one value. A tree selector returns a list.
- `refused-edit` tries to set a member of an absent object.
- Object and list edits include a copy. The `copy-` rows measure that copy alone.
- `borrow-`, `keep-` and `unchanged-` use 22 and 23 octets. Owned values
  up to 22 octets fit inline.
- `list-` builds a repeated field with zero, one or two values.
- `imsi-clear` and `imsi-concealed` request the IMSI of a SUCI.

## Results at commit 824b57f

These results predate the S1AP, parsed path and storage cases. The run used
Rust 1.100 on one core of an Intel Xeon E5-2680 v4 in a KVM guest.

| Operation | This crate | serde_json 1 | serde_json is |
|---|---|---|---|
| Read a tree of 925 octets | 5,046 ns | 6,240 ns | 1.2× slower |
| Write the tree | 1,597 ns | 4,139 ns | 2.6× slower |
| Select one value | 425 ns | 473 ns | Comparable |
| Read an object of 4096 members, 39,851 octets | 833 µs | 1,478 µs | 1.8× slower |
| Insert 4096 members one by one | 25.5 ms | 1.32 ms | 19× faster |

The last row is slow because `Map::insert` searches the members one by one. Use
`Map::push` if you know that a name is new: it adds the 4096 members in 330 µs.

Allocations of one call:

| Operation | This crate | Octets | serde_json 1 | Octets |
|---|---|---|---|---|
| Read a tree of 925 octets | 93 | 6,618 | 72 | 14,594 |
| Write the tree | 5 | 2,845 | 8 | 2,040 |
| Select one value | 10 | 521 | 8 | 64 |
| Read an object of 4096 members | 4,108 | 543,434 | 4,731 | 429,138 |
| Insert 4096 members one by one | 4,107 | 477,898 | 4,731 | 429,138 |

### This crate alone

| Operation | Time | Allocations | Octets |
|---|---|---|---|
| Read a PLMN from text | 25 ns | 0 | 0 |
| Read an IMSI from text | 20 ns | 0 | 0 |
| Read a 5G-GUTI from NAS octets | 27 ns | 0 | 0 |
| Read the SUCI of an IMSI from NAS octets | 132 ns | 2 | 20 |
| Write a PLMN as NGAP octets | 9 ns | 0 | 0 |
| Push 4096 new members into an object | 330 µs | 4,107 | 477,898 |
| Copy a list of 65,535 entries | 5.69 ms | 65,536 | 7,602,032 |
| Select a member in the list that half of the entries lack | 2.61 ms | 34 | 4,718,555 |
| Copy the list and set a member in every entry | 55.4 ms | 622,648 | 53,214,291 |
| Copy the list and remove every other entry | 13.0 ms | 131,120 | 17,563,729 |
| Copy the list and insert an entry before each one | 22.3 ms | 196,658 | 30,146,425 |

### How the results were measured

- Commit 824b57f, on 2026-11-15, with Rust 1.100.
- One core of an Intel Xeon E5-2680 v4 (2.4 GHz), in a KVM guest with Linux 7.0.
- Each time is the median of ten runs. The two implementations ran in turns.
- The runs of one row differ by up to 16 %. A new build of the same code can also
  change a time by 15 %, so ignore smaller differences.

## Profile a benchmark

```sh
cd benches
cargo bench --bench tree -- --profile-time 10 read-tree/oxirush-utils
go tool pprof -top target/criterion/read-tree/oxirush-utils/profile/profile.pb
```

Set `PROFILE=flamegraph` to write `flamegraph.svg` instead.
