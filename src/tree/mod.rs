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

//! JSON trees of messages, with paths to select and edit values.
//!
//! If you use this module through another crate, such as oxirush-nas, write
//! `oxirush_nas` for `oxirush_utils` in the examples.
//!
//! A tree is a [`Value`]: JSON whose objects keep the order of their members.
//! The [`tree!`](crate::tree!) macro writes one in code, and `parse` reads JSON
//! text. `use oxirush_utils::tree;` imports the macro and this module.
//!
//! ```
//! use oxirush_utils::tree;
//!
//! let mut message = tree!({
//!     "message-type": "registration-request",
//!     "requested-nssai": [{"sst": 1}, {"sst": 2, "sd": "0000ff"}],
//! });
//!
//! // Select the SST of every slice
//! assert_eq!(tree::select(&message, "/Requested NSSAI/*/sst")?, [&tree!(1), &tree!(2)]);
//!
//! // Edit
//! tree::set(&mut message, "/requested-nssai/0/sd", "000001")?;
//! tree::remove(&mut message, "/requested-nssai/1")?;
//! println!("{message}");
//! # Ok::<(), tree::Error>(())
//! ```
//!
//! ```text
//! {"message-type":"registration-request","requested-nssai":[{"sst":1,"sd":"000001"}]}
//! ```
//!
//! - Implement [`Tree`] to convert your own type.
//! - Use [`select`] and [`paths`] to read a tree.
//! - Use [`set`], [`insert`] and [`remove`] to edit a tree.
//!
//! # How values are written
//!
//! | Value | Tree |
//! |-------|------|
//! | Octets | Hexadecimal text: `"02f839"` |
//! | Whole number | A JSON number from -2^63 to 2^64 - 1 |
//! | Named value | Its name |
//! | Choice | Its name, or `{"name": content}` |
//! | Bit string | Its octets, or `{"value": octets, "length": bits}` if the length varies |
//! | Value with members | An object |
//! | Absent member | Left out, or `null` |
//!
//! Names match without regard to case, spaces and hyphens. See [`same_name`].
//!
//! # Paths
//!
//! A path is a JSON pointer (RFC 6901), such as `/slices/0/sst`. Each segment
//! is one of these:
//!
//! | Segment | Selects |
//! |---------|---------|
//! | A name | A member of an object |
//! | A number | An entry of a list, from 0 |
//! | `*` | Every member or entry |
//! | `-` | The end of a list, for [`insert`] and [`set`] |
//!
//! Write `~1` for a `/` and `~0` for a `~` inside a segment. The empty path is
//! the whole tree. A member named `*` has no path of its own. [`paths`] lists
//! the containing object instead.
//!
//! A path has at most 4096 octets and 64 segments, and selects at most 65,536
//! values.
//!
//! An edit either succeeds completely or leaves the tree unchanged.
//!
//! A protocol can change these rules with [`Family`]. For example, some of its
//! lists may accept `-` for [`insert`] only: see the documentation of the
//! protocol. The functions whose names end in `_in` take a family.
//!
//! # Order of members
//!
//! [`Map`] keeps the order of its members, whatever features of `serde_json`
//! are enabled. A `serde_json::Map` sorts its members unless your build enables
//! `serde_json/preserve_order`, so converting to `serde_json::Value` can lose
//! the order.

mod error;
mod forms;
mod macros;
mod members;
mod path;
pub mod serde;
mod takes;
mod value;
mod walk;

pub use error::{Error, ErrorKind};
pub use forms::{
    alternative, bits, hex, named, nearest, octets, same_name, signed, text, unhex, unsigned,
};
pub(crate) use members::not_a_member;
pub use members::{Members, Read, Reading, Refused, Tree, from_value, member, read};
pub use path::{AsPath, Path, escape, position, segments};
pub use takes::Takes;
pub use value::{Entry, Map, Number, Value};
#[cfg(feature = "tables")]
pub(crate) use {value::same, walk::open_and_set};

pub use walk::{
    Absent, Edit, Family, Key, Listed, Next, Place, Plain, Removal, Root, Step, insert, insert_in,
    open_in, paths, paths_in, places_in, remove, remove_in, select, select_in, set, set_in,
};
