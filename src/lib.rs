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

//! Building blocks for 3GPP protocols: identities, JSON trees with paths, and
//! macros for TLV codecs.
//!
//! ```rust
//! use oxirush_utils::identity::{Guami, Guti5g, Plmn};
//!
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let plmn: Plmn = "310-410".parse()?;
//!     let guti = Guti5g::new(Guami::new(plmn, 0xca, 0x3fe, 0x01)?, 0xdead_beef);
//!
//!     // The three octets of a PLMN in a NAS message, and in an NGAP or S1AP message
//!     assert_eq!(plmn.to_string(), "310-410");
//!     assert_eq!(plmn.to_nas_octets(), [0x13, 0x00, 0x14]);
//!     assert_eq!(plmn.to_ap_octets(), [0x13, 0x40, 0x01]);
//!
//!     // A 5G-GUTI as text, and as a 5GS mobile identity
//!     assert_eq!(guti.to_string(), "5g-guti-310410caff81deadbeef");
//!     let octets = [0xf2, 0x13, 0x00, 0x14, 0xca, 0xff, 0x81, 0xde, 0xad, 0xbe, 0xef];
//!     assert_eq!(guti.to_nas_octets(), octets);
//!     Ok(())
//! }
//! ```
//!
//! # Modules
//!
//! | Module | Purpose | Feature |
//! |--------|---------|---------|
//! | [`identity`] | PLMN, IMSI, IMEI, IMEISV, GUAMI, GUMMEI, GUTI and TAI | none |
//! | `tree` | JSON trees of messages, with paths to select and edit values | `tree` |
//! | [`message`] | The struct of a message, read from a received message | none |
//! | [`fields`] | APN and DNN checks, bit fields and named values | `fields` |
//! | [`tables`] | Messages and grouped IEs, written from their tables | `tables` |
//!
//! The [README](https://github.com/linouxis9/oxirush-utils#readme) has an
//! example of each task.
//!
//! # Features
//!
//! No feature is enabled by default. Besides the modules above, there are:
//!
//! - `alloc` adds `identity::Supi`, `identity::Suci` and the other identities
//!   that hold text. It also adds the NAS octets of IMSI, IMEI and IMEISV.
//! - `idna` checks internationalized realms and usernames.
#![cfg_attr(feature = "alloc", doc = "  See [`identity::nai::check_realm`].")]
#![no_std]
// Links to a disabled module are plain text. docs.rs builds with every feature.
#![cfg_attr(
    not(all(feature = "tree", feature = "tables")),
    allow(rustdoc::broken_intra_doc_links)
)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

#[cfg(feature = "alloc")]
extern crate alloc;

// For the code that the macros write in other crates.
#[cfg(feature = "alloc")]
#[doc(hidden)]
pub extern crate alloc as __alloc;

#[cfg(feature = "fields")]
#[cfg_attr(docsrs, doc(cfg(feature = "fields")))]
pub mod fields;
pub mod identity;
pub mod message;
#[cfg(any(feature = "tree", feature = "fields"))]
mod names;
#[cfg(feature = "tables")]
#[cfg_attr(docsrs, doc(cfg(feature = "tables")))]
pub mod tables;
#[cfg(feature = "tree")]
#[cfg_attr(docsrs, doc(cfg(feature = "tree")))]
pub mod tree;

/// Compiles and runs the examples of the README.
#[cfg(all(doctest, feature = "tree", feature = "fields"))]
#[doc = include_str!("../README.md")]
struct _Readme;
