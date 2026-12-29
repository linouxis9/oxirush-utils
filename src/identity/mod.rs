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

//! 3GPP identities: PLMN, IMSI, IMEI, SUPI, SUCI, GUAMI, GUMMEI, GUTI and TAI.
//!
//! If you use this module through another crate, such as oxirush-nas, write
//! `oxirush_nas` for `oxirush_utils` in the examples.
//!
//! A value is checked when you create it. Encoding does not fail, except for the
//! NAI form of an IMSI: see [`NaiSuci::to_nas_octets`]. `Display` and `Debug` print
//! the whole identity as text. Nothing is masked.
//!
//! The types that hold text or a list need the feature `alloc` of oxirush-utils:
//! [`Supi`], [`Suci`], [`ImsiSuci`], [`NaiSuci`] and [`tbcd`]. So do the NAS octets
//! of [`Imsi`], [`Imei`] and [`Imeisv`].
//!
//! ```
//! use oxirush_utils::identity::{Guami, Guti5g, Imsi, Plmn};
//!
//! let plmn: Plmn = "208-93".parse()?;
//! // The AMF by its region, set and pointer, and a 5G-TMSI
//! let guti = Guti5g::new(Guami::new(plmn, 0xca, 0x3fe, 0x01)?, 0xdead_beef);
//! println!("{plmn} {guti} {}", Imsi::new("208930000000001")?);
//! # Ok::<(), oxirush_utils::identity::Error>(())
//! ```
//!
//! ```text
//! 208-93 5g-guti-20893caff81deadbeef 208930000000001
//! ```
//!
//! With the feature `tree` of oxirush-utils, an identity is its text in a tree and in serde. A
//! [`Suci`] has neither: use [`ImsiSuci`] or [`NaiSuci`]. A [`Direction`] is `"uplink"` or
//! `"downlink"`, and [`Rates`] are `{"dl-kbps": 200000, "ul-kbps": 100000}`.
//!
//! ```
//! # #[cfg(feature = "tree")] {
//! use oxirush_utils::identity::Plmn;
//!
//! let plmn: Plmn = serde_json::from_str(r#""208-93""#)?;
//! assert_eq!(serde_json::to_string(&plmn)?, r#""208-93""#);
//! # }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Strict and tolerant decoding
//!
//! `from_nas_octets` accepts only octets that follow the specification.
//! Encoding the result gives the same octets back. The one exception is a SUCI in
//! NAI format, whose hexadecimal digits are written in lower case.
//!
//! `from_nas_octets_tolerant` also accepts what a receiver must accept, and some
//! known errors of real equipment. It returns the value with a list of what a
//! sender should have written otherwise:
//!
//! | Type | Also accepted | Clause |
//! |------|---------------|--------|
//! | [`Imsi`], [`Imeisv`] | A wrong end mark after an even number of digits | None: an error of equipment (TS 24.008 clause 10.5.1.4 requires `1111`) |
//! | [`Guti5g`], [`STmsi5g`], [`NaiSuci`], [`ImsiSuci`] | A spare bit that is set | TS 24.007 clause 11.1.4 |
//! | [`ImsiSuci`] | A reserved SUPI format (4 to 7), which is read as an IMSI | TS 24.501 table 9.11.3.4.1 |
//! | [`ImsiSuci`] | A scheme output of an unexpected length | None: only the home network can judge the output |

mod algorithm;
#[cfg(feature = "tree")]
mod as_text;
mod direction;
mod error;
mod guti;
mod nai_suci;
mod numbers;
mod plmn;
mod rates;
mod session;
mod suci;
mod supi;
mod tai;
mod text;
mod types;

pub use algorithm::Algorithm;
pub use direction::Direction;
pub use error::{Error, Fault, Faults};
pub use guti::{Guami, Gummei, Guti5g, GutiEps, STmsi5g, STmsiEps};
#[cfg(feature = "alloc")]
pub use nai_suci::NaiSuci;
#[cfg(feature = "alloc")]
#[doc(inline)]
pub use numbers::tbcd;
pub use numbers::{Imei, Imeisv, Imsi};
pub use plmn::Plmn;
pub use rates::Rates;
pub use session::{EpsBearerId, PduSessionId, Pti};
#[cfg(feature = "alloc")]
pub use suci::{ImsiSuci, Suci};
pub use suci::{ProtectionScheme, RoutingIndicator};
#[cfg(feature = "alloc")]
pub use supi::Supi;
pub use supi::SupiType;
pub use tai::{Tai5gs, TaiEps};
pub use types::{IdentityType, MobileIdentityType5gs, MobileIdentityTypeEps, TypeOf};

/// Decimal digits packed two to an octet, as in a mobile identity.
///
/// For an IMSI, an IMEI or an IMEISV, use the methods of [`Imsi`], [`Imei`] and
/// [`Imeisv`], which check the number of digits.
#[cfg(feature = "alloc")]
#[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
pub mod digits {
    pub use super::numbers::{decode, decode_tolerant, encode};
}

/// Checks of the username and the realm of an NAI (RFC 7542).
///
/// An NAI has the form `username@realm`. Every SUPI that is not an IMSI is an
/// NAI.
pub mod nai {
    #[cfg(feature = "alloc")]
    pub use super::nai_suci::home_network_domain;
    pub use super::nai_suci::{check_realm, check_username};
}

/// A value read by a tolerant decoder, with the errors found.
///
/// The list is empty if the octets follow the specification.
pub type Tolerated<T> = (T, Faults);

// TS 23.003 clause 12.7.1. The first digit selects the assignment mode.
#[cfg(feature = "alloc")]
pub(crate) fn valid_nid(digits: &[u8]) -> bool {
    digits.len() == 11
        && matches!(digits[0], b'0'..=b'2')
        && digits.iter().all(u8::is_ascii_hexdigit)
}
