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

//! The bit rates of the two directions.

/// A bit rate for each direction, in kbps.
///
/// The names prevent a swap: some IEs start with the uplink rate, others with the downlink
/// rate.
///
/// ```
/// use oxirush_utils::identity::Rates;
///
/// // 100 Mbps up, 200 Mbps down
/// let ambr = Rates { uplink: 100_000, downlink: 200_000 };
/// assert_eq!(ambr.uplink, 100_000);
/// // No rate, for a bearer without a guaranteed one
/// assert_eq!(Rates::default(), Rates { uplink: 0, downlink: 0 });
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct Rates {
    /// The rate from the UE to the network, in kbps.
    pub uplink: u64,
    /// The rate from the network to the UE, in kbps.
    pub downlink: u64,
}
