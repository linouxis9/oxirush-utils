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

//! The direction of a message.

use super::{Error, Fault};

/// The direction of a message between the UE and the network.
///
/// The numbers are those of the input DIRECTION of the security algorithms (TS 33.501
/// annexes D.2.1.1 and D.3.1.1, TS 33.401 annexes B.1.1 and B.2.1).
///
/// ```
/// use oxirush_utils::identity::Direction;
///
/// assert_eq!(u8::from(Direction::Downlink), 1);
/// assert_eq!(Direction::try_from(0)?, Direction::Uplink);
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Direction {
    /// 0: from the UE to the network.
    Uplink = 0,
    /// 1: from the network to the UE.
    Downlink = 1,
}

impl TryFrom<u8> for Direction {
    type Error = Error;

    fn try_from(number: u8) -> Result<Self, Error> {
        match number {
            0 => Ok(Self::Uplink),
            1 => Ok(Self::Downlink),
            other => {
                let (given, max) = (other.into(), 1);
                Err(Error::new("direction", Fault::Range { given, max }))
            }
        }
    }
}

impl From<Direction> for u8 {
    fn from(direction: Direction) -> u8 {
        direction as u8
    }
}
