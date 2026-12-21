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

//! The identities of the security algorithms of 5GS and EPS.

/// A security algorithm.
///
/// 5GS and EPS, ciphering and integrity all use the same numbers. For example,
/// `Aes` is 128-NEA2, 128-NIA2, 128-EEA2 and 128-EIA2.
///
/// `try_from` returns the number back as the error if it is above 3.
///
/// ```
/// use oxirush_utils::identity::Algorithm;
///
/// assert_eq!(Algorithm::try_from(2), Ok(Algorithm::Aes));
/// assert_eq!(u8::from(Algorithm::Zuc), 3);
/// assert_eq!(Algorithm::try_from(4), Err(4));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Algorithm {
    /// 0: no protection (NEA0, NIA0, EEA0, EIA0).
    ///
    /// Null integrity is only for unauthenticated emergency sessions.
    Null,
    /// 1: SNOW 3G.
    Snow3g,
    /// 2: AES, in counter mode for ciphering and CMAC for integrity.
    Aes,
    /// 3: ZUC.
    Zuc,
}

impl TryFrom<u8> for Algorithm {
    /// The number that names no algorithm.
    type Error = u8;

    fn try_from(identity: u8) -> Result<Self, u8> {
        match identity {
            0 => Ok(Self::Null),
            1 => Ok(Self::Snow3g),
            2 => Ok(Self::Aes),
            3 => Ok(Self::Zuc),
            other => Err(other),
        }
    }
}

impl From<Algorithm> for u8 {
    fn from(algorithm: Algorithm) -> u8 {
        match algorithm {
            Algorithm::Null => 0,
            Algorithm::Snow3g => 1,
            Algorithm::Aes => 2,
            Algorithm::Zuc => 3,
        }
    }
}
