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

//! The numbers of a PDU session, an EPS bearer and a procedure transaction.

use core::fmt;

macro_rules! numbers {
    ($($(#[$meta:meta])* $name:ident $text:literal;)*) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub u8);

        impl From<$name> for u8 {
            fn from($name(number): $name) -> u8 {
                number
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        #[cfg(feature = "tree")]
        impl From<$name> for crate::tree::Value {
            fn from($name(number): $name) -> Self {
                number.into()
            }
        }

        #[cfg(feature = "tree")]
        impl From<&$name> for crate::tree::Value {
            fn from($name(number): &$name) -> Self {
                number.into()
            }
        }

        #[cfg(feature = "tree")]
        impl crate::tree::Tree for $name {
            const NAME: &'static str = $text;

            fn to_tree(&self) -> crate::tree::Value {
                self.0.into()
            }

            fn from_tree(
                value: &crate::tree::Value,
                reading: &mut crate::tree::Reading,
            ) -> Result<Self, crate::tree::Refused> {
                <u8 as crate::tree::Tree>::from_tree(value, reading).map(Self)
            }
        }

        #[cfg(feature = "tree")]
        crate::impl_serde!($name);
    )*};
}

numbers! {
    /// The identity of a PDU session: 1 to 15, or 0 for none.
    ///
    /// A type of its own, so that the compiler refuses a [`Pti`] in its place. No value is
    /// refused here: `check()` of a message reports a wrong one.
    ///
    /// ```
    /// use oxirush_utils::identity::PduSessionId;
    ///
    /// let session = PduSessionId(5);
    /// assert_eq!((u8::from(session), session.to_string()), (5, "5".into()));
    /// ```
    PduSessionId "PDU session identity";
    /// The identity of an EPS bearer: 5 to 15, or 1 to 4 if both sides support 15 bearers. 0 is
    /// for none.
    EpsBearerId "EPS bearer identity";
    /// The identity of a procedure transaction (PTI): 1 to 254, or 0 for none. 255 is reserved.
    ///
    /// The UE chooses it for a request of session management, and the network answers with it.
    Pti "procedure transaction identity";
}
