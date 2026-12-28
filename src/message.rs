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

//! The message structs of a protocol, and how to read one from a received message.
//!
//! A protocol crate has a type `Message` for every message, and a struct for each of them.
//! [`MessageBody`] links the two. `Message` has these methods:
//!
//! | Method | Returns |
//! |--------|---------|
//! | `message.body::<T>()` | `&T`, or [`WrongMessage`] if it is another message |
//! | `message.body_mut::<T>()` | `&mut T`, or [`WrongMessage`] |

use core::fmt;

/// The struct of one message of a protocol.
///
/// Use it to write code for any message: `B::MESSAGE_TYPE` is its type, and
/// `message.body::<B>()` returns it from a received message. The crate of the protocol
/// implements it.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not the struct of a message",
    label = "the struct of a message is expected here"
)]
pub trait MessageBody: Sized {
    /// The type of every message of the protocol.
    type Message;
    /// The type of [`MESSAGE_TYPE`](Self::MESSAGE_TYPE).
    type MessageType: Copy + Eq + fmt::Debug;
    /// The message type in the header.
    ///
    /// In some protocols, two structs have the same one.
    const MESSAGE_TYPE: Self::MessageType;
    /// The name of the message.
    const NAME: &'static str;

    // `body` and `body_mut` of `Message` call these two.
    #[doc(hidden)]
    fn __of(message: &Self::Message) -> Option<&Self>;
    #[doc(hidden)]
    fn __of_mut(message: &mut Self::Message) -> Option<&mut Self>;
}

/// The error of `body` and `body_mut`: another message than the expected one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrongMessage {
    /// The name of the expected message.
    pub expected: &'static str,
    /// The name of the actual message, or `None` if its type is unknown.
    pub found: Option<&'static str>,
}

impl fmt::Display for WrongMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let found = self.found.unwrap_or("an unknown message type");
        write!(f, "expected {}, found {found}", self.expected)
    }
}

impl core::error::Error for WrongMessage {}
