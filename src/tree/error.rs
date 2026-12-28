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

//! The error type of the tree module.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use core::fmt;

/// The kind of an [`Error`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// The path is malformed, or does not start with the root of the protocol.
    Path,
    /// The path is longer than 4096 octets or 64 segments, or selects more than
    /// 65,536 values.
    Limit,
    /// The value cannot have a member with this name. [`Error::member`] returns it.
    NoSuchMember,
    /// A required member is absent. [`Error::member`] returns its name.
    MissingMember,
    /// The value has no tree of its own: write it as octets.
    OctetsOnly,
    /// The value is not a list, or a list needs an index here.
    NotAList,
    /// The path goes below a number, a string or a boolean.
    Scalar,
    /// The path selects nothing, so there is nothing to edit.
    NothingSelected,
    /// The value does not have the form of its type.
    Value,
    /// A rule of the protocol forbids it.
    Refused,
}

/// An error of a path or a tree, with its place and its reason.
///
/// ```
/// use oxirush_utils::{tree, tree::{ErrorKind}};
///
/// let tree = tree!({"cause": {"value": "congestion"}});
/// let error = tree::select(&tree, "/cause/valeu").unwrap_err();
/// assert_eq!(error.kind(), ErrorKind::NoSuchMember);
/// assert_eq!(error.at(), "/cause/valeu");
/// assert_eq!(error.member(), Some("valeu"));
/// assert_eq!(
///     error.to_string(),
///     "unknown member \"valeu\", expected value at /cause/valeu"
/// );
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Error(Box<Inner>);

// Behind one pointer, so that a `Result` with an `Error` stays small.
#[derive(Clone, PartialEq, Eq)]
struct Inner {
    kind: ErrorKind,
    at: String,
    reason: String,
    type_name: Option<&'static str>,
    code: Option<u16>,
    member: Option<String>,
}

impl Error {
    /// Creates an error.
    pub fn new(kind: ErrorKind, at: impl Into<String>, reason: impl Into<String>) -> Self {
        Self(Box::new(Inner {
            kind,
            at: at.into(),
            reason: reason.into(),
            type_name: None,
            code: None,
            member: None,
        }))
    }

    /// Adds a code that is specific to the protocol.
    pub fn with_code(mut self, code: u16) -> Self {
        self.0.code = Some(code);
        self
    }

    /// Adds the name of the member that is missing, unknown or repeated.
    pub fn with_member(mut self, name: impl Into<String>) -> Self {
        self.0.member = Some(name.into());
        self
    }

    /// Adds the name of the type that was read, such as `S-NSSAI`.
    pub fn with_type_name(mut self, name: &'static str) -> Self {
        self.0.type_name = Some(name);
        self
    }

    /// Returns the name of the type that was read, if there is one.
    ///
    /// [`from_value`](super::from_value) sets it to [`Tree::NAME`](super::Tree::NAME).
    pub fn type_name(&self) -> Option<&'static str> {
        self.0.type_name
    }

    /// Returns the code of the protocol, if there is one.
    pub fn code(&self) -> Option<u16> {
        self.0.code
    }

    /// Returns the name of the member that is missing, unknown or repeated.
    ///
    /// This is `None` for any other error, and for an unknown name inside a
    /// [secret](super::Reading::secret).
    ///
    /// ```
    /// use oxirush_utils::{tree, tree::{ErrorKind, Tree}};
    ///
    /// let slice = tree!({"sd": "0000ff"});
    /// let error = tree::read(&slice, "S-NSSAI", |value, reading| {
    ///     let members = reading.members(value, &["sst", "sd"])?;
    ///     reading.member(&members, "sst", u8::from_tree)
    /// })
    /// .unwrap_err();
    ///
    /// assert_eq!(error.kind(), ErrorKind::MissingMember);
    /// assert_eq!(error.member(), Some("sst"));
    /// assert_eq!(error.at(), "/sst");
    /// ```
    pub fn member(&self) -> Option<&str> {
        self.0.member.as_deref()
    }

    /// Returns the kind of the error.
    pub fn kind(&self) -> ErrorKind {
        self.0.kind
    }

    /// Returns the place of the error, such as `/cause/value`.
    ///
    /// This is empty for the root of the tree. For a missing member, it is the path
    /// that the member would have. For an unknown or repeated member, it is the path
    /// of the object. For a path function, it is the path that was given.
    pub fn at(&self) -> &str {
        &self.0.at
    }

    #[cfg(feature = "tables")]
    pub(crate) fn moved(mut self, path: String) -> Self {
        self.0.at = path;
        self
    }

    // Does nothing if the error has a place already.
    pub(crate) fn located(mut self, path: &str) -> Self {
        if self.0.at.is_empty() {
            self.0.at = String::from(path);
        }
        self
    }

    /// Returns the reason, without the type and the place.
    ///
    /// ```
    /// use oxirush_utils::{tree, tree::Tree};
    ///
    /// let slice = tree!({"sst": 256});
    /// let error = tree::read(&slice, "S-NSSAI", |value, reading| {
    ///     let members = reading.members(value, &["sst"])?;
    ///     reading.member(&members, "sst", u8::from_tree)
    /// })
    /// .unwrap_err();
    ///
    /// assert_eq!(error.type_name(), Some("S-NSSAI"));
    /// assert_eq!(error.reason(), "expected a number from 0 to 255, found 256");
    /// assert_eq!(error.at(), "/sst");
    /// ```
    pub fn reason(&self) -> &str {
        &self.0.reason
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(name) = self.0.type_name {
            write!(f, "invalid {name}: ")?;
        }
        f.write_str(&self.0.reason)?;
        match self.0.at.is_empty() {
            true => Ok(()),
            false => write!(f, " at {}", self.0.at),
        }
    }
}

/// Shows the message, for a `main` that returns the error.
impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Error({:?})", format!("{self}"))
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_the_message() {
        let error = Error::new(ErrorKind::Value, "/sst", "expected a number, found \"x\"");
        assert_eq!(
            format!("{:?}", error.with_type_name("S-NSSAI")),
            r#"Error("invalid S-NSSAI: expected a number, found \"x\" at /sst")"#
        );
    }

    #[test]
    fn an_error_is_one_pointer() {
        assert_eq!(size_of::<Error>(), size_of::<usize>());
        assert_eq!(size_of::<Result<(), Error>>(), size_of::<usize>());
    }
}
