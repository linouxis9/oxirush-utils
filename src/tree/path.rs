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

//! The grammar of a path: the segments of a JSON pointer, with a position, `*` and `-`;
//! a path read once.

use super::{Error, ErrorKind};
use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// The most octets that a path has.
pub(crate) const MAX_OCTETS: usize = 4096;
/// The most segments that a path has, the root among them. A tree that is nested deeper
/// is one value from there on.
pub(crate) const MAX_SEGMENTS: usize = 64;
/// The most values that a path selects: as many as the longest list of the application
/// protocols has, the 65,536 connections of an NG RESET (maxnoofNGConnectionsToReset of
/// TS 38.413), so that `*` takes each entry of any list that a message has.
pub(crate) const MAX_SELECTED: usize = 65_536;

/// The segments of a path: the text between its `/`, with `~1` for a `/` and `~0` for a
/// `~` in a segment, as a JSON pointer (RFC 6901) writes them.
///
/// The empty path has no segment: it is the path of the tree itself.
///
/// # Errors
///
/// The kind `Path` for other text that does not start with `/` and for a `~` that is
/// followed by neither `0` nor `1`; the kind `Limit` for more than 4096 octets or 64
/// segments.
///
/// ```
/// use oxirush_utils::tree;
///
/// assert_eq!(tree::segments("/nas/5g-guti/guti/tmsi")?, ["nas", "5g-guti", "guti", "tmsi"]);
/// assert_eq!(tree::segments("/a~1b/~0")?, ["a/b", "~"]);
/// assert!(tree::segments("nas/5gmm-cause").is_err());
/// # Ok::<(), oxirush_utils::tree::Error>(())
/// ```
pub fn segments(path: &str) -> Result<Vec<String>, Error> {
    if path.len() > MAX_OCTETS {
        let reason = format!("a path has {MAX_OCTETS} octets at most");
        // The start of the path says which one it is.
        let start = path
            .char_indices()
            .nth(64)
            .map_or(path, |(end, _)| &path[..end]);
        return Err(Error::new(ErrorKind::Limit, start, reason));
    }
    if path.is_empty() {
        return Ok(Vec::new());
    }
    let Some(rest) = path.strip_prefix('/') else {
        let reason = format!("{path:?} is no path: a path starts with \"/\"");
        return Err(Error::new(ErrorKind::Path, path, reason));
    };
    let mut parts = Vec::new();
    for part in rest.split('/') {
        if parts.len() == MAX_SEGMENTS {
            let reason = format!("a path has {MAX_SEGMENTS} segments at most");
            return Err(Error::new(ErrorKind::Limit, path, reason));
        }
        let mut decoded = String::with_capacity(part.len());
        let mut characters = part.chars();
        while let Some(character) = characters.next() {
            decoded.push(match (character, character == '~') {
                (plain, false) => plain,
                (_, true) => match characters.next() {
                    Some('0') => '~',
                    Some('1') => '/',
                    _ => {
                        let reason = "in a path, \"~\" is followed by 0 or 1, which stand for \
                                      \"~\" and \"/\"";
                        return Err(Error::new(ErrorKind::Path, path, reason));
                    }
                },
            });
        }
        parts.push(decoded);
    }
    Ok(parts)
}

/// A path read once: its text, and its segments as [`segments`] gives them. A path that
/// is read many times is parsed once, and each function that takes a path takes it as
/// it is.
///
/// ```
/// use oxirush_utils::tree;
/// use oxirush_utils::tree::Path;
///
/// let path = Path::new("/slices/*/sst")?;
/// assert_eq!(path.segments(), ["slices", "*", "sst"]);
/// assert_eq!(path.as_str(), "/slices/*/sst");
///
/// let tree = tree!({"slices": [{"sst": 1}, {"sst": 2}]});
/// assert_eq!(tree::select(&tree, &path)?, tree::select(&tree, "/slices/*/sst")?);
/// assert!(Path::new("slices").is_err());
/// # Ok::<(), tree::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Path {
    text: String,
    segments: Vec<String>,
}

impl Path {
    /// The path that `text` writes.
    ///
    /// # Errors
    ///
    /// Those of [`segments`].
    pub fn new(text: &str) -> Result<Self, Error> {
        Ok(Self {
            segments: segments(text)?,
            text: text.into(),
        })
    }

    /// The path as it was written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Its segments, without their escapes: none for the empty path, the path of the
    /// tree itself.
    pub fn segments(&self) -> &[String] {
        &self.segments
    }
}

impl core::fmt::Display for Path {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.text)
    }
}

impl core::str::FromStr for Path {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Self::new(text)
    }
}

/// What a function of a path takes: the text of a path, which it reads (a `&str`, a
/// `String`, a `Cow<str>`, anything that is text), or a [`Path`] that was read already.
pub trait AsPath {
    /// The path, read.
    ///
    /// # Errors
    ///
    /// Those of [`segments`], for text.
    fn as_path(&self) -> Result<Cow<'_, Path>, Error>;
}

impl<T: AsRef<str> + ?Sized> AsPath for T {
    fn as_path(&self) -> Result<Cow<'_, Path>, Error> {
        Path::new(self.as_ref()).map(Cow::Owned)
    }
}

impl AsPath for Path {
    fn as_path(&self) -> Result<Cow<'_, Path>, Error> {
        Ok(Cow::Borrowed(self))
    }
}

/// The position that a segment is: a number as decimal writes it, without a sign and
/// without a zero before it.
///
/// ```
/// use oxirush_utils::tree::position;
///
/// assert_eq!((position("0"), position("12")), (Some(0), Some(12)));
/// assert_eq!((position("01"), position("+1"), position("-")), (None, None, None));
/// ```
pub fn position(segment: &str) -> Option<usize> {
    let plain = !segment.is_empty()
        && segment.bytes().all(|digit| digit.is_ascii_digit())
        && (segment == "0" || !segment.starts_with('0'));
    segment.parse().ok().filter(|_| plain)
}

/// A segment as a path writes it: `~0` for its `~`, and `~1` for its `/`.
///
/// ```
/// use oxirush_utils::tree::escape;
///
/// assert_eq!(escape("a/b~c"), "a~1b~0c");
/// assert_eq!(escape("5gmm-cause"), "5gmm-cause");
/// ```
pub fn escape(segment: &str) -> Cow<'_, str> {
    match segment.contains(['~', '/']) {
        true => Cow::Owned(segment.replace('~', "~0").replace('/', "~1")),
        false => Cow::Borrowed(segment),
    }
}
