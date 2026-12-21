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

//! The syntax of paths.

use super::{Error, ErrorKind};
use alloc::borrow::Cow;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub(crate) const MAX_OCTETS: usize = 4096;
pub(crate) const MAX_SEGMENTS: usize = 64;
// The longest list of an application protocol: maxnoofNGConnectionsToReset (TS
// 38.413).
pub(crate) const MAX_SELECTED: usize = 65_536;

/// Splits a path into its segments and resolves `~0` and `~1`.
///
/// The empty path has no segments.
///
/// # Errors
///
/// - `Path`: the text is not empty and does not start with `/`, or a `~` is not
///   followed by `0` or `1`.
/// - `Limit`: the path is longer than 4096 octets or 64 segments.
///
/// # Examples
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
        let reason = format!(
            "expected a path of at most {MAX_OCTETS} octets, found {}",
            path.len()
        );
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
        let reason = "expected a path that starts with \"/\"";
        return Err(Error::new(ErrorKind::Path, path, reason));
    };
    let mut parts = Vec::new();
    for part in rest.split('/') {
        if parts.len() == MAX_SEGMENTS {
            let reason = format!("expected a path of at most {MAX_SEGMENTS} segments");
            return Err(Error::new(ErrorKind::Limit, path, reason));
        }
        if !part.contains('~') {
            parts.push(String::from(part));
            continue;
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
                        let reason = "expected 0 or 1 after \"~\"";
                        return Err(Error::new(ErrorKind::Path, path, reason));
                    }
                },
            });
        }
        parts.push(decoded);
    }
    Ok(parts)
}

/// A parsed path.
///
/// Parse a path once if you use it often. Every function that takes a path
/// accepts a `Path` or text.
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
    /// Parses a path.
    ///
    /// # Errors
    ///
    /// Same as [`segments`].
    pub fn new(text: &str) -> Result<Self, Error> {
        Ok(Self {
            segments: segments(text)?,
            text: text.into(),
        })
    }

    /// Returns the path as text.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Returns the segments, with `~0` and `~1` resolved.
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

/// A path argument: a [`Path`] or any text.
pub trait AsPath {
    /// Returns the parsed path.
    ///
    /// # Errors
    ///
    /// Same as [`segments`].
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

/// Parses a segment as an index.
///
/// Returns `None` for a sign or a leading zero.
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

/// Escapes a name for a path: `~` becomes `~0` and `/` becomes `~1`.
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
