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

use super::forms::{alike, named, nearest, same_name, unhex, unhex_into};
use super::value::{Map, Value, same};
use super::{Error, ErrorKind, escape};
use alloc::borrow::Cow;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cell::Cell;

/// A type that converts to and from a tree.
///
/// Use [`Members`] to write the tree and [`Reading`] to read it.
///
/// ```
/// use oxirush_utils::{tree, tree::{Members, Reading, Refused, Tree, Value}};
///
/// #[derive(Debug)]
/// struct Slice {
///     sst: u8,
///     sd: Option<[u8; 3]>,
/// }
///
/// impl Tree for Slice {
///     const NAME: &'static str = "S-NSSAI";
///
///     fn to_tree(&self) -> Value {
///         let mut members = Members::new();
///         members.put("sst", self.sst);
///         members.put_optional("sd", self.sd.map(|sd| tree::octets(&sd)));
///         members.finish()
///     }
///
///     fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
///         let members = reading.members(value, &["sst", "sd"])?;
///         Ok(Self {
///             sst: reading.member(&members, "sst", u8::from_tree)?,
///             sd: reading.optional(&members, "sd", |value, reading| reading.octet_array(value))?,
///         })
///     }
/// }
///
/// let slice = Slice { sst: 1, sd: Some([0, 0, 0xff]) };
/// assert_eq!(slice.to_tree(), tree!({"sst": 1, "sd": "0000ff"}));
///
/// // The case of a name does not matter
/// let read: Slice = tree::from_value(&tree!({"SST": 2}))?;
/// assert_eq!((read.sst, read.sd), (2, None));
/// let error = tree::from_value::<Slice>(&tree!({"sst": 256})).unwrap_err();
/// assert_eq!(
///     error.to_string(),
///     "invalid S-NSSAI: expected a number from 0 to 255, found 256 at /sst"
/// );
/// # Ok::<(), oxirush_utils::tree::Error>(())
/// ```
pub trait Tree: Sized {
    /// The name of the type in error messages.
    const NAME: &'static str;

    /// Returns the tree of the value.
    fn to_tree(&self) -> Value;

    /// Reads a value from its tree.
    ///
    /// Use the methods of `reading`: they record the reason if the tree is
    /// invalid.
    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused>;
}

macro_rules! unsigned_tree {
    ($($number:ident),*) => {$(
        impl Tree for $number {
            const NAME: &'static str = "number";

            fn to_tree(&self) -> Value {
                (*self).into()
            }

            fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
                Ok(reading.unsigned(value, 0, $number::MAX.into())? as $number)
            }
        }
    )*};
}
unsigned_tree!(u8, u16, u32, u64);

/// A marker that reading failed. The [`Reading`] holds the reason.
#[derive(Debug)]
pub struct Refused;

/// Reads a value from its tree.
///
/// ```
/// # use oxirush_utils::tree::{self, Members, Reading, Refused, Tree, Value};
/// # #[derive(Debug, PartialEq)]
/// # struct Timer { seconds: u32 }
/// # impl Tree for Timer {
/// #     const NAME: &'static str = "GPRS timer";
/// #     fn to_tree(&self) -> Value {
/// #         let mut members = Members::new();
/// #         members.put("seconds", tree::unsigned(self.seconds.into()));
/// #         members.finish()
/// #     }
/// #     fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
/// #         let members = reading.members(value, &["seconds"])?;
/// #         let seconds = reading.member(&members, "seconds", |value, reading| reading.unsigned(value, 0, 11160))?;
/// #         Ok(Self { seconds: seconds as u32 })
/// #     }
/// # }
/// // `Timer` implements `Tree`
/// let timer: Timer = tree::from_value(&oxirush_utils::tree!({"Seconds": 60}))?;
/// assert_eq!(timer, Timer { seconds: 60 });
/// # Ok::<(), tree::Error>(())
/// ```
///
/// # Errors
///
/// - `NoSuchMember`: the type has no member with this name.
/// - `MissingMember`: a required member is absent.
/// - `Value`: the tree does not have the form of the type.
pub fn from_value<T: Tree>(value: &Value) -> Result<T, Error> {
    let mut reading = Reading::new();
    match T::from_tree(value, &mut reading) {
        Ok(value) => Ok(value),
        Err(Refused) => Err(reading.refused(T::NAME)),
    }
}

/// Reads a value with a function instead of the [`Tree`] trait.
///
/// `name` is the name of the type in error messages.
///
/// # Errors
///
/// `read` refuses the tree.
pub fn read<T>(
    value: &Value,
    name: &'static str,
    read: impl FnOnce(&Value, &mut Reading) -> Result<T, Refused>,
) -> Result<T, Error> {
    let mut reading = Reading::new();
    match read(value, &mut reading) {
        Ok(value) => Ok(value),
        Err(Refused) => Err(reading.refused(name)),
    }
}

// Shortens a value for an error message. An object or a list can have a secret
// in it, so this gives only its type.
fn written(value: &Value) -> String {
    if matches!(value, Value::Object(_) | Value::Array(_)) {
        return type_of(value).to_string();
    }
    let text = value.to_string();
    match text.char_indices().nth(40) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text,
    }
}

// What a value is, for an error that must not show it.
pub(crate) fn type_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "a list",
        Value::Object(_) => "an object",
    }
}

fn counted(octets: usize) -> String {
    match octets {
        1 => "1 octet".to_string(),
        _ => format!("{octets} octets"),
    }
}

// Suggests the names closest to `name` if there are too many to list. A name
// from a secret is `None`.
fn some_of(names: &[&str], name: Option<&str>) -> String {
    // The most names that an error lists.
    const ALL: usize = 12;
    let count = names.len();
    match names {
        [one] => return one.to_string(),
        _ if count <= ALL => return format!("one of {}", names.join(", ")),
        _ => {}
    }
    match name.map_or(Vec::new(), |name| nearest(names, name, 3))[..] {
        [] => format!("one of {} and {} more", names[..8].join(", "), count - 8),
        ref near => format!("one of {count}, such as {}", near.join(", ")),
    }
}

pub(crate) fn not_a_member(name: &str, names: &[&str]) -> String {
    match names {
        [] => format!("unknown member {name:?}: the object has no members"),
        _ => format!(
            "unknown member {name:?}, expected {}",
            some_of(names, Some(name))
        ),
    }
}

/// Builds the tree of a value with members.
///
/// The members keep the order in which you add them.
///
/// ```
/// use oxirush_utils::tree::{self, Members};
///
/// // A slice without an SD
/// let mut members = Members::new();
/// members.put("sst", tree::unsigned(1));
/// members.put_optional("sd", None);
/// assert_eq!(members.finish().to_string(), r#"{"sst":1}"#);
/// ```
#[derive(Debug, Default)]
pub struct Members(Map);

impl Members {
    /// Creates an empty object.
    pub fn new() -> Self {
        Self(Map::new())
    }

    /// Adds a member.
    pub fn put(&mut self, name: impl Into<Cow<'static, str>>, value: impl Into<Value>) {
        self.0.insert(name, value);
    }

    /// Adds a member if it is `Some`.
    pub fn put_optional(&mut self, name: impl Into<Cow<'static, str>>, value: Option<Value>) {
        if let Some(value) = value {
            self.put(name, value);
        }
    }

    /// Returns the tree.
    pub fn finish(self) -> Value {
        Value::Object(self.0)
    }
}

#[derive(Debug, Clone)]
enum Name {
    Member(Cow<'static, str>),
    Entry(usize),
}

// The names from the root to the value that is read. The first ones need no
// allocation.
#[derive(Debug)]
struct Names {
    first: [Name; 8],
    others: Vec<Name>,
    count: usize,
}

impl Names {
    #[inline]
    fn push(&mut self, name: Name) {
        match self.first.get_mut(self.count) {
            Some(first) => *first = name,
            None => self.others.push(name),
        }
        self.count += 1;
    }

    #[inline]
    fn pop(&mut self) {
        self.others.pop();
        self.count -= 1;
    }

    fn iter(&self) -> impl Iterator<Item = &Name> {
        self.first.iter().take(self.count).chain(&self.others)
    }
}

/// Reads a value from a tree and records the first error.
///
/// [`Tree::from_tree`] receives one. Every method that reads returns
/// [`Refused`] if the tree is invalid.
#[derive(Debug)]
pub struct Reading {
    at: Names,
    // The first error.
    refusal: Option<Error>,
    // Errors must not show the value.
    secret: bool,
}

/// The members of an object, as returned by [`Reading::members`].
///
/// `Debug` prints the names only, because a value can be a secret.
pub struct Read<'v> {
    names: &'static [&'static str],
    // In the order of the names. A member may be `null`.
    values: Values<'v>,
    // The name after the last one that was read. A type reads its members in
    // the order of the names.
    next: Cell<usize>,
}

// Most types have few members, whose values need no allocation.
enum Values<'v> {
    Few([Option<&'v Value>; 8], usize),
    Many(Vec<Option<&'v Value>>),
}

impl<'v> Values<'v> {
    fn absent(count: usize) -> Self {
        match count {
            0..=8 => Self::Few([None; 8], count),
            _ => Self::Many(alloc::vec![None; count]),
        }
    }

    fn as_slice(&self) -> &[Option<&'v Value>] {
        match self {
            Self::Few(values, count) => &values[..*count],
            Self::Many(values) => values,
        }
    }

    fn as_mut_slice(&mut self) -> &mut [Option<&'v Value>] {
        match self {
            Self::Few(values, count) => &mut values[..*count],
            Self::Many(values) => values,
        }
    }
}

impl core::fmt::Debug for Read<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let there = self.names.iter().zip(self.values());
        let there = there.filter_map(|(name, value)| value.map(|_| name));
        f.write_str("Read")?;
        f.debug_set().entries(there).finish()
    }
}

impl<'v> Read<'v> {
    /// Returns the values in the order of the names passed to
    /// [`members`](Reading::members).
    ///
    /// An absent member is `None`, and so is one that is `null`. Use it for a
    /// type with many members: it does not search for each name.
    ///
    /// ```
    /// use oxirush_utils::{tree, tree::Value};
    ///
    /// // The members in another order than the names, and one that is null
    /// let slice = tree!({"sd": "0000ff", "sst": 1, "name": null});
    /// let numbers = tree::read(&slice, "S-NSSAI", |value, reading| {
    ///     let members = reading.members(value, &["sst", "sd", "name"])?;
    ///     Ok(members.values().map(|value| value.and_then(Value::as_u64)).collect::<Vec<_>>())
    /// })?;
    /// assert_eq!(numbers, [Some(1), None, None]);
    /// # Ok::<(), tree::Error>(())
    /// ```
    pub fn values(&self) -> impl ExactSizeIterator<Item = Option<&'v Value>> + '_ {
        let values = self.values.as_slice().iter();
        values.map(|value| value.filter(|value| !value.is_null()))
    }

    // Returns `None` for `null`, which counts as absent.
    fn value(&self, name: &str) -> Option<&'v Value> {
        let next = self.next.get();
        let position = match self.names.get(next) {
            Some(known) if *known == name => next,
            _ => {
                let position = self.names.iter().position(|known| same(known, name));
                position.expect("a member that its type lists")
            }
        };
        self.next.set(position + 1);
        self.values.as_slice()[position].filter(|value| !value.is_null())
    }
}

impl Reading {
    fn new() -> Self {
        Self {
            at: Names {
                first: [const { Name::Entry(0) }; 8],
                others: Vec::new(),
                count: 0,
            },
            refusal: None,
            secret: false,
        }
    }

    fn refused(self, name: &'static str) -> Error {
        let refusal = self.refusal;
        refusal
            .unwrap_or_else(|| Error::new(ErrorKind::Value, "", "no reason given"))
            .with_type_name(name)
    }

    /// Records an error. Only the first one is kept.
    pub fn refuse(&mut self, kind: ErrorKind, why: impl Into<String>) -> Refused {
        self.record(kind, None, why.into())
    }

    // Records an error about the member that the tree names `name`.
    pub(crate) fn refuse_member(&mut self, kind: ErrorKind, name: &str, why: String) -> Refused {
        let shown = (!self.secret).then_some(name);
        self.record(kind, shown, why)
    }

    fn record(&mut self, kind: ErrorKind, member: Option<&str>, why: String) -> Refused {
        if self.refusal.is_none() {
            let segment = |name: &Name| match name {
                Name::Member(name) => format!("/{}", escape(name)),
                Name::Entry(position) => format!("/{position}"),
            };
            let at: String = self.at.iter().map(segment).collect();
            let error = Error::new(kind, at, why);
            self.refusal = Some(match member {
                Some(name) => error.with_member(name),
                None => error,
            });
        }
        Refused
    }

    /// Records that `expected` was expected instead of `found`.
    pub fn mismatch(&mut self, expected: &str, found: &Value) -> Refused {
        let why = format!("expected {expected}, found {}", self.shown(found));
        self.refuse(ErrorKind::Value, why)
    }

    // The reason for a name that is not in `names`.
    fn unknown(&self, what: &str, name: &str, names: &[&str]) -> String {
        match self.secret {
            false => format!(
                "unknown {what} {name:?}, expected {}",
                some_of(names, Some(name))
            ),
            true => format!("unknown {what}, expected {}", some_of(names, None)),
        }
    }

    /// Same as [`secret`](Self::secret) if `secret` is `true`. Otherwise this
    /// only calls `read`.
    #[doc(hidden)]
    pub fn secret_if<T>(
        &mut self,
        secret: bool,
        read: impl FnOnce(&mut Self) -> Result<T, Refused>,
    ) -> Result<T, Refused> {
        match secret {
            true => self.secret(read),
            false => read(self),
        }
    }

    // Returns `true` inside `secret`.
    #[cfg(feature = "tables")]
    pub(crate) fn is_secret(&self) -> bool {
        self.secret
    }

    /// Reads a secret.
    ///
    /// Errors inside `read` show the type of the value and its length, but
    /// nothing of its content.
    pub fn secret<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, Refused>,
    ) -> Result<T, Refused> {
        let was = core::mem::replace(&mut self.secret, true);
        let read = read(self);
        self.secret = was;
        read
    }

    /// Returns the start of a value for an error message.
    ///
    /// For an object or a list, and inside [`secret`](Self::secret), this is only
    /// its type, such as `a list`.
    pub fn shown(&self, value: &Value) -> String {
        match self.secret {
            true => type_of(value).to_string(),
            false => written(value),
        }
    }

    /// Reads an object whose type has the members `names`.
    ///
    /// Names match by [`same_name`](super::same_name). An unknown or repeated
    /// name is an error.
    pub fn members<'v>(
        &mut self,
        value: &'v Value,
        names: &'static [&'static str],
    ) -> Result<Read<'v>, Refused> {
        let Some(members) = value.as_object() else {
            return Err(self.mismatch("an object", value));
        };
        let mut read = Read {
            names,
            values: Values::absent(names.len()),
            next: Cell::new(0),
        };
        let values = read.values.as_mut_slice();
        let mut next = 0;
        for (written, held) in members {
            // Fast path: the members are in the order of the names.
            let exact = names[next..].iter().position(|name| same(name, written));
            let position = exact.map(|position| next + position);
            let Some(position) = position.or_else(|| named(names, written)) else {
                let why = match self.secret {
                    false => not_a_member(written, names),
                    true if names.is_empty() => {
                        "unknown member: the object has no members".to_string()
                    }
                    true => format!("unknown member, expected {}", some_of(names, None)),
                };
                return Err(self.refuse_member(ErrorKind::NoSuchMember, written, why));
            };
            if values[position].replace(held).is_some() {
                let why = format!("duplicate member {:?}", names[position]);
                return Err(self.refuse_member(ErrorKind::Value, written, why));
            }
            next = position + 1;
        }
        Ok(read)
    }

    /// Reads a required member with `read`.
    ///
    /// For a type that implements [`Tree`](super::Tree), pass its function:
    /// `reading.member(&members, "slice", Slice::from_tree)`.
    ///
    /// # Panics
    ///
    /// Panics if `name` was not passed to [`members`](Self::members).
    pub fn member<'v, T>(
        &mut self,
        of: &Read<'v>,
        name: &'static str,
        read: impl FnOnce(&'v Value, &mut Self) -> Result<T, Refused>,
    ) -> Result<T, Refused> {
        self.at.push(Name::Member(name.into()));
        let Some(value) = of.value(name) else {
            // The name is one of the type, and so shows nothing of a secret.
            let why = "missing member".to_string();
            return Err(self.record(ErrorKind::MissingMember, Some(name), why));
        };
        let value = read(value, self)?;
        self.at.pop();
        Ok(value)
    }

    /// Reads an optional member with `read`. A `null` member counts as absent.
    ///
    /// # Panics
    ///
    /// Panics if `name` was not passed to [`members`](Self::members).
    pub fn optional<'v, T>(
        &mut self,
        of: &Read<'v>,
        name: &'static str,
        read: impl FnOnce(&'v Value, &mut Self) -> Result<T, Refused>,
    ) -> Result<Option<T>, Refused> {
        let Some(value) = of.value(name) else {
            return Ok(None);
        };
        self.at.push(Name::Member(name.into()));
        let value = read(value, self)?;
        self.at.pop();
        Ok(Some(value))
    }

    /// Reads a list, and each entry with `read`.
    ///
    /// For example, `reading.list(value, Slice::from_tree)` reads a list of
    /// slices.
    pub fn list<'v, T>(
        &mut self,
        value: &'v Value,
        mut read: impl FnMut(&'v Value, &mut Self) -> Result<T, Refused>,
    ) -> Result<Vec<T>, Refused> {
        let Some(entries) = value.as_array() else {
            return Err(self.mismatch("a list", value));
        };
        let mut values = Vec::with_capacity(entries.len());
        for (position, entry) in entries.iter().enumerate() {
            self.at.push(Name::Entry(position));
            values.push(read(entry, self)?);
            self.at.pop();
        }
        Ok(values)
    }

    /// Reads a choice: an object with one member out of `names`.
    ///
    /// Returns the index of the name and its content. Read the content inside
    /// [`within`](Self::within), so that errors name the alternative.
    ///
    /// An alternative without content is written as its name alone. If the
    /// choice has one, call [`named`](Self::named) when the value is a string.
    pub fn alternative<'v>(
        &mut self,
        value: &'v Value,
        names: &'static [&'static str],
    ) -> Result<(usize, &'v Value), Refused> {
        let Some(members) = value.as_object() else {
            return Err(self.mismatch("an object with one member", value));
        };
        let mut each = members.iter();
        let (Some((written, held)), None) = (each.next(), each.next()) else {
            let why = format!(
                "expected an object with one member, found {} members",
                members.len()
            );
            return Err(self.refuse(ErrorKind::Value, why));
        };
        let Some(position) = named(names, written) else {
            let why = self.unknown("alternative", written, names);
            return Err(self.refuse_member(ErrorKind::NoSuchMember, written, why));
        };
        Ok((position, held))
    }

    /// Runs `read` and adds `name` to the place of its errors.
    pub fn within<'v, T>(
        &mut self,
        name: impl Into<Cow<'static, str>>,
        value: &'v Value,
        read: impl FnOnce(&'v Value, &mut Self) -> Result<T, Refused>,
    ) -> Result<T, Refused> {
        self.at.push(Name::Member(name.into()));
        let value = read(value, self)?;
        self.at.pop();
        Ok(value)
    }

    /// Reads `true` or `false`.
    pub fn boolean(&mut self, value: &Value) -> Result<bool, Refused> {
        match value.as_bool() {
            Some(read) => Ok(read),
            None => Err(self.mismatch("true or false", value)),
        }
    }

    /// Reads `null`.
    pub fn null(&mut self, value: &Value) -> Result<(), Refused> {
        match value.is_null() {
            true => Ok(()),
            false => Err(self.mismatch("null", value)),
        }
    }

    /// Reads a string.
    pub fn text<'v>(&mut self, value: &'v Value) -> Result<&'v str, Refused> {
        match value.as_str() {
            Some(text) => Ok(text),
            None => Err(self.mismatch("a string", value)),
        }
    }

    /// Reads one of `names` and returns its index.
    ///
    /// Names match by [`same_name`](super::same_name). The booleans match the
    /// names `true` and `false`.
    pub fn named(&mut self, value: &Value, names: &[&str]) -> Result<usize, Refused> {
        let text = match value {
            Value::Bool(true) if names.contains(&"true") => "true",
            Value::Bool(false) if names.contains(&"false") => "false",
            _ => match value.as_str() {
                Some(text) => text,
                None => return Err(self.mismatch("a name", value)),
            },
        };
        named(names, text).ok_or_else(|| {
            let why = self.unknown("name", text, names);
            self.refuse(ErrorKind::Value, why)
        })
    }

    /// Reads a whole number from `lower` to `upper`.
    pub fn unsigned(&mut self, value: &Value, lower: u64, upper: u64) -> Result<u64, Refused> {
        match value.as_u64().or_else(|| value.as_i64()?.try_into().ok()) {
            Some(number) if (lower..=upper).contains(&number) => Ok(number),
            _ => Err(self.outside(value, lower.into(), upper.into())),
        }
    }

    /// Reads a whole number from `lower` to `upper`, which may be negative.
    pub fn signed(&mut self, value: &Value, lower: i64, upper: i64) -> Result<i64, Refused> {
        match value.as_i64() {
            Some(number) if (lower..=upper).contains(&number) => Ok(number),
            _ => Err(self.outside(value, lower.into(), upper.into())),
        }
    }

    #[cold]
    fn outside(&mut self, value: &Value, lower: i128, upper: i128) -> Refused {
        self.mismatch(&format!("a number from {lower} to {upper}"), value)
    }

    /// Reads hexadecimal octets.
    pub fn octets(&mut self, value: &Value) -> Result<Vec<u8>, Refused> {
        match value.as_str().and_then(unhex) {
            Some(octets) => Ok(octets),
            None => Err(self.mismatch("octets of two hexadecimal digits each", value)),
        }
    }

    /// Reads exactly `N` hexadecimal octets.
    pub fn octet_array<const N: usize>(&mut self, value: &Value) -> Result<[u8; N], Refused> {
        let mut octets = [0; N];
        let text = value.as_str();
        if text.is_some_and(|text| text.len() == 2 * N && unhex_into(text, &mut octets)) {
            return Ok(octets);
        }
        // The error of a value that is not `N` octets.
        let octets = self.octets_sized(value, N)?;
        Ok(<[u8; N]>::try_from(octets).expect("N octets"))
    }

    /// Reads exactly `size` hexadecimal octets.
    pub fn octets_sized(&mut self, value: &Value, size: usize) -> Result<Vec<u8>, Refused> {
        let octets = self.octets(value)?;
        if octets.len() == size {
            return Ok(octets);
        }
        let why = format!("expected {}, found {}", counted(size), octets.len());
        Err(self.refuse(ErrorKind::Value, why))
    }

    /// Reads a bit string and returns its octets and its length in bits.
    ///
    /// It is either hexadecimal text, or an object as [`bits`](super::bits)
    /// writes it. Unused bits must be 0.
    pub fn bits(&mut self, value: &Value) -> Result<(Vec<u8>, usize), Refused> {
        if value.as_object().is_none() {
            let octets = self.octets(value)?;
            let length = octets.len() * 8;
            return Ok((octets, length));
        }
        let of = self.members(value, &["value", "length"])?;
        let octets = self.member(&of, "value", |value, reading| reading.octets(value))?;
        let length = self.member(&of, "length", |value, reading| {
            reading.unsigned(value, 0, usize::MAX as u64)
        })? as usize;
        if length.div_ceil(8) != octets.len() {
            let why = format!(
                "expected {} for {length} bits, found {}",
                counted(length.div_ceil(8)),
                octets.len()
            );
            return Err(self.refuse(ErrorKind::Value, why));
        }
        let unused = octets.len() * 8 - length;
        if octets
            .last()
            .is_some_and(|last| last & ((1_u16 << unused) - 1) as u8 != 0)
        {
            let why = format!("expected zeros after bit {length}");
            return Err(self.refuse(ErrorKind::Value, why));
        }
        Ok((octets, length))
    }
}

/// Finds a member by name and returns its exact name and value.
///
/// Names match by [`same_name`](super::same_name).
pub fn member<'m>(members: &'m Map, name: &str) -> Option<(&'m str, &'m Value)> {
    // Fast path: an exact match.
    if let Some(member) = members.get_key_value(name) {
        return Some(member);
    }
    let alike = members.iter().find(|(known, _)| alike(known, name));
    alike.or_else(|| members.iter().find(|(known, _)| same_name(known, name)))
}
