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

//! Functions that select and edit values by path, and the [`Family`] trait.

use super::forms::same_name;
use super::member;
use super::members::type_of;
use super::not_a_member;
use super::path::{AsPath, MAX_OCTETS, MAX_SEGMENTS, MAX_SELECTED, Path, escape, position};
use super::value::{Map, Value};
use super::{Error, ErrorKind};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

/// The first segment of the paths of a family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Root<'a> {
    /// The name, such as `nas`. Empty if there is no root.
    pub name: &'a str,
    /// The segments that the root replaces. Empty if the root is the whole
    /// tree.
    pub stands_for: &'a [&'a str],
    /// Whether every path must start with the root.
    pub required: bool,
}

impl<'a> Root<'a> {
    /// No root: paths start at the top of the tree.
    pub const NONE: Root<'static> = Root {
        name: "",
        stands_for: &[],
        required: false,
    };

    /// Creates a root.
    pub const fn new(name: &'a str, stands_for: &'a [&'a str], required: bool) -> Self {
        Self {
            name,
            stands_for,
            required,
        }
    }
}

/// The kind of an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Edit {
    /// Sets a member or an entry.
    Set,
    /// Removes a member or an entry.
    Remove,
    /// Inserts an entry into a list.
    Insert,
    /// Replaces a value by its decoded form. See [`open_in`].
    Open,
}

/// One step from a value to a value inside it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Key {
    /// A member, by its exact name.
    Name(String),
    /// An entry, by its index.
    Position(usize),
    /// The end of a list.
    End,
}

// The keys of the places of an edit. Each one refers to the key before it, so
// that places share their prefix.
#[derive(Debug, Default)]
struct Links {
    links: Vec<Link>,
    // The names of the keys, one after the other.
    names: String,
}

#[derive(Debug, Clone, Copy)]
struct Link {
    key: LinkKey,
    before: Option<u32>,
    // The number of keys, with this one.
    depth: u32,
}

#[derive(Debug, Clone, Copy)]
enum LinkKey {
    // From the first octet to the second one of `Links::names`.
    Name(usize, usize),
    Position(usize),
    End,
}

impl Links {
    fn add(&mut self, key: LinkKey, before: Option<u32>) -> Option<u32> {
        let depth = 1 + self.get(before).map_or(0, |link| link.depth);
        self.links.push(Link { key, before, depth });
        Some(self.links.len() as u32 - 1)
    }

    fn name(&mut self, name: &str, before: Option<u32>) -> Option<u32> {
        // The entries of a list mostly have the same members.
        if !self.names.ends_with(name) {
            self.names.push_str(name);
        }
        let end = self.names.len();
        self.add(LinkKey::Name(end - name.len(), end), before)
    }

    fn get(&self, at: Option<u32>) -> Option<Link> {
        self.links.get(at? as usize).copied()
    }

    // Writes the keys of a place over those of another one, whose names it keeps
    // if they are the same.
    fn write_keys(&self, at: Option<u32>, keys: &mut Vec<Key>) {
        let mut link = self.get(at);
        let depth = link.map_or(0, |link| link.depth);
        keys.resize_with(depth as usize, || Key::End);
        for key in keys.iter_mut().rev() {
            let Some(Link {
                key: to, before, ..
            }) = link
            else {
                break;
            };
            match (to, key) {
                (LinkKey::Name(start, end), Key::Name(name)) => {
                    let held = &self.names[start..end];
                    if name != held {
                        name.clear();
                        name.push_str(held);
                    }
                }
                (LinkKey::Name(start, end), key) => {
                    *key = Key::Name(String::from(&self.names[start..end]));
                }
                (LinkKey::Position(position), key) => *key = Key::Position(position),
                (LinkKey::End, key) => *key = Key::End,
            }
            link = self.get(before);
        }
    }

    fn keys(&self, at: Option<u32>) -> Vec<Key> {
        let mut keys = Vec::new();
        self.write_keys(at, &mut keys);
        keys
    }

    // The exact name of a member and the place of its object.
    fn member(&self, at: Option<u32>) -> Option<(&str, Option<u32>)> {
        let link = self.get(at)?;
        let LinkKey::Name(start, end) = link.key else {
            return None;
        };
        Some((&self.names[start..end], link.before))
    }

    // The index of an entry, and the place of its list.
    fn entry(&self, at: Option<u32>) -> Option<(usize, Option<u32>)> {
        match self.get(at)? {
            Link {
                key: LinkKey::Position(position),
                before,
                ..
            } => Some((position, before)),
            _ => None,
        }
    }
}

/// A place that a path has reached. It may have no value yet.
#[derive(Debug, Clone)]
pub struct Place<'v, S> {
    value: Option<&'v Value>,
    shape: S,
    // Its last key. Only kept for an edit.
    at: Option<u32>,
    // Set by `Next::entry_member`.
    entry: Option<&'v Map>,
}

impl<'v, S> Place<'v, S> {
    /// Returns the value, or `None` if it is absent.
    pub fn value(&self) -> Option<&'v Value> {
        self.value
    }

    /// Returns what the family knows about the place.
    pub fn shape(&self) -> &S {
        &self.shape
    }
}

/// Collects the places that a segment selects.
///
/// A family receives it in [`step`](Family::step) and adds places to it.
#[derive(Debug)]
pub struct Next<'v, S> {
    found: Vec<Place<'v, S>>,
    from: Option<u32>,
    links: Links,
    tracking: bool,
    edit: Option<Edit>,
    last: bool,
    // The index of the segment in the path as written.
    index: Option<usize>,
    // Places to replace, with their decoded values.
    opened: Vec<(Option<u32>, Value)>,
    overflow: bool,
    // For `absent_once`: how much of `found` is indexed, and the first absent
    // place of each shape. This keeps repeated calls linear.
    scanned: usize,
    valueless: Vec<usize>,
}

impl<'v, S> Next<'v, S> {
    // A family can add many places in one call. Reject the excess before
    // allocating either the place or its edit links.
    fn accepts(&mut self, count: usize) -> bool {
        self.overflow |= count > MAX_SELECTED - self.found.len() - self.opened.len();
        !self.overflow
    }

    fn put(
        &mut self,
        value: Option<&'v Value>,
        shape: S,
        entry: Option<&'v Map>,
        track: impl FnOnce(&mut Links, Option<u32>) -> Option<u32>,
    ) {
        if !self.accepts(1) {
            return;
        }
        let at = match self.tracking {
            true => track(&mut self.links, self.from),
            false => None,
        };
        self.found.push(Place {
            value,
            shape,
            at,
            entry,
        });
    }

    fn name(&mut self, name: &str) -> Option<u32> {
        match self.tracking && !self.overflow {
            true => self.links.name(name, self.from),
            false => None,
        }
    }

    /// Adds a member. `name` is its exact name in the tree.
    pub fn member(&mut self, name: &str, value: &'v Value, shape: S) {
        self.put(Some(value), shape, None, |links, from| {
            links.name(name, from)
        });
    }

    /// Adds an entry of a list.
    pub fn entry(&mut self, position: usize, value: &'v Value, shape: S) {
        self.put(Some(value), shape, None, |links, from| {
            links.add(LinkKey::Position(position), from)
        });
    }

    /// Adds the member `name` of an entry of a list.
    ///
    /// Use it if one segment selects a value inside an entry, as in `[{"Cause":
    /// 3, "criticality": "ignore"}]`. An edit then changes the member, not the
    /// entry. See also [`beside`](Self::beside).
    pub fn entry_member(&mut self, position: usize, entry: &'v Map, name: &str, shape: S) {
        self.put(entry.get(name), shape, Some(entry), |links, from| {
            let at = links.add(LinkKey::Position(position), from);
            links.name(name, at)
        });
    }

    /// Adds another member of the same entry as `place`.
    ///
    /// `place` must come from [`entry_member`](Self::entry_member), otherwise
    /// this does nothing. If the entry has no such member, `set` can add it.
    pub fn beside(&mut self, place: &Place<'v, S>, name: &str, shape: S) {
        let Some(entry) = place.entry else {
            return;
        };
        let held = member(entry, name);
        self.put(
            held.map(|(_, value)| value),
            shape,
            Some(entry),
            |links, _| {
                let before = links.get(place.at).and_then(|link| link.before);
                links.name(held.map_or(name, |(name, _)| name), before)
            },
        );
    }

    /// Adds a member that is absent. `select` ignores it and `set` creates it.
    pub fn absent(&mut self, name: &str, shape: S) {
        self.put(None, shape, None, |links, from| links.name(name, from));
    }

    // For `set` at the index after the last entry.
    fn added(&mut self, position: usize, shape: S) {
        self.put(None, shape, None, |links, from| {
            links.add(LinkKey::Position(position), from)
        });
    }

    /// Adds the end of a list, where [`insert_in`] puts an entry.
    pub fn end(&mut self, shape: S) {
        self.put(None, shape, None, |links, from| {
            links.add(LinkKey::End, from)
        });
    }

    /// Like [`absent`](Self::absent), but only once for each distinct shape.
    ///
    /// Use it when selecting through a list, so that many entries that lack the
    /// same member count once. For an edit it is the same as `absent`.
    pub fn absent_once(&mut self, name: &str, shape: S)
    where
        S: PartialEq,
    {
        if self.tracking {
            self.absent(name, shape);
            return;
        }
        for at in self.scanned..self.found.len() {
            let place = &self.found[at];
            let known = |kept: &usize| self.found[*kept].shape == place.shape;
            if place.value.is_none() && !self.valueless.iter().any(known) {
                self.valueless.push(at);
            }
        }
        self.scanned = self.found.len();
        let known = |kept: &usize| self.found[*kept].shape == shape;
        if !self.valueless.iter().any(known) {
            self.absent(name, shape);
        }
    }

    /// Adds the same place again with a new shape.
    pub fn stay(&mut self, place: &Place<'v, S>, shape: S) {
        self.put(place.value, shape, place.entry, |_, _| place.at);
    }

    /// Replaces the value at `place` by its decoded form, for [`Edit::Open`].
    ///
    /// See [`open_in`].
    pub fn open(&mut self, place: &Place<'v, S>, value: Value) {
        if self.accepts(1) {
            self.opened.push((place.at, value));
        }
    }

    /// Runs `step` on the member `name` of `place`.
    ///
    /// The places that `step` adds are inside that member. If there is no such
    /// member, `step` gets a place without a value.
    pub fn through<R>(
        &mut self,
        place: &Place<'v, S>,
        name: &str,
        shape: S,
        step: impl FnOnce(&Place<'v, S>, &mut Self) -> R,
    ) -> R {
        let members = place.value.and_then(Value::as_object);
        let held = members.and_then(|members| member(members, name));
        let at = self.name(held.map_or(name, |(name, _)| name));
        let inside = Place {
            value: held.map(|(_, value)| value),
            shape,
            at,
            entry: None,
        };
        let from = core::mem::replace(&mut self.from, at);
        let taken = step(&inside, self);
        self.from = from;
        taken
    }

    /// Returns the kind of edit, or `None` for a selection.
    pub fn edit(&self) -> Option<Edit> {
        self.edit
    }

    /// Returns `true` for the last segment of the path.
    pub fn is_last(&self) -> bool {
        self.last
    }

    /// Returns the index of the segment in the path as written.
    ///
    /// Returns `None` for a segment that comes from the root.
    pub fn index(&self) -> Option<usize> {
        self.index
    }
}

/// The result of [`Family::step`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Step<S> {
    /// The family has handled the segment.
    Taken,
    /// Use the default rule.
    Plain,
    /// Look for the segment inside this member instead.
    Through(String, S),
}

/// What a family knows about a name that an object lacks.
#[derive(Debug)]
#[non_exhaustive]
pub enum Absent<S> {
    /// The name is unknown. `select` fails and `set` adds the member.
    Unknown,
    /// The member is optional. `select` finds nothing and `set` adds the
    /// member.
    Optional(S),
    /// The name is not allowed.
    Refused(Error),
}

/// How [`paths_in`] lists a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Listed {
    /// With its own name.
    Member,
    /// With another name.
    As(&'static str),
    /// Not at all.
    Hidden,
    /// As if its content belonged to the parent.
    Through,
    /// With the root of the family instead of its name.
    Root,
}

/// How a member is removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Removal {
    /// Remove it.
    Take,
    /// Set it to `null`.
    Null,
}

/// Path rules for the trees of a protocol.
///
/// Implement it if a path needs more than member names and indexes, for example
/// to select an entry of a list by an ID inside it. Every method has a default
/// that follows the plain rules.
///
/// A family can attach a [`Shape`](Self::Shape) to each place, such as the type
/// of the value there. It receives the shape again for the next segment.
///
/// ```
/// use oxirush_utils::{tree, tree::{Family, Next, Place, Root, Step, Value}};
///
/// /// A list of `{"id": .., "value": ..}` whose entries are selected by their `id`.
/// struct ById;
///
/// impl Family for ById {
///     type Shape = ();
///
///     fn root(&self) -> Root<'_> {
///         Root::new("list", &[], true)
///     }
///
///     fn step<'v>(
///         &self,
///         place: &Place<'v, ()>,
///         segment: &str,
///         next: &mut Next<'v, ()>,
///     ) -> Result<Step<()>, tree::Error> {
///         let Some(entries) = place.value().and_then(|value| value.as_array()) else {
///             return Ok(Step::Plain);
///         };
///         let named = |entry: &Value| entry["id"].as_str() == Some(segment);
///         if !entries.iter().any(named) {
///             return Ok(Step::Plain);
///         }
///         for (position, entry) in entries.iter().enumerate().filter(|(_, entry)| named(entry)) {
///             next.entry(position, entry, ());
///         }
///         Ok(Step::Taken)
///     }
/// }
///
/// let mut list = tree!([{"id": "cause", "value": 3}, {"id": "timer", "value": 60}]);
/// assert_eq!(tree::select_in(&ById, &list, "/list/timer/value")?, [&tree!(60)]);
/// tree::set_in(&ById, &mut list, "/list/cause/value", 7)?;
/// assert_eq!(list[0]["value"], tree!(7));
/// # Ok::<(), tree::Error>(())
/// ```
pub trait Family {
    /// What the family knows about a place. Use `()` if it needs nothing.
    type Shape: Clone + Default;

    /// Returns the first segment of all paths.
    fn root(&self) -> Root<'_> {
        Root::NONE
    }

    /// Returns the shape of the whole tree.
    ///
    /// `rooted` is `true` if the path starts with the root.
    fn start(&self, tree: &Value, rooted: bool) -> Self::Shape {
        let _ = (tree, rooted);
        Self::Shape::default()
    }

    /// Handles a segment at `place`, or returns [`Step::Plain`].
    ///
    /// # Errors
    ///
    /// - `Refused` ends the selection.
    /// - Any other kind counts only if the segment selects nothing at all. This
    ///   lets `*` skip entries that lack a member.
    fn step<'v>(
        &self,
        place: &Place<'v, Self::Shape>,
        segment: &str,
        next: &mut Next<'v, Self::Shape>,
    ) -> Result<Step<Self::Shape>, Error> {
        let _ = (place, segment, next);
        Ok(Step::Plain)
    }

    /// Returns the shape of a member. `value` is `None` if `set` creates it.
    fn member(&self, shape: &Self::Shape, name: &str, value: Option<&Value>) -> Self::Shape {
        let _ = (shape, name, value);
        Self::Shape::default()
    }

    /// Returns the shape of an entry of a list.
    fn entry(&self, shape: &Self::Shape, value: Option<&Value>) -> Self::Shape {
        let _ = (shape, value);
        Self::Shape::default()
    }

    /// Says what a name means that the object lacks.
    fn absent(&self, shape: &Self::Shape, name: &str) -> Absent<Self::Shape> {
        let _ = (shape, name);
        Absent::Unknown
    }

    /// Returns the names that the type allows, for error messages.
    ///
    /// `None` lists the members that the value has.
    fn names(&self, shape: &Self::Shape) -> Option<Vec<&str>> {
        let _ = shape;
        None
    }

    /// Says how [`paths_in`] lists a member. `*` skips hidden members.
    fn listed(&self, shape: &Self::Shape, name: &str) -> Listed {
        let _ = (shape, name);
        Listed::Member
    }

    /// Returns the segment that selects each entry of a list.
    ///
    /// `None` stands for the index. This is called once per list.
    fn entry_names(&self, shape: &Self::Shape, list: &[Value]) -> Option<Vec<Option<String>>> {
        let _ = (shape, list);
        None
    }

    /// Says how a member is removed.
    fn removal(&self, shape: &Self::Shape) -> Removal {
        let _ = shape;
        Removal::Take
    }

    /// Returns `true` if `null` is a value here, not an absent member.
    ///
    /// This is the case for the ASN.1 type NULL.
    fn null_is_value(&self, shape: &Self::Shape) -> bool {
        let _ = shape;
        false
    }

    /// Called after an edit, once for each edited place, to update other
    /// values.
    ///
    /// It cannot refuse the edit. Do that in [`step`](Self::step).
    fn edited(&self, tree: &mut Value, at: &[Key], shape: &Self::Shape, edit: Edit) {
        let _ = (tree, at, shape, edit);
    }
}

/// The family without extra rules.
#[derive(Debug, Clone, Copy, Default)]
pub struct Plain;

impl Family for Plain {
    type Shape = ();
}

fn resolve<'a, 'p>(
    root: Root<'a>,
    path: &'p Path,
) -> Result<(&'a [&'a str], &'p [String], bool), Error> {
    let parts = path.segments();
    if root.name.is_empty() {
        return Ok((&[], parts, false));
    }
    let rooted = parts
        .first()
        .is_some_and(|first| same_name(first, root.name));
    if rooted {
        return Ok((root.stands_for, &parts[1..], true));
    } else if root.required {
        let reason = format!("expected a path that starts with /{}", root.name);
        return Err(Error::new(ErrorKind::Path, path.as_str(), reason));
    }
    Ok((&[], parts, false))
}

fn no_member<F: Family>(
    family: &F,
    shape: &F::Shape,
    members: &Map,
    part: &str,
    path: &str,
) -> Error {
    let reason = match family.names(shape) {
        Some(names) => not_a_member(part, &names),
        None => {
            let names: Vec<&str> = members.keys().collect();
            not_a_member(part, &names)
        }
    };
    Error::new(ErrorKind::NoSuchMember, path, reason)
}

fn plain<'v, F: Family>(
    family: &F,
    place: &Place<'v, F::Shape>,
    part: &str,
    path: &str,
    next: &mut Next<'v, F::Shape>,
) -> Result<(), Error> {
    let shape = &place.shape;
    let set_last = next.last && next.edit == Some(Edit::Set);
    match place.value {
        None => Ok(()),
        Some(Value::Null) if !family.null_is_value(shape) => Ok(()),
        Some(Value::Object(members)) => {
            if part == "*" {
                for (name, value) in members {
                    if family.listed(shape, name) != Listed::Hidden {
                        next.member(name, value, family.member(shape, name, Some(value)));
                        if next.overflow {
                            break;
                        }
                    }
                }
                return Ok(());
            }
            if let Some((name, value)) = member(members, part) {
                next.member(name, value, family.member(shape, name, Some(value)));
                return Ok(());
            }
            match family.absent(shape, part) {
                Absent::Optional(shape) => next.absent(part, shape),
                Absent::Refused(error) => return Err(error),
                Absent::Unknown if set_last => {
                    next.absent(part, family.member(shape, part, None));
                }
                Absent::Unknown => return Err(no_member(family, shape, members, part, path)),
            }
            Ok(())
        }
        Some(Value::Array(entries)) => {
            // `-` and the index after the last entry are the end of the list.
            let insert_last = next.last && next.edit == Some(Edit::Insert);
            let at = match part {
                "-" if set_last || insert_last => Some(entries.len()),
                _ => position(part),
            };
            if part == "*" {
                if !next.accepts(entries.len()) {
                    return Ok(());
                }
                next.found.reserve(entries.len());
                for (position, entry) in entries.iter().enumerate() {
                    next.entry(position, entry, family.entry(shape, Some(entry)));
                }
            } else if let Some(position) = at {
                if let Some(entry) = entries.get(position) {
                    next.entry(position, entry, family.entry(shape, Some(entry)));
                } else if position == entries.len() && insert_last {
                    next.end(family.entry(shape, None));
                } else if position == entries.len() && set_last {
                    next.added(position, family.entry(shape, None));
                }
            } else {
                let reason = format!("expected an index or \"*\", found {part:?}");
                return Err(Error::new(ErrorKind::NotAList, path, reason));
            }
            Ok(())
        }
        Some(value) => {
            let found = type_of(value);
            let reason = format!("expected an object or a list, found {found}");
            Err(Error::new(ErrorKind::Scalar, path, reason))
        }
    }
}

fn advance<'v, F: Family>(
    family: &F,
    place: &Place<'v, F::Shape>,
    part: &str,
    path: &str,
    next: &mut Next<'v, F::Shape>,
    through: usize,
) -> Result<(), Error> {
    next.from = place.at;
    match family.step(place, part, next)? {
        Step::Taken if !next.opened.is_empty() && next.edit != Some(Edit::Open) => {
            let reason = "`Next::open` is only for `Edit::Open`";
            Err(Error::new(ErrorKind::Refused, path, reason))
        }
        Step::Taken => Ok(()),
        Step::Plain => plain(family, place, part, path, next),
        Step::Through(name, shape) => {
            // The family would loop forever.
            if through == MAX_SEGMENTS {
                let reason = "the family took a segment through too many members";
                return Err(Error::new(ErrorKind::Refused, path, reason));
            }
            let members = place.value.and_then(Value::as_object);
            let held = members.and_then(|members| member(members, &name));
            let at = next.name(held.map_or(&name, |(name, _)| name));
            let inside = Place {
                value: held.map(|(_, value)| value),
                shape,
                at,
                entry: None,
            };
            advance(family, &inside, part, path, next, through + 1)
        }
    }
}

// The places that a path selects, with their keys.
type Found<'v, S> = (Vec<Place<'v, S>>, Links);

fn walk<'v, F: Family>(
    family: &F,
    tree: &'v Value,
    path: &Path,
    edit: Option<Edit>,
) -> Result<Found<'v, F::Shape>, Error> {
    let (path, parsed) = (path.as_str(), path);
    match walk_to_open(family, tree, parsed, edit)? {
        Walked::Places(found) => Ok(found),
        Walked::Open(..) => Err(Error::new(
            ErrorKind::Refused,
            path,
            "`Next::open` is only for `Edit::Open`",
        )),
    }
}

enum Walked<'v, S> {
    Places(Found<'v, S>),
    Open(Vec<(Vec<Key>, Value)>),
}

fn walk_to_open<'v, F: Family>(
    family: &F,
    tree: &'v Value,
    path: &Path,
    edit: Option<Edit>,
) -> Result<Walked<'v, F::Shape>, Error> {
    let root = family.root();
    let (stands_for, after, rooted) = resolve(root, path)?;
    let count = stands_for.len() + after.len();
    let parts = (stands_for.iter().copied()).chain(after.iter().map(String::as_str));
    let path = path.as_str();
    // The root counts as one segment of the path as written.
    let stands_for = stands_for.len();
    let written = |index: usize| match rooted {
        true => index.checked_sub(stands_for).map(|after| after + 1),
        false => Some(index),
    };
    let mut places = vec![Place {
        value: Some(tree),
        shape: family.start(tree, rooted),
        at: None,
        entry: None,
    }];
    // Used for each segment, so that its lists keep their memory.
    let mut next = Next {
        found: Vec::new(),
        from: None,
        links: match edit {
            Some(_) => Links {
                links: Vec::with_capacity(count),
                names: String::with_capacity(path.len()),
            },
            None => Links::default(),
        },
        tracking: edit.is_some(),
        edit,
        last: false,
        index: None,
        opened: Vec::new(),
        overflow: false,
        scanned: 0,
        valueless: Vec::new(),
    };
    for (index, part) in parts.enumerate() {
        next.found.clear();
        next.last = index + 1 == count;
        next.index = written(index);
        next.scanned = 0;
        next.valueless.clear();
        // One place is taken out of its list, which then holds the next ones: a path
        // that selects one place needs one list.
        let one;
        let places_now = match places.len() {
            1 => {
                one = places.pop();
                core::mem::swap(&mut places, &mut next.found);
                one.as_slice()
            }
            _ => &places[..],
        };
        let mut refusal = None;
        for place in places_now {
            match advance(family, place, part, path, &mut next, 0) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::Refused => {
                    return Err(error.located(path));
                }
                Err(error) => refusal = refusal.or(Some(error.located(path))),
            }
            if next.overflow {
                let reason = format!("expected a path that selects at most {MAX_SELECTED} values");
                return Err(Error::new(ErrorKind::Limit, path, reason));
            }
        }
        if !next.opened.is_empty() {
            let opened = next.opened.into_iter();
            let opened = opened.map(|(at, value)| (next.links.keys(at), value));
            return Ok(Walked::Open(opened.collect()));
        }
        // A refusal counts only if no place has the segment.
        if let (true, Some(refusal)) = (next.found.is_empty(), refusal) {
            return Err(refusal);
        }
        core::mem::swap(&mut places, &mut next.found);
    }
    Ok(Walked::Places((places, next.links)))
}

/// Returns the values at `path`, with the rules of a family.
///
/// A `null` member, an index past the end and an absent member that the family
/// knows ([`Absent::Optional`]) select nothing. Another absent member is an error.
///
/// # Errors
///
/// - `Path`: the path is malformed.
/// - `Limit`: the path is too long or selects more than 65,536 values.
/// - `NoSuchMember`: the value cannot have a member with this name.
/// - `NotAList`: a list needs an index here.
/// - `Scalar`: the path goes below a number, a string or a boolean.
/// - Any error of the family.
pub fn select_in<'v, F: Family, P: AsPath + ?Sized>(
    family: &F,
    tree: &'v Value,
    path: &P,
) -> Result<Vec<&'v Value>, Error> {
    let (places, _) = walk(family, tree, &*path.as_path()?, None)?;
    let values = places.into_iter().filter_map(|place| there(family, &place));
    Ok(values.collect())
}

fn there<'v, F: Family>(family: &F, place: &Place<'v, F::Shape>) -> Option<&'v Value> {
    let value = place.value?;
    (!value.is_null() || family.null_is_value(&place.shape)).then_some(value)
}

/// Returns the places at `path`, including those without a value.
///
/// Use this instead of [`select_in`] if you need the [shape](Place::shape) of a
/// place.
///
/// # Errors
///
/// Same as [`select_in`].
pub fn places_in<'v, F: Family, P: AsPath + ?Sized>(
    family: &F,
    tree: &'v Value,
    path: &P,
) -> Result<Vec<Place<'v, F::Shape>>, Error> {
    let (places, _) = walk(family, tree, &*path.as_path()?, None)?;
    Ok(places)
}

/// Returns the values at `path`.
///
/// A `null` member and an index past the end select nothing. A member that no
/// selected object has is an error. To read an optional member, use
/// [`Value::get`].
///
/// ```
/// use oxirush_utils::tree;
///
/// let tree = tree!({"slices": [{"sst": 1}, {"sst": 2, "sd": "0000ff"}], "t3512": null});
/// assert_eq!(tree::select(&tree, "/slices/*/sst")?, [&tree!(1), &tree!(2)]);
/// assert_eq!(tree::select(&tree, "/Slices/1/SD")?, [&tree!("0000ff")]);
///
/// // An index past the end and `null` select nothing
/// assert!(tree::select(&tree, "/slices/5/sst")?.is_empty());
/// assert!(tree::select(&tree, "/t3512/unit")?.is_empty());
///
/// // A member that the first slice lacks is an error. `*` finds it in the second
/// assert!(tree::select(&tree, "/slices/0/sd").is_err());
/// assert_eq!(tree::select(&tree, "/slices/*/sd")?, [&tree!("0000ff")]);
/// assert_eq!(tree["slices"][0].get("sd"), None);
/// # Ok::<(), tree::Error>(())
/// ```
///
/// # Errors
///
/// Same as [`select_in`].
pub fn select<'v, P: AsPath + ?Sized>(tree: &'v Value, path: &P) -> Result<Vec<&'v Value>, Error> {
    select_in(&Plain, tree, path)
}

/// Returns every value of a tree with its path, with the rules of a family.
///
/// Objects and lists are not listed themselves, unless they are empty or a list
/// holds only plain values. `null` is skipped. A container is listed as a
/// whole if a child would need a literal `*` or exceed the path limits.
pub fn paths_in<'v, F: Family>(family: &F, tree: &'v Value) -> Vec<(String, &'v Value)> {
    let root = family.root();
    let (mut path, depth) = match root.name.is_empty() || !root.stands_for.is_empty() {
        true => (String::new(), 0),
        false => (format!("/{}", root.name), 1),
    };
    let mut found = Vec::new();
    let shape = family.start(tree, true);
    if !tree.is_null() {
        list(family, tree, &shape, &mut path, depth, &mut found);
    }
    found
}

/// Returns every value of a tree with its path.
///
/// A list of plain values counts as one value, and `null` is skipped.
/// A container is listed as a whole if a child has the name `*` or
/// its path would exceed 4096 octets or 64 segments.
///
/// ```
/// use oxirush_utils::tree;
///
/// let tree = tree!({"cause": 3, "slices": [{"sst": 1}], "tac": [0, 0, 1], "t3512": null});
/// let paths = tree::paths(&tree);
/// assert_eq!(paths, [
///     ("/cause".to_string(), &tree!(3)),
///     ("/slices/0/sst".to_string(), &tree!(1)),
///     ("/tac".to_string(), &tree!([0, 0, 1])),
/// ]);
/// ```
pub fn paths(tree: &Value) -> Vec<(String, &Value)> {
    paths_in(&Plain, tree)
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Object(members) => members.is_empty(),
        Value::Array(entries) => entries.is_empty(),
        _ => false,
    }
}

fn inside<'v, F: Family>(
    family: &F,
    segment: &str,
    child: &'v Value,
    shape: &F::Shape,
    path: &mut String,
    depth: usize,
    found: &mut Vec<(String, &'v Value)>,
) -> Option<()> {
    let length = path.len();
    if segment == "*" || length + 1 + segment.len() > MAX_OCTETS {
        return None;
    }
    let segment = escape(segment);
    if length + 1 + segment.len() > MAX_OCTETS {
        return None;
    }
    path.push('/');
    path.push_str(&segment);
    list(family, child, shape, path, depth + 1, found);
    path.truncate(length);
    Some(())
}

fn list<'v, F: Family>(
    family: &F,
    value: &'v Value,
    shape: &F::Shape,
    path: &mut String,
    depth: usize,
    found: &mut Vec<(String, &'v Value)>,
) {
    let before = found.len();
    if depth >= MAX_SEGMENTS || children(family, value, shape, path, depth, found).is_none() {
        // A sibling may have been listed before the unaddressable child.
        found.truncate(before);
        found.push((path.clone(), value));
    }
}

fn children<'v, F: Family>(
    family: &F,
    value: &'v Value,
    shape: &F::Shape,
    path: &mut String,
    depth: usize,
    found: &mut Vec<(String, &'v Value)>,
) -> Option<()> {
    match value {
        Value::Object(members) if !members.is_empty() => {
            for (name, member) in members.iter() {
                let of_member = family.member(shape, name, Some(member));
                if member.is_null() && !family.null_is_value(&of_member) {
                    continue;
                }
                match family.listed(shape, name) {
                    Listed::Member => inside(family, name, member, &of_member, path, depth, found)?,
                    Listed::As(other) => {
                        inside(family, other, member, &of_member, path, depth, found)?;
                    }
                    Listed::Hidden => {}
                    Listed::Through if is_empty(member) => {}
                    Listed::Through => children(family, member, &of_member, path, depth, found)?,
                    Listed::Root => {
                        let mut rooted = format!("/{}", family.root().name);
                        let before = found.len();
                        list(family, member, &of_member, &mut rooted, 1, found);
                        if found.len() == before {
                            found.push((rooted, member));
                        }
                    }
                }
            }
        }
        Value::Array(entries) if entries.iter().any(|e| e.is_object() || e.is_array()) => {
            // Called once, so that a long list stays linear.
            let names = family.entry_names(shape, entries);
            for (index, entry) in entries.iter().enumerate() {
                let of_entry = family.entry(shape, Some(entry));
                if entry.is_null() && !family.null_is_value(&of_entry) {
                    continue;
                }
                let named = names
                    .as_ref()
                    .and_then(|names| names.get(index)?.as_deref());
                match named {
                    Some(name) => inside(family, name, entry, &of_entry, path, depth, found)?,
                    None => {
                        let position = index.to_string();
                        inside(family, &position, entry, &of_entry, path, depth, found)?;
                    }
                }
            }
        }
        plain => found.push((path.clone(), plain)),
    }
    Some(())
}

/// Sets the value at `path`, with the rules of a family.
///
/// - A missing member is added at the end of its object.
/// - An index equal to the length of a list appends an entry.
/// - A missing object on the way is an error. Set it as a whole.
/// - `*` edits every entry.
/// - Setting `null` removes the value.
///
/// # Errors
///
/// Same as [`select_in`], and:
///
/// - `Path`: the path is empty. The root cannot be edited.
/// - `NothingSelected`: the path selects nothing.
///
/// The tree is then unchanged.
pub fn set_in<F: Family, P: AsPath + ?Sized>(
    family: &F,
    tree: &mut Value,
    path: &P,
    value: impl Into<Value>,
) -> Result<(), Error> {
    let path = &*path.as_path()?;
    match value.into() {
        Value::Null if !null_is_value_at(family, tree, path) => {
            edit(family, tree, path, Edit::Remove, None)
        }
        value => edit(family, tree, path, Edit::Set, Some(value)),
    }
}

fn null_is_value_at<F: Family>(family: &F, tree: &Value, path: &Path) -> bool {
    match walk(family, tree, path, Some(Edit::Set)) {
        Ok((places, _)) => {
            !places.is_empty()
                && places
                    .iter()
                    .all(|place| family.null_is_value(&place.shape))
        }
        Err(_) => false,
    }
}

/// Removes the value at `path`, with the rules of a family.
///
/// # Errors
///
/// Same as [`set_in`]. The tree is then unchanged.
pub fn remove_in<F: Family, P: AsPath + ?Sized>(
    family: &F,
    tree: &mut Value,
    path: &P,
) -> Result<(), Error> {
    edit(family, tree, &*path.as_path()?, Edit::Remove, None)
}

/// Inserts an entry into a list, with the rules of a family.
///
/// The new entry goes before the index at the end of `path`. The index equal to
/// the length of the list and `-` are its end.
///
/// # Errors
///
/// Same as [`set_in`], and `NotAList` if the path ends at a member of an
/// object. The tree is then unchanged.
pub fn insert_in<F: Family, P: AsPath + ?Sized>(
    family: &F,
    tree: &mut Value,
    path: &P,
    value: impl Into<Value>,
) -> Result<(), Error> {
    edit(
        family,
        tree,
        &*path.as_path()?,
        Edit::Insert,
        Some(value.into()),
    )
}

/// Sets the value at `path`.
///
/// Only the last segment of `path` can be new: a member, or the end of a list,
/// as in [`insert`]. Set a missing object or list as a whole. Setting `null`
/// removes the value.
///
/// A misspelled last name adds a new member.
/// [`from_value`](crate::tree::from_value) then reports it.
///
/// A final `*` edits one object in time proportional to its number of members.
///
/// ```
/// use oxirush_utils::tree;
///
/// let mut tree = tree!({"slices": [{"sst": 1}]});
/// tree::set(&mut tree, "/slices/0/sd", tree!("0000ff"))?;
/// tree::insert(&mut tree, "/slices/-", tree!({"sst": 2}))?;
/// tree::insert(&mut tree, "/slices/0", tree!({"sst": 0}))?;
/// tree::remove(&mut tree, "/slices/1/sst")?;
/// assert_eq!(tree, tree!({"slices": [{"sst": 0}, {"sd": "0000ff"}, {"sst": 2}]}));
///
/// // An edit that selects nothing is an error
/// assert!(tree::set(&mut tree, "/slices/7/sst", tree!(1)).is_err());
/// # Ok::<(), tree::Error>(())
/// ```
///
/// # Errors
///
/// Same as [`set_in`].
pub fn set<P: AsPath + ?Sized>(
    tree: &mut Value,
    path: &P,
    value: impl Into<Value>,
) -> Result<(), Error> {
    set_in(&Plain, tree, path, value)
}

/// Removes the value at `path`.
///
/// A final `*` edits one object in time proportional to its number of members.
///
/// ```
/// use oxirush_utils::tree;
///
/// // A member of an object, then an entry of a list
/// let mut tree = tree!({"sst": 1, "sd": "0000ff", "slices": [1, 2]});
/// tree::remove(&mut tree, "/sd")?;
/// tree::remove(&mut tree, "/slices/0")?;
/// assert_eq!(tree.to_string(), r#"{"sst":1,"slices":[2]}"#);
/// # Ok::<(), tree::Error>(())
/// ```
///
/// # Errors
///
/// Same as [`remove_in`].
pub fn remove<P: AsPath + ?Sized>(tree: &mut Value, path: &P) -> Result<(), Error> {
    remove_in(&Plain, tree, path)
}

/// Inserts an entry into a list.
///
/// The new entry goes before the index at the end of `path`. The index equal to
/// the length of the list and `-` are its end.
///
/// ```
/// use oxirush_utils::tree;
///
/// // Before an entry, then at the end
/// let mut tree = tree!({"slices": [{"sst": 2}]});
/// tree::insert(&mut tree, "/slices/0", tree!({"sst": 1}))?;
/// tree::insert(&mut tree, "/slices/-", tree!({"sst": 3}))?;
/// assert_eq!(tree.to_string(), r#"{"slices":[{"sst":1},{"sst":2},{"sst":3}]}"#);
///
/// // Use `set` for a member
/// assert!(tree::insert(&mut tree, "/default", tree!(1)).is_err());
/// # Ok::<(), tree::Error>(())
/// ```
///
/// # Errors
///
/// Same as [`insert_in`].
pub fn insert<P: AsPath + ?Sized>(
    tree: &mut Value,
    path: &P,
    value: impl Into<Value>,
) -> Result<(), Error> {
    insert_in(&Plain, tree, path, value)
}

// A place that an edit changes.
struct Edited<S> {
    at: Option<u32>,
    removal: Removal,
    shape: S,
}

fn edit<F: Family>(
    family: &F,
    tree: &mut Value,
    path: &Path,
    operation: Edit,
    value: Option<Value>,
) -> Result<(), Error> {
    let (path, parsed) = (path.as_str(), path);
    let (places, links) = walk(family, tree, parsed, Some(operation))?;
    let places = places.into_iter().filter(|place| match operation {
        Edit::Set | Edit::Open => true,
        Edit::Remove | Edit::Insert => {
            let end = matches!(
                links.get(place.at),
                Some(Link {
                    key: LinkKey::End,
                    ..
                })
            );
            end || there(family, place).is_some()
        }
    });
    let places = places.map(|place| Edited {
        at: place.at,
        removal: family.removal(&place.shape),
        shape: place.shape,
    });
    let places: Vec<Edited<F::Shape>> = places.collect();
    if places.is_empty() {
        return Err(gone(path));
    }
    if places.iter().any(|place| place.at.is_none()) {
        let reason = "expected a path below the root of the tree";
        return Err(Error::new(ErrorKind::Path, path, reason));
    }
    // Owned keys, so that the tree can be changed.
    let mut keys = Vec::new();
    let mut written = None;
    let mut write_keys = |at, keys: &mut Vec<Key>| {
        if written != at {
            links.write_keys(at, keys);
            written = at;
        }
    };
    let mut change = Change {
        path,
        operation,
        value,
        at: None,
        last: false,
        undo: Vec::new(),
    };
    // Last place first, so that earlier indexes stay valid.
    let mut left = &places[..];
    if left.len() > 1 && path.ends_with("/*") && matches!(operation, Edit::Set | Edit::Remove) {
        write_keys(left[0].at, &mut keys);
        if change.apply_to_members(tree, &keys, &links, left) {
            left = &[];
        }
    }
    while let Some((place, before)) = left.split_last() {
        write_keys(place.at, &mut keys);
        let entries = entries_of_one_list(&links, left, operation);
        left = &left[..left.len() - entries.max(1)];
        (change.at, change.last) = (place.at, left.is_empty());
        let done = match entries {
            0 | 1 => change.apply(tree, &keys, place.removal),
            _ => {
                let entries = &before[left.len()..];
                let entries = entries.iter().chain([place]);
                let positions = entries.filter_map(|place| links.entry(place.at));
                let positions = positions.map(|(position, _)| position).collect();
                change.apply_to_entries(tree, &keys, positions)
            }
        };
        if let Err(error) = done {
            take_back(tree, &links, change.undo);
            return Err(error);
        }
    }
    for place in &places {
        write_keys(place.at, &mut keys);
        family.edited(tree, &keys, &place.shape, operation);
    }
    Ok(())
}

/// Replaces the values on the way of `path` by their decoded form.
///
/// Use it for octets that contain another message. The family decodes them with
/// [`Next::open`] when [`Next::edit`] is [`Edit::Open`]. A path that selects
/// nothing is not an error.
///
/// ```
/// use oxirush_utils::{tree, tree::{Edit, Family, Next, Place, Step}};
///
/// /// Text that holds a number, which is opened as the number.
/// struct Numbers;
///
/// impl Family for Numbers {
///     type Shape = ();
///
///     fn step<'v>(
///         &self,
///         place: &Place<'v, ()>,
///         segment: &str,
///         next: &mut Next<'v, ()>,
///     ) -> Result<Step<()>, tree::Error> {
///         match (place.value().and_then(|value| value.as_str()), segment, next.edit()) {
///             (Some(text), "number", Some(Edit::Open)) => match text.parse::<u64>() {
///                 Ok(number) => {
///                     next.open(place, tree!({"number": number}));
///                     Ok(Step::Taken)
///                 }
///                 Err(_) => Ok(Step::Plain),
///             },
///             _ => Ok(Step::Plain),
///         }
///     }
/// }
///
/// let mut tree = tree!({"timers": ["60", "3600"]});
/// tree::open_in(&Numbers, &mut tree, "/timers/*/number")?;
/// assert_eq!(tree, tree!({"timers": [{"number": 60}, {"number": 3600}]}));
/// assert_eq!(tree::select_in(&Numbers, &tree, "/timers/1/number")?, [&tree!(3600)]);
/// # Ok::<(), tree::Error>(())
/// ```
///
/// # Errors
///
/// Same as [`select_in`]. The tree is then unchanged.
pub fn open_in<F: Family, P: AsPath + ?Sized>(
    family: &F,
    tree: &mut Value,
    path: &P,
) -> Result<(), Error> {
    open_values(family, tree, &*path.as_path()?).map(drop)
}

// `open_in`, then `set_in`. The tree is unchanged if one of them fails.
#[cfg(feature = "tables")]
pub(crate) fn open_and_set<F: Family>(
    family: &F,
    tree: &mut Value,
    path: &Path,
    value: Value,
) -> Result<(), Error> {
    let undo = open_values(family, tree, path)?;
    set_in(family, tree, path, value).inspect_err(|_| close(tree, undo))
}

// Returns the places that it opened, with the value that each had.
fn open_values<F: Family>(
    family: &F,
    tree: &mut Value,
    parsed: &Path,
) -> Result<Vec<(Vec<Key>, Value)>, Error> {
    let path = parsed.as_str();
    let mut undo = Vec::new();
    // Each turn opens the values of one segment, then walks the path again.
    for _ in 0..=MAX_SEGMENTS {
        let walked = walk_to_open(family, tree, parsed, Some(Edit::Open));
        let opened = match walked {
            Ok(Walked::Places(_)) => return Ok(undo),
            Ok(Walked::Open(opened)) => opened,
            Err(error) => {
                close(tree, undo);
                return Err(error);
            }
        };
        for (at, value) in opened.into_iter().rev() {
            let Some(place) = at_mut(tree, &at) else {
                close(tree, undo);
                let reason = "the family opened a value that is not in the tree";
                return Err(Error::new(ErrorKind::Refused, path, reason));
            };
            let was = core::mem::replace(place, value);
            undo.push((at, was));
        }
    }
    close(tree, undo);
    let reason = format!("expected a path that opens at most {MAX_SEGMENTS} values in a row");
    Err(Error::new(ErrorKind::Limit, path, reason))
}

// Puts back the values that `open_values` has replaced, the last one first.
fn close(tree: &mut Value, opened: Vec<(Vec<Key>, Value)>) {
    for (keys, was) in opened.into_iter().rev() {
        if let Some(value) = at_mut(tree, &keys) {
            *value = was;
        }
    }
}

// Restores the tree if a later place refuses the edit.
#[derive(Debug)]
struct Undo {
    // The first `depth` keys of this place lead to the value that was changed.
    at: Option<u32>,
    depth: usize,
    what: Done,
}

#[derive(Debug)]
enum Done {
    // The old value.
    Replaced(Value),
    // The next key names a member that was added.
    Added,
    // The next key names a member that was removed from this position.
    Taken(usize, Value),
    Removed(usize, Value),
    Inserted(usize),
    // Indexes before the removal, ascending.
    RemovedEach(Vec<usize>, Vec<Value>),
    // Indexes after the insertion, ascending.
    InsertedEach(Vec<usize>),
}

fn at_mut<'t>(tree: &'t mut Value, keys: &[Key]) -> Option<&'t mut Value> {
    let mut holder = tree;
    for key in keys {
        holder = match (key, holder) {
            (Key::Name(name), Value::Object(members)) => members.get_mut(name.as_str())?,
            (Key::Position(position), Value::Array(entries)) => entries.get_mut(*position)?,
            _ => return None,
        };
    }
    Some(holder)
}

// Last change first.
fn take_back(tree: &mut Value, links: &Links, undo: Vec<Undo>) {
    let mut keys = Vec::new();
    for Undo { at, depth, what } in undo.into_iter().rev() {
        links.write_keys(at, &mut keys);
        let Some(holder) = at_mut(tree, &keys[..depth]) else {
            continue;
        };
        match (what, holder, keys.get(depth)) {
            (Done::Replaced(was), value, _) => *value = was,
            (Done::Added, Value::Object(members), Some(Key::Name(name))) => {
                members.shift_remove(name);
            }
            (Done::Taken(position, was), Value::Object(members), Some(Key::Name(name))) => {
                members.insert_at(position, String::from(name.as_str()).into(), was);
            }
            (Done::Removed(position, was), Value::Array(entries), _) => {
                entries.insert(position, was);
            }
            (Done::Inserted(position), Value::Array(entries), _) => {
                entries.remove(position);
            }
            (Done::RemovedEach(positions, were), Value::Array(entries), _) => {
                put_entries(entries, &positions, were.into_iter());
            }
            (Done::InsertedEach(positions), Value::Array(entries), _) => {
                take_entries(entries, &positions);
            }
            _ => {}
        }
    }
}

// In one pass. `positions` is ascending.
fn take_entries(entries: &mut Vec<Value>, positions: &[usize]) -> Vec<Value> {
    let mut taken = Vec::with_capacity(positions.len());
    let mut positions = positions.iter().copied().peekable();
    let mut position = 0;
    entries.retain_mut(|entry| {
        let goes = positions.next_if_eq(&position).is_some();
        if goes {
            taken.push(core::mem::take(entry));
        }
        position += 1;
        !goes
    });
    taken
}

// In one pass. `positions` is ascending and refers to the resulting list.
fn put_entries(
    entries: &mut Vec<Value>,
    positions: &[usize],
    mut values: impl Iterator<Item = Value>,
) {
    let mut were = core::mem::take(entries).into_iter();
    let mut positions = positions.iter().copied().peekable();
    entries.reserve(were.len() + positions.len());
    loop {
        let put = match positions.next_if_eq(&entries.len()) {
            Some(_) => values.next(),
            None => were.next(),
        };
        match put {
            Some(entry) => entries.push(entry),
            None => break,
        }
    }
}

// The number of the last places that are entries of one list. Removing or
// inserting them one by one would shift the rest of the list each time, which is
// quadratic.
fn entries_of_one_list<S>(links: &Links, places: &[Edited<S>], operation: Edit) -> usize {
    if !matches!(operation, Edit::Remove | Edit::Insert) {
        return 0;
    }
    let mut entries = places.iter().rev().map(|place| links.entry(place.at));
    let Some(Some((mut least, list))) = entries.next() else {
        return 0;
    };
    let before = entries.take_while(|entry| match *entry {
        Some((position, of)) if position < least && of == list => {
            least = position;
            true
        }
        _ => false,
    });
    1 + before.count()
}

fn gone(path: &str) -> Error {
    Error::new(ErrorKind::NothingSelected, path, "the path selects nothing")
}

// An edit of one place after the other.
struct Change<'p> {
    path: &'p str,
    operation: Edit,
    value: Option<Value>,
    // The place that changes now, and whether it is the last one.
    at: Option<u32>,
    last: bool,
    undo: Vec<Undo>,
}

impl Change<'_> {
    fn did(&mut self, depth: usize, what: Done) {
        let at = self.at;
        self.undo.push(Undo { at, depth, what });
    }

    // Nothing can fail after the last change, so it is not recorded.
    fn end(&mut self, depth: usize, what: Done) {
        if !self.last {
            self.did(depth, what);
        }
    }

    // The new value. The last place takes it, the others get a copy.
    fn written(&mut self) -> Value {
        let value = match self.last {
            true => self.value.take(),
            false => self.value.clone(),
        };
        value.unwrap_or_default()
    }

    // Turns `null` into an object or a list, as the key needs.
    fn open(&mut self, holder: &mut Value, key: &Key, depth: usize) {
        if !holder.is_null() {
            return;
        }
        *holder = match key {
            Key::Name(_) => Value::Object(Map::new()),
            Key::Position(_) => Value::Array(Vec::new()),
            Key::End => return,
        };
        self.did(depth, Done::Replaced(Value::Null));
    }

    // Finds the value that contains the last key, creating missing values on the
    // way.
    fn holder<'t>(&mut self, tree: &'t mut Value, keys: &[Key]) -> Result<&'t mut Value, Error> {
        let mut holder = tree;
        for (depth, key) in keys.iter().enumerate() {
            self.open(holder, key, depth);
            holder = match (key, holder) {
                (Key::Name(name), Value::Object(members)) => {
                    let position = members.position(name).unwrap_or_else(|| {
                        self.did(depth, Done::Added);
                        members.push(name.clone(), Value::Null);
                        members.len() - 1
                    });
                    members.at_mut(position)
                }
                (Key::Position(position), Value::Array(entries)) => {
                    if *position == entries.len() {
                        self.did(depth, Done::Inserted(*position));
                        entries.push(Value::Null);
                    }
                    entries.get_mut(*position).ok_or_else(|| gone(self.path))?
                }
                _ => return Err(gone(self.path)),
            };
        }
        Ok(holder)
    }

    fn apply(&mut self, tree: &mut Value, keys: &[Key], removal: Removal) -> Result<(), Error> {
        let Some((last, before)) = keys.split_last() else {
            return Err(gone(self.path));
        };
        let holder = self.holder(tree, before)?;
        let depth = before.len();
        if self.operation == Edit::Set {
            self.open(holder, last, depth);
        }
        match (last, holder, self.operation) {
            (Key::Name(name), Value::Object(members), Edit::Set) => match members.get_mut(name) {
                Some(value) => {
                    let was = core::mem::replace(value, self.written());
                    self.end(depth + 1, Done::Replaced(was));
                }
                // The name is copied for a new member alone.
                None => {
                    members.push(name.clone(), self.written());
                    self.end(depth, Done::Added);
                }
            },
            (Key::Name(name), Value::Object(members), Edit::Remove) => match removal {
                Removal::Take => {
                    let position = members.position(name).ok_or_else(|| gone(self.path))?;
                    let was = members.remove_at(position);
                    self.end(depth, Done::Taken(position, was));
                }
                Removal::Null => {
                    let member = members.get_mut(name).ok_or_else(|| gone(self.path))?;
                    let was = core::mem::take(member);
                    self.end(depth + 1, Done::Replaced(was));
                }
            },
            (Key::Name(_), _, Edit::Insert) => {
                let reason = "expected a path that ends at a place in a list";
                return Err(Error::new(ErrorKind::NotAList, self.path, reason));
            }
            (Key::Position(position), Value::Array(entries), Edit::Set)
                if *position == entries.len() =>
            {
                entries.push(self.written());
                self.end(depth, Done::Inserted(*position));
            }
            (Key::Position(position), Value::Array(entries), _) if *position < entries.len() => {
                match self.operation {
                    Edit::Remove => {
                        let was = entries.remove(*position);
                        self.end(depth, Done::Removed(*position, was));
                    }
                    Edit::Insert => {
                        entries.insert(*position, self.written());
                        self.end(depth, Done::Inserted(*position));
                    }
                    Edit::Set | Edit::Open => {
                        let was = core::mem::replace(&mut entries[*position], self.written());
                        self.end(depth + 1, Done::Replaced(was));
                    }
                }
            }
            (Key::End, Value::Array(entries), Edit::Insert) => {
                self.end(depth, Done::Inserted(entries.len()));
                entries.push(self.written());
            }
            _ => return Err(gone(self.path)),
        }
        Ok(())
    }

    // If all selected names appear in order in one object, a single pass
    // replaces repeated name searches. Check this before changing any value.
    fn apply_to_members<S>(
        &mut self,
        tree: &mut Value,
        keys: &[Key],
        links: &Links,
        places: &[Edited<S>],
    ) -> bool {
        let Some((_, parent)) = links.member(places[0].at) else {
            return false;
        };
        let Some(Value::Object(members)) = at_mut(tree, &keys[..keys.len() - 1]) else {
            return false;
        };
        {
            let mut names = members.keys();
            if !places.iter().all(|place| {
                links
                    .member(place.at)
                    .is_some_and(|(name, of)| of == parent && names.any(|known| known == name))
            }) {
                return false;
            }
        }
        let mut selected = places.iter().peekable();
        members.retain(|name, value| {
            let Some(place) =
                selected.next_if(|place| links.member(place.at) == Some((name, parent)))
            else {
                return true;
            };
            if self.operation == Edit::Set {
                self.last = selected.len() == 0;
                *value = self.written();
                return true;
            }
            if place.removal == Removal::Null {
                *value = Value::Null;
                return true;
            }
            false
        });
        true
    }

    // Same result as editing each entry, from the last to the first. `keys` are
    // those of the last one, and `positions` is ascending.
    fn apply_to_entries(
        &mut self,
        tree: &mut Value,
        keys: &[Key],
        positions: Vec<usize>,
    ) -> Result<(), Error> {
        let depth = keys.len() - 1;
        let Value::Array(entries) = self.holder(tree, &keys[..depth])? else {
            return Err(gone(self.path));
        };
        // Fail before changing anything.
        if positions.last().is_none_or(|last| *last >= entries.len()) {
            return Err(gone(self.path));
        }
        if self.operation == Edit::Remove {
            let were = take_entries(entries, &positions);
            self.end(depth, Done::RemovedEach(positions, were));
            return Ok(());
        }
        // Each inserted entry shifts the following ones by one.
        let moved = positions.iter().enumerate();
        let added: Vec<usize> = moved.map(|(before, position)| position + before).collect();
        let written = || self.value.clone().unwrap_or_default();
        put_entries(entries, &added, core::iter::repeat_with(written));
        self.end(depth, Done::InsertedEach(added));
        Ok(())
    }
}
