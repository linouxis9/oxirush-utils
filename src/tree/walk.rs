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
use super::path::{AsPath, MAX_SEGMENTS, MAX_SELECTED, Path, escape, position};
use super::value::{Map, Value};
use super::{Error, ErrorKind};
use alloc::borrow::Cow;
use alloc::format;
use alloc::rc::Rc;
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

// A linked list, last key first, so that places share their prefix.
#[derive(Debug)]
struct Link<'v> {
    key: LinkKey<'v>,
    before: Option<Rc<Link<'v>>>,
}

// A `Key` that does not copy a name of the tree.
#[derive(Debug)]
enum LinkKey<'v> {
    Name(Cow<'v, str>),
    Position(usize),
    End,
}

/// A place that a path has reached. It may have no value yet.
#[derive(Debug, Clone)]
pub struct Place<'v, S> {
    value: Option<&'v Value>,
    shape: S,
    // Only kept for an edit.
    at: Option<Rc<Link<'v>>>,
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
    from: Option<Rc<Link<'v>>>,
    tracking: bool,
    edit: Option<Edit>,
    last: bool,
    // The index of the segment in the path as written.
    index: Option<usize>,
    // Places to replace, with their decoded values.
    opened: Vec<(Option<Rc<Link<'v>>>, Value)>,
    // For `absent_once`: how much of `found` is indexed, and the first absent
    // place of each shape. This keeps repeated calls linear.
    scanned: usize,
    valueless: Vec<usize>,
}

impl<'v, S> Next<'v, S> {
    fn link(&self, key: impl FnOnce() -> LinkKey<'v>) -> Option<Rc<Link<'v>>> {
        self.tracking.then(|| {
            Rc::new(Link {
                key: key(),
                before: self.from.clone(),
            })
        })
    }

    /// Adds a member. `name` is its exact name in the tree.
    pub fn member(&mut self, name: &str, value: &'v Value, shape: S) {
        let at = self.link(|| LinkKey::Name(name.to_string().into()));
        let value = Some(value);
        self.found.push(Place {
            value,
            shape,
            at,
            entry: None,
        });
    }

    // Like `member`, with a name that the tree holds.
    fn held(&mut self, name: &'v str, value: &'v Value, shape: S) {
        let at = self.link(|| LinkKey::Name(name.into()));
        let value = Some(value);
        self.found.push(Place {
            value,
            shape,
            at,
            entry: None,
        });
    }

    /// Adds an entry of a list.
    pub fn entry(&mut self, position: usize, value: &'v Value, shape: S) {
        let at = self.link(|| LinkKey::Position(position));
        let value = Some(value);
        self.found.push(Place {
            value,
            shape,
            at,
            entry: None,
        });
    }

    /// Adds the member `name` of an entry of a list.
    ///
    /// Use it if one segment selects a value inside an entry, as in `[{"Cause":
    /// 3, "criticality": "ignore"}]`. An edit then changes the member, not the
    /// entry. See also [`beside`](Self::beside).
    pub fn entry_member(&mut self, position: usize, entry: &'v Map, name: &str, shape: S) {
        let link = self.link(|| LinkKey::Position(position));
        let at = link.map(|link| {
            Rc::new(Link {
                key: LinkKey::Name(name.to_string().into()),
                before: Some(link),
            })
        });
        self.found.push(Place {
            value: entry.get(name),
            shape,
            at,
            entry: Some(entry),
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
        let at = self.tracking.then(|| {
            Rc::new(Link {
                key: LinkKey::Name(match held {
                    Some((name, _)) => name.into(),
                    None => name.to_string().into(),
                }),
                before: place.at.as_ref().and_then(|at| at.before.clone()),
            })
        });
        self.found.push(Place {
            value: held.map(|(_, value)| value),
            shape,
            at,
            entry: Some(entry),
        });
    }

    /// Adds a member that is absent. `select` ignores it and `set` creates it.
    pub fn absent(&mut self, name: &str, shape: S) {
        let at = self.link(|| LinkKey::Name(name.to_string().into()));
        let value = None;
        self.found.push(Place {
            value,
            shape,
            at,
            entry: None,
        });
    }

    // For `set` at the index after the last entry.
    fn added(&mut self, position: usize, shape: S) {
        let at = self.link(|| LinkKey::Position(position));
        self.found.push(Place {
            value: None,
            shape,
            at,
            entry: None,
        });
    }

    /// Adds the end of a list, where [`insert_in`] puts an entry.
    pub fn end(&mut self, shape: S) {
        let at = self.link(|| LinkKey::End);
        self.found.push(Place {
            value: None,
            shape,
            at,
            entry: None,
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
        let (value, at, entry) = (place.value, place.at.clone(), place.entry);
        self.found.push(Place {
            value,
            shape,
            at,
            entry,
        });
    }

    /// Replaces the value at `place` by its decoded form, for [`Edit::Open`].
    ///
    /// See [`open_in`].
    pub fn open(&mut self, place: &Place<'v, S>, value: Value) {
        self.opened.push((place.at.clone(), value));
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
        let at = self.link(|| {
            LinkKey::Name(match held {
                Some((name, _)) => name.into(),
                None => name.to_string().into(),
            })
        });
        let inside = Place {
            value: held.map(|(_, value)| value),
            shape,
            at,
            entry: None,
        };
        let from = core::mem::replace(&mut self.from, inside.at.clone());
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
    let setting = next.edit == Some(Edit::Set);
    // `set` is about to create this entry, so its type is still open.
    let added = place.value.is_none()
        && matches!(
            place.at.as_deref(),
            Some(Link {
                key: LinkKey::Position(_),
                ..
            })
        );
    match place.value {
        // `set` creates a list with one entry.
        Some(Value::Null) | None
            if setting
                && position(part) == Some(0)
                && (added || place.value.is_some() && !family.null_is_value(shape)) =>
        {
            next.added(0, family.entry(shape, None));
            Ok(())
        }
        // `set` creates an object.
        None if added && part != "*" && position(part).is_none() => {
            match family.absent(shape, part) {
                Absent::Optional(shape) => next.absent(part, shape),
                Absent::Refused(error) => return Err(error),
                Absent::Unknown if next.last => {
                    next.absent(part, family.member(shape, part, None));
                }
                Absent::Unknown => return Err(no_member(family, shape, &Map::new(), part, path)),
            }
            Ok(())
        }
        None => Ok(()),
        Some(Value::Null) if !family.null_is_value(shape) => Ok(()),
        Some(Value::Object(members)) => {
            if part == "*" {
                for (name, value) in members {
                    if family.listed(shape, name) != Listed::Hidden {
                        next.held(name, value, family.member(shape, name, Some(value)));
                    }
                }
                return Ok(());
            }
            if let Some((name, value)) = member(members, part) {
                next.held(name, value, family.member(shape, name, Some(value)));
                return Ok(());
            }
            match family.absent(shape, part) {
                Absent::Optional(shape) => next.absent(part, shape),
                Absent::Refused(error) => return Err(error),
                Absent::Unknown if next.last && next.edit == Some(Edit::Set) => {
                    next.absent(part, family.member(shape, part, None));
                }
                Absent::Unknown => return Err(no_member(family, shape, members, part, path)),
            }
            Ok(())
        }
        Some(Value::Array(entries)) => {
            if part == "*" {
                for (position, entry) in entries.iter().enumerate() {
                    next.entry(position, entry, family.entry(shape, Some(entry)));
                }
            } else if part == "-" && next.last && next.edit == Some(Edit::Insert) {
                next.end(family.entry(shape, None));
            } else if let Some(position) = position(part) {
                // `set` may append at the index after the last entry.
                if let Some(entry) = entries.get(position) {
                    next.entry(position, entry, family.entry(shape, Some(entry)));
                } else if setting && position == entries.len() {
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
    next.from = place.at.clone();
    match family.step(place, part, next)? {
        Step::Taken if !next.opened.is_empty() && next.edit != Some(Edit::Open) => {
            let reason = "the family opened a value outside Edit::Open";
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
            let at = next.link(|| {
                LinkKey::Name(match held {
                    Some((name, _)) => name.into(),
                    None => name.clone().into(),
                })
            });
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

fn walk<'v, F: Family>(
    family: &F,
    tree: &'v Value,
    path: &Path,
    edit: Option<Edit>,
) -> Result<Vec<Place<'v, F::Shape>>, Error> {
    let (path, parsed) = (path.as_str(), path);
    match walk_to_open(family, tree, parsed, edit)? {
        Walked::Places(places) => Ok(places),
        Walked::Open(..) => Err(Error::new(
            ErrorKind::Refused,
            path,
            "the family opened a value outside Edit::Open",
        )),
    }
}

enum Walked<'v, S> {
    Places(Vec<Place<'v, S>>),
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
        tracking: edit.is_some(),
        edit,
        last: false,
        index: None,
        opened: Vec::new(),
        scanned: 0,
        valueless: Vec::new(),
    };
    for (index, part) in parts.enumerate() {
        next.found.clear();
        next.last = index + 1 == count;
        next.index = written(index);
        next.scanned = 0;
        next.valueless.clear();
        let mut refusal = None;
        for place in &places {
            match advance(family, place, part, path, &mut next, 0) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::Refused => {
                    return Err(error.located(path));
                }
                Err(error) => refusal = refusal.or(Some(error.located(path))),
            }
            if next.found.len() + next.opened.len() > MAX_SELECTED {
                let reason = format!("expected a path that selects at most {MAX_SELECTED} values");
                return Err(Error::new(ErrorKind::Limit, path, reason));
            }
        }
        if !next.opened.is_empty() {
            let opened = next.opened.into_iter();
            return Ok(Walked::Open(
                opened.map(|(at, value)| (keys(&at), value)).collect(),
            ));
        }
        // A refusal counts only if no place has the segment.
        if let (true, Some(refusal)) = (next.found.is_empty(), refusal) {
            return Err(refusal);
        }
        core::mem::swap(&mut places, &mut next.found);
    }
    Ok(Walked::Places(places))
}

/// Returns the values at `path`, with the rules of a family.
///
/// An absent or `null` member and an index past the end select nothing.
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
    let places = walk(family, tree, &*path.as_path()?, None)?;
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
    walk(family, tree, &*path.as_path()?, None)
}

/// Returns the values at `path`.
///
/// An absent or `null` member and an index past the end select nothing.
///
/// ```
/// use oxirush_utils::tree;
///
/// let tree = tree!({"slices": [{"sst": 1}, {"sst": 2, "sd": "0000ff"}], "t3512": null});
/// assert_eq!(tree::select(&tree, "/slices/*/sst")?, [&tree!(1), &tree!(2)]);
/// assert_eq!(tree::select(&tree, "/Slices/1/SD")?, [&tree!("0000ff")]);
///
/// // An absent value selects nothing, but an unknown name is an error
/// assert!(tree::select(&tree, "/slices/5/sst")?.is_empty());
/// assert!(tree::select(&tree, "/t3512/unit")?.is_empty());
/// assert!(tree::select(&tree, "/slices/0/sts").is_err());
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
/// holds only plain values. `null` is skipped. A value deeper than 64 levels is
/// listed as a whole.
pub fn paths_in<F: Family>(family: &F, tree: &Value) -> Vec<(String, Value)> {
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
///
/// ```
/// use oxirush_utils::tree;
///
/// let tree = tree!({"cause": 3, "slices": [{"sst": 1}], "tac": [0, 0, 1], "t3512": null});
/// let paths = tree::paths(&tree);
/// assert_eq!(paths, [
///     ("/cause".to_string(), tree!(3)),
///     ("/slices/0/sst".to_string(), tree!(1)),
///     ("/tac".to_string(), tree!([0, 0, 1])),
/// ]);
/// ```
pub fn paths(tree: &Value) -> Vec<(String, Value)> {
    paths_in(&Plain, tree)
}

fn is_empty(value: &Value) -> bool {
    match value {
        Value::Object(members) => members.is_empty(),
        Value::Array(entries) => entries.is_empty(),
        _ => false,
    }
}

fn inside<F: Family>(
    family: &F,
    segment: &str,
    child: &Value,
    shape: &F::Shape,
    path: &mut String,
    depth: usize,
    found: &mut Vec<(String, Value)>,
) {
    let length = path.len();
    path.push('/');
    path.push_str(&escape(segment));
    list(family, child, shape, path, depth + 1, found);
    path.truncate(length);
}

fn list<F: Family>(
    family: &F,
    value: &Value,
    shape: &F::Shape,
    path: &mut String,
    depth: usize,
    found: &mut Vec<(String, Value)>,
) {
    match value {
        _ if depth >= MAX_SEGMENTS => found.push((path.clone(), value.clone())),
        Value::Object(members) if !members.is_empty() => {
            for (name, member) in members.iter() {
                let of_member = family.member(shape, name, Some(member));
                if member.is_null() && !family.null_is_value(&of_member) {
                    continue;
                }
                match family.listed(shape, name) {
                    Listed::Member => inside(family, name, member, &of_member, path, depth, found),
                    Listed::As(other) => {
                        inside(family, other, member, &of_member, path, depth, found);
                    }
                    Listed::Hidden => {}
                    Listed::Through if is_empty(member) => {}
                    Listed::Through => list(family, member, &of_member, path, depth, found),
                    Listed::Root => {
                        let mut rooted = format!("/{}", family.root().name);
                        let before = found.len();
                        list(family, member, &of_member, &mut rooted, 1, found);
                        if found.len() == before {
                            found.push((rooted, member.clone()));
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
                    Some(name) => inside(family, name, entry, &of_entry, path, depth, found),
                    None => {
                        let position = index.to_string();
                        inside(family, &position, entry, &of_entry, path, depth, found);
                    }
                }
            }
        }
        plain => found.push((path.clone(), plain.clone())),
    }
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
        Ok(places) => {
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
/// The new entry goes before the index at the end of `path`, which must exist.
/// Use `-` for the end of the list, also if the list is empty.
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
/// Only the last segment of `path` can be new: a member, or an index equal to
/// the length of a list. Set a missing object or list as a whole. Setting `null`
/// removes the value.
///
/// A misspelled last name adds a new member.
/// [`from_value`](crate::tree::from_value) then reports it.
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
/// The new entry goes before the index at the end of `path`, which must exist.
/// Use `-` for the end of the list, also if the list is empty.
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

fn keys(at: &Option<Rc<Link<'_>>>) -> Vec<Key> {
    let links = || core::iter::successors(at.as_deref(), |link| link.before.as_deref());
    let mut keys = Vec::with_capacity(links().count());
    keys.extend(links().map(|link| match &link.key {
        LinkKey::Name(name) => Key::Name(name.to_string()),
        LinkKey::Position(position) => Key::Position(*position),
        LinkKey::End => Key::End,
    }));
    keys.reverse();
    keys
}

fn edit<F: Family>(
    family: &F,
    tree: &mut Value,
    path: &Path,
    operation: Edit,
    value: Option<Value>,
) -> Result<(), Error> {
    let (path, parsed) = (path.as_str(), path);
    let nothing = || Error::new(ErrorKind::NothingSelected, path, "the path selects nothing");
    // Owned keys, so that the tree can be changed.
    let places: Vec<(Vec<Key>, Removal, F::Shape)> = {
        let places = walk(family, tree, parsed, Some(operation))?;
        let edited = places.iter().filter(|place| match operation {
            Edit::Set | Edit::Open => true,
            Edit::Remove | Edit::Insert => {
                there(family, place).is_some()
                    || matches!(
                        place.at.as_deref(),
                        Some(Link {
                            key: LinkKey::End,
                            ..
                        })
                    )
            }
        });
        let places = edited.map(|place| {
            let removal = family.removal(&place.shape);
            (keys(&place.at), removal, place.shape.clone())
        });
        places.collect()
    };
    if places.is_empty() {
        return Err(nothing());
    }
    if places.iter().any(|(keys, ..)| keys.is_empty()) {
        let reason = "expected a path below the root of the tree";
        return Err(Error::new(ErrorKind::Path, path, reason));
    }
    // Last place first, so that earlier indexes stay valid.
    let mut undo = Vec::new();
    let mut left = &places[..];
    while let Some(((keys, removal, _), _)) = left.split_last() {
        let value = value.as_ref();
        let (done, edited) = match entries_of_one_list(left, operation) {
            Some((list, positions)) => {
                let edited = positions.len();
                let done =
                    apply_to_entries(tree, list, positions, operation, value, path, &mut undo);
                (done, edited)
            }
            None => {
                let done = apply(tree, keys, operation, value, *removal, path, &mut undo);
                (done, 1)
            }
        };
        if let Err(error) = done {
            take_back(tree, undo);
            return Err(error);
        }
        left = &left[..left.len() - edited];
    }
    for (keys, _, shape) in &places {
        family.edited(tree, keys, shape, operation);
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
    let parsed = &*path.as_path()?;
    let path = parsed.as_str();
    let mut undo = Vec::new();
    // Each turn opens the values of one segment, then walks the path again.
    for _ in 0..=MAX_SEGMENTS {
        let walked = walk_to_open(family, tree, parsed, Some(Edit::Open));
        let opened = match walked {
            Ok(Walked::Places(_)) => return Ok(()),
            Ok(Walked::Open(opened)) => opened,
            Err(error) => {
                take_back(tree, undo);
                return Err(error);
            }
        };
        for (at, value) in opened.into_iter().rev() {
            let Some(place) = at_mut(tree, &at) else {
                take_back(tree, undo);
                let reason = "the family opened a value that is not in the tree";
                return Err(Error::new(ErrorKind::Refused, path, reason));
            };
            undo.push(Undo::Was(at.into(), core::mem::replace(place, value)));
        }
    }
    take_back(tree, undo);
    let reason = format!("expected a path that opens at most {MAX_SEGMENTS} values in a row");
    Err(Error::new(ErrorKind::Limit, path, reason))
}

// Restores the tree if a later place refuses the edit. The keys are those of
// the places, not copied.
#[derive(Debug)]
enum Undo<'k> {
    // The old value.
    Was(Cow<'k, [Key]>, Value),
    Added(&'k [Key]),
    Taken(&'k [Key], usize, &'k str, Value),
    Removed(&'k [Key], usize, Value),
    Inserted(&'k [Key], usize),
    // Indexes before the removal, ascending.
    RemovedEach(&'k [Key], Vec<usize>, Vec<Value>),
    // Indexes after the insertion, ascending.
    InsertedEach(&'k [Key], Vec<usize>),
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
fn take_back(tree: &mut Value, undo: Vec<Undo<'_>>) {
    for done in undo.into_iter().rev() {
        match done {
            Undo::Was(keys, was) => {
                if let Some(value) = at_mut(tree, &keys) {
                    *value = was;
                }
            }
            Undo::Added(keys) => {
                if let Some((Key::Name(name), holder)) = keys.split_last()
                    && let Some(Value::Object(members)) = at_mut(tree, holder)
                {
                    members.shift_remove(name.as_str());
                }
            }
            Undo::Taken(keys, position, name, was) => {
                if let Some(Value::Object(members)) = at_mut(tree, keys) {
                    members.insert_at(position, String::from(name).into(), was);
                }
            }
            Undo::Removed(keys, position, was) => {
                if let Some(Value::Array(entries)) = at_mut(tree, keys) {
                    entries.insert(position, was);
                }
            }
            Undo::Inserted(keys, position) => {
                if let Some(Value::Array(entries)) = at_mut(tree, keys) {
                    entries.remove(position);
                }
            }
            Undo::RemovedEach(keys, positions, were) => {
                if let Some(Value::Array(entries)) = at_mut(tree, keys) {
                    put_entries(entries, &positions, were.into_iter());
                }
            }
            Undo::InsertedEach(keys, positions) => {
                if let Some(Value::Array(entries)) = at_mut(tree, keys) {
                    take_entries(entries, &positions);
                }
            }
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

// The last places, if they are entries of one list. Removing or inserting them
// one by one would shift the rest of the list each time, which is quadratic.
fn entries_of_one_list<S>(
    places: &[(Vec<Key>, Removal, S)],
    operation: Edit,
) -> Option<(&[Key], Vec<usize>)> {
    fn entry(keys: &[Key]) -> Option<(usize, &[Key])> {
        match keys.split_last() {
            Some((Key::Position(position), list)) => Some((*position, list)),
            _ => None,
        }
    }
    if !matches!(operation, Edit::Remove | Edit::Insert) {
        return None;
    }
    let mut entries = places.iter().rev().map(|(keys, ..)| entry(keys));
    let (mut least, list) = entries.next()??;
    let mut positions = vec![least];
    for entry in entries {
        match entry {
            Some((position, of)) if position < least && of == list => least = position,
            _ => break,
        }
        positions.push(least);
    }
    positions.reverse();
    Some((list, positions))
}

// Same result as editing each entry, from the last to the first.
fn apply_to_entries<'k>(
    tree: &mut Value,
    list: &'k [Key],
    positions: Vec<usize>,
    operation: Edit,
    value: Option<&Value>,
    path: &str,
    undo: &mut Vec<Undo<'k>>,
) -> Result<(), Error> {
    let gone = || Error::new(ErrorKind::NothingSelected, path, "the path selects nothing");
    let Value::Array(entries) = holder(tree, list, path, undo)? else {
        return Err(gone());
    };
    // Fail before changing anything.
    if positions.last().is_none_or(|last| *last >= entries.len()) {
        return Err(gone());
    }
    let written = || value.cloned().unwrap_or_default();
    match (operation, &positions[..]) {
        (Edit::Remove, [position]) => {
            let was = entries.remove(*position);
            undo.push(Undo::Removed(list, *position, was));
        }
        (Edit::Remove, _) => {
            let were = take_entries(entries, &positions);
            undo.push(Undo::RemovedEach(list, positions, were));
        }
        (_, [position]) => {
            entries.insert(*position, written());
            undo.push(Undo::Inserted(list, *position));
        }
        (_, _) => {
            // Each inserted entry shifts the following ones by one.
            let moved = positions.iter().enumerate();
            let added: Vec<usize> = moved.map(|(before, position)| position + before).collect();
            put_entries(entries, &added, core::iter::repeat_with(written));
            undo.push(Undo::InsertedEach(list, added));
        }
    }
    Ok(())
}

// Turns `null` into an object or a list, as the key needs.
fn open<'k>(holder: &mut Value, key: &Key, keys: &'k [Key], undo: &mut Vec<Undo<'k>>) {
    let opened = match key {
        Key::Name(_) if holder.is_null() => Value::Object(Map::new()),
        Key::Position(_) if holder.is_null() => Value::Array(Vec::new()),
        _ => return,
    };
    undo.push(Undo::Was(keys.into(), core::mem::replace(holder, opened)));
}

// Finds the value that contains the last key, creating missing values on the
// way.
fn holder<'t, 'k>(
    tree: &'t mut Value,
    keys: &'k [Key],
    path: &str,
    undo: &mut Vec<Undo<'k>>,
) -> Result<&'t mut Value, Error> {
    let gone = || Error::new(ErrorKind::NothingSelected, path, "the path selects nothing");
    let mut holder = tree;
    for (depth, key) in keys.iter().enumerate() {
        open(holder, key, &keys[..depth], undo);
        holder = match (key, holder) {
            (Key::Name(name), Value::Object(members)) => {
                let position = members.position(name).unwrap_or_else(|| {
                    undo.push(Undo::Added(&keys[..=depth]));
                    members.push(name.clone().into(), Value::Null);
                    members.len() - 1
                });
                members.at_mut(position)
            }
            (Key::Position(position), Value::Array(entries)) => {
                if *position == entries.len() {
                    undo.push(Undo::Inserted(&keys[..depth], *position));
                    entries.push(Value::Null);
                }
                entries.get_mut(*position).ok_or_else(gone)?
            }
            _ => return Err(gone()),
        };
    }
    Ok(holder)
}

fn apply<'k>(
    tree: &mut Value,
    keys: &'k [Key],
    operation: Edit,
    value: Option<&Value>,
    removal: Removal,
    path: &str,
    undo: &mut Vec<Undo<'k>>,
) -> Result<(), Error> {
    let gone = || Error::new(ErrorKind::NothingSelected, path, "the path selects nothing");
    let Some((last, before)) = keys.split_last() else {
        return Err(gone());
    };
    let holder = holder(tree, before, path, undo)?;
    if operation == Edit::Set {
        open(holder, last, before, undo);
    }
    let not_a_list = || {
        let reason = "expected a path that ends at a place in a list";
        Error::new(ErrorKind::NotAList, path, reason)
    };
    let written = || value.cloned().unwrap_or_default();
    match (last, holder, operation) {
        (Key::Name(name), Value::Object(members), Edit::Set) => {
            // The name is copied for a new member alone.
            match members.get_mut(name) {
                Some(value) => {
                    let was = core::mem::replace(value, written());
                    undo.push(Undo::Was(keys.into(), was));
                }
                None => {
                    members.push(name.clone().into(), written());
                    undo.push(Undo::Added(keys));
                }
            }
        }
        (Key::Name(name), Value::Object(members), Edit::Remove) => match removal {
            Removal::Take => {
                let position = members.position(name).ok_or_else(gone)?;
                let was = members.remove_at(position);
                undo.push(Undo::Taken(before, position, name, was));
            }
            Removal::Null => {
                let member = members.get_mut(name.as_str()).ok_or_else(gone)?;
                undo.push(Undo::Was(keys.into(), core::mem::take(member)));
            }
        },
        (Key::Name(_), _, Edit::Insert) => return Err(not_a_list()),
        (Key::Position(position), Value::Array(entries), Edit::Set)
            if *position == entries.len() =>
        {
            undo.push(Undo::Inserted(before, *position));
            entries.push(written());
        }
        (Key::Position(position), Value::Array(entries), Edit::Set)
            if *position < entries.len() =>
        {
            let was = core::mem::replace(&mut entries[*position], written());
            undo.push(Undo::Was(keys.into(), was));
        }
        (Key::End, Value::Array(entries), Edit::Insert) => {
            undo.push(Undo::Inserted(before, entries.len()));
            entries.push(written());
        }
        _ => return Err(gone()),
    }
    Ok(())
}
