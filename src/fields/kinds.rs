//! The types that a field of a value can have.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};

use super::{Borrowing, Deviate, FieldError, Finding, MakeOctets, Octets, Path, together};
#[cfg(feature = "tree")]
use super::{octets_from_tree, text_from_tree};

/// A type that a field of a value can have.
///
/// Numbers are in network byte order.
///
/// A type of your own for `layout!` also implements `Clone`,
/// `Debug`, `Default`, `PartialEq`, `Eq`, [`IntoOwned`](super::IntoOwned) and,
/// for trees, [`FieldTree`].
pub trait Field<'a>: Sized {
    /// The size in octets, if it is fixed.
    const OCTETS: Option<usize> = None;
    /// The parts that are smaller than an octet, for a test of the layout.
    #[doc(hidden)]
    const CELLS: &'static [NarrowCell] = &[];
    /// Reads the field and advances `octets`.
    ///
    /// `M` chooses whether the field borrows the buffer or copies from it.
    /// Returns `None` if there are not enough octets.
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self>;
    /// Reads the field, borrowing its octets, and advances `octets`.
    #[inline]
    fn read(octets: &mut &'a [u8]) -> Option<Self> {
        Self::read_with::<Borrowing>(octets)
    }
    /// Writes the field even when [`Field::fits`](#method.fits) returns `false`.
    fn write(&self, out: &mut Vec<u8>);
    /// Returns the number of octets that `write` adds.
    fn size(&self) -> usize;
    /// Adds the problems of the field to `found`.
    #[inline]
    fn check<D: Deviate>(&self, _path: &Path<'_>, _clause: &'static str, _found: &mut Vec<D>) {}
    /// Returns `true` if the value can be encoded.
    ///
    /// For example, the octets after a one-octet length must not exceed 255.
    #[inline]
    fn fits(&self) -> bool {
        true
    }
    /// Whether the field takes all the octets up to the end of the IE.
    const TO_THE_END: bool = false;
    /// Whether the field holds a secret, such as a key.
    ///
    /// Errors do not show the content of a value with such a field. The `Debug`
    /// of a `tables::RawIe` of its IE type does not either.
    ///
    /// The `Debug` of the value itself hides the secret and each field that can
    /// have a part of it if a length is wrong: `user: 3 octets`.
    const SECRET: bool = false;
}

/// A field that has a tree.
#[cfg(feature = "tree")]
pub trait FieldTree<'a>: Field<'a> {
    /// Returns the tree of the field.
    fn to_tree(&self) -> crate::tree::Value;
    /// Adds the field to the tree of its value.
    #[inline]
    fn put_member(&self, members: &mut crate::tree::Members, name: &'static str) {
        members.put(name, self.to_tree());
    }
    /// Reads the field from the tree of its value.
    #[inline]
    fn read_member(
        read: &crate::tree::Read<'_>,
        name: &'static str,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        reading.member(read, name, Self::from_tree)
    }
    /// Reads the field from its own tree.
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused>;
    /// Describes the trees that the field accepts.
    const TAKES: &'static crate::tree::Takes;
}

/// Creates the constants `FIELDS` and `MEMBERS` from the names of the fields.
///
/// Use it for a value that you do not write with `layout!`.
#[macro_export]
macro_rules! field_names {
    ($($name:literal),* $(,)?) => {
        pub(crate) const FIELDS: &'static [&'static str] = &[$($name),*];
        pub(crate) const MEMBERS: &'static [&'static str] = &[$($name,)* $crate::fields::UNKNOWN_OCTETS];
    };
}

/// Finds a missing optional field at the end of a value.
///
/// `fields` has the name of each field and whether it is present. Returns the
/// first absent field that has something after it: a later field, or `extra`.
#[doc(hidden)]
#[inline]
pub fn trailing(fields: &[(&'static str, bool)], extra: &[u8]) -> Option<&'static str> {
    let last = fields.iter().rposition(|(_, there)| *there);
    let read = match extra.is_empty() {
        true => last.unwrap_or_default(),
        false => fields.len(),
    };
    let missing = fields[..read].iter().find(|(_, there)| !there);
    missing.map(|(name, _)| *name)
}

/// Writes a field of an IE.
///
/// # Errors
///
/// The field does not [fit](Field::fits).
#[doc(hidden)]
#[inline]
pub fn put<'a, F: Field<'a>>(
    field: &F,
    ie: &'static str,
    name: &'static str,
    out: &mut Vec<u8>,
) -> Result<(), FieldError> {
    if !field.fits() {
        return Err(FieldError::Length { ie, field: name });
    }
    field.write(out);
    Ok(())
}

/// Adds a field to a `Debug` output by its size, because it can have the octets
/// of a secret.
#[doc(hidden)]
pub fn debug_size<'a, F: Field<'a>>(
    shown: &mut fmt::DebugStruct<'_, '_>,
    name: &str,
    field: Option<&F>,
) {
    match field {
        Some(field) => shown.field(name, &format_args!("{} octets", field.size())),
        None => shown.field(name, &format_args!("None")),
    };
}

/// The layout of a value, for a test that compares it with the specification.
#[doc(hidden)]
#[derive(Debug)]
pub struct Layout {
    /// The fields before the flags.
    pub head: &'static [Member],
    /// The flags and other bit fields.
    pub bits: &'static [Bits],
    /// The fields after the flags.
    pub fields: &'static [Member],
    /// Returns the fields present in some octets, or `None` if they do not
    /// decode.
    pub read: fn(&[u8]) -> Option<Vec<&'static str>>,
}

/// A bit field as the specification draws it.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FigureCell {
    /// The octet, from 0.
    pub octet: usize,
    /// The name.
    pub name: String,
    /// The lowest bit, from 1.
    pub bit: u8,
    /// The width in bits.
    pub width: u8,
}

impl Layout {
    /// Compares the bit fields with those of the specification.
    ///
    /// Returns one message for each difference. Names are compared without case
    /// and punctuation.
    pub fn differences(&self, figure: &[FigureCell]) -> Vec<String> {
        let same = |a: &str, b: &str| {
            let letters = |name: &str| {
                name.chars()
                    .filter(char::is_ascii_alphanumeric)
                    .map(|c| c.to_ascii_lowercase())
                    .collect::<String>()
            };
            letters(a) == letters(b)
        };
        let at = |bits: &Bits, cell: &FigureCell| {
            bits.octet == cell.octet && bits.bit == cell.bit && bits.width == cell.width
        };
        let mut out = Vec::new();
        for cell in figure {
            let named: Vec<&Bits> = self
                .bits
                .iter()
                .filter(|bits| same(bits.name, &cell.name))
                .collect();
            if named.is_empty() {
                out.push(alloc::format!(
                    "{} (octet {}, bit {}, {} bits) is not laid out",
                    cell.name,
                    cell.octet,
                    cell.bit,
                    cell.width
                ));
            } else if !named.iter().any(|bits| at(bits, cell)) {
                let bits = named[0];
                out.push(alloc::format!(
                    "{} is at octet {}, bit {}, {} bits, where the figure has octet {}, bit {}, {} bits",
                    cell.name, bits.octet, bits.bit, bits.width, cell.octet, cell.bit, cell.width
                ));
            }
        }
        for bits in self.bits {
            if figure.iter().all(|cell| !same(bits.name, &cell.name)) {
                out.push(alloc::format!(
                    "{} (octet {}, bit {}, {} bits) is not in the figure",
                    bits.name,
                    bits.octet,
                    bits.bit,
                    bits.width
                ));
            }
        }
        out
    }
}

/// A bit field of a layout.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bits {
    /// The name in the specification.
    pub name: &'static str,
    /// The name in the code.
    pub ident: &'static str,
    /// The octet, from 0.
    pub octet: usize,
    /// The lowest bit, from 1.
    pub bit: u8,
    /// The width in bits.
    pub width: u8,
}

/// A field of whole octets of a layout.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    /// The name in the specification.
    pub name: &'static str,
    /// The size in octets, if it is fixed.
    pub octets: Option<usize>,
    /// The parts that are smaller than an octet.
    pub cells: &'static [NarrowCell],
    /// The condition for the field to be present, or `true`.
    pub condition: &'static str,
}

/// A part of a field that is smaller than an octet.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NarrowCell {
    /// The name, or `None` if it is the field itself.
    pub name: Option<&'static str>,
    /// The octet within the field, from 0.
    pub octet: usize,
    /// The lowest bit, from 1.
    pub bit: u8,
    /// The width in bits.
    pub width: u8,
}

/// Adds a finding if `broken` is `true`.
///
/// `rule` describes the rule in words.
#[inline]
pub fn flag_rule<D: Deviate>(
    broken: bool,
    path: &Path<'_>,
    clause: &'static str,
    rule: &'static str,
    found: &mut Vec<D>,
) {
    if broken {
        found.push(D::found(path, Some(clause), Finding::Rule(rule)));
    }
}

/// Returns the fixed size, or 0 if the size varies.
#[doc(hidden)]
#[inline]
pub const fn octets_of(octets: Option<usize>) -> usize {
    match octets {
        Some(octets) => octets,
        None => 0,
    }
}

#[inline]
fn take<const N: usize>(octets: &mut &[u8]) -> Option<[u8; N]> {
    let (taken, rest) = octets.split_first_chunk::<N>()?;
    *octets = rest;
    Some(*taken)
}

macro_rules! number_field {
    ($($t:ty),*) => {$(
        impl<'a> Field<'a> for $t {
            const OCTETS: Option<usize> = Some(core::mem::size_of::<$t>());

            #[inline]
            fn read_with<'i, M: $crate::fields::MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
                take(octets).map(<$t>::from_be_bytes)
            }
            #[inline]
            fn write(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_be_bytes());
            }
            #[inline]
            fn size(&self) -> usize {
                core::mem::size_of::<$t>()
            }
        }

        #[cfg(feature = "tree")]
        impl<'a> FieldTree<'a> for $t {
            const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Number(<$t>::MAX as u64);
            #[inline]
            fn to_tree(&self) -> crate::tree::Value {
                crate::tree::unsigned((*self).into())
            }
            #[inline]
            fn from_tree(
                value: &crate::tree::Value,
                reading: &mut crate::tree::Reading,
            ) -> Result<Self, crate::tree::Refused> {
                Ok(reading.unsigned(value, 0, <$t>::MAX.into())? as $t)
            }
        }
    )*};
}
number_field!(u8, u16, u32, u64);

// Two's complement.
macro_rules! signed_field {
    ($($t:ty),*) => {$(
        impl<'a> Field<'a> for $t {
            const OCTETS: Option<usize> = Some(core::mem::size_of::<$t>());

            #[inline]
            fn read_with<'i, M: $crate::fields::MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
                take(octets).map(<$t>::from_be_bytes)
            }
            #[inline]
            fn write(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_be_bytes());
            }
            #[inline]
            fn size(&self) -> usize {
                core::mem::size_of::<$t>()
            }
        }

        #[cfg(feature = "tree")]
        impl<'a> FieldTree<'a> for $t {
            const TAKES: &'static crate::tree::Takes =
                &crate::tree::Takes::Signed(<$t>::MIN as i64, <$t>::MAX as i64);
            #[inline]
            fn to_tree(&self) -> crate::tree::Value {
                crate::tree::signed((*self).into())
            }
            #[inline]
            fn from_tree(
                value: &crate::tree::Value,
                reading: &mut crate::tree::Reading,
            ) -> Result<Self, crate::tree::Refused> {
                Ok(reading.signed(value, <$t>::MIN.into(), <$t>::MAX.into())? as $t)
            }
        }
    )*};
}
signed_field!(i32, i64);

/// A table of values that is smaller than an octet.
///
/// [`named_values!`](crate::named_values) implements it.
pub trait Narrowable: Copy + for<'x> Field<'x> {
    /// The width in bits.
    const BITS: u32;
    /// The largest number that has a name. A narrower field than `BITS` must have room
    /// for it.
    const LARGEST: u8 = 0;
    /// Returns the value for a number.
    fn from_value(value: u8) -> Self;
    /// Returns the number.
    fn value(self) -> u8;
}

/// A [`Narrowable`] value that has a tree.
#[cfg(feature = "tree")]
pub trait NarrowTree: Narrowable + for<'x> FieldTree<'x> {
    /// Describes the trees that the value accepts.
    const NARROW: &'static crate::tree::Takes;
}

/// A value in the low bits of an octet, with the spare bits above it.
///
/// The tree is the value, or `{"value": ..., "Spare": ...}` if a spare bit is
/// set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Narrow<E> {
    /// The value.
    pub value: E,
    /// The spare bits. A sender sets them to 0.
    pub spare: u8,
}

impl<E> Narrow<E> {
    /// Creates a value with the spare bits at 0.
    #[inline]
    pub fn new(value: E) -> Self {
        Self { value, spare: 0 }
    }
}

#[inline]
const fn mask<E: Narrowable>() -> u8 {
    ((1u16 << E::BITS) - 1) as u8
}

impl<'a, E: Narrowable> Field<'a> for Narrow<E> {
    const OCTETS: Option<usize> = Some(1);

    const CELLS: &'static [NarrowCell] = &[NarrowCell {
        name: None,
        octet: 0,
        bit: 1,
        width: E::BITS as u8,
    }];
    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        let octet = u8::read_with::<M>(octets)?;
        Some(Self {
            value: E::from_value(octet & mask::<E>()),
            spare: octet & !mask::<E>(),
        })
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        let (spare, value) = (self.spare & !mask::<E>(), self.value.value() & mask::<E>());
        out.push(together(spare, value));
    }
    #[inline]
    fn size(&self) -> usize {
        1
    }
    #[inline]
    fn fits(&self) -> bool {
        self.value.value() <= mask::<E>() && self.spare & mask::<E>() == 0
    }
    #[inline]
    fn check<D: Deviate>(&self, path: &Path<'_>, clause: &'static str, found: &mut Vec<D>) {
        if !self.fits() {
            found.push(D::found(
                path,
                Some(clause),
                Finding::Rule("value too large for its bits"),
            ));
        }
        if self.spare != 0 {
            found.push(D::found(path, None, Finding::SpareBits));
        }
        Field::check(&self.value, path, clause, found);
    }
}

#[cfg(feature = "tree")]
impl<'a, E: NarrowTree> FieldTree<'a> for Narrow<E> {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Members(
        Some("value"),
        &[
            ("value", E::NARROW),
            ("Spare", &crate::tree::Takes::Number(u8::MAX as u64)),
        ],
    );
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        if self.spare == 0 {
            return self.value.to_tree();
        }
        let mut members = crate::tree::Members::new();
        members.put("value", self.value.to_tree());
        members.put("Spare", crate::tree::unsigned(self.spare.into()));
        members.finish()
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        let narrow = match value.is_object() {
            false => Self::new(E::from_tree(value, reading)?),
            true => {
                let read = reading.members(value, &["value", "Spare"])?;
                let spare = reading
                    .optional(&read, "Spare", |value, reading| {
                        reading.unsigned(value, 0, 255)
                    })?
                    .unwrap_or(0) as u8;
                Self {
                    value: reading.member(&read, "value", E::from_tree)?,
                    spare,
                }
            }
        };
        if !narrow.fits() {
            return Err(reading.mismatch(
                "a value that fits its bits, and spare bits outside them",
                value,
            ));
        }
        Ok(narrow)
    }
}

/// A number in the low `BITS` bits of an octet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Number<const BITS: u32>(pub u8);

/// A 6-bit number, such as a QFI or a DSCP value.
pub type SixBits = Narrow<Number<6>>;

#[cfg(feature = "tree")]
impl<const BITS: u32> NarrowTree for Number<BITS> {
    const NARROW: &'static crate::tree::Takes = &crate::tree::Takes::Number((1 << BITS) - 1);
}

impl<const BITS: u32> Narrowable for Number<BITS> {
    const BITS: u32 = BITS;
    #[inline]
    fn from_value(value: u8) -> Self {
        Self(value)
    }
    #[inline]
    fn value(self) -> u8 {
        self.0
    }
}

impl<'a, const BITS: u32> Field<'a> for Number<BITS> {
    const OCTETS: Option<usize> = Some(1);

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        u8::read_with::<M>(octets).map(Self)
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.push(self.0);
    }
    #[inline]
    fn size(&self) -> usize {
        1
    }
}

#[cfg(feature = "tree")]
impl<'a, const BITS: u32> FieldTree<'a> for Number<BITS> {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Number(u8::MAX as u64);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::unsigned(self.0.into())
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        u8::from_tree(value, reading).map(Self)
    }
}

/// A 40-bit number, such as a bit rate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct U40(pub u64);

impl From<u32> for U40 {
    #[inline]
    fn from(number: u32) -> Self {
        Self(number.into())
    }
}

impl<'a> Field<'a> for U40 {
    const OCTETS: Option<usize> = Some(5);

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        let [a, b, c, d, e] = take::<5>(octets)?;
        Some(Self(u64::from_be_bytes([0, 0, 0, a, b, c, d, e])))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_be_bytes()[3..]);
    }
    #[inline]
    fn size(&self) -> usize {
        5
    }
    #[inline]
    fn fits(&self) -> bool {
        self.0 < 1 << 40
    }
    #[inline]
    fn check<D: Deviate>(&self, path: &Path<'_>, clause: &'static str, found: &mut Vec<D>) {
        if !self.fits() {
            found.push(D::found(
                path,
                Some(clause),
                Finding::Rule("value too large for its bits"),
            ));
        }
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for U40 {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Number((1 << 40) - 1);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::unsigned(self.0)
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        Ok(Self(reading.unsigned(value, 0, (1 << 40) - 1)?))
    }
}

/// A VLAN tag.
pub type VlanTag = [u8; 3];

/// A 16-octet value, such as a UUID.
pub type OctetArray16 = [u8; 16];

impl<'a, const N: usize> Field<'a> for [u8; N] {
    const OCTETS: Option<usize> = Some(N);

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        take::<N>(octets)
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
    #[inline]
    fn size(&self) -> usize {
        N
    }
}

#[cfg(feature = "tree")]
impl<'a, const N: usize> FieldTree<'a> for [u8; N] {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Octets(Some(N));
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::octets(self)
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        reading.octet_array::<N>(value)
    }
}

/// A MAC address.
pub type Mac = [u8; 6];

/// Octets after a one-octet length.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lv8<'a>(pub Octets<'a>);

/// Octets after a two-octet length.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lv16<'a>(pub Octets<'a>);

// The tree is the octets in hexadecimal, or a name with `name(FIELDS, TAKES)`.
#[doc(hidden)]
#[macro_export]
macro_rules! __length_value {
    ($ty:ident $length:ty, $tree:ident $(($fields:expr, $takes:expr))?) => {
        impl<'a> $crate::fields::Field<'a> for $ty<'a> {
            #[inline]
            fn read_with<'i, M: $crate::fields::MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
                let length = usize::from(<$length as $crate::fields::Field>::read_with::<M>(octets)?);
                let (value, rest) = octets.split_at_checked(length)?;
                *octets = rest;
                Some(Self(M::octets(value)))
            }
            #[inline]
            fn write(&self, out: &mut $crate::__alloc::vec::Vec<u8>) {
                // `fits` rejects a value that is too long.
                let length = <$length>::try_from(self.0.len()).unwrap_or(<$length>::MAX);
                out.extend_from_slice(&length.to_be_bytes());
                out.extend_from_slice(&self.0);
            }
            #[inline]
            fn size(&self) -> usize {
                core::mem::size_of::<$length>() + self.0.len()
            }
            #[inline]
            fn fits(&self) -> bool {
                self.0.len() <= usize::from(<$length>::MAX)
            }
            #[inline]
            fn check<D: $crate::fields::Deviate>(&self, path: &$crate::fields::Path<'_>, clause: &'static str, found: &mut $crate::__alloc::vec::Vec<D>) {
                if !self.fits() {
                    found.push(D::found(path, Some(clause), $crate::fields::Finding::Rule("too many octets for the length field")));
                }
            }
        }

        #[cfg(feature = "tree")]
        impl<'a> $crate::fields::FieldTree<'a> for $ty<'a> {
            const TAKES: &'static $crate::tree::Takes = $crate::__length_value!(@takes $tree $(($fields, $takes))?);
            #[inline]
            fn to_tree(&self) -> $crate::tree::Value {
                $crate::__length_value!(@to_tree $tree $(($fields, $takes))? &self.0)
            }
            #[inline]
            fn from_tree(
                value: &$crate::tree::Value,
                reading: &mut $crate::tree::Reading,
            ) -> core::result::Result<Self, $crate::tree::Refused> {
                let octets = $crate::__length_value!(@from_tree $tree $(($fields, $takes))? value, reading)?;
                if octets.len() > usize::from(<$length>::MAX) {
                    return Err(reading.mismatch(&$crate::__alloc::format!("at most {} octets", <$length>::MAX), value));
                }
                Ok(Self(octets.into()))
            }
        }
    };
    (@to_tree octets $octets:expr) => { $crate::tree::octets($octets) };
    (@to_tree name($fields:expr, $takes:expr) $octets:expr) => { $crate::fields::name_tree($octets, $fields[0]) };
    (@from_tree octets $value:ident, $reading:ident) => { $reading.octets($value) };
    (@from_tree name($fields:expr, $takes:expr) $value:ident, $reading:ident) => { $crate::fields::name_from_tree($value, $reading, $fields[0]) };
    (@takes octets) => { &$crate::tree::Takes::Octets(None) };
    (@takes name($fields:expr, $takes:expr)) => { $takes };
}
crate::__length_value!(Lv8 u8, octets);
crate::__length_value!(Lv16 u16, octets);

/// All octets up to the end of the IE.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rest<'a>(pub Octets<'a>);

impl<'a> Field<'a> for Rest<'a> {
    const TO_THE_END: bool = true;

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        let all = core::mem::take(octets);
        Some(Self(M::octets(all)))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
    #[inline]
    fn size(&self) -> usize {
        self.0.len()
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for Rest<'a> {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Octets(None);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::octets(&self.0)
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        reading.octets(value).map(|octets| Self(octets.into()))
    }
}

/// A percentage from 0 to 100.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Percent(pub u8);

impl Percent {
    /// Returns the percentage that a receiver uses: 0 if the value is above
    /// 100.
    #[inline]
    pub const fn effective(self) -> u8 {
        match self.0 {
            0..=100 => self.0,
            _ => 0,
        }
    }
}

impl<'a> Field<'a> for Percent {
    const OCTETS: Option<usize> = Some(1);

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        u8::read_with::<M>(octets).map(Self)
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.push(self.0);
    }
    #[inline]
    fn size(&self) -> usize {
        1
    }
    #[inline]
    fn check<D: Deviate>(&self, path: &Path<'_>, clause: &'static str, found: &mut Vec<D>) {
        if self.0 > 100 {
            found.push(D::found(
                path,
                Some(clause),
                Finding::ReadAs {
                    value: self.0.into(),
                    read: 0,
                },
            ));
        }
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for Percent {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Number(u8::MAX as u64);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::unsigned(self.0.into())
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        u8::from_tree(value, reading).map(Self)
    }
}

/// A spare octet. A sender sets it to 0.
///
/// The tree shows it only if it is not 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Spare(pub u8);

impl<'a> Field<'a> for Spare {
    const OCTETS: Option<usize> = Some(1);

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        u8::read_with::<M>(octets).map(Self)
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.push(self.0);
    }
    #[inline]
    fn size(&self) -> usize {
        1
    }
    #[inline]
    fn check<D: Deviate>(&self, path: &Path<'_>, _clause: &'static str, found: &mut Vec<D>) {
        if self.0 != 0 {
            found.push(D::found(path, None, Finding::SpareBits));
        }
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for Spare {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Number(u8::MAX as u64);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::unsigned(self.0.into())
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        u8::from_tree(value, reading).map(Self)
    }
    #[inline]
    fn put_member(&self, members: &mut crate::tree::Members, name: &'static str) {
        if self.0 != 0 {
            members.put(name, self.to_tree());
        }
    }
    #[inline]
    fn read_member(
        read: &crate::tree::Read<'_>,
        name: &'static str,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        let spare = reading.optional(read, name, Self::from_tree)?;
        Ok(spare.unwrap_or_default())
    }
}

/// Values after a one-octet count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Counted<T>(pub Vec<T>);

impl<'a, T: Field<'a>> Field<'a> for Counted<T> {
    const SECRET: bool = T::SECRET;
    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        let count = u8::read_with::<M>(octets)?;
        let mut values = Vec::with_capacity(usize::from(count).min(octets.len()));
        for _ in 0..count {
            values.push(T::read_with::<M>(octets)?);
        }
        Some(Self(values))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        // `fits` rejects a list that is too long.
        out.push(u8::try_from(self.0.len()).unwrap_or(u8::MAX));
        for value in &self.0 {
            value.write(out);
        }
    }
    #[inline]
    fn size(&self) -> usize {
        1 + self.0.iter().map(Field::size).sum::<usize>()
    }
    #[inline]
    fn fits(&self) -> bool {
        self.0.len() <= usize::from(u8::MAX) && self.0.iter().all(Field::fits)
    }
    #[inline]
    fn check<D: Deviate>(&self, path: &Path<'_>, clause: &'static str, found: &mut Vec<D>) {
        if self.0.len() > usize::from(u8::MAX) {
            found.push(D::found(
                path,
                Some(clause),
                Finding::Rule("too many values for the count field"),
            ));
        }
        for value in &self.0 {
            value.check(path, clause, found);
        }
    }
}

#[cfg(feature = "tree")]
impl<'a, T: FieldTree<'a>> FieldTree<'a> for Counted<T> {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::List(T::TAKES);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::Value::Array(self.0.iter().map(FieldTree::to_tree).collect())
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        reading.secret_if(T::SECRET, |reading| {
            let values = reading.list(value, T::from_tree)?;
            if values.len() > usize::from(u8::MAX) {
                return Err(reading.mismatch("at most 255 values", value));
            }
            Ok(Self(values))
        })
    }
}

/// Values up to the end of the IE, without a count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Each<T>(pub Vec<T>);

impl<'a, T: Field<'a>> Field<'a> for Each<T> {
    const SECRET: bool = T::SECRET;
    const TO_THE_END: bool = true;
    const CELLS: &'static [NarrowCell] = T::CELLS;

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        let mut values = Vec::new();
        while !octets.is_empty() {
            values.push(T::read_with::<M>(octets)?);
        }
        Some(Self(values))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        for value in &self.0 {
            value.write(out);
        }
    }
    #[inline]
    fn size(&self) -> usize {
        self.0.iter().map(Field::size).sum()
    }
    #[inline]
    fn fits(&self) -> bool {
        self.0.iter().all(Field::fits)
    }
    #[inline]
    fn check<D: Deviate>(&self, path: &Path<'_>, clause: &'static str, found: &mut Vec<D>) {
        for value in &self.0 {
            value.check(path, clause, found);
        }
    }
}

#[cfg(feature = "tree")]
impl<'a, T: FieldTree<'a>> FieldTree<'a> for Each<T> {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::List(T::TAKES);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::Value::Array(self.0.iter().map(FieldTree::to_tree).collect())
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        reading
            .secret_if(T::SECRET, |reading| reading.list(value, T::from_tree))
            .map(Self)
    }
}

/// Values after a two-octet length.
///
/// The length counts octets, not values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entries16<T>(pub Vec<T>);

impl<'a, T: Field<'a>> Field<'a> for Entries16<T> {
    const SECRET: bool = T::SECRET;
    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        let length = usize::from(u16::read_with::<M>(octets)?);
        let (mut within, rest) = octets.split_at_checked(length)?;
        *octets = rest;
        let mut entries = Vec::new();
        while !within.is_empty() {
            entries.push(T::read_with::<M>(&mut within)?);
        }
        Some(Self(entries))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        // `fits` rejects a list that is too long.
        let length = self.size() - 2;
        out.extend_from_slice(&u16::try_from(length).unwrap_or(u16::MAX).to_be_bytes());
        for entry in &self.0 {
            entry.write(out);
        }
    }
    #[inline]
    fn size(&self) -> usize {
        2 + self.0.iter().map(Field::size).sum::<usize>()
    }
    #[inline]
    fn fits(&self) -> bool {
        self.size() - 2 <= usize::from(u16::MAX) && self.0.iter().all(Field::fits)
    }
    #[inline]
    fn check<D: Deviate>(&self, path: &Path<'_>, clause: &'static str, found: &mut Vec<D>) {
        if !self.fits() {
            let rule = Finding::Rule("too many octets for the length field");
            found.push(D::found(path, Some(clause), rule));
        }
        for entry in &self.0 {
            entry.check(path, clause, found);
        }
    }
}

#[cfg(feature = "tree")]
impl<'a, T: FieldTree<'a>> FieldTree<'a> for Entries16<T> {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::List(T::TAKES);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::Value::Array(self.0.iter().map(FieldTree::to_tree).collect())
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        reading
            .secret_if(T::SECRET, |reading| reading.list(value, T::from_tree))
            .map(Self)
    }
}

/// A PLMN, a country code (MCC) and a network code (MNC), in the encoding of NAS.
///
/// If you use this type through another crate, import it from that crate.
///
/// ```
/// use oxirush_utils::fields::PlmnId;
///
/// let plmn = PlmnId::new("208", "93")?;
/// assert_eq!(plmn, PlmnId([0x02, 0xf8, 0x39]));
/// assert_eq!("208-93".parse(), Ok(plmn));
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
///
/// The tree is text such as `"208-93"`, or the octets in hexadecimal if a digit
/// is invalid.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlmnId(pub [u8; 3]);

impl PlmnId {
    /// Creates a PLMN from its MCC and its MNC, such as `"208"` and `"93"`.
    ///
    /// # Errors
    ///
    /// `mcc` must have three decimal digits and `mnc` two or three.
    pub fn new(mcc: &str, mnc: &str) -> Result<Self, crate::identity::Error> {
        crate::identity::Plmn::new(mcc, mnc).map(Self::from)
    }

    /// Returns the PLMN, or `None` if a digit is invalid.
    #[inline]
    pub fn plmn(self) -> Option<crate::identity::Plmn> {
        crate::identity::Plmn::from_nas_octets(self.0).ok()
    }
}

impl From<crate::identity::Plmn> for PlmnId {
    #[inline]
    fn from(plmn: crate::identity::Plmn) -> Self {
        Self(plmn.to_nas_octets())
    }
}

impl core::str::FromStr for PlmnId {
    type Err = crate::identity::Error;

    /// Parses `208-93`.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse::<crate::identity::Plmn>().map(Self::from)
    }
}

impl<'a> Field<'a> for PlmnId {
    const OCTETS: Option<usize> = Some(3);

    const CELLS: &'static [NarrowCell] = &[
        NarrowCell {
            name: Some("MCC digit 2"),
            octet: 0,
            bit: 5,
            width: 4,
        },
        NarrowCell {
            name: Some("MCC digit 1"),
            octet: 0,
            bit: 1,
            width: 4,
        },
        NarrowCell {
            name: Some("MNC digit 3"),
            octet: 1,
            bit: 5,
            width: 4,
        },
        NarrowCell {
            name: Some("MCC digit 3"),
            octet: 1,
            bit: 1,
            width: 4,
        },
        NarrowCell {
            name: Some("MNC digit 2"),
            octet: 2,
            bit: 5,
            width: 4,
        },
        NarrowCell {
            name: Some("MNC digit 1"),
            octet: 2,
            bit: 1,
            width: 4,
        },
    ];
    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        take(octets).map(Self)
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
    #[inline]
    fn size(&self) -> usize {
        3
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for PlmnId {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Plmn;
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        match self.plmn() {
            Some(plmn) if plmn.to_nas_octets() == self.0 => {
                crate::tree::text(alloc::format!("{plmn}"))
            }
            _ => crate::tree::octets(&self.0),
        }
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        if let Some(plmn) = value
            .as_str()
            .and_then(|text| text.parse::<crate::identity::Plmn>().ok())
        {
            return Ok(plmn.into());
        }
        reading.octet_array::<3>(value).map(Self)
    }
}

/// A 24-bit number.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct U24(pub u32);

impl<'a> Field<'a> for U24 {
    const OCTETS: Option<usize> = Some(3);

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        let [a, b, c] = take::<3>(octets)?;
        Some(Self(u32::from_be_bytes([0, a, b, c])))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0.to_be_bytes()[1..]);
    }
    #[inline]
    fn size(&self) -> usize {
        3
    }
    #[inline]
    fn fits(&self) -> bool {
        self.0 < 1 << 24
    }
    #[inline]
    fn check<D: Deviate>(&self, path: &Path<'_>, clause: &'static str, found: &mut Vec<D>) {
        if !self.fits() {
            found.push(D::found(
                path,
                Some(clause),
                Finding::Rule("value too large for its bits"),
            ));
        }
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for U24 {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Number(0xff_ffff);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::unsigned(self.0.into())
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        Ok(Self(reading.unsigned(value, 0, 0xff_ffff)? as u32))
    }
}

macro_rules! address_field {
    ($($t:ty, $n:literal, $takes:ident, $expected:literal);*) => {$(
        impl<'a> Field<'a> for $t {
            const OCTETS: Option<usize> = Some($n);

            #[inline]
            fn read_with<'i, M: $crate::fields::MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
                take::<$n>(octets).map(<$t>::from)
            }
            #[inline]
            fn write(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.octets());
            }
            #[inline]
            fn size(&self) -> usize {
                $n
            }
        }

        #[cfg(feature = "tree")]
        impl<'a> FieldTree<'a> for $t {
            const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::$takes;
            #[inline]
            fn to_tree(&self) -> crate::tree::Value {
                crate::tree::text($crate::__alloc::format!("{self}"))
            }
            #[inline]
            fn from_tree(
                value: &crate::tree::Value,
                reading: &mut crate::tree::Reading,
            ) -> Result<Self, crate::tree::Refused> {
                let text = reading.text(value)?;
                text.parse().map_err(|_| reading.mismatch($expected, value))
            }
        }
    )*};
}
address_field!(Ipv4Addr, 4, Ipv4, "an IPv4 address"; Ipv6Addr, 16, Ipv6, "an IPv6 address");

macro_rules! address_with_default {
    ($($(#[$meta:meta])* $ty:ident $address:ident $n:literal;)*) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $ty(pub $address);

        impl Default for $ty {
            #[inline]
            fn default() -> Self {
                Self($address::UNSPECIFIED)
            }
        }

        impl From<$address> for $ty {
            #[inline]
            fn from(address: $address) -> Self {
                Self(address)
            }
        }

        impl<'a> Field<'a> for $ty {
            const OCTETS: Option<usize> = Some($n);

            #[inline]
            fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
                $address::read_with::<M>(octets).map(Self)
            }
            #[inline]
            fn write(&self, out: &mut Vec<u8>) {
                self.0.write(out);
            }
            #[inline]
            fn size(&self) -> usize {
                $n
            }
        }

        #[cfg(feature = "tree")]
        impl<'a> FieldTree<'a> for $ty {
            const TAKES: &'static crate::tree::Takes = <$address as FieldTree>::TAKES;
            #[inline]
            fn to_tree(&self) -> crate::tree::Value {
                self.0.to_tree()
            }
            #[inline]
            fn from_tree(
                value: &crate::tree::Value,
                reading: &mut crate::tree::Reading,
            ) -> Result<Self, crate::tree::Refused> {
                $address::from_tree(value, reading).map(Self)
            }
        }
    )*};
}
address_with_default! {
    /// An IPv4 address for a field that is always present, because [`Ipv4Addr`]
    /// has no default. The default is `0.0.0.0`.
    Ipv4Address Ipv4Addr 4;
    /// An IPv6 address for a field that is always present, because [`Ipv6Addr`]
    /// has no default. The default is `::`.
    Ipv6Address Ipv6Addr 16;
}

/// Returns why the labels are not a valid FQDN, or `None` if they are valid.
///
/// Each label is 1 to 63 octets, after its length (RFC 1035).
#[inline]
pub fn fqdn_broken(labels: &[u8]) -> Option<&'static str> {
    match labels {
        [] => Some("empty FQDN"),
        _ if !fqdn_valid(labels) => {
            Some("invalid FQDN: a label has 1 to 63 octets, the labels at most 254 together")
        }
        _ => None,
    }
}

#[inline]
fn fqdn_valid(mut octets: &[u8]) -> bool {
    if octets.len() > FQDN_OCTETS {
        return false;
    }
    while !octets.is_empty() {
        if next_label(&mut octets).is_none() {
            return false;
        }
    }
    true
}

/// The maximum length of an FQDN in octets, without the trailing zero.
pub const FQDN_OCTETS: usize = 254;

#[inline]
fn next_label<'a>(octets: &mut &'a [u8]) -> Option<&'a [u8]> {
    let [length @ 1..=63, rest @ ..] = *octets else {
        return None;
    };
    let (label, tail) = rest.split_at_checked(usize::from(*length))?;
    *octets = tail;
    Some(label)
}

/// Returns `true` if the octets are padded base64 text.
#[inline]
pub fn is_base64(octets: &[u8]) -> bool {
    let padding = octets
        .iter()
        .rev()
        .take(2)
        .take_while(|octet| **octet == b'=');
    let characters = &octets[..octets.len() - padding.count()];
    octets.len().is_multiple_of(4)
        && characters
            .iter()
            .all(|octet| octet.is_ascii_alphanumeric() || matches!(octet, b'+' | b'/'))
}

/// Returns `true` if the text has the form of a URL: a scheme, a colon and
/// visible ASCII characters.
#[inline]
pub fn is_url(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    let of_scheme = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.');
    scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
        && scheme.bytes().all(of_scheme)
        && !rest.is_empty()
        && rest.bytes().all(|c| c.is_ascii_graphic())
}

/// Returns `true` if the text has the form of a SIP URI, starting with `sip:`
/// or `sips:`.
#[inline]
pub fn is_sip_uri(text: &str) -> bool {
    let scheme = text.split(':').next().unwrap_or_default();
    (scheme.eq_ignore_ascii_case("sip") || scheme.eq_ignore_ascii_case("sips")) && is_url(text)
}

/// Returns `true` if the octets are a valid HTTP field name.
#[inline]
pub fn is_http_field_name(octets: &[u8]) -> bool {
    let token = |octet: &u8| octet.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(octet);
    !octets.is_empty() && octets.iter().all(token)
}

/// Returns `true` if the octets are a valid HTTP field value.
#[inline]
pub fn is_http_field_value(octets: &[u8]) -> bool {
    let blank = |octet: &u8| matches!(octet, b' ' | b'\t');
    let content = |octet: &u8| blank(octet) || matches!(octet, 0x21..=0x7e | 0x80..);
    octets.iter().all(content)
        && !octets.first().is_some_and(blank)
        && !octets.last().is_some_and(blank)
}

/// Checks a length-prefixed APN or DNN, with or without an operator identifier.
///
/// TS 23.003 clauses 9 and 9A allow 63 encoded octets for the network
/// identifier and 100 for the full name. Both limits include length octets.
///
/// # Errors
///
/// The labels, the network identifier or the encoded length are invalid.
pub fn check_apn(octets: &[u8]) -> Result<(), &'static str> {
    apn_network(octets).map(|_| ())
}

/// Checks a length-prefixed APN or DNN that requires an operator identifier.
///
/// The operator identifier may be a PLMN, a human-readable name or an SNPN
/// identifier. In the numeric form, `mnc093.mcc208.gprs`, the MNC and
/// MCC have three digits each (TS 23.003 clause 9.1.2). This checks syntax only.
///
/// # Errors
///
/// [`check_apn`] fails or the operator identifier is missing.
pub fn check_full_apn(octets: &[u8]) -> Result<(), &'static str> {
    if apn_network(octets)?.len() == octets.len() {
        return Err(MISSING_OPERATOR);
    }
    Ok(())
}

/// Returns `true` if [`check_full_apn`] accepts these labels.
pub fn is_full_apn(octets: &[u8]) -> bool {
    check_full_apn(octets).is_ok()
}

const MISSING_OPERATOR: &str = "no Operator Identifier in the APN/DNN, such as mnc001.mcc001.gprs";

/// Checks an APN or DNN and borrows its Network Identifier (TS 23.003
/// clauses 9 and 9A). Both input and result use length-prefixed labels.
///
/// The network identifies the service. An optional Operator Identifier
/// follows it. For an SNPN, the operator part includes the NID before
/// the PLMN. With no operator part, the result is the entire input.
///
/// # Examples
///
/// ```
/// use oxirush_utils::fields::{apn_network, fqdn_of};
///
/// let service = fqdn_of("ims.lab").unwrap();
/// let full = fqdn_of("ims.lab.mnc093.mcc208.gprs").unwrap();
/// assert_eq!(apn_network(&full).unwrap(), service);
/// assert_eq!(apn_network(&service).unwrap(), service);
/// ```
///
/// # Errors
///
/// The labels, the network identifier or the encoded length are invalid.
pub fn apn_network(octets: &[u8]) -> Result<&[u8], &'static str> {
    let mut network_len = octets.len();
    if !(1..=100).contains(&network_len) {
        return Err("expected 1 to 100 encoded octets in the APN/DNN");
    }
    let mut last = [&[][..]; 5];
    let mut remaining = octets;
    while !remaining.is_empty() {
        let label = next_label(&mut remaining).ok_or("invalid length of an APN/DNN label")?;
        if label.starts_with(b"-")
            || label.ends_with(b"-")
            || !label
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
        {
            return Err("expected ASCII letters, digits or interior hyphens in an APN/DNN label");
        }
        let reserved = [b"rac".as_slice(), b"lac", b"sgsn", b"rnc"];
        if last[4].is_empty() && reserved.iter().any(|prefix| starts_with(label, prefix)) {
            return Err("APN/DNN Network Identifier starts with rac, lac, sgsn or rnc");
        }
        last.rotate_left(1);
        last[4] = label;
    }
    let [before, mut network, first, second, suffix] = last;
    if suffix.eq_ignore_ascii_case(b"gprs") {
        if network.is_empty() {
            return Err(MISSING_OPERATOR);
        }
        // Human-readable operator names may also start with these
        // letters. Only a pair of decimal codes has the fixed widths.
        let numeric = decimal_label(first, b"mnc") && decimal_label(second, b"mcc");
        if numeric && (first.len() != 6 || second.len() != 6) {
            return Err("expected three digits each for the MNC and MCC in the APN/DNN");
        }
        network_len -= first.len() + second.len() + suffix.len() + 3;
        // An SNPN has one extra label before the default operator identifier.
        if !before.is_empty()
            && starts_with(network, b"nid")
            && crate::identity::valid_nid(&network[3..])
            && numeric
        {
            network_len -= network.len() + 1;
            network = before;
        }
        if network.eq_ignore_ascii_case(b"gprs") {
            return Err("APN/DNN Network Identifier ends with the label gprs");
        }
    }
    if network_len > 63 {
        return Err("APN/DNN Network Identifier exceeds 63 encoded octets");
    }
    Ok(&octets[..network_len])
}

fn starts_with(label: &[u8], prefix: &[u8]) -> bool {
    label
        .get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

fn decimal_label(label: &[u8], prefix: &[u8]) -> bool {
    label.len() > prefix.len()
        && starts_with(label, prefix)
        && label[prefix.len()..].iter().all(u8::is_ascii_digit)
}

/// Encodes a name such as `smf.example` as labels.
///
/// Returns `None` if a label is empty or longer than 63 octets, or if the name
/// is too long.
#[inline]
pub fn fqdn_of(name: &str) -> Option<Vec<u8>> {
    if name.len() + 1 > FQDN_OCTETS {
        return None;
    }
    let mut labels = Vec::with_capacity(name.len() + 1);
    for label in name.split('.') {
        let length = u8::try_from(label.len())
            .ok()
            .filter(|length| (1..=63).contains(length))?;
        labels.push(length);
        labels.extend_from_slice(label.as_bytes());
    }
    Some(labels)
}

/// Decodes labels into a name such as `smf.example`.
///
/// Returns `None` if the labels are invalid, are not UTF-8 or contain a dot.
#[inline]
pub fn fqdn_name(mut octets: &[u8]) -> Option<String> {
    if !(1..=FQDN_OCTETS).contains(&octets.len()) {
        return None;
    }
    let mut text = String::with_capacity(octets.len() - 1);
    while !octets.is_empty() {
        let label = core::str::from_utf8(next_label(&mut octets)?)
            .ok()
            .filter(|label| !label.contains('.'))?;
        if !text.is_empty() {
            text.push('.');
        }
        text.push_str(label);
    }
    Some(text)
}

/// A domain name encoded as DNS labels, up to the end of the IE.
///
/// The tree is the name, such as `"smf.example"`, or `{"octets": ...}` if the
/// labels are invalid.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fqdn<'a>(pub Octets<'a>);

impl<'a> Fqdn<'a> {
    /// Encodes a name such as `smf.example`.
    ///
    /// # Errors
    ///
    /// A label is empty or longer than 63 octets, or the name is longer than
    /// 253 octets.
    #[inline]
    pub fn new(name: &str) -> Result<Self, crate::identity::Error> {
        let expected = "a name of at most 253 octets, with labels of 1 to 63 octets";
        fqdn_of(name)
            .map(|labels| Self(labels.into()))
            .ok_or(crate::identity::Error::new(
                "domain-name",
                crate::identity::Fault::Form { expected },
            ))
    }

    /// Returns the name, or `None` if the labels are invalid.
    #[inline]
    pub fn name(&self) -> Option<String> {
        fqdn_name(&self.0)
    }
}

impl<'a> Field<'a> for Fqdn<'a> {
    const TO_THE_END: bool = true;

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        Some(Self(M::octets(core::mem::take(octets))))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
    #[inline]
    fn size(&self) -> usize {
        self.0.len()
    }
    #[inline]
    fn check<D: Deviate>(&self, path: &Path<'_>, clause: &'static str, found: &mut Vec<D>) {
        if let Some(broken) = fqdn_broken(&self.0) {
            found.push(D::found(path, Some(clause), Finding::Rule(broken)));
        }
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for Fqdn<'a> {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::OneOf(&[
        &crate::tree::Takes::Name,
        &crate::tree::Takes::Members(None, &[("octets", &crate::tree::Takes::Octets(None))]),
    ]);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        use crate::tree;
        match self.name() {
            Some(name) => tree::text(name),
            None => tree::alternative("octets", tree::octets(&self.0)),
        }
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        if let Some(name) = value.as_str() {
            return Self::new(name).map_err(|_| {
                reading.mismatch("a domain name such as internet.example.com", value)
            });
        }
        let octets = octets_from_tree(value, reading, "octets")?;
        Ok(Self(octets.into()))
    }
}

/// A secret after a one-octet length.
///
/// `Debug` prints only its length. The tree does contain the secret.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretLv8<'a>(pub Octets<'a>);

impl fmt::Debug for SecretLv8<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "SecretLv8({} octets)", self.0.len())
    }
}

impl<'a> Field<'a> for SecretLv8<'a> {
    const SECRET: bool = true;
    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        Lv8::read_with::<M>(octets).map(|value| Self(value.0))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        Lv8(Octets::borrowed(&self.0)).write(out);
    }
    #[inline]
    fn size(&self) -> usize {
        1 + self.0.len()
    }
    #[inline]
    fn fits(&self) -> bool {
        self.0.len() <= usize::from(u8::MAX)
    }
    #[inline]
    fn check<D: Deviate>(&self, path: &Path<'_>, clause: &'static str, found: &mut Vec<D>) {
        if !self.fits() {
            found.push(D::found(
                path,
                Some(clause),
                Finding::Rule("too many octets for the length field"),
            ));
        }
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for SecretLv8<'a> {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Octets(None);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::octets(&self.0)
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        reading
            .secret(|reading| Lv8::from_tree(value, reading))
            .map(|value| Self(value.0))
    }
}

/// A secret up to the end of the IE.
///
/// `Debug` prints only its length. The tree does contain the secret.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretRest<'a>(pub Octets<'a>);

impl fmt::Debug for SecretRest<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "SecretRest({} octets)", self.0.len())
    }
}

impl<'a> Field<'a> for SecretRest<'a> {
    const SECRET: bool = true;
    const TO_THE_END: bool = true;

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        Rest::read_with::<M>(octets).map(|value| Self(value.0))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
    #[inline]
    fn size(&self) -> usize {
        self.0.len()
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for SecretRest<'a> {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::Octets(None);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        crate::tree::octets(&self.0)
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        reading
            .secret(|reading| reading.octets(value))
            .map(|octets| Self(octets.into()))
    }
}

/// A secret UTF-8 text after a one-octet length.
///
/// `Debug` prints only its length, and errors never show the text. The tree
/// does contain it.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretTextLv8<'a>(pub Octets<'a>);

impl SecretTextLv8<'_> {
    /// Returns the secret text, or `None` if it is not UTF-8.
    #[inline]
    pub fn text(&self) -> Option<&str> {
        core::str::from_utf8(&self.0).ok()
    }
}

impl fmt::Debug for SecretTextLv8<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "SecretTextLv8({} octets)", self.0.len())
    }
}

impl<'a> Field<'a> for SecretTextLv8<'a> {
    const SECRET: bool = true;
    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        Lv8::read_with::<M>(octets).map(|value| Self(value.0))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        Lv8(Octets::borrowed(&self.0)).write(out);
    }
    #[inline]
    fn size(&self) -> usize {
        1 + self.0.len()
    }
    #[inline]
    fn fits(&self) -> bool {
        self.0.len() <= usize::from(u8::MAX)
    }
    #[inline]
    fn check<D: Deviate>(&self, path: &Path<'_>, clause: &'static str, found: &mut Vec<D>) {
        Lv8(Octets::borrowed(&self.0)).check(path, clause, found);
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for SecretTextLv8<'a> {
    const TAKES: &'static crate::tree::Takes = TextLv8::TAKES;
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        TextLv8(Octets::borrowed(&self.0)).to_tree()
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        reading.secret(|reading| {
            let octets = text_from_tree(value, reading, "octets")?;
            if octets.len() > usize::from(u8::MAX) {
                return Err(reading.mismatch("at most 255 octets", value));
            }
            Ok(Self(octets.into()))
        })
    }
}

/// TBCD digits after a one-octet length, such as an IMSI or an MSISDN.
///
/// The tree is the digits, or `{"octets": ...}` if they are not TBCD.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DigitsLv8<'a>(pub Octets<'a>);

impl<'a> DigitsLv8<'a> {
    /// Returns the digits, or `None` if they are not TBCD.
    #[inline]
    pub fn digits(&self) -> Option<alloc::string::String> {
        let text = crate::identity::tbcd::decode(&self.0).ok()?;
        (crate::identity::tbcd::encode(&text).ok()? == *self.0).then_some(text)
    }

    /// Returns the number of digits, or `None` if one is not 0 to 9.
    #[inline]
    pub fn decimal(&self) -> Option<usize> {
        let digits = self.digits()?;
        digits
            .bytes()
            .all(|digit| digit.is_ascii_digit())
            .then_some(digits.len())
    }

    /// Encodes digits.
    ///
    /// # Errors
    ///
    /// `digits` has a character that TBCD cannot hold.
    #[inline]
    pub fn new(digits: &str) -> Result<Self, crate::identity::Error> {
        crate::identity::tbcd::encode(digits).map(|octets| Self(octets.into()))
    }
}

impl fmt::Debug for DigitsLv8<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.digits() {
            Some(digits) => write!(f, "DigitsLv8({digits:?})"),
            None => write!(f, "DigitsLv8({:?})", self.0),
        }
    }
}

/// TBCD digits up to the end of the IE, such as an IMSI or an MSISDN.
///
/// The tree is the digits, or `{"octets": ...}` if they are not TBCD.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Digits<'a>(pub Octets<'a>);

impl<'a> Digits<'a> {
    /// Returns the digits, or `None` if they are not TBCD.
    #[inline]
    pub fn digits(&self) -> Option<alloc::string::String> {
        DigitsLv8(Octets::borrowed(&self.0)).digits()
    }

    /// Encodes digits.
    ///
    /// # Errors
    ///
    /// `digits` has a character that TBCD cannot hold.
    #[inline]
    pub fn new(digits: &str) -> Result<Self, crate::identity::Error> {
        crate::identity::tbcd::encode(digits).map(|octets| Self(octets.into()))
    }
}

impl fmt::Debug for Digits<'_> {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.digits() {
            Some(digits) => write!(f, "Digits({digits:?})"),
            None => write!(f, "Digits({:?})", self.0),
        }
    }
}

impl<'a> Field<'a> for Digits<'a> {
    const TO_THE_END: bool = true;

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        Rest::read_with::<M>(octets).map(|value| Self(value.0))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
    #[inline]
    fn size(&self) -> usize {
        self.0.len()
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for Digits<'a> {
    const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::OneOf(&[
        &crate::tree::Takes::Digits,
        &crate::tree::Takes::Members(None, &[("octets", &crate::tree::Takes::Octets(None))]),
    ]);
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        match self.digits() {
            Some(text) => crate::tree::text(text),
            None => crate::tree::alternative("octets", crate::tree::octets(&self.0)),
        }
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        let octets = match value.as_str() {
            Some(text) => crate::identity::tbcd::encode(text)
                .map_err(|_| reading.mismatch("a string of digits, *, #, a, b or c", value))?,
            None => octets_from_tree(value, reading, "octets")?,
        };
        Ok(Self(octets.into()))
    }
}

/// UTF-8 text up to the end of the IE.
///
/// The tree is the text, or `{"octets": ...}` if it is not UTF-8.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Text<'a>(pub Octets<'a>);

impl<'a> Text<'a> {
    /// Returns the text, or `None` if it is not UTF-8.
    #[inline]
    pub fn text(&self) -> Option<&str> {
        core::str::from_utf8(&self.0).ok()
    }
}

impl<'a> Field<'a> for Text<'a> {
    const TO_THE_END: bool = true;

    #[inline]
    fn read_with<'i, M: MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
        Rest::read_with::<M>(octets).map(|value| Self(value.0))
    }
    #[inline]
    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.0);
    }
    #[inline]
    fn size(&self) -> usize {
        self.0.len()
    }
}

#[cfg(feature = "tree")]
impl<'a> FieldTree<'a> for Text<'a> {
    const TAKES: &'static crate::tree::Takes = TextLv8::TAKES;
    #[inline]
    fn to_tree(&self) -> crate::tree::Value {
        TextLv8(Octets::borrowed(&self.0)).to_tree()
    }
    #[inline]
    fn from_tree(
        value: &crate::tree::Value,
        reading: &mut crate::tree::Reading,
    ) -> Result<Self, crate::tree::Refused> {
        let octets = match value.as_str() {
            Some(text) => text.as_bytes().to_vec(),
            None => octets_from_tree(value, reading, "octets")?,
        };
        Ok(Self(octets.into()))
    }
}

/// UTF-8 text after a one-octet length, such as a SUPI or a URL.
///
/// The tree is the text, or `{"octets": ...}` if it is not UTF-8.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextLv8<'a>(pub Octets<'a>);

impl<'a> TextLv8<'a> {
    /// Returns the text, or `None` if it is not UTF-8.
    #[inline]
    pub fn text(&self) -> Option<&str> {
        core::str::from_utf8(&self.0).ok()
    }
}

macro_rules! identity_lv8 {
    ($($ty:ident($length:ty) $as_text:ident $takes:ident $from_text:expr),*) => {$(
        impl<'a> Field<'a> for $ty<'a> {
            #[inline]
            fn read_with<'i, M: $crate::fields::MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
                let length = usize::from(<$length as Field>::read_with::<M>(octets)?);
                let (value, rest) = octets.split_at_checked(length)?;
                *octets = rest;
                Some(Self(M::octets(value)))
            }
            #[inline]
            fn write(&self, out: &mut Vec<u8>) {
                let length = <$length>::try_from(self.0.len()).unwrap_or(<$length>::MAX);
                out.extend_from_slice(&length.to_be_bytes());
                out.extend_from_slice(&self.0);
            }
            #[inline]
            fn size(&self) -> usize {
                core::mem::size_of::<$length>() + self.0.len()
            }
            #[inline]
            fn fits(&self) -> bool {
                self.0.len() <= usize::from(<$length>::MAX)
            }
            #[inline]
            fn check<D: Deviate>(&self, path: &Path<'_>, clause: &'static str, found: &mut Vec<D>) {
                if !self.fits() {
                    found.push(D::found(path, Some(clause), Finding::Rule("too many octets for the length field")));
                }
            }
        }

        #[cfg(feature = "tree")]
        impl<'a> FieldTree<'a> for $ty<'a> {
            const TAKES: &'static crate::tree::Takes = &crate::tree::Takes::OneOf(&[
                &crate::tree::Takes::$takes,
                &crate::tree::Takes::Members(None, &[("octets", &crate::tree::Takes::Octets(None))]),
            ]);
            #[inline]
            fn to_tree(&self) -> crate::tree::Value {
                match self.$as_text() {
                    Some(text) => crate::tree::text(text),
                    None => crate::tree::alternative("octets", crate::tree::octets(&self.0)),
                }
            }
            #[inline]
            fn from_tree(
                value: &crate::tree::Value,
                reading: &mut crate::tree::Reading,
            ) -> Result<Self, crate::tree::Refused> {
                let octets = match value.as_str() {
                    Some(text) => {
                        let from_text: fn(&str) -> Option<Vec<u8>> = $from_text;
                        from_text(text).ok_or_else(|| {
                            reading.mismatch("a string of digits, *, #, a, b or c", value)
                        })?
                    }
                    None => octets_from_tree(value, reading, "octets")?,
                };
                if octets.len() > usize::from(<$length>::MAX) {
                    return Err(reading.mismatch(&$crate::__alloc::format!("at most {} octets", <$length>::MAX), value));
                }
                Ok(Self(octets.into()))
            }
        }
    )*};
}
identity_lv8!(
    DigitsLv8(u8) digits Digits |text| crate::identity::tbcd::encode(text).ok(),
    TextLv8(u8) text_owned Text |text| Some(text.as_bytes().to_vec()),
    TextLv16(u16) text_owned Text |text| Some(text.as_bytes().to_vec())
);

impl<'a> TextLv8<'a> {
    #[cfg(feature = "tree")]
    #[inline]
    fn text_owned(&self) -> Option<alloc::string::String> {
        self.text().map(alloc::string::String::from)
    }
}

/// UTF-8 text after a two-octet length, such as a flow description.
///
/// The tree is the text, or `{"octets": ...}` if it is not UTF-8.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TextLv16<'a>(pub Octets<'a>);

impl<'a> TextLv16<'a> {
    /// Returns the text, or `None` if it is not UTF-8.
    #[inline]
    pub fn text(&self) -> Option<&str> {
        core::str::from_utf8(&self.0).ok()
    }

    #[cfg(feature = "tree")]
    #[inline]
    fn text_owned(&self) -> Option<alloc::string::String> {
        self.text().map(alloc::string::String::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    #[cfg(feature = "tree")]
    use alloc::string::ToString;

    #[test]
    #[inline]
    fn a_number_of_six_bits_as_a_field() {
        let mut octets: &[u8] = &[0x2e, 0xc1];
        assert_eq!(Number::<6>::read(&mut octets), Some(Number(0x2e)));
        assert_eq!(octets, [0xc1]);
        assert_eq!(Number::<6>::read(&mut &[][..]), None);
        let mut out = Vec::new();
        Number::<6>(0xc1).write(&mut out);
        assert_eq!(out, [0xc1]);
        assert_eq!(Number::<6>(0x2e).size(), 1);
        #[cfg(feature = "tree")]
        assert_eq!(
            FieldTree::to_tree(&Number::<6>(46)),
            crate::tree::unsigned(46)
        );
    }

    #[derive(Debug, PartialEq)]
    struct Found(Option<&'static str>, Finding);

    impl Deviate for Found {
        fn found(_path: &Path<'_>, clause: Option<&'static str>, finding: Finding) -> Self {
            Self(clause, finding)
        }
    }

    #[test]
    fn an_ipv4_address_is_four_octets() {
        let address = Ipv4Address::from(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(address.0, Ipv4Addr::new(10, 0, 0, 1));
        let mut octets: &[u8] = &[10, 0, 0, 1, 0xff];
        assert_eq!(Ipv4Address::read(&mut octets), Some(address));
        assert_eq!(octets, [0xff]);
        assert_eq!(Ipv4Address::read(&mut &[10, 0, 0][..]), None);
        let mut out = Vec::new();
        address.write(&mut out);
        assert_eq!(out, [10, 0, 0, 1]);
        assert_eq!(address.size(), 4);
        #[cfg(feature = "tree")]
        {
            let tree = FieldTree::to_tree(&address);
            assert_eq!(tree.to_string(), r#""10.0.0.1""#);
            let read = crate::tree::read(&tree, "Ipv4Address", Ipv4Address::from_tree);
            assert_eq!(read.unwrap(), address);
        }
    }

    #[test]
    fn an_ipv6_address_is_sixteen_octets() {
        let address = Ipv6Address::from(Ipv6Addr::LOCALHOST);
        let mut out = Vec::new();
        address.write(&mut out);
        assert_eq!(out, Ipv6Addr::LOCALHOST.octets());
        assert_eq!(address.size(), 16);
        out.push(0xff);
        let mut octets = &out[..];
        assert_eq!(Ipv6Address::read(&mut octets), Some(address));
        assert_eq!(octets, [0xff]);
        assert_eq!(Ipv6Address::default().0, Ipv6Addr::UNSPECIFIED);
        #[cfg(feature = "tree")]
        {
            let tree = FieldTree::to_tree(&address);
            assert_eq!(tree.to_string(), r#""::1""#);
            let read = crate::tree::read(&tree, "Ipv6Address", Ipv6Address::from_tree);
            assert_eq!(read.unwrap(), address);
        }
    }

    #[test]
    fn a_text_up_to_the_end() {
        let mut octets: &[u8] = "h\u{e9}".as_bytes();
        let text = Text::read(&mut octets).unwrap();
        assert!(octets.is_empty());
        assert_eq!(text, Text::from("h\u{e9}"));
        assert_eq!(text.text(), Some("h\u{e9}"));
        assert_eq!(text.size(), 3);
        let mut out = Vec::new();
        text.write(&mut out);
        assert_eq!(out, "h\u{e9}".as_bytes());
        let octets = Text(Octets::from([0xff, 0xfe]));
        assert_eq!(octets.text(), None);
        #[cfg(feature = "tree")]
        for (value, json) in [(text, "\"h\u{e9}\""), (octets, r#"{"octets":"fffe"}"#)] {
            let tree = FieldTree::to_tree(&value);
            assert_eq!(tree.to_string(), json);
            assert_eq!(crate::tree::read(&tree, "Text", Text::from_tree), Ok(value));
        }
    }

    #[test]
    fn a_secret_text_after_its_length() {
        let secret = SecretTextLv8(Octets::from(b"abc"));
        assert_eq!(format!("{secret:?}"), "SecretTextLv8(3 octets)");
        let mut octets: &[u8] = &[3, b'a', b'b', b'c', 0xff];
        assert_eq!(SecretTextLv8::read(&mut octets), Some(secret.clone()));
        assert_eq!(octets, [0xff]);
        assert_eq!(SecretTextLv8::read(&mut &[4, b'a'][..]), None);
        let mut out = Vec::new();
        secret.write(&mut out);
        assert_eq!(out, [3, b'a', b'b', b'c']);
        assert_eq!(secret.size(), 4);
        let mut found: Vec<Found> = Vec::new();
        secret.check(&Path::Root(""), "8.2.276", &mut found);
        assert_eq!(found, []);
        let longest = SecretTextLv8(Octets::from([b'x'; 255]));
        assert!(longest.fits());
        let longer = SecretTextLv8(Octets::from([b'x'; 256]));
        assert!(!longer.fits());
        let mut found: Vec<Found> = Vec::new();
        longer.check(&Path::Root(""), "8.2.276", &mut found);
        let rule = Finding::Rule("too many octets for the length field");
        assert_eq!(found, [Found(Some("8.2.276"), rule)]);
        #[cfg(feature = "tree")]
        {
            let tree = FieldTree::to_tree(&secret);
            assert_eq!(tree.to_string(), r#""abc""#);
            let read = |tree: &crate::tree::Value| {
                crate::tree::read(tree, "SecretTextLv8", SecretTextLv8::from_tree)
            };
            assert_eq!(read(&tree).unwrap(), secret);
            let octets = SecretTextLv8(Octets::from([0xff, 0xfe]));
            assert_eq!(read(&FieldTree::to_tree(&octets)).unwrap(), octets);
            assert_eq!(read(&FieldTree::to_tree(&longest)).unwrap(), longest);
            let error = read(&FieldTree::to_tree(&longer)).unwrap_err().to_string();
            assert!(error.contains("at most 255 octets"), "{error}");
            assert!(!error.contains("xxx"), "{error}");
        }
    }
}

macro_rules! owned_octets {
    ($($ty:ident $owned:ident),* $(,)?) => {$(
        impl super::IntoOwned for $ty<'_> {
            type Owned = $ty<'static>;
            #[inline]
            fn into_owned(self) -> $ty<'static> {
                $ty(self.0.into_owned())
            }
        }

        impl $ty<'_> {
            #[doc = concat!("Copies the borrowed octets and returns the value as `", stringify!($ty), "<'static>`.")]
            #[doc(alias("to_owned", "owned", "keep"))]
            #[inline]
            pub fn into_owned(self) -> $ty<'static> {
                $ty(self.0.into_owned())
            }
        }

        #[doc = concat!("[`", stringify!($ty), "`] with octets of its own, for a struct that keeps it.")]
        pub type $owned = $ty<'static>;
    )*};
}
owned_octets!(
    Lv8 OwnedLv8, Lv16 OwnedLv16, Rest OwnedRest, Fqdn OwnedFqdn, SecretLv8 OwnedSecretLv8,
    SecretRest OwnedSecretRest, SecretTextLv8 OwnedSecretTextLv8, DigitsLv8 OwnedDigitsLv8,
    Digits OwnedDigits, Text OwnedText, TextLv8 OwnedTextLv8, TextLv16 OwnedTextLv16,
);

macro_rules! from_octets {
    ($($ty:ident),*) => {$(
        impl<'a> From<&'a [u8]> for $ty<'a> {
            #[inline]
            fn from(octets: &'a [u8]) -> Self {
                Self(octets.into())
            }
        }

        impl From<Vec<u8>> for $ty<'_> {
            #[inline]
            fn from(octets: Vec<u8>) -> Self {
                Self(octets.into())
            }
        }
    )*};
}
from_octets!(Lv8, Lv16, Rest, SecretLv8, SecretRest);

macro_rules! from_text {
    ($($ty:ident),*) => {$(
        impl<'a> From<&'a str> for $ty<'a> {
            #[inline]
            fn from(text: &'a str) -> Self {
                Self(text.as_bytes().into())
            }
        }

        impl From<String> for $ty<'_> {
            #[inline]
            fn from(text: String) -> Self {
                Self(text.into_bytes().into())
            }
        }
    )*};
}
from_text!(Text, TextLv8, TextLv16, SecretTextLv8);

macro_rules! owned_lists {
    ($($ty:ident),*) => {$(
        impl<T: super::IntoOwned> super::IntoOwned for $ty<T> {
            type Owned = $ty<T::Owned>;
            #[inline]
            fn into_owned(self) -> Self::Owned {
                $ty(super::IntoOwned::into_owned(self.0))
            }
        }
    )*};
}
owned_lists!(Counted, Each, Entries16);

crate::owned_as_itself!(U40, U24, Percent, Spare, PlmnId, Ipv4Address, Ipv6Address);

impl<E: 'static> super::IntoOwned for Narrow<E> {
    type Owned = Self;
    #[inline(always)]
    fn into_owned(self) -> Self {
        self
    }
}

impl<const BITS: u32> super::IntoOwned for Number<BITS> {
    type Owned = Self;
    #[inline(always)]
    fn into_owned(self) -> Self {
        self
    }
}
