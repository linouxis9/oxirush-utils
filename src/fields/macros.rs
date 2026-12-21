/// Writes accessors for bit fields.
///
/// Each field gives its octet (from 0), its lowest bit (from 1) and its width.
/// `as Type` reads the field as a table written by
/// [`named_values!`](crate::named_values).
///
/// The form for your own type is `over`:
///
/// ```
/// use oxirush_utils::bits;
///
/// struct Field(&'static str);
/// macro_rules! field {
///     ($field:ident, $name:literal, $($rest:tt)*) => { Field($name) };
/// }
///
/// struct Flags(u8);
///
/// bits! {
///     over [Field, field]
///     impl Flags (0) "1.2.3" octets 1 {
///         urgent "Urgent": 0 8 1,
///         level "Level": 0 1 3,
///     }
/// }
///
/// let mut flags = Flags(0x82);
/// assert!(flags.urgent());
/// assert_eq!(flags.level(), 2);
///
/// flags.set_urgent(false).set_level(7).unwrap();
/// assert_eq!(flags.0, 0x07);
///
/// // 8 does not fit in 3 bits
/// assert!(flags.set_level(8).is_err());
/// ```
///
/// `(0)` names the member that holds the octets: a `u8` or
/// [`Octets`](crate::fields::Octets). Write `impl Type<'_>` for a type with a
/// lifetime.
///
/// The macro writes these items:
///
/// | Item | Use |
/// |------|-----|
/// | `field()`, `set_field(value)` | Read and write a field |
/// | `field_raw()`, `set_field_raw(bits)` | The same for a wider field, as plain bits |
/// | `spare_bits_are_zero()` | Check the bits that no field uses |
/// | `FIELDS` | One entry per field, made by your macro (here `field!`) |
/// | `MASKS`, `LAYOUT` | The bits in use, and the layout for a test |
///
/// `set_field` returns [`OutOfRange`](crate::fields::OutOfRange) if the value
/// does not fit. `set_field_raw` ignores the bits that do not fit.
///
/// # Writing a type and its codec
///
/// A protocol crate can also have the macro write the type, its codec, its
/// checks and its tree. It then passes the traits that it uses as the first
/// argument, and declares a value like this:
///
/// ```text
/// pub struct ApplyAction "8.2.26" octets 2 min 1 {
///     drop "DROP": 0 1 1, forw "FORW": 0 2 1, edrt "EDRT": 1 1 1,
/// }
/// check(action, path, found) { ... }
/// ```
#[macro_export]
macro_rules! bits {
    (
        over [$row:ty, $row_macro:ident]
        $(#[$meta:meta])*
        impl $ty:ident $(<$life:lifetime>)? ($storage:tt) $clause:literal octets $n:literal {
            $( $field:ident $name:literal : $octet:literal $low:literal $width:tt $(+ $octet2:literal $low2:literal $width2:tt)? $(as $kind:ident)? ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        impl $ty$(<$life>)? {
            /// The bits that belong to a field, for each octet.
            pub const MASKS: [u8; $n] = {
                let mut masks = [0u8; $n];
                $( $crate::bits!(@mask masks, $octet, $low, $width [$($kind)? $(+ $octet2 $low2 $width2)?]); )*
                masks
            };
            // In the order of the figure.
            #[allow(dead_code)]
            pub(crate) const FIELDS: &'static [$row] = &[$(
                $row_macro!($field, $name, $octet, $low, $width, [$($octet2 $low2 $width2)?], [$($kind)?]),
            )*];
            /// The layout, for a test that compares it with the specification.
            #[doc(hidden)]
            pub const LAYOUT: $crate::fields::Layout = $crate::fields::Layout {
                head: &[],
                bits: &[$(
                    $crate::fields::Bits { name: $name, ident: stringify!($field), octet: $octet, bit: $low, width: $width },
                    $( $crate::fields::Bits { name: $name, ident: stringify!($field), octet: $octet2, bit: $low2, width: $width2 }, )?
                )*],
                fields: &[],
                read: |_| Some($crate::__alloc::vec::Vec::new()),
            };

            /// Returns `true` if the spare bits are 0.
            pub fn spare_bits_are_zero(&self) -> bool {
                (0..$n).all(|at| $crate::fields::Storage::octet(&self.$storage, at) & !Self::MASKS[at] == 0)
            }

            $( $crate::bits!(@over $storage $field $name [$octet $low $width] [$($kind)? $(+ $octet2 $low2 $width2)?]); )*
        }
    };
    // A flag.
    (@over $storage:tt $field:ident $name:literal [$octet:literal $low:literal 1] []) => { $crate::fields::__pastey::paste! {
        #[doc = concat!("Returns the ", $name, " flag.")]
        pub fn $field(&self) -> bool {
            $crate::fields::get_bits(&self.$storage, $octet, $low, 1) == 1
        }
        #[doc = concat!("Sets the ", $name, " flag.")]
        pub fn [<set_ $field>](&mut self, value: bool) -> &mut Self {
            $crate::fields::set_bits(&mut self.$storage, $octet, $low, 1, u8::from(value));
            self
        }
    }};
    // A number, or a value of a table.
    (@over $storage:tt $field:ident $name:literal [$octet:literal $low:literal $width:tt] [$($kind:ident)?]) => { $crate::fields::__pastey::paste! {
        #[doc = concat!("Returns the ", $name, " field.")]
        pub fn $field(&self) -> $crate::bits!(@type $width [$($kind)?]) {
            $crate::bits!(@from [$($kind)?] self.[<$field _raw>]())
        }
        #[doc = concat!("Returns the ", $name, " field as plain bits.")]
        pub fn [<$field _raw>](&self) -> u8 {
            $crate::fields::get_bits(&self.$storage, $octet, $low, $width)
        }
        #[doc = concat!("Sets the ", $name, " field. Fails if the value does not fit.")]
        pub fn [<set_ $field>](
            &mut self,
            value: $crate::bits!(@type $width [$($kind)?]),
        ) -> core::result::Result<&mut Self, $crate::fields::OutOfRange> {
            let bits: u8 = $crate::bits!(@into [$($kind)?] value);
            $crate::fields::OutOfRange::check($name, u32::from(bits), $width)?;
            core::result::Result::Ok(self.[<set_ $field _raw>](bits))
        }
        #[doc = concat!("Sets the ", $name, " field from plain bits. Bits that do not fit are ignored.")]
        pub fn [<set_ $field _raw>](&mut self, value: u8) -> &mut Self {
            $crate::fields::set_bits(&mut self.$storage, $octet, $low, $width, value);
            self
        }
    }};
    // A number in two parts, the high bits first.
    (@over $storage:tt $field:ident $name:literal [$octet:literal $low:literal $width:tt] [+ $octet2:literal $low2:literal $width2:tt]) => { $crate::fields::__pastey::paste! {
        #[doc = concat!("Returns the ", $name, " field.")]
        pub fn $field(&self) -> u16 {
            self.[<$field _raw>]()
        }
        #[doc = concat!("Returns the ", $name, " field as plain bits.")]
        pub fn [<$field _raw>](&self) -> u16 {
            (u16::from($crate::fields::get_bits(&self.$storage, $octet, $low, $width)) << $width2)
                | u16::from($crate::fields::get_bits(&self.$storage, $octet2, $low2, $width2))
        }
        #[doc = concat!("Sets the ", $name, " field. Fails if the value does not fit.")]
        pub fn [<set_ $field>](
            &mut self,
            value: u16,
        ) -> core::result::Result<&mut Self, $crate::fields::OutOfRange> {
            $crate::fields::OutOfRange::check($name, u32::from(value), $width + $width2)?;
            core::result::Result::Ok(self.[<set_ $field _raw>](value))
        }
        #[doc = concat!("Sets the ", $name, " field from plain bits. Bits that do not fit are ignored.")]
        pub fn [<set_ $field _raw>](&mut self, value: u16) -> &mut Self {
            $crate::fields::set_bits(&mut self.$storage, $octet, $low, $width, (value >> $width2) as u8);
            $crate::fields::set_bits(&mut self.$storage, $octet2, $low2, $width2, (value & ((1u16 << $width2) - 1)) as u8);
            self
        }
    }};
    (@from [] $raw:expr) => { $raw };
    (@from [$kind:ident] $raw:expr) => { <$kind as $crate::fields::Narrowable>::from_value($raw) };
    (@into [] $value:expr) => { $value };
    (@into [$kind:ident] $value:expr) => { <$kind as $crate::fields::Narrowable>::value($value) };
    (
        [$codec:path, $rules_trait:path, $ie_type:path, $deviation:ty, $error:ty, $error_of:path]
        $(#[$meta:meta])*
        pub struct $ty:ident $clause:literal octets $n:literal min $min:literal {
            $( $field:ident $name:literal : $octet:literal $low:literal $width:tt $(+ $octet2:literal $low2:literal $width2:tt)? $(as $kind:ident)? $(if $flag:ident)? ),* $(,)?
        }
        $( check($this:ident, $path:ident, $found:ident) $rules:block )?
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $ty {
            $(
                #[doc = concat!("The ", $name, " field.")]
                pub $field: $crate::bits!(@type $width [$($kind)? $(+ $octet2 $low2 $width2)?]),
            )*
            /// The spare bits of each octet. A sender sets them to 0.
            pub spare: [u8; $n],
            /// The number of octets that the value has. Older senders may omit
            /// the last ones.
            pub present: u8,
            /// Octets after the last known field.
            pub extra: $crate::fields::Extra,
        }

        impl core::default::Default for $ty {
            fn default() -> Self {
                Self { $( $field: core::default::Default::default(), )* spare: [0; $n], present: $n, extra: core::default::Default::default() }
            }
        }

        $crate::bits!(@new $ty $([$field $name $width [$($kind)? $(+ $octet2 $low2 $width2)?]])*);

        impl $ty {
            pub(crate) const FIELDS: &'static [&'static str] = &[$($name),*];
            pub(crate) const MEMBERS: &'static [&'static str] = &[$($name,)* "Spare", "length", $crate::fields::UNKNOWN_OCTETS];
            #[cfg(feature = "tree")]
            pub(crate) const TAKES: &'static $crate::tree::Takes = &$crate::tree::Takes::Members(
                if Self::BARE { $crate::fields::one(Self::FIELDS) } else { None },
                &[
                    $( ($name, $crate::bits!(@takes $width [$($kind)? $(+ $octet2 $low2 $width2)?])), )*
                    ("Spare", &$crate::tree::Takes::Octets(Some($n))),
                    ("length", &$crate::tree::Takes::Number($n)),
                    ($crate::fields::UNKNOWN_OCTETS, &$crate::tree::Takes::Octets(None)),
                ],
            );
            /// The layout, for a test that compares it with the specification.
            #[doc(hidden)]
            #[cfg(feature = "spec")]
            pub const LAYOUT: Option<&'static $crate::fields::Layout> = Some(&$crate::fields::Layout {
                head: &[],
                bits: &[$(
                    $crate::fields::Bits { name: $name, ident: stringify!($field), octet: $octet, bit: $low, width: $width },
                    $( $crate::fields::Bits { name: $name, ident: stringify!($field), octet: $octet2, bit: $low2, width: $width2 }, )?
                )*],
                fields: &[],
                read: {
                    fn read<'a>(octets: &'a [u8]) -> Option<$crate::__alloc::vec::Vec<&'static str>> {
                        <$ty as $codec>::decode(octets).map(|_| $crate::__alloc::vec::Vec::new())
                    }
                    read
                },
            });
            // A value with one field that is not a flag has the tree of that
            // field.
            #[cfg(feature = "tree")]
            const BARE: bool = { let widths: &[u32] = &[$($width),*]; widths.len() == 1 && widths[0] > 1 };
            const MASKS: [u8; $n] = {
                let mut masks = [0u8; $n];
                $( $crate::bits!(@mask masks, $octet, $low, $width [$($kind)? $(+ $octet2 $low2 $width2)?]); )*
                masks
            };

            // Some values must set at least one bit.
            #[allow(dead_code)]
            pub(crate) fn none_set(&self) -> bool {
                let (octets, _) = self.octets();
                octets.iter().zip(Self::MASKS).all(|(octet, mask)| octet & mask == 0)
            }

            fn octets(&self) -> ([u8; $n], usize) {
                let mut octets = [0u8; $n];
                for (octet, (spare, mask)) in octets.iter_mut().zip(self.spare.iter().zip(Self::MASKS)) {
                    *octet = spare & !mask;
                }
                $( $crate::bits!(@store octets, $width [$($kind)? $(+ $octet2 $low2 $width2)?] self.$field, $octet, $low); )*
                (octets, usize::from(self.present).min($n))
            }

            // The length is invalid, or a field lies in an octet that would not
            // be written.
            fn past_length(&self) -> bool {
                let (octets, used) = self.octets();
                !($min..=$n).contains(&usize::from(self.present))
                    || octets[used..].iter().any(|octet| *octet != 0)
                    || used < $n && !self.extra.is_empty()
            }
        }

        impl<'a> $codec for $ty {
            fn decode_with<'i, M: $crate::fields::MakeOctets<'i, 'a>>(octets: &'i [u8]) -> Option<Self> {
                if octets.len() < $min {
                    return None;
                }
                let present = octets.len().min($n);
                let at = |octet: usize| if octet < present { octets[octet] } else { 0 };
                let mut spare = [0u8; $n];
                for octet in 0..present {
                    spare[octet] = octets[octet] & !Self::MASKS[octet];
                }
                Some(Self {
                    $( $field: $crate::bits!(@read $width [$($kind)? $(+ $octet2 $low2 $width2)?] at($octet), $low), )*
                    spare,
                    present: present as u8,
                    extra: $crate::fields::Extra::from(&octets[present..]),
                })
            }

            fn encode(&self, out: &mut $crate::__alloc::vec::Vec<u8>) -> core::result::Result<(), $error> {
                let ie = <Self as $ie_type>::TYPE_NAME;
                if let Some(field) = self.wide() {
                    return Err($error_of($crate::fields::FieldError::Length { ie, field }));
                }
                if self.past_length() {
                    return Err($error_of($crate::fields::FieldError::Inconsistent { ie, field: "length", clause: $clause }));
                }
                let (octets, used) = self.octets();
                out.extend_from_slice(&octets[..used]);
                out.extend_from_slice(&self.extra);
                Ok(())
            }

            fn encoded_len(&self) -> usize {
                self.octets().1 + self.extra.len()
            }
        }

        $crate::bits!(@read $ty $( [$field { $crate::bits!(@type $width [$($kind)? $(+ $octet2 $low2 $width2)?]) }] )*);
        $crate::owned_as_itself!($ty);

        impl $ty {
            // The first field that is too large for its bits.
            #[allow(unused_comparisons)]
            fn wide(&self) -> Option<&'static str> {
                $(
                    if $crate::bits!(@wide $width [$($kind)? $(+ $octet2 $low2 $width2)?] self.$field) {
                        return Some($name);
                    }
                )*
                None
            }
        }

        impl $rules_trait for $ty {
            fn check(&self, path: &$crate::fields::Path<'_>, found: &mut $crate::__alloc::vec::Vec<$deviation>) {
                if self.wide().is_some() {
                    found.push(<$deviation as $crate::fields::Deviate>::found(path, Some($clause), $crate::fields::Finding::Rule("value too large for its bits")));
                }
                if self.past_length() {
                    found.push(<$deviation as $crate::fields::Deviate>::found(path, Some($clause), $crate::fields::Finding::Inconsistent { field: "length" }));
                }
                if self.spare.iter().any(|spare| *spare != 0) {
                    found.push(<$deviation as $crate::fields::Deviate>::found(path, None, $crate::fields::Finding::SpareBits));
                }
                $( $crate::bits!(@when [$(self.$flag)?] $crate::bits!(@check $width [$($kind)? $(+ $octet2 $low2 $width2)?] self.$field, path, found, $clause)); )*
                $(
                    let ($this, $path, $found) = (self, path, found);
                    $rules
                )?
            }
        }

        /// The members `Spare`, `length` and the unknown octets appear only
        /// when a current sender would not write them.
        #[cfg(feature = "tree")]
        impl $crate::tree::Tree for $ty {
            const NAME: &'static str = <Self as $ie_type>::TYPE_NAME;

            fn to_tree(&self) -> $crate::tree::Value {
                if Self::BARE && self.spare.iter().all(|spare| *spare == 0) && usize::from(self.present) == $n && self.extra.is_empty() {
                    $( if Self::BARE { return $crate::bits!(@tree $width [$($kind)? $(+ $octet2 $low2 $width2)?] self.$field); } )*
                }
                let mut members = $crate::tree::Members::new();
                $( $crate::bits!(@put $width [$($kind)? $(+ $octet2 $low2 $width2)?] members, $name, self.$field); )*
                if self.spare.iter().any(|spare| *spare != 0) {
                    members.put("Spare", $crate::tree::octets(&self.spare));
                }
                if usize::from(self.present) != $n {
                    members.put("length", $crate::tree::unsigned(self.present.into()));
                }
                if !self.extra.is_empty() {
                    members.put($crate::fields::UNKNOWN_OCTETS, $crate::tree::octets(&self.extra));
                }
                members.finish()
            }

            fn from_tree(
                value: &$crate::tree::Value,
                reading: &mut $crate::tree::Reading,
            ) -> core::result::Result<Self, $crate::tree::Refused> {
                let mut bits = Self::default();
                if Self::BARE && !value.is_object() {
                    $( bits.$field = $crate::bits!(@get $width [$($kind)? $(+ $octet2 $low2 $width2)?] value, reading)?; )*
                    return Ok(bits);
                }
                let read = reading.members(value, Self::MEMBERS)?;
                $(
                    if let Some(value) = reading.optional(&read, $name, |value, reading| $crate::bits!(@get $width [$($kind)? $(+ $octet2 $low2 $width2)?] value, reading))? {
                        bits.$field = value;
                    }
                )*
                if let Some(spare) = reading.optional(&read, "Spare", |value, reading| reading.octet_array::<$n>(value))? {
                    bits.spare = spare;
                }
                if let Some(present) = reading.optional(&read, "length", |value, reading| reading.unsigned(value, $min, $n))? {
                    bits.present = present as u8;
                }
                bits.extra = reading
                    .optional(&read, $crate::fields::UNKNOWN_OCTETS, |value, reading| reading.octets(value))?
                    .map($crate::fields::Extra::from)
                    .unwrap_or_default();
                if bits.spare.iter().zip(Self::MASKS).any(|(spare, mask)| spare & mask != 0) {
                    return Err(reading.refuse($crate::tree::ErrorKind::Value, "expected only spare bits in Spare"));
                }
                if bits.past_length() {
                    return Err(reading.refuse(
                        $crate::tree::ErrorKind::Value,
                        $crate::__alloc::format!("the length does not match the fields ({})", $clause),
                    ));
                }
                Ok(bits)
            }
        }
    };
    // 1 bit is a flag, more bits are a number or a table value, `+` adds the
    // low bits.
    (@type $width:tt [+ $octet2:literal $low2:literal $width2:tt]) => { u16 };
    // A value with one field reads as that field.
    (@read $ty:ident [$field:ident { $($t:tt)* }]) => {
        impl $crate::fields::Read for $ty {
            type Value<'r> = $($t)*;
            #[inline]
            fn read(&self) -> Self::Value<'_> {
                self.$field
            }
        }
    };
    (@read $ty:ident $($fields:tt)*) => {
        impl $crate::fields::Read for $ty {
            type Value<'r> = &'r $ty;
            #[inline]
            fn read(&self) -> &$ty {
                self
            }
        }
    };
    (@takes $width:tt [+ $octet2:literal $low2:literal $width2:tt]) => {
        &$crate::tree::Takes::Number((1 << ($width + $width2)) - 1)
    };
    (@takes 1 []) => { &$crate::tree::Takes::Flag };
    (@takes $width:tt []) => { &$crate::tree::Takes::Number((1 << $width) - 1) };
    (@takes $width:tt [$kind:ident]) => {
        &$crate::tree::Takes::OneOf(&[
            &$crate::tree::Takes::Named($kind::NAMED),
            &$crate::tree::Takes::Number((1 << $width) - 1),
        ])
    };
    (@wide 1 [] $value:expr) => { false };
    (@wide $width:tt [] $value:expr) => { u16::from($value) >= (1u16 << $width) };
    (@wide $width:tt [$kind:ident] $value:expr) => { u16::from($value.value()) >= (1u16 << $width) };
    (@wide $width:tt [+ $octet2:literal $low2:literal $width2:tt] $value:expr) => { u32::from($value) >= (1u32 << ($width + $width2)) };
    // A value with one field that is not a flag can be created from it.
    (@new $ty:ident [$field:ident $name:literal 1 []]) => {};
    (@new $ty:ident [$field:ident $name:literal $width:tt [$($kind:tt)*]]) => {
        impl $ty {
            #[doc = concat!("Creates a value from its ", $name, " field.")]
            pub fn new($field: $crate::bits!(@type $width [$($kind)*])) -> Self {
                Self { $field, ..Self::default() }
            }
        }
    };
    (@new $ty:ident $($fields:tt)*) => {};
    (@type 1 []) => { bool };
    (@type $width:tt []) => { u8 };
    (@type $width:tt [$kind:ident]) => { $kind };
    (@mask $masks:ident, $octet:literal, $low:literal, $width:tt [+ $octet2:literal $low2:literal $width2:tt]) => {
        $crate::bits!(@mask $masks, $octet, $low, $width []);
        $crate::bits!(@mask $masks, $octet2, $low2, $width2 []);
    };
    (@mask $masks:ident, $octet:literal, $low:literal, $width:tt [$($kind:ident)?]) => {
        $masks[$octet] |= ($crate::bits!(@ones $width [] $low) & 0xff) as u8;
    };
    (@read $width:tt [+ $octet2:literal $low2:literal $width2:tt] $at:ident($octet:literal), $low:literal) => {
        (u16::from($crate::bits!(@read $width [] $at($octet), $low)) << $width2) | u16::from($crate::bits!(@read $width2 [] $at($octet2), $low2))
    };
    (@store $octets:ident, $width:tt [+ $octet2:literal $low2:literal $width2:tt] $value:expr, $octet:literal, $low:literal) => {
        $octets[$octet] |= $crate::bits!(@write $width [] u8, ($value >> $width2) as u8, $low);
        $octets[$octet2] |= $crate::bits!(@write $width2 [] u8, ($value & ((1u16 << $width2) - 1)) as u8, $low2);
    };
    (@store $octets:ident, $width:tt [$($kind:ident)?] $value:expr, $octet:literal, $low:literal) => {
        $octets[$octet] |= $crate::bits!(@write $width [$($kind)?] u8, $value, $low);
    };
    // The same rules for the flags of `layout!`, over an integer.
    (@width $width:tt [$($kind:ident)?]) => { $width };
    (@ones $width:tt [$($kind:ident)?] $low:expr) => { ((1u32 << $width) - 1) << ($low - 1) };
    (@read 1 [] $integer:expr, $low:expr) => { $integer >> ($low - 1) & 1 == 1 };
    (@read $width:tt [] $integer:expr, $low:expr) => { (u32::from($integer >> ($low - 1)) & ((1u32 << $width) - 1)) as u8 };
    (@read $width:tt [$kind:ident] $integer:expr, $low:expr) => { $kind::from_value($crate::bits!(@read $width [] $integer, $low)) };
    (@write 1 [] $int:ty, $value:expr, $low:expr) => { <$int>::from($value) << ($low - 1) };
    (@write $width:tt [] $int:ty, $value:expr, $low:expr) => { (<$int>::from($value) & (((1u32 << $width) - 1) as $int)) << ($low - 1) };
    (@write $width:tt [$kind:ident] $int:ty, $value:expr, $low:expr) => { $crate::bits!(@write $width [] $int, $value.value(), $low) };
    (@when [] $($check:tt)*) => { $($check)*; };
    (@when [$flag:expr] $($check:tt)*) => { if $flag { $($check)*; } };
    (@check $width:tt [+ $($part:tt)*] $value:expr, $path:ident, $found:ident, $clause:literal) => {};
    (@check $width:tt [] $value:expr, $path:ident, $found:ident, $clause:literal) => {};
    (@check $width:tt [$kind:ident] $value:expr, $path:ident, $found:ident, $clause:literal) => {
        $crate::fields::Field::check(&$value, $path, $clause, $found)
    };
    (@tree $width:tt [+ $($part:tt)*] $value:expr) => { $crate::tree::unsigned($value.into()) };
    (@tree 1 [] $value:expr) => { $crate::tree::Value::Bool($value) };
    (@tree $width:tt [] $value:expr) => { $crate::tree::unsigned($value.into()) };
    (@tree $width:tt [$kind:ident] $value:expr) => { $value.tree() };
    (@put 1 [] $members:ident, $name:literal, $value:expr) => {
        if $value { $members.put($name, $crate::tree::Value::Bool(true)); }
    };
    (@put $width:tt [$($part:tt)*] $members:ident, $name:literal, $value:expr) => {
        $members.put($name, $crate::bits!(@tree $width [$($part)*] $value));
    };
    (@get $width:tt [+ $octet2:literal $low2:literal $width2:tt] $value:expr, $reading:expr) => {
        $reading.unsigned($value, 0, (1u64 << ($width + $width2)) - 1).map(|value| value as u16)
    };
    (@get 1 [] $value:expr, $reading:expr) => { $reading.boolean($value) };
    (@get $width:tt [] $value:expr, $reading:expr) => {
        $reading.unsigned($value, 0, (1u64 << $width) - 1).map(|value| value as u8)
    };
    (@get $width:tt [$kind:ident] $value:expr, $reading:expr) => {
        $kind::read_tree($value, $reading, ((1u16 << $width) - 1) as u8)
    };
}

/// Implements [`Read`](crate::fields::Read) for types whose accessor returns
/// the value itself.
#[macro_export]
macro_rules! reads_itself {
    ($($ty:ident $(<$lt:lifetime>)?),* $(,)?) => {$(
        impl $(<$lt>)? $crate::fields::Read for $ty $(<$lt>)? {
            type Value<'r> = &'r Self where Self: 'r;
            #[inline]
            fn read(&self) -> &Self {
                self
            }
        }
    )*};
}

/// Writes a struct and its codec from a list of fields.
///
/// A protocol crate wraps this macro and passes the traits that it uses as the
/// first argument. A value is then declared like this:
///
/// ```text
/// pub struct FTeid "8.2.3" {
///     flags(u8) { chid "CHID": 4, ch "CH": 3, v6 "V6": 2, v4 "V4": 1 }
///     teid "TEID": u32 if !ch,
///     ipv4 "IPv4 address": Ipv4Addr if v4 && !ch,
/// }
/// pub struct Mbr "8.2.8" { fields { ul_mbr "UL MBR": U40, dl_mbr "DL MBR": U40 } }
/// ```
///
/// - A field with `if` is present only when the condition holds.
/// - `[length]` after a type reads that many octets.
/// - `check` adds rules between the fields.
/// - `placed` adds rules that depend on the parent of the value.
/// - `part` declares a value that is only used inside another value.
///
/// Octets after the last known field are kept in `extra` and written back.
#[macro_export]
macro_rules! layout {
    ([$codec:path, $rules_trait:path, $ie_type:path, $deviation:ty, $error:ty, $error_of:path] $(
        $(#[$meta:meta])*
        pub struct $ty:ident $(<$lt:lifetime>)? $clause:literal $(part $part:literal)? $(read $read:ident : $read_ty:ty)? {
            $( fields { $( $head:ident $head_name:literal : $hkind:ty ),* $(,)? } )?
            $(
                flags($fk:ty) { $( $flag:ident $flag_name:literal : $bit:literal $(/ $width:literal $(as $fkind:ident)?)? ),* $(,)? }
                $( $field:ident $field_name:literal : $kind:ident $(<$klt:lifetime>)? $(<$param:ident $(<$plt:lifetime>>)? $(>)?)? $([$length:expr])? $(if $cond:expr)? ),* $(,)?
            )?
        }
        $( check($this:ident, $path:ident, $found:ident) $rules:block )?
        $( placed($pthis:ident, $table:ident, $ppath:ident, $pfound:ident) $placed:block )?
    )*) => {$(
        $(#[$meta])*
        #[derive(Debug, Clone, Default, PartialEq, Eq)]
        pub struct $ty $(<$lt>)? {
            $($(
                #[doc = concat!("The ", $head_name, " field.")]
                pub $head: $hkind,
            )*)?
            $(
                $(
                    #[doc = concat!("The ", $flag_name, " flag or field, at bit ", stringify!($bit), ".")]
                    pub $flag: $crate::layout!(@bits type [$($width $(as $fkind)?)?]),
                )*
                /// The spare bits of the flags. A sender sets them to 0.
                pub spare: $fk,
                $(
                    #[doc = concat!("The ", $field_name, " field.")]
                    pub $field: $crate::layout!(@type [$($cond)?] $kind $(<$klt>)? $(<$param $(<$plt>)?>)?),
                )*
            )?
            /// Octets after the last known field.
            pub extra: $crate::fields::Extra,
        }

        $crate::layout!(@read $ty [$($lt)?] [$($read $read_ty)?]);

        $crate::layout!(@owned $ty [$($lt)?] [$($($head)*)? $($($field)*)?] [$($($flag)* spare)?]);

        impl $(<$lt>)? $ty $(<$lt>)? {
            // The name used in errors.
            const NAMED: &'static str = $crate::layout!(@named $ie_type, [$($part)?] $ty);
            #[cfg(feature = "tree")]
            const HOLDS_SECRET: bool = false
                $($( || <$hkind as $crate::fields::FieldTree>::SECRET )*)?
                $($( || <$kind $(<$klt>)? $(<$param $(<$plt>)?>)? as $crate::fields::FieldTree>::SECRET )*)?;
            #[cfg(feature = "tree")]
            const MEMBERS_TAKE: &'static [(&'static str, &'static $crate::tree::Takes)] = &[
                $($( ($head_name, <$hkind as $crate::fields::FieldTree>::TAKES), )*)?
                $(
                    $( ($flag_name, $crate::layout!(@bits takes [$($width $(as $fkind)?)?])), )*
                    ($crate::layout!(@spare $fk), &$crate::tree::Takes::Number(<$fk>::MAX as u64)),
                    $( ($field_name, <$kind $(<$klt>)? $(<$param $(<$plt>)?>)? as $crate::fields::FieldTree>::TAKES), )*
                )?
                ($crate::fields::UNKNOWN_OCTETS, &$crate::tree::Takes::Octets(None)),
            ];
            $(
                const FLAGS: $fk = 0 $( | $crate::layout!(@bits ones [$($width $(as $fkind)?)?] $bit) as $fk )*;
            )?
            #[allow(dead_code)]
            pub(crate) const FIELDS: &'static [&'static str] = &[$($($head_name,)*)? $($($flag_name,)* $($field_name,)*)?];
            #[allow(dead_code)]
            pub(crate) const MEMBERS: &'static [&'static str] = &[$($($head_name,)*)? $($($flag_name,)* $crate::layout!(@spare $fk), $($field_name,)*)? $crate::fields::UNKNOWN_OCTETS];
            #[cfg(feature = "tree")]
            #[allow(dead_code)]
            pub(crate) const TAKES: &'static $crate::tree::Takes =
                &$crate::tree::Takes::Members($crate::fields::one(Self::FIELDS), Self::MEMBERS_TAKE);
            // The octets before the flags.
            #[cfg(feature = "spec")]
            #[allow(dead_code)]
            const HEAD_OCTETS: usize = 0 $($( + $crate::fields::octets_of(<$hkind as $crate::fields::Field>::OCTETS) )*)?;
            /// The layout, for a test that compares it with the specification.
            #[doc(hidden)]
            #[cfg(feature = "spec")]
            pub const LAYOUT: Option<&'static $crate::fields::Layout> = Some(&$crate::fields::Layout {
                head: &[$($($crate::fields::Member { name: $head_name, octets: <$hkind as $crate::fields::Field>::OCTETS, cells: <$hkind as $crate::fields::Field>::CELLS, condition: "true" }),*)?],
                bits: &[$($($crate::fields::Bits {
                    name: $flag_name,
                    ident: stringify!($flag),
                    octet: Self::HEAD_OCTETS + (core::mem::size_of::<$fk>() - 1 - ($bit - 1) / 8),
                    bit: ($bit - 1) % 8 + 1,
                    width: $crate::layout!(@bits width [$($width $(as $fkind)?)?]),
                }),*)?],
                fields: &[$($($crate::fields::Member { name: $field_name, octets: <$kind $(<$klt>)? $(<$param $(<$plt>)?>)? as $crate::fields::Field>::OCTETS, cells: <$kind $(<$klt>)? $(<$param $(<$plt>)?>)? as $crate::fields::Field>::CELLS, condition: $crate::layout!(@condition [$($cond)?]) }),*)?],
                read: {
                    fn read<'a>(octets: &'a [u8]) -> Option<$crate::__alloc::vec::Vec<&'static str>> {
                    let read = <$ty $(<$lt>)? as $codec>::decode(octets)?;
                    #[allow(unused_mut)]
                    let mut names = $crate::__alloc::vec![$($($head_name),*)?];
                    $($(
                        if $crate::layout!(@get [$($cond)?] read.$field).is_some() {
                            names.push($field_name);
                        }
                    )*)?
                    let _ = read;
                    Some(names)
                    }
                    read
                },
            });

            // The first flag field that is too large for its bits.
            fn wide(&self) -> Option<&'static str> {
                $($(
                    if $crate::layout!(@bits wide [$($width $(as $fkind)?)?] self.$flag) {
                        return Some($flag_name);
                    }
                )*)?
                None
            }

            // The first field that contradicts the flags, or that would decode
            // differently.
            #[allow(unused_variables, unused_mut, unused_assignments)]
            pub(crate) fn inconsistent(&self) -> Option<&'static str> {
                let mut ends = false;
                let mut short = None;
                $($( ends = <$hkind as $crate::fields::Field>::TO_THE_END; )*)?
                $(
                    $( let $flag = self.$flag; )*
                    $(
                        $(
                            if self.$field.is_some() != ($cond) {
                                return Some($field_name);
                            }
                        )?
                        let field = $crate::layout!(@get [$($cond)?] self.$field);
                        if short.is_some() && field.is_some_and(|field| $crate::fields::Field::size(field) > 0) {
                            return short;
                        }
                        $(
                            let size = field.map_or(0, $crate::fields::Field::size);
                            if size > $length {
                                return Some($field_name);
                            }
                            short = short.or((field.is_some() && size < $length).then_some($field_name));
                        )?
                        ends = field.is_some() && $crate::layout!(@ends [$($length)?] $kind $(<$klt>)? $(<$param $(<$plt>)?>)?);
                    )*
                )?
                if short.is_some() && !self.extra.is_empty() {
                    return short;
                }
                (ends && !self.extra.is_empty()).then_some($crate::fields::UNKNOWN_OCTETS)
            }
        }

        impl<'a> $codec for $ty $(<$lt>)? {
            #[allow(unused_variables)]
            fn decode_with<'i, M: $crate::fields::MakeOctets<'i, 'a>>(octets: &'i [u8]) -> Option<Self> {
                let mut rest = octets;
                $($( let $head = <$hkind as $crate::fields::Field>::read_with::<M>(&mut rest)?; )*)?
                $(
                    let first = <$fk as $crate::fields::Field>::read_with::<M>(&mut rest)?;
                    $( let $flag = $crate::layout!(@bits read [$($width $(as $fkind)?)?] first, $bit); )*
                    $(
                        let $field = $crate::layout!(@decode [$($cond)?] $crate::layout!(@read rest, [$kind $(<$klt>)? $(<$param $(<$plt>)?>)?] $(, $length)?));
                    )*
                )?
                Some(Self {
                    $($( $head, )*)?
                    $( $( $flag, )* spare: first & !Self::FLAGS, $( $field, )* )?
                    extra: $crate::fields::Extra::from(rest),
                })
            }

            fn encode(&self, out: &mut $crate::__alloc::vec::Vec<u8>) -> core::result::Result<(), $error> {
                if let Some(field) = self.inconsistent() {
                    return Err($error_of($crate::fields::FieldError::Inconsistent {
                        ie: Self::NAMED,
                        field,
                        clause: $clause,
                    }));
                }
                let ie = Self::NAMED;
                if let Some(field) = self.wide() {
                    return Err($error_of($crate::fields::FieldError::Length { ie, field }));
                }
                $($( $crate::fields::put(&self.$head, ie, $head_name, out).map_err($error_of)?; )*)?
                $(
                    // `wide()` has checked the fields.
                    $crate::fields::Field::write(&(self.spare & !Self::FLAGS $( | $crate::layout!(@bits write [$($width $(as $fkind)?)?] $fk, self.$flag, $bit) )*), out);
                    $(
                        if let Some(field) = $crate::layout!(@get [$($cond)?] self.$field) {
                            $crate::fields::put(field, ie, $field_name, out).map_err($error_of)?;
                        }
                    )*
                )?
                out.extend_from_slice(&self.extra);
                Ok(())
            }

            fn encoded_len(&self) -> usize {
                0 $($( + $crate::fields::Field::size(&self.$head) )*)?
                    $( + core::mem::size_of::<$fk>() $( + $crate::layout!(@get [$($cond)?] self.$field).map_or(0, $crate::fields::Field::size) )* )?
                    + self.extra.len()
            }
        }

        impl $(<$lt>)? $rules_trait for $ty $(<$lt>)? {
            #[allow(unused_variables)]
            fn check(&self, path: &$crate::fields::Path<'_>, found: &mut $crate::__alloc::vec::Vec<$deviation>) {
                if let Some(field) = self.inconsistent() {
                    found.push(<$deviation as $crate::fields::Deviate>::found(path, Some($clause), $crate::fields::Finding::Inconsistent { field }));
                }
                if self.wide().is_some() {
                    found.push(<$deviation as $crate::fields::Deviate>::found(path, Some($clause), $crate::fields::Finding::Rule("value too large for its bits")));
                }
                $(
                    if self.spare != <$fk>::default() {
                        found.push(<$deviation as $crate::fields::Deviate>::found(path, None, $crate::fields::Finding::SpareBits));
                    }
                )?
                $($( $crate::fields::Field::check(&self.$head, path, $clause, found); )*)?
                $(
                    $( $crate::layout!(@bits check [$($width $(as $fkind)?)?] self.$flag, path, found, $clause); )*
                    $(
                        if let Some(field) = $crate::layout!(@get [$($cond)?] self.$field) {
                            $crate::fields::Field::check(field, path, $clause, found);
                        }
                    )*
                )?
                $(
                    let ($this, $path, $found) = (self, path, found);
                    $rules
                )?
            }

            $(
                fn check_placed(&self, $table: &'static str, $ppath: &$crate::fields::Path<'_>, $pfound: &mut $crate::__alloc::vec::Vec<$deviation>) {
                    let $pthis = self;
                    $placed
                }
            )?
        }

        $crate::layout!(@parts $codec, $ty [$($lt)?] [$($part)?]);

        #[cfg(feature = "tree")]
        impl $(<$lt>)? $crate::tree::Tree for $ty $(<$lt>)? {
            const NAME: &'static str = Self::NAMED;

            fn to_tree(&self) -> $crate::tree::Value {
                // A value with one field and no flags has the tree of that
                // field.
                $($(
                    if Self::FIELDS.len() == 1 && self.extra.is_empty() {
                        return $crate::fields::FieldTree::to_tree(&self.$head);
                    }
                )*)?
                let mut members = $crate::tree::Members::new();
                $($( $crate::fields::FieldTree::put_member(&self.$head, &mut members, $head_name); )*)?
                $(
                    $( $crate::layout!(@bits put [$($width $(as $fkind)?)?] members, $flag_name, self.$flag); )*
                    if self.spare != <$fk>::default() {
                        members.put("Spare", $crate::tree::unsigned(self.spare.into()));
                    }
                    $(
                        if let Some(field) = $crate::layout!(@get [$($cond)?] self.$field) {
                            $crate::fields::FieldTree::put_member(field, &mut members, $field_name);
                        }
                    )*
                )?
                if !self.extra.is_empty() {
                    members.put($crate::fields::UNKNOWN_OCTETS, $crate::tree::octets(&self.extra));
                }
                members.finish()
            }

            fn from_tree(
                value: &$crate::tree::Value,
                reading: &mut $crate::tree::Reading,
            ) -> core::result::Result<Self, $crate::tree::Refused> {
                $($(
                    if Self::FIELDS.len() == 1 && !value.is_object() {
                        let $head = <$hkind as $crate::fields::FieldTree>::from_tree(value, reading)?;
                        return Ok(Self { $head, ..Self::default() });
                    }
                )*)?
                let read = reading.secret_if(Self::HOLDS_SECRET, |reading| reading.members(value, Self::MEMBERS))?;
                $($(
                    let $head = <$hkind as $crate::fields::FieldTree>::read_member(&read, $head_name, reading)?;
                )*)?
                $(
                    $(
                        let $flag = reading
                            .optional(&read, $flag_name, |value, reading| $crate::layout!(@bits get [$($width $(as $fkind)?)?] value, reading))?
                            .unwrap_or_default();
                    )*
                    let spare = reading
                        .optional(&read, "Spare", |value, reading| reading.unsigned(value, 0, <$fk>::MAX.into()))?
                        .unwrap_or(0) as $fk;
                    if spare & Self::FLAGS != 0 {
                        return Err(reading.refuse(
                            $crate::tree::ErrorKind::Value,
                            "expected only spare bits in Spare",
                        ));
                    }
                    $(
                        let $field = $crate::layout!(@from_tree [$($cond)?] reading, &read, $field_name, $kind $(<$klt>)? $(<$param $(<$plt>)?>)?)?;
                    )*
                )?
                let extra = reading.optional(&read, $crate::fields::UNKNOWN_OCTETS, |value, reading| reading.octets(value))?;
                let value = Self {
                    $($( $head, )*)?
                    $( $( $flag, )* spare, $( $field, )* )?
                    extra: extra.map($crate::fields::Extra::from).unwrap_or_default(),
                };
                match value.inconsistent() {
                    None => Ok(value),
                    Some(field) => Err(reading.refuse(
                        $crate::tree::ErrorKind::Value,
                        $crate::__alloc::format!(
                            "{field} does not match its flags or the other fields ({})",
                            $clause
                        ),
                    )),
                }
            }
        }
    )*};
    (@spare $fk:ty) => { "Spare" };
    (@read $ty:ident [$($lt:lifetime)?] []) => {
        impl $(<$lt>)? $crate::fields::Read for $ty $(<$lt>)? {
            type Value<'r> = &'r Self where Self: 'r;
            #[inline]
            fn read(&self) -> &Self {
                self
            }
        }
    };
    (@read $ty:ident [$($lt:lifetime)?] [$field:ident $t:ty]) => {
        impl $(<$lt>)? $crate::fields::Read for $ty $(<$lt>)? {
            type Value<'r> = $t where Self: 'r;
            #[inline]
            fn read(&self) -> $t {
                self.$field
            }
        }
    };
    (@owned $ty:ident [] [$($own:ident)*] [$($moved:ident)*]) => {
        $crate::owned_as_itself!($ty);
    };
    (@owned $ty:ident [$lt:lifetime] [$($own:ident)*] [$($moved:ident)*]) => { $crate::fields::__pastey::paste! {
        impl $crate::fields::IntoOwned for $ty<'_> {
            type Owned = $ty<'static>;
            #[inline]
            fn into_owned(self) -> $ty<'static> {
                $ty {
                    $( $own: $crate::fields::IntoOwned::into_owned(self.$own), )*
                    $( $moved: self.$moved, )*
                    extra: self.extra,
                }
            }
        }

        impl $ty<'_> {
            #[doc = concat!("Copies the borrowed octets and returns a `", stringify!($ty), "<'static>`.")]
            #[doc(alias("to_owned", "owned", "keep"))]
            #[inline]
            pub fn into_owned(self) -> $ty<'static> {
                $crate::fields::IntoOwned::into_owned(self)
            }
        }

        #[doc = concat!("A [`", stringify!($ty), "`] that owns its octets, for a struct that keeps it.")]
        pub type [<Owned $ty>] = $ty<'static>;
    }};
    (@named $ie_type:path, [] $ty:ident) => { <$ty as $ie_type>::TYPE_NAME };
    (@named $ie_type:path, [$part:literal] $ty:ident) => { $part };
    // A `part` has no IE type. Its parent checks it.
    (@parts $codec:path, $ty:ident [$($lt:lifetime)?] []) => {};
    (@parts $codec:path, $ty:ident [$($lt:lifetime)?] [$part:literal]) => {
        $crate::layout!(@part $codec, $ty [$($lt)?] $part);
    };
    (@part $codec:path, $ty:ident [$($lt:lifetime)?] $part:literal) => {
        impl<'a> $crate::fields::Field<'a> for $ty $(<$lt>)? {
            fn read_with<'i, M: $crate::fields::MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
                let length = usize::from(<u16 as $crate::fields::Field>::read_with::<M>(octets)?);
                let (within, rest) = octets.split_at_checked(length)?;
                *octets = rest;
                <Self as $codec>::decode_with::<M>(within)
            }
            fn write(&self, out: &mut $crate::__alloc::vec::Vec<u8>) {
                // `put` rejects a part that does not encode or is too long.
                let mut within = $crate::__alloc::vec::Vec::new();
                if <Self as $codec>::encode(self, &mut within).is_ok() {
                    out.extend_from_slice(&(within.len() as u16).to_be_bytes());
                    out.extend_from_slice(&within);
                }
            }
            fn size(&self) -> usize {
                2 + <Self as $codec>::encoded_len(self)
            }
            fn fits(&self) -> bool {
                let length = <Self as $codec>::encoded_len(self);
                length <= usize::from(u16::MAX)
                    && <Self as $codec>::encode(self, &mut $crate::__alloc::vec::Vec::new()).is_ok()
            }
        }

        #[cfg(feature = "tree")]
        impl<'a> $crate::fields::FieldTree<'a> for $ty $(<$lt>)? {
            const TAKES: &'static $crate::tree::Takes = &$crate::tree::Takes::Members(None, Self::MEMBERS_TAKE);
            const SECRET: bool = Self::HOLDS_SECRET;
            fn to_tree(&self) -> $crate::tree::Value {
                $crate::tree::Tree::to_tree(self)
            }
            fn from_tree(
                value: &$crate::tree::Value,
                reading: &mut $crate::tree::Reading,
            ) -> core::result::Result<Self, $crate::tree::Refused> {
                <Self as $crate::tree::Tree>::from_tree(value, reading)
            }
        }
    };
    // A field with `[length]` never runs to the end of the IE.
    (@ends [] $($kind:tt)+) => { <$($kind)+ as $crate::fields::Field>::TO_THE_END };
    (@ends [$length:expr] $($kind:tt)+) => { false };
    (@type [] $($kind:tt)+) => { $($kind)+ };
    (@type [$cond:expr] $($kind:tt)+) => { Option<$($kind)+> };
    (@condition []) => { "true" };
    (@condition [$cond:expr]) => { stringify!($cond) };
    (@get [] $field:expr) => { Some(&$field) };
    (@get [$cond:expr] $field:expr) => { $field.as_ref() };
    (@decode [] $read:expr) => { $read? };
    (@decode [$cond:expr] $read:expr) => { match $cond { true => Some($read?), false => None } };
    (@from_tree [] $reading:ident, $read:expr, $name:expr, $kind:ty) => { <$kind as $crate::fields::FieldTree>::read_member($read, $name, $reading) };
    (@from_tree [$cond:expr] $reading:ident, $read:expr, $name:expr, $kind:ty) => { $reading.optional($read, $name, <$kind as $crate::fields::FieldTree>::from_tree) };
    (@read $rest:ident, [$($kind:tt)+]) => { <$($kind)+ as $crate::fields::Field>::read_with::<M>(&mut $rest) };
    (@read $rest:ident, [$($kind:tt)+], $length:expr) => {{
        let (mut head, tail) = $rest.split_at(usize::min($length, $rest.len()));
        $rest = tail;
        <$($kind)+ as $crate::fields::Field>::read_with::<M>(&mut head)
    }};
    (@bits $op:ident [] $($rest:tt)*) => { $crate::bits!(@ $op 1 [] $($rest)*) };
    (@bits $op:ident [$width:literal] $($rest:tt)*) => { $crate::bits!(@ $op $width [] $($rest)*) };
    (@bits $op:ident [$width:literal as $kind:ident] $($rest:tt)*) => { $crate::bits!(@ $op $width [$kind] $($rest)*) };
}

/// Writes an enum for a table of named values.
///
/// Each row has a number, a variant and a name. `Other(number)` holds any
/// number without a name, so no value is lost.
///
/// ```
/// use oxirush_utils::named_values;
///
/// named_values! {
///     /// The state of a gate
///     pub enum Gate "Table 1" bits 2 {
///         0 Open "OPEN",
///         1 Closed "CLOSED",
///     }
/// }
///
/// assert_eq!(Gate::from_value(1), Gate::Closed);
/// assert_eq!(Gate::from_value(3), Gate::Other(3));
/// assert_eq!(Gate::Open.to_string(), "OPEN");
/// ```
///
/// Options after the name of the table:
///
/// | Option | Meaning |
/// |--------|---------|
/// | `bits N` | The width of the field (required) |
/// | `others as V` | A receiver reads every unknown value as `V` |
/// | `read [A ..= B as V]` | A receiver reads `A` to `B` as `V` |
/// | `reserved [A, B]` | A receiver rejects these values |
/// | `rejected [A ..= B]` | A receiver rejects this range |
///
/// `tree "name"` after a row sets another name for the tree.
#[macro_export]
macro_rules! named_values {
    ($(
        $(#[$meta:meta])*
        $vis:vis enum $ty:ident $table:literal bits $bits:literal $(reserved [$($reserved:literal),*])?
            $(rejected [$rejected_from:literal ..= $rejected_to:literal])?
            $(read [$($from:literal ..= $to:literal as $target:literal),+])?
            $(others as $other:literal)? {
            $( $value:literal $variant:ident $name:literal $(tree $tree_name:literal)? ),* $(,)?
        }
    )*) => {$(
        $(#[$meta])*
        ///
        /// `Other` compares equal to the named variant with the same number.
        #[derive(Debug, Clone, Copy)]
        #[non_exhaustive]
        $vis enum $ty {
            $(
                #[doc = concat!(stringify!($value), ": ", $name, ".")]
                $variant,
            )*
            /// A number without a name.
            Other(u8),
        }

        impl core::cmp::PartialEq for $ty {
            fn eq(&self, other: &Self) -> bool {
                self.value() == other.value()
            }
        }

        impl core::cmp::Eq for $ty {}

        impl core::hash::Hash for $ty {
            fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
                core::hash::Hash::hash(&self.value(), state);
            }
        }

        impl $crate::fields::Narrowable for $ty {
            const BITS: u32 = $bits;
            fn from_value(value: u8) -> Self {
                Self::from_value(value)
            }
            fn value(self) -> u8 {
                self.value()
            }
        }

        #[cfg(feature = "tree")]
        impl $crate::fields::NarrowTree for $ty {
            const NARROW: &'static $crate::tree::Takes = &$crate::tree::Takes::OneOf(&[
                &$crate::tree::Takes::Named(Self::NAMED),
                &$crate::tree::Takes::Number((1 << $bits) - 1),
            ]);
        }

        impl $ty {
            /// The table that defines the values.
            pub const TABLE: &'static str = $table;
            /// The named values with their names.
            pub const NAMES: &'static [(u8, &'static str)] = &[$(($value, $name)),*];
            #[cfg(feature = "tree")]
            pub(crate) const NAMED: &'static [&'static str] = &[$($crate::named_values!(@tree_name $name $($tree_name)?)),*];
            /// The width of the field in bits.
            pub const BITS: u32 = $bits;
            /// Values that make the IE incorrect for a receiver.
            pub const RESERVED: &'static [u8] = $crate::named_values!(@reserved [$($($reserved),*)?] $([$rejected_from $rejected_to])?);
            /// Ranges that a receiver reads as another value: from, to, value.
            pub const READ_AS: &'static [(u8, u8, u8)] = &[$($(($from, $to, $target)),+)?];
            /// The value that a receiver uses for every unknown value, if there
            /// is one.
            pub const OTHERS_AS: Option<u8> = $crate::named_values!(@others $($other)?);

            /// Returns the variant for a number. A number without a name gives
            /// `Other`.
            pub const fn from_value(value: u8) -> Self {
                match value {
                    $( $value => Self::$variant, )*
                    other => Self::Other(other),
                }
            }

            /// Returns the variant for a number, or `None` if the number has no
            /// name.
            pub const fn named(value: u8) -> Option<Self> {
                match value {
                    $( $value => Some(Self::$variant), )*
                    _ => None,
                }
            }

            /// Returns the number.
            pub const fn value(self) -> u8 {
                match self {
                    $( Self::$variant => $value, )*
                    Self::Other(value) => value,
                }
            }

            /// Returns the value that a receiver uses for this one.
            pub const fn effective(self) -> Self {
                match self.value() {
                    $($( $from..=$to => Self::from_value($target), )+)?
                    $( _ if self.name().is_none() => Self::from_value($other), )?
                    _ => self,
                }
            }

            /// Returns the name in the table, or `None` for `Other`.
            pub const fn name(self) -> Option<&'static str> {
                match Self::from_value(self.value()) {
                    $( Self::$variant => Some($name), )*
                    Self::Other(_) => None,
                }
            }

            /// Returns the name used in a tree, or `None` for `Other`.
            pub const fn tree_name(self) -> Option<&'static str> {
                match Self::from_value(self.value()) {
                    $( Self::$variant => Some($crate::named_values!(@tree_name $name $($tree_name)?)), )*
                    Self::Other(_) => None,
                }
            }

            #[cfg(feature = "tree")]
            pub(crate) fn tree(self) -> $crate::tree::Value {
                match self.tree_name() {
                    Some(name) => $crate::tree::text(name),
                    None => $crate::tree::unsigned(self.value().into()),
                }
            }

            #[cfg(feature = "tree")]
            pub(crate) fn read_tree(
                value: &$crate::tree::Value,
                reading: &mut $crate::tree::Reading,
                upper: u8,
            ) -> core::result::Result<Self, $crate::tree::Refused> {
                const NAMES: &[&str] = &[$($crate::named_values!(@tree_name $name $($tree_name)?)),*];
                const VALUES: &[u8] = &[$($value),*];
                if value.is_number() {
                    return Ok(Self::from_value(reading.unsigned(value, 0, upper.into())? as u8));
                }
                Ok(Self::from_value(VALUES[reading.named(value, NAMES)?]))
            }
        }

        impl core::default::Default for $ty {
            /// Returns the variant for 0.
            fn default() -> Self {
                Self::from_value(0)
            }
        }

        impl core::convert::From<u8> for $ty {
            fn from(value: u8) -> Self {
                Self::from_value(value)
            }
        }

        impl core::convert::From<$ty> for u8 {
            fn from(value: $ty) -> u8 {
                value.value()
            }
        }

        impl core::fmt::Display for $ty {
            /// Writes the name, or the number for `Other`.
            fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                match self.name() {
                    Some(name) => f.write_str(name),
                    None => write!(f, "{}", self.value()),
                }
            }
        }

        impl<'a> $crate::fields::Field<'a> for $ty {
            const OCTETS: Option<usize> = Some(1);
            fn read_with<'i, M: $crate::fields::MakeOctets<'i, 'a>>(octets: &mut &'i [u8]) -> Option<Self> {
                let (&first, rest) = octets.split_first()?;
                *octets = rest;
                Some(Self::from_value(first))
            }
            fn write(&self, out: &mut $crate::__alloc::vec::Vec<u8>) {
                out.push(self.value());
            }
            fn size(&self) -> usize {
                1
            }
            fn check<D: $crate::fields::Deviate>(&self, path: &$crate::fields::Path<'_>, clause: &'static str, found: &mut $crate::__alloc::vec::Vec<D>) {
                if self.name().is_none() {
                    let value = self.value().into();
                    let finding = match (Self::RESERVED.contains(&self.value()), self.effective().value()) {
                        (true, _) => $crate::fields::Finding::ReservedValue { value },
                        (false, read) if u32::from(read) != value => $crate::fields::Finding::ReadAs { value, read: read.into() },
                        (false, _) => $crate::fields::Finding::SpareValue { value },
                    };
                    found.push(D::found(path, Some(clause), finding));
                }
            }
        }

        $crate::owned_as_itself!($ty);

        #[cfg(feature = "tree")]
        impl<'a> $crate::fields::FieldTree<'a> for $ty {
            const TAKES: &'static $crate::tree::Takes = &$crate::tree::Takes::OneOf(&[
                &$crate::tree::Takes::Named(Self::NAMED),
                &$crate::tree::Takes::Number(u8::MAX as u64),
            ]);
            fn to_tree(&self) -> $crate::tree::Value {
                self.tree()
            }
            fn from_tree(
                value: &$crate::tree::Value,
                reading: &mut $crate::tree::Reading,
            ) -> core::result::Result<Self, $crate::tree::Refused> {
                Self::read_tree(value, reading, u8::MAX)
            }
        }
    )*};
    (@tree_name $name:literal) => { $name };
    (@tree_name $name:literal $tree_name:literal) => { $tree_name };
    (@others) => { None };
    (@others $other:literal) => { Some($other) };
    (@reserved [$($reserved:literal),*]) => { &[$($reserved),*] };
    (@reserved [] [$from:literal $to:literal]) => {
        &$crate::fields::values_from::<{ $to - $from + 1 }>($from)
    };
}
