//! The macros that write the messages and grouped IEs of a protocol.

/// Writes a message or a grouped IE from its table.
///
/// See the [module](crate::tables) for a complete protocol.
///
/// ```text
/// table! {
///     protocol: Demo, tree: true;
///     /// Asks for a session.
///     message SessionRequest = 1, "Session Request", "Table 6-1" {
///         name: "Name" M Name<'a>,
///         flow: "Flow" O* Flow<'a>,
///     }
/// }
/// ```
///
/// # Table
///
/// | Part | Meaning |
/// |------|---------|
/// | `protocol: Demo` | The type that implements [`Protocol`](crate::tables::Protocol) and [`Checking`](crate::tables::Checking) |
/// | `raw: RawIe` | Only if [`Protocol::Raw`](crate::tables::Protocol::Raw) is a type of your own: its name |
/// | `tree: true` | Whether to write the trees, see [below](#trees) |
/// | `message` or `group` | A message, or a grouped IE |
/// | `= 1` | The number of the message type or of the IE type, as in [`messages!`](crate::messages) or [`ies!`](crate::ies) |
/// | `"Session Request", "Table 6-1"` | The name, and the number of the table |
/// | `by [A B]` | Optional, before the `{`: one constructor for each interface, such as `new_a()`, instead of `new()` |
/// | `@ function;` | Optional, before the first row: calls `function(&self, path, context, found)` in a check, for grouped IEs that depend on an IE of this table |
///
/// # Rows
///
/// A row ends with a comma. Its parts, in this order:
///
/// | Part | Meaning |
/// |------|---------|
/// | `name: "Name"` | The field, and the name in the specification |
/// | `M`, `C`, `CO`, `O` | Mandatory, conditional, conditional-optional or optional |
/// | `Cb`, `Ob` | Same as `C` and `O`, for a large grouped IE: the field is a `Box` |
/// | `*` or `*8` | The IE can repeat: any number of times, or up to 8 times |
/// | `Name<'a>` | The type of the value |
/// | `0` | The instance, if the [key](crate::tables::Protocol::Key) has one |
/// | `[A B]` | The interfaces that have the row. Without it, all have it |
/// | `roles ["First" M [A], "Second" O* [B]]` | Several rows of the specification that share this field, each with its name, presence, repetition and interfaces |
/// | `absent(\|scope\| scope.flow.is_empty())` | A check reports the IE if it is present although the condition holds |
/// | `if \|scope\| scope.name.is_some()` | A check reports the IE if it is missing although the condition holds |
///
/// A grouped IE cannot contain itself. A row cannot have the name `Octets` if the
/// macro writes trees, because `{"octets": ...}` is an IE kept as octets.
///
/// `roles` is for rows of the specification that have the same IE type: they
/// share one field, because two rows of a table cannot have the same IE type and
/// instance. The `M`, `C` or `O` before the type of the value decides whether
/// `new` takes the IE.
///
/// The type of a value implements [`Codec`](crate::tables::Codec), and
/// [`ies!`](crate::ies) gives it its number. Import it: a path such as
/// `values::Name` is not accepted. A table can have up to
/// [`MAX_ROWS`](crate::tables::MAX_ROWS) rows. If the compiler reports the
/// recursion limit for a long one, add `#![recursion_limit = "512"]` to your
/// crate.
///
/// # What it writes
///
/// A struct with a lifetime `'a`, and its [`Scope`](crate::tables::Scope):
///
/// | Item | Use |
/// |------|-----|
/// | `name` | A field: an `Option`, or a list if the IE can repeat |
/// | `raw`, `order` | The IEs kept as octets, and the original order |
/// | `new(...)` | Creates the struct from its mandatory IEs |
/// | `with_name(value)` | Sets an IE, or appends to a list, and returns the struct |
/// | `set_name(value)`, `push_flow(value)` | Sets an IE, or appends to a list |
/// | `name()` | Returns the IE, or its value if it has only one (see [`Read`](crate::fields::Read)). Fails with [`Missing`](crate::tables::Missing) |
/// | `clear_name()` | Removes the IE, also if it is kept as octets |
/// | `push_null(type)`, `has_null(type)` | Adds an IE with length 0, or finds one. In some protocols, it removes a parameter |
/// | `table()` | Returns the [`Table`](crate::tables::Table) |
/// | `into_owned()`, `OwnedSessionRequest` | The struct without borrowed octets |
///
/// `new`, `with_`, `set_` and `push_` accept each value that converts into the type of the
/// IE. With an `impl From<u8> for Level`, write `with_level(5)`. For a list, `new` takes the
/// values of the type itself.
///
/// A list is a [`List`](crate::fields::List) if the type of its values has no
/// lifetime, and a `Vec` otherwise.
///
/// # Trees
///
/// `tree` says whether the macros also write the JSON trees. They need the
/// feature `tree` of this crate.
///
/// | Value | Trees |
/// |-------|-------|
/// | `true` | Always |
/// | `false` | Never |
/// | `"json"` | If the feature `json` of *your* crate is on. It must turn on `oxirush-utils/tree` |
#[macro_export]
macro_rules! table {
    (
        protocol: $proto:ty, $(raw: $raw:ident,)? tree: $tree:tt;
        $(#[$meta:meta])*
        $kind:ident $ty:ident = $code:literal, $name:literal, $id:literal $(by [$($by:ident)*])? { $($rows:tt)* }
    ) => {
        $crate::__table!(@table {$proto, $tree} [$($raw)?] [$($($by)*)?] $(#[$meta])* $kind $ty = $code, $name, $id { $($rows)* });
    };
    (protocol: $proto:ty; $($rest:tt)*) => { $crate::__no_tree_option!(); };
}

// The error of a macro without the `tree` option.
#[doc(hidden)]
#[macro_export]
macro_rules! __no_tree_option {
    () => {
        compile_error!(
            "expected `tree: true`, `tree: false` or `tree: \"feature\"` after the protocol"
        );
    };
}

// Items that depend on the `tree` option.
#[doc(hidden)]
#[macro_export]
#[cfg(feature = "tree")]
macro_rules! __if_tree {
    (true { $($items:tt)* }) => { $($items)* };
    (false { $($items:tt)* }) => {};
    ($feature:tt { $($item:item)* }) => { $( #[cfg(feature = $feature)] $item )* };
}

#[doc(hidden)]
#[macro_export]
#[cfg(not(feature = "tree"))]
macro_rules! __if_tree {
    (true { $($items:tt)* }) => {
        compile_error!("`tree: true` needs the feature `tree` of oxirush-utils");
    };
    (false { $($items:tt)* }) => {};
    ($feature:tt { $($items:tt)* }) => {
        #[cfg(feature = $feature)]
        compile_error!("`tree: ...` needs the feature `tree` of oxirush-utils");
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __table {
    (@table {$proto:ty, $tree:tt} $raw:tt [$($by:ident)*]
        $(#[$meta:meta])*
        $kind:ident $ty:ident = $code:literal, $name:literal, $id:literal {
            $(@ $across:path ;)?
            $( $field:ident : $row:literal $p:ident $(* $($max:literal)?)? $vty:ident $(<$vlt:lifetime>)? $($instance:literal)?
                $([$($interface:ident)*])? $(roles [$($role:literal $rp:ident $(* $($rmax:literal)?)? $([$($ri:ident)*])?),*])?
                $(absent(|$ascope:ident| $absent:expr))? $(if |$scope:ident| $condition:expr)? ),* $(,)?
        }
    ) => { $crate::fields::__pastey::paste! {
        $(#[$meta])*
        #[derive(Debug, Clone, Default, PartialEq, Eq)]
        pub struct $ty<'a> {
            $(
                #[doc = $crate::__table!(@row_doc $row $p [$(* $($max)?)?] $([$($role),*])?)]
                pub $field: $crate::__table!(@field [$(* $($max)?)?] $p ($vty $(<$vlt>)?) [$($vlt)?]),
            )*
            /// IEs kept as octets: empty, unknown, malformed or repeated too often.
            pub raw: $crate::__alloc::vec::Vec<$crate::__table!(@raw $raw 'a, $proto)>,
            /// The original order of the IEs, with the spare bits of their headers.
            /// Empty if the table alone gives the order and no spare bits are set.
            pub order: $crate::tables::Order<$proto>,
        }

        const _: () = assert!(
            <[&str]>::len(&[$($row),*]) <= $crate::tables::MAX_ROWS,
            "a table has at most MAX_ROWS rows"
        );
        const _: () = $crate::tables::check_keys(&[$( $crate::__table!(@number $vty $($instance)?) ),*]);
        $crate::__table!(@code $kind $ty $code);
        // The field must have room for the IEs of all its roles.
        const _: () = {$(
            let roles: &[$crate::tables::Role<$proto>] = $crate::__table!(@roles $proto, $row $p [$(* $($max)?)?] [$([$($interface)*])?] $([$($role $rp [$(* $($rmax)?)?] [$([$($ri)*])?]),*])?);
            assert!(
                $crate::tables::capacity(roles) == $crate::tables::capacity::<$proto>(&[$crate::__table!(@role $proto, $row $p [$(* $($max)?)?] [])]),
                concat!("the field of ", $row, " and its roles allow a different number of IEs")
            );
        )*};

        impl<'a> $crate::fields::Read for $ty<'a> {
            type Value<'r> = &'r Self where Self: 'r;
            #[inline]
            fn read(&self) -> &Self {
                self
            }
        }

        impl $crate::fields::IntoOwned for $ty<'_> {
            type Owned = $ty<'static>;
            fn into_owned(self) -> $ty<'static> {
                $ty {
                    $( $field: $crate::fields::IntoOwned::into_owned(self.$field), )*
                    raw: $crate::fields::IntoOwned::into_owned(self.raw),
                    order: self.order,
                }
            }
        }

        impl $ty<'_> {
            #[doc = concat!("Copies the borrowed octets and returns the value as `", stringify!($ty), "<'static>`.")]
            #[doc(alias("to_owned", "owned", "keep"))]
            pub fn into_owned(self) -> $ty<'static> {
                $crate::fields::IntoOwned::into_owned(self)
            }
        }

        #[doc = concat!("[`", stringify!($ty), "`] with octets of its own, for a struct that keeps it.")]
        pub type [<Owned $ty>] = $ty<'static>;

        impl<'a> $ty<'a> {
            /// Returns the table.
            pub fn table() -> &'static $crate::tables::Table<$proto> {
                <Self as $crate::tables::Scope>::TABLE
            }

            $(
                #[doc = concat!("Adds the ", $row, " IE and returns `self`.")]
                pub fn [<with_ $field>](mut self, value: impl Into<$vty $(<$vlt>)?>) -> Self {
                    $crate::tables::FieldValues::<$vty $(<$vlt>)?>::add(&mut self.$field, value.into());
                    $crate::__table!(@replaced [$(* $($max)?)?] self, $crate::__table!(@key $vty $($instance)?));
                    self
                }

                $crate::__table!(@setter [$(* $($max)?)?] ($vty $(<$vlt>)?) [$vty $($instance)?] $row [<set_ $field>] [<push_ $field>] $field);

                $crate::__table!(@required $p [$(* $($max)?)?] ($vty $(<$vlt>)?) [$vty $($instance)?] $row $field);

                #[doc = concat!("Removes every ", $row, " IE, also those kept as octets.")]
                pub fn [<clear_ $field>](&mut self) -> &mut Self {
                    self.$field = Default::default();
                    $crate::tables::remove_kept(self, $crate::__table!(@key $vty $($instance)?), true);
                    self
                }
            )*

            /// Adds an IE of this type with length 0.
            ///
            /// In some protocols, such as PFCP, it removes a parameter. It replaces the IE
            /// of this type, unless the IE can repeat.
            pub fn push_null(&mut self, key: <$proto as $crate::tables::Protocol>::Key) -> &mut Self {
                $crate::tables::push_null(self, key);
                self
            }

            /// Returns `true` if there is an IE of this type with length 0.
            ///
            /// In some protocols, such as PFCP, it removes a parameter. The accessor of the
            /// IE does not return it.
            pub fn has_null(&self, key: <$proto as $crate::tables::Protocol>::Key) -> bool {
                $crate::tables::has_null(self, key)
            }
        }

        $crate::__table!(@ctors [$($by)*] $ty { $( $field : $row $p $(* $($max)?)? $vty $(<$vlt>)? [$([$($interface)*])?] , )* });

        // A table without rows leaves the arguments unused.
        #[allow(unused_variables, unused_mut, unused_assignments)]
        impl<'a> $crate::tables::Scope<'a> for $ty<'a> {
            type P = $proto;
            const TABLE: &'static $crate::tables::Table<$proto> = {
                static TABLE: $crate::tables::Table<$proto> = $crate::tables::Table {
                    id: $id,
                    name: $name,
                    code: $code,
                    constructors: $crate::__table!(@interfaces $proto, [[$($by)*]]),
                    rows: &[$(
                        $crate::tables::Row {
                            name: $row,
                            key: $crate::__table!(@key $vty $($instance)?),
                            roles: $crate::__table!(@roles $proto, $row $p [$(* $($max)?)?] [$([$($interface)*])?] $([$($role $rp [$(* $($rmax)?)?] [$([$($ri)*])?]),*])?),
                            content: <$vty as $crate::tables::Codec>::TABLE,
                            checked: $crate::__table!(@checked $($scope)? $($ascope)?),
                        },
                    )*],
                };
                &TABLE
            };

            // A `match` compiles to a jump table.
            #[allow(unreachable_patterns)]
            fn position(key: <$proto as $crate::tables::Protocol>::Key) -> Option<usize> {
                #[allow(non_camel_case_types, dead_code)]
                enum __Row { $($field),* }
                match key {
                    $( $crate::__table!(@key $vty $($instance)?) => Some(__Row::$field as usize), )*
                    _ => None,
                }
            }

            const HOLDS_SECRET: bool = false $( || <$vty as $crate::tables::Codec>::SECRET )*;
            const PRESIZE: bool = false $( || $crate::__table!(@large [$(* $($max)?)?] ($vty $(<$vlt>)?)) )*;

            // An empty or malformed IE is kept as octets, so do not count it.
            #[allow(unused_variables)]
            fn presize(&mut self, octets: &[u8]) {
                $( let mut [<count_ $field>] = 0usize; )*
                for (key, content) in $crate::tables::ies::<$proto>(octets).flatten() {
                    $(
                        if $crate::__table!(@large [$(* $($max)?)?] ($vty $(<$vlt>)?))
                            && key == $crate::__table!(@key $vty $($instance)?)
                        {
                            if !content.is_empty() && $crate::tables::ies::<$proto>(content).all(|inner| inner.is_ok()) {
                                [<count_ $field>] += 1;
                            }
                            continue;
                        }
                    )*
                }
                $( $crate::__table!(@reserve [$(* $($max)?)?] self.$field, [<count_ $field>]); )*
            }

            fn place<'i, __M: $crate::fields::MakeOctets<'i, 'a>>(&mut self, key: <$proto as $crate::tables::Protocol>::Key, body: &'i [u8]) -> $crate::tables::Placing {
                #[allow(non_camel_case_types, dead_code)]
                enum __Row { $($field),* }
                #[allow(unreachable_patterns)]
                match key {
                    $( $crate::__table!(@key $vty $($instance)?) => $crate::__table!(@place [$(* $($max)?)?] $p ($vty $(<$vlt>)?) self.$field, body, __Row::$field as usize), )*
                    _ => $crate::tables::Placing::Unexpected,
                }
            }

            fn emit(&self, key: <$proto as $crate::tables::Protocol>::Key, nth: usize, out: &mut $crate::__alloc::vec::Vec<u8>) -> core::result::Result<bool, <$proto as $crate::tables::Protocol>::Error> {
                $(
                    if key == $crate::__table!(@key $vty $($instance)?) {
                        return $crate::tables::emit_field::<$proto, $vty $(<$vlt>)?, _>($crate::__table!(@key $vty $($instance)?), &self.$field, nth, out);
                    }
                )*
                Ok(false)
            }

            fn encoded_len(&self) -> usize {
                let mut length = 0;
                $( $crate::__table!(@each [$(* $($max)?)?] ($vty $(<$vlt>)?) self.$field, |value| {
                    length += <$proto as $crate::tables::Protocol>::HEADER + $crate::tables::Codec::encoded_len(value);
                }); )*
                for ie in &self.raw {
                    length += $crate::tables::Raw::encoded_len(ie);
                }
                length
            }

            fn encode_fields(&self, out: &mut $crate::__alloc::vec::Vec<u8>) -> core::result::Result<(), <$proto as $crate::tables::Protocol>::Error> {
                $( $crate::__table!(@each [$(* $($max)?)?] ($vty $(<$vlt>)?) self.$field, |value| {
                    $crate::tables::write_ie::<$proto>($crate::__table!(@key $vty $($instance)?), out, |out| $crate::tables::Codec::encode(value, out))?;
                }); )*
                Ok(())
            }

            fn heap_size(&self) -> usize {
                let mut size = self.raw.capacity() * core::mem::size_of::<<$proto as $crate::tables::Protocol>::Raw<'_>>()
                    + self.order.capacity() * core::mem::size_of::<$crate::tables::Placed<<$proto as $crate::tables::Protocol>::Key>>();
                $( size += $crate::__table!(@heap [$(* $($max)?)?] $p ($vty $(<$vlt>)?) self.$field); )*
                size
            }

            fn count(&self, key: <$proto as $crate::tables::Protocol>::Key) -> usize {
                $(
                    if key == $crate::__table!(@key $vty $($instance)?) {
                        return $crate::tables::FieldValues::<$vty $(<$vlt>)?>::values(&self.$field).len();
                    }
                )*
                0
            }

            fn present(&self) -> u128 {
                let (mut present, mut row) = (0u128, 0);
                $(
                    present |= u128::from(!$crate::tables::FieldValues::<$vty $(<$vlt>)?>::values(&self.$field).is_empty()) << row;
                    row += 1;
                )*
                let _ = row;
                present
            }

            fn clear(&mut self, key: <$proto as $crate::tables::Protocol>::Key) {
                $(
                    if key == $crate::__table!(@key $vty $($instance)?) {
                        self.$field = Default::default();
                        return;
                    }
                )*
            }

            fn decodes(&self, key: <$proto as $crate::tables::Protocol>::Key, octets: &[u8]) -> bool {
                $(
                    if key == $crate::__table!(@key $vty $($instance)?) {
                        return <$vty as $crate::tables::Codec>::decode(octets).is_some();
                    }
                )*
                false
            }

            fn is_plain(&self) -> bool {
                self.raw.is_empty() $( && $crate::__table!(@plain [$(* $($max)?)?] ($vty $(<$vlt>)?) self.$field) )*
            }

            fn is_empty(&self) -> bool {
                self.raw.is_empty() $( && $crate::tables::FieldValues::<$vty $(<$vlt>)?>::values(&self.$field).is_empty() )*
            }

            fn raw(&self) -> &[<$proto as $crate::tables::Protocol>::Raw<'a>] { &self.raw }
            fn raw_mut(&mut self) -> &mut $crate::__alloc::vec::Vec<<$proto as $crate::tables::Protocol>::Raw<'a>> { &mut self.raw }
            fn order(&self) -> &[$crate::tables::Placed<<$proto as $crate::tables::Protocol>::Key>] { &self.order }
            fn order_mut(&mut self) -> &mut $crate::tables::Order<$proto> { &mut self.order }
            fn reread(&self) -> Option<Self> {
                let mut octets = $crate::__alloc::vec::Vec::new();
                $crate::tables::encode_scope(self, &mut octets).ok()?;
                $crate::tables::decode_scope::<$crate::fields::Copying, $ty<'static>>(&octets).ok()
            }

            fn check_values(
                &self,
                path: &$crate::fields::Path<'_>,
                context: <$proto as $crate::tables::Checking>::Context,
                found: &mut $crate::__alloc::vec::Vec<<$proto as $crate::tables::Checking>::Deviation>,
            ) {
                // Conditions must not see the rows that the interface lacks.
                const CONDITIONS: bool = false $( || $crate::__table!(@checked $($scope)? $($ascope)?) )*;
                let mut off = 0u128;
                if CONDITIONS {
                    let (rows, mut row) = (<Self as $crate::tables::Scope>::TABLE.rows, 0);
                    $(
                        if !$crate::tables::FieldValues::<$vty $(<$vlt>)?>::values(&self.$field).is_empty() && !rows[row].roles.iter().any(|role| $crate::tables::Interfaces::has(role.interfaces, <$proto as $crate::tables::Checking>::interfaces(context))) {
                            off |= 1 << row;
                        }
                        row += 1;
                    )*
                }
                let taken = $crate::tables::taken(self, off);
                let view: &Self = taken.as_ref().unwrap_or(self);
                let mut row = 0;
                $(
                    $crate::tables::check_field::<$vty $(<$vlt>)?, _, _>(
                        self, row, &self.$field, path, context, found,
                    );
                    $({
                        let $scope: &Self = view;
                        if $condition {
                            $crate::tables::condition_missing(self, row, path, context, found);
                        }
                    })?
                    $({
                        let $ascope: &Self = view;
                        if $absent {
                            $crate::tables::condition_absent(self, row, path, context, found);
                        }
                    })?
                    row += 1;
                )*
                $( $across(self, path, context, found); )?
            }
        }

        $crate::__table!(@kind {$proto, $tree} $kind $ty);

        $crate::__if_tree! { $tree {
            const _: () = {
                $crate::fields::check_names(&[$($row),*]);
                $crate::tables::check_members(&[$($row),*]);
            };
            // A table without rows leaves the arguments unused.
            #[allow(unused_variables, unused_mut, unused_assignments)]
            impl<'a> $crate::tables::TreeScope<'a> for $ty<'a> {
                fn field_tree(&self, key: <$proto as $crate::tables::Protocol>::Key, nth: usize) -> Option<$crate::tree::Value> {
                    $(
                        if key == $crate::__table!(@key $vty $($instance)?) {
                            return $crate::tables::field_tree::<$vty $(<$vlt>)?, _>(&self.$field, nth);
                        }
                    )*
                    None
                }

                fn read_field(
                    &mut self,
                    key: <$proto as $crate::tables::Protocol>::Key,
                    value: &$crate::tree::Value,
                    reading: &mut $crate::tree::Reading,
                ) -> core::result::Result<(), $crate::tree::Refused> {
                    $(
                        if key == $crate::__table!(@key $vty $($instance)?) {
                            return $crate::tables::read_field::<$vty $(<$vlt>)?, _>(&mut self.$field, value, reading);
                        }
                    )*
                    Ok(())
                }
            }
        } }
    } };

    (@raw [] $lt:lifetime, $proto:ty) => { $crate::tables::RawIe<$lt, $proto> };
    (@raw [$raw:ident] $lt:lifetime, $proto:ty) => { $raw<$lt> };
    (@number $vty:ident) => { (<$vty as $crate::tables::IeType>::IE_TYPE, None) };
    (@number $vty:ident $instance:literal) => { (<$vty as $crate::tables::IeType>::IE_TYPE, Some($instance)) };
    (@code group $ty:ident $code:literal) => {
        const _: () = $crate::tables::check_number($code, <$ty as $crate::tables::IeType>::IE_TYPE);
    };
    (@code message $ty:ident $code:literal) => {};
    (@key $vty:ident) => { <$vty as $crate::tables::IeType>::IE_TYPE };
    (@key $vty:ident $instance:literal) => { (<$vty as $crate::tables::IeType>::IE_TYPE, $instance) };
    (@field [] Cb ($t:ty) $lt:tt) => { Option<$crate::__alloc::boxed::Box<$t>> };
    (@field [] Ob ($t:ty) $lt:tt) => { Option<$crate::__alloc::boxed::Box<$t>> };
    (@field [] $p:ident ($t:ty) $lt:tt) => { Option<$t> };
    (@field [* $($max:literal)?] $p:ident ($t:ty) []) => { $crate::fields::List<$t> };
    (@field [* $($max:literal)?] $p:ident ($t:ty) [$lt:lifetime]) => { $crate::__alloc::vec::Vec<$t> };
    (@presence M) => { $crate::tables::Presence::Mandatory };
    (@presence C) => { $crate::tables::Presence::Conditional };
    (@presence CO) => { $crate::tables::Presence::ConditionalOptional };
    (@presence O) => { $crate::tables::Presence::Optional };
    (@presence Cb) => { $crate::tables::Presence::Conditional };
    (@presence Ob) => { $crate::tables::Presence::Optional };
    // `[]` is a row without interfaces of its own: all have it.
    (@interfaces $proto:ty, []) => { <<$proto as $crate::tables::Protocol>::Interfaces as $crate::tables::Interfaces>::ALL };
    (@interfaces $proto:ty, [[$($interface:ident)*]]) => {{
        #[allow(dead_code)]
        type Set = <$proto as $crate::tables::Protocol>::Interfaces;
        <Set as $crate::tables::Interfaces>::NONE $( .with(Set::$interface) )*
    }};
    (@roles $proto:ty, $row:literal $p:ident $repeat:tt $interfaces:tt) => {
        &[$crate::__table!(@role $proto, $row $p $repeat $interfaces)]
    };
    (@roles $proto:ty, $row:literal $p:ident $repeat:tt $interfaces:tt [$($role:literal $rp:ident $rrepeat:tt $ri:tt),*]) => {
        &[$($crate::__table!(@role $proto, $role $rp $rrepeat $ri)),*]
    };
    (@role $proto:ty, $name:literal $p:ident [$($repeat:tt)*] $interfaces:tt) => {
        $crate::tables::Role::<$proto> {
            name: $name,
            presence: $crate::__table!(@presence $p),
            repeat: $crate::__table!(@repeat $($repeat)*),
            interfaces: $crate::__table!(@interfaces $proto, $interfaces),
        }
    };
    (@repeat) => { $crate::tables::Repeat::Once };
    (@repeat *) => { $crate::tables::Repeat::Any };
    (@repeat * $max:literal) => { $crate::tables::Repeat::AtMost($max) };
    (@each [] ($t:ty) $f:expr, |$value:ident| $body:block) => {
        if let Some($value) = $crate::tables::FieldValues::<$t>::first(&$f) $body
    };
    (@each [* $($max:literal)?] ($t:ty) $f:expr, |$value:ident| $body:block) => {
        for $value in $crate::tables::FieldValues::<$t>::values(&$f) $body
    };
    (@checked) => { false };
    (@checked $($scope:ident)+) => { true };
    (@place [] Cb ($t:ty) $f:expr, $body:expr, $row:expr) => {
        $crate::__table!(@placing $f, $row, $crate::tables::decode_boxed::<__M, _>(&mut $f, $body))
    };
    (@place [] Ob ($t:ty) $f:expr, $body:expr, $row:expr) => {
        $crate::__table!(@placing $f, $row, $crate::tables::decode_boxed::<__M, _>(&mut $f, $body))
    };
    (@place [] $p:ident ($t:ty) $f:expr, $body:expr, $row:expr) => {
        $crate::__table!(@placing $f, $row, $crate::tables::Codec::decode_into::<__M>(&mut $f, $body))
    };
    (@placing $f:expr, $row:expr, $decoded:expr) => {
        match $f.is_some() {
            true => $crate::tables::Placing::Repeated,
            false if $decoded => $crate::tables::Placing::Placed($row),
            false => $crate::tables::Placing::Malformed,
        }
    };
    (@place [* $($max:literal)?] $p:ident ($t:ty) $f:expr, $body:expr, $row:expr) => {
        if $crate::__table!(@full [$($max)?] $f) {
            $crate::tables::Placing::Repeated
        } else if <$t as $crate::tables::Codec>::decode_push::<__M>(&mut $f, $body) {
            $crate::tables::Placing::Placed($row)
        } else {
            $crate::tables::Placing::Malformed
        }
    };
    // Reserve lists of values above this size before filling them.
    (@large [] ($t:ty)) => { false };
    (@large [* $($max:literal)?] ($t:ty)) => { core::mem::size_of::<$t>() > 64 };
    (@reserve [] $f:expr, $n:expr) => { let _ = $n; };
    (@reserve [* $($max:literal)?] $f:expr, $n:expr) => { $f.reserve_exact($n) };
    (@heap [* $($max:literal)?] $p:ident ($t:ty) $f:expr) => {
        $f.capacity() * core::mem::size_of::<$t>() + $f.iter().map($crate::tables::Codec::heap_size).sum::<usize>()
    };
    (@heap [] Cb ($t:ty) $f:expr) => { $crate::__table!(@heap_box ($t) $f) };
    (@heap [] Ob ($t:ty) $f:expr) => { $crate::__table!(@heap_box ($t) $f) };
    (@heap [] $p:ident ($t:ty) $f:expr) => { $f.as_ref().map_or(0, $crate::tables::Codec::heap_size) };
    (@heap_box ($t:ty) $f:expr) => {
        $f.as_ref().map_or(0, |value| core::mem::size_of::<$t>() + $crate::tables::Scope::heap_size(&**value))
    };
    (@plain [] ($t:ty) $f:expr) => { $crate::tables::FieldValues::<$t>::values(&$f).iter().all($crate::tables::Codec::is_plain) };
    (@plain [* $($max:literal)?] ($t:ty) $f:expr) => { !$crate::__table!(@over [$($max)?] $f) && $f.iter().all($crate::tables::Codec::is_plain) };
    (@over [] $f:expr) => { false };
    (@over [$max:literal] $f:expr) => { $f.len() > $max };
    (@full [] $f:expr) => { false };
    (@full [$max:literal] $f:expr) => { $f.len() >= $max };

    (@kind {$proto:ty, $tree:tt} group $ty:ident) => {
        impl<'a> $crate::tables::Codec<'a> for $ty<'a> {
            type P = $proto;
            const TABLE: Option<&'static $crate::tables::Table<$proto>> = Some(<Self as $crate::tables::Scope>::TABLE);
            const SECRET: bool = <Self as $crate::tables::Scope>::HOLDS_SECRET;

            fn decode_with<'i, __M: $crate::fields::MakeOctets<'i, 'a>>(octets: &'i [u8]) -> Option<Self> {
                $crate::tables::decode_scope::<__M, Self>(octets).ok()
            }

            fn encode(&self, out: &mut $crate::__alloc::vec::Vec<u8>) -> core::result::Result<(), <$proto as $crate::tables::Protocol>::Error> {
                $crate::tables::encode_scope(self, out)
            }

            fn encoded_len(&self) -> usize {
                $crate::tables::Scope::encoded_len(self)
            }

            // Decode in place, because the struct is large.
            fn decode_into<'i, __M: $crate::fields::MakeOctets<'i, 'a>>(slot: &mut Option<Self>, octets: &'i [u8]) -> bool {
                let scope = slot.insert(Self::default());
                if $crate::tables::decode_scope_sized::<__M, Self>(scope, octets, false).is_err() {
                    *slot = None;
                    return false;
                }
                true
            }

            fn decode_push<'i, __M: $crate::fields::MakeOctets<'i, 'a>>(list: &mut impl $crate::tables::Entries<Self>, octets: &'i [u8]) -> bool {
                $crate::tables::FieldValues::add(list, Self::default());
                let last = list.len() - 1;
                if $crate::tables::decode_scope_sized::<__M, Self>(&mut list[last], octets, false).is_err() {
                    list.pop();
                    return false;
                }
                true
            }

            fn heap_size(&self) -> usize {
                $crate::tables::Scope::heap_size(self)
            }

            fn check_in(
                &self,
                path: &$crate::fields::Path<'_>,
                context: <$proto as $crate::tables::Checking>::Context,
                found: &mut $crate::__alloc::vec::Vec<<$proto as $crate::tables::Checking>::Deviation>,
            ) {
                $crate::tables::check_scope(self, path, context, found);
            }

            // An empty grouped IE decodes as absent.
            fn is_plain(&self) -> bool {
                $crate::tables::Scope::is_plain(self) && !$crate::tables::Scope::is_empty(self)
            }

            // Checks against all interfaces of the table, as the receiver of a
            // response.
            fn check(&self, path: &$crate::fields::Path<'_>, found: &mut $crate::__alloc::vec::Vec<<$proto as $crate::tables::Checking>::Deviation>) {
                let interfaces = <Self as $crate::tables::Scope>::TABLE.interfaces();
                let context = <$proto as $crate::tables::Checking>::context(interfaces);
                let read = $crate::tables::as_read(self, path, context, found);
                $crate::tables::check_scope(read.as_ref().unwrap_or(self), path, context, found);
            }
        }

        $crate::__if_tree! { $tree {
            impl $crate::tree::Tree for $ty<'_> {
                const NAME: &'static str = <$ty<'_> as $crate::tables::IeType>::TYPE_NAME;

                fn to_tree(&self) -> $crate::tree::Value {
                    $crate::tables::scope_to_tree(self)
                }

                fn from_tree(
                    value: &$crate::tree::Value,
                    reading: &mut $crate::tree::Reading,
                ) -> core::result::Result<Self, $crate::tree::Refused> {
                    $crate::tables::scope_from_tree(value, reading)
                }
            }
        } }
    };
    (@kind $fam:tt message $ty:ident) => {};

    // The documentation of a field. The roles of a row can differ in their presence.
    (@row_doc $row:literal $p:ident []) => { concat!("The ", $row, " IE, ", $crate::__table!(@presence_word $p), ".") };
    (@row_doc $row:literal $p:ident [*]) => { concat!("The ", $row, " IEs, ", $crate::__table!(@presence_word $p), ".") };
    (@row_doc $row:literal $p:ident [* $max:literal]) => { concat!("The ", $row, " IEs, ", $crate::__table!(@presence_word $p), ", ", $max, " at most.") };
    (@row_doc $row:literal $p:ident [] $roles:tt) => { concat!("The ", $row, " IE.") };
    (@row_doc $row:literal $p:ident $repeat:tt $roles:tt) => { concat!("The ", $row, " IEs.") };
    (@presence_word M) => { "mandatory" };
    (@presence_word C) => { "conditional" };
    (@presence_word Cb) => { "conditional" };
    (@presence_word CO) => { "conditional-optional" };
    (@presence_word $other:ident) => { "optional" };

    // Constructors. `@new` collects the arguments: it takes the mandatory rows
    // one by one, and `$pick` drops those that the interface lacks.
    (@ctors [] $ty:ident { $($rows:tt)* }) => {
        $crate::__table!(@new * new $ty ["Creates a value from the mandatory IEs."] [] [] $($rows)*);
    };
    (@ctors [$($by:ident)+] $ty:ident $rows:tt) => {
        $( $crate::__table!(@by ($) $by $ty $rows); )+
    };
    (@by ($d:tt) $by:ident $ty:ident { $($rows:tt)* }) => { $crate::fields::__pastey::paste! {
        const _: () = {
            // Compares the names of interfaces, which only a macro that has the
            // name as a token can do.
            #[allow(unused_macros)]
            macro_rules! pick {
                ([$by $d($d other:ident)*] { $d($d yes:tt)* } $d no:tt) => { $d($d yes)* };
                ([$d first:ident $d($d other:ident)*] $d yes:tt $d no:tt) => { pick!([$d($d other)*] $d yes $d no); };
                ([] $d yes:tt { $d($d no:tt)* }) => { $d($d no)* };
            }
            $crate::__table!(@new pick [<new_ $by:lower>] $ty [concat!("Creates a value from the mandatory IEs on ", stringify!($by), ".")] [] [] $($rows)*);
        };
    } };
    (@new $pick:tt $name:ident $ty:ident [$($doc:tt)*] [$($arg:tt)*] [$( ($f:ident [$($m:tt)*] ($ft:ty)) )*]) => {
        impl<'a> $ty<'a> {
            #[doc = $($doc)*]
            #[allow(clippy::too_many_arguments)]
            pub fn $name($( $f: $crate::__table!(@argument [$($m)*] $ft) ),*) -> Self {
                #[allow(unused_mut)]
                let mut scope = Self::default();
                $( $crate::__table!(@put [$($m)*] $ft, scope.$f, $f); )*
                scope
            }
        }
    };
    (@new $pick:tt $name:ident $ty:ident $doc:tt $args:tt $set:tt $field:ident : $row:literal M $(* $($max:literal)?)? $vty:ident $(<$vlt:lifetime>)? [$($interfaces:tt)*] , $($rest:tt)*) => {
        $crate::__table!(@pick $pick [$($interfaces)*] $name $ty $doc $args $set ($field [$(* $($max)?)?] ($vty $(<$vlt>)?)) $($rest)*);
    };
    (@new $pick:tt $name:ident $ty:ident $doc:tt $args:tt $set:tt $field:ident : $row:literal $p:ident $(* $($max:literal)?)? $vty:ident $(<$vlt:lifetime>)? [$($interfaces:tt)*] , $($rest:tt)*) => {
        $crate::__table!(@new $pick $name $ty $doc $args $set $($rest)*);
    };
    (@pick $pick:ident [[$($interface:ident)*]] $name:ident $ty:ident $doc:tt $args:tt $set:tt $row:tt $($rest:tt)*) => {
        $pick!([$($interface)*] {
            $crate::__table!(@add $pick $name $ty $doc $args $set $row $($rest)*);
        } {
            $crate::__table!(@new $pick $name $ty $doc $args $set $($rest)*);
        });
    };
    (@pick $pick:tt $interfaces:tt $($rest:tt)*) => { $crate::__table!(@add $pick $($rest)*); };
    (@add $pick:tt $name:ident $ty:ident $doc:tt $args:tt [$($set:tt)*] $row:tt $($rest:tt)*) => {
        $crate::__table!(@new $pick $name $ty $doc $args [$($set)* $row] $($rest)*);
    };

    (@required $p:ident [] ($vty:ty) [$($key:tt)*] $row:literal $field:ident) => {
        #[doc = concat!("Returns the ", $row, ".")]
        ///
        /// Fails if it is absent, has length 0 or does not decode.
        #[inline]
        pub fn $field(&self) -> core::result::Result<<$vty as $crate::fields::Read>::Value<'_>, $crate::tables::Missing> {
            match $crate::tables::FieldValues::<$vty>::first(&self.$field) {
                Some(value) => Ok($crate::fields::Read::read(value)),
                None => Err($crate::tables::missing(self, $crate::__table!(@key $($key)*), $row, $crate::__table!(@mandatory $p))),
            }
        }
    };
    (@required $p:ident [* $($max:literal)?] ($vty:ty) [$($key:tt)*] $row:literal $field:ident) => {
        #[doc = concat!("Returns the ", $row, " IEs, without those that have length 0 or do not decode.")]
        ///
        /// Fails if there is none.
        #[inline]
        pub fn $field(&self) -> core::result::Result<&[$vty], $crate::tables::Missing> {
            match $crate::tables::FieldValues::<$vty>::values(&self.$field) {
                [] => Err($crate::tables::missing(self, $crate::__table!(@key $($key)*), $row, $crate::__table!(@mandatory $p))),
                values => Ok(values),
            }
        }
    };
    (@mandatory M) => { true };
    (@mandatory $p:ident) => { false };
    // A new value replaces the IEs of its type that are kept as octets, because a
    // receiver reads the first IE.
    (@replaced [] $scope:expr, $key:expr) => { $crate::tables::remove_kept(&mut $scope, $key, false); };
    (@replaced [* $($max:literal)?] $scope:expr, $key:expr) => {};
    (@setter [] ($vty:ty) [$($key:tt)*] $row:literal $set:ident $push:ident $field:ident) => {
        #[doc = concat!("Sets the ", $row, " IE.")]
        pub fn $set(&mut self, value: impl Into<$vty>) -> &mut Self {
            $crate::tables::FieldValues::<$vty>::add(&mut self.$field, value.into());
            $crate::tables::remove_kept(self, $crate::__table!(@key $($key)*), false);
            self
        }
    };
    (@setter [* $($max:literal)?] ($vty:ty) $key:tt $row:literal $set:ident $push:ident $field:ident) => {
        #[doc = concat!("Appends one ", $row, " IE.")]
        pub fn $push(&mut self, value: impl Into<$vty>) -> &mut Self {
            $crate::tables::FieldValues::<$vty>::add(&mut self.$field, value.into());
            self
        }
    };
    (@argument [] $t:ty) => { impl Into<$t> };
    (@argument [* $($max:literal)?] $t:ty) => { impl IntoIterator<Item = $t> };
    (@put [] $t:ty, $field:expr, $value:ident) => {
        $crate::tables::FieldValues::<$t>::add(&mut $field, $value.into())
    };
    (@put [* $($max:literal)?] $t:ty, $field:expr, $value:ident) => {
        for value in $value {
            $crate::tables::FieldValues::<$t>::add(&mut $field, value);
        }
    };
}

/// Writes the bit set of the interfaces of a protocol.
///
/// Each name becomes a constant, in the order of the list. The type in
/// parentheses holds the bits, one for each interface.
///
/// ```
/// oxirush_utils::interfaces! {
///     /// The interfaces of the protocol.
///     pub struct Interfaces(u8) {
///         /// Between the client and the server.
///         A,
///         /// Between two servers.
///         B,
///     }
/// }
///
/// let both = Interfaces::A | Interfaces::B;
/// assert_eq!(both, Interfaces::ALL);
/// assert!(both.has(Interfaces::A));
/// assert_eq!(Interfaces::from_bits(0b10), Some(Interfaces::B));
/// ```
#[macro_export]
macro_rules! interfaces {
    (
        $(#[$meta:meta])*
        $vis:vis struct $ty:ident($bits:ty) { $( $(#[$one:meta])* $name:ident ),+ $(,)? }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $vis struct $ty($bits);

        impl $ty {
            $crate::__interfaces!(@bits 0; $($(#[$one])* $name,)+);
            /// All interfaces.
            pub const ALL: Self = Self(0 $( | Self::$name.0 )+);

            /// Creates a set from its bits: 1 is the first interface, 2 the
            /// second and 4 the third.
            ///
            /// Returns `None` if no bit is set, or one that is no interface.
            pub const fn from_bits(bits: $bits) -> Option<Self> {
                match bits != 0 && bits & !Self::ALL.0 == 0 {
                    true => Some(Self(bits)),
                    false => None,
                }
            }

            /// Returns the bits of the set.
            pub const fn bits(self) -> $bits {
                self.0
            }

            /// Returns `true` if the sets have an interface in common.
            pub const fn has(self, other: Self) -> bool {
                self.0 & other.0 != 0
            }

            /// Returns the union of the sets.
            pub const fn with(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }
        }

        impl core::ops::BitOr for $ty {
            type Output = Self;
            fn bitor(self, other: Self) -> Self {
                self.with(other)
            }
        }

        impl $crate::tables::Interfaces for $ty {
            const NONE: Self = Self(0);
            const ALL: Self = Self::ALL;
            #[inline]
            fn has(self, other: Self) -> bool {
                self.0 & other.0 != 0
            }
            #[inline]
            fn covers(self, other: Self) -> bool {
                self.0 & other.0 == other.0
            }
            #[inline]
            fn union(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }
            #[inline]
            fn each(self) -> impl Iterator<Item = Self> {
                const COUNT: u32 = [$(stringify!($name)),+].len() as u32;
                (0..COUNT)
                    .map(|bit| Self(1 << bit))
                    .filter(move |one| self.0 & one.0 != 0)
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __interfaces {
    (@bits $bit:expr;) => {};
    (@bits $bit:expr; $(#[$meta:meta])* $name:ident, $($rest:tt)*) => {
        $(#[$meta])*
        pub const $name: Self = Self(1 << ($bit));
        $crate::__interfaces!(@bits $bit + 1; $($rest)*);
    };
}

/// Writes the list of IE types of a protocol.
///
/// See the [module](crate::tables) for a complete protocol.
///
/// ```text
/// ies! {
///     protocol: Demo, tree: true;
///     1 "Name" variable "Clause 7.1" => Name<'a>;
///     2 "Session" grouped "Table 7-2" => Session<'a>;
///     4 "Lifetime" fixed(2) "Clause 7.3" => Lifetime;
///     9 "Reserved" extendable "Clause 7.4";
/// }
/// ```
///
/// The parts of a line, in this order:
///
/// | Part | Meaning |
/// |------|---------|
/// | `1 "Name"` | The number and the name. The lines are sorted by number |
/// | `fixed`, `variable`, `extendable`, `grouped` | The [form](crate::tables::Form) |
/// | `(2)` | Optional: the number of fixed octets. A check reports a `fixed` value of another size |
/// | `"Clause 7.1"` | The clause or the table that defines the IE |
/// | `=> Name<'a>` | The type of the value. Without it, the IE is kept as octets |
///
/// A grouped IE can have several types, one for each kind of parent:
/// `=> Session<'a>, SessionInUpdate<'a>`.
///
/// A manual `tree::Tree` implementation cannot return a list or an object
/// with the member `octets`. A list represents several IEs. The `octets`
/// member holds the raw bytes of one IE.
///
///
/// `protocol` and `tree` are the same as in [`table!`](crate::table).
///
/// The macro writes `IE_TYPES`, and implements
/// [`Registry`](crate::tables::Registry) for the protocol and
/// [`IeType`](crate::tables::IeType) for the types.
#[macro_export]
macro_rules! ies {
    (protocol: $proto:ty, tree: $tree:tt; $( $num:literal $name:literal $form:ident $(($fixed:literal))? $clause:literal $(=> $($ty:ident $(<$tlt:lifetime>)?),+)? ; )*) => {
        /// All IE types, sorted by number.
        pub static IE_TYPES: &[$crate::tables::IeTypeInfo<$proto>] = {
            #[allow(unused_imports)]
            use $crate::tables::Codec as _;
            &[
                $( $crate::tables::IeTypeInfo::<$proto> {
                    ie_type: $num,
                    name: $name,
                    form: $crate::__ies!(@form $form),
                    fixed: $crate::__ies!(@fixed $($fixed)?),
                    clause: $clause,
                    secret: $crate::__ies!(@secret $form $($($ty),+)?),
                    members: $crate::__ies!(@members $form $($($ty),+)?),
                    scalar: $crate::fields::one($crate::__ies!(@fields $form $($($ty),+)?)),
                    tables: $crate::__ies!(@tables $form $($($ty),+)?),
                }, )*
            ]
        };

        const _: () = {
            const NUMBERS: &[u16] = &[$($num),*];
            let mut at = 1;
            while at < NUMBERS.len() {
                assert!(NUMBERS[at - 1] < NUMBERS[at], "the IE types are not sorted by number");
                at += 1;
            }

            // The place in `IE_TYPES` of each number.
            static PLACES: [u16; $crate::tables::places_len(NUMBERS)] = $crate::tables::places(NUMBERS);

            impl $crate::tables::Registry for $proto {
                fn ie_types() -> &'static [$crate::tables::IeTypeInfo<$proto>] {
                    IE_TYPES
                }

                #[inline]
                fn ie_type_info(ie_type: u16) -> Option<&'static $crate::tables::IeTypeInfo<$proto>> {
                    $crate::tables::info_at(IE_TYPES, &PLACES, ie_type)
                }
            }
        };

        /// Returns the names and the layout of the fields of an IE type.
        ///
        /// This is for a test that compares the crate with the specification.
        #[doc(hidden)]
        pub fn ie_type_layout(ie_type: u16) -> (&'static [&'static str], Option<&'static $crate::fields::Layout>) {
            #[allow(unused_imports)]
            use $crate::tables::Codec as _;
            match ie_type {
                $( $num => ($crate::__ies!(@fields $form $($($ty),+)?), $crate::__ies!(@layout $form $($($ty),+)?)), )*
                _ => (&[], None),
            }
        }
        $( $crate::__ies!(@impls $num $name [$crate::__ies!(@length $form $(($fixed))?)] $($($ty $(<$tlt>)?),+)?); )*

        $crate::__if_tree! { $tree {
            const _: () = {
                #[allow(unused_imports)]
                use $crate::tables::Codec as _;
                $( $crate::tables::check_members($crate::__ies!(@members $form $($($ty),+)?)); )*
            };
            impl $crate::tables::RegistryTree for $proto {
                fn takes_of(ie_type: u16) -> Option<&'static $crate::tree::Takes> {
                    #[allow(unused_imports)]
                    use $crate::tables::Codec as _;
                    match ie_type {
                        $( $num => $crate::__ies!(@takes $form $($($ty),+)?), )*
                        _ => None,
                    }
                }
                fn value_tree(
                    ie_type: u16,
                    table: Option<&'static $crate::tables::Table<$proto>>,
                    octets: &[u8],
                ) -> Option<$crate::tree::Value> {
                    match ie_type {
                        $( $num => $crate::__ies!(@value_tree $form table octets $($($ty),+)?), )*
                        _ => None,
                    }
                }
            }
        } }
    };
    (protocol: $proto:ty; $($rest:tt)*) => { $crate::__no_tree_option!(); };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __ies {
    (@impls $num:literal $name:literal [$fixed:expr] $($ty:ident $(<$tlt:lifetime>)?),*) => {
        $(
            impl $(<$tlt>)? $crate::tables::IeType for $ty $(<$tlt>)? {
                const IE_TYPE: u16 = $num;
                const TYPE_NAME: &'static str = $name;
                const FIXED: Option<u16> = $fixed;
            }
        )*
    };
    (@form fixed) => { $crate::tables::Form::Fixed };
    (@form variable) => { $crate::tables::Form::Variable };
    (@form extendable) => { $crate::tables::Form::Extendable };
    (@form grouped) => { $crate::tables::Form::Grouped };
    (@fixed) => { None };
    (@fixed $fixed:literal) => { Some($fixed) };
    (@length fixed ($fixed:literal)) => { Some($fixed) };
    (@length $form:ident $(($fixed:literal))?) => { None };
    (@fields $form:ident) => { &[] };
    (@fields grouped $($ty:ident),+) => { &[] };
    (@fields $form:ident $ty:ident) => { $ty::FIELDS };
    (@takes $form:ident) => { None };
    (@takes grouped $($ty:ident),+) => { None };
    (@takes $form:ident $ty:ident) => { Some($ty::TAKES) };
    (@value_tree $form:ident $table:ident $octets:ident) => { None };
    (@value_tree grouped $table:ident $octets:ident $($ty:ident),+) => {{
        $(
            if $table.is_none_or(|table| core::ptr::eq(table, <$ty as $crate::tables::Scope>::TABLE)) {
                return <$ty as $crate::tables::Codec>::decode($octets).map(|value| $crate::tree::Tree::to_tree(&value));
            }
        )+
        None
    }};
    (@value_tree $form:ident $table:ident $octets:ident $ty:ident) => {
        match $table {
            Some(_) => None,
            None => <$ty as $crate::tables::Codec>::decode($octets).map(|value| $crate::tree::Tree::to_tree(&value)),
        }
    };
    (@secret $form:ident) => { false };
    (@secret $form:ident $($ty:ident),+) => { false $(|| <$ty as $crate::tables::Codec>::SECRET)+ };
    (@members $form:ident) => { &[] };
    (@members grouped $($ty:ident),+) => { &[] };
    (@members $form:ident $ty:ident) => { $ty::MEMBERS };
    (@layout $form:ident) => { None };
    (@layout grouped $($ty:ident),+) => { None };
    (@layout $form:ident $ty:ident) => { $ty::LAYOUT };
    (@tables grouped $($ty:ident),+) => { &[$(<$ty as $crate::tables::Scope>::TABLE),+] };
    (@tables $form:ident $($ty:ident),*) => { &[] };
}

/// Writes the body of a message: an enum of all messages of a protocol.
///
/// See the [module](crate::tables) for a complete protocol.
///
/// ```text
/// messages! {
///     protocol: Demo, tree: true;
///     1 SessionRequest,
///     2 SessionResponse [A B],
/// }
/// ```
///
/// Each line has the number of the message type, the struct written by
/// [`table!`](crate::table), and optionally the interfaces that use the
/// message. `protocol` and `tree` are the same as in `table!`.
///
/// The module that calls the macro has a public `Message<'a>` struct with a field
/// `body: Body<'a>`, next to the header of the protocol.
///
/// The macro writes these public items:
///
/// | Item | Use |
/// |------|-----|
/// | `Body<'a>` | An enum with a variant for each message, which holds a `Box`, and `Other` for an unknown type. `SessionRequest` converts into it |
/// | `message.body::<SessionRequest>()`, `message.body_mut::<SessionRequest>()` | Return the message if it has this type, or [`WrongMessage`](crate::message::WrongMessage). Each struct implements [`MessageBody`](crate::message::MessageBody) |
/// | `message_type()`, `name()`, `table()` | Methods of `Body` that describe its type |
/// | `MESSAGE_TYPES` | The [`MessageTypeInfo`](crate::tables::MessageTypeInfo) of each message |
///
/// Call these `pub(crate)` methods of `Body` to write yours for `Message`:
///
/// | Method | Use |
/// |--------|-----|
/// | `decode::<M>(message_type, octets)` | Decodes the IEs. `M` is [`Borrowing`](crate::fields::Borrowing) or [`Copying`](crate::fields::Copying) |
/// | `encode(&mut out)`, `encoded_len()` | Encode the IEs, and return their size |
/// | `check(context)` | Returns everything that is wrong with the IEs |
/// | `ies_tree()` | Returns the tree of the IEs |
/// | `from_ies_tree(kind, value, reading)` | Reads the IEs from a tree. `kind` is `Ok(index)` in `MESSAGE_TYPES`, or `Err(number)` for an unknown type |
/// | `heap_size()` | Returns the size of the lists and boxes of the IEs, without the octets that the values own |
#[macro_export]
macro_rules! messages {
    (protocol: $proto:ty, tree: $tree:tt; $( $code:literal $ty:ident $([$($interface:ident)*])? ),* $(,)?) => { $crate::fields::__pastey::paste! {
        /// All message types.
        pub static MESSAGE_TYPES: &[$crate::tables::MessageTypeInfo<$proto>] = &[$(
            $crate::tables::MessageTypeInfo {
                message_type: $code,
                interfaces: $crate::__table!(@interfaces $proto, [$([$($interface)*])?]),
                table: <$ty as $crate::tables::Scope>::TABLE,
            },
        )*];

        $( const _: () = $crate::tables::check_number($code, <$ty as $crate::tables::Scope>::TABLE.code); )*

        impl $crate::tables::Messages for $proto {
            fn message_types() -> &'static [$crate::tables::MessageTypeInfo<$proto>] {
                MESSAGE_TYPES
            }
        }

        /// The IEs of a message, with one variant per message type.
        #[derive(Clone, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum Body<'a> {
            $(
                #[doc = concat!("Message type ", stringify!($code), ".")]
                $ty($crate::__alloc::boxed::Box<$ty<'a>>),
            )*
            /// A message of an unknown type.
            Other {
                /// The message type.
                message_type: u8,
                /// The octets after the header.
                octets: $crate::fields::Octets<'a>,
            },
        }

        impl core::fmt::Debug for Body<'_> {
            /// Writes only the size of an unknown message, which can have a secret.
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self {
                    $( Self::$ty(body) => f.debug_tuple(stringify!($ty)).field(body).finish(), )*
                    Self::Other { message_type, octets } => f
                        .debug_struct("Other")
                        .field("message_type", message_type)
                        .field("octets", &format_args!("{} octets", octets.len()))
                        .finish(),
                }
            }
        }

        $(
            impl<'a> From<$ty<'a>> for Body<'a> {
                fn from(body: $ty<'a>) -> Self {
                    Self::$ty($crate::__alloc::boxed::Box::new(body))
                }
            }
        )*

        impl $crate::fields::IntoOwned for Body<'_> {
            type Owned = Body<'static>;
            fn into_owned(self) -> Body<'static> {
                match self {
                    $( Self::$ty(body) => Body::$ty($crate::fields::IntoOwned::into_owned(body)), )*
                    Self::Other { message_type, octets } => Body::Other { message_type, octets: octets.into_owned() },
                }
            }
        }

        /// A [`Body`] that owns its octets, for a struct that keeps it.
        pub type OwnedBody = Body<'static>;

        $(
            impl<'a> $crate::message::MessageBody for $ty<'a> {
                type Message = Message<'a>;
                type MessageType = u8;
                const MESSAGE_TYPE: u8 = $code;
                const NAME: &'static str = <$ty<'_> as $crate::tables::Scope<'_>>::TABLE.name;

                #[inline]
                fn __of(message: &Self::Message) -> Option<&Self> {
                    match &message.body {
                        Body::$ty(body) => Some(body),
                        _ => None,
                    }
                }

                #[inline]
                fn __of_mut(message: &mut Self::Message) -> Option<&mut Self> {
                    match &mut message.body {
                        Body::$ty(body) => Some(body),
                        _ => None,
                    }
                }
            }
        )*

        impl Message<'_> {
            /// Returns the message of type `T`.
            ///
            /// # Errors
            ///
            /// It is another message.
            #[inline]
            pub fn body<T: $crate::message::MessageBody<Message = Self>>(&self) -> core::result::Result<&T, $crate::message::WrongMessage> {
                T::__of(self).ok_or($crate::message::WrongMessage {
                    expected: T::NAME,
                    found: self.body.name(),
                })
            }

            /// Returns the message of type `T`, to change it.
            ///
            /// # Errors
            ///
            /// It is another message.
            #[inline]
            pub fn body_mut<T: $crate::message::MessageBody<Message = Self>>(&mut self) -> core::result::Result<&mut T, $crate::message::WrongMessage> {
                let found = self.body.name();
                T::__of_mut(self).ok_or($crate::message::WrongMessage {
                    expected: T::NAME,
                    found,
                })
            }
        }

        #[allow(dead_code)]
        impl<'a> Body<'a> {
            /// Copies the borrowed octets and returns a `Body<'static>`.
            #[doc(alias("to_owned", "owned", "keep"))]
            pub fn into_owned(self) -> Body<'static> {
                $crate::fields::IntoOwned::into_owned(self)
            }

            /// Returns the message type.
            pub fn message_type(&self) -> u8 {
                match self {
                    $( Self::$ty(_) => $code, )*
                    Self::Other { message_type, .. } => *message_type,
                }
            }

            /// Returns the table, or `None` for an unknown message type.
            pub fn table(&self) -> Option<&'static $crate::tables::Table<$proto>> {
                match self {
                    $( Self::$ty(_) => Some(<$ty as $crate::tables::Scope>::TABLE), )*
                    Self::Other { .. } => None,
                }
            }

            /// Returns the name of the message, or `None` for an unknown
            /// message type.
            pub fn name(&self) -> Option<&'static str> {
                self.table().map(|table| table.name)
            }

            pub(crate) fn decode<'i, __M: $crate::fields::MakeOctets<'i, 'a>>(message_type: u8, octets: &'i [u8]) -> core::result::Result<Self, $crate::tables::IeFault<<$proto as $crate::tables::Protocol>::Key>> {
                Ok(match message_type {
                    $( $code => {
                        // Decode in place, because the struct is large.
                        let mut body = $crate::__alloc::boxed::Box::<$ty<'a>>::default();
                        $crate::tables::decode_scope_sized::<__M, _>(&mut *body, octets, true)?;
                        Self::$ty(body)
                    } )*
                    other => Self::Other { message_type: other, octets: __M::octets(octets) },
                })
            }

            pub(crate) fn encode(&self, out: &mut $crate::__alloc::vec::Vec<u8>) -> core::result::Result<(), <$proto as $crate::tables::Protocol>::Error> {
                match self {
                    $( Self::$ty(body) => $crate::tables::encode_scope(&**body, out), )*
                    Self::Other { octets, .. } => {
                        out.extend_from_slice(octets);
                        Ok(())
                    }
                }
            }

            pub(crate) fn encoded_len(&self) -> usize {
                match self {
                    $( Self::$ty(body) => $crate::tables::Scope::encoded_len(&**body), )*
                    Self::Other { octets, .. } => octets.len(),
                }
            }

            pub(crate) fn heap_size(&self) -> usize {
                match self {
                    $( Self::$ty(body) => core::mem::size_of::<$ty<'_>>() + $crate::tables::Scope::heap_size(&**body), )*
                    Self::Other { .. } => 0,
                }
            }

            // Checks the message as a receiver reads it.
            pub(crate) fn check(&self, context: <$proto as $crate::tables::Checking>::Context) -> $crate::__alloc::vec::Vec<<$proto as $crate::tables::Checking>::Deviation> {
                let mut found = $crate::__alloc::vec::Vec::new();
                let read = self.as_read(context, &mut found);
                read.as_ref().unwrap_or(self).check_read(context, &mut found);
                found
            }

            // The message as a receiver reads it, if that is another.
            pub(crate) fn as_read(
                &self,
                context: <$proto as $crate::tables::Checking>::Context,
                found: &mut $crate::__alloc::vec::Vec<<$proto as $crate::tables::Checking>::Deviation>,
            ) -> Option<Self> {
                let path = $crate::fields::Path::Root(<$proto as $crate::tables::Protocol>::ROOT);
                match self {
                    $( Self::$ty(body) => $crate::tables::as_read(&**body, &path, context, found).map(Self::from), )*
                    Self::Other { .. } => None,
                }
            }

            pub(crate) fn check_read(
                &self,
                context: <$proto as $crate::tables::Checking>::Context,
                found: &mut $crate::__alloc::vec::Vec<<$proto as $crate::tables::Checking>::Deviation>,
            ) {
                let path = $crate::fields::Path::Root(<$proto as $crate::tables::Protocol>::ROOT);
                match self {
                    $( Self::$ty(body) => $crate::tables::check_scope(&**body, &path, context, found), )*
                    Self::Other { message_type, .. } => {
                        found.extend(<$proto as $crate::tables::Checking>::unknown_message(*message_type));
                    }
                }
            }
        }

        $crate::__if_tree! { $tree {
            #[allow(dead_code)]
            impl Body<'_> {
                pub(crate) fn names() -> [&'static str; [$($code),*].len()] {
                    [$( <$ty as $crate::tables::Scope>::TABLE.name ),*]
                }

                pub(crate) fn ies_tree(&self) -> $crate::tree::Value {
                    match self {
                        $( Self::$ty(body) => $crate::tables::scope_to_tree(&**body), )*
                        Self::Other { octets, .. } => $crate::tree::alternative("octets", $crate::tree::octets(octets)),
                    }
                }

                // `kind` is an index into `names()`, or the number of an
                // unknown type.
                pub(crate) fn from_ies_tree(
                    kind: core::result::Result<usize, u8>,
                    value: &$crate::tree::Value,
                    reading: &mut $crate::tree::Reading,
                ) -> core::result::Result<Self, $crate::tree::Refused> {
                    const CODES: &[u8] = &[$($code),*];
                    let code = match kind {
                        Ok(position) => CODES[position],
                        Err(code) => code,
                    };
                    Ok(match code {
                        $( $code => Self::$ty($crate::__alloc::boxed::Box::new($crate::tables::scope_from_tree(value, reading)?)), )*
                        other => {
                            // An unknown message can have a secret.
                            let octets = reading.secret(|reading| {
                                let (_, octets) = reading.alternative(value, &["octets"])?;
                                reading.within("octets", octets, |value, reading| reading.octets(value))
                            })?;
                            Self::Other { message_type: other, octets: octets.into() }
                        }
                    })
                }
            }
        } }
    }};
    (protocol: $proto:ty; $($rest:tt)*) => { $crate::__no_tree_option!(); };
}
