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

//! The macros that write the messages and grouped IEs of a protocol.

/// Writes a message or a grouped IE from its table.
///
/// A row has this form:
///
/// ```text
/// field: "Name" P Type [Interfaces]
/// field: "Name" P Type Instance [Interfaces]
/// ```
///
/// `P` is a presence of the protocol, such as `M` (mandatory) or `O`
/// (optional). These forms add to a row:
///
/// | Form | Meaning |
/// |------|---------|
/// | `P*` | Any number of IEs |
/// | `P*N` | Up to `N` IEs |
/// | `Cb`, `Ob` | `C` or `O`, with the value in a `Box` |
/// | `roles` | Several rows of the specification share this field |
/// | `absent(\|scope\| condition)` | A check reports the IE if the condition holds |
/// | `if \|scope\| condition` | A check reports a missing IE if the condition holds |
///
/// A list is a [`List`](crate::fields::List) if its type has no lifetime, and a
/// `Vec` otherwise.
///
/// These forms add to a table:
///
/// | Form | Meaning |
/// |------|---------|
/// | `@ function;` at the start | A function that checks conditions on the parent |
/// | `by [Interfaces]` after the number | One constructor per interface, instead of `new()` |
///
/// The macro writes the struct, `new()` with the mandatory IEs, a `with_`
/// builder for each row, the codec, the checks and the tree.
///
/// The first argument names the protocol, its modules and its error type:
/// `{proto: P, table: m, ie: m, check: m, paths: m, error: E, ctors: c}`. A
/// protocol crate wraps the macro to pass it.
// `crate` in the expansion is the protocol's crate.
#[allow(clippy::crate_in_macro_def)]
#[macro_export]
macro_rules! table {
    // `by`: one constructor per interface and no `new()`.
    (
        $fam:tt
        $(#[$meta:meta])*
        $kind:ident $ty:ident = $code:literal, $name:literal, $id:literal by [$($by:ident)*] { $($rows:tt)* }
    ) => {
        $crate::table!(@table $fam [$($by)*] $(#[$meta])* $kind $ty = $code, $name, $id { $($rows)* });
    };
    (
        $fam:tt
        $(#[$meta:meta])*
        $kind:ident $ty:ident = $code:literal, $name:literal, $id:literal { $($rows:tt)* }
    ) => {
        $crate::table!(@table $fam [] $(#[$meta])* $kind $ty = $code, $name, $id { $($rows)* });
    };
    (@table {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} [$($by:ident)*]
        $(#[$meta:meta])*
        $kind:ident $ty:ident = $code:literal, $name:literal, $id:literal {
            $(@ $across:path ;)?
            $( $field:ident : $row:literal $p:ident $(* $($max:literal)?)? $vty:ident $(<$vlt:lifetime>)? $($instance:literal)?
                [$($interface:ident)*] $(roles [$($role:literal $rp:ident $(* $($rmax:literal)?)? [$($ri:ident)*]),*])?
                $(absent(|$ascope:ident| $absent:expr))? $(if |$scope:ident| $condition:expr)? , )*
        }
    ) => { $crate::fields::__pastey::paste! {
        $(#[$meta])*
        #[derive(Debug, Clone, Default, PartialEq, Eq)]
        pub struct $ty<'a> {
            $(
                #[doc = concat!("The ", $row, " IE.")]
                pub $field: $crate::table!(@field {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$(* $($max)?)?] $p ($vty $(<$vlt>)?) [$($vlt)?]),
            )*
            /// IEs kept as octets: unknown, malformed or repeated too often.
            pub raw: $crate::__alloc::vec::Vec<crate::$im::RawIe<'a>>,
            /// The original order of the IEs. Empty if it is that of the table.
            pub order: $crate::__alloc::vec::Vec<crate::$im::Placed>,
        }

        const _: () = assert!(
            <[&str]>::len(&[$($row),*]) < crate::$tm::MAX_ROWS,
            "a table of more rows than the encoder counts"
        );
        // The field must have room for the IEs of all its roles.
        const _: () = {$(
            let roles: &[crate::$tm::Role] = $crate::table!(@roles {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $row $p [$(* $($max)?)?] [$($interface)*] $([$($role $rp [$(* $($rmax)?)?] [$($ri)*]),*])?);
            assert!(
                crate::$tm::capacity(roles) == crate::$tm::capacity(&[$crate::table!(@role {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $row $p [$(* $($max)?)?] [])]),
                concat!("the field of ", $row, " holds other than its roles")
            );
        )*};

        pub(crate) static [<$ty:snake:upper _TABLE>]: crate::$tm::Table = crate::$tm::Table {
            id: $id,
            name: $name,
            code: $code,
            constructors: crate::$tm::Interfaces(0 $(| crate::$tm::Interfaces::$by.0)*),
            rows: &[$(
                crate::$tm::Row {
                    name: $row,
                    ie_type: $crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?),
                    roles: $crate::table!(@roles {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $row $p [$(* $($max)?)?] [$($interface)*] $([$($role $rp [$(* $($rmax)?)?] [$($ri)*]),*])?),
                    content: <$vty as crate::$tm::Content>::TABLE,
                    checked: $crate::table!(@checked {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $($scope)? $($ascope)?),
                },
            )*],
        };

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
            #[doc = concat!("Copies the borrowed octets and returns a `", stringify!($ty), "<'static>`.")]
            #[doc(alias("to_owned", "owned", "keep"))]
            pub fn into_owned(self) -> $ty<'static> {
                $crate::fields::IntoOwned::into_owned(self)
            }
        }

        #[doc = concat!("A [`", stringify!($ty), "`] that owns its octets, for a struct that keeps it.")]
        pub type [<Owned $ty>] = $ty<'static>;

        impl<'a> $ty<'a> {
            /// Returns the table.
            pub fn table() -> &'static crate::$tm::Table {
                &[<$ty:snake:upper _TABLE>]
            }

            $(
                #[doc = concat!("Adds the ", $row, " IE and returns `self`.")]
                pub fn [<with_ $field>](mut self, value: $vty $(<$vlt>)?) -> Self {
                    crate::$tm::FieldValues::<$vty $(<$vlt>)?>::add(&mut self.$field, value);
                    self
                }

                $crate::table!(@setter [$(* $($max)?)?] $tm ($vty $(<$vlt>)?) $row [<set_ $field>] [<push_ $field>] $field);

                $crate::table!(@required $p [$(* $($max)?)?] $tm ($vty $(<$vlt>)?) $row $field);

                #[doc = concat!("Removes the ", $row, " IE, or all of them if it is a list.")]
                pub fn [<clear_ $field>](&mut self) -> &mut Self {
                    self.$field = Default::default();
                    self
                }
            )*
        }

        $crate::table!(@ctors {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$($by)*] $ty { $( $field : $row $p $(* $($max)?)? $vty $(<$vlt>)? [$($interface)*] , )* });

        // A table without rows leaves the arguments unused.
        #[allow(unused_variables, unused_mut, unused_assignments)]
        impl<'a> $crate::tables::Scope<'a> for $ty<'a> {
            type P = $proto;
            fn table() -> &'static crate::$tm::Table {
                &[<$ty:snake:upper _TABLE>]
            }

            // A `match` compiles to a jump table.
            #[allow(unreachable_patterns)]
            fn position(ie_type: <$proto as $crate::tables::Protocol>::Key) -> Option<usize> {
                #[allow(non_camel_case_types, dead_code)]
                enum Row { $($field),* }
                match ie_type {
                    $( $crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?) => Some(Row::$field as usize), )*
                    _ => None,
                }
            }

            const PRESIZE: bool = false $( || $crate::table!(@large {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$(* $($max)?)?] ($vty $(<$vlt>)?)) )*;

            // An empty or malformed IE is kept as octets, so do not count it.
            #[allow(unused_variables)]
            fn presize(&mut self, octets: &[u8]) {
                $( let mut [<count_ $field>] = 0usize; )*
                for (ie_type, content) in <$proto as $crate::tables::Protocol>::ies(octets).flatten() {
                    $(
                        if $crate::table!(@large {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$(* $($max)?)?] ($vty $(<$vlt>)?))
                            && ie_type == $crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?)
                        {
                            if !content.is_empty() && <$proto as $crate::tables::Protocol>::ies(content).all(|inner| inner.is_ok()) {
                                [<count_ $field>] += 1;
                            }
                            continue;
                        }
                    )*
                }
                $( $crate::table!(@reserve {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$(* $($max)?)?] self.$field, [<count_ $field>]); )*
            }

            fn place<'i, M: $crate::fields::MakeOctets<'i, 'a>>(&mut self, ie_type: <$proto as $crate::tables::Protocol>::Key, body: &'i [u8]) -> crate::$im::Placing {
                #[allow(unreachable_patterns)]
                match ie_type {
                    $( $crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?) => $crate::table!(@place {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$(* $($max)?)?] $p ($vty $(<$vlt>)?) self.$field, body), )*
                    _ => crate::$im::Placing::Unexpected,
                }
            }

            fn emit(&self, ie_type: <$proto as $crate::tables::Protocol>::Key, nth: usize, out: &mut $crate::__alloc::vec::Vec<u8>) -> Result<bool, $error> {
                $(
                    if ie_type == $crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?) {
                        return crate::$tm::emit_field::<$vty $(<$vlt>)?, _>($crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?), &self.$field, nth, out);
                    }
                )*
                Ok(false)
            }

            fn encoded_len(&self) -> usize {
                let mut length = 0;
                $( $crate::table!(@each {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$(* $($max)?)?] ($vty $(<$vlt>)?) self.$field, |value| {
                    length += 4 + crate::$im::Codec::encoded_len(value);
                }); )*
                for ie in &self.raw {
                    length += $crate::tables::Raw::encoded_len(ie);
                }
                length
            }

            fn encode_fields(&self, out: &mut $crate::__alloc::vec::Vec<u8>) -> Result<(), $error> {
                $( $crate::table!(@each {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$(* $($max)?)?] ($vty $(<$vlt>)?) self.$field, |value| {
                    crate::$im::encode_value($crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?), value, out)?;
                }); )*
                Ok(())
            }

            #[cfg(feature = "endpoint")]
            fn held(&self) -> usize {
                let mut held = self.raw.capacity() * core::mem::size_of::<crate::$im::RawIe<'_>>()
                    + self.order.capacity() * core::mem::size_of::<crate::$im::Placed>();
                $( held += $crate::table!(@held {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$(* $($max)?)?] $p ($vty $(<$vlt>)?) self.$field); )*
                held
            }

            fn count(&self, ie_type: <$proto as $crate::tables::Protocol>::Key) -> usize {
                $(
                    if ie_type == $crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?) {
                        return crate::$tm::FieldValues::<$vty $(<$vlt>)?>::values(&self.$field).len();
                    }
                )*
                0
            }

            fn clear(&mut self, ie_type: <$proto as $crate::tables::Protocol>::Key) {
                $(
                    if ie_type == $crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?) {
                        self.$field = Default::default();
                        return;
                    }
                )*
            }

            fn decodes(&self, ie_type: <$proto as $crate::tables::Protocol>::Key, octets: &[u8]) -> bool {
                $(
                    if ie_type == $crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?) {
                        return <$vty as crate::$im::Codec>::decode(octets).is_some();
                    }
                )*
                false
            }

            fn plain(&self) -> bool {
                self.raw.is_empty() $( && $crate::table!(@plain {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$(* $($max)?)?] ($vty $(<$vlt>)?) self.$field) )*
            }

            fn is_empty(&self) -> bool {
                self.raw.is_empty() $( && crate::$tm::FieldValues::<$vty $(<$vlt>)?>::values(&self.$field).is_empty() )*
            }

            fn raw(&self) -> &[crate::$im::RawIe<'a>] { &self.raw }
            fn raw_mut(&mut self) -> &mut $crate::__alloc::vec::Vec<crate::$im::RawIe<'a>> { &mut self.raw }
            fn order(&self) -> &[crate::$im::Placed] { &self.order }
            fn order_mut(&mut self) -> &mut $crate::__alloc::vec::Vec<crate::$im::Placed> { &mut self.order }
            fn reread(&self) -> Option<Self> {
                let mut octets = $crate::__alloc::vec::Vec::new();
                crate::$tm::encode_scope(self, &mut octets).ok()?;
                crate::$tm::decode_scope::<$crate::fields::Copying, $ty<'static>>(&octets).ok()
            }
        }

        // A table without rows leaves the arguments unused.
        #[allow(unused_variables, unused_mut, unused_assignments)]
        impl<'a> crate::$cm::Checked for $ty<'a> {
            fn check_values(&self, path: &crate::$cm::Path, context: crate::$cm::Context, found: &mut $crate::__alloc::vec::Vec<crate::$cm::Deviation>) {
                // Conditions must not see the rows that the interface lacks.
                const CONDITIONS: bool = false $( || $crate::table!(@checked {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $($scope)? $($ascope)?) )*;
                let mut off = 0u128;
                if CONDITIONS {
                    let (rows, mut row) = (<Self as $crate::tables::Scope>::table().rows, 0);
                    $(
                        if !crate::$tm::FieldValues::<$vty $(<$vlt>)?>::values(&self.$field).is_empty() && !rows[row].roles.iter().any(|role| $crate::tables::Interfaces::has(role.interfaces, <$proto as $crate::tables::Checking>::interfaces(context))) {
                            off |= 1 << row;
                        }
                        row += 1;
                    )*
                }
                let taken = crate::$cm::taken(self, off);
                let view: &Self = taken.as_ref().unwrap_or(self);
                let mut row = 0;
                $(
                    crate::$cm::check_field_values::<$vty $(<$vlt>)?, _, _>(
                        self, row, &self.$field, path, context, found,
                    );
                    $({
                        let $scope: &Self = view;
                        if $condition {
                            crate::$cm::condition_missing(self, row, path, context, found);
                        }
                    })?
                    $({
                        let $ascope: &Self = view;
                        if $absent {
                            crate::$cm::condition_absent(self, row, path, context, found);
                        }
                    })?
                    row += 1;
                )*
                $( $across(self, path, context, found); )?
            }
        }

        $crate::table!(@kind {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $kind $ty);

        #[cfg(feature = "tree")]
        // A table without rows leaves the arguments unused.
        #[allow(unused_variables, unused_mut, unused_assignments)]
        impl<'a> crate::$pm::TreeScope<'a> for $ty<'a> {
            fn field_tree(&self, ie_type: <$proto as $crate::tables::Protocol>::Key, nth: usize) -> Option<$crate::tree::Value> {
                $(
                    if ie_type == $crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?) {
                        return crate::$pm::field_tree::<$vty $(<$vlt>)?, _>(&self.$field, nth);
                    }
                )*
                None
            }

            fn read_field(
                &mut self,
                ie_type: <$proto as $crate::tables::Protocol>::Key,
                value: &$crate::tree::Value,
                reading: &mut $crate::tree::Reading,
            ) -> Result<(), $crate::tree::Refused> {
                $(
                    if ie_type == $crate::table!(@key {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $vty $($instance)?) {
                        return crate::$pm::read_field::<$vty $(<$vlt>)?, _>(&mut self.$field, value, reading);
                    }
                )*
                Ok(())
            }
        }
    } };


    (@key {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} $vty:ident) => { <$vty as crate::$im::IeType>::IE_TYPE };
    (@key {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} $vty:ident $instance:literal) => { (<$vty as crate::$im::IeType>::IE_TYPE, $instance) };
    (@field $fam:tt [] Cb ($t:ty) $lt:tt) => { Option<$crate::__alloc::boxed::Box<$t>> };
    (@field $fam:tt [] Ob ($t:ty) $lt:tt) => { Option<$crate::__alloc::boxed::Box<$t>> };
    (@field $fam:tt [] $p:ident ($t:ty) $lt:tt) => { Option<$t> };
    (@field $fam:tt [* $($max:literal)?] $p:ident ($t:ty) []) => { $crate::fields::List<$t> };
    (@field $fam:tt [* $($max:literal)?] $p:ident ($t:ty) [$lt:lifetime]) => { $crate::__alloc::vec::Vec<$t> };
    (@presence {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} M) => { crate::$tm::Presence::Mandatory };
    (@presence {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} C) => { crate::$tm::Presence::Conditional };
    (@presence {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} O) => { crate::$tm::Presence::Optional };
    (@presence {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} CO) => { crate::$tm::Presence::ConditionalOptional };
    (@presence {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} Cb) => { crate::$tm::Presence::Conditional };
    (@presence {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} Ob) => { crate::$tm::Presence::Optional };
    (@roles $fam:tt $row:literal $p:ident [$($repeat:tt)*] [$($interface:ident)*]) => {
        &[$crate::table!(@role $fam $row $p [$($repeat)*] [$($interface)*])]
    };
    (@roles $fam:tt $row:literal $p:ident $repeat:tt $interfaces:tt [$($role:literal $rp:ident [$($rrepeat:tt)*] [$($ri:ident)*]),*]) => {
        &[$($crate::table!(@role $fam $role $rp [$($rrepeat)*] [$($ri)*])),*]
    };
    (@role {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} $name:literal $p:ident [$($repeat:tt)*] [$($interface:ident)*]) => {
        crate::$tm::Role {
            name: $name,
            presence: $crate::table!(@presence {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $p),
            repeat: $crate::table!(@repeat {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $($repeat)*),
            interfaces: crate::$tm::Interfaces(0 $(| crate::$tm::Interfaces::$interface.0)*),
        }
    };
    (@repeat $fam:tt) => { $crate::tables::Repeat::Once };
    (@repeat {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} *) => { $crate::tables::Repeat::Any };
    (@repeat {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} * $max:literal) => { $crate::tables::Repeat::AtMost($max) };
    (@each {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} [] ($t:ty) $f:expr, |$value:ident| $body:block) => {
        if let Some($value) = crate::$tm::FieldValues::<$t>::first(&$f) $body
    };
    (@each {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} [* $($max:literal)?] ($t:ty) $f:expr, |$value:ident| $body:block) => {
        for $value in crate::$tm::FieldValues::<$t>::values(&$f) $body
    };
    (@checked $fam:tt) => { false };
    (@checked $fam:tt $($scope:ident)+) => { true };
    (@place $fam:tt [] $p:ident ($t:ty) $f:expr, $body:expr) => {
        $crate::table!(@place_once $fam $p ($t) $f, $body)
    };
    (@place_once {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} Cb ($t:ty) $f:expr, $body:expr) => {
        $crate::table!(@placing {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $f, crate::$tm::decode_boxed::<M, _>(&mut $f, $body))
    };
    (@place_once {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} Ob ($t:ty) $f:expr, $body:expr) => {
        $crate::table!(@placing {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $f, crate::$tm::decode_boxed::<M, _>(&mut $f, $body))
    };
    (@place_once {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} $p:ident ($t:ty) $f:expr, $body:expr) => {
        $crate::table!(@placing {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $f, crate::$im::Listed::decode_into::<M>(&mut $f, $body))
    };
    (@placing {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} $f:expr, $decoded:expr) => {
        match $f.is_some() {
            true => crate::$im::Placing::Repeated,
            false if $decoded => crate::$im::Placing::Placed,
            false => crate::$im::Placing::Malformed,
        }
    };
    (@place {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} [* $($max:literal)?] $p:ident ($t:ty) $f:expr, $body:expr) => {
        if $crate::table!(@full {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$($max)?] $f) {
            crate::$im::Placing::Repeated
        } else if <$t as crate::$im::Listed>::decode_push::<M>(&mut $f, $body) {
            crate::$im::Placing::Placed
        } else {
            crate::$im::Placing::Malformed
        }
    };
    // Reserve lists of values above this size before filling them.
    (@large $fam:tt [] ($t:ty)) => { false };
    (@large $fam:tt [* $($max:literal)?] ($t:ty)) => { core::mem::size_of::<$t>() > 64 };
    (@reserve $fam:tt [] $f:expr, $n:expr) => { let _ = $n; };
    (@reserve $fam:tt [* $($max:literal)?] $f:expr, $n:expr) => { $f.reserve_exact($n) };
    // The heap memory of a field.
    (@held {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} [* $($max:literal)?] $p:ident ($t:ty) $f:expr) => {
        $f.capacity() * core::mem::size_of::<$t>() + $f.iter().map(crate::$im::Listed::held).sum::<usize>()
    };
    (@held $fam:tt [] Cb ($t:ty) $f:expr) => { $crate::table!(@held_box $fam ($t) $f) };
    (@held $fam:tt [] Ob ($t:ty) $f:expr) => { $crate::table!(@held_box $fam ($t) $f) };
    (@held {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} [] $p:ident ($t:ty) $f:expr) => { $f.as_ref().map_or(0, crate::$im::Listed::held) };
    (@held_box $fam:tt ($t:ty) $f:expr) => {
        $f.as_ref().map_or(0, |value| core::mem::size_of::<$t>() + $crate::tables::Scope::held(&**value))
    };
    (@plain {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} [] ($t:ty) $f:expr) => { crate::$tm::FieldValues::<$t>::values(&$f).iter().all(crate::$im::Listed::plain) };
    (@plain {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} [* $($max:literal)?] ($t:ty) $f:expr) => { !$crate::table!(@over {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$($max)?] $f) && $f.iter().all(crate::$im::Listed::plain) };
    (@over $fam:tt [] $f:expr) => { false };
    (@over $fam:tt [$max:literal] $f:expr) => { $f.len() > $max };
    (@full $fam:tt [] $f:expr) => { false };
    (@full $fam:tt [$max:literal] $f:expr) => { $f.len() >= $max };


    (@kind {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} group $ty:ident) => {
        impl<'a> crate::$im::Codec<'a> for $ty<'a> {
            fn decode_with<'i, M: $crate::fields::MakeOctets<'i, 'a>>(octets: &'i [u8]) -> Option<Self> {
                crate::$tm::decode_scope::<M, Self>(octets).ok()
            }

            fn encode(&self, out: &mut $crate::__alloc::vec::Vec<u8>) -> Result<(), $error> {
                crate::$tm::encode_scope(self, out)
            }

            fn encoded_len(&self) -> usize {
                $crate::tables::Scope::encoded_len(self)
            }
        }

        impl<'a> crate::$im::Listed<'a> for $ty<'a> {
            // Decode in place, because the struct is large.
            fn decode_into<'i, M: $crate::fields::MakeOctets<'i, 'a>>(slot: &mut Option<Self>, octets: &'i [u8]) -> bool {
                let scope = slot.insert(Self::default());
                if crate::$tm::decode_scope_sized::<M, Self>(scope, octets, false).is_err() {
                    *slot = None;
                    return false;
                }
                true
            }

            fn decode_push<'i, M: $crate::fields::MakeOctets<'i, 'a>>(list: &mut impl $crate::tables::Entries<Self>, octets: &'i [u8]) -> bool {
                list.push(Self::default());
                let last = list.len() - 1;
                if crate::$tm::decode_scope_sized::<M, Self>(&mut list[last], octets, false).is_err() {
                    list.pop();
                    return false;
                }
                true
            }

            #[cfg(feature = "endpoint")]
            fn held(&self) -> usize {
                $crate::tables::Scope::held(self)
            }

            fn check_in(&self, path: &crate::$cm::Path, context: crate::$cm::Context, found: &mut $crate::__alloc::vec::Vec<crate::$cm::Deviation>) {
                crate::$cm::check_scope(self, path, context, found);
            }

            // An empty grouped IE decodes as absent.
            fn plain(&self) -> bool {
                $crate::tables::Scope::plain(self) && !$crate::tables::Scope::is_empty(self)
            }
        }

        impl crate::$cm::Rules for $ty<'_> {
            // Checks against all interfaces of the table, as the receiver of a
            // response.
            fn check(&self, path: &crate::$cm::Path, found: &mut $crate::__alloc::vec::Vec<crate::$cm::Deviation>) {
                let interfaces = <Self as $crate::tables::Scope>::table().interfaces();
                let context = crate::$cm::Context::on(interfaces);
                let read = crate::$cm::as_read(self, path, context, found);
                crate::$cm::check_scope(read.as_ref().unwrap_or(self), path, context, found);
            }
        }

        #[cfg(feature = "tree")]
        impl $crate::tree::Tree for $ty<'_> {
            const NAME: &'static str = <$ty<'_> as crate::$im::IeType>::TYPE_NAME;

            fn to_tree(&self) -> $crate::tree::Value {
                crate::$pm::scope_to_tree(self)
            }

            fn from_tree(
                value: &$crate::tree::Value,
                reading: &mut $crate::tree::Reading,
            ) -> Result<Self, $crate::tree::Refused> {
                crate::$pm::scope_from_tree(value, reading)
            }
        }
    };
    (@kind $fam:tt message $ty:ident) => {};

    (@ctors {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} [$($by:ident)+] $ty:ident $rows:tt) => {
        $ctors!(@ctors {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$($by)+] $ty $rows);
    };
    (@ctors $fam:tt [] $ty:ident { $($rows:tt)* }) => {
        $crate::table!(@new $fam new * $ty "The scope with its mandatory IEs, which each interface of its table has alike." [] [] $($rows)*);
    };
    (@new {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} $name:ident $on:tt $ty:ident $doc:literal [$($arg:tt)*] [$( ($f:ident [$($m:tt)*] ($ft:ty)) )*]) => {
        impl<'a> $ty<'a> {
            #[doc = $doc]
            #[allow(clippy::too_many_arguments)]
            pub fn $name($( $f: $crate::table!(@argument [$($m)*] $ft) ),*) -> Self {
                #[allow(unused_mut)]
                let mut scope = Self::default();
                $( $crate::table!(@put {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} [$($m)*] $ft, scope.$f, $f); )*
                scope
            }
        }
    };
    (@required $p:ident [] $tm:ident ($vty:ty) $row:literal $field:ident) => {
        #[doc = concat!("Returns the ", $row, " IE, or its value if it has a single field. Fails if it is missing.")]
        #[inline]
        pub fn $field(&self) -> Result<<$vty as $crate::fields::Read>::Value<'_>, $crate::tables::Missing> {
            match crate::$tm::FieldValues::<$vty>::first(&self.$field) {
                Some(value) => Ok($crate::fields::Read::read(value)),
                None => Err($crate::table!(@missing $p $row)),
            }
        }
    };
    (@required $p:ident [* $($max:literal)?] $tm:ident ($vty:ty) $row:literal $field:ident) => {
        #[doc = concat!("Returns the ", $row, " IEs. Fails if there is none.")]
        #[inline]
        pub fn $field(&self) -> Result<&[$vty], $crate::tables::Missing> {
            match crate::$tm::FieldValues::<$vty>::values(&self.$field) {
                [] => Err($crate::table!(@missing $p $row)),
                values => Ok(values),
            }
        }
    };
    (@missing M $row:literal) => {
        $crate::table!(@missing_of true $row)
    };
    (@missing $p:ident $row:literal) => {
        $crate::table!(@missing_of false $row)
    };
    (@missing_of $mandatory:literal $row:literal) => {
        $crate::tables::Missing {
            scope: <Self as $crate::tables::Scope>::table().name,
            id: <Self as $crate::tables::Scope>::table().id,
            row: $row,
            mandatory: $mandatory,
        }
    };
    (@setter [] $tm:ident ($vty:ty) $row:literal $set:ident $push:ident $field:ident) => {
        #[doc = concat!("Sets the ", $row, " IE.")]
        pub fn $set(&mut self, value: $vty) -> &mut Self {
            crate::$tm::FieldValues::<$vty>::add(&mut self.$field, value);
            self
        }
    };
    (@setter [* $($max:literal)?] $tm:ident ($vty:ty) $row:literal $set:ident $push:ident $field:ident) => {
        #[doc = concat!("Appends a ", $row, " IE.")]
        pub fn $push(&mut self, value: $vty) -> &mut Self {
            crate::$tm::FieldValues::<$vty>::add(&mut self.$field, value);
            self
        }
    };
    (@argument [] $t:ty) => { $t };
    (@argument [* $($max:literal)?] $t:ty) => { impl IntoIterator<Item = $t> };
    (@put {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} [] $t:ty, $field:expr, $value:ident) => {
        crate::$tm::FieldValues::<$t>::add(&mut $field, $value)
    };
    (@put {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} [* $($max:literal)?] $t:ty, $field:expr, $value:ident) => {
        for value in $value {
            crate::$tm::FieldValues::<$t>::add(&mut $field, value);
        }
    };
    (@new $fam:tt $name:ident $on:tt $ty:ident $doc:literal [$($arg:tt)*] [$($set:tt)*] $field:ident : $row:literal M $(* $($max:literal)?)? $vty:ident $(<$vlt:lifetime>)? [$($i:ident)*] , $($rest:tt)*) => {
        $crate::table!(@in $fam $on [$($i)*] $name $ty $doc [$($arg)*] [$($set)*] ($field [$(* $($max)?)?] ($vty $(<$vlt>)?)) $($rest)*);
    };
    (@new $fam:tt $name:ident $on:tt $ty:ident $doc:literal [$($arg:tt)*] [$($set:tt)*] $field:ident : $row:literal $p:ident $(* $($max:literal)?)? $vty:ident $(<$vlt:lifetime>)? [$($i:ident)*] , $($rest:tt)*) => {
        $crate::table!(@new $fam $name $on $ty $doc [$($arg)*] [$($set)*] $($rest)*);
    };
    (@in $fam:tt * [$($i:ident)*] $name:ident $ty:ident $doc:literal [$($arg:tt)*] [$($set:tt)*] ($field:ident [$($m:tt)*] ($t:ty)) $($rest:tt)*) => {
        $crate::table!(@new $fam $name * $ty $doc [$($arg)* $field: $t,] [$($set)* ($field [$($m)*] ($t))] $($rest)*);
    };
    (@in {proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, error: $error:ty, ctors: $ctors:ident} $on:ident $($rest:tt)*) => {
        $ctors!(@in {proto: $proto, table: $tm, ie: $im, check: $cm, paths: $pm, error: $error, ctors: $ctors} $on $($rest)*);
    };

}

/// Writes the list of IE types of a protocol.
///
/// Each line has the number, the name, the [form](crate::tables::Form), the
/// number of fixed octets, the clause, and the types of the value.
///
/// The macro writes `IE_TYPES` and implements
/// [`RegistryTree`](crate::tables::RegistryTree). The first argument names the
/// protocol and its modules: `{proto: P, table: m, ie: m}`.
#[allow(clippy::crate_in_macro_def)]
#[macro_export]
macro_rules! ies {
    ({proto: $proto:ty, table: $tm:ident, ie: $im:ident} $( $num:literal $name:literal $form:ident $(($fixed:literal))? $clause:literal $(=> $($ty:ident $(<$tlt:lifetime>)?),+)? ; )*) => {
        /// All IE types, sorted by number.
        pub static IE_TYPES: &[$crate::tables::IeTypeInfo<$proto>] = &[
            $( $crate::tables::IeTypeInfo::<$proto> {
                ie_type: $num,
                name: $name,
                form: $crate::ies!(@form $form),
                fixed: $crate::ies!(@fixed $($fixed)?),
                clause: $clause,
                members: $crate::ies!(@members $form $($($ty),+)?),
                scalar: $crate::fields::one($crate::ies!(@fields $form $($($ty),+)?)),
                tables: $crate::ies!(@tables $form $($($ty),+)?),
            }, )*
        ];

        /// Returns the names and the layout of the fields of an IE type.
        ///
        /// This is for a test that compares the crate with the specification.
        #[cfg(feature = "spec")]
        #[doc(hidden)]
        pub fn ie_type_layout(ie_type: u16) -> (&'static [&'static str], Option<&'static $crate::fields::Layout>) {
            match ie_type {
                $( $num => ($crate::ies!(@fields $form $($($ty),+)?), $crate::ies!(@layout $form $($($ty),+)?)), )*
                _ => (&[], None),
            }
        }
        $( $crate::ies!(@impls {proto: $proto, table: $tm, ie: $im} $form $num $name [$crate::ies!(@length $form $(($fixed))?)] $($($ty $(<$tlt>)?),+)?); )*

        #[cfg(feature = "tree")]
        impl $crate::tables::RegistryTree for $proto {
            fn takes_of(ie_type: u16) -> Option<&'static $crate::tree::Takes> {
                takes_of(ie_type)
            }
            fn value_tree(
                ie_type: u16,
                table: Option<&'static $crate::tables::Table<$proto>>,
                octets: &[u8],
            ) -> Option<$crate::tree::Value> {
                value_tree(ie_type, table, octets)
            }
        }

        #[cfg(feature = "tree")]
        pub(crate) fn takes_of(ie_type: u16) -> Option<&'static $crate::tree::Takes> {
            match ie_type {
                $( $num => $crate::ies!(@takes $form $($($ty),+)?), )*
                _ => None,
            }
        }

        #[cfg(feature = "tree")]
        pub(crate) fn value_tree(
            ie_type: u16,
            table: Option<&'static $crate::tables::Table<$proto>>,
            octets: &[u8],
        ) -> Option<$crate::tree::Value> {
            match ie_type {
                $( $num => $crate::ies!(@value_tree {proto: $proto, table: $tm, ie: $im} $form table octets $($($ty),+)?), )*
                _ => None,
            }
        }
    };
    (@impls {proto: $proto:ty, table: $tm:ident, ie: $im:ident} $form:ident $num:literal $name:literal [$fixed:expr] $($ty:ident $(<$tlt:lifetime>)?),*) => {
        $(
            impl $(<$tlt>)? crate::$im::IeType for $ty $(<$tlt>)? {
                const IE_TYPE: u16 = $num;
                const TYPE_NAME: &'static str = $name;
                const FIXED: Option<u16> = $fixed;
            }

            impl $(<$tlt>)? crate::$tm::Content for $ty $(<$tlt>)? {
                const TABLE: Option<&'static $crate::tables::Table<$proto>> = $crate::ies!(@content {proto: $proto, table: $tm, ie: $im} $form $ty);
            }
        )*
    };
    (@content {proto: $proto:ty, table: $tm:ident, ie: $im:ident} grouped $ty:ident) => { $crate::fields::__pastey::paste! { Some(&[<$ty:snake:upper _TABLE>]) } };
    (@content {proto: $proto:ty, table: $tm:ident, ie: $im:ident} $form:ident $ty:ident) => { None };
    (@form fixed) => { $crate::tables::Form::Fixed };
    (@form variable) => { $crate::tables::Form::Variable };
    (@form extendable) => { $crate::tables::Form::Extendable };
    (@form grouped) => { $crate::tables::Form::Grouped };
    (@fixed) => { None };
    (@fixed $fixed:literal) => { Some($fixed) };
    (@length fixed ($fixed:literal)) => { Some($fixed) };
    (@length $form:ident $(($fixed:literal))?) => { None };
    (@fields grouped $($ty:ident),+) => { &[] };
    (@fields $form:ident $ty:ident) => { $ty::FIELDS };
    (@takes grouped $($ty:ident),+) => { None };
    (@takes $form:ident $ty:ident) => { Some($ty::TAKES) };
    (@value_tree {proto: $proto:ty, table: $tm:ident, ie: $im:ident} grouped $table:ident $octets:ident $($ty:ident),+) => { $crate::fields::__pastey::paste! {{
        $(
            if $table.is_none_or(|table| core::ptr::eq(table, &[<$ty:snake:upper _TABLE>])) {
                return <$ty as crate::$im::Codec>::decode($octets).map(|value| $crate::tree::Tree::to_tree(&value));
            }
        )+
        None
    }} };
    (@value_tree {proto: $proto:ty, table: $tm:ident, ie: $im:ident} $form:ident $table:ident $octets:ident $ty:ident) => {
        match $table {
            Some(_) => None,
            None => <$ty as crate::$im::Codec>::decode($octets).map(|value| $crate::tree::Tree::to_tree(&value)),
        }
    };
    (@members grouped $($ty:ident),+) => { &[] };
    (@members $form:ident $ty:ident) => { $ty::MEMBERS };
    (@layout grouped $($ty:ident),+) => { None };
    (@layout $form:ident $ty:ident) => { $ty::LAYOUT };
    (@layout $form:ident) => { None };
    (@tables grouped $($ty:ident),+) => { $crate::fields::__pastey::paste! { &[$(&[<$ty:snake:upper _TABLE>]),+] } };
    (@tables $form:ident $($ty:ident),*) => { &[] };
}

/// Writes the list of messages of a protocol.
///
/// Each line has the message type, the struct written by
/// [`table!`](crate::table) and the interfaces. The macro writes
/// `MESSAGE_TYPES` and the `Body` enum.
///
/// The first argument names the protocol and its modules: `{proto: P, table: m,
/// ie: m, check: m, paths: m, message: m, registry: m, error: E}`.
#[allow(clippy::crate_in_macro_def)]
#[macro_export]
macro_rules! messages {
    ({proto: $proto:ty, table: $tm:ident, ie: $im:ident, check: $cm:ident, paths: $pm:ident, message: $mm:ident, registry: $rm:ident, error: $error:ty} $( $code:literal $ty:ident [$($interface:ident)*] ),* $(,)?) => { $crate::fields::__pastey::paste! {
        /// All message types, sorted by number.
        pub static MESSAGE_TYPES: &[crate::$mm::MessageTypeInfo] = &[$(
            crate::$mm::MessageTypeInfo {
                message_type: $code,
                interfaces: crate::$tm::Interfaces(0 $(| crate::$tm::Interfaces::$interface.0)*),
                table: &crate::$rm::[<$ty:snake:upper _TABLE>],
            },
        )*];

        /// The IEs of a message, with one variant per message type.
        #[derive(Debug, Clone, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum Body<'a> {
            $(
                #[doc = concat!("Message type ", stringify!($code), ".")]
                $ty($crate::__alloc::boxed::Box<crate::$rm::$ty<'a>>),
            )*
            /// A message of an unknown type.
            Other {
                /// The message type.
                message_type: u8,
                /// The octets after the header.
                octets: $crate::fields::Octets<'a>,
            },
        }

        $(
            impl<'a> From<crate::$rm::$ty<'a>> for Body<'a> {
                fn from(body: crate::$rm::$ty<'a>) -> Self {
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

        impl<'a> crate::$mm::Message<'a> {
            $(
                #[doc = concat!("Returns the message as a `", stringify!($ty), "`. Fails if it has another type.")]
                #[inline]
                pub fn [<as_ $ty:snake>](&self) -> Result<&crate::$rm::$ty<'a>, $crate::tables::WrongMessage> {
                    let found = self.body.name();
                    self.body.[<as_ $ty:snake>]().ok_or($crate::tables::WrongMessage {
                        expected: <crate::$rm::$ty<'_> as $crate::tables::Scope<'_>>::table().name,
                        found,
                    })
                }

                #[doc = concat!("Returns the message as a mutable `", stringify!($ty), "`. Fails if it has another type.")]
                #[inline]
                pub fn [<as_ $ty:snake _mut>](&mut self) -> Result<&mut crate::$rm::$ty<'a>, $crate::tables::WrongMessage> {
                    let found = self.body.name();
                    self.body.[<as_ $ty:snake _mut>]().ok_or($crate::tables::WrongMessage {
                        expected: <crate::$rm::$ty<'_> as $crate::tables::Scope<'_>>::table().name,
                        found,
                    })
                }
            )*
        }

        impl<'a> Body<'a> {
            /// Copies the borrowed octets and returns a `Body<'static>`.
            #[doc(alias("to_owned", "owned", "keep"))]
            pub fn into_owned(self) -> Body<'static> {
                $crate::fields::IntoOwned::into_owned(self)
            }

            $(
                #[doc = concat!("Returns the ", stringify!($ty), ", or `None` for another message.")]
                pub fn [<as_ $ty:snake>](&self) -> Option<&crate::$rm::$ty<'a>> {
                    match self {
                        Self::$ty(body) => Some(body),
                        _ => None,
                    }
                }

                #[doc = concat!("Returns the ", stringify!($ty), " to change it, or `None` for another message.")]
                pub fn [<as_ $ty:snake _mut>](&mut self) -> Option<&mut crate::$rm::$ty<'a>> {
                    match self {
                        Self::$ty(body) => Some(body),
                        _ => None,
                    }
                }
            )*

            /// Returns the message type.
            pub fn message_type(&self) -> u8 {
                match self {
                    $( Self::$ty(_) => $code, )*
                    Self::Other { message_type, .. } => *message_type,
                }
            }

            /// Returns the table, or `None` for an unknown message type.
            pub fn table(&self) -> Option<&'static crate::$tm::Table> {
                match self {
                    $( Self::$ty(_) => Some(crate::$rm::$ty::table()), )*
                    Self::Other { .. } => None,
                }
            }

            /// Returns the name of the message, or `None` for an unknown
            /// message type.
            pub fn name(&self) -> Option<&'static str> {
                self.table().map(|table| table.name)
            }

            #[cfg(feature = "tree")]
            pub(crate) fn names() -> [&'static str; [$($code),*].len()] {
                [$( crate::$rm::$ty::table().name ),*]
            }

            pub(crate) fn decode<'i, M: $crate::fields::MakeOctets<'i, 'a>>(message_type: u8, octets: &'i [u8]) -> Result<Self, crate::$im::IeFault> {
                Ok(match message_type {
                    $( $code => {
                        // Decode in place, because the struct is large.
                        let mut body = $crate::__alloc::boxed::Box::<crate::$rm::$ty<'a>>::default();
                        crate::$tm::decode_scope_sized::<M, _>(&mut *body, octets, true)?;
                        Self::$ty(body)
                    } )*
                    other => Self::Other { message_type: other, octets: M::octets(octets) },
                })
            }

            pub(crate) fn encode(&self, out: &mut $crate::__alloc::vec::Vec<u8>) -> Result<(), $error> {
                match self {
                    $( Self::$ty(body) => crate::$tm::encode_scope(&**body, out), )*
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

            #[cfg(feature = "endpoint")]
            pub(crate) fn held(&self) -> usize {
                match self {
                    $( Self::$ty(body) => core::mem::size_of::<crate::$rm::$ty<'_>>() + $crate::tables::Scope::held(&**body), )*
                    Self::Other { .. } => 0,
                }
            }

            pub(crate) fn as_read(&self, context: crate::$cm::Context, found: &mut $crate::__alloc::vec::Vec<crate::$cm::Deviation>) -> Option<Self> {
                let path = crate::$cm::Path::Root(crate::$cm::ROOT);
                match self {
                    $( Self::$ty(body) => crate::$cm::as_read(&**body, &path, context, found).map(Self::from), )*
                    Self::Other { .. } => None,
                }
            }

            pub(crate) fn check(&self, path: &crate::$cm::Path, context: crate::$cm::Context, found: &mut $crate::__alloc::vec::Vec<crate::$cm::Deviation>) {
                match self {
                    $( Self::$ty(body) => crate::$cm::check_scope(&**body, path, context, found), )*
                    Self::Other { message_type, .. } => {
                        let _ = context;
                        found.push(crate::$cm::unknown_message(*message_type));
                    }
                }
            }

            #[cfg(feature = "tree")]
            pub(crate) fn ies_tree(&self) -> $crate::tree::Value {
                match self {
                    $( Self::$ty(body) => crate::$pm::scope_to_tree(&**body), )*
                    Self::Other { octets, .. } => $crate::tree::alternative("octets", $crate::tree::octets(octets)),
                }
            }

            #[cfg(feature = "tree")]
            pub(crate) fn from_ies_tree(
                kind: Result<usize, u8>,
                value: &$crate::tree::Value,
                reading: &mut $crate::tree::Reading,
            ) -> Result<Self, $crate::tree::Refused> {
                const CODES: &[u8] = &[$($code),*];
                let code = match kind {
                    Ok(position) => CODES[position],
                    Err(code) => code,
                };
                Ok(match code {
                    $( $code => Self::$ty($crate::__alloc::boxed::Box::new(crate::$pm::scope_from_tree(value, reading)?)), )*
                    other => {
                        let (_, octets) = reading.alternative(value, &["octets"])?;
                        let octets = reading.within("octets", octets, |value, reading| reading.octets(value))?;
                        Self::Other { message_type: other, octets: octets.into() }
                    }
                })
            }
        }
    }};
}
