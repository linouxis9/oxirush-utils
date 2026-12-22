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

//! The type of identity field of the NAS mobile identities.

use super::{Error, Fault, Imei, Imeisv, Imsi};

macro_rules! type_of_identity {
    (
        $(#[$doc:meta])*
        $name:ident, $member:literal { $($(#[$variant_doc:meta])* $variant:ident = $bits:literal,)* }
    ) => {
        $(#[$doc])*
        #[non_exhaustive]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        pub enum $name {
            $($(#[$variant_doc])* $variant = $bits,)*
        }

        impl TryFrom<u8> for $name {
            type Error = Error;

            /// Converts the 3 bits of the field.
            fn try_from(bits: u8) -> Result<Self, Error> {
                match bits {
                    $($bits => Ok(Self::$variant),)*
                    given => {
                        let expected = concat!("a type of ", $member);
                        let given = given.into();
                        Err(Error::new("type-of-identity", Fault::Value { given, expected }))
                    }
                }
            }
        }

        impl From<$name> for u8 {
            fn from(kind: $name) -> u8 {
                kind as u8
            }
        }
    };
}

type_of_identity! {
    /// The type of identity in a 5GS mobile identity (TS 24.501 clause
    /// 9.11.3.4).
    ///
    /// ```
    /// use oxirush_utils::identity::MobileIdentityType5gs;
    ///
    /// // The first octet of a 5G-GUTI
    /// assert_eq!(MobileIdentityType5gs::of(0xf2), MobileIdentityType5gs::Guti);
    /// assert_eq!(u8::from(MobileIdentityType5gs::Imeisv), 5);
    /// ```
    MobileIdentityType5gs, "the 5GS mobile identity" {
        /// No identity.
        NoIdentity = 0,
        /// SUCI.
        Suci = 1,
        /// 5G-GUTI.
        Guti = 2,
        /// IMEI.
        Imei = 3,
        /// 5G-S-TMSI.
        STmsi = 4,
        /// IMEISV.
        Imeisv = 5,
        /// MAC address.
        MacAddress = 6,
        /// EUI-64.
        Eui64 = 7,
    }
}

type_of_identity! {
    /// The type of identity in an EPS mobile identity (TS 24.301 clause
    /// 9.9.3.12).
    ///
    /// ```
    /// use oxirush_utils::identity::MobileIdentityTypeEps;
    ///
    /// // The first octet of a GUTI
    /// assert_eq!(MobileIdentityTypeEps::of(0xf6)?, MobileIdentityTypeEps::Guti);
    /// assert!(MobileIdentityTypeEps::try_from(2).is_err());
    /// # Ok::<(), oxirush_utils::identity::Error>(())
    /// ```
    MobileIdentityTypeEps, "the EPS mobile identity" {
        /// IMSI.
        Imsi = 1,
        /// IMEI.
        Imei = 3,
        /// GUTI.
        Guti = 6,
    }
}

type_of_identity! {
    /// The type of identity in the mobile identity of TS 24.008 clause
    /// 10.5.1.4.
    ///
    /// The EPS IDENTITY REQUEST uses these numbers too.
    ///
    /// ```
    /// use oxirush_utils::identity::IdentityType;
    ///
    /// assert_eq!(IdentityType::try_from(3)?, IdentityType::Imeisv);
    /// # Ok::<(), oxirush_utils::identity::Error>(())
    /// ```
    IdentityType, "the mobile identity of TS 24.008" {
        /// No identity.
        NoIdentity = 0,
        /// IMSI.
        Imsi = 1,
        /// IMEI.
        Imei = 2,
        /// IMEISV.
        Imeisv = 3,
        /// TMSI, P-TMSI or M-TMSI.
        Tmsi = 4,
        /// TMGI and optional MBMS session identity.
        Tmgi = 5,
    }
}

impl MobileIdentityType5gs {
    /// Reads the type from the first octet of a mobile identity.
    ///
    /// Each value of the 3 bits has a type.
    pub const fn of(first_octet: u8) -> Self {
        match first_octet & 0x07 {
            0 => Self::NoIdentity,
            1 => Self::Suci,
            2 => Self::Guti,
            3 => Self::Imei,
            4 => Self::STmsi,
            5 => Self::Imeisv,
            6 => Self::MacAddress,
            _ => Self::Eui64,
        }
    }
}

macro_rules! of_the_first_octet {
    ($($name:ident),*) => {$(
        impl $name {
            /// Reads the type from the first octet of a mobile identity.
            ///
            /// # Errors
            ///
            /// The type is reserved.
            pub fn of(first_octet: u8) -> Result<Self, Error> {
                Self::try_from(first_octet & 0x07)
            }
        }
    )*};
}
of_the_first_octet!(MobileIdentityTypeEps, IdentityType);

/// The type of identity that an information element uses for an `I`.
///
/// It is implemented for the elements that can have an [`Imsi`], an [`Imei`] or an
/// [`Imeisv`]:
///
/// | | [`MobileIdentityType5gs`] | [`MobileIdentityTypeEps`] | [`IdentityType`] |
/// |---|---|---|---|
/// | [`Imsi`] | | 1 | 1 |
/// | [`Imei`] | 3 | 3 | 2 |
/// | [`Imeisv`] | 5 | | 3 |
///
/// ```
/// # #[cfg(feature = "alloc")] {
/// use oxirush_utils::identity::{IdentityType, Imei, MobileIdentityTypeEps};
///
/// let imei = Imei::new("490154203237518")?;
/// // In an ATTACH REQUEST, and in an IDENTITY RESPONSE
/// assert_eq!(imei.to_nas_octets::<MobileIdentityTypeEps>()[0], 0x4b);
/// assert_eq!(imei.to_nas_octets::<IdentityType>()[0], 0x4a);
/// # }
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
///
/// An identity that the element cannot have does not compile:
/// ```compile_fail,E0277
/// use oxirush_utils::identity::{Imeisv, MobileIdentityTypeEps};
///
/// let imeisv = Imeisv::new("4901542032375101").unwrap();
/// imeisv.to_nas_octets::<MobileIdentityTypeEps>();
/// ```
#[diagnostic::on_unimplemented(message = "the element of `{Self}` cannot have an `{I}`")]
pub trait TypeOf<I>: Into<u8> {
    /// The type of identity.
    const TYPE: Self;
}

macro_rules! type_of {
    ($($element:ident: $($identity:ident)+;)*) => {$($(
        impl TypeOf<$identity> for $element {
            const TYPE: Self = Self::$identity;
        }
    )+)*};
}
type_of! {
    MobileIdentityType5gs: Imei Imeisv;
    MobileIdentityTypeEps: Imsi Imei;
    IdentityType: Imsi Imei Imeisv;
}
