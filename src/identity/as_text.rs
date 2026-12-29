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
//! Identities in a tree and in serde: as their text. The rates have members.

use alloc::string::ToString;

use super::{
    Direction, Error, Guami, Gummei, Guti5g, GutiEps, Imei, Imeisv, Imsi, ImsiSuci, NaiSuci, Plmn,
    Rates, RoutingIndicator, STmsi5g, STmsiEps, Supi, Tai5gs, TaiEps,
};
use crate::tree::{self, ErrorKind, Reading, Refused, Tree, Value};

macro_rules! as_text {
    ($($ty:ident $name:literal),* $(,)?) => {$(
        impl Tree for $ty {
            const NAME: &'static str = $name;

            fn to_tree(&self) -> Value {
                tree::text(self.to_string())
            }

            fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
                let text = reading.text(value)?;
                text.parse()
                    .map_err(|error: Error| reading.refuse(ErrorKind::Value, error.to_string()))
            }
        }

        crate::impl_serde!($ty);
    )*};
}
as_text!(
    Plmn "PLMN",
    Imsi "IMSI",
    Imei "IMEI",
    Imeisv "IMEISV",
    Supi "SUPI",
    RoutingIndicator "routing indicator",
    ImsiSuci "SUCI",
    NaiSuci "SUCI in NAI format",
    Guami "GUAMI",
    Gummei "GUMMEI",
    Guti5g "5G-GUTI",
    GutiEps "GUTI",
    STmsi5g "5G-S-TMSI",
    STmsiEps "S-TMSI",
    Tai5gs "TAI",
    TaiEps "TAI",
);

const DIRECTIONS: [(&str, Direction); 2] = [
    ("uplink", Direction::Uplink),
    ("downlink", Direction::Downlink),
];

impl Tree for Direction {
    const NAME: &'static str = "direction";

    fn to_tree(&self) -> Value {
        tree::text(DIRECTIONS[usize::from(u8::from(*self))].0)
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        let position = reading.named(value, &DIRECTIONS.map(|(name, _)| name))?;
        Ok(DIRECTIONS[position].1)
    }
}

crate::impl_serde!(Direction);

impl Tree for Rates {
    const NAME: &'static str = "rates";

    fn to_tree(&self) -> Value {
        crate::tree!({"dl-kbps": self.downlink, "ul-kbps": self.uplink})
    }

    fn from_tree(value: &Value, reading: &mut Reading) -> Result<Self, Refused> {
        let members = reading.members(value, &["dl-kbps", "ul-kbps"])?;
        Ok(Self {
            downlink: reading.member(&members, "dl-kbps", u64::from_tree)?,
            uplink: reading.member(&members, "ul-kbps", u64::from_tree)?,
        })
    }
}

crate::impl_serde!(Rates);
