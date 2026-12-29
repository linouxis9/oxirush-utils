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

//! The text of an identity, written in one piece.

use core::fmt;

// `Debug` of an identity is its text too, as for an address of std: a list of
// identities is printed without the name of the type at each.
macro_rules! debug_as_text {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for super::$name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(self, f)
            }
        }
    )+};
}

debug_as_text!(
    EpsBearerId,
    Guami,
    Gummei,
    Guti5g,
    GutiEps,
    Imei,
    Imeisv,
    Imsi,
    PduSessionId,
    Plmn,
    Pti,
    RoutingIndicator,
    STmsi5g,
    STmsiEps,
    Tai5gs,
    TaiEps,
);
#[cfg(feature = "alloc")]
debug_as_text!(ImsiSuci, NaiSuci, Suci, Supi);

// Text of at most `N` octets. A formatter that takes one string is several times
// faster than one that takes a string and numbers.
pub(crate) struct Text<const N: usize> {
    octets: [u8; N],
    length: usize,
}

impl<const N: usize> Text<N> {
    pub(crate) const fn new() -> Self {
        Self {
            octets: [0; N],
            length: 0,
        }
    }

    pub(crate) fn push(&mut self, text: impl AsRef<[u8]>) {
        let text = text.as_ref();
        let end = self.length + text.len();
        self.octets[self.length..end].copy_from_slice(text);
        self.length = end;
    }

    // The last `digits` hexadecimal digits of `value`.
    pub(crate) fn push_hex(&mut self, value: u64, digits: usize) {
        let end = self.length + digits;
        let mut left = value;
        for octet in self.octets[self.length..end].iter_mut().rev() {
            *octet = b"0123456789abcdef"[(left & 0x0f) as usize];
            left >>= 4;
        }
        self.length = end;
    }

    pub(crate) fn as_str(&self) -> &str {
        core::str::from_utf8(&self.octets[..self.length]).unwrap_or_default()
    }

    // Writes the whole text of an identity, with the width of the formatter.
    pub(crate) fn write(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

// Writes a text of several parts, put together first, with the width of the
// formatter. The text has another formatter, which `is_plain`.
#[cfg(feature = "alloc")]
pub(crate) fn pad(f: &mut fmt::Formatter<'_>, text: &dyn fmt::Display) -> fmt::Result {
    f.pad(&alloc::string::ToString::to_string(text))
}

// Whether the formatter has no width and no precision.
#[cfg(feature = "alloc")]
pub(crate) fn is_plain(f: &fmt::Formatter<'_>) -> bool {
    f.width().is_none() && f.precision().is_none()
}

// The number that exactly `digits` hexadecimal digits write, in either case.
pub(crate) fn hexadecimal(text: &str, digits: usize) -> Option<u64> {
    let plain = text.len() == digits && text.bytes().all(|digit| digit.is_ascii_hexdigit());
    u64::from_str_radix(text, 16).ok().filter(|_| plain)
}

/// Writes octets as lower-case hexadecimal digits.
#[cfg(feature = "alloc")]
pub(crate) fn write_hex(f: &mut fmt::Formatter<'_>, octets: &[u8]) -> fmt::Result {
    for part in octets.chunks(32) {
        let mut text = Text::<64>::new();
        for octet in part {
            text.push_hex((*octet).into(), 2);
        }
        f.write_str(text.as_str())?;
    }
    Ok(())
}
