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

//! Conversions of plain values: octets, numbers, names and bit strings.

use super::value::{Map, Number, Value};
use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// Encodes octets as lower-case hexadecimal.
///
/// ```
/// use oxirush_utils::tree;
///
/// assert_eq!(tree::hex(&[0x02, 0xf8, 0x39]), "02f839");
/// assert_eq!(tree::unhex("02F839"), Some(vec![0x02, 0xf8, 0x39]));
/// ```
pub fn hex(octets: &[u8]) -> String {
    // 39 is the distance from '9' to 'a'. Without a table or a branch, the
    // compiler vectorizes this loop.
    let digit = |half: u8| half + b'0' + u8::from(half > 9) * (b'a' - b'9' - 1);
    let mut text = vec![0; octets.len() * 2];
    let (pairs, _) = text.as_chunks_mut::<2>();
    for (pair, octet) in pairs.iter_mut().zip(octets) {
        *pair = [digit(octet >> 4), digit(octet & 15)];
    }
    String::from_utf8(text).unwrap_or_default()
}

/// Decodes hexadecimal digits of either case.
///
/// Returns `None` for a prefix, a separator or an odd number of digits.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    let mut octets = vec![0; pairs.len()];
    // Eight digits at a time, then the last pairs.
    let (eights, _) = text.as_bytes().as_chunks::<8>();
    let (fours, _) = octets.as_chunks_mut::<4>();
    let mut valid = true;
    for (four, eight) in fours.iter_mut().zip(eights) {
        let (octets, digits) = four_octets(u64::from_le_bytes(*eight));
        valid &= digits;
        *four = octets.to_le_bytes();
    }
    let done = eights.len() * 4;
    let mut other = 0;
    for (octet, [high, low]) in octets[done..].iter_mut().zip(&pairs[done..]) {
        let (high, low) = (digit(*high), digit(*low));
        other |= high | low;
        *octet = high << 4 | low & 15;
    }
    (valid && other & NO_DIGIT == 0).then_some(octets)
}

// Greater than any half octet.
const NO_DIGIT: u8 = 0x80;

// Without a branch, so that the loop vectorizes. `| 0x20` makes a letter lower
// case.
fn digit(digit: u8) -> u8 {
    let (number, letter) = (digit.wrapping_sub(b'0'), (digit | 0x20).wrapping_sub(b'a'));
    match (number < 10, letter < 6) {
        (true, _) => number,
        (false, true) => letter + 10,
        (false, false) => NO_DIGIT,
    }
}

// Decodes eight characters at once (SWAR). Each byte is a lane: subtracting a
// number below 0x80 from a lane with its high bit set never borrows from the
// next lane.
fn four_octets(characters: u64) -> (u32, bool) {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGH: u64 = ONES * 0x80;
    const EVEN: u64 = 0x00ff_00ff_00ff_00ff;
    const CASE: u64 = ONES * 0x20;
    const HALF: u64 = ONES * 0x0f;
    const NINE: u64 = ONES * 9;
    let at_least = |lanes: u64, lowest: u8| ((lanes | HIGH) - u64::from(lowest) * ONES) & HIGH;
    let lower = characters | CASE;
    let number = at_least(characters, b'0') & !at_least(characters, b'9' + 1);
    let letter = at_least(lower, b'a') & !at_least(lower, b'f' + 1);
    // The high bit is set for a character outside ASCII.
    let digits = characters & HIGH == 0 && (number | letter) == HIGH;
    // Turns the high bit of each lane into a mask.
    let (number, letter) = ((number >> 7) * 0xff, (letter >> 7) * 0xff);
    let halves = (characters & HALF & number) | ((lower & HALF) + NINE) & letter;
    let pairs = (halves & EVEN) << 4 | (halves >> 8) & EVEN;
    let pairs = (pairs | pairs >> 8) & 0x0000_ffff_0000_ffff;
    ((pairs | pairs >> 16) as u32, digits)
}

fn letters(name: &str) -> impl Iterator<Item = u8> + '_ {
    let letters = name.bytes().filter(u8::is_ascii_alphanumeric);
    letters.map(|letter| letter.to_ascii_lowercase())
}

/// Compares two names by their ASCII letters and digits only.
///
/// Case, spaces, hyphens and other punctuation do not matter. A name without
/// letters or digits equals nothing.
///
/// ```
/// use oxirush_utils::tree::same_name;
///
/// assert!(same_name("5GMM cause", "5gmm_cause") && same_name("AMF-UE-NGAP-ID", "amfUeNgapId"));
/// assert!(!same_name("pLMNIdentity", "plmn") && !same_name("-", "_"));
/// ```
pub fn same_name(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j, mut found) = (0, 0, false);
    loop {
        // Skip what is no letter and no digit.
        while a.get(i).is_some_and(|a| !a.is_ascii_alphanumeric()) {
            i += 1;
        }
        while b.get(j).is_some_and(|b| !b.is_ascii_alphanumeric()) {
            j += 1;
        }
        match (a.get(i), b.get(j)) {
            (Some(x), Some(y)) if x.eq_ignore_ascii_case(y) => found = true,
            (None, None) => return found,
            _ => return false,
        }
        (i, j) = (i + 1, j + 1);
    }
}

// Compares without case, and treats `-`, `_` and space alike.
pub(crate) fn alike(a: &str, b: &str) -> bool {
    let separator = |c: u8| matches!(c, b'-' | b'_' | b' ');
    a.len() == b.len()
        && (a.bytes().zip(b.bytes()))
            .all(|(a, b)| a.eq_ignore_ascii_case(&b) || (separator(a) && separator(b)))
}

/// Finds `name` in `names` and returns its index.
///
/// An exact match wins, then a match that differs only in case and separators,
/// then the first [`same_name`].
///
/// ```
/// use oxirush_utils::tree::named;
///
/// let names = ["s-nssai", "snssai", "sNSSAI"];
/// assert_eq!(named(&names, "snssai"), Some(1));
/// assert_eq!(named(&names, "S_NSSAI"), Some(0));
/// assert_eq!(named(&names, "s.nssai"), Some(0));
/// assert_eq!(named(&names, "nssai"), None);
/// ```
pub fn named<T: AsRef<str>>(names: &[T], name: &str) -> Option<usize> {
    let position = |is: &dyn Fn(&str) -> bool| names.iter().position(|known| is(known.as_ref()));
    position(&|known| known == name)
        .or_else(|| position(&|known| alike(known, name)))
        .or_else(|| position(&|known| same_name(known, name)))
}

/// Returns up to `most` names that look like `name`, the closest first.
///
/// Use it to suggest a correction for a misspelt name.
///
/// ```
/// use oxirush_utils::tree::nearest;
///
/// let names = ["AMF-UE-NGAP-ID", "RAN-UE-NGAP-ID", "NAS-PDU", "Cause"];
/// assert_eq!(nearest(&names, "AMF-UE-NGAP-IDD", 3), ["AMF-UE-NGAP-ID", "RAN-UE-NGAP-ID"]);
/// assert!(nearest(&names, "TimeToWait", 3).is_empty());
/// ```
pub fn nearest<'n, T: AsRef<str>>(names: &'n [T], name: &str, most: usize) -> Vec<&'n str> {
    let written: Vec<u8> = letters(name).collect();
    let farthest = (written.len() / 3).max(2);
    let mut near: Vec<(usize, usize, &str)> = names
        .iter()
        .enumerate()
        .filter_map(|(position, known)| {
            let known = known.as_ref();
            let distance = distance(&written, &letters(known).collect::<Vec<_>>());
            (distance <= farthest).then_some((distance, position, known))
        })
        .collect();
    near.sort_unstable();
    near.into_iter().take(most).map(|(.., name)| name).collect()
}

// The Levenshtein distance.
fn distance(a: &[u8], b: &[u8]) -> usize {
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, y) in b.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = match x == y {
                true => diagonal,
                false => 1 + diagonal.min(above).min(row[j]),
            };
            diagonal = above;
        }
    }
    row[b.len()]
}

/// Returns the tree of an unsigned number.
pub fn unsigned(value: u64) -> Value {
    Value::Number(Number::from(value))
}

/// Returns the tree of a signed number.
pub fn signed(value: i64) -> Value {
    Value::Number(Number::from(value))
}

/// Returns the tree of octets: lower-case [hexadecimal](hex).
pub fn octets(octets: &[u8]) -> Value {
    Value::String(hex(octets).into())
}

/// Returns the tree of text.
///
/// Pass a `String`, or a `&'static str`, which is not copied.
pub fn text(text: impl Into<Cow<'static, str>>) -> Value {
    Value::String(text.into())
}

/// Returns the tree of a bit string of variable length.
///
/// If the type fixes the length, use [`octets`] instead. The unused bits must be
/// 0, or [`Reading::bits`](super::Reading::bits) rejects the tree.
///
/// ```
/// use oxirush_utils::tree;
///
/// assert_eq!(tree::bits(&[0xc0], 3), tree!({"value": "c0", "length": 3}));
/// ```
pub fn bits(octets: &[u8], length: usize) -> Value {
    let mut members = Map::new();
    members.push("value", Value::String(hex(octets).into()));
    members.push("length", Value::Number(Number::from(length)));
    Value::Object(members)
}

/// Returns the tree of a choice: an object with one member.
///
/// For an alternative without content, use [`text`] with its name.
pub fn alternative(name: impl Into<Cow<'static, str>>, value: Value) -> Value {
    let mut members = Map::new();
    members.push(name, value);
    Value::Object(members)
}
