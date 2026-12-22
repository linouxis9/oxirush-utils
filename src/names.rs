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

//! How two names are compared.

// The lower case of each ASCII letter, each digit as it is, and 0 for any other octet.
const FOLDED: [u8; 256] = {
    let mut folded = [0; 256];
    let mut octet = 0;
    while octet < folded.len() {
        if (octet as u8).is_ascii_alphanumeric() {
            folded[octet] = (octet as u8).to_ascii_lowercase();
        }
        octet += 1;
    }
    folded
};

// The next letter or digit of a name, or 0 at its end.
#[inline]
const fn next(name: &[u8], at: &mut usize) -> u8 {
    while *at < name.len() {
        let folded = FOLDED[name[*at] as usize];
        *at += 1;
        if folded != 0 {
            return folded;
        }
    }
    0
}

// Compares the ASCII letters and digits, without case. A constant function, so that
// the macros compare the names of a table as a tree does.
#[inline]
pub(crate) const fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j, mut found) = (0, 0, false);
    loop {
        let (x, y) = (next(a, &mut i), next(b, &mut j));
        if x != y {
            return false;
        }
        if x == 0 {
            return found;
        }
        found = true;
    }
}

// Whether a tree takes two names for one. Names without a letter or a digit, such as
// `-`, equal only themselves.
#[cfg(feature = "fields")]
pub(crate) const fn clash(a: &str, b: &str) -> bool {
    let (x, y) = (a.as_bytes(), b.as_bytes());
    let mut at = 0;
    while at < x.len() && at < y.len() && x[at] == y[at] {
        at += 1;
    }
    same(a, b) || at == x.len() && at == y.len()
}
