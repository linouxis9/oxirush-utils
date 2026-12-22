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

//! The temporary identities: 5G-GUTI, 5G-S-TMSI, EPS GUTI and S-TMSI.

use super::text::{Text, hexadecimal};
use super::{Error, Fault, Faults, Plmn, Tolerated};
use core::fmt;
use core::str::FromStr;

fn within(member: &'static str, value: u64, max: u64) -> Result<(), Error> {
    match value <= max {
        true => Ok(()),
        false => Err(Error::new(member, Fault::Range { given: value, max })),
    }
}

fn sized<const N: usize>(member: &'static str, octets: &[u8]) -> Result<[u8; N], Error> {
    <[u8; N]>::try_from(octets).map_err(|_| Error::length(member, "octets", octets.len(), N, N))
}

// A set spare bit (bit 4) is tolerated; any other wrong bit is not.
fn first_octet(
    member: &'static str,
    given: u8,
    expected: u8,
    faults: &mut Faults,
) -> Result<(), Error> {
    if given == expected {
        Ok(())
    } else if given & 0xf7 == expected {
        faults.push(Error::new(member, Fault::Spare { given }));
        Ok(())
    } else {
        Err(Error::new(member, Fault::Octet { given, expected }))
    }
}

// Fails with the first tolerated error.
fn strict<T>(read: Tolerated<T>) -> Result<T, Error> {
    match read.1.first() {
        Some(fault) => Err(*fault),
        None => Ok(read.0),
    }
}

/// A 5G-S-TMSI (TS 23.003 clause 2.10.1).
///
/// | Part | Bits |
/// |------|------|
/// | AMF Set ID | 10 |
/// | AMF Pointer | 6 |
/// | 5G-TMSI | 32 |
///
/// The text form is `5g-s-tmsi-` and 12 hexadecimal digits.
///
/// ```
/// use oxirush_utils::identity::STmsi5g;
///
/// let s_tmsi = STmsi5g::new(0x3fe, 0x01, 0xdead_beef)?;
/// assert_eq!(s_tmsi.to_nas_octets(), [0xf4, 0xff, 0x81, 0xde, 0xad, 0xbe, 0xef]);
/// assert_eq!(s_tmsi.to_string(), "5g-s-tmsi-ff81deadbeef");
/// assert_eq!("5g-s-tmsi-ff81deadbeef".parse::<STmsi5g>()?, s_tmsi);
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct STmsi5g {
    amf_set_id: u16,
    amf_pointer: u8,
    tmsi: u32,
}

impl STmsi5g {
    /// Creates a 5G-S-TMSI from its parts.
    ///
    /// # Errors
    ///
    /// - `amf_set_id` is above 1023.
    /// - `amf_pointer` is above 63.
    pub fn new(amf_set_id: u16, amf_pointer: u8, tmsi: u32) -> Result<Self, Error> {
        within("amf-set-id", amf_set_id.into(), 0x3ff)?;
        within("amf-pointer", amf_pointer.into(), 0x3f)?;
        Ok(Self {
            amf_set_id,
            amf_pointer,
            tmsi,
        })
    }

    /// Returns the AMF Set ID (10 bits).
    pub fn amf_set_id(&self) -> u16 {
        self.amf_set_id
    }

    /// Returns the AMF Pointer (6 bits).
    pub fn amf_pointer(&self) -> u8 {
        self.amf_pointer
    }

    /// Returns the 5G-TMSI.
    pub fn tmsi(&self) -> u32 {
        self.tmsi
    }

    /// Returns the 5G-S-TMSI as a 48-bit number, as NGAP and RRC carry it.
    ///
    /// The AMF Set ID is in the high bits, then the AMF Pointer, then the
    /// 5G-TMSI.
    pub fn to_u64(&self) -> u64 {
        u64::from(self.amf_set_id) << 38 | u64::from(self.amf_pointer) << 32 | u64::from(self.tmsi)
    }

    /// Creates a 5G-S-TMSI from a 48-bit number.
    ///
    /// # Errors
    ///
    /// `bits` does not fit in 48 bits.
    pub fn from_u64(bits: u64) -> Result<Self, Error> {
        within("5g-s-tmsi", bits, (1 << 48) - 1)?;
        Ok(Self {
            amf_set_id: (bits >> 38) as u16,
            amf_pointer: (bits >> 32) as u8 & 0x3f,
            tmsi: bits as u32,
        })
    }

    fn parts(&self) -> [u8; 6] {
        let [_, _, parts @ ..] = self.to_u64().to_be_bytes();
        parts
    }

    fn from_parts(parts: [u8; 6]) -> Self {
        let [a, b, c, d, e, f] = parts;
        let bits = u64::from_be_bytes([0, 0, a, b, c, d, e, f]);
        Self {
            amf_set_id: (bits >> 38) as u16,
            amf_pointer: (bits >> 32) as u8 & 0x3f,
            tmsi: bits as u32,
        }
    }

    /// Encodes the 5G-S-TMSI as a 5GS mobile identity (TS 24.501 clause
    /// 9.11.3.4).
    pub fn to_nas_octets(&self) -> [u8; 7] {
        let [a, b, c, d, e, f] = self.parts();
        [0xf4, a, b, c, d, e, f]
    }

    /// Decodes a 5G-S-TMSI from a 5GS mobile identity.
    ///
    /// # Errors
    ///
    /// `octets` is not 7 octets, or the first octet is not `0xf4`.
    pub fn from_nas_octets(octets: &[u8]) -> Result<Self, Error> {
        strict(Self::from_nas_octets_tolerant(octets)?)
    }

    /// Decodes like [`from_nas_octets`](Self::from_nas_octets), but accepts a
    /// set spare bit.
    ///
    /// The spare bit is bit 4 of the first octet. If it is set, it is reported
    /// in the list of errors.
    ///
    /// # Errors
    ///
    /// `octets` is not 7 octets, or the first octet is neither `0xf4` nor
    /// `0xfc`.
    pub fn from_nas_octets_tolerant(octets: &[u8]) -> Result<Tolerated<Self>, Error> {
        let [first, parts @ ..] = sized::<7>("5g-s-tmsi", octets)?;
        let mut faults = Faults::new();
        first_octet("5g-s-tmsi", first, 0xf4, &mut faults)?;
        Ok((Self::from_parts(parts), faults))
    }
}

impl fmt::Display for STmsi5g {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = Text::<22>::new();
        text.push("5g-s-tmsi-");
        text.push_hex(self.to_u64(), 12);
        text.write(f)
    }
}

impl fmt::Debug for STmsi5g {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "STmsi5g({self})")
    }
}

impl FromStr for STmsi5g {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let expected = "the form of 5g-s-tmsi-ff81deadbeef";
        text.strip_prefix("5g-s-tmsi-")
            .and_then(|digits| hexadecimal(digits, 12))
            .ok_or(Error::new("5g-s-tmsi", Fault::Form { expected }))
            .and_then(Self::from_u64)
    }
}

/// A 5G-GUTI (TS 23.003 clause 2.10.1): a PLMN, an AMF Region ID and a
/// 5G-S-TMSI.
///
/// The text form is `5g-guti-`, the digits of the MCC and MNC, then 14
/// hexadecimal digits.
///
/// ```
/// use oxirush_utils::identity::{Guti5g, Plmn};
///
/// let guti = Guti5g::new(Plmn::new("208", "93")?, 0xca, 0x3fe, 0x01, 0xdead_beef)?;
/// let octets = guti.to_nas_octets();
/// assert_eq!(octets, [0xf2, 0x02, 0xf8, 0x39, 0xca, 0xff, 0x81, 0xde, 0xad, 0xbe, 0xef]);
/// assert_eq!(Guti5g::from_nas_octets(&octets)?, guti);
/// assert_eq!(guti.to_string(), "5g-guti-20893caff81deadbeef");
/// assert_eq!("5g-guti-20893caff81deadbeef".parse::<Guti5g>()?, guti);
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Guti5g {
    plmn: Plmn,
    amf_region_id: u8,
    s_tmsi: STmsi5g,
}

impl Guti5g {
    /// Creates a 5G-GUTI from its parts.
    ///
    /// # Errors
    ///
    /// - `amf_set_id` is above 1023.
    /// - `amf_pointer` is above 63.
    pub fn new(
        plmn: Plmn,
        amf_region_id: u8,
        amf_set_id: u16,
        amf_pointer: u8,
        tmsi: u32,
    ) -> Result<Self, Error> {
        let s_tmsi = STmsi5g::new(amf_set_id, amf_pointer, tmsi)?;
        Ok(Self::of(plmn, amf_region_id, s_tmsi))
    }

    fn of(plmn: Plmn, amf_region_id: u8, s_tmsi: STmsi5g) -> Self {
        Self {
            plmn,
            amf_region_id,
            s_tmsi,
        }
    }

    /// Returns the PLMN.
    pub fn plmn(&self) -> Plmn {
        self.plmn
    }

    /// Returns the AMF Region ID.
    pub fn amf_region_id(&self) -> u8 {
        self.amf_region_id
    }

    /// Returns the AMF Set ID (10 bits).
    pub fn amf_set_id(&self) -> u16 {
        self.s_tmsi.amf_set_id
    }

    /// Returns the AMF Pointer (6 bits).
    pub fn amf_pointer(&self) -> u8 {
        self.s_tmsi.amf_pointer
    }

    /// Returns the 5G-TMSI.
    pub fn tmsi(&self) -> u32 {
        self.s_tmsi.tmsi
    }

    /// Returns the 5G-S-TMSI: the 5G-GUTI without its PLMN and AMF Region ID.
    pub fn s_tmsi(&self) -> STmsi5g {
        self.s_tmsi
    }

    /// Encodes the 5G-GUTI as a 5GS mobile identity (TS 24.501 clause
    /// 9.11.3.4).
    pub fn to_nas_octets(&self) -> [u8; 11] {
        let [p1, p2, p3] = self.plmn.to_nas_octets();
        let [a, b, c, d, e, f] = self.s_tmsi.parts();
        [0xf2, p1, p2, p3, self.amf_region_id, a, b, c, d, e, f]
    }

    /// Decodes a 5G-GUTI from a 5GS mobile identity.
    ///
    /// # Errors
    ///
    /// - `octets` is not 11 octets.
    /// - The first octet is not `0xf2`.
    /// - The PLMN is invalid.
    pub fn from_nas_octets(octets: &[u8]) -> Result<Self, Error> {
        strict(Self::from_nas_octets_tolerant(octets)?)
    }

    /// Decodes like [`from_nas_octets`](Self::from_nas_octets), but accepts a
    /// set spare bit.
    ///
    /// The spare bit is bit 4 of the first octet. If it is set, it is reported
    /// in the list of errors.
    ///
    /// # Errors
    ///
    /// - `octets` is not 11 octets.
    /// - The first octet is neither `0xf2` nor `0xfa`.
    /// - The PLMN is invalid.
    pub fn from_nas_octets_tolerant(octets: &[u8]) -> Result<Tolerated<Self>, Error> {
        let [first, p1, p2, p3, amf_region_id, parts @ ..] = sized::<11>("5g-guti", octets)?;
        let mut faults = Faults::new();
        first_octet("5g-guti", first, 0xf2, &mut faults)?;
        let plmn = Plmn::from_nas_octets([p1, p2, p3])?;
        let guti = Self::of(plmn, amf_region_id, STmsi5g::from_parts(parts));
        Ok((guti, faults))
    }

    /// Maps the 5G-GUTI to an EPS GUTI, for a UE that moves from 5GS to EPS (TS
    /// 23.003 clause 2.10.2.1.2).
    ///
    /// [`GutiEps::to_mapped_5g`] maps it back.
    ///
    /// ```
    /// use oxirush_utils::identity::{Guti5g, GutiEps, Plmn};
    ///
    /// let plmn = Plmn::new("208", "93")?;
    /// let guti = Guti5g::new(plmn, 0xca, 0x3fe, 0x01, 0xdead_beef)?;
    /// assert_eq!(guti.to_mapped_eps(), GutiEps::new(plmn, 0xcaff, 0x81, 0xdead_beef));
    /// assert_eq!(guti.to_mapped_eps().to_mapped_5g(), guti);
    /// # Ok::<(), oxirush_utils::identity::Error>(())
    /// ```
    pub fn to_mapped_eps(&self) -> GutiEps {
        let [_, _, _, _, amf_region_id, set_high, set_low_and_pointer, ..] = self.to_nas_octets();
        let mme_group_id = u16::from_be_bytes([amf_region_id, set_high]);
        GutiEps::new(self.plmn, mme_group_id, set_low_and_pointer, self.tmsi())
    }
}

impl fmt::Display for Guti5g {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rest = u64::from(self.amf_region_id) << 48 | self.s_tmsi.to_u64();
        write_guti(f, "5g-guti-", self.plmn, rest)
    }
}

impl fmt::Debug for Guti5g {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guti5g({self})")
    }
}

fn write_guti(f: &mut fmt::Formatter<'_>, prefix: &str, plmn: Plmn, rest: u64) -> fmt::Result {
    let mut text = Text::<28>::new();
    text.push(prefix);
    let (mcc, mnc) = plmn.parts();
    text.push(mcc);
    text.push(mnc);
    text.push_hex(rest, 14);
    text.write(f)
}

fn written(member: &'static str, prefix: &str, text: &str) -> Result<(Plmn, u64), Error> {
    let expected = match prefix {
        "5g-guti-" => "the form of 5g-guti-20893caff81deadbeef",
        _ => "the form of 4g-guti-20893000201deadbeef",
    };
    let form = Error::new(member, Fault::Form { expected });
    let rest = text.strip_prefix(prefix).ok_or(form)?;
    if !rest.is_ascii() || !(19..=20).contains(&rest.len()) {
        return Err(form);
    }
    let (plmn, bits) = rest.split_at(rest.len() - 14);
    let plmn = Plmn::new(&plmn[..3], &plmn[3..])?;
    Ok((plmn, hexadecimal(bits, 14).ok_or(form)?))
}

impl FromStr for Guti5g {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let (plmn, bits) = written("5g-guti", "5g-guti-", text)?;
        let s_tmsi = STmsi5g::from_u64(bits & ((1 << 48) - 1))?;
        Ok(Self::of(plmn, (bits >> 48) as u8, s_tmsi))
    }
}

/// An EPS S-TMSI: the MME Code and the M-TMSI (TS 23.003 clause 2.8.1).
///
/// The text form is `s-tmsi-` and 10 hexadecimal digits.
///
/// ```
/// use oxirush_utils::identity::STmsiEps;
///
/// let s_tmsi = STmsiEps::new(0x01, 0xdead_beef);
/// assert_eq!((s_tmsi.mme_code(), s_tmsi.m_tmsi()), (0x01, 0xdead_beef));
/// assert_eq!(s_tmsi.to_string(), "s-tmsi-01deadbeef");
/// assert_eq!("s-tmsi-01deadbeef".parse(), Ok(s_tmsi));
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct STmsiEps {
    mme_code: u8,
    m_tmsi: u32,
}

impl STmsiEps {
    /// Creates an S-TMSI from its parts.
    pub fn new(mme_code: u8, m_tmsi: u32) -> Self {
        Self { mme_code, m_tmsi }
    }

    /// Returns the MME Code.
    pub fn mme_code(&self) -> u8 {
        self.mme_code
    }

    /// Returns the M-TMSI.
    pub fn m_tmsi(&self) -> u32 {
        self.m_tmsi
    }

    fn to_u64(self) -> u64 {
        u64::from(self.mme_code) << 32 | u64::from(self.m_tmsi)
    }
}

impl fmt::Display for STmsiEps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut text = Text::<17>::new();
        text.push("s-tmsi-");
        text.push_hex(self.to_u64(), 10);
        text.write(f)
    }
}

impl fmt::Debug for STmsiEps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "STmsiEps({self})")
    }
}

impl FromStr for STmsiEps {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let expected = "the form of s-tmsi-01deadbeef";
        text.strip_prefix("s-tmsi-")
            .and_then(|digits| hexadecimal(digits, 10))
            .map(|bits| Self::new((bits >> 32) as u8, bits as u32))
            .ok_or(Error::new("s-tmsi", Fault::Form { expected }))
    }
}

/// An EPS GUTI (TS 23.003 clause 2.8.1).
///
/// | Part | Bits |
/// |------|------|
/// | PLMN | 24 |
/// | MME Group ID | 16 |
/// | MME Code | 8 |
/// | M-TMSI | 32 |
///
/// The text form is `4g-guti-`, the digits of the MCC and MNC, then 14
/// hexadecimal digits.
///
/// ```
/// use oxirush_utils::identity::{GutiEps, Plmn};
///
/// let guti = GutiEps::new(Plmn::new("208", "93")?, 0x0002, 0x01, 0xdead_beef);
/// let octets = guti.to_nas_octets();
/// assert_eq!(octets, [0xf6, 0x02, 0xf8, 0x39, 0x00, 0x02, 0x01, 0xde, 0xad, 0xbe, 0xef]);
/// assert_eq!(GutiEps::from_nas_octets(&octets)?, guti);
/// assert_eq!(guti.to_string(), "4g-guti-20893000201deadbeef");
/// # Ok::<(), oxirush_utils::identity::Error>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GutiEps {
    plmn: Plmn,
    mme_group_id: u16,
    s_tmsi: STmsiEps,
}

impl GutiEps {
    /// Creates a GUTI from its parts.
    pub fn new(plmn: Plmn, mme_group_id: u16, mme_code: u8, m_tmsi: u32) -> Self {
        Self {
            plmn,
            mme_group_id,
            s_tmsi: STmsiEps::new(mme_code, m_tmsi),
        }
    }

    /// Returns the PLMN.
    pub fn plmn(&self) -> Plmn {
        self.plmn
    }

    /// Returns the MME Group ID.
    pub fn mme_group_id(&self) -> u16 {
        self.mme_group_id
    }

    /// Returns the MME Code.
    pub fn mme_code(&self) -> u8 {
        self.s_tmsi.mme_code
    }

    /// Returns the M-TMSI.
    pub fn m_tmsi(&self) -> u32 {
        self.s_tmsi.m_tmsi
    }

    /// Returns the S-TMSI: the GUTI without its PLMN and MME Group ID.
    pub fn s_tmsi(&self) -> STmsiEps {
        self.s_tmsi
    }

    /// Encodes the GUTI as an EPS mobile identity (TS 24.301 clause 9.9.3.12).
    pub fn to_nas_octets(&self) -> [u8; 11] {
        let [p1, p2, p3] = self.plmn.to_nas_octets();
        let [g1, g2] = self.mme_group_id.to_be_bytes();
        let [t1, t2, t3, t4] = self.s_tmsi.m_tmsi.to_be_bytes();
        [
            0xf6,
            p1,
            p2,
            p3,
            g1,
            g2,
            self.s_tmsi.mme_code,
            t1,
            t2,
            t3,
            t4,
        ]
    }

    /// Decodes a GUTI from an EPS mobile identity.
    ///
    /// # Errors
    ///
    /// - `octets` is not 11 octets.
    /// - The first octet is not `0xf6`.
    /// - The PLMN is invalid.
    pub fn from_nas_octets(octets: &[u8]) -> Result<Self, Error> {
        let [first, p1, p2, p3, g1, g2, mme_code, tmsi @ ..] = sized::<11>("guti", octets)?;
        if first != 0xf6 {
            let fault = Fault::Octet {
                given: first,
                expected: 0xf6,
            };
            return Err(Error::new("guti", fault));
        }
        let plmn = Plmn::from_nas_octets([p1, p2, p3])?;
        let mme_group_id = u16::from_be_bytes([g1, g2]);
        Ok(Self::new(
            plmn,
            mme_group_id,
            mme_code,
            u32::from_be_bytes(tmsi),
        ))
    }

    /// Maps the GUTI to a 5G-GUTI, for a UE that moves from EPS to 5GS (TS
    /// 23.003 clause 2.10.2.2.2).
    ///
    /// [`Guti5g::to_mapped_eps`] maps it back.
    ///
    /// ```
    /// use oxirush_utils::identity::{Guti5g, GutiEps, Plmn};
    ///
    /// let plmn = Plmn::new("208", "93")?;
    /// let guti = GutiEps::new(plmn, 0x0100, 0x41, 0xc000_04f4);
    /// assert_eq!(guti.to_mapped_5g(), Guti5g::new(plmn, 0x01, 0x001, 0x01, 0xc000_04f4)?);
    /// # Ok::<(), oxirush_utils::identity::Error>(())
    /// ```
    pub fn to_mapped_5g(&self) -> Guti5g {
        let [amf_region_id, set_high] = self.mme_group_id.to_be_bytes();
        let [t1, t2, t3, t4] = self.s_tmsi.m_tmsi.to_be_bytes();
        let parts = [set_high, self.s_tmsi.mme_code, t1, t2, t3, t4];
        Guti5g::of(self.plmn, amf_region_id, STmsi5g::from_parts(parts))
    }
}

impl fmt::Display for GutiEps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rest = u64::from(self.mme_group_id) << 40 | self.s_tmsi.to_u64();
        write_guti(f, "4g-guti-", self.plmn, rest)
    }
}

impl fmt::Debug for GutiEps {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GutiEps({self})")
    }
}

impl FromStr for GutiEps {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let (plmn, bits) = written("guti", "4g-guti-", text)?;
        Ok(Self::new(
            plmn,
            (bits >> 40) as u16,
            (bits >> 32) as u8,
            bits as u32,
        ))
    }
}
