//! LHA archive members (`-lh5-` and stored `-lh0-`, level-1 headers)
//! as Award BIOS images chain them: the ROM's compressed modules, one
//! after another, each followed by the end-of-archive byte.
//!
//! The header is ar002's (Haruhiko Okumura's archiver, the basis of
//! LHA 2.x): header size and sum, method, compressed and original
//! sizes, a 4-byte time field (Award keeps the module's load segment
//! there), attribute `0x20`, level 1, the name, the data's CRC-16, OS
//! byte `0x20` and an empty extension list. The `-lh5-` stream is
//! decoded by [`crate::format::tiano`] (the EFI 1.1 format is the same
//! bit stream) and re-made by its port of ar002's encoder.

// A name is at most 230 bytes: the header size is one byte.
#![allow(clippy::cast_possible_truncation)]

use crate::format::tiano;

/// A level-1 LHA member header with no extension headers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Header {
    /// `-lh5-` or `-lh0-`.
    pub method: [u8; 5],
    pub csize: u32,
    pub osize: u32,
    /// The DOS time stamp; Award's load address.
    pub time: u32,
    pub attr: u8,
    pub name: Vec<u8>,
    /// CRC-16 (ARC) of the original data.
    pub crc: u16,
    pub os: u8,
    /// The header sum, as stored.
    pub sum: u8,
}

/// The methods handled.
pub const METHODS: [&[u8; 5]; 2] = [b"-lh5-", b"-lh0-"];

impl Header {
    /// The header at the start of `bytes` and its length, if it is a
    /// level-1 `-lh5-`/`-lh0-` header with a correct size, no
    /// extension headers, and data that fits.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<(Self, usize)> {
        let size = usize::from(*bytes.first()?);
        let h = bytes.get(..size + 2)?;
        let method: [u8; 5] = h.get(2..7)?.try_into().ok()?;
        if !METHODS.contains(&&method) || h.get(20) != Some(&1) {
            return None;
        }
        let name_len = usize::from(h[21]);
        if size != 25 + name_len {
            return None;
        }
        let le32 = |at: usize| u32::from_le_bytes(h[at..at + 4].try_into().expect("4 bytes"));
        let tail = &h[22 + name_len..];
        if tail[3..5] != [0, 0] {
            return None;
        }
        let header = Header {
            method,
            csize: le32(7),
            osize: le32(11),
            time: le32(15),
            attr: h[19],
            name: h[22..22 + name_len].to_vec(),
            crc: u16::from_le_bytes([tail[0], tail[1]]),
            os: tail[2],
            sum: h[1],
        };
        if header.sum != sum(&h[2..]) {
            return None;
        }
        bytes.get(size + 2..(size + 2).checked_add(header.csize as usize)?)?;
        Some((header, size + 2))
    }

    /// The header bytes, with the stored sum.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = self.body();
        out[1] = self.sum;
        out
    }

    /// The header bytes with the sum computed.
    #[must_use]
    pub fn write_derived(&self) -> Vec<u8> {
        let mut out = self.body();
        out[1] = sum(&out[2..]);
        out
    }

    /// The sum the header's bytes give.
    #[must_use]
    pub fn derived_sum(&self) -> u8 {
        sum(&self.body()[2..])
    }

    fn body(&self) -> Vec<u8> {
        let mut out = vec![(25 + self.name.len()) as u8, 0];
        out.extend(self.method);
        for v in [self.csize, self.osize, self.time] {
            out.extend(v.to_le_bytes());
        }
        out.extend([self.attr, 1, self.name.len() as u8]);
        out.extend(&self.name);
        out.extend(self.crc.to_le_bytes());
        out.extend([self.os, 0, 0]);
        out
    }
}

fn sum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |s, &b| s.wrapping_add(b))
}

/// CRC-16/ARC, LHA's data check.
#[must_use]
pub fn crc16(data: &[u8]) -> u16 {
    data.iter().fold(0u16, |mut crc, &b| {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
        }
        crc
    })
}

/// Decode a `-lh5-` stream of `osize` bytes.
#[must_use]
pub fn decode_lh5(stream: &[u8], osize: u32) -> Option<Vec<u8>> {
    let mut efi = u32::try_from(stream.len()).ok()?.to_le_bytes().to_vec();
    efi.extend(osize.to_le_bytes());
    efi.extend(stream);
    tiano::decompress(&efi, tiano::Version::Efi).filter(|d| d.len() == osize as usize)
}
