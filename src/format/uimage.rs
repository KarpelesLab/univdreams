//! U-Boot legacy images (`mkimage`): a 64-byte big-endian header —
//! magic `27 05 19 56`, CRCs, load and entry addresses, OS, CPU,
//! image type, compression and a 32-byte name — then the payload.

#![allow(clippy::cast_possible_truncation)]

use super::gzip::crc32;

/// `IH_MAGIC`.
pub const MAGIC: u32 = 0x2705_1956;
/// Header size.
pub const HEADER_LEN: usize = 64;

/// The parsed header and the payload's place.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UImage {
    /// Header CRC-32 as written (computed with this field zeroed).
    pub hcrc: u32,
    /// Creation time (Unix seconds).
    pub time: u32,
    /// Payload size as written.
    pub size: u32,
    pub load: u32,
    pub entry: u32,
    /// Payload CRC-32 as written.
    pub dcrc: u32,
    /// `IH_OS_*`.
    pub os: u8,
    /// `IH_ARCH_*`.
    pub arch: u8,
    /// `IH_TYPE_*`.
    pub image_type: u8,
    /// `IH_COMP_*`: 0 none, 1 gzip, 2 bzip2, 3 lzma, 4 lzo, 5 lz4, 6 zstd.
    pub comp: u8,
    /// The 32-byte name field.
    pub name: [u8; 32],
}

impl UImage {
    /// Parse the header at the start of `bytes`; the payload is
    /// `bytes[64..64 + size]`, which must fit.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let be = |at: usize| u32::from_be_bytes(bytes[at..at + 4].try_into().expect("4 bytes"));
        if bytes.len() < HEADER_LEN || be(0) != MAGIC {
            return None;
        }
        let img = Self {
            hcrc: be(4),
            time: be(8),
            size: be(12),
            load: be(16),
            entry: be(20),
            dcrc: be(24),
            os: bytes[28],
            arch: bytes[29],
            image_type: bytes[30],
            comp: bytes[31],
            name: bytes[32..64].try_into().expect("32 bytes"),
        };
        (bytes.len() - HEADER_LEN >= img.size as usize).then_some(img)
    }

    /// The 64 header bytes.
    #[must_use]
    pub fn header(&self) -> [u8; HEADER_LEN] {
        let mut h = [0u8; HEADER_LEN];
        for (at, v) in [
            (0, MAGIC),
            (4, self.hcrc),
            (8, self.time),
            (12, self.size),
            (16, self.load),
            (20, self.entry),
            (24, self.dcrc),
        ] {
            h[at..at + 4].copy_from_slice(&v.to_be_bytes());
        }
        h[28] = self.os;
        h[29] = self.arch;
        h[30] = self.image_type;
        h[31] = self.comp;
        h[32..].copy_from_slice(&self.name);
        h
    }

    /// The header CRC this header should carry.
    #[must_use]
    pub fn computed_hcrc(&self) -> u32 {
        let mut h = self.header();
        h[4..8].fill(0);
        crc32(&h)
    }

    /// The `arch` name univdreams uses for `IH_ARCH_*`, when it has one.
    #[must_use]
    pub fn arch_name(&self) -> Option<&'static str> {
        Some(match self.arch {
            1 => "alpha",
            2 => "arm",
            3 => "i386",
            4 => "ia64",
            5 => "mips",
            6 => "mips64",
            7 => "ppc",
            8 => "s390",
            9 => "sh",
            10 => "sparc",
            11 => "sparc64",
            12 => "m68k",
            14 => "microblaze",
            15 => "altera_nios2",
            16 => "blackfin",
            17 => "avr32",
            20 => "nds32",
            22 => "aarch64",
            24 => "x86_64",
            25 => "xtensa",
            26 => "riscv",
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip_and_crc() {
        let mut name = [0u8; 32];
        name[..4].copy_from_slice(b"test");
        let mut img = UImage {
            hcrc: 0,
            time: 1,
            size: 4,
            load: 0x8000,
            entry: 0x8000,
            dcrc: crc32(b"\0\0\0\0"),
            os: 5,
            arch: 2,
            image_type: 2,
            comp: 0,
            name,
        };
        img.hcrc = img.computed_hcrc();
        let mut bytes = img.header().to_vec();
        bytes.extend_from_slice(&[0; 4]);
        assert_eq!(UImage::parse(&bytes), Some(img.clone()));
        assert_eq!(img.arch_name(), Some("arm"));
        assert!(UImage::parse(&bytes[..66]).is_none());
    }
}
