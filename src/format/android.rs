//! Android boot images (`ANDROID!`, header versions 0 to 2): a header
//! page, then the kernel, ramdisk and second-stage images, each padded
//! to the page size.
//!
//! The header fields up to the extra command line are parsed; the rest
//! of the header page (version 1 and 2 fields, padding) and whatever
//! follows the second-stage image (a recovery DTBO, a DTB, signatures)
//! are kept as bytes.

#![allow(clippy::cast_possible_truncation)]

/// The magic.
pub const MAGIC: [u8; 8] = *b"ANDROID!";
/// Bytes of the header that are parsed.
pub const HEADER_LEN: usize = 1632;

/// The parsed header.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct BootImage {
    pub kernel_size: u32,
    pub kernel_addr: u32,
    pub ramdisk_size: u32,
    pub ramdisk_addr: u32,
    pub second_size: u32,
    pub second_addr: u32,
    pub tags_addr: u32,
    pub page_size: u32,
    /// `header_version` (a DT size on some older vendor images).
    pub header_version: u32,
    pub os_version: u32,
    /// 16 bytes.
    pub name: Vec<u8>,
    /// 512 bytes.
    pub cmdline: Vec<u8>,
    /// 32 bytes (a SHA-1 digest, padded).
    pub id: Vec<u8>,
    /// 1024 bytes.
    pub extra_cmdline: Vec<u8>,
}

impl BootImage {
    /// Parse the header of `bytes`: `None` unless the page size is a
    /// power of two from 2 KiB to 64 KiB and the images fit.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.get(..8)? != MAGIC || bytes.len() < HEADER_LEN {
            return None;
        }
        let w = |i: usize| u32::from_le_bytes(bytes[8 + i * 4..12 + i * 4].try_into().expect("4"));
        let img = Self {
            kernel_size: w(0),
            kernel_addr: w(1),
            ramdisk_size: w(2),
            ramdisk_addr: w(3),
            second_size: w(4),
            second_addr: w(5),
            tags_addr: w(6),
            page_size: w(7),
            header_version: w(8),
            os_version: w(9),
            name: bytes[48..64].to_vec(),
            cmdline: bytes[64..576].to_vec(),
            id: bytes[576..608].to_vec(),
            extra_cmdline: bytes[608..1632].to_vec(),
        };
        let page = img.page_size as usize;
        if !page.is_power_of_two() || !(2048..=65536).contains(&page) {
            return None;
        }
        (img.images_end()? <= bytes.len()).then_some(img)
    }

    fn padded(&self, n: u32) -> Option<usize> {
        (n as usize).checked_next_multiple_of(self.page_size as usize)
    }

    /// Where the kernel, ramdisk and second image start, and where the
    /// second image's padding ends.
    #[must_use]
    pub fn offsets(&self) -> Option<[usize; 4]> {
        let k = self.page_size as usize;
        let r = k.checked_add(self.padded(self.kernel_size)?)?;
        let s = r.checked_add(self.padded(self.ramdisk_size)?)?;
        let e = s.checked_add(self.padded(self.second_size)?)?;
        Some([k, r, s, e])
    }

    fn images_end(&self) -> Option<usize> {
        Some(self.offsets()?[3])
    }

    /// The parsed header bytes (the first [`HEADER_LEN`]).
    #[must_use]
    pub fn header(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for v in [
            self.kernel_size,
            self.kernel_addr,
            self.ramdisk_size,
            self.ramdisk_addr,
            self.second_size,
            self.second_addr,
            self.tags_addr,
            self.page_size,
            self.header_version,
            self.os_version,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&self.name);
        out.extend_from_slice(&self.cmdline);
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.extra_cmdline);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip() {
        let img = BootImage {
            kernel_size: 5,
            kernel_addr: 0x8000,
            ramdisk_size: 0,
            ramdisk_addr: 0x0100_0000,
            second_size: 0,
            second_addr: 0,
            tags_addr: 0x100,
            page_size: 2048,
            header_version: 0,
            os_version: 0,
            name: vec![0; 16],
            cmdline: vec![0; 512],
            id: vec![0; 32],
            extra_cmdline: vec![0; 1024],
        };
        let mut bytes = img.header();
        bytes.resize(4096, 0);
        assert_eq!(BootImage::parse(&bytes), Some(img.clone()));
        assert_eq!(img.offsets(), Some([2048, 4096, 4096, 4096]));
    }
}
