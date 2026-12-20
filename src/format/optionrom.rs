//! PCI expansion ROMs: images laid end to end, each starting `55 AA`.
//!
//! An image's PCI data structure (`PCIR`, pointed to from offset
//! `0x18`) gives its length in 512-byte units, its code type (0 x86,
//! 3 EFI) and whether it is the last image. A legacy x86 image is its
//! init code; an EFI image's header (`0EF1` signature) gives its
//! subsystem, machine, whether the PE image is EfiCompress-ed, and
//! where the image starts. ISA-era ROMs without a `PCIR` are one image
//! of the size byte at offset 2.

/// Code type of x86 images.
pub const CODE_X86: u8 = 0;
/// Code type of EFI images.
pub const CODE_EFI: u8 = 3;
/// The EFI image header's signature.
pub const EFI_SIGNATURE: u32 = 0x0EF1;

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

/// One ROM image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Image<'a> {
    /// Offset in the ROM.
    pub at: usize,
    /// The whole image.
    pub bytes: &'a [u8],
    /// The `PCIR` code type; `None` without a `PCIR`.
    pub code_type: Option<u8>,
}

/// An EFI image's header fields and where its PE image lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EfiHeader {
    pub subsystem: u16,
    pub machine: u16,
    /// 1: the PE image is EfiCompress-ed.
    pub compression: u16,
    /// Offset of the (compressed) PE image in the ROM image.
    pub image_offset: u16,
}

impl EfiHeader {
    #[must_use]
    pub fn parse(image: &[u8]) -> Option<EfiHeader> {
        let sig = u32::from_le_bytes(image.get(4..8)?.try_into().ok()?);
        (sig == EFI_SIGNATURE).then_some(EfiHeader {
            subsystem: u16_at(image, 8)?,
            machine: u16_at(image, 10)?,
            compression: u16_at(image, 12)?,
            image_offset: u16_at(image, 0x16)?,
        })
    }
}

/// The images of a ROM and where the last one ends. `None` if `rom`
/// doesn't start with an image.
#[must_use]
pub fn images(rom: &[u8]) -> Option<(Vec<Image<'_>>, usize)> {
    let mut out = Vec::new();
    let mut at = 0;
    while rom.get(at..at + 2) == Some(&[0x55, 0xAA]) {
        let pcir = at + usize::from(u16_at(rom, at + 0x18).unwrap_or(0));
        let (len, code_type, last) = if pcir > at && rom.get(pcir..pcir + 4) == Some(b"PCIR") {
            let len = usize::from(u16_at(rom, pcir + 0x10)?) * 512;
            let ind = *rom.get(pcir + 0x15)?;
            (len, Some(*rom.get(pcir + 0x14)?), ind & 0x80 != 0)
        } else if out.is_empty() {
            // An ISA-era ROM: its size byte, in 512-byte units.
            (usize::from(*rom.get(at + 2)?) * 512, None, true)
        } else {
            break;
        };
        if len == 0 || at + len > rom.len() {
            break;
        }
        out.push(Image {
            at,
            bytes: &rom[at..at + len],
            code_type,
        });
        at += len;
        if last {
            break;
        }
    }
    (!out.is_empty()).then_some((out, at))
}

/// The length of the PE image at the start of `pe`: the end of its
/// headers or of its last section's raw data, whichever is further.
#[must_use]
pub fn pe_len(pe: &[u8]) -> Option<usize> {
    let p = crate::format::pe::PeFile::parse(pe).ok()?;
    let mut end = p.optional.as_ref()?.size_of_headers as usize;
    for s in &p.sections {
        if s.size_of_raw_data > 0 {
            end = end.max(s.pointer_to_raw_data as usize + s.size_of_raw_data as usize);
        }
    }
    (end <= pe.len()).then_some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ROM image: header, `PCIR` at 0x1C, code type, length in
    /// 512-byte units, last-image flag.
    pub(crate) fn image(code_type: u8, blocks: u16, last: bool) -> Vec<u8> {
        let mut v = vec![0u8; usize::from(blocks) * 512];
        v[0] = 0x55;
        v[1] = 0xAA;
        v[2] = u8::try_from(blocks).unwrap();
        v[0x18] = 0x1C;
        v[0x1C..0x20].copy_from_slice(b"PCIR");
        v[0x1C + 0x10..0x1C + 0x12].copy_from_slice(&blocks.to_le_bytes());
        v[0x1C + 0x14] = code_type;
        v[0x1C + 0x15] = if last { 0x80 } else { 0 };
        v
    }

    #[test]
    fn images_and_their_ends() {
        let mut rom = image(CODE_X86, 2, false);
        rom.extend(image(CODE_EFI, 1, true));
        rom.extend([0xFF; 100]);
        let (imgs, end) = images(&rom).unwrap();
        assert_eq!(imgs.len(), 2);
        assert_eq!((imgs[1].at, imgs[1].code_type, end), (1024, Some(3), 1536));
        // ISA-era: no PCIR, the size byte.
        let mut isa = vec![0x55, 0xAA, 1];
        isa.resize(700, 0x90);
        let (imgs, end) = images(&isa).unwrap();
        assert_eq!((imgs[0].code_type, end), (None, 512));
        assert!(images(b"MZ").is_none());
    }
}
