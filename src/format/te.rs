//! TE (Terse Executable) images, the PI specification's cut-down PE
//! used for PEI modules: a 40-byte header in place of the PE's DOS,
//! COFF and optional headers, then the PE's section table and the rest
//! of its file unchanged.
//!
//! The header keeps only what the loader needs — machine, section
//! count, subsystem, entry point, code base, image base, the
//! relocation and debug directories — and `StrippedSize`, how many
//! bytes of PE headers it replaces, so section file offsets stay the
//! PE's.
//!
//! [`to_pe`] rebuilds a PE around a TE image: synthetic headers exactly
//! `StrippedSize` bytes long carrying the TE header's fields, then the
//! image from its section table on. [`from_pe`] cuts such a PE back to
//! a TE image. A TE image goes through both unchanged, so it can be
//! decompiled and compiled as the PE.

/// `"VZ"`.
pub const SIGNATURE: u16 = 0x5A56;
/// The TE header's size.
pub const HEADER_SIZE: usize = 40;

/// The PE fields a TE header keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TeHeader {
    pub machine: u16,
    pub number_of_sections: u8,
    pub subsystem: u8,
    pub stripped_size: u16,
    pub entry_point: u32,
    pub base_of_code: u32,
    pub image_base: u64,
    /// Base relocation directory: (RVA, size).
    pub reloc: (u32, u32),
    /// Debug directory: (RVA, size).
    pub debug: (u32, u32),
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("4 bytes"))
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}

impl TeHeader {
    /// The header of a TE image, whose section table must fit.
    #[must_use]
    pub fn parse(b: &[u8]) -> Option<TeHeader> {
        if b.len() < HEADER_SIZE || u16_at(b, 0) != SIGNATURE {
            return None;
        }
        let h = TeHeader {
            machine: u16_at(b, 2),
            number_of_sections: b[4],
            subsystem: b[5],
            stripped_size: u16_at(b, 6),
            entry_point: u32_at(b, 8),
            base_of_code: u32_at(b, 12),
            image_base: u64_at(b, 16),
            reloc: (u32_at(b, 24), u32_at(b, 28)),
            debug: (u32_at(b, 32), u32_at(b, 36)),
        };
        (HEADER_SIZE + 40 * usize::from(h.number_of_sections) <= b.len()).then_some(h)
    }

    #[must_use]
    pub fn write(&self) -> [u8; HEADER_SIZE] {
        let mut o = [0u8; HEADER_SIZE];
        o[0..2].copy_from_slice(&SIGNATURE.to_le_bytes());
        o[2..4].copy_from_slice(&self.machine.to_le_bytes());
        o[4] = self.number_of_sections;
        o[5] = self.subsystem;
        o[6..8].copy_from_slice(&self.stripped_size.to_le_bytes());
        o[8..12].copy_from_slice(&self.entry_point.to_le_bytes());
        o[12..16].copy_from_slice(&self.base_of_code.to_le_bytes());
        o[16..24].copy_from_slice(&self.image_base.to_le_bytes());
        o[24..28].copy_from_slice(&self.reloc.0.to_le_bytes());
        o[28..32].copy_from_slice(&self.reloc.1.to_le_bytes());
        o[32..36].copy_from_slice(&self.debug.0.to_le_bytes());
        o[36..40].copy_from_slice(&self.debug.1.to_le_bytes());
        o
    }

    /// Whether the machine's PE images are PE32+.
    #[must_use]
    pub fn is_pe32_plus(&self) -> bool {
        // x86-64, Itanium, AArch64, RISC-V 64, LoongArch64.
        matches!(self.machine, 0x8664 | 0x0200 | 0xAA64 | 0x5064 | 0x6264)
    }
}

/// The optional header's size with 16 data directories.
fn optional_size(plus: bool) -> usize {
    if plus { 0xF0 } else { 0xE0 }
}

/// Section alignment of the synthetic PE.
const SECTION_ALIGNMENT: u32 = 0x20;

/// A PE image equivalent to the TE image `te`: headers rebuilt to
/// exactly `StrippedSize` bytes, the rest of `te` after them. `None`
/// when `te` isn't a TE image or the headers can't be rebuilt in that
/// size (or a PE32 image base is over 32 bits).
#[must_use]
pub fn to_pe(te: &[u8]) -> Option<Vec<u8>> {
    let h = TeHeader::parse(te)?;
    let plus = h.is_pe32_plus();
    let opt = optional_size(plus);
    let stripped = usize::from(h.stripped_size);
    // DOS header (64 bytes), "PE\0\0", COFF header, optional header.
    let lfanew = stripped.checked_sub(4 + 20 + opt)?;
    if lfanew < 0x40 || (!plus && h.image_base > u64::from(u32::MAX)) {
        return None;
    }
    let n = usize::from(h.number_of_sections);
    let table = &te[HEADER_SIZE..HEADER_SIZE + 40 * n];
    let mut size_of_image = 0u32;
    for s in table.chunks(40) {
        let end = u32_at(s, 12).checked_add(u32_at(s, 8))?;
        size_of_image = size_of_image.max(end);
    }
    let size_of_image = size_of_image.checked_next_multiple_of(SECTION_ALIGNMENT)?;
    let size_of_headers = u32::try_from(stripped + 40 * n).ok()?;

    let mut pe = vec![0u8; stripped];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&u32::try_from(lfanew).ok()?.to_le_bytes());
    pe[lfanew..lfanew + 4].copy_from_slice(b"PE\0\0");
    let c = lfanew + 4;
    pe[c..c + 2].copy_from_slice(&h.machine.to_le_bytes());
    pe[c + 2..c + 4].copy_from_slice(&u16::from(h.number_of_sections).to_le_bytes());
    pe[c + 16..c + 18].copy_from_slice(&u16::try_from(opt).ok()?.to_le_bytes());
    // Executable image; 32-bit machine for PE32.
    let characteristics: u16 = if plus { 0x0022 } else { 0x0102 };
    pe[c + 18..c + 20].copy_from_slice(&characteristics.to_le_bytes());
    let o = c + 20;
    let put32 = |pe: &mut Vec<u8>, at: usize, v: u32| {
        pe[o + at..o + at + 4].copy_from_slice(&v.to_le_bytes());
    };
    pe[o..o + 2].copy_from_slice(&(if plus { 0x20Bu16 } else { 0x10B }).to_le_bytes());
    put32(&mut pe, 16, h.entry_point);
    put32(&mut pe, 20, h.base_of_code);
    if plus {
        pe[o + 24..o + 32].copy_from_slice(&h.image_base.to_le_bytes());
    } else {
        put32(&mut pe, 28, u32::try_from(h.image_base).ok()?);
    }
    put32(&mut pe, 32, SECTION_ALIGNMENT);
    put32(&mut pe, 36, SECTION_ALIGNMENT);
    put32(&mut pe, 56, size_of_image);
    put32(&mut pe, 60, size_of_headers);
    pe[o + 68..o + 70].copy_from_slice(&u16::from(h.subsystem).to_le_bytes());
    let dirs = if plus { 112 } else { 96 };
    put32(&mut pe, dirs - 4, 16);
    put32(&mut pe, dirs + 5 * 8, h.reloc.0);
    put32(&mut pe, dirs + 5 * 8 + 4, h.reloc.1);
    put32(&mut pe, dirs + 6 * 8, h.debug.0);
    put32(&mut pe, dirs + 6 * 8 + 4, h.debug.1);
    pe.extend_from_slice(&te[HEADER_SIZE..]);
    Some(pe)
}

/// The TE image a PE image cuts down to: its header from the PE's
/// headers, then the PE from its section table on. `None` if `pe`
/// isn't a PE whose headers a TE header can describe.
#[must_use]
pub fn from_pe(pe: &[u8]) -> Option<Vec<u8>> {
    if pe.len() < 0x40 || &pe[0..2] != b"MZ" {
        return None;
    }
    let lfanew = u32_at(pe, 0x3C) as usize;
    let c = lfanew.checked_add(4)?;
    if pe.get(lfanew..c)? != b"PE\0\0" || pe.len() < c + 20 {
        return None;
    }
    let machine = u16_at(pe, c);
    let number_of_sections = u8::try_from(u16_at(pe, c + 2)).ok()?;
    let opt = usize::from(u16_at(pe, c + 16));
    let o = c + 20;
    let stripped = o + opt;
    if pe.len() < stripped + 40 * usize::from(number_of_sections) {
        return None;
    }
    let plus = match u16_at(pe, o) {
        0x10B => false,
        0x20B => true,
        _ => return None,
    };
    let dirs = if plus { 112 } else { 96 };
    if opt < dirs + 7 * 8 || u32_at(pe, o + dirs - 4) < 7 {
        return None;
    }
    let dir = |i: usize| {
        (
            u32_at(pe, o + dirs + i * 8),
            u32_at(pe, o + dirs + i * 8 + 4),
        )
    };
    let h = TeHeader {
        machine,
        number_of_sections,
        subsystem: u8::try_from(u16_at(pe, o + 68)).ok()?,
        stripped_size: u16::try_from(stripped).ok()?,
        entry_point: u32_at(pe, o + 16),
        base_of_code: u32_at(pe, o + 20),
        image_base: if plus {
            u64_at(pe, o + 24)
        } else {
            u64::from(u32_at(pe, o + 28))
        },
        reloc: dir(5),
        debug: dir(6),
    };
    let mut te = h.write().to_vec();
    te.extend_from_slice(&pe[stripped..]);
    Some(te)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TE image: two sections, relocations, a debug directory.
    pub(crate) fn sample(machine: u16, stripped: u16) -> Vec<u8> {
        let h = TeHeader {
            machine,
            number_of_sections: 2,
            subsystem: 11,
            stripped_size: stripped,
            entry_point: 0x240,
            base_of_code: 0x220,
            image_base: 0xFFD8_0000,
            reloc: (0x300, 0x10),
            debug: (0x2E0, 0x1C),
        };
        let mut te = h.write().to_vec();
        let pe_off =
            |te_off: usize| u32::try_from(te_off + usize::from(stripped) - HEADER_SIZE).unwrap();
        let first = HEADER_SIZE + 80;
        for (name, va, size, raw) in [
            (b".text\0\0\0", 0x220u32, 0xE0u32, first),
            (b".reloc\0\0", 0x300, 0x20, first + 0xE0),
        ] {
            let mut s = name.to_vec();
            for v in [size, va, size, pe_off(raw), 0, 0, 0] {
                s.extend_from_slice(&v.to_le_bytes());
            }
            s.extend_from_slice(&0x6000_0020u32.to_le_bytes());
            s.truncate(40);
            te.extend(s);
        }
        te.extend((0..=255u8).map(|i| i.wrapping_mul(7)));
        te
    }

    #[test]
    fn te_pe_te_is_identity() {
        for (m, stripped) in [(0x14C, 0x1A8), (0x8664, 0x1B8), (0x14C, 0x1C8)] {
            let te = sample(m, stripped);
            let pe = to_pe(&te).unwrap();
            assert_eq!(pe.len(), te.len() + usize::from(stripped) - HEADER_SIZE);
            let parsed = crate::format::pe::PeFile::parse(&pe).unwrap();
            assert_eq!(parsed.sections.len(), 2);
            assert_eq!(from_pe(&pe).unwrap(), te);
        }
    }

    #[test]
    fn unadaptable_images() {
        // Headers that don't fit the stripped size.
        assert!(to_pe(&sample(0x14C, 0x100)).is_none());
        // A PE32 image base over 32 bits.
        let mut te = sample(0x14C, 0x1A8);
        te[20] = 1;
        assert!(to_pe(&te).is_none());
        assert!(TeHeader::parse(b"VZ").is_none());
        assert!(from_pe(b"not a PE image at all, just some text of length").is_none());
    }
}
