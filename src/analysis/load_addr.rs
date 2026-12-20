//! Recover the load address of a flat image. A Cortex-M exception
//! table gives absolute code pointers. Otherwise, look for absolute
//! references to distinct strings at a common page-aligned base.
//! Both checks are heuristics. A caller-supplied address takes priority.

use super::cpu_detect::{CPUS, Endian};

/// The evidence for a base address. For Cortex-M the reset handler's
/// address has the Thumb state bit cleared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Evidence {
    CortexM { reset: u64 },
    Strings { references: usize },
}

impl std::fmt::Display for Evidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CortexM { reset } => write!(f, "Cortex-M reset vector {reset:#x}"),
            Self::Strings { references } => write!(f, "{references} distinct string pointers"),
        }
    }
}

/// A likely image base and the observations that led to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoadAddress {
    pub base: u64,
    pub evidence: Evidence,
}

const PAGE_MASK: u64 = 4095;

/// Recognise the 16 core vectors at the beginning of a little-endian
/// Cortex-M image. Assume a page-aligned image with at least one
/// handler in its first page. Entries can alias the default handler.
/// Avoid guessing from the reset vector alone: a random odd word
/// points into its own page by construction.
#[must_use]
pub fn cortex_m(bytes: &[u8]) -> Option<LoadAddress> {
    let mut vectors = [0; 16];
    for (v, &word) in vectors.iter_mut().zip(bytes.get(..64)?.as_chunks::<4>().0) {
        *v = u64::from(u32::from_le_bytes(word));
    }
    let sp = vectors[0];
    // Initial SP may be just above the last byte of SRAM.
    if !(0x2000_0000..=0x4000_0000).contains(&sp) || sp & 3 != 0 {
        return None;
    }
    if vectors[1] & 1 == 0 || vectors[2] & 1 == 0 || vectors[3] & 1 == 0 {
        return None;
    }
    // Vector 7 can be SecureFault or a vendor checksum.
    if [8, 9, 10, 13]
        .iter()
        .any(|&i| !matches!(vectors[i], 0 | 0xffff_ffff))
    {
        return None;
    }
    let handlers = [1, 2, 3, 4, 5, 6, 11, 12, 14, 15]
        .into_iter()
        .map(|i| vectors[i])
        .filter(|&v| !matches!(v, 0 | 0xffff_ffff));
    let base = handlers.clone().min()? & !PAGE_MASK;
    let reset = vectors[1] & !1;
    if vectors[1..4].contains(&0xffff_ffff) || !handlers.clone().any(|v| v & !1 != reset) {
        return None;
    }
    for v in handlers {
        let off = usize::try_from((v & !1).checked_sub(base)?).ok()?;
        if v & 1 == 0
            || off < 64
            || matches!(bytes.get(off..off.checked_add(2)?)?, [0, 0] | [255, 255])
        {
            return None;
        }
    }
    Some(LoadAddress {
        base,
        evidence: Evidence::CortexM { reset },
    })
}

/// Guess the base of a headerless image of the given CPU. Unknown
/// architectures and ambiguous results leave the address undecided.
#[must_use]
pub fn detect(bytes: &[u8], arch: &str) -> Option<LoadAddress> {
    let cpu = CPUS
        .iter()
        .find(|cpu| cpu.arch.eq_ignore_ascii_case(arch))?;
    if cpu.arch == "thumb"
        && let Some(vector) = cortex_m(bytes)
    {
        return Some(vector);
    }
    let width = match cpu.arch {
        "aarch64" | "x86_64" | "ppc64" | "ppc64le" | "mips64" | "mips64el" | "riscv64"
        | "alpha" | "s390x" => 8,
        "8051" | "z80" | "c166" | "mcs96" | "68hc16" | "stm8" | "h8300" => return None,
        _ => 4,
    };
    string_pointers(bytes, width, cpu.endian)
}

/// At a page-aligned base the low 12 bits of a pointer and its
/// target's file offset agree. Bucket the latter by those bits,
/// then vote for the difference. Deduplicate pointers so a single
/// repeated constant can never give a verdict. Bound both the scan
/// and the number of votes even on dense, repetitive data.
fn string_pointers(bytes: &[u8], width: usize, endian: Endian) -> Option<LoadAddress> {
    const MIN_REFS: usize = 6;
    const SCAN: usize = 4 << 20;
    const MAX_VOTES: usize = 1 << 20;
    let sample = &bytes[..bytes.len().min(SCAN)];
    let mut offsets = vec![Vec::new(); 4096];
    let mut start = 0;
    let mut strings = 0;
    for (i, &b) in sample.iter().enumerate() {
        if !(b' '..=b'~').contains(&b) {
            if b == 0 && i - start >= 6 {
                let bucket = &mut offsets[start & 4095];
                if bucket.len() < 4 {
                    bucket.push(start as u64);
                    strings += 1;
                }
            }
            start = i + 1;
        }
    }
    if strings < MIN_REFS {
        return None;
    }
    let bucket = |ptr: u64| &offsets[(ptr & PAGE_MASK) as usize];
    let mut pointers: Vec<_> = sample
        .chunks_exact(width)
        .filter_map(|word| {
            let ptr = match (width, endian) {
                (4, Endian::Little) => u64::from(u32::from_le_bytes(word.try_into().unwrap())),
                (4, Endian::Big) => u64::from(u32::from_be_bytes(word.try_into().unwrap())),
                (_, Endian::Little) => u64::from_le_bytes(word.try_into().unwrap()),
                (_, Endian::Big) => u64::from_be_bytes(word.try_into().unwrap()),
            };
            (!bucket(ptr).is_empty()).then_some(ptr)
        })
        .collect();
    pointers.sort_unstable();
    pointers.dedup();
    let mut votes = Vec::new();
    for ptr in pointers {
        for &off in bucket(ptr) {
            if let Some(base) = ptr.checked_sub(off)
                && let Some(end) = base.checked_add(bytes.len() as u64)
                && (width == 8 || end <= 1 << 32)
            {
                if votes.len() == MAX_VOTES {
                    return None;
                }
                votes.push(base);
            }
        }
    }
    votes.sort_unstable();
    let mut best = 0;
    let mut second = 0;
    let mut base = 0;
    for group in votes.chunk_by(|a, b| a == b) {
        if group.len() > best {
            second = best;
            best = group.len();
            base = group[0];
        } else {
            second = second.max(group.len());
        }
    }
    (best >= MIN_REFS && best >= 2 * second).then_some(LoadAddress {
        base,
        evidence: Evidence::Strings { references: best },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::translate::decompile::raw::RawLayout;

    fn firmware() -> Vec<u8> {
        let mut image = vec![0; 0x90];
        for (i, v) in [0x2001_0000u32, 0x0800_4081, 0x0800_4085, 0x0800_4085]
            .iter()
            .enumerate()
        {
            image[i * 4..][..4].copy_from_slice(&v.to_le_bytes());
        }
        image[0x80..0x86].copy_from_slice(&[0x01, 0x20, 0x70, 0x47, 0xfe, 0xe7]);
        image
    }

    #[test]
    fn thumb_vectors_and_overrides() {
        let bytes = firmware();
        let layout = RawLayout::detect(&bytes, None, None);
        assert_eq!(layout.arch, "thumb");
        assert_eq!(layout.load_addr, 0x0800_4000);
        let text = crate::ast::emit(&layout.decompile(&bytes));
        #[cfg(feature = "sleigh")]
        assert!(text.contains("fn reset("), "{text}");
        let parsed = crate::translate::compile::parse(&text).unwrap();
        assert_eq!(
            crate::translate::compile::lower_to_raw(&parsed).unwrap(),
            bytes
        );
        for arch in [None, Some("thumb")] {
            let layout = RawLayout::detect(&bytes, arch, Some(0));
            assert_eq!(layout.load_addr, 0);
            assert!(layout.evidence.is_none());
        }
        assert_eq!(
            RawLayout::detect(&bytes, Some("unknown"), None).load_addr,
            0
        );
    }

    #[test]
    fn vectors_must_point_at_plausible_thumb_code() {
        let bytes = firmware();
        for end in 0..0x86 {
            assert_eq!(cortex_m(&bytes[..end]), None);
        }
        for (at, val) in [(3, 0), (4, 0x80), (8, 0x01), (12, 0xff), (32, 1), (0x84, 0)] {
            let mut bad = bytes.clone();
            bad[at] = val;
            if at == 0x84 {
                bad[at + 1] = 0;
            }
            assert_eq!(cortex_m(&bad), None);
        }
    }

    #[test]
    fn string_pointers_in_both_byte_orders_and_widths() {
        for (arch, width, big) in [
            ("arm", 4, false),
            ("ppc", 4, true),
            ("aarch64", 8, false),
            ("ppc64", 8, true),
        ] {
            let base: u64 = if width == 8 {
                0x1_0040_0000
            } else {
                0x0040_0000
            };
            let mut bytes = vec![0u8; 8192];
            for (i, off) in [200usize, 341, 1172, 2100, 4140, 5001]
                .into_iter()
                .enumerate()
            {
                bytes[off..][..7].copy_from_slice(b"hello!\0");
                let ptr = base + off as u64;
                let word = if big {
                    ptr.to_be_bytes()
                } else {
                    ptr.to_le_bytes()
                };
                bytes[i * width..][..width].copy_from_slice(if big {
                    &word[8 - width..]
                } else {
                    &word[..width]
                });
            }
            let address = detect(&bytes, arch).unwrap();
            assert_eq!(address.base, base);
            assert_eq!(address.evidence, Evidence::Strings { references: 6 });
            // Equally good bases must be left undecided.
            for i in 0..6 {
                let off = i * width;
                bytes.copy_within(off..off + width, 64 + off);
                bytes[64 + off + if big { width - 3 } else { 2 }] ^= 1;
            }
            assert!(detect(&bytes, arch).is_none());
            let repeat = bytes[..width].to_vec();
            bytes[..128].copy_from_slice(&repeat.repeat(128 / width));
            assert!(detect(&bytes, arch).is_none());
        }
    }
}
