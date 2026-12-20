//! Flattened device trees (`.dtb`, FIT images): a big-endian header,
//! the memory reservation map, the structure block (node and property
//! tokens) and the strings block of property names.
//!
//! [`Fdt::parse`] reads the blocks where the header puts them and
//! keeps every byte the blocks don't cover (`gaps`, the bytes after
//! `totalsize`), so [`Fdt::write_to_vec`] gives the input back byte
//! for byte.

#![allow(clippy::cast_possible_truncation)]

/// `FDT_MAGIC`.
pub const MAGIC: u32 = 0xD00D_FEED;

const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

/// The header words, as written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Header {
    pub totalsize: u32,
    pub off_dt_struct: u32,
    pub off_dt_strings: u32,
    pub off_mem_rsvmap: u32,
    pub version: u32,
    pub last_comp_version: u32,
    /// Version 2 on.
    pub boot_cpuid_phys: u32,
    /// Version 3 on.
    pub size_dt_strings: u32,
    /// Version 17 on.
    pub size_dt_struct: u32,
}

impl Header {
    /// Header length for this version.
    #[must_use]
    pub fn len(&self) -> usize {
        match self.version {
            0 | 1 => 28,
            2 => 32,
            3..=16 => 36,
            _ => 40,
        }
    }

    /// Never empty; for clippy.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }

    fn words(&self) -> [u32; 10] {
        [
            MAGIC,
            self.totalsize,
            self.off_dt_struct,
            self.off_dt_strings,
            self.off_mem_rsvmap,
            self.version,
            self.last_comp_version,
            self.boot_cpuid_phys,
            self.size_dt_strings,
            self.size_dt_struct,
        ]
    }
}

/// A structure-block token.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Token {
    /// `FDT_BEGIN_NODE` and the node's name.
    BeginNode {
        name: Vec<u8>,
        /// The padding after the name's NUL when it isn't all zero
        /// (an edited tree can leave junk there), else empty.
        pad: Vec<u8>,
    },
    /// `FDT_PROP`: the name's offset in the strings block, and the value.
    Prop {
        nameoff: u32,
        value: Vec<u8>,
        /// The padding after the value when it isn't all zero, else
        /// empty.
        pad: Vec<u8>,
    },
    EndNode,
    Nop,
    End,
}

/// A parsed flattened device tree.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Fdt {
    pub header: Header,
    /// Memory reservations, without the terminating `(0, 0)`.
    pub rsvmap: Vec<(u64, u64)>,
    pub tokens: Vec<Token>,
    /// The strings block (`size_dt_strings` bytes, or up to
    /// `totalsize` for versions before 3).
    pub strings: Vec<u8>,
    /// Non-zero bytes inside `totalsize` that no block covers:
    /// `(offset, bytes)`.
    pub gaps: Vec<(usize, Vec<u8>)>,
    /// Bytes after `totalsize`.
    pub trailer: Vec<u8>,
}

fn be32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn pad4(n: usize) -> usize {
    (n + 3) & !3
}

impl Fdt {
    /// Parse `bytes`. `None` unless the header, map and blocks are
    /// consistent and nothing overlaps.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if be32(bytes, 0)? != MAGIC {
            return None;
        }
        let w = |i: usize| be32(bytes, i * 4);
        let mut header = Header {
            totalsize: w(1)?,
            off_dt_struct: w(2)?,
            off_dt_strings: w(3)?,
            off_mem_rsvmap: w(4)?,
            version: w(5)?,
            last_comp_version: w(6)?,
            ..Header::default()
        };
        if header.version >= 2 {
            header.boot_cpuid_phys = w(7)?;
        }
        if header.version >= 3 {
            header.size_dt_strings = w(8)?;
        }
        if header.version >= 17 {
            header.size_dt_struct = w(9)?;
        }
        let total = header.totalsize as usize;
        if total > bytes.len() || total < header.len() {
            return None;
        }
        let image = &bytes[..total];
        // Regions covered by a block: (start, end).
        let mut covered = vec![(0, header.len())];

        let mut rsvmap = Vec::new();
        let mut at = header.off_mem_rsvmap as usize;
        let rsv_start = at;
        loop {
            let hi = |o: usize| -> Option<u64> {
                Some((u64::from(be32(image, o)?) << 32) | u64::from(be32(image, o + 4)?))
            };
            let (addr, size) = (hi(at)?, hi(at + 8)?);
            at += 16;
            if (addr, size) == (0, 0) {
                break;
            }
            rsvmap.push((addr, size));
            if rsvmap.len() > 4096 {
                return None;
            }
        }
        covered.push((rsv_start, at));

        let struct_start = header.off_dt_struct as usize;
        let (tokens, at) = parse_struct(image, struct_start)?;
        covered.push((struct_start, at));

        let strings_start = header.off_dt_strings as usize;
        let strings_end = if header.version >= 3 {
            strings_start.checked_add(header.size_dt_strings as usize)?
        } else {
            total
        };
        let strings = image.get(strings_start..strings_end)?.to_vec();
        covered.push((strings_start, strings_end));

        covered.sort_unstable();
        if covered.windows(2).any(|p| p[0].1 > p[1].0) {
            return None;
        }
        let mut gaps = Vec::new();
        let mut cursor = 0;
        for &(start, end) in covered.iter().chain(std::iter::once(&(total, total))) {
            if start > cursor {
                collect_nonzero(&image[cursor..start], cursor, &mut gaps);
            }
            cursor = cursor.max(end);
        }
        Some(Self {
            header,
            rsvmap,
            tokens,
            strings,
            gaps,
            trailer: bytes[total..].to_vec(),
        })
    }

    /// The structure block's bytes.
    #[must_use]
    pub fn struct_block(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for t in &self.tokens {
            match t {
                Token::BeginNode { name, pad } => {
                    out.extend_from_slice(&BEGIN_NODE.to_be_bytes());
                    out.extend_from_slice(name);
                    out.push(0);
                    put_pad(&mut out, pad);
                }
                Token::Prop {
                    nameoff,
                    value,
                    pad,
                } => {
                    out.extend_from_slice(&PROP.to_be_bytes());
                    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
                    out.extend_from_slice(&nameoff.to_be_bytes());
                    out.extend_from_slice(value);
                    put_pad(&mut out, pad);
                }
                Token::EndNode => out.extend_from_slice(&END_NODE.to_be_bytes()),
                Token::Nop => out.extend_from_slice(&NOP.to_be_bytes()),
                Token::End => out.extend_from_slice(&END.to_be_bytes()),
            }
        }
        out
    }

    /// The memory reservation map's bytes, with its terminator.
    #[must_use]
    pub fn rsvmap_block(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (a, s) in self.rsvmap.iter().chain(std::iter::once(&(0, 0))) {
            out.extend_from_slice(&a.to_be_bytes());
            out.extend_from_slice(&s.to_be_bytes());
        }
        out
    }

    /// The header with the block offsets, sizes and total size a
    /// compact layout gives: header, map (8-aligned), structure
    /// block, strings, nothing after.
    #[must_use]
    pub fn canonical_layout(&self) -> Header {
        let mut h = self.header;
        let rsv = (h.len() + 7) & !7;
        h.off_mem_rsvmap = rsv as u32;
        h.off_dt_struct = (rsv + self.rsvmap_block().len()) as u32;
        let struct_len = self.struct_block().len() as u32;
        if h.version >= 17 {
            h.size_dt_struct = struct_len;
        }
        h.off_dt_strings = h.off_dt_struct + struct_len;
        if h.version >= 3 {
            h.size_dt_strings = self.strings.len() as u32;
        }
        h.totalsize = h.off_dt_strings + self.strings.len() as u32;
        h
    }

    /// The file's bytes, reassembled.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let h = &self.header;
        let mut out = vec![0u8; h.totalsize as usize];
        let mut put = |at: usize, b: &[u8]| {
            let end = (at + b.len()).min(out.len());
            if at < end {
                out[at..end].copy_from_slice(&b[..end - at]);
            }
        };
        let words: Vec<u8> = h.words().iter().flat_map(|w| w.to_be_bytes()).collect();
        put(0, &words[..h.len()]);
        put(h.off_mem_rsvmap as usize, &self.rsvmap_block());
        put(h.off_dt_struct as usize, &self.struct_block());
        put(h.off_dt_strings as usize, &self.strings);
        for (at, b) in &self.gaps {
            put(*at, b);
        }
        out.extend_from_slice(&self.trailer);
        out
    }

    /// The name of the property whose name is at `nameoff`.
    #[must_use]
    pub fn name_at(&self, nameoff: u32) -> Option<&[u8]> {
        let s = self.strings.get(nameoff as usize..)?;
        Some(&s[..s.iter().position(|&b| b == 0)?])
    }

    /// Where a property called `name` should point: the first
    /// `name\0` in the strings block.
    #[must_use]
    pub fn first_offset_of(strings: &[u8], name: &[u8]) -> Option<u32> {
        let mut needle = name.to_vec();
        needle.push(0);
        strings
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
            .map(|p| p as u32)
    }
}

/// The structure-block tokens from `at` through `FDT_END`, and the
/// offset after it.
fn parse_struct(image: &[u8], mut at: usize) -> Option<(Vec<Token>, usize)> {
    let mut tokens = Vec::new();
    loop {
        let tok = be32(image, at)?;
        at += 4;
        match tok {
            BEGIN_NODE => {
                let n = image.get(at..)?.iter().position(|&b| b == 0)?;
                let name = image[at..at + n].to_vec();
                let end = pad4(at + n + 1);
                let pad = nonzero(image.get(at + n + 1..end)?);
                tokens.push(Token::BeginNode { name, pad });
                at = end;
            }
            PROP => {
                let len = be32(image, at)? as usize;
                let nameoff = be32(image, at + 4)?;
                let start = at + 8;
                let value = image.get(start..start.checked_add(len)?)?.to_vec();
                let end = pad4(start + len);
                let pad = nonzero(image.get(start + len..end)?);
                tokens.push(Token::Prop {
                    nameoff,
                    value,
                    pad,
                });
                at = end;
            }
            END_NODE => tokens.push(Token::EndNode),
            NOP => tokens.push(Token::Nop),
            END => {
                tokens.push(Token::End);
                return Some((tokens, at));
            }
            _ => return None,
        }
    }
}

/// `pad` when any of it is non-zero, else nothing.
fn nonzero(pad: &[u8]) -> Vec<u8> {
    if pad.iter().any(|&b| b != 0) {
        pad.to_vec()
    } else {
        Vec::new()
    }
}

/// Pad `out` to 4 bytes with `pad` (zeros when empty).
fn put_pad(out: &mut Vec<u8>, pad: &[u8]) {
    let n = pad4(out.len()) - out.len();
    if pad.len() == n {
        out.extend_from_slice(pad);
    } else {
        out.resize(out.len() + n, 0);
    }
}

/// Record the non-zero runs of `bytes` (at file offset `base`).
fn collect_nonzero(bytes: &[u8], base: usize, out: &mut Vec<(usize, Vec<u8>)>) {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i] != 0 {
            i += 1;
        }
        out.push((base + start, bytes[start..i].to_vec()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny tree: `/ { model = "x"; n@1 { reg = <1>; }; };`.
    fn tiny() -> Vec<u8> {
        let fdt = Fdt {
            header: Header {
                version: 17,
                last_comp_version: 16,
                ..Header::default()
            },
            rsvmap: vec![],
            tokens: vec![
                Token::BeginNode {
                    name: vec![],
                    pad: vec![],
                },
                Token::Prop {
                    nameoff: 0,
                    value: b"x\0".to_vec(),
                    pad: vec![0xAA, 0xBB],
                },
                Token::BeginNode {
                    name: b"n@1".to_vec(),
                    pad: vec![],
                },
                Token::Prop {
                    nameoff: 6,
                    value: vec![0, 0, 0, 1],
                    pad: vec![],
                },
                Token::EndNode,
                Token::EndNode,
                Token::End,
            ],
            strings: b"model\0reg\0".to_vec(),
            gaps: vec![],
            trailer: vec![],
        };
        let mut fdt2 = fdt.clone();
        fdt2.header = fdt.canonical_layout();
        fdt2.write_to_vec()
    }

    #[test]
    fn parses_and_rewrites() {
        let bytes = tiny();
        let f = Fdt::parse(&bytes).unwrap();
        assert_eq!(f.tokens.len(), 7);
        assert_eq!(f.name_at(6), Some(&b"reg"[..]));
        assert_eq!(f.canonical_layout(), f.header);
        assert_eq!(f.write_to_vec(), bytes);
        assert_eq!(Fdt::first_offset_of(&f.strings, b"reg"), Some(6));
    }

    #[test]
    fn keeps_padding_after_totalsize() {
        let mut bytes = tiny();
        bytes.extend_from_slice(&[0xFF; 7]);
        let f = Fdt::parse(&bytes).unwrap();
        assert_eq!(f.write_to_vec(), bytes);
    }
}
