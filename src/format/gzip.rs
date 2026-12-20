//! gzip members (RFC 1952) and the raw deflate streams in them
//! (RFC 1951).
//!
//! [`GzipFile::parse`] splits a file into the member header, the
//! deflate stream, the CRC-32 / size trailer and whatever follows;
//! [`inflate`] decodes the stream. Re-deflating rarely reproduces the
//! original stream (that needs the very compressor and settings that
//! made it), so the container keeps the stream as it is while it still
//! inflates to the payload, and [`deflate_stored`] wraps an edited
//! payload in stored blocks.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

/// gzip member magic and the deflate method byte.
pub const MAGIC: [u8; 3] = [0x1F, 0x8B, 0x08];

const FTEXT: u8 = 1;
const FHCRC: u8 = 2;
const FEXTRA: u8 = 4;
const FNAME: u8 = 8;
const FCOMMENT: u8 = 16;

/// The fixed and optional header fields of a gzip member.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Header {
    pub flags: u8,
    pub mtime: u32,
    /// Extra flags (`2` best compression, `4` fastest).
    pub xfl: u8,
    /// Operating system (`3` Unix, `0` FAT, `11` NTFS, `255` unknown).
    pub os: u8,
    /// `FEXTRA` subfields, raw.
    pub extra: Option<Vec<u8>>,
    /// `FNAME`, without its NUL.
    pub name: Option<Vec<u8>>,
    /// `FCOMMENT`, without its NUL.
    pub comment: Option<Vec<u8>>,
    /// `FHCRC`: the low 16 bits of the header's CRC-32, as written.
    pub hcrc: Option<u16>,
}

impl Header {
    /// Parse the header at the start of `bytes`: the header and its
    /// length.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<(Self, usize)> {
        if bytes.len() < 10 || bytes[..3] != MAGIC {
            return None;
        }
        let flags = bytes[3];
        if flags & 0xE0 != 0 {
            return None;
        }
        let mut h = Self {
            flags,
            mtime: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            xfl: bytes[8],
            os: bytes[9],
            ..Self::default()
        };
        let mut at = 10;
        if flags & FEXTRA != 0 {
            let n = usize::from(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
            h.extra = Some(bytes.get(at + 2..at + 2 + n)?.to_vec());
            at += 2 + n;
        }
        let zstr = |at: usize| -> Option<(Vec<u8>, usize)> {
            let n = bytes.get(at..)?.iter().position(|&b| b == 0)?;
            Some((bytes[at..at + n].to_vec(), at + n + 1))
        };
        if flags & FNAME != 0 {
            let (s, next) = zstr(at)?;
            h.name = Some(s);
            at = next;
        }
        if flags & FCOMMENT != 0 {
            let (s, next) = zstr(at)?;
            h.comment = Some(s);
            at = next;
        }
        if flags & FHCRC != 0 {
            h.hcrc = Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
            at += 2;
        }
        Some((h, at))
    }

    /// The header's bytes.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(self.flags);
        out.extend_from_slice(&self.mtime.to_le_bytes());
        out.push(self.xfl);
        out.push(self.os);
        if let Some(e) = &self.extra {
            out.extend_from_slice(&(e.len() as u16).to_le_bytes());
            out.extend_from_slice(e);
        }
        for s in [&self.name, &self.comment].into_iter().flatten() {
            out.extend_from_slice(s);
            out.push(0);
        }
        if let Some(c) = self.hcrc {
            out.extend_from_slice(&c.to_le_bytes());
        }
        out
    }

    /// Whether `FTEXT` is set.
    #[must_use]
    pub fn is_text(&self) -> bool {
        self.flags & FTEXT != 0
    }
}

/// One gzip member and what follows it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GzipFile {
    pub header: Header,
    /// Header length in bytes.
    pub header_len: usize,
    /// The raw deflate stream.
    pub stream: Vec<u8>,
    /// The inflated payload.
    pub payload: Vec<u8>,
    /// CRC-32 of the payload, as written.
    pub crc32: u32,
    /// Payload size mod 2^32, as written.
    pub isize: u32,
    /// Bytes after the member (another member, padding, a signature).
    pub trailer: Vec<u8>,
}

impl GzipFile {
    /// Parse and inflate the first member of `bytes`.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let (header, header_len) = Header::parse(bytes)?;
        let (payload, used) = inflate(&bytes[header_len..])?;
        let end = header_len + used;
        let crc32 = u32::from_le_bytes(bytes.get(end..end + 4)?.try_into().ok()?);
        let isize = u32::from_le_bytes(bytes.get(end + 4..end + 8)?.try_into().ok()?);
        Some(Self {
            header,
            header_len,
            stream: bytes[header_len..end].to_vec(),
            payload,
            crc32,
            isize,
            trailer: bytes[end + 8..].to_vec(),
        })
    }

    /// The file's bytes, reassembled.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = self.header.write_to_vec();
        out.extend_from_slice(&self.stream);
        out.extend_from_slice(&self.crc32.to_le_bytes());
        out.extend_from_slice(&self.isize.to_le_bytes());
        out.extend_from_slice(&self.trailer);
        out
    }
}

/// CRC-32 (IEEE, reflected) as gzip uses it.
#[must_use]
pub fn crc32(bytes: &[u8]) -> u32 {
    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut c = i as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
            }
            *e = c;
        }
        t
    });
    !bytes
        .iter()
        .fold(!0u32, |c, b| table[usize::from((c as u8) ^ b)] ^ (c >> 8))
}

/// A compressor whose output can be reproduced exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Deflater {
    /// zlib's `deflate` at this level (default memory level and
    /// window), as `gzip`-wrapping libraries and `zlib.compress` use.
    Zlib(u8),
    /// GNU gzip's own deflate (`gzip -<level>`).
    Gnu(u8),
}

impl Deflater {
    /// Compress `payload`.
    #[must_use]
    pub fn deflate(self, payload: &[u8]) -> Vec<u8> {
        match self {
            Self::Zlib(level) => super::deflate::deflate_zlib(payload, level, 8, 15),
            Self::Gnu(level) => super::deflate::deflate_gnu_gzip(payload, level),
        }
    }

    /// The name used in `.ud` source and the level.
    #[must_use]
    pub fn name(self) -> (&'static str, u8) {
        match self {
            Self::Zlib(l) => ("zlib", l),
            Self::Gnu(l) => ("gzip", l),
        }
    }

    /// Parse [`Deflater::name`].
    #[must_use]
    pub fn from_name(name: &str, level: u8) -> Option<Self> {
        if !(1..=9).contains(&level) {
            return None;
        }
        match name {
            "zlib" => Some(Self::Zlib(level)),
            "gzip" => Some(Self::Gnu(level)),
            _ => None,
        }
    }

    /// The compressor that turns `payload` into exactly `stream`, if
    /// one does. The level `xfl` suggests is tried first; every other
    /// level only for payloads up to 4 MiB.
    #[must_use]
    pub fn find(payload: &[u8], stream: &[u8], xfl: u8) -> Option<Self> {
        let first = match xfl {
            2 => 9,
            4 => 1,
            _ => 6,
        };
        let mut levels = vec![first];
        if payload.len() <= 4 << 20 {
            levels.extend((1..=9).filter(|l| *l != first));
        }
        levels
            .into_iter()
            .flat_map(|l| [Self::Gnu(l), Self::Zlib(l)])
            .find(|d| d.deflate(payload) == stream)
    }
}

/// `payload` as a deflate stream of stored (uncompressed) blocks.
#[must_use]
pub fn deflate_stored(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + payload.len() / 65535 * 5 + 5);
    let mut chunks = payload.chunks(65535).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xFF, 0xFF]);
    }
    while let Some(c) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        let n = c.len() as u16;
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&(!n).to_le_bytes());
        out.extend_from_slice(c);
    }
    out
}

/// Payloads past this size aren't inflated.
const MAX_OUTPUT: usize = 1 << 30;

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
    nbits: u32,
}

impl Bits<'_> {
    fn need(&mut self, n: u32) -> Option<()> {
        while self.nbits < n {
            let b = *self.data.get(self.pos)?;
            self.pos += 1;
            self.bit |= u32::from(b) << self.nbits;
            self.nbits += 8;
        }
        Some(())
    }

    fn bits(&mut self, n: u32) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        self.need(n)?;
        let v = self.bit & ((1u32 << n) - 1);
        self.bit >>= n;
        self.nbits -= n;
        Some(v)
    }

    fn align(&mut self) {
        self.bit = 0;
        self.nbits = 0;
    }
}

/// A canonical Huffman code: symbol counts per length and symbols in
/// code order (zlib's `puff` layout).
struct Huffman {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Option<Self> {
        let mut count = [0u16; 16];
        for &l in lengths {
            count[usize::from(l)] += 1;
        }
        if usize::from(count[0]) == lengths.len() {
            // No codes: only valid for an unused distance code.
            return Some(Self {
                count,
                symbol: Vec::new(),
            });
        }
        let mut left: i32 = 1;
        for &c in &count[1..] {
            left = left * 2 - i32::from(c);
            if left < 0 {
                return None;
            }
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbol[usize::from(offs[usize::from(l)])] = sym as u16;
                offs[usize::from(l)] += 1;
            }
        }
        Some(Self { count, symbol })
    }

    fn decode(&self, b: &mut Bits) -> Option<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= b.bits(1)? as i32;
            let count = i32::from(self.count[len]);
            if code - count < first {
                return self.symbol.get((index + (code - first)) as usize).copied();
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        None
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
/// Order of the code-length code lengths in a dynamic block header.
const ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Inflate the raw deflate stream at the start of `data`: the output
/// and the number of input bytes the stream took. `None` when the
/// stream is malformed, truncated, or inflates past 1 GiB.
#[must_use]
pub fn inflate(data: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut b = Bits {
        data,
        pos: 0,
        bit: 0,
        nbits: 0,
    };
    let mut out = Vec::new();
    loop {
        let last = b.bits(1)?;
        match b.bits(2)? {
            0 => {
                b.align();
                let hdr = data.get(b.pos..b.pos + 4)?;
                let n = u16::from_le_bytes([hdr[0], hdr[1]]);
                if n != !u16::from_le_bytes([hdr[2], hdr[3]]) {
                    return None;
                }
                b.pos += 4;
                out.extend_from_slice(data.get(b.pos..b.pos + usize::from(n))?);
                b.pos += usize::from(n);
            }
            1 => {
                let mut l = [0u8; 288];
                l[..144].fill(8);
                l[144..256].fill(9);
                l[256..280].fill(7);
                l[280..].fill(8);
                let lit = Huffman::new(&l)?;
                let dist = Huffman::new(&[5; 30])?;
                codes(&mut b, &mut out, &lit, &dist)?;
            }
            2 => {
                let nlen = b.bits(5)? as usize + 257;
                let ndist = b.bits(5)? as usize + 1;
                let ncode = b.bits(4)? as usize + 4;
                if nlen > 286 || ndist > 30 {
                    return None;
                }
                let mut lengths = [0u8; 19];
                for &o in &ORDER[..ncode] {
                    lengths[o] = b.bits(3)? as u8;
                }
                let lencode = Huffman::new(&lengths)?;
                let mut l = vec![0u8; nlen + ndist];
                let mut i = 0;
                while i < nlen + ndist {
                    let sym = lencode.decode(&mut b)?;
                    let (val, rep) = match sym {
                        0..=15 => (sym as u8, 1),
                        16 => (*l.get(i.checked_sub(1)?)?, 3 + b.bits(2)? as usize),
                        17 => (0, 3 + b.bits(3)? as usize),
                        _ => (0, 11 + b.bits(7)? as usize),
                    };
                    if i + rep > nlen + ndist {
                        return None;
                    }
                    l[i..i + rep].fill(val);
                    i += rep;
                }
                if l[256] == 0 {
                    return None;
                }
                let lit = Huffman::new(&l[..nlen])?;
                let dist = Huffman::new(&l[nlen..])?;
                codes(&mut b, &mut out, &lit, &dist)?;
            }
            _ => return None,
        }
        if out.len() > MAX_OUTPUT {
            return None;
        }
        if last == 1 {
            return Some((out, b.pos));
        }
    }
}

fn codes(b: &mut Bits, out: &mut Vec<u8>, lit: &Huffman, dist: &Huffman) -> Option<()> {
    loop {
        let sym = lit.decode(b)?;
        match sym {
            0..=255 => out.push(sym as u8),
            256 => return Some(()),
            _ => {
                let s = usize::from(sym - 257);
                let len =
                    usize::from(*LEN_BASE.get(s)?) + b.bits(u32::from(LEN_EXTRA[s]))? as usize;
                let d = usize::from(dist.decode(b)?);
                let dd =
                    usize::from(*DIST_BASE.get(d)?) + b.bits(u32::from(DIST_EXTRA[d]))? as usize;
                if dd > out.len() || out.len() > MAX_OUTPUT {
                    return None;
                }
                let start = out.len() - dd;
                for k in 0..len {
                    out.push(out[start + k]);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn stored_round_trip() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let s = deflate_stored(&data);
        assert_eq!(inflate(&s), Some((data, s.len())));
        assert_eq!(inflate(&deflate_stored(&[])), Some((Vec::new(), 5)));
    }

    /// `printf 'hello hello hello\n' | gzip -n -9`, plus junk after.
    #[test]
    fn parses_member() {
        let gz = [
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xcb, 0x48, 0xcd, 0xc9,
            0xc9, 0x57, 0xc8, 0x40, 0x90, 0x5c, 0x00, 0x3b, 0x7c, 0x8a, 0xdf, 0x12, 0x00, 0x00,
            0x00, 0xAA,
        ];
        let f = GzipFile::parse(&gz).unwrap();
        assert_eq!(f.payload, b"hello hello hello\n");
        assert_eq!(f.crc32, crc32(&f.payload));
        assert_eq!(f.trailer, [0xAA]);
        assert_eq!(f.write_to_vec(), gz);
    }
}
