//! Volkswagen group flash containers: ODIS `.frf` files, the ODX
//! (ASAM MCD-2D) flash containers inside them, and `.sgo` (SGML Object
//! File) images.
//!
//! * An FRF file is a ZIP archive XORed with a keystream: a running
//!   pair of seeds over a 4095-byte key table, as published in
//!   bri3d's VW_Flash (`frf/decryptfrf.py`, `data/frf.key`). The
//!   cipher is its own inverse.
//! * An ODX flash container is XML whose `FLASHDATA` elements carry
//!   each flash block in `<DATA>` as hexadecimal text;
//!   [`odx_pieces`] cuts the text at those blocks.
//! * An SGO file (calledit's `SGML_Object_File_reader`) is a header,
//!   ident and KWP-2000 records, then data blocks — 3-byte big-endian
//!   addresses, a format byte, erase and check ranges — whose data is
//!   XORed with `0xFF`, and a table of the blocks' offsets.

#![allow(clippy::cast_possible_truncation)]

/// The FRF key table (VW_Flash's `data/frf.key`).
const FRF_KEY: &[u8; 4095] = include_bytes!("vw_frf.key");

/// The FRF cipher over `data`: decrypts an FRF file into its ZIP
/// archive, and encrypts the archive back.
#[must_use]
pub fn frf_crypt(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let (mut first, mut second) = (0u8, 1u8);
    for (&b, &k) in data.iter().zip(FRF_KEY.iter().cycle()) {
        first = first.wrapping_add(k).wrapping_mul(3);
        out.push(b ^ (first ^ 0xFF ^ second ^ k));
        second = second.wrapping_add(1).wrapping_mul(first);
    }
    out
}

/// Whether `bytes` decrypt to the start of a ZIP local header.
#[must_use]
pub fn is_frf(bytes: &[u8]) -> bool {
    bytes.len() >= 30 && frf_crypt(&bytes[..4]) == crate::format::zip::LOCAL_SIG
}

/// A piece of an ODX file: text, or a flash block's data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OdxPiece<'a> {
    /// Text kept as it is.
    Text(&'a [u8]),
    /// The bytes a `<DATA>` element of a `FLASHDATA` spells in hex.
    Data {
        /// The decoded bytes.
        bytes: Vec<u8>,
        /// Whether the hex digits are lower case.
        lower: bool,
        /// The `FLASHDATA`'s `ENCRYPT-COMPRESS-METHOD`, as written.
        method: Option<&'a str>,
        /// Its `SHORT-NAME`.
        name: Option<&'a str>,
        /// The `UNCOMPRESSED-SIZE` of the data block that refers to it.
        size: Option<u64>,
    },
}

/// Flash data shorter than this many bytes stays in the text.
pub const ODX_MIN_DATA: usize = 32;

/// Whether `bytes` look like an ODX file: XML with an `<ODX` element.
#[must_use]
pub fn is_odx(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(1024)];
    let trimmed = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    trimmed.starts_with(b"<?xml") && find(head, b"<ODX").is_some()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The text between `open`'s closing `>` and the next `<`, within
/// `region`.
fn element_text<'a>(region: &'a [u8], open: &[u8]) -> Option<&'a str> {
    let at = find(region, open)?;
    let rest = &region[at + open.len()..];
    let gt = rest.iter().position(|&c| c == b'>')?;
    let rest = &rest[gt + 1..];
    let lt = rest.iter().position(|&c| c == b'<')?;
    std::str::from_utf8(&rest[..lt]).ok()
}

/// Decode `hex`, which must be an even number of hex digits all of one
/// case: the bytes and whether the digits are lower case.
fn decode_hex(hex: &[u8]) -> Option<(Vec<u8>, bool)> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let lower = hex.iter().any(|c| (b'a'..=b'f').contains(c));
    let upper = hex.iter().any(|c| (b'A'..=b'F').contains(c));
    if lower && upper {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let bytes = hex
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| Some(digit(hi)? << 4 | digit(lo)?))
        .collect::<Option<Vec<u8>>>()?;
    Some((bytes, lower))
}

/// `bytes` as hex digits, lower or upper case.
#[must_use]
pub fn encode_hex(bytes: &[u8], lower: bool) -> Vec<u8> {
    let digits: &[u8; 16] = if lower {
        b"0123456789abcdef"
    } else {
        b"0123456789ABCDEF"
    };
    let mut out = Vec::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(digits[usize::from(b >> 4)]);
        out.push(digits[usize::from(b & 15)]);
    }
    out
}

/// `text` cut at the `<DATA>` of every `FLASHDATA` holding at least
/// [`ODX_MIN_DATA`] bytes as plain hex digits; `None` when there is
/// none.
#[must_use]
pub fn odx_pieces(text: &[u8]) -> Option<Vec<OdxPiece<'_>>> {
    const OPEN: &[u8] = b"<FLASHDATA";
    const CLOSE: &[u8] = b"</FLASHDATA>";
    let sizes = data_sizes(text);
    let mut pieces = Vec::new();
    let mut done = 0;
    let mut at = 0;
    while let Some(start) = find(&text[at..], OPEN).map(|s| s + at) {
        // `<FLASHDATAS>` holds them; skip it.
        let after = text.get(start + OPEN.len()).copied();
        if !matches!(after, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>')) {
            at = start + OPEN.len();
            continue;
        }
        let Some(end) = find(&text[start..], CLOSE).map(|e| e + start) else {
            break;
        };
        let region = &text[start..end];
        at = end + CLOSE.len();
        let Some(d) = find(region, b"<DATA>") else {
            continue;
        };
        let d0 = start + d + b"<DATA>".len();
        let Some(len) = text[d0..end].iter().position(|&c| c == b'<') else {
            continue;
        };
        if len < 2 * ODX_MIN_DATA {
            continue;
        }
        let Some((bytes, lower)) = decode_hex(&text[d0..d0 + len]) else {
            continue;
        };
        pieces.push(OdxPiece::Text(&text[done..d0]));
        pieces.push(OdxPiece::Data {
            bytes,
            lower,
            method: element_text(region, b"<ENCRYPT-COMPRESS-METHOD").map(str::trim),
            name: element_text(region, b"<SHORT-NAME").map(str::trim),
            size: attr(region, b"ID=\"").and_then(|id| sizes.get(id).copied()),
        });
        done = d0 + len;
    }
    if pieces.is_empty() {
        return None;
    }
    pieces.push(OdxPiece::Text(&text[done..]));
    Some(pieces)
}

/// The value of the attribute that `key` (`ID="`) opens, in the first
/// tag of `region`.
fn attr<'a>(region: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let tag_end = region.iter().position(|&c| c == b'>')?;
    let at = find(&region[..tag_end], key)? + key.len();
    let len = region[at..tag_end].iter().position(|&c| c == b'"')?;
    Some(&region[at..at + len])
}

/// The total `UNCOMPRESSED-SIZE` of each `DATABLOCK`'s segments, by
/// the `FLASHDATA` it refers to.
fn data_sizes(text: &[u8]) -> std::collections::HashMap<&[u8], u64> {
    const OPEN: &[u8] = b"<DATABLOCK ";
    const CLOSE: &[u8] = b"</DATABLOCK>";
    let mut out = std::collections::HashMap::new();
    let mut at = 0;
    while let Some(start) = find(&text[at..], OPEN).map(|s| s + at) {
        let Some(end) = find(&text[start..], CLOSE).map(|e| e + start) else {
            break;
        };
        let region = &text[start..end];
        at = end;
        let Some(r) = find(region, b"<FLASHDATA-REF") else {
            continue;
        };
        let Some(id) = attr(&region[r..], b"ID-REF=\"") else {
            continue;
        };
        let mut total = 0u64;
        let mut rest = region;
        while let Some(s) = find(rest, b"<UNCOMPRESSED-SIZE>") {
            rest = &rest[s + b"<UNCOMPRESSED-SIZE>".len()..];
            let n = rest.iter().take_while(|c| c.is_ascii_digit()).count();
            let v = std::str::from_utf8(&rest[..n])
                .ok()
                .and_then(|v| v.parse::<u64>().ok());
            total = total.saturating_add(v.unwrap_or(0));
        }
        out.insert(id, total);
    }
    out
}

/// The published AES-128-CBC keys of VW group ECUs (bri3d's VW_Flash,
/// `lib/modules/*.py`): name, key, IV.
pub const AES_KEYS: [(&str, [u8; 16], [u8; 16]); 7] = [
    (
        "simos18",
        hex16(*b"98D31202E48E3854F2CA561545BA6F2F"),
        hex16(*b"E7861278C508532798BCA4FE451D20D1"),
    ),
    (
        "simos18.10",
        hex16(*b"AE540502E48E3854DBCA1A1545BA6F33"),
        hex16(*b"62F313FA5C08532798BCA452471D20D5"),
    ),
    (
        "simos18.41",
        hex16(*b"6E3FE03619F138798CB4ECDCC762005F"),
        hex16(*b"000102030405060708090A0B0C0D0E0F"),
    ),
    (
        "simos16",
        hex16(*b"0ACFFB513E95644A396A41325235D9A9"),
        hex16(*b"01D137426B6B536FB3333F691B366D34"),
    ),
    (
        "simos12.2",
        hex16(*b"41326D3F50613D306C4C36616E346721"),
        hex16(*b"70493465726345296470557333235379"),
    ),
    (
        "simos12",
        hex16(*b"314D7536416E3047396A413252356F45"),
        hex16(*b"306E37426B6B536F316D4A6974366D34"),
    ),
    (
        "dq381",
        hex16(*b"000102030405060708090A0B0C0D0E0F"),
        hex16(*b"101112131415161718191A1B1C1D1E1F"),
    ),
];

/// 32 hex digits as 16 bytes.
const fn hex16(s: [u8; 32]) -> [u8; 16] {
    const fn digit(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => c - b'A' + 10,
        }
    }
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = digit(s[2 * i]) << 4 | digit(s[2 * i + 1]);
        i += 1;
    }
    out
}

/// The AES key named `name`.
#[must_use]
pub fn aes_key(name: &str) -> Option<(crate::format::aes::Aes128, [u8; 16])> {
    AES_KEYS
        .iter()
        .find(|(n, ..)| *n == name)
        .map(|(_, k, iv)| (crate::format::aes::Aes128::new(k), *iv))
}

/// Simos's XOR cipher (VW_Flash `lib/crypto/simos_xor.py`): each byte
/// XORed with its offset, modulo 256. Its own inverse.
#[must_use]
pub fn simos_xor(data: &[u8]) -> Vec<u8> {
    data.iter().enumerate().map(|(i, &b)| b ^ i as u8).collect()
}

/// The Simos LZSS window: 1023 bytes, prefilled with `0x11`.
const LZSS_WINDOW: usize = 1023;
const LZSS_FILL: u8 = 0x11;
/// Longest match the 6-bit length field holds.
const LZSS_MAX: usize = 63;

/// Decode a Simos LZSS stream (VW_Flash `extractodx.py`
/// `decompress_raw_lzss10`): flag bytes, most significant bit first,
/// 0 for a literal and 1 for a big-endian pair — 6-bit length, 10-bit
/// distance — reaching into the window's `0x11` fill before the start.
/// Returns `size` bytes and the stream bytes they took.
#[must_use]
pub fn lzss_decode(stream: &[u8], size: usize) -> Option<(Vec<u8>, usize)> {
    let mut out: Vec<u8> = Vec::with_capacity(size);
    let mut at = 0;
    while out.len() < size {
        let flags = *stream.get(at)?;
        at += 1;
        for bit in (0..8).rev() {
            if flags >> bit & 1 == 0 {
                out.push(*stream.get(at)?);
                at += 1;
            } else {
                let pair = u16::from_be_bytes([*stream.get(at)?, *stream.get(at + 1)?]);
                at += 2;
                let len = usize::from(pair >> 10);
                let dist = usize::from(pair & 0x3FF);
                if dist == 0 {
                    return None;
                }
                for _ in 0..len {
                    let b = match out.len().checked_sub(dist) {
                        Some(i) => out[i],
                        None => LZSS_FILL,
                    };
                    out.push(b);
                }
            }
            if out.len() >= size {
                break;
            }
        }
    }
    (out.len() == size).then_some((out, at))
}

/// The Simos LZSS stream VW_Flash's compressor (`lib/lzss/lzss.c`,
/// unpadded) writes for `data`: at each byte the longest match within
/// the window, the nearest of equal ones, taken from three bytes on.
#[must_use]
pub fn lzss_encode(data: &[u8]) -> Vec<u8> {
    const HASH: usize = 1 << 15;
    let n = data.len();
    // The window's fill, then the data.
    let mut buf = vec![LZSS_FILL; LZSS_WINDOW];
    buf.extend_from_slice(data);
    let key = |p: usize| {
        (usize::from(buf[p]) << 10 ^ usize::from(buf[p + 1]) << 5 ^ usize::from(buf[p + 2]))
            & (HASH - 1)
    };
    let mut head = vec![usize::MAX; HASH];
    let mut prev = vec![usize::MAX; buf.len()];
    // Positions hashed so far: every one at least 3 before the cursor.
    let mut hashed = 0;
    let mut out = Vec::with_capacity(n / 2 + 16);
    let (mut flags, mut flag_pos, mut pending) = (0u8, 0x80u8, Vec::with_capacity(16));
    let mut pos = 0;
    while pos < n {
        let vp = pos + LZSS_WINDOW;
        let remaining = n - pos;
        let cap = (LZSS_MAX + 1).min(remaining);
        while hashed + 3 <= vp {
            let h = key(hashed);
            prev[hashed] = head[h];
            head[h] = hashed;
            hashed += 1;
        }
        let (mut best, mut best_dist) = (0, 0);
        if remaining >= 3 {
            let mut p = head[key(vp)];
            while p != usize::MAX {
                let dist = vp - p;
                if dist > LZSS_WINDOW {
                    break;
                }
                if dist > best {
                    let limit = cap.min(dist);
                    let l = buf[p..p + limit]
                        .iter()
                        .zip(&buf[vp..vp + limit])
                        .take_while(|(a, b)| a == b)
                        .count();
                    if l > best {
                        best = l;
                        best_dist = dist;
                        if best == cap {
                            break;
                        }
                    }
                }
                p = prev[p];
            }
        }
        let take = if best > 2 {
            let len = best.min(LZSS_MAX);
            let pair = (len << 10 | best_dist) as u16;
            pending.extend(pair.to_be_bytes());
            flags |= flag_pos;
            len
        } else {
            pending.push(data[pos]);
            1
        };
        if flag_pos == 1 {
            out.push(flags);
            out.append(&mut pending);
            flags = 0;
            flag_pos = 0x80;
        } else {
            flag_pos >>= 1;
        }
        pos += take;
    }
    if !pending.is_empty() {
        out.push(flags);
        out.append(&mut pending);
    }
    out
}

/// Size of a legacy Simos (Simos 8/10) compressed stream's header.
const SIMOS_HEADER: usize = 11;

/// Decode a legacy Simos stream (VW_Flash `lib/legacysimos.py`): an
/// 11-byte header — the escape byte, offset and length widths, the
/// output size (big-endian, at 3) — then literals, the escape byte
/// introducing a copy and the literal after it.
#[must_use]
pub fn simos_decode(stream: &[u8]) -> Option<Vec<u8>> {
    let header = stream.get(..SIMOS_HEADER)?;
    let escape = header[0];
    let offset_bits = u32::from(header[1]);
    let len_mask = (1u32 << u32::from(header[2]).min(16)) - 1;
    let size = u32::from_be_bytes(header[3..7].try_into().ok()?) as usize;
    if offset_bits == 0 || offset_bits > 16 || size > 64 << 20 {
        return None;
    }
    let mut out = Vec::with_capacity(size);
    let mut at = SIMOS_HEADER;
    while at < stream.len() {
        if stream[at] == escape {
            let pair = u32::from(u16::from_be_bytes([
                *stream.get(at + 1)?,
                *stream.get(at + 2)?,
            ]));
            at += 3;
            let offset = (pair >> (16 - offset_bits)) as usize;
            let len = (pair & len_mask) as usize;
            let from = out.len().checked_sub(offset)?;
            for i in 0..len {
                let b = *out.get(from + i)?;
                out.push(b);
            }
        }
        out.push(*stream.get(at)?);
        at += 1;
        if out.len() > size {
            return None;
        }
    }
    (out.len() == size).then_some(out)
}

/// A legacy Simos stream for `data` of literals only, the escape byte
/// sent as an empty copy, under `header` (its size field updated).
#[must_use]
pub fn simos_literals(header: &[u8; SIMOS_HEADER], data: &[u8]) -> Vec<u8> {
    let mut out = header.to_vec();
    out[3..7].copy_from_slice(&(data.len() as u32).to_be_bytes());
    for &b in data {
        if b == header[0] {
            out.extend([b, 0, 0]);
        }
        out.push(b);
    }
    out
}

/// Adler-32, the zlib stream check.
#[must_use]
pub fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &x in chunk {
            a += u32::from(x);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    b << 16 | a
}

/// The SGO file magic, with its NUL.
pub const SGO_MAGIC: &[u8; 17] = b"SGML Object File\0";

/// Bytes before an SGO's ident record: magic, version, checksum and
/// six record offsets.
pub const SGO_HEADER: usize = 49;

/// One SGO data block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct SgoBlock {
    /// Start address (24 bits).
    pub addr: u32,
    /// Format: compression in the high nibble, encryption in the low.
    pub format: u8,
    /// Size after decompression (24 bits).
    pub size: u32,
    pub erase_start: u32,
    pub erase_end: u32,
    pub check_start: u32,
    pub check_end: u32,
    /// The block's check value, as stored.
    pub checksum: [u8; 2],
    /// The data, its `0xFF` XOR undone.
    pub data: Vec<u8>,
}

/// An SGO file laid out as the format's writer does: header, records,
/// the data blocks back to back, then their offset table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Sgo {
    pub version: u32,
    pub checksum: u32,
    /// The ident, baud-rate and KWP-2000 records' offsets (the sixth,
    /// the block table's, is derived).
    pub records: [u32; 5],
    /// The bytes from the ident record to the first data block.
    pub meta: Vec<u8>,
    pub blocks: Vec<SgoBlock>,
}

fn u24(b: &[u8]) -> u32 {
    u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2])
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

impl Sgo {
    /// Parse `bytes`; `None` unless it is an SGO file laid out as
    /// [`Sgo::write_to_vec`] writes it.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if !bytes.starts_with(SGO_MAGIC) {
            return None;
        }
        let version = le32(bytes, 17)?;
        let checksum = le32(bytes, 21)?;
        let mut records = [0u32; 5];
        for (i, r) in records.iter_mut().enumerate() {
            *r = le32(bytes, 25 + 4 * i)?;
        }
        let table = le32(bytes, 45)? as usize;
        let count = le32(bytes, table)? as usize;
        if count == 0 || bytes.len() != table + 4 + 4 * count {
            return None;
        }
        let offsets = (0..count)
            .map(|i| le32(bytes, table + 4 + 4 * i).map(|o| o as usize))
            .collect::<Option<Vec<_>>>()?;
        let first = offsets[0];
        if first < SGO_HEADER || first > table {
            return None;
        }
        let mut blocks = Vec::new();
        let mut at = first;
        for &o in &offsets {
            if o != at {
                return None;
            }
            let h = bytes.get(o..o + 25)?;
            let len = le32(h, 21)? as usize;
            let data = bytes.get(o + 25..(o + 25).checked_add(len)?)?;
            blocks.push(SgoBlock {
                addr: u24(&h[0..]),
                format: h[3],
                size: u24(&h[4..]),
                erase_start: u24(&h[7..]),
                erase_end: u24(&h[10..]),
                check_start: u24(&h[13..]),
                check_end: u24(&h[16..]),
                checksum: [h[19], h[20]],
                data: data.iter().map(|b| b ^ 0xFF).collect(),
            });
            at = o + 25 + len;
        }
        if at != table {
            return None;
        }
        let sgo = Sgo {
            version,
            checksum,
            records,
            meta: bytes[SGO_HEADER..first].to_vec(),
            blocks,
        };
        (sgo.write_to_vec() == bytes).then_some(sgo)
    }

    /// The file, with `checksum` as stored.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = self.body();
        out[21..25].copy_from_slice(&self.checksum.to_le_bytes());
        out
    }

    /// The file with a zero checksum.
    fn body(&self) -> Vec<u8> {
        let mut out = SGO_MAGIC.to_vec();
        out.extend(self.version.to_le_bytes());
        out.extend([0; 4]);
        for r in self.records {
            out.extend(r.to_le_bytes());
        }
        out.extend([0; 4]);
        out.extend(&self.meta);
        let mut offsets = Vec::new();
        for b in &self.blocks {
            offsets.push(out.len() as u32);
            out.extend(&b.addr.to_be_bytes()[1..]);
            out.push(b.format);
            for v in [
                b.size,
                b.erase_start,
                b.erase_end,
                b.check_start,
                b.check_end,
            ] {
                out.extend(&v.to_be_bytes()[1..]);
            }
            out.extend(b.checksum);
            out.extend((b.data.len() as u32).to_le_bytes());
            out.extend(b.data.iter().map(|x| x ^ 0xFF));
        }
        let table = out.len() as u32;
        out[45..49].copy_from_slice(&table.to_le_bytes());
        out.extend((offsets.len() as u32).to_le_bytes());
        for o in offsets {
            out.extend(o.to_le_bytes());
        }
        out
    }

    /// The checksum the format's writer stores: the sum of every byte
    /// but the checksum's own, less one.
    #[must_use]
    pub fn derived_checksum(&self) -> u32 {
        Self::checksum_of(&self.body())
    }

    fn checksum_of(file: &[u8]) -> u32 {
        file.iter()
            .fold(0u32, |s, &b| s.wrapping_add(u32::from(b)))
            .wrapping_sub(1)
    }

    /// The file with the derived checksum.
    #[must_use]
    pub fn write_derived(&self) -> Vec<u8> {
        let mut out = self.body();
        let sum = Self::checksum_of(&out);
        out[21..25].copy_from_slice(&sum.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frf_cipher_is_an_involution() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i * 7 + 3) as u8).collect();
        let enc = frf_crypt(&data);
        assert_ne!(enc, data);
        assert_eq!(frf_crypt(&enc), data);
        // VW_Flash's keystream: the first bytes of every FRF file.
        assert_eq!(
            frf_crypt(&[0x0A, 0x9C, 0x92, 0x7C]),
            crate::format::zip::LOCAL_SIG
        );
    }

    #[test]
    fn odx_cuts_at_flash_data() {
        let hex = "00".repeat(40) + "AB";
        let text = format!(
            "<?xml version=\"1.0\"?><ODX><FLASHDATAS>\n<FLASHDATA ID=\"a\">\
             <SHORT-NAME>FD_1</SHORT-NAME>\
             <ENCRYPT-COMPRESS-METHOD TYPE=\"A_BYTEFIELD\">00</ENCRYPT-COMPRESS-METHOD>\
             <DATA>{hex}</DATA></FLASHDATA><FLASHDATA ID=\"b\"><DATA>00</DATA></FLASHDATA>\
             </FLASHDATAS></ODX>"
        );
        assert!(is_odx(text.as_bytes()));
        let p = odx_pieces(text.as_bytes()).unwrap();
        assert_eq!(p.len(), 3);
        let OdxPiece::Data {
            bytes,
            lower,
            method,
            name,
            ..
        } = &p[1]
        else {
            panic!()
        };
        assert_eq!(bytes.len(), 41);
        assert!(!lower);
        assert_eq!(*method, Some("00"));
        assert_eq!(*name, Some("FD_1"));
        let mut back = Vec::new();
        for piece in &p {
            match piece {
                OdxPiece::Text(t) => back.extend_from_slice(t),
                OdxPiece::Data { bytes, lower, .. } => back.extend(encode_hex(bytes, *lower)),
            }
        }
        assert_eq!(back, text.as_bytes());
        // Mixed case stays text.
        assert!(odx_pieces(text.replace("AB", "aB").as_bytes()).is_none());
    }

    /// The generator `tiano`'s tests use: literals from an
    /// `alph`-letter alphabet mixed with copies up to `far` back.
    fn sample(n: usize, seed: u64, alph: u64, far: usize) -> Vec<u8> {
        let mut x = seed;
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let r = x >> 32;
            if out.len() > 16 && r.is_multiple_of(3) {
                let dist = 1 + ((r >> 4) as usize) % out.len().min(far);
                let len = 3 + (r >> 24) % 30;
                for _ in 0..len {
                    if out.len() >= n {
                        break;
                    }
                    out.push(out[out.len() - dist]);
                }
            } else {
                out.push(((r >> 8) % alph) as u8);
            }
        }
        out
    }

    fn fnv(b: &[u8]) -> u64 {
        b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &c| {
            (h ^ u64::from(c)).wrapping_mul(0x100_0000_01b3)
        })
    }

    /// Streams from VW_Flash's `lzss.c` (`lzss -s -p`), built from its
    /// source: matches into the window's `0x11` fill, runs longer than
    /// the 63-byte field, the nearest of equal matches.
    #[test]
    fn lzss_matches_vw_flash() {
        let mut runs = vec![0x11; 100];
        runs.extend([0xFF; 3000]);
        runs.extend(sample(2_000, 12, 4, 100));
        runs.extend(b"\x11\x11\x12".repeat(40));
        let cases = [
            (
                sample(20_000, 11, 16, 3_000),
                0xb6f6_8ec4_88ae_181c,
                8_408,
                0x08bd_020d_1704_ddea,
            ),
            (runs, 0xa8c2_5998_417f_1c9e, 588, 0x6ec7_7b57_5a0d_798d),
        ];
        for (data, hash, len, want) in cases {
            assert_eq!(fnv(&data), hash);
            let s = lzss_encode(&data);
            assert_eq!((s.len(), fnv(&s)), (len, want));
            assert_eq!(lzss_decode(&s, data.len()), Some((data, s.len())));
        }
    }

    #[test]
    fn simos_streams_round_trip() {
        let data = sample(5_000, 3, 8, 200);
        let header = [0x07, 12, 4, 0, 0, 0, 0, 0, 0, 0, 0];
        let s = simos_literals(&header, &data);
        assert_eq!(simos_decode(&s).as_ref(), Some(&data));
        assert_eq!(simos_xor(&simos_xor(&s)), s);
        // A copy: escape, 12-bit offset 3, 4-bit length 2, literal.
        let s = [
            0x07, 12, 4, 0, 0, 0, 6, 0, 0, 0, 0, b'a', b'b', b'c', 7, 0x00, 0x32, b'd',
        ];
        assert_eq!(simos_decode(&s).as_deref(), Some(&b"abcabd"[..]));
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }

    #[test]
    fn sgo_round_trips() {
        let sgo = Sgo {
            version: 2,
            checksum: 0,
            records: [49, 60, 61, 62, 63],
            meta: vec![0xAA; 20],
            blocks: vec![SgoBlock {
                addr: 0x1000,
                format: 0,
                size: 4,
                erase_start: 0x1000,
                erase_end: 0x1003,
                check_start: 0x1000,
                check_end: 0x1003,
                checksum: [1, 2],
                data: vec![1, 2, 3, 4],
            }],
        };
        let bytes = sgo.write_derived();
        let back = Sgo::parse(&bytes).unwrap();
        assert_eq!(back.checksum, back.derived_checksum());
        assert_eq!(back.blocks, sgo.blocks);
        assert_eq!(back.write_to_vec(), bytes);
    }
}
