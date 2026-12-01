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
        });
        done = d0 + len;
    }
    if pieces.is_empty() {
        return None;
    }
    pieces.push(OdxPiece::Text(&text[done..]));
    Some(pieces)
}

/// The SGO file magic, with its NUL.
pub const SGO_MAGIC: &[u8; 17] = b"SGML Object File\0";

/// Bytes before an SGO's ident record: magic, version, checksum and
/// six record offsets.
pub const SGO_HEADER: usize = 49;

/// One SGO data block.
#[derive(Debug, Clone, PartialEq, Eq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
