//! Cypress PSoC Creator application and code data (`.cyacd`).
//!
//! The header selects a checksum type for the *transport*. The file
//! itself has an 8-bit two's-complement sum on each flash row in either
//! mode (PSoC Creator Bootloader and Bootloadable component datasheet,
//! "Bootloader Application and Code Data File Format").

use super::text_records::{Case, hex_digits, hex_val, split_eol};

/// A complete flash row. The array's physical address and the division
/// of the data into flash and ECC bytes are device-specific.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Row {
    pub array: u8,
    pub row: u16,
    pub data: Vec<u8>,
    /// The sum as written, even when incorrect.
    pub checksum: u8,
    pub case: Case,
    pub eol: &'static str,
}

impl Row {
    fn header(&self) -> [u8; 5] {
        let [rh, rl] = self.row.to_be_bytes();
        let [lh, ll] = u16::try_from(self.data.len())
            .expect("CYACD row length fits in 16 bits")
            .to_be_bytes();
        [self.array, rh, rl, lh, ll]
    }

    /// Sum the binary array, row number, length and data, then negate.
    #[must_use]
    pub fn computed_checksum(&self) -> u8 {
        self.header()
            .iter()
            .chain(&self.data)
            .fold(0u8, |sum, byte| sum.wrapping_sub(*byte))
    }
}

/// A CYACD v1 header followed by one or more colon-prefixed rows.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CyacdFile {
    pub silicon_id: u32,
    pub silicon_rev: u8,
    pub checksum_type: u8,
    pub case: Case,
    pub eol: &'static str,
    pub rows: Vec<Row>,
    pub prefix: Vec<u8>,
    pub trailer: Vec<u8>,
}

const BOM: &[u8] = b"\xef\xbb\xbf";

/// A 12-digit header, a newline and the start of the first row.
#[must_use]
pub fn looks_like_cyacd(bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(BOM).unwrap_or(bytes);
    let (eol, at) = split_eol(bytes, 12);
    !eol.is_empty() && bytes.get(at) == Some(&b':') && bytes[..12].iter().all(u8::is_ascii_hexdigit)
}

/// Read a big-endian hex byte, keeping the line's hex case.
fn byte(bytes: &[u8], at: &mut usize, case: &mut Case) -> Option<u8> {
    let (hi, hc) = hex_val(*bytes.get(*at)?)?;
    let (lo, lc) = hex_val(*bytes.get(*at + 1)?)?;
    *case = case.merge(hc)?.merge(lc)?;
    *at += 2;
    Some(hi << 4 | lo)
}

impl CyacdFile {
    /// Parse all rows. Reject truncated lengths, broken separators and
    /// unexpected trailing data instead of quietly losing a row.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if !looks_like_cyacd(bytes) {
            return None;
        }
        let prefix = if bytes.starts_with(BOM) { BOM } else { &[] };
        let mut at = prefix.len();
        let mut case = Case::Neutral;
        let mut next = || byte(bytes, &mut at, &mut case);
        let silicon_id = u32::from_be_bytes([next()?, next()?, next()?, next()?]);
        let silicon_rev = next()?;
        let checksum_type = next()?;
        if checksum_type > 1 {
            return None;
        }
        let (eol, mut at) = split_eol(bytes, at);
        let mut rows = Vec::new();
        while bytes.get(at) == Some(&b':') {
            at += 1;
            let mut case = Case::Neutral;
            let mut next = || byte(bytes, &mut at, &mut case);
            let array = next()?;
            let row = u16::from_be_bytes([next()?, next()?]);
            let len = usize::from(u16::from_be_bytes([next()?, next()?]));
            if len == 0 {
                return None;
            }
            let data = (0..len).map(|_| next()).collect::<Option<Vec<_>>>()?;
            let checksum = next()?;
            let (eol, end) = split_eol(bytes, at);
            if eol.is_empty() && bytes.get(end) == Some(&b':') {
                return None;
            }
            rows.push(Row {
                array,
                row,
                data,
                checksum,
                case,
                eol,
            });
            at = end;
        }
        let trailer = &bytes[at..];
        if !trailer
            .iter()
            .all(|b| b.is_ascii_whitespace() || *b == 0x1a)
        {
            return None;
        }
        Some(Self {
            silicon_id,
            silicon_rev,
            checksum_type,
            case,
            eol,
            rows,
            prefix: prefix.to_vec(),
            trailer: trailer.to_vec(),
        })
    }

    /// Reproduce the header, row text and final whitespace.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = self.prefix.clone();
        hex_digits(&mut out, &self.silicon_id.to_be_bytes(), self.case);
        hex_digits(&mut out, &[self.silicon_rev, self.checksum_type], self.case);
        out.extend_from_slice(self.eol.as_bytes());
        for r in &self.rows {
            out.push(b':');
            hex_digits(&mut out, &r.header(), r.case);
            hex_digits(&mut out, &r.data, r.case);
            hex_digits(&mut out, &[r.checksum], r.case);
            out.extend_from_slice(r.eol.as_bytes());
        }
        out.extend_from_slice(&self.trailer);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_sum_is_independent_of_packet_checksum_type() {
        let text = b"\xef\xbb\xbf0a71119a0201\r\n:01010200030102A650\n:0101030002f00f00\r\n\x1a";
        let f = CyacdFile::parse(text).unwrap();
        assert_eq!(f.silicon_id, 0x0a71_119a);
        assert_eq!(f.silicon_rev, 2);
        assert_eq!(f.checksum_type, 1);
        assert_eq!(f.rows[0].row, 0x102);
        assert_eq!(f.rows[0].computed_checksum(), f.rows[0].checksum);
        assert_ne!(f.rows[1].computed_checksum(), f.rows[1].checksum);
        assert_eq!(f.write_to_vec(), text);
    }

    #[test]
    fn requires_complete_rows() {
        let text = b"0A71119A0200\r\n:01010200030102A650";
        assert!(CyacdFile::parse(text).is_some());
        for n in 0..text.len() {
            assert!(CyacdFile::parse(&text[..n]).is_none(), "{n}");
        }
        for suffix in [":01", "\n:01", "01", "\n:0101020000FF", "\n:0101020001xx00"] {
            let mut bad = text.to_vec();
            bad.extend_from_slice(suffix.as_bytes());
            assert!(CyacdFile::parse(&bad).is_none(), "{suffix}");
        }
    }
}
