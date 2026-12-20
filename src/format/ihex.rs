//! Intel HEX: `:LLAAAATT<data>CC` text records.
//!
//! [`IhexFile::parse`] keeps every formatting choice — hex digit case,
//! the line ending after each record, checksums (even wrong ones),
//! bytes before the first record and anything after the last — so
//! [`IhexFile::write_to_vec`] gives the input back byte for byte.
//!
//! Data records (type `00`) are addressed relative to the latest
//! extended segment (`02`, base `seg << 4`) or extended linear (`04`,
//! base `ulba << 16`) address record. [`Record::abs_addr`] is that
//! base plus the 16-bit offset, counted linearly (a record crossing
//! the 64 KiB boundary isn't wrapped): what it says is only used to
//! find each record's bytes in the payload image, both ways.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use super::text_records::{Case, hex_digits, hex_val, split_eol};

/// One `:` record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Record {
    /// Record type: `00` data, `01` end of file, `02` extended segment
    /// address, `03` start segment address, `04` extended linear
    /// address, `05` start linear address (others kept as they are).
    pub rtype: u8,
    /// The 16-bit address field.
    pub addr: u16,
    pub data: Vec<u8>,
    /// The checksum as written, which may not be the right one.
    pub checksum: u8,
    pub case: Case,
    /// What follows the record: `"\r\n"`, `"\n"`, `"\r"` or nothing.
    pub eol: &'static str,
    /// The address base in force for this record (from earlier `02` /
    /// `04` records).
    pub base: u64,
}

impl Record {
    /// The record's absolute address: its base plus its offset.
    #[must_use]
    pub fn abs_addr(&self) -> u64 {
        self.base + u64::from(self.addr)
    }

    /// The checksum the record should carry.
    #[must_use]
    pub fn computed_checksum(&self) -> u8 {
        checksum(self.rtype, self.addr, &self.data)
    }

    /// Append the record's text (with its line ending).
    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(b':');
        hex_digits(out, &[self.data.len() as u8], self.case);
        hex_digits(out, &self.addr.to_be_bytes(), self.case);
        hex_digits(out, &[self.rtype], self.case);
        hex_digits(out, &self.data, self.case);
        hex_digits(out, &[self.checksum], self.case);
        out.extend_from_slice(self.eol.as_bytes());
    }

    /// The base the next record is addressed from, after this one.
    #[must_use]
    pub fn next_base(&self, base: u64) -> u64 {
        match (self.rtype, self.data.as_slice()) {
            (2, &[hi, lo]) => u64::from(u16::from_be_bytes([hi, lo])) << 4,
            (4, &[hi, lo]) => u64::from(u16::from_be_bytes([hi, lo])) << 16,
            _ => base,
        }
    }
}

/// The two's-complement checksum of a record's fields.
#[must_use]
pub fn checksum(rtype: u8, addr: u16, data: &[u8]) -> u8 {
    let [hi, lo] = addr.to_be_bytes();
    let sum = data.iter().fold(
        (data.len() as u8)
            .wrapping_add(hi)
            .wrapping_add(lo)
            .wrapping_add(rtype),
        |a, b| a.wrapping_add(*b),
    );
    sum.wrapping_neg()
}

/// A parsed Intel HEX file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct IhexFile {
    /// Bytes before the first record.
    pub prefix: Vec<u8>,
    pub records: Vec<Record>,
    /// Bytes after the last record (and its line ending) that don't
    /// start another record.
    pub trailer: Vec<u8>,
}

impl IhexFile {
    /// Parse `bytes`. `None` unless the file starts with a record
    /// (after at most a few bytes of whitespace or a BOM) and the
    /// records make up most of it.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let start = bytes.iter().position(|&b| b == b':')?;
        let prefix = &bytes[..start];
        if prefix.len() > 8
            || !prefix
                .iter()
                .all(|b| b.is_ascii_whitespace() || [0xEF, 0xBB, 0xBF].contains(b))
        {
            return None;
        }
        let mut records = Vec::new();
        let mut at = start;
        let mut base = 0u64;
        while bytes.get(at) == Some(&b':') {
            let Some((rec, next)) = parse_record(bytes, at, base) else {
                break;
            };
            base = rec.next_base(base);
            records.push(rec);
            at = next;
        }
        if records.is_empty() || (bytes.len() - at) > (at - start) {
            return None;
        }
        Some(Self {
            prefix: prefix.to_vec(),
            records,
            trailer: bytes[at..].to_vec(),
        })
    }

    /// The file's bytes, reassembled.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = self.prefix.clone();
        for r in &self.records {
            r.write(&mut out);
        }
        out.extend_from_slice(&self.trailer);
        out
    }
}

fn parse_record(bytes: &[u8], at: usize, base: u64) -> Option<(Record, usize)> {
    let hex = |i: usize| -> Option<(u8, Case)> {
        let (h, ch) = hex_val(*bytes.get(i)?)?;
        let (l, cl) = hex_val(*bytes.get(i + 1)?)?;
        Some(((h << 4) | l, ch.merge(cl)?))
    };
    let (len, mut case) = hex(at + 1)?;
    let mut fields = Vec::with_capacity(len as usize + 5);
    fields.push(len);
    for k in 1..(len as usize + 5) {
        let (b, c) = hex(at + 1 + 2 * k)?;
        case = case.merge(c)?;
        fields.push(b);
    }
    let end = at + 1 + 2 * fields.len();
    let (eol, next) = split_eol(bytes, end);
    let rec = Record {
        rtype: fields[3],
        addr: u16::from_be_bytes([fields[1], fields[2]]),
        data: fields[4..fields.len() - 1].to_vec(),
        checksum: fields[fields.len() - 1],
        case,
        eol,
        base,
    };
    Some((rec, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_quirks() {
        let text = b":10010000214601360121470136007EFE09D2190140\r\n\
:100110002146017e17c20001ff5f16002148011928\r\n\
:02000004ABCD80\n\
:0400000500000000F7\n\
:00000001FF\r\n\x1a\x1a";
        let f = IhexFile::parse(text).unwrap();
        assert_eq!(f.records.len(), 5);
        assert_eq!(f.records[1].case, Case::Lower);
        assert_eq!(f.records[0].checksum, f.records[0].computed_checksum());
        // `80` is wrong (`82` is right), and kept.
        assert_eq!(f.records[2].checksum, 0x80);
        assert_eq!(f.records[2].computed_checksum(), 0x82);
        assert_eq!(f.records[3].base, 0xABCD_0000);
        assert_eq!(f.trailer, b"\x1a\x1a");
        assert_eq!(f.write_to_vec(), text);
    }

    #[test]
    fn rejects_non_hex() {
        assert!(IhexFile::parse(b"hello world").is_none());
        assert!(IhexFile::parse(b":zz").is_none());
    }
}
