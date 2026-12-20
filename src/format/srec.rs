//! Motorola S-records: `S<type><count><address><data><checksum>` text
//! lines.
//!
//! [`SrecFile::parse`] keeps the hex digit case and line ending of
//! every record and its checksum as written (even a wrong one), with
//! whatever precedes the first record and follows the last, so
//! [`SrecFile::write_to_vec`] gives the input back byte for byte.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use super::text_records::{Case, hex_digits, hex_val, split_eol};

/// Bytes in the address field of an `S<rtype>` record.
#[must_use]
pub fn addr_width(rtype: u8) -> usize {
    match rtype {
        2 | 6 | 8 => 3,
        3 | 7 => 4,
        _ => 2,
    }
}

/// Whether `S<rtype>` carries payload data (`S1`, `S2`, `S3`).
#[must_use]
pub fn is_data(rtype: u8) -> bool {
    matches!(rtype, 1..=3)
}

/// One's-complement checksum over the count, address and data bytes.
#[must_use]
pub fn checksum(count: u8, addr: u64, width: usize, data: &[u8]) -> u8 {
    let a = addr.to_be_bytes();
    let sum = a[8 - width..]
        .iter()
        .chain(data)
        .fold(count, |s, b| s.wrapping_add(*b));
    !sum
}

/// One `S` record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Record {
    /// The digit after `S`.
    pub rtype: u8,
    /// The count field: address, data and checksum bytes.
    pub length: u8,
    pub addr: u64,
    pub data: Vec<u8>,
    /// The checksum as written.
    pub checksum: u8,
    pub case: Case,
    /// `"\r\n"`, `"\n"`, `"\r"` or nothing.
    pub eol: &'static str,
}

impl Record {
    /// The checksum the record should carry.
    #[must_use]
    pub fn computed_checksum(&self) -> u8 {
        checksum(self.length, self.addr, addr_width(self.rtype), &self.data)
    }

    /// Append the record's text (with its line ending).
    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(b'S');
        out.push(b'0' + self.rtype);
        hex_digits(out, &[self.length], self.case);
        let a = self.addr.to_be_bytes();
        hex_digits(out, &a[8 - addr_width(self.rtype)..], self.case);
        hex_digits(out, &self.data, self.case);
        hex_digits(out, &[self.checksum], self.case);
        out.extend_from_slice(self.eol.as_bytes());
    }
}

/// A parsed S-record file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SrecFile {
    /// Bytes before the first record.
    pub prefix: Vec<u8>,
    pub records: Vec<Record>,
    /// Bytes after the last record that don't start another.
    pub trailer: Vec<u8>,
}

impl SrecFile {
    /// Parse `bytes`. `None` unless it starts with a record (after at
    /// most a little whitespace) and records make up most of it.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let start = bytes.iter().position(|&b| b == b'S')?;
        let prefix = &bytes[..start];
        if prefix.len() > 8 || !prefix.iter().all(u8::is_ascii_whitespace) {
            return None;
        }
        let mut records = Vec::new();
        let mut at = start;
        while bytes.get(at) == Some(&b'S') {
            let Some((rec, next)) = parse_record(bytes, at) else {
                break;
            };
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

fn parse_record(bytes: &[u8], at: usize) -> Option<(Record, usize)> {
    let rtype = match *bytes.get(at + 1)? {
        c @ b'0'..=b'9' if c != b'4' => c - b'0',
        _ => return None,
    };
    let hex = |i: usize| -> Option<(u8, Case)> {
        let (h, ch) = hex_val(*bytes.get(i)?)?;
        let (l, cl) = hex_val(*bytes.get(i + 1)?)?;
        Some(((h << 4) | l, ch.merge(cl)?))
    };
    let (length, mut case) = hex(at + 2)?;
    let width = addr_width(rtype);
    if usize::from(length) < width + 1 {
        return None;
    }
    let mut fields = Vec::with_capacity(usize::from(length));
    for k in 0..usize::from(length) {
        let (b, c) = hex(at + 4 + 2 * k)?;
        case = case.merge(c)?;
        fields.push(b);
    }
    let (eol, next) = split_eol(bytes, at + 4 + 2 * fields.len());
    let addr = fields[..width]
        .iter()
        .fold(0u64, |a, b| (a << 8) | u64::from(*b));
    let rec = Record {
        rtype,
        length,
        addr,
        data: fields[width..fields.len() - 1].to_vec(),
        checksum: fields[fields.len() - 1],
        case,
        eol,
    };
    Some((rec, next))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_quirks() {
        let text = b"S00F000068656C6C6F202020202000003C\n\
S11F00007C0802A6900100049421FFF07C6C1B787C8C23783C6000003863000026\n\
S11f001c4bffffe5398000007d83637880010014382100107c0803a64e800020e9\n\
S5030003F9\n\
S9030000FC\n";
        let f = SrecFile::parse(text).unwrap();
        assert_eq!(f.records.len(), 5);
        assert_eq!(f.records[2].case, Case::Lower);
        assert_eq!(f.records[1].computed_checksum(), f.records[1].checksum);
        assert_eq!(f.write_to_vec(), text);
    }
}
