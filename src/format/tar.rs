//! tar archives (v7, ustar, GNU): 512-byte headers, each followed by
//! its data padded to a 512-byte block, then zero blocks.
//!
//! [`TarFile::parse`] keeps every header field as written, the
//! padding after each member's data and whatever follows the last
//! member, so [`TarFile::write_to_vec`] gives the input back byte for
//! byte.

/// Header fields: name, offset, width.
pub const FIELDS: [(&str, usize, usize); 17] = [
    ("name", 0, 100),
    ("mode", 100, 8),
    ("uid", 108, 8),
    ("gid", 116, 8),
    ("size", 124, 12),
    ("mtime", 136, 12),
    ("chksum", 148, 8),
    ("typeflag", 156, 1),
    ("linkname", 157, 100),
    ("magic", 257, 6),
    ("version", 263, 2),
    ("uname", 265, 32),
    ("gname", 297, 32),
    ("devmajor", 329, 8),
    ("devminor", 337, 8),
    ("prefix", 345, 155),
    ("pad", 500, 12),
];

/// One member: its header block, data and the padding after the data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    pub header: [u8; 512],
    pub data: Vec<u8>,
    /// Bytes from the end of the data to the next 512-byte boundary.
    pub pad: Vec<u8>,
}

/// The header checksum: the byte sum with the checksum field taken as
/// spaces.
#[must_use]
pub fn checksum(header: &[u8; 512]) -> u32 {
    header
        .iter()
        .enumerate()
        .map(|(i, &b)| u32::from(if (148..156).contains(&i) { b' ' } else { b }))
        .sum()
}

/// The checksum field GNU tar writes: six octal digits, NUL, space.
#[must_use]
pub fn checksum_field(sum: u32) -> [u8; 8] {
    let mut f = [0u8; 8];
    f[..6].copy_from_slice(format!("{sum:06o}").as_bytes());
    f[7] = b' ';
    f
}

/// The size field GNU tar writes: eleven octal digits and a NUL; `None`
/// past 8 GiB.
#[must_use]
pub fn size_field(size: u64) -> Option<[u8; 12]> {
    let s = format!("{size:011o}");
    let mut f = [0u8; 12];
    f.get_mut(..s.len())?.copy_from_slice(s.as_bytes());
    (s.len() == 11).then_some(f)
}

/// The size a header gives: octal digits (spaces and NULs around), or
/// GNU's base-256 form.
#[must_use]
pub fn header_size(header: &[u8; 512]) -> Option<u64> {
    let f = &header[124..136];
    if f[0] & 0x80 != 0 {
        return f[1..].iter().try_fold(u64::from(f[0] & 0x7F), |n, &b| {
            n.checked_mul(256).map(|n| n | u64::from(b))
        });
    }
    let text = std::str::from_utf8(f).ok()?;
    let digits = text.trim_matches(|c| c == ' ' || c == '\0');
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(digits, 8).ok()
}

/// Whether `header` is a member header: a checksum that matches.
#[must_use]
pub fn is_header(header: &[u8; 512]) -> bool {
    let f = &header[148..156];
    let Ok(text) = std::str::from_utf8(f) else {
        return false;
    };
    let digits = text.trim_matches(|c| c == ' ' || c == '\0');
    !digits.is_empty()
        && u32::from_str_radix(digits, 8).is_ok_and(|s| s == checksum(header))
        && header.iter().any(|&b| b != 0)
}

/// Type flags whose size field doesn't count data that follows.
fn has_data(typeflag: u8) -> bool {
    !matches!(typeflag, b'1' | b'2' | b'3' | b'4' | b'5' | b'6')
}

/// A parsed archive.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TarFile {
    pub entries: Vec<Entry>,
    /// The end-of-archive blocks and whatever follows.
    pub trailer: Vec<u8>,
}

impl TarFile {
    /// Parse an archive: `None` unless the first block is a header.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let mut at = 0;
        let mut entries = Vec::new();
        while let Some(block) = bytes.get(at..at + 512) {
            let header: [u8; 512] = block.try_into().ok()?;
            if !is_header(&header) {
                break;
            }
            let size = if has_data(header[156]) {
                usize::try_from(header_size(&header)?).ok()?
            } else {
                0
            };
            let start = at + 512;
            let end = start.checked_add(size)?;
            let padded = end.checked_next_multiple_of(512)?;
            if padded > bytes.len() {
                break;
            }
            entries.push(Entry {
                header,
                data: bytes[start..end].to_vec(),
                pad: bytes[end..padded].to_vec(),
            });
            at = padded;
        }
        if entries.is_empty() {
            return None;
        }
        Some(Self {
            entries,
            trailer: bytes[at..].to_vec(),
        })
    }

    /// The archive's bytes.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for e in &self.entries {
            out.extend_from_slice(&e.header);
            out.extend_from_slice(&e.data);
            out.extend_from_slice(&e.pad);
        }
        out.extend_from_slice(&self.trailer);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, size: u64) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..108].copy_from_slice(b"0000644\0");
        h[124..136].copy_from_slice(&size_field(size).unwrap());
        h[156] = b'0';
        h[257..263].copy_from_slice(b"ustar ");
        h[263..265].copy_from_slice(b" \0");
        let sum = checksum(&h);
        h[148..156].copy_from_slice(&checksum_field(sum));
        h
    }

    #[test]
    fn round_trip() {
        let mut t = header("a.txt", 5).to_vec();
        t.extend_from_slice(b"hello");
        t.resize(1024, 0);
        t.extend_from_slice(&[0; 1024]);
        let f = TarFile::parse(&t).unwrap();
        assert_eq!(f.entries.len(), 1);
        assert_eq!(f.entries[0].data, b"hello");
        assert_eq!(f.trailer.len(), 1024);
        assert_eq!(f.write_to_vec(), t);
        assert!(TarFile::parse(&[0; 1024]).is_none());
    }
}
