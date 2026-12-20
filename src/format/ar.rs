//! Unix `ar` archives (`.a`, `.deb`): the `!<arch>\n` magic, then
//! members, each a 60-byte text header and its data padded to an even
//! length.
//!
//! [`ArFile::parse`] keeps every header field as written, so
//! [`ArFile::write_to_vec`] gives the input back byte for byte.

/// The archive magic.
pub const MAGIC: &[u8; 8] = b"!<arch>\n";

/// One member's header fields, as written (space-padded ASCII).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Member {
    /// `ar_name` (16 bytes).
    pub name: [u8; 16],
    /// `ar_date` (12 bytes).
    pub date: [u8; 12],
    /// `ar_uid` (6 bytes).
    pub uid: [u8; 6],
    /// `ar_gid` (6 bytes).
    pub gid: [u8; 6],
    /// `ar_mode` (8 bytes).
    pub mode: [u8; 8],
    /// `ar_size` (10 bytes).
    pub size: [u8; 10],
    /// `ar_fmag` (2 bytes, normally `` `\n ``).
    pub fmag: [u8; 2],
    /// The member's data.
    pub data: Vec<u8>,
    /// The padding after odd-length data (normally `\n`), if any.
    pub pad: Option<u8>,
}

/// The header field widths, in order.
pub const FIELDS: [(&str, usize); 6] = [
    ("name", 16),
    ("date", 12),
    ("uid", 6),
    ("gid", 6),
    ("mode", 8),
    ("size", 10),
];

impl Member {
    /// The size the header gives, when it reads as a decimal number.
    #[must_use]
    pub fn declared_size(&self) -> Option<usize> {
        std::str::from_utf8(&self.size)
            .ok()?
            .trim_end()
            .parse()
            .ok()
    }

    /// The header's 60 bytes.
    #[must_use]
    pub fn header(&self) -> Vec<u8> {
        let mut h = Vec::with_capacity(60);
        for f in [
            &self.name[..],
            &self.date,
            &self.uid,
            &self.gid,
            &self.mode,
            &self.size,
            &self.fmag,
        ] {
            h.extend_from_slice(f);
        }
        h
    }
}

/// A parsed archive.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArFile {
    pub members: Vec<Member>,
    /// Bytes after the last member that don't make one.
    pub trailer: Vec<u8>,
}

impl ArFile {
    /// Parse an archive; `None` unless it starts with the magic and
    /// has at least one member.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if !bytes.starts_with(MAGIC) {
            return None;
        }
        let mut at = MAGIC.len();
        let mut members = Vec::new();
        while at + 60 <= bytes.len() {
            let h = &bytes[at..at + 60];
            let fmag: [u8; 2] = h[58..60].try_into().ok()?;
            if fmag != *b"`\n" {
                break;
            }
            let mut m = Member {
                name: h[..16].try_into().ok()?,
                date: h[16..28].try_into().ok()?,
                uid: h[28..34].try_into().ok()?,
                gid: h[34..40].try_into().ok()?,
                mode: h[40..48].try_into().ok()?,
                size: h[48..58].try_into().ok()?,
                fmag,
                data: Vec::new(),
                pad: None,
            };
            let Some(size) = m.declared_size() else {
                break;
            };
            let start = at + 60;
            let Some(data) = start.checked_add(size).and_then(|e| bytes.get(start..e)) else {
                break;
            };
            m.data = data.to_vec();
            at = start + size;
            if size % 2 == 1 && at < bytes.len() {
                m.pad = Some(bytes[at]);
                at += 1;
            }
            members.push(m);
        }
        if members.is_empty() {
            return None;
        }
        Some(Self {
            members,
            trailer: bytes[at..].to_vec(),
        })
    }

    /// The archive's bytes.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for m in &self.members {
            out.extend_from_slice(&m.header());
            out.extend_from_slice(&m.data);
            out.extend(m.pad);
        }
        out.extend_from_slice(&self.trailer);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut a = MAGIC.to_vec();
        a.extend_from_slice(b"debian-binary   1700000000  0     0     100644  4         `\n2.0\n");
        a.extend_from_slice(b"odd/            0           0     0     644     3         `\nabc\n");
        let f = ArFile::parse(&a).unwrap();
        assert_eq!(f.members.len(), 2);
        assert_eq!(f.members[0].data, b"2.0\n");
        assert_eq!(f.members[1].pad, Some(b'\n'));
        assert_eq!(f.write_to_vec(), a);
        assert!(ArFile::parse(b"!<arch>\n").is_none());
    }
}
