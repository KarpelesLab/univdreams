//! Broadcom TRX firmware images: `HDR0`, the image length, a CRC-32
//! of everything after it, flags and version, then the offsets of up
//! to three (version 1) or four (version 2) partitions — typically a
//! loader, an LZMA kernel and a root filesystem.

#![allow(clippy::cast_possible_truncation)]

/// `HDR0`, little-endian.
pub const MAGIC: [u8; 4] = *b"HDR0";

/// A parsed header.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Trx {
    /// Image length, header included, as written.
    pub len: u32,
    /// CRC as written.
    pub crc: u32,
    pub flags: u16,
    pub version: u16,
    /// Partition offsets as written; unused ones are zero.
    pub offsets: Vec<u32>,
}

impl Trx {
    /// Parse the header of `bytes`: `None` unless the used offsets
    /// come first, ascend, start past the header and fit the image.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let word = |i: usize| -> Option<u32> {
            Some(u32::from_le_bytes(
                bytes.get(i * 4..i * 4 + 4)?.try_into().ok()?,
            ))
        };
        if bytes.get(..4)? != MAGIC {
            return None;
        }
        let fv = word(3)?;
        let version = (fv >> 16) as u16;
        let n = match version {
            1 => 3,
            2 => 4,
            _ => return None,
        };
        let t = Self {
            len: word(1)?,
            crc: word(2)?,
            flags: fv as u16,
            version,
            offsets: (4..4 + n).map(word).collect::<Option<_>>()?,
        };
        let used = t.used();
        if (t.len as usize) > bytes.len()
            || used.is_empty()
            || t.offsets[used.len()..].iter().any(|&o| o != 0)
            || used[0] < t.header_len()
            || used.windows(2).any(|w| w[0] > w[1])
            || *used.last()? > t.len
        {
            return None;
        }
        Some(t)
    }

    fn used(&self) -> &[u32] {
        let n = self.offsets.iter().take_while(|&&o| o != 0).count();
        &self.offsets[..n]
    }

    /// Header length: 16 bytes and the offsets.
    #[must_use]
    pub fn header_len(&self) -> u32 {
        16 + 4 * self.offsets.len() as u32
    }

    /// The partitions' bytes, in order.
    #[must_use]
    pub fn partitions<'a>(&self, bytes: &'a [u8]) -> Vec<&'a [u8]> {
        let used = self.used();
        used.iter()
            .enumerate()
            .map(|(i, &start)| {
                let end = used.get(i + 1).copied().unwrap_or(self.len);
                &bytes[start as usize..end as usize]
            })
            .collect()
    }

    /// Offsets for partitions laid end to end after the header.
    #[must_use]
    pub fn derived_offsets(&self) -> Vec<u32> {
        let used = self.used();
        let mut at = self.header_len();
        let mut out = Vec::new();
        for (i, _) in used.iter().enumerate() {
            out.push(at);
            let end = used.get(i + 1).copied().unwrap_or(self.len);
            at += end - used[i];
        }
        out.resize(self.offsets.len(), 0);
        out
    }

    /// The length the partitions give.
    #[must_use]
    pub fn derived_len(&self) -> u32 {
        let used = self.used();
        self.header_len() + (self.len - used[0])
    }

    /// The CRC `bytes` call for: CRC-32 of everything from the flags
    /// to the image's end, without the final inversion.
    #[must_use]
    pub fn computed_crc(&self, bytes: &[u8]) -> u32 {
        !super::gzip::crc32(&bytes[12..self.len as usize])
    }

    /// The header's bytes, with `len` and `crc` as given.
    #[must_use]
    pub fn header(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&self.len.to_le_bytes());
        out.extend_from_slice(&self.crc.to_le_bytes());
        out.extend_from_slice(
            &(u32::from(self.version) << 16 | u32::from(self.flags)).to_le_bytes(),
        );
        for o in &self.offsets {
            out.extend_from_slice(&o.to_le_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut t = Trx {
            len: 0,
            crc: 0,
            flags: 0,
            version: 1,
            offsets: vec![28, 32, 0],
        };
        let mut bytes = t.header();
        bytes.extend_from_slice(b"loadkernel");
        t.len = bytes.len() as u32;
        bytes[4..8].copy_from_slice(&t.len.to_le_bytes());
        t.crc = t.computed_crc(&bytes);
        bytes[8..12].copy_from_slice(&t.crc.to_le_bytes());
        let p = Trx::parse(&bytes).unwrap();
        assert_eq!(p, t);
        assert_eq!(p.header(), bytes[..28]);
        assert_eq!(p.partitions(&bytes), [&b"load"[..], b"kernel"]);
        assert_eq!(p.derived_offsets(), t.offsets);
        assert_eq!(p.derived_len(), t.len);
    }
}
