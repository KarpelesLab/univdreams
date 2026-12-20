//! ZIP archives: local file headers and their data, the central
//! directory, the end-of-central-directory record.
//!
//! [`Zip::parse`] reads an archive whose entries' local headers, in
//! central-directory order, lie end to end from offset 0, each
//! followed by its data and an optional data descriptor; the central
//! directory may follow after a gap, then optional ZIP64 records (kept
//! as bytes), the end record and anything after its comment.

// Field lengths written as 16 bits come from parsed archives or are
// checked by the caller; 64-bit descriptor sizes are narrowed only for
// a 32-bit descriptor.
#![allow(clippy::cast_possible_truncation)]

/// Local file header signature `PK\3\4`.
pub const LOCAL_SIG: [u8; 4] = *b"PK\x03\x04";
const CENTRAL_SIG: [u8; 4] = *b"PK\x01\x02";
const END_SIG: [u8; 4] = *b"PK\x05\x06";
/// Data descriptor signature `PK\7\8`.
pub const DESCRIPTOR_SIG: [u8; 4] = *b"PK\x07\x08";

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// The header fields local and central entries share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Common {
    pub version: u16,
    pub flags: u16,
    pub method: u16,
    pub time: u16,
    pub date: u16,
    pub crc: u32,
    pub csize: u32,
    pub usize: u32,
}

impl Common {
    fn parse(b: &[u8], o: usize) -> Option<Common> {
        Some(Common {
            version: u16_at(b, o)?,
            flags: u16_at(b, o + 2)?,
            method: u16_at(b, o + 4)?,
            time: u16_at(b, o + 6)?,
            date: u16_at(b, o + 8)?,
            crc: u32_at(b, o + 10)?,
            csize: u32_at(b, o + 14)?,
            usize: u32_at(b, o + 18)?,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        for v in [self.version, self.flags, self.method, self.time, self.date] {
            out.extend(v.to_le_bytes());
        }
        for v in [self.crc, self.csize, self.usize] {
            out.extend(v.to_le_bytes());
        }
    }
}

/// A data descriptor after an entry's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Descriptor {
    /// Starts with `PK\7\8`.
    pub signature: bool,
    /// ZIP64: 8-byte sizes.
    pub wide: bool,
    pub crc: u32,
    pub csize: u64,
    pub usize: u64,
}

impl Descriptor {
    /// Its size in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        4 * usize::from(self.signature) + if self.wide { 20 } else { 12 }
    }

    /// Never empty; for clippy's `len_without_is_empty`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        false
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        if self.signature {
            out.extend(DESCRIPTOR_SIG);
        }
        out.extend(self.crc.to_le_bytes());
        if self.wide {
            out.extend(self.csize.to_le_bytes());
            out.extend(self.usize.to_le_bytes());
        } else {
            out.extend((self.csize as u32).to_le_bytes());
            out.extend((self.usize as u32).to_le_bytes());
        }
    }
}

/// One entry: its local header, data and descriptor, and its central
/// directory record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry<'a> {
    /// Bytes between the previous entry and this one's local header.
    pub before: &'a [u8],
    pub local: Common,
    pub name: &'a [u8],
    pub extra: &'a [u8],
    pub data: &'a [u8],
    pub descriptor: Option<Descriptor>,
    pub central: Common,
    pub made_by: u16,
    pub central_name: &'a [u8],
    pub central_extra: &'a [u8],
    pub comment: &'a [u8],
    pub disk: u16,
    pub internal: u16,
    pub external: u32,
    pub offset: u32,
}

/// The end-of-central-directory record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct End {
    pub disk: u16,
    pub cd_disk: u16,
    pub disk_entries: u16,
    pub entries: u16,
    pub cd_size: u32,
    pub cd_offset: u32,
}

/// A parsed archive, borrowing from its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Zip<'a> {
    pub entries: Vec<Entry<'a>>,
    /// Bytes between the last entry and the central directory.
    pub gap: &'a [u8],
    /// Bytes between the central directory and the end record (ZIP64
    /// end record and locator).
    pub zip64: &'a [u8],
    pub end: End,
    pub comment: &'a [u8],
    /// Bytes after the end record's comment.
    pub trailer: &'a [u8],
}

/// The descriptor at `at` for an entry with `crc` and `csize` (from its
/// central record), if one is there.
fn descriptor(b: &[u8], at: usize, crc: u32, csize: u32) -> Option<Descriptor> {
    let signature = b.get(at..at + 4) == Some(&DESCRIPTOR_SIG[..]);
    let o = at + 4 * usize::from(signature);
    if u32_at(b, o)? != crc {
        return None;
    }
    // ZIP64 when the 4-byte size doesn't match but an 8-byte one does.
    let narrow = u32_at(b, o + 4)? == csize;
    if narrow {
        return Some(Descriptor {
            signature,
            wide: false,
            crc,
            csize: u64::from(u32_at(b, o + 4)?),
            usize: u64::from(u32_at(b, o + 8)?),
        });
    }
    let c64 = u64::from_le_bytes(b.get(o + 4..o + 12)?.try_into().ok()?);
    (c64 == u64::from(csize)).then(|| {
        Some(Descriptor {
            signature,
            wide: true,
            crc,
            csize: c64,
            usize: u64::from_le_bytes(b.get(o + 12..o + 20)?.try_into().ok()?),
        })
    })?
}

impl<'a> Zip<'a> {
    /// Parse an archive starting at offset 0; `None` if it isn't one
    /// this module lays out (see the module docs).
    #[must_use]
    pub fn parse(b: &'a [u8]) -> Option<Zip<'a>> {
        if !b.starts_with(&LOCAL_SIG) {
            return None;
        }
        // The end record: the last signature whose comment fits.
        let from = b.len().saturating_sub(22 + 0xFFFF);
        let at = (from..=b.len().checked_sub(22)?).rev().find(|&i| {
            b[i..i + 4] == END_SIG
                && i + 22 + usize::from(u16_at(b, i + 20).unwrap_or(0)) <= b.len()
        })?;
        let end = End {
            disk: u16_at(b, at + 4)?,
            cd_disk: u16_at(b, at + 6)?,
            disk_entries: u16_at(b, at + 8)?,
            entries: u16_at(b, at + 10)?,
            cd_size: u32_at(b, at + 12)?,
            cd_offset: u32_at(b, at + 16)?,
        };
        let comment_end = at + 22 + usize::from(u16_at(b, at + 20)?);
        let cd = end.cd_offset as usize;
        let cd_end = cd.checked_add(end.cd_size as usize)?;
        if cd_end > at {
            return None;
        }
        let mut entries = Vec::new();
        let mut c = cd;
        let mut end_of_last = 0;
        while c < cd_end {
            if b.get(c..c + 4)? != CENTRAL_SIG {
                return None;
            }
            let made_by = u16_at(b, c + 4)?;
            let central = Common::parse(b, c + 6)?;
            let nl = usize::from(u16_at(b, c + 28)?);
            let el = usize::from(u16_at(b, c + 30)?);
            let cl = usize::from(u16_at(b, c + 32)?);
            let offset = u32_at(b, c + 42)?;
            let central_name = b.get(c + 46..c + 46 + nl)?;
            let central_extra = b.get(c + 46 + nl..c + 46 + nl + el)?;
            let comment = b.get(c + 46 + nl + el..c + 46 + nl + el + cl)?;
            // Local entries lie end to end, in central-directory order.
            let before = b.get(end_of_last..offset as usize)?;
            let pos = offset as usize;
            if b.get(pos..pos + 4)? != LOCAL_SIG {
                return None;
            }
            let local = Common::parse(b, pos + 4)?;
            let lnl = usize::from(u16_at(b, pos + 26)?);
            let lel = usize::from(u16_at(b, pos + 28)?);
            let name = b.get(pos + 30..pos + 30 + lnl)?;
            let extra = b.get(pos + 30 + lnl..pos + 30 + lnl + lel)?;
            let data_at = pos + 30 + lnl + lel;
            let data = b.get(data_at..data_at.checked_add(central.csize as usize)?)?;
            let after = data_at + data.len();
            let descriptor = if local.flags & 8 != 0 {
                descriptor(b, after, central.crc, central.csize)
            } else {
                None
            };
            let next = after + descriptor.map_or(0, |d| d.len());
            entries.push(Entry {
                before,
                local,
                name,
                extra,
                data,
                descriptor,
                central,
                made_by,
                central_name,
                central_extra,
                comment,
                disk: u16_at(b, c + 34)?,
                internal: u16_at(b, c + 36)?,
                external: u32_at(b, c + 38)?,
                offset,
            });
            c += 46 + nl + el + cl;
            end_of_last = next;
        }
        if c != cd_end || end_of_last > cd {
            return None;
        }
        let z = Zip {
            entries,
            gap: &b[end_of_last..cd],
            zip64: &b[cd_end..at],
            end,
            comment: &b[at + 22..comment_end],
            trailer: &b[comment_end..],
        };
        (z.write_to_vec() == b).then_some(z)
    }

    /// The archive's bytes.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for e in &self.entries {
            write_local(&mut out, e);
        }
        out.extend(self.gap);
        for e in &self.entries {
            write_central(&mut out, e);
        }
        out.extend(self.zip64);
        write_end(&mut out, &self.end, self.comment);
        out.extend(self.trailer);
        out
    }
}

/// A local header, the data and the descriptor.
pub fn write_local(out: &mut Vec<u8>, e: &Entry) {
    out.extend(e.before);
    out.extend(LOCAL_SIG);
    e.local.write(out);
    out.extend((e.name.len() as u16).to_le_bytes());
    out.extend((e.extra.len() as u16).to_le_bytes());
    out.extend(e.name);
    out.extend(e.extra);
    out.extend(e.data);
    if let Some(d) = e.descriptor {
        d.write(out);
    }
}

/// A central directory record.
pub fn write_central(out: &mut Vec<u8>, e: &Entry) {
    out.extend(CENTRAL_SIG);
    out.extend(e.made_by.to_le_bytes());
    e.central.write(out);
    out.extend((e.central_name.len() as u16).to_le_bytes());
    out.extend((e.central_extra.len() as u16).to_le_bytes());
    out.extend((e.comment.len() as u16).to_le_bytes());
    out.extend(e.disk.to_le_bytes());
    out.extend(e.internal.to_le_bytes());
    out.extend(e.external.to_le_bytes());
    out.extend(e.offset.to_le_bytes());
    out.extend(e.central_name);
    out.extend(e.central_extra);
    out.extend(e.comment);
}

/// The end record and its comment.
pub fn write_end(out: &mut Vec<u8>, end: &End, comment: &[u8]) {
    out.extend(END_SIG);
    for v in [end.disk, end.cd_disk, end.disk_entries, end.entries] {
        out.extend(v.to_le_bytes());
    }
    out.extend(end.cd_size.to_le_bytes());
    out.extend(end.cd_offset.to_le_bytes());
    out.extend((comment.len() as u16).to_le_bytes());
    out.extend(comment);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A two-entry archive: one stored, one with a data descriptor.
    pub(crate) fn sample() -> Vec<u8> {
        let mk = |crc: u32, size: u32| Common {
            version: 20,
            flags: 0,
            method: 0,
            time: 0x6000,
            date: 0x5821,
            crc,
            csize: size,
            usize: size,
        };
        let a = b"hello\n";
        let b2 = b"world!\n";
        let crc_a = crate::format::gzip::crc32(a);
        let crc_b = crate::format::gzip::crc32(b2);
        let e1 = Entry {
            before: b"",
            local: mk(crc_a, 6),
            name: b"a.txt",
            extra: b"",
            data: a,
            descriptor: None,
            central: mk(crc_a, 6),
            made_by: 0x031E,
            central_name: b"a.txt",
            central_extra: b"",
            comment: b"",
            disk: 0,
            internal: 1,
            external: 0x81A4_0000,
            offset: 0,
        };
        let mut l2 = mk(0, 0);
        l2.flags = 8;
        let mut c2 = mk(crc_b, 7);
        c2.flags = 8;
        let e2 = Entry {
            local: l2,
            name: b"b.txt",
            data: b2,
            descriptor: Some(Descriptor {
                signature: true,
                wide: false,
                crc: crc_b,
                csize: 7,
                usize: 7,
            }),
            central: c2,
            offset: 30 + 5 + 6,
            ..e1.clone()
        };
        let mut out = Vec::new();
        write_local(&mut out, &e1);
        write_local(&mut out, &e2);
        let cd = out.len();
        write_central(&mut out, &e1);
        write_central(&mut out, &e2);
        let end = End {
            disk: 0,
            cd_disk: 0,
            disk_entries: 2,
            entries: 2,
            cd_size: (out.len() - cd) as u32,
            cd_offset: cd as u32,
        };
        write_end(&mut out, &end, b"archive comment");
        out
    }

    #[test]
    fn parse_and_write() {
        let z = sample();
        let p = Zip::parse(&z).unwrap();
        assert_eq!(p.entries.len(), 2);
        assert_eq!(p.entries[1].data, b"world!\n");
        assert_eq!(p.entries[1].descriptor.unwrap().len(), 16);
        assert_eq!(p.comment, b"archive comment");
        assert_eq!(p.write_to_vec(), z);
        assert!(Zip::parse(&z[..z.len() - 30]).is_none());
        assert!(Zip::parse(b"PK\x03\x04 but nothing else").is_none());
    }
}
