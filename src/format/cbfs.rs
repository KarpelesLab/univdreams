//! coreboot's CBFS: the file system in a flash image's `COREBOOT` and
//! `FW_MAIN_*` areas.
//!
//! A CBFS is files laid end to end on 64-byte boundaries, each a
//! big-endian header (`LARCHIVE`, data length, type, attributes
//! offset, data offset), the NUL-padded name, tag/length attributes
//! (compression, hash, stage header, …) and the data. Free space is
//! files of type `0xFFFFFFFF`. Stages are compressed programs: legacy
//! stages (type `0x10`) carry a little-endian header before the data,
//! newer ones (type `0x11`) a stage-header attribute. Payloads (type
//! `0x20`, SELF) are a big-endian segment table and the segments.

/// A file's magic.
pub const MAGIC: &[u8; 8] = b"LARCHIVE";
/// Files start on multiples of this, from the start of the CBFS.
pub const ALIGN: usize = 64;

pub const TYPE_NULL: u32 = 0xFFFF_FFFF;
pub const TYPE_CBFSHEADER: u32 = 0x02;
pub const TYPE_LEGACY_STAGE: u32 = 0x10;
pub const TYPE_STAGE: u32 = 0x11;
pub const TYPE_SELF: u32 = 0x20;

pub const TAG_COMPRESSION: u32 = 0x4243_5A4C;
pub const TAG_STAGEHEADER: u32 = 0x5374_6748;

pub const COMPRESS_NONE: u32 = 0;
pub const COMPRESS_LZMA: u32 = 1;
pub const COMPRESS_LZ4: u32 = 2;

/// The master header's magic, `ORBC`.
pub const HEADER_MAGIC: u32 = 0x4F52_4243;

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// One file, borrowing from the CBFS.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct File<'a> {
    /// Offset of the header in the CBFS.
    pub at: usize,
    pub file_type: u32,
    pub attributes_offset: u32,
    pub data_offset: u32,
    /// Header bytes 24 up to the attributes (or data): the name and
    /// its padding.
    pub name_area: &'a [u8],
    /// The attributes' bytes, up to the data.
    pub attributes: &'a [u8],
    pub data: &'a [u8],
}

impl File<'_> {
    /// The name: the name area up to its first NUL.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        let n = self
            .name_area
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(self.name_area.len());
        &self.name_area[..n]
    }

    /// Where the next file may start.
    #[must_use]
    pub fn end(&self) -> usize {
        self.at + self.data_offset as usize + self.data.len()
    }
}

/// The name area cbfstool writes for `name`: NUL-padded to a multiple
/// of 16 bytes, at least one NUL.
#[must_use]
pub fn name_area(name: &[u8]) -> Vec<u8> {
    let mut v = name.to_vec();
    v.resize((name.len() + 1).next_multiple_of(16), 0);
    v
}

/// One attribute: tag, and the bytes after tag and length.
pub type Attribute<'a> = (u32, &'a [u8]);

/// Split attribute bytes into tagged attributes and the bytes left
/// after the last whole one.
#[must_use]
pub fn attributes(bytes: &[u8]) -> (Vec<Attribute<'_>>, &[u8]) {
    let mut out = Vec::new();
    let mut i = 0;
    while let (Some(tag), Some(len)) = (be32(bytes, i), be32(bytes, i + 4)) {
        let len = len as usize;
        if len < 8 || i + len > bytes.len() || tag == 0 || tag == u32::MAX {
            break;
        }
        out.push((tag, &bytes[i + 8..i + len]));
        i += len;
    }
    (out, &bytes[i..])
}

/// The files of a CBFS starting at offset 0 of `bytes`, each found at
/// the 64-byte boundary after the last one's data; stops at the first
/// boundary without a file header. `None` if `bytes` doesn't start with
/// one.
#[must_use]
pub fn files(bytes: &[u8]) -> Option<Vec<File<'_>>> {
    let mut out = Vec::new();
    let mut at = 0;
    while bytes.get(at..at + 8) == Some(MAGIC) {
        let len = be32(bytes, at + 8)? as usize;
        let file_type = be32(bytes, at + 12)?;
        let attributes_offset = be32(bytes, at + 16)?;
        let data_offset = be32(bytes, at + 20)?;
        let off = data_offset as usize;
        let attr = attributes_offset as usize;
        let name_end = if attr == 0 { off } else { attr };
        if name_end < 24 || name_end > off || off > 0x1_0000 {
            break;
        }
        let Some(data) = bytes.get(at + off..(at + off).checked_add(len)?) else {
            break;
        };
        out.push(File {
            at,
            file_type,
            attributes_offset,
            data_offset,
            name_area: &bytes[at + 24..at + name_end],
            attributes: &bytes[at + name_end..at + off],
            data,
        });
        at = (at + off + len).next_multiple_of(ALIGN);
    }
    (!out.is_empty()).then_some(out)
}

/// A legacy stage's little-endian header (`struct cbfs_stage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct LegacyStage {
    pub compression: u32,
    pub entry: u64,
    pub load: u64,
    pub len: u32,
    pub memlen: u32,
}

impl LegacyStage {
    pub const SIZE: usize = 28;

    #[must_use]
    pub fn parse(b: &[u8]) -> Option<LegacyStage> {
        let u32_at = |o: usize| Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?));
        let u64_at = |o: usize| Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?));
        Some(LegacyStage {
            compression: u32_at(0)?,
            entry: u64_at(4)?,
            load: u64_at(12)?,
            len: u32_at(20)?,
            memlen: u32_at(24)?,
        })
    }

    #[must_use]
    pub fn write(&self) -> [u8; Self::SIZE] {
        let mut o = [0u8; Self::SIZE];
        o[0..4].copy_from_slice(&self.compression.to_le_bytes());
        o[4..12].copy_from_slice(&self.entry.to_le_bytes());
        o[12..20].copy_from_slice(&self.load.to_le_bytes());
        o[20..24].copy_from_slice(&self.len.to_le_bytes());
        o[24..28].copy_from_slice(&self.memlen.to_le_bytes());
        o
    }
}

/// A SELF payload's segment (`struct cbfs_payload_segment`, big-endian).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Segment {
    pub seg_type: u32,
    pub compression: u32,
    pub offset: u32,
    pub load_addr: u64,
    pub len: u32,
    pub mem_len: u32,
}

/// The segment type that ends a payload's table.
pub const SEGMENT_ENTRY: u32 = 0x454E_5452;

impl Segment {
    pub const SIZE: usize = 28;

    #[must_use]
    pub fn parse(b: &[u8]) -> Option<Segment> {
        Some(Segment {
            seg_type: be32(b, 0)?,
            compression: be32(b, 4)?,
            offset: be32(b, 8)?,
            load_addr: u64::from_be_bytes(b.get(12..20)?.try_into().ok()?),
            len: be32(b, 20)?,
            mem_len: be32(b, 24)?,
        })
    }

    #[must_use]
    pub fn write(&self) -> [u8; Self::SIZE] {
        let mut o = [0u8; Self::SIZE];
        o[0..4].copy_from_slice(&self.seg_type.to_be_bytes());
        o[4..8].copy_from_slice(&self.compression.to_be_bytes());
        o[8..12].copy_from_slice(&self.offset.to_be_bytes());
        o[12..20].copy_from_slice(&self.load_addr.to_be_bytes());
        o[20..24].copy_from_slice(&self.len.to_be_bytes());
        o[24..28].copy_from_slice(&self.mem_len.to_be_bytes());
        o
    }
}

/// A SELF payload's segment table: the segments up to and including
/// the entry segment, all of whose data lies in `data`.
#[must_use]
pub fn segments(data: &[u8]) -> Option<Vec<Segment>> {
    let mut out = Vec::new();
    for i in 0.. {
        let s = Segment::parse(data.get(i * Segment::SIZE..)?)?;
        out.push(s);
        if s.seg_type == SEGMENT_ENTRY {
            break;
        }
        let end = (s.offset as usize).checked_add(s.len as usize)?;
        if out.len() > 64 || end > data.len() {
            return None;
        }
    }
    Some(out)
}

/// A SELF payload's data: the segment table, then each segment's
/// bytes at its offset (zeros between).
#[must_use]
pub fn write_self(segs: &[Segment], datas: &[&[u8]]) -> Vec<u8> {
    let mut out: Vec<u8> = segs.iter().flat_map(Segment::write).collect();
    for (s, d) in segs.iter().zip(datas) {
        if d.is_empty() {
            continue;
        }
        let at = s.offset as usize;
        if out.len() < at {
            out.resize(at, 0);
        }
        let end = at + d.len();
        if out.len() < end {
            out.resize(end, 0);
        }
        out[at..end].copy_from_slice(d);
    }
    out
}

/// The `@module.arch` for a master header's architecture field.
#[must_use]
pub fn arch_name(arch: u32) -> Option<&'static str> {
    Some(match arch {
        0x0000_0001 => "i386",
        0x0000_0010 => "arm",
        0x0000_AA64 => "aarch64",
        0xC001_D0DE => "riscv",
        _ => return None,
    })
}

/// The stream cbfstool's LZMA compressor writes for `data`: LZMA SDK's
/// encoder at lc 1, lp 0, pb 0, 273 fast bytes, the dictionary the
/// input's size.
#[must_use]
pub fn lzma_compress(data: &[u8]) -> Vec<u8> {
    use crate::format::lzma;
    let props = lzma::Props {
        lc: 1,
        lp: 0,
        pb: 0,
        dict_size: u32::try_from(data.len()).unwrap_or(u32::MAX).max(1),
    };
    lzma::encode_alone_fb(data, &props, 273)
}

/// What cbfstool writes for `data` compressed with `compression`
/// (LZMA or LZ4), `None` for another compression.
#[must_use]
pub fn compress(compression: u32, data: &[u8]) -> Option<Vec<u8>> {
    match compression {
        COMPRESS_LZMA => Some(lzma_compress(data)),
        COMPRESS_LZ4 => Some(crate::format::lz4::compress_frame_cbfstool(data)),
        _ => None,
    }
}

/// Decompress CBFS data compressed with `compression`; `None` if it
/// doesn't decode exactly (the whole of `data`).
#[must_use]
pub fn decompress(compression: u32, data: &[u8]) -> Option<Vec<u8>> {
    match compression {
        COMPRESS_LZMA => {
            let (_, out, n) = crate::format::lzma::decode_alone(data)?;
            (n == data.len()).then_some(out)
        }
        COMPRESS_LZ4 => {
            let (_, out, n) = crate::format::lz4::decode_frame(data, 1 << 30)?;
            (n == data.len()).then_some(out)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(name: &str, file_type: u32, attrs: &[u8], data: &[u8]) -> Vec<u8> {
        let na = name_area(name.as_bytes());
        let attr_off = if attrs.is_empty() { 0 } else { 24 + na.len() };
        let off = 24 + na.len() + attrs.len();
        let mut v = MAGIC.to_vec();
        for w in [data.len(), file_type as usize, attr_off, off] {
            v.extend(u32::try_from(w).unwrap().to_be_bytes());
        }
        v.extend(na);
        v.extend(attrs);
        v.extend(data);
        v
    }

    #[test]
    fn files_and_attributes() {
        let mut cbfs = file("cbfs master header", TYPE_CBFSHEADER, &[], &[1; 32]);
        cbfs.resize(cbfs.len().next_multiple_of(ALIGN), 0xFF);
        let mut attr = TAG_COMPRESSION.to_be_bytes().to_vec();
        attr.extend(16u32.to_be_bytes());
        attr.extend(0u32.to_be_bytes());
        attr.extend(5u32.to_be_bytes());
        cbfs.extend(file("config", 0x50, &attr, b"hello"));
        cbfs.resize(0x200, 0xFF);
        let fs = files(&cbfs).unwrap();
        assert_eq!(fs.len(), 2);
        assert_eq!(fs[0].name(), b"cbfs master header");
        assert_eq!(fs[1].at, 0x80);
        assert_eq!(fs[1].data, b"hello");
        let (a, rest) = attributes(fs[1].attributes);
        assert_eq!(a, vec![(TAG_COMPRESSION, &[0, 0, 0, 0, 0, 0, 0, 5][..])]);
        assert!(rest.is_empty());
        assert!(files(b"not a cbfs").is_none());
    }

    #[test]
    fn stage_and_segment_headers() {
        let s = LegacyStage {
            compression: 1,
            entry: 0x1_0000,
            load: 0x1_0000,
            len: 9,
            memlen: 0x40,
        };
        assert_eq!(LegacyStage::parse(&s.write()), Some(s));
        let seg = Segment {
            seg_type: SEGMENT_ENTRY,
            compression: 0,
            offset: 0,
            load_addr: 0x10_0000,
            len: 0,
            mem_len: 0,
        };
        assert_eq!(segments(&seg.write()), Some(vec![seg]));
        let packed = lzma_compress(b"coreboot coreboot coreboot");
        assert_eq!(&packed[..5], &[1, 0, 0x10, 0, 0]);
        assert_eq!(
            decompress(COMPRESS_LZMA, &packed).unwrap(),
            b"coreboot coreboot coreboot"
        );
    }
}
