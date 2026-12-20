//! UEFI / PI firmware: firmware volumes (`_FVH`), the FFS files in
//! them and the sections in those files, Intel flash descriptors and
//! capsule headers.
//!
//! Everything here reads structure and writes it back; deciding which
//! fields are derived (sizes, checksums) and which are kept as written
//! is up to the caller. A firmware volume is a header, then FFS files
//! at 8-byte-aligned offsets, then free space in the erase byte. An
//! FFS file is a 24-byte header (32 with a 64-bit size) and data,
//! which for most file types is a run of 4-byte-aligned sections. A
//! section is a 4-byte header (8 with a 32-bit size) and a body;
//! encapsulation sections (compressed, GUID-defined) hold further
//! sections.

#![allow(clippy::cast_possible_truncation)]

/// A GUID in its on-disk byte order.
pub type Guid = [u8; 16];

/// The `_FVH` signature, at offset 0x28 of a volume header.
pub const FV_SIGNATURE: [u8; 4] = *b"_FVH";

/// `EFI_FIRMWARE_FILE_SYSTEM2_GUID`.
pub const FFS2: Guid = guid(
    0x8C8C_E578,
    0x8A3D,
    0x4F1C,
    [0x99, 0x35, 0x89, 0x61, 0x85, 0xC3, 0x2D, 0xD3],
);
/// `EFI_FIRMWARE_FILE_SYSTEM3_GUID`: FFS2 plus files over 16 MiB.
pub const FFS3: Guid = guid(
    0x5473_C07A,
    0x3DCB,
    0x4DCA,
    [0xBD, 0x6F, 0x1E, 0x96, 0x89, 0xE7, 0x34, 0x9A],
);
/// `EFI_FIRMWARE_FILE_SYSTEM_GUID`: the Framework's first FFS.
pub const FFS1: Guid = guid(
    0x7A93_54D9,
    0x0468,
    0x444A,
    [0x81, 0xCE, 0x0B, 0xF6, 0x17, 0xD8, 0x90, 0xDF],
);
/// `LZMA_CUSTOM_DECOMPRESS_GUID`: a GUID-defined section holding an
/// LZMA stream (EDK2 `LzmaCompress`).
pub const LZMA_GUID: Guid = guid(
    0xEE4E_5898,
    0x3914,
    0x4259,
    [0x9D, 0x6E, 0xDC, 0x7B, 0xD7, 0x94, 0x03, 0xCF],
);
/// `LZMAF86_CUSTOM_DECOMPRESS_GUID`: LZMA over the x86 branch filter.
pub const LZMA_F86_GUID: Guid = guid(
    0xD42A_E6BD,
    0x1352,
    0x4BFB,
    [0x90, 0x9A, 0xCA, 0x72, 0xA6, 0xEA, 0xE8, 0x89],
);
/// `TIANO_CUSTOM_DECOMPRESS_GUID`: a GUID-defined section holding a
/// Tiano stream.
pub const TIANO_GUID: Guid = guid(
    0xA312_80AD,
    0x481E,
    0x41B6,
    [0x95, 0xE8, 0x12, 0x7F, 0x4C, 0x98, 0x47, 0x79],
);
/// `EFI_CRC32_GUIDED_SECTION_EXTRACTION_GUID`: sections behind a
/// CRC-32 of them.
pub const CRC32_GUID: Guid = guid(
    0xFC1B_CDB0,
    0x7D31,
    0x49AA,
    [0x93, 0x6A, 0xA4, 0x60, 0x0D, 0x9D, 0xD0, 0x83],
);

/// A GUID from its textual fields.
#[must_use]
pub const fn guid(a: u32, b: u16, c: u16, d: [u8; 8]) -> Guid {
    let a = a.to_le_bytes();
    let b = b.to_le_bytes();
    let c = c.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

/// `8C8CE578-8A3D-4F1C-9935-896185C32DD3` form.
#[must_use]
pub fn guid_to_string(g: &Guid) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}

/// Parse [`guid_to_string`]'s form.
#[must_use]
pub fn guid_from_str(text: &str) -> Option<Guid> {
    let fields: Vec<&str> = text.split('-').collect();
    let lens: Vec<usize> = fields.iter().map(|f| f.len()).collect();
    if lens != [8, 4, 4, 4, 12] || !text.bytes().all(|c| c == b'-' || c.is_ascii_hexdigit()) {
        return None;
    }
    let hex = |field: &str| -> Option<Vec<u8>> {
        (0..field.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(field.get(i..i + 2)?, 16).ok())
            .collect()
    };
    let mut tail = [0u8; 8];
    tail[..2].copy_from_slice(&hex(fields[3])?);
    tail[2..].copy_from_slice(&hex(fields[4])?);
    Some(guid(
        u32::from_str_radix(fields[0], 16).ok()?,
        u16::from_str_radix(fields[1], 16).ok()?,
        u16::from_str_radix(fields[2], 16).ok()?,
        tail,
    ))
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn le24(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at + 3)?;
    Some(u32::from(s[0]) | u32::from(s[1]) << 8 | u32::from(s[2]) << 16)
}

/// `EFI_FVB2_ERASE_POLARITY`.
pub const ERASE_POLARITY: u32 = 0x800;

/// An `EFI_FIRMWARE_VOLUME_HEADER`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct FvHeader {
    /// The first 16 bytes (zero, or a reset vector).
    pub zero_vector: [u8; 16],
    /// The file system the volume holds.
    pub fs_guid: Guid,
    /// Volume length, header included.
    pub length: u64,
    pub attributes: u32,
    pub header_length: u16,
    pub checksum: u16,
    pub ext_header_offset: u16,
    pub reserved: u8,
    pub revision: u8,
    /// `(NumBlocks, Length)` entries, without the `(0, 0)` terminator.
    pub block_map: Vec<(u32, u32)>,
    /// Header bytes after the terminator, up to `header_length`.
    pub extra: Vec<u8>,
}

/// Offset of the block map in a volume header.
const BLOCK_MAP: usize = 0x38;

impl FvHeader {
    /// Parse the volume header at the start of `bytes`: `None` unless
    /// the signature is there, the block map ends inside the header and
    /// the volume fits `bytes`.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.get(0x28..0x2C)? != FV_SIGNATURE {
            return None;
        }
        let header_length = le16(bytes, 0x30)?;
        let length = le64(bytes, 0x20)?;
        let hl = usize::from(header_length);
        if hl < BLOCK_MAP + 8 || (hl as u64) > length || length > bytes.len() as u64 {
            return None;
        }
        let mut block_map = Vec::new();
        let mut at = BLOCK_MAP;
        loop {
            if at + 8 > hl {
                return None;
            }
            let entry = (le32(bytes, at)?, le32(bytes, at + 4)?);
            at += 8;
            if entry == (0, 0) {
                break;
            }
            block_map.push(entry);
        }
        Some(Self {
            zero_vector: bytes[..16].try_into().ok()?,
            fs_guid: bytes[16..32].try_into().ok()?,
            length,
            attributes: le32(bytes, 0x2C)?,
            header_length,
            checksum: le16(bytes, 0x32)?,
            ext_header_offset: le16(bytes, 0x34)?,
            reserved: bytes[0x36],
            revision: bytes[0x37],
            block_map,
            extra: bytes[at..hl].to_vec(),
        })
    }

    /// The header's bytes.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(usize::from(self.header_length));
        out.extend_from_slice(&self.zero_vector);
        out.extend_from_slice(&self.fs_guid);
        out.extend_from_slice(&self.length.to_le_bytes());
        out.extend_from_slice(&FV_SIGNATURE);
        out.extend_from_slice(&self.attributes.to_le_bytes());
        out.extend_from_slice(&self.header_length.to_le_bytes());
        out.extend_from_slice(&self.checksum.to_le_bytes());
        out.extend_from_slice(&self.ext_header_offset.to_le_bytes());
        out.push(self.reserved);
        out.push(self.revision);
        for (n, len) in self.block_map.iter().chain(std::iter::once(&(0, 0))) {
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
        }
        out.extend_from_slice(&self.extra);
        out
    }

    /// The header length the block map and extra bytes make.
    #[must_use]
    pub fn computed_header_length(&self) -> usize {
        BLOCK_MAP + 8 * (self.block_map.len() + 1) + self.extra.len()
    }

    /// The checksum that makes the header's 16-bit words sum to zero.
    #[must_use]
    pub fn computed_checksum(&self) -> u16 {
        let mut h = self.write_to_vec();
        h[0x32..0x34].fill(0);
        0u16.wrapping_sub(sum16(&h))
    }

    /// The byte erased flash reads as.
    #[must_use]
    pub fn erase_byte(&self) -> u8 {
        if self.attributes & ERASE_POLARITY != 0 {
            0xFF
        } else {
            0
        }
    }

    /// Whether the volume holds FFS files.
    #[must_use]
    pub fn is_ffs(&self) -> bool {
        [FFS1, FFS2, FFS3].contains(&self.fs_guid)
    }

    /// Whether files may carry a 64-bit size.
    #[must_use]
    pub fn is_ffs3(&self) -> bool {
        self.fs_guid == FFS3
    }
}

/// The 16-bit sum of `bytes` read as little-endian words (an odd last
/// byte counts as the low half of a word).
#[must_use]
pub fn sum16(bytes: &[u8]) -> u16 {
    bytes.chunks(2).fold(0u16, |s, w| {
        s.wrapping_add(u16::from_le_bytes([w[0], *w.get(1).unwrap_or(&0)]))
    })
}

/// The 8-bit sum of `bytes`.
#[must_use]
pub fn sum8(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |s, b| s.wrapping_add(*b))
}

/// `FFS_ATTRIB_LARGE_FILE`: the header carries a 64-bit size.
pub const FFS_ATTRIB_LARGE_FILE: u8 = 0x01;
/// `FFS_ATTRIB_CHECKSUM`: the file checksum covers the data.
pub const FFS_ATTRIB_CHECKSUM: u8 = 0x40;
/// `FFS_FIXED_CHECKSUM`: the file checksum when the data isn't summed.
pub const FFS_FIXED_CHECKSUM: u8 = 0xAA;
/// `EFI_FV_FILETYPE_FFS_PAD`.
pub const FILETYPE_PAD: u8 = 0xF0;
/// `EFI_FV_FILETYPE_RAW`.
pub const FILETYPE_RAW: u8 = 0x01;

/// An `EFI_FFS_FILE_HEADER` (or `EFI_FFS_FILE_HEADER2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct FileHeader {
    pub name: Guid,
    pub header_checksum: u8,
    pub file_checksum: u8,
    pub file_type: u8,
    pub attributes: u8,
    /// The 24-bit size field.
    pub size: u32,
    pub state: u8,
    /// `ExtendedSize`, for a large file.
    pub extended_size: Option<u64>,
}

impl FileHeader {
    /// Parse the file header at the start of `bytes`; `ffs3` allows a
    /// 64-bit size. `None` if the header doesn't fit or the size is
    /// smaller than it.
    #[must_use]
    pub fn parse(bytes: &[u8], ffs3: bool) -> Option<Self> {
        let attributes = *bytes.get(19)?;
        let size = le24(bytes, 20)?;
        let extended_size = if ffs3 && attributes & FFS_ATTRIB_LARGE_FILE != 0 && size == 0 {
            Some(le64(bytes, 24)?)
        } else {
            None
        };
        let h = Self {
            name: bytes[..16].try_into().ok()?,
            header_checksum: bytes[16],
            file_checksum: bytes[17],
            file_type: bytes[18],
            attributes,
            size,
            state: bytes[23],
            extended_size,
        };
        (h.total_size() >= h.header_len() as u64).then_some(h)
    }

    /// 24, or 32 with an extended size.
    #[must_use]
    pub fn header_len(&self) -> usize {
        if self.extended_size.is_some() { 32 } else { 24 }
    }

    /// File size, header included.
    #[must_use]
    pub fn total_size(&self) -> u64 {
        self.extended_size.unwrap_or(u64::from(self.size))
    }

    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.header_len());
        out.extend_from_slice(&self.name);
        out.push(self.header_checksum);
        out.push(self.file_checksum);
        out.push(self.file_type);
        out.push(self.attributes);
        out.extend_from_slice(&self.size.to_le_bytes()[..3]);
        out.push(self.state);
        if let Some(s) = self.extended_size {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }

    /// The header checksum: the header sums to zero with the state and
    /// file checksum taken as zero.
    #[must_use]
    pub fn computed_header_checksum(&self) -> u8 {
        let mut h = *self;
        h.header_checksum = 0;
        h.file_checksum = 0;
        h.state = 0;
        0u8.wrapping_sub(sum8(&h.write_to_vec()))
    }

    /// The file checksum `data` calls for.
    #[must_use]
    pub fn computed_file_checksum(&self, data: &[u8]) -> u8 {
        if self.attributes & FFS_ATTRIB_CHECKSUM != 0 {
            0u8.wrapping_sub(sum8(data))
        } else {
            FFS_FIXED_CHECKSUM
        }
    }

    /// Whether the data is a run of sections (not raw bytes).
    #[must_use]
    pub fn has_sections(&self) -> bool {
        !matches!(self.file_type, 0x00 | FILETYPE_RAW | FILETYPE_PAD)
    }
}

/// One FFS file in a volume: its offset from the volume start, header
/// and data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct FvFile<'a> {
    pub offset: usize,
    pub header: FileHeader,
    pub data: &'a [u8],
}

/// The FFS files of the volume `fv` (its header parsed as `h`), and
/// where the files end: the first 8-byte-aligned offset past the last
/// file whose next header is all erase bytes or doesn't fit. `None` if
/// a file runs past the volume.
#[must_use]
pub fn fv_files<'a>(fv: &'a [u8], h: &FvHeader) -> Option<(Vec<FvFile<'a>>, usize)> {
    let end = usize::try_from(h.length).ok()?;
    let fv = fv.get(..end)?;
    let erase = h.erase_byte();
    let mut at = usize::from(h.header_length);
    let mut files = Vec::new();
    loop {
        let next = at.next_multiple_of(8);
        if next + 24 > end || fv[next..next + 24].iter().all(|&b| b == erase) {
            return Some((files, at));
        }
        let header = FileHeader::parse(&fv[next..], h.is_ffs3())?;
        let size = usize::try_from(header.total_size()).ok()?;
        let file_end = next.checked_add(size).filter(|&e| e <= end)?;
        files.push(FvFile {
            offset: next,
            header,
            data: &fv[next + header.header_len()..file_end],
        });
        at = file_end;
    }
}

/// An `EFI_COMMON_SECTION_HEADER` (or `…2` with a 32-bit size).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SectionHeader {
    pub section_type: u8,
    /// The 24-bit size field.
    pub size: u32,
    /// `ExtendedSize`, when `size` is `0xFFFFFF`.
    pub extended_size: Option<u32>,
}

impl SectionHeader {
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let size = le24(bytes, 0)?;
        let section_type = *bytes.get(3)?;
        let extended_size = if size == 0xFF_FFFF {
            Some(le32(bytes, 4)?)
        } else {
            None
        };
        let h = Self {
            section_type,
            size,
            extended_size,
        };
        (h.total_size() >= h.header_len() as u64).then_some(h)
    }

    /// The header a section of `body_len` bytes gets: an extended size
    /// only when the 24-bit field can't hold it.
    #[must_use]
    pub fn for_body(section_type: u8, body_len: usize) -> Self {
        let total = body_len + 4;
        if total < 0xFF_FFFF {
            Self {
                section_type,
                size: total as u32,
                extended_size: None,
            }
        } else {
            Self {
                section_type,
                size: 0xFF_FFFF,
                extended_size: Some((body_len + 8) as u32),
            }
        }
    }

    #[must_use]
    pub fn header_len(&self) -> usize {
        if self.extended_size.is_some() { 8 } else { 4 }
    }

    #[must_use]
    pub fn total_size(&self) -> u64 {
        u64::from(self.extended_size.unwrap_or(self.size))
    }

    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = self.size.to_le_bytes()[..3].to_vec();
        out.push(self.section_type);
        if let Some(s) = self.extended_size {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }
}

/// Section types.
pub mod section {
    pub const COMPRESSION: u8 = 0x01;
    pub const GUID_DEFINED: u8 = 0x02;
    pub const DISPOSABLE: u8 = 0x03;
    pub const PE32: u8 = 0x10;
    pub const PIC: u8 = 0x11;
    pub const TE: u8 = 0x12;
    pub const DXE_DEPEX: u8 = 0x13;
    pub const VERSION: u8 = 0x14;
    pub const USER_INTERFACE: u8 = 0x15;
    pub const COMPATIBILITY16: u8 = 0x16;
    pub const FIRMWARE_VOLUME_IMAGE: u8 = 0x17;
    pub const FREEFORM_SUBTYPE_GUID: u8 = 0x18;
    pub const RAW: u8 = 0x19;
    pub const PEI_DEPEX: u8 = 0x1B;
    pub const MM_DEPEX: u8 = 0x1C;
}

/// One section: its offset in the run, header and body.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Section<'a> {
    pub offset: usize,
    pub header: SectionHeader,
    pub body: &'a [u8],
}

/// The sections `bytes` holds, at 4-byte-aligned offsets, and where
/// they end. Parsing stops at the first header that doesn't fit; the
/// caller decides what the rest is.
#[must_use]
pub fn sections(bytes: &[u8]) -> (Vec<Section<'_>>, usize) {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        let next = at.next_multiple_of(4);
        if next + 4 > bytes.len() {
            return (out, at);
        }
        let Some(header) = SectionHeader::parse(&bytes[next..]) else {
            return (out, at);
        };
        let Some(end) = usize::try_from(header.total_size())
            .ok()
            .and_then(|s| next.checked_add(s))
            .filter(|&e| e <= bytes.len())
        else {
            return (out, at);
        };
        if header.section_type == 0 {
            return (out, at);
        }
        out.push(Section {
            offset: next,
            header,
            body: &bytes[next + header.header_len()..end],
        });
        at = end;
    }
}

/// Intel flash descriptor signature, at offset 0x10 of the image.
pub const FLASH_SIGNATURE: u32 = 0x0FF0_A55A;

/// A flash region: its index (0 descriptor, 1 BIOS, 2 ME, 3 GbE, 4
/// platform data, …) and byte range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Region {
    pub index: usize,
    pub start: usize,
    pub end: usize,
}

/// The name of flash region `index`.
#[must_use]
pub fn region_name(index: usize) -> String {
    match index {
        0 => "descriptor".into(),
        1 => "bios".into(),
        2 => "me".into(),
        3 => "gbe".into(),
        4 => "pdr".into(),
        5 => "devexp".into(),
        8 => "ec".into(),
        n => format!("region_{n}"),
    }
}

/// The used regions of the Intel flash descriptor at the start of
/// `image`, sorted by start, when it has one and they don't overlap.
#[must_use]
pub fn flash_regions(image: &[u8]) -> Option<Vec<Region>> {
    if le32(image, 0x10)? != FLASH_SIGNATURE {
        return None;
    }
    let flmap0 = le32(image, 0x14)?;
    let frba = ((flmap0 >> 16) & 0xFF) as usize * 16;
    // Up to 16 regions, as many as fit before the next table.
    let count = 16;
    let mut regions = Vec::new();
    for index in 0..count {
        let Some(reg) = le32(image, frba + index * 4) else {
            break;
        };
        let base = (reg & 0x7FFF) as usize * 0x1000;
        let limit = ((reg >> 16) & 0x7FFF) as usize * 0x1000 + 0xFFF;
        if base > limit || limit >= image.len() {
            continue;
        }
        regions.push(Region {
            index,
            start: base,
            end: limit + 1,
        });
    }
    regions.sort_by_key(|r| r.start);
    if regions.windows(2).any(|w| w[0].end > w[1].start) || regions.first()?.start != 0 {
        return None;
    }
    Some(regions)
}

/// Firmware volumes in `image`: offsets whose header parses, sums to
/// zero and holds FFS files or a known store, in order, not
/// overlapping.
#[must_use]
pub fn find_volumes(image: &[u8]) -> Vec<(usize, FvHeader)> {
    let mut out: Vec<(usize, FvHeader)> = Vec::new();
    let mut from = 0x28;
    while let Some(i) = find(&image[from.min(image.len())..], &FV_SIGNATURE) {
        let sig = from + i;
        from = sig + 4;
        let start = sig - 0x28;
        if out
            .last()
            .is_some_and(|(o, h)| start < o + h.length as usize)
        {
            continue;
        }
        let Some(h) = FvHeader::parse(&image[start..]) else {
            continue;
        };
        let hl = usize::from(h.header_length);
        if sum16(&image[start..start + hl]) != 0 || h.length < 0x48 {
            continue;
        }
        out.push((start, h));
        from = start + hl;
    }
    out
}

/// The first offset of `needle` in `hay`.
#[must_use]
pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut at = 0;
    while at + needle.len() <= hay.len() {
        let i = hay[at..=hay.len() - needle.len()]
            .iter()
            .position(|&b| b == first)?;
        if hay[at + i..].starts_with(needle) {
            return Some(at + i);
        }
        at += i + 1;
    }
    None
}

/// `EFI_CAPSULE_HEADER`: GUID, header size, flags, image size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CapsuleHeader {
    pub guid: Guid,
    pub header_size: u32,
    pub flags: u32,
    pub image_size: u32,
}

/// `EFI_CAPSULE_GUID`.
pub const EFI_CAPSULE_GUID: Guid = guid(
    0x3B66_86BD,
    0x0D76,
    0x4030,
    [0xB7, 0x0E, 0xB5, 0x51, 0x9E, 0x2F, 0xC5, 0xA0],
);
/// AMI Aptio's capsule GUID.
pub const AMI_CAPSULE_GUID: Guid = guid(
    0x4A3C_A68B,
    0x7723,
    0x48FB,
    [0x80, 0x3D, 0x57, 0x8C, 0xC1, 0xFE, 0xC4, 0x4D],
);
/// AMI Aptio's capsule GUID for signed images (`AMI_FW_CAPSULE`).
pub const AMI_ALT_CAPSULE_GUID: Guid = guid(
    0x14EE_C3F9,
    0x5CDF,
    0x4E2E,
    [0x8E, 0xE4, 0x33, 0x11, 0xEC, 0xE7, 0x43, 0x6D],
);
/// `EFI_FMP_CAPSULE_GUID`.
pub const FMP_CAPSULE_GUID: Guid = guid(
    0x6DCB_D5ED,
    0xE82D,
    0x4C44,
    [0xBD, 0xA1, 0x71, 0x94, 0x19, 0x9A, 0xD9, 0x2A],
);

impl CapsuleHeader {
    /// The capsule header at the start of `bytes`, when its GUID is a
    /// known capsule's and the header and image sizes fit.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let h = Self {
            guid: bytes.get(..16)?.try_into().ok()?,
            header_size: le32(bytes, 16)?,
            flags: le32(bytes, 20)?,
            image_size: le32(bytes, 24)?,
        };
        let known = [
            EFI_CAPSULE_GUID,
            AMI_CAPSULE_GUID,
            AMI_ALT_CAPSULE_GUID,
            FMP_CAPSULE_GUID,
        ];
        (known.contains(&h.guid)
            && h.header_size >= 28
            && h.header_size <= h.image_size
            && h.image_size as usize <= bytes.len())
        .then_some(h)
    }
}

/// Streams [`Codec::encode`] made lately, by a hash of the codec and
/// input.
static ENCODED: std::sync::Mutex<Vec<(u64, Vec<u8>)>> = std::sync::Mutex::new(Vec::new());

/// A compressor whose streams sections hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Codec {
    Tiano,
    Efi,
    Lzma(crate::format::lzma::Props),
    LzmaF86(crate::format::lzma::Props),
    /// LZMA by SDK 4.43's encoder, an end marker after the known size
    /// (AMI Aptio IV).
    LzmaSdk4(crate::format::lzma::Props),
    /// [`Codec::LzmaSdk4`] over x86-filtered data.
    LzmaF86Sdk4(crate::format::lzma::Props),
    /// LZMA by SDK 19.00's encoder (EDK2 since 2019, newer Aptio V).
    LzmaSdk19(crate::format::lzma::Props),
    /// [`Codec::LzmaSdk19`] over x86-filtered data.
    LzmaF86Sdk19(crate::format::lzma::Props),
}

impl Codec {
    /// The name used in `.ud` source.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Tiano => "tiano",
            Self::Efi => "efi",
            Self::Lzma(_) => "lzma",
            Self::LzmaF86(_) => "lzma_f86",
            Self::LzmaSdk4(_) => "lzma_sdk4",
            Self::LzmaF86Sdk4(_) => "lzma_f86_sdk4",
            Self::LzmaSdk19(_) => "lzma_sdk19",
            Self::LzmaF86Sdk19(_) => "lzma_f86_sdk19",
        }
    }

    /// Decode a whole stream.
    #[must_use]
    pub fn decode(self, stream: &[u8]) -> Option<Vec<u8>> {
        use crate::format::{lzma, tiano};
        match self {
            Self::Tiano => tiano::decompress(stream, tiano::Version::Tiano),
            Self::Efi => tiano::decompress(stream, tiano::Version::Efi),
            Self::Lzma(_)
            | Self::LzmaF86(_)
            | Self::LzmaSdk4(_)
            | Self::LzmaF86Sdk4(_)
            | Self::LzmaSdk19(_)
            | Self::LzmaF86Sdk19(_) => {
                let (_, mut out, used) = lzma::decode_alone(stream)?;
                if used != stream.len() {
                    return None;
                }
                if self.x86_filtered() {
                    lzma::x86_convert(&mut out, false);
                }
                Some(out)
            }
        }
    }

    fn x86_filtered(self) -> bool {
        matches!(
            self,
            Self::LzmaF86(_) | Self::LzmaF86Sdk4(_) | Self::LzmaF86Sdk19(_)
        )
    }

    fn cache_key(self, data: &[u8]) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        format!("{self:?}").hash(&mut h);
        data.hash(&mut h);
        h.finish()
    }

    fn remember(key: u64, data: &[u8], out: &[u8]) {
        if data.len() >= 64 << 10
            && let Ok(mut c) = ENCODED.lock()
        {
            c.push((key, out.to_vec()));
            let mut total: usize = c.iter().map(|(_, v)| v.len()).sum();
            while total > 64 << 20 && c.len() > 1 {
                total -= c.remove(0).1.len();
            }
        }
    }

    /// The stream the compressor makes of `data`. Recent results are
    /// remembered: decompiling checks a stream by re-making it, and
    /// the check that the source compiles back makes it again.
    #[must_use]
    pub fn encode(self, data: &[u8]) -> Vec<u8> {
        let key = self.cache_key(data);
        if let Some(hit) = ENCODED
            .lock()
            .ok()
            .and_then(|c| c.iter().find(|(k, _)| *k == key).map(|(_, v)| v.clone()))
        {
            return hit;
        }
        let out = self.encode_uncached(data);
        Self::remember(key, data, &out);
        out
    }

    /// Whether [`Codec::encode`] makes `stream` of `data`. The 16.04
    /// and 19.00 LZMA encoders stop at the first byte that differs, so
    /// trying the wrong one costs little.
    #[must_use]
    pub fn remakes(self, data: &[u8], stream: &[u8]) -> bool {
        use crate::format::lzma;
        let filtered = |d: &[u8]| {
            let mut d = d.to_vec();
            lzma::x86_convert(&mut d, true);
            d
        };
        let same = match self {
            Self::Lzma(p) => lzma::remakes(data, &p, stream),
            Self::LzmaF86(p) => lzma::remakes(&filtered(data), &p, stream),
            Self::LzmaSdk19(p) => lzma::sdk19::remakes(data, &p, stream),
            Self::LzmaF86Sdk19(p) => lzma::sdk19::remakes(&filtered(data), &p, stream),
            _ => return self.encode(data) == stream,
        };
        if same {
            Self::remember(self.cache_key(data), data, stream);
        }
        same
    }

    fn encode_uncached(self, data: &[u8]) -> Vec<u8> {
        use crate::format::{lzma, tiano};
        match self {
            Self::Tiano => tiano::compress(data, tiano::Version::Tiano),
            Self::Efi => tiano::compress(data, tiano::Version::Efi),
            Self::Lzma(p) => lzma::encode_alone(data, &p),
            Self::LzmaF86(p) => {
                let mut d = data.to_vec();
                lzma::x86_convert(&mut d, true);
                lzma::encode_alone(&d, &p)
            }
            // Past what the port models, an edited payload still
            // needs a stream: 16.04's decodes the same.
            Self::LzmaSdk4(p) => lzma::sdk4::encode_alone(data, &p, true)
                .unwrap_or_else(|| lzma::encode_alone(data, &p)),
            Self::LzmaF86Sdk4(p) => {
                let mut d = data.to_vec();
                lzma::x86_convert(&mut d, true);
                lzma::sdk4::encode_alone(&d, &p, true).unwrap_or_else(|| lzma::encode_alone(&d, &p))
            }
            Self::LzmaSdk19(p) => lzma::sdk19::encode_alone(data, &p),
            Self::LzmaF86Sdk19(p) => {
                let mut d = data.to_vec();
                lzma::x86_convert(&mut d, true);
                lzma::sdk19::encode_alone(&d, &p)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_text_round_trip() {
        assert_eq!(
            guid_to_string(&FFS2),
            "8C8CE578-8A3D-4F1C-9935-896185C32DD3"
        );
        assert_eq!(
            guid_from_str("8C8CE578-8A3D-4F1C-9935-896185C32DD3"),
            Some(FFS2)
        );
        assert_eq!(guid_from_str("8C8CE578-8A3D-4F1C-9935"), None);
    }

    /// A volume with one file holding a raw section, and free space.
    pub(crate) fn sample_fv() -> Vec<u8> {
        let mut h = FvHeader {
            zero_vector: [0; 16],
            fs_guid: FFS2,
            length: 0x100,
            attributes: 0x0004_FEFF,
            header_length: 0x48,
            checksum: 0,
            ext_header_offset: 0,
            reserved: 0,
            revision: 2,
            block_map: vec![(0x1, 0x100)],
            extra: Vec::new(),
        };
        h.checksum = h.computed_checksum();
        let mut fv = h.write_to_vec();
        let body = [1u8, 2, 3, 4, 5];
        let sec = SectionHeader::for_body(section::RAW, body.len());
        let mut data = sec.write_to_vec();
        data.extend_from_slice(&body);
        let mut fh = FileHeader {
            name: [7; 16],
            header_checksum: 0,
            file_checksum: 0,
            file_type: 2,
            attributes: 0,
            size: 24 + data.len() as u32,
            state: 0xF8,
            extended_size: None,
        };
        fh.header_checksum = fh.computed_header_checksum();
        fh.file_checksum = fh.computed_file_checksum(&data);
        fv.extend_from_slice(&fh.write_to_vec());
        fv.extend_from_slice(&data);
        fv.resize(0x100, 0xFF);
        fv
    }

    #[test]
    fn volume_files_and_sections() {
        let fv = sample_fv();
        let h = FvHeader::parse(&fv).unwrap();
        assert_eq!(h.write_to_vec(), fv[..0x48]);
        assert_eq!(sum16(&fv[..0x48]), 0);
        let (files, end) = fv_files(&fv, &h).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(end, 0x48 + 24 + 9);
        let (secs, send) = sections(files[0].data);
        assert_eq!(secs.len(), 1);
        assert_eq!(secs[0].body, [1, 2, 3, 4, 5]);
        assert_eq!(send, 9);
        assert_eq!(find_volumes(&fv).len(), 1);
        let mut padded = vec![0xFF; 0x1000];
        padded.extend_from_slice(&fv);
        assert_eq!(find_volumes(&padded)[0].0, 0x1000);
    }
}
