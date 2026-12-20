//! xz files (the .xz container of XZ Utils): exact structure, and a
//! decoder for the LZMA2 data in them.
//!
//! [`XzFile::parse`] splits a file into its streams — header, blocks
//! (header, compressed data, padding, check), index and footer — the
//! stream padding after each, and whatever follows the last stream.
//! Every field is kept as stored, CRCs included, so
//! [`XzFile::write_to_vec`] gives the input back byte for byte; the
//! parse is strict where the format allows only one encoding (minimal
//! variable-length integers, header padding lengths), so nothing else
//! has to be remembered. liblzma's encoder is not reproduced: a
//! container keeps the compressed bytes and shows what they decode to.
//!
//! [`decode`] decodes a whole file, checking the CRCs, the block and
//! index sizes and the integrity checks (CRC32, CRC64, SHA-256), and
//! undoing the delta and BCJ filters (x86, PowerPC, IA-64, ARM,
//! ARM-Thumb, SPARC, ARM64) that may precede LZMA2. [`decode_lzma2`]
//! decodes a raw LZMA2 stream.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    // The BCJ and SHA-256 code keeps the shape of its references.
    clippy::verbose_bit_mask,
    clippy::too_many_lines
)]

use super::gzip::crc32;
use super::lzma::{LzmaDec, MAX_OUTPUT, RangeDec, x86_convert_at};

/// Stream header magic.
pub const MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0];
/// Stream footer magic.
pub const FOOTER_MAGIC: [u8; 2] = *b"YZ";

/// Filter IDs.
pub const FILTER_DELTA: u64 = 0x03;
pub const FILTER_X86: u64 = 0x04;
pub const FILTER_POWERPC: u64 = 0x05;
pub const FILTER_IA64: u64 = 0x06;
pub const FILTER_ARM: u64 = 0x07;
pub const FILTER_ARMTHUMB: u64 = 0x08;
pub const FILTER_SPARC: u64 = 0x09;
pub const FILTER_ARM64: u64 = 0x0A;
pub const FILTER_LZMA2: u64 = 0x21;

/// Check types.
pub const CHECK_NONE: u8 = 0;
pub const CHECK_CRC32: u8 = 1;
pub const CHECK_CRC64: u8 = 4;
pub const CHECK_SHA256: u8 = 10;

/// The size of a check of type `check` (0..=15).
#[must_use]
pub fn check_size(check: u8) -> usize {
    match check {
        0 => 0,
        1..=3 => 4,
        4..=6 => 8,
        7..=9 => 16,
        10..=12 => 32,
        _ => 64,
    }
}

/// A whole xz file: one or more streams, then any bytes that are not.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct XzFile {
    pub streams: Vec<Stream>,
    /// Bytes after the last stream and its padding.
    pub trailing: Vec<u8>,
}

/// One stream.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stream {
    /// Check type in the header's stream flags.
    pub check: u8,
    /// The header's CRC32 of its stream flags.
    pub header_crc: u32,
    pub blocks: Vec<Block>,
    pub index: Index,
    /// The footer's CRC32 of backward size and stream flags.
    pub footer_crc: u32,
    /// Backward size as stored: index size / 4 - 1.
    pub backward_size: u32,
    /// Check type in the footer's stream flags.
    pub footer_check: u8,
    /// Zero bytes of stream padding after the footer (a multiple of 4).
    pub padding: usize,
}

/// One block.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Block {
    pub header: BlockHeader,
    /// The compressed data.
    pub data: Vec<u8>,
    /// Block padding as stored (aligns the data to 4 bytes; zeros in a
    /// valid file).
    pub padding: Vec<u8>,
    /// The check of the uncompressed data, as stored.
    pub check: Vec<u8>,
}

/// A block header. Its size byte and flags follow from the fields.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlockHeader {
    pub compressed_size: Option<u64>,
    pub uncompressed_size: Option<u64>,
    /// 1 to 4 filters, in encoding order (LZMA2 last).
    pub filters: Vec<Filter>,
    /// Header padding as stored (zeros in a valid file).
    pub padding: Vec<u8>,
    pub crc: u32,
}

/// A filter and its properties.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Filter {
    pub id: u64,
    pub props: Vec<u8>,
}

/// The index; its record count follows from `records`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Index {
    pub records: Vec<Record>,
    /// Index padding as stored (zeros in a valid file).
    pub padding: Vec<u8>,
    pub crc: u32,
}

/// An index record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Record {
    /// Block header + compressed data + check, without block padding.
    pub unpadded_size: u64,
    pub uncompressed_size: u64,
}

fn read_vli(d: &[u8], pos: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..9 {
        let b = *d.get(*pos)?;
        *pos += 1;
        v |= u64::from(b & 0x7F) << (7 * i);
        if b & 0x80 == 0 {
            // Only the minimal encoding is valid.
            if b == 0 && i != 0 {
                return None;
            }
            return Some(v);
        }
    }
    None
}

fn write_vli(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn le32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

/// The length of the LZMA2 stream at the start of `d`, from its chunk
/// headers alone.
fn lzma2_len(d: &[u8]) -> Option<usize> {
    let mut pos = 0;
    loop {
        let c = *d.get(pos)?;
        pos += match c {
            0 => return Some(pos + 1),
            1 | 2 => 3 + usize::from(u16::from_be_bytes([*d.get(pos + 1)?, *d.get(pos + 2)?])) + 1,
            0x80.. => {
                let packed =
                    usize::from(u16::from_be_bytes([*d.get(pos + 3)?, *d.get(pos + 4)?])) + 1;
                5 + usize::from(c >= 0xC0) + packed
            }
            _ => return None,
        };
    }
}

fn stream_flags(check: u8) -> [u8; 2] {
    [0, check]
}

impl BlockHeader {
    fn parse(d: &[u8]) -> Option<(BlockHeader, usize)> {
        let size = (usize::from(*d.first()?) + 1) * 4;
        let h = d.get(..size)?;
        let body = &h[..size - 4];
        let flags = *body.get(1)?;
        if flags & 0x3C != 0 {
            return None;
        }
        let mut pos = 2;
        let compressed_size = if flags & 0x40 != 0 {
            Some(read_vli(body, &mut pos)?)
        } else {
            None
        };
        let uncompressed_size = if flags & 0x80 != 0 {
            Some(read_vli(body, &mut pos)?)
        } else {
            None
        };
        let mut filters = Vec::new();
        for _ in 0..=(flags & 3) {
            let id = read_vli(body, &mut pos)?;
            let n = usize::try_from(read_vli(body, &mut pos)?).ok()?;
            let props = body.get(pos..pos.checked_add(n)?)?.to_vec();
            pos += n;
            filters.push(Filter { id, props });
        }
        let header = BlockHeader {
            compressed_size,
            uncompressed_size,
            filters,
            padding: body[pos..].to_vec(),
            crc: le32(h, size - 4)?,
        };
        Some((header, size))
    }

    fn write(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.push(0);
        let flags = (self.filters.len().saturating_sub(1) as u8 & 3)
            | if self.compressed_size.is_some() {
                0x40
            } else {
                0
            }
            | if self.uncompressed_size.is_some() {
                0x80
            } else {
                0
            };
        out.push(flags);
        if let Some(v) = self.compressed_size {
            write_vli(out, v);
        }
        if let Some(v) = self.uncompressed_size {
            write_vli(out, v);
        }
        for f in &self.filters {
            write_vli(out, f.id);
            write_vli(out, f.props.len() as u64);
            out.extend_from_slice(&f.props);
        }
        out.extend_from_slice(&self.padding);
        out[start] = ((out.len() - start + 4) / 4).wrapping_sub(1) as u8;
        out.extend_from_slice(&self.crc.to_le_bytes());
    }

    /// The header's size in bytes.
    #[must_use]
    pub fn size(&self) -> usize {
        let mut v = Vec::new();
        self.write(&mut v);
        v.len()
    }
}

impl Index {
    fn parse(d: &[u8]) -> Option<(Index, usize)> {
        if *d.first()? != 0 {
            return None;
        }
        let mut pos = 1;
        let n = read_vli(d, &mut pos)?;
        // Each record takes at least two bytes.
        if n > (d.len() / 2) as u64 {
            return None;
        }
        let mut records = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let unpadded_size = read_vli(d, &mut pos)?;
            let uncompressed_size = read_vli(d, &mut pos)?;
            records.push(Record {
                unpadded_size,
                uncompressed_size,
            });
        }
        let pad = (4 - pos % 4) % 4;
        let padding = d.get(pos..pos + pad)?.to_vec();
        pos += pad;
        let crc = le32(d, pos)?;
        Some((
            Index {
                records,
                padding,
                crc,
            },
            pos + 4,
        ))
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.push(0);
        write_vli(out, self.records.len() as u64);
        for r in &self.records {
            write_vli(out, r.unpadded_size);
            write_vli(out, r.uncompressed_size);
        }
        out.extend_from_slice(&self.padding);
        out.extend_from_slice(&self.crc.to_le_bytes());
    }
}

impl Stream {
    /// Parses the stream at the start of `d` (without stream padding).
    fn parse(d: &[u8]) -> Option<(Stream, usize)> {
        if d.get(..6)? != MAGIC {
            return None;
        }
        let check = parse_flags(d.get(6..8)?)?;
        let header_crc = le32(d, 8)?;
        let mut pos = 12;
        let mut blocks = Vec::new();
        while *d.get(pos)? != 0 {
            let (header, hsize) = BlockHeader::parse(&d[pos..])?;
            pos += hsize;
            let len = match header.compressed_size {
                Some(n) => usize::try_from(n).ok()?,
                None if header.filters.last()?.id == FILTER_LZMA2 => lzma2_len(&d[pos..])?,
                None => return None,
            };
            let data = d.get(pos..pos.checked_add(len)?)?.to_vec();
            pos += len;
            let pad = (4 - len % 4) % 4;
            let padding = d.get(pos..pos + pad)?.to_vec();
            pos += pad;
            let n = check_size(check);
            let chk = d.get(pos..pos + n)?.to_vec();
            pos += n;
            blocks.push(Block {
                header,
                data,
                padding,
                check: chk,
            });
        }
        let (index, isize) = Index::parse(&d[pos..])?;
        pos += isize;
        let f = d.get(pos..pos + 12)?;
        if f[10..12] != FOOTER_MAGIC {
            return None;
        }
        let stream = Stream {
            check,
            header_crc,
            blocks,
            index,
            footer_crc: le32(f, 0)?,
            backward_size: le32(f, 4)?,
            footer_check: parse_flags(&f[8..10])?,
            padding: 0,
        };
        Some((stream, pos + 12))
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&stream_flags(self.check));
        out.extend_from_slice(&self.header_crc.to_le_bytes());
        for b in &self.blocks {
            b.header.write(out);
            out.extend_from_slice(&b.data);
            out.extend_from_slice(&b.padding);
            out.extend_from_slice(&b.check);
        }
        self.index.write(out);
        out.extend_from_slice(&self.footer_crc.to_le_bytes());
        out.extend_from_slice(&self.backward_size.to_le_bytes());
        out.extend_from_slice(&stream_flags(self.footer_check));
        out.extend_from_slice(&FOOTER_MAGIC);
        out.resize(out.len() + self.padding, 0);
    }

    /// Decodes the stream's blocks onto `out`, verifying everything
    /// verifiable.
    fn decode_into(&self, out: &mut Vec<u8>) -> Option<()> {
        if self.header_crc != crc32(&stream_flags(self.check)) || self.footer_check != self.check {
            return None;
        }
        let mut footer = self.backward_size.to_le_bytes().to_vec();
        footer.extend_from_slice(&stream_flags(self.footer_check));
        if self.footer_crc != crc32(&footer) {
            return None;
        }
        let mut index = Vec::new();
        self.index.write(&mut index);
        let isize = index.len();
        if crc32(&index[..isize - 4]) != self.index.crc
            || self.index.padding.iter().any(|&b| b != 0)
            || u64::from(self.backward_size) + 1 != isize as u64 / 4
            || self.index.records.len() != self.blocks.len()
        {
            return None;
        }
        for (b, r) in self.blocks.iter().zip(&self.index.records) {
            let mut header = Vec::new();
            b.header.write(&mut header);
            let hsize = header.len();
            if crc32(&header[..hsize - 4]) != b.header.crc
                || b.header.padding.iter().any(|&x| x != 0)
            {
                return None;
            }
            let start = out.len();
            decode_block(&b.header.filters, &b.data, out)?;
            let n = (out.len() - start) as u64;
            if b.header
                .compressed_size
                .is_some_and(|c| c != b.data.len() as u64)
                || b.header.uncompressed_size.is_some_and(|u| u != n)
                || b.padding.iter().any(|&x| x != 0)
                || r.uncompressed_size != n
                || r.unpadded_size != (hsize + b.data.len() + b.check.len()) as u64
                || !check_ok(self.check, &out[start..], &b.check)
            {
                return None;
            }
        }
        Some(())
    }
}

fn parse_flags(f: &[u8]) -> Option<u8> {
    (f[0] == 0 && f[1] & 0xF0 == 0).then_some(f[1])
}

impl XzFile {
    /// Parses an xz file: at least one stream at the start of `data`.
    #[must_use]
    pub fn parse(data: &[u8]) -> Option<XzFile> {
        let mut streams = Vec::new();
        let mut pos = 0;
        while let Some((mut s, n)) = Stream::parse(&data[pos..]) {
            pos += n;
            let zeros = data[pos..].iter().take_while(|&&b| b == 0).count();
            s.padding = zeros / 4 * 4;
            pos += s.padding;
            streams.push(s);
        }
        if streams.is_empty() {
            return None;
        }
        Some(XzFile {
            streams,
            trailing: data[pos..].to_vec(),
        })
    }

    /// The file's bytes.
    #[must_use]
    pub fn write_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for s in &self.streams {
            s.write(&mut out);
        }
        out.extend_from_slice(&self.trailing);
        out
    }

    /// The concatenated contents of all streams, everything verified;
    /// `None` if anything is corrupt or unsupported or the output
    /// would exceed 1 GiB. Trailing bytes are ignored.
    #[must_use]
    pub fn decode(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        for s in &self.streams {
            s.decode_into(&mut out)?;
        }
        Some(out)
    }
}

/// Decodes an xz file (see [`XzFile::decode`]).
#[must_use]
pub fn decode(data: &[u8]) -> Option<Vec<u8>> {
    XzFile::parse(data)?.decode()
}

/// The check value of `data` for check type `check`; `None` for the
/// reserved types.
fn check_value(check: u8, data: &[u8]) -> Option<Vec<u8>> {
    Some(match check {
        CHECK_NONE => Vec::new(),
        CHECK_CRC32 => crc32(data).to_le_bytes().to_vec(),
        CHECK_CRC64 => crc64(data).to_le_bytes().to_vec(),
        CHECK_SHA256 => sha256(data).to_vec(),
        _ => return None,
    })
}

/// The xz file `xz -<level>` of xz-utils, single-threaded, writes for
/// `payload` with check type `check`: one stream holding one block
/// (none for an empty payload) whose header gives no sizes, its LZMA2
/// data made by the ported liblzma encoder at `opts`. `None` for a
/// reserved check type.
#[must_use]
pub fn encode(payload: &[u8], check: u8, opts: &super::lzma::liblzma::Options) -> Option<Vec<u8>> {
    let mut blocks = Vec::new();
    let mut records = Vec::new();
    let check_bytes = check_value(check, payload)?;
    if !payload.is_empty() {
        let data = super::lzma::liblzma::lzma2_encode(payload, opts);
        let mut header = BlockHeader {
            compressed_size: None,
            uncompressed_size: None,
            filters: vec![Filter {
                id: 0x21,
                props: vec![opts.dict_byte()],
            }],
            padding: Vec::new(),
            crc: 0,
        };
        header.padding = vec![0; (4 - header.size() % 4) % 4];
        let mut hb = Vec::new();
        header.write(&mut hb);
        header.crc = crc32(&hb[..hb.len() - 4]);
        let pad = (4 - (hb.len() + data.len()) % 4) % 4;
        records.push(Record {
            unpadded_size: (hb.len() + data.len() + check_bytes.len()) as u64,
            uncompressed_size: payload.len() as u64,
        });
        blocks.push(Block {
            header,
            data,
            padding: vec![0; pad],
            check: check_bytes,
        });
    }
    let mut index = Index {
        records,
        padding: Vec::new(),
        crc: 0,
    };
    let mut ib = Vec::new();
    index.write(&mut ib);
    index.padding = vec![0; (4 - ib.len() % 4) % 4];
    ib.clear();
    index.write(&mut ib);
    index.crc = crc32(&ib[..ib.len() - 4]);
    let backward_size = (ib.len() / 4 - 1) as u32;
    let mut footer = backward_size.to_le_bytes().to_vec();
    footer.extend_from_slice(&stream_flags(check));
    let stream = Stream {
        check,
        header_crc: crc32(&stream_flags(check)),
        blocks,
        index,
        footer_crc: crc32(&footer),
        backward_size,
        footer_check: check,
        padding: 0,
    };
    Some(
        XzFile {
            streams: vec![stream],
            trailing: Vec::new(),
        }
        .write_to_vec(),
    )
}

/// The liblzma presets whose output for `f`'s single block could be
/// it, most likely first: those of the block's dictionary size.
#[must_use]
pub fn preset_candidates(f: &XzFile) -> Vec<(u32, bool)> {
    let [s] = f.streams.as_slice() else {
        return Vec::new();
    };
    let Some(props) = s
        .blocks
        .first()
        .and_then(|b| b.header.filters.last())
        .filter(|fl| fl.id == 0x21)
        .and_then(|fl| fl.props.first())
    else {
        return vec![(6, false)];
    };
    [
        (6, false),
        (9, false),
        (7, false),
        (8, false),
        (5, false),
        (4, false),
    ]
    .into_iter()
    .chain((3..=9).map(|l| (l, true)))
    .filter(|&(l, e)| {
        super::lzma::liblzma::Options::preset(l, e).is_some_and(|o| o.dict_byte() == *props)
    })
    .collect()
}

fn check_ok(check: u8, data: &[u8], stored: &[u8]) -> bool {
    match check {
        CHECK_CRC32 => crc32(data).to_le_bytes() == stored,
        CHECK_CRC64 => crc64(data).to_le_bytes() == stored,
        CHECK_SHA256 => sha256(data) == stored,
        // None, or a reserved type: nothing to verify against.
        _ => true,
    }
}

/// The dictionary size an LZMA2 properties byte gives.
fn lzma2_dict_size(b: u8) -> Option<u32> {
    match b {
        0..=39 => Some((2 | u32::from(b & 1)) << (b / 2 + 11)),
        40 => Some(u32::MAX),
        _ => None,
    }
}

fn decode_block(filters: &[Filter], data: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let (last, rest) = filters.split_last()?;
    if last.id != FILTER_LZMA2 || last.props.len() != 1 || filters.len() > 4 {
        return None;
    }
    let start = out.len();
    let used = lzma2_into(data, lzma2_dict_size(last.props[0])?, out)?;
    if used != data.len() {
        return None;
    }
    for f in rest.iter().rev() {
        unfilter(f, &mut out[start..])?;
    }
    Some(())
}

/// Decode a raw LZMA2 stream at the start of `data` with a dictionary
/// of `dict_size`: (output, bytes consumed). `None` if malformed or
/// truncated, or the output would exceed 1 GiB.
#[must_use]
pub fn decode_lzma2(data: &[u8], dict_size: u32) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let used = lzma2_into(data, dict_size, &mut out)?;
    Some((out, used))
}

/// liblzma's LZMA2 decoder, appending to `out` (capped at 1 GiB in all).
fn lzma2_into(data: &[u8], dict_size: u32, out: &mut Vec<u8>) -> Option<usize> {
    // liblzma's dictionary: at least 4 KiB, a multiple of 16.
    let max_dist = (dict_size as usize).max(4096).saturating_add(15) & !15;
    let mut pos = 0;
    let mut dec: Option<LzmaDec> = None;
    let mut base = out.len();
    let mut need_dict_reset = true;
    let mut need_props = true;
    loop {
        let control = *data.get(pos)?;
        pos += 1;
        if control == 0 {
            return Some(pos);
        }
        if control >= 0xE0 || control == 1 {
            need_props = true;
            need_dict_reset = true;
        } else if need_dict_reset {
            return None;
        }
        if need_dict_reset {
            need_dict_reset = false;
            base = out.len();
        }
        if control < 0x80 {
            if control > 2 {
                return None;
            }
            let n = usize::from(u16::from_be_bytes([*data.get(pos)?, *data.get(pos + 1)?])) + 1;
            pos += 2;
            if out.len() + n > MAX_OUTPUT {
                return None;
            }
            out.extend_from_slice(data.get(pos..pos + n)?);
            pos += n;
            continue;
        }
        let h = data.get(pos..pos + 4)?;
        let unpacked =
            (usize::from(control & 0x1F) << 16) + usize::from(u16::from_be_bytes([h[0], h[1]])) + 1;
        let packed = usize::from(u16::from_be_bytes([h[2], h[3]])) + 1;
        pos += 4;
        if control >= 0xC0 {
            let p = *data.get(pos)?;
            pos += 1;
            if p >= 9 * 5 * 5 {
                return None;
            }
            let (lc, lp, pb) = (u32::from(p % 9), u32::from(p / 9 % 5), u32::from(p / 45));
            if lc + lp > 4 {
                return None;
            }
            need_props = false;
            dec = Some(LzmaDec::new(lc, lp, pb));
        } else if need_props {
            return None;
        } else if control >= 0xA0 {
            dec.as_mut()?.reset();
        }
        let dec = dec.as_mut()?;
        let chunk = data.get(pos..pos + packed)?;
        pos += packed;
        let limit = out.len() + unpacked;
        if limit > MAX_OUTPUT {
            return None;
        }
        let mut rc = RangeDec::new(chunk)?;
        if dec.run(&mut rc, out, base, limit, max_dist)? || rc.pos() != packed || !rc.is_finished()
        {
            return None;
        }
    }
}

/// Undoes a delta or BCJ filter over a block's whole output.
fn unfilter(f: &Filter, d: &mut [u8]) -> Option<()> {
    if f.id == FILTER_DELTA {
        let [dist] = f.props[..] else { return None };
        let dist = usize::from(dist) + 1;
        for i in dist..d.len() {
            d[i] = d[i].wrapping_add(d[i - dist]);
        }
        return Some(());
    }
    let start = match f.props.len() {
        0 => 0,
        4 => le32(&f.props, 0)?,
        _ => return None,
    };
    match f.id {
        FILTER_X86 => x86_convert_at(d, start, false),
        FILTER_POWERPC => powerpc(d, start),
        FILTER_IA64 => ia64(d, start),
        FILTER_ARM => arm(d, start),
        FILTER_ARMTHUMB => armthumb(d, start),
        FILTER_SPARC => sparc(d, start),
        FILTER_ARM64 => arm64(d, start),
        _ => return None,
    }
    Some(())
}

// BCJ decoders, after liblzma's simple/*.c.

fn arm(d: &mut [u8], now: u32) {
    let mut i = 0;
    while i + 4 <= d.len() {
        if d[i + 3] == 0xEB {
            let src = (u32::from(d[i + 2]) << 16 | u32::from(d[i + 1]) << 8 | u32::from(d[i])) << 2;
            let dest = src.wrapping_sub(now.wrapping_add(i as u32 + 8)) >> 2;
            d[i + 2] = (dest >> 16) as u8;
            d[i + 1] = (dest >> 8) as u8;
            d[i] = dest as u8;
        }
        i += 4;
    }
}

fn armthumb(d: &mut [u8], now: u32) {
    let mut i = 0;
    while i + 4 <= d.len() {
        if d[i + 1] & 0xF8 == 0xF0 && d[i + 3] & 0xF8 == 0xF8 {
            let src = ((u32::from(d[i + 1]) & 7) << 19
                | u32::from(d[i]) << 11
                | (u32::from(d[i + 3]) & 7) << 8
                | u32::from(d[i + 2]))
                << 1;
            let dest = src.wrapping_sub(now.wrapping_add(i as u32 + 4)) >> 1;
            d[i + 1] = 0xF0 | ((dest >> 19) & 7) as u8;
            d[i] = (dest >> 11) as u8;
            d[i + 3] = 0xF8 | ((dest >> 8) & 7) as u8;
            d[i + 2] = dest as u8;
            i += 2;
        }
        i += 2;
    }
}

fn powerpc(d: &mut [u8], now: u32) {
    let mut i = 0;
    while i + 4 <= d.len() {
        if d[i] >> 2 == 0x12 && d[i + 3] & 3 == 1 {
            let src = (u32::from(d[i]) & 3) << 24
                | u32::from(d[i + 1]) << 16
                | u32::from(d[i + 2]) << 8
                | (u32::from(d[i + 3]) & !3);
            let dest = src.wrapping_sub(now.wrapping_add(i as u32));
            d[i] = 0x48 | ((dest >> 24) & 3) as u8;
            d[i + 1] = (dest >> 16) as u8;
            d[i + 2] = (dest >> 8) as u8;
            d[i + 3] = (d[i + 3] & 3) | (dest as u8 & !3);
        }
        i += 4;
    }
}

fn sparc(d: &mut [u8], now: u32) {
    let mut i = 0;
    while i + 4 <= d.len() {
        if (d[i] == 0x40 && d[i + 1] & 0xC0 == 0) || (d[i] == 0x7F && d[i + 1] & 0xC0 == 0xC0) {
            let src = u32::from_be_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]) << 2;
            let mut dest = src.wrapping_sub(now.wrapping_add(i as u32)) >> 2;
            dest = ((0u32.wrapping_sub((dest >> 22) & 1) << 22) & 0x3FFF_FFFF)
                | (dest & 0x3F_FFFF)
                | 0x4000_0000;
            d[i..i + 4].copy_from_slice(&dest.to_be_bytes());
        }
        i += 4;
    }
}

fn arm64(d: &mut [u8], now: u32) {
    let mut i = 0;
    while i + 4 <= d.len() {
        let pc = now.wrapping_add(i as u32);
        let mut instr = u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
        if instr >> 26 == 0x25 {
            let src = instr;
            instr = 0x9400_0000 | (src.wrapping_sub(pc >> 2) & 0x03FF_FFFF);
            d[i..i + 4].copy_from_slice(&instr.to_le_bytes());
        } else if instr & 0x9F00_0000 == 0x9000_0000 {
            let src = ((instr >> 29) & 3) | ((instr >> 3) & 0x001F_FFFC);
            if src.wrapping_add(0x0002_0000) & 0x001C_0000 == 0 {
                instr &= 0x9000_001F;
                let dest = src.wrapping_sub(pc >> 12);
                instr |= (dest & 3) << 29;
                instr |= (dest & 0x0003_FFFC) << 3;
                instr |= 0u32.wrapping_sub(dest & 0x0002_0000) & 0x00E0_0000;
                d[i..i + 4].copy_from_slice(&instr.to_le_bytes());
            }
        }
        i += 4;
    }
}

fn ia64(d: &mut [u8], now: u32) {
    const BRANCH: [u32; 32] = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4,
        0, 0,
    ];
    let mut i = 0;
    while i + 16 <= d.len() {
        let mask = BRANCH[usize::from(d[i] & 0x1F)];
        for slot in 0..3 {
            if (mask >> slot) & 1 == 0 {
                continue;
            }
            let bit_pos = 5 + 41 * slot;
            let byte_pos = i + (bit_pos >> 3) as usize;
            let bit_res = bit_pos & 7;
            let mut instruction = 0u64;
            for j in 0..6 {
                instruction |= u64::from(d[byte_pos + j]) << (8 * j);
            }
            let mut norm = instruction >> bit_res;
            if (norm >> 37) & 0xF == 0x5 && (norm >> 9) & 7 == 0 {
                let src =
                    ((((norm >> 13) & 0xF_FFFF) as u32) | (((norm >> 36) & 1) as u32) << 20) << 4;
                let dest = src.wrapping_sub(now.wrapping_add(i as u32)) >> 4;
                norm &= !(0x8F_FFFFu64 << 13);
                norm |= u64::from(dest & 0xF_FFFF) << 13;
                norm |= u64::from(dest & 0x10_0000) << (36 - 20);
                instruction &= (1u64 << bit_res) - 1;
                instruction |= norm << bit_res;
                for j in 0..6 {
                    d[byte_pos + j] = (instruction >> (8 * j)) as u8;
                }
            }
        }
        i += 16;
    }
}

/// CRC-64/XZ (ECMA-182, reflected).
fn crc64(data: &[u8]) -> u64 {
    static TABLE: std::sync::OnceLock<[u64; 256]> = std::sync::OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [0u64; 256];
        for (i, e) in t.iter_mut().enumerate() {
            let mut r = i as u64;
            for _ in 0..8 {
                r = (r >> 1) ^ (0xC96C_5795_D787_0F42 & (r & 1).wrapping_neg());
            }
            *e = r;
        }
        t
    });
    !data.iter().fold(!0u64, |c, &b| {
        t[((c ^ u64::from(b)) & 0xFF) as usize] ^ (c >> 8)
    })
}

fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut tail = data[data.len() / 64 * 64..].to_vec();
    tail.push(0x80);
    while tail.len() % 64 != 56 {
        tail.push(0);
    }
    tail.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in data
        .as_chunks::<64>()
        .0
        .iter()
        .chain(tail.as_chunks::<64>().0)
    {
        let mut w = [0u32; 64];
        for (i, c) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*c);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [
                t1.wrapping_add(t2),
                v[0],
                v[1],
                v[2],
                v[3].wrapping_add(t1),
                v[4],
                v[5],
                v[6],
            ];
        }
        for (a, b) in h.iter_mut().zip(v) {
            *a = a.wrapping_add(b);
        }
    }
    let mut out = [0u8; 32];
    for (o, v) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        *o = v.to_be_bytes();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// 48-byte units with a branch for each BCJ filter to convert.
    fn sample(units: u8) -> Vec<u8> {
        let mut out = Vec::new();
        for k in 0..units {
            out.extend_from_slice(&[
                k, 0x10, 0x00, 0xEB, k, 0, 0, 0x94, 0x48, 0, k, 0x01, 0x40, 0, 0, k, k, 0xF0, 0,
                0xF8, 0xE8, k, 1, 0, 0,
            ]);
            out.extend_from_slice(b"abcdefg");
            out.extend_from_slice(&[0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, k, 0x00, 0x50]);
        }
        out
    }

    fn lcg(n: usize) -> Vec<u8> {
        let mut x = 7u32;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (x >> 24) as u8
            })
            .collect()
    }

    const TEXT: &[u8] = b"hello xz, hello xz, hello xz!\n";

    // Made by Python's lzma module (and `xz` 5.8 for ARM64 and MULTI).
    const TEXT_CRC64: &str = "fd377a585a000004e6d6b4460200210116000000742fe5a3e0005900155d00341949ee8de917d0b51277c38bdcf6015101c9d0000000000037249aecea646e140001315a730a656d1fb6f37d010000000004595a";
    const TEXT_NONE: &str = "fd377a585a000000ff12d9410200210116000000742fe5a3e0005900155d00341949ee8de917d0b51277c38bdcf6015101c9d000000000000001295a2a927eef06729e7a010000000000595a";
    const TEXT_CRC32: &str = "fd377a585a0000016922de360200210116000000742fe5a3e0005900155d00341949ee8de917d0b51277c38bdcf6015101c9d000000000004f30827e00012d5a2e57128b9042990d010000000001595a";
    const TEXT_SHA256: &str = "fd377a585a00000ae1fb0ca10200210116000000742fe5a3e0005900155d00341949ee8de917d0b51277c38bdcf6015101c9d00000000000b19f8c885c6a3fbb4bab787bef5c89f210b594bf346a8559a4428544a9e2db120001495a8df9838a189b4b9a01000000000a595a";
    const RANDOM: &str = "fd377a585a0000016922de360200210116000000742fe5a30100c7cc262a587f8d7d7c1faa2be373e58201375cca9d804813f346397bc7e7bbb63268916aded18da7f4ceb583f0923db41b958da3689e4b4df0522a014222fcbe534c3cc4b35e0fa15c6280c642a15f756ca81c8a4ffe7872a7b0e96208aa1784e97fb1c5d610a376223f56d52e948a54288ff213ddff9cf5f596e043bea748ba57b5b986e23cd27d0ff13f9d264a78aa6113355d3c6e8191136c3358233248e1dd4c58ad0da326584935fc16b7915e9d02aa47153080ec5093c0c25e124a49459552cd6b2a7120f753002526c6140001dc01c8010000e78df2293e300d8b020000000001595a";
    const DELTA: &str = "fd377a585a0000016922de360201030103210116978f71fce001df00cf5d0000048620e17a37119ad8ea12116183db438609d8d0d95d999ca4ab8e894c73e0d3808b472bf56be7cb15f9cde0489e68e03447787fb328d2d0b61b6a193e39c22026b96dd8ec2b522391b44b57b4dee11635ce53241860c84f93074f388172b74a77df3c9ae290585a47f6d8a3d5df8943a367a7d7411479b74b94e2d32eed2dd85ec4112365168d20ad31b320ffed062612319a17e9cc9c997d3bfb5ce88e876b9d538636d7f64dbf235e6123fe2a21fc4392557e64f739a1a73d857d679fced4be81ef1804ee8e8a4d2d69545458000047441cb00001e701e003000036294d213e300d8b020000000001595a";
    const X86: &str = "fd377a585a0000016922de360301040400100000210116005cb1c8fbe001df00935d0000048620e17dd2cb6529d9679d3370c1ff5d72f66464f3ae037e79df07d19a4b81bb68a8715a6019a5cf9150af7aceff01f72a98bc91b5f974007c6a090876459a3fc4417cb37fb63553920c5d146f59073238bfbbd5608eae21cf3da277de4eba6eefc5635228154d73cfed6e3d31d3882fffc45aac2c358c07fa074686e4bb902e063a395f4b1f1cc2dc91cd22c329d50e26000047441cb00001af01e003000037a146c23e300d8b020000000001595a";
    const POWERPC: &str = "fd377a585a0000016922de360201050021011600a85569d4e001df009a5d0000048620e17dd2cb6529da311f9c56d08b605064989100322d6a0d4e213e62b6ba3dd09e7efea07394903a9bb315fc314509dd02a46a6fdc6f582b7210b00a1ef4cb8176a7fa2ca166d2dcd708019dd37e25304620d07b37da5b1fbf73bdac35c8348d044a2b24bc6ecf174553dead24946e14193b26ea4db9ed7072836ef1a4b4df334f92d1b3001602cebc2bafdbb0f8c45fb0d74056f4865200000047441cb00001b201e003000072b00e7d3e300d8b020000000001595a";
    const IA64: &str = "fd377a585a0000016922de3602010600210116000627fd52e001df00a05d0000048620e17dd2cb6529d9679d3370c1ff5d7a7d754a25c06988f1927d32ce625a9f0be39b0af2fa8ba50c09f994de4eb326e427b7baab2b68b029c65a8577a249fdb4f6e1075d70b40708e75aee486c24671cf2158f0443bed42b56b9e79decbc23c524d4de25a72ead77bc091fe62fbb40c0f70599d8afbc9a0b78cb8389bf80294c9e4b8664684e79ddcd7a6e3ed13d7b7e6452111dee3bf338e1d3cdbb000047441cb00001b801e0030000149395dc3e300d8b020000000001595a";
    const ARM: &str = "fd377a585a0000016922de360201070021011600a3f4a199e001df00905d00010482339d3fc1d5e3d7fe93ef82c72f87af13b6e7dd954c0f564b147bf6d955dcf6beddad80d7315bdafacc8e96ab6d9e71d47e6ff785da18c539f49678274ce4cac141ce1148370d1380d4c9f3164b46b7ca3d1ba2b51a5fde3d9bbbc46f6c3e75284f8180759b88591c46255d229f02737cc8803ef23ccbd6a7136cc41671330861c267bbcc24521fe10ed78f37000047441cb00001a801e00300008f9143df3e300d8b020000000001595a";
    const ARMTHUMB: &str = "fd377a585a0000016922de3602010800210116007646f768e001df00a05d0000048620e17dd2cb6529d9679d3370c47432775dda59b73758950056aeb99ccf6f7a8b2edddac5de232d897b1d284b2c084bf5fddc8be274272e4b8eba61d257cc64d948970f87c2d44b849eb82dc1f982b051508819f3ad695794cea8dbb13e80c2137e79f28d92061d5b60c7925a5c13eefd0431e5382e85fcfccc8009ee714a5d2ba800712070606982f5bd85efe04e190ea7a2933fff076d22db088385820047441cb00001b801e0030000149395dc3e300d8b020000000001595a";
    const SPARC: &str = "fd377a585a0000016922de360201090021011600d395aba3e001df00925d0000048620e17dd2cb6529d9679d4c35f7bcf8452b85fd9490532f61c46e3e171f7defd30c1bb65cefd644cfcd0378608415d1d4cc4b49f26fcd6cd782af877558bd3b456bb0d3818448c198de437532cd4cd44d8fddc967f44c89b1acc186f5a10674ceb495b130f87f880743b14aab93c439e45358cbb381b08897b696ad7f2a71c64ddde70ff5348c2414bb0d0fa30e2ace00000047441cb00001aa01e003000084308b923e300d8b020000000001595a";
    const ARM64: &str = "fd377a585a0000016922de3604c19901e0030a0021011600000000006ddf7d13e001df00915d0000048620e17fcb95e2df65f117cdb562704cd334d7baf0c219ec48a43ac877f2d7a7b88e9595c42c966da04f612979656f39e7a65d1ea717bc7393b156705f4757722a996dfe6cf2eea36c4b12e1ba53f3e66387a358ef3d993a9a3638b91fe0b9b35f344fc4813580766c2d9ce4a1e8ac18783e482738f9612b7361709d7c68a3bda414ec9fb5297f493c4c1552d62cda0000000047441cb00001b101e0030000dcc29afb3e300d8b020000000001595a";
    const MULTI: &str = "fd377a585a0000016922de3602c01d6421011600ec90343de0006300155d00341949ee8de917d0b51277c38bdcf60188e409d000000000004a7204dd02c01f6421011600e731fc70e0006300175d00341949ee8de917d0b51276e48698be39c2faa863521f0000002e6cce0b02c01e642101160042e2a0bbe0006300165d00341949ee8de917d0b4216fa178a19fb2e39dbc898000000000dc8ba0fa02c01d3c21011600e6145735e0003b00155d00341949ee8de917d0b51277c38bdcf600a95d84d80000000000734bc6f300042d642f642e642d3c0000f52bb2019be35140030000000001595a";

    fn text() -> Vec<u8> {
        TEXT.repeat(3)
    }

    fn check(fixture: &str, expected: &[u8]) -> XzFile {
        let data = hex(fixture);
        let f = XzFile::parse(&data).unwrap();
        assert_eq!(f.write_to_vec(), data);
        assert!(f.trailing.is_empty());
        assert_eq!(decode(&data).as_deref(), Some(expected));
        f
    }

    #[test]
    fn checks() {
        for (fx, c) in [
            (TEXT_NONE, CHECK_NONE),
            (TEXT_CRC32, CHECK_CRC32),
            (TEXT_CRC64, CHECK_CRC64),
            (TEXT_SHA256, CHECK_SHA256),
        ] {
            let f = check(fx, &text());
            assert_eq!(f.streams[0].check, c);
            assert_eq!(f.streams[0].blocks[0].check.len(), check_size(c));
        }
    }

    #[test]
    fn uncompressed_chunks_and_blocks() {
        let f = check(RANDOM, &lcg(200));
        assert_eq!(f.streams[0].blocks[0].data[0], 1);
        let f = check(MULTI, &TEXT.repeat(12));
        let s = &f.streams[0];
        assert!(s.blocks.len() > 1);
        assert!(s.blocks.iter().all(|b| b.header.compressed_size.is_some()));
        assert_eq!(s.index.records.len(), s.blocks.len());
    }

    #[test]
    fn filters() {
        let s = sample(10);
        for (fx, id) in [
            (DELTA, FILTER_DELTA),
            (X86, FILTER_X86),
            (POWERPC, FILTER_POWERPC),
            (IA64, FILTER_IA64),
            (ARM, FILTER_ARM),
            (ARMTHUMB, FILTER_ARMTHUMB),
            (SPARC, FILTER_SPARC),
            (ARM64, FILTER_ARM64),
        ] {
            let f = check(fx, &s);
            let b = &f.streams[0].blocks[0];
            assert_eq!(b.header.filters[0].id, id);
            let dict = lzma2_dict_size(b.header.filters[1].props[0]).unwrap();
            let (raw, used) = decode_lzma2(&b.data, dict).unwrap();
            assert_eq!(used, b.data.len());
            assert_ne!(raw, s, "filter {id} left the data as is");
        }
    }

    #[test]
    fn concatenated_padded_and_trailing() {
        let mut data = hex(TEXT_CRC32);
        data.extend_from_slice(&[0; 8]);
        data.extend_from_slice(&hex(TEXT_CRC64));
        data.extend_from_slice(&[0; 6]);
        let f = XzFile::parse(&data).unwrap();
        assert_eq!(f.streams.len(), 2);
        assert_eq!((f.streams[0].padding, f.streams[1].padding), (8, 4));
        assert_eq!(f.trailing, [0, 0]);
        assert_eq!(f.write_to_vec(), data);
        assert_eq!(decode(&data), Some(text().repeat(2)));
    }

    #[test]
    fn corruption_fails_cleanly() {
        let data = hex(X86);
        for n in 0..data.len() {
            assert_eq!(decode(&data[..n]), None);
        }
        for i in 0..data.len() {
            for b in 0..8 {
                let mut d = data.clone();
                d[i] ^= 1 << b;
                if let Some(f) = XzFile::parse(&d) {
                    assert_eq!(f.write_to_vec(), d);
                }
                // A flip anywhere is caught by some CRC or check.
                assert_eq!(decode(&d), None, "flip {i}.{b}");
            }
        }
    }

    #[test]
    fn hashes() {
        assert_eq!(crc64(b"123456789"), 0x995D_C9BB_DF19_39FA);
        assert_eq!(
            sha256(b"abc")[..8],
            [0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea]
        );
        let long = sha256(&[b'a'; 1000]);
        assert_eq!(long[..4], [0x41, 0xed, 0xec, 0xe4]);
    }
}

#[cfg(test)]
mod encode_tests {
    use super::*;
    use crate::format::lzma::liblzma::Options;

    fn lines() -> Vec<u8> {
        (0..40u32)
            .flat_map(|i| format!("line {i}: the quick brown fox {}\n", i * i % 97).into_bytes())
            .collect()
    }

    /// Low-entropy text with copies of itself.
    #[allow(clippy::many_single_char_names)]
    fn text(n: usize, seed: u32) -> Vec<u8> {
        let mut x = seed;
        let mut out = Vec::new();
        while out.len() < n {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let v = (x >> 16) as usize;
            if v.is_multiple_of(8) && out.len() > 64 {
                let s = (v >> 3) % (out.len() - 32);
                let e = (s + 8 + (v >> 5) % 40).min(out.len());
                out.extend_from_within(s..e);
            } else {
                out.push(97 + (v % 5) as u8);
            }
        }
        out.truncate(n);
        out
    }

    fn fnv(b: &[u8]) -> u64 {
        b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &c| {
            (h ^ u64::from(c)).wrapping_mul(0x100_0000_01b3)
        })
    }

    fn xz(data: &[u8], check: u8, level: u32, extreme: bool) -> Vec<u8> {
        encode(data, check, &Options::preset(level, extreme).unwrap()).unwrap()
    }

    /// Lengths and hashes of what Python's `lzma.compress` (liblzma
    /// 5.8) writes.
    #[test]
    fn encodes_like_liblzma() {
        for (data, check, level, extreme, len, hash) in [
            (lines(), CHECK_CRC64, 6, false, 268, 0x2436_a24e_25cf_3e38),
            (lines(), CHECK_CRC32, 9, false, 264, 0xe64e_a7a9_efd8_e605),
            (lines(), CHECK_NONE, 6, true, 260, 0x1003_645c_58a4_57ec),
            (lines(), CHECK_SHA256, 4, false, 300, 0x555f_7dbd_96a1_2f4d),
            (
                text(20_000, 1),
                CHECK_CRC64,
                6,
                false,
                3340,
                0xbc11_6a82_1a69_7cba,
            ),
            (
                text(20_000, 1),
                CHECK_NONE,
                6,
                true,
                3344,
                0x9e56_2591_8f1c_eb00,
            ),
            (Vec::new(), CHECK_CRC64, 6, false, 32, 0xdb73_b919_0427_dd96),
        ] {
            let s = xz(&data, check, level, extreme);
            assert_eq!((s.len(), fnv(&s)), (len, hash), "{check} {level} {extreme}");
            assert_eq!(decode(&s).unwrap(), data);
        }
    }

    /// Several LZMA2 chunks (the 64 KiB compressed limit), and stored
    /// chunks for data LZMA doesn't shrink.
    #[test]
    fn chunks_as_liblzma_cuts_them() {
        let s = xz(&text(1_200_000, 5), CHECK_CRC64, 6, false);
        assert_eq!((s.len(), fnv(&s)), (190_388, 0xf660_ea31_13f5_2a2e));
        let mut x = 1u32;
        let noise: Vec<u8> = (0..100_000)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (x >> 24) as u8
            })
            .collect();
        let s = xz(&noise, CHECK_CRC64, 6, false);
        assert_eq!((s.len(), fnv(&s)), (100_064, 0x5842_163f_d53f_86bc));
        assert_eq!(decode(&s).unwrap(), noise);
    }

    #[test]
    fn presets_from_the_dictionary() {
        let f = XzFile::parse(&xz(&lines(), CHECK_CRC64, 9, false)).unwrap();
        assert_eq!(preset_candidates(&f), vec![(9, false), (9, true)]);
        let f = XzFile::parse(&xz(&lines(), CHECK_CRC64, 6, false)).unwrap();
        assert_eq!(preset_candidates(&f)[0], (6, false));
        assert!(Options::preset(2, false).is_none());
        assert!(encode(b"x", 3, &Options::preset(6, false).unwrap()).is_none());
    }
}
