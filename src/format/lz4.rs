//! LZ4: the block format and the frame format around it (magic
//! `04 22 4D 18`) — what coreboot's CBFS holds when a stage or file is
//! LZ4-compressed. Decoding, and [`compress_frame_cbfstool`]: a port of
//! the LZ4 r131 library `cbfstool` carries (LZ4HC at its top level, 16,
//! through `LZ4F_compressFrame`), so its frames are re-made byte for
//! byte.

/// The frame magic, little-endian `0x184D2204`.
pub const FRAME_MAGIC: [u8; 4] = [0x04, 0x22, 0x4D, 0x18];

/// Decode one LZ4 block onto the end of `out`, which holds the
/// history matches may reach back into. `None` if the block is
/// malformed or `out` would grow past `limit`.
pub fn decode_block(block: &[u8], out: &mut Vec<u8>, limit: usize) -> Option<()> {
    let mut i = 0;
    let len_ext = |i: &mut usize, mut n: usize| -> Option<usize> {
        if n == 15 {
            loop {
                let b = *block.get(*i)?;
                *i += 1;
                n = n.checked_add(usize::from(b))?;
                if b != 255 {
                    break;
                }
            }
        }
        Some(n)
    };
    loop {
        let token = *block.get(i)?;
        i += 1;
        let lit = len_ext(&mut i, usize::from(token >> 4))?;
        let lits = block.get(i..i.checked_add(lit)?)?;
        if out.len() + lit > limit {
            return None;
        }
        out.extend_from_slice(lits);
        i += lit;
        if i == block.len() {
            return Some(());
        }
        let off = usize::from(u16::from_le_bytes([*block.get(i)?, *block.get(i + 1)?]));
        i += 2;
        let len = len_ext(&mut i, usize::from(token & 15))? + 4;
        if off == 0 || off > out.len() || out.len() + len > limit {
            return None;
        }
        let start = out.len() - off;
        if off >= len {
            out.extend_from_within(start..start + len);
        } else {
            for k in 0..len {
                out.push(out[start + k]);
            }
        }
    }
}

/// An LZ4 frame's header fields that matter for decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FrameInfo {
    /// Blocks may match into earlier blocks.
    pub linked: bool,
    pub block_checksum: bool,
    pub content_checksum: bool,
    /// The content size the header gives, if it gives one.
    pub content_size: Option<u64>,
    /// The `BD` byte's block maximum size code (4 to 7).
    pub block_size_id: u8,
}

/// Decode an LZ4 frame at the start of `data`: (header info, the
/// content, bytes consumed). Checksums are not verified. `None` if
/// malformed, or the content would pass `limit` bytes.
#[must_use]
pub fn decode_frame(data: &[u8], limit: usize) -> Option<(FrameInfo, Vec<u8>, usize)> {
    if data.get(..4)? != FRAME_MAGIC {
        return None;
    }
    let flg = *data.get(4)?;
    let bd = *data.get(5)?;
    if flg >> 6 != 1 || flg & 0x02 != 0 || bd & 0x8F != 0 || bd >> 4 < 4 {
        return None;
    }
    let mut i = 6;
    let content_size = if flg & 0x08 != 0 {
        let s = u64::from_le_bytes(data.get(6..14)?.try_into().ok()?);
        i += 8;
        Some(s)
    } else {
        None
    };
    if flg & 0x01 != 0 {
        i += 4; // dictionary ID
    }
    i += 1; // header checksum
    let info = FrameInfo {
        linked: flg & 0x20 == 0,
        block_checksum: flg & 0x10 != 0,
        content_checksum: flg & 0x04 != 0,
        content_size,
        block_size_id: bd >> 4,
    };
    let mut out = Vec::new();
    loop {
        let size = u32::from_le_bytes(data.get(i..i + 4)?.try_into().ok()?);
        i += 4;
        if size == 0 {
            break;
        }
        let n = (size & 0x7FFF_FFFF) as usize;
        let block = data.get(i..i.checked_add(n)?)?;
        i += n;
        if size & 0x8000_0000 != 0 {
            if out.len() + n > limit {
                return None;
            }
            out.extend_from_slice(block);
        } else if info.linked {
            decode_block(block, &mut out, limit)?;
        } else {
            // Independent blocks: no matches into earlier blocks.
            let mut piece = Vec::new();
            decode_block(block, &mut piece, limit.checked_sub(out.len())?)?;
            out.extend(piece);
        }
        if info.block_checksum {
            i += 4;
        }
    }
    if info.content_checksum {
        i += 4;
    }
    if i > data.len() || content_size.is_some_and(|s| s != out.len() as u64) {
        return None;
    }
    Some((info, out, i))
}

// ---------------------------------------------------------------------
// Compression: LZ4HC (lz4hc.c, r131) and the frame around it
// (lz4frame.c, r131)
// ---------------------------------------------------------------------

const MINMATCH: usize = 4;
const LASTLITERALS: usize = 5;
const MFLIMIT: usize = 12;
const ML_MASK: usize = 15;
const RUN_MASK: usize = 15;
const OPTIMAL_ML: usize = ML_MASK - 1 + MINMATCH;
const HASH_LOG: u32 = 15;
const MAX_DISTANCE: u32 = 65_535;
/// Indices are positions plus this, as the library's `base` sits 64 KiB
/// before the input.
const BASE: u32 = 1 << 16;

/// `LZ4HC_Data_Structure` for one independent block (`dictLimit` and
/// `lowLimit` both at the block's start).
struct Hc<'a> {
    src: &'a [u8],
    hash: Vec<u32>,
    chain: Vec<u16>,
    next_to_update: u32,
    attempts: u32,
}

// Positions within a block (at most 4 MiB) fit `u32`; lengths written
// as bytes are below 256.
#[allow(clippy::cast_possible_truncation)]
impl<'a> Hc<'a> {
    fn new(src: &'a [u8], attempts: u32) -> Self {
        Hc {
            src,
            hash: vec![0; 1 << HASH_LOG],
            chain: vec![0xFFFF; 1 << 16],
            next_to_update: BASE,
            attempts,
        }
    }

    fn read32(&self, pos: usize) -> u32 {
        u32::from_le_bytes(self.src[pos..pos + 4].try_into().expect("4 bytes"))
    }

    fn hash_at(&self, pos: usize) -> usize {
        (self.read32(pos).wrapping_mul(2_654_435_761) >> (32 - HASH_LOG)) as usize
    }

    /// `LZ4_count`: matching bytes at `a` and `b`, `a` stopping at `limit`.
    fn count(&self, mut a: usize, mut b: usize, limit: usize) -> usize {
        let start = a;
        while a < limit && self.src[a] == self.src[b] {
            a += 1;
            b += 1;
        }
        a - start
    }

    /// `LZ4HC_Insert`: chains up to `ip` (excluded). The library sets
    /// `nextToUpdate` to `ip` even when that moves it back, so positions
    /// can be inserted twice.
    fn insert(&mut self, ip: usize) {
        let target = ip as u32 + BASE;
        let mut idx = self.next_to_update;
        while idx < target {
            let h = self.hash_at((idx - BASE) as usize);
            let delta = idx.wrapping_sub(self.hash[h]).min(MAX_DISTANCE);
            self.chain[idx as usize & 0xFFFF] = delta as u16;
            self.hash[h] = idx;
            idx += 1;
        }
        self.next_to_update = target;
    }

    fn low_limit(ip: usize) -> u32 {
        let at = ip as u32 + BASE;
        if BASE + (1 << 16) > at {
            BASE
        } else {
            at - MAX_DISTANCE
        }
    }

    /// `LZ4HC_InsertAndFindBestMatch`: (length, match position).
    fn find_best(&mut self, ip: usize, limit: usize) -> (usize, usize) {
        let low = Self::low_limit(ip);
        self.insert(ip);
        let mut idx = self.hash[self.hash_at(ip)];
        let mut tries = self.attempts;
        let (mut ml, mut at) = (0, 0);
        while idx >= low && tries != 0 {
            tries -= 1;
            let m = (idx - BASE) as usize;
            if self.src[m + ml] == self.src[ip + ml] && self.read32(m) == self.read32(ip) {
                let l = self.count(ip + MINMATCH, m + MINMATCH, limit) + MINMATCH;
                if l > ml {
                    ml = l;
                    at = m;
                }
            }
            idx -= u32::from(self.chain[idx as usize & 0xFFFF]);
        }
        (ml, at)
    }

    /// `LZ4HC_InsertAndGetWiderMatch`: (length, match position, start);
    /// the length is `longest` and the positions `None` when nothing
    /// longer turns up.
    fn find_wider(
        &mut self,
        ip: usize,
        low_ip: usize,
        high: usize,
        mut longest: usize,
    ) -> (usize, Option<(usize, usize)>) {
        let low = Self::low_limit(ip);
        self.insert(ip);
        let mut idx = self.hash[self.hash_at(ip)];
        let mut tries = self.attempts;
        let delta = ip - low_ip;
        let mut found = None;
        while idx >= low && tries != 0 {
            tries -= 1;
            let m = (idx - BASE) as usize;
            if self.src[low_ip + longest] == self.src[m + longest - delta]
                && self.read32(m) == self.read32(ip)
            {
                let mut l = MINMATCH + self.count(ip + MINMATCH, m + MINMATCH, high);
                let mut back = 0;
                while ip - back > low_ip
                    && m - back > 0
                    && self.src[ip - back - 1] == self.src[m - back - 1]
                {
                    back += 1;
                }
                l += back;
                if l > longest {
                    longest = l;
                    found = Some((m - back, ip - back));
                }
            }
            idx -= u32::from(self.chain[idx as usize & 0xFFFF]);
        }
        (longest, found)
    }
}

/// Output for one block, failing (as `limitedOutput` does) when it
/// would pass `max` bytes.
struct BlockOut {
    out: Vec<u8>,
    max: usize,
}

// Positions within a block (at most 4 MiB) fit `u32`; lengths written
// as bytes are below 256.
#[allow(clippy::cast_possible_truncation)]
impl BlockOut {
    /// The literal-run or match-length extension bytes past 15.
    fn extend_len(&mut self, mut n: usize) {
        while n > 254 {
            self.out.push(255);
            n -= 255;
        }
        self.out.push(n as u8);
    }

    /// `LZ4HC_encodeSequence`: the literals from `anchor` to `ip`, then a
    /// match of `ml` at `at`; false when over the limit.
    fn sequence(
        &mut self,
        src: &[u8],
        anchor: &mut usize,
        ip: &mut usize,
        ml: usize,
        at: usize,
    ) -> bool {
        let lit = *ip - *anchor;
        let token = self.out.len();
        self.out.push(0);
        if self.out.len() + (lit >> 8) + lit + 2 + 1 + LASTLITERALS > self.max {
            return false;
        }
        if lit >= RUN_MASK {
            self.out[token] = (RUN_MASK << 4) as u8;
            self.extend_len(lit - RUN_MASK);
        } else {
            self.out[token] = (lit << 4) as u8;
        }
        self.out.extend_from_slice(&src[*anchor..*ip]);
        self.out
            .extend_from_slice(&((*ip - at) as u16).to_le_bytes());
        let mut len = ml - MINMATCH;
        if self.out.len() + (len >> 8) + 1 + LASTLITERALS > self.max {
            return false;
        }
        if len >= ML_MASK {
            self.out[token] += ML_MASK as u8;
            len -= ML_MASK;
            while len > 509 {
                self.out.extend_from_slice(&[255, 255]);
                len -= 510;
            }
            if len > 254 {
                len -= 255;
                self.out.push(255);
            }
            self.out.push(len as u8);
        } else {
            self.out[token] += len as u8;
        }
        *ip += ml;
        *anchor = *ip;
        true
    }
}

/// A match being weighed: its length, its source and where it starts.
#[derive(Clone, Copy)]
struct Cand {
    len: usize,
    at: usize,
    start: usize,
}

/// `LZ4_compress_HC_extStateHC` on `src` alone at compression level
/// `level` (0 meaning 9, above 16 meaning 16), into at most `max`
/// bytes: `None` when the block doesn't fit.
#[must_use]
#[allow(clippy::cast_possible_truncation, clippy::too_many_lines)]
pub fn compress_hc_block(src: &[u8], max: usize, level: u32) -> Option<Vec<u8>> {
    // The library's gotos, as states.
    enum Step {
        Search2,
        Search3,
    }
    let level = match level {
        0 => 9,
        l => l.min(16),
    };
    let mut hc = Hc::new(src, 1 << (level - 1));
    let mut o = BlockOut {
        out: Vec::with_capacity(src.len().min(max) + 16),
        max,
    };
    let iend = src.len();
    let mflimit = iend.saturating_sub(MFLIMIT);
    let matchlimit = iend.saturating_sub(LASTLITERALS);
    let mut ip = 1usize;
    let mut anchor = 0usize;
    while ip < mflimit {
        let (ml, at) = hc.find_best(ip, matchlimit);
        if ml == 0 {
            ip += 1;
            continue;
        }
        // c1 starts at `ip`; c0 is kept in case c2 skips too much.
        let mut c1 = Cand {
            len: ml,
            at,
            start: ip,
        };
        let mut c0 = c1;
        let mut c2 = c1;
        let mut c3 = c1;
        let mut step = Step::Search2;
        loop {
            match step {
                Step::Search2 => {
                    let ip = c1.start;
                    let ml2 = if ip + c1.len < mflimit {
                        let (l, f) = hc.find_wider(ip + c1.len - 2, ip + 1, matchlimit, c1.len);
                        if let Some((at, start)) = f {
                            c2 = Cand { len: l, at, start };
                        }
                        l
                    } else {
                        c1.len
                    };
                    if ml2 == c1.len {
                        if !o.sequence(src, &mut anchor, &mut c1.start, c1.len, c1.at) {
                            return None;
                        }
                        break;
                    }
                    if c0.start < c1.start && c2.start < c1.start + c0.len {
                        c1 = Cand {
                            start: c0.start,
                            at: c0.at,
                            len: c0.len,
                        };
                    }
                    if c2.start - c1.start < 3 {
                        c1 = c2;
                        continue;
                    }
                    step = Step::Search3;
                }
                Step::Search3 => {
                    let ip = c1.start;
                    if c2.start - ip < OPTIMAL_ML {
                        let mut new_ml = c1.len.min(OPTIMAL_ML);
                        if ip + new_ml > c2.start + c2.len - MINMATCH {
                            new_ml = c2.start - ip + c2.len - MINMATCH;
                        }
                        if new_ml > c2.start - ip {
                            let c = new_ml - (c2.start - ip);
                            c2.start += c;
                            c2.at += c;
                            c2.len -= c;
                        }
                    }
                    let ml3 = if c2.start + c2.len < mflimit {
                        let (l, f) =
                            hc.find_wider(c2.start + c2.len - 3, c2.start, matchlimit, c2.len);
                        if let Some((at, start)) = f {
                            c3 = Cand { len: l, at, start };
                        }
                        l
                    } else {
                        c2.len
                    };
                    if ml3 == c2.len {
                        if c2.start < ip + c1.len {
                            c1.len = c2.start - ip;
                        }
                        if !o.sequence(src, &mut anchor, &mut c1.start, c1.len, c1.at) {
                            return None;
                        }
                        if !o.sequence(src, &mut anchor, &mut c2.start, c2.len, c2.at) {
                            return None;
                        }
                        break;
                    }
                    if c3.start < ip + c1.len + 3 {
                        if c3.start >= ip + c1.len {
                            if c2.start < ip + c1.len {
                                let c = ip + c1.len - c2.start;
                                c2.start += c;
                                c2.at += c;
                                if c2.len < c + MINMATCH {
                                    c2 = c3;
                                } else {
                                    c2.len -= c;
                                }
                            }
                            if !o.sequence(src, &mut anchor, &mut c1.start, c1.len, c1.at) {
                                return None;
                            }
                            c1 = c3;
                            c0 = c2;
                            step = Step::Search2;
                            continue;
                        }
                        c2 = c3;
                        continue;
                    }
                    if c2.start < ip + c1.len {
                        if c2.start - ip < ML_MASK {
                            c1.len = c1.len.min(OPTIMAL_ML);
                            if ip + c1.len > c2.start + c2.len - MINMATCH {
                                c1.len = c2.start - ip + c2.len - MINMATCH;
                            }
                            if c1.len > c2.start - ip {
                                let c = c1.len - (c2.start - ip);
                                c2.start += c;
                                c2.at += c;
                                c2.len -= c;
                            }
                        } else {
                            c1.len = c2.start - ip;
                        }
                    }
                    if !o.sequence(src, &mut anchor, &mut c1.start, c1.len, c1.at) {
                        return None;
                    }
                    c1 = c2;
                    c2 = c3;
                }
            }
        }
        ip = anchor;
    }
    let last = iend - anchor;
    if o.out.len() + last + 1 + (last + 255 - RUN_MASK) / 255 > max {
        return None;
    }
    if last >= RUN_MASK {
        o.out.push((RUN_MASK << 4) as u8);
        o.extend_len(last - RUN_MASK);
    } else {
        o.out.push((last << 4) as u8);
    }
    o.out.extend_from_slice(&src[anchor..]);
    Some(o.out)
}

/// XXH32 with seed 0 (the frame header's checksum).
#[allow(clippy::cast_possible_truncation)]
fn xxh32(data: &[u8]) -> u32 {
    const P1: u32 = 2_654_435_761;
    const P2: u32 = 2_246_822_519;
    const P3: u32 = 3_266_489_917;
    const P4: u32 = 668_265_263;
    const P5: u32 = 374_761_393;
    let word = |c: &[u8]| u32::from_le_bytes(c.try_into().expect("4 bytes"));
    let round = |acc: u32, w: u32| {
        acc.wrapping_add(w.wrapping_mul(P2))
            .rotate_left(13)
            .wrapping_mul(P1)
    };
    let mut rest = data;
    let mut h = if data.len() >= 16 {
        let mut v = [P1.wrapping_add(P2), P2, 0, 0u32.wrapping_sub(P1)];
        while rest.len() >= 16 {
            for (k, vk) in v.iter_mut().enumerate() {
                *vk = round(*vk, word(&rest[k * 4..k * 4 + 4]));
            }
            rest = &rest[16..];
        }
        v[0].rotate_left(1)
            .wrapping_add(v[1].rotate_left(7))
            .wrapping_add(v[2].rotate_left(12))
            .wrapping_add(v[3].rotate_left(18))
    } else {
        P5
    };
    h = h.wrapping_add(data.len() as u32);
    while rest.len() >= 4 {
        h = h
            .wrapping_add(word(&rest[..4]).wrapping_mul(P3))
            .rotate_left(17)
            .wrapping_mul(P4);
        rest = &rest[4..];
    }
    for &b in rest {
        h = h
            .wrapping_add(u32::from(b).wrapping_mul(P5))
            .rotate_left(11)
            .wrapping_mul(P1);
    }
    h ^= h >> 15;
    h = h.wrapping_mul(P2);
    h ^= h >> 13;
    h = h.wrapping_mul(P3);
    h ^ (h >> 16)
}

/// The frame `cbfstool` writes for `data` (`LZ4F_compressFrame` at level
/// 20, which LZ4HC takes as 16; blocks of 4 MiB at most, the block size
/// shrunk to fit the input; independent blocks; no checksums or
/// content size). Blocks that don't shrink are stored.
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub fn compress_frame_cbfstool(data: &[u8]) -> Vec<u8> {
    let mut id = 4u8;
    let mut block = 64usize << 10;
    while id < 7 && data.len() > block {
        id += 1;
        block <<= 2;
    }
    let mut out = FRAME_MAGIC.to_vec();
    let desc = [0x60, id << 4];
    out.extend_from_slice(&desc);
    out.push((xxh32(&desc) >> 8) as u8);
    for chunk in data.chunks(block) {
        if let Some(b) = compress_hc_block(chunk, chunk.len() - 1, 20) {
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(&b);
        } else {
            out.extend_from_slice(&(chunk.len() as u32 | 0x8000_0000).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&[0; 4]);
    out
}

#[cfg(test)]
#[allow(clippy::many_single_char_names, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn lcg(n: usize) -> Vec<u8> {
        let mut x = 1u32;
        let mut out = Vec::new();
        while out.len() < n {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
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

    /// Lengths and FNV-1a hashes of the frames the LZ4 r131 library
    /// writes at cbfstool's settings.
    #[test]
    fn compresses_like_cbfstool() {
        let runs: Vec<u8> = (0..2000usize)
            .flat_map(|i| std::iter::repeat_n((i % 7) as u8, i * 37 % 300 + 1))
            .collect();
        let mut x = 7u32;
        let noise: Vec<u8> = (0..5000)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                (x >> 16) as u8
            })
            .collect();
        for (data, len, hash) in [
            (lcg(20_000), 4979, 0x983a_6ce7_0112_ea42),
            // 256 KiB blocks, two of them.
            (lcg(300_000), 70_561, 0x70fe_2d1d_8a89_9ca5),
            // Long runs: matches past 15 + 255 bytes, chains to self.
            (runs, 4804, 0xe1d6_60df_900b_6070),
            // Doesn't shrink: a stored block.
            (noise, 5015, 0x1127_dbf4_985b_33c5),
        ] {
            let f = compress_frame_cbfstool(&data);
            assert_eq!((f.len(), fnv(&f)), (len, hash));
            let (_, d, n) = decode_frame(&f, 1 << 20).unwrap();
            assert_eq!((d, n), (data, f.len()));
        }
        // Tiny inputs: literals only, or stored.
        for data in [&b""[..], b"a", b"abcabcabcabcabcabc"] {
            let f = compress_frame_cbfstool(data);
            assert_eq!(decode_frame(&f, 100).unwrap().1, data);
        }
    }

    #[test]
    fn block_with_overlapping_match() {
        // "abc" then a match of 9 at offset 3, then literals "xyz".
        let block = [0x35, b'a', b'b', b'c', 3, 0, 0x30, b'x', b'y', b'z'];
        let mut out = Vec::new();
        decode_block(&block, &mut out, 100).unwrap();
        assert_eq!(out, b"abcabcabcabcxyz");
        assert!(decode_block(&block, &mut Vec::new(), 10).is_none());
        assert!(decode_block(&[0x10, b'a', 5, 0], &mut Vec::new(), 100).is_none());
    }

    #[test]
    fn frame_with_stored_and_compressed_blocks() {
        // `lz4 -BD`-style: independent blocks, content size, no checksums.
        let mut f = FRAME_MAGIC.to_vec();
        f.extend([0x68, 0x70]);
        f.extend(15u64.to_le_bytes());
        f.push(0); // header checksum, not checked
        let block = [0x35, b'a', b'b', b'c', 3, 0, 0x30, b'x', b'y', b'z'];
        f.extend(u32::try_from(block.len()).unwrap().to_le_bytes());
        f.extend(block);
        f.extend(0u32.to_le_bytes());
        let (info, out, n) = decode_frame(&f, 1 << 20).unwrap();
        assert_eq!((out.as_slice(), n), (&b"abcabcabcabcxyz"[..], f.len()));
        assert!(!info.linked);
        assert_eq!(info.content_size, Some(15));
        // A stored block, then a wrong content size.
        let mut g = f.clone();
        g[6] = 16;
        assert!(decode_frame(&g, 1 << 20).is_none());
        let mut s = FRAME_MAGIC.to_vec();
        s.extend([0x60, 0x70, 0]);
        s.extend(0x8000_0002u32.to_le_bytes());
        s.extend(b"hi");
        s.extend(0u32.to_le_bytes());
        assert_eq!(decode_frame(&s, 100).unwrap().1, b"hi");
    }
}
