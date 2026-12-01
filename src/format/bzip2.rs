//! bzip2 streams: a decompressor, and a compressor that reproduces
//! reference bzip2 1.0.x (`bzip2 -1` … `-9`, libbz2's
//! `BZ2_bzCompress` with work factor 30) byte for byte.
//!
//! [`decompress`] decodes one or more concatenated streams, checking
//! every block CRC and the stream CRC. [`compress`] is a faithful
//! port of libbz2's encoder: the initial run-length coding and the
//! block-full rule of `bzlib.c`, the block sort of `blocksort.c`
//! (main sort, and the fallback sort it switches to once the work
//! budget runs out), and the MTF / Huffman back end of `compress.c`
//! and `huffman.c`. The encoder is deterministic, so a stream made
//! by `bzip2` or Python's `bz2` module is reproduced exactly from its
//! payload and the level in its `BZh<level>` header.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::needless_range_loop,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::too_many_arguments
)]

/// Largest output [`decompress`] will produce.
const MAX_OUTPUT: usize = 1 << 30;

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const END_MAGIC: u64 = 0x1772_4538_5090;

const N_GROUPS: usize = 6;
const G_SIZE: usize = 50;
const N_ITERS: usize = 4;
const MAX_ALPHA_SIZE: usize = 258;
const MAX_SELECTORS: usize = 2 + 900_000 / G_SIZE;
const RUNA: u16 = 0;
const RUNB: u16 = 1;

const N_RADIX: i32 = 2;
const N_QSORT: i32 = 12;
const N_SHELL: i32 = 18;
const N_OVERSHOOT: usize = (N_RADIX + N_QSORT + N_SHELL + 2) as usize;

/// The CRC-32 bzip2 uses: polynomial `0x04C11DB7`, MSB first.
const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = (i as u32) << 24;
        let mut k = 0;
        while k < 8 {
            c = if c & 0x8000_0000 != 0 {
                (c << 1) ^ 0x04C1_1DB7
            } else {
                c << 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

#[inline]
fn crc_update(crc: u32, b: u8) -> u32 {
    (crc << 8) ^ CRC_TABLE[usize::from((crc >> 24) as u8 ^ b)]
}

/// `BZ2_rNums`, the table driving "randomised" blocks (written by
/// bzip2 before 0.9.5, still accepted by every decoder).
const RNUMS: [u16; 512] = [
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491, 741, 242, 949,
    214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436, 278, 496, 867, 210, 399, 680,
    480, 51, 878, 465, 811, 169, 869, 675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807,
    591, 733, 623, 150, 238, 59, 379, 684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476,
    693, 425, 174, 647, 73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874,
    474, 882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604, 958, 533,
    221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485, 911, 276, 98, 553, 163,
    354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186, 263, 647, 537, 686, 600, 224, 469, 68,
    770, 919, 190, 373, 294, 822, 808, 206, 184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715,
    67, 618, 276, 204, 918, 873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940,
    652, 934, 970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99, 820,
    908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623, 680, 81, 927, 626,
    789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250, 170, 774, 972, 275, 999, 639, 495,
    78, 352, 126, 857, 956, 358, 619, 580, 124, 737, 594, 701, 612, 669, 112, 134, 694, 363, 992,
    809, 743, 168, 974, 944, 375, 748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511,
    655, 814, 334, 249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268,
    926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700, 946, 670, 656,
    610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502, 894, 679, 243, 440, 680, 879,
    194, 572, 640, 724, 926, 56, 204, 700, 707, 151, 457, 449, 797, 195, 791, 558, 945, 679, 297,
    59, 87, 824, 713, 663, 412, 693, 342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329,
    343, 97, 430, 751, 497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430,
    305, 170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827, 150, 790,
    288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524, 462, 293,
    465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758, 745, 193, 768, 550, 608, 933, 378, 286,
    215, 979, 792, 961, 61, 688, 793, 644, 986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645,
    210, 389, 550, 919, 135, 780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713,
    857, 265, 203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
];

// ---------------------------------------------------------------------
// Decompression
// ---------------------------------------------------------------------

/// Decompress a whole `.bz2` file: one stream, or several
/// concatenated ones. Returns the payload and the number of input
/// bytes the streams occupy (the last stream padded to a byte).
///
/// `None` when the first stream is malformed, fails a CRC check or
/// would decode to more than 1 GiB. Data after the last valid stream
/// that does not decode as a further stream is left unconsumed (as
/// `bzip2` ignores trailing garbage).
#[must_use]
pub fn decompress(data: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut dec = Decoder::default();
    let mut pos = dec.stream(data, &mut out)?;
    while data.len() - pos >= 4 && data[pos..].starts_with(b"BZh") {
        let keep = out.len();
        let Some(n) = dec.stream(&data[pos..], &mut out) else {
            out.truncate(keep);
            break;
        };
        pos += n;
    }
    Some((out, pos))
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    live: u32,
}

impl BitReader<'_> {
    #[inline]
    fn bits(&mut self, n: u32) -> Option<u32> {
        while self.live < n {
            let b = *self.data.get(self.pos)?;
            self.pos += 1;
            self.buf = (self.buf << 8) | u64::from(b);
            self.live += 8;
        }
        self.live -= n;
        Some(((self.buf >> self.live) & ((1u64 << n) - 1)) as u32)
    }

    #[inline]
    fn bit(&mut self) -> Option<bool> {
        Some(self.bits(1)? != 0)
    }
}

/// Canonical Huffman decoding tables, as `BZ2_hbCreateDecodeTables`.
struct DecodeTable {
    limit: [i32; 22],
    base: [i32; 22],
    perm: [u16; MAX_ALPHA_SIZE],
    min_len: u32,
}

impl DecodeTable {
    fn new(lens: &[u8]) -> Self {
        let min_len = u32::from(*lens.iter().min().unwrap_or(&1));
        let max_len = u32::from(*lens.iter().max().unwrap_or(&1));
        let mut t = DecodeTable {
            limit: [0; 22],
            base: [0; 22],
            perm: [0; MAX_ALPHA_SIZE],
            min_len,
        };
        let mut pp = 0;
        for i in min_len..=max_len {
            for (j, &l) in lens.iter().enumerate() {
                if u32::from(l) == i {
                    t.perm[pp] = j as u16;
                    pp += 1;
                }
            }
        }
        for &l in lens {
            t.base[usize::from(l) + 1] += 1;
        }
        for i in 1..22 {
            t.base[i] += t.base[i - 1];
        }
        let mut vec = 0i32;
        for i in min_len as usize..=max_len as usize {
            vec += t.base[i + 1] - t.base[i];
            t.limit[i] = vec - 1;
            vec <<= 1;
        }
        // Past the longest code nothing matches (an incomplete code's
        // unused words), so decoding runs out at 20 bits and fails.
        for i in max_len as usize + 1..22 {
            t.limit[i] = -1;
        }
        for i in min_len as usize + 1..=max_len as usize {
            t.base[i] = ((t.limit[i - 1] + 1) << 1) - t.base[i];
        }
        t
    }

    #[inline]
    fn decode(&self, r: &mut BitReader<'_>) -> Option<u16> {
        let mut n = self.min_len as usize;
        let mut v = r.bits(self.min_len)? as i32;
        while v > self.limit[n] {
            n += 1;
            if n > 20 {
                return None;
            }
            v = (v << 1) | r.bits(1)? as i32;
        }
        let idx = v - self.base[n];
        if !(0..MAX_ALPHA_SIZE as i32).contains(&idx) {
            return None;
        }
        Some(self.perm[idx as usize])
    }
}

#[derive(Default)]
struct Decoder {
    tt: Vec<u32>,
    syms: Vec<u8>,
}

impl Decoder {
    /// Decode one stream starting at `data[0]`; the bytes it took.
    fn stream(&mut self, data: &[u8], out: &mut Vec<u8>) -> Option<usize> {
        if data.len() < 4 || &data[..3] != b"BZh" || !(b'1'..=b'9').contains(&data[3]) {
            return None;
        }
        let block_max = 100_000 * usize::from(data[3] - b'0');
        let mut r = BitReader {
            data,
            pos: 4,
            buf: 0,
            live: 0,
        };
        let mut combined = 0u32;
        loop {
            let magic = (u64::from(r.bits(24)?) << 24) | u64::from(r.bits(24)?);
            let crc = r.bits(32)?;
            if magic == END_MAGIC {
                return (crc == combined).then_some(r.pos);
            }
            if magic != BLOCK_MAGIC {
                return None;
            }
            let got = self.block(&mut r, block_max, out)?;
            if got != crc {
                return None;
            }
            combined = combined.rotate_left(1) ^ crc;
        }
    }

    /// Decode one block (after its CRC) and append it; its CRC.
    fn block(&mut self, r: &mut BitReader<'_>, block_max: usize, out: &mut Vec<u8>) -> Option<u32> {
        let randomised = r.bit()?;
        let orig_ptr = r.bits(24)? as usize;

        // Symbol map.
        let in_use16 = r.bits(16)?;
        let mut seq_to_unseq = [0u8; 256];
        let mut n_in_use = 0usize;
        for i in 0..16 {
            if in_use16 & (0x8000 >> i) != 0 {
                for j in 0..16 {
                    if r.bit()? {
                        seq_to_unseq[n_in_use] = (i * 16 + j) as u8;
                        n_in_use += 1;
                    }
                }
            }
        }
        if n_in_use == 0 {
            return None;
        }
        let alpha = n_in_use + 2;

        // Selectors.
        let n_groups = r.bits(3)? as usize;
        if !(2..=N_GROUPS).contains(&n_groups) {
            return None;
        }
        let mut n_sel = r.bits(15)? as usize;
        if n_sel < 1 {
            return None;
        }
        let mut selectors = Vec::with_capacity(n_sel.min(MAX_SELECTORS));
        let mut pos: [u8; N_GROUPS] = [0, 1, 2, 3, 4, 5];
        for i in 0..n_sel {
            let mut j = 0usize;
            while r.bit()? {
                j += 1;
                if j >= n_groups {
                    return None;
                }
            }
            if i < MAX_SELECTORS {
                let v = pos[j];
                pos.copy_within(0..j, 1);
                pos[0] = v;
                selectors.push(v);
            }
        }
        n_sel = n_sel.min(MAX_SELECTORS);

        // Coding tables.
        let mut tables = Vec::with_capacity(n_groups);
        let mut lens = [0u8; MAX_ALPHA_SIZE];
        for _ in 0..n_groups {
            let mut curr = r.bits(5)? as i32;
            for l in lens.iter_mut().take(alpha) {
                loop {
                    if !(1..=20).contains(&curr) {
                        return None;
                    }
                    if !r.bit()? {
                        break;
                    }
                    if r.bit()? {
                        curr -= 1;
                    } else {
                        curr += 1;
                    }
                }
                *l = curr as u8;
            }
            tables.push(DecodeTable::new(&lens[..alpha]));
        }

        // MTF values and RUNA/RUNB runs.
        let eob = (n_in_use + 1) as u16;
        let mut yy = [0u8; 256];
        for (i, y) in yy.iter_mut().enumerate() {
            *y = i as u8;
        }
        let mut unzftab = [0usize; 256];
        let tt = &mut self.tt;
        tt.clear();
        let mut group_no = 0usize;
        let mut group_left = 0usize;
        let mut table = &tables[0];
        let mut next_sym = || -> Option<u16> {
            if group_left == 0 {
                if group_no >= n_sel {
                    return None;
                }
                table = &tables[usize::from(selectors[group_no])];
                group_no += 1;
                group_left = G_SIZE;
            }
            group_left -= 1;
            table.decode(r)
        };
        let mut sym = next_sym()?;
        loop {
            if sym == eob {
                break;
            }
            if sym <= RUNB {
                let mut es = 0usize;
                let mut n = 1usize;
                while sym <= RUNB {
                    if n >= 2 * 1024 * 1024 {
                        return None;
                    }
                    es += (usize::from(sym) + 1) * n;
                    n *= 2;
                    sym = next_sym()?;
                }
                let uc = seq_to_unseq[usize::from(yy[0])];
                if tt.len() + es > block_max {
                    return None;
                }
                unzftab[usize::from(uc)] += es;
                tt.resize(tt.len() + es, u32::from(uc));
            } else {
                if tt.len() >= block_max {
                    return None;
                }
                let nn = usize::from(sym - 1);
                if nn >= n_in_use {
                    return None;
                }
                let v = yy[nn];
                yy.copy_within(0..nn, 1);
                yy[0] = v;
                let uc = seq_to_unseq[usize::from(v)];
                unzftab[usize::from(uc)] += 1;
                tt.push(u32::from(uc));
                sym = next_sym()?;
            }
        }
        let nblock = tt.len();
        if orig_ptr >= nblock {
            return None;
        }

        // Inverse BWT.
        let mut cftab = [0usize; 256];
        let mut sum = 0;
        for (c, &f) in cftab.iter_mut().zip(unzftab.iter()) {
            *c = sum;
            sum += f;
        }
        for i in 0..nblock {
            let uc = (tt[i] & 0xFF) as usize;
            tt[cftab[uc]] |= (i as u32) << 8;
            cftab[uc] += 1;
        }
        let syms = &mut self.syms;
        syms.clear();
        syms.reserve(nblock);
        let mut tpos = tt[orig_ptr] >> 8;
        let (mut r_to_go, mut r_tpos) = (0u16, 0usize);
        for _ in 0..nblock {
            tpos = tt[tpos as usize];
            let mut b = tpos as u8;
            tpos >>= 8;
            if randomised {
                if r_to_go == 0 {
                    r_to_go = RNUMS[r_tpos];
                    r_tpos = (r_tpos + 1) & 511;
                }
                r_to_go -= 1;
                if r_to_go == 1 {
                    b ^= 1;
                }
            }
            syms.push(b);
        }

        // Undo the initial run-length coding.
        let mut crc = 0xFFFF_FFFFu32;
        let mut i = 0;
        let n = syms.len();
        while i < n {
            let c = syms[i];
            let mut run = 1usize;
            i += 1;
            while run < 4 && i < n && syms[i] == c {
                run += 1;
                i += 1;
            }
            if run == 4 {
                run += usize::from(*syms.get(i)?);
                i += 1;
            }
            if out.len() + run > MAX_OUTPUT {
                return None;
            }
            for _ in 0..run {
                crc = crc_update(crc, c);
            }
            out.resize(out.len() + run, c);
        }
        Some(!crc)
    }
}

// ---------------------------------------------------------------------
// Compression
// ---------------------------------------------------------------------

/// The stream `bzip2 -<level>` writes for `data`: libbz2 with
/// `blockSize100k = level` and work factor 30, fed through
/// `BZ_RUN` and finished with `BZ_FINISH` as the `bzip2` tool and
/// Python's `bz2` do. Levels outside `1..=9` are clamped.
#[must_use]
pub fn compress(data: &[u8], level: u8) -> Vec<u8> {
    let level = level.clamp(1, 9);
    let mut e = Encoder::new(usize::from(level));
    e.w.put(8, u32::from(b'B'));
    e.w.put(8, u32::from(b'Z'));
    e.w.put(8, u32::from(b'h'));
    e.w.put(8, u32::from(b'0' + level));
    for &b in data {
        e.add_char(u32::from(b));
        // In BZ_RUN mode a full block is compressed at once, with the
        // pending run carried over to the next block.
        if e.block.len() >= e.nblock_max {
            e.compress_block();
        }
    }
    e.flush_rl();
    if !e.block.is_empty() {
        e.compress_block();
    }
    put_u48(&mut e.w, END_MAGIC);
    e.w.put(16, e.combined_crc >> 16);
    e.w.put(16, e.combined_crc & 0xFFFF);
    e.w.finish()
}

fn put_u48(w: &mut BitWriter, v: u64) {
    w.put(24, (v >> 24) as u32);
    w.put(24, (v & 0xFF_FFFF) as u32);
}

struct BitWriter {
    out: Vec<u8>,
    buf: u64,
    live: u32,
}

impl BitWriter {
    #[inline]
    fn put(&mut self, n: u32, v: u32) {
        self.buf = (self.buf << n) | u64::from(v);
        self.live += n;
        while self.live >= 8 {
            self.live -= 8;
            self.out.push((self.buf >> self.live) as u8);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.live > 0 {
            self.out.push((self.buf << (8 - self.live)) as u8);
        }
        self.out
    }
}

struct Encoder {
    nblock_max: usize,
    /// The block after the initial RLE; `N_OVERSHOOT` bytes are
    /// appended while sorting.
    block: Vec<u8>,
    in_use: [bool; 256],
    block_crc: u32,
    combined_crc: u32,
    state_ch: u32,
    state_len: u32,
    ptr: Vec<u32>,
    quadrant: Vec<u16>,
    ftab: Vec<i32>,
    eclass: Vec<u32>,
    bhtab: Vec<u32>,
    mtfv: Vec<u16>,
    w: BitWriter,
}

impl Encoder {
    fn new(level: usize) -> Self {
        let n = 100_000 * level;
        Encoder {
            nblock_max: n - 19,
            block: Vec::with_capacity(n + N_OVERSHOOT),
            in_use: [false; 256],
            block_crc: 0xFFFF_FFFF,
            combined_crc: 0,
            state_ch: 256,
            state_len: 0,
            ptr: Vec::new(),
            quadrant: Vec::new(),
            ftab: Vec::new(),
            eclass: Vec::new(),
            bhtab: Vec::new(),
            mtfv: Vec::new(),
            w: BitWriter {
                out: Vec::new(),
                buf: 0,
                live: 0,
            },
        }
    }

    /// `add_pair_to_block`.
    fn add_pair(&mut self) {
        let ch = self.state_ch as u8;
        for _ in 0..self.state_len {
            self.block_crc = crc_update(self.block_crc, ch);
        }
        self.in_use[usize::from(ch)] = true;
        if self.state_len <= 3 {
            for _ in 0..self.state_len {
                self.block.push(ch);
            }
        } else {
            self.in_use[(self.state_len - 4) as usize] = true;
            self.block.extend_from_slice(&[ch; 4]);
            self.block.push((self.state_len - 4) as u8);
        }
    }

    /// `ADD_CHAR_TO_BLOCK`.
    fn add_char(&mut self, c: u32) {
        if c != self.state_ch && self.state_len == 1 {
            let ch = self.state_ch as u8;
            self.block_crc = crc_update(self.block_crc, ch);
            self.in_use[usize::from(ch)] = true;
            self.block.push(ch);
            self.state_ch = c;
        } else if c != self.state_ch || self.state_len == 255 {
            if self.state_ch < 256 {
                self.add_pair();
            }
            self.state_ch = c;
            self.state_len = 1;
        } else {
            self.state_len += 1;
        }
    }

    fn flush_rl(&mut self) {
        if self.state_ch < 256 {
            self.add_pair();
        }
        self.state_ch = 256;
        self.state_len = 0;
    }

    /// `BZ2_compressBlock` for a non-empty block, then
    /// `prepare_new_block`.
    fn compress_block(&mut self) {
        let crc = !self.block_crc;
        self.combined_crc = self.combined_crc.rotate_left(1) ^ crc;
        let orig_ptr = self.block_sort();
        put_u48(&mut self.w, BLOCK_MAGIC);
        self.w.put(16, crc >> 16);
        self.w.put(16, crc & 0xFFFF);
        self.w.put(1, 0);
        self.w.put(24, orig_ptr as u32);
        let (n_in_use, n_mtf, freq) = self.generate_mtf_values();
        self.send_mtf_values(n_in_use, n_mtf, &freq);

        self.block.clear();
        self.block_crc = 0xFFFF_FFFF;
        self.in_use = [false; 256];
    }

    /// `BZ2_blockSort`: fills `ptr` with the sorted rotations and
    /// returns `origPtr`.
    fn block_sort(&mut self) -> usize {
        let nblock = self.block.len();
        self.ptr.clear();
        self.ptr.resize(nblock, 0);
        if nblock < 10000 {
            self.fallback_sort();
        } else {
            self.block.resize(nblock + N_OVERSHOOT, 0);
            self.quadrant.clear();
            self.quadrant.resize(nblock + N_OVERSHOOT, 0);
            self.ftab.clear();
            self.ftab.resize(65537, 0);
            let mut budget = nblock as i32 * ((30 - 1) / 3);
            main_sort(
                &mut self.ptr,
                &mut self.block,
                &mut self.quadrant,
                &mut self.ftab,
                nblock,
                &mut budget,
            );
            self.block.truncate(nblock);
            if budget < 0 {
                self.fallback_sort();
            }
        }
        self.ptr.iter().position(|&p| p == 0).unwrap_or(0)
    }

    fn fallback_sort(&mut self) {
        let nblock = self.block.len();
        self.eclass.clear();
        self.eclass.resize(nblock, 0);
        self.bhtab.clear();
        self.bhtab.resize(nblock / 32 + 4, 0);
        fallback_sort(
            &mut self.ptr,
            &mut self.eclass,
            &mut self.bhtab,
            &self.block,
        );
    }

    /// `generateMTFValues`: the MTF / RUNA-RUNB values into `mtfv`;
    /// returns `nInUse`, `nMTF` and the symbol frequencies.
    fn generate_mtf_values(&mut self) -> (usize, usize, [i32; MAX_ALPHA_SIZE]) {
        let nblock = self.block.len();
        let mut unseq_to_seq = [0u8; 256];
        let mut n_in_use = 0usize;
        for i in 0..256 {
            if self.in_use[i] {
                unseq_to_seq[i] = n_in_use as u8;
                n_in_use += 1;
            }
        }
        let eob = (n_in_use + 1) as u16;
        let mut freq = [0i32; MAX_ALPHA_SIZE];
        let mtfv = &mut self.mtfv;
        mtfv.clear();
        mtfv.reserve(nblock + 1);
        let mut yy = [0u8; 256];
        for (i, y) in yy.iter_mut().enumerate().take(n_in_use) {
            *y = i as u8;
        }
        let mut z_pend = 0usize;
        let mut flush_run = |z_pend: &mut usize, mtfv: &mut Vec<u16>| {
            if *z_pend > 0 {
                let mut z = *z_pend - 1;
                loop {
                    let s = if z & 1 != 0 { RUNB } else { RUNA };
                    mtfv.push(s);
                    freq[usize::from(s)] += 1;
                    if z < 2 {
                        break;
                    }
                    z = (z - 2) / 2;
                }
                *z_pend = 0;
            }
        };
        let mut sym_freq = [0i32; MAX_ALPHA_SIZE];
        for i in 0..nblock {
            let p = self.ptr[i] as usize;
            let j = if p == 0 { nblock - 1 } else { p - 1 };
            let ll_i = unseq_to_seq[usize::from(self.block[j])];
            if yy[0] == ll_i {
                z_pend += 1;
            } else {
                flush_run(&mut z_pend, mtfv);
                let mut rtmp = yy[1];
                yy[1] = yy[0];
                let mut jj = 1usize;
                while ll_i != rtmp {
                    jj += 1;
                    std::mem::swap(&mut rtmp, &mut yy[jj]);
                }
                yy[0] = rtmp;
                mtfv.push((jj + 1) as u16);
                sym_freq[jj + 1] += 1;
            }
        }
        flush_run(&mut z_pend, mtfv);
        mtfv.push(eob);
        sym_freq[usize::from(eob)] += 1;
        for (f, s) in freq.iter_mut().zip(sym_freq.iter()) {
            *f += s;
        }
        (n_in_use, mtfv.len(), freq)
    }

    /// `sendMTFValues`.
    fn send_mtf_values(&mut self, n_in_use: usize, n_mtf: usize, mtf_freq: &[i32; MAX_ALPHA_SIZE]) {
        const LESSER_ICOST: u8 = 0;
        const GREATER_ICOST: u8 = 15;
        let mtfv = &self.mtfv;
        let alpha = n_in_use + 2;
        let mut len = [[GREATER_ICOST; MAX_ALPHA_SIZE]; N_GROUPS];
        let mut code = [[0u32; MAX_ALPHA_SIZE]; N_GROUPS];
        let mut rfreq = [[0i32; MAX_ALPHA_SIZE]; N_GROUPS];

        let n_groups = match n_mtf {
            0..200 => 2,
            200..600 => 3,
            600..1200 => 4,
            1200..2400 => 5,
            _ => 6,
        };

        // Initial coding tables.
        {
            let mut n_part = n_groups;
            let mut rem_f = n_mtf as i32;
            let mut gs = 0i32;
            while n_part > 0 {
                let t_freq = rem_f / n_part as i32;
                let mut ge = gs - 1;
                let mut a_freq = 0;
                while a_freq < t_freq && ge < alpha as i32 - 1 {
                    ge += 1;
                    a_freq += mtf_freq[ge as usize];
                }
                if ge > gs && n_part != n_groups && n_part != 1 && (n_groups - n_part) % 2 == 1 {
                    a_freq -= mtf_freq[ge as usize];
                    ge -= 1;
                }
                for v in 0..alpha {
                    len[n_part - 1][v] = if (v as i32) >= gs && (v as i32) <= ge {
                        LESSER_ICOST
                    } else {
                        GREATER_ICOST
                    };
                }
                n_part -= 1;
                gs = ge + 1;
                rem_f -= a_freq;
            }
        }

        // Refine the tables.
        let mut selectors: Vec<u8> = Vec::with_capacity(n_mtf.div_ceil(G_SIZE));
        for _ in 0..N_ITERS {
            for row in rfreq.iter_mut().take(n_groups) {
                row[..alpha].fill(0);
            }
            selectors.clear();
            for group in mtfv.chunks(G_SIZE) {
                let mut cost = [0u32; N_GROUPS];
                for &v in group {
                    for t in 0..n_groups {
                        cost[t] += u32::from(len[t][usize::from(v)]);
                    }
                }
                let mut bc = 999_999_999u32;
                let mut bt = 0usize;
                for (t, &c) in cost.iter().enumerate().take(n_groups) {
                    if c < bc {
                        bc = c;
                        bt = t;
                    }
                }
                selectors.push(bt as u8);
                for &v in group {
                    rfreq[bt][usize::from(v)] += 1;
                }
            }
            for t in 0..n_groups {
                make_code_lengths(&mut len[t], &rfreq[t], alpha, 17);
            }
        }

        // Selector MTF.
        let mut selector_mtf = Vec::with_capacity(selectors.len());
        let mut pos: [u8; N_GROUPS] = [0, 1, 2, 3, 4, 5];
        for &s in &selectors {
            let j = pos.iter().position(|&p| p == s).unwrap_or(0);
            pos.copy_within(0..j, 1);
            pos[0] = s;
            selector_mtf.push(j);
        }

        // Assign codes.
        for t in 0..n_groups {
            let lens = &len[t][..alpha];
            let min_len = lens.iter().copied().min().unwrap_or(1);
            let max_len = lens.iter().copied().max().unwrap_or(1);
            let mut vec = 0u32;
            for n in min_len..=max_len {
                for i in 0..alpha {
                    if lens[i] == n {
                        code[t][i] = vec;
                        vec += 1;
                    }
                }
                vec <<= 1;
            }
        }

        let w = &mut self.w;
        // Mapping table.
        let mut in_use16 = [false; 16];
        for (i, u) in in_use16.iter_mut().enumerate() {
            *u = self.in_use[i * 16..i * 16 + 16].iter().any(|&b| b);
        }
        for &u in &in_use16 {
            w.put(1, u32::from(u));
        }
        for (i, &u) in in_use16.iter().enumerate() {
            if u {
                for j in 0..16 {
                    w.put(1, u32::from(self.in_use[i * 16 + j]));
                }
            }
        }

        // Selectors.
        w.put(3, n_groups as u32);
        w.put(15, selectors.len() as u32);
        for &m in &selector_mtf {
            for _ in 0..m {
                w.put(1, 1);
            }
            w.put(1, 0);
        }

        // Coding tables.
        for row in len.iter().take(n_groups) {
            let mut curr = row[0];
            w.put(5, u32::from(curr));
            for &l in &row[..alpha] {
                while curr < l {
                    w.put(2, 2);
                    curr += 1;
                }
                while curr > l {
                    w.put(2, 3);
                    curr -= 1;
                }
                w.put(1, 0);
            }
        }

        // The data.
        for (group, &sel) in mtfv.chunks(G_SIZE).zip(selectors.iter()) {
            let l = &len[usize::from(sel)];
            let c = &code[usize::from(sel)];
            for &v in group {
                w.put(u32::from(l[usize::from(v)]), c[usize::from(v)]);
            }
        }
    }
}

/// `BZ2_hbMakeCodeLengths`.
fn make_code_lengths(len: &mut [u8; MAX_ALPHA_SIZE], freq: &[i32], alpha: usize, max_len: i32) {
    let mut heap = [0usize; MAX_ALPHA_SIZE + 2];
    let mut weight = [0i32; MAX_ALPHA_SIZE * 2];
    let mut parent = [0i32; MAX_ALPHA_SIZE * 2];

    for i in 0..alpha {
        weight[i + 1] = (if freq[i] == 0 { 1 } else { freq[i] }) << 8;
    }

    let upheap = |heap: &mut [usize], weight: &[i32], z: usize| {
        let mut zz = z;
        let tmp = heap[zz];
        while weight[tmp] < weight[heap[zz >> 1]] {
            heap[zz] = heap[zz >> 1];
            zz >>= 1;
        }
        heap[zz] = tmp;
    };
    let downheap = |heap: &mut [usize], weight: &[i32], n_heap: usize, z: usize| {
        let mut zz = z;
        let tmp = heap[zz];
        loop {
            let mut yy = zz << 1;
            if yy > n_heap {
                break;
            }
            if yy < n_heap && weight[heap[yy + 1]] < weight[heap[yy]] {
                yy += 1;
            }
            if weight[tmp] < weight[heap[yy]] {
                break;
            }
            heap[zz] = heap[yy];
            zz = yy;
        }
        heap[zz] = tmp;
    };

    loop {
        let mut n_nodes = alpha;
        let mut n_heap = 0usize;
        heap[0] = 0;
        weight[0] = 0;
        parent[0] = -2;
        for i in 1..=alpha {
            parent[i] = -1;
            n_heap += 1;
            heap[n_heap] = i;
            upheap(&mut heap, &weight, n_heap);
        }
        while n_heap > 1 {
            let n1 = heap[1];
            heap[1] = heap[n_heap];
            n_heap -= 1;
            downheap(&mut heap, &weight, n_heap, 1);
            let n2 = heap[1];
            heap[1] = heap[n_heap];
            n_heap -= 1;
            downheap(&mut heap, &weight, n_heap, 1);
            n_nodes += 1;
            parent[n1] = n_nodes as i32;
            parent[n2] = n_nodes as i32;
            let (w1, w2) = (weight[n1], weight[n2]);
            weight[n_nodes] = ((w1 & !0xFF) + (w2 & !0xFF)) | (1 + (w1 & 0xFF).max(w2 & 0xFF));
            parent[n_nodes] = -1;
            n_heap += 1;
            heap[n_heap] = n_nodes;
            upheap(&mut heap, &weight, n_heap);
        }

        let mut too_long = false;
        for i in 1..=alpha {
            let mut j = 0;
            let mut k = i;
            while parent[k] >= 0 {
                k = parent[k] as usize;
                j += 1;
            }
            len[i - 1] = j as u8;
            if j > max_len {
                too_long = true;
            }
        }
        if !too_long {
            break;
        }
        for w in weight.iter_mut().skip(1).take(alpha) {
            let j = 1 + ((*w >> 8) / 2);
            *w = j << 8;
        }
    }
}

// ---------------------------------------------------------------------
// Block sorting (blocksort.c)
// ---------------------------------------------------------------------

/// `fallbackSimpleSort`.
fn fallback_simple_sort(fmap: &mut [u32], eclass: &[u32], lo: i32, hi: i32) {
    if lo == hi {
        return;
    }
    if hi - lo > 3 {
        let mut i = hi - 4;
        while i >= lo {
            let tmp = fmap[i as usize];
            let ec_tmp = eclass[tmp as usize];
            let mut j = i + 4;
            while j <= hi && ec_tmp > eclass[fmap[j as usize] as usize] {
                fmap[(j - 4) as usize] = fmap[j as usize];
                j += 4;
            }
            fmap[(j - 4) as usize] = tmp;
            i -= 1;
        }
    }
    let mut i = hi - 1;
    while i >= lo {
        let tmp = fmap[i as usize];
        let ec_tmp = eclass[tmp as usize];
        let mut j = i + 1;
        while j <= hi && ec_tmp > eclass[fmap[j as usize] as usize] {
            fmap[(j - 1) as usize] = fmap[j as usize];
            j += 1;
        }
        fmap[(j - 1) as usize] = tmp;
        i -= 1;
    }
}

/// `fallbackQSort3`.
fn fallback_qsort3(fmap: &mut [u32], eclass: &[u32], lo_st: i32, hi_st: i32) {
    const SMALL_THRESH: i32 = 10;
    const STACK_SIZE: usize = 100;
    let mut stack_lo = [0i32; STACK_SIZE];
    let mut stack_hi = [0i32; STACK_SIZE];
    let mut sp = 0usize;
    let mut r: u32 = 0;

    stack_lo[sp] = lo_st;
    stack_hi[sp] = hi_st;
    sp += 1;

    while sp > 0 {
        sp -= 1;
        let lo = stack_lo[sp];
        let hi = stack_hi[sp];
        if hi - lo < SMALL_THRESH {
            fallback_simple_sort(fmap, eclass, lo, hi);
            continue;
        }

        r = ((r * 7621) + 1) % 32768;
        let med = i64::from(match r % 3 {
            0 => eclass[fmap[lo as usize] as usize],
            1 => eclass[fmap[((lo + hi) >> 1) as usize] as usize],
            _ => eclass[fmap[hi as usize] as usize],
        });

        let (mut un_lo, mut lt_lo) = (lo, lo);
        let (mut un_hi, mut gt_hi) = (hi, hi);
        loop {
            while un_lo <= un_hi {
                let n = i64::from(eclass[fmap[un_lo as usize] as usize]) - med;
                if n == 0 {
                    fmap.swap(un_lo as usize, lt_lo as usize);
                    lt_lo += 1;
                    un_lo += 1;
                    continue;
                }
                if n > 0 {
                    break;
                }
                un_lo += 1;
            }
            while un_lo <= un_hi {
                let n = i64::from(eclass[fmap[un_hi as usize] as usize]) - med;
                if n == 0 {
                    fmap.swap(un_hi as usize, gt_hi as usize);
                    gt_hi -= 1;
                    un_hi -= 1;
                    continue;
                }
                if n < 0 {
                    break;
                }
                un_hi -= 1;
            }
            if un_lo > un_hi {
                break;
            }
            fmap.swap(un_lo as usize, un_hi as usize);
            un_lo += 1;
            un_hi -= 1;
        }

        if gt_hi < lt_lo {
            continue;
        }

        let n = (lt_lo - lo).min(un_lo - lt_lo);
        vswap(fmap, lo, un_lo - n, n);
        let m = (hi - gt_hi).min(gt_hi - un_hi);
        vswap(fmap, un_lo, hi - m + 1, m);

        let n = lo + un_lo - lt_lo - 1;
        let m = hi - (gt_hi - un_hi) + 1;

        if n - lo > hi - m {
            stack_lo[sp] = lo;
            stack_hi[sp] = n;
            sp += 1;
            stack_lo[sp] = m;
            stack_hi[sp] = hi;
            sp += 1;
        } else {
            stack_lo[sp] = m;
            stack_hi[sp] = hi;
            sp += 1;
            stack_lo[sp] = lo;
            stack_hi[sp] = n;
            sp += 1;
        }
    }
}

#[inline]
fn vswap(a: &mut [u32], p1: i32, p2: i32, n: i32) {
    for i in 0..n {
        a.swap((p1 + i) as usize, (p2 + i) as usize);
    }
}

/// `fallbackSort`: an exponential radix sort for repetitive blocks.
fn fallback_sort(fmap: &mut [u32], eclass: &mut [u32], bhtab: &mut [u32], block: &[u8]) {
    let nblock = block.len() as i32;
    let set_bh = |b: &mut [u32], z: i32| b[(z >> 5) as usize] |= 1 << (z & 31);
    let clear_bh = |b: &mut [u32], z: i32| b[(z >> 5) as usize] &= !(1 << (z & 31));
    let isset_bh = |b: &[u32], z: i32| b[(z >> 5) as usize] & (1 << (z & 31)) != 0;
    let word_bh = |b: &[u32], z: i32| b[(z >> 5) as usize];
    let unaligned_bh = |z: i32| z & 0x1F != 0;

    let mut ftab = [0i32; 257];
    for &b in block {
        ftab[usize::from(b)] += 1;
    }
    for i in 1..257 {
        ftab[i] += ftab[i - 1];
    }
    for (i, &b) in block.iter().enumerate() {
        let j = usize::from(b);
        let k = ftab[j] - 1;
        ftab[j] = k;
        fmap[k as usize] = i as u32;
    }

    bhtab.fill(0);
    for &f in ftab.iter().take(256) {
        set_bh(bhtab, f);
    }
    for i in 0..32 {
        set_bh(bhtab, nblock + 2 * i);
        clear_bh(bhtab, nblock + 2 * i + 1);
    }

    let mut h = 1i32;
    loop {
        let mut j = 0i32;
        for i in 0..nblock {
            if isset_bh(bhtab, i) {
                j = i;
            }
            let mut k = fmap[i as usize] as i32 - h;
            if k < 0 {
                k += nblock;
            }
            eclass[k as usize] = j as u32;
        }

        let mut n_not_done = 0i32;
        let mut r = -1i32;
        loop {
            let mut k = r + 1;
            while isset_bh(bhtab, k) && unaligned_bh(k) {
                k += 1;
            }
            if isset_bh(bhtab, k) {
                while word_bh(bhtab, k) == 0xFFFF_FFFF {
                    k += 32;
                }
                while isset_bh(bhtab, k) {
                    k += 1;
                }
            }
            let l = k - 1;
            if l >= nblock {
                break;
            }
            while !isset_bh(bhtab, k) && unaligned_bh(k) {
                k += 1;
            }
            if !isset_bh(bhtab, k) {
                while word_bh(bhtab, k) == 0 {
                    k += 32;
                }
                while !isset_bh(bhtab, k) {
                    k += 1;
                }
            }
            r = k - 1;
            if r >= nblock {
                break;
            }

            if r > l {
                n_not_done += r - l + 1;
                fallback_qsort3(fmap, eclass, l, r);
                let mut cc = -1i64;
                for i in l..=r {
                    let cc1 = i64::from(eclass[fmap[i as usize] as usize]);
                    if cc != cc1 {
                        set_bh(bhtab, i);
                        cc = cc1;
                    }
                }
            }
        }

        h *= 2;
        if h > nblock || n_not_done == 0 {
            break;
        }
    }
}

/// `mainGtU`.
#[inline]
fn main_gtu(
    mut i1: usize,
    mut i2: usize,
    block: &[u8],
    quadrant: &[u16],
    nblock: usize,
    budget: &mut i32,
) -> bool {
    for _ in 0..12 {
        let (c1, c2) = (block[i1], block[i2]);
        if c1 != c2 {
            return c1 > c2;
        }
        i1 += 1;
        i2 += 1;
    }
    let mut k = nblock as i32 + 8;
    loop {
        for _ in 0..8 {
            let (c1, c2) = (block[i1], block[i2]);
            if c1 != c2 {
                return c1 > c2;
            }
            let (s1, s2) = (quadrant[i1], quadrant[i2]);
            if s1 != s2 {
                return s1 > s2;
            }
            i1 += 1;
            i2 += 1;
        }
        if i1 >= nblock {
            i1 -= nblock;
        }
        if i2 >= nblock {
            i2 -= nblock;
        }
        k -= 8;
        *budget -= 1;
        if k < 0 {
            return false;
        }
    }
}

const INCS: [i32; 14] = [
    1, 4, 13, 40, 121, 364, 1093, 3280, 9841, 29524, 88573, 265_720, 797_161, 2_391_484,
];

/// `mainSimpleSort`: a shell sort on `ptr[lo..=hi]` from depth `d`.
fn main_simple_sort(
    ptr: &mut [u32],
    block: &[u8],
    quadrant: &[u16],
    nblock: usize,
    lo: i32,
    hi: i32,
    d: i32,
    budget: &mut i32,
) {
    let big_n = hi - lo + 1;
    if big_n < 2 {
        return;
    }
    let mut hp = 0usize;
    while INCS[hp] < big_n {
        hp += 1;
    }
    let d = d as usize;
    for &h in INCS[..hp].iter().rev() {
        let mut i = lo + h;
        'run: loop {
            for _ in 0..3 {
                if i > hi {
                    break 'run;
                }
                let v = ptr[i as usize];
                let mut j = i;
                while main_gtu(
                    ptr[(j - h) as usize] as usize + d,
                    v as usize + d,
                    block,
                    quadrant,
                    nblock,
                    budget,
                ) {
                    ptr[j as usize] = ptr[(j - h) as usize];
                    j -= h;
                    if j < lo + h {
                        break;
                    }
                }
                ptr[j as usize] = v;
                i += 1;
            }
            if *budget < 0 {
                return;
            }
        }
    }
}

#[inline]
fn mmed3(mut a: u8, mut b: u8, c: u8) -> u8 {
    if a > b {
        std::mem::swap(&mut a, &mut b);
    }
    if b > c {
        b = c;
        if a > b {
            b = a;
        }
    }
    b
}

/// `mainQSort3`: three-way radix quicksort of `ptr[lo..=hi]`.
fn main_qsort3(
    ptr: &mut [u32],
    block: &[u8],
    quadrant: &[u16],
    nblock: usize,
    lo_st: i32,
    hi_st: i32,
    d_st: i32,
    budget: &mut i32,
) {
    const SMALL_THRESH: i32 = 20;
    const DEPTH_THRESH: i32 = N_RADIX + N_QSORT;
    const STACK_SIZE: usize = 100;
    let mut stack_lo = [0i32; STACK_SIZE];
    let mut stack_hi = [0i32; STACK_SIZE];
    let mut stack_d = [0i32; STACK_SIZE];
    let mut sp = 0usize;
    macro_rules! push {
        ($l:expr, $h:expr, $d:expr) => {
            stack_lo[sp] = $l;
            stack_hi[sp] = $h;
            stack_d[sp] = $d;
            sp += 1;
        };
    }
    push!(lo_st, hi_st, d_st);

    while sp > 0 {
        sp -= 1;
        let (lo, hi, d) = (stack_lo[sp], stack_hi[sp], stack_d[sp]);
        if hi - lo < SMALL_THRESH || d > DEPTH_THRESH {
            main_simple_sort(ptr, block, quadrant, nblock, lo, hi, d, budget);
            if *budget < 0 {
                return;
            }
            continue;
        }
        let du = d as usize;
        let at = |p: &[u32], i: i32| block[p[i as usize] as usize + du];
        let med = i32::from(mmed3(at(ptr, lo), at(ptr, hi), at(ptr, (lo + hi) >> 1)));

        let (mut un_lo, mut lt_lo) = (lo, lo);
        let (mut un_hi, mut gt_hi) = (hi, hi);
        loop {
            while un_lo <= un_hi {
                let n = i32::from(at(ptr, un_lo)) - med;
                if n == 0 {
                    ptr.swap(un_lo as usize, lt_lo as usize);
                    lt_lo += 1;
                    un_lo += 1;
                    continue;
                }
                if n > 0 {
                    break;
                }
                un_lo += 1;
            }
            while un_lo <= un_hi {
                let n = i32::from(at(ptr, un_hi)) - med;
                if n == 0 {
                    ptr.swap(un_hi as usize, gt_hi as usize);
                    gt_hi -= 1;
                    un_hi -= 1;
                    continue;
                }
                if n < 0 {
                    break;
                }
                un_hi -= 1;
            }
            if un_lo > un_hi {
                break;
            }
            ptr.swap(un_lo as usize, un_hi as usize);
            un_lo += 1;
            un_hi -= 1;
        }

        if gt_hi < lt_lo {
            push!(lo, hi, d + 1);
            continue;
        }

        let n = (lt_lo - lo).min(un_lo - lt_lo);
        vswap(ptr, lo, un_lo - n, n);
        let m = (hi - gt_hi).min(gt_hi - un_hi);
        vswap(ptr, un_lo, hi - m + 1, m);

        let n = lo + un_lo - lt_lo - 1;
        let m = hi - (gt_hi - un_hi) + 1;

        let mut next = [(lo, n, d), (m, hi, d), (n + 1, m - 1, d + 1)];
        let size = |x: (i32, i32, i32)| x.1 - x.0;
        if size(next[0]) < size(next[1]) {
            next.swap(0, 1);
        }
        if size(next[1]) < size(next[2]) {
            next.swap(1, 2);
        }
        if size(next[0]) < size(next[1]) {
            next.swap(0, 1);
        }
        for (l, h, dd) in next {
            push!(l, h, dd);
        }
    }
}

/// `mainSort`. `block` holds `nblock` bytes plus `N_OVERSHOOT` spare;
/// on return `budget < 0` means the sort was abandoned.
fn main_sort(
    ptr: &mut [u32],
    block: &mut [u8],
    quadrant: &mut [u16],
    ftab: &mut [i32],
    nblock: usize,
    budget: &mut i32,
) {
    const SETMASK: i32 = 1 << 21;
    const CLEARMASK: i32 = !SETMASK;

    // Two-byte frequency table.
    ftab.fill(0);
    let mut j = usize::from(block[0]) << 8;
    for i in (0..nblock).rev() {
        quadrant[i] = 0;
        j = (j >> 8) | (usize::from(block[i]) << 8);
        ftab[j] += 1;
    }
    for i in 0..N_OVERSHOOT {
        block[nblock + i] = block[i];
        quadrant[nblock + i] = 0;
    }

    // Initial radix sort.
    for i in 1..=65536 {
        ftab[i] += ftab[i - 1];
    }
    let mut s = usize::from(block[0]) << 8;
    for i in (0..nblock).rev() {
        s = (s >> 8) | (usize::from(block[i]) << 8);
        let j = ftab[s] - 1;
        ftab[s] = j;
        ptr[j as usize] = i as u32;
    }

    // Running order, smallest big bucket first.
    let bigfreq = |ftab: &[i32], b: usize| ftab[(b + 1) << 8] - ftab[b << 8];
    let mut running_order = [0usize; 256];
    for (i, r) in running_order.iter_mut().enumerate() {
        *r = i;
    }
    {
        let mut h = 1usize;
        while h <= 256 {
            h = 3 * h + 1;
        }
        loop {
            h /= 3;
            for i in h..=255 {
                let vv = running_order[i];
                let mut j = i;
                while bigfreq(ftab, running_order[j - h]) > bigfreq(ftab, vv) {
                    running_order[j] = running_order[j - h];
                    j -= h;
                    if j < h {
                        break;
                    }
                }
                running_order[j] = vv;
            }
            if h == 1 {
                break;
            }
        }
    }

    let mut big_done = [false; 256];
    let mut copy_start = [0i32; 256];
    let mut copy_end = [0i32; 256];

    for i in 0..=255usize {
        let ss = running_order[i];

        // Step 1: sort the unsorted small buckets [ss, j].
        for j in 0..=255usize {
            if j != ss {
                let sb = (ss << 8) + j;
                if ftab[sb] & SETMASK == 0 {
                    let lo = ftab[sb] & CLEARMASK;
                    let hi = (ftab[sb + 1] & CLEARMASK) - 1;
                    if hi > lo {
                        main_qsort3(ptr, block, quadrant, nblock, lo, hi, N_RADIX, budget);
                        if *budget < 0 {
                            return;
                        }
                    }
                }
                ftab[sb] |= SETMASK;
            }
        }

        // Step 2: synthesise the small buckets [t, ss].
        for j in 0..=255usize {
            copy_start[j] = ftab[(j << 8) + ss] & CLEARMASK;
            copy_end[j] = (ftab[(j << 8) + ss + 1] & CLEARMASK) - 1;
        }
        let mut j = ftab[ss << 8] & CLEARMASK;
        while j < copy_start[ss] {
            let mut k = ptr[j as usize] as i32 - 1;
            if k < 0 {
                k += nblock as i32;
            }
            let c1 = usize::from(block[k as usize]);
            if !big_done[c1] {
                ptr[copy_start[c1] as usize] = k as u32;
                copy_start[c1] += 1;
            }
            j += 1;
        }
        let mut j = (ftab[(ss + 1) << 8] & CLEARMASK) - 1;
        while j > copy_end[ss] {
            let mut k = ptr[j as usize] as i32 - 1;
            if k < 0 {
                k += nblock as i32;
            }
            let c1 = usize::from(block[k as usize]);
            if !big_done[c1] {
                ptr[copy_end[c1] as usize] = k as u32;
                copy_end[c1] -= 1;
            }
            j -= 1;
        }
        for j in 0..=255usize {
            ftab[(j << 8) + ss] |= SETMASK;
        }

        // Step 3: record the quadrant values.
        big_done[ss] = true;
        if i < 255 {
            let bb_start = (ftab[ss << 8] & CLEARMASK) as usize;
            let bb_size = (ftab[(ss + 1) << 8] & CLEARMASK) as usize - bb_start;
            let mut shifts = 0;
            while (bb_size >> shifts) > 65534 {
                shifts += 1;
            }
            for j in (0..bb_size).rev() {
                let a2update = ptr[bb_start + j] as usize;
                let q = (j >> shifts) as u16;
                quadrant[a2update] = q;
                if a2update < N_OVERSHOOT {
                    quadrant[a2update + nblock] = q;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small deterministic generator for test inputs.
    fn lcg(n: usize, seed: u32, modulo: u32) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                ((x >> 16) % modulo) as u8
            })
            .collect()
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    fn round_trip(data: &[u8], level: u8) -> Vec<u8> {
        let z = compress(data, level);
        let (out, used) = decompress(&z).expect("decodes");
        assert_eq!(used, z.len());
        assert_eq!(out, data);
        z
    }

    #[test]
    fn empty_stream() {
        // python3 -c "import bz2; print(bz2.compress(b'', 9).hex())"
        let z = round_trip(b"", 9);
        assert_eq!(z, b"BZh9\x17\x72\x45\x38\x50\x90\x00\x00\x00\x00");
    }

    #[test]
    fn small_streams_match_bzip2() {
        // python3 -c "import bz2; print(bz2.compress(b'a', 9).hex())"
        let z = round_trip(b"a", 9);
        assert_eq!(z, hex(EXPECT_A));
        // bz2.compress(b'hello hello hello hello\n', 1)
        let z = round_trip(b"hello hello hello hello\n", 1);
        assert_eq!(z, hex(EXPECT_HELLO));
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const EXPECT_A: &str =
        "425a683931415926535919939b6b00000001002000200021184682ee48a70a120332736d60";
    const EXPECT_HELLO: &str = "425a68313141592653596f4f10f3000005d100001040000244a00030c002a834710dad870f1772453850906f4f10f3";

    /// Expected (length, CRC-32) of `bz2.compress(input, level)`.
    #[test]
    fn larger_streams_match_bzip2() {
        for &(name, level, len, crc) in EXPECT_LARGE {
            let data = large_input(name);
            let z = round_trip(&data, level);
            assert_eq!((z.len(), crc32_ieee(&z)), (len, crc), "{name} at -{level}");
        }
    }

    fn large_input(name: &str) -> Vec<u8> {
        match name {
            "random" => lcg(150_000, 1, 256),
            "text" => lcg(120_000, 7, 16)
                .iter()
                .map(|b| b"etaoin shrdlu\n.,"[usize::from(*b)])
                .collect(),
            "runs" => {
                let mut v = Vec::new();
                for n in [1usize, 3, 4, 5, 255, 256, 259, 260, 1000, 70_000] {
                    v.extend(std::iter::repeat_n(b'x', n));
                    v.push(b'y');
                }
                v
            }
            "repetitive" => b"abcabd".iter().copied().cycle().take(250_000).collect(),
            "boundary" => lcg(100_000 - 19, 3, 256),
            _ => unreachable!(),
        }
    }

    const EXPECT_LARGE: &[(&str, u8, usize, u32)] = &[
        ("random", 1, 151_197, 0xF62E_5F33),
        ("random", 9, 150_519, 0x5ADE_9576),
        ("text", 1, 61_212, 0x8EE2_7E86),
        ("text", 9, 61_126, 0x5992_FCF7),
        ("runs", 1, 67, 0xE269_E80E),
        ("runs", 9, 67, 0x40E6_9120),
        ("repetitive", 1, 127, 0xCCCD_CAB1),
        ("repetitive", 9, 54, 0x2411_150A),
        ("boundary", 1, 100_679, 0x4637_8EB7),
    ];

    #[test]
    fn rejects_corruption() {
        let data = lcg(5000, 9, 7);
        let mut z = compress(&data, 9);
        assert!(decompress(&z).is_some());
        let mid = z.len() / 2;
        z[mid] ^= 0x10;
        assert!(decompress(&z).is_none());
        assert!(decompress(&z[..10]).is_none());
        assert!(decompress(b"BZh0").is_none());
        assert!(decompress(b"").is_none());
    }

    /// Every single-bit flip and every truncation of a small stream
    /// decodes to the payload or fails cleanly; none panics.
    #[test]
    fn corrupt_streams_never_panic() {
        let mut data = lcg(600, 11, 5);
        data.extend_from_slice(&[b'r'; 40]);
        let z = compress(&data, 3);
        for i in 0..z.len() {
            assert!(decompress(&z[..i]).is_none());
            for bit in 0..8 {
                let mut c = z.clone();
                c[i] ^= 1 << bit;
                if let Some((out, _)) = decompress(&c) {
                    assert_eq!(out, data);
                }
            }
        }
    }

    #[test]
    fn concatenated_streams_and_trailing_data() {
        let mut z = compress(b"first ", 9);
        let first = z.len();
        z.extend(compress(b"second", 1));
        let total = z.len();
        z.extend_from_slice(b"BZh9 trailing junk");
        let (out, used) = decompress(&z).unwrap();
        assert_eq!(out, b"first second");
        assert_eq!(used, total);
        assert!(used > first);
    }

    #[test]
    fn round_trips() {
        for level in [1, 2, 9] {
            round_trip(&lcg(250_000, 5, 4), level);
            round_trip(&vec![7u8; 300_000], level);
        }
    }
}
