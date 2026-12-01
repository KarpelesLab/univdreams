//! EFI 1.1 and Tiano compression, as EDK2's BaseTools write them.
//!
//! Both are the same LZ77 + Huffman scheme (LHA's `-lh5-` family,
//! by way of `ar002`): a suffix tree finds matches in a sliding
//! window, and every block of up to 16 KiB of symbols carries its
//! own Huffman tables. [`Version::Efi`] is `EfiCompress` (8 KiB
//! window, 4-bit position-table size, 2-byte buffered positions);
//! [`Version::Tiano`] is `TianoCompress` (512 KiB window, 5-bit
//! position-table size, 4-byte buffered positions, and a length-3
//! match farther than 2 KiB back is sent as a literal instead).
//!
//! A stream is a little-endian `u32` compressed size (counting the
//! NUL byte the compressors append after the bits), a `u32`
//! original size, then the bit stream.
//!
//! [`compress`] reproduces the compressors byte for byte, quirks
//! included, starting from the state of a fresh process (the C keeps
//! its state in globals); [`decompress`] follows EDK2's
//! `Decompress.c`. [`lh5_encode`] is the same encoder as ar002 has it
//! for LHA's raw `-lh5-` streams, giving up on data it can't pack.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::many_single_char_names,
    clippy::similar_names
)]

/// Which algorithm: EFI 1.1 (position-table size in 4 bits) or Tiano
/// (5 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// `EfiCompress` / `EfiDecompress`.
    Efi,
    /// `TianoCompress` / `TianoDecompress`.
    Tiano,
}

impl Version {
    fn pbit(self) -> u32 {
        match self {
            Version::Efi => 4,
            Version::Tiano => 5,
        }
    }
}

/// Size of the Char&Length alphabet: 256 literals plus match lengths
/// 3..=256.
const NC: usize = 0xFF + MAXMATCH as usize + 2 - THRESHOLD as usize;
const CBIT: u32 = 9;
/// Size of the exTra (code-length) alphabet.
const NT: usize = 16 + 3;
const TBIT: u32 = 5;
/// Largest position alphabet a 5-bit size field can describe.
const MAXNP: usize = 31;
const NPT: usize = MAXNP;
const MAXMATCH: i32 = 256;
const THRESHOLD: i32 = 3;
/// Largest output a stream may declare.
const MAX_OUTPUT: u32 = 1 << 30;

// ---------------------------------------------------------------------
// Decompression (Decompress.c)
// ---------------------------------------------------------------------

/// Decompress a stream (8-byte compressed-size / original-size header,
/// then the bits) with `version`'s position-table width.
///
/// Returns the original bytes, or `None` when the stream is malformed:
/// short, a bad Huffman table, a match reaching before the start, or a
/// declared size over 1 GiB.
#[must_use]
pub fn decompress(data: &[u8], version: Version) -> Option<Vec<u8>> {
    let header = data.get(..8)?;
    let comp_size = u32::from_le_bytes(header[..4].try_into().ok()?);
    let orig_size = u32::from_le_bytes(header[4..].try_into().ok()?);
    let end = 8usize.checked_add(comp_size as usize)?;
    let src = data.get(8..end)?;
    if orig_size > MAX_OUTPUT {
        return None;
    }
    if orig_size == 0 {
        return Some(Vec::new());
    }
    let mut d = Decoder {
        src,
        in_pos: 0,
        bit_count: 0,
        bit_buf: 0,
        sub_bit_buf: 0,
        block_size: 0,
        left: [0; 2 * NC - 1],
        right: [0; 2 * NC - 1],
        c_len: [0; NC],
        pt_len: [0; NPT],
        c_table: [0; 4096],
        pt_table: [0; 256],
        pbit: version.pbit() as u16,
    };
    d.fill_buf(32);
    d.decode(orig_size as usize)
}

/// Where `MakeTable` is about to store: a table slot or a tree link.
#[derive(Clone, Copy)]
enum Slot {
    Table(usize),
    Left(usize),
    Right(usize),
}

struct Decoder<'a> {
    src: &'a [u8],
    in_pos: usize,
    bit_count: u16,
    bit_buf: u32,
    sub_bit_buf: u32,
    block_size: u16,
    left: [u16; 2 * NC - 1],
    right: [u16; 2 * NC - 1],
    c_len: [u8; NC],
    pt_len: [u8; NPT],
    c_table: [u16; 4096],
    pt_table: [u16; 256],
    pbit: u16,
}

fn shl64(x: u64, n: u32) -> u64 {
    x.checked_shl(n).unwrap_or(0)
}

impl Decoder<'_> {
    fn fill_buf(&mut self, mut n: u16) {
        self.bit_buf = shl64(u64::from(self.bit_buf), u32::from(n)) as u32;
        while n > self.bit_count {
            n -= self.bit_count;
            self.bit_buf |= shl64(u64::from(self.sub_bit_buf), u32::from(n)) as u32;
            // Past the end the C pads with zero bits.
            self.sub_bit_buf = match self.src.get(self.in_pos) {
                Some(&b) => {
                    self.in_pos += 1;
                    u32::from(b)
                }
                None => 0,
            };
            self.bit_count = 8;
        }
        self.bit_count -= n;
        self.bit_buf |= self.sub_bit_buf >> self.bit_count;
    }

    fn get_bits(&mut self, n: u16) -> u32 {
        let out = if n == 0 {
            0
        } else {
            self.bit_buf >> (32 - u32::from(n))
        };
        self.fill_buf(n);
        out
    }

    /// Walk the overflow tree below a table entry: at most 32 steps.
    fn walk(&self, mut v: u16, limit: usize, mut mask: u32) -> Option<u16> {
        let mut steps = 0;
        while usize::from(v) >= limit {
            steps += 1;
            if steps > 32 {
                return None;
            }
            v = if self.bit_buf & mask != 0 {
                *self.right.get(usize::from(v))?
            } else {
                *self.left.get(usize::from(v))?
            };
            mask >>= 1;
        }
        Some(v)
    }

    /// `MakeTable`: `None` for `BAD_TABLE` (or anything that would
    /// index out of the C's arrays).
    fn make_table(&mut self, nchar: usize, which: Which, table_bits: u16) -> Option<()> {
        let mut count = [0u16; 17];
        let mut weight = [0u16; 17];
        let mut start = [0u16; 18];
        let len_at = |s: &Self, i: usize| match which {
            Which::C => s.c_len[i],
            Which::Pt => s.pt_len[i],
        };
        for i in 0..nchar {
            let l = len_at(self, i);
            if l > 16 {
                return None;
            }
            count[usize::from(l)] = count[usize::from(l)].wrapping_add(1);
        }
        for i in 1..=16usize {
            start[i + 1] = start[i].wrapping_add(count[i].wrapping_shl(16 - i as u32));
        }
        if start[17] != 0 {
            return None;
        }
        let tb = usize::from(table_bits);
        let ju_bits = 16 - table_bits;
        for i in 1..=tb {
            start[i] >>= ju_bits;
            weight[i] = 1 << (tb - i);
        }
        for (i, w) in weight.iter_mut().enumerate().skip(tb + 1) {
            *w = 1 << (16 - i);
        }
        let table_len = 1usize << tb;
        let mut index = usize::from(start[tb + 1] >> ju_bits);
        if index != 0 {
            while index != table_len {
                self.table_mut(which)[index] = 0;
                index += 1;
            }
        }
        let mut avail = nchar;
        let mask = 1u16 << (15 - table_bits);
        for ch in 0..nchar {
            let len = usize::from(len_at(self, ch));
            if len == 0 || len >= 17 {
                continue;
            }
            let next_code = start[len].wrapping_add(weight[len]);
            if len <= tb {
                if start[len] >= next_code || usize::from(next_code) > table_len {
                    return None;
                }
                let t = self.table_mut(which);
                for slot in &mut t[usize::from(start[len])..usize::from(next_code)] {
                    *slot = ch as u16;
                }
            } else {
                let mut i3 = start[len];
                let mut ptr = Slot::Table(usize::from(i3 >> ju_bits));
                let mut i = len - tb;
                while i != 0 {
                    if self.slot(which, ptr)? == 0 {
                        let a = avail;
                        *self.right.get_mut(a)? = 0;
                        self.left[a] = 0;
                        self.set_slot(which, ptr, a as u16)?;
                        avail += 1;
                    }
                    let node = usize::from(self.slot(which, ptr)?);
                    ptr = if i3 & mask != 0 {
                        Slot::Right(node)
                    } else {
                        Slot::Left(node)
                    };
                    i3 <<= 1;
                    i -= 1;
                }
                self.set_slot(which, ptr, ch as u16)?;
            }
            start[len] = next_code;
        }
        Some(())
    }

    fn table_mut(&mut self, which: Which) -> &mut [u16] {
        match which {
            Which::C => &mut self.c_table,
            Which::Pt => &mut self.pt_table,
        }
    }

    fn slot(&self, which: Which, s: Slot) -> Option<u16> {
        match s {
            Slot::Table(i) => match which {
                Which::C => self.c_table.get(i).copied(),
                Which::Pt => self.pt_table.get(i).copied(),
            },
            Slot::Left(i) => self.left.get(i).copied(),
            Slot::Right(i) => self.right.get(i).copied(),
        }
    }

    fn set_slot(&mut self, which: Which, s: Slot, v: u16) -> Option<()> {
        let r = match s {
            Slot::Table(i) => self.table_mut(which).get_mut(i)?,
            Slot::Left(i) => self.left.get_mut(i)?,
            Slot::Right(i) => self.right.get_mut(i)?,
        };
        *r = v;
        Some(())
    }

    fn decode_p(&mut self) -> Option<u32> {
        let v = self.pt_table[(self.bit_buf >> 24) as usize];
        let v = self.walk(v, MAXNP, 1 << 23)?;
        self.fill_buf(u16::from(*self.pt_len.get(usize::from(v))?));
        let mut pos = u32::from(v);
        if v > 1 {
            pos = (1u32 << (v - 1)) + self.get_bits(v - 1);
        }
        Some(pos)
    }

    fn read_pt_len(&mut self, nn: usize, nbit: u16, special: u16) -> Option<()> {
        let number = self.get_bits(nbit) as u16;
        if number == 0 {
            let c = self.get_bits(nbit) as u16;
            self.pt_table = [c; 256];
            self.pt_len[..nn].fill(0);
            return Some(());
        }
        let mut index = 0usize;
        while index < usize::from(number) && index < NPT {
            let mut c = (self.bit_buf >> 29) as u16;
            if c == 7 {
                let mut mask = 1u32 << 28;
                while mask & self.bit_buf != 0 {
                    mask >>= 1;
                    c += 1;
                }
            }
            self.fill_buf(if c < 7 { 3 } else { c - 3 });
            self.pt_len[index] = c as u8;
            index += 1;
            if index == usize::from(special) {
                let mut c = (self.get_bits(2) as u16).wrapping_sub(1);
                while (c as i16) >= 0 && index < NPT {
                    self.pt_len[index] = 0;
                    index += 1;
                    c = c.wrapping_sub(1);
                }
            }
        }
        while index < nn && index < NPT {
            self.pt_len[index] = 0;
            index += 1;
        }
        self.make_table(nn, Which::Pt, 8)
    }

    fn read_c_len(&mut self) -> Option<()> {
        let number = self.get_bits(CBIT as u16) as usize;
        if number == 0 {
            let c = self.get_bits(CBIT as u16) as u16;
            self.c_len = [0; NC];
            self.c_table = [c; 4096];
            return Some(());
        }
        let mut index = 0usize;
        while index < number {
            let c = self.pt_table[(self.bit_buf >> 24) as usize];
            let c = self.walk(c, NT, 1 << 23)?;
            self.fill_buf(u16::from(*self.pt_len.get(usize::from(c))?));
            if c <= 2 {
                let run = match c {
                    0 => 1,
                    1 => self.get_bits(4) as usize + 3,
                    _ => self.get_bits(CBIT as u16) as usize + 20,
                };
                // The C runs past mCLen here on a corrupt stream.
                self.c_len.get_mut(index..index + run)?.fill(0);
                index += run;
            } else {
                *self.c_len.get_mut(index)? = (c - 2) as u8;
                index += 1;
            }
        }
        self.c_len[index.min(NC)..].fill(0);
        // The C ignores a bad table here and decodes with what it has;
        // such a stream is never one the compressors write.
        self.make_table(NC, Which::C, 12)
    }

    fn decode_c(&mut self) -> Option<u16> {
        if self.block_size == 0 {
            self.block_size = self.get_bits(16) as u16;
            self.read_pt_len(NT, TBIT as u16, 3)?;
            self.read_c_len()?;
            self.read_pt_len(MAXNP, self.pbit, u16::MAX)?;
        }
        self.block_size = self.block_size.wrapping_sub(1);
        let c = self.c_table[(self.bit_buf >> 20) as usize];
        let c = self.walk(c, NC, 1 << 19)?;
        self.fill_buf(u16::from(*self.c_len.get(usize::from(c))?));
        Some(c)
    }

    fn decode(&mut self, orig: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(orig.min(1 << 24));
        loop {
            let c = self.decode_c()?;
            if c < 256 {
                out.push(c as u8);
                if out.len() >= orig {
                    return Some(out);
                }
            } else {
                let len = usize::from(c) - (256 - THRESHOLD as usize);
                let p = self.decode_p()? as usize;
                // A distance reaching before the start is corrupt (the
                // C would read whatever its buffer held).
                let start = out.len().checked_sub(p + 1)?;
                for from in start..start + len {
                    if out.len() >= orig {
                        return Some(out);
                    }
                    let b = out[from];
                    out.push(b);
                }
                if out.len() >= orig {
                    return Some(out);
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Which {
    C,
    Pt,
}

// ---------------------------------------------------------------------
// Compression (EfiCompress.c / TianoCompress.c)
// ---------------------------------------------------------------------

/// The stream EDK2's `EfiCompress` / `TianoCompress` write for `data`,
/// header and trailing NUL included.
///
/// # Panics
///
/// If `data` is 4 GiB or larger (the sizes are 32-bit).
#[must_use]
pub fn compress(data: &[u8], version: Version) -> Vec<u8> {
    let orig = u32::try_from(data.len()).expect("input under 4 GiB");
    let mut e = Encoder::new(data, version);
    e.encode();
    let comp = e.comp_size + 1;
    let mut out = e.out;
    out.push(0);
    out[..4].copy_from_slice(&comp.to_le_bytes());
    out[4..8].copy_from_slice(&orig.to_le_bytes());
    out
}

/// The text buffer of ar002's `-lh5-` encoder (Haruhiko Okumura's
/// archiver, the code `EfiCompress` comes from), which outlives one
/// file: an archiver compressing several files in one run starts each
/// from what the last one left, and that decides which of two equally
/// long matches past the end of a short file is taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lh5Text(Vec<u8>);

impl Default for Lh5Text {
    /// A fresh process's buffer.
    fn default() -> Self {
        Lh5Text(vec![0; 2 * (1 << 13) + MAXMATCH as usize])
    }
}

/// The raw `-lh5-` stream ar002 writes for `data`, its text buffer
/// starting as `text` and left as the encoder leaves it; `None` when
/// ar002 gives up because the output catches up with the input read
/// so far (and stores the file as `-lh0-`).
#[must_use]
pub fn lh5_encode(data: &[u8], text: &mut Lh5Text) -> Option<Vec<u8>> {
    let mut e = Encoder::new(data, Version::Efi);
    e.ar002 = true;
    e.out.clear();
    e.text = std::mem::take(&mut text.0);
    e.encode();
    text.0 = std::mem::take(&mut e.text);
    (!e.unpackable).then_some(e.out)
}

/// Huffman-tree scratch shared by the three alphabets.
struct Huff {
    left: [u16; 2 * NC - 1],
    right: [u16; 2 * NC - 1],
    len_cnt: [u16; 17],
    heap: [i16; NC + 1],
}

impl Huff {
    fn down_heap(&mut self, mut i: usize, heap_size: usize, freq: &[u16]) {
        let k = self.heap[i];
        let mut j = 2 * i;
        while j <= heap_size {
            if j < heap_size && freq[self.heap[j] as usize] > freq[self.heap[j + 1] as usize] {
                j += 1;
            }
            if freq[k as usize] <= freq[self.heap[j] as usize] {
                break;
            }
            self.heap[i] = self.heap[j];
            i = j;
            j = 2 * i;
        }
        self.heap[i] = k;
    }

    /// `MakeTree`: lengths and codes for `freq[..n]`; returns the root
    /// (a symbol when fewer than two are used).
    fn make_tree(&mut self, n: usize, freq: &mut [u16], len: &mut [u8], code: &mut [u16]) -> usize {
        let mut avail = n;
        let mut heap_size = 0usize;
        self.heap[1] = 0;
        for i in 0..n {
            len[i] = 0;
            if freq[i] != 0 {
                heap_size += 1;
                self.heap[heap_size] = i as i16;
            }
        }
        if heap_size < 2 {
            let r = self.heap[1] as usize;
            code[r] = 0;
            return r;
        }
        for i in (1..=heap_size / 2).rev() {
            self.down_heap(i, heap_size, freq);
        }
        let mut sp = 0usize;
        let mut k;
        loop {
            let i = self.heap[1] as usize;
            if i < n {
                code[sp] = i as u16;
                sp += 1;
            }
            self.heap[1] = self.heap[heap_size];
            heap_size -= 1;
            self.down_heap(1, heap_size, freq);
            let j = self.heap[1] as usize;
            if j < n {
                code[sp] = j as u16;
                sp += 1;
            }
            k = avail;
            avail += 1;
            freq[k] = freq[i].wrapping_add(freq[j]);
            self.heap[1] = k as i16;
            self.down_heap(1, heap_size, freq);
            self.left[k] = i as u16;
            self.right[k] = j as u16;
            if heap_size <= 1 {
                break;
            }
        }
        self.make_len(k, n, len, code);
        self.make_code(n, len, code);
        k
    }

    fn make_len(&mut self, root: usize, n: usize, len: &mut [u8], sorted: &[u16]) {
        self.len_cnt = [0; 17];
        let mut stack = vec![(root, 0usize)];
        while let Some((i, depth)) = stack.pop() {
            if i < n {
                let d = depth.min(16);
                self.len_cnt[d] = self.len_cnt[d].wrapping_add(1);
            } else {
                stack.push((usize::from(self.right[i]), depth + 1));
                stack.push((usize::from(self.left[i]), depth + 1));
            }
        }
        let mut cum = 0u32;
        for i in (1..=16usize).rev() {
            cum = cum.wrapping_add(u32::from(self.len_cnt[i]) << (16 - i));
        }
        while cum != 1 << 16 {
            self.len_cnt[16] = self.len_cnt[16].wrapping_sub(1);
            for i in (1..=15usize).rev() {
                if self.len_cnt[i] != 0 {
                    self.len_cnt[i] -= 1;
                    self.len_cnt[i + 1] = self.len_cnt[i + 1].wrapping_add(2);
                    break;
                }
            }
            cum = cum.wrapping_sub(1);
        }
        let mut sp = 0usize;
        for i in (1..=16usize).rev() {
            for _ in 0..self.len_cnt[i] {
                len[usize::from(sorted[sp])] = i as u8;
                sp += 1;
            }
        }
    }

    fn make_code(&self, n: usize, len: &[u8], code: &mut [u16]) {
        let mut start = [0u16; 18];
        for i in 1..=16usize {
            start[i + 1] = start[i].wrapping_add(self.len_cnt[i]).wrapping_shl(1);
        }
        for i in 0..n {
            let l = usize::from(len[i]);
            code[i] = start[l];
            start[l] = start[l].wrapping_add(1);
        }
    }
}

struct Encoder<'a> {
    tiano: bool,
    /// ar002's `-lh5-`: stop when the output catches up with the input
    /// read so far.
    ar002: bool,
    unpackable: bool,
    wndbit: u32,
    wndsiz: i32,
    np: usize,
    pbit: u32,
    src: &'a [u8],
    src_pos: usize,
    // String info log (the suffix tree).
    text: Vec<u8>,
    level: Vec<u8>,
    child_count: Vec<u8>,
    position: Vec<i32>,
    parent: Vec<i32>,
    prev: Vec<i32>,
    next: Vec<i32>,
    pos: i32,
    match_pos: i32,
    match_len: i32,
    avail: i32,
    remainder: i32,
    // Block buffer.
    buf: Vec<u8>,
    output_pos: usize,
    output_mask: u32,
    cpos: usize,
    // Huffman state.
    c_freq: [u16; 2 * NC - 1],
    p_freq: [u16; 2 * 20 - 1],
    t_freq: [u16; 2 * NT - 1],
    c_len: [u8; NC],
    pt_len: [u8; NPT],
    c_code: [u16; NC],
    pt_code: [u16; NPT],
    huff: Huff,
    // Bit output.
    bit_count: i32,
    sub_bit_buf: u32,
    comp_size: u32,
    out: Vec<u8>,
}

/// Both compressors allocate a 16 KiB block buffer.
const BUF_SIZ: usize = 16 * 1024;

impl<'a> Encoder<'a> {
    fn new(src: &'a [u8], version: Version) -> Self {
        let tiano = version == Version::Tiano;
        let wndbit: u32 = if tiano { 19 } else { 13 };
        let w = 1usize << wndbit;
        let max_hash = 3 * w + (w / 512 + 1) * 255;
        let mut out = Vec::with_capacity(src.len() / 2 + 64);
        out.extend_from_slice(&[0; 8]);
        Encoder {
            tiano,
            ar002: false,
            unpackable: false,
            wndbit,
            wndsiz: w as i32,
            np: wndbit as usize + 1,
            pbit: version.pbit(),
            src,
            src_pos: 0,
            text: vec![0; 2 * w + MAXMATCH as usize],
            level: vec![0; w + 256],
            child_count: vec![0; w + 256],
            position: vec![0; w + 256],
            parent: vec![0; 2 * w],
            prev: vec![0; 2 * w],
            next: vec![0; max_hash + 1],
            pos: 0,
            match_pos: 0,
            match_len: 0,
            avail: 0,
            remainder: 0,
            buf: vec![0; BUF_SIZ],
            output_pos: 0,
            output_mask: 0,
            cpos: 0,
            c_freq: [0; 2 * NC - 1],
            p_freq: [0; 2 * 20 - 1],
            t_freq: [0; 2 * NT - 1],
            c_len: [0; NC],
            pt_len: [0; NPT],
            c_code: [0; NC],
            pt_code: [0; NPT],
            huff: Huff {
                left: [0; 2 * NC - 1],
                right: [0; 2 * NC - 1],
                len_cnt: [0; 17],
                heap: [0; NC + 1],
            },
            bit_count: 8,
            sub_bit_buf: 0,
            comp_size: 0,
            out,
        }
    }

    /// `PERC_FLAG` set on a position: bit 31 of an `INT32` node for
    /// Tiano, bit 15 of an `INT16` node for EFI — negative either way.
    fn perc(&self, x: i32) -> i32 {
        if self.tiano {
            (x as u32 | 0x8000_0000) as i32
        } else {
            i32::from((x | 0x8000) as u16 as i16)
        }
    }

    fn strip(&self, x: i32) -> i32 {
        if self.tiano {
            x & 0x7FFF_FFFF
        } else {
            x & 0x7FFF
        }
    }

    fn hash(&self, p: i32, c: u8) -> usize {
        (p + (i32::from(c) << (self.wndbit - 9)) + self.wndsiz * 2) as usize
    }

    fn init_slide(&mut self) {
        let w = self.wndsiz as usize;
        self.level[w..=w + 255].fill(1);
        self.position[w..=w + 255].fill(0);
        self.parent[w..2 * w].fill(0);
        self.avail = 1;
        for (i, n) in self.next[1..w - 1].iter_mut().enumerate() {
            *n = i as i32 + 2;
        }
        self.next[w - 1] = 0;
        self.next[2 * w..].fill(0);
    }

    fn child(&mut self, q: i32, c: u8) -> i32 {
        let mut r = self.next[self.hash(q, c)];
        self.parent[0] = q;
        while self.parent[r as usize] != q {
            r = self.next[r as usize];
        }
        r
    }

    fn make_child(&mut self, q: i32, c: u8, r: i32) {
        let h = self.hash(q, c);
        let t = self.next[h];
        self.next[h] = r;
        self.next[r as usize] = t;
        self.prev[t as usize] = r;
        self.prev[r as usize] = h as i32;
        self.parent[r as usize] = q;
        self.child_count[q as usize] = self.child_count[q as usize].wrapping_add(1);
    }

    fn split(&mut self, old: i32) {
        let new = self.avail;
        let nu = new as usize;
        self.avail = self.next[nu];
        self.child_count[nu] = 0;
        let t = self.prev[old as usize];
        self.prev[nu] = t;
        self.next[t as usize] = new;
        let t = self.next[old as usize];
        self.next[nu] = t;
        self.prev[t as usize] = new;
        self.parent[nu] = self.parent[old as usize];
        self.level[nu] = self.match_len as u8;
        self.position[nu] = self.pos;
        let c = self.text[(self.match_pos + self.match_len) as usize];
        self.make_child(new, c, old);
        let c = self.text[(self.pos + self.match_len) as usize];
        self.make_child(new, c, self.pos);
    }

    fn insert_node(&mut self) {
        let w = self.wndsiz;
        let mut q;
        let mut r;
        if self.match_len >= 4 {
            self.match_len -= 1;
            r = (self.match_pos + 1) | w;
            q = self.parent[r as usize];
            while q == 0 {
                r = self.next[r as usize];
                q = self.parent[r as usize];
            }
            while i32::from(self.level[q as usize]) >= self.match_len {
                r = q;
                q = self.parent[q as usize];
            }
            let mut t = q;
            while self.position[t as usize] < 0 {
                self.position[t as usize] = self.pos;
                t = self.parent[t as usize];
            }
            if t < w {
                self.position[t as usize] = self.perc(self.pos);
            }
        } else {
            q = i32::from(self.text[self.pos as usize]) + w;
            let c = self.text[self.pos as usize + 1];
            r = self.child(q, c);
            if r == 0 {
                self.make_child(q, c, self.pos);
                self.match_len = 1;
                return;
            }
            self.match_len = 2;
        }
        loop {
            let j;
            if r >= w {
                j = MAXMATCH;
                self.match_pos = r;
            } else {
                j = i32::from(self.level[r as usize]);
                self.match_pos = self.strip(self.position[r as usize]);
            }
            if self.match_pos >= self.pos {
                self.match_pos -= w;
            }
            while self.match_len < j {
                if self.text[(self.pos + self.match_len) as usize]
                    != self.text[(self.match_pos + self.match_len) as usize]
                {
                    self.split(r);
                    return;
                }
                self.match_len += 1;
            }
            if self.match_len >= MAXMATCH {
                break;
            }
            self.position[r as usize] = self.pos;
            q = r;
            let c = self.text[(self.pos + self.match_len) as usize];
            r = self.child(q, c);
            if r == 0 {
                self.make_child(q, c, self.pos);
                return;
            }
            self.match_len += 1;
        }
        let ru = r as usize;
        let pu = self.pos as usize;
        let t = self.prev[ru];
        self.prev[pu] = t;
        self.next[t as usize] = self.pos;
        let t = self.next[ru];
        self.next[pu] = t;
        self.prev[t as usize] = self.pos;
        self.parent[pu] = q;
        self.parent[ru] = 0;
        // Special usage of 'next'.
        self.next[ru] = self.pos;
    }

    fn delete_node(&mut self) {
        let w = self.wndsiz;
        let pu = self.pos as usize;
        if self.parent[pu] == 0 {
            return;
        }
        let r = self.prev[pu];
        let s = self.next[pu];
        self.next[r as usize] = s;
        self.prev[s as usize] = r;
        let r = self.parent[pu];
        self.parent[pu] = 0;
        if r >= w {
            return;
        }
        let ru = r as usize;
        self.child_count[ru] = self.child_count[ru].wrapping_sub(1);
        if self.child_count[ru] > 1 {
            return;
        }
        let mut t = self.strip(self.position[ru]);
        if t >= self.pos {
            t -= w;
        }
        let mut s = t;
        let mut q = self.parent[ru];
        let mut u = self.position[q as usize];
        while u < 0 {
            u = self.strip(u);
            if u >= self.pos {
                u -= w;
            }
            if u > s {
                s = u;
            }
            self.position[q as usize] = s | w;
            q = self.parent[q as usize];
            u = self.position[q as usize];
        }
        if q < w {
            if u >= self.pos {
                u -= w;
            }
            if u > s {
                s = u;
            }
            self.position[q as usize] = self.perc(s | w);
        }
        let c = self.text[(t + i32::from(self.level[ru])) as usize];
        let s = self.child(r, c);
        let su = s as usize;
        let t = self.prev[su];
        let u = self.next[su];
        self.next[t as usize] = u;
        self.prev[u as usize] = t;
        let t = self.prev[ru];
        self.next[t as usize] = s;
        self.prev[su] = t;
        let t = self.next[ru];
        self.prev[t as usize] = s;
        self.next[su] = t;
        self.parent[su] = self.parent[ru];
        self.parent[ru] = 0;
        self.next[ru] = self.avail;
        self.avail = r;
    }

    /// `FreadCrc` (the CRC is never used): read up to `n` bytes into
    /// `text[at..]`.
    fn fread(&mut self, at: usize, n: usize) -> i32 {
        let k = n.min(self.src.len() - self.src_pos);
        self.text[at..at + k].copy_from_slice(&self.src[self.src_pos..self.src_pos + k]);
        self.src_pos += k;
        k as i32
    }

    fn get_next_match(&mut self) {
        let w = self.wndsiz as usize;
        self.remainder -= 1;
        self.pos += 1;
        if self.pos == self.wndsiz * 2 {
            self.text.copy_within(w..2 * w + MAXMATCH as usize, 0);
            let n = self.fread(w + MAXMATCH as usize, w);
            self.remainder += n;
            self.pos = self.wndsiz;
        }
        self.delete_node();
        self.insert_node();
    }

    fn encode(&mut self) {
        let w = self.wndsiz;
        self.init_slide();
        self.remainder = self.fread(w as usize, w as usize + MAXMATCH as usize);
        self.match_len = 0;
        self.pos = w;
        self.insert_node();
        if self.match_len > self.remainder {
            self.match_len = self.remainder;
        }
        while self.remainder > 0 && !self.unpackable {
            let mut last_len = self.match_len;
            let last_pos = self.match_pos;
            self.get_next_match();
            if self.match_len > self.remainder {
                self.match_len = self.remainder;
            }
            let dist = (self.pos - last_pos - 2) & (w - 1);
            if self.match_len > last_len
                || last_len < THRESHOLD
                || (self.tiano && last_len == THRESHOLD && dist > 1 << 11)
            {
                self.output(u32::from(self.text[self.pos as usize - 1]), 0);
            } else {
                self.output((last_len + (256 - THRESHOLD)) as u32, dist as u32);
                last_len -= 1;
                while last_len > 0 {
                    self.get_next_match();
                    last_len -= 1;
                }
                if self.match_len > self.remainder {
                    self.match_len = self.remainder;
                }
            }
        }
        if !self.unpackable {
            self.send_block();
            // Flush remaining bits.
            self.put_bits(7, 0);
        }
    }

    fn output(&mut self, c: u32, p: u32) {
        self.output_mask >>= 1;
        if self.output_mask == 0 {
            self.output_mask = 0x80;
            let room = if self.tiano { 5 * 8 } else { 3 * 8 };
            if self.output_pos >= BUF_SIZ - room {
                self.send_block();
                if self.unpackable {
                    return;
                }
                self.output_pos = 0;
            }
            self.cpos = self.output_pos;
            self.output_pos += 1;
            self.buf[self.cpos] = 0;
        }
        self.buf[self.output_pos] = c as u8;
        self.output_pos += 1;
        self.c_freq[c as usize] = self.c_freq[c as usize].wrapping_add(1);
        if c >= 256 {
            self.buf[self.cpos] |= self.output_mask as u8;
            let bytes = p.to_be_bytes();
            let bytes = if self.tiano { &bytes[..] } else { &bytes[2..] };
            self.buf[self.output_pos..self.output_pos + bytes.len()].copy_from_slice(bytes);
            self.output_pos += bytes.len();
            let bits = (32 - p.leading_zeros()) as usize;
            self.p_freq[bits] = self.p_freq[bits].wrapping_add(1);
        }
    }

    fn put_bits(&mut self, mut n: i32, x: u32) {
        while n >= self.bit_count {
            n -= self.bit_count;
            if self.ar002 && self.comp_size as usize >= self.src_pos {
                self.unpackable = true;
            } else {
                self.out.push((self.sub_bit_buf | (x >> n)) as u8);
                self.comp_size += 1;
            }
            self.sub_bit_buf = 0;
            self.bit_count = 8;
        }
        self.bit_count -= n;
        self.sub_bit_buf |= x.wrapping_shl(self.bit_count as u32);
    }

    fn count_t_freq(&mut self) {
        self.t_freq[..NT].fill(0);
        let mut n = NC;
        while n > 0 && self.c_len[n - 1] == 0 {
            n -= 1;
        }
        let mut i = 0;
        while i < n {
            let k = self.c_len[i];
            i += 1;
            if k == 0 {
                let mut count = 1u16;
                while i < n && self.c_len[i] == 0 {
                    i += 1;
                    count += 1;
                }
                if count <= 2 {
                    self.t_freq[0] = self.t_freq[0].wrapping_add(count);
                } else if count <= 18 {
                    self.t_freq[1] = self.t_freq[1].wrapping_add(1);
                } else if count == 19 {
                    self.t_freq[0] = self.t_freq[0].wrapping_add(1);
                    self.t_freq[1] = self.t_freq[1].wrapping_add(1);
                } else {
                    self.t_freq[2] = self.t_freq[2].wrapping_add(1);
                }
            } else {
                let k = usize::from(k) + 2;
                self.t_freq[k] = self.t_freq[k].wrapping_add(1);
            }
        }
    }

    fn write_pt_len(&mut self, mut n: usize, nbit: u32, special: Option<usize>) {
        while n > 0 && self.pt_len[n - 1] == 0 {
            n -= 1;
        }
        self.put_bits(nbit as i32, n as u32);
        let mut i = 0;
        while i < n {
            let k = u32::from(self.pt_len[i]);
            i += 1;
            if k <= 6 {
                self.put_bits(3, k);
            } else {
                self.put_bits(k as i32 - 3, (1u32 << (k - 3)) - 2);
            }
            if Some(i) == special {
                while i < 6 && self.pt_len[i] == 0 {
                    i += 1;
                }
                self.put_bits(2, (i as u32).wrapping_sub(3) & 3);
            }
        }
    }

    fn put_pt(&mut self, i: usize) {
        self.put_bits(i32::from(self.pt_len[i]), u32::from(self.pt_code[i]));
    }

    fn write_c_len(&mut self) {
        let mut n = NC;
        while n > 0 && self.c_len[n - 1] == 0 {
            n -= 1;
        }
        self.put_bits(CBIT as i32, n as u32);
        let mut i = 0;
        while i < n {
            let k = self.c_len[i];
            i += 1;
            if k == 0 {
                let mut count = 1u32;
                while i < n && self.c_len[i] == 0 {
                    i += 1;
                    count += 1;
                }
                if count <= 2 {
                    for _ in 0..count {
                        self.put_pt(0);
                    }
                } else if count <= 18 {
                    self.put_pt(1);
                    self.put_bits(4, count - 3);
                } else if count == 19 {
                    self.put_pt(0);
                    self.put_pt(1);
                    self.put_bits(4, 15);
                } else {
                    self.put_pt(2);
                    self.put_bits(CBIT as i32, count - 20);
                }
            } else {
                self.put_pt(usize::from(k) + 2);
            }
        }
    }

    fn encode_c(&mut self, c: usize) {
        self.put_bits(i32::from(self.c_len[c]), u32::from(self.c_code[c]));
    }

    fn encode_p(&mut self, p: u32) {
        let c = (32 - p.leading_zeros()) as usize;
        self.put_pt(c);
        if c > 1 {
            self.put_bits(c as i32 - 1, p & ((1u32 << (c - 1)) - 1));
        }
    }

    fn send_block(&mut self) {
        let root = self
            .huff
            .make_tree(NC, &mut self.c_freq, &mut self.c_len, &mut self.c_code);
        let size = u32::from(self.c_freq[root]);
        self.put_bits(16, size);
        if root >= NC {
            self.count_t_freq();
            let root =
                self.huff
                    .make_tree(NT, &mut self.t_freq, &mut self.pt_len, &mut self.pt_code);
            if root >= NT {
                self.write_pt_len(NT, TBIT, Some(3));
            } else {
                self.put_bits(TBIT as i32, 0);
                self.put_bits(TBIT as i32, root as u32);
            }
            self.write_c_len();
        } else {
            self.put_bits(TBIT as i32, 0);
            self.put_bits(TBIT as i32, 0);
            self.put_bits(CBIT as i32, 0);
            self.put_bits(CBIT as i32, root as u32);
        }
        let np = self.np;
        let root = self
            .huff
            .make_tree(np, &mut self.p_freq, &mut self.pt_len, &mut self.pt_code);
        if root >= np {
            self.write_pt_len(np, self.pbit, None);
        } else {
            self.put_bits(self.pbit as i32, 0);
            self.put_bits(self.pbit as i32, root as u32);
        }
        let mut pos = 0usize;
        let mut flags = 0u32;
        for i in 0..size {
            if i % 8 == 0 {
                flags = u32::from(self.buf[pos]);
                pos += 1;
            } else {
                flags <<= 1;
            }
            if flags & 0x80 != 0 {
                self.encode_c(usize::from(self.buf[pos]) + 256);
                pos += 1;
                let n = if self.tiano { 4 } else { 2 };
                let mut p = 0u32;
                for _ in 0..n {
                    p = (p << 8) | u32::from(self.buf[pos]);
                    pos += 1;
                }
                self.encode_p(p);
            } else {
                self.encode_c(usize::from(self.buf[pos]));
                pos += 1;
            }
            if self.unpackable {
                return;
            }
        }
        self.c_freq[..NC].fill(0);
        self.p_freq[..np].fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic test input: literals from an `alph`-letter
    /// alphabet mixed with copies from up to `far` bytes back.
    fn sample(n: usize, seed: u64, alph: u64, far: usize) -> Vec<u8> {
        let mut x = seed;
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let r = x >> 32;
            if out.len() > 16 && r.is_multiple_of(3) {
                let dist = 1 + ((r >> 4) as usize) % out.len().min(far);
                let len = 3 + (r >> 24) % 30;
                for _ in 0..len {
                    if out.len() >= n {
                        break;
                    }
                    out.push(out[out.len() - dist]);
                }
            } else {
                out.push(((r >> 8) % alph) as u8);
            }
        }
        out
    }

    fn fnv(b: &[u8]) -> u64 {
        b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &c| {
            (h ^ u64::from(c)).wrapping_mul(0x100_0000_01b3)
        })
    }

    // Expected streams below come from EDK2 BaseTools' EfiCompress.c and
    // TianoCompress.c, built and run one compression per process.

    #[test]
    fn empty_input() {
        let want = [8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for v in [Version::Efi, Version::Tiano] {
            assert_eq!(compress(&[], v), want);
            assert_eq!(decompress(&want, v), Some(Vec::new()));
        }
    }

    #[test]
    fn short_text_matches_edk2() {
        let data = b"abracadabra abracadabra abracadabra!";
        let efi = [
            0x17, 0x00, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x38, 0x69, 0x69, 0x45,
            0x40, 0x65, 0x02, 0xbf, 0x2e, 0xa4, 0x3d, 0x3b, 0xe5, 0x00, 0x12, 0x74, 0x10, 0xea,
            0xcf, 0xbd, 0x00,
        ];
        let tiano = [
            0x18, 0x00, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00, 0x0b, 0x38, 0x69, 0x69, 0x45,
            0x40, 0x65, 0x02, 0xbf, 0x2e, 0xa4, 0x3d, 0x3b, 0xe2, 0x80, 0x09, 0x3a, 0x08, 0x75,
            0x67, 0xde, 0x80, 0x00,
        ];
        assert_eq!(compress(data, Version::Efi), efi);
        assert_eq!(compress(data, Version::Tiano), tiano);
        assert_eq!(decompress(&efi, Version::Efi).as_deref(), Some(&data[..]));
        assert_eq!(
            decompress(&tiano, Version::Tiano).as_deref(),
            Some(&data[..])
        );
    }

    /// Several 16 KiB blocks, and (for `wrap`) the Tiano window sliding.
    #[test]
    fn generated_inputs_match_edk2() {
        /// Input, its hash, and per version (EFI, Tiano) the stream's
        /// length and hash.
        type Case = (Vec<u8>, u64, [(usize, u64); 2]);
        let cases: [Case; 2] = [
            (
                sample(60_000, 2, 64, 8_000),
                0x527e_16ce_2a31_a55f,
                [
                    (12_803, 0xa945_ec9e_e19a_032c),
                    (12_817, 0xf878_8020_c2b0_b0b1),
                ],
            ),
            (
                sample(600_000, 3, 200, 400_000),
                0xc209_ca00_bd76_f439,
                [
                    (375_793, 0x778b_692e_f5f6_922d),
                    (160_314, 0x90fd_e2d4_6520_4647),
                ],
            ),
        ];
        for (data, data_hash, want) in &cases {
            assert_eq!(fnv(data), *data_hash);
            for (v, (len, hash)) in [Version::Efi, Version::Tiano].into_iter().zip(want) {
                let c = compress(data, v);
                assert_eq!((c.len(), fnv(&c)), (*len, *hash), "{v:?}");
                assert_eq!(decompress(&c, v).as_deref(), Some(&data[..]), "{v:?}");
            }
        }
    }

    /// Bytes from the high bits of the same generator: incompressible.
    fn noise(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x = x
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (x >> 33) as u8
            })
            .collect()
    }

    /// Four files added to one archive by one run of Okumura's ar002
    /// (built from its C source): each `-lh5-` stream from the buffer
    /// the last file left, the noise stored once the output caught up
    /// with the input.
    #[test]
    fn lh5_matches_ar002_in_one_run() {
        let files = [
            sample(20_000, 5, 40, 6_000),
            sample(1_500, 6, 20, 500),
            noise(5_000, 8),
            sample(3_000, 7, 30, 1_000),
        ];
        let hashes = [
            0x9ffa_93f1_9130_b12b,
            0xa8f8_f6d1_9d69_57c5,
            0xa524_b102_d161_040f,
            0xeb84_6c59_c9f5_e864,
        ];
        let want = [
            Some((4_149, 0xd0c2_f802_5743_864f)),
            Some((286, 0xf448_758f_e54a_dd78)),
            None,
            Some((556, 0x2a57_2457_cdd6_463c)),
        ];
        let mut text = Lh5Text::default();
        for ((data, hash), want) in files.iter().zip(hashes).zip(want) {
            assert_eq!(fnv(data), hash);
            let got = lh5_encode(data, &mut text);
            assert_eq!(got.as_ref().map(|s| (s.len(), fnv(s))), want);
            if let Some(s) = got {
                let mut efi = u32::try_from(s.len()).unwrap().to_le_bytes().to_vec();
                efi.extend(u32::try_from(data.len()).unwrap().to_le_bytes());
                efi.extend(s);
                assert_eq!(decompress(&efi, Version::Efi).as_ref(), Some(data));
            }
        }
    }

    #[test]
    fn round_trips() {
        let inputs = [
            vec![0u8],
            vec![0u8; 100_000],
            b"AB".repeat(5000),
            (0..=255u8).cycle().take(70_000).collect(),
            sample(30_000, 9, 4, 30_000),
            sample(20_000, 10, 256, 50),
        ];
        for data in &inputs {
            for v in [Version::Efi, Version::Tiano] {
                let c = compress(data, v);
                assert_eq!(decompress(&c, v).as_deref(), Some(&data[..]), "{v:?}");
            }
        }
    }

    #[test]
    fn malformed_streams_fail_cleanly() {
        assert_eq!(decompress(&[], Version::Tiano), None);
        assert_eq!(
            decompress(&[9, 0, 0, 0, 1, 0, 0, 0, 0], Version::Tiano),
            None
        );
        let good = compress(&sample(5_000, 4, 30, 1_000), Version::Tiano);
        let mut x = 7u64;
        for i in 0..2_000 {
            let mut s = good.clone();
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let at = 8 + (x >> 33) as usize % (s.len() - 8);
            s[at] ^= (x >> 13) as u8 | 1;
            if i % 2 == 0 {
                s.truncate(8 + (x >> 40) as usize % (s.len() - 8));
                let n = (s.len() - 8) as u32;
                s[..4].copy_from_slice(&n.to_le_bytes());
            }
            for v in [Version::Efi, Version::Tiano] {
                if let Some(d) = decompress(&s, v) {
                    assert_eq!(d.len(), 5_000);
                }
            }
        }
        // Garbage bits with a huge declared size stay bounded.
        let mut s = vec![0xFF; 64];
        s[..4].copy_from_slice(&56u32.to_le_bytes());
        s[4..8].copy_from_slice(&(1u32 << 30).to_le_bytes());
        let _ = decompress(&s, Version::Efi);
        s[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(decompress(&s, Version::Efi), None);
    }
}
