//! Raw deflate compressors that reproduce reference encoders byte for byte.
//!
//! Compressed firmware payloads (gzip members, zlib streams) can only be
//! rewritten identically if the encoder that produced them is reproduced
//! exactly: deflate output depends on hash-chain search order, lazy-match
//! heuristics, block boundaries and Huffman tie-breaking, none of which the
//! format fixes.
//!
//! * [`deflate_zlib`] — madler zlib 1.2.x / 1.3.x (`deflate.c`, `trees.c`),
//!   default strategy, one `deflate(Z_FINISH)` call over the whole input.
//!   Level 0 follows the 1.2.12+ `deflate_stored`.
//! * [`deflate_gnu_gzip`] — GNU gzip's own encoder (`gzip -1` .. `-9`).
//!
//! Both are ports of the C code and were checked byte for byte against
//! zlib 1.3.2 and gzip 1.14 on text, binaries, noise and edge-size inputs.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_possible_wrap)]
#![allow(clippy::cast_sign_loss)]

const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
/// Lookahead kept ahead of `strstart`: one maximal match plus the
/// `MIN_MATCH` bytes needed to hash the string after it.
const MIN_LOOKAHEAD: usize = MAX_MATCH + MIN_MATCH + 1;
/// Length-3 matches farther than this are dropped by the lazy matcher.
const TOO_FAR: usize = 4096;

const LENGTH_CODES: usize = 29;
const LITERALS: usize = 256;
const L_CODES: usize = LITERALS + 1 + LENGTH_CODES;
const D_CODES: usize = 30;
const BL_CODES: usize = 19;
const HEAP_SIZE: usize = 2 * L_CODES + 1;
const MAX_BITS: usize = 15;
const MAX_BL_BITS: usize = 7;
const END_BLOCK: usize = 256;
const REP_3_6: usize = 16;
const REPZ_3_10: usize = 17;
const REPZ_11_138: usize = 18;
const MAX_STORED: usize = 65535;

const EXTRA_LBITS: [u8; LENGTH_CODES] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const EXTRA_DBITS: [u8; D_CODES] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const EXTRA_BLBITS: [u8; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
const BL_ORDER: [usize; BL_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// zlib's `configuration_table`: (good_length, max_lazy, nice_length,
/// max_chain) per level. For levels 1-3 `max_lazy` is the maximum match
/// length whose inner strings are inserted into the hash table.
const CONFIG: [(usize, usize, usize, usize); 10] = [
    (0, 0, 0, 0),
    (4, 4, 8, 4),
    (4, 5, 16, 8),
    (4, 6, 32, 32),
    (4, 4, 16, 16),
    (8, 16, 32, 32),
    (8, 16, 128, 128),
    (8, 32, 128, 256),
    (32, 128, 258, 1024),
    (32, 258, 258, 4096),
];

/// Raw deflate (no zlib/gzip wrapper) of `data`, exactly as zlib's
/// `deflateInit2(level, Z_DEFLATED, -window_bits, mem_level,
/// Z_DEFAULT_STRATEGY)` followed by a single `deflate(Z_FINISH)` call over
/// the whole input with enough output space.
///
/// `level` is 0..=9 (0 emits stored blocks only), `mem_level` 1..=9,
/// `window_bits` 8..=15 (8 is promoted to 9, as zlib does).
///
/// # Panics
/// If a parameter is out of range.
#[must_use]
pub fn deflate_zlib(data: &[u8], level: u8, mem_level: u8, window_bits: u8) -> Vec<u8> {
    assert!(level <= 9, "deflate level {level} out of range");
    assert!(
        (1..=9).contains(&mem_level),
        "deflate mem_level {mem_level} out of range"
    );
    assert!(
        (8..=15).contains(&window_bits),
        "deflate window_bits {window_bits} out of range"
    );
    if level == 0 {
        return stored_only(data);
    }
    let mut s = Deflater::new(data, usize::from(level), mem_level, window_bits.max(9));
    if level <= 3 {
        s.deflate_fast();
    } else {
        s.deflate_slow();
    }
    s.trees.bw.out
}

/// Level 0 with a single `Z_FINISH` call and ample output space:
/// `deflate_stored` copies the input straight out as maximal stored blocks.
fn stored_only(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 5 * (data.len() / MAX_STORED + 1));
    let mut pos = 0;
    loop {
        let len = (data.len() - pos).min(MAX_STORED);
        let last = pos + len == data.len();
        out.push(u8::from(last));
        out.extend_from_slice(&(len as u16).to_le_bytes());
        out.extend_from_slice(&(!(len as u16)).to_le_bytes());
        out.extend_from_slice(&data[pos..pos + len]);
        pos += len;
        if last {
            return out;
        }
    }
}

// ---------------------------------------------------------------------------
// Bit output

/// LSB-first bit writer; byte-equivalent to zlib's 16-bit `bi_buf`.
struct BitWriter {
    out: Vec<u8>,
    buf: u64,
    nbits: u32,
}

impl BitWriter {
    fn send_bits(&mut self, value: u32, len: u32) {
        self.buf |= u64::from(value) << self.nbits;
        self.nbits += len;
        while self.nbits >= 8 {
            self.out.push(self.buf as u8);
            self.buf >>= 8;
            self.nbits -= 8;
        }
    }

    /// `bi_windup`: pad to a byte boundary with zero bits.
    fn windup(&mut self) {
        if self.nbits > 0 {
            self.out.push(self.buf as u8);
        }
        self.buf = 0;
        self.nbits = 0;
    }
}

// ---------------------------------------------------------------------------
// Static tables (trees.c `tr_static_init`)

struct Tables {
    length_code: [u8; 256],
    dist_code: [u8; 512],
    base_length: [u16; LENGTH_CODES],
    base_dist: [u16; D_CODES],
    static_llen: [u16; L_CODES + 2],
    static_lcode: [u16; L_CODES + 2],
    static_dlen: [u16; D_CODES],
    static_dcode: [u16; D_CODES],
}

fn bi_reverse(mut code: u32, len: u16) -> u16 {
    let mut res = 0u32;
    for _ in 0..len {
        res = (res << 1) | (code & 1);
        code >>= 1;
    }
    res as u16
}

/// Canonical code assignment (`gen_codes`).
fn gen_codes(lens: &[u16], codes: &mut [u16], max_code: usize, bl_count: &[u16; MAX_BITS + 1]) {
    let mut next_code = [0u32; MAX_BITS + 1];
    let mut code = 0u32;
    for bits in 1..=MAX_BITS {
        code = (code + u32::from(bl_count[bits - 1])) << 1;
        next_code[bits] = code;
    }
    for n in 0..=max_code {
        let len = lens[n];
        if len == 0 {
            continue;
        }
        codes[n] = bi_reverse(next_code[len as usize], len);
        next_code[len as usize] += 1;
    }
}

impl Tables {
    fn new() -> Tables {
        let mut t = Tables {
            length_code: [0; 256],
            dist_code: [0; 512],
            base_length: [0; LENGTH_CODES],
            base_dist: [0; D_CODES],
            static_llen: [0; L_CODES + 2],
            static_lcode: [0; L_CODES + 2],
            static_dlen: [5; D_CODES],
            static_dcode: [0; D_CODES],
        };
        let mut length = 0usize;
        for code in 0..LENGTH_CODES - 1 {
            t.base_length[code] = length as u16;
            for _ in 0..1 << EXTRA_LBITS[code] {
                t.length_code[length] = code as u8;
                length += 1;
            }
        }
        // Length 258 uses code 285 rather than 284 + 31.
        t.length_code[255] = (LENGTH_CODES - 1) as u8;
        let mut dist = 0usize;
        for code in 0..16 {
            t.base_dist[code] = dist as u16;
            for _ in 0..1 << EXTRA_DBITS[code] {
                t.dist_code[dist] = code as u8;
                dist += 1;
            }
        }
        dist >>= 7;
        for code in 16..D_CODES {
            t.base_dist[code] = (dist << 7) as u16;
            for _ in 0..1 << (EXTRA_DBITS[code] - 7) {
                t.dist_code[256 + dist] = code as u8;
                dist += 1;
            }
        }
        let mut bl_count = [0u16; MAX_BITS + 1];
        for (n, len) in t.static_llen.iter_mut().enumerate() {
            *len = match n {
                0..=143 | 280.. => 8,
                144..=255 => 9,
                _ => 7,
            };
            bl_count[*len as usize] += 1;
        }
        gen_codes(&t.static_llen, &mut t.static_lcode, L_CODES + 1, &bl_count);
        for (n, code) in t.static_dcode.iter_mut().enumerate() {
            *code = bi_reverse(n as u32, 5);
        }
        t
    }

    /// `d_code`: distance code of `dist` (match distance minus one).
    fn d_code(&self, dist: usize) -> usize {
        if dist < 256 {
            self.dist_code[dist] as usize
        } else {
            self.dist_code[256 + (dist >> 7)] as usize
        }
    }
}

// ---------------------------------------------------------------------------
// Huffman tree construction (trees.c)

/// One dynamic tree. zlib overlays freq/code and dad/len in unions; the
/// overlaid fields are never live at the same time, so plain arrays behave
/// identically.
struct Tree {
    freq: Vec<u32>,
    code: Vec<u16>,
    dad: Vec<u16>,
    len: Vec<u16>,
    max_code: usize,
}

impl Tree {
    fn new() -> Tree {
        Tree {
            freq: vec![0; HEAP_SIZE],
            code: vec![0; HEAP_SIZE],
            dad: vec![0; HEAP_SIZE],
            len: vec![0; HEAP_SIZE],
            max_code: 0,
        }
    }
}

/// `static_tree_desc`.
struct Desc<'a> {
    stree: Option<&'a [u16]>,
    extra: &'a [u8],
    extra_base: usize,
    elems: usize,
    max_length: usize,
}

/// Scratch shared by every tree build (heap, depth, bit-length counts) and
/// the block cost accumulators.
struct Huff {
    heap: [usize; HEAP_SIZE],
    heap_len: usize,
    heap_max: usize,
    depth: [u8; HEAP_SIZE],
    bl_count: [u16; MAX_BITS + 1],
    opt_len: i64,
    static_len: i64,
}

fn smaller(tree: &Tree, depth: &[u8; HEAP_SIZE], n: usize, m: usize) -> bool {
    tree.freq[n] < tree.freq[m] || (tree.freq[n] == tree.freq[m] && depth[n] <= depth[m])
}

impl Huff {
    fn pqdownheap(&mut self, tree: &Tree, mut k: usize) {
        let v = self.heap[k];
        let mut j = k << 1;
        while j <= self.heap_len {
            if j < self.heap_len && smaller(tree, &self.depth, self.heap[j + 1], self.heap[j]) {
                j += 1;
            }
            if smaller(tree, &self.depth, v, self.heap[j]) {
                break;
            }
            self.heap[k] = self.heap[j];
            k = j;
            j <<= 1;
        }
        self.heap[k] = v;
    }

    fn gen_bitlen(&mut self, tree: &mut Tree, desc: &Desc) {
        let max_code = tree.max_code;
        let max_length = desc.max_length;
        self.bl_count = [0; MAX_BITS + 1];
        tree.len[self.heap[self.heap_max]] = 0;
        let mut overflow = 0i32;
        for h in self.heap_max + 1..HEAP_SIZE {
            let n = self.heap[h];
            let mut bits = tree.len[tree.dad[n] as usize] as usize + 1;
            if bits > max_length {
                bits = max_length;
                overflow += 1;
            }
            tree.len[n] = bits as u16;
            if n > max_code {
                continue;
            }
            self.bl_count[bits] += 1;
            let xbits = if n >= desc.extra_base {
                desc.extra[n - desc.extra_base] as usize
            } else {
                0
            };
            let f = i64::from(tree.freq[n]);
            self.opt_len += f * (bits + xbits) as i64;
            if let Some(st) = desc.stree {
                self.static_len += f * (st[n] as usize + xbits) as i64;
            }
        }
        if overflow == 0 {
            return;
        }
        loop {
            let mut bits = max_length - 1;
            while self.bl_count[bits] == 0 {
                bits -= 1;
            }
            self.bl_count[bits] -= 1;
            self.bl_count[bits + 1] += 2;
            self.bl_count[max_length] -= 1;
            overflow -= 2;
            if overflow <= 0 {
                break;
            }
        }
        let mut h = HEAP_SIZE;
        for bits in (1..=max_length).rev() {
            let mut n = self.bl_count[bits];
            while n != 0 {
                h -= 1;
                let m = self.heap[h];
                if m > max_code {
                    continue;
                }
                if tree.len[m] as usize != bits {
                    self.opt_len +=
                        (bits as i64 - i64::from(tree.len[m])) * i64::from(tree.freq[m]);
                    tree.len[m] = bits as u16;
                }
                n -= 1;
            }
        }
    }

    fn build_tree(&mut self, tree: &mut Tree, desc: &Desc) {
        self.heap_len = 0;
        self.heap_max = HEAP_SIZE;
        let mut max_code: isize = -1;
        for n in 0..desc.elems {
            if tree.freq[n] == 0 {
                tree.len[n] = 0;
            } else {
                self.heap_len += 1;
                self.heap[self.heap_len] = n;
                max_code = n as isize;
                self.depth[n] = 0;
            }
        }
        // Force at least two codes of non-zero frequency.
        while self.heap_len < 2 {
            let node = if max_code < 2 {
                max_code += 1;
                max_code as usize
            } else {
                0
            };
            self.heap_len += 1;
            self.heap[self.heap_len] = node;
            tree.freq[node] = 1;
            self.depth[node] = 0;
            self.opt_len -= 1;
            if let Some(st) = desc.stree {
                self.static_len -= i64::from(st[node]);
            }
        }
        let max_code = max_code as usize;
        tree.max_code = max_code;
        for n in (1..=self.heap_len / 2).rev() {
            self.pqdownheap(tree, n);
        }
        let mut node = desc.elems;
        loop {
            let n = self.heap[1];
            self.heap[1] = self.heap[self.heap_len];
            self.heap_len -= 1;
            self.pqdownheap(tree, 1);
            let m = self.heap[1];
            self.heap_max -= 1;
            self.heap[self.heap_max] = n;
            self.heap_max -= 1;
            self.heap[self.heap_max] = m;
            tree.freq[node] = tree.freq[n] + tree.freq[m];
            self.depth[node] = self.depth[n].max(self.depth[m]) + 1;
            tree.dad[n] = node as u16;
            tree.dad[m] = node as u16;
            self.heap[1] = node;
            node += 1;
            self.pqdownheap(tree, 1);
            if self.heap_len < 2 {
                break;
            }
        }
        self.heap_max -= 1;
        self.heap[self.heap_max] = self.heap[1];
        self.gen_bitlen(tree, desc);
        gen_codes(&tree.len, &mut tree.code, max_code, &self.bl_count);
    }
}

/// `scan_tree`: tally the bit-length codes needed to send `tree`.
fn scan_tree(tree: &mut Tree, bl: &mut Tree) {
    let max_code = tree.max_code;
    let mut prevlen: i32 = -1;
    let mut nextlen = i32::from(tree.len[0]);
    let mut count = 0u32;
    let (mut max_count, mut min_count) = if nextlen == 0 { (138, 3) } else { (7, 4) };
    tree.len[max_code + 1] = 0xffff; // guard
    for n in 0..=max_code {
        let curlen = nextlen;
        nextlen = i32::from(tree.len[n + 1]);
        count += 1;
        if count < max_count && curlen == nextlen {
            continue;
        }
        if count < min_count {
            bl.freq[curlen as usize] += count;
        } else if curlen != 0 {
            if curlen != prevlen {
                bl.freq[curlen as usize] += 1;
            }
            bl.freq[REP_3_6] += 1;
        } else if count <= 10 {
            bl.freq[REPZ_3_10] += 1;
        } else {
            bl.freq[REPZ_11_138] += 1;
        }
        count = 0;
        prevlen = curlen;
        (max_count, min_count) = if nextlen == 0 {
            (138, 3)
        } else if curlen == nextlen {
            (6, 3)
        } else {
            (7, 4)
        };
    }
}

/// `send_tree`: emit `tree`'s code lengths for codes `0..=max_code`.
fn send_tree(bw: &mut BitWriter, tree: &Tree, max_code: usize, bl: &Tree) {
    let send_code = |bw: &mut BitWriter, c: usize| {
        bw.send_bits(u32::from(bl.code[c]), u32::from(bl.len[c]));
    };
    let mut prevlen: i32 = -1;
    let mut nextlen = i32::from(tree.len[0]);
    let mut count = 0u32;
    let (mut max_count, mut min_count) = if nextlen == 0 { (138, 3) } else { (7, 4) };
    for n in 0..=max_code {
        let curlen = nextlen;
        nextlen = i32::from(tree.len[n + 1]);
        count += 1;
        if count < max_count && curlen == nextlen {
            continue;
        }
        if count < min_count {
            for _ in 0..count {
                send_code(bw, curlen as usize);
            }
        } else if curlen != 0 {
            if curlen != prevlen {
                send_code(bw, curlen as usize);
                count -= 1;
            }
            send_code(bw, REP_3_6);
            bw.send_bits(count - 3, 2);
        } else if count <= 10 {
            send_code(bw, REPZ_3_10);
            bw.send_bits(count - 3, 3);
        } else {
            send_code(bw, REPZ_11_138);
            bw.send_bits(count - 11, 7);
        }
        count = 0;
        prevlen = curlen;
        (max_count, min_count) = if nextlen == 0 {
            (138, 3)
        } else if curlen == nextlen {
            (6, 3)
        } else {
            (7, 4)
        };
    }
}

/// `compress_block`: emit the buffered symbols with the given code tables.
fn compress_block(
    bw: &mut BitWriter,
    syms: &[(u16, u8)],
    tables: &Tables,
    (lcode, llen): (&[u16], &[u16]),
    (dcode, dlen): (&[u16], &[u16]),
) {
    for &(dist, lc) in syms {
        let lc = lc as usize;
        if dist == 0 {
            bw.send_bits(u32::from(lcode[lc]), u32::from(llen[lc]));
        } else {
            let code = tables.length_code[lc] as usize;
            let sym = code + LITERALS + 1;
            bw.send_bits(u32::from(lcode[sym]), u32::from(llen[sym]));
            let extra = EXTRA_LBITS[code];
            if extra != 0 {
                bw.send_bits(
                    (lc - tables.base_length[code] as usize) as u32,
                    u32::from(extra),
                );
            }
            let dist = dist as usize - 1;
            let code = tables.d_code(dist);
            bw.send_bits(u32::from(dcode[code]), u32::from(dlen[code]));
            let extra = EXTRA_DBITS[code];
            if extra != 0 {
                bw.send_bits(
                    (dist - tables.base_dist[code] as usize) as u32,
                    u32::from(extra),
                );
            }
        }
    }
    bw.send_bits(u32::from(lcode[END_BLOCK]), u32::from(llen[END_BLOCK]));
}

/// Symbol buffer, frequency counts and block emitter. zlib's `trees.c` and
/// gzip's `trees.c` share this code; they differ only in when a block is
/// cut, which the callers decide.
struct Trees {
    /// (distance, literal or length - 3); distance 0 marks a literal.
    syms: Vec<(u16, u8)>,
    ltree: Tree,
    dtree: Tree,
    bltree: Tree,
    huff: Huff,
    tables: Tables,
    bw: BitWriter,
}

impl Trees {
    fn new(sym_capacity: usize, out_capacity: usize) -> Trees {
        let mut t = Trees {
            syms: Vec::with_capacity(sym_capacity),
            ltree: Tree::new(),
            dtree: Tree::new(),
            bltree: Tree::new(),
            huff: Huff {
                heap: [0; HEAP_SIZE],
                heap_len: 0,
                heap_max: 0,
                depth: [0; HEAP_SIZE],
                bl_count: [0; MAX_BITS + 1],
                opt_len: 0,
                static_len: 0,
            },
            tables: Tables::new(),
            bw: BitWriter {
                out: Vec::with_capacity(out_capacity),
                buf: 0,
                nbits: 0,
            },
        };
        t.init_block();
        t
    }

    fn tally_lit(&mut self, c: u8) {
        self.syms.push((0, c));
        self.ltree.freq[c as usize] += 1;
    }

    /// `dist` is the match distance (1..=32768), `lc` the length minus 3.
    fn tally_dist(&mut self, dist: usize, lc: usize) {
        let dist = dist as u16;
        self.syms.push((dist, lc as u8));
        self.ltree.freq[self.tables.length_code[lc] as usize + LITERALS + 1] += 1;
        let dcode = self.tables.d_code(dist as usize - 1);
        self.dtree.freq[dcode] += 1;
    }

    fn init_block(&mut self) {
        self.ltree.freq[..L_CODES].fill(0);
        self.dtree.freq[..D_CODES].fill(0);
        self.bltree.freq[..BL_CODES].fill(0);
        self.ltree.freq[END_BLOCK] = 1;
        self.huff.opt_len = 0;
        self.huff.static_len = 0;
        self.syms.clear();
    }

    /// `_tr_flush_block` / `flush_block`: pick stored, static or dynamic
    /// coding for the buffered block. `buf` holds the block's input bytes
    /// if they are still in the window (`stored_len` of them).
    fn flush_block(&mut self, buf: Option<&[u8]>, stored_len: usize, last: bool) {
        let t = &self.tables;
        self.huff.build_tree(
            &mut self.ltree,
            &Desc {
                stree: Some(&t.static_llen),
                extra: &EXTRA_LBITS,
                extra_base: LITERALS + 1,
                elems: L_CODES,
                max_length: MAX_BITS,
            },
        );
        self.huff.build_tree(
            &mut self.dtree,
            &Desc {
                stree: Some(&t.static_dlen),
                extra: &EXTRA_DBITS,
                extra_base: 0,
                elems: D_CODES,
                max_length: MAX_BITS,
            },
        );
        // build_bl_tree
        scan_tree(&mut self.ltree, &mut self.bltree);
        scan_tree(&mut self.dtree, &mut self.bltree);
        self.huff.build_tree(
            &mut self.bltree,
            &Desc {
                stree: None,
                extra: &EXTRA_BLBITS,
                extra_base: 0,
                elems: BL_CODES,
                max_length: MAX_BL_BITS,
            },
        );
        let mut max_blindex = BL_CODES - 1;
        while max_blindex >= 3 && self.bltree.len[BL_ORDER[max_blindex]] == 0 {
            max_blindex -= 1;
        }
        self.huff.opt_len += 3 * (max_blindex as i64 + 1) + 5 + 5 + 4;

        let mut opt_lenb = (self.huff.opt_len + 3 + 7) as u64 >> 3;
        let static_lenb = (self.huff.static_len + 3 + 7) as u64 >> 3;
        if static_lenb <= opt_lenb {
            opt_lenb = static_lenb;
        }

        let last_bit = u32::from(last);
        match buf {
            Some(bytes) if stored_len as u64 + 4 <= opt_lenb => {
                self.bw.send_bits(last_bit, 3);
                self.bw.windup();
                let len = stored_len as u16;
                self.bw.out.extend_from_slice(&len.to_le_bytes());
                self.bw.out.extend_from_slice(&(!len).to_le_bytes());
                self.bw.out.extend_from_slice(bytes);
            }
            _ if static_lenb == opt_lenb => {
                self.bw.send_bits(2 + last_bit, 3);
                compress_block(
                    &mut self.bw,
                    &self.syms,
                    t,
                    (&t.static_lcode, &t.static_llen),
                    (&t.static_dcode, &t.static_dlen),
                );
            }
            _ => {
                self.bw.send_bits(4 + last_bit, 3);
                let lcodes = self.ltree.max_code + 1;
                let dcodes = self.dtree.max_code + 1;
                self.bw.send_bits((lcodes - 257) as u32, 5);
                self.bw.send_bits((dcodes - 1) as u32, 5);
                self.bw.send_bits((max_blindex + 1 - 4) as u32, 4);
                for &order in &BL_ORDER[..=max_blindex] {
                    self.bw.send_bits(u32::from(self.bltree.len[order]), 3);
                }
                send_tree(&mut self.bw, &self.ltree, lcodes - 1, &self.bltree);
                send_tree(&mut self.bw, &self.dtree, dcodes - 1, &self.bltree);
                compress_block(
                    &mut self.bw,
                    &self.syms,
                    t,
                    (&self.ltree.code, &self.ltree.len),
                    (&self.dtree.code, &self.dtree.len),
                );
            }
        }
        self.init_block();
        if last {
            self.bw.windup();
        }
    }
}

/// The window bytes of the block starting at `block_start` (if it has not
/// slid out) and its length.
fn block_bytes(window: &[u8], block_start: isize, strstart: usize) -> (Option<&[u8]>, usize) {
    let stored_len = (strstart as isize - block_start) as usize;
    let buf = (block_start >= 0).then(|| {
        let start = block_start as usize;
        &window[start..start + stored_len]
    });
    (buf, stored_len)
}

// ---------------------------------------------------------------------------
// zlib match finder and block driver (deflate.c)

struct Deflater<'a> {
    input: &'a [u8],
    next_in: usize,

    w_size: usize,
    w_mask: usize,
    window_size: usize,
    window: Vec<u8>,
    prev: Vec<u16>,
    head: Vec<u16>,
    ins_h: usize,
    hash_mask: usize,
    hash_shift: u32,

    strstart: usize,
    block_start: isize,
    lookahead: usize,
    insert: usize,
    match_length: usize,
    prev_length: usize,
    match_available: bool,
    match_start: usize,
    prev_match: usize,

    good_match: usize,
    max_lazy: usize,
    nice_match: usize,
    max_chain: usize,

    /// Symbols per block: `lit_bufsize - 1` (`sym_end` / `last_lit` rule).
    sym_end: usize,
    trees: Trees,
}

impl<'a> Deflater<'a> {
    fn new(input: &'a [u8], level: usize, mem_level: u8, w_bits: u8) -> Deflater<'a> {
        let w_size = 1usize << w_bits;
        let hash_bits = u32::from(mem_level) + 7;
        let hash_size = 1usize << hash_bits;
        let lit_bufsize = 1usize << (mem_level + 6);
        let (good_match, max_lazy, nice_match, max_chain) = CONFIG[level];
        Deflater {
            input,
            next_in: 0,
            w_size,
            w_mask: w_size - 1,
            window_size: 2 * w_size,
            window: vec![0; 2 * w_size],
            prev: vec![0; w_size],
            head: vec![0; hash_size],
            ins_h: 0,
            hash_mask: hash_size - 1,
            hash_shift: hash_bits.div_ceil(MIN_MATCH as u32),
            strstart: 0,
            block_start: 0,
            lookahead: 0,
            insert: 0,
            match_length: MIN_MATCH - 1,
            prev_length: MIN_MATCH - 1,
            match_available: false,
            match_start: 0,
            prev_match: 0,
            good_match,
            max_lazy,
            nice_match,
            max_chain,
            sym_end: lit_bufsize - 1,
            trees: Trees::new(lit_bufsize, input.len() / 2 + 64),
        }
    }

    fn max_dist(&self) -> usize {
        self.w_size - MIN_LOOKAHEAD
    }

    fn update_hash(&mut self, c: u8) {
        self.ins_h = ((self.ins_h << self.hash_shift) ^ c as usize) & self.hash_mask;
    }

    /// `INSERT_STRING`: hash the string at `pos`, link it in, and return
    /// the previous head of its chain.
    fn insert_string(&mut self, pos: usize) -> usize {
        self.update_hash(self.window[pos + MIN_MATCH - 1]);
        let head = self.head[self.ins_h];
        self.prev[pos & self.w_mask] = head;
        self.head[self.ins_h] = pos as u16;
        head as usize
    }

    fn slide_hash(&mut self) {
        let w = self.w_size;
        for p in self.head.iter_mut().chain(self.prev.iter_mut()) {
            let m = *p as usize;
            *p = if m >= w { (m - w) as u16 } else { 0 };
        }
    }

    fn fill_window(&mut self) {
        loop {
            let mut more = self.window_size - self.lookahead - self.strstart;
            if self.strstart >= self.w_size + self.max_dist() {
                let ws = self.w_size;
                self.window.copy_within(ws..2 * ws - more, 0);
                self.match_start = self.match_start.wrapping_sub(ws);
                self.strstart -= ws;
                self.block_start -= ws as isize;
                self.insert = self.insert.min(self.strstart);
                self.slide_hash();
                more += ws;
            }
            let avail = self.input.len() - self.next_in;
            if avail == 0 {
                break;
            }
            let n = avail.min(more);
            let dst = self.strstart + self.lookahead;
            self.window[dst..dst + n].copy_from_slice(&self.input[self.next_in..self.next_in + n]);
            self.next_in += n;
            self.lookahead += n;

            if self.lookahead + self.insert >= MIN_MATCH {
                let mut pos = self.strstart - self.insert;
                self.ins_h = self.window[pos] as usize;
                self.update_hash(self.window[pos + 1]);
                while self.insert > 0 {
                    self.update_hash(self.window[pos + MIN_MATCH - 1]);
                    self.prev[pos & self.w_mask] = self.head[self.ins_h];
                    self.head[self.ins_h] = pos as u16;
                    pos += 1;
                    self.insert -= 1;
                    if self.lookahead + self.insert < MIN_MATCH {
                        break;
                    }
                }
            }
            if self.lookahead >= MIN_LOOKAHEAD || self.next_in == self.input.len() {
                break;
            }
        }
    }

    /// `longest_match` (portable, non-`UNALIGNED_OK` variant). Sets
    /// `match_start`; returns the match length clamped to the lookahead.
    fn longest_match(&mut self, mut cur_match: usize) -> usize {
        let w = &self.window;
        let scan = self.strstart;
        let mut chain_length = self.max_chain;
        let mut best_len = self.prev_length;
        let mut match_start = self.match_start;
        let nice_match = self.nice_match.min(self.lookahead);
        let limit = self.strstart.saturating_sub(self.max_dist());
        let mut scan_end1 = w[scan + best_len - 1];
        let mut scan_end = w[scan + best_len];
        if self.prev_length >= self.good_match {
            chain_length >>= 2;
        }
        loop {
            let m = cur_match;
            if w[m + best_len] == scan_end
                && w[m + best_len - 1] == scan_end1
                && w[m] == w[scan]
                && w[m + 1] == w[scan + 1]
            {
                // Byte 2 is implied by the hash; compare from byte 3, up to
                // and including byte 258 (as zlib's unrolled loop does).
                let mut len = 3;
                while len <= MAX_MATCH && w[scan + len] == w[m + len] {
                    len += 1;
                }
                let len = len.min(MAX_MATCH);
                if len > best_len {
                    match_start = cur_match;
                    best_len = len;
                    if len >= nice_match {
                        break;
                    }
                    scan_end1 = w[scan + best_len - 1];
                    scan_end = w[scan + best_len];
                }
            }
            cur_match = self.prev[cur_match & self.w_mask] as usize;
            if cur_match <= limit {
                break;
            }
            chain_length -= 1;
            if chain_length == 0 {
                break;
            }
        }
        self.match_start = match_start;
        best_len.min(self.lookahead)
    }

    /// `_tr_tally_lit`; true when the block must be flushed.
    fn tally_lit(&mut self, c: u8) -> bool {
        self.trees.tally_lit(c);
        self.trees.syms.len() == self.sym_end
    }

    /// `_tr_tally_dist`; true when the block must be flushed.
    fn tally_dist(&mut self, dist: usize, lc: usize) -> bool {
        self.trees.tally_dist(dist, lc);
        self.trees.syms.len() == self.sym_end
    }

    /// `FLUSH_BLOCK_ONLY`.
    fn flush_block(&mut self, last: bool) {
        let (buf, stored_len) = block_bytes(&self.window, self.block_start, self.strstart);
        self.trees.flush_block(buf, stored_len, last);
        self.block_start = self.strstart as isize;
    }

    fn deflate_fast(&mut self) {
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead == 0 {
                    break;
                }
            }
            let mut hash_head = 0;
            if self.lookahead >= MIN_MATCH {
                hash_head = self.insert_string(self.strstart);
            }
            if hash_head != 0 && self.strstart - hash_head <= self.max_dist() {
                self.match_length = self.longest_match(hash_head);
            }
            let bflush;
            if self.match_length >= MIN_MATCH {
                bflush = self.tally_dist(
                    self.strstart - self.match_start,
                    self.match_length - MIN_MATCH,
                );
                self.lookahead -= self.match_length;
                if self.match_length <= self.max_lazy && self.lookahead >= MIN_MATCH {
                    self.match_length -= 1;
                    loop {
                        self.strstart += 1;
                        self.insert_string(self.strstart);
                        self.match_length -= 1;
                        if self.match_length == 0 {
                            break;
                        }
                    }
                    self.strstart += 1;
                } else {
                    self.strstart += self.match_length;
                    self.match_length = 0;
                    self.ins_h = self.window[self.strstart] as usize;
                    self.update_hash(self.window[self.strstart + 1]);
                }
            } else {
                bflush = self.tally_lit(self.window[self.strstart]);
                self.lookahead -= 1;
                self.strstart += 1;
            }
            if bflush {
                self.flush_block(false);
            }
        }
        self.flush_block(true);
    }

    fn deflate_slow(&mut self) {
        loop {
            if self.lookahead < MIN_LOOKAHEAD {
                self.fill_window();
                if self.lookahead == 0 {
                    break;
                }
            }
            let mut hash_head = 0;
            if self.lookahead >= MIN_MATCH {
                hash_head = self.insert_string(self.strstart);
            }
            self.prev_length = self.match_length;
            self.prev_match = self.match_start;
            self.match_length = MIN_MATCH - 1;

            if hash_head != 0
                && self.prev_length < self.max_lazy
                && self.strstart - hash_head <= self.max_dist()
            {
                self.match_length = self.longest_match(hash_head);
                if self.match_length == MIN_MATCH
                    && self.strstart.wrapping_sub(self.match_start) > TOO_FAR
                {
                    self.match_length = MIN_MATCH - 1;
                }
            }
            if self.prev_length >= MIN_MATCH && self.match_length <= self.prev_length {
                let max_insert = self.strstart + self.lookahead - MIN_MATCH;
                let bflush = self.tally_dist(
                    (self.strstart - 1).wrapping_sub(self.prev_match),
                    self.prev_length - MIN_MATCH,
                );
                self.lookahead -= self.prev_length - 1;
                self.prev_length -= 2;
                loop {
                    self.strstart += 1;
                    if self.strstart <= max_insert {
                        self.insert_string(self.strstart);
                    }
                    self.prev_length -= 1;
                    if self.prev_length == 0 {
                        break;
                    }
                }
                self.match_available = false;
                self.match_length = MIN_MATCH - 1;
                self.strstart += 1;
                if bflush {
                    self.flush_block(false);
                }
            } else if self.match_available {
                if self.tally_lit(self.window[self.strstart - 1]) {
                    self.flush_block(false);
                }
                self.strstart += 1;
                self.lookahead -= 1;
            } else {
                self.match_available = true;
                self.strstart += 1;
                self.lookahead -= 1;
            }
        }
        if self.match_available {
            self.tally_lit(self.window[self.strstart - 1]);
            self.match_available = false;
        }
        self.flush_block(true);
    }
}

// ---------------------------------------------------------------------------
// GNU gzip (gzip 1.x deflate.c / trees.c)

const GZ_WSIZE: usize = 0x8000;
const GZ_WINDOW_SIZE: usize = 2 * GZ_WSIZE;
const GZ_MAX_DIST: usize = GZ_WSIZE - MIN_LOOKAHEAD;
const GZ_HASH_BITS: u32 = 15;
const GZ_HASH_MASK: usize = (1 << GZ_HASH_BITS) - 1;
const GZ_H_SHIFT: u32 = GZ_HASH_BITS.div_ceil(MIN_MATCH as u32);
const GZ_LIT_BUFSIZE: usize = 0x8000;
const GZ_DIST_BUFSIZE: usize = 0x8000;
/// Slack past the window: gzip hashes up to two bytes beyond its 64 KiB
/// window at end of input (reading whatever follows it in memory). Those
/// hash entries are never searched, so zeros are as good as anything.
const GZ_SLACK: usize = 8;

/// Raw deflate stream that GNU gzip 1.x (`gzip -n -<level>`, no
/// `--rsyncable`) writes for a regular input file: the bytes between the
/// 10-byte gzip header and the 8-byte CRC/size trailer.
///
/// gzip's encoder descends from the same code as zlib but differs in
/// detail: fixed 32 KiB window and 2^15-entry hash, 32 Ki-symbol blocks
/// with an early cut every 4096 symbols when the block looks highly
/// compressible (levels 3-9), no `nice_match`/lookahead clamp inside the
/// match search, and stale window bytes past the end of input can steer
/// the final matches. All of that is reproduced here.
///
/// # Panics
/// If `level` is not 1..=9.
#[must_use]
pub fn deflate_gnu_gzip(data: &[u8], level: u8) -> Vec<u8> {
    assert!((1..=9).contains(&level), "gzip level {level} out of range");
    let mut g = GnuDeflater::new(data, usize::from(level));
    g.lm_init();
    if level <= 3 {
        g.deflate_fast();
    } else {
        g.deflate_slow();
    }
    g.trees.bw.out
}

struct GnuDeflater<'a> {
    input: &'a [u8],
    next_in: usize,
    eofile: bool,
    level: usize,

    window: Vec<u8>,
    prev: Vec<u16>,
    head: Vec<u16>,
    ins_h: usize,

    strstart: usize,
    block_start: isize,
    lookahead: usize,
    match_start: usize,
    prev_length: usize,

    good_match: usize,
    max_lazy: usize,
    nice_match: usize,
    max_chain: usize,

    /// Matches in the current block (`last_dist`).
    last_dist: usize,
    trees: Trees,
}

impl<'a> GnuDeflater<'a> {
    fn new(input: &'a [u8], level: usize) -> GnuDeflater<'a> {
        let (good_match, max_lazy, nice_match, max_chain) = CONFIG[level];
        GnuDeflater {
            input,
            next_in: 0,
            eofile: false,
            level,
            window: vec![0; GZ_WINDOW_SIZE + GZ_SLACK],
            prev: vec![0; GZ_WSIZE],
            head: vec![0; GZ_HASH_MASK + 1],
            ins_h: 0,
            strstart: 0,
            block_start: 0,
            lookahead: 0,
            match_start: 0,
            prev_length: MIN_MATCH - 1,
            good_match,
            max_lazy,
            nice_match,
            max_chain,
            last_dist: 0,
            trees: Trees::new(GZ_LIT_BUFSIZE, input.len() / 2 + 64),
        }
    }

    /// `read_buf` on a regular file: `read()` returns all that was asked
    /// for, up to end of file.
    fn read_buf(&mut self, dst: usize, size: usize) -> usize {
        let n = size.min(self.input.len() - self.next_in);
        self.window[dst..dst + n].copy_from_slice(&self.input[self.next_in..self.next_in + n]);
        self.next_in += n;
        n
    }

    fn update_hash(&mut self, c: u8) {
        self.ins_h = ((self.ins_h << GZ_H_SHIFT) ^ c as usize) & GZ_HASH_MASK;
    }

    fn insert_string(&mut self, pos: usize) -> usize {
        self.update_hash(self.window[pos + MIN_MATCH - 1]);
        let head = self.head[self.ins_h];
        self.prev[pos & (GZ_WSIZE - 1)] = head;
        self.head[self.ins_h] = pos as u16;
        head as usize
    }

    fn lm_init(&mut self) {
        self.lookahead = self.read_buf(0, GZ_WINDOW_SIZE);
        if self.lookahead == 0 {
            self.eofile = true;
            return;
        }
        while self.lookahead < MIN_LOOKAHEAD && !self.eofile {
            self.fill_window();
        }
        self.ins_h = 0;
        self.update_hash(self.window[0]);
        self.update_hash(self.window[1]);
    }

    fn fill_window(&mut self) {
        let mut more = GZ_WINDOW_SIZE - self.lookahead - self.strstart;
        if self.strstart >= GZ_WSIZE + GZ_MAX_DIST {
            // gzip moves the whole upper half, stale bytes included.
            self.window.copy_within(GZ_WSIZE..GZ_WINDOW_SIZE, 0);
            self.match_start = self.match_start.wrapping_sub(GZ_WSIZE);
            self.strstart -= GZ_WSIZE;
            self.block_start -= GZ_WSIZE as isize;
            for p in self.head.iter_mut().chain(self.prev.iter_mut()) {
                let m = *p as usize;
                *p = if m >= GZ_WSIZE {
                    (m - GZ_WSIZE) as u16
                } else {
                    0
                };
            }
            more += GZ_WSIZE;
        }
        if !self.eofile {
            let dst = self.strstart + self.lookahead;
            let n = self.read_buf(dst, more);
            if n == 0 {
                self.eofile = true;
                self.window[dst..dst + MIN_MATCH - 1].fill(0);
            } else {
                self.lookahead += n;
            }
        }
    }

    fn refill(&mut self) {
        while self.lookahead < MIN_LOOKAHEAD && !self.eofile {
            self.fill_window();
        }
    }

    /// gzip's `longest_match`: like zlib's but neither `nice_match` nor the
    /// result is clamped to the lookahead (callers clamp the length).
    fn longest_match(&mut self, mut cur_match: usize) -> usize {
        let w = &self.window;
        let scan = self.strstart;
        let mut chain_length = self.max_chain;
        let mut best_len = self.prev_length;
        let mut match_start = self.match_start;
        let limit = self.strstart.saturating_sub(GZ_MAX_DIST);
        let mut scan_end1 = w[scan + best_len - 1];
        let mut scan_end = w[scan + best_len];
        if self.prev_length >= self.good_match {
            chain_length >>= 2;
        }
        loop {
            let m = cur_match;
            if w[m + best_len] == scan_end
                && w[m + best_len - 1] == scan_end1
                && w[m] == w[scan]
                && w[m + 1] == w[scan + 1]
            {
                let mut len = 3;
                while len <= MAX_MATCH && w[scan + len] == w[m + len] {
                    len += 1;
                }
                let len = len.min(MAX_MATCH);
                if len > best_len {
                    match_start = cur_match;
                    best_len = len;
                    if len >= self.nice_match {
                        break;
                    }
                    scan_end1 = w[scan + best_len - 1];
                    scan_end = w[scan + best_len];
                }
            }
            cur_match = self.prev[cur_match & (GZ_WSIZE - 1)] as usize;
            if cur_match <= limit {
                break;
            }
            chain_length -= 1;
            if chain_length == 0 {
                break;
            }
        }
        self.match_start = match_start;
        best_len
    }

    /// `ct_tally`: buffer a symbol (`dist` 0 for a literal) and decide
    /// whether to end the block.
    fn tally(&mut self, dist: usize, lc: usize) -> bool {
        if dist == 0 {
            self.trees.tally_lit(lc as u8);
        } else {
            self.trees.tally_dist(dist, lc);
            self.last_dist += 1;
        }
        let last_lit = self.trees.syms.len();
        if self.level > 2 && last_lit.is_multiple_of(0x1000) {
            // Cut early if the block is already compressing well.
            let mut out_length = last_lit * 8;
            let in_length = (self.strstart as isize - self.block_start) as usize;
            for (freq, extra) in self.trees.dtree.freq.iter().zip(EXTRA_DBITS) {
                out_length += *freq as usize * (5 + extra as usize);
            }
            out_length >>= 3;
            if self.last_dist < last_lit / 2 && out_length < in_length / 2 {
                return true;
            }
        }
        last_lit == GZ_LIT_BUFSIZE - 1 || self.last_dist == GZ_DIST_BUFSIZE
    }

    /// `FLUSH_BLOCK` followed by `block_start = strstart`.
    fn flush_block(&mut self, last: bool) {
        let (buf, stored_len) = block_bytes(&self.window, self.block_start, self.strstart);
        self.trees.flush_block(buf, stored_len, last);
        self.last_dist = 0;
        self.block_start = self.strstart as isize;
    }

    fn deflate_fast(&mut self) {
        self.prev_length = MIN_MATCH - 1;
        let mut match_length = 0;
        while self.lookahead != 0 {
            let hash_head = self.insert_string(self.strstart);
            if hash_head != 0
                && self.strstart - hash_head <= GZ_MAX_DIST
                && self.strstart <= GZ_WINDOW_SIZE - MIN_LOOKAHEAD
            {
                match_length = self.longest_match(hash_head).min(self.lookahead);
            }
            let flush;
            if match_length >= MIN_MATCH {
                flush = self.tally(self.strstart - self.match_start, match_length - MIN_MATCH);
                self.lookahead -= match_length;
                if match_length <= self.max_lazy {
                    match_length -= 1;
                    loop {
                        self.strstart += 1;
                        self.insert_string(self.strstart);
                        match_length -= 1;
                        if match_length == 0 {
                            break;
                        }
                    }
                    self.strstart += 1;
                } else {
                    self.strstart += match_length;
                    match_length = 0;
                    self.ins_h = self.window[self.strstart] as usize;
                    self.update_hash(self.window[self.strstart + 1]);
                }
            } else {
                flush = self.tally(0, self.window[self.strstart] as usize);
                self.lookahead -= 1;
                self.strstart += 1;
            }
            if flush {
                self.flush_block(false);
            }
            self.refill();
        }
        self.flush_block(true);
    }

    fn deflate_slow(&mut self) {
        let mut match_available = false;
        let mut match_length = MIN_MATCH - 1;
        while self.lookahead != 0 {
            let hash_head = self.insert_string(self.strstart);
            self.prev_length = match_length;
            let prev_match = self.match_start;
            match_length = MIN_MATCH - 1;

            if hash_head != 0
                && self.prev_length < self.max_lazy
                && self.strstart - hash_head <= GZ_MAX_DIST
                && self.strstart <= GZ_WINDOW_SIZE - MIN_LOOKAHEAD
            {
                match_length = self.longest_match(hash_head).min(self.lookahead);
                if match_length == MIN_MATCH
                    && self.strstart.wrapping_sub(self.match_start) > TOO_FAR
                {
                    match_length -= 1;
                }
            }
            if self.prev_length >= MIN_MATCH && match_length <= self.prev_length {
                let flush = self.tally(
                    (self.strstart - 1).wrapping_sub(prev_match),
                    self.prev_length - MIN_MATCH,
                );
                self.lookahead -= self.prev_length - 1;
                self.prev_length -= 2;
                loop {
                    self.strstart += 1;
                    self.insert_string(self.strstart);
                    self.prev_length -= 1;
                    if self.prev_length == 0 {
                        break;
                    }
                }
                match_available = false;
                match_length = MIN_MATCH - 1;
                self.strstart += 1;
                if flush {
                    self.flush_block(false);
                }
            } else if match_available {
                if self.tally(0, self.window[self.strstart - 1] as usize) {
                    self.flush_block(false);
                }
                self.strstart += 1;
                self.lookahead -= 1;
            } else {
                match_available = true;
                self.strstart += 1;
                self.lookahead -= 1;
            }
            self.refill();
        }
        if match_available {
            self.tally(0, self.window[self.strstart - 1] as usize);
        }
        self.flush_block(true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal inflater (after zlib's `puff.c`) for round-trip checks.
    mod inflate {
        struct Bits<'a> {
            data: &'a [u8],
            pos: usize,
            bit: u32,
        }

        impl Bits<'_> {
            fn bits(&mut self, n: u32) -> usize {
                let mut v = 0;
                for i in 0..n {
                    let b = (self.data[self.pos] >> self.bit) & 1;
                    v |= usize::from(b) << i;
                    self.bit += 1;
                    if self.bit == 8 {
                        self.bit = 0;
                        self.pos += 1;
                    }
                }
                v
            }

            fn decode(&mut self, h: &Huffman) -> usize {
                let (mut code, mut first, mut index) = (0usize, 0usize, 0usize);
                for len in 1..16 {
                    code |= self.bits(1);
                    let count = h.counts[len];
                    if code < first + count {
                        return h.symbols[index + code - first];
                    }
                    index += count;
                    first = (first + count) << 1;
                    code <<= 1;
                }
                panic!("bad code");
            }
        }

        struct Huffman {
            counts: [usize; 16],
            symbols: Vec<usize>,
        }

        fn huffman(lens: &[usize]) -> Huffman {
            let mut counts = [0; 16];
            for &l in lens {
                counts[l] += 1;
            }
            counts[0] = 0;
            let mut offs = [0; 16];
            for len in 1..15 {
                offs[len + 1] = offs[len] + counts[len];
            }
            let mut symbols = vec![0; lens.len()];
            for (sym, &l) in lens.iter().enumerate() {
                if l != 0 {
                    symbols[offs[l]] = sym;
                    offs[l] += 1;
                }
            }
            Huffman { counts, symbols }
        }

        const LBASE: [usize; 29] = [
            3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99,
            115, 131, 163, 195, 227, 258,
        ];
        const LEXT: [u32; 29] = [
            0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
        ];
        const DBASE: [usize; 30] = [
            1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025,
            1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
        ];
        const DEXT: [u32; 30] = [
            0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12,
            12, 13, 13,
        ];
        const ORDER: [usize; 19] = [
            16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
        ];

        /// Inflate a raw deflate stream; also returns the bytes consumed.
        pub fn inflate(data: &[u8]) -> (Vec<u8>, usize) {
            let mut s = Bits {
                data,
                pos: 0,
                bit: 0,
            };
            let mut out: Vec<u8> = Vec::new();
            loop {
                let last = s.bits(1);
                match s.bits(2) {
                    0 => {
                        if s.bit != 0 {
                            s.bit = 0;
                            s.pos += 1;
                        }
                        let word = |i: usize| usize::from(data[i]) | usize::from(data[i + 1]) << 8;
                        let len = word(s.pos);
                        assert_eq!(len ^ 0xffff, word(s.pos + 2));
                        out.extend_from_slice(&data[s.pos + 4..s.pos + 4 + len]);
                        s.pos += 4 + len;
                    }
                    t @ (1 | 2) => {
                        let (lit, dist) = if t == 1 {
                            let mut l = [8; 288];
                            l[144..256].fill(9);
                            l[256..280].fill(7);
                            (huffman(&l), huffman(&[5; 30]))
                        } else {
                            let nlen = s.bits(5) + 257;
                            let ndist = s.bits(5) + 1;
                            let ncode = s.bits(4) + 4;
                            let mut cl = [0; 19];
                            for &o in &ORDER[..ncode] {
                                cl[o] = s.bits(3);
                            }
                            let clh = huffman(&cl);
                            let mut lens = Vec::new();
                            while lens.len() < nlen + ndist {
                                let sym = s.decode(&clh);
                                let (val, rep) = match sym {
                                    0..=15 => (sym, 1),
                                    16 => (*lens.last().unwrap(), 3 + s.bits(2)),
                                    17 => (0, 3 + s.bits(3)),
                                    _ => (0, 11 + s.bits(7)),
                                };
                                lens.extend(std::iter::repeat_n(val, rep));
                            }
                            assert_eq!(lens.len(), nlen + ndist);
                            (huffman(&lens[..nlen]), huffman(&lens[nlen..]))
                        };
                        loop {
                            match s.decode(&lit) {
                                lit @ 0..=255 => out.push(lit as u8),
                                256 => break,
                                sym => {
                                    let sym = sym - 257;
                                    let len = LBASE[sym] + s.bits(LEXT[sym]);
                                    let d = s.decode(&dist);
                                    let d = DBASE[d] + s.bits(DEXT[d]);
                                    for _ in 0..len {
                                        out.push(out[out.len() - d]);
                                    }
                                }
                            }
                        }
                    }
                    _ => panic!("bad block type"),
                }
                if last == 1 {
                    return (out, s.pos + usize::from(s.bit != 0));
                }
            }
        }
    }

    /// Deterministic test corpus: text-like runs, literal noise, byte runs
    /// and copies from up to 64 KiB back (beyond the deflate window).
    fn corpus(len: usize, seed: u32) -> Vec<u8> {
        let mut x = seed;
        let mut rnd = move || {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (x >> 16) as usize & 0x7fff
        };
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let n = rnd() % 2000 + 1;
            match rnd() % 4 {
                0 => out.extend((0..n).map(|_| b"etaoin shrdlu"[rnd() % 13])),
                1 => out.extend((0..n / 4).map(|_| rnd() as u8)),
                2 => out.extend(std::iter::repeat_n(rnd() as u8, n)),
                _ if !out.is_empty() => {
                    let back = ((rnd() << 1) | (rnd() & 1)) % out.len().min(65536) + 1;
                    let start = out.len() - back;
                    for i in 0..n {
                        out.push(out[start + i]);
                    }
                }
                _ => {}
            }
        }
        out.truncate(len);
        out
    }

    fn beer() -> Vec<u8> {
        (1..=5)
            .rev()
            .flat_map(|i| {
                format!("{i} bottles of beer on the wall, {i} bottles of beer.\n").into_bytes()
            })
            .collect()
    }

    fn lcg_bytes(n: usize) -> Vec<u8> {
        let mut x = 1u32;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345) & 0x7fff_ffff;
                (x >> 16) as u8
            })
            .collect()
    }

    /// 400 bytes over a skewed 5-letter alphabet (gives dynamic blocks).
    fn skewed() -> Vec<u8> {
        lcg_bytes(400)
            .into_iter()
            .map(|b| b"aaaaaaaabbbbccde"[usize::from(b & 15)])
            .collect()
    }

    // Expected bytes come from Python's `zlib.compressobj` (zlib 1.3.2) and
    // from `gzip -n -c` (GNU gzip 1.14) with header and trailer removed.

    const BEER9_SMALL: [u8; 63] = [
        0x33, 0x55, 0x48, 0xca, 0x2f, 0x29, 0xc9, 0x49, 0x2d, 0x56, 0xc8, 0x4f, 0x53, 0x48, 0x4a,
        0x4d, 0x2d, 0x52, 0xc8, 0xcf, 0x53, 0x28, 0xc9, 0x48, 0x55, 0x28, 0x4f, 0xcc, 0xc9, 0xd1,
        0x51, 0x30, 0x45, 0x97, 0xd6, 0xe3, 0x32, 0xc1, 0xaf, 0xc3, 0x04, 0x53, 0x87, 0x31, 0x7e,
        0x1d, 0xc6, 0x98, 0x3a, 0x8c, 0xf0, 0xeb, 0x30, 0xc2, 0xd4, 0x61, 0x88, 0x5f, 0x87, 0x21,
        0xa6, 0x0e, 0x00,
    ];

    #[test]
    fn zlib_known_vectors() {
        assert_eq!(deflate_zlib(b"", 6, 8, 15), [0x03, 0x00]);
        let hello: &[u8] = &[
            0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x22, 0xcb, 0xf3, 0x8b, 0x72, 0x52,
            0xb8, 0x00,
        ];
        assert_eq!(deflate_zlib(b"hello hello hello world\n", 1, 8, 15), hello);
        assert_eq!(deflate_zlib(b"hello hello hello world\n", 9, 8, 15), hello);

        let beer6: &[u8] = &[
            0x33, 0x55, 0x48, 0xca, 0x2f, 0x29, 0xc9, 0x49, 0x2d, 0x56, 0xc8, 0x4f, 0x53, 0x48,
            0x4a, 0x4d, 0x2d, 0x52, 0xc8, 0xcf, 0x53, 0x28, 0xc9, 0x48, 0x55, 0x28, 0x4f, 0xcc,
            0xc9, 0xd1, 0x51, 0x30, 0x45, 0x97, 0xd6, 0xe3, 0x32, 0xc1, 0xaf, 0x03, 0x43, 0x5a,
            0x8f, 0xcb, 0x18, 0xbf, 0x0e, 0x0c, 0x69, 0x3d, 0x2e, 0x23, 0xfc, 0x3a, 0x30, 0xa4,
            0xf5, 0xb8, 0x0c, 0xf1, 0xeb, 0xc0, 0x90, 0xd6, 0xe3, 0x02, 0x00,
        ];
        assert_eq!(deflate_zlib(&beer(), 6, 8, 15), beer6);
        let beer1: &[u8] = &[
            0x33, 0x55, 0x48, 0xca, 0x2f, 0x29, 0xc9, 0x49, 0x2d, 0x56, 0xc8, 0x4f, 0x53, 0x48,
            0x4a, 0x4d, 0x2d, 0x52, 0xc8, 0xcf, 0x53, 0x28, 0xc9, 0x48, 0x55, 0x28, 0x4f, 0xcc,
            0xc9, 0xd1, 0x51, 0x30, 0x45, 0x97, 0xd6, 0xe3, 0x32, 0x41, 0x17, 0x42, 0xd5, 0x81,
            0x21, 0xad, 0xc7, 0x65, 0x8c, 0x5f, 0x07, 0x86, 0xb4, 0x1e, 0x97, 0x11, 0x7e, 0x1d,
            0x18, 0xd2, 0x7a, 0x5c, 0x86, 0xf8, 0x75, 0x60, 0x48, 0xeb, 0x71, 0x01, 0x00,
        ];
        assert_eq!(deflate_zlib(&beer(), 1, 8, 15), beer1);
        assert_eq!(deflate_zlib(&beer(), 9, 1, 9), BEER9_SMALL);
        // window_bits 8 is promoted to 9.
        assert_eq!(deflate_zlib(&beer(), 9, 1, 8), BEER9_SMALL);

        let skew6: &[u8] = &[
            0x45, 0x90, 0xd1, 0x11, 0x04, 0x31, 0x08, 0x42, 0x6b, 0x05, 0xb4, 0xff, 0x16, 0x0e,
            0xd4, 0xec, 0xf9, 0x91, 0x18, 0x85, 0xe7, 0x18, 0x14, 0x48, 0x82, 0x80, 0x5a, 0x02,
            0xd0, 0xa8, 0x1c, 0x0e, 0xd7, 0xe5, 0x56, 0x7a, 0xa0, 0xb6, 0x13, 0xa9, 0x73, 0xa2,
            0x9a, 0xec, 0x9e, 0x92, 0xc4, 0x8a, 0xa8, 0x44, 0xd5, 0x3a, 0xfb, 0x99, 0x0c, 0x08,
            0x02, 0x42, 0x73, 0x99, 0xd1, 0xb9, 0x9b, 0x51, 0x33, 0x27, 0x34, 0xae, 0x36, 0x47,
            0x8d, 0xd5, 0x00, 0xc5, 0x64, 0x34, 0x54, 0xd5, 0xc3, 0x5f, 0xc0, 0x32, 0x70, 0xbc,
            0x17, 0xec, 0x2a, 0xd7, 0x6d, 0x63, 0x5d, 0x3f, 0x84, 0x6c, 0x00, 0x7e, 0xce, 0x09,
            0xbd, 0x34, 0xc9, 0x88, 0xad, 0xb1, 0x5b, 0xc3, 0xce, 0x24, 0xf1, 0xe4, 0x59, 0x71,
            0x85, 0xf3, 0xae, 0xd6, 0xee, 0x84, 0x95, 0xdc, 0x12, 0xbb, 0x56, 0xe7, 0x39, 0x57,
            0xa6, 0xf6, 0x01, 0xfe, 0xaa, 0x58, 0x6f, 0xb4, 0xbf, 0x0e, 0xb3, 0x2e, 0x1f, 0x99,
            0xdb, 0xf4, 0xcf, 0xff, 0x00,
        ];
        assert_eq!(deflate_zlib(&skewed(), 6, 8, 15), skew6);
    }

    #[test]
    fn zlib_stored_block_for_noise() {
        let noise = lcg_bytes(64);
        let out = deflate_zlib(&noise, 6, 8, 15);
        assert_eq!(out[..5], [0x01, 0x40, 0x00, 0xbf, 0xff]);
        assert_eq!(out[5..], noise[..]);
    }

    #[test]
    fn zlib_level0() {
        assert_eq!(deflate_zlib(b"", 0, 8, 15), [0x01, 0x00, 0x00, 0xff, 0xff]);
        let data = corpus(70_000, 3);
        let out = deflate_zlib(&data, 0, 8, 15);
        assert_eq!(out[..5], [0x00, 0xff, 0xff, 0x00, 0x00]);
        assert_eq!(out[65540..65545], [0x01, 0x71, 0x11, 0x8e, 0xee]);
        assert_eq!(inflate::inflate(&out), (data, out.len()));
    }

    #[test]
    fn gnu_gzip_known_vectors() {
        assert_eq!(deflate_gnu_gzip(b"", 6), [0x03, 0x00]);
        assert_eq!(deflate_gnu_gzip(&beer(), 9), BEER9_SMALL);
        let skew1: &[u8] = &[
            0x3d, 0x90, 0x89, 0x91, 0xc5, 0x30, 0x08, 0x43, 0x6b, 0x95, 0x80, 0xfe, 0x5b, 0xd8,
            0x27, 0xf9, 0x67, 0x33, 0x19, 0x73, 0xe8, 0x00, 0x5b, 0x2b, 0xdb, 0xb2, 0x34, 0x37,
            0x23, 0xe9, 0xb4, 0x39, 0xf8, 0xe8, 0x0f, 0x50, 0x30, 0x19, 0x28, 0x48, 0xa8, 0xe4,
            0xd6, 0x9e, 0x7d, 0xd7, 0xd6, 0x8c, 0x01, 0xa4, 0x1d, 0xcf, 0x3e, 0xe5, 0x7d, 0x22,
            0x0c, 0x62, 0xa1, 0xd1, 0x25, 0x44, 0x0f, 0x0f, 0x34, 0xa3, 0x3a, 0x27, 0x6e, 0x34,
            0x09, 0x24, 0x83, 0x6f, 0xa4, 0xbe, 0x10, 0x68, 0x0d, 0xcc, 0xdd, 0xab, 0xff, 0x33,
            0x78, 0x1e, 0x48, 0x5b, 0xd6, 0x85, 0xc3, 0xb7, 0x8b, 0x0d, 0x32, 0x27, 0xd6, 0x1a,
            0x87, 0xdc, 0x00, 0xbf, 0x4f, 0x59, 0x76, 0xda, 0xff, 0x49, 0xc9, 0x70, 0x50, 0x67,
            0x2b, 0xf5, 0x26, 0xd4, 0x8f, 0x93, 0x2b, 0x92, 0x76, 0x57, 0x7a, 0x7b, 0x5d, 0x31,
            0x70, 0x29, 0x0f, 0x88, 0x57, 0x47, 0x53, 0x66, 0x83, 0x54, 0x43, 0xf8, 0x4c, 0x7e,
            0xac, 0x48, 0x7f, 0xa3, 0x79, 0x3a, 0x9a, 0x34, 0x98, 0x19, 0x7a, 0xfe, 0x82, 0xbc,
            0xfc, 0x1f,
        ];
        assert_eq!(deflate_gnu_gzip(&skewed(), 1), skew1);
    }

    #[test]
    fn round_trips() {
        let data = corpus(150_000, 1);
        for level in 1..=9 {
            for (mem_level, window_bits) in [(8, 15), (9, 15), (1, 9), (4, 12)] {
                let out = deflate_zlib(&data, level, mem_level, window_bits);
                let (back, used) = inflate::inflate(&out);
                assert!(
                    back == data,
                    "zlib level {level} mem {mem_level} wbits {window_bits}"
                );
                assert_eq!(used, out.len());
            }
            let out = deflate_gnu_gzip(&data, level);
            let (back, used) = inflate::inflate(&out);
            assert!(back == data, "gzip level {level}");
            assert_eq!(used, out.len());
        }
        for len in [1, 2, 3, 4, 262, 263] {
            let small = corpus(len, 9);
            for level in [1, 4, 9] {
                assert_eq!(
                    inflate::inflate(&deflate_zlib(&small, level, 8, 15)).0,
                    small
                );
                assert_eq!(inflate::inflate(&deflate_gnu_gzip(&small, level)).0, small);
            }
        }
    }
}
