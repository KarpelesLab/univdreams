//! A port of xz-utils' liblzma LZMA2 encoder (`lzma_encoder.c`,
//! `lzma_encoder_optimum_normal.c`, `lzma2_encoder.c` and the BT4
//! match finder of `lz_encoder_mf.c`, as of 5.2 through 5.8, whose
//! output for these settings is the same), in normal mode: the mode
//! `xz -4` to `-9` use.
//!
//! [`lzma2_encode`] gives the raw LZMA2 data liblzma writes for a whole
//! input: LZMA chunks of at most 2 MiB uncompressed and 64 KiB
//! compressed, cut where liblzma cuts them, stored chunks where LZMA
//! doesn't shrink a chunk, and the end marker.
//!
//! The optimal parser is the LZMA SDK 4.x one [`super::sdk4`] ports,
//! with the C encoder's 4-bit price tables and match finder; the range
//! encoder normalizes before each symbol, which is when liblzma
//! measures a chunk's compressed size.

use super::{
    ALIGN_MASK, ALIGN_TABLE_SIZE, END_POS_MODEL_INDEX, LEN_LOW_SYMBOLS, LEN_MID_SYMBOLS,
    LEN_SYMBOLS_TOTAL, LIT_NEXT, MATCH_LEN_MAX, MATCH_LEN_MIN, MATCH_NEXT, NUM_ALIGN_BITS,
    NUM_FULL_DISTANCES, NUM_LEN_TO_POS_STATES, NUM_PB_STATES_MAX, NUM_POS_ENCODERS,
    NUM_POS_SLOT_BITS, NUM_REPS, NUM_STATES, PROB_INIT, Prices, REP_NEXT, SHORT_REP_NEXT,
    START_POS_MODEL_INDEX, TOP, len_to_pos_state, pos_slot,
};

const OPTS: u32 = 1 << 12;
const LOOP_INPUT_MAX: u32 = OPTS + 1;
const INFINITY: u32 = 1 << 30;
const CHUNK_MAX: usize = 1 << 16;
const UNCOMPRESSED_MAX: u32 = 1 << 21;
const HASH2_SIZE: u32 = 1 << 10;
const HASH3_SIZE: u32 = 1 << 16;
const FIX4: usize = (HASH2_SIZE + HASH3_SIZE) as usize;

/// LZMA2 encoder settings (`lzma_options_lzma` in normal mode, BT4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Options {
    pub dict_size: u32,
    pub lc: u32,
    pub lp: u32,
    pub pb: u32,
    pub nice_len: u32,
    /// Match finder depth; 0 for liblzma's default, `16 + nice_len / 2`.
    pub depth: u32,
}

impl Options {
    /// `lzma_lzma_preset` for levels 4 to 9 (normal mode), with
    /// `extreme` for the `-e` variants. `None` for the fast levels 0
    /// to 3 (and their non-extreme forms), which this port doesn't do.
    #[must_use]
    pub fn preset(level: u32, extreme: bool) -> Option<Options> {
        const DICT_POW2: [u32; 10] = [18, 20, 21, 22, 22, 23, 23, 24, 25, 26];
        if level > 9 || (level <= 3 && !extreme) {
            return None;
        }
        let (nice_len, depth) = if extreme {
            if level == 3 || level == 5 {
                (192, 0)
            } else {
                (273, 512)
            }
        } else {
            (
                match level {
                    4 => 16,
                    5 => 32,
                    _ => 64,
                },
                0,
            )
        };
        Some(Options {
            dict_size: 1 << DICT_POW2[level as usize],
            lc: 3,
            lp: 0,
            pb: 2,
            nice_len,
            depth,
        })
    }

    /// The LZMA2 dictionary-size property byte (`lzma_lzma2_props_encode`).
    #[must_use]
    pub fn dict_byte(&self) -> u8 {
        let mut d = self.dict_size.max(4096) - 1;
        d |= d >> 2;
        d |= d >> 3;
        d |= d >> 4;
        d |= d >> 8;
        d |= d >> 16;
        if d == u32::MAX {
            40
        } else {
            (pos_slot(d + 1) - 24) as u8
        }
    }
}

/// The range encoder, normalizing lazily as liblzma's does.
struct Rc {
    low: u64,
    cache_size: u64,
    range: u32,
    cache: u8,
    out: Vec<u8>,
}

impl Rc {
    fn new() -> Self {
        Rc {
            low: 0,
            cache_size: 1,
            range: u32::MAX,
            cache: 0,
            out: Vec::new(),
        }
    }

    fn shift_low(&mut self) {
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) != 0 {
            loop {
                self.out
                    .push(self.cache.wrapping_add((self.low >> 32) as u8));
                self.cache = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = (self.low >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = (self.low & 0x00FF_FFFF) << 8;
    }

    #[inline]
    fn normalize(&mut self) {
        if self.range < TOP {
            self.shift_low();
            self.range <<= 8;
        }
    }

    #[inline]
    fn bit(&mut self, prob: &mut u16, bit: u32) {
        self.normalize();
        let p = u32::from(*prob);
        let bound = (self.range >> 11) * p;
        if bit == 0 {
            self.range = bound;
            *prob = (p + ((2048 - p) >> 5)) as u16;
        } else {
            self.low += u64::from(bound);
            self.range -= bound;
            *prob = (p - (p >> 5)) as u16;
        }
    }

    fn tree(&mut self, probs: &mut [u16], bits: u32, sym: u32) {
        let mut m = 1usize;
        for i in (0..bits).rev() {
            let b = (sym >> i) & 1;
            self.bit(&mut probs[m], b);
            m = (m << 1) | b as usize;
        }
    }

    /// Reverse bit tree with model `m` at `probs[off + m - 1]`.
    fn reverse(&mut self, probs: &mut [u16], off: usize, bits: u32, mut sym: u32) {
        let mut m = 1usize;
        for _ in 0..bits {
            let b = sym & 1;
            sym >>= 1;
            self.bit(&mut probs[off + m - 1], b);
            m = (m << 1) | b as usize;
        }
    }

    fn direct(&mut self, value: u32, bits: u32) {
        for i in (0..bits).rev() {
            self.normalize();
            self.range >>= 1;
            if (value >> i) & 1 != 0 {
                self.low += u64::from(self.range);
            }
        }
    }

    /// Flush, returning the chunk's bytes, and reset.
    fn flush(&mut self) -> Vec<u8> {
        self.normalize();
        self.range = u32::MAX;
        for _ in 0..5 {
            self.shift_low();
        }
        let out = std::mem::take(&mut self.out);
        *self = Rc::new();
        out
    }

    /// `rc_pending`: bytes still to come out.
    fn pending(&self) -> u64 {
        self.cache_size + 5 - 1
    }
}

/// The BT4 match finder over the whole input.
struct Mf<'a> {
    data: &'a [u8],
    read_pos: usize,
    read_ahead: u32,
    offset: u32,
    cyclic_pos: u32,
    cyclic_size: u32,
    hash_mask: u32,
    depth: u32,
    nice_len: u32,
    hash: Vec<u32>,
    son: Vec<u32>,
    crc: [u32; 256],
}

impl<'a> Mf<'a> {
    fn new(data: &'a [u8], o: &Options) -> Self {
        let mut crc = [0u32; 256];
        for (i, c) in crc.iter_mut().enumerate() {
            let mut r = i as u32;
            for _ in 0..8 {
                r = (r >> 1) ^ (0xEDB8_8320 & (r & 1).wrapping_neg());
            }
            *c = r;
        }
        let mut hs = o.dict_size - 1;
        hs |= hs >> 1;
        hs |= hs >> 2;
        hs |= hs >> 4;
        hs |= hs >> 8;
        hs >>= 1;
        hs |= 0xFFFF;
        if hs > 1 << 24 {
            hs >>= 1;
        }
        let cyclic_size = o.dict_size + 1;
        let sons = (cyclic_size as usize).min(data.len() + 1);
        Mf {
            data,
            read_pos: 0,
            read_ahead: 0,
            offset: cyclic_size,
            cyclic_pos: 0,
            cyclic_size,
            hash_mask: hs,
            depth: if o.depth == 0 {
                16 + o.nice_len / 2
            } else {
                o.depth
            },
            nice_len: o.nice_len,
            hash: vec![0; hs as usize + 1 + FIX4],
            son: vec![0; sons * 2],
            crc,
        }
    }

    fn avail(&self) -> u32 {
        (self.data.len() - self.read_pos) as u32
    }

    fn move_pos(&mut self) {
        self.cyclic_pos += 1;
        if self.cyclic_pos == self.cyclic_size {
            self.cyclic_pos = 0;
        }
        self.read_pos += 1;
        if (self.read_pos as u32).wrapping_add(self.offset) == u32::MAX {
            self.normalize();
        }
    }

    fn normalize(&mut self) {
        let sub = u32::MAX - self.cyclic_size;
        for v in self.hash.iter_mut().chain(self.son.iter_mut()) {
            *v = v.saturating_sub(sub);
        }
        self.offset = self.offset.wrapping_sub(sub);
    }

    /// The header both find and skip run: the length limit, or `None`
    /// when too few bytes are left (the byte is passed over).
    fn limit(&mut self) -> Option<u32> {
        let avail = self.avail();
        if self.nice_len <= avail {
            Some(self.nice_len)
        } else if avail < 4 {
            // `move_pending`: no hashing, at the very end.
            self.read_pos += 1;
            None
        } else {
            Some(avail)
        }
    }

    fn hashes(&self) -> (usize, usize, usize) {
        let d = &self.data[self.read_pos..self.read_pos + 4];
        let temp = self.crc[d[0] as usize] ^ u32::from(d[1]);
        let h2 = temp & (HASH2_SIZE - 1);
        let h3 = (temp ^ (u32::from(d[2]) << 8)) & (HASH3_SIZE - 1);
        let hv = (temp ^ (u32::from(d[2]) << 8) ^ (self.crc[d[3] as usize] << 5)) & self.hash_mask;
        (
            h2 as usize,
            HASH2_SIZE as usize + h3 as usize,
            FIX4 + hv as usize,
        )
    }

    fn match_len(&self, a: usize, b: usize, mut len: u32, limit: u32) -> u32 {
        while len < limit && self.data[a + len as usize] == self.data[b + len as usize] {
            len += 1;
        }
        len
    }

    /// `bt_find_func` / `bt_skip_func`.
    fn tree(
        &mut self,
        len_limit: u32,
        pos: u32,
        mut cur_match: u32,
        mut len_best: u32,
        mut out: Option<(&mut [(u32, u32)], &mut usize)>,
    ) {
        let cyc = self.cyclic_pos as usize;
        let mut ptr0 = (cyc << 1) + 1;
        let mut ptr1 = cyc << 1;
        let (mut len0, mut len1) = (0u32, 0u32);
        let mut depth = self.depth;
        let cur = self.read_pos;
        loop {
            let delta = pos.wrapping_sub(cur_match);
            if depth == 0 || delta >= self.cyclic_size {
                self.son[ptr0] = 0;
                self.son[ptr1] = 0;
                return;
            }
            depth -= 1;
            let pair =
                ((self
                    .cyclic_pos
                    .wrapping_sub(delta)
                    .wrapping_add(if delta > self.cyclic_pos {
                        self.cyclic_size
                    } else {
                        0
                    }))
                    << 1) as usize;
            let pb = cur - delta as usize;
            let mut len = len0.min(len1);
            if self.data[pb + len as usize] == self.data[cur + len as usize] {
                len = self.match_len(pb, cur, len + 1, len_limit);
                let record = match &mut out {
                    Some(_) => len_best < len,
                    None => true,
                };
                if record {
                    if let Some((m, n)) = &mut out {
                        len_best = len;
                        m[**n] = (len, delta - 1);
                        **n += 1;
                    }
                    if len == len_limit {
                        self.son[ptr1] = self.son[pair];
                        self.son[ptr0] = self.son[pair + 1];
                        return;
                    }
                }
            }
            if self.data[pb + len as usize] < self.data[cur + len as usize] {
                self.son[ptr1] = cur_match;
                ptr1 = pair + 1;
                cur_match = self.son[ptr1];
                len1 = len;
            } else {
                self.son[ptr0] = cur_match;
                ptr0 = pair;
                cur_match = self.son[ptr0];
                len0 = len;
            }
        }
    }

    /// `lzma_mf_bt4_find`: matches into `m`, their count returned.
    fn find(&mut self, m: &mut [(u32, u32)]) -> usize {
        let Some(len_limit) = self.limit() else {
            return 0;
        };
        let pos = (self.read_pos as u32).wrapping_add(self.offset);
        let (h2, h3, hv) = self.hashes();
        let mut delta2 = pos.wrapping_sub(self.hash[h2]);
        let delta3 = pos.wrapping_sub(self.hash[h3]);
        let cur_match = self.hash[hv];
        self.hash[h2] = pos;
        self.hash[h3] = pos;
        self.hash[hv] = pos;
        let cur = self.read_pos;
        let mut len_best = 1;
        let mut count = 0;
        if delta2 < self.cyclic_size && self.data[cur - delta2 as usize] == self.data[cur] {
            len_best = 2;
            m[0] = (2, delta2 - 1);
            count = 1;
        }
        if delta2 != delta3
            && delta3 < self.cyclic_size
            && self.data[cur - delta3 as usize] == self.data[cur]
        {
            len_best = 3;
            m[count] = (0, delta3 - 1);
            count += 1;
            delta2 = delta3;
        }
        if count != 0 {
            len_best = self.match_len(cur, cur - delta2 as usize, len_best, len_limit);
            m[count - 1].0 = len_best;
            if len_best == len_limit {
                self.tree(len_limit, pos, cur_match, 0, None);
                self.move_pos();
                return count;
            }
        }
        if len_best < 3 {
            len_best = 3;
        }
        self.tree(len_limit, pos, cur_match, len_best, Some((m, &mut count)));
        self.move_pos();
        count
    }

    /// `lzma_mf_bt4_skip`.
    fn skip(&mut self, amount: u32) {
        for _ in 0..amount {
            let Some(len_limit) = self.limit() else {
                continue;
            };
            let pos = (self.read_pos as u32).wrapping_add(self.offset);
            let (h2, h3, hv) = self.hashes();
            let cur_match = self.hash[hv];
            self.hash[h2] = pos;
            self.hash[h3] = pos;
            self.hash[hv] = pos;
            self.tree(len_limit, pos, cur_match, 0, None);
            self.move_pos();
        }
    }
}

/// A length encoder and its price table.
struct LenEnc {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; NUM_PB_STATES_MAX],
    mid: [[u16; 8]; NUM_PB_STATES_MAX],
    high: [u16; 256],
    prices: [[u32; LEN_SYMBOLS_TOTAL]; NUM_PB_STATES_MAX],
    table_size: u32,
    counters: [u32; NUM_PB_STATES_MAX],
}

impl LenEnc {
    fn new(table_size: u32) -> Self {
        LenEnc {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [[PROB_INIT; 8]; NUM_PB_STATES_MAX],
            mid: [[PROB_INIT; 8]; NUM_PB_STATES_MAX],
            high: [PROB_INIT; 256],
            prices: [[0; LEN_SYMBOLS_TOTAL]; NUM_PB_STATES_MAX],
            table_size,
            counters: [0; NUM_PB_STATES_MAX],
        }
    }

    fn update_prices(&mut self, ps: usize, pp: &Prices) {
        self.counters[ps] = self.table_size;
        let a0 = pp.p0(self.choice);
        let a1 = pp.p1(self.choice);
        let b0 = a1 + pp.p0(self.choice2);
        let b1 = a1 + pp.p1(self.choice2);
        for i in 0..self.table_size {
            self.prices[ps][i as usize] = if i < LEN_LOW_SYMBOLS {
                a0 + pp.tree(&self.low[ps], 3, i)
            } else if i < LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS {
                b0 + pp.tree(&self.mid[ps], 3, i - LEN_LOW_SYMBOLS)
            } else {
                b1 + pp.tree(&self.high, 8, i - LEN_LOW_SYMBOLS - LEN_MID_SYMBOLS)
            };
        }
    }

    /// Encode `len`. liblzma's range encoder only queues the bits here
    /// (they are coded before the next symbol), so a price table due
    /// now is computed from the probabilities before them.
    fn encode(&mut self, rc: &mut Rc, len: u32, ps: usize, pp: &Prices) {
        self.counters[ps] -= 1;
        if self.counters[ps] == 0 {
            self.update_prices(ps, pp);
        }
        let sym = len - MATCH_LEN_MIN;
        if sym < LEN_LOW_SYMBOLS {
            rc.bit(&mut self.choice, 0);
            rc.tree(&mut self.low[ps], 3, sym);
        } else {
            rc.bit(&mut self.choice, 1);
            if sym < LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS {
                rc.bit(&mut self.choice2, 0);
                rc.tree(&mut self.mid[ps], 3, sym - LEN_LOW_SYMBOLS);
            } else {
                rc.bit(&mut self.choice2, 1);
                rc.tree(&mut self.high, 8, sym - LEN_LOW_SYMBOLS - LEN_MID_SYMBOLS);
            }
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Optimal {
    state: u8,
    prev1_is_literal: bool,
    prev2: bool,
    pos_prev2: u32,
    back_prev2: u32,
    price: u32,
    pos_prev: u32,
    back_prev: u32,
    backs: [u32; NUM_REPS],
}

impl Optimal {
    fn make_literal(&mut self) {
        self.back_prev = u32::MAX;
        self.prev1_is_literal = false;
    }

    fn make_short_rep(&mut self) {
        self.back_prev = 0;
        self.prev1_is_literal = false;
    }
}

struct Encoder<'a> {
    mf: Mf<'a>,
    rc: Rc,
    pp: Prices,
    opts: Vec<Optimal>,
    opts_end_index: u32,
    opts_current_index: u32,
    matches: [(u32, u32); MATCH_LEN_MAX as usize + 1],
    matches_count: usize,
    longest_match_length: u32,
    state: u8,
    reps: [u32; NUM_REPS],
    lc: u32,
    lp_mask: u32,
    pb_mask: u32,
    is_initialized: bool,
    match_price_count: u32,
    align_price_count: u32,
    dist_table_size: u32,
    dist_slot_prices: [[u32; 64]; NUM_LEN_TO_POS_STATES],
    dist_prices: [[u32; NUM_FULL_DISTANCES as usize]; NUM_LEN_TO_POS_STATES],
    align_prices: [u32; ALIGN_TABLE_SIZE],
    lit: Vec<u16>,
    is_match: [[u16; NUM_PB_STATES_MAX]; NUM_STATES],
    is_rep: [u16; NUM_STATES],
    is_rep0: [u16; NUM_STATES],
    is_rep1: [u16; NUM_STATES],
    is_rep2: [u16; NUM_STATES],
    is_rep0_long: [[u16; NUM_PB_STATES_MAX]; NUM_STATES],
    dist_slot: [[u16; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
    dist_special: [u16; NUM_POS_ENCODERS],
    dist_align: [u16; ALIGN_TABLE_SIZE],
    match_len: LenEnc,
    rep_len: LenEnc,
}

impl<'a> Encoder<'a> {
    fn new(data: &'a [u8], o: &Options) -> Box<Self> {
        let mut log_size = 0;
        while (1u64 << log_size) < u64::from(o.dict_size) {
            log_size += 1;
        }
        let table = o.nice_len + 1 - MATCH_LEN_MIN;
        let mut e = Box::new(Encoder {
            mf: Mf::new(data, o),
            rc: Rc::new(),
            pp: Prices::new(),
            opts: vec![Optimal::default(); OPTS as usize],
            opts_end_index: 0,
            opts_current_index: 0,
            matches: [(0, 0); MATCH_LEN_MAX as usize + 1],
            matches_count: 0,
            longest_match_length: 0,
            state: 0,
            reps: [0; NUM_REPS],
            lc: o.lc,
            lp_mask: (1 << o.lp) - 1,
            pb_mask: (1 << o.pb) - 1,
            is_initialized: false,
            match_price_count: 0,
            align_price_count: 0,
            dist_table_size: log_size * 2,
            dist_slot_prices: [[0; 64]; NUM_LEN_TO_POS_STATES],
            dist_prices: [[0; NUM_FULL_DISTANCES as usize]; NUM_LEN_TO_POS_STATES],
            align_prices: [0; ALIGN_TABLE_SIZE],
            lit: vec![PROB_INIT; 0x300 << (o.lc + o.lp)],
            is_match: [[PROB_INIT; NUM_PB_STATES_MAX]; NUM_STATES],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep0: [PROB_INIT; NUM_STATES],
            is_rep1: [PROB_INIT; NUM_STATES],
            is_rep2: [PROB_INIT; NUM_STATES],
            is_rep0_long: [[PROB_INIT; NUM_PB_STATES_MAX]; NUM_STATES],
            dist_slot: [[PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
            dist_special: [PROB_INIT; NUM_POS_ENCODERS],
            dist_align: [PROB_INIT; ALIGN_TABLE_SIZE],
            match_len: LenEnc::new(table),
            rep_len: LenEnc::new(table),
        });
        e.reset();
        e
    }

    /// `lzma_lzma_encoder_reset`, keeping the match finder.
    fn reset(&mut self) {
        self.rc = Rc::new();
        self.state = 0;
        self.reps = [0; NUM_REPS];
        self.lit.fill(PROB_INIT);
        for s in 0..NUM_STATES {
            self.is_match[s] = [PROB_INIT; NUM_PB_STATES_MAX];
            self.is_rep0_long[s] = [PROB_INIT; NUM_PB_STATES_MAX];
        }
        self.is_rep = [PROB_INIT; NUM_STATES];
        self.is_rep0 = [PROB_INIT; NUM_STATES];
        self.is_rep1 = [PROB_INIT; NUM_STATES];
        self.is_rep2 = [PROB_INIT; NUM_STATES];
        self.dist_special = [PROB_INIT; NUM_POS_ENCODERS];
        self.dist_slot = [[PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES];
        self.dist_align = [PROB_INIT; ALIGN_TABLE_SIZE];
        let table = self.match_len.table_size;
        self.match_len = LenEnc::new(table);
        self.rep_len = LenEnc::new(table);
        for ps in 0..=self.pb_mask as usize {
            self.match_len.update_prices(ps, &self.pp);
            self.rep_len.update_prices(ps, &self.pp);
        }
        self.match_price_count = u32::MAX / 2;
        self.align_price_count = u32::MAX / 2;
        self.opts_end_index = 0;
        self.opts_current_index = 0;
    }

    fn lit_base(&self, pos: u32, prev: u8) -> usize {
        ((((pos & self.lp_mask) << self.lc) + (u32::from(prev) >> (8 - self.lc))) * 0x300) as usize
    }

    fn literal_price(&self, pos: u32, prev: u8, matched: bool, match_byte: u8, sym: u8) -> u32 {
        let b = self.lit_base(pos, prev);
        let probs = &self.lit[b..b + 0x300];
        if matched {
            self.pp
                .literal_matched(probs, u32::from(sym), u32::from(match_byte))
        } else {
            self.pp.literal(probs, u32::from(sym))
        }
    }

    fn short_rep_price(&self, state: u8, ps: usize) -> u32 {
        let s = state as usize;
        self.pp.p0(self.is_rep0[s]) + self.pp.p0(self.is_rep0_long[s][ps])
    }

    fn pure_rep_price(&self, rep: usize, state: u8, ps: usize) -> u32 {
        let s = state as usize;
        if rep == 0 {
            self.pp.p0(self.is_rep0[s]) + self.pp.p1(self.is_rep0_long[s][ps])
        } else {
            let mut price = self.pp.p1(self.is_rep0[s]);
            if rep == 1 {
                price += self.pp.p0(self.is_rep1[s]);
            } else {
                price += self.pp.p1(self.is_rep1[s]);
                price += self.pp.get(self.is_rep2[s], rep as u32 - 2);
            }
            price
        }
    }

    fn rep_price(&self, rep: usize, len: u32, state: u8, ps: usize) -> u32 {
        self.rep_len.prices[ps][(len - MATCH_LEN_MIN) as usize]
            + self.pure_rep_price(rep, state, ps)
    }

    fn dist_len_price(&self, dist: u32, len: u32, ps: usize) -> u32 {
        let ds = len_to_pos_state(len);
        let price = if dist < NUM_FULL_DISTANCES {
            self.dist_prices[ds][dist as usize]
        } else {
            self.dist_slot_prices[ds][pos_slot(dist) as usize]
                + self.align_prices[(dist & ALIGN_MASK) as usize]
        };
        price + self.match_len.prices[ps][(len - MATCH_LEN_MIN) as usize]
    }

    fn fill_dist_prices(&mut self) {
        for ds in 0..NUM_LEN_TO_POS_STATES {
            for slot in 0..self.dist_table_size {
                self.dist_slot_prices[ds][slot as usize] =
                    self.pp.tree(&self.dist_slot[ds], NUM_POS_SLOT_BITS, slot);
            }
            for slot in END_POS_MODEL_INDEX..self.dist_table_size {
                self.dist_slot_prices[ds][slot as usize] += ((slot >> 1) - 1 - NUM_ALIGN_BITS) << 4;
            }
            for i in 0..START_POS_MODEL_INDEX as usize {
                self.dist_prices[ds][i] = self.dist_slot_prices[ds][i];
            }
        }
        for i in START_POS_MODEL_INDEX..NUM_FULL_DISTANCES {
            let slot = pos_slot(i);
            let footer = (slot >> 1) - 1;
            let base = (2 | (slot & 1)) << footer;
            let price =
                self.pp
                    .reverse(&self.dist_special, (base - slot) as usize, footer, i - base);
            for ds in 0..NUM_LEN_TO_POS_STATES {
                self.dist_prices[ds][i as usize] = price + self.dist_slot_prices[ds][slot as usize];
            }
        }
        self.match_price_count = 0;
    }

    fn fill_align_prices(&mut self) {
        for i in 0..ALIGN_TABLE_SIZE {
            self.align_prices[i] = self
                .pp
                .reverse(&self.dist_align, 1, NUM_ALIGN_BITS, i as u32);
        }
        self.align_price_count = 0;
    }

    /// `lzma_mf_find`: (longest length, match count); the matches in
    /// `self.matches`.
    fn mf_find(&mut self) -> (u32, usize) {
        let count = self.mf.find(&mut self.matches);
        let mut len_best = 0;
        if count > 0 {
            len_best = self.matches[count - 1].0;
            if len_best == self.mf.nice_len {
                let limit = (self.mf.avail() + 1).min(MATCH_LEN_MAX);
                let p1 = self.mf.read_pos - 1;
                let p2 = p1 - self.matches[count - 1].1 as usize - 1;
                len_best = self.mf.match_len(p1, p2, len_best, limit);
            }
        }
        self.mf.read_ahead += 1;
        (len_best, count)
    }

    fn mf_skip(&mut self, n: u32) {
        if n != 0 {
            self.mf.skip(n);
            self.mf.read_ahead += n;
        }
    }

    /// The byte `i` after the one being coded (`buf[i]` in liblzma).
    #[inline]
    fn byte(&self, i: i64) -> u8 {
        self.mf.data[(self.mf.read_pos as i64 - 1 + i) as usize]
    }

    fn backward(&mut self, mut cur: u32) -> (u32, u32) {
        self.opts_end_index = cur;
        let mut pos_mem = self.opts[cur as usize].pos_prev;
        let mut back_mem = self.opts[cur as usize].back_prev;
        loop {
            let o = self.opts[cur as usize];
            if o.prev1_is_literal {
                let pm = pos_mem as usize;
                self.opts[pm].make_literal();
                self.opts[pm].pos_prev = pos_mem - 1;
                if o.prev2 {
                    self.opts[pm - 1].prev1_is_literal = false;
                    self.opts[pm - 1].pos_prev = o.pos_prev2;
                    self.opts[pm - 1].back_prev = o.back_prev2;
                }
            }
            let pos_prev = pos_mem;
            let back_cur = back_mem;
            back_mem = self.opts[pos_prev as usize].back_prev;
            pos_mem = self.opts[pos_prev as usize].pos_prev;
            self.opts[pos_prev as usize].back_prev = back_cur;
            self.opts[pos_prev as usize].pos_prev = cur;
            cur = pos_prev;
            if cur == 0 {
                break;
            }
        }
        self.opts_current_index = self.opts[0].pos_prev;
        (self.opts[0].pos_prev, self.opts[0].back_prev)
    }

    fn set_opt(&mut self, at: u32, price: u32, pos_prev: u32, back_prev: u32) -> bool {
        let o = &mut self.opts[at as usize];
        if price < o.price {
            o.price = price;
            o.pos_prev = pos_prev;
            o.back_prev = back_prev;
            o.prev1_is_literal = false;
            true
        } else {
            false
        }
    }

    fn extend_end(&mut self, len_end: &mut u32, to: u32) {
        while *len_end < to {
            *len_end += 1;
            self.opts[*len_end as usize].price = INFINITY;
        }
    }

    /// `helper1`: `Err((len, back))` for a decision made at once, else
    /// the end of the price table.
    fn helper1(&mut self, position: u32) -> Result<u32, (u32, u32)> {
        let nice_len = self.mf.nice_len;
        let (len_main, matches_count) = if self.mf.read_ahead == 0 {
            self.mf_find()
        } else {
            (self.longest_match_length, self.matches_count)
        };
        let buf_avail = (self.mf.avail() + 1).min(MATCH_LEN_MAX);
        if buf_avail < 2 {
            return Err((1, u32::MAX));
        }
        let mut rep_lens = [0u32; NUM_REPS];
        let mut rep_max = 0;
        for i in 0..NUM_REPS {
            let bo = i64::from(self.reps[i]) + 1;
            if self.byte(0) != self.byte(-bo) || self.byte(1) != self.byte(1 - bo) {
                continue;
            }
            let a = self.mf.read_pos - 1;
            rep_lens[i] = self.mf.match_len(a, a - bo as usize, 2, buf_avail);
            if rep_lens[i] > rep_lens[rep_max] {
                rep_max = i;
            }
        }
        if rep_lens[rep_max] >= nice_len {
            let len = rep_lens[rep_max];
            self.mf_skip(len - 1);
            return Err((len, rep_max as u32));
        }
        if len_main >= nice_len {
            let back = self.matches[matches_count - 1].1 + NUM_REPS as u32;
            self.mf_skip(len_main - 1);
            return Err((len_main, back));
        }
        let cur_byte = self.byte(0);
        let match_byte = self.byte(-i64::from(self.reps[0]) - 1);
        if len_main < 2 && cur_byte != match_byte && rep_lens[rep_max] < 2 {
            return Err((1, u32::MAX));
        }
        let state = self.state;
        self.opts[0].state = state;
        let ps = (position & self.pb_mask) as usize;
        let s = state as usize;
        self.opts[1].price = self.pp.p0(self.is_match[s][ps])
            + self.literal_price(position, self.byte(-1), state >= 7, match_byte, cur_byte);
        self.opts[1].make_literal();
        let match_price = self.pp.p1(self.is_match[s][ps]);
        let rep_match_price = match_price + self.pp.p1(self.is_rep[s]);
        if match_byte == cur_byte {
            let p = rep_match_price + self.short_rep_price(state, ps);
            if p < self.opts[1].price {
                self.opts[1].price = p;
                self.opts[1].make_short_rep();
            }
        }
        let len_end = len_main.max(rep_lens[rep_max]);
        if len_end < 2 {
            return Err((1, self.opts[1].back_prev));
        }
        self.opts[1].pos_prev = 0;
        self.opts[0].backs = self.reps;
        let mut len = len_end;
        loop {
            self.opts[len as usize].price = INFINITY;
            len -= 1;
            if len < 2 {
                break;
            }
        }
        for i in 0..NUM_REPS {
            let mut rl = rep_lens[i];
            if rl < 2 {
                continue;
            }
            let price = rep_match_price + self.pure_rep_price(i, state, ps);
            loop {
                let p = price + self.rep_len.prices[ps][(rl - 2) as usize];
                self.set_opt(rl, p, 0, i as u32);
                rl -= 1;
                if rl < 2 {
                    break;
                }
            }
        }
        let normal_match_price = match_price + self.pp.p0(self.is_rep[s]);
        let mut len = if rep_lens[0] >= 2 { rep_lens[0] + 1 } else { 2 };
        if len <= len_main {
            let mut i = 0;
            while len > self.matches[i].0 {
                i += 1;
            }
            loop {
                let dist = self.matches[i].1;
                let p = normal_match_price + self.dist_len_price(dist, len, ps);
                self.set_opt(len, p, 0, dist + NUM_REPS as u32);
                if len == self.matches[i].0 {
                    i += 1;
                    if i == matches_count {
                        break;
                    }
                }
                len += 1;
            }
        }
        Ok(len_end)
    }

    #[allow(clippy::too_many_lines)]
    fn helper2(
        &mut self,
        reps: &mut [u32; NUM_REPS],
        mut len_end: u32,
        position: u32,
        cur: u32,
        buf_avail_full: u32,
    ) -> u32 {
        let nice_len = self.mf.nice_len;
        let mut matches_count = self.matches_count;
        let mut new_len = self.longest_match_length;
        let cur_opt = self.opts[cur as usize];
        let mut pos_prev = cur_opt.pos_prev;
        let mut state;
        if cur_opt.prev1_is_literal {
            pos_prev -= 1;
            if cur_opt.prev2 {
                state = self.opts[cur_opt.pos_prev2 as usize].state;
                state = if cur_opt.back_prev2 < NUM_REPS as u32 {
                    REP_NEXT[state as usize]
                } else {
                    MATCH_NEXT[state as usize]
                };
            } else {
                state = self.opts[pos_prev as usize].state;
            }
            state = LIT_NEXT[state as usize];
        } else {
            state = self.opts[pos_prev as usize].state;
        }
        if pos_prev == cur - 1 {
            state = if cur_opt.back_prev == 0 {
                SHORT_REP_NEXT[state as usize]
            } else {
                LIT_NEXT[state as usize]
            };
        } else {
            let pos;
            if cur_opt.prev1_is_literal && cur_opt.prev2 {
                pos_prev = cur_opt.pos_prev2;
                pos = cur_opt.back_prev2;
                state = REP_NEXT[state as usize];
            } else {
                pos = cur_opt.back_prev;
                state = if pos < NUM_REPS as u32 {
                    REP_NEXT[state as usize]
                } else {
                    MATCH_NEXT[state as usize]
                };
            }
            let prev = self.opts[pos_prev as usize].backs;
            if pos < NUM_REPS as u32 {
                let pos = pos as usize;
                reps[0] = prev[pos];
                let mut i = 1;
                while i <= pos {
                    reps[i] = prev[i - 1];
                    i += 1;
                }
                while i < NUM_REPS {
                    reps[i] = prev[i];
                    i += 1;
                }
            } else {
                reps[0] = pos - NUM_REPS as u32;
                reps[1..].copy_from_slice(&prev[..NUM_REPS - 1]);
            }
        }
        self.opts[cur as usize].state = state;
        self.opts[cur as usize].backs = *reps;
        let cur_price = cur_opt.price;
        let cur_byte = self.byte(0);
        let match_byte = self.byte(-i64::from(reps[0]) - 1);
        let ps = (position & self.pb_mask) as usize;
        let s = state as usize;
        let cur_and_1_price = cur_price
            + self.pp.p0(self.is_match[s][ps])
            + self.literal_price(position, self.byte(-1), state >= 7, match_byte, cur_byte);
        let mut next_is_literal = false;
        if cur_and_1_price < self.opts[cur as usize + 1].price {
            let n = &mut self.opts[cur as usize + 1];
            n.price = cur_and_1_price;
            n.pos_prev = cur;
            n.make_literal();
            next_is_literal = true;
        }
        let match_price = cur_price + self.pp.p1(self.is_match[s][ps]);
        let rep_match_price = match_price + self.pp.p1(self.is_rep[s]);
        let next = self.opts[cur as usize + 1];
        if match_byte == cur_byte && !(next.pos_prev < cur && next.back_prev == 0) {
            let p = rep_match_price + self.short_rep_price(state, ps);
            if p <= next.price {
                let n = &mut self.opts[cur as usize + 1];
                n.price = p;
                n.pos_prev = cur;
                n.make_short_rep();
                next_is_literal = true;
            }
        }
        if buf_avail_full < 2 {
            return len_end;
        }
        let buf_avail = buf_avail_full.min(nice_len);
        let here = self.mf.read_pos - 1;
        if !next_is_literal && match_byte != cur_byte {
            // Literal, then rep0.
            let back = here - reps[0] as usize - 1;
            let limit = buf_avail_full.min(nice_len + 1);
            let len_test = self.mf.match_len(here, back, 1, limit) - 1;
            if len_test >= 2 {
                let state2 = LIT_NEXT[s];
                let ps_next = ((position + 1) & self.pb_mask) as usize;
                let next_rep_match_price = cur_and_1_price
                    + self.pp.p1(self.is_match[state2 as usize][ps_next])
                    + self.pp.p1(self.is_rep[state2 as usize]);
                let offset = cur + 1 + len_test;
                self.extend_end(&mut len_end, offset);
                let p = next_rep_match_price + self.rep_price(0, len_test, state2, ps_next);
                let o = &mut self.opts[offset as usize];
                if p < o.price {
                    o.price = p;
                    o.pos_prev = cur + 1;
                    o.back_prev = 0;
                    o.prev1_is_literal = true;
                    o.prev2 = false;
                }
            }
        }
        let mut start_len = 2;
        for rep_index in 0..NUM_REPS {
            let back = here - reps[rep_index] as usize - 1;
            let d = self.mf.data;
            if d[here] != d[back] || d[here + 1] != d[back + 1] {
                continue;
            }
            let mut len_test = self.mf.match_len(here, back, 2, buf_avail);
            self.extend_end(&mut len_end, cur + len_test);
            let len_test_temp = len_test;
            let price = rep_match_price + self.pure_rep_price(rep_index, state, ps);
            loop {
                let p = price + self.rep_len.prices[ps][(len_test - 2) as usize];
                self.set_opt(cur + len_test, p, cur, rep_index as u32);
                len_test -= 1;
                if len_test < 2 {
                    break;
                }
            }
            len_test = len_test_temp;
            if rep_index == 0 {
                start_len = len_test + 1;
            }
            // Rep, literal, rep0.
            let mut len_test2 = len_test + 1;
            let limit = buf_avail_full.min(len_test2 + nice_len);
            if len_test2 < limit {
                len_test2 = self.mf.match_len(here, back, len_test2, limit);
            }
            len_test2 -= len_test + 1;
            if len_test2 >= 2 {
                let mut state2 = REP_NEXT[s];
                let mut ps_next = ((position + len_test) & self.pb_mask) as usize;
                let lt = len_test as usize;
                let cur_and_len_literal_price = price
                    + self.rep_len.prices[ps][(len_test - 2) as usize]
                    + self.pp.p0(self.is_match[state2 as usize][ps_next])
                    + self.literal_price(
                        position + len_test,
                        d[here + lt - 1],
                        true,
                        d[back + lt],
                        d[here + lt],
                    );
                state2 = LIT_NEXT[state2 as usize];
                ps_next = ((position + len_test + 1) & self.pb_mask) as usize;
                let next_rep_match_price = cur_and_len_literal_price
                    + self.pp.p1(self.is_match[state2 as usize][ps_next])
                    + self.pp.p1(self.is_rep[state2 as usize]);
                let offset = cur + len_test + 1 + len_test2;
                self.extend_end(&mut len_end, offset);
                let p = next_rep_match_price + self.rep_price(0, len_test2, state2, ps_next);
                let o = &mut self.opts[offset as usize];
                if p < o.price {
                    o.price = p;
                    o.pos_prev = cur + len_test + 1;
                    o.back_prev = 0;
                    o.prev1_is_literal = true;
                    o.prev2 = true;
                    o.pos_prev2 = cur;
                    o.back_prev2 = rep_index as u32;
                }
            }
        }
        if new_len > buf_avail {
            new_len = buf_avail;
            matches_count = 0;
            while new_len > self.matches[matches_count].0 {
                matches_count += 1;
            }
            self.matches[matches_count].0 = new_len;
            matches_count += 1;
        }
        if new_len >= start_len {
            let normal_match_price = match_price + self.pp.p0(self.is_rep[s]);
            self.extend_end(&mut len_end, cur + new_len);
            let mut i = 0;
            while start_len > self.matches[i].0 {
                i += 1;
            }
            let mut len_test = start_len;
            loop {
                let cur_back = self.matches[i].1;
                let cur_and_len_price =
                    normal_match_price + self.dist_len_price(cur_back, len_test, ps);
                self.set_opt(
                    cur + len_test,
                    cur_and_len_price,
                    cur,
                    cur_back + NUM_REPS as u32,
                );
                if len_test == self.matches[i].0 {
                    // Match, literal, rep0.
                    let back = here - cur_back as usize - 1;
                    let mut len_test2 = len_test + 1;
                    let limit = buf_avail_full.min(len_test2 + nice_len);
                    if len_test2 < limit {
                        len_test2 = self.mf.match_len(here, back, len_test2, limit);
                    }
                    len_test2 -= len_test + 1;
                    if len_test2 >= 2 {
                        let d = self.mf.data;
                        let lt = len_test as usize;
                        let mut state2 = MATCH_NEXT[s];
                        let mut ps_next = ((position + len_test) & self.pb_mask) as usize;
                        let cur_and_len_literal_price = cur_and_len_price
                            + self.pp.p0(self.is_match[state2 as usize][ps_next])
                            + self.literal_price(
                                position + len_test,
                                d[here + lt - 1],
                                true,
                                d[back + lt],
                                d[here + lt],
                            );
                        state2 = LIT_NEXT[state2 as usize];
                        ps_next = (ps_next + 1) & self.pb_mask as usize;
                        let next_rep_match_price = cur_and_len_literal_price
                            + self.pp.p1(self.is_match[state2 as usize][ps_next])
                            + self.pp.p1(self.is_rep[state2 as usize]);
                        let offset = cur + len_test + 1 + len_test2;
                        self.extend_end(&mut len_end, offset);
                        let p =
                            next_rep_match_price + self.rep_price(0, len_test2, state2, ps_next);
                        let o = &mut self.opts[offset as usize];
                        if p < o.price {
                            o.price = p;
                            o.pos_prev = cur + len_test + 1;
                            o.back_prev = 0;
                            o.prev1_is_literal = true;
                            o.prev2 = true;
                            o.pos_prev2 = cur;
                            o.back_prev2 = cur_back + NUM_REPS as u32;
                        }
                    }
                    i += 1;
                    if i == matches_count {
                        break;
                    }
                }
                len_test += 1;
            }
        }
        len_end
    }

    /// `lzma_lzma_optimum_normal`: (len, back).
    fn optimum(&mut self, position: u32) -> (u32, u32) {
        if self.opts_end_index != self.opts_current_index {
            let o = self.opts[self.opts_current_index as usize];
            let len = o.pos_prev - self.opts_current_index;
            self.opts_current_index = o.pos_prev;
            return (len, o.back_prev);
        }
        if self.mf.read_ahead == 0 {
            if self.match_price_count >= 1 << 7 {
                self.fill_dist_prices();
            }
            if self.align_price_count >= ALIGN_TABLE_SIZE as u32 {
                self.fill_align_prices();
            }
        }
        let mut len_end = match self.helper1(position) {
            Ok(l) => l,
            Err(r) => return r,
        };
        let mut reps = self.reps;
        let mut cur = 1;
        while cur < len_end {
            let (l, n) = self.mf_find();
            self.longest_match_length = l;
            self.matches_count = n;
            if l >= self.mf.nice_len {
                break;
            }
            let full = (self.mf.avail() + 1).min(OPTS - 1 - cur);
            len_end = self.helper2(&mut reps, len_end, position + cur, cur, full);
            cur += 1;
        }
        self.backward(cur)
    }

    fn encode_symbol(&mut self, back: u32, len: u32, position: u32) {
        let ps = (position & self.pb_mask) as usize;
        let s = self.state as usize;
        if back == u32::MAX {
            self.rc.bit(&mut self.is_match[s][ps], 0);
            let at = self.mf.read_pos - self.mf.read_ahead as usize;
            let cur = self.mf.data[at];
            let b = self.lit_base(position, self.mf.data[at - 1]);
            let probs = &mut self.lit[b..b + 0x300];
            if s < 7 {
                self.rc.tree(probs, 8, u32::from(cur));
            } else {
                let mb = u32::from(self.mf.data[at - self.reps[0] as usize - 1]);
                let mut offset = 0x100u32;
                let mut sym = u32::from(cur) | 0x100;
                let mut mbyte = mb;
                while sym < 0x10000 {
                    mbyte <<= 1;
                    let idx = offset + (mbyte & offset) + (sym >> 8);
                    self.rc.bit(&mut probs[idx as usize], (sym >> 7) & 1);
                    sym <<= 1;
                    offset &= !(mbyte ^ sym);
                }
            }
            self.state = LIT_NEXT[s];
        } else {
            self.rc.bit(&mut self.is_match[s][ps], 1);
            if back < NUM_REPS as u32 {
                self.rc.bit(&mut self.is_rep[s], 1);
                if back == 0 {
                    self.rc.bit(&mut self.is_rep0[s], 0);
                    self.rc
                        .bit(&mut self.is_rep0_long[s][ps], u32::from(len != 1));
                } else {
                    let distance = self.reps[back as usize];
                    self.rc.bit(&mut self.is_rep0[s], 1);
                    if back == 1 {
                        self.rc.bit(&mut self.is_rep1[s], 0);
                    } else {
                        self.rc.bit(&mut self.is_rep1[s], 1);
                        self.rc.bit(&mut self.is_rep2[s], back - 2);
                        if back == 3 {
                            self.reps[3] = self.reps[2];
                        }
                        self.reps[2] = self.reps[1];
                    }
                    self.reps[1] = self.reps[0];
                    self.reps[0] = distance;
                }
                if len == 1 {
                    self.state = SHORT_REP_NEXT[s];
                } else {
                    self.rep_len.encode(&mut self.rc, len, ps, &self.pp);
                    self.state = REP_NEXT[s];
                }
            } else {
                self.rc.bit(&mut self.is_rep[s], 0);
                self.state = MATCH_NEXT[s];
                self.match_len.encode(&mut self.rc, len, ps, &self.pp);
                let dist = back - NUM_REPS as u32;
                let slot = pos_slot(dist);
                self.rc.tree(
                    &mut self.dist_slot[len_to_pos_state(len)],
                    NUM_POS_SLOT_BITS,
                    slot,
                );
                if slot >= START_POS_MODEL_INDEX {
                    let footer = (slot >> 1) - 1;
                    let base = (2 | (slot & 1)) << footer;
                    let reduced = dist - base;
                    if slot < END_POS_MODEL_INDEX {
                        self.rc.reverse(
                            &mut self.dist_special,
                            (base - slot) as usize,
                            footer,
                            reduced,
                        );
                    } else {
                        self.rc
                            .direct(reduced >> NUM_ALIGN_BITS, footer - NUM_ALIGN_BITS);
                        self.rc.reverse(
                            &mut self.dist_align,
                            1,
                            NUM_ALIGN_BITS,
                            reduced & ALIGN_MASK,
                        );
                        self.align_price_count += 1;
                    }
                }
                self.reps = [dist, self.reps[0], self.reps[1], self.reps[2]];
                self.match_price_count += 1;
            }
        }
        self.mf.read_ahead -= len;
    }

    /// `lzma_lzma_encode` for one LZMA2 chunk: the chunk's compressed
    /// bytes, once it is finished (at `limit`, the size limits, or the
    /// end of the input).
    fn encode_chunk(&mut self, limit: usize) -> Vec<u8> {
        if !self.is_initialized {
            // The first symbol is a literal.
            self.mf.skip(1);
            self.mf.read_ahead = 0;
            self.rc.bit(&mut self.is_match[0][0], 0);
            let b0 = u32::from(self.mf.data[0]);
            self.rc.tree(&mut self.lit[..0x300], 8, b0);
            self.is_initialized = true;
        }
        let mut position = (self.mf.read_pos - self.mf.read_ahead as usize) as u32;
        loop {
            if self.mf.read_pos - self.mf.read_ahead as usize >= limit
                || self.rc.out.len() as u64 + self.rc.pending()
                    >= (CHUNK_MAX - LOOP_INPUT_MAX as usize) as u64
            {
                break;
            }
            if self.mf.read_pos >= self.mf.data.len() && self.mf.read_ahead == 0 {
                break;
            }
            let (len, back) = self.optimum(position);
            self.encode_symbol(back, len, position);
            position = position.wrapping_add(len);
        }
        self.rc.flush()
    }
}

/// The raw LZMA2 data liblzma's encoder writes for `data` (normal
/// mode, BT4), ending in the end-of-data marker.
#[must_use]
pub fn lzma2_encode(data: &[u8], o: &Options) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 4 + 16);
    if data.is_empty() {
        out.push(0);
        return out;
    }
    let mut e = Encoder::new(data, o);
    let props = ((o.pb * 5 + o.lp) * 9 + o.lc) as u8;
    let mut need_properties = true;
    let mut need_state_reset = false;
    let mut need_dict_reset = true;
    let match_len_max = MATCH_LEN_MAX as usize;
    // Unencoded: past the read position plus what the parser has
    // read ahead.
    while e.mf.data.len() - e.mf.read_pos + e.mf.read_ahead as usize != 0 {
        if need_state_reset {
            e.reset();
        }
        let left = UNCOMPRESSED_MAX as usize;
        let start = e.mf.read_pos - e.mf.read_ahead as usize;
        let chunk = e.encode_chunk(start + left - match_len_max);
        let mut usize_ = e.mf.read_pos - e.mf.read_ahead as usize - start;
        if chunk.len() >= usize_ {
            // Stored: the bytes the parser has read ahead go too.
            usize_ += e.mf.read_ahead as usize;
            e.mf.read_ahead = 0;
            // At most 64 KiB: the LZMA chunk was cut before that.
            let end = e.mf.read_pos;
            out.push(if need_dict_reset { 1 } else { 2 });
            out.extend_from_slice(&((usize_ - 1) as u16).to_be_bytes());
            out.extend_from_slice(&data[end - usize_..end]);
            need_dict_reset = false;
            need_state_reset = true;
            continue;
        }
        let u = usize_ - 1;
        let c = chunk.len() - 1;
        let ctrl = if need_properties {
            if need_dict_reset { 0xE0 } else { 0xC0 }
        } else if need_state_reset {
            0xA0
        } else {
            0x80
        };
        out.push(ctrl + (u >> 16) as u8);
        out.extend_from_slice(&(u as u16).to_be_bytes());
        out.extend_from_slice(&(c as u16).to_be_bytes());
        if need_properties {
            out.push(props);
        }
        out.extend_from_slice(&chunk);
        need_properties = false;
        need_state_reset = false;
        need_dict_reset = false;
    }
    out.push(0);
    out
}
