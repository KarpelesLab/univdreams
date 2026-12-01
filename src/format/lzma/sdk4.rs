//! A port of LZMA SDK 4.43's C++ encoder (`7zip/Compress/LZMA/
//! LZMAEncoder.cpp` with the `BinTree4` match finder), the one behind
//! `lzma e` of that era and AMI's Aptio IV build tools.
//!
//! It differs from the C encoder [`super::encode_alone`] ports in its
//! price tables (a 512-entry probability price table at 6 fraction
//! bits), its match finder (2- and 3-byte hash candidates are dropped
//! rather than extended when the 4-byte chain starts at the same
//! position) and some optimal-parse details, so its streams differ
//! from 16.04's from the first few bytes. Settings are `lzma e`'s
//! defaults: optimal parsing, BT4, cut value `16 + fb / 2`.
//!
//! Only whole inputs that fit the encoder's first window are handled
//! ([`fits`]); past that, the SDK's sliding window changes how many
//! bytes the parser sees ahead, which this port doesn't model.

use super::{
    ALIGN_MASK, ALIGN_TABLE_SIZE, BIT_MODEL_TOTAL, END_POS_MODEL_INDEX, LEN_LOW_SYMBOLS,
    LEN_MID_SYMBOLS, LEN_SYMBOLS_TOTAL, LIT_NEXT, MATCH_LEN_MAX, MATCH_LEN_MIN, MATCH_NEXT,
    NUM_ALIGN_BITS, NUM_FULL_DISTANCES, NUM_LEN_TO_POS_STATES, NUM_PB_STATES_MAX, NUM_POS_ENCODERS,
    NUM_POS_SLOT_BITS, NUM_REPS, NUM_STATES, PROB_INIT, Props, REP_NEXT, RangeEnc, SHORT_REP_NEXT,
    START_POS_MODEL_INDEX, len_to_pos_state, pos_slot,
};

const PRICE_SHIFT: u32 = 6;
const MOVE_REDUCING_BITS: u32 = 2;
const INFINITY: u32 = 0xFFF_FFFF;
const NUM_OPTS: u32 = 1 << 12;
const HASH2_SIZE: u32 = 1 << 10;
const HASH3_SIZE: u32 = 1 << 16;
const FIX_HASH_SIZE: usize = (HASH2_SIZE + HASH3_SIZE) as usize;

/// `CPriceTables::ProbPrices`.
struct Prices([u32; (BIT_MODEL_TOTAL >> MOVE_REDUCING_BITS) as usize]);

impl Prices {
    fn new() -> Self {
        let mut t = [0u32; (BIT_MODEL_TOTAL >> MOVE_REDUCING_BITS) as usize];
        let num_bits = 11 - MOVE_REDUCING_BITS;
        for i in (0..num_bits).rev() {
            let start = 1u32 << (num_bits - i - 1);
            let end = 1u32 << (num_bits - i);
            for j in start..end {
                t[j as usize] =
                    (i << PRICE_SHIFT) + (((end - j) << PRICE_SHIFT) >> (num_bits - i - 1));
            }
        }
        Prices(t)
    }

    #[inline]
    fn get(&self, prob: u16, bit: u32) -> u32 {
        let p = u32::from(prob);
        self.0[((p.wrapping_sub(bit) ^ bit.wrapping_neg()) & (BIT_MODEL_TOTAL - 1)) as usize
            >> MOVE_REDUCING_BITS]
    }

    #[inline]
    fn p0(&self, prob: u16) -> u32 {
        self.0[(u32::from(prob) >> MOVE_REDUCING_BITS) as usize]
    }

    #[inline]
    fn p1(&self, prob: u16) -> u32 {
        self.0[((BIT_MODEL_TOTAL - u32::from(prob)) >> MOVE_REDUCING_BITS) as usize]
    }

    /// `CBitTreeEncoder::GetPrice`; `probs[1]` is the root.
    fn tree(&self, probs: &[u16], bits: u32, sym: u32) -> u32 {
        let mut sym = sym | (1 << bits);
        let mut price = 0;
        while sym != 1 {
            price += self.get(probs[(sym >> 1) as usize], sym & 1);
            sym >>= 1;
        }
        price
    }

    /// `ReverseBitTreeGetPrice`: model `m` at `probs[off + m - 1]`.
    fn reverse(&self, probs: &[u16], off: usize, bits: u32, mut sym: u32) -> u32 {
        let mut price = 0;
        let mut m = 1usize;
        for _ in 0..bits {
            let b = sym & 1;
            sym >>= 1;
            price += self.get(probs[off + m - 1], b);
            m = (m << 1) | b as usize;
        }
        price
    }

    /// `CLiteralEncoder2::GetPrice`.
    fn literal(&self, probs: &[u16], match_mode: bool, match_byte: u8, sym: u8) -> u32 {
        let (match_byte, sym) = (u32::from(match_byte), u32::from(sym));
        let mut price = 0;
        let mut context = 1usize;
        let mut i = 8;
        if match_mode {
            while i != 0 {
                i -= 1;
                let mb = (match_byte >> i) & 1;
                let b = (sym >> i) & 1;
                price += self.get(probs[0x100 + ((mb as usize) << 8) + context], b);
                context = (context << 1) | b as usize;
                if mb != b {
                    break;
                }
            }
        }
        while i != 0 {
            i -= 1;
            let b = (sym >> i) & 1;
            price += self.get(probs[context], b);
            context = (context << 1) | b as usize;
        }
        price
    }
}

/// `NLength::CPriceTableEncoder`.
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

    fn update_table(&mut self, ps: usize, pp: &Prices) {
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
        self.counters[ps] = self.table_size;
    }

    fn encode(&mut self, rc: &mut RangeEnc, sym: u32, ps: usize, pp: &Prices) {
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
        self.counters[ps] -= 1;
        if self.counters[ps] == 0 {
            self.update_table(ps, pp);
        }
    }
}

/// `NBT4::CMatchFinder` over a whole buffer: positions count from 1
/// (`ReduceOffsets(-1)`), byte `pos` is `data[pos - 1]`.
struct MatchFinder<'a> {
    data: &'a [u8],
    pos: u32,
    stream_pos: u32,
    cyclic_pos: u32,
    cyclic_size: u32,
    match_max_len: u32,
    cut_value: u32,
    hash_mask: u32,
    hash: Vec<u32>,
    son: Vec<u32>,
    crc: [u32; 256],
}

impl<'a> MatchFinder<'a> {
    fn new(data: &'a [u8], history_size: u32, match_max_len: u32) -> Self {
        let mut crc = [0u32; 256];
        for (i, c) in crc.iter_mut().enumerate() {
            let mut r = i as u32;
            for _ in 0..8 {
                r = (r >> 1) ^ (0xEDB8_8320 & (r & 1).wrapping_neg());
            }
            *c = r;
        }
        let mut hs = history_size.wrapping_sub(1);
        hs |= hs >> 1;
        hs |= hs >> 2;
        hs |= hs >> 4;
        hs |= hs >> 8;
        hs >>= 1;
        hs |= 0xFFFF;
        if hs > 1 << 24 {
            hs >>= 1;
        }
        let cyclic_size = history_size + 1;
        let sons = (cyclic_size as usize).min(data.len() + 1);
        MatchFinder {
            data,
            pos: 1,
            stream_pos: data.len() as u32 + 1,
            cyclic_pos: 0,
            cyclic_size,
            match_max_len,
            cut_value: 16 + (match_max_len >> 1),
            hash_mask: hs,
            hash: vec![0; hs as usize + 1 + FIX_HASH_SIZE],
            son: vec![0; sons * 2],
            crc,
        }
    }

    fn avail(&self) -> u32 {
        self.stream_pos - self.pos
    }

    /// The byte at position `p`.
    #[inline]
    fn at(&self, p: u32) -> u8 {
        self.data[p as usize - 1]
    }

    fn move_pos(&mut self) {
        self.cyclic_pos += 1;
        if self.cyclic_pos == self.cyclic_size {
            self.cyclic_pos = 0;
        }
        self.pos += 1;
    }

    fn hashes(&self) -> (usize, usize, usize) {
        let c = self.pos as usize - 1;
        let d = &self.data[c..c + 4];
        let temp = self.crc[d[0] as usize] ^ u32::from(d[1]);
        let h2 = temp & (HASH2_SIZE - 1);
        let h3 = (temp ^ (u32::from(d[2]) << 8)) & (HASH3_SIZE - 1);
        let hv = (temp ^ (u32::from(d[2]) << 8) ^ (self.crc[d[3] as usize] << 5)) & self.hash_mask;
        (
            h2 as usize,
            HASH2_SIZE as usize + h3 as usize,
            FIX_HASH_SIZE + hv as usize,
        )
    }

    /// `GetMatches`: (length, distance - 1) pairs into `dist`, the
    /// number of values written returned.
    fn get_matches(&mut self, dist: &mut [u32]) -> usize {
        let len_limit = if self.pos + self.match_max_len <= self.stream_pos {
            self.match_max_len
        } else {
            let l = self.stream_pos - self.pos;
            if l < 4 {
                self.move_pos();
                return 0;
            }
            l
        };
        let mut off = 0;
        let pos = self.pos;
        let min_pos = pos.saturating_sub(self.cyclic_size);
        let mut max_len = 1;
        let (h2, h3, hv) = self.hashes();
        let mut cur_match = self.hash[hv];
        let mut cur_match2 = self.hash[h2];
        let cur_match3 = self.hash[h3];
        let cur0 = self.at(pos);
        self.hash[h2] = pos;
        if cur_match2 > min_pos && self.at(cur_match2) == cur0 {
            max_len = 2;
            dist[off] = 2;
            dist[off + 1] = pos - cur_match2 - 1;
            off += 2;
        }
        self.hash[h3] = pos;
        if cur_match3 > min_pos && self.at(cur_match3) == cur0 {
            if cur_match3 == cur_match2 {
                off -= 2;
            }
            max_len = 3;
            dist[off] = 3;
            dist[off + 1] = pos - cur_match3 - 1;
            off += 2;
            cur_match2 = cur_match3;
        }
        if off != 0 && cur_match2 == cur_match {
            off -= 2;
            max_len = 1;
        }
        self.hash[hv] = pos;

        let cyc = self.cyclic_pos as usize;
        let mut ptr0 = (cyc << 1) + 1;
        let mut ptr1 = cyc << 1;
        let (mut len0, mut len1) = (0u32, 0u32);
        let mut count = self.cut_value;
        let data = self.data;
        let cur = pos as usize - 1;
        loop {
            if cur_match <= min_pos || count == 0 {
                self.son[ptr0] = 0;
                self.son[ptr1] = 0;
                break;
            }
            count -= 1;
            let delta = pos - cur_match;
            let cyclic = if delta <= self.cyclic_pos {
                self.cyclic_pos - delta
            } else {
                self.cyclic_pos + self.cyclic_size - delta
            } as usize;
            let pair = cyclic << 1;
            let pb = cur_match as usize - 1;
            let mut len = len0.min(len1);
            if data[pb + len as usize] == data[cur + len as usize] {
                len += 1;
                while len != len_limit && data[pb + len as usize] == data[cur + len as usize] {
                    len += 1;
                }
                if max_len < len {
                    max_len = len;
                    dist[off] = len;
                    dist[off + 1] = delta - 1;
                    off += 2;
                    if len == len_limit {
                        self.son[ptr1] = self.son[pair];
                        self.son[ptr0] = self.son[pair + 1];
                        break;
                    }
                }
            }
            if data[pb + len as usize] < data[cur + len as usize] {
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
        self.move_pos();
        off
    }

    fn skip(&mut self, num: u32) {
        for _ in 0..num {
            let len_limit = if self.pos + self.match_max_len <= self.stream_pos {
                self.match_max_len
            } else {
                let l = self.stream_pos - self.pos;
                if l < 4 {
                    self.move_pos();
                    continue;
                }
                l
            };
            let pos = self.pos;
            let min_pos = pos.saturating_sub(self.cyclic_size);
            let (h2, h3, hv) = self.hashes();
            self.hash[h3] = pos;
            self.hash[h2] = pos;
            let mut cur_match = self.hash[hv];
            self.hash[hv] = pos;
            let cyc = self.cyclic_pos as usize;
            let mut ptr0 = (cyc << 1) + 1;
            let mut ptr1 = cyc << 1;
            let (mut len0, mut len1) = (0u32, 0u32);
            let mut count = self.cut_value;
            let data = self.data;
            let cur = pos as usize - 1;
            loop {
                if cur_match <= min_pos || count == 0 {
                    self.son[ptr0] = 0;
                    self.son[ptr1] = 0;
                    break;
                }
                count -= 1;
                let delta = pos - cur_match;
                let cyclic = if delta <= self.cyclic_pos {
                    self.cyclic_pos - delta
                } else {
                    self.cyclic_pos + self.cyclic_size - delta
                } as usize;
                let pair = cyclic << 1;
                let pb = cur_match as usize - 1;
                let mut len = len0.min(len1);
                if data[pb + len as usize] == data[cur + len as usize] {
                    len += 1;
                    while len != len_limit && data[pb + len as usize] == data[cur + len as usize] {
                        len += 1;
                    }
                    if len == len_limit {
                        self.son[ptr1] = self.son[pair];
                        self.son[ptr0] = self.son[pair + 1];
                        break;
                    }
                }
                if data[pb + len as usize] < data[cur + len as usize] {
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
            self.move_pos();
        }
    }

    /// `GetMatchLen(index, distance, limit)` with the stream end known.
    fn match_len(&self, index: u32, distance: u32, limit: u32) -> u32 {
        let p = self.pos + index;
        let limit = limit.min(self.stream_pos - p);
        let a = p as usize - 1;
        let b = a - distance as usize - 1;
        let mut i = 0;
        while i < limit && self.data[a + i as usize] == self.data[b + i as usize] {
            i += 1;
        }
        i
    }
}

#[derive(Clone, Copy, Default)]
struct Optimal {
    state: u8,
    prev1_is_char: bool,
    prev2: bool,
    pos_prev2: u32,
    back_prev2: u32,
    price: u32,
    pos_prev: u32,
    back_prev: u32,
    backs: [u32; NUM_REPS],
}

impl Optimal {
    fn make_as_char(&mut self) {
        self.back_prev = u32::MAX;
        self.prev1_is_char = false;
    }

    fn make_as_short_rep(&mut self) {
        self.back_prev = 0;
        self.prev1_is_char = false;
    }
}

struct Encoder<'a> {
    mf: MatchFinder<'a>,
    rc: RangeEnc,
    pp: Prices,
    opt: Vec<Optimal>,
    state: u8,
    reps: [u32; NUM_REPS],
    lc: u32,
    lp_mask: u32,
    pb_mask: u32,
    num_fast_bytes: u32,
    longest_match_length: u32,
    num_distance_pairs: usize,
    longest_match_was_found: bool,
    additional_offset: u32,
    optimum_end_index: u32,
    optimum_current_index: u32,
    match_price_count: u32,
    align_price_count: u32,
    dist_table_size: u32,
    matches: [u32; MATCH_LEN_MAX as usize * 2 + 2],
    pos_slot_prices: [[u32; 64]; NUM_LEN_TO_POS_STATES],
    distances_prices: [[u32; NUM_FULL_DISTANCES as usize]; NUM_LEN_TO_POS_STATES],
    align_prices: [u32; ALIGN_TABLE_SIZE],
    lit: Vec<u16>,
    is_match: [[u16; NUM_PB_STATES_MAX]; NUM_STATES],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep0_long: [[u16; NUM_PB_STATES_MAX]; NUM_STATES],
    pos_slot_enc: [[u16; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
    pos_enc: [u16; NUM_POS_ENCODERS],
    align_enc: [u16; ALIGN_TABLE_SIZE],
    len_enc: LenEnc,
    rep_len_enc: LenEnc,
}

impl Encoder<'_> {
    fn lit_base(&self, pos: u32, prev: u8) -> usize {
        ((((pos & self.lp_mask) << self.lc) + (u32::from(prev) >> (8 - self.lc))) * 0x300) as usize
    }

    fn lit_price(&self, pos: u32, prev: u8, match_mode: bool, match_byte: u8, sym: u8) -> u32 {
        let b = self.lit_base(pos, prev);
        self.pp
            .literal(&self.lit[b..b + 0x300], match_mode, match_byte, sym)
    }

    fn fill_distances_prices(&mut self) {
        let mut temp = [0u32; NUM_FULL_DISTANCES as usize];
        for i in START_POS_MODEL_INDEX..NUM_FULL_DISTANCES {
            let slot = pos_slot(i);
            let footer = (slot >> 1) - 1;
            let base = (2 | (slot & 1)) << footer;
            temp[i as usize] =
                self.pp
                    .reverse(&self.pos_enc, (base - slot) as usize, footer, i - base);
        }
        for lps in 0..NUM_LEN_TO_POS_STATES {
            for slot in 0..self.dist_table_size {
                self.pos_slot_prices[lps][slot as usize] =
                    self.pp
                        .tree(&self.pos_slot_enc[lps], NUM_POS_SLOT_BITS, slot);
            }
            for slot in END_POS_MODEL_INDEX..self.dist_table_size {
                self.pos_slot_prices[lps][slot as usize] +=
                    ((slot >> 1) - 1 - NUM_ALIGN_BITS) << PRICE_SHIFT;
            }
            for i in 0..NUM_FULL_DISTANCES {
                self.distances_prices[lps][i as usize] = if i < START_POS_MODEL_INDEX {
                    self.pos_slot_prices[lps][i as usize]
                } else {
                    self.pos_slot_prices[lps][pos_slot(i) as usize] + temp[i as usize]
                };
            }
        }
        self.match_price_count = 0;
    }

    fn fill_align_prices(&mut self) {
        for i in 0..ALIGN_TABLE_SIZE {
            self.align_prices[i] = self
                .pp
                .reverse(&self.align_enc, 1, NUM_ALIGN_BITS, i as u32);
        }
        self.align_price_count = 0;
    }

    fn rep_len1_price(&self, state: u8, ps: usize) -> u32 {
        let s = state as usize;
        self.pp.p0(self.is_rep_g0[s]) + self.pp.p0(self.is_rep0_long[s][ps])
    }

    fn pure_rep_price(&self, rep: usize, state: u8, ps: usize) -> u32 {
        let s = state as usize;
        if rep == 0 {
            self.pp.p0(self.is_rep_g0[s]) + self.pp.p1(self.is_rep0_long[s][ps])
        } else {
            let mut price = self.pp.p1(self.is_rep_g0[s]);
            if rep == 1 {
                price += self.pp.p0(self.is_rep_g1[s]);
            } else {
                price += self.pp.p1(self.is_rep_g1[s]);
                price += self.pp.get(self.is_rep_g2[s], rep as u32 - 2);
            }
            price
        }
    }

    fn rep_price(&self, rep: usize, len: u32, state: u8, ps: usize) -> u32 {
        self.rep_len_enc.prices[ps][(len - MATCH_LEN_MIN) as usize]
            + self.pure_rep_price(rep, state, ps)
    }

    fn pos_len_price(&self, pos: u32, len: u32, ps: usize) -> u32 {
        let lps = len_to_pos_state(len);
        let price = if pos < NUM_FULL_DISTANCES {
            self.distances_prices[lps][pos as usize]
        } else {
            self.pos_slot_prices[lps][pos_slot(pos) as usize]
                + self.align_prices[(pos & ALIGN_MASK) as usize]
        };
        price + self.len_enc.prices[ps][(len - MATCH_LEN_MIN) as usize]
    }

    fn move_pos(&mut self, num: u32) {
        if num != 0 {
            self.additional_offset += num;
            self.mf.skip(num);
        }
    }

    /// `ReadMatchDistances`: (longest length, number of pair values).
    fn read_match_distances(&mut self) -> (u32, usize) {
        let mut len = 0;
        let n = self.mf.get_matches(&mut self.matches);
        if n > 0 {
            len = self.matches[n - 2];
            if len == self.num_fast_bytes {
                len += self
                    .mf
                    .match_len(len - 1, self.matches[n - 1], MATCH_LEN_MAX - len);
            }
        }
        self.additional_offset += 1;
        (len, n)
    }

    fn backward(&mut self, mut cur: u32) -> (u32, u32) {
        self.optimum_end_index = cur;
        let mut pos_mem = self.opt[cur as usize].pos_prev;
        let mut back_mem = self.opt[cur as usize].back_prev;
        loop {
            let o = self.opt[cur as usize];
            if o.prev1_is_char {
                let pm = pos_mem as usize;
                self.opt[pm].make_as_char();
                self.opt[pm].pos_prev = pos_mem - 1;
                if o.prev2 {
                    self.opt[pm - 1].prev1_is_char = false;
                    self.opt[pm - 1].pos_prev = o.pos_prev2;
                    self.opt[pm - 1].back_prev = o.back_prev2;
                }
            }
            let pos_prev = pos_mem;
            let back_cur = back_mem;
            back_mem = self.opt[pos_prev as usize].back_prev;
            pos_mem = self.opt[pos_prev as usize].pos_prev;
            self.opt[pos_prev as usize].back_prev = back_cur;
            self.opt[pos_prev as usize].pos_prev = cur;
            cur = pos_prev;
            if cur == 0 {
                break;
            }
        }
        self.optimum_current_index = self.opt[0].pos_prev;
        (self.optimum_current_index, self.opt[0].back_prev)
    }

    /// The byte `i` bytes after the one being coded (`data[i]` in the
    /// SDK, whose `data` points one before the match finder).
    #[inline]
    fn byte(&self, i: i64) -> u8 {
        self.mf.data[(i64::from(self.mf.pos) - 2 + i) as usize]
    }

    /// `GetOptimum`: (length, back), back `u32::MAX` for a literal.
    fn get_optimum(&mut self, mut position: u32) -> (u32, u32) {
        if self.optimum_end_index != self.optimum_current_index {
            let o = self.opt[self.optimum_current_index as usize];
            let len = o.pos_prev - self.optimum_current_index;
            self.optimum_current_index = o.pos_prev;
            return (len, o.back_prev);
        }
        self.optimum_current_index = 0;
        self.optimum_end_index = 0;
        let (len_main, num_pairs) = if self.longest_match_was_found {
            self.longest_match_was_found = false;
            (self.longest_match_length, self.num_distance_pairs)
        } else {
            self.read_match_distances()
        };
        let mut avail = self.mf.avail() + 1;
        if avail < 2 {
            return (1, u32::MAX);
        }
        avail = avail.min(MATCH_LEN_MAX);

        let mut reps = [0u32; NUM_REPS];
        let mut rep_lens = [0u32; NUM_REPS];
        let mut rep_max = 0;
        for i in 0..NUM_REPS {
            reps[i] = self.reps[i];
            let bo = i64::from(reps[i]) + 1;
            if self.byte(0) != self.byte(-bo) || self.byte(1) != self.byte(1 - bo) {
                rep_lens[i] = 0;
                continue;
            }
            let mut lt = 2;
            while lt < avail && self.byte(i64::from(lt)) == self.byte(i64::from(lt) - bo) {
                lt += 1;
            }
            rep_lens[i] = lt;
            if lt > rep_lens[rep_max] {
                rep_max = i;
            }
        }
        if rep_lens[rep_max] >= self.num_fast_bytes {
            let len = rep_lens[rep_max];
            self.move_pos(len - 1);
            return (len, rep_max as u32);
        }
        if len_main >= self.num_fast_bytes {
            let back = self.matches[num_pairs - 1] + NUM_REPS as u32;
            self.move_pos(len_main - 1);
            return (len_main, back);
        }
        let cur_byte = self.byte(0);
        let match_byte = self.byte(-i64::from(reps[0]) - 1);
        if len_main < 2 && cur_byte != match_byte && rep_lens[rep_max] < 2 {
            return (1, u32::MAX);
        }
        let state = self.state;
        self.opt[0].state = state;
        let ps = (position & self.pb_mask) as usize;
        let s = state as usize;
        self.opt[1].price = self.pp.p0(self.is_match[s][ps])
            + self.lit_price(position, self.byte(-1), state >= 7, match_byte, cur_byte);
        self.opt[1].make_as_char();
        let match_price = self.pp.p1(self.is_match[s][ps]);
        let rep_match_price = match_price + self.pp.p1(self.is_rep[s]);
        if match_byte == cur_byte {
            let p = rep_match_price + self.rep_len1_price(state, ps);
            if p < self.opt[1].price {
                self.opt[1].price = p;
                self.opt[1].make_as_short_rep();
            }
        }
        let mut len_end = len_main.max(rep_lens[rep_max]);
        if len_end < 2 {
            return (1, self.opt[1].back_prev);
        }
        self.opt[1].pos_prev = 0;
        self.opt[0].backs = reps;
        let mut len = len_end;
        loop {
            self.opt[len as usize].price = INFINITY;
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
                let p = price + self.rep_len_enc.prices[ps][(rl - 2) as usize];
                let o = &mut self.opt[rl as usize];
                if p < o.price {
                    o.price = p;
                    o.pos_prev = 0;
                    o.back_prev = i as u32;
                    o.prev1_is_char = false;
                }
                rl -= 1;
                if rl < 2 {
                    break;
                }
            }
        }
        let normal_match_price = match_price + self.pp.p0(self.is_rep[s]);
        let mut len = if rep_lens[0] >= 2 { rep_lens[0] + 1 } else { 2 };
        if len <= len_main {
            let mut offs = 0;
            while len > self.matches[offs] {
                offs += 2;
            }
            loop {
                let distance = self.matches[offs + 1];
                let p = normal_match_price + self.pos_len_price(distance, len, ps);
                let o = &mut self.opt[len as usize];
                if p < o.price {
                    o.price = p;
                    o.pos_prev = 0;
                    o.back_prev = distance + NUM_REPS as u32;
                    o.prev1_is_char = false;
                }
                if len == self.matches[offs] {
                    offs += 2;
                    if offs == num_pairs {
                        break;
                    }
                }
                len += 1;
            }
        }

        let mut cur = 0u32;
        loop {
            cur += 1;
            if cur == len_end {
                return self.backward(cur);
            }
            let (mut new_len, mut num_pairs) = self.read_match_distances();
            if new_len >= self.num_fast_bytes {
                self.num_distance_pairs = num_pairs;
                self.longest_match_length = new_len;
                self.longest_match_was_found = true;
                return self.backward(cur);
            }
            position += 1;
            let cur_opt = self.opt[cur as usize];
            let mut pos_prev = cur_opt.pos_prev;
            let mut state;
            if cur_opt.prev1_is_char {
                pos_prev -= 1;
                if cur_opt.prev2 {
                    state = self.opt[cur_opt.pos_prev2 as usize].state;
                    state = if cur_opt.back_prev2 < NUM_REPS as u32 {
                        REP_NEXT[state as usize]
                    } else {
                        MATCH_NEXT[state as usize]
                    };
                } else {
                    state = self.opt[pos_prev as usize].state;
                }
                state = LIT_NEXT[state as usize];
            } else {
                state = self.opt[pos_prev as usize].state;
            }
            if pos_prev == cur - 1 {
                state = if cur_opt.back_prev == 0 {
                    SHORT_REP_NEXT[state as usize]
                } else {
                    LIT_NEXT[state as usize]
                };
            } else {
                let pos;
                if cur_opt.prev1_is_char && cur_opt.prev2 {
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
                let prev = self.opt[pos_prev as usize];
                if pos < NUM_REPS as u32 {
                    let pos = pos as usize;
                    reps[0] = prev.backs[pos];
                    let mut i = 1;
                    while i <= pos {
                        reps[i] = prev.backs[i - 1];
                        i += 1;
                    }
                    while i < NUM_REPS {
                        reps[i] = prev.backs[i];
                        i += 1;
                    }
                } else {
                    reps[0] = pos - NUM_REPS as u32;
                    reps[1..].copy_from_slice(&prev.backs[..NUM_REPS - 1]);
                }
            }
            self.opt[cur as usize].state = state;
            self.opt[cur as usize].backs = reps;
            let cur_price = cur_opt.price;
            let cur_byte = self.byte(0);
            let match_byte = self.byte(-i64::from(reps[0]) - 1);
            let ps = (position & self.pb_mask) as usize;
            let s = state as usize;
            let cur_and1_price = cur_price
                + self.pp.p0(self.is_match[s][ps])
                + self.lit_price(position, self.byte(-1), state >= 7, match_byte, cur_byte);
            let mut next_is_char = false;
            {
                let next = &mut self.opt[cur as usize + 1];
                if cur_and1_price < next.price {
                    next.price = cur_and1_price;
                    next.pos_prev = cur;
                    next.make_as_char();
                    next_is_char = true;
                }
            }
            let match_price = cur_price + self.pp.p1(self.is_match[s][ps]);
            let rep_match_price = match_price + self.pp.p1(self.is_rep[s]);
            let next = self.opt[cur as usize + 1];
            if match_byte == cur_byte && !(next.pos_prev < cur && next.back_prev == 0) {
                let p = rep_match_price + self.rep_len1_price(state, ps);
                if p <= next.price {
                    let next = &mut self.opt[cur as usize + 1];
                    next.price = p;
                    next.pos_prev = cur;
                    next.make_as_short_rep();
                    next_is_char = true;
                }
            }
            let avail_full = (NUM_OPTS - 1 - cur).min(self.mf.avail() + 1);
            if avail_full < 2 {
                continue;
            }
            let avail = avail_full.min(self.num_fast_bytes);
            if !next_is_char && match_byte != cur_byte {
                // Literal then rep0.
                let bo = i64::from(reps[0]) + 1;
                let limit = avail_full.min(self.num_fast_bytes + 1);
                let mut temp = 1;
                while temp < limit && self.byte(i64::from(temp)) == self.byte(i64::from(temp) - bo)
                {
                    temp += 1;
                }
                let len_test2 = temp - 1;
                if len_test2 >= 2 {
                    let state2 = LIT_NEXT[s];
                    let ps_next = ((position + 1) & self.pb_mask) as usize;
                    let next_rep_match_price = cur_and1_price
                        + self.pp.p1(self.is_match[state2 as usize][ps_next])
                        + self.pp.p1(self.is_rep[state2 as usize]);
                    let offset = cur + 1 + len_test2;
                    while len_end < offset {
                        len_end += 1;
                        self.opt[len_end as usize].price = INFINITY;
                    }
                    let p = next_rep_match_price + self.rep_price(0, len_test2, state2, ps_next);
                    let o = &mut self.opt[offset as usize];
                    if p < o.price {
                        o.price = p;
                        o.pos_prev = cur + 1;
                        o.back_prev = 0;
                        o.prev1_is_char = true;
                        o.prev2 = false;
                    }
                }
            }
            let mut start_len = 2;
            for rep_index in 0..NUM_REPS {
                let bo = i64::from(reps[rep_index]) + 1;
                if self.byte(0) != self.byte(-bo) || self.byte(1) != self.byte(1 - bo) {
                    continue;
                }
                let mut len_test = 2;
                while len_test < avail
                    && self.byte(i64::from(len_test)) == self.byte(i64::from(len_test) - bo)
                {
                    len_test += 1;
                }
                while len_end < cur + len_test {
                    len_end += 1;
                    self.opt[len_end as usize].price = INFINITY;
                }
                let len_test_temp = len_test;
                let price = rep_match_price + self.pure_rep_price(rep_index, state, ps);
                loop {
                    let p = price + self.rep_len_enc.prices[ps][(len_test - 2) as usize];
                    let o = &mut self.opt[(cur + len_test) as usize];
                    if p < o.price {
                        o.price = p;
                        o.pos_prev = cur;
                        o.back_prev = rep_index as u32;
                        o.prev1_is_char = false;
                    }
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
                let limit = avail_full.min(len_test2 + self.num_fast_bytes);
                while len_test2 < limit
                    && self.byte(i64::from(len_test2)) == self.byte(i64::from(len_test2) - bo)
                {
                    len_test2 += 1;
                }
                len_test2 -= len_test + 1;
                if len_test2 >= 2 {
                    let mut state2 = REP_NEXT[s];
                    let mut ps_next = ((position + len_test) & self.pb_mask) as usize;
                    let cur_and_len_char_price = price
                        + self.rep_len_enc.prices[ps][(len_test - 2) as usize]
                        + self.pp.p0(self.is_match[state2 as usize][ps_next])
                        + self.lit_price(
                            position + len_test,
                            self.byte(i64::from(len_test) - 1),
                            true,
                            self.byte(i64::from(len_test) - bo),
                            self.byte(i64::from(len_test)),
                        );
                    state2 = LIT_NEXT[state2 as usize];
                    ps_next = ((position + len_test + 1) & self.pb_mask) as usize;
                    let next_rep_match_price = cur_and_len_char_price
                        + self.pp.p1(self.is_match[state2 as usize][ps_next])
                        + self.pp.p1(self.is_rep[state2 as usize]);
                    let offset = cur + len_test + 1 + len_test2;
                    while len_end < offset {
                        len_end += 1;
                        self.opt[len_end as usize].price = INFINITY;
                    }
                    let p = next_rep_match_price + self.rep_price(0, len_test2, state2, ps_next);
                    let o = &mut self.opt[offset as usize];
                    if p < o.price {
                        o.price = p;
                        o.pos_prev = cur + len_test + 1;
                        o.back_prev = 0;
                        o.prev1_is_char = true;
                        o.prev2 = true;
                        o.pos_prev2 = cur;
                        o.back_prev2 = rep_index as u32;
                    }
                }
            }

            if new_len > avail {
                new_len = avail;
                num_pairs = 0;
                while new_len > self.matches[num_pairs] {
                    num_pairs += 2;
                }
                self.matches[num_pairs] = new_len;
                num_pairs += 2;
            }
            if new_len >= start_len {
                let normal_match_price = match_price + self.pp.p0(self.is_rep[s]);
                while len_end < cur + new_len {
                    len_end += 1;
                    self.opt[len_end as usize].price = INFINITY;
                }
                let mut offs = 0;
                while start_len > self.matches[offs] {
                    offs += 2;
                }
                let mut cur_back = self.matches[offs + 1];
                let mut slot = pos_slot(cur_back);
                let mut len_test = start_len;
                loop {
                    let lps = len_to_pos_state(len_test);
                    let mut p = normal_match_price;
                    if cur_back < NUM_FULL_DISTANCES {
                        p += self.distances_prices[lps][cur_back as usize];
                    } else {
                        p += self.pos_slot_prices[lps][slot as usize]
                            + self.align_prices[(cur_back & ALIGN_MASK) as usize];
                    }
                    p += self.len_enc.prices[ps][(len_test - MATCH_LEN_MIN) as usize];
                    let cur_and_len_price = p;
                    {
                        let o = &mut self.opt[(cur + len_test) as usize];
                        if p < o.price {
                            o.price = p;
                            o.pos_prev = cur;
                            o.back_prev = cur_back + NUM_REPS as u32;
                            o.prev1_is_char = false;
                        }
                    }
                    if len_test == self.matches[offs] {
                        // Match, literal, rep0.
                        let bo = i64::from(cur_back) + 1;
                        let mut len_test2 = len_test + 1;
                        let limit = avail_full.min(len_test2 + self.num_fast_bytes);
                        while len_test2 < limit
                            && self.byte(i64::from(len_test2))
                                == self.byte(i64::from(len_test2) - bo)
                        {
                            len_test2 += 1;
                        }
                        len_test2 -= len_test + 1;
                        if len_test2 >= 2 {
                            let mut state2 = MATCH_NEXT[s];
                            let mut ps_next = ((position + len_test) & self.pb_mask) as usize;
                            let cur_and_len_char_price = cur_and_len_price
                                + self.pp.p0(self.is_match[state2 as usize][ps_next])
                                + self.lit_price(
                                    position + len_test,
                                    self.byte(i64::from(len_test) - 1),
                                    true,
                                    self.byte(i64::from(len_test) - bo),
                                    self.byte(i64::from(len_test)),
                                );
                            state2 = LIT_NEXT[state2 as usize];
                            ps_next = (ps_next + 1) & self.pb_mask as usize;
                            let next_rep_match_price = cur_and_len_char_price
                                + self.pp.p1(self.is_match[state2 as usize][ps_next])
                                + self.pp.p1(self.is_rep[state2 as usize]);
                            let offset = cur + len_test + 1 + len_test2;
                            while len_end < offset {
                                len_end += 1;
                                self.opt[len_end as usize].price = INFINITY;
                            }
                            let p = next_rep_match_price
                                + self.rep_price(0, len_test2, state2, ps_next);
                            let o = &mut self.opt[offset as usize];
                            if p < o.price {
                                o.price = p;
                                o.pos_prev = cur + len_test + 1;
                                o.back_prev = 0;
                                o.prev1_is_char = true;
                                o.prev2 = true;
                                o.pos_prev2 = cur;
                                o.back_prev2 = cur_back + NUM_REPS as u32;
                            }
                        }
                        offs += 2;
                        if offs == num_pairs {
                            break;
                        }
                        cur_back = self.matches[offs + 1];
                        if cur_back >= NUM_FULL_DISTANCES {
                            slot = pos_slot(cur_back);
                        }
                    }
                    len_test += 1;
                }
            }
        }
    }

    fn encode_match(&mut self, back: u32, len: u32, ps: usize) {
        let s = self.state as usize;
        self.rc.bit(&mut self.is_match[s][ps], 1);
        if back < NUM_REPS as u32 {
            self.rc.bit(&mut self.is_rep[s], 1);
            if back == 0 {
                self.rc.bit(&mut self.is_rep_g0[s], 0);
                self.rc
                    .bit(&mut self.is_rep0_long[s][ps], u32::from(len != 1));
            } else {
                let distance = self.reps[back as usize];
                self.rc.bit(&mut self.is_rep_g0[s], 1);
                if back == 1 {
                    self.rc.bit(&mut self.is_rep_g1[s], 0);
                } else {
                    self.rc.bit(&mut self.is_rep_g1[s], 1);
                    self.rc.bit(&mut self.is_rep_g2[s], back - 2);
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
                self.rep_len_enc
                    .encode(&mut self.rc, len - MATCH_LEN_MIN, ps, &self.pp);
                self.state = REP_NEXT[s];
            }
        } else {
            self.rc.bit(&mut self.is_rep[s], 0);
            self.state = MATCH_NEXT[s];
            self.len_enc
                .encode(&mut self.rc, len - MATCH_LEN_MIN, ps, &self.pp);
            let dist = back - NUM_REPS as u32;
            self.encode_distance(dist, len);
            self.reps = [dist, self.reps[0], self.reps[1], self.reps[2]];
            self.match_price_count += 1;
        }
    }

    fn encode_distance(&mut self, dist: u32, len: u32) {
        let slot = pos_slot(dist);
        self.rc.tree(
            &mut self.pos_slot_enc[len_to_pos_state(len)],
            NUM_POS_SLOT_BITS,
            slot,
        );
        if slot >= START_POS_MODEL_INDEX {
            let footer = (slot >> 1) - 1;
            let base = (2 | (slot & 1)) << footer;
            let reduced = dist - base;
            if slot < END_POS_MODEL_INDEX {
                self.rc
                    .reverse(&mut self.pos_enc, (base - slot) as usize, footer, reduced);
            } else {
                self.rc
                    .direct(reduced >> NUM_ALIGN_BITS, footer - NUM_ALIGN_BITS);
                self.rc
                    .reverse(&mut self.align_enc, 1, NUM_ALIGN_BITS, reduced & ALIGN_MASK);
                self.align_price_count += 1;
            }
        }
    }

    fn encode(&mut self, end_marker: bool) {
        let data = self.mf.data;
        let mut now_pos = 0u32;
        if self.mf.avail() != 0 {
            self.read_match_distances();
            self.rc.bit(&mut self.is_match[0][0], 0);
            self.state = LIT_NEXT[0];
            self.rc.literal(&mut self.lit[..0x300], u32::from(data[0]));
            self.additional_offset -= 1;
            now_pos = 1;
            // The SDK looks for the input's end only between parses.
            let mut more = self.mf.avail() != 0;
            while more {
                let (len, back) = self.get_optimum(now_pos);
                let ps = (now_pos & self.pb_mask) as usize;
                if len == 1 && back == u32::MAX {
                    let s = self.state as usize;
                    self.rc.bit(&mut self.is_match[s][ps], 0);
                    let cur = (self.mf.pos - 1 - self.additional_offset) as usize;
                    let b = self.lit_base(now_pos, data[cur - 1]);
                    let probs = &mut self.lit[b..b + 0x300];
                    if s < 7 {
                        self.rc.literal(probs, u32::from(data[cur]));
                    } else {
                        let mb = data[cur - self.reps[0] as usize - 1];
                        self.rc
                            .literal_matched(probs, u32::from(data[cur]), u32::from(mb));
                    }
                    self.state = LIT_NEXT[s];
                } else {
                    self.encode_match(back, len, ps);
                }
                self.additional_offset -= len;
                now_pos += len;
                if self.additional_offset == 0 {
                    if self.match_price_count >= 1 << 7 {
                        self.fill_distances_prices();
                    }
                    if self.align_price_count >= ALIGN_TABLE_SIZE as u32 {
                        self.fill_align_prices();
                    }
                    more = self.mf.avail() != 0;
                }
            }
        }
        if end_marker {
            let ps = (now_pos & self.pb_mask) as usize;
            let s = self.state as usize;
            self.rc.bit(&mut self.is_match[s][ps], 1);
            self.rc.bit(&mut self.is_rep[s], 0);
            self.state = MATCH_NEXT[s];
            self.len_enc.encode(&mut self.rc, 0, ps, &self.pp);
            self.rc.tree(
                &mut self.pos_slot_enc[len_to_pos_state(MATCH_LEN_MIN)],
                NUM_POS_SLOT_BITS,
                (1 << NUM_POS_SLOT_BITS) - 1,
            );
            self.rc
                .direct(((1 << 30) - 1) >> NUM_ALIGN_BITS, 30 - NUM_ALIGN_BITS);
            self.rc
                .reverse(&mut self.align_enc, 1, NUM_ALIGN_BITS, ALIGN_MASK);
        }
        for _ in 0..5 {
            self.rc.shift_low();
        }
    }
}

/// The encoder's window size for `dict_size` and `fb` fast bytes
/// (`CLZInWindow::Create`'s block size): inputs shorter than this are
/// read whole before encoding starts.
fn block_size(dict_size: u32, fb: u32) -> u64 {
    let before = u64::from(dict_size) + u64::from(NUM_OPTS);
    let after = u64::from(fb) + u64::from(MATCH_LEN_MAX) + 1;
    let sum = before + after;
    sum + sum / 2 + 256
}

/// Whether [`encode`] models the SDK for `len` input bytes at these
/// settings.
#[must_use]
pub fn fits(len: usize, props: &Props, fb: u32) -> bool {
    (len as u64) < block_size(props.dict_size, fb)
        && props.lc <= 8
        && props.lp <= 4
        && props.pb <= 4
        && props.dict_size >= 1 << 12
        && props.dict_size <= 1 << 30
        && (5..=MATCH_LEN_MAX).contains(&fb)
}

/// The range-coded data (no header) LZMA SDK 4.43's encoder writes for
/// `data`: optimal parsing, BT4, `fb` fast bytes, an end marker when
/// `end_marker`. `None` past [`fits`].
#[must_use]
pub fn encode(data: &[u8], props: &Props, fb: u32, end_marker: bool) -> Option<Vec<u8>> {
    if !fits(data.len(), props, fb) {
        return None;
    }
    let mut dist_log = 0;
    while dist_log < 30 && props.dict_size > 1 << dist_log {
        dist_log += 1;
    }
    let table = fb + 1 - MATCH_LEN_MIN;
    let mut e = Box::new(Encoder {
        mf: MatchFinder::new(data, props.dict_size, fb),
        rc: RangeEnc {
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 1,
            out: Vec::with_capacity(data.len() / 2 + 64),
        },
        pp: Prices::new(),
        opt: vec![Optimal::default(); NUM_OPTS as usize],
        state: 0,
        reps: [0; NUM_REPS],
        lc: u32::from(props.lc),
        lp_mask: (1 << props.lp) - 1,
        pb_mask: (1 << props.pb) - 1,
        num_fast_bytes: fb,
        longest_match_length: 0,
        num_distance_pairs: 0,
        longest_match_was_found: false,
        additional_offset: 0,
        optimum_end_index: 0,
        optimum_current_index: 0,
        match_price_count: 0,
        align_price_count: 0,
        dist_table_size: dist_log * 2,
        matches: [0; MATCH_LEN_MAX as usize * 2 + 2],
        pos_slot_prices: [[0; 64]; NUM_LEN_TO_POS_STATES],
        distances_prices: [[0; NUM_FULL_DISTANCES as usize]; NUM_LEN_TO_POS_STATES],
        align_prices: [0; ALIGN_TABLE_SIZE],
        lit: vec![PROB_INIT; 0x300 << (props.lc + props.lp)],
        is_match: [[PROB_INIT; NUM_PB_STATES_MAX]; NUM_STATES],
        is_rep: [PROB_INIT; NUM_STATES],
        is_rep_g0: [PROB_INIT; NUM_STATES],
        is_rep_g1: [PROB_INIT; NUM_STATES],
        is_rep_g2: [PROB_INIT; NUM_STATES],
        is_rep0_long: [[PROB_INIT; NUM_PB_STATES_MAX]; NUM_STATES],
        pos_slot_enc: [[PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
        pos_enc: [PROB_INIT; NUM_POS_ENCODERS],
        align_enc: [PROB_INIT; ALIGN_TABLE_SIZE],
        len_enc: LenEnc::new(table),
        rep_len_enc: LenEnc::new(table),
    });
    e.fill_distances_prices();
    e.fill_align_prices();
    for ps in 0..1usize << props.pb {
        e.len_enc.update_table(ps, &e.pp);
        e.rep_len_enc.update_table(ps, &e.pp);
    }
    e.encode(end_marker);
    Some(std::mem::take(&mut e.rc.out))
}

/// The `.lzma` stream LZMA SDK 4.43 writes for `data` at `lzma e`'s
/// defaults (128 fast bytes), the dictionary size given as is and the
/// real size in the header, the data ending in an end marker when
/// `end_marker` — AMI's Aptio IV tools write both. `None` past
/// [`fits`].
#[must_use]
pub fn encode_alone(data: &[u8], props: &Props, end_marker: bool) -> Option<Vec<u8>> {
    let body = encode(data, props, DEFAULT_FAST_BYTES, end_marker)?;
    let mut out = Vec::with_capacity(13 + body.len());
    out.push(props.byte());
    out.extend_from_slice(&props.dict_size.to_le_bytes());
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());
    out.extend(body);
    Some(out)
}

/// `lzma e`'s fast-byte count.
pub const DEFAULT_FAST_BYTES: u32 = 128;

#[cfg(test)]
mod tests {
    use super::super::tests::{fnv, lcg, lines};
    use super::*;
    use crate::format::lzma::decode_alone;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// `lzma e -d23 [-eos]` of SDK 4.43 over `lines()`, past the header.
    const LINES: &str = "00361a4a1f08a026564e0d6cb8a5ed639c8e7cdb4ef69e4b7818565cf77b8f16\
        83d156b742cc73e1fe4275fdbb6ad39fcae35a48d2866b4d55a86cab49866ea49cb77e08ec738a4c1ea3\
        47db78777e2de12d934d391f17074dd955e64b88ad00f2efd176b6fe06cac26b0dc04c84a3371b43136a\
        6d36dec032517a348d576db2778c0d5a20b2180b41a53c28fdef4803c4845da43d338672a54f232409a2\
        619e7c8a84176b6c853f039e6d37638cd0918f2d4d1741771ef19d495ffb365525646374843236a5ae5e\
        a0";
    const LINES_EOS_TAIL: &str = "127284a97fff19c26000";
    const LINES_TAIL: &str = "10c4fc2e";

    fn props(dict_log: u32) -> Props {
        Props {
            dict_size: 1 << dict_log,
            ..Props::default()
        }
    }

    #[test]
    fn encodes_like_sdk_4_43() {
        let p = props(23);
        let eos = hex(&format!("{LINES}{LINES_EOS_TAIL}"));
        assert_eq!(encode(&lines(), &p, 128, true).unwrap(), eos);
        let plain = hex(&format!("{LINES}{LINES_TAIL}"));
        assert_eq!(encode(&lines(), &p, 128, false).unwrap(), plain);
        // The AMI form: real size in the header, then an end marker.
        let s = encode_alone(&lines(), &p, true).unwrap();
        assert_eq!(&s[..13], &[0x5D, 0, 0, 0x80, 0, 0xEF, 4, 0, 0, 0, 0, 0, 0]);
        assert_eq!(s[13..], eos[..]);
        assert_eq!(
            decode_alone(&s).map(|(_, d, n)| (d, n)),
            Some((lines(), s.len()))
        );
    }

    #[test]
    fn cyclic_buffer_and_other_settings() {
        // A 4 KiB dictionary the input outgrows.
        let s = encode(&lcg(12_000), &props(12), 128, true).unwrap();
        assert_eq!((s.len() + 13, fnv(&s)), (2253, 0x23c0_c555_9825_b9ec));
        // `-d16 -fb64 -lc1 -lp2 -pb1`.
        let p = Props {
            lc: 1,
            lp: 2,
            pb: 1,
            dict_size: 1 << 16,
        };
        let s = encode(&lcg(20_000), &p, 64, false).unwrap();
        assert_eq!((s.len() + 13, fnv(&s)), (3290, 0xc7c0_6c84_909a_1144));
    }

    #[test]
    fn limits() {
        assert_eq!(encode(&[], &props(23), 128, false).unwrap().len(), 5);
        assert!(encode(&[7], &props(23), 128, true).is_some());
        // Past the first window the SDK slides it, which isn't modelled.
        assert!(encode(&lcg(20_000), &props(12), 128, false).is_none());
        assert!(!fits(1, &props(23), 4));
    }
}
