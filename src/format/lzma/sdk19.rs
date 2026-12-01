//! A port of the LZMA SDK 19.00 encoder (`LzmaEnc.c` 2019-01-10 with
//! `LzFind.c` 2018-07-08), the copy in EDK2's BaseTools since 2019 and
//! so `LzmaCompress` of newer AMI Aptio V builds.
//!
//! Its optimal parser is a rewrite of 16.04's ([`super::encode_alone`]):
//! 2,048 optimum slots instead of 4,096, positions after a match stored
//! as (length, distance, extra) and walked back once, different short-rep
//! and literal tests, and price tables refreshed on other counts (the
//! distance, align and match-length tables every 64 matches, the
//! rep-length table every 64 rep matches). The match finder is the same
//! binary tree, but its hash table is sized from the smaller of the
//! dictionary and the input. Settings are `LzmaCompress`'s: level 5,
//! so BT4 with 32 fast bytes and a cut value of 32, no end marker.
//!
//! Like the SDK, the parser reads the `len` and `dist` of optimum slots
//! it has not priced yet; those start zeroed, as the SDK's allocation
//! of the encoder is in practice.

use super::{
    ALIGN_MASK, ALIGN_TABLE_SIZE, END_POS_MODEL_INDEX, LIT_NEXT, MATCH_LEN_MAX, MATCH_LEN_MIN,
    MATCH_NEXT, MatchFinder, NUM_ALIGN_BITS, NUM_FULL_DISTANCES, NUM_LEN_TO_POS_STATES,
    NUM_PB_STATES_MAX, NUM_POS_SLOT_BITS, NUM_REPS, NUM_STATES, PROB_INIT, Prices, Props, REP_NEXT,
    RangeEnc, SHORT_REP_NEXT, START_POS_MODEL_INDEX, len_to_pos_state, on_track, pos_slot,
};

const NUM_OPTS: u32 = 1 << 11;
const INFINITY_PRICE: u32 = 1 << 30;
const MARK_LIT: u32 = u32::MAX;
const REP_LEN_COUNT: i32 = 64;
const STATE_LIT_AFTER_MATCH: usize = 4;
const STATE_LIT_AFTER_REP: usize = 5;
const STATE_MATCH_AFTER_LIT: usize = 7;
const STATE_REP_AFTER_LIT: usize = 8;
const LEN_TABLE: usize = 16 + 256;

/// `CLenEnc`: `low[0]` is the choice bit, `low[8]` the second choice,
/// each position state's low and mid trees at `low[ps * 16 ..]` and
/// `low[ps * 16 + 8 ..]`.
#[derive(Clone)]
struct LenProbs {
    low: [u16; NUM_PB_STATES_MAX << 4],
    high: [u16; 256],
}

impl LenProbs {
    fn new() -> Self {
        LenProbs {
            low: [PROB_INIT; NUM_PB_STATES_MAX << 4],
            high: [PROB_INIT; 256],
        }
    }

    fn encode(&mut self, rc: &mut RangeEnc, sym: u32, pos_state: usize) {
        let o = pos_state << 4;
        if sym < 8 {
            rc.bit(&mut self.low[0], 0);
            rc.tree(&mut self.low[o..o + 8], 3, sym);
        } else {
            rc.bit(&mut self.low[0], 1);
            if sym < 16 {
                rc.bit(&mut self.low[8], 0);
                rc.tree(&mut self.low[o + 8..o + 16], 3, sym - 8);
            } else {
                rc.bit(&mut self.low[8], 1);
                rc.tree(&mut self.high, 8, sym - 16);
            }
        }
    }
}

/// `CLenPriceEnc`.
struct LenPrices {
    table_size: u32,
    prices: [[u32; LEN_TABLE]; NUM_PB_STATES_MAX],
}

impl LenPrices {
    /// `LenPriceEnc_UpdateTables`.
    fn update(&mut self, num_pos_states: usize, enc: &LenProbs, pp: &Prices) {
        let a = pp.p0(enc.low[0]);
        let b = pp.p1(enc.low[0]);
        let c = b + pp.p0(enc.low[8]);
        for ps in 0..num_pos_states {
            let o = ps << 4;
            let prices = &mut self.prices[ps];
            for i in 0..8 {
                prices[i as usize] = a + pp.tree(&enc.low[o..o + 8], 3, i);
                prices[8 + i as usize] = c + pp.tree(&enc.low[o + 8..o + 16], 3, i);
            }
        }
        let size = self.table_size as usize;
        if size > 16 {
            let b = b + pp.p1(enc.low[8]);
            // The SDK fills symbols in pairs for state 0, then copies
            // `size - 16` of them to the other states.
            let pairs = (size - 15) >> 1;
            for k in 0..pairs * 2 {
                self.prices[0][16 + k] = b + pp.tree(&enc.high, 8, k as u32);
            }
            for ps in 1..num_pos_states {
                let (first, rest) = self.prices.split_at_mut(1);
                rest[ps - 1][16..size].copy_from_slice(&first[0][16..size]);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Optimal {
    price: u32,
    state: u16,
    /// 0: normal; 1: literal then rep0 (`len`); n > 1: match or rep of
    /// n - 1, literal, rep0 of `len`.
    extra: u16,
    len: u32,
    dist: u32,
    reps: [u32; NUM_REPS],
}

struct Encoder<'a> {
    mf: MatchFinder<'a>,
    rc: RangeEnc,
    pp: Prices,
    opt: Vec<Optimal>,
    opt_cur: u32,
    opt_end: u32,
    longest_match_len: u32,
    num_pairs: usize,
    num_avail: u32,
    state: usize,
    num_fast_bytes: u32,
    additional_offset: u32,
    /// Rep distances (distance, not distance - 1 as 16.04 keeps them).
    reps: [u32; NUM_REPS],
    lc: u32,
    lp_mask: u32,
    pb: u32,
    pb_mask: u32,
    back_res: u32,
    match_price_count: u32,
    rep_len_enc_counter: i32,
    dist_table_size: u32,
    matches: [u32; MATCH_LEN_MAX as usize * 2 + 3],
    align_prices: [u32; ALIGN_TABLE_SIZE],
    pos_slot_prices: [[u32; 64]; NUM_LEN_TO_POS_STATES],
    distances_prices: [[u32; NUM_FULL_DISTANCES as usize]; NUM_LEN_TO_POS_STATES],
    pos_align_encoder: [u16; ALIGN_TABLE_SIZE],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_match: [[u16; NUM_PB_STATES_MAX]; NUM_STATES],
    is_rep0_long: [[u16; NUM_PB_STATES_MAX]; NUM_STATES],
    pos_slot_encoder: [[u16; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
    /// Indexed as 19.00 does: distance `d`'s footer tree at `base(d)`.
    pos_encoders: [u16; NUM_FULL_DISTANCES as usize],
    len_probs: LenProbs,
    rep_len_probs: LenProbs,
    len_enc: LenPrices,
    rep_len_enc: LenPrices,
    lit_probs: Vec<u16>,
    /// The stream being re-made, when checking: encoding stops at the
    /// first byte that differs.
    expect: Option<&'a [u8]>,
    checked: usize,
}

impl<'a> Encoder<'a> {
    fn new(data: &'a [u8], lc: u32, lp: u32, pb: u32, dict_size: u32, fb: u32) -> Box<Self> {
        let mut i = END_POS_MODEL_INDEX / 2;
        while i < 32 && dict_size > 1 << i {
            i += 1;
        }
        let basis = dict_size.min(u32::try_from(data.len()).unwrap_or(u32::MAX));
        let mut e = Box::new(Encoder {
            mf: MatchFinder::new(data, dict_size, basis, fb, 16 + fb / 2),
            rc: RangeEnc {
                low: 0,
                range: u32::MAX,
                cache: 0,
                cache_size: 1,
                out: Vec::with_capacity(data.len() / 2 + 64),
            },
            pp: Prices::new(),
            opt: vec![
                Optimal {
                    price: INFINITY_PRICE,
                    state: 0,
                    extra: 0,
                    len: 0,
                    dist: 0,
                    reps: [0; NUM_REPS],
                };
                NUM_OPTS as usize
            ],
            opt_cur: 0,
            opt_end: 0,
            longest_match_len: 0,
            num_pairs: 0,
            num_avail: 0,
            state: 0,
            num_fast_bytes: fb,
            additional_offset: 0,
            reps: [1; NUM_REPS],
            lc,
            lp_mask: (1 << lp) - 1,
            pb,
            pb_mask: (1 << pb) - 1,
            back_res: 0,
            match_price_count: 0,
            rep_len_enc_counter: REP_LEN_COUNT,
            dist_table_size: i * 2,
            matches: [0; MATCH_LEN_MAX as usize * 2 + 3],
            align_prices: [0; ALIGN_TABLE_SIZE],
            pos_slot_prices: [[0; 64]; NUM_LEN_TO_POS_STATES],
            distances_prices: [[0; NUM_FULL_DISTANCES as usize]; NUM_LEN_TO_POS_STATES],
            pos_align_encoder: [PROB_INIT; ALIGN_TABLE_SIZE],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_match: [[PROB_INIT; NUM_PB_STATES_MAX]; NUM_STATES],
            is_rep0_long: [[PROB_INIT; NUM_PB_STATES_MAX]; NUM_STATES],
            pos_slot_encoder: [[PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
            pos_encoders: [PROB_INIT; NUM_FULL_DISTANCES as usize],
            len_probs: LenProbs::new(),
            rep_len_probs: LenProbs::new(),
            len_enc: LenPrices {
                table_size: fb + 1 - MATCH_LEN_MIN,
                prices: [[0; LEN_TABLE]; NUM_PB_STATES_MAX],
            },
            rep_len_enc: LenPrices {
                table_size: fb + 1 - MATCH_LEN_MIN,
                prices: [[0; LEN_TABLE]; NUM_PB_STATES_MAX],
            },
            lit_probs: vec![PROB_INIT; 0x300 << (lc + lp)],
            expect: None,
            checked: 0,
        });
        // LzmaEnc_InitPrices.
        e.fill_distances_prices();
        e.fill_align_prices();
        let n = 1usize << pb;
        e.len_enc.update(n, &e.len_probs, &e.pp);
        e.rep_len_enc.update(n, &e.rep_len_probs, &e.pp);
        e
    }

    fn fill_align_prices(&mut self) {
        for i in 0..ALIGN_TABLE_SIZE {
            self.align_prices[i] =
                self.pp
                    .reverse(&self.pos_align_encoder, 1, NUM_ALIGN_BITS, i as u32);
        }
    }

    fn fill_distances_prices(&mut self) {
        self.match_price_count = 0;
        let mut temp = [0u32; NUM_FULL_DISTANCES as usize];
        for d in START_POS_MODEL_INDEX..NUM_FULL_DISTANCES {
            let slot = pos_slot(d);
            let footer = (slot >> 1) - 1;
            let base = (2 | (slot & 1)) << footer;
            temp[d as usize] = self
                .pp
                .reverse(&self.pos_encoders, base as usize + 1, footer, d);
        }
        for lps in 0..NUM_LEN_TO_POS_STATES {
            let enc = &self.pos_slot_encoder[lps];
            let psp = &mut self.pos_slot_prices[lps];
            for slot in 0..self.dist_table_size {
                psp[slot as usize] = self.pp.tree(enc, NUM_POS_SLOT_BITS, slot);
            }
            for slot in END_POS_MODEL_INDEX..self.dist_table_size {
                psp[slot as usize] += ((slot >> 1) - 1 - NUM_ALIGN_BITS) << 4;
            }
            let dp = &mut self.distances_prices[lps];
            dp[..START_POS_MODEL_INDEX as usize]
                .copy_from_slice(&psp[..START_POS_MODEL_INDEX as usize]);
            for d in START_POS_MODEL_INDEX..NUM_FULL_DISTANCES {
                dp[d as usize] = psp[pos_slot(d) as usize] + temp[d as usize];
            }
        }
    }

    fn move_pos(&mut self, num: u32) {
        self.additional_offset += num;
        self.mf.skip(num);
    }

    /// `ReadMatchDistances`: (longest length, number of pair values).
    fn read_match_distances(&mut self) -> (u32, usize) {
        self.additional_offset += 1;
        self.num_avail = self.mf.avail();
        let num_pairs = self.mf.get_matches(&mut self.matches);
        if num_pairs == 0 {
            return (0, 0);
        }
        let len = self.matches[num_pairs - 2];
        if len != self.num_fast_bytes {
            return (len, num_pairs);
        }
        let num_avail = self.num_avail.min(MATCH_LEN_MAX) as usize;
        let data = self.mf.data;
        let p1 = self.mf.buf - 1;
        let back = p1 - self.matches[num_pairs - 1] as usize - 1;
        let mut l = len as usize;
        while l != num_avail && data[p1 + l] == data[back + l] {
            l += 1;
        }
        (l as u32, num_pairs)
    }

    #[inline]
    fn lit_probs(&self, pos: u32, prev: u8) -> &[u16] {
        let b = ((((pos & self.lp_mask) << self.lc) + (u32::from(prev) >> (8 - self.lc))) * 0x300)
            as usize;
        &self.lit_probs[b..b + 0x300]
    }

    fn lit_price(&self, state: usize, pos: u32, prev: u8, cur: u8, match_byte: u8) -> u32 {
        let probs = self.lit_probs(pos, prev);
        if state >= 7 {
            self.pp
                .literal_matched(probs, u32::from(cur), u32::from(match_byte))
        } else {
            self.pp.literal(probs, u32::from(cur))
        }
    }

    fn short_rep_price(&self, state: usize, ps: usize) -> u32 {
        self.pp.p0(self.is_rep_g0[state]) + self.pp.p0(self.is_rep0_long[state][ps])
    }

    /// `GetPrice_Rep_0`: is-match, is-rep and rep0-long for a rep0
    /// match, without its length.
    fn rep0_price(&self, state: usize, ps: usize) -> u32 {
        self.pp.p1(self.is_match[state][ps])
            + self.pp.p1(self.is_rep0_long[state][ps])
            + self.pp.p1(self.is_rep[state])
            + self.pp.p0(self.is_rep_g0[state])
    }

    fn pure_rep_price(&self, rep_index: usize, state: usize, ps: usize) -> u32 {
        let pp = &self.pp;
        if rep_index == 0 {
            pp.p0(self.is_rep_g0[state]) + pp.p1(self.is_rep0_long[state][ps])
        } else {
            let mut price = pp.p1(self.is_rep_g0[state]);
            if rep_index == 1 {
                price += pp.p0(self.is_rep_g1[state]);
            } else {
                price += pp.p1(self.is_rep_g1[state]);
                price += pp.get(self.is_rep_g2[state], rep_index as u32 - 2);
            }
            price
        }
    }

    fn backward(&mut self, mut cur: u32) -> u32 {
        let opt = &mut self.opt;
        let mut wr = cur + 1;
        self.opt_end = wr;
        loop {
            let o = opt[cur as usize];
            let mut dist = o.dist;
            let mut len = o.len;
            let extra = u32::from(o.extra);
            cur -= len;
            if extra != 0 {
                wr -= 1;
                opt[wr as usize].len = len;
                cur -= extra;
                len = extra;
                if extra == 1 {
                    opt[wr as usize].dist = dist;
                    dist = MARK_LIT;
                } else {
                    opt[wr as usize].dist = 0;
                    len -= 1;
                    wr -= 1;
                    opt[wr as usize].dist = MARK_LIT;
                    opt[wr as usize].len = 1;
                }
            }
            if cur == 0 {
                self.back_res = dist;
                self.opt_cur = wr;
                return len;
            }
            wr -= 1;
            opt[wr as usize].dist = dist;
            opt[wr as usize].len = len;
        }
    }

    /// Sets the slot at `at` when `price` beats it.
    #[inline]
    fn offer(&mut self, at: u32, price: u32, len: u32, dist: u32, extra: u32) {
        let o = &mut self.opt[at as usize];
        if price < o.price {
            o.price = price;
            o.len = len;
            o.dist = dist;
            o.extra = extra as u16;
        }
    }

    /// `GetOptimum`: the length of the next item, its distance code in
    /// `back_res` (`MARK_LIT`, a rep index, or distance - 1 + 4).
    fn get_optimum(&mut self, mut position: u32) -> u32 {
        let d = self.mf.data;
        let fb = self.num_fast_bytes;
        let mut reps = [0u32; NUM_REPS];
        let mut rep_lens = [0u32; NUM_REPS];
        let mut last;

        self.opt_cur = 0;
        self.opt_end = 0;
        {
            let (main_len, num_pairs) = if self.additional_offset == 0 {
                self.read_match_distances()
            } else {
                (self.longest_match_len, self.num_pairs)
            };
            let mut num_avail = self.num_avail;
            if num_avail < 2 {
                self.back_res = MARK_LIT;
                return 1;
            }
            num_avail = num_avail.min(MATCH_LEN_MAX);
            let data = self.mf.buf - 1;
            let mut rep_max_index = 0;
            for i in 0..NUM_REPS {
                reps[i] = self.reps[i];
                let data2 = data - reps[i] as usize;
                if d[data] != d[data2] || d[data + 1] != d[data2 + 1] {
                    rep_lens[i] = 0;
                    continue;
                }
                let mut len = 2;
                while len < num_avail && d[data + len as usize] == d[data2 + len as usize] {
                    len += 1;
                }
                rep_lens[i] = len;
                if len > rep_lens[rep_max_index] {
                    rep_max_index = i;
                }
            }
            if rep_lens[rep_max_index] >= fb {
                self.back_res = rep_max_index as u32;
                let len = rep_lens[rep_max_index];
                self.move_pos(len - 1);
                return len;
            }
            if main_len >= fb {
                self.back_res = self.matches[num_pairs - 1] + NUM_REPS as u32;
                self.move_pos(main_len - 1);
                return main_len;
            }
            let cur_byte = d[data];
            let match_byte = d[data - reps[0] as usize];
            last = rep_lens[rep_max_index].max(main_len);
            if last < 2 && cur_byte != match_byte {
                self.back_res = MARK_LIT;
                return 1;
            }
            let state = self.state;
            self.opt[0].state = state as u16;
            let ps = (position & self.pb_mask) as usize;
            self.opt[1].price = self.pp.p0(self.is_match[state][ps])
                + self.lit_price(state, position, d[data - 1], cur_byte, match_byte);
            self.opt[1].dist = MARK_LIT;
            self.opt[1].extra = 0;
            let match_price = self.pp.p1(self.is_match[state][ps]);
            let rep_match_price = match_price + self.pp.p1(self.is_rep[state]);
            if match_byte == cur_byte && rep_lens[0] == 0 {
                let short_rep_price = rep_match_price + self.short_rep_price(state, ps);
                if short_rep_price < self.opt[1].price {
                    self.opt[1].price = short_rep_price;
                    self.opt[1].dist = 0;
                    self.opt[1].extra = 0;
                }
                if last < 2 {
                    self.back_res = self.opt[1].dist;
                    return 1;
                }
            }
            self.opt[1].len = 1;
            self.opt[0].reps = reps;

            for (i, &rep_len) in rep_lens.iter().enumerate() {
                if rep_len < 2 {
                    continue;
                }
                let price = rep_match_price + self.pure_rep_price(i, state, ps);
                let mut rl = rep_len;
                loop {
                    let p2 = price + self.rep_len_enc.prices[ps][(rl - MATCH_LEN_MIN) as usize];
                    self.offer(rl, p2, rl, i as u32, 0);
                    rl -= 1;
                    if rl < 2 {
                        break;
                    }
                }
            }

            let mut len = rep_lens[0] + 1;
            if len <= main_len {
                let mut offs = 0;
                let normal_match_price = match_price + self.pp.p0(self.is_rep[state]);
                if len < 2 {
                    len = 2;
                } else {
                    while len > self.matches[offs] {
                        offs += 2;
                    }
                }
                loop {
                    let dist = self.matches[offs + 1];
                    let mut price = normal_match_price
                        + self.len_enc.prices[ps][(len - MATCH_LEN_MIN) as usize];
                    let lps = len_to_pos_state(len);
                    if dist < NUM_FULL_DISTANCES {
                        price += self.distances_prices[lps][dist as usize];
                    } else {
                        price += self.align_prices[(dist & ALIGN_MASK) as usize];
                        price += self.pos_slot_prices[lps][pos_slot(dist) as usize];
                    }
                    self.offer(len, price, len, dist + NUM_REPS as u32, 0);
                    if len == self.matches[offs] {
                        offs += 2;
                        if offs == num_pairs {
                            break;
                        }
                    }
                    len += 1;
                }
            }
        }

        let mut cur = 0u32;
        loop {
            cur += 1;
            if cur == last {
                break;
            }
            if cur >= NUM_OPTS - 64 {
                let mut price = self.opt[cur as usize].price;
                let mut best = cur;
                for j in cur + 1..=last {
                    let p2 = self.opt[j as usize].price;
                    if price >= p2 {
                        price = p2;
                        best = j;
                    }
                }
                let delta = best - cur;
                if delta != 0 {
                    self.move_pos(delta);
                }
                cur = best;
                break;
            }
            let (mut new_len, mut num_pairs) = self.read_match_distances();
            if new_len >= fb {
                self.num_pairs = num_pairs;
                self.longest_match_len = new_len;
                break;
            }
            let cur_opt = self.opt[cur as usize];
            position += 1;
            let mut prev = cur - cur_opt.len;
            let state;
            if cur_opt.len == 1 {
                let s = self.opt[prev as usize].state as usize;
                state = if cur_opt.dist == 0 {
                    SHORT_REP_NEXT[s]
                } else {
                    LIT_NEXT[s]
                } as usize;
            } else {
                let dist = cur_opt.dist;
                if cur_opt.extra != 0 {
                    prev -= u32::from(cur_opt.extra);
                    state = if cur_opt.extra == 1 && dist >= NUM_REPS as u32 {
                        STATE_MATCH_AFTER_LIT
                    } else {
                        STATE_REP_AFTER_LIT
                    };
                } else {
                    let s = self.opt[prev as usize].state as usize;
                    state = if dist < NUM_REPS as u32 {
                        REP_NEXT[s]
                    } else {
                        MATCH_NEXT[s]
                    } as usize;
                }
                let pr = self.opt[prev as usize].reps;
                if dist < NUM_REPS as u32 {
                    match dist {
                        0 => reps = pr,
                        1 => reps = [pr[1], pr[0], pr[2], pr[3]],
                        _ => {
                            let dist = dist as usize;
                            reps = [pr[dist], pr[0], pr[1], pr[dist ^ 1]];
                        }
                    }
                } else {
                    reps = [dist - NUM_REPS as u32 + 1, pr[0], pr[1], pr[2]];
                }
            }
            {
                let o = &mut self.opt[cur as usize];
                o.state = state as u16;
                o.reps = reps;
            }

            let data = self.mf.buf - 1;
            let cur_byte = d[data];
            let match_byte = d[data - reps[0] as usize];
            let ps = (position & self.pb_mask) as usize;

            let match_price;
            let mut lit_price;
            {
                let prob = self.is_match[state][ps];
                match_price = cur_opt.price + self.pp.p1(prob);
                lit_price = cur_opt.price + self.pp.p0(prob);
            }
            let next = cur as usize + 1;
            let mut next_is_lit = false;
            let next_price = self.opt[next].price;
            if (next_price < INFINITY_PRICE && match_byte == cur_byte) || lit_price > next_price {
                lit_price = 0;
            } else {
                lit_price += self.lit_price(state, position, d[data - 1], cur_byte, match_byte);
                if lit_price < next_price {
                    let o = &mut self.opt[next];
                    o.price = lit_price;
                    o.len = 1;
                    o.dist = MARK_LIT;
                    o.extra = 0;
                    next_is_lit = true;
                }
            }

            let rep_match_price = match_price + self.pp.p1(self.is_rep[state]);
            let num_avail_full = self.num_avail.min(NUM_OPTS - 1 - cur);

            if state < 7 && match_byte == cur_byte {
                let n = self.opt[next];
                if rep_match_price < n.price && (n.len < 2 || n.dist != 0) {
                    let short_rep_price = rep_match_price + self.short_rep_price(state, ps);
                    if short_rep_price < n.price {
                        let o = &mut self.opt[next];
                        o.price = short_rep_price;
                        o.len = 1;
                        o.dist = 0;
                        o.extra = 0;
                        next_is_lit = false;
                    }
                }
            }

            if num_avail_full < 2 {
                continue;
            }
            let num_avail = num_avail_full.min(fb);

            // Literal, then rep0.
            if !next_is_lit && lit_price != 0 && match_byte != cur_byte && num_avail_full > 2 {
                let data2 = data - reps[0] as usize;
                if d[data + 1] == d[data2 + 1] && d[data + 2] == d[data2 + 2] {
                    let limit = (fb + 1).min(num_avail_full);
                    let mut len = 3;
                    while len < limit && d[data + len as usize] == d[data2 + len as usize] {
                        len += 1;
                    }
                    let state2 = LIT_NEXT[state] as usize;
                    let ps2 = ((position + 1) & self.pb_mask) as usize;
                    let price = lit_price + self.rep0_price(state2, ps2);
                    let offset = cur + len;
                    last = last.max(offset);
                    len -= 1;
                    let p2 = price + self.rep_len_enc.prices[ps2][(len - MATCH_LEN_MIN) as usize];
                    self.offer(offset, p2, len, 0, 1);
                }
            }

            let mut start_len = 2;
            for rep_index in 0..NUM_REPS {
                let data2 = data - reps[rep_index] as usize;
                if d[data] != d[data2] || d[data + 1] != d[data2 + 1] {
                    continue;
                }
                let mut len = 2;
                while len < num_avail && d[data + len as usize] == d[data2 + len as usize] {
                    len += 1;
                }
                last = last.max(cur + len);
                let mut price = rep_match_price + self.pure_rep_price(rep_index, state, ps);
                {
                    let mut len2 = len;
                    loop {
                        let p2 =
                            price + self.rep_len_enc.prices[ps][(len2 - MATCH_LEN_MIN) as usize];
                        self.offer(cur + len2, p2, len2, rep_index as u32, 0);
                        len2 -= 1;
                        if len2 < 2 {
                            break;
                        }
                    }
                }
                if rep_index == 0 {
                    start_len = len + 1;
                }

                // Rep, literal, rep0.
                let mut len2 = len + 1;
                let limit = (len2 + fb).min(num_avail_full);
                len2 += 2;
                if len2 <= limit
                    && d[data + len2 as usize - 2] == d[data2 + len2 as usize - 2]
                    && d[data + len2 as usize - 1] == d[data2 + len2 as usize - 1]
                {
                    let state2 = REP_NEXT[state] as usize;
                    let mut ps2 = ((position + len) & self.pb_mask) as usize;
                    price += self.rep_len_enc.prices[ps][(len - MATCH_LEN_MIN) as usize]
                        + self.pp.p0(self.is_match[state2][ps2])
                        + self.pp.literal_matched(
                            self.lit_probs(position + len, d[data + len as usize - 1]),
                            u32::from(d[data + len as usize]),
                            u32::from(d[data2 + len as usize]),
                        );
                    ps2 = (ps2 + 1) & self.pb_mask as usize;
                    price += self.rep0_price(STATE_LIT_AFTER_REP, ps2);
                    while len2 < limit && d[data + len2 as usize] == d[data2 + len2 as usize] {
                        len2 += 1;
                    }
                    len2 -= len;
                    let offset = cur + len + len2;
                    last = last.max(offset);
                    len2 -= 1;
                    let p2 = price + self.rep_len_enc.prices[ps2][(len2 - MATCH_LEN_MIN) as usize];
                    self.offer(offset, p2, len2, rep_index as u32, len + 1);
                }
            }

            if new_len > num_avail {
                new_len = num_avail;
                num_pairs = 0;
                while new_len > self.matches[num_pairs] {
                    num_pairs += 2;
                }
                self.matches[num_pairs] = new_len;
                num_pairs += 2;
            }

            if new_len >= start_len {
                let normal_match_price = match_price + self.pp.p0(self.is_rep[state]);
                last = last.max(cur + new_len);
                let mut offs = 0;
                while start_len > self.matches[offs] {
                    offs += 2;
                }
                let mut dist = self.matches[offs + 1];
                let mut len = start_len;
                loop {
                    let mut price = normal_match_price
                        + self.len_enc.prices[ps][(len - MATCH_LEN_MIN) as usize];
                    let lps = len_to_pos_state(len);
                    if dist < NUM_FULL_DISTANCES {
                        price += self.distances_prices[lps][dist as usize];
                    } else {
                        price += self.pos_slot_prices[lps][pos_slot(dist) as usize]
                            + self.align_prices[(dist & ALIGN_MASK) as usize];
                    }
                    self.offer(cur + len, price, len, dist + NUM_REPS as u32, 0);

                    if len == self.matches[offs] {
                        // Match, literal, rep0.
                        let data2 = data - dist as usize - 1;
                        let mut len2 = len + 1;
                        let limit = (len2 + fb).min(num_avail_full);
                        len2 += 2;
                        if len2 <= limit
                            && d[data + len2 as usize - 2] == d[data2 + len2 as usize - 2]
                            && d[data + len2 as usize - 1] == d[data2 + len2 as usize - 1]
                        {
                            while len2 < limit
                                && d[data + len2 as usize] == d[data2 + len2 as usize]
                            {
                                len2 += 1;
                            }
                            len2 -= len;
                            let state2 = MATCH_NEXT[state] as usize;
                            let mut ps2 = ((position + len) & self.pb_mask) as usize;
                            price += self.pp.p0(self.is_match[state2][ps2]);
                            price += self.pp.literal_matched(
                                self.lit_probs(position + len, d[data + len as usize - 1]),
                                u32::from(d[data + len as usize]),
                                u32::from(d[data2 + len as usize]),
                            );
                            ps2 = (ps2 + 1) & self.pb_mask as usize;
                            price += self.rep0_price(STATE_LIT_AFTER_MATCH, ps2);
                            let offset = cur + len + len2;
                            last = last.max(offset);
                            len2 -= 1;
                            let p2 = price
                                + self.rep_len_enc.prices[ps2][(len2 - MATCH_LEN_MIN) as usize];
                            self.offer(offset, p2, len2, dist + NUM_REPS as u32, len + 1);
                        }
                        offs += 2;
                        if offs == num_pairs {
                            break;
                        }
                        dist = self.matches[offs + 1];
                    }
                    len += 1;
                }
            }
        }

        loop {
            self.opt[last as usize].price = INFINITY_PRICE;
            last -= 1;
            if last == 0 {
                break;
            }
        }
        self.backward(cur)
    }

    /// `LzmaEnc_CodeOneBlock` run to the end of the input, then `Flush`.
    /// False when it stopped early, off the expected stream.
    fn encode(&mut self) -> bool {
        let mut now_pos = 0u32;
        if self.mf.avail() != 0 {
            self.read_match_distances();
            self.rc.bit(&mut self.is_match[0][0], 0);
            let cur_byte = self.mf.data[self.mf.buf - self.additional_offset as usize];
            self.rc
                .literal(&mut self.lit_probs[..0x300], u32::from(cur_byte));
            self.additional_offset -= 1;
            now_pos = 1;
        }
        if self.mf.avail() != 0 {
            loop {
                let len;
                if self.opt_end == self.opt_cur {
                    len = self.get_optimum(now_pos);
                } else {
                    let o = self.opt[self.opt_cur as usize];
                    len = o.len;
                    self.back_res = o.dist;
                    self.opt_cur += 1;
                }
                self.code_item(now_pos, len);
                now_pos = now_pos.wrapping_add(len);
                self.additional_offset -= len;
                if self.additional_offset == 0 {
                    if self.match_price_count >= 64 {
                        self.fill_align_prices();
                        self.fill_distances_prices();
                        self.len_enc.update(1 << self.pb, &self.len_probs, &self.pp);
                    }
                    if self.rep_len_enc_counter <= 0 {
                        self.rep_len_enc_counter = REP_LEN_COUNT;
                        self.rep_len_enc
                            .update(1 << self.pb, &self.rep_len_probs, &self.pp);
                    }
                    if self.mf.avail() == 0 {
                        break;
                    }
                    if !on_track(&self.rc.out, self.expect, &mut self.checked) {
                        return false;
                    }
                }
            }
        }
        for _ in 0..5 {
            self.rc.shift_low();
        }
        true
    }

    /// Writes one literal or match, `back_res` saying which.
    fn code_item(&mut self, now_pos: u32, len: u32) {
        let ps = (now_pos & self.pb_mask) as usize;
        let state = self.state;
        let mut dist = self.back_res;
        if dist == MARK_LIT {
            self.rc.bit(&mut self.is_match[state][ps], 0);
            let data = self.mf.data;
            let cur = self.mf.buf - self.additional_offset as usize;
            let b = ((((now_pos & self.lp_mask) << self.lc)
                + (u32::from(data[cur - 1]) >> (8 - self.lc)))
                * 0x300) as usize;
            let probs = &mut self.lit_probs[b..b + 0x300];
            self.state = LIT_NEXT[state] as usize;
            if state < 7 {
                self.rc.literal(probs, u32::from(data[cur]));
            } else {
                let match_byte = data[cur - self.reps[0] as usize];
                self.rc
                    .literal_matched(probs, u32::from(data[cur]), u32::from(match_byte));
            }
            return;
        }
        self.rc.bit(&mut self.is_match[state][ps], 1);
        if dist < NUM_REPS as u32 {
            self.rc.bit(&mut self.is_rep[state], 1);
            if dist == 0 {
                self.rc.bit(&mut self.is_rep_g0[state], 0);
                self.rc
                    .bit(&mut self.is_rep0_long[state][ps], u32::from(len != 1));
                if len == 1 {
                    self.state = SHORT_REP_NEXT[state] as usize;
                }
            } else {
                self.rc.bit(&mut self.is_rep_g0[state], 1);
                if dist == 1 {
                    self.rc.bit(&mut self.is_rep_g1[state], 0);
                    dist = self.reps[1];
                } else {
                    self.rc.bit(&mut self.is_rep_g1[state], 1);
                    if dist == 2 {
                        self.rc.bit(&mut self.is_rep_g2[state], 0);
                        dist = self.reps[2];
                    } else {
                        self.rc.bit(&mut self.is_rep_g2[state], 1);
                        dist = self.reps[3];
                        self.reps[3] = self.reps[2];
                    }
                    self.reps[2] = self.reps[1];
                }
                self.reps[1] = self.reps[0];
                self.reps[0] = dist;
            }
            if len != 1 {
                self.rep_len_probs
                    .encode(&mut self.rc, len - MATCH_LEN_MIN, ps);
                self.rep_len_enc_counter -= 1;
                self.state = REP_NEXT[self.state] as usize;
            }
        } else {
            self.rc.bit(&mut self.is_rep[state], 0);
            self.state = MATCH_NEXT[state] as usize;
            self.len_probs.encode(&mut self.rc, len - MATCH_LEN_MIN, ps);
            dist -= NUM_REPS as u32;
            self.reps = [dist + 1, self.reps[0], self.reps[1], self.reps[2]];
            self.match_price_count += 1;
            let slot = pos_slot(dist);
            self.rc.tree(
                &mut self.pos_slot_encoder[len_to_pos_state(len)],
                NUM_POS_SLOT_BITS,
                slot,
            );
            if dist >= START_POS_MODEL_INDEX {
                let footer = (slot >> 1) - 1;
                let base = (2 | (slot & 1)) << footer;
                if dist < NUM_FULL_DISTANCES {
                    self.rc
                        .reverse(&mut self.pos_encoders, base as usize + 1, footer, dist);
                } else {
                    self.rc
                        .direct((dist - base) >> NUM_ALIGN_BITS, footer - NUM_ALIGN_BITS);
                    self.rc.reverse(
                        &mut self.pos_align_encoder,
                        1,
                        NUM_ALIGN_BITS,
                        dist & ALIGN_MASK,
                    );
                }
            }
        }
    }
}

/// Header and encoder for `data` at `props`, as `LzmaEncode` sets them up.
fn setup(data: &[u8], props: Props) -> (Vec<u8>, Box<Encoder<'_>>) {
    let lc = props.lc.min(8);
    let lp = props.lp.min(4);
    let pb = props.pb.min(4);
    let dict_size = match props.dict_size {
        0 => 1 << 24,
        d => d.min(3 << 29),
    };
    let mut header = Vec::with_capacity(13);
    header.push((pb * 5 + lp) * 9 + lc);
    header.extend_from_slice(&super::header_dict_size(dict_size).to_le_bytes());
    header.extend_from_slice(&(data.len() as u64).to_le_bytes());
    let enc = Encoder::new(
        data,
        u32::from(lc),
        u32::from(lp),
        u32::from(pb),
        dict_size,
        32,
    );
    (header, enc)
}

/// The stream EDK2's `LzmaCompress` writes for `data` since its move to
/// LZMA SDK 19.00 (level 5 defaults, dictionary and literal settings
/// from `props`), header included.
///
/// Out-of-range properties are brought into the SDK's range first, as
/// [`super::encode_alone`] does. Exact for inputs below 4 GiB minus the
/// dictionary size.
#[must_use]
pub fn encode_alone(data: &[u8], props: &Props) -> Vec<u8> {
    let (header, mut enc) = setup(data, *props);
    enc.rc.out = header;
    enc.encode();
    std::mem::take(&mut enc.rc.out)
}

/// Whether [`encode_alone`] makes `stream` of `data`; stops at the
/// first byte that differs, so a stream from another encoder costs
/// little.
#[must_use]
pub fn remakes(data: &[u8], props: &Props, stream: &[u8]) -> bool {
    let (header, mut enc) = setup(data, *props);
    if !stream.starts_with(&header) {
        return false;
    }
    enc.rc.out = header;
    enc.expect = Some(stream);
    enc.checked = enc.rc.out.len();
    enc.encode() && enc.rc.out == stream
}

#[cfg(test)]
mod tests {
    use super::super::tests::{fnv, lcg, lines};
    use super::*;

    /// Few distinct symbols and short matches: the parse runs on until
    /// the optimum slots are nearly used up.
    fn noise(n: usize, k: u32) -> Vec<u8> {
        let mut x = 7u32;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                ((x >> 16) % k) as u8
            })
            .collect()
    }

    /// Lengths and FNV-1a hashes of the streams a build of the SDK's
    /// `LzmaEncode` writes at `LzmaCompress`'s settings.
    #[test]
    fn encodes_like_the_sdk() {
        let small = Props {
            dict_size: 1 << 12,
            ..Props::default()
        };
        for (data, props, len, hash) in [
            (lcg(20_000), Props::default(), 3308, 0xb373_2c9c_78b6_ed50),
            // The cyclic buffer wraps.
            (lcg(20_000), small, 4124, 0x72c8_1397_7cfc_b402),
            (
                noise(8000, 16),
                Props::default(),
                4357,
                0x822d_15d1_6607_b1db,
            ),
            (
                noise(8000, 4),
                Props::default(),
                2446,
                0x2702_e2ea_6c31_5032,
            ),
        ] {
            let s = encode_alone(&data, &props);
            assert_eq!((s.len(), fnv(&s)), (len, hash));
            assert_eq!(
                super::super::decode_alone(&s).map(|(_, d, n)| (d, n)),
                Some((data, s.len()))
            );
        }
        // 16.04 writes another stream for the same input.
        assert_ne!(
            encode_alone(&lcg(20_000), &Props::default()),
            super::super::encode_alone(&lcg(20_000), &Props::default())
        );
    }

    #[test]
    fn remakes_stops_at_a_difference() {
        for data in [
            Vec::new(),
            b"A".to_vec(),
            b"AAAAA".to_vec(),
            lines(),
            lcg(30_000),
        ] {
            let s = encode_alone(&data, &Props::default());
            assert!(remakes(&data, &Props::default(), &s));
            let mut other = s.clone();
            if let Some(b) = other.last_mut() {
                *b ^= 1;
            }
            assert!(!remakes(&data, &Props::default(), &other));
            assert!(!remakes(&data, &Props::default(), &s[..s.len() - 1]));
        }
        let s16 = super::super::encode_alone(&lcg(30_000), &Props::default());
        assert!(!remakes(&lcg(30_000), &Props::default(), &s16));
        assert!(super::super::remakes(&lcg(30_000), &Props::default(), &s16));
    }
}
