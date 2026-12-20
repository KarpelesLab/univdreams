//! LZMA ".lzma alone" streams: a decoder, and an encoder that
//! reproduces EDK2's `LzmaCompress` byte for byte.
//!
//! The stream layout is 5 property bytes (the `lc`/`lp`/`pb` byte and
//! the little-endian dictionary size), the little-endian 64-bit
//! uncompressed size (all ones when unknown, the stream then ending in
//! an end marker), then the range-coded data.
//!
//! [`decode_alone`] decodes any such stream. [`encode_alone`] is a port
//! of the LZMA SDK 16.04 encoder (the copy in EDK2's BaseTools as of
//! vUDK2018, single-threaded) at the settings `LzmaCompress` uses:
//! level 5, so optimal parsing with the BT4 match finder, 32 fast
//! bytes, a match-finder cut value of 32 and no end marker. Everything
//! that steers its choices is kept as the SDK has it — hash sizing from
//! the dictionary size, the binary-tree match finder and its limits,
//! the price tables and when they are refreshed — so the output is the
//! very stream the SDK writes. [`x86_convert`] is the SDK's x86 branch
//! converter, which `LzmaF86Compress` runs over the data first.
//! [`sdk19`] ports SDK 19.00's encoder, EDK2's since 2019, and [`sdk4`]
//! SDK 4.43's C++ one (AMI Aptio IV).

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    // Field names follow the SDK's (`posSlotEncoder`, ...).
    clippy::struct_field_names,
    // The encoder's price tables are built once, then boxed.
    clippy::large_stack_arrays,
    // GetOptimum indexes several parallel arrays by rep index.
    clippy::needless_range_loop
)]

pub mod liblzma;
pub mod sdk19;
pub mod sdk4;

/// LZMA properties as the 5-byte header gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Props {
    /// Literal context bits (0..=8).
    pub lc: u8,
    /// Literal position bits (0..=4).
    pub lp: u8,
    /// Position bits (0..=4).
    pub pb: u8,
    /// Dictionary size.
    pub dict_size: u32,
}

impl Default for Props {
    /// `LzmaCompress`'s settings: lc 3, lp 0, pb 2, a 16 MiB dictionary.
    fn default() -> Self {
        Props {
            lc: 3,
            lp: 0,
            pb: 2,
            dict_size: 1 << 24,
        }
    }
}

impl Props {
    /// The properties byte, `(pb * 5 + lp) * 9 + lc`.
    #[must_use]
    pub fn byte(&self) -> u8 {
        (self.pb * 5 + self.lp) * 9 + self.lc
    }
}

const NUM_STATES: usize = 12;
const NUM_REPS: usize = 4;
const BIT_MODEL_TOTAL: u32 = 1 << 11;
const PROB_INIT: u16 = 1 << 10;
const MOVE_BITS: u32 = 5;
const TOP: u32 = 1 << 24;
const NUM_LEN_TO_POS_STATES: usize = 4;
const NUM_POS_SLOT_BITS: u32 = 6;
const NUM_ALIGN_BITS: u32 = 4;
const ALIGN_TABLE_SIZE: usize = 1 << NUM_ALIGN_BITS;
const ALIGN_MASK: u32 = ALIGN_TABLE_SIZE as u32 - 1;
const START_POS_MODEL_INDEX: u32 = 4;
const END_POS_MODEL_INDEX: u32 = 14;
const NUM_FULL_DISTANCES: u32 = 1 << (END_POS_MODEL_INDEX >> 1);
const NUM_POS_ENCODERS: usize = (NUM_FULL_DISTANCES - END_POS_MODEL_INDEX) as usize;
const LEN_LOW_SYMBOLS: u32 = 8;
const LEN_MID_SYMBOLS: u32 = 8;
const LEN_SYMBOLS_TOTAL: usize = 8 + 8 + 256;
const MATCH_LEN_MIN: u32 = 2;
const MATCH_LEN_MAX: u32 = MATCH_LEN_MIN + LEN_SYMBOLS_TOTAL as u32 - 1;
const NUM_PB_STATES_MAX: usize = 16;

const LIT_NEXT: [u8; NUM_STATES] = [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5];
const MATCH_NEXT: [u8; NUM_STATES] = [7, 7, 7, 7, 7, 7, 7, 10, 10, 10, 10, 10];
const REP_NEXT: [u8; NUM_STATES] = [8, 8, 8, 8, 8, 8, 8, 11, 11, 11, 11, 11];
const SHORT_REP_NEXT: [u8; NUM_STATES] = [9, 9, 9, 9, 9, 9, 9, 11, 11, 11, 11, 11];

/// Output cap for [`decode_alone`].
pub(crate) const MAX_OUTPUT: usize = 1 << 30;

fn len_to_pos_state(len: u32) -> usize {
    if len < NUM_LEN_TO_POS_STATES as u32 + 1 {
        (len - 2) as usize
    } else {
        NUM_LEN_TO_POS_STATES - 1
    }
}

/// The position slot of a distance (`GetPosSlot` in the SDK).
fn pos_slot(dist: u32) -> u32 {
    if dist < 4 {
        dist
    } else {
        let n = dist.ilog2();
        (n << 1) | ((dist >> (n - 1)) & 1)
    }
}

// ---------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------

#[derive(Clone)]
pub(crate) struct RangeDec<'a> {
    data: &'a [u8],
    pos: usize,
    range: u32,
    code: u32,
}

impl RangeDec<'_> {
    fn normalize(&mut self) -> Option<()> {
        if self.range < TOP {
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(*self.data.get(self.pos)?);
            self.pos += 1;
        }
        Some(())
    }

    fn bit(&mut self, p: &mut u16) -> Option<u32> {
        let bound = (self.range >> 11) * u32::from(*p);
        let b = if self.code < bound {
            self.range = bound;
            *p += ((BIT_MODEL_TOTAL - u32::from(*p)) >> MOVE_BITS) as u16;
            0
        } else {
            self.range -= bound;
            self.code -= bound;
            *p -= *p >> MOVE_BITS;
            1
        };
        self.normalize()?;
        Some(b)
    }

    fn tree(&mut self, probs: &mut [u16], bits: u32) -> Option<u32> {
        let mut m = 1u32;
        for _ in 0..bits {
            m = (m << 1) | self.bit(&mut probs[m as usize])?;
        }
        Some(m - (1 << bits))
    }

    /// Reverse bit tree whose probability `m` (from 1) is `probs[off + m - 1]`.
    fn reverse(&mut self, probs: &mut [u16], off: usize, bits: u32) -> Option<u32> {
        let mut m = 1usize;
        let mut sym = 0u32;
        for i in 0..bits {
            let b = self.bit(&mut probs[off + m - 1])?;
            m = (m << 1) | b as usize;
            sym |= b << i;
        }
        Some(sym)
    }

    fn direct(&mut self, bits: u32) -> Option<u32> {
        let mut v = 0u32;
        for _ in 0..bits {
            self.range >>= 1;
            let b = u32::from(self.code >= self.range);
            if b == 1 {
                self.code -= self.range;
            }
            v = (v << 1) | b;
            self.normalize()?;
        }
        Some(v)
    }
}

#[derive(Clone)]
struct LenDec {
    choice: u16,
    choice2: u16,
    low: [u16; NUM_PB_STATES_MAX << 3],
    mid: [u16; NUM_PB_STATES_MAX << 3],
    high: [u16; 256],
}

impl LenDec {
    fn new() -> Self {
        LenDec {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [PROB_INIT; NUM_PB_STATES_MAX << 3],
            mid: [PROB_INIT; NUM_PB_STATES_MAX << 3],
            high: [PROB_INIT; 256],
        }
    }

    fn decode(&mut self, rc: &mut RangeDec, pos_state: usize) -> Option<u32> {
        let o = pos_state << 3;
        if rc.bit(&mut self.choice)? == 0 {
            rc.tree(&mut self.low[o..o + 8], 3)
        } else if rc.bit(&mut self.choice2)? == 0 {
            Some(LEN_LOW_SYMBOLS + rc.tree(&mut self.mid[o..o + 8], 3)?)
        } else {
            Some(LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS + rc.tree(&mut self.high, 8)?)
        }
    }
}

#[derive(Clone)]
struct DecProbs {
    is_match: [[u16; NUM_PB_STATES_MAX]; NUM_STATES],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep0_long: [[u16; NUM_PB_STATES_MAX]; NUM_STATES],
    pos_slot: [[u16; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
    pos: [u16; NUM_POS_ENCODERS],
    align: [u16; ALIGN_TABLE_SIZE],
    len: LenDec,
    rep_len: LenDec,
}

impl DecProbs {
    fn new() -> Self {
        DecProbs {
            is_match: [[PROB_INIT; NUM_PB_STATES_MAX]; NUM_STATES],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_rep0_long: [[PROB_INIT; NUM_PB_STATES_MAX]; NUM_STATES],
            pos_slot: [[PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
            pos: [PROB_INIT; NUM_POS_ENCODERS],
            align: [PROB_INIT; ALIGN_TABLE_SIZE],
            len: LenDec::new(),
            rep_len: LenDec::new(),
        }
    }

    /// Decodes a match distance for a match of `len` (`len - 2` coded).
    fn distance(&mut self, rc: &mut RangeDec, len: u32) -> Option<u32> {
        let slot = rc.tree(
            &mut self.pos_slot[len_to_pos_state(len + 2)],
            NUM_POS_SLOT_BITS,
        )?;
        if slot < START_POS_MODEL_INDEX {
            return Some(slot);
        }
        let footer = (slot >> 1) - 1;
        let base = (2 | (slot & 1)) << footer;
        if slot < END_POS_MODEL_INDEX {
            Some(base + rc.reverse(&mut self.pos, (base - slot) as usize, footer)?)
        } else {
            let mid = rc.direct(footer - NUM_ALIGN_BITS)?;
            let low = rc.reverse(&mut self.align, 1, NUM_ALIGN_BITS)?;
            Some(base.wrapping_add(mid << NUM_ALIGN_BITS).wrapping_add(low))
        }
    }
}

impl<'a> RangeDec<'a> {
    /// Starts range decoding `data`, whose first byte must be 0.
    pub(crate) fn new(data: &'a [u8]) -> Option<Self> {
        if *data.first()? != 0 {
            return None;
        }
        let mut code = 0u32;
        for &b in data.get(1..5)? {
            code = (code << 8) | u32::from(b);
        }
        Some(RangeDec {
            data,
            pos: 5,
            range: u32::MAX,
            code,
        })
    }

    /// Bytes of the input read so far.
    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    /// Whether the code is 0, as at the end of a cleanly flushed stream.
    pub(crate) fn is_finished(&self) -> bool {
        self.code == 0
    }
}

/// LZMA decoding state (probabilities, state, reps), resumable across
/// LZMA2 chunks.
#[derive(Clone)]
pub(crate) struct LzmaDec {
    lc: u32,
    lp: u32,
    pb: u32,
    lit: Vec<u16>,
    p: DecProbs,
    state: usize,
    reps: [u32; NUM_REPS],
}

impl LzmaDec {
    /// A decoder for `lc` ≤ 8, `lp` ≤ 4, `pb` ≤ 4.
    pub(crate) fn new(lc: u32, lp: u32, pb: u32) -> Self {
        LzmaDec {
            lc,
            lp,
            pb,
            lit: vec![PROB_INIT; 0x300usize << (lc + lp)],
            p: DecProbs::new(),
            state: 0,
            reps: [0; NUM_REPS],
        }
    }

    /// Resets the probabilities, state and reps.
    pub(crate) fn reset(&mut self) {
        self.lit.fill(PROB_INIT);
        self.p = DecProbs::new();
        self.state = 0;
        self.reps = [0; NUM_REPS];
    }

    /// Decodes into `out` until it holds `limit` bytes (`Some(false)`) or
    /// an end marker is read (`Some(true)`). The dictionary is `out[base..]`
    /// (positions count from `base`), at most `max_dist` bytes back.
    pub(crate) fn run(
        &mut self,
        rc: &mut RangeDec,
        out: &mut Vec<u8>,
        base: usize,
        limit: usize,
        max_dist: usize,
    ) -> Option<bool> {
        let lc = self.lc;
        let lp_mask = (1usize << self.lp) - 1;
        let pb_mask = (1usize << self.pb) - 1;
        let p = &mut self.p;
        let lit = &mut self.lit[..];
        let mut state = self.state;
        let mut reps = self.reps;
        let mut eos = false;
        while out.len() < limit {
            let pos = out.len() - base;
            let pos_state = pos & pb_mask;
            if rc.bit(&mut p.is_match[state][pos_state])? == 0 {
                let prev = if pos == 0 {
                    0
                } else {
                    u32::from(out[out.len() - 1])
                };
                let lb = (((pos & lp_mask) << lc) + (prev >> (8 - lc)) as usize) * 0x300;
                let probs = &mut lit[lb..lb + 0x300];
                let mut sym = 1u32;
                if state >= 7 {
                    if reps[0] as usize >= pos {
                        return None;
                    }
                    let mut match_byte = u32::from(out[out.len() - reps[0] as usize - 1]);
                    loop {
                        match_byte <<= 1;
                        let mbit = match_byte & 0x100;
                        let b = rc.bit(&mut probs[(0x100 + mbit + sym) as usize])?;
                        sym = (sym << 1) | b;
                        if sym >= 0x100 || (b << 8) != mbit {
                            break;
                        }
                    }
                }
                while sym < 0x100 {
                    sym = (sym << 1) | rc.bit(&mut probs[sym as usize])?;
                }
                out.push(sym as u8);
                state = LIT_NEXT[state] as usize;
                continue;
            }
            let len;
            if rc.bit(&mut p.is_rep[state])? == 1 {
                if pos == 0 {
                    return None;
                }
                if rc.bit(&mut p.is_rep_g0[state])? == 0 {
                    if rc.bit(&mut p.is_rep0_long[state][pos_state])? == 0 {
                        let d = reps[0] as usize + 1;
                        if d > pos || d > max_dist {
                            return None;
                        }
                        state = SHORT_REP_NEXT[state] as usize;
                        out.push(out[out.len() - d]);
                        continue;
                    }
                } else {
                    let dist;
                    if rc.bit(&mut p.is_rep_g1[state])? == 0 {
                        dist = reps[1];
                    } else {
                        if rc.bit(&mut p.is_rep_g2[state])? == 0 {
                            dist = reps[2];
                        } else {
                            dist = reps[3];
                            reps[3] = reps[2];
                        }
                        reps[2] = reps[1];
                    }
                    reps[1] = reps[0];
                    reps[0] = dist;
                }
                len = p.rep_len.decode(rc, pos_state)?;
                state = REP_NEXT[state] as usize;
            } else {
                len = p.len.decode(rc, pos_state)?;
                state = MATCH_NEXT[state] as usize;
                let dist = p.distance(rc, len)?;
                if dist == u32::MAX {
                    eos = true;
                    break;
                }
                reps = [dist, reps[0], reps[1], reps[2]];
            }
            let dist = reps[0] as usize + 1;
            if dist > pos || dist > max_dist {
                return None;
            }
            let len = (len + MATCH_LEN_MIN) as usize;
            if out.len() + len > limit {
                return None;
            }
            let start = out.len() - dist;
            if dist >= len {
                out.extend_from_within(start..start + len);
            } else {
                for i in 0..len {
                    out.push(out[start + i]);
                }
            }
        }
        self.state = state;
        self.reps = reps;
        Some(eos)
    }

    /// Whether an end marker comes next at dictionary position `pos`; if
    /// so `rc` is moved past it.
    pub(crate) fn end_marker_follows(&self, rc: &mut RangeDec, pos: usize) -> bool {
        let mut rc2 = rc.clone();
        let mut p = self.p.clone();
        let ps = pos & ((1usize << self.pb) - 1);
        let marker = rc2.bit(&mut p.is_match[self.state][ps]) == Some(1)
            && rc2.bit(&mut p.is_rep[self.state]) == Some(0)
            && p.len
                .decode(&mut rc2, ps)
                .and_then(|l| p.distance(&mut rc2, l))
                == Some(u32::MAX);
        if marker {
            *rc = rc2;
        }
        marker
    }
}

/// Decode an .lzma-alone stream at the start of `data`: (props, output,
/// bytes consumed).
///
/// Handles a known size and the `0xFFFF_FFFF_FFFF_FFFF` unknown-size
/// form ending in an end marker (a known-size stream may carry one
/// too; it is then counted as consumed). `None` if the stream is
/// malformed or truncated, or the output would exceed 1 GiB.
#[must_use]
pub fn decode_alone(data: &[u8]) -> Option<(Props, Vec<u8>, usize)> {
    decode_alone_marked(data).map(|(p, out, n, _)| (p, out, n))
}

/// [`decode_alone`], also saying whether the stream ends in an end
/// marker (always so for an unknown size).
#[must_use]
pub fn decode_alone_marked(data: &[u8]) -> Option<(Props, Vec<u8>, usize, bool)> {
    let header = data.get(..13)?;
    let d = header[0];
    if d >= 9 * 5 * 5 {
        return None;
    }
    let props = Props {
        lc: d % 9,
        lp: (d / 9) % 5,
        pb: d / 45,
        dict_size: u32::from_le_bytes(header[1..5].try_into().ok()?),
    };
    let size = u64::from_le_bytes(header[5..13].try_into().ok()?);
    let known = if size == u64::MAX {
        None
    } else {
        let n = usize::try_from(size).ok()?;
        if n > MAX_OUTPUT {
            return None;
        }
        Some(n)
    };
    let mut rc = RangeDec::new(&data[13..])?;
    let mut dec = LzmaDec::new(
        u32::from(props.lc),
        u32::from(props.lp),
        u32::from(props.pb),
    );
    // Grow as needed instead of trusting the header for the whole size.
    let mut out = Vec::with_capacity(known.unwrap_or(0).min(data.len() * 8 + 4096));
    let eos = dec.run(
        &mut rc,
        &mut out,
        0,
        known.unwrap_or(MAX_OUTPUT),
        usize::MAX,
    )?;
    let marked = if eos {
        // A marker before the declared size.
        if known.is_some() {
            return None;
        }
        true
    } else {
        let m = dec.end_marker_follows(&mut rc, out.len());
        if !m && known.is_none() {
            return None;
        }
        m
    };
    Some((props, out, 13 + rc.pos(), marked))
}

// ---------------------------------------------------------------------
// Encoder: match finder (LzFind.c, BT4)
// ---------------------------------------------------------------------

const HASH2_SIZE: u32 = 1 << 10;
const HASH3_SIZE: u32 = 1 << 16;
const FIX3: usize = HASH2_SIZE as usize;
const FIX4: usize = (HASH2_SIZE + HASH3_SIZE) as usize;
const MAX_VAL_FOR_NORMALIZE: u32 = u32::MAX;
const NORMALIZE_MASK: u32 = !((1 << 10) - 1);

/// The SDK's `CMatchFinder` in BT4 mode over a whole input buffer
/// (`directInput`).
struct MatchFinder<'a> {
    data: &'a [u8],
    /// Index in `data` of the current position.
    buf: usize,
    pos: u32,
    pos_limit: u32,
    stream_pos: u32,
    len_limit: u32,
    cyclic_pos: u32,
    cyclic_size: u32,
    match_max_len: u32,
    keep_size_after: u32,
    history_size: u32,
    hash_mask: u32,
    cut_value: u32,
    stream_end: bool,
    direct_rem: u64,
    hash: Vec<u32>,
    son: Vec<u32>,
    crc: [u32; 256],
}

impl<'a> MatchFinder<'a> {
    /// `MatchFinder_Create` for `history_size`, the hash table sized
    /// from `hash_basis`: the history size, or (SDK 18 and later) the
    /// smaller of it and the input's size.
    fn new(
        data: &'a [u8],
        history_size: u32,
        hash_basis: u32,
        match_max_len: u32,
        cut_value: u32,
    ) -> Self {
        let mut crc = [0u32; 256];
        for (i, c) in crc.iter_mut().enumerate() {
            let mut r = i as u32;
            for _ in 0..8 {
                r = (r >> 1) ^ (0xEDB8_8320 & (r & 1).wrapping_neg());
            }
            *c = r;
        }
        let mut hs = hash_basis.saturating_sub(1);
        hs |= hs >> 1;
        hs |= hs >> 2;
        hs |= hs >> 4;
        hs |= hs >> 8;
        hs >>= 1;
        hs |= 0xFFFF;
        if hs > (1 << 24) {
            hs >>= 1;
        }
        let hash_mask = hs;
        let hash_size = hs as usize + 1 + FIX4;
        let cyclic_size = history_size + 1;
        // Son slots past the input are never touched: allocate only
        // what this input can reach.
        let sons = (cyclic_size as usize).min(data.len() + 1);
        let mut mf = MatchFinder {
            data,
            buf: 0,
            pos: cyclic_size,
            pos_limit: 0,
            stream_pos: cyclic_size,
            len_limit: 0,
            cyclic_pos: 0,
            cyclic_size,
            match_max_len,
            keep_size_after: match_max_len + MATCH_LEN_MAX,
            history_size,
            hash_mask,
            cut_value,
            stream_end: false,
            direct_rem: data.len() as u64,
            hash: vec![0; hash_size],
            son: vec![0; sons * 2],
            crc,
        };
        mf.read_block();
        mf.set_limits();
        mf
    }

    fn avail(&self) -> u32 {
        self.stream_pos.wrapping_sub(self.pos)
    }

    fn read_block(&mut self) {
        if self.stream_end {
            return;
        }
        let mut cur = u64::from(u32::MAX - self.avail());
        if cur > self.direct_rem {
            cur = self.direct_rem;
        }
        self.direct_rem -= cur;
        self.stream_pos = self.stream_pos.wrapping_add(cur as u32);
        if self.direct_rem == 0 {
            self.stream_end = true;
        }
    }

    fn set_limits(&mut self) {
        let mut limit = MAX_VAL_FOR_NORMALIZE - self.pos;
        let mut limit2 = self.cyclic_size - self.cyclic_pos;
        if limit2 < limit {
            limit = limit2;
        }
        limit2 = self.avail();
        if limit2 <= self.keep_size_after {
            if limit2 > 0 {
                limit2 = 1;
            }
        } else {
            limit2 -= self.keep_size_after;
        }
        if limit2 < limit {
            limit = limit2;
        }
        self.len_limit = self.avail().min(self.match_max_len);
        self.pos_limit = self.pos + limit;
    }

    fn normalize(&mut self) {
        let sub = (self.pos - self.history_size - 1) & NORMALIZE_MASK;
        for v in self.hash.iter_mut().chain(self.son.iter_mut()) {
            *v = v.saturating_sub(sub);
        }
        self.pos_limit -= sub;
        self.pos -= sub;
        self.stream_pos -= sub;
    }

    fn check_limits(&mut self) {
        if self.pos == MAX_VAL_FOR_NORMALIZE {
            self.normalize();
        }
        if !self.stream_end && self.keep_size_after == self.avail() {
            self.read_block();
        }
        if self.cyclic_pos == self.cyclic_size {
            self.cyclic_pos = 0;
        }
        self.set_limits();
    }

    #[inline]
    fn move_pos(&mut self) {
        self.cyclic_pos += 1;
        self.buf += 1;
        self.pos = self.pos.wrapping_add(1);
        if self.pos == self.pos_limit {
            self.check_limits();
        }
    }

    #[inline]
    fn hash4(&self, cur: usize) -> (usize, usize, usize) {
        let d = &self.data[cur..cur + 4];
        let temp = self.crc[d[0] as usize] ^ u32::from(d[1]);
        let h2 = temp & (HASH2_SIZE - 1);
        let temp = temp ^ (u32::from(d[2]) << 8);
        let h3 = temp & (HASH3_SIZE - 1);
        let hv = (temp ^ (self.crc[d[3] as usize] << 5)) & self.hash_mask;
        (h2 as usize, FIX3 + h3 as usize, FIX4 + hv as usize)
    }

    /// `Bt4_MatchFinder_GetMatches`: (length, distance - 1) pairs into
    /// `dist`, returning the number of values written.
    fn get_matches(&mut self, dist: &mut [u32]) -> usize {
        let len_limit = self.len_limit;
        if len_limit < 4 {
            self.move_pos();
            return 0;
        }
        let cur = self.buf;
        let (h2, h3, hv) = self.hash4(cur);
        let pos = self.pos;
        let mut d2 = pos.wrapping_sub(self.hash[h2]);
        let d3 = pos.wrapping_sub(self.hash[h3]);
        let cur_match = self.hash[hv];
        self.hash[h2] = pos;
        self.hash[h3] = pos;
        self.hash[hv] = pos;

        let data = self.data;
        let mut max_len = 0u32;
        let mut offset = 0usize;
        if d2 < self.cyclic_size && data[cur - d2 as usize] == data[cur] {
            max_len = 2;
            dist[0] = 2;
            dist[1] = d2 - 1;
            offset = 2;
        }
        if d2 != d3 && d3 < self.cyclic_size && data[cur - d3 as usize] == data[cur] {
            max_len = 3;
            dist[offset + 1] = d3 - 1;
            offset += 2;
            d2 = d3;
        }
        if offset != 0 {
            let back = cur - d2 as usize;
            while max_len != len_limit
                && data[back + max_len as usize] == data[cur + max_len as usize]
            {
                max_len += 1;
            }
            dist[offset - 2] = max_len;
            if max_len == len_limit {
                self.skip_spec(len_limit, cur_match);
                self.move_pos();
                return offset;
            }
        }
        if max_len < 3 {
            max_len = 3;
        }
        let offset = self.get_matches_spec(len_limit, cur_match, dist, offset, max_len);
        self.move_pos();
        offset
    }

    /// `GetMatchesSpec1`: walks and rebuilds the binary tree.
    fn get_matches_spec(
        &mut self,
        len_limit: u32,
        mut cur_match: u32,
        dist: &mut [u32],
        mut offset: usize,
        mut max_len: u32,
    ) -> usize {
        let data = self.data;
        let cur = self.buf;
        let pos = self.pos;
        let cbp = self.cyclic_pos;
        let cbs = self.cyclic_size;
        let son = &mut self.son[..];
        let mut ptr0 = ((cbp as usize) << 1) + 1;
        let mut ptr1 = (cbp as usize) << 1;
        let (mut len0, mut len1) = (0u32, 0u32);
        let mut cut = self.cut_value;
        loop {
            let delta = pos.wrapping_sub(cur_match);
            if cut == 0 || delta >= cbs {
                son[ptr0] = 0;
                son[ptr1] = 0;
                return offset;
            }
            cut -= 1;
            let pair = (cbp
                .wrapping_sub(delta)
                .wrapping_add(if delta > cbp { cbs } else { 0 }) as usize)
                << 1;
            let pb = cur - delta as usize;
            let mut len = len0.min(len1);
            if data[pb + len as usize] == data[cur + len as usize] {
                len += 1;
                while len != len_limit && data[pb + len as usize] == data[cur + len as usize] {
                    len += 1;
                }
                if max_len < len {
                    max_len = len;
                    dist[offset] = len;
                    dist[offset + 1] = delta - 1;
                    offset += 2;
                    if len == len_limit {
                        son[ptr1] = son[pair];
                        son[ptr0] = son[pair + 1];
                        return offset;
                    }
                }
            }
            if data[pb + len as usize] < data[cur + len as usize] {
                son[ptr1] = cur_match;
                ptr1 = pair + 1;
                cur_match = son[ptr1];
                len1 = len;
            } else {
                son[ptr0] = cur_match;
                ptr0 = pair;
                cur_match = son[ptr0];
                len0 = len;
            }
        }
    }

    /// `SkipMatchesSpec`.
    fn skip_spec(&mut self, len_limit: u32, mut cur_match: u32) {
        let data = self.data;
        let cur = self.buf;
        let pos = self.pos;
        let cbp = self.cyclic_pos;
        let cbs = self.cyclic_size;
        let son = &mut self.son[..];
        let mut ptr0 = ((cbp as usize) << 1) + 1;
        let mut ptr1 = (cbp as usize) << 1;
        let (mut len0, mut len1) = (0u32, 0u32);
        let mut cut = self.cut_value;
        loop {
            let delta = pos.wrapping_sub(cur_match);
            if cut == 0 || delta >= cbs {
                son[ptr0] = 0;
                son[ptr1] = 0;
                return;
            }
            cut -= 1;
            let pair = (cbp
                .wrapping_sub(delta)
                .wrapping_add(if delta > cbp { cbs } else { 0 }) as usize)
                << 1;
            let pb = cur - delta as usize;
            let mut len = len0.min(len1);
            if data[pb + len as usize] == data[cur + len as usize] {
                len += 1;
                while len != len_limit && data[pb + len as usize] == data[cur + len as usize] {
                    len += 1;
                }
                if len == len_limit {
                    son[ptr1] = son[pair];
                    son[ptr0] = son[pair + 1];
                    return;
                }
            }
            if data[pb + len as usize] < data[cur + len as usize] {
                son[ptr1] = cur_match;
                ptr1 = pair + 1;
                cur_match = son[ptr1];
                len1 = len;
            } else {
                son[ptr0] = cur_match;
                ptr0 = pair;
                cur_match = son[ptr0];
                len0 = len;
            }
        }
    }

    /// `Bt4_MatchFinder_Skip`.
    fn skip(&mut self, num: u32) {
        for _ in 0..num {
            if self.len_limit < 4 {
                self.move_pos();
                continue;
            }
            let (h2, h3, hv) = self.hash4(self.buf);
            let cur_match = self.hash[hv];
            self.hash[h2] = self.pos;
            self.hash[h3] = self.pos;
            self.hash[hv] = self.pos;
            self.skip_spec(self.len_limit, cur_match);
            self.move_pos();
        }
    }
}

// ---------------------------------------------------------------------
// Encoder: range coder and prices (LzmaEnc.c)
// ---------------------------------------------------------------------

struct RangeEnc {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    out: Vec<u8>,
}

impl RangeEnc {
    fn shift_low(&mut self) {
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) != 0 {
            let mut temp = self.cache;
            loop {
                self.out.push(temp.wrapping_add((self.low >> 32) as u8));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = ((self.low as u32) >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = u64::from((self.low as u32) << 8);
    }

    #[inline]
    fn bit(&mut self, prob: &mut u16, bit: u32) {
        let ttt = u32::from(*prob);
        let bound = (self.range >> 11) * ttt;
        if bit == 0 {
            self.range = bound;
            *prob = (ttt + ((BIT_MODEL_TOTAL - ttt) >> MOVE_BITS)) as u16;
        } else {
            self.low += u64::from(bound);
            self.range -= bound;
            *prob = (ttt - (ttt >> MOVE_BITS)) as u16;
        }
        if self.range < TOP {
            self.range <<= 8;
            self.shift_low();
        }
    }

    fn direct(&mut self, value: u32, bits: u32) {
        for i in (0..bits).rev() {
            self.range >>= 1;
            self.low += u64::from(self.range & ((value >> i) & 1).wrapping_neg());
            if self.range < TOP {
                self.range <<= 8;
                self.shift_low();
            }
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

    fn reverse(&mut self, probs: &mut [u16], off: usize, bits: u32, mut sym: u32) {
        let mut m = 1usize;
        for _ in 0..bits {
            let b = sym & 1;
            self.bit(&mut probs[off + m - 1], b);
            m = (m << 1) | b as usize;
            sym >>= 1;
        }
    }

    fn literal(&mut self, probs: &mut [u16], sym: u32) {
        let mut sym = sym | 0x100;
        while sym < 0x10000 {
            self.bit(&mut probs[(sym >> 8) as usize], (sym >> 7) & 1);
            sym <<= 1;
        }
    }

    fn literal_matched(&mut self, probs: &mut [u16], sym: u32, mut match_byte: u32) {
        let mut offs = 0x100u32;
        let mut sym = sym | 0x100;
        while sym < 0x10000 {
            match_byte <<= 1;
            self.bit(
                &mut probs[(offs + (match_byte & offs) + (sym >> 8)) as usize],
                (sym >> 7) & 1,
            );
            sym <<= 1;
            offs &= !(match_byte ^ sym);
        }
    }
}

struct Prices([u32; (BIT_MODEL_TOTAL >> 4) as usize]);

impl Prices {
    fn new() -> Self {
        let mut t = [0u32; (BIT_MODEL_TOTAL >> 4) as usize];
        let mut i = 8u32;
        while i < BIT_MODEL_TOTAL {
            let mut w = i;
            let mut bit_count = 0u32;
            for _ in 0..4 {
                w *= w;
                bit_count <<= 1;
                while w >= 1 << 16 {
                    w >>= 1;
                    bit_count += 1;
                }
            }
            t[(i >> 4) as usize] = (11 << 4) - 15 - bit_count;
            i += 16;
        }
        Prices(t)
    }

    #[inline]
    fn get(&self, prob: u16, bit: u32) -> u32 {
        self.0[((u32::from(prob) ^ (bit.wrapping_neg() & (BIT_MODEL_TOTAL - 1))) >> 4) as usize]
    }

    #[inline]
    fn p0(&self, prob: u16) -> u32 {
        self.0[(prob >> 4) as usize]
    }

    #[inline]
    fn p1(&self, prob: u16) -> u32 {
        self.0[((u32::from(prob) ^ (BIT_MODEL_TOTAL - 1)) >> 4) as usize]
    }

    fn literal(&self, probs: &[u16], sym: u32) -> u32 {
        let mut price = 0;
        let mut sym = sym | 0x100;
        while sym < 0x10000 {
            price += self.get(probs[(sym >> 8) as usize], (sym >> 7) & 1);
            sym <<= 1;
        }
        price
    }

    fn literal_matched(&self, probs: &[u16], sym: u32, mut match_byte: u32) -> u32 {
        let mut price = 0;
        let mut offs = 0x100u32;
        let mut sym = sym | 0x100;
        while sym < 0x10000 {
            match_byte <<= 1;
            price += self.get(
                probs[(offs + (match_byte & offs) + (sym >> 8)) as usize],
                (sym >> 7) & 1,
            );
            sym <<= 1;
            offs &= !(match_byte ^ sym);
        }
        price
    }

    fn tree(&self, probs: &[u16], bits: u32, sym: u32) -> u32 {
        let mut price = 0;
        let mut sym = sym | (1 << bits);
        while sym != 1 {
            price += self.get(probs[(sym >> 1) as usize], sym & 1);
            sym >>= 1;
        }
        price
    }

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
}

#[derive(Clone)]
struct LenEnc {
    choice: u16,
    choice2: u16,
    low: [u16; NUM_PB_STATES_MAX << 3],
    mid: [u16; NUM_PB_STATES_MAX << 3],
    high: [u16; 256],
    table_size: u32,
    prices: [[u32; LEN_SYMBOLS_TOTAL]; NUM_PB_STATES_MAX],
    counters: [u32; NUM_PB_STATES_MAX],
}

impl LenEnc {
    fn new() -> Self {
        LenEnc {
            choice: PROB_INIT,
            choice2: PROB_INIT,
            low: [PROB_INIT; NUM_PB_STATES_MAX << 3],
            mid: [PROB_INIT; NUM_PB_STATES_MAX << 3],
            high: [PROB_INIT; 256],
            table_size: 0,
            prices: [[0; LEN_SYMBOLS_TOTAL]; NUM_PB_STATES_MAX],
            counters: [0; NUM_PB_STATES_MAX],
        }
    }

    fn encode(&mut self, rc: &mut RangeEnc, sym: u32, pos_state: usize, prices: &Prices) {
        let o = pos_state << 3;
        if sym < LEN_LOW_SYMBOLS {
            rc.bit(&mut self.choice, 0);
            rc.tree(&mut self.low[o..o + 8], 3, sym);
        } else {
            rc.bit(&mut self.choice, 1);
            if sym < LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS {
                rc.bit(&mut self.choice2, 0);
                rc.tree(&mut self.mid[o..o + 8], 3, sym - LEN_LOW_SYMBOLS);
            } else {
                rc.bit(&mut self.choice2, 1);
                rc.tree(&mut self.high, 8, sym - LEN_LOW_SYMBOLS - LEN_MID_SYMBOLS);
            }
        }
        self.counters[pos_state] -= 1;
        if self.counters[pos_state] == 0 {
            self.update_table(pos_state, prices);
        }
    }

    fn update_table(&mut self, pos_state: usize, pp: &Prices) {
        let a0 = pp.p0(self.choice);
        let a1 = pp.p1(self.choice);
        let b0 = a1 + pp.p0(self.choice2);
        let b1 = a1 + pp.p1(self.choice2);
        let o = pos_state << 3;
        let n = self.table_size;
        let prices = &mut self.prices[pos_state];
        for i in 0..n {
            prices[i as usize] = if i < LEN_LOW_SYMBOLS {
                a0 + pp.tree(&self.low[o..o + 8], 3, i)
            } else if i < LEN_LOW_SYMBOLS + LEN_MID_SYMBOLS {
                b0 + pp.tree(&self.mid[o..o + 8], 3, i - LEN_LOW_SYMBOLS)
            } else {
                b1 + pp.tree(&self.high, 8, i - LEN_LOW_SYMBOLS - LEN_MID_SYMBOLS)
            };
        }
        self.counters[pos_state] = n;
    }
}

const NUM_OPTS: usize = 1 << 12;
const INFINITY_PRICE: u32 = 1 << 30;

#[derive(Clone, Copy, Default)]
struct Optimal {
    price: u32,
    state: u8,
    prev1_is_char: bool,
    prev2: bool,
    pos_prev2: u32,
    back_prev2: u32,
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
    optimum_end_index: u32,
    optimum_current_index: u32,
    longest_match_length: u32,
    num_pairs: usize,
    num_avail: u32,
    num_fast_bytes: u32,
    additional_offset: u32,
    reps: [u32; NUM_REPS],
    state: usize,
    lc: u32,
    lp_mask: u32,
    pb_mask: u32,
    match_price_count: u32,
    align_price_count: u32,
    dist_table_size: u32,
    matches: [u32; MATCH_LEN_MAX as usize * 2 + 3],
    pos_slot_prices: [[u32; 64]; NUM_LEN_TO_POS_STATES],
    distances_prices: [[u32; NUM_FULL_DISTANCES as usize]; NUM_LEN_TO_POS_STATES],
    align_prices: [u32; ALIGN_TABLE_SIZE],
    lit_probs: Vec<u16>,
    is_match: [[u16; NUM_PB_STATES_MAX]; NUM_STATES],
    is_rep: [u16; NUM_STATES],
    is_rep_g0: [u16; NUM_STATES],
    is_rep_g1: [u16; NUM_STATES],
    is_rep_g2: [u16; NUM_STATES],
    is_rep0_long: [[u16; NUM_PB_STATES_MAX]; NUM_STATES],
    pos_slot_encoder: [[u16; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
    pos_encoders: [u16; NUM_POS_ENCODERS],
    pos_align_encoder: [u16; ALIGN_TABLE_SIZE],
    len_enc: LenEnc,
    rep_len_enc: LenEnc,
    /// The stream being re-made, when checking: encoding stops at the
    /// first byte that differs.
    expect: Option<&'a [u8]>,
    checked: usize,
}

impl<'a> Encoder<'a> {
    fn new(
        data: &'a [u8],
        lc: u32,
        lp: u32,
        pb: u32,
        dict_size: u32,
        num_fast_bytes: u32,
    ) -> Box<Self> {
        let mut dist_table_size = 0;
        while dist_table_size < 31 && dict_size > 1 << dist_table_size {
            dist_table_size += 1;
        }
        let mut e = Box::new(Encoder {
            mf: MatchFinder::new(
                data,
                dict_size,
                dict_size,
                num_fast_bytes,
                16 + num_fast_bytes / 2,
            ),
            rc: RangeEnc {
                low: 0,
                range: u32::MAX,
                cache: 0,
                cache_size: 1,
                out: Vec::with_capacity(data.len() / 2 + 64),
            },
            pp: Prices::new(),
            opt: vec![Optimal::default(); NUM_OPTS],
            optimum_end_index: 0,
            optimum_current_index: 0,
            longest_match_length: 0,
            num_pairs: 0,
            num_avail: 0,
            num_fast_bytes,
            additional_offset: 0,
            reps: [0; NUM_REPS],
            state: 0,
            lc,
            lp_mask: (1 << lp) - 1,
            pb_mask: (1 << pb) - 1,
            match_price_count: 0,
            align_price_count: 0,
            dist_table_size: dist_table_size * 2,
            matches: [0; MATCH_LEN_MAX as usize * 2 + 3],
            pos_slot_prices: [[0; 64]; NUM_LEN_TO_POS_STATES],
            distances_prices: [[0; NUM_FULL_DISTANCES as usize]; NUM_LEN_TO_POS_STATES],
            align_prices: [0; ALIGN_TABLE_SIZE],
            lit_probs: vec![PROB_INIT; 0x300 << (lc + lp)],
            is_match: [[PROB_INIT; NUM_PB_STATES_MAX]; NUM_STATES],
            is_rep: [PROB_INIT; NUM_STATES],
            is_rep_g0: [PROB_INIT; NUM_STATES],
            is_rep_g1: [PROB_INIT; NUM_STATES],
            is_rep_g2: [PROB_INIT; NUM_STATES],
            is_rep0_long: [[PROB_INIT; NUM_PB_STATES_MAX]; NUM_STATES],
            pos_slot_encoder: [[PROB_INIT; 1 << NUM_POS_SLOT_BITS]; NUM_LEN_TO_POS_STATES],
            pos_encoders: [PROB_INIT; NUM_POS_ENCODERS],
            pos_align_encoder: [PROB_INIT; ALIGN_TABLE_SIZE],
            len_enc: LenEnc::new(),
            rep_len_enc: LenEnc::new(),
            expect: None,
            checked: 0,
        });
        // LzmaEnc_InitPrices.
        e.fill_distances_prices();
        e.fill_align_prices();
        let table_size = num_fast_bytes + 1 - MATCH_LEN_MIN;
        e.len_enc.table_size = table_size;
        e.rep_len_enc.table_size = table_size;
        for ps in 0..1usize << pb {
            e.len_enc.update_table(ps, &e.pp);
            e.rep_len_enc.update_table(ps, &e.pp);
        }
        e
    }

    fn fill_align_prices(&mut self) {
        for i in 0..ALIGN_TABLE_SIZE {
            self.align_prices[i] =
                self.pp
                    .reverse(&self.pos_align_encoder, 1, NUM_ALIGN_BITS, i as u32);
        }
        self.align_price_count = 0;
    }

    fn fill_distances_prices(&mut self) {
        let mut temp = [0u32; NUM_FULL_DISTANCES as usize];
        for i in START_POS_MODEL_INDEX..NUM_FULL_DISTANCES {
            let slot = pos_slot(i);
            let footer = (slot >> 1) - 1;
            let base = (2 | (slot & 1)) << footer;
            temp[i as usize] =
                self.pp
                    .reverse(&self.pos_encoders, (base - slot) as usize, footer, i - base);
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
            for i in START_POS_MODEL_INDEX..NUM_FULL_DISTANCES {
                dp[i as usize] = psp[pos_slot(i) as usize] + temp[i as usize];
            }
        }
        self.match_price_count = 0;
    }

    fn move_pos(&mut self, num: u32) {
        if num != 0 {
            self.additional_offset += num;
            self.mf.skip(num);
        }
    }

    /// `ReadMatchDistances`: (longest length, number of pair values).
    fn read_match_distances(&mut self) -> (u32, usize) {
        let mut len_res = 0;
        self.num_avail = self.mf.avail();
        let num_pairs = self.mf.get_matches(&mut self.matches);
        if num_pairs > 0 {
            len_res = self.matches[num_pairs - 2];
            if len_res == self.num_fast_bytes {
                let num_avail = self.num_avail.min(MATCH_LEN_MAX);
                let data = self.mf.data;
                let cur = self.mf.buf - 1;
                let back = cur - self.matches[num_pairs - 1] as usize - 1;
                while len_res < num_avail
                    && data[cur + len_res as usize] == data[back + len_res as usize]
                {
                    len_res += 1;
                }
            }
        }
        self.additional_offset += 1;
        (len_res, num_pairs)
    }

    #[inline]
    fn lit_base(&self, pos: u32, prev: u8) -> usize {
        ((((pos & self.lp_mask) << self.lc) + (u32::from(prev) >> (8 - self.lc))) * 0x300) as usize
    }

    #[inline]
    fn lit_probs(&self, pos: u32, prev: u8) -> &[u16] {
        let b = self.lit_base(pos, prev);
        &self.lit_probs[b..b + 0x300]
    }

    fn rep_len1_price(&self, state: usize, pos_state: usize) -> u32 {
        self.pp.p0(self.is_rep_g0[state]) + self.pp.p0(self.is_rep0_long[state][pos_state])
    }

    fn pure_rep_price(&self, rep_index: usize, state: usize, pos_state: usize) -> u32 {
        let pp = &self.pp;
        if rep_index == 0 {
            pp.p0(self.is_rep_g0[state]) + pp.p1(self.is_rep0_long[state][pos_state])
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

    fn rep_price(&self, rep_index: usize, len: u32, state: usize, pos_state: usize) -> u32 {
        self.rep_len_enc.prices[pos_state][(len - MATCH_LEN_MIN) as usize]
            + self.pure_rep_price(rep_index, state, pos_state)
    }

    fn backward(&mut self, mut cur: u32) -> (u32, u32) {
        let opt = &mut self.opt;
        let mut pos_mem = opt[cur as usize].pos_prev;
        let mut back_mem = opt[cur as usize].back_prev;
        self.optimum_end_index = cur;
        loop {
            if opt[cur as usize].prev1_is_char {
                let c = opt[cur as usize];
                opt[pos_mem as usize].make_as_char();
                opt[pos_mem as usize].pos_prev = pos_mem - 1;
                if c.prev2 {
                    let o = &mut opt[pos_mem as usize - 1];
                    o.prev1_is_char = false;
                    o.pos_prev = c.pos_prev2;
                    o.back_prev = c.back_prev2;
                }
            }
            let pos_prev = pos_mem;
            let back_cur = back_mem;
            back_mem = opt[pos_prev as usize].back_prev;
            pos_mem = opt[pos_prev as usize].pos_prev;
            opt[pos_prev as usize].back_prev = back_cur;
            opt[pos_prev as usize].pos_prev = cur;
            cur = pos_prev;
            if cur == 0 {
                break;
            }
        }
        self.optimum_current_index = opt[0].pos_prev;
        (self.optimum_current_index, opt[0].back_prev)
    }

    /// `GetOptimum`: (length, back) where back is `u32::MAX` for a
    /// literal, < 4 for a rep match, else distance + 4.
    fn get_optimum(&mut self, mut position: u32) -> (u32, u32) {
        if self.optimum_end_index != self.optimum_current_index {
            let o = self.opt[self.optimum_current_index as usize];
            let len = o.pos_prev - self.optimum_current_index;
            self.optimum_current_index = o.pos_prev;
            return (len, o.back_prev);
        }
        self.optimum_current_index = 0;
        self.optimum_end_index = 0;

        let (main_len, num_pairs) = if self.additional_offset == 0 {
            self.read_match_distances()
        } else {
            (self.longest_match_length, self.num_pairs)
        };

        let mut num_avail = self.num_avail;
        if num_avail < 2 {
            return (1, u32::MAX);
        }
        if num_avail > MATCH_LEN_MAX {
            num_avail = MATCH_LEN_MAX;
        }

        let data_all = self.mf.data;
        let data = self.mf.buf - 1;
        let mut reps = [0u32; NUM_REPS];
        let mut rep_lens = [0u32; NUM_REPS];
        let mut rep_max_index = 0;
        for i in 0..NUM_REPS {
            reps[i] = self.reps[i];
            let data2 = data - reps[i] as usize - 1;
            if data_all[data] != data_all[data2] || data_all[data + 1] != data_all[data2 + 1] {
                rep_lens[i] = 0;
                continue;
            }
            let mut len_test = 2;
            while len_test < num_avail
                && data_all[data + len_test as usize] == data_all[data2 + len_test as usize]
            {
                len_test += 1;
            }
            rep_lens[i] = len_test;
            if len_test > rep_lens[rep_max_index] {
                rep_max_index = i;
            }
        }
        if rep_lens[rep_max_index] >= self.num_fast_bytes {
            let len = rep_lens[rep_max_index];
            self.move_pos(len - 1);
            return (len, rep_max_index as u32);
        }

        if main_len >= self.num_fast_bytes {
            let back = self.matches[num_pairs - 1] + NUM_REPS as u32;
            self.move_pos(main_len - 1);
            return (main_len, back);
        }
        let cur_byte = data_all[data];
        let match_byte = data_all[data - reps[0] as usize - 1];

        if main_len < 2 && cur_byte != match_byte && rep_lens[rep_max_index] < 2 {
            return (1, u32::MAX);
        }

        let state = self.state;
        self.opt[0].state = state as u8;
        let pos_state = (position & self.pb_mask) as usize;

        {
            let probs = self.lit_probs(position, data_all[data - 1]);
            let lit = if state >= 7 {
                self.pp
                    .literal_matched(probs, u32::from(cur_byte), u32::from(match_byte))
            } else {
                self.pp.literal(probs, u32::from(cur_byte))
            };
            self.opt[1].price = self.pp.p0(self.is_match[state][pos_state]) + lit;
        }
        self.opt[1].make_as_char();

        let match_price = self.pp.p1(self.is_match[state][pos_state]);
        let rep_match_price = match_price + self.pp.p1(self.is_rep[state]);

        if match_byte == cur_byte {
            let short_rep_price = rep_match_price + self.rep_len1_price(state, pos_state);
            if short_rep_price < self.opt[1].price {
                self.opt[1].price = short_rep_price;
                self.opt[1].make_as_short_rep();
            }
        }
        let mut len_end = main_len.max(rep_lens[rep_max_index]);

        if len_end < 2 {
            return (1, self.opt[1].back_prev);
        }

        self.opt[1].pos_prev = 0;
        self.opt[0].backs = reps;

        let mut len = len_end;
        loop {
            self.opt[len as usize].price = INFINITY_PRICE;
            len -= 1;
            if len < 2 {
                break;
            }
        }

        for (i, &rep_len) in rep_lens.iter().enumerate() {
            let mut rep_len = rep_len;
            if rep_len < 2 {
                continue;
            }
            let price = rep_match_price + self.pure_rep_price(i, state, pos_state);
            loop {
                let cur_and_len_price =
                    price + self.rep_len_enc.prices[pos_state][rep_len as usize - 2];
                let opt = &mut self.opt[rep_len as usize];
                if cur_and_len_price < opt.price {
                    opt.price = cur_and_len_price;
                    opt.pos_prev = 0;
                    opt.back_prev = i as u32;
                    opt.prev1_is_char = false;
                }
                rep_len -= 1;
                if rep_len < 2 {
                    break;
                }
            }
        }

        let normal_match_price = match_price + self.pp.p0(self.is_rep[state]);

        let mut len = if rep_lens[0] >= 2 { rep_lens[0] + 1 } else { 2 };
        if len <= main_len {
            let mut offs = 0;
            while len > self.matches[offs] {
                offs += 2;
            }
            loop {
                let distance = self.matches[offs + 1];
                let mut cur_and_len_price = normal_match_price
                    + self.len_enc.prices[pos_state][(len - MATCH_LEN_MIN) as usize];
                let lps = len_to_pos_state(len);
                if distance < NUM_FULL_DISTANCES {
                    cur_and_len_price += self.distances_prices[lps][distance as usize];
                } else {
                    cur_and_len_price += self.align_prices[(distance & ALIGN_MASK) as usize]
                        + self.pos_slot_prices[lps][pos_slot(distance) as usize];
                }
                let opt = &mut self.opt[len as usize];
                if cur_and_len_price < opt.price {
                    opt.price = cur_and_len_price;
                    opt.pos_prev = 0;
                    opt.back_prev = distance + NUM_REPS as u32;
                    opt.prev1_is_char = false;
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
                self.num_pairs = num_pairs;
                self.longest_match_length = new_len;
                return self.backward(cur);
            }
            position += 1;
            let cur_opt = self.opt[cur as usize];
            let mut pos_prev = cur_opt.pos_prev;
            let mut state;
            if cur_opt.prev1_is_char {
                pos_prev -= 1;
                if cur_opt.prev2 {
                    state = self.opt[cur_opt.pos_prev2 as usize].state as usize;
                    if cur_opt.back_prev2 < NUM_REPS as u32 {
                        state = REP_NEXT[state] as usize;
                    } else {
                        state = MATCH_NEXT[state] as usize;
                    }
                } else {
                    state = self.opt[pos_prev as usize].state as usize;
                }
                state = LIT_NEXT[state] as usize;
            } else {
                state = self.opt[pos_prev as usize].state as usize;
            }
            if pos_prev == cur - 1 {
                if cur_opt.back_prev == 0 {
                    state = SHORT_REP_NEXT[state] as usize;
                } else {
                    state = LIT_NEXT[state] as usize;
                }
            } else {
                let pos;
                if cur_opt.prev1_is_char && cur_opt.prev2 {
                    pos_prev = cur_opt.pos_prev2;
                    pos = cur_opt.back_prev2;
                    state = REP_NEXT[state] as usize;
                } else {
                    pos = cur_opt.back_prev;
                    if pos < NUM_REPS as u32 {
                        state = REP_NEXT[state] as usize;
                    } else {
                        state = MATCH_NEXT[state] as usize;
                    }
                }
                let prev_backs = self.opt[pos_prev as usize].backs;
                if pos < NUM_REPS as u32 {
                    let pos = pos as usize;
                    reps[0] = prev_backs[pos];
                    let mut i = 1;
                    while i <= pos {
                        reps[i] = prev_backs[i - 1];
                        i += 1;
                    }
                    while i < NUM_REPS {
                        reps[i] = prev_backs[i];
                        i += 1;
                    }
                } else {
                    reps[0] = pos - NUM_REPS as u32;
                    reps[1] = prev_backs[0];
                    reps[2] = prev_backs[1];
                    reps[3] = prev_backs[2];
                }
            }
            {
                let o = &mut self.opt[cur as usize];
                o.state = state as u8;
                o.backs = reps;
            }

            let cur_price = cur_opt.price;
            let mut next_is_char = false;
            let data = self.mf.buf - 1;
            let cur_byte = data_all[data];
            let match_byte = data_all[data - reps[0] as usize - 1];
            let pos_state = (position & self.pb_mask) as usize;

            let mut cur_and1_price = cur_price + self.pp.p0(self.is_match[state][pos_state]);
            {
                let probs = self.lit_probs(position, data_all[data - 1]);
                cur_and1_price += if state >= 7 {
                    self.pp
                        .literal_matched(probs, u32::from(cur_byte), u32::from(match_byte))
                } else {
                    self.pp.literal(probs, u32::from(cur_byte))
                };
            }

            let next = cur as usize + 1;
            if cur_and1_price < self.opt[next].price {
                let o = &mut self.opt[next];
                o.price = cur_and1_price;
                o.pos_prev = cur;
                o.make_as_char();
                next_is_char = true;
            }

            let match_price = cur_price + self.pp.p1(self.is_match[state][pos_state]);
            let rep_match_price = match_price + self.pp.p1(self.is_rep[state]);

            if match_byte == cur_byte
                && !(self.opt[next].pos_prev < cur && self.opt[next].back_prev == 0)
            {
                let short_rep_price = rep_match_price + self.rep_len1_price(state, pos_state);
                if short_rep_price <= self.opt[next].price {
                    let o = &mut self.opt[next];
                    o.price = short_rep_price;
                    o.pos_prev = cur;
                    o.make_as_short_rep();
                    next_is_char = true;
                }
            }
            let num_avail_full = self.num_avail.min(NUM_OPTS as u32 - 1 - cur);
            if num_avail_full < 2 {
                continue;
            }
            let num_avail = num_avail_full.min(self.num_fast_bytes);

            if !next_is_char && match_byte != cur_byte {
                // Literal + rep0.
                let data2 = data - reps[0] as usize - 1;
                let limit = (self.num_fast_bytes + 1).min(num_avail_full);
                let mut temp = 1;
                while temp < limit
                    && data_all[data + temp as usize] == data_all[data2 + temp as usize]
                {
                    temp += 1;
                }
                let len_test2 = temp - 1;
                if len_test2 >= 2 {
                    let state2 = LIT_NEXT[state] as usize;
                    let pos_state_next = ((position + 1) & self.pb_mask) as usize;
                    let next_rep_match_price = cur_and1_price
                        + self.pp.p1(self.is_match[state2][pos_state_next])
                        + self.pp.p1(self.is_rep[state2]);
                    let offset = cur + 1 + len_test2;
                    while len_end < offset {
                        len_end += 1;
                        self.opt[len_end as usize].price = INFINITY_PRICE;
                    }
                    let cur_and_len_price =
                        next_rep_match_price + self.rep_price(0, len_test2, state2, pos_state_next);
                    let opt = &mut self.opt[offset as usize];
                    if cur_and_len_price < opt.price {
                        opt.price = cur_and_len_price;
                        opt.pos_prev = cur + 1;
                        opt.back_prev = 0;
                        opt.prev1_is_char = true;
                        opt.prev2 = false;
                    }
                }
            }

            let mut start_len = 2;
            for rep_index in 0..NUM_REPS {
                let data2 = data - reps[rep_index] as usize - 1;
                if data_all[data] != data_all[data2] || data_all[data + 1] != data_all[data2 + 1] {
                    continue;
                }
                let mut len_test = 2;
                while len_test < num_avail
                    && data_all[data + len_test as usize] == data_all[data2 + len_test as usize]
                {
                    len_test += 1;
                }
                while len_end < cur + len_test {
                    len_end += 1;
                    self.opt[len_end as usize].price = INFINITY_PRICE;
                }
                let len_test_temp = len_test;
                let price = rep_match_price + self.pure_rep_price(rep_index, state, pos_state);
                loop {
                    let cur_and_len_price =
                        price + self.rep_len_enc.prices[pos_state][len_test as usize - 2];
                    let opt = &mut self.opt[(cur + len_test) as usize];
                    if cur_and_len_price < opt.price {
                        opt.price = cur_and_len_price;
                        opt.pos_prev = cur;
                        opt.back_prev = rep_index as u32;
                        opt.prev1_is_char = false;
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

                // Rep + literal + rep0.
                let mut len_test2 = len_test + 1;
                let limit = (len_test2 + self.num_fast_bytes).min(num_avail_full);
                while len_test2 < limit
                    && data_all[data + len_test2 as usize] == data_all[data2 + len_test2 as usize]
                {
                    len_test2 += 1;
                }
                len_test2 -= len_test + 1;
                if len_test2 >= 2 {
                    let mut state2 = REP_NEXT[state] as usize;
                    let mut pos_state_next = ((position + len_test) & self.pb_mask) as usize;
                    let cur_and_len_char_price = price
                        + self.rep_len_enc.prices[pos_state][len_test as usize - 2]
                        + self.pp.p0(self.is_match[state2][pos_state_next])
                        + self.pp.literal_matched(
                            self.lit_probs(
                                position + len_test,
                                data_all[data + len_test as usize - 1],
                            ),
                            u32::from(data_all[data + len_test as usize]),
                            u32::from(data_all[data2 + len_test as usize]),
                        );
                    state2 = LIT_NEXT[state2] as usize;
                    pos_state_next = ((position + len_test + 1) & self.pb_mask) as usize;
                    let next_rep_match_price = cur_and_len_char_price
                        + self.pp.p1(self.is_match[state2][pos_state_next])
                        + self.pp.p1(self.is_rep[state2]);
                    let offset = cur + len_test + 1 + len_test2;
                    while len_end < offset {
                        len_end += 1;
                        self.opt[len_end as usize].price = INFINITY_PRICE;
                    }
                    let cur_and_len_price =
                        next_rep_match_price + self.rep_price(0, len_test2, state2, pos_state_next);
                    let opt = &mut self.opt[offset as usize];
                    if cur_and_len_price < opt.price {
                        opt.price = cur_and_len_price;
                        opt.pos_prev = cur + len_test + 1;
                        opt.back_prev = 0;
                        opt.prev1_is_char = true;
                        opt.prev2 = true;
                        opt.pos_prev2 = cur;
                        opt.back_prev2 = rep_index as u32;
                    }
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
                while len_end < cur + new_len {
                    len_end += 1;
                    self.opt[len_end as usize].price = INFINITY_PRICE;
                }
                let mut offs = 0;
                while start_len > self.matches[offs] {
                    offs += 2;
                }
                let mut cur_back = self.matches[offs + 1];
                let mut slot = pos_slot(cur_back);
                let mut len_test = start_len;
                loop {
                    let mut cur_and_len_price = normal_match_price
                        + self.len_enc.prices[pos_state][(len_test - MATCH_LEN_MIN) as usize];
                    let lps = len_to_pos_state(len_test);
                    if cur_back < NUM_FULL_DISTANCES {
                        cur_and_len_price += self.distances_prices[lps][cur_back as usize];
                    } else {
                        cur_and_len_price += self.pos_slot_prices[lps][slot as usize]
                            + self.align_prices[(cur_back & ALIGN_MASK) as usize];
                    }
                    {
                        let opt = &mut self.opt[(cur + len_test) as usize];
                        if cur_and_len_price < opt.price {
                            opt.price = cur_and_len_price;
                            opt.pos_prev = cur;
                            opt.back_prev = cur_back + NUM_REPS as u32;
                            opt.prev1_is_char = false;
                        }
                    }

                    if len_test == self.matches[offs] {
                        // Match + literal + rep0.
                        let data2 = data - cur_back as usize - 1;
                        let mut len_test2 = len_test + 1;
                        let limit = (len_test2 + self.num_fast_bytes).min(num_avail_full);
                        while len_test2 < limit
                            && data_all[data + len_test2 as usize]
                                == data_all[data2 + len_test2 as usize]
                        {
                            len_test2 += 1;
                        }
                        len_test2 -= len_test + 1;
                        if len_test2 >= 2 {
                            let mut state2 = MATCH_NEXT[state] as usize;
                            let mut pos_state_next =
                                ((position + len_test) & self.pb_mask) as usize;
                            let cur_and_len_char_price = cur_and_len_price
                                + self.pp.p0(self.is_match[state2][pos_state_next])
                                + self.pp.literal_matched(
                                    self.lit_probs(
                                        position + len_test,
                                        data_all[data + len_test as usize - 1],
                                    ),
                                    u32::from(data_all[data + len_test as usize]),
                                    u32::from(data_all[data2 + len_test as usize]),
                                );
                            state2 = LIT_NEXT[state2] as usize;
                            pos_state_next = (pos_state_next + 1) & self.pb_mask as usize;
                            let next_rep_match_price = cur_and_len_char_price
                                + self.pp.p1(self.is_match[state2][pos_state_next])
                                + self.pp.p1(self.is_rep[state2]);
                            let offset = cur + len_test + 1 + len_test2;
                            while len_end < offset {
                                len_end += 1;
                                self.opt[len_end as usize].price = INFINITY_PRICE;
                            }
                            let cur_and_len_price2 = next_rep_match_price
                                + self.rep_price(0, len_test2, state2, pos_state_next);
                            let opt = &mut self.opt[offset as usize];
                            if cur_and_len_price2 < opt.price {
                                opt.price = cur_and_len_price2;
                                opt.pos_prev = cur + len_test + 1;
                                opt.back_prev = 0;
                                opt.prev1_is_char = true;
                                opt.prev2 = true;
                                opt.pos_prev2 = cur;
                                opt.back_prev2 = cur_back + NUM_REPS as u32;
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

    /// `LzmaEnc_CodeOneBlock` run to the end of the input, then `Flush`.
    /// False when it stopped early, off the expected stream.
    fn encode(&mut self) -> bool {
        let mut now_pos = 0u32;
        if self.mf.avail() != 0 {
            self.read_match_distances();
            self.rc.bit(&mut self.is_match[self.state][0], 0);
            self.state = LIT_NEXT[self.state] as usize;
            let cur_byte = self.mf.data[self.mf.buf - self.additional_offset as usize];
            self.rc
                .literal(&mut self.lit_probs[..0x300], u32::from(cur_byte));
            self.additional_offset -= 1;
            now_pos = 1;
        }
        if self.mf.avail() != 0 {
            loop {
                let (len, back) = self.get_optimum(now_pos);
                let pos_state = (now_pos & self.pb_mask) as usize;
                let state = self.state;
                if len == 1 && back == u32::MAX {
                    self.rc.bit(&mut self.is_match[state][pos_state], 0);
                    let data = self.mf.data;
                    let cur = self.mf.buf - self.additional_offset as usize;
                    let cur_byte = u32::from(data[cur]);
                    let base = self.lit_base(now_pos, data[cur - 1]);
                    let probs = &mut self.lit_probs[base..base + 0x300];
                    if state < 7 {
                        self.rc.literal(probs, cur_byte);
                    } else {
                        let match_byte = u32::from(data[cur - self.reps[0] as usize - 1]);
                        self.rc.literal_matched(probs, cur_byte, match_byte);
                    }
                    self.state = LIT_NEXT[state] as usize;
                } else {
                    self.rc.bit(&mut self.is_match[state][pos_state], 1);
                    if back < NUM_REPS as u32 {
                        self.rc.bit(&mut self.is_rep[state], 1);
                        if back == 0 {
                            self.rc.bit(&mut self.is_rep_g0[state], 0);
                            self.rc.bit(
                                &mut self.is_rep0_long[state][pos_state],
                                u32::from(len != 1),
                            );
                        } else {
                            let distance = self.reps[back as usize];
                            self.rc.bit(&mut self.is_rep_g0[state], 1);
                            if back == 1 {
                                self.rc.bit(&mut self.is_rep_g1[state], 0);
                            } else {
                                self.rc.bit(&mut self.is_rep_g1[state], 1);
                                self.rc.bit(&mut self.is_rep_g2[state], back - 2);
                                if back == 3 {
                                    self.reps[3] = self.reps[2];
                                }
                                self.reps[2] = self.reps[1];
                            }
                            self.reps[1] = self.reps[0];
                            self.reps[0] = distance;
                        }
                        if len == 1 {
                            self.state = SHORT_REP_NEXT[state] as usize;
                        } else {
                            self.rep_len_enc.encode(
                                &mut self.rc,
                                len - MATCH_LEN_MIN,
                                pos_state,
                                &self.pp,
                            );
                            self.state = REP_NEXT[state] as usize;
                        }
                    } else {
                        self.rc.bit(&mut self.is_rep[state], 0);
                        self.state = MATCH_NEXT[state] as usize;
                        self.len_enc
                            .encode(&mut self.rc, len - MATCH_LEN_MIN, pos_state, &self.pp);
                        let dist = back - NUM_REPS as u32;
                        let slot = pos_slot(dist);
                        self.rc.tree(
                            &mut self.pos_slot_encoder[len_to_pos_state(len)],
                            NUM_POS_SLOT_BITS,
                            slot,
                        );
                        if slot >= START_POS_MODEL_INDEX {
                            let footer = (slot >> 1) - 1;
                            let base = (2 | (slot & 1)) << footer;
                            let reduced = dist - base;
                            if slot < END_POS_MODEL_INDEX {
                                self.rc.reverse(
                                    &mut self.pos_encoders,
                                    (base - slot) as usize,
                                    footer,
                                    reduced,
                                );
                            } else {
                                self.rc
                                    .direct(reduced >> NUM_ALIGN_BITS, footer - NUM_ALIGN_BITS);
                                self.rc.reverse(
                                    &mut self.pos_align_encoder,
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
                self.additional_offset -= len;
                now_pos = now_pos.wrapping_add(len);
                if self.additional_offset == 0 {
                    if self.match_price_count >= 1 << 7 {
                        self.fill_distances_prices();
                    }
                    if self.align_price_count >= ALIGN_TABLE_SIZE as u32 {
                        self.fill_align_prices();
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
}

/// Whether `out`, a stream being written, still agrees with `expect`
/// (when there is one to agree with); `checked` bytes of it already do.
fn on_track(out: &[u8], expect: Option<&[u8]>, checked: &mut usize) -> bool {
    let Some(want) = expect else {
        return true;
    };
    if out.len() > want.len() || out[*checked..] != want[*checked..out.len()] {
        return false;
    }
    *checked = out.len();
    true
}

/// The stream EDK2's `LzmaCompress` (LZMA SDK 16.04, level 5 defaults,
/// dict/lc/lp/pb from `props`) writes for `data`, header included.
///
/// Out-of-range properties are brought into the SDK's range first
/// (`lc` ≤ 8, `lp` ≤ 4, `pb` ≤ 4, a zero dictionary size meaning the
/// level-5 default 16 MiB, at most 1.5 GiB); the header's dictionary
/// size is rounded as `LzmaEnc_WriteProperties` rounds it. Exact for
/// inputs below 4 GiB minus the dictionary size.
#[must_use]
pub fn encode_alone(data: &[u8], props: &Props) -> Vec<u8> {
    encode_alone_fb(data, props, 32)
}

/// [`encode_alone`] with `fb` fast bytes (5 to 273) and the match-finder
/// cut value the SDK derives from them, `16 + fb / 2`: coreboot's
/// `cbfstool` runs the encoder at 273.
#[must_use]
pub fn encode_alone_fb(data: &[u8], props: &Props, fb: u32) -> Vec<u8> {
    let mut enc = setup(data, *props, fb);
    enc.encode();
    std::mem::take(&mut enc.rc.out)
}

/// Whether [`encode_alone`] makes `stream` of `data`; stops at the
/// first byte that differs, so a stream from another encoder costs
/// little.
#[must_use]
pub fn remakes(data: &[u8], props: &Props, stream: &[u8]) -> bool {
    let mut enc = setup(data, *props, 32);
    if !stream.starts_with(&enc.rc.out) {
        return false;
    }
    enc.checked = enc.rc.out.len();
    enc.expect = Some(stream);
    enc.encode() && enc.rc.out == stream
}

/// The encoder for `data`, its stream's header written.
fn setup(data: &[u8], props: Props, fb: u32) -> Box<Encoder<'_>> {
    let fb = fb.clamp(5, MATCH_LEN_MAX);
    let lc = props.lc.min(8);
    let lp = props.lp.min(4);
    let pb = props.pb.min(4);
    let dict_size = match props.dict_size {
        0 => 1 << 24,
        d => d.min(3 << 29),
    };
    let mut header = Vec::with_capacity(13);
    header.push((pb * 5 + lp) * 9 + lc);
    header.extend_from_slice(&header_dict_size(dict_size).to_le_bytes());
    header.extend_from_slice(&(data.len() as u64).to_le_bytes());

    let mut enc = Encoder::new(
        data,
        u32::from(lc),
        u32::from(lp),
        u32::from(pb),
        dict_size,
        fb,
    );
    enc.rc.out = header;
    enc
}

/// The dictionary size `LzmaEnc_WriteProperties` writes for `dict_size`:
/// rounded up to a MiB from 4 MiB, else to 2 or 3 times a power of two.
fn header_dict_size(dict_size: u32) -> u32 {
    let mut hd = dict_size;
    if hd >= 1 << 22 {
        let mask = (1u32 << 20) - 1;
        if hd < u32::MAX - mask {
            hd = (hd + mask) & !mask;
        }
    } else {
        for i in 11..=30 {
            if hd <= 2 << i {
                hd = 2 << i;
                break;
            }
            if hd <= 3 << i {
                hd = 3 << i;
                break;
            }
        }
    }
    hd
}

/// x86 BCJ filter (LZMA SDK Bra86.c `x86_Convert`), encoding and
/// decoding, state starting at 0, ip 0 — EDK2's `LzmaF86Compress`
/// applies it before LZMA.
pub fn x86_convert(data: &mut [u8], encoding: bool) {
    x86_convert_at(data, 0, encoding);
}

/// [`x86_convert`] for data starting at address `start` (xz's BCJ
/// start offset).
pub(crate) fn x86_convert_at(data: &mut [u8], start: u32, encoding: bool) {
    fn test_ms_byte(b: u8) -> bool {
        b.wrapping_add(1) & 0xFE == 0
    }
    if data.len() < 5 {
        return;
    }
    let size = data.len() - 4;
    let ip: u32 = start.wrapping_add(5);
    let mut pos = 0usize;
    let mut mask = 0u32;
    loop {
        let mut p = pos;
        while p < size && data[p] & 0xFE != 0xE8 {
            p += 1;
        }
        let d = p - pos;
        pos = p;
        if p >= size {
            return;
        }
        if d > 2 {
            mask = 0;
        } else {
            mask >>= d;
            if mask != 0
                && (mask > 4 || mask == 3 || test_ms_byte(data[p + (mask >> 1) as usize + 1]))
            {
                mask = (mask >> 1) | 4;
                pos += 1;
                continue;
            }
        }
        if test_ms_byte(data[p + 4]) {
            let mut v = u32::from_le_bytes([data[p + 1], data[p + 2], data[p + 3], data[p + 4]]);
            let cur = ip.wrapping_add(pos as u32);
            pos += 5;
            v = if encoding {
                v.wrapping_add(cur)
            } else {
                v.wrapping_sub(cur)
            };
            if mask != 0 {
                let sh = (mask & 6) << 2;
                if test_ms_byte((v >> sh) as u8) {
                    v ^= (0x100u32 << sh).wrapping_sub(1);
                    v = if encoding {
                        v.wrapping_add(cur)
                    } else {
                        v.wrapping_sub(cur)
                    };
                }
                mask = 0;
            }
            data[p + 1] = v as u8;
            data[p + 2] = (v >> 8) as u8;
            data[p + 3] = (v >> 16) as u8;
            data[p + 4] = 0u8.wrapping_sub(((v >> 24) & 1) as u8);
        } else {
            mask = (mask >> 1) | 4;
            pos += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn lines() -> Vec<u8> {
        (0..40u32)
            .flat_map(|i| format!("line {i}: the quick brown fox {}\n", i * i % 97).into_bytes())
            .collect()
    }

    /// Low-entropy text with copies of itself, as a dictionary test.
    pub(super) fn lcg(n: usize) -> Vec<u8> {
        let mut x = 1u32;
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

    pub(super) fn fnv(b: &[u8]) -> u64 {
        b.iter().fold(0xcbf2_9ce4_8422_2325, |h, &c| {
            (h ^ u64::from(c)).wrapping_mul(0x100_0000_01b3)
        })
    }

    /// The LZMA SDK 16.04 encoder's stream for `lines()` at EDK2's settings.
    const LINES_STREAM: [u8; 216] = [
        0x5D, 0x00, 0x00, 0x00, 0x01, 0xEF, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x36,
        0x1A, 0x4A, 0x1F, 0x08, 0xA0, 0x26, 0x56, 0x4E, 0x0D, 0x6C, 0xB8, 0xA5, 0xED, 0x63, 0x9C,
        0x8E, 0x7C, 0xDB, 0x4E, 0xF6, 0x9E, 0x4B, 0x78, 0x18, 0x56, 0x5C, 0xF7, 0x7B, 0x8F, 0x16,
        0x83, 0xD1, 0x56, 0xB7, 0x42, 0xCC, 0x73, 0xE1, 0xFE, 0x42, 0x75, 0xFD, 0xBB, 0x6A, 0xD3,
        0x9F, 0xCA, 0xE7, 0x4E, 0x72, 0xAC, 0x82, 0x5F, 0x36, 0x77, 0xB6, 0x31, 0x50, 0x38, 0x64,
        0x80, 0x78, 0x72, 0xD6, 0x8E, 0xD9, 0xBC, 0x1E, 0xED, 0x92, 0x06, 0xFB, 0xD7, 0x35, 0x65,
        0x68, 0xB8, 0xBD, 0x1E, 0xA5, 0x5F, 0x94, 0xD7, 0xFD, 0x63, 0x54, 0xFD, 0x35, 0xB3, 0x28,
        0x2C, 0xFE, 0x21, 0xE1, 0x82, 0xA0, 0xEF, 0x1F, 0x2E, 0x99, 0xB3, 0x88, 0x52, 0x23, 0xB7,
        0x9D, 0x7E, 0xCB, 0xA4, 0xA5, 0x8D, 0x71, 0x7A, 0xED, 0x7E, 0x9B, 0x25, 0x02, 0xFC, 0x92,
        0xCD, 0x00, 0xDE, 0x34, 0xE0, 0xA1, 0x62, 0x15, 0xBF, 0x1E, 0xE6, 0xDD, 0x5C, 0x08, 0x39,
        0xD0, 0x7B, 0xA8, 0x9F, 0xDB, 0xB9, 0xF9, 0xA6, 0x32, 0x16, 0x10, 0xDF, 0x5D, 0x30, 0x01,
        0x4E, 0x57, 0x5E, 0xDF, 0x5F, 0x72, 0xC2, 0xC8, 0x0E, 0x32, 0xB1, 0xD0, 0xFA, 0x38, 0xDF,
        0xCC, 0x77, 0xD1, 0x3B, 0xEC, 0xBA, 0x13, 0xA0, 0xB6, 0x68, 0x27, 0x58, 0x76, 0xFD, 0x9D,
        0xFB, 0x47, 0x10, 0xCD, 0xCF, 0xA2, 0x29, 0xFC, 0x77, 0x86, 0xE6, 0x58, 0x12, 0xFB, 0xA3,
        0x38, 0x29, 0xF9, 0x57, 0xED, 0x00,
    ];

    /// Python's `lzma.compress(.., FORMAT_ALONE)`: unknown size, end marker.
    const ALONE_EOS: [u8; 43] = [
        0x5D, 0x00, 0x00, 0x80, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x34,
        0x19, 0x49, 0xEE, 0x8D, 0xE9, 0x50, 0x96, 0x08, 0x06, 0xF6, 0xE8, 0x90, 0xEE, 0x40, 0x4F,
        0xD8, 0xF1, 0x8B, 0x62, 0x99, 0xCA, 0xC1, 0xFF, 0xFF, 0x85, 0xBA, 0x00, 0x00,
    ];

    #[test]
    fn encodes_like_the_sdk() {
        assert_eq!(encode_alone(&lines(), &Props::default()), LINES_STREAM);
        // A 4 KiB dictionary the input outgrows: the cyclic buffer wraps.
        let props = Props {
            dict_size: 1 << 12,
            ..Props::default()
        };
        let s = encode_alone(&lcg(20_000), &props);
        assert_eq!(s.len(), 3972);
        assert_eq!(fnv(&s), 0x06fc_e205_fcf1_dc21);
        assert_eq!(
            decode_alone(&s).map(|(_, d, n)| (d, n)),
            Some((lcg(20_000), s.len()))
        );
    }

    /// coreboot's cbfstool settings (LZMA SDK 9.x): lc 1, pb 0, 273
    /// fast bytes, the dictionary the input's size.
    #[test]
    fn encodes_like_cbfstool() {
        for (data, len, hash) in [
            (lines(), 208, 0xda65_13cc_eb18_2d7b),
            (lcg(20_000), 3276, 0xc4f4_096a_38d4_5a3d),
        ] {
            let props = Props {
                lc: 1,
                lp: 0,
                pb: 0,
                dict_size: u32::try_from(data.len()).unwrap(),
            };
            let s = encode_alone_fb(&data, &props, 273);
            assert_eq!((s.len(), fnv(&s)), (len, hash));
        }
    }

    #[test]
    fn empty_and_tiny_inputs() {
        for data in [&b""[..], b"A", b"AB", b"AAAAA"] {
            let s = encode_alone(data, &Props::default());
            assert_eq!(&s[..5], &[0x5D, 0, 0, 0, 1]);
            assert_eq!(
                decode_alone(&s),
                Some((Props::default(), data.to_vec(), s.len()))
            );
        }
        assert_eq!(encode_alone(b"", &Props::default()).len(), 18);
    }

    #[test]
    fn decode_then_encode_round_trip() {
        let (props, data, used) = decode_alone(&LINES_STREAM).unwrap();
        assert_eq!(used, LINES_STREAM.len());
        assert_eq!(data, lines());
        assert_eq!(encode_alone(&data, &props), LINES_STREAM);
    }

    #[test]
    fn decodes_end_marker_and_stops_at_the_stream_end() {
        let mut s = ALONE_EOS.to_vec();
        s.extend_from_slice(b"trailing");
        let (props, data, used) = decode_alone(&s).unwrap();
        assert_eq!(data, b"hello hello hello world, hello lzma");
        assert_eq!(used, ALONE_EOS.len());
        assert_eq!(props.dict_size, 1 << 23);
        let mut s = LINES_STREAM.to_vec();
        s.extend_from_slice(&[0xAA; 7]);
        assert_eq!(decode_alone(&s).unwrap().2, LINES_STREAM.len());
    }

    #[test]
    fn malformed_streams_fail_cleanly() {
        for n in 0..LINES_STREAM.len() {
            assert_eq!(decode_alone(&LINES_STREAM[..n]), None, "prefix {n}");
        }
        assert_eq!(
            decode_alone(&[0xE1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            None
        );
        // A huge declared size with no data behind it.
        let mut s = LINES_STREAM.to_vec();
        s[5..13].copy_from_slice(&(1u64 << 29).to_le_bytes());
        assert_eq!(decode_alone(&s), None);
        s[5..13].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert_eq!(decode_alone(&s), None);
        // Bit flips anywhere must never panic.
        for &stream in &[&LINES_STREAM[..], &ALONE_EOS[..]] {
            for i in 13..stream.len() {
                for b in 0..8 {
                    let mut s = stream.to_vec();
                    s[i] ^= 1 << b;
                    let _ = decode_alone(&s);
                }
            }
        }
    }

    #[test]
    fn x86_filter() {
        let mut d = vec![0xE8, 0, 0, 0, 0, 0x90, 0xE8, 0x10, 0, 0, 0, 0x90, 0x90];
        x86_convert(&mut d, true);
        assert_eq!(d, [0xE8, 5, 0, 0, 0, 0x90, 0xE8, 0x1B, 0, 0, 0, 0x90, 0x90]);
        x86_convert(&mut d, false);
        assert_eq!(d, [0xE8, 0, 0, 0, 0, 0x90, 0xE8, 0x10, 0, 0, 0, 0x90, 0x90]);
        let orig = lcg(5000)
            .iter()
            .map(|&b| {
                if b == b'a' {
                    0xE8
                } else if b == b'b' {
                    0xFF
                } else {
                    b
                }
            })
            .collect::<Vec<u8>>();
        let mut d = orig.clone();
        x86_convert(&mut d, true);
        assert_ne!(d, orig);
        x86_convert(&mut d, false);
        assert_eq!(d, orig);
    }
}
