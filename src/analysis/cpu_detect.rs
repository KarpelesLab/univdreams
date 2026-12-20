//! Guessing the CPU a headerless image was built for.
//!
//! Each candidate architecture in [`CPUS`] lists byte signatures of
//! instructions that are common in its code and rare elsewhere: returns,
//! prologues and epilogues, calls, stack adjustments. An image is
//! scanned (a sample of it, when large) and every signature's hits are
//! compared with how often its bytes would line up by chance, given the
//! image's own byte frequencies at that offset modulo 4. A candidate's
//! score is the summed log-likelihood ratio of its signatures, taken at
//! the best phase of its instruction alignment, where:
//!
//! - chance is taken a few times higher than the byte frequencies say,
//!   as data has correlated bytes too;
//! - no one signature counts for more than all the others together, as
//!   one pattern can be a data artefact;
//! - sampled signals (audio, haptic waveforms), whose neighbouring
//!   bytes are close in value, are no code at all.
//!
//! [`detect_cpu`] answers only when the best candidate scores high and
//! well clear of every unrelated runner-up; anything else is `None`, as
//! a wrong architecture would round-trip just as well but list garbage.
//! On the corpus's headerless images (labels from another heuristic),
//! about 86% get the labelled CPU, 13% no answer (mostly calibration
//! data, waveforms and CPUs without a candidate), and 0.1–0.3% another.
//!
//! Adding an architecture is one more [`Cpu`] entry in [`CPUS`].

// Scores are statistics: counts become floating point.
#![allow(clippy::cast_precision_loss)]

use std::sync::OnceLock;

/// Byte order of a candidate's instruction stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

/// A candidate architecture.
#[derive(Debug)]
#[non_exhaustive]
pub struct Cpu {
    /// The name `ud decompile --arch` takes and a raw image's module
    /// records (`arm`, `thumb`, `ppc`, `c166`, …).
    pub arch: &'static str,
    /// Family, for telling a different CPU from a variant of the same
    /// one (ARM and Thumb, SH big- and little-endian).
    pub family: &'static str,
    /// Human-readable name.
    pub name: &'static str,
    /// Instruction byte order.
    pub endian: Endian,
    /// Instruction alignment the signatures are tried at.
    pub step: usize,
    /// Signatures, in the notation [`Pattern::parse`] reads.
    pub signatures: &'static [&'static str],
}

/// What [`detect_cpu`] found.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct CpuGuess {
    /// The candidate.
    pub cpu: &'static Cpu,
    /// Its score.
    pub score: f64,
    /// The best score of another family (0 if none scored).
    pub runner_up: f64,
}

/// One candidate's score, from [`cpu_scores`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct CpuScore {
    pub cpu: &'static Cpu,
    pub score: f64,
}

/// Minimum score to answer at all.
const MIN_SCORE: f64 = 60.0;
/// The winner must beat every other family by this factor.
const MIN_RATIO: f64 = 3.0;

/// How many times more often than chance a signature has to match
/// before it counts.
const SLACK: f64 = 3.0;
/// Signatures a candidate's code has to match.
const MIN_SIGNATURES: usize = 3;
/// Images smoother than this ([`smoothness`]) are signals, not code.
const MAX_SMOOTHNESS: f64 = 0.7;

/// Bytes scanned in full; larger images are sampled.
const FULL_SCAN: usize = 1 << 20;
/// Sample window size (a multiple of every step).
const WINDOW: usize = 64 << 10;
/// Windows sampled from a large image.
const WINDOWS: usize = 16;

macro_rules! cpu {
    ($arch:literal, $family:literal, $name:literal, $endian:ident, $step:literal, [$($sig:literal),* $(,)?]) => {
        Cpu {
            arch: $arch,
            family: $family,
            name: $name,
            endian: Endian::$endian,
            step: $step,
            signatures: &[$($sig),*],
        }
    };
}

/// The candidates. Signature notation: space-separated bytes, each
/// `ab` (exact), `??` (any), `a?` / `?b` (one nibble), or `vv/mm`
/// (`byte & mm == vv`).
#[rustfmt::skip]
pub static CPUS: &[Cpu] = &[
    cpu!("arm", "arm", "ARM (A32)", Little, 4, [
        "1e ff 2f e1", // bx lr
        "?? 40/c0 2d e9", // push {…, lr}
        "?? 80/80 bd e8", // pop {…, pc}
        "04 e0 2d e5", // str lr, [sp, #-4]!
        "04 f0 9d e4", // ldr pc, [sp], #4
        "?? d0 4d e2", // sub sp, sp, #n
        "?? d0 8d e2", // add sp, sp, #n
        "0e f0 a0 e1", // mov pc, lr
    ]),
    cpu!("armeb", "arm", "ARM (A32), big-endian", Big, 4, [
        "e1 2f ff 1e",
        "e9 2d 40/c0 ??",
        "e8 bd 80/80 ??",
        "e5 2d e0 04",
        "e4 9d f0 04",
        "e2 4d d0 ??",
        "e2 8d d0 ??",
        "e1 a0 f0 0e",
    ]),
    cpu!("thumb", "arm", "ARM (Thumb)", Little, 2, [
        "70 47", // bx lr
        "10 b5", // push {r4, lr}
        "70 b5", // push {r4-r6, lr}
        "f0 b5", // push {r4-r7, lr}
        "f8 b5", // push {r3-r7, lr}
        "80 b5", // push {r7, lr}
        "b0 b5", // push {r4, r5, r7, lr}
        "10 bd", // pop {r4, pc}
        "70 bd", // pop {r4-r6, pc}
        "f0 bd", // pop {r4-r7, pc}
        "f8 bd", // pop {r3-r7, pc}
        "80 bd", // pop {r7, pc}
        "b0 bd", // pop {r4, r5, r7, pc}
        "2d e9 ?? 40/c0", // push.w {…, lr}
        "bd e8 ?? 80/80", // pop.w {…, pc}
        "?? f0/f8 ?? d0/d0", // bl
        "df f8", // ldr.w rN, [pc, #n]
        "bf f3", // dsb / isb / dmb
    ]),
    cpu!("thumbeb", "arm", "ARM (Thumb), big-endian", Big, 2, [
        "47 70",
        "b5 10",
        "b5 70",
        "b5 f0",
        "b5 f8",
        "b5 80",
        "b5 b0",
        "bd 10",
        "bd 70",
        "bd f0",
        "bd f8",
        "bd 80",
        "bd b0",
        "e9 2d 40/c0 ??",
        "e8 bd 80/80 ??",
        "f0/f8 ?? d0/d0 ??",
        "f8 df",
        "f3 bf",
    ]),
    cpu!("aarch64", "aarch64", "AArch64", Little, 4, [
        "c0 03 5f d6", // ret
        "fd 7b 80/c0 a9", // stp x29, x30, [sp, #-n]!
        "fd 7b c0/c0 a8", // ldp x29, x30, [sp], #n
        "fd 03 00 91", // mov x29, sp
        "1f 20 03 d5", // nop
        "ff 03 00/80 d1", // sub sp, sp, #n
        "ff 03 00/80 91", // add sp, sp, #n
    ]),
    cpu!("mips", "mips", "MIPS, big-endian", Big, 4, [
        "03 e0 00 08", // jr ra
        "27 bd ff ??", // addiu sp, sp, -n
        "27 bd 00 ??", // addiu sp, sp, n
        "af bf ?? ??", // sw ra, n(sp)
        "8f bf ?? ??", // lw ra, n(sp)
        "3c 1c ?? ??", // lui gp, …
    ]),
    cpu!("mipsel", "mips", "MIPS, little-endian", Little, 4, [
        "08 00 e0 03",
        "?? ff bd 27",
        "?? 00 bd 27",
        "?? ?? bf af",
        "?? ?? bf 8f",
        "?? ?? 1c 3c",
    ]),
    cpu!("mips64", "mips", "MIPS64, big-endian", Big, 4, [
        "03 e0 00 08", // jr ra
        "67 bd ff ??", // daddiu sp, sp, -n
        "67 bd 00 ??", // daddiu sp, sp, n
        "ff bf ?? ??", // sd ra, n(sp)
        "df bf ?? ??", // ld ra, n(sp)
    ]),
    cpu!("mips64el", "mips", "MIPS64, little-endian", Little, 4, [
        "08 00 e0 03",
        "?? ff bd 67",
        "?? 00 bd 67",
        "?? ?? bf ff",
        "?? ?? bf df",
    ]),
    cpu!("ppc", "ppc", "PowerPC, big-endian", Big, 4, [
        "4e 80 00 20", // blr
        "7c 08 02 a6", // mflr r0
        "7c 08 03 a6", // mtlr r0
        "94 21 ff ??", // stwu r1, -n(r1)
        "38 21 00 ??", // addi r1, r1, n
        "4e 80 04 20", // bctr
        "48/fc ?? ?? 01/03", // bl
    ]),
    cpu!("ppcle", "ppc", "PowerPC, little-endian", Little, 4, [
        "20 00 80 4e",
        "a6 02 08 7c",
        "a6 03 08 7c",
        "?? ff 21 94",
        "?? 00 21 38",
        "20 04 80 4e",
        "01/03 ?? ?? 48/fc",
    ]),
    cpu!("ppc64", "ppc", "PowerPC64, big-endian", Big, 4, [
        "4e 80 00 20", // blr
        "7c 08 02 a6", // mflr r0
        "7c 08 03 a6", // mtlr r0
        "f8 21 ff ??", // stdu r1, -n(r1)
        "f8 01 00 ??", // std r0, n(r1)
        "e8 01 00 ??", // ld r0, n(r1)
        "4e 80 04 20", // bctr
    ]),
    cpu!("ppc64le", "ppc", "PowerPC64, little-endian", Little, 4, [
        "20 00 80 4e",
        "a6 02 08 7c",
        "a6 03 08 7c",
        "?? ff 21 f8",
        "?? 00 01 f8",
        "?? 00 01 e8",
        "20 04 80 4e",
    ]),
    cpu!("sparc", "sparc", "SPARC", Big, 4, [
        "81 c3 e0 08", // retl
        "81 c7 e0 08", // ret
        "9d e3 bf ??", // save %sp, -n, %sp
        "81 e8 00 00", // restore
    ]),
    cpu!("alpha", "alpha", "DEC Alpha", Little, 4, [
        "01 80 fa 6b", // ret zero, (ra), 1
        "1f 04 ff 47", // nop (bis zero, zero, zero)
        "00 00 fe 2f", // unop
        "?? ?? de 23", // lda sp, n(sp)
        "?? ?? 5e b7", // stq ra, n(sp)
        "?? ?? 5e a7", // ldq ra, n(sp)
    ]),
    cpu!("s390x", "s390", "IBM z/Architecture", Big, 2, [
        "07 fe", // br %r14
        "a7 f4", // j
        "b9 04", // lgr
        "eb ?? f0/f0 ?? 00 24", // stmg …, n(%r15)
        "eb ?? f0/f0 ?? 00 04", // lmg …, n(%r15)
        "a7 fb", // aghi %r15, n
    ]),
    cpu!("sh4", "sh", "SuperH, big-endian", Big, 2, [
        "00 0b", // rts
        "00 09", // nop
        "4f 22", // sts.l pr, @-r15
        "4f 26", // lds.l @r15+, pr
        "2f e6", // mov.l r14, @-r15
        "2f d6", // mov.l r13, @-r15
        "6e f3", // mov r15, r14
        "6e f6", // mov.l @r15+, r14
        "4a 0b", // jsr @r10
    ]),
    cpu!("sh4le", "sh", "SuperH, little-endian", Little, 2, [
        "0b 00",
        "09 00",
        "22 4f",
        "26 4f",
        "e6 2f",
        "d6 2f",
        "f3 6e",
        "f6 6e",
        "0b 4a",
    ]),
    cpu!("68000", "m68k", "Motorola 68000", Big, 2, [
        "4e 75", // rts
        "4e 56", // link a6
        "4e 5e", // unlk a6
        "48 e7", // movem.l …, -(sp)
        "4c df", // movem.l (sp)+, …
        "4e b9", // jsr abs.l
        "4e ba", // jsr d16(pc)
        "4e 71", // nop
        "58 8f", // addq.l #4, sp
        "42 38", // clr.b abs.w
        "4a 80", // tst.l d0
    ]),
    cpu!("hexagon", "hexagon", "Qualcomm Hexagon", Little, 4, [
        "00 c0 9f 52", // jumpr r31
        "1e c0 1e 96", // dealloc_return
        "?? c0 9d a0", // allocframe
        "00 c0 00 7f", // nop (end of packet)
        "00 40 00 7f", // nop
        "00 c0 00 78", // r0 = #0
        "00 40 9f 52", // jumpr r31 (mid-packet)
        "00 40 00 78", // r0 = #0 (mid-packet)
        "00 80 00 7f", // nop
    ]),
    cpu!("arc", "arc", "ARC ARCompact", Little, 2, [
        "e0 7e", // j_s [blink]
        "e0 7f", // j_s.d [blink]
        "f1 c0", // push_s blink
        "d1 c0", // pop_s blink
        "e0 78", // nop_s
    ]),
    cpu!("xtensa", "xtensa", "Tensilica Xtensa", Little, 1, [
        "0d f0", // ret.n
        "1d f0", // retw.n
        "80 00 00", // ret
        "90 00 00", // retw
        "36 01/0f", // entry a1, n
        "3d f0", // nop.n
    ]),
    cpu!("riscv", "riscv", "RISC-V (RV32)", Little, 2, [
        "67 80 00 00", // ret
        "82 80", // c.ret
        "13 01 01/0f", // addi sp, sp, n
        "41 11", // c.addi sp, -16
        "41 01", // c.addi sp, 16
        "01/03 61/ef", // c.addi16sp n
        "06/7f c0/e0", // c.swsp ra, n(sp)
        "82/83 40/ef", // c.lwsp ra, n(sp)
        "23/7f 20/f0 11 00/01", // sw ra, n(sp)
        "83 20 01/0f", // lw ra, n(sp)
    ]),
    cpu!("riscv64", "riscv", "RISC-V (RV64)", Little, 2, [
        "67 80 00 00", // ret
        "82 80", // c.ret
        "13 01 01/0f", // addi sp, sp, n
        "41 11", // c.addi sp, -16
        "41 01", // c.addi sp, 16
        "01/03 61/ef", // c.addi16sp n
        "06/7f e0/e0", // c.sdsp ra, n(sp)
        "82/83 60/ef", // c.ldsp ra, n(sp)
        "23/7f 30/f0 11 00/01", // sd ra, n(sp)
        "83 30 01/0f", // ld ra, n(sp)
    ]),
    cpu!("tricore", "tricore", "Infineon TriCore", Little, 2, [
        "00 90", // ret
        "0d 00 80 01", // ret (32-bit)
        "91 00 00 fd", // movh.a a15, #…
        "91 10 00 fd",
        "d9 ff", // lea a15, […]
        "09 ff c0 08",
        "25 df",
    ]),
    cpu!("v850", "v850", "NEC V850", Little, 2, [
        "7f 00", // jmp [lp]
        "80/c0 07", // prepare
        "40/c0 06", // dispose
        "e0 51",
    ]),
    cpu!("c166", "c166", "Infineon C166", Little, 2, [
        "db 00", // rets
        "cb 00", // ret
        "e6 f4", // mov r4, #imm16
        "e6 fc", // mov r12, #imm16
        "e6 fd", // mov r13, #imm16
        "f2 f4", // mov r4, mem
        "f2 f5", // mov r5, mem
        "f2 fc", // mov r12, mem
        "f6 f4", // mov mem, r4
        "f6 f0", // mov mem, r0
        "f3 f8", // movb rl4, mem
    ]),
    cpu!("nds32", "nds32", "Andes NDS32", Big, 2, [
        "dd 9e", // ret5 $lp
        "3a 6f", // smw / lmw …, [$sp]
        "fc 84", // pop25
        "fc bc",
        "dd 2f",
        "49 ff", // jal (backwards)
    ]),
    cpu!("m32r", "m32r", "Renesas M32R", Big, 2, [
        "1f ce", // jmp lr
        "f0 00", // nop (parallel)
        "2e ef",
        "2e 7f",
    ]),
    cpu!("h8300", "h8", "Renesas H8/300", Big, 2, [
        "54 70", // rts
        "6a 88", // mov.b rN, @abs
        "6a 08", // mov.b @abs, rN
        "6b 80", // mov.w rN, @abs
        "6d f0/f8", // push.w
        "6d 70/f8", // pop.w
        "01 00 69",
        "01 00 6f",
    ]),
    cpu!("mcs96", "mcs96", "Intel MCS-96", Little, 1, [
        "c7 01", // stb …, long-indexed
        "c3 01", // st …, long-indexed
        "b3 01", // ldb …, long-indexed
        "1c c7 01",
        "b1 ff",
    ]),
    cpu!("x86", "x86", "x86", Little, 1, [
        "55 89 e5", // push ebp; mov ebp, esp
        "55 8b ec", // push bp; mov bp, sp
        "c9 c3", // leave; ret
        "5d c3", // pop bp; ret
        "5d cb", // pop bp; retf
        "83 c4", // add sp, n
        "83 ec", // sub sp, n
        "66 8b 46", // mov eax, [bp+n]
        "0f b6", // movzx
        "ff 74 24", // push [esp+n]
    ]),
    cpu!("x86_64", "x86", "x86-64", Little, 1, [
        "48 83 ec", // sub rsp, n
        "48 83 c4", // add rsp, n
        "48 89 5c 24", // mov [rsp+n], rbx
        "48 8b", // mov r64, …
        "48 89", // mov …, r64
        "41 57 41 56", // push r15; push r14
        "48 85 c0", // test rax, rax
    ]),
    cpu!("8051", "8051", "Intel 8051", Big, 1, [
        "c0 e0", // push acc
        "d0 e0", // pop acc
        "c0 d0", // push psw
        "d0 d0", // pop psw
        "90 ?? ?? e0", // mov dptr, #n; movx a, @dptr
        "e4 f0", // clr a; movx @dptr, a
        "a3 e0", // inc dptr; movx a, @dptr
        "f0 a3", // movx @dptr, a; inc dptr
        "f5 82", // mov dpl, a
        "f5 83", // mov dph, a
        "e4 93", // clr a; movc a, @a+dptr
    ]),
    cpu!("z80", "z80", "Zilog Z80", Little, 1, [
        "dd e5", // push ix
        "dd e1", // pop ix
        "fd e5", // push iy
        "fd e1", // pop iy
        "ed b0", // ldir
        "c5 d5 e5", // push bc; push de; push hl
        "e1 d1 c1", // pop hl; pop de; pop bc
        "e1 c9", // pop hl; ret
        "5e 23 56", // ld e, (hl); inc hl; ld d, (hl)
    ]),
    cpu!("68hc16", "68hc16", "Motorola 68HC16", Big, 1, [
        "37 ea",
        "17 6a",
        "17 65",
        "37 f8",
        "27 f7",
    ]),
    cpu!("stm8", "stm8", "STMicro STM8", Big, 1, [
        "96 1c 00", // ldw x, sp; addw x, #n
        "72 5f", // clr abs
        "85 81", // popw x; ret
        "5b ?? 81", // addw sp, #n; ret
        "72 bb",
        "ae 50", // ldw x, #0x50nn (peripherals)
    ]),
];

/// A parsed signature: `(value, mask)` per byte.
#[derive(Debug, Clone)]
pub struct Pattern(Vec<(u8, u8)>);

impl Pattern {
    /// Parse the notation described on [`CPUS`].
    ///
    /// # Panics
    /// On a malformed token: the table is static, and a test parses it.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let nibble = |c: u8| -> Option<u8> { (c as char).to_digit(16).map(|d| d as u8) };
        Self(
            text.split_whitespace()
                .map(|tok| {
                    if let Some((v, m)) = tok.split_once('/') {
                        let v = u8::from_str_radix(v, 16).expect("signature value");
                        let m = u8::from_str_radix(m, 16).expect("signature mask");
                        return (v & m, m);
                    }
                    let b = tok.as_bytes();
                    assert!(b.len() == 2, "signature token {tok:?}");
                    let (hi, hm) = nibble(b[0]).map_or((0, 0), |n| (n << 4, 0xf0));
                    let (lo, lm) = nibble(b[1]).map_or((0, 0), |n| (n, 0x0f));
                    (hi | lo, hm | lm)
                })
                .collect(),
        )
    }

    fn matches(&self, at: &[u8]) -> bool {
        self.0.iter().zip(at).all(|(&(v, m), &b)| b & m == v)
    }

    fn len(&self) -> usize {
        self.0.len()
    }
}

fn patterns() -> &'static [Vec<Pattern>] {
    static PATTERNS: OnceLock<Vec<Vec<Pattern>>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        CPUS.iter()
            .map(|c| c.signatures.iter().map(|s| Pattern::parse(s)).collect())
            .collect()
    })
}

/// The parts of `bytes` to scan: all of it when small, else
/// [`WINDOWS`] windows spread over it, skipping ones that are mostly a
/// single byte value (padding, erased flash).
fn sample(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.len() <= FULL_SCAN {
        return vec![bytes];
    }
    let windows: Vec<&[u8]> = bytes.chunks(WINDOW).collect();
    let busy = |w: &&[u8]| {
        let mut counts = [0u32; 256];
        for &b in *w {
            counts[usize::from(b)] += 1;
        }
        let top = counts.iter().max().copied().unwrap_or(0) as usize;
        top * 4 < w.len() * 3
    };
    let mut picked: Vec<&[u8]> = windows.iter().copied().filter(busy).collect();
    if picked.len() > WINDOWS {
        let n = picked.len();
        picked = (0..WINDOWS).map(|i| picked[i * n / WINDOWS]).collect();
    }
    picked
}

/// What one signature found, from [`explain`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct SignatureScore {
    /// The signature, as written in [`CPUS`].
    pub signature: &'static str,
    /// Aligned matches.
    pub hits: u64,
    /// Matches expected by chance.
    pub expected: f64,
    /// Its contribution to the score.
    pub score: f64,
}

/// The sampled bytes of an image and their byte statistics.
struct Sample<'a> {
    parts: Vec<&'a [u8]>,
    /// Byte frequencies by offset modulo 4 (windows start 4-aligned):
    /// data of fixed-size records (16-bit samples, 32-bit tables) has
    /// different bytes at different offsets, which a signature must
    /// not mistake for instructions.
    freq: [[u64; 256]; 4],
    count: [u64; 4],
}

impl<'a> Sample<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        let parts = sample(bytes);
        let mut freq = [[0u64; 256]; 4];
        let mut count = [0u64; 4];
        for p in &parts {
            for (i, &b) in p.iter().enumerate() {
                freq[i % 4][usize::from(b)] += 1;
                count[i % 4] += 1;
            }
        }
        Self { parts, freq, count }
    }

    fn is_empty(&self) -> bool {
        self.count.iter().all(|&c| c == 0)
    }

    /// Probability of one pattern byte matching a random image byte at
    /// an offset congruent to `at`.
    fn prob(&self, at: usize, (v, m): (u8, u8)) -> f64 {
        let f = &self.freq[at % 4];
        let hits: u64 = (0..=255u8)
            .filter(|b| b & m == v)
            .map(|b| f[usize::from(b)])
            .sum();
        hits as f64 / self.count[at % 4].max(1) as f64
    }

    /// Hits of `pat` at offsets `phase + k * step`, against chance.
    fn score(&self, pat: &Pattern, step: usize, phase: usize) -> (u64, f64, f64) {
        let mut hits = 0u64;
        let mut slots = 0u64;
        for p in &self.parts {
            let mut off = phase;
            while off + pat.len() <= p.len() {
                hits += u64::from(pat.matches(&p[off..]));
                off += step;
            }
            slots += (p.len().saturating_sub(phase) / step) as u64;
        }
        // Chance of the pattern at the slots' offsets (averaged over
        // them when the step isn't 4).
        let phases: Vec<usize> = (phase..phase + 4).step_by(step).collect();
        let p: f64 = phases
            .iter()
            .map(|&at| {
                pat.0
                    .iter()
                    .enumerate()
                    .map(|(i, &vm)| self.prob(at + i, vm))
                    .product::<f64>()
            })
            .sum::<f64>()
            / phases.len() as f64;
        let expected = (p * slots as f64).max(1e-3);
        let h = hits as f64;
        // Poisson log-likelihood ratio of the hits against chance, with
        // chance taken [`SLACK`] times higher: byte pairs in data aren't
        // independent either, so a signature only a few times more
        // common than chance proves nothing.
        let chance = expected * SLACK;
        let score = if h > chance {
            h * (h / chance).ln() - (h - chance)
        } else {
            0.0
        };
        (hits, expected, score)
    }

    /// `cpu`'s score and the phase it was reached at.
    fn cpu_score(&self, cpu: &Cpu, pats: &[Pattern]) -> (f64, usize) {
        (0..cpu.step)
            .map(|phase| {
                let scores: Vec<f64> = pats
                    .iter()
                    .map(|p| self.score(p, cpu.step, phase).2)
                    .collect();
                // One or two signatures are no evidence (a data pattern
                // can match any one): code matches at least three, and
                // the best counts for no more than all the others.
                if scores.iter().filter(|&&s| s > 0.0).count() < MIN_SIGNATURES {
                    return (0.0, phase);
                }
                let top = scores.iter().copied().fold(0.0, f64::max);
                let rest = scores.iter().sum::<f64>() - top;
                (rest + top.min(rest), phase)
            })
            .fold((0.0, 0), |a, b| if b.0 > a.0 { b } else { a })
    }
}

/// Every candidate's score for `bytes`, best first.
#[must_use]
pub fn cpu_scores(bytes: &[u8]) -> Vec<CpuScore> {
    let sample = Sample::new(bytes);
    if sample.is_empty() {
        return Vec::new();
    }
    let mut scores: Vec<CpuScore> = CPUS
        .iter()
        .zip(patterns())
        .map(|(cpu, pats)| CpuScore {
            cpu,
            score: sample.cpu_score(cpu, pats).0,
        })
        .collect();
    scores.sort_by(|a, b| b.score.total_cmp(&a.score));
    scores
}

/// Each signature of the candidate named `arch` on `bytes`, at the
/// alignment phase that scores best; `None` for an unknown `arch`.
#[must_use]
pub fn explain(bytes: &[u8], arch: &str) -> Option<Vec<SignatureScore>> {
    let (cpu, pats) = CPUS.iter().zip(patterns()).find(|(c, _)| c.arch == arch)?;
    let sample = Sample::new(bytes);
    let phase = sample.cpu_score(cpu, pats).1;
    Some(
        cpu.signatures
            .iter()
            .zip(pats)
            .map(|(&signature, pat)| {
                let (hits, expected, score) = sample.score(pat, cpu.step, phase);
                SignatureScore {
                    signature,
                    hits,
                    expected,
                    score,
                }
            })
            .collect(),
    )
}

/// Fraction of adjacent differing bytes whose values (as signed
/// bytes) are within 8 of each other: high for sampled signals
/// (audio, haptic waveforms), whose byte pairs mimic instructions.
#[must_use]
pub fn smoothness(bytes: &[u8]) -> f64 {
    let mut near = 0u64;
    let mut differ = 0u64;
    for p in sample(bytes) {
        for w in p.windows(2) {
            if w[0] != w[1] {
                differ += 1;
                let signed = |b: u8| i16::from(i8::from_ne_bytes([b]));
                let d = (signed(w[0]) - signed(w[1])).abs();
                near += u64::from(d <= 8);
            }
        }
    }
    near as f64 / differ.max(1) as f64
}

/// Whether `bytes`, known to be ARM code, are Thumb (`Some(true)`) or
/// A32 (`Some(false)`), when the signatures of one clearly outscore
/// the other's; `None` when they don't.
#[must_use]
pub fn arm_is_thumb(bytes: &[u8]) -> Option<bool> {
    if smoothness(bytes) > MAX_SMOOTHNESS {
        return None;
    }
    let scores = cpu_scores(bytes);
    let best = |names: &[&str]| {
        scores
            .iter()
            .filter(|s| names.contains(&s.cpu.arch))
            .map(|s| s.score)
            .fold(0.0, f64::max)
    };
    let thumb = best(&["thumb", "thumbeb"]);
    let arm = best(&["arm", "armeb"]);
    if thumb >= MIN_SCORE && thumb >= arm * MIN_RATIO {
        Some(true)
    } else if arm >= MIN_SCORE && arm >= thumb * MIN_RATIO {
        Some(false)
    } else {
        None
    }
}

/// The CPU `bytes` (a headerless image) holds code for, if one stands
/// out clearly.
#[must_use]
pub fn detect_cpu(bytes: &[u8]) -> Option<CpuGuess> {
    if smoothness(bytes) > MAX_SMOOTHNESS {
        return None;
    }
    let scores = cpu_scores(bytes);
    let best = scores.first()?;
    let runner_up = scores
        .iter()
        .find(|s| s.cpu.family != best.cpu.family)
        .map_or(0.0, |s| s.score);
    (best.score >= MIN_SCORE && best.score >= runner_up * MIN_RATIO).then_some(CpuGuess {
        cpu: best.cpu,
        score: best.score,
        runner_up,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_parse() {
        for cpu in CPUS {
            assert!(
                cpu.step > 0 && WINDOW.is_multiple_of(cpu.step),
                "{}",
                cpu.arch
            );
            for sig in cpu.signatures {
                let p = Pattern::parse(sig);
                let bits: u32 = p.0.iter().map(|&(_, m)| m.count_ones()).sum();
                assert!(p.len() >= 2 && bits >= 8, "{sig}");
            }
        }
        let names: Vec<&str> = CPUS.iter().map(|c| c.arch).collect();
        for (i, n) in names.iter().enumerate() {
            assert!(!names[i + 1..].contains(n), "{n} twice");
        }
        let p = Pattern::parse("1e ?f a? 40/c0 ??");
        assert_eq!(
            p.0,
            vec![
                (0x1e, 0xff),
                (0x0f, 0x0f),
                (0xa0, 0xf0),
                (0x40, 0xc0),
                (0, 0)
            ]
        );
    }

    /// Deterministic pseudo-random bytes.
    fn noise(n: usize, seed: u32) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (x >> 16) as u8
            })
            .collect()
    }

    #[test]
    fn data_is_unknown() {
        assert!(detect_cpu(&[]).is_none());
        assert!(detect_cpu(&vec![0; 100_000]).is_none());
        assert!(detect_cpu(&vec![0xff; 100_000]).is_none());
        for seed in 1..5 {
            assert!(detect_cpu(&noise(300_000, seed)).is_none(), "{seed}");
        }
        // A sampled signal (haptic or audio waveform) of signed 8-bit
        // values: its byte pairs look like any 16-bit instruction set.
        let wave: Vec<u8> = (0..200_000)
            .map(|i| {
                let t = f64::from(i) / 40.0;
                ((t.sin() * 90.0 + (t * 0.13).sin() * 30.0) as i8).to_ne_bytes()[0]
            })
            .collect();
        assert!(smoothness(&wave) > MAX_SMOOTHNESS);
        assert!(detect_cpu(&wave).is_none());
        // Text.
        let text = "The quick brown fox jumps over the lazy dog. ".repeat(5000);
        assert!(detect_cpu(text.as_bytes()).is_none());
    }

    #[test]
    fn large_images_are_sampled() {
        // Code in a few places of a mostly erased 8 MiB flash image.
        let code = include_bytes!("../../testdata/cpu-detect/thumb.bin");
        let mut image = vec![0xff; 8 << 20];
        for at in [0x1_0000, 0x40_0000, 0x7f_0000] {
            for chunk in image[at..at + 0x8000].chunks_mut(code.len()) {
                let n = chunk.len();
                chunk.copy_from_slice(&code[..n]);
            }
        }
        let guess = detect_cpu(&image).expect("guess");
        assert_eq!(guess.cpu.arch, "thumb");
    }

    #[test]
    fn arm_or_thumb() {
        let thumb = include_bytes!("../../testdata/cpu-detect/thumb.bin");
        let arm = include_bytes!("../../testdata/cpu-detect/arm.bin");
        assert_eq!(arm_is_thumb(thumb), Some(true));
        assert_eq!(arm_is_thumb(arm), Some(false));
        assert_eq!(arm_is_thumb(&noise(100_000, 7)), None);
    }
}
