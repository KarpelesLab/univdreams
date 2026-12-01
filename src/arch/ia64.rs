//! Intel IA-64 (Itanium) disassembler.
//!
//! Code comes in 16-byte bundles: a 5-bit template naming the execution
//! unit of each of three 41-bit instruction slots (and where the stops
//! are), the slots after it. [`decode_bundle`] reads one bundle into
//! one line of text, `{ .mii ld8 r14=[r32]; adds r12=-16,r12 ;; nop.i 0x0 }`,
//! a `;;` marking a stop. Syntax and pseudo-ops follow binutils' objdump
//! (`mov r1=r2` for `adds r1=0,r2`, `br.few` for an unconditional
//! `br.cond.sptk.few`, …), with addresses and large immediates in hex.
//!
//! Encodings are those of the Intel Itanium Architecture Software
//! Developer's Manual, volume 3, chapter 4.

// Fields are cut out of 41-bit slots: the casts between widths are the
// point.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

/// The execution unit a slot is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unit {
    M,
    I,
    F,
    B,
    /// The long-immediate slot of an MLX bundle, read with the X slot.
    L,
    X,
}

/// A template's units and, per slot, whether a stop follows it.
fn template(t: u8) -> Option<([Unit; 3], [bool; 3], &'static str)> {
    use Unit::{B, F, I, L, M, X};
    let (units, name) = match t >> 1 {
        0 | 1 => ([M, I, I], ".mii"),
        2 => ([M, L, X], ".mlx"),
        4 | 5 => ([M, M, I], ".mmi"),
        6 => ([M, F, I], ".mfi"),
        7 => ([M, M, F], ".mmf"),
        8 => ([M, I, B], ".mib"),
        9 => ([M, B, B], ".mbb"),
        11 => ([B, B, B], ".bbb"),
        12 => ([M, M, B], ".mmb"),
        14 => ([M, F, B], ".mfb"),
        _ => return None,
    };
    let end = t & 1 == 1;
    // Templates 2/3 stop after slot 1, 10/11 after slot 0.
    let stops = match t >> 1 {
        1 => [false, true, end],
        5 => [true, false, end],
        _ => [false, false, end],
    };
    Some((units, stops, name))
}

/// Bits `lo..lo+len` of a slot.
fn bits(s: u64, lo: u32, len: u32) -> u64 {
    (s >> lo) & ((1u64 << len) - 1)
}

fn bit(s: u64, lo: u32) -> u64 {
    (s >> lo) & 1
}

/// `v`, `len` bits wide, sign-extended.
fn sext(v: u64, len: u32) -> i64 {
    let shift = 64 - len;
    ((v << shift) as i64) >> shift
}

/// The fields most formats share.
struct Slot {
    s: u64,
    /// The bundle's address, which IP-relative operands count from.
    ip: u64,
}

impl Slot {
    fn op(&self) -> u64 {
        bits(self.s, 37, 4)
    }
    fn r1(&self) -> u64 {
        bits(self.s, 6, 7)
    }
    fn r2(&self) -> u64 {
        bits(self.s, 13, 7)
    }
    fn r3(&self) -> u64 {
        bits(self.s, 20, 7)
    }
    fn p1(&self) -> u64 {
        bits(self.s, 6, 6)
    }
    fn p2(&self) -> u64 {
        bits(self.s, 27, 6)
    }
    /// `imm8`: sign bit 36 and imm7b.
    fn imm8(&self) -> i64 {
        sext(bit(self.s, 36) << 7 | bits(self.s, 13, 7), 8)
    }
    /// 21-bit immediate of break/nop/hint: i (36) and imm20a.
    fn imm21(&self) -> u64 {
        bit(self.s, 36) << 20 | bits(self.s, 6, 20)
    }
    /// Target of a 21-bit bundle displacement, s (36) and imm20b (13..33).
    fn target25(&self) -> u64 {
        let d = sext(bit(self.s, 36) << 20 | bits(self.s, 13, 20), 21);
        self.ip.wrapping_add_signed(d << 4)
    }
    /// Target of a speculation check: s, imm13c (20..33), imm7a (6..13).
    fn check_target(&self) -> u64 {
        let d = sext(
            bit(self.s, 36) << 20 | bits(self.s, 20, 13) << 7 | bits(self.s, 6, 7),
            21,
        );
        self.ip.wrapping_add_signed(d << 4)
    }
}

/// Decode the bundle at the start of `bytes`, loaded at `addr`: its text.
/// `None` if fewer than 16 bytes are left or the template is reserved.
#[must_use]
pub fn decode_bundle(bytes: &[u8], addr: u64) -> Option<String> {
    let raw: [u8; 16] = bytes.get(..16)?.try_into().ok()?;
    let v = u128::from_le_bytes(raw);
    let (units, stops, name) = template((v & 0x1f) as u8)?;
    let slot = |i: u32| (v >> (5 + 41 * i)) as u64 & ((1u64 << 41) - 1);
    let mut out = format!("{{ {name} ");
    let mut first = true;
    for i in 0..3u32 {
        let unit = units[i as usize];
        if unit == Unit::L {
            continue;
        }
        if !first {
            out.push_str("; ");
        }
        first = false;
        let s = Slot {
            s: slot(i),
            ip: addr,
        };
        let text = match unit {
            Unit::X => x_unit(&s, slot(1)),
            u => one(u, &s),
        };
        out.push_str(&text);
        if stops[i as usize] {
            out.push_str(" ;;");
            first = true;
            out.push(' ');
        }
    }
    if !out.ends_with(' ') {
        out.push(' ');
    }
    out.push('}');
    Some(out)
}

/// One slot's instruction, with its qualifying predicate.
fn one(unit: Unit, s: &Slot) -> String {
    let text = match unit {
        Unit::M => m_unit(s),
        Unit::I => i_unit(s),
        Unit::F => f_unit(s),
        Unit::B => b_unit(s),
        Unit::L | Unit::X => None,
    };
    let Some(text) = text else {
        let u = match unit {
            Unit::M => 'm',
            Unit::I => 'i',
            Unit::F => 'f',
            Unit::B => 'b',
            Unit::L | Unit::X => 'x',
        };
        let _ = u;
        return format!("data8 0x{:x}", s.s);
    };
    predicated(s, text)
}

fn predicated(s: &Slot, text: String) -> String {
    let qp = bits(s.s, 0, 6);
    // These ignore their qp field, as objdump shows them.
    let unpredicated = [
        "alloc ", "cover", "clrrrb", "rfi", "bsw.", "epc", "vmsw.", "br.cloop", "br.cexit",
        "br.ctop", "brp", "flushrs", "loadrs",
    ];
    if qp == 0 || unpredicated.iter().any(|u| text.starts_with(u)) {
        text
    } else {
        format!("(p{qp}) {text}")
    }
}

/// Application register names.
fn ar(n: u64) -> String {
    let name = match n {
        0..=7 => return format!("ar.k{n}"),
        16 => "rsc",
        17 => "bsp",
        18 => "bspstore",
        19 => "rnat",
        21 => "fcr",
        24 => "eflag",
        25 => "csd",
        26 => "ssd",
        27 => "cflg",
        28 => "fsr",
        29 => "fir",
        30 => "fdr",
        32 => "ccv",
        36 => "unat",
        40 => "fpsr",
        44 => "itc",
        45 => "ruc",
        64 => "pfs",
        65 => "lc",
        66 => "ec",
        _ => return format!("ar{n}"),
    };
    format!("ar.{name}")
}

/// Control register names.
fn cr(n: u64) -> String {
    let name = match n {
        0 => "dcr",
        1 => "itm",
        2 => "iva",
        8 => "pta",
        16 => "ipsr",
        17 => "isr",
        19 => "iip",
        20 => "ifa",
        21 => "itir",
        22 => "iipa",
        23 => "ifs",
        24 => "iim",
        25 => "iha",
        26 => "iib0",
        27 => "iib1",
        64 => "lid",
        65 => "ivr",
        66 => "tpr",
        67 => "eoi",
        68 => "irr0",
        69 => "irr1",
        70 => "irr2",
        71 => "irr3",
        72 => "itv",
        73 => "pmv",
        74 => "cmcv",
        80 => "lrr0",
        81 => "lrr1",
        _ => return format!("cr{n}"),
    };
    format!("cr.{name}")
}

// ---------------------------------------------------------------- A unit

/// Integer ALU, compare and multimedia ALU instructions (major opcodes
/// 8, 9, C–E of an M or I slot).
fn a_unit(s: &Slot) -> Option<String> {
    let (r1, r2, r3) = (s.r1(), s.r2(), s.r3());
    match s.op() {
        8 => {
            let x2a = bits(s.s, 34, 2);
            let ve = bit(s.s, 33);
            let x4 = bits(s.s, 29, 4);
            let x2b = bits(s.s, 27, 2);
            match x2a {
                0 if ve == 0 => Some(match (x4, x2b) {
                    (0, 0) => format!("add r{r1}=r{r2},r{r3}"),
                    (0, 1) => format!("add r{r1}=r{r2},r{r3},1"),
                    (1, 0) => format!("sub r{r1}=r{r2},r{r3},1"),
                    (1, 1) => format!("sub r{r1}=r{r2},r{r3}"),
                    (2, 0) => format!("addp4 r{r1}=r{r2},r{r3}"),
                    (3, _) => {
                        let m = ["and", "andcm", "or", "xor"][x2b as usize];
                        format!("{m} r{r1}=r{r2},r{r3}")
                    }
                    (4, _) => format!("shladd r{r1}=r{r2},{},r{r3}", x2b + 1),
                    (6, _) => format!("shladdp4 r{r1}=r{r2},{},r{r3}", x2b + 1),
                    (9, 1) => format!("sub r{r1}={},r{r3}", s.imm8()),
                    (0xb, _) => {
                        let m = ["and", "andcm", "or", "xor"][x2b as usize];
                        format!("{m} r{r1}={},r{r3}", s.imm8())
                    }
                    _ => return None,
                }),
                1 => multimedia_alu(s, x4, x2b),
                2 | 3 if ve == 0 => {
                    let imm = sext(
                        bit(s.s, 36) << 13 | bits(s.s, 27, 6) << 7 | bits(s.s, 13, 7),
                        14,
                    );
                    Some(if x2a == 2 && imm == 0 {
                        format!("mov r{r1}=r{r3}")
                    } else {
                        let m = if x2a == 2 { "adds" } else { "addp4" };
                        format!("{m} r{r1}={imm},r{r3}")
                    })
                }
                _ => None,
            }
        }
        9 => {
            let r3 = bits(s.s, 20, 2);
            let imm = sext(
                bit(s.s, 36) << 21
                    | bits(s.s, 22, 5) << 16
                    | bits(s.s, 27, 9) << 7
                    | bits(s.s, 13, 7),
                22,
            );
            Some(if r3 == 0 {
                format!("mov r{r1}={imm}")
            } else {
                format!("addl r{r1}={imm},r{r3}")
            })
        }
        op @ 0xc..=0xe => compare(s, op),
        _ => None,
    }
}

/// Integer compares (A6–A8).
fn compare(s: &Slot, op: u64) -> Option<String> {
    let x2 = bits(s.s, 34, 2);
    // Bit 36 is `tb` in register forms, the immediate's sign in others.
    let tb = if x2 >= 2 { 0 } else { bit(s.s, 36) };
    let ta = bit(s.s, 33);
    let c = bit(s.s, 12);
    let (p1, p2, r2, r3) = (s.p1(), s.p2(), s.r2(), s.r3());
    let width = if x2 & 1 == 1 { "cmp4" } else { "cmp" };
    let i = (op - 0xc) as usize;
    let parallel = ["and", "or", "or.andcm"][i];
    let rel = match (x2 >= 2, tb, ta, c) {
        (_, 0, 0, 0) => ["lt", "ltu", "eq"][i].to_string(),
        (_, 0, 0, 1) => format!("{}.unc", ["lt", "ltu", "eq"][i]),
        (_, 0, 1, 0) => format!("eq.{parallel}"),
        (_, 0, 1, 1) => format!("ne.{parallel}"),
        (false, 1, 0, 0) => format!("gt.{parallel}"),
        (false, 1, 0, 1) => format!("le.{parallel}"),
        (false, 1, 1, 0) => format!("ge.{parallel}"),
        (false, 1, 1, 1) => format!("lt.{parallel}"),
        _ => return None,
    };
    Some(if x2 >= 2 {
        format!("{width}.{rel} p{p1},p{p2}={},r{r3}", s.imm8())
    } else if tb == 1 {
        // A7: compares against r0, its r2 field unused.
        let _ = r2;
        format!("{width}.{rel} p{p1},p{p2}=r0,r{r3}")
    } else {
        format!("{width}.{rel} p{p1},p{p2}=r{r2},r{r3}")
    })
}

/// Multimedia ALU (A9, A10): op 8, x2a 1.
fn multimedia_alu(s: &Slot, x4: u64, x2b: u64) -> Option<String> {
    let size = match (bit(s.s, 36), bit(s.s, 33)) {
        (0, 0) => 1,
        (0, 1) => 2,
        (1, 0) => 4,
        _ => return None,
    };
    let (r1, r2, r3) = (s.r1(), s.r2(), s.r3());
    let sat = ["", ".sss", ".uuu", ".uus"][x2b as usize];
    let m = match (x4, x2b) {
        (0, _) if size != 4 || x2b == 0 => format!("padd{size}{sat}"),
        (1, _) if size != 4 || x2b == 0 => format!("psub{size}{sat}"),
        (2, 2) if size != 4 => format!("pavg{size}"),
        (2, 3) if size != 4 => format!("pavg{size}.raz"),
        (3, 2) if size != 4 => format!("pavgsub{size}"),
        (4, _) if size == 2 => return Some(format!("pshladd2 r{r1}=r{r2},{},r{r3}", x2b + 1)),
        (6, _) if size == 2 => return Some(format!("pshradd2 r{r1}=r{r2},{},r{r3}", x2b + 1)),
        (9, 0) => format!("pcmp{size}.eq"),
        (9, 1) => format!("pcmp{size}.gt"),
        _ => return None,
    };
    Some(format!("{m} r{r1}=r{r2},r{r3}"))
}

// ---------------------------------------------------------------- I unit

fn i_unit(s: &Slot) -> Option<String> {
    let (r1, r2, r3) = (s.r1(), s.r2(), s.r3());
    match s.op() {
        0 => i_misc(s),
        4 => {
            // dep (I15)
            let pos = 63 - bits(s.s, 31, 6);
            let len = bits(s.s, 27, 4) + 1;
            Some(format!("dep r{r1}=r{r2},r{r3},{pos},{len}"))
        }
        5 => i_shift(s),
        7 => i_multimedia(s),
        8..=0xe => a_unit(s),
        _ => {
            let _ = (r1, r2, r3);
            None
        }
    }
}

/// I-unit major opcode 0: break, nop, moves, extends, speculation check.
fn i_misc(s: &Slot) -> Option<String> {
    let (r1, r2, r3) = (s.r1(), s.r2(), s.r3());
    let x3 = bits(s.s, 33, 3);
    let x6 = bits(s.s, 27, 6);
    Some(match x3 {
        0 => match x6 {
            0x00 => format!("break.i 0x{:x}", s.imm21()),
            0x01 if bit(s.s, 26) == 0 => format!("nop.i 0x{:x}", s.imm21()),
            0x01 => format!("hint.i 0x{:x}", s.imm21()),
            0x0a => format!("mov.i {}={}", ar(r3), s.imm8()),
            0x10 => format!("zxt1 r{r1}=r{r3}"),
            0x11 => format!("zxt2 r{r1}=r{r3}"),
            0x12 => format!("zxt4 r{r1}=r{r3}"),
            0x14 => format!("sxt1 r{r1}=r{r3}"),
            0x15 => format!("sxt2 r{r1}=r{r3}"),
            0x16 => format!("sxt4 r{r1}=r{r3}"),
            0x18 => format!("czx1.l r{r1}=r{r3}"),
            0x19 => format!("czx2.l r{r1}=r{r3}"),
            0x1c => format!("czx1.r r{r1}=r{r3}"),
            0x1d => format!("czx2.r r{r1}=r{r3}"),
            0x2a => format!("mov.i {}=r{r2}", ar(r3)),
            0x30 => format!("mov r{r1}=ip"),
            0x31 => format!("mov r{r1}=b{}", bits(s.s, 13, 3)),
            0x32 => format!("mov.i r{r1}={}", ar(r3)),
            0x33 => format!("mov r{r1}=pr"),
            _ => return None,
        },
        1 => format!("chk.s.i r{r2},0x{:x}", s.check_target()),
        2 => {
            let imm = sext(bit(s.s, 36) << 27 | bits(s.s, 6, 27), 28) << 16;
            format!("mov pr.rot=0x{:x}", imm as u64)
        }
        3 => {
            let mask = sext(
                bit(s.s, 36) << 16 | bits(s.s, 24, 8) << 8 | bits(s.s, 6, 7) << 1,
                17,
            );
            format!("mov pr=r{r2},0x{:x}", mask as u64)
        }
        7 => {
            let b1 = bits(s.s, 6, 3);
            let wh = match bits(s.s, 20, 2) {
                0 => ".sptk",
                1 => "",
                2 => ".dptk",
                _ => return None,
            };
            let ret = if bit(s.s, 22) == 1 { ".ret" } else { "" };
            let imp = if bit(s.s, 23) == 1 { ".imp" } else { "" };
            let tag = bits(s.s, 24, 9);
            if tag == 0 {
                format!("mov{ret}{wh}{imp} b{b1}=r{r2}")
            } else {
                // The bundle the branch through b1 will go to.
                let target = s.ip.wrapping_add_signed(sext(tag, 9) << 4);
                format!("mov{ret}{wh}{imp} b{b1}=r{r2},0x{target:x}")
            }
        }
        _ => return None,
    })
}

/// I-unit major opcode 5: test bit, extract, deposit, shift right pair.
fn i_shift(s: &Slot) -> Option<String> {
    let (r1, r2, r3) = (s.r1(), s.r2(), s.r3());
    let x2 = bits(s.s, 34, 2);
    let x = bit(s.s, 33);
    let len6 = bits(s.s, 27, 6) + 1;
    Some(match (x2, x) {
        (0, _) => {
            let ta = bit(s.s, 33);
            let tb = bit(s.s, 36);
            let c = bit(s.s, 12);
            let y = bit(s.s, 13);
            let sense = match (ta, tb, c) {
                (0, 0, 0) => "z",
                (0, 0, 1) => "z.unc",
                (0, 1, 0) => "z.and",
                (0, 1, 1) => "nz.and",
                (1, 0, 0) => "z.or",
                (1, 0, 1) => "nz.or",
                (1, 1, 0) => "z.or.andcm",
                _ => "nz.or.andcm",
            };
            let (p1, p2) = (s.p1(), s.p2());
            if y == 0 {
                format!("tbit.{sense} p{p1},p{p2}=r{r3},{}", bits(s.s, 14, 6))
            } else if bit(s.s, 19) == 0 {
                format!("tnat.{sense} p{p1},p{p2}=r{r3}")
            } else {
                format!("tf.{sense} p{p1},p{p2}={}", 32 + bits(s.s, 14, 5))
            }
        }
        (1, 0) => {
            let pos = bits(s.s, 14, 6);
            let m = if bit(s.s, 13) == 1 { "extr" } else { "extr.u" };
            if pos + len6 == 64 {
                let m = if bit(s.s, 13) == 1 { "shr" } else { "shr.u" };
                format!("{m} r{r1}=r{r3},{pos}")
            } else {
                format!("{m} r{r1}=r{r3},{pos},{len6}")
            }
        }
        (1, 1) => {
            let pos = 63 - bits(s.s, 20, 6);
            if bit(s.s, 26) == 0 {
                if pos + len6 == 64 {
                    format!("shl r{r1}=r{r2},{pos}")
                } else {
                    format!("dep.z r{r1}=r{r2},{pos},{len6}")
                }
            } else {
                format!("dep.z r{r1}={},{pos},{len6}", s.imm8())
            }
        }
        (3, 0) => format!("shrp r{r1}=r{r2},r{r3},{}", bits(s.s, 27, 6)),
        (3, 1) => {
            let imm1 = -(bit(s.s, 36) as i64);
            let pos = 63 - bits(s.s, 14, 6);
            format!("dep r{r1}={imm1},r{r3},{pos},{len6}")
        }
        _ => return None,
    })
}

/// I-unit major opcode 7: multimedia and variable shifts (I1–I9).
fn i_multimedia(s: &Slot) -> Option<String> {
    let (r1, r2, r3) = (s.r1(), s.r2(), s.r3());
    if bit(s.s, 32) != 0 {
        return None;
    }
    let size = match (bit(s.s, 36), bit(s.s, 33)) {
        (0, 0) => 1,
        (0, 1) => 2,
        (1, 0) => 4,
        _ => 8,
    };
    let x2a = bits(s.s, 34, 2);
    let x2b = bits(s.s, 28, 2);
    let x2c = bits(s.s, 30, 2);
    let two = |m: &str| Some(format!("{m} r{r1}=r{r2},r{r3}"));
    let sz = |m: &str| format!("{m}{size}");
    match (x2a, x2b, x2c) {
        // Variable shifts: I5 is r1 = r3, r2; I7 is r1 = r2, r3.
        (0, 0, 0) if size != 1 => {
            let m = if size == 8 {
                "shr.u".into()
            } else {
                format!("pshr{size}.u")
            };
            Some(format!("{m} r{r1}=r{r3},r{r2}"))
        }
        (0, 2, 0) if size != 1 => {
            let m = if size == 8 {
                "shr".into()
            } else {
                format!("pshr{size}")
            };
            Some(format!("{m} r{r1}=r{r3},r{r2}"))
        }
        (0, 0, 1) if size != 1 => {
            let m = if size == 8 {
                "shl".into()
            } else {
                format!("pshl{size}")
            };
            two(&m)
        }
        (0, 1 | 3, _) if size == 2 => {
            let m = if x2b == 1 { "pmpyshr2.u" } else { "pmpyshr2" };
            let count = [0, 7, 15, 16][x2c as usize];
            Some(format!("{m} r{r1}=r{r2},r{r3},{count}"))
        }
        (1, 1 | 3, 0) if size == 2 || size == 4 => {
            let m = if x2b == 1 {
                format!("pshr{size}.u")
            } else {
                format!("pshr{size}")
            };
            Some(format!("{m} r{r1}=r{r3},{}", bits(s.s, 14, 5)))
        }
        (1, 1, 2) if size == 2 => Some(format!("popcnt r{r1}=r{r3}")),
        (1, 1, 3) if size == 2 => Some(format!("clz r{r1}=r{r3}")),
        (3, 1, 1) if size == 2 || size == 4 => {
            Some(format!("pshl{size} r{r1}=r{r2},{}", 31 - bits(s.s, 20, 5)))
        }
        (3, 2, 2) if size == 1 => {
            let kind = match bits(s.s, 20, 4) {
                0 => "@brcst",
                8 => "@mix",
                9 => "@shuf",
                0xa => "@alt",
                0xb => "@rev",
                _ => return None,
            };
            Some(format!("mux1 r{r1}=r{r2},{kind}"))
        }
        (3, 2, 2) if size == 2 => Some(format!("mux2 r{r1}=r{r2},0x{:x}", bits(s.s, 20, 8))),
        (2, _, _) if size != 8 => {
            let m = match (size, x2b, x2c) {
                (_, 0, 1) => sz("unpack") + ".h",
                (_, 0, 2) => sz("mix") + ".r",
                (_, 2, 1) => sz("unpack") + ".l",
                (_, 2, 2) => sz("mix") + ".l",
                (1, 1, 0) => "pmin1.u".into(),
                (1, 1, 1) => "pmax1.u".into(),
                (1, 3, 2) => "psad1".into(),
                (2, 0, 0) => "pack2.uss".into(),
                (2, 2, 0) => "pack2.sss".into(),
                (4, 2, 0) => "pack4.sss".into(),
                (2, 3, 0) => "pmin2".into(),
                (2, 3, 1) => "pmax2".into(),
                (2, 1, 3) => "pmpy2.r".into(),
                (2, 3, 3) => "pmpy2.l".into(),
                _ => return None,
            };
            two(&m)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- M unit

fn m_unit(s: &Slot) -> Option<String> {
    match s.op() {
        0 => m_misc0(s),
        1 => m_misc1(s),
        4 | 5 => m_int_memory(s),
        6 | 7 => m_fp_memory(s),
        8..=0xe => a_unit(s),
        _ => None,
    }
}

/// M-unit major opcode 0: break/nop, serialisation, fences, ALAT,
/// system mask, RSE control, advanced load checks.
fn m_misc0(s: &Slot) -> Option<String> {
    let x3 = bits(s.s, 33, 3);
    let (r1, r3) = (s.r1(), s.r3());
    Some(match x3 {
        0 => {
            let x4 = bits(s.s, 27, 4);
            let x2 = bits(s.s, 31, 2);
            match (x4, x2) {
                (0, 0) => format!("break.m 0x{:x}", s.imm21()),
                (1, 0) if bit(s.s, 26) == 0 => format!("nop.m 0x{:x}", s.imm21()),
                (1, 0) => format!("hint.m 0x{:x}", s.imm21()),
                (0, 1) => "invala".into(),
                (0, 2) => "fwb".into(),
                (0, 3) => "srlz.d".into(),
                (1, 3) => "srlz.i".into(),
                (2, 1) => format!("invala.e r{r1}"),
                (3, 1) => format!("invala.e f{r1}"),
                (2, 2) => "mf".into(),
                (3, 2) => "mf.a".into(),
                (3, 3) => "sync.i".into(),
                (4..=7, _) => {
                    let m = ["sum", "rum", "ssm", "rsm"][(x4 - 4) as usize];
                    let imm = bit(s.s, 36) << 23 | x2 << 21 | bits(s.s, 6, 21);
                    format!("{m} 0x{imm:x}")
                }
                (8, _) => format!("mov.m {}={}", ar(r3), s.imm8()),
                (0xa, 0) => "loadrs".into(),
                (0xc, 0) => "flushrs".into(),
                _ => return None,
            }
        }
        4 => format!("chk.a.nc r{r1},0x{:x}", s.target25()),
        5 => format!("chk.a.clr r{r1},0x{:x}", s.target25()),
        6 => format!("chk.a.nc f{r1},0x{:x}", s.target25()),
        7 => format!("chk.a.clr f{r1},0x{:x}", s.target25()),
        _ => return None,
    })
}

/// M-unit major opcode 1: system and register-file moves, alloc,
/// speculation checks.
fn m_misc1(s: &Slot) -> Option<String> {
    let x3 = bits(s.s, 33, 3);
    let (r1, r2, r3) = (s.r1(), s.r2(), s.r3());
    Some(match x3 {
        0 => {
            let x6 = bits(s.s, 27, 6);
            let imm2 = bits(s.s, 13, 2);
            let indexed = ["rr", "dbr", "ibr", "pkr", "pmc", "pmd", "msr"];
            match x6 {
                0x00..=0x06 => format!("mov {}[r{r3}]=r{r2}", indexed[x6 as usize]),
                0x09 => format!("ptc.l r{r3},r{r2}"),
                0x0a => format!("ptc.g r{r3},r{r2}"),
                0x0b => format!("ptc.ga r{r3},r{r2}"),
                0x0c => format!("ptr.d r{r3},r{r2}"),
                0x0d => format!("ptr.i r{r3},r{r2}"),
                0x0e => format!("itr.d dtr[r{r3}]=r{r2}"),
                0x0f => format!("itr.i itr[r{r3}]=r{r2}"),
                0x10..=0x16 => format!("mov r{r1}={}[r{r3}]", indexed[(x6 - 0x10) as usize]),
                0x17 => format!("mov r{r1}=cpuid[r{r3}]"),
                0x18 => format!("probe.r r{r1}=r{r3},{imm2}"),
                0x19 => format!("probe.w r{r1}=r{r3},{imm2}"),
                0x1a => format!("thash r{r1}=r{r3}"),
                0x1b => format!("ttag r{r1}=r{r3}"),
                0x1e => format!("tpa r{r1}=r{r3}"),
                0x1f => format!("tak r{r1}=r{r3}"),
                0x21 => format!("mov r{r1}=psr.um"),
                0x22 => format!("mov.m r{r1}={}", ar(r3)),
                0x24 => format!("mov r{r1}={}", cr(r3)),
                0x25 => format!("mov r{r1}=psr"),
                0x29 => format!("mov psr.um=r{r2}"),
                0x2a => format!("mov.m {}=r{r2}", ar(r3)),
                0x2c => format!("mov {}=r{r2}", cr(r3)),
                0x2d => format!("mov psr.l=r{r2}"),
                0x2e => format!("itc.d r{r2}"),
                0x2f => format!("itc.i r{r2}"),
                0x30 => format!("fc r{r3}"),
                0x31 => format!("probe.rw.fault r{r3},{imm2}"),
                0x32 => format!("probe.r.fault r{r3},{imm2}"),
                0x33 => format!("probe.w.fault r{r3},{imm2}"),
                0x34 => format!("ptc.e r{r3}"),
                0x38 => format!("probe.r r{r1}=r{r3},r{r2}"),
                0x39 => format!("probe.w r{r1}=r{r3},r{r2}"),
                _ => return None,
            }
        }
        1 => format!("chk.s.m r{r2},0x{:x}", s.check_target()),
        3 => format!("chk.s f{r2},0x{:x}", s.check_target()),
        6 => {
            let sof = bits(s.s, 13, 7);
            let sol = bits(s.s, 20, 7);
            let sor = bits(s.s, 27, 4);
            // As objdump: frame size, locals (inputs included), rotating.
            format!("alloc r{r1}=ar.pfs,{sof},{sol},{}", sor << 3)
        }
        _ => return None,
    })
}

const LD_HINT: [&str; 4] = ["", ".nt1", ".nt2", ".nta"];

/// Integer loads, stores, semaphores, `getf` (major opcodes 4, 5).
fn m_int_memory(s: &Slot) -> Option<String> {
    let (r1, r2, r3) = (s.r1(), s.r2(), s.r3());
    let m = bit(s.s, 36);
    let x = bit(s.s, 27);
    let x6 = bits(s.s, 30, 6);
    let hint = bits(s.s, 28, 2);
    let imm_form = s.op() == 5;
    if !imm_form && x == 1 {
        // Semaphores, getf, 16-byte loads and stores (M16–M19).
        if m == 1 || hint == 2 {
            return None;
        }
        let size = 1u32 << (x6 & 3);
        let h = LD_HINT[hint as usize];
        return Some(match x6 {
            0x00..=0x03 => format!("cmpxchg{size}.acq{h} r{r1}=[r{r3}],r{r2},ar.ccv"),
            0x04..=0x07 => format!("cmpxchg{size}.rel{h} r{r1}=[r{r3}],r{r2},ar.ccv"),
            0x08..=0x0b => format!("xchg{size}{h} r{r1}=[r{r3}],r{r2}"),
            0x12 | 0x13 | 0x16 | 0x17 => {
                let width = if x6 & 1 == 1 { 8 } else { 4 };
                let sem = if x6 & 4 == 4 { "rel" } else { "acq" };
                let inc = [16i64, 8, 4, 1][bits(s.s, 13, 2) as usize];
                let inc = if bit(s.s, 15) == 1 { -inc } else { inc };
                format!("fetchadd{width}.{sem}{h} r{r1}=[r{r3}],{inc}")
            }
            0x1c => format!("getf.sig r{r1}=f{r2}"),
            0x1d => format!("getf.exp r{r1}=f{r2}"),
            0x1e => format!("getf.s r{r1}=f{r2}"),
            0x1f => format!("getf.d r{r1}=f{r2}"),
            0x20 => format!("cmp8xchg16.acq{h} r{r1}=[r{r3}],r{r2},ar.csd,ar.ccv"),
            0x24 => format!("cmp8xchg16.rel{h} r{r1}=[r{r3}],r{r2},ar.csd,ar.ccv"),
            0x28 => format!("ld16{h} r{r1},ar.csd=[r{r3}]"),
            0x2c => format!("ld16.acq{h} r{r1},ar.csd=[r{r3}]"),
            0x30 => format!("st16{h} [r{r3}]=r{r2},ar.csd"),
            0x34 => format!("st16.rel{h} [r{r3}]=r{r2},ar.csd"),
            _ => return None,
        });
    }
    let size = 1u32 << (x6 & 3);
    let kind = match x6 >> 2 {
        0x1 => ".s",
        0x2 => ".a",
        0x3 => ".sa",
        0x4 => ".bias",
        0x5 => ".acq",
        0x8 => ".c.clr",
        0x9 => ".c.nc",
        0xa => ".c.clr.acq",
        0xc => "st",
        0xd => "st.rel",
        _ => "",
    };
    let fill = x6 == 0x1b;
    let spill = x6 == 0x3b;
    let store = (0x30..=0x37).contains(&x6) || spill;
    let known = matches!(x6 >> 2, 0..=5 | 8..=0xa | 0xc | 0xd) || fill || spill;
    if !known {
        return None;
    }
    if store {
        let name = if spill {
            "st8.spill".to_string()
        } else if x6 >= 0x34 {
            format!("st{size}.rel")
        } else {
            format!("st{size}")
        };
        let h = match hint {
            0 => "",
            3 => ".nta",
            _ => return None,
        };
        return Some(if imm_form {
            let imm = sext(bit(s.s, 36) << 8 | x << 7 | bits(s.s, 6, 7), 9);
            format!("{name}{h} [r{r3}]=r{r2},{imm}")
        } else if m == 0 {
            format!("{name}{h} [r{r3}]=r{r2}")
        } else {
            return None;
        });
    }
    let name = if fill {
        "ld8.fill".to_string()
    } else {
        format!("ld{size}{kind}")
    };
    let h = LD_HINT[hint as usize];
    if hint == 2 {
        return None;
    }
    Some(if imm_form {
        let imm = sext(bit(s.s, 36) << 8 | x << 7 | bits(s.s, 13, 7), 9);
        format!("{name}{h} r{r1}=[r{r3}],{imm}")
    } else if m == 1 {
        format!("{name}{h} r{r1}=[r{r3}],r{r2}")
    } else {
        format!("{name}{h} r{r1}=[r{r3}]")
    })
}

/// Floating-point loads, stores, line prefetch, `setf` (major opcodes
/// 6, 7).
fn m_fp_memory(s: &Slot) -> Option<String> {
    let (f1, r2, r3) = (s.r1(), s.r2(), s.r3());
    let m = bit(s.s, 36);
    let x = bit(s.s, 27);
    let x6 = bits(s.s, 30, 6);
    let hint = bits(s.s, 28, 2);
    let imm_form = s.op() == 7;
    let h = LD_HINT[hint as usize];
    let fsize = ["e", "8", "s", "d"][(x6 & 3) as usize];
    if !imm_form && x == 1 {
        // Load pair (M11, M12) and setf (M18).
        let f2 = r2;
        // `.nt2` is reserved for these loads.
        if (0x1c..=0x1f).contains(&x6) && m == 1 || x6 < 0x1c && hint == 2 {
            return None;
        }
        return Some(match x6 {
            0x1c => format!("setf.sig f{f1}=r{r2}"),
            0x1d => format!("setf.exp f{f1}=r{r2}"),
            0x1e => format!("setf.s f{f1}=r{r2}"),
            0x1f => format!("setf.d f{f1}=r{r2}"),
            _ if x6 & 3 != 0 => {
                let kind = match x6 >> 2 {
                    0 => "",
                    1 => ".s",
                    2 => ".a",
                    3 => ".sa",
                    8 => ".c.clr",
                    9 => ".c.nc",
                    _ => return None,
                };
                let name = format!("ldfp{fsize}{kind}{h}");
                if m == 1 {
                    let inc = if x6 & 3 == 2 { 8 } else { 16 };
                    format!("{name} f{f1},f{f2}=[r{r3}],{inc}")
                } else {
                    format!("{name} f{f1},f{f2}=[r{r3}]")
                }
            }
            _ => return None,
        });
    }
    let post = |text: String| -> String {
        if imm_form {
            let imm = sext(bit(s.s, 36) << 8 | x << 7 | bits(s.s, 13, 7), 9);
            format!("{text},{imm}")
        } else if m == 1 {
            format!("{text},r{r2}")
        } else {
            text
        }
    };
    Some(match x6 {
        0x2c..=0x2f => {
            let kind = ["", ".excl", ".fault", ".fault.excl"][(x6 - 0x2c) as usize];
            post(format!("lfetch{kind}{h} [r{r3}]"))
        }
        0x30..=0x33 | 0x3b => {
            let name = if x6 == 0x3b {
                "stf.spill".to_string()
            } else {
                format!("stf{fsize}")
            };
            let h = match hint {
                0 => "",
                3 => ".nta",
                _ => return None,
            };
            if imm_form {
                let imm = sext(bit(s.s, 36) << 8 | x << 7 | bits(s.s, 6, 7), 9);
                format!("{name}{h} [r{r3}]=f{r2},{imm}")
            } else if m == 0 {
                format!("{name}{h} [r{r3}]=f{r2}")
            } else {
                return None;
            }
        }
        _ => {
            if hint == 2 {
                return None;
            }
            let name = if x6 == 0x1b {
                "ldf.fill".to_string()
            } else {
                let kind = match x6 >> 2 {
                    0 => "",
                    1 => ".s",
                    2 => ".a",
                    3 => ".sa",
                    8 => ".c.clr",
                    9 => ".c.nc",
                    _ => return None,
                };
                format!("ldf{fsize}{kind}")
            };
            post(format!("{name}{h} f{f1}=[r{r3}]"))
        }
    })
}

// ---------------------------------------------------------------- B unit

/// Branch hints: whether (`.sptk` …), sequential prefetch, deallocation.
fn branch_hints(s: &Slot, wh: &str) -> String {
    let p = if bit(s.s, 12) == 1 { ".many" } else { ".few" };
    let d = if bit(s.s, 35) == 1 { ".clr" } else { "" };
    format!("{wh}{p}{d}")
}

/// Branch predict hints: whether (bits 3, 4) and importance (bit 35).
fn predict_hints(s: &Slot) -> String {
    let wh = [".sptk", ".loop", ".dptk", ".exit"][bits(s.s, 3, 2) as usize];
    let imp = if bit(s.s, 35) == 1 { ".imp" } else { "" };
    format!("{wh}{imp}")
}

/// The bundle a branch predict names: t2e (33, 34) and timm7a.
fn predict_tag(s: &Slot) -> u64 {
    let d = sext(bits(s.s, 33, 2) << 7 | bits(s.s, 6, 7), 9);
    s.ip.wrapping_add_signed(d << 4)
}

const WH2: [&str; 4] = [".sptk", ".spnt", ".dptk", ".dpnt"];

fn b_unit(s: &Slot) -> Option<String> {
    let qp = bits(s.s, 0, 6);
    let x6 = bits(s.s, 27, 6);
    let btype = bits(s.s, 6, 3);
    let wh = WH2[bits(s.s, 33, 2) as usize];
    match s.op() {
        0 => Some(match x6 {
            0x00 => format!("break.b 0x{:x}", s.imm21()),
            0x02 => "cover".into(),
            0x04 => "clrrrb".into(),
            0x05 => "clrrrb.pr".into(),
            0x08 => "rfi".into(),
            0x0c => "bsw.0".into(),
            0x0d => "bsw.1".into(),
            0x10 => "epc".into(),
            0x18 => "vmsw.0".into(),
            0x19 => "vmsw.1".into(),
            0x20 | 0x21 => {
                let b2 = bits(s.s, 13, 3);
                let name = match (x6, btype) {
                    (0x20, 0) if qp == 0 && wh == ".sptk" => {
                        return Some(format!("br{} b{b2}", branch_hints(s, "")));
                    }
                    (0x20, 0) => "br.cond",
                    (0x20, 1) => "br.ia",
                    (0x21, 4) => "br.ret",
                    _ => return None,
                };
                format!("{name}{} b{b2}", branch_hints(s, wh))
            }
            _ => return None,
        }),
        1 => {
            // Indirect call: a 3-bit whether hint.
            let wh = match bits(s.s, 32, 3) {
                1 => ".sptk",
                3 => ".spnt",
                5 => ".dptk",
                7 => ".dpnt",
                _ => return None,
            };
            Some(format!(
                "br.call{} b{}=b{}",
                branch_hints(s, wh),
                bits(s.s, 6, 3),
                bits(s.s, 13, 3)
            ))
        }
        2 => Some(match x6 {
            0x00 => format!("nop.b 0x{:x}", s.imm21()),
            0x01 => format!("hint.b 0x{:x}", s.imm21()),
            0x10 | 0x11 => {
                let ret = if x6 == 0x11 { ".ret" } else { "" };
                format!(
                    "brp{ret}{} b{},0x{:x}",
                    predict_hints(s),
                    bits(s.s, 13, 3),
                    predict_tag(s)
                )
            }
            _ => return None,
        }),
        7 => Some(format!(
            "brp{} 0x{:x},0x{:x}",
            predict_hints(s),
            s.target25(),
            predict_tag(s)
        )),
        4 => {
            let target = s.target25();
            let name = match btype {
                0 if qp == 0 && wh == ".sptk" => {
                    return Some(format!("br{} 0x{target:x}", branch_hints(s, "")));
                }
                0 => "br.cond",
                2 => "br.wexit",
                3 => "br.wtop",
                5 => "br.cloop",
                6 => "br.cexit",
                7 => "br.ctop",
                _ => return None,
            };
            Some(format!("{name}{} 0x{target:x}", branch_hints(s, wh)))
        }
        5 => Some(format!(
            "br.call{} b{}=0x{:x}",
            branch_hints(s, wh),
            bits(s.s, 6, 3),
            s.target25()
        )),
        _ => None,
    }
}

// ---------------------------------------------------------------- F unit

fn f_unit(s: &Slot) -> Option<String> {
    let (f1, f2, f3) = (s.r1(), s.r2(), s.r3());
    let f4 = bits(s.s, 27, 7);
    let sf = bits(s.s, 34, 2);
    let op = s.op();
    match op {
        0 | 1 => f_misc(s, op),
        4 => {
            let rel = match (bit(s.s, 33), bit(s.s, 36)) {
                (0, 0) => "eq",
                (0, 1) => "lt",
                (1, 0) => "le",
                _ => "unord",
            };
            let unc = if bit(s.s, 12) == 1 { ".unc" } else { "" };
            Some(format!(
                "fcmp.{rel}{unc}.s{sf} p{},p{}=f{f2},f{f3}",
                s.p1(),
                s.p2()
            ))
        }
        5 => {
            let unc = if bit(s.s, 12) == 1 { ".unc" } else { "" };
            let class = bits(s.s, 20, 7) << 2 | bits(s.s, 33, 2);
            Some(format!(
                "fclass.m{unc} p{},p{}=f{f2},0x{class:x}",
                s.p1(),
                s.p2()
            ))
        }
        8..=0xd => {
            let x = bit(s.s, 36);
            let (base, kind) = match (op, x) {
                (8, 0) => ("fma", ""),
                (8, _) => ("fma", ".s"),
                (9, 0) => ("fma", ".d"),
                (9, _) => ("fpma", ""),
                (0xa, 0) => ("fms", ""),
                (0xa, _) => ("fms", ".s"),
                (0xb, 0) => ("fms", ".d"),
                (0xb, _) => ("fpms", ""),
                (0xc, 0) => ("fnma", ""),
                (0xc, _) => ("fnma", ".s"),
                (0xd, 0) => ("fnma", ".d"),
                _ => ("fpnma", ""),
            };
            // Pseudo-ops: f2 = f0 multiplies only, f4 = f1 (1.0) adds.
            let pseudo = match (base, f2, f4) {
                ("fma", 0, 1) => Some(format!("fnorm{kind}.s{sf} f{f1}=f{f3}")),
                ("fpma", 0, 1) => Some(format!("fpnorm.s{sf} f{f1}=f{f3}")),
                ("fma", 0, _) => Some(format!("fmpy{kind}.s{sf} f{f1}=f{f3},f{f4}")),
                ("fpma", 0, _) => Some(format!("fpmpy.s{sf} f{f1}=f{f3},f{f4}")),
                ("fnma", 0, _) => Some(format!("fnmpy{kind}.s{sf} f{f1}=f{f3},f{f4}")),
                ("fpnma", 0, _) => Some(format!("fpnmpy.s{sf} f{f1}=f{f3},f{f4}")),
                ("fma", _, 1) => Some(format!("fadd{kind}.s{sf} f{f1}=f{f3},f{f2}")),
                ("fms", _, 1) => Some(format!("fsub{kind}.s{sf} f{f1}=f{f3},f{f2}")),
                _ => None,
            };
            Some(pseudo.unwrap_or_else(|| format!("{base}{kind}.s{sf} f{f1}=f{f3},f{f4},f{f2}")))
        }
        0xe => {
            if bit(s.s, 36) == 0 {
                return Some(format!("fselect f{f1}=f{f3},f{f4},f{f2}"));
            }
            let kind = match bits(s.s, 34, 2) {
                0 => "l",
                2 => "hu",
                3 => "h",
                _ => return None,
            };
            Some(if f2 == 0 {
                format!("xmpy.{kind} f{f1}=f{f3},f{f4}")
            } else {
                format!("xma.{kind} f{f1}=f{f3},f{f4},f{f2}")
            })
        }
        _ => None,
    }
}

/// F-unit major opcodes 0 and 1: merges, conversions, min/max,
/// reciprocal approximations, status field control.
fn f_misc(s: &Slot, op: u64) -> Option<String> {
    let (f1, f2, f3) = (s.r1(), s.r2(), s.r3());
    let sf = bits(s.s, 34, 2);
    let x6 = bits(s.s, 27, 6);
    if bit(s.s, 33) == 1 {
        let p2 = s.p2();
        let (m, sq) = match (op, bit(s.s, 36)) {
            (0, 0) => ("frcpa", false),
            (0, _) => ("frsqrta", true),
            (_, 0) => ("fprcpa", false),
            _ => ("fprsqrta", true),
        };
        return Some(if sq {
            format!("{m}.s{sf} f{f1},p{p2}=f{f3}")
        } else {
            format!("{m}.s{sf} f{f1},p{p2}=f{f2},f{f3}")
        });
    }
    let three = |m: &str| Some(format!("{m} f{f1}=f{f2},f{f3}"));
    let three_sf = |m: &str| Some(format!("{m}.s{sf} f{f1}=f{f2},f{f3}"));
    let conv = |m: &str| Some(format!("{m}.s{sf} f{f1}=f{f2}"));
    if op == 1 {
        return match x6 {
            0x10 => three("fpmerge.s"),
            0x11 => three("fpmerge.ns"),
            0x12 => three("fpmerge.se"),
            0x14 => three_sf("fpmin"),
            0x15 => three_sf("fpmax"),
            0x16 => three_sf("fpamin"),
            0x17 => three_sf("fpamax"),
            0x18 => conv("fpcvt.fx"),
            0x19 => conv("fpcvt.fxu"),
            0x1a => conv("fpcvt.fx.trunc"),
            0x1b => conv("fpcvt.fxu.trunc"),
            0x30..=0x37 => {
                let rel = ["eq", "lt", "le", "unord", "neq", "nlt", "nle", "ord"];
                three_sf(&format!("fpcmp.{}", rel[(x6 - 0x30) as usize]))
            }
            _ => None,
        };
    }
    match x6 {
        0x00 => Some(format!("break.f 0x{:x}", s.imm21())),
        0x01 if bit(s.s, 26) == 0 => Some(format!("nop.f 0x{:x}", s.imm21())),
        0x01 => Some(format!("hint.f 0x{:x}", s.imm21())),
        0x04 => Some(format!(
            "fsetc.s{sf} 0x{:x},0x{:x}",
            bits(s.s, 13, 7),
            bits(s.s, 20, 7)
        )),
        0x05 => Some(format!("fclrf.s{sf}")),
        0x08 => Some(format!("fchkf.s{sf} 0x{:x}", s.target25())),
        0x10 if f2 == f3 => Some(format!("mov f{f1}=f{f2}")),
        0x10 if f2 == 0 => Some(format!("fabs f{f1}=f{f3}")),
        0x10 => three("fmerge.s"),
        0x11 if f2 == f3 => Some(format!("fneg f{f1}=f{f2}")),
        0x11 if f2 == 0 => Some(format!("fnegabs f{f1}=f{f3}")),
        0x11 => three("fmerge.ns"),
        0x12 => three("fmerge.se"),
        0x14 => three_sf("fmin"),
        0x15 => three_sf("fmax"),
        0x16 => three_sf("famin"),
        0x17 => three_sf("famax"),
        0x18 => conv("fcvt.fx"),
        0x19 => conv("fcvt.fxu"),
        0x1a => conv("fcvt.fx.trunc"),
        0x1b => conv("fcvt.fxu.trunc"),
        0x1c => Some(format!("fcvt.xf f{f1}=f{f2}")),
        0x28 => three("fpack"),
        0x2c => three("fand"),
        0x2d => three("fandcm"),
        0x2e => three("for"),
        0x2f => three("fxor"),
        0x34 => three("fswap"),
        0x35 => three("fswap.nl"),
        0x36 => three("fswap.nr"),
        0x39 => three("fmix.lr"),
        0x3a => three("fmix.r"),
        0x3b => three("fmix.l"),
        0x3c => three("fsxt.r"),
        0x3d => three("fsxt.l"),
        _ => None,
    }
}

// ---------------------------------------------------------------- X unit

/// The X slot of an MLX bundle, with the L slot's 41 bits.
fn x_unit(s: &Slot, l: u64) -> String {
    let i = bit(s.s, 36);
    let text = match s.op() {
        0 if bits(s.s, 33, 3) == 0 => {
            let imm62 = i << 61 | l << 20 | bits(s.s, 6, 20);
            match bits(s.s, 27, 6) {
                0 => Some(format!("break.x 0x{imm62:x}")),
                1 if bit(s.s, 26) == 0 => Some(format!("nop.x 0x{imm62:x}")),
                1 => Some(format!("hint.x 0x{imm62:x}")),
                _ => None,
            }
        }
        // Bit 20 (vc) is reserved.
        6 if bit(s.s, 20) == 0 => {
            let imm = i << 63
                | l << 22
                | bit(s.s, 21) << 21
                | bits(s.s, 22, 5) << 16
                | bits(s.s, 27, 9) << 7
                | bits(s.s, 13, 7);
            Some(format!("movl r{}=0x{imm:x}", s.r1()))
        }
        op @ (0xc | 0xd) => {
            let d = sext(i << 59 | bits(l, 2, 39) << 20 | bits(s.s, 13, 20), 60);
            let target = s.ip.wrapping_add_signed(d << 4);
            let wh = WH2[bits(s.s, 33, 2) as usize];
            if op == 0xc {
                let qp = bits(s.s, 0, 6);
                if bits(s.s, 6, 3) != 0 {
                    None
                } else if qp == 0 && wh == ".sptk" {
                    Some(format!("brl{} 0x{target:x}", branch_hints(s, "")))
                } else {
                    Some(format!("brl.cond{} 0x{target:x}", branch_hints(s, wh)))
                }
            } else {
                Some(format!(
                    "brl.call{} b{}=0x{target:x}",
                    branch_hints(s, wh),
                    bits(s.s, 6, 3)
                ))
            }
        }
        _ => None,
    };
    match text {
        Some(t) => predicated(s, t),
        None => format!("data8 0x{:x},0x{l:x}", s.s),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(bytes: &[u8]) -> String {
        decode_bundle(bytes, 0x4f00).expect("decodes")
    }

    #[test]
    fn glibc_init() {
        // `_init` of an IA-64 glibc program, as objdump shows it.
        let code: [u8; 64] = [
            0x00, 0x10, 0x0d, 0x06, 0x80, 0x05, 0x00, 0x02, 0x30, 0x00, 0x42, 0x20, 0x04, 0x00,
            0xc4, 0x00, 0x01, 0x60, 0xc0, 0x19, 0x3f, 0x23, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
            0x00, 0x00, 0x04, 0x00, 0x00, 0x60, 0x00, 0x40, 0x00, 0x21, 0x00, 0x10, 0x01, 0x55,
            0x00, 0x00, 0x10, 0x0a, 0x00, 0x07, 0x11, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x02, 0x00, 0x80, 0x08, 0x00, 0x84, 0x00,
        ];
        assert_eq!(
            bundle(&code[0..]),
            "{ .mii alloc r34=ar.pfs,3,3,0; mov r32=r12; mov r33=b0 }"
        );
        assert_eq!(
            bundle(&code[16..]),
            "{ .mii adds r12=-16,r12; nop.i 0x0; nop.i 0x0 ;; }"
        );
        assert_eq!(
            bundle(&code[32..]),
            "{ .mii mov r12=r32; mov.i ar.pfs=r34; mov b0=r33 }"
        );
        assert_eq!(
            bundle(&code[48..]),
            "{ .mib nop.m 0x0; nop.i 0x0; br.ret.sptk.many b0 ;; }"
        );
    }

    #[test]
    fn reserved_templates_and_short_input() {
        let mut b = [0u8; 16];
        b[0] = 0x06;
        assert_eq!(decode_bundle(&b, 0), None);
        assert_eq!(decode_bundle(&b[..15], 0), None);
    }
}
