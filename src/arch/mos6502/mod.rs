//! MOS 6502 instruction decoder.
//!
//! Scope: the 151 official opcodes of the original NMOS 6502. The
//! decoder captures every input byte verbatim so concatenating the
//! `original_bytes` slices from a decode pass yields the input back
//! unchanged — the round-trip contract the rest of the crate stack
//! depends on.
//!
//! Illegal / undocumented opcodes (`$02`, `$03`, etc.) decode to
//! `Mnemonic::Illegal` with one byte of `original_bytes`. They
//! round-trip but render as `@asm("?? $XX", [0xXX])` in the AST.

#![allow(clippy::cast_possible_truncation)]

use crate::common::VAddr;
use crate::ir::ArchInsn;

mod codec;
mod table;

pub use codec::{M6502Codec, register};
pub use table::{AddressingMode, Mnemonic, OpInfo};

/// One decoded 6502 instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodedInsn {
    /// Virtual address where this instruction was decoded.
    pub addr: VAddr,
    /// The opcode mnemonic.
    pub mnemonic: Mnemonic,
    /// The addressing mode the opcode used.
    pub mode: AddressingMode,
    /// Decoded operand value. For `Immediate`/`ZeroPage`/`Relative`
    /// this is the single operand byte; for `Absolute*` it's the
    /// little-endian 16-bit operand. For `Implied`/`Accumulator`
    /// this is 0.
    pub operand: u16,
    /// The bytes the instruction occupied (1, 2, or 3). Includes
    /// the opcode byte. Concatenating these across a stream is
    /// byte-identical to the input.
    pub original_bytes: Vec<u8>,
}

impl ArchInsn for DecodedInsn {
    fn addr(&self) -> VAddr {
        self.addr
    }
    fn original_bytes(&self) -> &[u8] {
        &self.original_bytes
    }
}

/// Errors returned by the 6502 decoder.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error(
        "truncated instruction at offset {offset}: opcode {opcode:#04x} needs {needs} operand byte(s), only {have} available"
    )]
    Truncated {
        offset: usize,
        opcode: u8,
        needs: usize,
        have: usize,
    },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Decode a single instruction starting at `bytes[0]`. Returns the
/// decoded instruction and the number of bytes it consumed.
pub fn decode_one(bytes: &[u8], addr: u64) -> Result<DecodedInsn> {
    if bytes.is_empty() {
        return Err(Error::Truncated {
            offset: 0,
            opcode: 0,
            needs: 1,
            have: 0,
        });
    }
    let opcode = bytes[0];
    let info = table::OPCODE_TABLE[opcode as usize];
    let needs = info.mode.operand_len();
    if bytes.len() < 1 + needs {
        return Err(Error::Truncated {
            offset: 0,
            opcode,
            needs,
            have: bytes.len() - 1,
        });
    }
    let operand = match needs {
        0 => 0,
        1 => u16::from(bytes[1]),
        2 => u16::from_le_bytes([bytes[1], bytes[2]]),
        _ => unreachable!("6502 operands are 0-2 bytes"),
    };
    let original_bytes = bytes[..=needs].to_vec();
    Ok(DecodedInsn {
        addr: VAddr(addr),
        mnemonic: info.mnemonic,
        mode: info.mode,
        operand,
        original_bytes,
    })
}

/// Decode an instruction stream linearly. Stops on the first
/// `Error::Truncated`.
pub fn decode_range(bytes: &[u8], start: u64) -> Result<Vec<DecodedInsn>> {
    let mut out = Vec::new();
    let mut off = 0;
    while off < bytes.len() {
        let insn = decode_one(&bytes[off..], start.wrapping_add(off as u64))?;
        off += insn.original_bytes.len();
        out.push(insn);
    }
    Ok(out)
}

/// Load address of a headerless 6502 ROM image, if `bytes` looks like
/// one.
///
/// A 6502 image of length L is taken to end at `$FFFF`, putting the
/// NMI/RESET/IRQ vectors at `$FFFA..$FFFF`. It is accepted when the
/// reset vector points inside the image and the code there decodes as
/// documented instructions, with no `BRK`, for [`ENTRY_PROBE`]
/// instructions or up to a return, following direct jumps. The vector check alone
/// passes most large blobs, since a random vector lands inside an image
/// of L bytes with probability L / 64 KiB; the decode check rejects
/// arbitrary data (about 0.6 documented opcodes per random byte), so
/// other CPUs' firmware isn't taken for 6502 code. WozMon (256 bytes,
/// load `$FF00`, reset `$FF00`) passes.
#[must_use]
pub fn raw_image_load_addr(bytes: &[u8]) -> Option<u64> {
    let len = bytes.len();
    if !(6..=0x10000).contains(&len) {
        return None;
    }
    let load_addr = 0x10000u64 - len as u64;
    let reset_off = usize::try_from(0xFFFCu64 - load_addr).ok()?;
    let reset = u64::from(u16::from_le_bytes([
        *bytes.get(reset_off)?,
        *bytes.get(reset_off + 1)?,
    ]));
    if reset < load_addr {
        return None;
    }
    plausible_entry(bytes, load_addr, reset).then_some(load_addr)
}

/// Instructions decoded from a candidate entry point by
/// [`raw_image_load_addr`].
pub const ENTRY_PROBE: usize = 12;

fn plausible_entry(bytes: &[u8], load_addr: u64, entry: u64) -> bool {
    let mut at = entry;
    for _ in 0..ENTRY_PROBE {
        let Some(rest) = usize::try_from(at.wrapping_sub(load_addr))
            .ok()
            .and_then(|off| bytes.get(off..))
            .filter(|r| !r.is_empty())
        else {
            return false;
        };
        let Ok(insn) = decode_one(rest, at) else {
            return false;
        };
        if insn.mnemonic == Mnemonic::Illegal {
            return false;
        }
        match classify(&insn) {
            InsnKind::Break => return false,
            InsnKind::Return | InsnKind::JumpIndirect => return true,
            // Follow the jump; leaving the image fails the probe.
            InsnKind::JumpDirect { target } => at = target,
            _ => at += insn.original_bytes.len() as u64,
        }
    }
    true
}

/// Branch / call / return classification used by CFG construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InsnKind {
    /// Conditional branch (`BNE`, `BEQ`, ...). The target is computed
    /// from the relative operand and the address of the *next*
    /// instruction.
    Branch { taken: u64, fallthrough: u64 },
    /// Unconditional jump (`JMP $nnnn`).
    JumpDirect { target: u64 },
    /// Indirect jump (`JMP ($nnnn)`).
    JumpIndirect,
    /// Direct call (`JSR $nnnn`).
    Call { target: u64, fallthrough: u64 },
    /// Return from subroutine / interrupt (`RTS`, `RTI`).
    Return,
    /// `BRK` — software interrupt. Acts like a return on the IRQ path.
    Break,
    /// Anything else.
    Other,
}

/// Classify an instruction for CFG purposes.
#[must_use]
pub fn classify(insn: &DecodedInsn) -> InsnKind {
    use Mnemonic as M;
    let next = insn.addr.0.wrapping_add(insn.original_bytes.len() as u64);
    match insn.mnemonic {
        M::BCC | M::BCS | M::BEQ | M::BMI | M::BNE | M::BPL | M::BVC | M::BVS => {
            let taken = next.wrapping_add(relative_offset(insn));
            InsnKind::Branch {
                taken,
                fallthrough: next,
            }
        }
        M::JMP if insn.mode == AddressingMode::Absolute => InsnKind::JumpDirect {
            target: u64::from(insn.operand),
        },
        M::JMP if insn.mode == AddressingMode::Indirect => InsnKind::JumpIndirect,
        M::JSR => InsnKind::Call {
            target: u64::from(insn.operand),
            fallthrough: next,
        },
        M::RTS | M::RTI => InsnKind::Return,
        M::BRK => InsnKind::Break,
        _ => InsnKind::Other,
    }
}

/// Sign-extended relative-branch displacement as a `u64` (wrapping
/// negative values into the high bits — exactly what
/// `wrapping_add` wants).
#[allow(clippy::cast_sign_loss)]
fn relative_offset(insn: &DecodedInsn) -> u64 {
    let off = insn.operand as i8;
    i64::from(off) as u64
}

/// Render `insn` as an Apple-II-monitor-style assembly line. Used by
/// the decompile path when emitting `@asm("text", [bytes])`.
#[must_use]
pub fn format_insn(insn: &DecodedInsn) -> String {
    format_insn_with(insn, |_| None)
}

/// Render `insn` with an optional address → symbol resolver. When
/// the resolver returns `Some(name)` for the instruction's memory
/// operand (zero-page or absolute), the symbolic name is substituted
/// for the numeric address. Returning `None` produces the same
/// output as [`format_insn`].
pub fn format_insn_with(
    insn: &DecodedInsn,
    resolve: impl Fn(u16) -> Option<&'static str>,
) -> String {
    let m = mnemonic_name(insn.mnemonic);
    let next = insn.addr.0.wrapping_add(insn.original_bytes.len() as u64);
    let resolved = resolve(insn.operand);
    let addr16 = |alt: String| -> String { resolved.map_or(alt, str::to_string) };
    match insn.mode {
        AddressingMode::Implied => m.to_string(),
        AddressingMode::Accumulator => format!("{m} A"),
        AddressingMode::Immediate => format!("{m} #${:02X}", insn.operand),
        AddressingMode::ZeroPage => format!("{m} {}", addr16(format!("${:02X}", insn.operand))),
        AddressingMode::ZeroPageX => {
            format!("{m} {},X", addr16(format!("${:02X}", insn.operand)))
        }
        AddressingMode::ZeroPageY => {
            format!("{m} {},Y", addr16(format!("${:02X}", insn.operand)))
        }
        AddressingMode::Absolute => format!("{m} {}", addr16(format!("${:04X}", insn.operand))),
        AddressingMode::AbsoluteX => {
            format!("{m} {},X", addr16(format!("${:04X}", insn.operand)))
        }
        AddressingMode::AbsoluteY => {
            format!("{m} {},Y", addr16(format!("${:04X}", insn.operand)))
        }
        AddressingMode::Indirect => format!("{m} ({})", addr16(format!("${:04X}", insn.operand))),
        AddressingMode::IndirectX => {
            format!("{m} ({},X)", addr16(format!("${:02X}", insn.operand)))
        }
        AddressingMode::IndirectY => {
            format!("{m} ({}),Y", addr16(format!("${:02X}", insn.operand)))
        }
        AddressingMode::Relative => {
            let tgt = next.wrapping_add(relative_offset(insn)) & 0xFFFF;
            format!("{m} ${tgt:04X}")
        }
        AddressingMode::IllegalOperand => format!("?? ${:02X}", insn.original_bytes[0]),
    }
}

#[allow(clippy::enum_glob_use, clippy::too_many_lines)]
fn mnemonic_name(m: Mnemonic) -> &'static str {
    use Mnemonic::*;
    match m {
        ADC => "ADC",
        AND => "AND",
        ASL => "ASL",
        BCC => "BCC",
        BCS => "BCS",
        BEQ => "BEQ",
        BIT => "BIT",
        BMI => "BMI",
        BNE => "BNE",
        BPL => "BPL",
        BRK => "BRK",
        BVC => "BVC",
        BVS => "BVS",
        CLC => "CLC",
        CLD => "CLD",
        CLI => "CLI",
        CLV => "CLV",
        CMP => "CMP",
        CPX => "CPX",
        CPY => "CPY",
        DEC => "DEC",
        DEX => "DEX",
        DEY => "DEY",
        EOR => "EOR",
        INC => "INC",
        INX => "INX",
        INY => "INY",
        JMP => "JMP",
        JSR => "JSR",
        LDA => "LDA",
        LDX => "LDX",
        LDY => "LDY",
        LSR => "LSR",
        NOP => "NOP",
        ORA => "ORA",
        PHA => "PHA",
        PHP => "PHP",
        PLA => "PLA",
        PLP => "PLP",
        ROL => "ROL",
        ROR => "ROR",
        RTI => "RTI",
        RTS => "RTS",
        SBC => "SBC",
        SEC => "SEC",
        SED => "SED",
        SEI => "SEI",
        STA => "STA",
        STX => "STX",
        STY => "STY",
        TAX => "TAX",
        TAY => "TAY",
        TSX => "TSX",
        TXA => "TXA",
        TXS => "TXS",
        TYA => "TYA",
        Illegal => "??",
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn raw_image_detection() {
        let woz = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/wozmon-apple1.bin"
        ))
        .unwrap();
        assert_eq!(raw_image_load_addr(&woz), Some(0xFF00));
        // A reset vector inside the image isn't enough: the code there
        // must decode. 0x02 is undocumented, 0x00 is BRK.
        for filler in [0x02u8, 0x00] {
            let mut img = vec![filler; 0x1000];
            img[0xFFC] = 0x00;
            img[0xFFD] = 0xF0; // reset = $F000, the image start
            assert_eq!(raw_image_load_addr(&img), None, "filler {filler:#04x}");
        }
        // NOPs then a JMP back to the start: accepted.
        let mut img = vec![0xEAu8; 0x1000];
        img[4..7].copy_from_slice(&[0x4C, 0x00, 0xF0]);
        img[0xFFC] = 0x00;
        img[0xFFD] = 0xF0;
        assert_eq!(raw_image_load_addr(&img), Some(0xF000));
        // A JMP out of the image: rejected.
        img[4..7].copy_from_slice(&[0x4C, 0x00, 0x10]);
        assert_eq!(raw_image_load_addr(&img), None);
        img[4..7].copy_from_slice(&[0x4C, 0x00, 0xF0]);
        img[0xFFC] = 0x00;
        img[0xFFD] = 0xF0;
        assert_eq!(raw_image_load_addr(&img), Some(0xF000));
    }
    use super::*;

    #[test]
    fn round_trip_is_byte_identical_for_each_opcode() {
        // Build a synthetic stream that uses every opcode exactly once
        // with zero-filled operands. Decode it, concatenate
        // original_bytes, compare to the input.
        let mut input = Vec::new();
        for op in 0u8..=255 {
            let info = table::OPCODE_TABLE[op as usize];
            input.push(op);
            input.extend(std::iter::repeat_n(0u8, info.mode.operand_len()));
        }
        let insns = decode_range(&input, 0).expect("decode");
        let mut out = Vec::new();
        for i in &insns {
            out.extend_from_slice(&i.original_bytes);
        }
        assert_eq!(out, input, "decode then concat is not byte-identical");
    }

    #[test]
    fn classifies_jsr_rts_and_branches() {
        // JSR $1234 — opcode 0x20 lo hi
        let i = decode_one(&[0x20, 0x34, 0x12], 0x1000).unwrap();
        assert_eq!(i.mnemonic, Mnemonic::JSR);
        assert!(matches!(
            classify(&i),
            InsnKind::Call {
                target: 0x1234,
                fallthrough: 0x1003
            }
        ));

        // RTS — opcode 0x60
        let i = decode_one(&[0x60], 0x1000).unwrap();
        assert_eq!(classify(&i), InsnKind::Return);

        // BNE +4 — opcode 0xD0 0x04
        let i = decode_one(&[0xd0, 0x04], 0xff00).unwrap();
        assert!(matches!(
            classify(&i),
            InsnKind::Branch {
                taken: 0xff06,
                fallthrough: 0xff02
            }
        ));

        // BNE -2 (loop tightly) — opcode 0xD0 0xFE
        let i = decode_one(&[0xd0, 0xfe], 0xff00).unwrap();
        assert!(matches!(
            classify(&i),
            InsnKind::Branch {
                taken: 0xff00,
                fallthrough: 0xff02
            }
        ));
    }

    #[test]
    fn formats_apple1_style() {
        let i = decode_one(&[0xa9, 0x0d], 0xff00).unwrap();
        assert_eq!(format_insn(&i), "LDA #$0D");

        let i = decode_one(&[0x8d, 0x12, 0xd0], 0xff00).unwrap();
        assert_eq!(format_insn(&i), "STA $D012");

        let i = decode_one(&[0x6c, 0xfe, 0xff], 0xff00).unwrap();
        assert_eq!(format_insn(&i), "JMP ($FFFE)");

        let i = decode_one(&[0xd0, 0xfe], 0xff00).unwrap();
        assert_eq!(format_insn(&i), "BNE $FF00");
    }
}
