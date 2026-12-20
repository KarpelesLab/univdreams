//! x86 and AArch64 code without the structure the lifters build on:
//! headerless images, ELF segments without section headers, payloads of
//! firmware containers. It is disassembled with the hand-written
//! decoders ([`crate::arch::x86`], [`crate::arch::aarch64`]) the way
//! [`super::sleigh`] disassembles other CPUs: one `@asm` per
//! instruction with its bytes pinned, `.byte` for what doesn't decode,
//! split into functions at known addresses and call targets
//! ([`super::sleigh::functions`]).
//!
//! Long runs of one byte value (erased flash, zero fill) stay `@raw`
//! rather than becoming thousands of instructions or `.byte` lines.

use super::sleigh::{self, Decoded, InsnDecoder, Known};
use crate::arch::x86::{Bitness, FlowControl, Mnemonic, OpKind};
use crate::ast::Item;

/// A CPU a hand-written decoder reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Native {
    /// x86 of this bitness.
    X86(Bitness),
    /// AArch64 (A64 instructions, little-endian).
    Aarch64,
}

impl Native {
    /// The decoder for an `arch` name (`@module.arch`, `--arch`, a
    /// container's CPU), if one is hand-written.
    #[must_use]
    pub fn from_arch(arch: &str) -> Option<Self> {
        Some(match arch.to_ascii_lowercase().as_str() {
            "x86_16" | "x86-16" | "8086" | "i8086" | "i86" | "real" => Self::X86(Bitness::Bits16),
            "x86" | "i386" | "i486" | "i586" | "i686" | "x86_32" | "x86-32" | "ia32" => {
                Self::X86(Bitness::Bits32)
            }
            "x86_64" | "x86-64" | "amd64" | "x64" => Self::X86(Bitness::Bits64),
            "aarch64" | "arm64" | "a64" => Self::Aarch64,
            _ => return None,
        })
    }

    fn decoder(self) -> Box<dyn InsnDecoder> {
        match self {
            Self::X86(bitness) => Box::new(X86 {
                bitness,
                formatter: iced_x86::IntelFormatter::new(),
            }),
            Self::Aarch64 => Box::new(A64::new()),
        }
    }

    /// Instructions start at multiples of this.
    fn alignment(self) -> usize {
        match self {
            Self::X86(_) => 1,
            Self::Aarch64 => crate::arch::aarch64::INSN_SIZE,
        }
    }
}

/// x86 through iced, in Intel syntax as the ELF and PE paths show it.
struct X86 {
    bitness: Bitness,
    formatter: iced_x86::IntelFormatter,
}

impl InsnDecoder for X86 {
    fn decode(&mut self, bytes: &[u8], at: u64) -> Option<Decoded> {
        use iced_x86::Formatter;
        // Real-mode code: offsets within the 64 KiB segment `at` is in.
        let (bits, ip, base) = match self.bitness {
            Bitness::Bits16 => (16, at & 0xffff, at & !0xffff),
            Bitness::Bits32 => (32, at, 0),
            _ => (64, at, 0),
        };
        // No instruction is longer than 15 bytes.
        let window = &bytes[..bytes.len().min(15)];
        let mut d = iced_x86::Decoder::with_ip(bits, window, ip, iced_x86::DecoderOptions::NONE);
        let insn = d.decode();
        if insn.is_invalid() || insn.len() > window.len() {
            return None;
        }
        let direct = matches!(
            insn.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
        .then(|| base | insn.near_branch_target());
        let flow = insn.flow_control();
        let branch = match flow {
            FlowControl::Call => direct.map(|to| (to, true)),
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
                direct.map(|to| (to, false))
            }
            _ => None,
        };
        let ends = matches!(
            flow,
            FlowControl::Return
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Exception
        ) || insn.mnemonic() == Mnemonic::Int3;
        let mut text = String::new();
        self.formatter.format(&insn, &mut text);
        Some(Decoded {
            len: insn.len(),
            text,
            ends,
            branch,
        })
    }
}

/// AArch64: one 32-bit word at a time. Text and flow come from Ghidra's
/// specification when it compiles, calls and jumps found from its
/// p-code; otherwise from the hand-written decoder, which names flow
/// control only.
struct A64 {
    #[cfg(feature = "sleigh")]
    sleigh: Option<crate::arch::sleigh::Disassembler<'static>>,
}

impl A64 {
    fn new() -> Self {
        Self {
            #[cfg(feature = "sleigh")]
            sleigh: crate::arch::sleigh::aarch64().map(crate::arch::sleigh::Language::disassembler),
        }
    }
}

/// One word through Ghidra's specification: `None` if it doesn't decode
/// (or the engine fails on it), so it stays bytes.
#[cfg(feature = "sleigh")]
fn sleigh_a64(
    d: &mut crate::arch::sleigh::Disassembler<'static>,
    word: &[u8],
    at: u64,
) -> Option<Decoded> {
    use crate::arch::aarch64::INSN_SIZE;
    let (len, text) = d.decode(word, at)?;
    if len != INSN_SIZE {
        return None;
    }
    let flow = d.flow();
    let branch = flow
        .call
        .map(|to| (to, true))
        .or(flow.jump.map(|to| (to, false)));
    Some(Decoded {
        len,
        text,
        ends: flow.ends,
        branch,
    })
}

impl InsnDecoder for A64 {
    fn decode(&mut self, bytes: &[u8], at: u64) -> Option<Decoded> {
        use crate::arch::aarch64::{INSN_SIZE, InsnKind, decode, format_text};
        if !at.is_multiple_of(INSN_SIZE as u64) {
            return None;
        }
        let word = bytes.get(..INSN_SIZE)?;
        #[cfg(feature = "sleigh")]
        if let Some(d) = &mut self.sleigh {
            let got =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sleigh_a64(d, word, at)));
            return got.unwrap_or_else(|_| {
                // The engine asserted: start again from a clean state.
                self.sleigh =
                    crate::arch::sleigh::aarch64().map(crate::arch::sleigh::Language::disassembler);
                None
            });
        }
        let insn = decode(word, at).ok()?.pop()?;
        let (ends, branch) = match insn.kind {
            InsnKind::BranchLink { target } => (false, Some((target, true))),
            InsnKind::BranchDirect { target } => (true, Some((target, false))),
            InsnKind::BranchConditional { taken, .. }
            | InsnKind::CompareAndBranch { taken, .. }
            | InsnKind::TestBitAndBranch { taken, .. } => (false, Some((taken, false))),
            InsnKind::Return | InsnKind::BranchRegister => (true, None),
            _ => (false, None),
        };
        Some(Decoded {
            len: INSN_SIZE,
            text: format_text(&insn),
            ends,
            branch,
        })
    }

    fn alignment(&self) -> usize {
        crate::arch::aarch64::INSN_SIZE
    }
}

/// Runs of one byte value at least this long stay `@raw`.
const FILL: usize = 64;

/// `@raw` blocks of fill are split at this size, as for whole raw
/// images ([`super::raw`]).
const RAW_BLOCK: usize = 4096;

/// Where `bytes`, loaded at `addr`, are code and where long runs of one
/// byte value: `(start, end, is fill)` offsets covering all of them.
/// Fill starts and ends at multiples of `align` (as addresses), so the
/// code around it stays in step.
fn split_fill(addr: u64, bytes: &[u8], align: usize) -> Vec<(usize, usize, bool)> {
    // How far offset `off` is past an instruction boundary.
    let past =
        |off: usize| usize::try_from(addr.wrapping_add(off as u64) % align as u64).unwrap_or(0);
    let mut parts = Vec::new();
    let mut code_start = 0;
    let mut run = 0;
    while run < bytes.len() {
        let value = bytes[run];
        let run_end = bytes[run..]
            .iter()
            .position(|&x| x != value)
            .map_or(bytes.len(), |n| run + n);
        // The fill starts at an instruction boundary, and ends at one or
        // where the bytes do.
        let lo = run + (align - past(run)) % align;
        let hi = if run_end == bytes.len() {
            run_end
        } else {
            run_end - past(run_end)
        };
        if hi > lo && hi - lo >= FILL {
            if lo > code_start {
                parts.push((code_start, lo, false));
            }
            parts.push((lo, hi, true));
            code_start = hi;
        }
        run = run_end;
    }
    if code_start < bytes.len() {
        parts.push((code_start, bytes.len(), false));
    }
    parts
}

/// Code of `native` at `addr`, as a [`sleigh::Code`] to split into
/// functions; instructions start at each of `known`. `None` if offsets
/// into `bytes` don't fit a `u32`.
#[must_use]
pub fn disassemble(native: Native, addr: u64, bytes: &[u8], known: &Known) -> Option<sleigh::Code> {
    u32::try_from(bytes.len()).ok()?;
    let starts: Vec<u64> = known
        .range(addr..addr.saturating_add(bytes.len() as u64))
        .map(|(&at, _)| at)
        .collect();
    Some(sleigh::decode_stream(
        native.decoder().as_mut(),
        addr,
        bytes,
        &[],
        &starts,
    ))
}

/// One range of code for [`code_parts`]: address and bytes.
pub type Part<'a> = (u64, &'a [u8]);

/// Each part of `parts` disassembled as `native` code: functions start
/// at the `known` ones and at call targets found across all parts, so
/// a call from one names a function in another; long runs of fill stay
/// `@raw`. `None` for a part too large to disassemble.
#[must_use]
pub fn code_parts(native: Native, known: &Known, parts: &[Part<'_>]) -> Vec<Option<Vec<Item>>> {
    // Per part: its pieces, code (disassembled) or fill.
    let pieces: Vec<Option<Vec<Piece>>> = parts
        .iter()
        .map(|&(addr, bytes)| {
            u32::try_from(bytes.len()).ok()?;
            Some(
                split_fill(addr, bytes, native.alignment())
                    .into_iter()
                    .map(|(lo, hi, fill)| {
                        let at = addr.wrapping_add(lo as u64);
                        if fill {
                            Piece::Fill(at, &bytes[lo..hi])
                        } else {
                            let code = disassemble(native, at, &bytes[lo..hi], known)
                                .expect("the part fits");
                            Piece::Code(code)
                        }
                    })
                    .collect(),
            )
        })
        .collect();
    let all: Vec<&sleigh::Code> = pieces
        .iter()
        .flatten()
        .flatten()
        .filter_map(|p| match p {
            Piece::Code(code) => Some(code),
            Piece::Fill(..) => None,
        })
        .collect();
    let names = sleigh::functions(&all, known);
    pieces
        .into_iter()
        .map(|pieces| {
            let mut items = Vec::new();
            for piece in pieces? {
                match piece {
                    Piece::Code(code) => items.extend(code.into_items(&names)),
                    Piece::Fill(at, bytes) => {
                        items.extend(bytes.chunks(RAW_BLOCK).enumerate().map(|(i, chunk)| {
                            Item::Raw {
                                addr: at.wrapping_add((i * RAW_BLOCK) as u64),
                                bytes: chunk.to_vec(),
                            }
                        }));
                    }
                }
            }
            Some(items)
        })
        .collect()
}

/// A stretch of a part: code, or a run of fill at an address.
enum Piece<'a> {
    Code(sleigh::Code),
    Fill(u64, &'a [u8]),
}

/// `bytes`, loaded at `addr`, disassembled as `native` code: functions
/// at `known` addresses and call targets. `None` if it's too large.
#[must_use]
pub fn code_items(native: Native, addr: u64, bytes: &[u8], known: &Known) -> Option<Vec<Item>> {
    code_parts(native, known, &[(addr, bytes)]).pop().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::Stmt;

    /// The `@asm` texts of a function body.
    fn texts(body: &[Stmt]) -> Vec<String> {
        body.iter()
            .map(|s| match s {
                Stmt::Asm { text, .. } => text.clone(),
                other => format!("{other:?}"),
            })
            .collect()
    }

    /// `bytes` disassembled as `arch` at `addr` through a raw image's
    /// source, checked to compile back; its items.
    fn round_trip(bytes: &[u8], arch: &str, addr: u64) -> Vec<Item> {
        let file = super::super::raw::decompile_raw_opaque(bytes, arch, addr);
        let text = crate::ast::emit(&file);
        let parsed = crate::translate::compile::parse(&text).unwrap();
        let lowered = crate::translate::compile::lower_to_raw(&parsed).unwrap();
        assert_eq!(lowered, bytes, "{text}");
        file.items
    }

    fn summary(items: &[Item]) -> Vec<String> {
        items
            .iter()
            .map(|i| match i {
                Item::Function(f) => {
                    format!(
                        "{}@{:x}: {}",
                        f.name,
                        f.addr.unwrap_or(0),
                        texts(&f.body).join("; ")
                    )
                }
                Item::Raw { addr, bytes } => format!("raw@{addr:x}: {}", bytes.len()),
                other => format!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn x86_64_calls_start_functions() {
        // call f ; ret ; f: xor eax,eax ; ret ; then a byte that isn't
        // an instruction.
        let bytes = [0xe8, 0x01, 0, 0, 0, 0xc3, 0x31, 0xc0, 0xc3, 0x0f, 0xff];
        let items = round_trip(&bytes, "x86_64", 0x1000);
        assert_eq!(
            summary(&items),
            [
                "code_1000@1000: call sub_1006; ret",
                "sub_1006@1006: xor eax,eax; ret; .byte 0x0f; .byte 0xff",
            ]
        );
    }

    #[test]
    fn real_mode_and_32_bit() {
        // mov ax,1234h ; int 10h ; call 0x10 (relative) ; ret ...
        let bytes = [0xb8, 0x34, 0x12, 0xcd, 0x10, 0xc3];
        let items = round_trip(&bytes, "x86_16", 0);
        assert_eq!(summary(&items), ["code_0@0: mov ax,1234h; int 10h; ret"]);
        let items = round_trip(&bytes, "i386", 0);
        assert_eq!(summary(&items), ["code_0@0: mov eax,10CD1234h; ret"]);
    }

    #[test]
    fn aarch64_words_and_fill() {
        let words = |ws: &[u32]| -> Vec<u8> { ws.iter().flat_map(|w| w.to_le_bytes()).collect() };
        // bl +8 ; ret ; f: nop ; ret ; then 128 bytes of 0xff and a
        // last half word.
        let mut bytes = words(&[0x9400_0002, 0xd65f_03c0, 0xd503_201f, 0xd65f_03c0]);
        bytes.extend([0xff; 128]);
        bytes.extend([0x1f, 0x20]);
        let items = round_trip(&bytes, "aarch64", 0x4000);
        assert_eq!(
            summary(&items),
            [
                "code_4000@4000: bl sub_4008; ret",
                "sub_4008@4008: nop; ret",
                "raw@4010: 128",
                "code_4090@4090: .byte 0x1f, 0x20",
            ]
        );
    }

    #[cfg(feature = "sleigh")]
    #[test]
    fn aarch64_text_and_calls_from_sleigh() {
        let words = |ws: &[u32]| -> Vec<u8> { ws.iter().flat_map(|w| w.to_le_bytes()).collect() };
        // stp ; bl f ; ldp ; ret ; f: mov w0,#1 ; lsl w8,w0,#6 ; ret ;
        // then a word nothing decodes.
        let bytes = words(&[
            0xa9bf_7bfd,
            0x9400_0003,
            0xa8c1_7bfd,
            0xd65f_03c0,
            0x5280_0020,
            0x531a_6408,
            0xd65f_03c0,
            0xffff_ffff,
        ]);
        let items = round_trip(&bytes, "aarch64", 0x8000);
        assert_eq!(
            summary(&items),
            [
                "code_8000@8000: stp x29, x30, [sp, #-0x10]!; bl sub_8010; \
                 ldp x29, x30, [sp], #0x10; ret",
                "sub_8010@8010: mov w0, #0x1; lsl w8, w0, #0x6; ret; \
                 .byte 0xff, 0xff, 0xff, 0xff",
            ]
        );
    }

    #[test]
    fn fill_keeps_alignment() {
        // A run starting off a word boundary: the word it starts in
        // stays code.
        let mut bytes = vec![0x1f, 0x20, 0x03, 0xd5, 0x11, 0x00, 0x00, 0x00];
        bytes.extend([0; 100]);
        let parts = split_fill(0, &bytes, 4);
        assert_eq!(parts, [(0, 8, false), (8, 108, true)]);
        // Too short once aligned: all code.
        assert_eq!(split_fill(0, &bytes[..70], 4), [(0, 70, false)]);
    }

    #[test]
    fn names_map() {
        assert_eq!(
            Native::from_arch("x86_16"),
            Some(Native::X86(Bitness::Bits16))
        );
        assert_eq!(
            Native::from_arch("i386"),
            Some(Native::X86(Bitness::Bits32))
        );
        assert_eq!(
            Native::from_arch("AMD64"),
            Some(Native::X86(Bitness::Bits64))
        );
        assert_eq!(Native::from_arch("arm64"), Some(Native::Aarch64));
        assert_eq!(Native::from_arch("arm"), None);
    }
}
