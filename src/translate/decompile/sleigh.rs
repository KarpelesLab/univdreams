//! Code of architectures without a hand-written decoder, disassembled
//! with Ghidra's SLEIGH specifications ([`crate::arch::sleigh`]).
//!
//! Every instruction becomes `@asm("text", [bytes])` with its bytes
//! pinned, so the source compiles back byte for byte whatever the text
//! says; bytes that don't decode become `@asm(".byte 0xNN", [0xNN])`.
//! A Hexagon packet is one `@asm("{ a ; b }", [bytes])`.
//! A little-endian M32R word is one `@asm("a -> b", [bytes])`.
//! Code is split into functions at symbols, entry points and the
//! targets of direct calls the p-code shows ([`functions`]), and direct
//! branches to them name them; code before the first is split into
//! `code_<addr>` blocks of at most 512 instructions.

use crate::ast::{FnDecl, Item, Stmt};

/// Instructions per block of code before any function.
const BLOCK: usize = 512;

/// The language id of IA-64 (Itanium), which a hand-written bundle
/// decoder ([`crate::arch::ia64`]) reads, not SLEIGH.
pub const IA64: &str = "IA-64:LE:64:bundles";

/// Little-endian M32R (PE `Machine` 0x9041, binutils' `m32rle`): each
/// 32-bit word is stored little-endian and holds one 32-bit instruction
/// or two 16-bit ones, the first in its high half. Read a word at a time
/// by the big-endian spec, one `@asm` per word: a pair as binutils shows
/// it, `a -> b` (sequential) or `a || b` (parallel).
pub const M32R_LE: &str = "M32R:LE:32:default";

/// The SLEIGH language for the Infineon/Siemens C166 family (C166,
/// C167, ST10, XC16x): its id, for callers that detect such code.
pub const C166: &str = "C166:LE:24:default";

/// The SLEIGH language for an ELF file's `e_machine`, class and byte
/// order, if one is embedded and compiles.
#[must_use]
pub fn elf_language(machine: u16, is_64: bool, big_endian: bool) -> Option<&'static str> {
    let e = |be: &'static str, le: &'static str| if big_endian { be } else { le };
    Some(match (machine, is_64) {
        (2 | 18, _) => "sparc:BE:32:default",
        // EM_ALPHA: the official 41 and the 0x9026 every toolchain uses.
        (41 | 0x9026, _) => "21264:LE:64:unix",
        (50, _) => IA64,
        (22, false) => "s390:BE:32:default",
        (22, true) => "s390:BE:64:default",
        (15, false) => "pa-risc:BE:32:default",
        (164, _) => "Hexagon:LE:32:default",
        (43, _) => "sparc:BE:64:default",
        (4, _) => "68000:BE:32:default",
        (8 | 10, false) => e("MIPS:BE:32:default", "MIPS:LE:32:default"),
        (8, true) => e("MIPS:BE:64:default", "MIPS:LE:64:default"),
        (20, _) => e("PowerPC:BE:32:default", "PowerPC:LE:32:default"),
        (21, _) => e("PowerPC:BE:64:default", "PowerPC:LE:64:default"),
        (40, _) => e("ARM:BE:32:v8", "ARM:LE:32:v8"),
        // SH-4 decodes the SH-2 and SH-3 instruction sets too.
        (42, _) => e("SuperH4:BE:32:default", "SuperH4:LE:32:default"),
        (44, _) => "tricore:LE:32:default",
        (53, _) => "HCS-12:BE:24:default",
        (94, _) => e("Xtensa:BE:32:default", "Xtensa:LE:32:default"),
        (105, _) => "TI_MSP430X:LE:32:default",
        (83, _) => "avr8:LE:16:extended",
        (87, _) => "V850:LE:32:default",
        (165, _) => "8051:BE:16:default",
        (167, _) => e("NDS32:BE:32:default", "NDS32:LE:32:default"),
        (185, _) => "avr32:BE:32:default",
        (166, _) => C166,
        // EM_ARC (ARCtangent-A5, read as ARCompact), EM_ARC_COMPACT,
        // EM_ARC_COMPACT2.
        (45 | 93, false) if !big_endian => "ARC:LE:32:ARCompact",
        (195, false) if !big_endian => "ARC:LE:32:ARCv2",
        // EM_M32R, and EM_CYGNUS_M32R from before it was assigned.
        (88 | 0x9041, _) if big_endian => "M32R:BE:32:default",
        (88 | 0x9041, _) => M32R_LE,
        (220, _) => "z80:LE:16:default",
        (243, false) => "RISCV:LE:32:default",
        (243, true) => "RISCV:LE:64:default",
        (258, true) => "Loongarch:LE:64:lp64d",
        (258, false) => "Loongarch:LE:32:ilp32d",
        _ => return None,
    })
}

/// The SLEIGH language for an `arch` name given on the command line:
/// a Ghidra language id (`ARM:LE:32:v8`) or a common short name.
#[must_use]
pub fn named_language(arch: &str) -> Option<&str> {
    if arch.contains(':') {
        return Some(arch);
    }
    Some(match arch.to_ascii_lowercase().as_str() {
        "arm" | "armel" | "arm32" => "ARM:LE:32:v8",
        "armeb" => "ARM:BE:32:v8",
        "mips" | "mipsbe" => "MIPS:BE:32:default",
        "mipsel" | "mipsle" | "mips_rs3_le" => "MIPS:LE:32:default",
        "mips64" => "MIPS:BE:64:default",
        "mips64el" => "MIPS:LE:64:default",
        "ppc" | "powerpc" => "PowerPC:BE:32:default",
        "ppc64" | "powerpc64" => "PowerPC:BE:64:default",
        "ppcle" | "powerpcle" => "PowerPC:LE:32:default",
        "ppc64le" => "PowerPC:LE:64:default",
        "sparc" | "sparc32plus" => "sparc:BE:32:default",
        "sparc64" | "sparcv9" => "sparc:BE:64:default",
        "m68k" | "68000" | "68k" => "68000:BE:32:default",
        "coldfire" => "68000:BE:32:Coldfire",
        "sh2" => "SuperH:BE:32:SH-2",
        "sh2a" => "SuperH:BE:32:SH-2A",
        "sh" | "sh4" | "superh" | "sheb" => "SuperH4:BE:32:default",
        "shle" | "sh4le" | "sh4el" => "SuperH4:LE:32:default",
        "tricore" => "tricore:LE:32:default",
        "mcs96" | "8096" | "80196" => "MCS96:LE:16:default",
        "m16c" | "m16c60" => "M16C/60:LE:16:default",
        "m16c80" | "m32c" => "M16C/80:LE:16:default",
        "pic24" => "PIC-24F:LE:24:default",
        "dspic" | "dspic33" => "dsPIC33E:LE:24:default",
        "pic12" => "PIC-12:LE:16:PIC-12C5xx",
        "pic16" => "PIC-16:LE:16:PIC-16F",
        "pic17" => "PIC-17:LE:16:PIC-17C7xx",
        "hc12" => "HC-12:BE:16:default",
        "hcs12" => "HCS-12:BE:24:default",
        "cr16c" => "CR16C:LE:16:default",
        "dalvik" => "Dalvik:LE:32:default",
        "80251" => "80251:BE:24:default",
        "cp1600" => "CP1600:BE:16:default",
        "xtensa" => "Xtensa:LE:32:default",
        "xtensaeb" => "Xtensa:BE:32:default",
        "z80" => "z80:LE:16:default",
        "z180" => "z180:LE:16:default",
        "8051" | "mcs51" => "8051:BE:16:default",
        "8048" => "8048:LE:16:default",
        "8085" => "8085:LE:16:default",
        "6809" => "6809:BE:16:default",
        "hc08" => "HC08:BE:16:default",
        "hcs08" => "HCS08:BE:16:default",
        "hc05" => "HC05:BE:16:default",
        "msp430" => "TI_MSP430:LE:16:default",
        "msp430x" => "TI_MSP430X:LE:32:default",
        "avr32" => "avr32:BE:32:default",
        "cr16" => "CR16AB:LE:16:default",
        "loongarch" | "loongarch64" => "Loongarch:LE:64:lp64d",
        "jvm" => "JVM:BE:32:default",
        "hexagon" | "qdsp6" => "Hexagon:LE:32:default",
        "hppa" | "parisc" | "pa-risc" => "pa-risc:BE:32:default",
        "riscv" | "riscv32" | "rv32" => "RISCV:LE:32:default",
        "riscv64" | "rv64" => "RISCV:LE:64:default",
        "v850" => "V850:LE:32:default",
        "nds32" | "andes" => "NDS32:LE:32:default",
        "nds32be" => "NDS32:BE:32:default",
        "avr" | "avr8" => "avr8:LE:16:extended",
        "xmega" => "avr8:LE:24:xmega",
        "pic18" => "PIC-18:LE:24:PIC-18",
        "hcs12x" => "HCS-12X:BE:24:default",
        "6805" => "6805:BE:16:default",
        "alpha" | "axp" | "alpha64" => "21264:LE:64:unix",
        "ia64" | "ia-64" | "itanium" => IA64,
        "s390" | "s390_31" => "s390:BE:32:default",
        "s390x" | "zarch" | "systemz" => "s390:BE:64:default",
        "c166" | "c167" | "st10" | "xc16x" | "xe16x" => C166,
        "m32r" | "m32rx" | "m32r2" => "M32R:BE:32:default",
        "m32rle" | "m32r_le" | "m32rxle" | "m32r2le" => M32R_LE,
        "arc" | "arc_compact" | "arcompact" | "arc600" | "arc700" => "ARC:LE:32:ARCompact",
        "arc_compact2" | "arcv2" | "arcem" | "archs" => "ARC:LE:32:ARCv2",
        _ => return None,
    })
}

/// How to read the bytes from an address on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mode {
    /// Instructions, with a context field set first (ARM's `TMode`).
    Context(&'static str, i64),
    /// Data, not instructions.
    Data,
}

/// The modes ARM mapping symbols give a section's bytes.
#[must_use]
pub fn arm_modes(
    mapping: &[(usize, u64, crate::analysis::ArmMapping)],
    section: usize,
) -> Vec<(u64, Mode)> {
    use crate::analysis::ArmMapping;
    mapping
        .iter()
        .filter(|&&(s, _, _)| s == section)
        .map(|&(_, addr, kind)| {
            let mode = match kind {
                ArmMapping::Arm => Mode::Context("TMode", 0),
                ArmMapping::Thumb => Mode::Context("TMode", 1),
                ArmMapping::Data => Mode::Data,
            };
            (addr, mode)
        })
        .collect()
}

/// Functions known before disassembly (symbols, entry points), by
/// address. Instructions are decoded so that none runs across one.
pub type Known = std::collections::BTreeMap<u64, String>;

/// `bytes`, loaded at `addr`, disassembled with `language` as functions
/// of pinned instructions. `None` if the language isn't available.
#[must_use]
pub fn code_items(language: &str, addr: u64, bytes: &[u8]) -> Option<Vec<Item>> {
    code_items_with(language, addr, bytes, &[], &Known::new())
}

/// [`code_items`], switching [`Mode`] at each of `modes`' addresses
/// (sorted); no instruction runs across one. Functions start at the
/// `known` ones and at the targets of direct calls ([`functions`]).
#[must_use]
pub fn code_items_with(
    language: &str,
    addr: u64,
    bytes: &[u8],
    modes: &[(u64, Mode)],
    known: &Known,
) -> Option<Vec<Item>> {
    let code = disassemble(language, addr, bytes, modes, known)?;
    let names = functions(&[&code], known);
    Some(code.into_items(&names))
}

/// A range of bytes disassembled: one statement per instruction (or
/// undecodable bytes), with what's needed to split it into functions.
#[derive(Debug, Default)]
pub struct Code {
    addr: u64,
    /// The statements, [`CHUNK`] to a vector: splitting into functions
    /// frees each as it's used up, rather than holding all to the end.
    stmts: Vec<Vec<Stmt>>,
    /// Where each statement starts, from `addr`.
    offsets: Vec<u32>,
    /// Per statement: [`DECODED`], [`ENDS`], [`NOP`].
    flags: Vec<u8>,
    /// `(statement, target, is a call)` of every direct branch.
    branches: Vec<(u32, u64, bool)>,
}

/// Statements per vector of [`Code::stmts`].
const CHUNK: usize = 4096;

/// The statement is an instruction (not data or undecodable bytes).
const DECODED: u8 = 1;
/// Execution doesn't go on past the instruction.
const ENDS: u8 = 2;
/// The instruction is a `nop`.
const NOP: u8 = 4;

/// `bytes` at `addr` disassembled with `language`, switching [`Mode`] at
/// `modes`' addresses and starting an instruction at each `known`
/// function. `None` if the language isn't available, or the engine
/// fails on these bytes.
#[must_use]
pub fn disassemble(
    language: &str,
    addr: u64,
    bytes: &[u8],
    modes: &[(u64, Mode)],
    known: &Known,
) -> Option<Code> {
    if language == IA64 {
        u32::try_from(bytes.len()).ok()?;
        return Some(bundles(addr, bytes, known));
    }
    #[cfg(feature = "sleigh")]
    if language == M32R_LE {
        return std::panic::catch_unwind(|| m32r_le_words(addr, bytes, known))
            .ok()
            .flatten();
    }
    #[cfg(feature = "sleigh")]
    {
        // Offsets are kept as `u32`.
        u32::try_from(bytes.len()).ok()?;
        let lang = crate::arch::sleigh::language(language).ok()?;
        let starts: Vec<u64> = known
            .range(addr..addr.saturating_add(bytes.len() as u64))
            .map(|(&at, _)| at)
            .collect();
        // The engine asserts on some encodings; keep the bytes then.
        std::panic::catch_unwind(|| decode_all(&lang, addr, bytes, modes, &starts)).ok()
    }
    #[cfg(not(feature = "sleigh"))]
    {
        let _ = (language, addr, bytes, modes, known);
        None
    }
}

/// One instruction an [`InsnDecoder`] read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Decoded {
    /// Its length in bytes.
    pub len: usize,
    /// Its text.
    pub text: String,
    /// Execution doesn't go on past it: a return or unconditional jump.
    pub ends: bool,
    /// Its direct branch, `(target, is a call)`.
    pub branch: Branch,
}

/// Reads one instruction at a time for [`decode_stream`]: SLEIGH's
/// engine, or a hand-written decoder ([`super::native`]).
pub trait InsnDecoder {
    /// The instruction at the start of `bytes`, loaded at `at`; `None`
    /// if the bytes don't decode.
    fn decode(&mut self, bytes: &[u8], at: u64) -> Option<Decoded>;

    /// Instructions start at multiples of this.
    fn alignment(&self) -> usize {
        1
    }

    /// Set context field `field` (ARM's `TMode`) from here on.
    fn set_context(&mut self, _field: &str, _value: i64) {}

    /// Whether instructions are grouped in packets (Hexagon).
    fn has_packets(&self) -> bool {
        false
    }

    /// For packets: whether the instruction `insn` ends its packet.
    fn ends_packet(&self, _insn: &[u8]) -> bool {
        true
    }

    /// Back to the initial state: the start of a packet.
    fn reset(&mut self) {}
}

/// SLEIGH's engine as an [`InsnDecoder`].
#[cfg(feature = "sleigh")]
struct Sleigh<'a> {
    lang: &'a crate::arch::sleigh::Language,
    d: crate::arch::sleigh::Disassembler<'a>,
    /// Word-addressed code's branch targets aren't byte addresses.
    flow: bool,
}

#[cfg(feature = "sleigh")]
impl InsnDecoder for Sleigh<'_> {
    fn decode(&mut self, bytes: &[u8], at: u64) -> Option<Decoded> {
        let (len, text) = self.d.decode(bytes, at)?;
        let (mut ends, mut branch) = (false, None);
        if self.flow {
            let f = self.d.flow();
            branch = f.call.map(|to| (to, true)).or(f.jump.map(|to| (to, false)));
            ends = f.ends;
        }
        Some(Decoded {
            len,
            text,
            ends,
            branch,
        })
    }

    fn alignment(&self) -> usize {
        self.lang.alignment()
    }

    fn set_context(&mut self, field: &str, value: i64) {
        self.d.set_context(field, value);
    }

    fn has_packets(&self) -> bool {
        self.lang.has_packets()
    }

    fn ends_packet(&self, insn: &[u8]) -> bool {
        self.d.ends_packet(insn)
    }

    fn reset(&mut self) {
        self.d.reset();
    }
}

#[cfg(feature = "sleigh")]
fn decode_all(
    lang: &crate::arch::sleigh::Language,
    addr: u64,
    bytes: &[u8],
    modes: &[(u64, Mode)],
    starts: &[u64],
) -> Code {
    let mut d = Sleigh {
        lang,
        d: lang.disassembler(),
        flow: lang.byte_addressed(),
    };
    decode_stream(&mut d, addr, bytes, modes, starts)
}

/// `bytes` at `addr` disassembled with `d`, switching [`Mode`] at
/// `modes`' addresses and starting an instruction at each of `starts`
/// (both sorted). Bytes that don't decode are kept as `.byte`. The
/// caller checks that offsets into `bytes` fit a `u32`.
#[allow(clippy::cast_possible_truncation)] // offsets fit: checked by the caller
pub fn decode_stream(
    d: &mut dyn InsnDecoder,
    addr: u64,
    bytes: &[u8],
    modes: &[(u64, Mode)],
    starts: &[u64],
) -> Code {
    let mut code = Code {
        addr,
        ..Code::default()
    };
    let mut off = 0usize;
    let mut next_mode = 0;
    let mut next_start = 0;
    let mut data = false;
    // The shortest instruction decoded so far: bytes that don't decode
    // are skipped up to the next multiple of it (and of the decoder's
    // alignment), so fixed-width code (ARM, MIPS) stays in step.
    let mut shortest = usize::MAX;
    // Hexagon: the words of the packet read so far.
    let packets = d.has_packets();
    let alignment = d.alignment();
    let mut packet: Vec<Word> = Vec::new();
    let limit =
        |from: u64| usize::try_from(from - addr).map_or(bytes.len(), |o| o.min(bytes.len()));
    while off < bytes.len() {
        let at = addr + off as u64;
        while let Some(&(_, mode)) = modes.get(next_mode).filter(|&&(from, _)| from <= at) {
            match mode {
                Mode::Context(field, value) => {
                    d.set_context(field, value);
                    data = false;
                }
                Mode::Data => data = true,
            }
            next_mode += 1;
        }
        while starts.get(next_start).is_some_and(|&s| s <= at) {
            next_start += 1;
        }
        // Up to the next mode change or function.
        let end = modes
            .get(next_mode)
            .map_or(bytes.len(), |&(from, _)| limit(from))
            .min(starts.get(next_start).map_or(bytes.len(), |&s| limit(s)));
        if data {
            code.flush_partial(&mut packet);
            let chunk = &bytes[off..end.min(off + 4)];
            code.push(off, byte_stmt(chunk), 0, None);
            off += chunk.len();
            continue;
        }
        if let Some(Decoded {
            len,
            text,
            ends,
            branch,
        }) = d
            .decode(&bytes[off..end], at)
            .filter(|i| (1..=end - off).contains(&i.len))
        {
            let mut flags = DECODED;
            if ends {
                flags |= ENDS;
            }
            if text == "nop" {
                flags |= NOP;
            }
            let insn = &bytes[off..off + len];
            if packets {
                let ends = d.ends_packet(insn);
                packet.push((off, Stmt::asm(text, insn.to_vec()), flags, branch));
                if ends {
                    code.push_packet(std::mem::take(&mut packet));
                }
            } else {
                code.push(off, Stmt::asm(text, insn.to_vec()), flags, branch);
            }
            off += len;
            shortest = shortest.min(len);
        } else {
            // A packet cut short: its words on their own, and the next
            // word starts a packet.
            if packets {
                code.flush_partial(&mut packet);
                d.reset();
            }
            let step = alignment.max(if shortest == usize::MAX { 1 } else { shortest }) as u64;
            let next = (at / step + 1) * step;
            let skip = usize::try_from(next - at).map_or(1, |n| n.min(end - off).max(1));
            code.push(off, byte_stmt(&bytes[off..off + skip]), 0, None);
            off += skip;
        }
    }
    code.flush_partial(&mut packet);
    code
}

/// Bytes that aren't instructions: `.byte 0xNN, …`.
#[must_use]
pub fn byte_stmt(chunk: &[u8]) -> Stmt {
    let text: Vec<String> = chunk.iter().map(|b| format!("0x{b:02x}")).collect();
    Stmt::asm(format!(".byte {}", text.join(", ")), chunk.to_vec())
}

/// A direct branch: `(target, is a call)`.
pub type Branch = Option<(u64, bool)>;

/// One word of a packet read so far: offset, statement, flags, branch.
type Word = (usize, Stmt, u8, Branch);

impl Code {
    /// Add the statement at offset `off`, with its flags and direct
    /// branch `(target, is a call)`.
    #[allow(clippy::cast_possible_truncation)] // offsets fit: checked by `disassemble`
    fn push(&mut self, off: usize, stmt: Stmt, flags: u8, branch: Branch) {
        if let Some((to, call)) = branch {
            self.branches.push((self.offsets.len() as u32, to, call));
        }
        self.offsets.push(off as u32);
        match self.stmts.last_mut() {
            Some(chunk) if chunk.len() < CHUNK => chunk.push(stmt),
            _ => {
                let mut chunk = Vec::with_capacity(CHUNK);
                chunk.push(stmt);
                self.stmts.push(chunk);
            }
        }
        self.flags.push(flags);
    }

    /// A whole packet (Hexagon) as one statement, `{ a ; b }`, its
    /// words' bytes pinned together: it ends the flow if one does, and
    /// branches where the first call (or else branch) of its goes.
    fn push_packet(&mut self, packet: Vec<Word>) {
        let Some(&(off, ..)) = packet.first() else {
            return;
        };
        let mut text = String::from("{ ");
        let mut bytes = Vec::with_capacity(packet.len() * 4);
        let mut flags = DECODED;
        let (mut call, mut jump) = (None, None);
        for (i, (_, stmt, f, branch)) in packet.into_iter().enumerate() {
            if i > 0 {
                text.push_str(" ; ");
            }
            if let Stmt::Asm { text: t, bytes: b } = stmt {
                text.push_str(&t);
                bytes.extend_from_slice(&b);
            }
            flags |= f & ENDS;
            match branch {
                Some(b @ (_, true)) => call = call.or(Some(b)),
                Some(b) => jump = jump.or(Some(b)),
                None => {}
            }
        }
        text.push_str(" }");
        self.push(off, Stmt::asm(text, bytes), flags, call.or(jump));
    }

    /// The words of a packet that doesn't end where it should, each on
    /// its own.
    fn flush_partial(&mut self, packet: &mut Vec<Word>) {
        for (off, stmt, flags, branch) in packet.drain(..) {
            self.push(off, stmt, flags, branch);
        }
    }

    /// The statement starting at `at`, if one does and it's an
    /// instruction.
    fn instruction_at(&self, at: u64) -> Option<usize> {
        let off = u32::try_from(at.checked_sub(self.addr)?).ok()?;
        let i = self.offsets.binary_search(&off).ok()?;
        (self.flags[i] & DECODED != 0).then_some(i)
    }

    /// Whether statement `i` looks like the start of a function: the
    /// first, or after code that doesn't run on into it (a return or
    /// jump, then maybe a delay slot, padding or `nop`s).
    fn after_an_end(&self, i: usize) -> bool {
        // Back over `nop`s.
        let mut j = i;
        while j > 0 && i - j < 64 && self.flags[j - 1] & (DECODED | NOP) == DECODED | NOP {
            j -= 1;
        }
        if j == 0 || self.flags[j - 1] & DECODED == 0 {
            // The start, or after data or undecodable bytes.
            return true;
        }
        // The last instruction before, or the one before its delay slot.
        self.flags[j - 1] & ENDS != 0 || (j >= 2 && self.flags[j - 2] & ENDS != 0)
    }

    /// Split into functions: one per `names` address that starts a
    /// statement here, named after it, with each direct branch to one
    /// rendered with its name. Code before the first is kept as
    /// `code_<addr>` blocks.
    #[must_use]
    pub fn into_items(self, names: &Known) -> Vec<Item> {
        let Self {
            addr,
            mut stmts,
            offsets,
            branches,
            ..
        } = self;
        // Name each branch's target.
        for &(i, to, _) in &branches {
            let i = i as usize;
            let stmt = stmts.get_mut(i / CHUNK).and_then(|c| c.get_mut(i % CHUNK));
            if let (Some(name), Some(Stmt::Asm { text, .. })) = (names.get(&to), stmt) {
                *text = rename_target(text, to, &display_name(name, to));
            }
        }
        let end = addr + offsets.last().map_or(0, |&o| u64::from(o)) + 1;
        let mut cuts: Vec<(usize, u64, &str)> = names
            .range(addr..end)
            .filter_map(|(&at, name)| {
                let off = u32::try_from(at - addr).ok()?;
                Some((offsets.binary_search(&off).ok()?, at, name.as_str()))
            })
            .collect();
        cuts.dedup_by_key(|&mut (i, _, _)| i);
        let mut items = Vec::new();
        let mut used = std::collections::HashSet::new();
        let mut rest = stmts.into_iter().flatten();
        let mut take = |n: usize| {
            let mut body = Vec::with_capacity(n);
            body.extend(rest.by_ref().take(n));
            body
        };
        let first = cuts.first().map_or(offsets.len(), |&(i, _, _)| i);
        let mut i = 0;
        while i < first {
            let n = BLOCK.min(first - i);
            let start = addr + u64::from(offsets[i]);
            items.push(function(format!("code_{start:x}"), start, take(n)));
            i += n;
        }
        for (k, &(i, at, name)) in cuts.iter().enumerate() {
            let next = cuts.get(k + 1).map_or(offsets.len(), |&(j, _, _)| j);
            let mut name = display_name(name, at);
            if !used.insert(name.clone()) {
                name = format!("{name}_{at:x}");
                used.insert(name.clone());
            }
            items.push(function(name, at, take(next - i)));
        }
        items
    }
}

/// `name`, or `sub_<addr>` if it's empty.
fn display_name(name: &str, at: u64) -> String {
    if name.is_empty() {
        format!("sub_{at:x}")
    } else {
        name.to_string()
    }
}

/// IA-64 code: one `@asm` per 16-byte bundle. Bytes before the first
/// bundle boundary, and bundles of a reserved template, stay `.byte`;
/// so do bytes up to a `known` function off a bundle boundary.
#[allow(clippy::cast_possible_truncation)] // offsets fit: checked by the caller
fn bundles(addr: u64, bytes: &[u8], known: &Known) -> Code {
    let bytes_stmt = |chunk: &[u8]| {
        let text: Vec<String> = chunk.iter().map(|b| format!("0x{b:02x}")).collect();
        Stmt::asm(format!(".byte {}", text.join(", ")), chunk.to_vec())
    };
    let mut code = Code {
        addr,
        ..Code::default()
    };
    let starts: Vec<u64> = known
        .range(addr..addr.saturating_add(bytes.len() as u64))
        .map(|(&at, _)| at)
        .collect();
    let mut next_start = 0;
    let mut off = 0usize;
    while off < bytes.len() {
        let at = addr.wrapping_add(off as u64);
        while starts.get(next_start).is_some_and(|&s| s <= at) {
            next_start += 1;
        }
        let to_boundary = usize::try_from(at.wrapping_neg() % 16).unwrap_or(0);
        let mut take = if to_boundary > 0 { to_boundary } else { 16 };
        if let Some(&s) = starts.get(next_start) {
            take = take.min(usize::try_from(s - at).unwrap_or(take));
        }
        let chunk = &bytes[off..bytes.len().min(off + take)];
        let whole = to_boundary == 0 && chunk.len() == 16;
        match crate::arch::ia64::decode_bundle(chunk, at).filter(|_| whole) {
            Some(text) => code.push(off, Stmt::asm(text, chunk.to_vec()), DECODED, None),
            None => code.push(off, bytes_stmt(chunk), 0, None),
        }
        off += chunk.len();
    }
    code
}

/// Little-endian M32R code ([`M32R_LE`]): one `@asm` per 32-bit word.
/// Bytes before the first word boundary, a last partial word, words
/// that don't decode and bytes up to a `known` function off a word
/// boundary stay `.byte`.
#[cfg(feature = "sleigh")]
fn m32r_le_words(addr: u64, bytes: &[u8], known: &Known) -> Option<Code> {
    u32::try_from(bytes.len()).ok()?;
    let lang = crate::arch::sleigh::language("M32R:BE:32:default").ok()?;
    let mut d = lang.disassembler();
    // A word's text, flags and direct branch.
    let mut decode_word = |word: [u8; 4], at: u64| -> Option<(String, u8, Branch)> {
        let mut flags = DECODED;
        let mut branch = None;
        let mut note = |d: &mut crate::arch::sleigh::Disassembler<'_>| {
            let f = d.flow();
            if f.ends {
                flags |= ENDS;
            }
            let b = f.call.map(|to| (to, true)).or(f.jump.map(|to| (to, false)));
            // The first call, else the first branch.
            let call = |x: Option<(u64, bool)>| x.is_some_and(|(_, c)| c);
            if branch.is_none() || (call(b) && !call(branch)) {
                branch = b.or(branch);
            }
        };
        let text = match d.decode(&word, at)? {
            (4, text) => {
                note(&mut d);
                text
            }
            (2, first) => {
                note(&mut d);
                let (n, second) = d.decode(&word[2..], at + 2)?;
                note(&mut d);
                let sep = if word[2] & 0x80 != 0 { "||" } else { "->" };
                (n == 2).then(|| format!("{first} {sep} {second}"))?
            }
            _ => return None,
        };
        Some((text, flags, branch))
    };
    let mut code = Code {
        addr,
        ..Code::default()
    };
    let starts: Vec<u64> = known
        .range(addr..addr.saturating_add(bytes.len() as u64))
        .map(|(&at, _)| at)
        .collect();
    let mut next_start = 0;
    let mut off = 0usize;
    while off < bytes.len() {
        let at = addr.wrapping_add(off as u64);
        while starts.get(next_start).is_some_and(|&s| s <= at) {
            next_start += 1;
        }
        let to_boundary = usize::try_from(at.wrapping_neg() % 4).unwrap_or(0);
        let mut take = if to_boundary > 0 { to_boundary } else { 4 };
        if let Some(&s) = starts.get(next_start) {
            take = take.min(usize::try_from(s - at).unwrap_or(take));
        }
        let chunk = &bytes[off..bytes.len().min(off + take)];
        let decoded = <[u8; 4]>::try_from(chunk)
            .ok()
            .filter(|_| to_boundary == 0)
            .and_then(|mut word| {
                word.reverse();
                decode_word(word, at)
            });
        match decoded {
            Some((text, flags, branch)) => {
                code.push(off, Stmt::asm(text, chunk.to_vec()), flags, branch);
            }
            None => code.push(off, byte_stmt(chunk), 0, None),
        }
        off += chunk.len();
    }
    Some(code)
}

/// Where functions start in `codes`: the `known` ones, and the targets
/// of direct calls that start an instruction and either are called
/// from two places or more, or follow code that doesn't run on into
/// them (so a "call" decoded from data doesn't cut a function in two).
/// Those are named `sub_<addr>`.
#[must_use]
pub fn functions(codes: &[&Code], known: &Known) -> Known {
    let mut calls: Vec<u64> = codes
        .iter()
        .flat_map(|c| c.branches.iter().filter(|b| b.2).map(|b| b.1))
        .collect();
    calls.sort_unstable();
    let mut out = known.clone();
    let mut i = 0;
    while i < calls.len() {
        let to = calls[i];
        let mut j = i;
        while j < calls.len() && calls[j] == to {
            j += 1;
        }
        let callers = j - i;
        i = j;
        if out.contains_key(&to) {
            continue;
        }
        let Some((code, at)) = codes.iter().find_map(|c| Some((c, c.instruction_at(to)?))) else {
            continue;
        };
        if callers >= 2 || code.after_an_end(at) {
            out.insert(to, format!("sub_{to:x}"));
        }
    }
    out
}

/// `text` with each hex number equal to `to` replaced by `name`: a word
/// `0x1234`, or `1234h` as Intel syntax writes it.
pub(crate) fn rename_target(text: &str, to: u64, name: &str) -> String {
    let hex_value = |word: &str| -> Option<u64> {
        let digits = match word.strip_prefix("0x") {
            Some(digits) => digits,
            None if word.starts_with(|c: char| c.is_ascii_digit()) => {
                word.strip_suffix('h').or_else(|| word.strip_suffix('H'))?
            }
            None => return None,
        };
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(digits, 16).ok()
    };
    let mut out = String::with_capacity(text.len() + name.len());
    let mut rest = text;
    while !rest.is_empty() {
        let len = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .unwrap_or(rest.len());
        let (word, after) = rest.split_at(len);
        if word.is_empty() {
            let c = after.chars().next().map_or(1, char::len_utf8);
            out.push_str(&after[..c]);
            rest = &after[c..];
            continue;
        }
        if hex_value(word) == Some(to) {
            out.push_str(name);
        } else {
            out.push_str(word);
        }
        rest = after;
    }
    out
}

fn function(name: String, addr: u64, body: Vec<Stmt>) -> Item {
    Item::Function(FnDecl {
        addr: Some(addr),
        name,
        attrs: Vec::new(),
        signature: None,
        locals: Vec::new(),
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_map_to_languages() {
        assert_eq!(elf_language(8, false, true), Some("MIPS:BE:32:default"));
        assert_eq!(elf_language(40, false, false), Some("ARM:LE:32:v8"));
        assert_eq!(elf_language(243, true, false), Some("RISCV:LE:64:default"));
        assert_eq!(
            elf_language(164, false, false),
            Some("Hexagon:LE:32:default")
        );
        assert_eq!(elf_language(50, true, false), Some(IA64));
        assert_eq!(elf_language(75, false, false), None);
        assert_eq!(named_language("mipsel"), Some("MIPS:LE:32:default"));
        assert_eq!(named_language("ARM:BE:32:v7"), Some("ARM:BE:32:v7"));
        assert_eq!(named_language("alpha"), Some("21264:LE:64:unix"));
        assert_eq!(elf_language(0x9026, true, false), Some("21264:LE:64:unix"));
        assert_eq!(elf_language(166, false, false), Some(C166));
        assert_eq!(named_language("st10"), Some(C166));
        assert_eq!(elf_language(88, false, true), Some("M32R:BE:32:default"));
        assert_eq!(elf_language(88, false, false), Some(M32R_LE));
        assert_eq!(elf_language(93, false, false), Some("ARC:LE:32:ARCompact"));
        assert_eq!(elf_language(195, false, false), Some("ARC:LE:32:ARCv2"));
        assert_eq!(named_language("arc_compact2"), Some("ARC:LE:32:ARCv2"));
    }

    #[cfg(feature = "sleigh")]
    #[test]
    fn arm_code_round_trips_through_source() {
        // mov r0, #1 ; bx lr ; then a byte that is no instruction.
        let bytes = [0x01, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1, 0xff];
        let items = code_items("ARM:LE:32:v8", 0x8000, &bytes).unwrap();
        let file = crate::ast::UdFile {
            module: crate::ast::Module { fields: vec![] },
            items,
        };
        let text = crate::ast::emit(&file);
        assert!(
            text.contains("@asm(\"bx lr\", [0x1e, 0xff, 0x2f, 0xe1])"),
            "{text}"
        );
        assert!(text.contains(".byte 0xff"), "{text}");
        let parsed = crate::translate::compile::parse(&text).unwrap();
        let crate::ast::Item::Function(f) = &parsed.items[0] else {
            panic!("{text}");
        };
        let lowered =
            crate::translate::compile::lower_function_bytes(f, &crate::arch::opaque::OpaqueCodec)
                .unwrap();
        assert_eq!(lowered, bytes);
    }

    #[cfg(feature = "sleigh")]
    #[test]
    fn m32r_little_endian_words() {
        // binutils `objdump -m m32r -EL` on these bytes; a byte before the
        // first word and a last half word stay bytes.
        let bytes = [
            0xff, 0x00, 0x00, 0x00, 0x34, 0x12, 0x00, 0xe0, 0xa4, 0x83, 0x82, 0x11, 0x00, 0x70,
            0xce, 0x1f, 0xfe, 0x7f, 0x00, 0x70, 0x08, 0x00, 0xcf, 0xa5, 0x00, 0x70,
        ];
        assert_eq!(
            asm_texts(M32R_LE, 0xfff, &bytes[3..]),
            [
                ".byte 0x00",
                "ld24 r0,#0x1234",
                "mv r1,r2 || add r3,r4",
                "jmp lr -> nop",
                "nop -> bra 0x1004",
                "ld r5,@(0x8,sp)",
                ".byte 0x00, 0x70",
            ]
        );
        assert_eq!(elf_language(0x9041, false, false), Some(M32R_LE));
        assert_eq!(named_language("m32rle"), Some(M32R_LE));
    }

    #[test]
    fn targets_are_renamed_as_words() {
        assert_eq!(rename_target("bl 0x00008000", 0x8000, "f"), "bl f");
        assert_eq!(rename_target("b 0x80001", 0x8000, "f"), "b 0x80001");
        assert_eq!(rename_target("x r0x8000", 0x8000, "f"), "x r0x8000");
        assert_eq!(rename_target("j 0x8000;0x8000", 0x8000, "f"), "j f;f");
        assert_eq!(rename_target("call 00008000h", 0x8000, "f"), "call f");
        assert_eq!(rename_target("jmp short 8000H", 0x8000, "f"), "jmp short f");
        assert_eq!(rename_target("mov ah,0", 0, "f"), "mov ah,0");
        assert_eq!(rename_target("ld 0x, 0h", 0, "f"), "ld 0x, f");
    }

    /// The functions `code` splits into: (name, address, statements).
    #[cfg(feature = "sleigh")]
    fn split(language: &str, addr: u64, code: &[u8], known: &[(u64, &str)]) -> Vec<String> {
        let known: Known = known.iter().map(|&(a, n)| (a, n.to_string())).collect();
        code_items_with(language, addr, code, &[], &known)
            .unwrap()
            .into_iter()
            .map(|item| {
                let Item::Function(f) = item else {
                    panic!("{item:?}")
                };
                let texts: Vec<String> = f
                    .body
                    .iter()
                    .map(|s| match s {
                        Stmt::Asm { text, .. } => text.clone(),
                        other => format!("{other:?}"),
                    })
                    .collect();
                format!("{}@{:x}: {}", f.name, f.addr.unwrap(), texts.join("; "))
            })
            .collect()
    }

    #[cfg(feature = "sleigh")]
    #[test]
    fn calls_start_functions() {
        let words = |ws: &[u32]| -> Vec<u8> { ws.iter().flat_map(|w| w.to_le_bytes()).collect() };
        // main: bl 0x800c ; bx lr ; mov r0,#1 ; then f: mov r0,#2 ; bx lr
        let code = words(&[
            0xeb00_0001,
            0xe12f_ff1e,
            0xe3a0_0001,
            0xe3a0_0002,
            0xe12f_ff1e,
        ]);
        assert_eq!(
            split("ARM:LE:32:v8", 0x8000, &code, &[(0x8000, "main")]),
            [
                "main@8000: bl sub_800c; bx lr; mov r0,#0x1",
                "sub_800c@800c: mov r0,#0x2; bx lr",
            ]
        );
        // No symbol: what comes before the first call target is a block.
        // A lone call into code that runs on into its target doesn't
        // start a function: bl 0x8008 lands after a `mov`.
        let code = words(&[0xeb00_0000, 0xe3a0_0001, 0xe3a0_0002, 0xe12f_ff1e]);
        assert_eq!(
            split("ARM:LE:32:v8", 0x8000, &code, &[]),
            ["code_8000@8000: bl 0x8008; mov r0,#0x1; mov r0,#0x2; bx lr"]
        );
        // Called twice, it does.
        let code = words(&[0xeb00_0001, 0xeb00_0000, 0xe3a0_0001, 0xe3a0_0002]);
        assert_eq!(
            split("ARM:LE:32:v8", 0x8000, &code, &[]),
            [
                "code_8000@8000: bl sub_800c; bl sub_800c; mov r0,#0x1",
                "sub_800c@800c: mov r0,#0x2",
            ]
        );
        // SH-4, two symbols of the same name: the second gets its
        // address appended.
        let code = [0x00, 0x09, 0x00, 0x0b, 0x00, 0x09];
        assert_eq!(
            split(
                "SuperH4:BE:32:default",
                0x100,
                &code,
                &[(0x100, "f"), (0x102, "f")]
            ),
            ["f@100: nop", "f_102@102: rts; nop"]
        );
    }

    #[test]
    fn ia64_bundles_split_at_symbols() {
        // Two bundles, a function each; a symbol off a bundle boundary
        // leaves the bytes before it as `.byte`.
        let known: Known = [(0x1000, "a".into()), (0x1010, "b".into())].into();
        let items = code_items_with(IA64, 0x1000, &[0; 32], &[], &known).unwrap();
        let names: Vec<(String, Option<u64>, usize)> = items
            .iter()
            .map(|i| match i {
                Item::Function(f) => (f.name.clone(), f.addr, f.body.len()),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            names,
            [("a".into(), Some(0x1000), 1), ("b".into(), Some(0x1010), 1)]
        );
        let known: Known = [(0x1008, "c".into())].into();
        let items = code_items_with(IA64, 0x1000, &[0; 32], &[], &known).unwrap();
        let Item::Function(f) = &items[1] else {
            panic!("{items:?}")
        };
        assert_eq!((f.name.as_str(), f.addr), ("c", Some(0x1008)));
    }

    #[cfg(feature = "sleigh")]
    #[test]
    fn mips_delay_slot_then_function() {
        let words = |ws: &[u32]| -> Vec<u8> { ws.iter().flat_map(|w| w.to_be_bytes()).collect() };
        // jal 0x400010 ; nop ; jr ra ; nop ; then: jr ra ; nop
        let code = words(&[0x0c10_0004, 0, 0x03e0_0008, 0, 0x03e0_0008, 0]);
        let got = split(
            "MIPS:BE:32:default",
            0x40_0000,
            &code,
            &[(0x40_0000, "_start")],
        );
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(
            got[0].starts_with("_start@400000: jal sub_400010"),
            "{got:?}"
        );
        assert!(got[1].starts_with("sub_400010@400010: jr ra"), "{got:?}");
    }

    /// The `@asm` texts of `bytes` disassembled with `language` at
    /// `addr`, after checking they compile back to `bytes`.
    #[cfg(feature = "sleigh")]
    fn asm_texts(language: &str, addr: u64, bytes: &[u8]) -> Vec<String> {
        let items = code_items(language, addr, bytes).unwrap();
        let file = crate::ast::UdFile {
            module: crate::ast::Module { fields: vec![] },
            items,
        };
        let text = crate::ast::emit(&file);
        let parsed = crate::translate::compile::parse(&text).unwrap();
        let crate::ast::Item::Function(f) = &parsed.items[0] else {
            panic!("{text}");
        };
        let lowered =
            crate::translate::compile::lower_function_bytes(f, &crate::arch::opaque::OpaqueCodec)
                .unwrap();
        assert_eq!(lowered, bytes);
        f.body
            .iter()
            .map(|s| match s {
                Stmt::Asm { text, .. } => text.clone(),
                other => panic!("{other:?}"),
            })
            .collect()
    }

    #[cfg(feature = "sleigh")]
    #[test]
    fn hexagon_packets_group_and_carry_context() {
        // From a Hexagon PLT stub and libc (checked against
        // llvm-objdump): packets end on parse bits 11; the constant
        // extender widens the next word's immediate; `.new` stores name
        // the register an earlier slot of the packet wrote.
        let bytes = [
            // { immext(#0x1a80) ; r28 = add(pc,##0x1a80) }
            0x6a, 0x40, 0x00, 0x00, 0x1c, 0xc0, 0x49, 0x6a, //
            // { r2 = #0x0 ; jump 0x706c0 ; memw(r29+#0x8) = r2.new }
            0x24, 0x40, 0x02, 0x16, 0x02, 0xd2, 0xbd, 0xa1, //
            // { immext ; r0 = r2 ; jump ; if (p0) r3 = memw(r29+#0x10) ;
            //   if (p0) memw(r16+#0x0) = r3.new }
            0x23, 0x77, 0xff, 0x0f, 0x10, 0x40, 0x02, 0x17, 0x83, 0x40, 0x9d, 0x41, 0x00, 0xd2,
            0xb0, 0x40, //
            // { jumpr r28 }
            0x00, 0xc0, 0x9c, 0x52, //
            // half a packet, then the end of the code
            0x0e, 0x42, 0x0e, 0x8c,
        ];
        let texts = asm_texts("Hexagon:LE:32:default", 0x7_0670, &bytes);
        assert_eq!(
            texts,
            [
                "{ immext #0x1a80 ; add R28,PC,##0x1a80 }",
                "{ assign R2,#0x0 ; jump 0x706c0 ; memw (SP+#0x8),R2.new }",
                "{ immext #0xfffdc8c0 ; assign R0,R2 ; jump 0x4cf48 ; \
                 memw.if(P0) R3,(SP+#0x10) ; memw.if(P0) (R16),R3.new }",
                "{ jumpr R28 }",
                "asr R14,R14,#0x2",
            ]
        );
    }

    #[cfg(feature = "sleigh")]
    #[test]
    fn hexagon_packet_calls_start_functions() {
        // { call 0x1008 } ; { jumpr r31 } ; { jumpr r31 } ; { jumpr r31 }
        // The packet after a return, called, starts a function.
        let call = 0x5a00_c000u32 | (0x8 >> 2) << 1;
        let jumpr = 0x529f_c000u32;
        let bytes: Vec<u8> = [call, jumpr, jumpr, jumpr]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let got = split("Hexagon:LE:32:default", 0x1000, &bytes, &[]);
        assert_eq!(got.len(), 2, "{got:?}");
        assert!(got[1].starts_with("sub_1008@1008: { jumpr"), "{got:?}");
    }
}
