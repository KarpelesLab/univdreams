//! Code of architectures without a hand-written decoder, disassembled
//! with Ghidra's SLEIGH specifications ([`crate::arch::sleigh`]).
//!
//! Every instruction becomes `@asm("text", [bytes])` with its bytes
//! pinned, so the source compiles back byte for byte whatever the text
//! says; bytes that don't decode become `@asm(".byte 0xNN", [0xNN])`.
//! A Hexagon packet is one `@asm("{ a ; b }", [bytes])`.
//! A little-endian M32R word is one `@asm("a -> b", [bytes])`.
//! Code is split into `code_<addr>` blocks of at most 512
//! instructions, since nothing yet says where functions start.

use crate::ast::{FnDecl, Item, Stmt};

/// Instructions per emitted block.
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

/// `bytes`, loaded at `addr`, disassembled with `language` as blocks of
/// pinned instructions. `None` if the language isn't available.
#[must_use]
pub fn code_items(language: &str, addr: u64, bytes: &[u8]) -> Option<Vec<Item>> {
    code_items_with(language, addr, bytes, &[])
}

/// [`code_items`], switching [`Mode`] at each of `modes`' addresses
/// (sorted); no instruction runs across one.
#[must_use]
pub fn code_items_with(
    language: &str,
    addr: u64,
    bytes: &[u8],
    modes: &[(u64, Mode)],
) -> Option<Vec<Item>> {
    if language == IA64 {
        return Some(bundles(addr, bytes));
    }
    #[cfg(feature = "sleigh")]
    if language == M32R_LE {
        return std::panic::catch_unwind(|| m32r_le_words(addr, bytes))
            .ok()
            .flatten();
    }
    #[cfg(feature = "sleigh")]
    {
        let lang = crate::arch::sleigh::language(language).ok()?;
        // The engine asserts on some encodings; keep the bytes then.
        std::panic::catch_unwind(|| disassemble(&lang, addr, bytes, modes)).ok()
    }
    #[cfg(not(feature = "sleigh"))]
    {
        let _ = (language, addr, bytes, modes);
        None
    }
}

#[cfg(feature = "sleigh")]
fn disassemble(
    lang: &crate::arch::sleigh::Language,
    addr: u64,
    bytes: &[u8],
    modes: &[(u64, Mode)],
) -> Vec<Item> {
    let mut d = lang.disassembler();
    let mut items = Vec::new();
    let mut body = Vec::new();
    let mut start = addr;
    let mut off = 0usize;
    let mut next_mode = 0;
    let mut data = false;
    // The shortest instruction decoded so far: bytes that don't decode
    // are skipped up to the next multiple of it (and of the spec's
    // alignment), so fixed-width code (ARM, MIPS) stays in step.
    let mut shortest = usize::MAX;
    // Hexagon: the instructions of the packet read so far.
    let packets = lang.has_packets();
    let mut packet: Vec<(String, Vec<u8>)> = Vec::new();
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
        // Up to the next mode change.
        let end = modes.get(next_mode).map_or(bytes.len(), |&(from, _)| {
            usize::try_from(from - addr).map_or(bytes.len(), |o| o.min(bytes.len()))
        });
        if body.len() >= BLOCK && packet.is_empty() {
            items.push(block(start, std::mem::take(&mut body)));
            start = at;
        }
        if data {
            flush_partial(&mut packet, &mut body);
            let chunk = &bytes[off..end.min(off + 4)];
            let text: Vec<String> = chunk.iter().map(|b| format!("0x{b:02x}")).collect();
            body.push(Stmt::asm(
                format!(".byte {}", text.join(", ")),
                chunk.to_vec(),
            ));
            off += chunk.len();
            continue;
        }
        if let Some((len, text)) = d.decode(&bytes[off..end], at) {
            let insn = &bytes[off..off + len];
            if packets {
                packet.push((text, insn.to_vec()));
                if d.ends_packet(insn) {
                    body.push(packet_stmt(std::mem::take(&mut packet)));
                }
            } else {
                body.push(Stmt::asm(text, insn.to_vec()));
            }
            off += len;
            shortest = shortest.min(len);
        } else {
            // A packet cut short: its words on their own, and the next
            // word starts a packet.
            if packets {
                flush_partial(&mut packet, &mut body);
                d.reset();
            }
            let step =
                lang.alignment()
                    .max(if shortest == usize::MAX { 1 } else { shortest }) as u64;
            let next = (at / step + 1) * step;
            let skip = usize::try_from(next - at).map_or(1, |n| n.min(end - off).max(1));
            let chunk = &bytes[off..off + skip];
            let text: Vec<String> = chunk.iter().map(|b| format!("0x{b:02x}")).collect();
            body.push(Stmt::asm(
                format!(".byte {}", text.join(", ")),
                chunk.to_vec(),
            ));
            off += skip;
        }
    }
    flush_partial(&mut packet, &mut body);
    if !body.is_empty() {
        items.push(block(start, body));
    }
    items
}

/// A whole packet (Hexagon) as one statement, `{ a ; b }`, its words'
/// bytes pinned together.
#[cfg(feature = "sleigh")]
fn packet_stmt(packet: Vec<(String, Vec<u8>)>) -> Stmt {
    let mut text = String::from("{ ");
    let mut bytes = Vec::with_capacity(packet.len() * 4);
    for (i, (t, b)) in packet.into_iter().enumerate() {
        if i > 0 {
            text.push_str(" ; ");
        }
        text.push_str(&t);
        bytes.extend_from_slice(&b);
    }
    text.push_str(" }");
    Stmt::asm(text, bytes)
}

/// The words of a packet that doesn't end where it should, each on its
/// own.
#[cfg(feature = "sleigh")]
fn flush_partial(packet: &mut Vec<(String, Vec<u8>)>, body: &mut Vec<Stmt>) {
    body.extend(packet.drain(..).map(|(t, b)| Stmt::asm(t, b)));
}

/// IA-64 code: one `@asm` per 16-byte bundle. Bytes before the first
/// bundle boundary, and bundles of a reserved template, stay `.byte`.
fn bundles(addr: u64, bytes: &[u8]) -> Vec<Item> {
    let bytes_stmt = |chunk: &[u8]| {
        let text: Vec<String> = chunk.iter().map(|b| format!("0x{b:02x}")).collect();
        Stmt::asm(format!(".byte {}", text.join(", ")), chunk.to_vec())
    };
    let mut items = Vec::new();
    let mut body = Vec::new();
    let mut start = addr;
    let mut off = 0usize;
    while off < bytes.len() {
        let at = addr.wrapping_add(off as u64);
        if body.len() >= BLOCK {
            items.push(block(start, std::mem::take(&mut body)));
            start = at;
        }
        let to_boundary = usize::try_from(at.wrapping_neg() % 16).unwrap_or(0);
        let take = if to_boundary > 0 { to_boundary } else { 16 };
        let chunk = &bytes[off..bytes.len().min(off + take)];
        match crate::arch::ia64::decode_bundle(chunk, at).filter(|_| to_boundary == 0) {
            Some(text) => body.push(Stmt::asm(text, chunk.to_vec())),
            None => body.push(bytes_stmt(chunk)),
        }
        off += chunk.len();
    }
    if !body.is_empty() {
        items.push(block(start, body));
    }
    items
}

/// Little-endian M32R code ([`M32R_LE`]): one `@asm` per 32-bit word.
/// Bytes before the first word boundary, a last partial word and words
/// that don't decode stay `.byte`.
#[cfg(feature = "sleigh")]
fn m32r_le_words(addr: u64, bytes: &[u8]) -> Option<Vec<Item>> {
    let lang = crate::arch::sleigh::language("M32R:BE:32:default").ok()?;
    let mut d = lang.disassembler();
    let mut decode_word = |word: [u8; 4], at: u64| -> Option<String> {
        match d.decode(&word, at)? {
            (4, text) => Some(text),
            (2, first) => {
                let (n, second) = d.decode(&word[2..], at + 2)?;
                let sep = if word[2] & 0x80 != 0 { "||" } else { "->" };
                (n == 2).then(|| format!("{first} {sep} {second}"))
            }
            _ => None,
        }
    };
    let mut items = Vec::new();
    let mut body = Vec::new();
    let mut start = addr;
    let mut off = 0usize;
    while off < bytes.len() {
        let at = addr.wrapping_add(off as u64);
        if body.len() >= BLOCK {
            items.push(block(start, std::mem::take(&mut body)));
            start = at;
        }
        let to_boundary = usize::try_from(at.wrapping_neg() % 4).unwrap_or(0);
        let take = if to_boundary > 0 { to_boundary } else { 4 };
        let chunk = &bytes[off..bytes.len().min(off + take)];
        let text = <[u8; 4]>::try_from(chunk)
            .ok()
            .filter(|_| to_boundary == 0)
            .and_then(|mut word| {
                word.reverse();
                decode_word(word, at)
            });
        let text = text.unwrap_or_else(|| {
            let text: Vec<String> = chunk.iter().map(|b| format!("0x{b:02x}")).collect();
            format!(".byte {}", text.join(", "))
        });
        body.push(Stmt::asm(text, chunk.to_vec()));
        off += chunk.len();
    }
    if !body.is_empty() {
        items.push(block(start, body));
    }
    Some(items)
}

fn block(addr: u64, body: Vec<Stmt>) -> Item {
    Item::Function(FnDecl {
        addr: Some(addr),
        name: format!("code_{addr:x}"),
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
}
