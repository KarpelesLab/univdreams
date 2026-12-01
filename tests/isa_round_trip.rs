//! Architectures disassembled by SLEIGH specs univdreams carries beyond
//! Ghidra's (DEC Alpha, IBM S/390 and z/Architecture): their code
//! becomes pinned `@asm` lines that read as the instructions, and still
//! compiles back byte for byte.

#![cfg(feature = "sleigh")]

use std::path::PathBuf;

use univdreams::format::elf::Elf64File;
use univdreams::translate::compile::{lower_to_elf, lower_to_raw, parse};
use univdreams::translate::decompile::{decompile_raw_opaque_to_text, decompile_to_text};

fn fixture(name: &str) -> Vec<u8> {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "testdata", name]
        .iter()
        .collect();
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn raw_round_trip(bytes: &[u8], arch: &str, load: u64) -> String {
    let text = decompile_raw_opaque_to_text(bytes, arch, load);
    let ast = parse(&text).unwrap_or_else(|e| panic!("{arch}: parse: {e}"));
    assert_eq!(lower_to_raw(&ast).expect("lower"), bytes, "{arch}");
    text
}

#[test]
fn s390x_code() {
    // From a glibc `_init`: stmg, lgr, aghi, stg, larl, lg, ltgr, je, basr,
    // lmg, br, then a literal pool word that isn't code.
    let code = [
        0xeb, 0x6f, 0xf0, 0x30, 0x00, 0x24, 0xb9, 0x04, 0x00, 0x1f, 0xa7, 0xfb, 0xff, 0x60, 0xe3,
        0x10, 0xf0, 0x00, 0x00, 0x24, 0xc0, 0xc0, 0x00, 0x01, 0xcc, 0xc6, 0xe3, 0x10, 0x10, 0x00,
        0x00, 0x04, 0xb9, 0x02, 0x00, 0x11, 0xa7, 0x84, 0x00, 0x03, 0x0d, 0xe1, 0xeb, 0x6f, 0xf0,
        0xd0, 0x00, 0x04, 0x07, 0xf4, 0x00, 0x00, 0x00, 0x18,
    ];
    let text = raw_round_trip(&code, "s390x", 0x8000_5660);
    for want in [
        "\"stmg %r6,%r15,0x30(%r15)\"",
        "\"aghi %r15,-0xa0\"",
        "\"larl %r12,0x8003f000\"",
        "\"je 0x8000568a\"",
        "\"basr %r14,%r1\"",
        "\"br %r4\"",
        "\".byte 0x0, 0x0\"",
    ] {
        assert!(text.contains(want), "{want} in {text}");
    }
}

#[test]
fn s390_code() {
    // 31-bit: st, bras, l, mvc with a length, an SS-format operand.
    let code = [
        0x50, 0xe0, 0xf0, 0x38, 0xa7, 0x15, 0x00, 0x04, 0x58, 0x10, 0xd0, 0x08, 0xd2, 0x07, 0xf0,
        0x30, 0x10, 0x08,
    ];
    let text = raw_round_trip(&code, "s390", 0x40_0000);
    for want in [
        "\"st %r14,0x38(%r15)\"",
        "\"bras %r1,0x40000c\"",
        "\"l %r1,0x8(%r13)\"",
        "\"mvc 0x30(0x8,%r15),0x8(%r1)\"",
    ] {
        assert!(text.contains(want), "{want} in {text}");
    }
}

#[test]
fn alpha_code() {
    // ldah gp,2(t12); lda gp,-0x7f10(gp); bis zero,a0,s0; bsr ra,..; ret
    let code = [
        0x02, 0x00, 0xbb, 0x27, 0xf0, 0x80, 0xbd, 0x23, 0x09, 0x04, 0xf0, 0x47, 0x29, 0x43, 0x40,
        0xd3, 0x01, 0x80, 0xfa, 0x6b,
    ];
    let text = raw_round_trip(&code, "alpha", 0x1_2000_0000);
    for want in [
        "\"LDAH GP, 2(pv)\"",
        "\"MOV a0, s0\"",
        "\"BSR ra, 0x120010cb4\"",
        "\"RET\"",
    ] {
        assert!(text.contains(want), "{want} in {text}");
    }
}

#[test]
fn elf_machines_disassemble() {
    // Real ELF layouts relabelled: S/390 (22, big-endian ELF32 and
    // ELF64 headers aside, the class picks the 31- or 64-bit spec) and
    // Alpha's 0x9026. The bytes are x86 read as another CPU, nonsense
    // instructions, yet every one keeps its bytes.
    for (name, machine, arch) in [
        ("sqrt-gcc13-O0", 0x9026u16, "alpha"),
        ("sqrt-gcc13-O0", 41, "alpha"),
        ("sqrt-gcc13-O0", 22, "s390"),
        ("sqrt-gcc13-O0-m32", 22, "s390"),
    ] {
        let mut bytes = fixture(name);
        bytes[18..20].copy_from_slice(&machine.to_le_bytes());
        let elf = Elf64File::parse(&bytes).expect("parse ELF");
        let text = decompile_to_text(&elf).expect("decompile");
        assert!(
            text.contains(&format!("arch: \"{arch}\"")),
            "{name} {machine}"
        );
        assert!(text.contains("@asm("), "{name} {machine}");
        let ast = parse(&text).unwrap_or_else(|e| panic!("parse: {e}"));
        let rebuilt = lower_to_elf(&ast).unwrap_or_else(|e| panic!("lower: {e}"));
        assert!(
            rebuilt == bytes,
            "{name} {machine}: differs after round-trip"
        );
    }
}
