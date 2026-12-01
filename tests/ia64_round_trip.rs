//! IA-64 (Itanium) code disassembles one 16-byte bundle per `@asm`,
//! its bytes pinned, and compiles back byte for byte.

use std::path::PathBuf;

use univdreams::format::elf::Elf64File;
use univdreams::translate::compile::{lower_to_elf, lower_to_raw, parse};
use univdreams::translate::decompile::{decompile_raw_opaque_to_text, decompile_to_text};

#[test]
fn bundles_from_glibc() {
    // `_init` and a PLT entry of an IA-64 glibc program, then a bundle
    // of a reserved template, which stays bytes. Loaded off a bundle
    // boundary by 8: the first 8 bytes are bytes too.
    let mut code = vec![0u8; 8];
    code.extend_from_slice(&[
        0x00, 0x10, 0x0d, 0x06, 0x80, 0x05, 0x00, 0x02, 0x30, 0x00, 0x42, 0x20, 0x04, 0x00, 0xc4,
        0x00, 0x01, 0x60, 0xc0, 0x19, 0x3f, 0x23, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x0b, 0x10, 0x00, 0x1c, 0x00, 0x21, 0xe0, 0x40, 0xf9, 0xf5, 0x4f, 0x00, 0x00,
        0x00, 0x04, 0x00, 0x11, 0x78, 0x04, 0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0xc0, 0xff, 0xff, 0x48, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    let load = 0x4ef8;
    let text = decompile_raw_opaque_to_text(&code, "ia64", load);
    for want in [
        "\"{ .mii alloc r34=ar.pfs,3,3,0; mov r32=r12; mov r33=b0 }\"",
        "\"{ .mii adds r12=-16,r12; nop.i 0x0; nop.i 0x0 ;; }\"",
        "\"{ .mmi mov r2=r14 ;; addl r14=-728,r2; nop.i 0x0 ;; }\"",
        "\"{ .mib mov r15=1; nop.i 0x0; br.few 0x4ef0 ;; }\"",
        "\".byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00\"",
        "\".byte 0x06, 0x00",
    ] {
        assert!(text.contains(want), "{want} in {text}");
    }
    let ast = parse(&text).unwrap_or_else(|e| panic!("parse: {e}"));
    assert_eq!(lower_to_raw(&ast).expect("lower"), code);
}

#[test]
fn elf_machine_50_disassembles() {
    // A real ELF64 layout relabelled IA-64: its x86 code read as
    // bundles is nonsense, yet every bundle keeps its bytes.
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "testdata", "sqrt-gcc13-O0"]
        .iter()
        .collect();
    let mut bytes = std::fs::read(&path).expect("fixture");
    bytes[18..20].copy_from_slice(&50u16.to_le_bytes());
    let elf = Elf64File::parse(&bytes).expect("parse ELF");
    let text = decompile_to_text(&elf).expect("decompile");
    assert!(text.contains("arch: \"ia64\""));
    assert!(text.contains("@asm(\"{ ."), "no bundles");
    let ast = parse(&text).unwrap_or_else(|e| panic!("parse: {e}"));
    let rebuilt = lower_to_elf(&ast).unwrap_or_else(|e| panic!("lower: {e}"));
    assert!(rebuilt == bytes, "differs after round-trip");
}
