//! Inputs of architectures without a decoder still round-trip byte for
//! byte: ELF keeps its structure with code as `@raw`, and unrecognised
//! headerless bytes become an opaque raw image.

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

/// `bytes` with its ELF `e_machine` (offset 18, little-endian) replaced.
fn with_machine(mut bytes: Vec<u8>, machine: u16) -> Vec<u8> {
    bytes[18..20].copy_from_slice(&machine.to_le_bytes());
    bytes
}

fn elf_round_trip(bytes: &[u8]) -> String {
    let elf = Elf64File::parse(bytes).expect("parse ELF");
    let text = decompile_to_text(&elf).expect("decompile");
    let ast = parse(&text).unwrap_or_else(|e| panic!("parse: {e}"));
    let rebuilt = lower_to_elf(&ast).unwrap_or_else(|e| panic!("lower: {e}"));
    assert!(rebuilt == bytes, "differs after round-trip");
    text
}

#[test]
fn elf_of_an_undecoded_architecture() {
    // Real ELF64 and ELF32 layouts, relabelled as CPUs with no
    // hand-written decoder. x86 code read as ARM or MIPS is nonsense,
    // but each instruction keeps its bytes, so it still round-trips.
    for (name, machine, arch, sleigh) in [
        ("sqrt-gcc13-O0", 75, "vax", false),
        ("sqrt-gcc13-O0-m32", 40, "arm", true),
        ("loops-gcc14-O0-m32", 8, "mips", true),
        // EM_XC16X: univdreams' own C166 spec.
        ("loops-gcc14-O0-m32", 166, "c166", true),
        // EM_ARC_COMPACT and EM_ARC_COMPACT2.
        ("loops-gcc14-O0-m32", 93, "arc_compact", true),
        ("sqrt-gcc13-O0-m32", 195, "arc_compact2", true),
    ] {
        let text = elf_round_trip(&with_machine(fixture(name), machine));
        assert!(text.contains(&format!("arch: \"{arch}\"")), "{name}");
        let disassembled = cfg!(feature = "sleigh") && sleigh;
        assert_eq!(text.contains("@asm("), disassembled, "{name}");
    }
}

#[test]
fn elf_of_an_unnumbered_architecture() {
    let text = elf_round_trip(&with_machine(fixture("sqrt-gcc13-O0"), 0x7ffe));
    assert!(text.contains("arch: \"unknown\""));
}

#[test]
fn headerless_bytes() {
    // Larger than one @raw block, with a short last block.
    let bytes: Vec<u8> = (0..10_000u32)
        .map(|i| (i * 7 + i / 13).to_le_bytes()[0])
        .collect();
    for (arch, load) in [("unknown", 0), ("vax", 0x8000_0000)] {
        let text = decompile_raw_opaque_to_text(&bytes, arch, load);
        let ast = parse(&text).unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(lower_to_raw(&ast).expect("lower"), bytes, "{arch}");
    }
    let text = decompile_raw_opaque_to_text(&[], "unknown", 0);
    assert_eq!(
        lower_to_raw(&parse(&text).unwrap()).unwrap(),
        Vec::<u8>::new()
    );
}

#[test]
fn headerless_code_of_univdreams_specs() {
    // Arbitrary bytes read as C166, M32R or ARC code (and under the CLI's
    // other names for them): every instruction keeps its bytes, and the
    // module's arch name finds a codec when compiling back.
    let bytes: Vec<u8> = (0..3_000u32)
        .map(|i| (i * 7 + i / 13).to_le_bytes()[0])
        .collect();
    for arch in [
        "c166", "st10", "xc16x", "m32r", "m32rx", "arc", "arc700", "arcv2", "archs",
    ] {
        let text = decompile_raw_opaque_to_text(&bytes, arch, 0x1_0000);
        assert_eq!(text.contains("@asm("), cfg!(feature = "sleigh"), "{arch}");
        let ast = parse(&text).unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(lower_to_raw(&ast).expect("lower"), bytes, "{arch}");
    }
}

#[test]
fn headerless_code_of_a_detected_cpu() {
    // Each fixture is the `.text` of `testdata/cpu-detect/fw.c` built
    // for the CPU it's named after; the guess disassembles it, and the
    // listing compiles back.
    for arch in ["thumb", "arm", "aarch64", "mipsel", "ppc", "x86", "hexagon"] {
        let bytes = fixture(&format!("cpu-detect/{arch}.bin"));
        let guess = univdreams::analysis::cpu_detect::detect_cpu(&bytes)
            .unwrap_or_else(|| panic!("{arch}: no guess"));
        assert_eq!(guess.cpu.arch, arch);
        let text = decompile_raw_opaque_to_text(&bytes, guess.cpu.arch, 0x1000);
        assert!(text.contains(&format!("arch: \"{arch}\"")), "{text}");
        // x86 and AArch64 through the hand-written decoders, the rest
        // with SLEIGH.
        if cfg!(feature = "sleigh") || matches!(arch, "x86" | "aarch64") {
            assert!(text.contains("@asm("), "{arch}: not disassembled");
        }
        let ast = parse(&text).unwrap_or_else(|e| panic!("{arch}: parse: {e}"));
        assert_eq!(lower_to_raw(&ast).expect("lower"), bytes, "{arch}");
    }
}

#[test]
fn elf_without_section_headers() {
    // An ELF32 relabelled as ARM, its section header table dropped
    // (e_shoff, e_shnum, e_shstrndx zeroed): the executable segment's
    // bytes become a `@section` block the padding entry names.
    let mut bytes = with_machine(fixture("sqrt-gcc13-O0-m32"), 40);
    bytes[32..36].fill(0);
    bytes[48..52].fill(0);
    let text = elf_round_trip(&bytes);
    assert!(text.contains("section: \"segment"), "{text}");
    assert!(text.contains("@section(\"segment"), "{text}");
    assert_eq!(text.contains("@asm("), cfg!(feature = "sleigh"));
}

#[test]
fn x86_elf_without_section_headers() {
    // x86-64 and i386 ELF, their section header tables dropped: the
    // executable segment is disassembled with the x86 decoder, split
    // into functions at the entry point and call targets.
    for (name, shoff, shnum) in [
        ("sqrt-gcc13-O0", 40..48, 60..64),
        ("sqrt-gcc13-O0-m32", 32..36, 48..52),
    ] {
        let mut bytes = fixture(name);
        bytes[shoff].fill(0);
        bytes[shnum].fill(0);
        let text = elf_round_trip(&bytes);
        assert!(text.contains("@section(\"segment"), "{name}: {text}");
        assert!(text.contains("fn _start()"), "{name}: {text}");
        assert!(text.contains("@asm(\"call sub_"), "{name}: {text}");
    }
}

#[test]
fn pe_of_an_undecoded_architecture() {
    // A PE relabelled as Windows CE ARM (machine 0x1c0): its code
    // section disassembles with SLEIGH, each instruction pinned.
    let mut bytes = fixture("sqrt-mingw15-O0.exe");
    let lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    bytes[lfanew + 4..lfanew + 6].copy_from_slice(&0x01c0u16.to_le_bytes());
    let pe = univdreams::format::pe::PeFile::parse(&bytes).expect("parse PE");
    let verified = univdreams::translate::decompile::decompile_pe_verified(&pe);
    assert!(verified.opaque.is_none(), "{:?}", verified.opaque);
    let text = univdreams::ast::emit(&verified.ast);
    assert!(text.contains("arch: \"arm\""));
    assert_eq!(text.contains("@asm("), cfg!(feature = "sleigh"));
    let ast = parse(&text).unwrap_or_else(|e| panic!("parse: {e}"));
    let rebuilt = univdreams::translate::compile::lower_to_pe(&ast).expect("lower");
    assert!(rebuilt == bytes, "differs after round-trip");
}
