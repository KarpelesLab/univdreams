//! `decompile_verified` compiles its output back before handing it out:
//! a function whose source wouldn't rebuild its bytes is kept as `@raw`.

use std::path::PathBuf;

use univdreams::format::elf::Elf64File;
use univdreams::translate::compile::{lower_to_elf, parse};
use univdreams::translate::decompile::{Verified, decompile_verified};

fn fixture(name: &str) -> Vec<u8> {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "testdata", name]
        .iter()
        .collect();
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn verified(bytes: &[u8]) -> Verified {
    let elf = Elf64File::parse(bytes).expect("parse ELF");
    let verified = decompile_verified(&elf, bytes).expect("decompile");
    let text = univdreams::ast::emit(&verified.ast);
    let rebuilt = lower_to_elf(&parse(&text).expect("parse")).expect("lower");
    assert!(rebuilt == bytes, "differs after round-trip");
    verified
}

#[test]
fn fixtures_decompile_whole() {
    for name in [
        "hello-gcc13-O0",
        "loops-gcc14-O0",
        "loops-gcc14-O0-m32",
        "sqrt-gcc13-O0",
        "sqrt-gcc13-O0-m32",
        "sqrt-gcc14-O2",
        "switch-gcc14-O0",
        "sqrt-gcc14-O0-aarch64",
    ] {
        let v = verified(&fixture(name));
        assert!(v.opaque.is_none(), "{name}: {:?}", v.opaque);
        assert!(v.raw_functions.is_empty(), "{name}: {:?}", v.raw_functions);
    }
}

#[test]
fn undecodable_function_is_kept_as_bytes() {
    // `test_sqrt` starts at 0x1189; 0x06 isn't an x86-64 instruction.
    let mut bytes = fixture("sqrt-gcc13-O0");
    bytes[0x1189] = 0x06;
    let v = verified(&bytes);
    assert!(v.opaque.is_none(), "{:?}", v.opaque);
    let text = univdreams::ast::emit(&v.ast);
    assert!(
        text.contains("`test_sqrt` at 0x1189 kept as bytes"),
        "{text}"
    );
    assert!(text.contains("fn do_fac("), "other functions still decode");
}

#[test]
fn object_with_same_named_sections() {
    // g++ -O0 of two template instantiations: two COMDAT `.group`
    // sections, both named `.group`.
    let v = verified(&fixture("comdat-groups-gcc-O0.o"));
    assert!(v.opaque.is_none(), "{:?}", v.opaque);
}

/// `gcc -O1 -fno-inline -ffunction-sections -c` (and `-m32`) of
///
/// ```c
/// static int twice(int x) { return x * 2; }
/// int add(int a, int b) { return twice(a) + b; }
/// int greet(const char *who) { printf("hi %s\n", who); return add(1, 2); }
/// void fail(int code) { if (code) exit(code); abort(); }
/// int last(int x) { return add(x, x); }
/// ```
///
/// One `.text.<name>` section per function, all at address 0.
#[test]
fn object_with_a_section_per_function() {
    for name in [
        "function-sections-gcc-O1.o",
        "function-sections-gcc-O1-m32.o",
    ] {
        let v = verified(&fixture(name));
        assert!(v.opaque.is_none(), "{name}: {:?}", v.opaque);
        assert!(v.raw_functions.is_empty(), "{name}: {:?}", v.raw_functions);
        let text = univdreams::ast::emit(&v.ast);
        for f in ["twice", "add", "greet", "fail", "last"] {
            assert!(
                text.contains(&format!("fn {f}(")),
                "{name}: no `{f}`\n{text}"
            );
        }
        // Calls are named by their relocation, not by the placeholder
        // displacement: `abort`'s placeholder points at `last`.
        assert!(text.contains("printf("), "{name}\n{text}");
        assert!(text.contains("abort()"), "{name}\n{text}");
        assert!(text.contains("twice()"), "{name}\n{text}");
    }
}

/// `clang --target=aarch64-linux-gnu -O1 -fno-inline -ffunction-sections
/// -c` of
///
/// ```c
/// void ext(int);
/// void stop(void) __attribute__((noreturn));
/// static int twice(int x) { return x * 2; }
/// int add(int a, int b) { return twice(a) + b; }
/// void fail(int code) { ext(code); stop(); }
/// int last(int x) { return add(x, x); }
/// ```
#[test]
fn aarch64_object_branches_are_named_by_relocation() {
    let v = verified(&fixture("function-sections-clang-O1-aarch64.o"));
    assert!(v.opaque.is_none(), "{:?}", v.opaque);
    assert!(v.raw_functions.is_empty(), "{:?}", v.raw_functions);
    let text = univdreams::ast::emit(&v.ast);
    for f in ["twice", "add", "fail", "last"] {
        assert!(text.contains(&format!("fn {f}(")), "no `{f}`\n{text}");
    }
    // `bl` / `b` encode offset 0 until linked: the relocation names
    // the callee (`.text.twice` is a section symbol).
    for callee in ["twice", "ext", "stop", "add"] {
        assert!(
            text.contains(&format!("// -> {callee}\n")),
            "{callee}\n{text}"
        );
    }
}

#[cfg(feature = "sleigh")]
#[test]
fn arm_mapping_symbols_pick_thumb_arm_and_data() {
    // arm-none-eabi-gcc -O1: a Thumb function, an ARM one and a
    // literal pool, told apart by `$t`, `$a` and `$d`.
    let v = verified(&fixture("arm-thumb-interwork-gcc-O1.o"));
    assert!(v.opaque.is_none(), "{:?}", v.opaque);
    let text = univdreams::ast::emit(&v.ast);
    // Thumb `bx lr`, ARM `bx lr`, and the pool kept as data.
    assert!(text.contains("@asm(\"bx lr\", [0x70, 0x47])"), "{text}");
    assert!(
        text.contains("@asm(\"bx lr\", [0x1e, 0xff, 0x2f, 0xe1])"),
        "{text}"
    );
    assert!(
        text.contains("@asm(\".byte 0x68, 0x03, 0x9d, 0x36\""),
        "{text}"
    );
    // One function per symbol.
    for name in ["fn thumb_add()", "fn arm_mul()", "fn table()"] {
        assert!(text.contains(name), "{name}\n{text}");
    }
}

#[cfg(feature = "sleigh")]
#[test]
fn stripped_sleigh_code_splits_at_entry_and_call_targets() {
    // arm-none-eabi-gcc -O1 -marm, linked and stripped (source next to
    // it): `start` calls `other`, which calls `helper` twice.
    let v = verified(&fixture("arm-calls-stripped-gcc-O1"));
    assert!(v.opaque.is_none(), "{:?}", v.opaque);
    let text = univdreams::ast::emit(&v.ast);
    for want in [
        "fn sub_8000()",
        "fn sub_800c()",
        "fn _start()",
        "@asm(\"bl sub_8000\", [0xf9, 0xff, 0xff, 0xeb])",
        "@asm(\"bl sub_800c\", [0xf1, 0xff, 0xff, 0xeb])",
    ] {
        assert!(text.contains(want), "{want}\n{text}");
    }
    assert!(!text.contains("fn code_"), "{text}");
}

#[test]
fn pe_fixtures_decompile_whole() {
    for name in [
        "loops-mingw15-O0-i386.exe",
        "loops-mingw15-O0-x64.exe",
        "sqrt-mingw15-O0-x64.exe",
        "sqrt-mingw15-O0.exe",
    ] {
        let bytes = fixture(name);
        let pe = univdreams::format::pe::PeFile::parse(&bytes).expect("parse PE");
        let v = univdreams::translate::decompile::decompile_pe_verified(&pe);
        assert!(v.opaque.is_none(), "{name}: {:?}", v.opaque);
        let text = univdreams::ast::emit(&v.ast);
        let rebuilt = univdreams::translate::compile::lower_to_pe(&parse(&text).expect("parse"))
            .expect("lower");
        assert!(rebuilt == bytes, "{name}: differs after round-trip");
        assert!(text.contains("fn "), "{name}: no function lifted");
    }
}

#[test]
fn pe_optional_header_sized_for_pe32_plus_but_marked_pe32() {
    // Like an IA-64 EFI loader: a 240-byte optional header laid out as
    // PE32+ but with the PE32 magic. The bytes past the PE32 layout,
    // which no structured field holds, are kept as `@raw`.
    let mut bytes = fixture("loops-mingw15-O0-x64.exe");
    let lfanew = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    bytes[lfanew + 24..lfanew + 26].copy_from_slice(&0x10bu16.to_le_bytes());
    let pe = univdreams::format::pe::PeFile::parse(&bytes).expect("parse PE");
    let v = univdreams::translate::decompile::decompile_pe_verified(&pe);
    assert!(v.opaque.is_none(), "{:?}", v.opaque);
    let text = univdreams::ast::emit(&v.ast);
    let rebuilt =
        univdreams::translate::compile::lower_to_pe(&parse(&text).expect("parse")).expect("lower");
    assert!(rebuilt == bytes, "differs after round-trip");
}

#[test]
fn pe_call_wrapping_around_the_address_space_compiles_back() {
    // The entry point's first instruction patched to a `call rel32`
    // whose target wraps around the 32-bit address space. Its function
    // used to be kept as bytes, the codec unable to encode that call
    // back; now it lifts and compiles back.
    let mut bytes = fixture("sqrt-mingw15-O0.exe");
    let pe = univdreams::format::pe::PeFile::parse(&bytes).expect("parse PE");
    let entry = pe
        .rva_to_file_offset(pe.address_of_entry_point)
        .expect("entry offset");
    bytes[entry..entry + 5].copy_from_slice(&[0xe8, 0x00, 0x00, 0x00, 0x80]);
    let pe = univdreams::format::pe::PeFile::parse(&bytes).expect("parse PE");
    let v = univdreams::translate::decompile::decompile_pe_verified(&pe);
    assert!(v.opaque.is_none(), "{:?}", v.opaque);
    assert!(v.raw_functions.is_empty(), "{:?}", v.raw_functions);
    let text = univdreams::ast::emit(&v.ast);
    let rebuilt =
        univdreams::translate::compile::lower_to_pe(&parse(&text).expect("parse")).expect("lower");
    assert!(rebuilt == bytes, "differs after round-trip");
}
