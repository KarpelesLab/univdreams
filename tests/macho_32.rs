//! Little-endian i386 and big-endian PowerPC, on their own and as
//! slices of a universal binary. Build the bytes independently of the
//! codecs so a symmetric layout/byte-order mistake cannot go unnoticed.

use univdreams::ast::{Item, emit};
use univdreams::format::macho::{FatArch, MachoFile, encode_fat_header, is_macho32};
use univdreams::translate::compile::{lower_any, parse};
use univdreams::translate::decompile::{decompile_container, decompile_macho_verified};

fn image(ppc: bool) -> Vec<u8> {
    let word = |v: u32| {
        if ppc {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        }
    };
    let words = |v: &[u32]| v.iter().copied().flat_map(word).collect::<Vec<_>>();
    let mut file = words(&[0xfeed_face, if ppc { 18 } else { 7 }, 0, 2, 4, 308, 1]);
    // LC_SEGMENT with a text section and two 8-byte import stubs.
    file.extend(words(&[1, 192]));
    file.extend_from_slice(b"__TEXT");
    file.resize(52, 0);
    file.extend(words(&[0x1000, 0x1000, 0x180, 24, 7, 5, 2, 0]));
    for (name, fields) in [
        ("__text", [0x1000, 8, 0x180, 2, 0, 0, 0x8000_0400, 0, 0]),
        ("__stubs", [0x1008, 16, 0x188, 2, 0, 0, 8, 1, 8]),
    ] {
        let pos = file.len();
        file.extend(name.as_bytes());
        file.resize(pos + 16, 0);
        file.extend(b"__TEXT");
        file.resize(pos + 32, 0);
        file.extend(words(&fields));
    }
    // LC_SYMTAB, LC_DYSYMTAB and an opaque command.
    file.extend(words(&[2, 24, 0x198, 3, 0x1bc, 19]));
    file.extend(words(&[
        11, 80, 0, 0, 0, 1, 1, 2, 0, 0, 0, 0, 0, 0, 0x1d0, 3, 0, 0, 0, 0,
    ]));
    file.extend(words(&[0x1234, 12, 0x1234_5678]));
    assert_eq!(file.len(), 28 + 308);
    file.resize(0x180, 0);
    if ppc {
        // bl _puts, blr, followed by two nop/blr stubs.
        file.extend(words(&[
            0x4800_0009,
            0x4e80_0020,
            0x6000_0000,
            0x4e80_0020,
            0x6000_0000,
            0x4e80_0020,
        ]));
    } else {
        file.extend([0xe8, 3, 0, 0, 0, 0xc3, 0x90, 0x90]);
        file.extend([0xc3; 16]);
    }
    for (strx, kind, sect, value) in [(1, 15, 1, 0x1000), (7, 1, 0, 0), (13, 1, 0, 0)] {
        file.extend(word(strx));
        file.extend([kind, sect]);
        file.extend(if ppc {
            0x1234_u16.to_be_bytes()
        } else {
            0x1234_u16.to_le_bytes()
        });
        file.extend(word(value));
    }
    file.extend_from_slice(b"\0_main\0_puts\0_exit\0\0");
    // Skip the leading LOCAL slot. The second stub isn't called.
    file.extend(words(&[0x8000_0000, 1, 2]));
    file
}

#[test]
fn macho_32_source_and_imports() {
    for ppc in [false, true] {
        let bytes = image(ppc);
        assert!(is_macho32(&bytes));
        let file = MachoFile::parse(&bytes).unwrap();
        assert_eq!(file.write_to_vec(), bytes);
        let segments = file.segments();
        assert_eq!(segments[0].sections[1].name(), "__stubs");
        assert_eq!(segments[0].sections[1].addr, 0x1008);
        assert_eq!(segments[0].sections[1].reserved2, 8);
        let verified = decompile_macho_verified(&file);
        assert!(verified.opaque.is_none());
        assert!(verified.raw_functions.is_empty());
        let text = emit(&verified.ast);
        assert!(
            text.contains(if ppc {
                "arch: \"ppc\""
            } else {
                "arch: \"i386\""
            }),
            "{text}"
        );
        assert!(text.contains(if ppc {
            "endian: \"big\""
        } else {
            "endian: \"little\""
        }));
        assert!(text.contains("desc=0x1234"));
        assert!(text.contains("segment: {") && text.contains("dysymtab: {"));
        assert!(!text.contains("reserved3"));
        if !ppc || cfg!(feature = "sleigh") {
            let functions = verified
                .ast
                .items
                .iter()
                .filter_map(|i| match i {
                    Item::Function(f) => Some((f.addr.unwrap(), f.name.as_str())),
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(
                functions,
                [(0x180, "_main"), (0x188, "_puts"), (0x190, "_exit")],
                "{text}"
            );
            assert!(
                text.contains(if ppc { "bl _puts" } else { "call _puts" }),
                "{text}"
            );
        }
        assert_eq!(lower_any(&parse(&text).unwrap()).unwrap(), bytes);
    }
}

#[test]
fn fat_macho_with_both_32_bit_byte_orders() {
    let slices = [image(false), image(true)];
    let desc = |i: usize, cputype, offset| FatArch {
        cputype,
        cpusubtype: 0,
        offset,
        size: slices[i].len() as u64,
        align: 12,
        reserved: 0,
    };
    let mut file = encode_fat_header(false, &[desc(0, 7, 4096), desc(1, 18, 8192)]).unwrap();
    file.resize(4096, 0);
    file.extend(&slices[0]);
    file.resize(8192, 0);
    file.extend(&slices[1]);
    let ast = decompile_container(&file, None).unwrap();
    let text = emit(&ast);
    assert_eq!(text.matches("format: \"macho\"").count(), 2, "{text}");
    assert_eq!(lower_any(&parse(&text).unwrap()).unwrap(), file);
}
