//! Firmware containers (Intel HEX, S-records, TI-TXT, gzip) decompile
//! to their structure plus the payload, and compile back byte for byte.

use univdreams::ast::{Item, UdFile, Value};
use univdreams::translate::compile::{lower_any, parse};
use univdreams::translate::decompile::decompile_container;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// Decompile `bytes` as a container of `format`, print, parse, lower.
fn round_trip(bytes: &[u8], format: &str, arch: Option<&str>) -> UdFile {
    let ast = decompile_container(bytes, arch).expect("recognised as a container");
    let text = univdreams::ast::emit(&ast);
    assert!(text.contains(&format!("format: \"{format}\"")), "{text}");
    let parsed = parse(&text).unwrap();
    assert_eq!(parsed, ast);
    assert_eq!(lower_any(&parsed).unwrap(), bytes);
    ast
}

fn section<'a>(ast: &'a UdFile, name: &str) -> &'a [Item] {
    ast.items
        .iter()
        .find_map(|i| match i {
            Item::Section { name: n, items, .. } if n == name => Some(items.as_slice()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no section {name}"))
}

#[test]
fn intel_hex_keeps_case_checksums_and_line_endings() {
    let bytes = fixture("wozmon-apple1.hex");
    let ast = round_trip(&bytes, "ihex", None);
    let text = univdreams::ast::emit(&ast);
    assert!(text.contains("case: \"lower\""), "{text}");
    assert!(text.contains("checksum: 0x0"), "{text}");
    assert!(text.contains("trailer: [0x1a]"), "{text}");
    // The payload is the ROM, at its load address.
    assert!(matches!(
        section(&ast, "segment_0").first(),
        Some(Item::Raw { addr: 0xFF00, .. })
    ));
}

#[test]
fn intel_hex_payload_disassembles_with_arch() {
    let bytes = fixture("wozmon-apple1.hex");
    let ast = round_trip(&bytes, "ihex", Some("8051"));
    assert!(
        section(&ast, "segment_0")
            .iter()
            .any(|i| matches!(i, Item::Function(_)))
    );
}

#[test]
fn srec_round_trips() {
    round_trip(&fixture("wozmon-apple1.s19"), "srec", None);
}

#[test]
fn ti_txt_round_trips() {
    let ast = round_trip(&fixture("wozmon-apple1.txt"), "titxt", None);
    let text = univdreams::ast::emit(&ast);
    assert!(text.contains("line_tail: \" \""), "{text}");
}

#[test]
fn gzip_payload_is_decompiled_as_elf() {
    let ast = round_trip(&fixture("hello-gcc13-O0.gz"), "gzip", None);
    let text = univdreams::ast::emit(&ast);
    assert!(text.contains("name: \"hello-gcc13-O0\""), "{text}");
    // The payload part is the ELF, decompiled as such.
    let Some(Value::Block(build)) = ast
        .module
        .fields
        .iter()
        .find(|f| f.name == "build")
        .map(|f| &f.value)
    else {
        panic!("no build block");
    };
    let parts = build.iter().find(|f| f.name == "parts").unwrap();
    let Value::Block(parts) = &parts.value else {
        panic!()
    };
    let payload = parts.iter().find(|f| f.name == "payload").unwrap();
    let Value::Block(payload) = &payload.value else {
        panic!()
    };
    assert!(
        payload
            .iter()
            .any(|f| f.name == "format" && f.value == Value::String("elf".into()))
    );
}

/// An edited payload no longer matches the kept deflate stream: it is
/// stored instead, with a fresh CRC and size.
#[test]
fn gzip_edited_payload_is_stored() {
    use univdreams::format::gzip;
    let woz = fixture("wozmon-apple1.bin");
    let mut gz = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3];
    gz.extend(gzip::deflate_stored(&woz));
    gz.extend(gzip::crc32(&woz).to_le_bytes());
    gz.extend(u32::try_from(woz.len()).unwrap().to_le_bytes());
    let mut ast = round_trip(&gz, "gzip", None);
    let Some(Item::Section { items, .. }) = ast.items.first_mut() else {
        panic!("no payload section");
    };
    let Some(Item::Raw { bytes, .. }) = items.first_mut() else {
        panic!("payload isn't bytes");
    };
    bytes[0] ^= 0xFF;
    let out = lower_any(&ast).unwrap();
    let edited = gzip::GzipFile::parse(&out).unwrap();
    assert_eq!(edited.payload[0], woz[0] ^ 0xFF);
    assert_eq!(edited.payload[1..], woz[1..]);
    assert_eq!(edited.crc32, gzip::crc32(&edited.payload));
}

#[test]
fn plain_text_is_not_a_container() {
    assert!(decompile_container(b"Some text\nthat isn't hex\n", None).is_none());
    assert!(decompile_container(b"@@@", None).is_none());
}

#[test]
fn device_tree_decodes_nodes_and_properties() {
    let ast = round_trip(&fixture("tiny.dtb"), "dtb", None);
    let text = univdreams::ast::emit(&ast);
    for want in [
        "node: \"memory@80000000\"",
        "str: [\"ud,test\", \"ud,generic\"]",
        "cells: [0x80000000, 0x1000000]",
        "bytes: [0x1, 0x2, 0x3]",
        "nop: 0x1",
        "rsvmap: [[0x80000000, 0x10000]]",
        "totalsize:",
    ] {
        assert!(text.contains(want), "{want} missing:\n{text}");
    }
}

/// uImage → gzip → ARM code: the CPU from the uImage header reaches
/// the decompressed payload, at the image's load address.
#[test]
fn uimage_gzip_payload_disassembles() {
    let ast = round_trip(&fixture("arm-loop.uimg"), "uimage", None);
    let text = univdreams::ast::emit(&ast);
    assert!(text.contains("arch: \"arm\""), "{text}");
    assert!(text.contains("format: \"gzip\""), "{text}");
    assert!(text.contains("@section(\"payload\", 0x80008000)"), "{text}");
    assert!(text.contains("@asm(\"mov r0,#0x0\""), "{text}");
}
