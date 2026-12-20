//! Firmware containers (Intel HEX, S-records, TI-TXT, gzip) decompile
//! to their structure plus the payload, and compile back byte for byte.

use std::fmt::Write as _;

use univdreams::ast::{Item, UdFile, Value};
use univdreams::translate::compile::{lower_any, parse};
use univdreams::translate::decompile::{container::looks_like_container, decompile_container};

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
fn intel_hex_payload_disassembles_as_the_cpu_it_looks_like() {
    // Thumb code in Intel HEX, which names no CPU.
    let code = fixture("cpu-detect/thumb.bin");
    let mut hex = String::new();
    for (i, chunk) in code.chunks(16).enumerate() {
        let addr = u16::try_from(i * 16).unwrap();
        let mut record = vec![u8::try_from(chunk.len()).unwrap()];
        record.extend(addr.to_be_bytes());
        record.push(0);
        record.extend(chunk);
        let sum = record.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        record.push(sum.wrapping_neg());
        hex.push(':');
        for b in record {
            write!(hex, "{b:02X}").unwrap();
        }
        hex.push('\n');
    }
    hex.push_str(":00000001FF\n");
    let ast = round_trip(hex.as_bytes(), "ihex", None);
    if cfg!(feature = "sleigh") {
        assert!(
            section(&ast, "segment_0")
                .iter()
                .any(|i| matches!(i, Item::Function(_)))
        );
    }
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
fn cyacd_rebuilds_flash_rows_without_conflating_arrays() {
    use univdreams::format::cyacd::CyacdFile;

    // Consecutive rows with different formatting and one bad checksum,
    // then a different array and a repeated write to the original row.
    let bytes = b"0A71119A0201\r\n:01010200030102A650\n:01010300030102a600\r\n:02010200030102A64F\n:01010200030102A650";
    assert!(looks_like_container(bytes));
    let mut ast = round_trip(bytes, "cyacd", None);
    assert_eq!(ast.items.len(), 3);
    let text = univdreams::ast::emit(&ast);
    assert!(text.contains("silicon_id: 0xa71119a"), "{text}");
    assert!(text.contains("checksum: 0x0"), "{text}");
    let Some(Item::Section { items, .. }) = ast.items.first_mut() else {
        panic!()
    };
    let Some(Item::Raw {
        bytes: payload,
        addr: 0x306,
    }) = items.first_mut()
    else {
        panic!()
    };
    assert_eq!(payload.len(), 6);
    payload[0] += 1;
    payload[3] += 1;
    let output = lower_any(&ast).unwrap();
    let f = CyacdFile::parse(&output).unwrap();
    assert_eq!(f.rows[0].checksum, 0x4f);
    assert_eq!(f.rows[1].checksum, 0);
    assert_eq!(f.rows[2].array, 2);
    assert_eq!(f.rows[2].data[0], 1);
    assert_eq!(f.rows[3].data[0], 1);
    assert_eq!(f.rows[3].eol, "");
}

#[test]
fn cyacd_rejects_partial_rows_and_invalid_overrides() {
    let bytes = b"0A71119A0200\n:01010200030102A600";
    let ast = round_trip(bytes, "cyacd", None);
    let text = univdreams::ast::emit(&ast);
    for (key, value) in [
        ("len: 0x3", "len: 0x0"),
        ("len: 0x3", "len: 0x2"),
        ("index: 0x0", "index: 0x1"),
    ] {
        let bad = parse(&text.replace(key, value)).unwrap();
        assert!(lower_any(&bad).is_err(), "{text}");
    }
    assert!(decompile_container(&bytes[..bytes.len() - 1], None).is_none());
}

#[test]
fn gzip_payload_is_decompiled_as_elf() {
    let ast = round_trip(&fixture("hello-gcc13-O0.gz"), "gzip", None);
    let text = univdreams::ast::emit(&ast);
    assert!(text.contains("name: \"hello-gcc13-O0\""), "{text}");
    // `gzip -9` made it: re-deflated, no stream kept.
    assert!(text.contains("deflate: \"gzip\""), "{text}");
    assert!(!text.contains("@section(\"deflate\""), "{text}");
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

/// Records that write an address twice: each run names its segment.
#[test]
fn srec_overlapping_records_name_their_segment() {
    let text = b"S1060000AABBCCCF\r\nS1060010DDEEFF2F\r\nS1050001112264\r\nS9030000FC\r\n";
    let ast = round_trip(text, "srec", None);
    let out = univdreams::ast::emit(&ast);
    assert!(out.contains("part: \"segment_2\""), "{out}");
}

/// A Qualcomm MBN: header words, the code at its load address (as ARM
/// under `--arch arm`), signature and certificates kept as bytes.
#[test]
fn mbn_code_is_a_payload() {
    let code = [0x00, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1];
    let mut bytes = Vec::new();
    for w in [0x15u32, 3, 0, 0x8000, 12, 8, 0x8008, 4, 0x800C, 0] {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    bytes.extend_from_slice(&code);
    bytes.extend_from_slice(&[0x5A; 4]);
    let ast = round_trip(&bytes, "mbn", Some("arm"));
    let out = univdreams::ast::emit(&ast);
    assert!(out.contains("@section(\"code\", 0x8000)"), "{out}");
    assert!(out.contains("bx lr"), "{out}");
}

/// A tar header for `name` holding `size` bytes, as GNU tar writes it.
fn tar_header(name: &str, size: usize) -> Vec<u8> {
    use univdreams::format::tar;
    let mut h = [0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    h[100..108].copy_from_slice(b"0000644\0");
    h[124..136].copy_from_slice(&tar::size_field(size as u64).unwrap());
    h[136..148].copy_from_slice(b"14571326450\0");
    h[156] = b'0';
    h[257..265].copy_from_slice(b"ustar  \0");
    h[265..269].copy_from_slice(b"root");
    let sum = tar::checksum(&h);
    h[148..156].copy_from_slice(&tar::checksum_field(sum));
    h.to_vec()
}

/// A `.deb`: an `ar` archive whose members are text and a gzipped tar
/// holding an ELF.
#[test]
fn deb_members_are_decompiled() {
    let elf = fixture("hello-gcc13-O0.gz");
    let elf = univdreams::format::gzip::GzipFile::parse(&elf)
        .unwrap()
        .payload;
    let mut tar = tar_header("./usr/bin/hello", elf.len());
    tar.extend_from_slice(&elf);
    tar.resize(tar.len().next_multiple_of(512), 0);
    tar.extend(tar_header("./etc/motd", 3));
    tar.extend_from_slice(b"hi\n");
    tar.resize(tar.len().next_multiple_of(512) + 1024, 0);
    let mut gz = vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3];
    gz.extend(univdreams::format::gzip::deflate_stored(&tar));
    gz.extend(univdreams::format::gzip::crc32(&tar).to_le_bytes());
    gz.extend(u32::try_from(tar.len()).unwrap().to_le_bytes());
    let mut deb = b"!<arch>\n".to_vec();
    deb.extend_from_slice(b"debian-binary   1700000000  0     0     100644  4         `\n2.0\n");
    deb.extend_from_slice(
        format!(
            "data.tar.gz     1700000000  0     0     100644  {:<10}`\n",
            gz.len()
        )
        .as_bytes(),
    );
    deb.extend_from_slice(&gz);
    if gz.len() % 2 == 1 {
        deb.push(b'\n');
    }
    let ast = round_trip(&deb, "ar", None);
    let out = univdreams::ast::emit(&ast);
    for want in [
        "name: \"debian-binary\"",
        "mode: \"100644\"",
        "@section(\"data.tar.gz\"",
        "part: \"usr_bin_hello\"",
        "format: \"tar\"",
        "name: \"./etc/motd\"",
        "@section(\"usr_bin_hello\"",
        "format: \"elf\"",
        "end: 0x",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    // Sizes and header checksums are derived.
    assert!(!out.contains("chksum:"), "{out}");
}

/// A TRX image: a loader, an LZMA kernel the LZMA SDK's encoder
/// re-makes, and a kernel compressed by another encoder, kept as it is
/// with its payload shown.
#[test]
fn trx_partitions_and_lzma_kernels() {
    use univdreams::format::lzma;
    let kernel = b"kernel text, kernel text, kernel text".repeat(20);
    let remade = lzma::encode_alone(&kernel, &lzma::Props::default());
    // `pinned` (a 16-byte UEFI raw section) by Python's `lzma.compress`.
    let foreign = [
        0x5d, 0x00, 0x00, 0x01, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x08,
        0x00, 0x2f, 0x34, 0x91, 0x11, 0x33, 0x76, 0xcf, 0x3d, 0xd8, 0x92, 0x84, 0xbf, 0x4b, 0x85,
        0x06, 0xd3, 0xc9, 0x07, 0xff, 0xfb, 0x1f, 0x40, 0x00,
    ];
    let parts: [&[u8]; 3] = [b"loader\0\0", &remade, &foreign];
    let mut bytes = b"HDR0".to_vec();
    bytes.extend_from_slice(&[0; 8]);
    bytes.extend_from_slice(&0x0001_0000u32.to_le_bytes());
    let mut at = 28u32;
    for p in parts {
        bytes.extend_from_slice(&at.to_le_bytes());
        at += u32::try_from(p.len()).unwrap();
    }
    for p in parts {
        bytes.extend_from_slice(p);
    }
    bytes[4..8].copy_from_slice(&at.to_le_bytes());
    let crc = !univdreams::format::gzip::crc32(&bytes[12..]);
    bytes[8..12].copy_from_slice(&crc.to_le_bytes());
    let ast = round_trip(&bytes, "trx", None);
    let out = univdreams::ast::emit(&ast);
    for want in [
        "version: 0x1",
        "format: \"lzma\"",
        "codec: \"lzma\"",
        "stream: \"stream\"",
        "dict_size: 0x10000",
        "@section(\"partition_2\"",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    for unwanted in ["crc:", "offsets:", "len:"] {
        assert!(!out.contains(unwanted), "{unwanted} present:\n{out}");
    }
}

/// An ST DfuSe file: one target, two elements at their addresses.
#[test]
fn dfuse_elements_are_parts_at_their_address() {
    use univdreams::format::dfu::{DfuSe, Element, Suffix, Target, crc};
    let mut name = vec![0u8; 255];
    name[..8].copy_from_slice(b"Internal");
    let mut target = Target::default();
    target.alternate = 0;
    target.named = 1;
    target.name = name;
    target.size = 0;
    target.elements = vec![
        {
            let mut element = Element::default();
            element.addr = 0x0800_0000;
            element.data = vec![0x11; 100];
            element
        },
        {
            let mut element = Element::default();
            element.addr = 0x0800_4000;
            element.data = vec![0x22; 8];
            element
        },
    ];
    target.size = target.derived_size();
    let mut d = DfuSe::default();
    d.version = 1;
    d.image_size = 0;
    d.targets = vec![target];
    d.image_size = u32::try_from(d.write_to_vec().len()).unwrap();
    let mut bytes = d.write_to_vec();
    let mut s = Suffix::default();
    s.device = 0x2200;
    s.product = 0xDF11;
    s.vendor = 0x0483;
    s.dfu_version = 0x011A;
    s.length = 16;
    s.crc = 0;
    bytes.extend_from_slice(&s.write_to_vec()[..12]);
    let c = crc(&bytes);
    bytes.extend_from_slice(&c.to_le_bytes());
    let ast = round_trip(&bytes, "dfu", None);
    let out = univdreams::ast::emit(&ast);
    for want in [
        "name: \"Internal\"",
        "elements: [\"target_0_0\", \"target_0_1\"]",
        "@section(\"target_0_1\", 0x8004000)",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    for unwanted in ["crc:", "size:", "image_size:"] {
        assert!(
            !out.lines().any(|l| l.trim_start().starts_with(unwanted)),
            "{unwanted} present:\n{out}"
        );
    }
}

/// UF2 blocks over one contiguous image make one run.
#[test]
fn uf2_blocks_make_runs_over_segments() {
    use univdreams::format::uf2::{Block, DATA};
    let mut bytes = Vec::new();
    for i in 0..3u32 {
        let mut b = Block::default();
        b.flags = 0x2000;
        b.addr = 0x2000 + i * 256;
        b.block_no = i;
        b.num_blocks = 3;
        b.family = 0x68ED_2B88;
        b.data = vec![u8::try_from(i).unwrap(); 256];
        b.pad = vec![0; DATA - 256];
        bytes.extend(b.write_to_vec());
    }
    let ast = round_trip(&bytes, "uf2", None);
    let out = univdreams::ast::emit(&ast);
    assert!(out.contains("count: 0x3"), "{out}");
    assert!(out.contains("@section(\"segment_0\", 0x2000)"), "{out}");
    assert!(!out.contains("block_no"), "{out}");
}

/// An Android boot image: header fields, the kernel at its load
/// address, a gzipped ramdisk, page padding derived.
#[test]
fn android_boot_image_parts() {
    use univdreams::format::android::BootImage;
    let kernel = vec![0x5A; 3000];
    let ramdisk = fixture("hello-gcc13-O0.gz");
    let mut cmdline = vec![0u8; 512];
    cmdline[..14].copy_from_slice(b"console=ttyS0 ");
    let mut img = BootImage::default();
    img.kernel_size = 3000;
    img.kernel_addr = 0x1000_8000;
    img.ramdisk_size = u32::try_from(ramdisk.len()).unwrap();
    img.ramdisk_addr = 0x1100_0000;
    img.second_size = 0;
    img.second_addr = 0x10F0_0000;
    img.tags_addr = 0x1000_0100;
    img.page_size = 2048;
    img.header_version = 0;
    img.os_version = 0;
    img.name = vec![0; 16];
    img.cmdline = cmdline;
    img.id = vec![7; 32];
    img.extra_cmdline = vec![0; 1024];
    let mut bytes = img.header();
    bytes.resize(2048, 0);
    bytes.extend_from_slice(&kernel);
    bytes.resize(bytes.len().next_multiple_of(2048), 0);
    bytes.extend_from_slice(&ramdisk);
    bytes.resize(bytes.len().next_multiple_of(2048), 0);
    let ast = round_trip(&bytes, "android_boot", None);
    let out = univdreams::ast::emit(&ast);
    for want in [
        "cmdline: \"console=ttyS0 \"",
        "@section(\"kernel\", 0x10008000)",
        "@section(\"ramdisk\", 0x11000000)",
        "format: \"gzip\"",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    assert!(
        !out.contains("kernel_pad") && !out.contains("ramdisk_pad"),
        "{out}"
    );
}

/// An xz file: the stream kept (no ported encoder re-makes it), the
/// payload shown decoded.
#[test]
fn xz_stream_is_remade() {
    // `xz payload, …` by Python's `lzma.compress(…, CHECK_CRC32)`.
    let xz = [
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0x02, 0x00, 0x21,
        0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3, 0xe0, 0x00, 0x68, 0x00, 0x17, 0x5d,
        0x00, 0x3c, 0x1e, 0x80, 0x06, 0x01, 0x8a, 0x75, 0x11, 0xd5, 0xfb, 0x33, 0x5c, 0x8d, 0xed,
        0xa9, 0x4e, 0x8b, 0xb1, 0xf5, 0xd9, 0xed, 0x80, 0x00, 0x00, 0x00, 0xf3, 0x30, 0x3d, 0xfd,
        0x00, 0x01, 0x2f, 0x69, 0xba, 0x54, 0xf4, 0x06, 0x90, 0x42, 0x99, 0x0d, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x59, 0x5a,
    ];
    let ast = round_trip(&xz, "xz", None);
    let out = univdreams::ast::emit(&ast);
    // `xz -6` with a CRC32 check makes it: no stream is kept.
    assert!(out.contains("preset: 0x6"), "{out}");
    assert!(out.contains("check: 0x1"), "{out}");
    assert!(!out.contains("@section(\"stream\""), "{out}");
    // `xz p` at the payload's start.
    assert!(out.contains("[0x78, 0x7a, 0x20, 0x70"), "{out}");
    // An edited payload is compressed afresh.
    let edited = out.replacen("[0x78, 0x7a, 0x20, 0x70", "[0x58, 0x7a, 0x20, 0x70", 1);
    let rebuilt = lower_any(&parse(&edited).unwrap()).unwrap();
    let payload = univdreams::format::xz::decode(&rebuilt).unwrap();
    assert!(payload.starts_with(b"Xz p"), "{payload:?}");
}

/// An xz file no preset makes (here one whose header names a 1 MiB
/// dictionary) keeps its stream; an edited payload is compressed at
/// `xz -6`.
#[test]
fn xz_foreign_stream_is_kept() {
    use univdreams::format::{gzip::crc32, xz};
    let payload = b"kept as it is, kept as it is".to_vec();
    let opts = univdreams::format::lzma::liblzma::Options::preset(6, false).unwrap();
    let made = xz::encode(&payload, xz::CHECK_CRC64, &opts).unwrap();
    let mut f = xz::XzFile::parse(&made).unwrap();
    let header = &mut f.streams[0].blocks[0].header;
    header.filters[0].props = vec![0x10];
    header.crc = crc32(&[0x02, 0x00, 0x21, 0x01, 0x10, 0x00, 0x00, 0x00]);
    let bytes = f.write_to_vec();
    assert_eq!(xz::decode(&bytes).unwrap(), payload);
    let ast = round_trip(&bytes, "xz", None);
    let out = univdreams::ast::emit(&ast);
    assert!(out.contains("@section(\"stream\""), "{out}");
    assert!(!out.contains("preset:"), "{out}");
    let edited = out.replacen("0x6b, 0x65, 0x70, 0x74", "0x4b, 0x65, 0x70, 0x74", 1);
    assert_ne!(edited, out);
    let rebuilt = lower_any(&parse(&edited).unwrap()).unwrap();
    assert!(xz::decode(&rebuilt).unwrap().starts_with(b"Kept"));
}

/// A bzip2 stream `bzip2 -9` made (here by Python's `bz2`) is re-made
/// by the compressor, so an edited payload is compressed afresh.
#[test]
fn bzip2_stream_is_remade() {
    use univdreams::format::bzip2;
    let bz = [
        0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x78, 0xba, 0x09, 0xd7, 0x00,
        0x00, 0x45, 0x99, 0x80, 0x40, 0x04, 0x10, 0x00, 0x34, 0x24, 0xc0, 0x30, 0x20, 0x00, 0x50,
        0x81, 0xa0, 0x68, 0x05, 0x2a, 0x83, 0x40, 0xf5, 0x36, 0x26, 0xe4, 0xd1, 0x3d, 0x27, 0xa4,
        0xd8, 0x9a, 0x27, 0x44, 0xc2, 0x61, 0x30, 0x98, 0x4d, 0x13, 0x44, 0xc2, 0x7e, 0x2e, 0xe4,
        0x8a, 0x70, 0xa1, 0x20, 0xf1, 0x74, 0x13, 0xae,
    ];
    let ast = round_trip(&bz, "bzip2", None);
    let out = univdreams::ast::emit(&ast);
    assert!(out.contains("level: 0x9"), "{out}");
    assert!(!out.contains("stream"), "{out}");
    // `bzip2 p` at the payload's start, edited to `Bzip2 p`.
    let edited = out.replacen("[0x62, 0x7a, 0x69", "[0x42, 0x7a, 0x69", 1);
    assert_ne!(edited, out);
    let rebuilt = lower_any(&parse(&edited).unwrap()).unwrap();
    let (payload, _) = bzip2::decompress(&rebuilt).unwrap();
    assert!(payload.starts_with(b"Bzip2 payload, bzip2"));
}

/// A flash image with a flash map: pieces named after the innermost
/// area, free flash as fills, the map written from `areas`.
#[test]
fn fmap_areas_name_the_pieces() {
    use univdreams::format::fmap::{Area, Fmap};
    let name = |s: &str| {
        let mut n = [0u8; 32];
        n[..s.len()].copy_from_slice(s.as_bytes());
        n
    };
    let mut map = Fmap::default();
    map.major = 1;
    map.minor = 1;
    map.base = 0xFF00_0000;
    map.size = 0x4000;
    map.name = name("FLASH");
    map.areas = vec![
        {
            let mut area = Area::default();
            area.offset = 0;
            area.size = 0x4000;
            area.name = name("WHOLE");
            area.flags = 0;
            area
        },
        {
            let mut area = Area::default();
            area.offset = 0x1000;
            area.size = 0x1000;
            area.name = name("RW-A");
            area.flags = 0;
            area
        },
        {
            let mut area = Area::default();
            area.offset = 0x3000;
            area.size = 0x1000;
            area.name = name("FMAP");
            area.flags = 1;
            area
        },
    ];
    let mut image = vec![0xFF; 0x4000];
    for (i, c) in image[0x1000..0x1100].iter_mut().enumerate() {
        *c = u8::try_from(i).unwrap();
    }
    image[0x3000..0x3000 + map.len()].copy_from_slice(&map.write_to_vec());
    image[0x3800..0x3810].copy_from_slice(b"after the map...");
    let ast = round_trip(&image, "fmap", None);
    let out = univdreams::ast::emit(&ast);
    for want in [
        "part: \"RW_A\"",
        "map: 0x1",
        "name: \"WHOLE\"",
        "fill: 0xff",
        "part: \"FMAP\"",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    assert!(!out.contains("size: 0x4000,\n        areas"), "{out}");
}

/// A CBFS file: header, NUL-padded name, attributes, data, padded to
/// the next 64-byte boundary with 0xFF.
fn cbfs_file(name: &str, file_type: u32, attrs: &[u8], data: &[u8]) -> Vec<u8> {
    use univdreams::format::cbfs;
    let na = cbfs::name_area(name.as_bytes());
    let attr_off = if attrs.is_empty() { 0 } else { 24 + na.len() };
    let off = 24 + na.len() + attrs.len();
    let mut v = cbfs::MAGIC.to_vec();
    for w in [data.len(), file_type as usize, attr_off, off] {
        v.extend(u32::try_from(w).unwrap().to_be_bytes());
    }
    v.extend(na);
    v.extend(attrs);
    v.extend(data);
    v.resize(v.len().next_multiple_of(cbfs::ALIGN), 0xFF);
    v
}

fn cbfs_attr(tag: u32, body: &[u8]) -> Vec<u8> {
    let mut v = tag.to_be_bytes().to_vec();
    v.extend(u32::try_from(body.len() + 8).unwrap().to_be_bytes());
    v.extend(body);
    v
}

/// A CBFS holding a master header, a legacy stage, an attributed raw
/// file, a newer stage, a payload, an LZ4 file and free space.
fn cbfs_sample(code: &[u8], text: &[u8]) -> Vec<u8> {
    use univdreams::format::cbfs::{self, LegacyStage, Segment};
    let mut master = cbfs::HEADER_MAGIC.to_be_bytes().to_vec();
    for w in [0x3131_3132u32, 0x2000, 0, 64, 0, 1, 0] {
        master.extend(w.to_be_bytes());
    }
    let mut img = cbfs_file("cbfs master header", cbfs::TYPE_CBFSHEADER, &[], &master);
    // A legacy stage, LZMA-compressed.
    let packed = cbfs::lzma_compress(code);
    let mut stage = {
        let mut legacy_stage = LegacyStage::default();
        legacy_stage.compression = 1;
        legacy_stage.entry = 0x10_0000;
        legacy_stage.load = 0x10_0000;
        legacy_stage.len = u32::try_from(packed.len()).unwrap();
        legacy_stage.memlen = 0x1000;
        legacy_stage
    }
    .write()
    .to_vec();
    stage.extend(&packed);
    img.extend(cbfs_file(
        "fallback/romstage",
        cbfs::TYPE_LEGACY_STAGE,
        &[],
        &stage,
    ));
    // A raw file with compression and hash attributes.
    let mut comp = 1u32.to_be_bytes().to_vec();
    comp.extend(u32::try_from(text.len()).unwrap().to_be_bytes());
    let mut attrs = cbfs_attr(cbfs::TAG_COMPRESSION, &comp);
    attrs.extend(cbfs_attr(0x6873_6148, &[2, 0, 0, 0, 0xAB, 0xCD]));
    img.extend(cbfs_file(
        "config",
        0x50,
        &attrs,
        &cbfs::lzma_compress(text),
    ));
    // A newer stage: stage-header attribute, uncompressed.
    let mut stgh = 0xFFF0_0000u64.to_be_bytes().to_vec();
    stgh.extend(0x10u32.to_be_bytes());
    stgh.extend(0x400u32.to_be_bytes());
    img.extend(cbfs_file(
        "fallback/postcar",
        cbfs::TYPE_STAGE,
        &cbfs_attr(cbfs::TAG_STAGEHEADER, &stgh),
        code,
    ));
    // A payload: a compressed code segment and the entry.
    let seg_data = cbfs::lzma_compress(code);
    let segs = [
        {
            let mut segment = Segment::default();
            segment.seg_type = 0x434F_4445;
            segment.compression = 1;
            segment.offset = 56;
            segment.load_addr = 0x80_0000;
            segment.len = u32::try_from(seg_data.len()).unwrap();
            segment.mem_len = 0x2000;
            segment
        },
        {
            let mut segment = Segment::default();
            segment.seg_type = cbfs::SEGMENT_ENTRY;
            segment.compression = 0;
            segment.offset = 0;
            segment.load_addr = 0x80_0010;
            segment.len = 0;
            segment.mem_len = 0;
            segment
        },
    ];
    let payload = cbfs::write_self(&segs, &[&seg_data, &[]]);
    img.extend(cbfs_file(
        "fallback/payload",
        cbfs::TYPE_SELF,
        &[],
        &payload,
    ));
    // An LZ4 frame as cbfstool writes it, and free space.
    let logo = b"BM logo pixels, logo pixels; ".repeat(6);
    let lz4 = univdreams::format::lz4::compress_frame_cbfstool(&logo);
    assert!(lz4.len() < logo.len());
    let mut comp = 2u32.to_be_bytes().to_vec();
    comp.extend(u32::try_from(logo.len()).unwrap().to_be_bytes());
    img.extend(cbfs_file(
        "logo.bmp",
        0x50,
        &cbfs_attr(cbfs::TAG_COMPRESSION, &comp),
        &lz4,
    ));
    img.extend(cbfs_file("", cbfs::TYPE_NULL, &[], &[0xFF; 0x100]));
    img.resize(0x1000, 0xFF);
    img
}

/// coreboot file systems: stages, payload segments and files
/// compressed as cbfstool does (LZMA and LZ4) are re-made; edited files
/// are compressed afresh.
#[test]
fn cbfs_files_stages_and_payloads() {
    let code: Vec<u8> = b"\x55\x89\xe5\x31\xc0\x5d\xc3".repeat(40);
    let text = b"coreboot configuration, coreboot configuration\n".repeat(8);
    let img = cbfs_sample(&code, &text);
    let ast = round_trip(&img, "cbfs", None);
    let out = univdreams::ast::emit(&ast);
    for want in [
        "name: \"fallback/romstage\"",
        "codec: \"lzma\"",
        "codec: \"lz4\"",
        "load: 0xfff00000",
        "load_addr: 0x800000",
        "fill: 0xff",
        "trailer_fill: 0xff",
        // Stages and segments are code for the master header's CPU.
        "arch: \"i386\"",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    // No stream is kept; decompressed sizes are derived.
    assert!(!out.contains("stream: \""), "{out}");
    assert!(!out.contains("decompressed_size"), "{out}");
    // Edit the compressed config text: it is compressed afresh.
    let edited = out.replace(
        "coreboot configuration, coreboot configuration\\n",
        "Coreboot configuration, coreboot configuration\\n",
    );
    let changed = if edited == out {
        out.replacen("0x63, 0x6f, 0x72, 0x65", "0x43, 0x6f, 0x72, 0x65", 1)
    } else {
        edited
    };
    assert_ne!(changed, out);
    // And the LZ4-compressed logo.
    let changed = changed.replacen("0x6c, 0x6f, 0x67, 0x6f", "0x4c, 0x4f, 0x47, 0x4f", 1);
    assert!(changed.contains("0x4c, 0x4f, 0x47, 0x4f"));
    let rebuilt = lower_any(&parse(&changed).unwrap()).unwrap();
    assert_ne!(rebuilt, img);
    let again = univdreams::ast::emit(&decompile_container(&rebuilt, None).unwrap());
    assert!(!again.contains("stream: \""), "{again}");
    assert!(again.contains("0x4c, 0x4f, 0x47, 0x4f"), "{again}");
}

/// A PCI ROM image header with its `PCIR` at 0x1C.
fn rom_image(code_type: u8, blocks: u16, last: bool) -> Vec<u8> {
    let mut v = vec![0u8; usize::from(blocks) * 512];
    v[0] = 0x55;
    v[1] = 0xAA;
    v[2] = u8::try_from(blocks).unwrap();
    v[0x18] = 0x1C;
    v[0x1C..0x20].copy_from_slice(b"PCIR");
    v[0x2C..0x2E].copy_from_slice(&blocks.to_le_bytes());
    v[0x30] = code_type;
    v[0x31] = if last { 0x80 } else { 0 };
    v
}

/// PCI option ROMs: the legacy image as x86 real-mode code, the EFI
/// image's driver EfiCompress-ed, re-made, and decompiled as a PE.
#[test]
fn option_rom_images() {
    use univdreams::format::tiano::{self, Version};
    let mut legacy = rom_image(0, 1, false);
    legacy[3..6].copy_from_slice(&[0xE9, 0x10, 0x00]);
    let pe = fixture("loops-mingw15-O0-i386.exe");
    let stream = tiano::compress(&pe, Version::Efi);
    let blocks = u16::try_from((0x40 + stream.len()).div_ceil(512)).unwrap();
    let mut efi = rom_image(3, blocks, true);
    efi[4..8].copy_from_slice(&0x0EF1u32.to_le_bytes());
    efi[8..10].copy_from_slice(&11u16.to_le_bytes());
    efi[10..12].copy_from_slice(&0x14Cu16.to_le_bytes());
    efi[12..14].copy_from_slice(&1u16.to_le_bytes());
    efi[0x16..0x18].copy_from_slice(&0x40u16.to_le_bytes());
    efi[0x40..0x40 + stream.len()].copy_from_slice(&stream);
    let mut rom = legacy;
    rom.extend(efi);
    rom.resize(rom.len() + 0x800, 0xFF);
    // The PE's items don't print and parse back to the same AST, so
    // only the bytes are compared.
    let ast = decompile_container(&rom, None).unwrap();
    let out = univdreams::ast::emit(&ast);
    assert_eq!(lower_any(&parse(&out).unwrap()).unwrap(), rom);
    for want in [
        "format: \"pci_rom\"",
        "arch: \"x86_16\"",
        // The legacy image's code, entered after its header.
        "fn entry() {\n        @asm(\"jmp 0016h\", [0xe9, 0x10, 0x00])",
        "codec: \"efi\"",
        "format: \"pe\"",
        "pad_fill: 0x0",
        "trailer_fill: 0xff",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    assert!(!out.contains("stream:"), "{out}");
}

/// A ZIP entry: name, method, flags, payload, stored data, whether a
/// data descriptor follows.
type ZipEntry<'a> = (&'a str, u16, u16, &'a [u8], Vec<u8>, bool);

/// A ZIP archive of `entries`, with an archive comment.
fn zip_archive(entries: &[ZipEntry], comment: &[u8]) -> Vec<u8> {
    use univdreams::format::gzip::crc32;
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, method, flags, payload, data, desc) in entries {
        let crc = crc32(payload);
        let sizes = [
            crc,
            u32::try_from(data.len()).unwrap(),
            u32::try_from(payload.len()).unwrap(),
        ];
        let offset = u32::try_from(out.len()).unwrap();
        let head = |sig: &[u8], zero: bool| {
            let mut h = sig.to_vec();
            for v in [20u16, *flags, *method, 0x6000, 0x5821] {
                h.extend(v.to_le_bytes());
            }
            for v in sizes {
                h.extend((if zero { 0 } else { v }).to_le_bytes());
            }
            h
        };
        out.extend(head(b"PK\x03\x04", *desc));
        out.extend(u16::try_from(name.len()).unwrap().to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(name.as_bytes());
        out.extend(data);
        if *desc {
            out.extend(b"PK\x07\x08");
            for v in sizes {
                out.extend(v.to_le_bytes());
            }
        }
        let mut c = b"PK\x01\x02".to_vec();
        c.extend(0x031Eu16.to_le_bytes());
        c.extend(&head(b"", false));
        c.extend(u16::try_from(name.len()).unwrap().to_le_bytes());
        c.extend([0, 0, 0, 0, 0, 0, 0, 0]);
        c.extend(0x81A4_0000u32.to_le_bytes());
        c.extend(offset.to_le_bytes());
        c.extend(name.as_bytes());
        central.extend(c);
    }
    let cd = u32::try_from(out.len()).unwrap();
    out.extend(&central);
    out.extend(b"PK\x05\x06\0\0\0\0");
    let n = u16::try_from(entries.len()).unwrap();
    out.extend(n.to_le_bytes());
    out.extend(n.to_le_bytes());
    out.extend(u32::try_from(central.len()).unwrap().to_le_bytes());
    out.extend(cd.to_le_bytes());
    out.extend(u16::try_from(comment.len()).unwrap().to_le_bytes());
    out.extend(comment);
    out
}

/// ZIP: stored and deflated entries, data descriptors, the deflate
/// streams re-made by the zlib and GNU gzip ports or kept; an edited
/// entry is deflated afresh.
#[test]
fn zip_entries_and_streams() {
    use univdreams::format::gzip::{Deflater, deflate_stored};
    let text = b"univdreams zip entry, univdreams zip entry, again and again\n".repeat(20);
    let other = b"a second member, compressed at maximum\n".repeat(30);
    let entries: Vec<ZipEntry> = vec![
        (
            "stored.txt",
            0,
            0,
            b"stored as is",
            b"stored as is".to_vec(),
            false,
        ),
        (
            "zlib.txt",
            8,
            8,
            &text,
            Deflater::Zlib(6).deflate(&text),
            true,
        ),
        (
            "max.txt",
            8,
            2,
            &other,
            Deflater::Gnu(9).deflate(&other),
            false,
        ),
        ("foreign.txt", 8, 0, &text, deflate_stored(&text), false),
    ];
    let archive = zip_archive(&entries, b"made for a test");
    let ast = round_trip(&archive, "zip", None);
    let out = univdreams::ast::emit(&ast);
    for want in [
        "name: \"zlib.txt\"",
        "level: 0x6",
        "deflate: \"zlib\"",
        "level: 0x9",
        "local_sizes: 0x0",
        "descriptor: 0x1",
        "stream: \"foreign.txt.stream\"",
        "comment: \"made for a test\"",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    assert!(!out.contains("crc"), "{out}");
    // Edit the zlib member: deflated afresh, CRCs and sizes follow.
    // "univd" in the zlib member's bytes, the first place they show.
    let edited = out.replacen(
        "0x75, 0x6e, 0x69, 0x76, 0x64",
        "0x55, 0x4e, 0x49, 0x56, 0x44",
        1,
    );
    assert_ne!(edited, out);
    let rebuilt = lower_any(&parse(&edited).unwrap()).unwrap();
    let again = univdreams::ast::emit(&decompile_container(&rebuilt, None).unwrap());
    assert!(again.contains("0x55, 0x4e, 0x49, 0x56, 0x44"), "{again}");
    assert!(again.contains("level: 0x6"), "{again}");
    assert!(!again.contains("crc"), "{again}");
}

/// An ODX flash container with a plain flash block and an encrypted
/// one, each `count` bytes.
fn odx_text(count: usize) -> String {
    let block = |name: &str, method: &str, byte: u8| {
        format!(
            "    <FLASHDATA ID=\"E.{name}\">\n\
             \x20     <SHORT-NAME>{name}</SHORT-NAME>\n\
             \x20     <ENCRYPT-COMPRESS-METHOD TYPE=\"A_BYTEFIELD\">{method}</ENCRYPT-COMPRESS-METHOD>\n\
             \x20     <DATA>{}</DATA>\n    </FLASHDATA>\n",
            format!("{byte:02X}").repeat(count)
        )
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ODX MODEL-VERSION=\"2.0.1\">\n\
         \x20 <FLASHDATAS>\n{}{}  </FLASHDATAS>\n</ODX>\n",
        block("FD_1", "00", 0x74),
        block("FD_2", "AA", 0x5A),
    )
}

/// VW/Audi FRF: the ODIS cipher over a ZIP of an ODX flash container,
/// whose flash blocks are parts — a plain one decompiled as code.
#[test]
fn frf_archive_odx_flash_blocks() {
    use univdreams::format::gzip::Deflater;
    use univdreams::format::vw::frf_crypt;
    let odx = odx_text(48);
    let entries: Vec<ZipEntry> = vec![(
        "FL_TEST_0001.odx",
        8,
        2,
        odx.as_bytes(),
        Deflater::Zlib(9).deflate(odx.as_bytes()),
        false,
    )];
    let frf = frf_crypt(&zip_archive(&entries, b""));
    let ast = round_trip(&frf, "frf", Some("8051"));
    let out = univdreams::ast::emit(&ast);
    for want in [
        "format: \"zip\"",
        "format: \"odx\"",
        "data: \"FD_1\"",
        "data: \"FD_2\"",
        "<SHORT-NAME>FD_2</SHORT-NAME>",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    // The plain block is code, the encrypted one bytes.
    assert!(out.contains("@asm(\"MOV A,#0x74\""), "{out}");
    let odx_only = round_trip(odx.as_bytes(), "odx", None);
    assert!(univdreams::ast::emit(&odx_only).contains("layout: ["));
}

/// VW ODIS SGO: header, records, and data blocks with their `0xFF`
/// XOR undone, a plain block decompiled at its address; the checksum
/// is derived.
#[test]
fn sgo_blocks_are_parts() {
    sgo_blocks();
}

/// ODX flash blocks under published schemes are decrypted and
/// decompressed: Simos 18 (AES-128 under VW_Flash's key, then LZSS
/// as VW_Flash's compressor writes it, re-made), plain LZSS with no
/// padding, and Simos 8 (XOR, legacy compression, the stream kept).
#[test]
fn odx_blocks_are_unpacked() {
    use univdreams::format::vw::{aes_key, encode_hex, lzss_encode, simos_literals, simos_xor};
    let code = b"\x6d\x00\x10\x00\x3b\x00\x00\x20\x00\x90".repeat(200);
    let mut aa = lzss_encode(&code);
    aa.resize(aa.len().next_multiple_of(16), 0);
    let (aes, iv) = aes_key("simos18").unwrap();
    let aa = aes.cbc_encrypt(&iv, &aa).unwrap();
    let a0 = lzss_encode(&code[..1500]);
    let header = [0xA5, 12, 4, 0, 0, 0, 0, 0, 0, 0, 0];
    let s11 = simos_xor(&simos_literals(&header, &code[..700]));
    let mut erased = vec![0xFF; 600];
    erased.extend_from_slice(&code[..400]);
    let x01 = simos_xor(&erased);
    let block = |id: &str, method: &str, data: &[u8]| {
        format!(
            "<FLASHDATA ID=\"{id}\"><SHORT-NAME>{id}</SHORT-NAME>\
             <ENCRYPT-COMPRESS-METHOD TYPE=\"A_BYTEFIELD\">{method}</ENCRYPT-COMPRESS-METHOD>\
             <DATA>{}</DATA></FLASHDATA>\n",
            String::from_utf8(encode_hex(data, false)).unwrap()
        )
    };
    let datablock = |id: &str, size: usize| {
        format!(
            "<DATABLOCK ID=\"DB{id}\"><FLASHDATA-REF ID-REF=\"{id}\"/><SEGMENTS><SEGMENT>\
             <UNCOMPRESSED-SIZE>{size}</UNCOMPRESSED-SIZE></SEGMENT></SEGMENTS></DATABLOCK>\n"
        )
    };
    let odx = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ODX>\n<DATABLOCKS>\n{}{}</DATABLOCKS>\n\
         <FLASHDATAS>\n{}{}{}{}</FLASHDATAS>\n</ODX>\n",
        datablock("FD_AA", code.len()),
        datablock("FD_A0", 1500),
        block("FD_AA", "AA", &aa),
        block("FD_A0", "A0", &a0),
        block("FD_11", "11", &s11),
        block("FD_01", "01", &x01),
    );
    let ast = round_trip(odx.as_bytes(), "odx", None);
    let out = univdreams::ast::emit(&ast);
    for want in [
        "crypt: \"aes\",\n",
        "key: \"simos18\"",
        "compress: \"lzss\"",
        "tail: 0x0",
        "crypt: \"xor\"",
        "compress: \"simos\"",
        "stream: \"FD_11.stream\"",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    assert!(!out.contains("FD_AA.stream"), "{out}");
    // The payloads are the code.
    for (name, len) in [
        ("FD_AA", code.len()),
        ("FD_A0", 1500),
        ("FD_11", 700),
        ("FD_01", 1000),
    ] {
        let raw: usize = section(&ast, name)
            .iter()
            .map(|i| match i {
                Item::Raw { bytes, .. } => bytes.len(),
                _ => 0,
            })
            .sum();
        assert_eq!(raw, len, "{name}");
    }
}

/// An SGO block in compression 1 that is a zlib stream is inflated and
/// re-made by the zlib port.
#[test]
fn sgo_zlib_block_is_inflated() {
    use univdreams::format::gzip::Deflater;
    use univdreams::format::vw::{Sgo, SgoBlock, adler32};
    let payload = b"inflated SGO payload, inflated SGO payload. ".repeat(40);
    let mut z = vec![0x78, 0xDA];
    z.extend(Deflater::Zlib(9).deflate(&payload));
    z.extend(adler32(&payload).to_be_bytes());
    let mut sgo = Sgo::default();
    sgo.version = 2;
    sgo.checksum = 0;
    sgo.records = [49, 50, 51, 52, 53];
    sgo.meta = vec![0xFF; 8];
    sgo.blocks = vec![{
        let mut sgo_block = SgoBlock::default();
        sgo_block.addr = 0x2_0000;
        sgo_block.format = 0x10;
        sgo_block.size = u32::try_from(payload.len()).unwrap();
        sgo_block.erase_start = 0x2_0000;
        sgo_block.erase_end = 0x2_FFFF;
        sgo_block.check_start = 0x2_0000;
        sgo_block.check_end = 0x2_FFFF;
        sgo_block.checksum = [0, 0];
        sgo_block.data = z;
        sgo_block
    }];
    let bytes = sgo.write_derived();
    let ast = round_trip(&bytes, "sgo", None);
    let out = univdreams::ast::emit(&ast);
    assert!(out.contains("zlib: [0x78, 0xda]"), "{out}");
    assert!(out.contains("level: 0x9"), "{out}");
    assert!(!out.contains(" size: "), "{out}");
}

fn sgo_blocks() {
    use univdreams::format::vw::{Sgo, SgoBlock};
    let block = |addr: u32, format: u8, data: Vec<u8>| {
        let mut sgo_block = SgoBlock::default();
        sgo_block.addr = addr;
        sgo_block.format = format;
        sgo_block.size = u32::try_from(data.len()).unwrap();
        sgo_block.erase_start = addr;
        sgo_block.erase_end = addr + 0xFF;
        sgo_block.check_start = addr;
        sgo_block.check_end = addr + 0xFF;
        sgo_block.checksum = [0x12, 0x34];
        sgo_block.data = data;
        sgo_block
    };
    let mut sgo = Sgo::default();
    sgo.version = 2;
    sgo.checksum = 0;
    sgo.records = [49, 70, 80, 90, 95];
    sgo.meta = (0..60u8).map(|b| b ^ 0xFF).collect();
    sgo.blocks = vec![
        block(0x8000, 0, [0x74, 0x01].repeat(40)),
        block(0x9000, 0x11, vec![0x20; 100]),
    ];
    let bytes = sgo.write_derived();
    let ast = round_trip(&bytes, "sgo", Some("8051"));
    let out = univdreams::ast::emit(&ast);
    for want in [
        "format: 0x11",
        "check: 0x1234",
        "data: \"block_1\"",
        "@section(\"block_0\", 0x8000)",
        "@asm(\"MOV A,#0x1\"",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    assert!(!out.contains("checksum"), "{out}");
}

/// A fat Mach-O of `slices` (cputype, bytes) at 0x1000-aligned offsets.
fn fat_macho(slices: &[(u32, &[u8])], is_64: bool) -> Vec<u8> {
    let magic: u32 = if is_64 { 0xcafe_babf } else { 0xcafe_babe };
    let mut out = magic.to_be_bytes().to_vec();
    out.extend(u32::try_from(slices.len()).unwrap().to_be_bytes());
    let mut at = 0x1000u64;
    let mut placed = Vec::new();
    for (cpu, bytes) in slices {
        out.extend(cpu.to_be_bytes());
        out.extend(0u32.to_be_bytes());
        if is_64 {
            out.extend(at.to_be_bytes());
            out.extend((bytes.len() as u64).to_be_bytes());
            out.extend(12u32.to_be_bytes());
            out.extend(0u32.to_be_bytes());
        } else {
            out.extend(u32::try_from(at).unwrap().to_be_bytes());
            out.extend(u32::try_from(bytes.len()).unwrap().to_be_bytes());
            out.extend(12u32.to_be_bytes());
        }
        placed.push((usize::try_from(at).unwrap(), *bytes));
        at = (at + bytes.len() as u64).next_multiple_of(0x1000);
    }
    for (at, bytes) in placed {
        out.resize(at, 0);
        out.extend_from_slice(bytes);
    }
    out
}

/// Each slice of a fat Mach-O is decompiled as the Mach-O it is, its
/// code as functions; bytes between slices that aren't zero are kept.
#[test]
fn fat_macho_slices_are_decompiled_as_macho() {
    let arm64 = fixture("hello-clang-macho-arm64");
    let x86_64 = fixture("hello-clang-macho-x86_64");
    for is_64 in [false, true] {
        let mut bytes = fat_macho(&[(0x0100_0007, &x86_64), (0x0100_000c, &arm64)], is_64);
        bytes[0x800] = 0xAA;
        let ast = round_trip(&bytes, "macho_fat", None);
        for slice in ["slice_0", "slice_1"] {
            let fns = section(&ast, slice)
                .iter()
                .filter(|i| matches!(i, Item::Function(f) if f.name == "_main"))
                .count();
            assert_eq!(fns, 1, "{slice}");
        }
        let text = univdreams::ast::emit(&ast);
        assert!(text.contains("gaps: [0x"), "{text}");
    }
}

/// A Java class file starts with the same magic, then a version that
/// would be far too many slices.
#[test]
fn java_class_is_not_a_fat_macho() {
    let mut class = vec![0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x34];
    class.resize(0x400, 0);
    assert!(univdreams::format::macho::fat_archs(&class).is_none());
    assert!(decompile_container(&class, None).is_none());
}

/// An LHA member as Award's tools write it (ar002's level-1 header),
/// then the end-of-archive byte.
fn lha_member(name: &str, time: u32, data: &[u8], stream: Option<Vec<u8>>) -> Vec<u8> {
    use univdreams::format::lha::{Header, crc16};
    let (method, stored) = match stream {
        Some(s) => (*b"-lh5-", s),
        None => (*b"-lh0-", data.to_vec()),
    };
    let mut h = Header::default();
    h.method = method;
    h.csize = u32::try_from(stored.len()).unwrap();
    h.osize = u32::try_from(data.len()).unwrap();
    h.time = time;
    h.attr = 0x20;
    h.name = name.as_bytes().to_vec();
    h.crc = crc16(data);
    h.os = 0x20;
    h.sum = 0;
    let mut out = h.write_derived();
    out.extend(stored);
    out.push(0);
    out
}

/// An Award BIOS image: `-lh5-` modules packed one after another by
/// ar002's encoder (each from the buffer the last left), a stored one,
/// the fill, and the boot block entered at the reset vector.
#[test]
fn award_bios_modules_are_unpacked() {
    use univdreams::format::tiano::{Lh5Text, lh5_encode};
    let code: Vec<u8> = (0..6000u32)
        .map(|i| [0x55, 0x8b, 0xec, 0x50, 0xb8, 0x34, 0x12, 0x58, 0x5d, 0xc3][(i % 10) as usize])
        .collect();
    let logo = b"Award logo bitmap, small and packed after the system BIOS. ".repeat(25);
    let stored: Vec<u8> = (0..3000u32)
        .map(|i| i.wrapping_mul(2_654_435_761).to_le_bytes()[1])
        .collect();
    let mut text = Lh5Text::default();
    let mut rom = lha_member(
        "sysbios.bin",
        0x5000_0000,
        &code,
        lh5_encode(&code, &mut text),
    );
    rom.extend(lha_member(
        "AWARDEPA.BIN",
        0x4002_0000,
        &logo,
        lh5_encode(&logo, &mut text),
    ));
    rom.extend(lha_member("raw.bin", 0x4007_0000, &stored, None));
    rom.resize(0xE000, 0xFF);
    rom.extend((0..0x1FF0u32).map(|i| (i * 7 + i / 13).to_le_bytes()[0]));
    rom.extend([0xEA, 0x5B, 0xE0, 0x00, 0xF0]);
    rom.extend(b"*MRB*");
    rom.resize(0x10000, 0);
    let ast = round_trip(&rom, "lha", None);
    let out = univdreams::ast::emit(&ast);
    for want in [
        "method: \"lh5\"",
        "method: \"lh0\"",
        "time: 0x50000000",
        "fill: 0xff",
        "arch: \"x86_16\"",
        "@section(\"code_e000\", 0xe000)",
        "fn entry()",
        "@asm(\"push bp\"",
    ] {
        assert!(out.contains(want), "{want} missing:\n{out}");
    }
    // Every stream is re-made: none kept, no fresh buffer needed.
    assert!(!out.contains("stream:"), "{out}");
    assert!(!out.contains("fresh:"), "{out}");
}

#[test]
fn ti_boot_c28x_keeps_word_addresses_and_derives_counts() {
    // Each address is most significant word first, including on an
    // 8-bit stream where the low byte of each word comes first.
    for big in [false, true] {
        let words: [u16; 22] = [
            if big { 0x10aa } else { 0x08aa },
            0xabcd,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            0x003f,
            0x8001,
            2,
            0x003f,
            0x8000,
            0x1234,
            0x5678,
            1,
            0x003f,
            0x8000,
            0xaabb,
            0,
            0xffff,
        ];
        let encode = if big {
            u16::to_be_bytes
        } else {
            u16::to_le_bytes
        };
        let bytes: Vec<u8> = words.into_iter().flat_map(encode).collect();
        assert!(looks_like_container(&bytes));
        let ast = round_trip(&bytes, "ti_boot", None);
        let text = univdreams::ast::emit(&ast);
        assert!(text.contains("entry: 0x3f8001"), "{text}");
        assert!(text.contains("target: \"tms320c28x\""), "{text}");
        assert!(text.contains("@section(\"block_0\", 0x7f0000)"), "{text}");
        assert!(text.contains("@section(\"block_1\", 0x7f0000)"), "{text}");
        let edit = text.replace("entry: 0x3f8001", "entry: 0x2f8001");
        let out = lower_any(&parse(&edit).unwrap()).unwrap();
        let mut expected = bytes.clone();
        expected[18..20].copy_from_slice(&encode(0x002f));
        assert_eq!(out, expected);

        let bad = text
            .replace("key: 0x8aa", "key: 0x0")
            .replace("key: 0x10aa", "key: 0x0");
        assert!(lower_any(&parse(&bad).unwrap()).is_err());
    }
}

#[test]
fn ti_boot_c6000_keeps_nonzero_alignment_bytes() {
    for encode in [u32::to_be_bytes, u32::to_le_bytes] {
        let mut bytes: Vec<u8> = [0x1234_8000, 5, 0x1234_8000]
            .into_iter()
            .flat_map(encode)
            .collect();
        bytes.extend([1, 2, 3, 4, 5, 0xab, 0, 0xcd]);
        bytes.extend([0; 4]);
        assert!(looks_like_container(&bytes));
        let mut ast = round_trip(&bytes, "ti_boot", None);
        let text = univdreams::ast::emit(&ast);
        assert!(text.contains("target: \"tms320c6000\""), "{text}");
        assert!(text.contains("pad: [0xab, 0x0, 0xcd]"), "{text}");
        let Some(Item::Section { items, .. }) = ast.items.first_mut() else {
            panic!()
        };
        let Some(Item::Raw {
            bytes: data,
            addr: 0x1234_8000,
        }) = items.first_mut()
        else {
            panic!()
        };
        data[4] = 0xff;
        bytes[16] = 0xff;
        assert_eq!(lower_any(&ast).unwrap(), bytes);
    }
}

#[test]
fn ti_boot_ascii_hex_keeps_framing_and_wraps_after_edits() {
    use univdreams::format::ti_boot::BootTable;
    let text = b"\x02\r\nAA 08 00 00 00 00 00 00 \r\n00 00 00 00 00 00 00 00 \r\n00 00 3F 00 01 80 02 00 \r\n3F 00 00 80 34 12 AB CD \r\n00 00 \r\n\x03\r\n";
    assert!(looks_like_container(text));
    let ast = round_trip(text, "ti_boot", None);
    let source = univdreams::ast::emit(&ast);
    assert!(source.contains("columns: 0x8"), "{source}");
    let edited = parse(&source.replace("entry: 0x3f8001", "entry: 0x3f8002")).unwrap();
    let out = lower_any(&edited).unwrap();
    let expected = std::str::from_utf8(text).unwrap().replace("01 80", "02 80");
    assert_eq!(out, expected.as_bytes());
    assert!(BootTable::parse(&text[..text.len() - 3]).is_none());
    assert!(BootTable::parse(b"\x02\nAA 08 00 00 0Q 00\n\x03").is_none());
    let words = b"\x02\n10aa 0000 0000 0000 0000 0000 0000 0000 0000 003f 8000 0001 003f 8000 1234 0000\n\x03";
    round_trip(words, "ti_boot", None);
}
