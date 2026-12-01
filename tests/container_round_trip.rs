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
    let mut target = Target {
        alternate: 0,
        named: 1,
        name,
        size: 0,
        elements: vec![
            Element {
                addr: 0x0800_0000,
                data: vec![0x11; 100],
            },
            Element {
                addr: 0x0800_4000,
                data: vec![0x22; 8],
            },
        ],
    };
    target.size = target.derived_size();
    let mut d = DfuSe {
        version: 1,
        image_size: 0,
        targets: vec![target],
    };
    d.image_size = u32::try_from(d.write_to_vec().len()).unwrap();
    let mut bytes = d.write_to_vec();
    let s = Suffix {
        device: 0x2200,
        product: 0xDF11,
        vendor: 0x0483,
        dfu_version: 0x011A,
        length: 16,
        crc: 0,
    };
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
        let b = Block {
            flags: 0x2000,
            addr: 0x2000 + i * 256,
            block_no: i,
            num_blocks: 3,
            family: 0x68ED_2B88,
            data: vec![u8::try_from(i).unwrap(); 256],
            pad: vec![0; DATA - 256],
        };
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
    let img = BootImage {
        kernel_size: 3000,
        kernel_addr: 0x1000_8000,
        ramdisk_size: u32::try_from(ramdisk.len()).unwrap(),
        ramdisk_addr: 0x1100_0000,
        second_size: 0,
        second_addr: 0x10F0_0000,
        tags_addr: 0x1000_0100,
        page_size: 2048,
        header_version: 0,
        os_version: 0,
        name: vec![0; 16],
        cmdline,
        id: vec![7; 32],
        extra_cmdline: vec![0; 1024],
    };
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
fn xz_stream_is_kept_and_payload_shown() {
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
    assert!(out.contains("@section(\"stream\""), "{out}");
    // `xz p` at the payload's start.
    assert!(out.contains("[0x78, 0x7a, 0x20, 0x70"), "{out}");
    // An edited payload can't be compressed again.
    let edited = out.replacen("[0x78, 0x7a, 0x20, 0x70", "[0x58, 0x7a, 0x20, 0x70", 1);
    assert!(lower_any(&parse(&edited).unwrap()).is_err());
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
    let map = Fmap {
        major: 1,
        minor: 1,
        base: 0xFF00_0000,
        size: 0x4000,
        name: name("FLASH"),
        areas: vec![
            Area {
                offset: 0,
                size: 0x4000,
                name: name("WHOLE"),
                flags: 0,
            },
            Area {
                offset: 0x1000,
                size: 0x1000,
                name: name("RW-A"),
                flags: 0,
            },
            Area {
                offset: 0x3000,
                size: 0x1000,
                name: name("FMAP"),
                flags: 1,
            },
        ],
    };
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
