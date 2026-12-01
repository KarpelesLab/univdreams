//! UEFI capsules, flash images and firmware volumes decompile to their
//! structure — FFS files, sections, PE32 modules decompiled as such —
//! and compile back byte for byte.

use univdreams::format::uefi::{self, FileHeader, FvHeader, SectionHeader, section};
use univdreams::translate::compile::{lower_any, parse};
use univdreams::translate::decompile::decompile_container;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// Decompile `bytes`, print, parse, lower: the printed source.
fn round_trip(bytes: &[u8], format: &str) -> String {
    let ast = decompile_container(bytes, None).expect("recognised as a container");
    let text = univdreams::ast::emit(&ast);
    assert!(text.contains(&format!("format: \"{format}\"")), "{text}");
    let parsed = parse(&text).unwrap();
    assert_eq!(lower_any(&parsed).unwrap(), bytes);
    text
}

fn sec(t: u8, body: &[u8]) -> Vec<u8> {
    let mut out = SectionHeader::for_body(t, body.len()).write_to_vec();
    out.extend_from_slice(body);
    out
}

/// Sections laid end to end, each 4-byte aligned.
fn secs(list: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in list {
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend_from_slice(s);
    }
    out
}

fn ucs2(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn file(name: u8, file_type: u8, attributes: u8, data: &[u8]) -> Vec<u8> {
    let mut h = FileHeader {
        name: [name; 16],
        header_checksum: 0,
        file_checksum: 0,
        file_type,
        attributes,
        size: 24 + u32::try_from(data.len()).unwrap(),
        state: 0xF8,
        extended_size: None,
    };
    h.header_checksum = h.computed_header_checksum();
    h.file_checksum = h.computed_file_checksum(data);
    let mut out = h.write_to_vec();
    out.extend_from_slice(data);
    out
}

/// A volume of `length` bytes holding `files`, 8-byte aligned.
fn volume(files: &[Vec<u8>], length: u64) -> Vec<u8> {
    let mut h = FvHeader {
        zero_vector: [0; 16],
        fs_guid: uefi::FFS2,
        length,
        attributes: 0x0004_FEFF,
        header_length: 0x48,
        checksum: 0,
        ext_header_offset: 0,
        reserved: 0,
        revision: 2,
        block_map: vec![(u32::try_from(length / 0x1000).unwrap(), 0x1000)],
        extra: Vec::new(),
    };
    h.checksum = h.computed_checksum();
    let mut out = h.write_to_vec();
    for f in files {
        out.resize(out.len().next_multiple_of(8), 0xFF);
        out.extend_from_slice(f);
    }
    assert!(out.len() as u64 <= length);
    out.resize(usize::try_from(length).unwrap(), 0xFF);
    out
}

fn guided(guid: uefi::Guid, attributes: u16, header: &[u8], data: &[u8]) -> Vec<u8> {
    let mut body = guid.to_vec();
    body.extend_from_slice(&u16::try_from(24 + header.len()).unwrap().to_le_bytes());
    body.extend_from_slice(&attributes.to_le_bytes());
    body.extend_from_slice(header);
    body.extend_from_slice(data);
    sec(section::GUID_DEFINED, &body)
}

/// A driver (PE32, UI name, version, depex), a compressed (stored)
/// section, a CRC-32 guarded one, a freeform file, a pad file.
fn sample_volume() -> Vec<u8> {
    let pe = fixture("loops-mingw15-O0-i386.exe");
    let mut version = 0x1234u16.to_le_bytes().to_vec();
    version.extend(ucs2("1.0"));
    let driver = secs(&[
        sec(section::DXE_DEPEX, &[0x06, 0x08]),
        sec(section::PE32, &pe),
        sec(section::USER_INTERFACE, &ucs2("Loops")),
        sec(section::VERSION, &version),
    ]);
    let inner = secs(&[sec(section::RAW, b"stored, not compressed")]);
    let mut stored = u32::try_from(inner.len()).unwrap().to_le_bytes().to_vec();
    stored.push(0);
    stored.extend_from_slice(&inner);
    let guarded = secs(&[sec(section::RAW, &[0x5A; 100])]);
    let crc = univdreams::format::gzip::crc32(&guarded).to_le_bytes();
    let mut freeform = [0x11; 16].to_vec();
    freeform.extend_from_slice(b"logo");
    let files = [
        file(0xFF, uefi::FILETYPE_PAD, 0, &[0xFF; 40]),
        file(1, 0x07, 0x40, &driver),
        file(
            2,
            0x02,
            0,
            &secs(&[
                sec(section::COMPRESSION, &stored),
                guided(uefi::CRC32_GUID, 2, &crc, &guarded),
                sec(section::FREEFORM_SUBTYPE_GUID, &freeform),
            ]),
        ),
        file(3, uefi::FILETYPE_RAW, 0, b"raw file data"),
    ];
    volume(&files, 0x20000)
}

#[test]
fn volume_files_and_sections_round_trip() {
    let fv = sample_volume();
    let text = round_trip(&fv, "uefi_fv");
    for want in [
        "fs: \"8C8CE578-8A3D-4F1C-9935-896185C32DD3\"",
        "name: \"01010101-0101-0101-0101-010101010101\"",
        "ui: \"Loops\"",
        "version: \"1.0\"",
        "build: 0x1234",
        "compression: 0x0",
        "guid: \"FC1BCDB0-7D31-49AA-936A-A4600D9DD083\"",
        "subtype: \"11111111-1111-1111-1111-111111111111\"",
        "fill: 0xff",
        // The PE32 section is the PE, decompiled as such.
        "format: \"pe\"",
    ] {
        assert!(text.contains(want), "{want} missing:\n{text}");
    }
    // Checksums, sizes and the CRC are derived, not written (in the
    // volume's own fields, before its parts).
    let own = &text[..text.find("parts: {").unwrap()];
    for unwanted in [
        "checksum:",
        "header:",
        "size:",
        "uncompressed_length:",
        "header_length:",
    ] {
        assert!(
            !own.lines()
                .skip(5)
                .any(|l| l.trim_start().starts_with(unwanted)),
            "{unwanted} present:\n{text}"
        );
    }
}

/// A file checksum that doesn't match its data is kept as written.
#[test]
fn wrong_checksums_are_kept() {
    let mut fv = sample_volume();
    let at = 0x48 + 64 + 17; // the driver's file checksum
    assert_eq!(fv[at - 17], 1, "driver file name");
    fv[at] ^= 0x55;
    let text = round_trip(&fv, "uefi_fv");
    assert!(text.contains("file_checksum:"), "{text}");
}

/// An AMI capsule around a flash image: descriptor regions, a volume
/// in the BIOS region, free flash as fills.
#[test]
fn capsule_and_flash_image_round_trip() {
    let mut image = vec![0xFF; 0x40000];
    // Descriptor: signature, FLMAP0 with FRBA = 0x40, regions 0
    // (descriptor, 0..0x1000) and 1 (BIOS, 0x10000..0x40000).
    image[0x10..0x14].copy_from_slice(&uefi::FLASH_SIGNATURE.to_le_bytes());
    image[0x14..0x18].copy_from_slice(&0x0004_0000u32.to_le_bytes());
    image[0x40..0x44].copy_from_slice(&0x0000_0000u32.to_le_bytes());
    image[0x44..0x48].copy_from_slice(&0x003F_0010u32.to_le_bytes());
    for r in 2..16 {
        image[0x40 + r * 4..0x44 + r * 4].copy_from_slice(&0x0000_7FFFu32.to_le_bytes());
    }
    image[0x100..0x110].copy_from_slice(b"descriptor bytes");
    let fv = sample_volume();
    image[0x20000..0x20000 + fv.len()].copy_from_slice(&fv);
    let mut cap = uefi::AMI_CAPSULE_GUID.to_vec();
    for w in [0x1Cu32, 0x1_0000, 0x800 + 0x40000] {
        cap.extend_from_slice(&w.to_le_bytes());
    }
    cap.extend_from_slice(&0x800u16.to_le_bytes());
    cap.resize(0x800, 0xA5);
    cap.extend_from_slice(&image);
    let text = round_trip(&cap, "uefi_capsule");
    for want in [
        "format: \"uefi_image\"",
        "format: \"uefi_fv\"",
        "part: \"descriptor\"",
        "part: \"fv_0\"",
        "@section(\"fv_0\", 0x20000)",
        "ui: \"Loops\"",
    ] {
        assert!(text.contains(want), "{want} missing:\n{text}");
    }
}

/// A raw section and a nested volume: what compressed sections hold.
fn compressible() -> Vec<u8> {
    let nested = volume(&[file(9, uefi::FILETYPE_RAW, 0, &[0x42; 300])], 0x1000);
    secs(&[
        sec(section::RAW, &b"compressible ".repeat(40)),
        sec(section::FIRMWARE_VOLUME_IMAGE, &nested),
    ])
}

/// Tiano and LZMA sections are decompressed, their streams re-made by
/// the compressor; an edited payload is compressed afresh.
#[test]
fn compressed_sections_are_remade() {
    use univdreams::format::{lzma, tiano};
    let inner = compressible();
    let tiano_stream = tiano::compress(&inner, tiano::Version::Tiano);
    let mut tiano_body = u32::try_from(inner.len()).unwrap().to_le_bytes().to_vec();
    tiano_body.push(1);
    tiano_body.extend_from_slice(&tiano_stream);
    let lzma_stream = lzma::encode_alone(&inner, &lzma::Props::default());
    let files = [
        file(1, 0x02, 0, &sec(section::COMPRESSION, &tiano_body)),
        file(2, 0x02, 0, &guided(uefi::LZMA_GUID, 1, &[], &lzma_stream)),
    ];
    let fv = volume(&files, 0x4000);
    let text = round_trip(&fv, "uefi_fv");
    for want in [
        "codec: \"tiano\"",
        "codec: \"lzma\"",
        "compression: 0x1",
        // The nested volume, decompiled as one.
        "format: \"uefi_fv\",\n",
        "fill: 0x42",
    ] {
        assert!(text.contains(want), "{want} missing:\n{text}");
    }
    assert!(!text.contains("stream:"), "{text}");
    // Edit the raw section's text: both streams are made anew.
    let edited = text.replace("0x63, 0x6f, 0x6d, 0x70", "0x43, 0x4f, 0x4d, 0x50");
    assert_ne!(edited, text);
    let out = lower_any(&parse(&edited).unwrap()).unwrap();
    assert_ne!(out, fv);
    let again = univdreams::ast::emit(&decompile_container(&out, None).unwrap());
    assert!(again.contains("codec: \"tiano\""), "{again}");
    assert!(again.contains("codec: \"lzma\""), "{again}");
    assert!(again.contains("0x43, 0x4f, 0x4d, 0x50"), "{again}");
}

/// AMI Aptio IV's LZMA: SDK 4.43's encoder, the real size in the header
/// and an end marker, in a type-2 compression section. Re-made, and an
/// edited payload is compressed the same way.
#[test]
fn aptio4_lzma_sections_are_remade() {
    use univdreams::format::lzma;
    let inner = compressible();
    let props = lzma::Props {
        dict_size: 1 << 23,
        ..lzma::Props::default()
    };
    let stream = lzma::sdk4::encode_alone(&inner, &props, true).unwrap();
    assert_ne!(stream, lzma::encode_alone(&inner, &props));
    let mut body = u32::try_from(inner.len()).unwrap().to_le_bytes().to_vec();
    body.push(2);
    body.extend_from_slice(&stream);
    let fv = volume(
        &[file(1, 0x02, 0, &sec(section::COMPRESSION, &body))],
        0x2000,
    );
    let text = round_trip(&fv, "uefi_fv");
    assert!(text.contains("codec: \"lzma_sdk4\""), "{text}");
    assert!(!text.contains("stream:"), "{text}");
    let edited = text.replace("0x63, 0x6f, 0x6d, 0x70", "0x43, 0x4f, 0x4d, 0x50");
    assert_ne!(edited, text);
    let out = lower_any(&parse(&edited).unwrap()).unwrap();
    let again = univdreams::ast::emit(&decompile_container(&out, None).unwrap());
    assert!(again.contains("codec: \"lzma_sdk4\""), "{again}");
    assert!(again.contains("0x43, 0x4f, 0x4d, 0x50"), "{again}");
    assert!(!again.contains("stream:"), "{again}");
}

/// Newer Aptio V's LZMA: EDK2's `LzmaCompress` on LZMA SDK 19.00, in an
/// LZMA GUID-defined section. Re-made by the 19.00 port, and an edited
/// payload compressed by it.
#[test]
fn sdk19_lzma_sections_are_remade() {
    use univdreams::format::lzma;
    // Short matches over few symbols: the two parsers part ways.
    let mut x = 7u32;
    let noise: Vec<u8> = (0..4000)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            u8::try_from((x >> 16) & 3).unwrap()
        })
        .collect();
    let inner = secs(&[
        sec(section::RAW, &b"compressible ".repeat(40)),
        sec(section::RAW, &noise),
    ]);
    let props = lzma::Props::default();
    let stream = lzma::sdk19::encode_alone(&inner, &props);
    assert_ne!(stream, lzma::encode_alone(&inner, &props));
    let fv = volume(
        &[file(1, 0x02, 0, &guided(uefi::LZMA_GUID, 1, &[], &stream))],
        0x2000,
    );
    let text = round_trip(&fv, "uefi_fv");
    assert!(text.contains("codec: \"lzma_sdk19\""), "{text}");
    assert!(!text.contains("stream:"), "{text}");
    let edited = text.replace("0x63, 0x6f, 0x6d, 0x70", "0x43, 0x4f, 0x4d, 0x50");
    assert_ne!(edited, text);
    let out = lower_any(&parse(&edited).unwrap()).unwrap();
    let again = univdreams::ast::emit(&decompile_container(&out, None).unwrap());
    assert!(again.contains("codec: \"lzma_sdk19\""), "{again}");
    assert!(again.contains("0x43, 0x4f, 0x4d, 0x50"), "{again}");
    assert!(!again.contains("stream:"), "{again}");
}

/// A stream no known compressor re-makes (here liblzma's, with an end
/// marker) is kept as it is, its decoded sections shown alongside.
#[test]
fn foreign_stream_is_kept_and_shown() {
    // `pinned bytes` in a raw section, by Python's `lzma.compress`.
    let stream = [
        0x5d, 0x00, 0x00, 0x01, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x08,
        0x00, 0x2f, 0x34, 0x91, 0x11, 0x33, 0x76, 0xcf, 0x3d, 0xd8, 0x92, 0x84, 0xbf, 0x4b, 0x85,
        0x06, 0xd3, 0xc9, 0x07, 0xff, 0xfb, 0x1f, 0x40, 0x00,
    ];
    let files = [file(1, 0x02, 0, &guided(uefi::LZMA_GUID, 1, &[], &stream))];
    let fv = volume(&files, 0x1000);
    let text = round_trip(&fv, "uefi_fv");
    assert!(text.contains("stream: ["), "{text}");
    assert!(text.contains("dict_size: 0x10000"), "{text}");
    assert!(text.contains("data: [0x70, 0x69, 0x6e"), "{text}");
}

/// A TE image (here cut from a PE) is decompiled as the PE it converts
/// to; the TE header is derived from the compiled PE.
#[test]
fn te_images_decompile_as_pe() {
    use univdreams::format::te;
    let te_image = te::from_pe(&fixture("loops-mingw15-O0-i386.exe")).unwrap();
    assert_eq!(&te_image[..2], b"VZ");
    let files = [file(1, 0x06, 0, &secs(&[sec(section::TE, &te_image)]))];
    let fv = volume(&files, 0x10000);
    let text = round_trip(&fv, "uefi_fv");
    assert!(text.contains("adapter: \"te\""), "{text}");
    assert!(text.contains("format: \"pe\""), "{text}");
    // A TE section that isn't a TE image stays bytes.
    let files = [file(1, 0x06, 0, &sec(section::TE, &[0x56; 100]))];
    let text = round_trip(&volume(&files, 0x1000), "uefi_fv");
    assert!(!text.contains("adapter:"), "{text}");
}

/// A flash image with no descriptor that starts with a volume (AMD
/// boards): every volume is found, not just the first.
#[test]
fn image_starting_with_a_volume() {
    let a = volume(&[file(1, uefi::FILETYPE_RAW, 0, b"first volume")], 0x2000);
    let b = volume(&[file(2, uefi::FILETYPE_RAW, 0, b"second volume")], 0x2000);
    let mut image = a.clone();
    image.extend_from_slice(b"ASUSBKP$");
    image.resize(0x3000, 0xFF);
    image.extend_from_slice(&b);
    let text = round_trip(&image, "uefi_image");
    for want in ["part: \"fv_0\"", "part: \"fv_1\"", "part: \"gap\""] {
        assert!(text.contains(want), "{want} missing:\n{text}");
    }
    // A lone volume with a trailer stays a volume.
    let mut lone = a;
    lone.extend_from_slice(&[0x5A; 0x100]);
    round_trip(&lone, "uefi_fv");
}
