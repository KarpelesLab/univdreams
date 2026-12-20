//! Smaller firmware wrappers: `.lzma` and `.xz` streams, Broadcom TRX,
//! USB DFU, UF2 and Android boot images.

use super::{Builder, field, int};
use crate::ast::{Field, Value};
use crate::format::lzma::{self, Props};

/// The props fields an LZMA stream writes when they aren't the
/// defaults (lc 3, lp 0, pb 2, 16 MiB dictionary).
pub(super) fn lzma_props_fields(p: Props, e: &mut Vec<Field>) {
    if (p.lc, p.lp, p.pb) != (3, 0, 2) {
        e.push(int("lc", p.lc));
        e.push(int("lp", p.lp));
        e.push(int("pb", p.pb));
    }
    if p.dict_size != 1 << 24 {
        e.push(int("dict_size", p.dict_size));
    }
}

/// Whether `bytes` start like an `.lzma` stream: a props byte, a
/// power-of-two-ish dictionary and a plausible size.
pub(super) fn lzma_header(bytes: &[u8]) -> bool {
    let Some(h) = bytes.get(..13) else {
        return false;
    };
    let dict = u32::from_le_bytes([h[1], h[2], h[3], h[4]]);
    let size = u64::from_le_bytes(h[5..13].try_into().expect("8 bytes"));
    let dict_ok = (12..=30).any(|n| dict == 1 << n || dict == 3 << (n - 1));
    let size_ok = size == u64::MAX
        || (size > 0 && size <= 1 << 30 && size <= (bytes.len() as u64).saturating_mul(400));
    h[0] < 225 && dict_ok && size_ok
}

pub(super) fn lzma(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    if !lzma_header(bytes) {
        return None;
    }
    let (props, out, used) = lzma::decode_alone(bytes)?;
    let stream = &bytes[..used];
    let mut fields = Vec::new();
    lzma_props_fields(props, &mut fields);
    if lzma::encode_alone(&out, &props) == stream {
        fields.push(field("codec", Value::String("lzma".into())));
    } else {
        b.raw_part("stream", stream);
        fields.push(field("stream", Value::String("stream".into())));
    }
    b.blob(&mut fields, "trailer", &bytes[used..]);
    b.part("payload", b.load_addr, &out);
    Some(fields)
}

/// A fat (universal) Mach-O: each slice a part (`slice_<i>`, in the
/// header's order) decompiled as the Mach-O it is; the header's
/// entries apart from their sizes; bytes between slices that aren't
/// zero as `gap_<offset>` blobs.
pub(super) fn macho_fat(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::macho::{fat_archs, fat_header_len};
    let (is_64, archs) = fat_archs(bytes)?;
    let mut fields = Vec::new();
    if is_64 {
        fields.push(int("fat64", 1u8));
    }
    let mut entries = Vec::new();
    for (i, a) in archs.iter().enumerate() {
        let mut e = vec![
            int("cputype", a.cputype),
            int("cpusubtype", a.cpusubtype),
            int("offset", a.offset),
            int("align", a.align),
        ];
        if a.reserved != 0 {
            e.push(int("reserved", a.reserved));
        }
        entries.push(Value::Block(e));
        let slice = &bytes[a.offset as usize..(a.offset + a.size) as usize];
        b.part(&format!("slice_{i}"), 0, slice);
    }
    fields.push(field("archs", Value::List(entries)));
    // What lies outside the header and the slices.
    let mut taken: Vec<(usize, usize)> = archs
        .iter()
        .map(|a| (a.offset as usize, (a.offset + a.size) as usize))
        .collect();
    taken.push((0, fat_header_len(is_64, archs.len())));
    taken.push((bytes.len(), bytes.len()));
    taken.sort_unstable();
    let mut gaps = Vec::new();
    let mut gap_fields = Vec::new();
    for w in taken.windows(2) {
        let (lo, hi) = (w[0].1, w[1].0);
        let gap = &bytes[lo..hi];
        if gap.iter().any(|&x| x != 0) {
            gaps.push(Value::Int(lo as u64));
            b.blob(&mut gap_fields, &format!("gap_{lo:x}"), gap);
        }
    }
    if !gaps.is_empty() {
        fields.push(field("gaps", Value::List(gaps)));
    }
    fields.extend(gap_fields);
    fields.push(int("file_size", bytes.len() as u64));
    Some(fields)
}

pub(super) fn trx(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::trx::Trx;
    let t = Trx::parse(bytes)?;
    let mut fields = vec![int("flags", t.flags), int("version", t.version)];
    if t.offsets != t.derived_offsets() {
        let offs = t.offsets.iter().map(|&o| Value::Int(o.into()));
        fields.push(field("offsets", Value::List(offs.collect())));
    }
    if t.len != t.derived_len() {
        fields.push(int("len", t.len));
    }
    if t.crc != t.computed_crc(bytes) {
        fields.push(int("crc", t.crc));
    }
    for (i, p) in t.partitions(bytes).iter().enumerate() {
        b.part(&format!("partition_{i}"), 0, p);
    }
    b.blob(&mut fields, "trailer", &bytes[t.len as usize..]);
    Some(fields)
}

pub(super) fn dfu(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::dfu::{DfuSe, Suffix, crc};
    let s = Suffix::parse(bytes)?;
    let body = &bytes[..bytes.len() - 16];
    let mut fields = vec![
        int("device", s.device),
        int("product", s.product),
        int("vendor", s.vendor),
        int("dfu_version", s.dfu_version),
    ];
    if s.crc != crc(&bytes[..bytes.len() - 4]) {
        fields.push(int("crc", s.crc));
    }
    let Some(d) = DfuSe::parse(body) else {
        b.part("firmware", 0, body);
        return Some(fields);
    };
    fields.push(int("dfuse_version", d.version));
    if d.image_size as usize != body.len() {
        fields.push(int("image_size", d.image_size));
    }
    let mut targets = Vec::new();
    for (i, t) in d.targets.iter().enumerate() {
        let mut e = vec![
            int("alternate", t.alternate),
            int("named", t.named),
            super::padded_name("name", &t.name),
        ];
        if t.size != t.derived_size() {
            e.push(int("size", t.size));
        }
        let mut elements = Vec::new();
        for (j, el) in t.elements.iter().enumerate() {
            let name = format!("target_{i}_{j}");
            b.part(&name, el.addr.into(), &el.data);
            elements.push(Value::String(name));
        }
        e.push(field("elements", Value::List(elements)));
        targets.push(Value::Block(e));
    }
    fields.push(field("targets", Value::List(targets)));
    Some(fields)
}

pub(super) fn uf2(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    let blocks = crate::format::uf2::parse(bytes)?;
    let pieces = blocks
        .iter()
        .map(|k| (u64::from(k.addr), k.data.as_slice()));
    let (segs, overlap) = super::segments(pieces)?;
    if overlap {
        return None;
    }
    let total = blocks.len() as u64;
    let mut entries: Vec<Vec<Field>> = Vec::new();
    // The open run: its entry, next address, payload size, flags and
    // family.
    let mut run: Option<(usize, u64, usize, u32, u32)> = None;
    for (i, k) in blocks.iter().enumerate() {
        let addr = u64::from(k.addr);
        let regular = u64::from(k.block_no) == i as u64
            && u64::from(k.num_blocks) == total
            && k.pad.iter().all(|&c| c == 0);
        if regular
            && let Some((entry, next, len, flags, family)) = run.as_mut()
            && *next == addr
            && *len == k.data.len()
            && *flags == k.flags
            && *family == k.family
        {
            *next += k.data.len() as u64;
            let e = &mut entries[*entry];
            let count = e
                .iter()
                .find_map(|f| match f.value {
                    Value::Int(n) if f.name == "count" => Some(n),
                    _ => None,
                })
                .unwrap_or(0)
                + 1;
            super::set_int(e, "count", count);
            continue;
        }
        let mut e = vec![
            int("addr", addr),
            int("len", k.data.len() as u64),
            int("count", 1u64),
            int("flags", k.flags),
            int("family", k.family),
        ];
        if u64::from(k.block_no) != i as u64 {
            e.push(int("block_no", k.block_no));
        }
        if u64::from(k.num_blocks) != total {
            e.push(int("num_blocks", k.num_blocks));
        }
        if k.pad.iter().any(|&c| c != 0) {
            e.push(field("pad", super::byte_list(&k.pad)));
        }
        entries.push(e);
        run = regular.then_some((
            entries.len() - 1,
            addr + k.data.len() as u64,
            k.data.len(),
            k.flags,
            k.family,
        ));
    }
    super::add_segments(b, &segs);
    Some(vec![field("blocks", super::entry_list(entries))])
}

pub(super) fn android_boot(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::android::{BootImage, HEADER_LEN};
    let img = BootImage::parse(bytes)?;
    let [k, r, s, end] = img.offsets()?;
    let page = img.page_size as usize;
    let mut fields = vec![
        int("kernel_addr", img.kernel_addr),
        int("ramdisk_addr", img.ramdisk_addr),
        int("second_addr", img.second_addr),
        int("tags_addr", img.tags_addr),
        int("page_size", img.page_size),
        int("header_version", img.header_version),
        int("os_version", img.os_version),
        super::padded_name("name", &img.name),
        super::padded_name("cmdline", &img.cmdline),
    ];
    if img.id.iter().any(|&c| c != 0) {
        fields.push(field("id", super::byte_list(&img.id)));
    }
    fields.push(super::padded_name("extra_cmdline", &img.extra_cmdline));
    let rest = &bytes[HEADER_LEN..page];
    if rest.iter().any(|&c| c != 0) {
        b.blob(&mut fields, "header_rest", rest);
    }
    for (name, start, size, next, addr) in [
        ("kernel", k, img.kernel_size, r, img.kernel_addr),
        ("ramdisk", r, img.ramdisk_size, s, img.ramdisk_addr),
        ("second", s, img.second_size, end, img.second_addr),
    ] {
        let data_end = start + size as usize;
        let pad = &bytes[data_end..next];
        if pad.iter().any(|&c| c != 0) {
            b.blob(&mut fields, &format!("{name}_pad"), pad);
        }
        if size > 0 {
            b.part(name, addr.into(), &bytes[start..data_end]);
        }
    }
    b.blob(&mut fields, "trailer", &bytes[end..]);
    Some(fields)
}

/// Payloads of xz streams larger than this are shown as bytes: past it
/// decompiling (and printing) them costs more than it shows (at 64 MiB,
/// a 6.9 GB peak and two minutes for one tarball in the corpus).
const MAX_VIEW: usize = 16 << 20;

/// [`MAX_VIEW`] for bzip2 payloads, whose corpus files decompile within
/// 1.5 GB at this size.
const MAX_VIEW_BZIP2: usize = 64 << 20;

/// For xz payloads larger than this only the likeliest preset is tried.
const ALL_PRESETS: usize = 4 << 20;

pub(super) fn xz(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::lzma::liblzma::Options;
    use crate::format::xz::{self, XzFile};
    let f = XzFile::parse(bytes)?;
    if !f.trailing.is_empty() || f.write_to_vec() != bytes {
        return None;
    }
    let payload = f.decode()?;
    let check = f.streams.first().map_or(xz::CHECK_CRC64, |s| s.check);
    // The `xz -<preset>` that makes this very file, if one does; the
    // likeliest only for large payloads.
    let mut presets = xz::preset_candidates(&f);
    if payload.len() > ALL_PRESETS {
        presets.truncate(1);
    }
    let found = presets.into_iter().find(|&(level, extreme)| {
        Options::preset(level, extreme)
            .and_then(|o| xz::encode(&payload, check, &o))
            .is_some_and(|s| s == bytes)
    });
    let mut fields = Vec::new();
    if check != xz::CHECK_CRC64 {
        fields.push(int("check", check));
    }
    if let Some((level, extreme)) = found {
        fields.push(int("preset", level));
        if extreme {
            fields.push(int("extreme", 1u64));
        }
    } else {
        b.raw_part("stream", bytes);
        fields.push(field("stream", Value::String("stream".into())));
    }
    // A large payload is shown as bytes: decompiling (and printing) it
    // costs more than it shows.
    if payload.len() > MAX_VIEW {
        b.raw_part("payload", &payload);
    } else {
        b.part("payload", b.load_addr, &payload);
    }
    Some(fields)
}

pub(super) fn bzip2_header(bytes: &[u8]) -> bool {
    bytes.len() >= 10
        && bytes.starts_with(b"BZh")
        && (b'1'..=b'9').contains(&bytes[3])
        && (bytes[4..10] == [0x31, 0x41, 0x59, 0x26, 0x53, 0x59]
            || bytes[4..10] == [0x17, 0x72, 0x45, 0x38, 0x50, 0x90])
}

pub(super) fn bzip2(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::bzip2;
    if !bzip2_header(bytes) {
        return None;
    }
    let (payload, used) = bzip2::decompress(bytes)?;
    let stream = &bytes[..used];
    let level = bytes[3] - b'0';
    let mut fields = vec![int("level", level)];
    if bzip2::compress(&payload, level) != stream {
        b.raw_part("stream", stream);
        fields.push(field("stream", Value::String("stream".into())));
    }
    b.blob(&mut fields, "trailer", &bytes[used..]);
    if payload.len() > MAX_VIEW_BZIP2 {
        b.raw_part("payload", &payload);
    } else {
        b.part("payload", b.load_addr, &payload);
    }
    Some(fields)
}

/// `bytes` as field `name` of an entry: inline when short, else part
/// `part`.
fn entry_blob(b: &mut Builder, e: &mut Vec<Field>, name: &str, part: &str, bytes: &[u8]) {
    if bytes.len() <= super::INLINE_BLOB {
        e.push(field(name, super::byte_list(bytes)));
    } else {
        b.raw_part(part, bytes);
        e.push(field(name, Value::String(part.into())));
    }
}

/// PCI expansion ROMs: each image a part — legacy x86 code as an
/// `x86_16` image, an EFI image as its header and the PE image
/// (decompressed when EfiCompress-ed, the stream re-made by the ported
/// compressor or kept).
pub(super) fn pci_rom(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::optionrom::{self as r, EfiHeader};
    use crate::format::tiano::{self, Version};
    let (images, end) = r::images(bytes)?;
    let mut list = Vec::new();
    for (i, img) in images.iter().enumerate() {
        let name = format!("image_{i}");
        let mut e = Vec::new();
        let efi = (img.code_type == Some(r::CODE_EFI))
            .then(|| EfiHeader::parse(img.bytes))
            .flatten()
            .filter(|h| usize::from(h.image_offset) < img.bytes.len() && h.compression <= 1);
        if let Some(h) = efi {
            let off = usize::from(h.image_offset);
            let rest = &img.bytes[off..];
            let (stored, pe) = if h.compression == 1 {
                let n = rest
                    .get(..4)
                    .map(|c| 8 + u32::from_le_bytes(c.try_into().expect("4 bytes")) as usize);
                let stream = n.and_then(|n| rest.get(..n));
                match stream.and_then(|s| Some((s, tiano::decompress(s, Version::Efi)?))) {
                    Some((s, pe)) => (s, pe),
                    None => (rest, Vec::new()),
                }
            } else {
                let n = r::pe_len(rest).unwrap_or(rest.len());
                (&rest[..n], rest[..n].to_vec())
            };
            if !pe.is_empty() || h.compression == 0 {
                entry_blob(
                    b,
                    &mut e,
                    "header",
                    &format!("{name}.header"),
                    &img.bytes[..off],
                );
                if h.compression == 1 {
                    e.push(field("codec", Value::String("efi".into())));
                    if tiano::compress(&pe, Version::Efi) != stored {
                        let s = format!("{name}.stream");
                        b.raw_part(&s, stored);
                        e.push(field("stream", Value::String(s)));
                    }
                }
                b.part(&name, 0, &pe);
                e.push(field("data", Value::String(name.clone())));
                let pad = &rest[stored.len()..];
                match pad {
                    [] => {}
                    [x, ..] if pad.iter().all(|c| c == x) => {
                        e.push(int("pad_fill", *x));
                        e.push(int("pad_len", pad.len() as u64));
                    }
                    _ => entry_blob(b, &mut e, "pad", &format!("{name}.pad"), pad),
                }
                list.push(Value::Block(e));
                continue;
            }
        }
        // Legacy (or unknown) code: the whole image, x86 real mode.
        let arch = match img.code_type {
            None | Some(r::CODE_X86) => "x86_16",
            _ => "unknown",
        };
        // The init entry point follows the 55 AA signature and length.
        b.flat_part(&name, 0, img.bytes, arch, 3);
        e.push(field("part", Value::String(name)));
        list.push(Value::Block(e));
    }
    let mut fields = vec![field("images", Value::List(list))];
    let rest = &bytes[end..];
    match rest {
        [] => {}
        [x, ..] if rest.len() > 1 && rest.iter().all(|c| c == x) => {
            fields.push(int("trailer_fill", *x));
            fields.push(int("trailer_len", rest.len() as u64));
        }
        _ => b.blob(&mut fields, "trailer", rest),
    }
    Some(fields)
}

/// TI boot-table addresses remain in target units in the header. The
/// nested images use byte addresses like the rest of the raw back end.
pub(super) fn ti_boot(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::ti_boot::{BootTable, Endian, Header};
    let t = BootTable::parse(bytes)?;
    let endian = match t.endian {
        Endian::Little => "little",
        Endian::Big => "big",
    };
    let mut fields = vec![
        field("endian", Value::String(endian.into())),
        int("entry", t.entry),
    ];
    if let Some(a) = &t.ascii {
        fields.push(field(
            "ascii",
            Value::Block(vec![
                field("case", Value::String(a.case.name().into())),
                int("group", a.group as u64),
                int("columns", a.columns as u64),
                field("separator", Value::byte_list(&a.separator)),
                field("line_break", Value::byte_list(&a.line_break)),
                field("prefix", Value::byte_list(&a.prefix)),
                field("suffix", Value::byte_list(&a.suffix)),
            ]),
        ));
    }
    let arch = match t.header {
        Header::C28x { key, registers } => {
            fields.push(int("key", key));
            let words = registers
                .into_iter()
                .map(|w| Value::Int(w.into()))
                .collect();
            fields.push(field("registers", Value::List(words)));
            "tms320c28x"
        }
        Header::C6000 => "tms320c6000",
    };
    b.module_arch = Some(arch);
    fields.push(field("target", Value::String(arch.into())));
    let mut blocks = Vec::new();
    for (i, block) in t.blocks.iter().enumerate() {
        let mut entry = vec![int("addr", block.addr)];
        if block.pad.iter().any(|b| *b != 0) {
            entry.push(field("pad", Value::byte_list(&block.pad)));
        }
        blocks.push(Value::Block(entry));
        let start = u64::from(block.addr) * t.header.unit();
        let pc = u64::from(t.entry) * t.header.unit();
        b.entered_part(
            &format!("block_{i}"),
            start,
            &block.data,
            Some(arch),
            (start..start + block.data.len() as u64)
                .contains(&pc)
                .then_some(pc),
        );
    }
    fields.push(field("blocks", Value::List(blocks)));
    b.blob(&mut fields, "trailer", &t.trailer);
    Some(fields)
}
