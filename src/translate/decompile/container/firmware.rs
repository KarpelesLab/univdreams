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

/// Payloads of xz and bzip2 streams larger than this are shown as
/// bytes.
const MAX_VIEW: usize = 4 << 20;

pub(super) fn xz(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::xz::XzFile;
    let f = XzFile::parse(bytes)?;
    if !f.trailing.is_empty() || f.write_to_vec() != bytes {
        return None;
    }
    let payload = f.decode()?;
    // No ported encoder re-makes xz streams: the stream is kept, its
    // payload shown — as bytes when large: it can't be edited, and
    // decompiling (and printing) a large one costs more than it shows.
    b.raw_part("stream", bytes);
    if payload.len() > MAX_VIEW {
        b.raw_part("payload", &payload);
    } else {
        b.part("payload", b.load_addr, &payload);
    }
    Some(vec![field("stream", Value::String("stream".into()))])
}

/// Whether `bytes` start like a bzip2 stream: `BZh`, a level digit and
/// a block (or end-of-stream) magic.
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
    if payload.len() > MAX_VIEW {
        b.raw_part("payload", &payload);
    } else {
        b.part("payload", b.load_addr, &payload);
    }
    Some(fields)
}
