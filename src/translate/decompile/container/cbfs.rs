//! coreboot file systems (`cbfs`): the files of a CBFS as a list in
//! `build.files`, each file's data a part decompiled as what it is.
//!
//! Compressed data (a compression attribute, a legacy stage's header,
//! a payload segment's) shows the decompressed bytes; the stream is
//! re-made by cbfstool's LZMA settings when that reproduces it, else
//! kept as part `<name>.stream`. Stages are flat programs, placed at
//! their load address and disassembled for the master header's CPU.

use super::{Builder, byte_list, field, int};
use crate::ast::{Field, Value};
use crate::format::cbfs::{self as c, File, LegacyStage, Segment};

/// Decompressed data larger than this is shown as bytes.
const MAX_VIEW: usize = 4 << 20;

pub(super) fn cbfs(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    let files = c::files(bytes)?;
    // The master header names the CPU stages run on.
    let arch = files
        .iter()
        .find(|f| f.file_type == c::TYPE_CBFSHEADER && f.data.len() >= 32)
        .filter(|f| f.data[..4] == c::HEADER_MAGIC.to_be_bytes())
        .and_then(|f| c::arch_name(u32::from_be_bytes(f.data[24..28].try_into().ok()?)));
    let mut taken = Vec::new();
    let mut list = Vec::new();
    for (i, f) in files.iter().enumerate() {
        let shown = String::from_utf8_lossy(f.name()).into_owned();
        let name = super::archive::part_name(&shown, "file", i, &mut taken);
        let mut e = Vec::new();
        file_fields(b, &mut e, f, &name, arch);
        let next = files.get(i + 1).map_or(f.end(), |n| n.at);
        let pad = &bytes[f.end()..next];
        if pad.iter().any(|&x| x != 0xFF) || next != f.end().next_multiple_of(c::ALIGN) {
            e.push(field("pad", byte_list(pad)));
        }
        list.push(Value::Block(e));
    }
    let mut fields = vec![field("files", Value::List(list))];
    let end = files.last().map_or(0, File::end);
    let rest = &bytes[end..];
    match rest {
        [] => {}
        [first, ..] if rest.len() > 1 && rest.iter().all(|x| x == first) => {
            fields.push(int("trailer_fill", *first));
            fields.push(int("trailer_len", rest.len() as u64));
        }
        _ => b.blob(&mut fields, "trailer", rest),
    }
    Some(fields)
}

/// The fields for one file, its data's parts added to `b`.
fn file_fields(b: &mut Builder, e: &mut Vec<Field>, f: &File, name: &str, arch: Option<&str>) {
    e.push(super::text_or_bytes("name", f.name()));
    e.push(int("type", f.file_type));
    if f.name_area != c::name_area(f.name()).as_slice() {
        e.push(field("name_area", byte_list(f.name_area)));
    }
    let (attrs, attr_rest) = c::attributes(f.attributes);
    let mut compression = c::COMPRESS_NONE;
    // A stage's load address and entry point.
    let mut stage: Option<(u64, u64)> = None;
    let mut list = Vec::new();
    for &(tag, data) in &attrs {
        let mut a = Vec::new();
        let word = |o: usize| u32::from_be_bytes(data[o..o + 4].try_into().expect("4 bytes"));
        match tag {
            c::TAG_COMPRESSION if data.len() == 8 => {
                compression = word(0);
                a.push(int("compression", compression));
                a.push(int("decompressed_size", word(4)));
            }
            c::TAG_STAGEHEADER if data.len() == 16 => {
                let addr = u64::from_be_bytes(data[..8].try_into().expect("8 bytes"));
                stage = Some((addr, addr.wrapping_add(u64::from(word(8)))));
                a.push(int("load", addr));
                a.push(int("entry_offset", word(8)));
                a.push(int("memlen", word(12)));
            }
            _ => {
                a.push(int("tag", tag));
                a.push(field("data", byte_list(data)));
            }
        }
        list.push(Value::Block(a));
    }
    if !list.is_empty() {
        e.push(field("attributes", Value::List(list)));
    }
    if !attr_rest.is_empty() {
        e.push(field("attr_rest", byte_list(attr_rest)));
    }
    let name_end = 24 + f.name_area.len() as u32;
    let derived_attr = if f.attributes.is_empty() { 0 } else { name_end };
    if f.attributes_offset != derived_attr {
        e.push(int("attributes_offset", f.attributes_offset));
    }
    if f.data_offset != name_end + f.attributes.len() as u32 {
        e.push(int("offset", f.data_offset));
    }
    let data = f.data;
    let shown = if compression != c::COMPRESS_NONE {
        let len = compressed(
            b,
            e,
            compression,
            data,
            name,
            stage.map_or(0, |s| s.0),
            arch,
            stage.is_some(),
            stage.map(|s| s.1),
        );
        // The decompressed size is derived from the data when it matches.
        if let (Some(len), Some(Value::List(l))) = (
            len,
            e.iter_mut()
                .find(|x| x.name == "attributes")
                .map(|x| &mut x.value),
        ) {
            drop_derived_size(l, len as u64);
        }
        len.is_some()
    } else if f.file_type == c::TYPE_LEGACY_STAGE {
        legacy_stage(b, e, data, name, arch)
    } else if f.file_type == c::TYPE_SELF {
        payload(b, e, data, name, arch)
    } else {
        false
    };
    if shown {
        return;
    }
    if let Some(Value::List(l)) = e
        .iter_mut()
        .find(|x| x.name == "attributes")
        .map(|x| &mut x.value)
    {
        drop_derived_size(l, data.len() as u64);
    }
    match data {
        [] => {}
        [first, ..] if data.len() > 1 && data.iter().all(|x| x == first) => {
            e.push(int("fill", *first));
            e.push(int("len", data.len() as u64));
        }
        _ if data.len() <= super::INLINE_BLOB => e.push(field("data", byte_list(data))),
        _ => {
            match stage {
                Some((addr, entry)) => b.entered_part(name, addr, data, arch, Some(entry)),
                None => b.part(name, 0, data),
            }
            e.push(field("data", Value::String(name.into())));
        }
    }
}

/// Remove a compression attribute's `decompressed_size` when it equals
/// the payload's length.
fn drop_derived_size(list: &mut [Value], len: u64) {
    for v in list {
        if let Value::Block(a) = v
            && a.iter().any(|f| f.name == "compression")
        {
            a.retain(|f| !(f.name == "decompressed_size" && f.value == Value::Int(len)));
        }
    }
}

/// Fields for compressed `stream`: the codec, the stream when not
/// re-made, the decompressed data as part `name` at `addr`: its
/// length, or `None` (and nothing added) if it doesn't decompress.
#[allow(clippy::too_many_arguments)]
fn compressed(
    b: &mut Builder,
    e: &mut Vec<Field>,
    compression: u32,
    stream: &[u8],
    name: &str,
    addr: u64,
    arch: Option<&str>,
    code: bool,
    entry: Option<u64>,
) -> Option<usize> {
    let out = c::decompress(compression, stream)?;
    let codec = if compression == c::COMPRESS_LZMA {
        "lzma"
    } else {
        "lz4"
    };
    e.push(field("codec", Value::String(codec.into())));
    if compression != c::COMPRESS_LZMA || c::lzma_compress(&out) != stream {
        let s = format!("{name}.stream");
        b.raw_part(&s, stream);
        e.push(field("stream", Value::String(s)));
    }
    if out.len() > MAX_VIEW {
        b.raw_part(name, &out);
    } else if code {
        b.entered_part(name, addr, &out, arch, entry);
    } else {
        b.part(name, addr, &out);
    }
    e.push(field("data", Value::String(name.into())));
    Some(out.len())
}

fn legacy_stage(
    b: &mut Builder,
    e: &mut Vec<Field>,
    data: &[u8],
    name: &str,
    arch: Option<&str>,
) -> bool {
    let Some(h) = LegacyStage::parse(data) else {
        return false;
    };
    let body = &data[LegacyStage::SIZE..];
    if h.len as usize != body.len() {
        return false;
    }
    let mut s = vec![
        int("compression", h.compression),
        int("entry", h.entry),
        int("load", h.load),
        int("memlen", h.memlen),
    ];
    if h.compression == c::COMPRESS_NONE {
        b.entered_part(name, h.load, body, arch, Some(h.entry));
        s.push(field("data", Value::String(name.into())));
    } else if compressed(
        b,
        &mut s,
        h.compression,
        body,
        name,
        h.load,
        arch,
        true,
        Some(h.entry),
    )
    .is_none()
    {
        return false;
    }
    e.push(field("stage", Value::Block(s)));
    true
}

fn payload(
    b: &mut Builder,
    e: &mut Vec<Field>,
    data: &[u8],
    name: &str,
    arch: Option<&str>,
) -> bool {
    let Some(segs) = c::segments(data) else {
        return false;
    };
    let datas: Vec<&[u8]> = segs
        .iter()
        .map(|s| &data[s.offset as usize..s.offset as usize + s.len as usize])
        .collect();
    if c::write_self(&segs, &datas) != data {
        return false;
    }
    let mut list = Vec::new();
    let mut at = (segs.len() * Segment::SIZE) as u32;
    for (k, (s, d)) in segs.iter().zip(&datas).enumerate() {
        let mut f = vec![
            int("type", s.seg_type),
            int("compression", s.compression),
            int("load_addr", s.load_addr),
            int("mem_len", s.mem_len),
        ];
        if s.offset != at || (s.seg_type == c::SEGMENT_ENTRY && s.offset != 0) {
            f.push(int("offset", s.offset));
        }
        at = s.offset + s.len;
        let part = format!("{name}.{k}");
        let code = s.seg_type == 0x434F_4445;
        if d.is_empty() {
            if s.len != 0 {
                f.push(int("len", s.len));
            }
        } else if s.compression == c::COMPRESS_NONE {
            if code {
                b.part_of_arch(&part, s.load_addr, d, arch);
            } else {
                b.part(&part, s.load_addr, d);
            }
            f.push(field("data", Value::String(part)));
        } else if compressed(
            b,
            &mut f,
            s.compression,
            d,
            &part,
            s.load_addr,
            arch,
            code,
            None,
        )
        .is_none()
        {
            b.raw_part(&part, d);
            f.push(field("raw", Value::String(part)));
        }
        list.push(Value::Block(f));
    }
    e.push(field("segments", Value::List(list)));
    true
}
