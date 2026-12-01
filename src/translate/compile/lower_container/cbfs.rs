//! Lower coreboot file systems (see the decompile side,
//! `decompile::container::cbfs`).

use super::{Fields, Memory, Result, blob, lower_parts};
use crate::ast::{UdFile, Value};
use crate::format::cbfs::{self as c, LegacyStage, Segment};

/// Field `name`: a part's bytes, or inline bytes.
fn data(f: &Fields, mem: &Memory, name: &str) -> Result<Vec<u8>> {
    match f.get(name) {
        Some(Value::String(part)) => mem
            .part(part)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| f.error(format!("no part `{part}`"))),
        _ => f.bytes(name),
    }
}

/// The stored bytes for data compressed with `compression`: the kept
/// `stream` while it still decodes to the data, else the data
/// compressed afresh. Also the decompressed length.
fn compressed(f: &Fields, mem: &Memory, compression: u32) -> Result<(Vec<u8>, usize)> {
    let payload = data(f, mem, "data")?;
    if f.get("stream").is_some() {
        let kept = data(f, mem, "stream")?;
        if c::decompress(compression, &kept).is_some_and(|d| d == payload) {
            return Ok((kept, payload.len()));
        }
    }
    match compression {
        c::COMPRESS_LZMA => Ok((c::lzma_compress(&payload), payload.len())),
        _ => Err(f.error("no LZ4 compressor: an edited LZ4-compressed payload can't be stored")),
    }
}

fn codec(f: &Fields) -> Result<u32> {
    match f.str("codec")? {
        "lzma" => Ok(c::COMPRESS_LZMA),
        "lz4" => Ok(c::COMPRESS_LZ4),
        other => Err(f.error(format!("unknown codec {other:?}"))),
    }
}

fn u32_of(f: &Fields, n: usize, what: &str) -> Result<u32> {
    u32::try_from(n).map_err(|_| f.error(format!("{what} over 4 GiB")))
}

/// A file's data, and the decompressed length when it is compressed.
fn file_data(e: &Fields, mem: &Memory, file_type: u32) -> Result<(Vec<u8>, Option<usize>)> {
    if e.get("codec").is_some() {
        let (d, n) = compressed(e, mem, codec(e)?)?;
        return Ok((d, Some(n)));
    }
    if e.get("stage").is_some() {
        let s = e.block("stage")?;
        let compression = s.int_as("compression")?;
        let body = if s.get("codec").is_some() {
            compressed(&s, mem, compression)?.0
        } else {
            data(&s, mem, "data")?
        };
        let h = LegacyStage {
            compression,
            entry: s.int("entry")?,
            load: s.int("load")?,
            len: u32_of(e, body.len(), "stage")?,
            memlen: s.int_as("memlen")?,
        };
        let mut out = h.write().to_vec();
        out.extend(body);
        return Ok((out, None));
    }
    if e.get("segments").is_some() && file_type == c::TYPE_SELF {
        let list = e.list("segments")?;
        let mut segs = Vec::new();
        let mut datas = Vec::new();
        let mut at = u32_of(e, list.len() * Segment::SIZE, "segment table")?;
        for v in list {
            let s = e.entry(v)?;
            let compression = s.int_as("compression")?;
            let d = if s.get("codec").is_some() {
                compressed(&s, mem, compression)?.0
            } else if s.get("raw").is_some() {
                data(&s, mem, "raw")?
            } else {
                data(&s, mem, "data")?
            };
            let len = match s.opt_int("len")? {
                Some(_) => s.int_as("len")?,
                None => u32_of(e, d.len(), "segment")?,
            };
            let offset = match s.opt_int("offset")? {
                Some(_) => s.int_as("offset")?,
                None => at,
            };
            at = offset + len;
            segs.push(Segment {
                seg_type: s.int_as("type")?,
                compression,
                offset,
                load_addr: s.int("load_addr")?,
                len,
                mem_len: s.int_as("mem_len")?,
            });
            datas.push(d);
        }
        let refs: Vec<&[u8]> = datas.iter().map(Vec::as_slice).collect();
        return Ok((c::write_self(&segs, &refs), None));
    }
    let d = if e.get("fill").is_some() {
        vec![e.int_as::<u8>("fill")?; e.int_as("len")?]
    } else {
        data(e, mem, "data")?
    };
    let n = d.len();
    Ok((d, Some(n)))
}

/// A file's attribute bytes.
fn attributes(e: &Fields, decompressed: Option<usize>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let Some(_) = e.get("attributes") else {
        return Ok(out);
    };
    for v in e.list("attributes")? {
        let a = e.entry(v)?;
        let (tag, body) = if a.get("compression").is_some() {
            let size = match a.opt_int("decompressed_size")? {
                Some(_) => a.int_as("decompressed_size")?,
                None => u32_of(&a, decompressed.unwrap_or(0), "data")?,
            };
            let mut body = a.int_as::<u32>("compression")?.to_be_bytes().to_vec();
            body.extend(size.to_be_bytes());
            (c::TAG_COMPRESSION, body)
        } else if a.get("load").is_some() {
            let mut body = a.int("load")?.to_be_bytes().to_vec();
            body.extend(a.int_as::<u32>("entry_offset")?.to_be_bytes());
            body.extend(a.int_as::<u32>("memlen")?.to_be_bytes());
            (c::TAG_STAGEHEADER, body)
        } else {
            (a.int_as("tag")?, a.bytes("data")?)
        };
        out.extend(tag.to_be_bytes());
        out.extend(u32_of(&a, body.len() + 8, "attribute")?.to_be_bytes());
        out.extend(body);
    }
    Ok(out)
}

pub(super) fn lower_cbfs(file: &UdFile) -> Result<Vec<u8>> {
    let parts = lower_parts(file, "cbfs")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "cbfs")?;
    let mut out = Vec::new();
    for v in b.list("files")? {
        let e = b.entry(v)?;
        let name = e
            .text_or_bytes("name")?
            .ok_or_else(|| e.error("missing field `name`"))?;
        let file_type: u32 = e.int_as("type")?;
        let name_area = match e.get("name_area") {
            Some(_) => e.bytes("name_area")?,
            None => c::name_area(&name),
        };
        let (data, decompressed) = file_data(&e, &mem, file_type)?;
        let mut attrs = attributes(&e, decompressed)?;
        attrs.extend(e.bytes("attr_rest")?);
        let name_end = u32_of(&e, 24 + name_area.len(), "name")?;
        let attributes_offset = match e.opt_int("attributes_offset")? {
            Some(_) => e.int_as("attributes_offset")?,
            None if attrs.is_empty() => 0,
            None => name_end,
        };
        let offset = match e.opt_int("offset")? {
            Some(_) => e.int_as("offset")?,
            None => name_end + u32_of(&e, attrs.len(), "attributes")?,
        };
        let start = out.len();
        out.extend_from_slice(c::MAGIC);
        out.extend(u32_of(&e, data.len(), "data")?.to_be_bytes());
        out.extend(file_type.to_be_bytes());
        out.extend(attributes_offset.to_be_bytes());
        out.extend(offset.to_be_bytes());
        out.extend(name_area);
        out.extend(attrs);
        if out.len() != start + offset as usize {
            return Err(e.error("`offset` doesn't match the header's length"));
        }
        out.extend(data);
        if e.get("pad").is_some() {
            out.extend(e.bytes("pad")?);
        } else {
            out.resize(out.len().next_multiple_of(c::ALIGN), 0xFF);
        }
    }
    if b.get("trailer_fill").is_some() {
        let fill: u8 = b.int_as("trailer_fill")?;
        out.resize(out.len() + b.int_as::<usize>("trailer_len")?, fill);
    } else {
        out.extend(blob(&b, &mem, "trailer")?);
    }
    Ok(out)
}
