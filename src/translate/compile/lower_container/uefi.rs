//! Lower UEFI capsules, flash images and firmware volumes (see the
//! decompile side, `decompile::container::uefi`, for the shape).

use super::{Fields, Memory, Result, blob, lower_parts};
use crate::ast::{UdFile, Value};
use crate::format::lzma::Props;
use crate::format::uefi::{self as u, Codec, FileHeader, FvHeader, SectionHeader};

pub(super) fn lower_capsule(mut file: UdFile) -> Result<Vec<u8>> {
    let parts = lower_parts(&mut file, "uefi_capsule")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "uefi_capsule")?;
    let guid = guid(&b, "guid")?;
    let header = blob(&b, &mem, "header")?;
    let image = mem
        .part("image")
        .ok_or_else(|| b.error("no `image` section"))?;
    let size = u32::try_from(28 + header.len() + image.len())
        .map_err(|_| b.error("capsule over 4 GiB"))?;
    let mut out = guid.to_vec();
    out.extend_from_slice(&b.int_as::<u32>("header_size")?.to_le_bytes());
    out.extend_from_slice(&b.int_as::<u32>("flags")?.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(image);
    out.extend_from_slice(&blob(&b, &mem, "trailer")?);
    Ok(out)
}

pub(super) fn lower_image(mut file: UdFile) -> Result<Vec<u8>> {
    let parts = lower_parts(&mut file, "uefi_image")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "uefi_image")?;
    let mut out = Vec::new();
    for v in b.list("layout")? {
        let e = b.entry(v)?;
        if e.get("part").is_some() {
            let name = e.str("part")?;
            let bytes = mem
                .part(name)
                .ok_or_else(|| e.error(format!("no part `{name}`")))?;
            out.extend_from_slice(bytes);
        } else {
            let fill: u8 = e.int_as("fill")?;
            let len: usize = e.int_as("len")?;
            out.resize(out.len() + len, fill);
        }
    }
    Ok(out)
}

fn guid(f: &Fields, name: &str) -> Result<u::Guid> {
    let s = f.str(name)?;
    u::guid_from_str(s).ok_or_else(|| f.error(format!("`{name}` = {s:?} is not a GUID")))
}

/// Bytes field `name`: a list of bytes, or the name of a part.
fn data(f: &Fields, mem: &Memory, name: &str) -> Result<Vec<u8>> {
    match f.get(name) {
        Some(Value::String(part)) => mem
            .part(part)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| f.error(format!("no part `{part}`"))),
        _ => f.bytes(name),
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn lower_volume(mut file: UdFile) -> Result<Vec<u8>> {
    let parts = lower_parts(&mut file, "uefi_fv")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "uefi_fv")?;
    let mut block_map = Vec::new();
    for v in b.list("block_map")? {
        match v {
            Value::List(p) => match p.as_slice() {
                [Value::Int(n), Value::Int(l)] => block_map.push((
                    u32::try_from(*n).map_err(|_| b.error("block count over 32 bits"))?,
                    u32::try_from(*l).map_err(|_| b.error("block length over 32 bits"))?,
                )),
                _ => return Err(b.error("`block_map` entries are [count, length]")),
            },
            _ => return Err(b.error("`block_map` entries are [count, length]")),
        }
    }
    let zero_vector = match b.get("zero_vector") {
        Some(_) => b
            .bytes("zero_vector")?
            .try_into()
            .map_err(|_| b.error("`zero_vector` is 16 bytes"))?,
        None => [0; 16],
    };
    let mut h = FvHeader {
        zero_vector,
        fs_guid: guid(&b, "fs")?,
        length: b.int("length")?,
        attributes: b.int_as("attributes")?,
        header_length: 0,
        checksum: 0,
        ext_header_offset: b.opt_int("ext_header_offset")?.unwrap_or(0) as u16,
        reserved: b.opt_int("reserved")?.unwrap_or(0) as u8,
        revision: b.int_as("revision")?,
        block_map,
        extra: b.bytes("header_extra")?,
    };
    h.header_length = match b.opt_int("header_length")? {
        Some(_) => b.int_as("header_length")?,
        None => u16::try_from(h.computed_header_length())
            .map_err(|_| b.error("volume header over 64 KiB"))?,
    };
    h.checksum = match b.opt_int("checksum")? {
        Some(_) => b.int_as("checksum")?,
        None => h.computed_checksum(),
    };
    let erase = h.erase_byte();
    let mut out = h.write_to_vec();
    out.resize(usize::from(h.header_length), erase);
    for v in b.list("files")? {
        let e = b.entry(v)?;
        if e.get("gap").is_some() {
            out.extend_from_slice(&e.bytes("gap")?);
        } else {
            out.resize(out.len().next_multiple_of(8), erase);
        }
        let body = if e.get("sections").is_some() {
            sections(&e, &mem)?
        } else {
            raw(&e, &mem)?
        };
        let large = e.opt_int("large")?.is_some_and(|l| l != 0);
        let mut fh = FileHeader {
            name: guid(&e, "name")?,
            header_checksum: 0,
            file_checksum: 0,
            file_type: e.int_as("type")?,
            attributes: e.int_as("attributes")?,
            size: 0,
            state: match e.opt_int("state")? {
                Some(_) => e.int_as("state")?,
                None if erase == 0xFF => 0xF8,
                None => 0x07,
            },
            extended_size: None,
        };
        if large {
            fh.extended_size = Some(32 + body.len() as u64);
        } else {
            fh.size = u32::try_from(24 + body.len())
                .ok()
                .filter(|&s| s < 1 << 24)
                .ok_or_else(|| e.error("file over 16 MiB without `large`"))?;
        }
        fh.header_checksum = match e.opt_int("header_checksum")? {
            Some(_) => e.int_as("header_checksum")?,
            None => fh.computed_header_checksum(),
        };
        fh.file_checksum = match e.opt_int("file_checksum")? {
            Some(_) => e.int_as("file_checksum")?,
            None => fh.computed_file_checksum(&body),
        };
        out.extend_from_slice(&fh.write_to_vec());
        out.extend_from_slice(&body);
    }
    let length = usize::try_from(h.length).map_err(|_| b.error("volume too long"))?;
    if b.get("free").is_some() {
        out.extend_from_slice(&data(&b, &mem, "free")?);
    }
    if out.len() > length {
        return Err(b.error(format!(
            "files take {:#x} bytes, past the volume's length {length:#x}",
            out.len()
        )));
    }
    out.resize(length, erase);
    out.extend_from_slice(&blob(&b, &mem, "trailer")?);
    Ok(out)
}

/// Raw file data: a fill or bytes.
fn raw(e: &Fields, mem: &Memory) -> Result<Vec<u8>> {
    if e.get("fill").is_some() {
        Ok(vec![e.int_as::<u8>("fill")?; e.int_as::<usize>("len")?])
    } else {
        data(e, mem, "data")
    }
}

/// The run of sections in `e.sections`, then `e.tail`.
fn sections(e: &Fields, mem: &Memory) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for v in e.list("sections")? {
        let s = e.entry(v)?;
        if s.get("pad").is_some() {
            out.extend_from_slice(&s.bytes("pad")?);
        } else {
            out.resize(out.len().next_multiple_of(4), 0);
        }
        out.extend_from_slice(&section(&s, mem)?);
    }
    if e.get("tail").is_some() {
        out.extend_from_slice(&data(e, mem, "tail")?);
    }
    Ok(out)
}

fn ucs2(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// The codec field `codec` names.
fn codec(s: &Fields) -> Result<Codec> {
    let props = || -> Result<Props> {
        Ok(Props {
            lc: s.opt_int("lc")?.map_or(Ok(3), |_| s.int_as("lc"))?,
            lp: s.opt_int("lp")?.map_or(Ok(0), |_| s.int_as("lp"))?,
            pb: s.opt_int("pb")?.map_or(Ok(2), |_| s.int_as("pb"))?,
            dict_size: s
                .opt_int("dict_size")?
                .map_or(Ok(1 << 24), |_| s.int_as("dict_size"))?,
        })
    };
    Ok(match s.str("codec")? {
        "tiano" => Codec::Tiano,
        "efi" => Codec::Efi,
        "lzma" => Codec::Lzma(props()?),
        "lzma_f86" => Codec::LzmaF86(props()?),
        "lzma_sdk4" => Codec::LzmaSdk4(props()?),
        "lzma_f86_sdk4" => Codec::LzmaF86Sdk4(props()?),
        "lzma_sdk19" => Codec::LzmaSdk19(props()?),
        "lzma_f86_sdk19" => Codec::LzmaF86Sdk19(props()?),
        other => return Err(s.error(format!("unknown codec {other:?}"))),
    })
}

/// The stream for `s.sections`: the kept `stream` while it still
/// decodes to them, else what `codec` makes of them.
fn stream(s: &Fields, mem: &Memory, inner: &[u8]) -> Result<Vec<u8>> {
    let c = codec(s)?;
    if s.get("stream").is_some() {
        let kept = data(s, mem, "stream")?;
        if c.decode(&kept).is_some_and(|d| d == inner) {
            return Ok(kept);
        }
    }
    Ok(c.encode(inner))
}

/// One section, header included.
#[allow(clippy::many_single_char_names)]
fn section(s: &Fields, mem: &Memory) -> Result<Vec<u8>> {
    let t: u8 = s.int_as("type")?;
    let given = match s.opt_int("size")? {
        Some(_) => Some(SectionHeader {
            section_type: t,
            size: s.int_as("size")?,
            extended_size: s
                .opt_int("extended_size")?
                .map(|_| s.int_as("extended_size"))
                .transpose()?,
        }),
        None => None,
    };
    let header_for = |body_len: usize| given.unwrap_or(SectionHeader::for_body(t, body_len));
    let body = if s.get("ui").is_some() {
        ucs2(s.str("ui")?)
    } else if s.get("version").is_some() {
        let mut v = s.int_as::<u16>("build")?.to_le_bytes().to_vec();
        v.extend(ucs2(s.str("version")?));
        v
    } else if s.get("compression").is_some() {
        let ctype: u8 = s.int_as("compression")?;
        let inner = sections(s, mem)?;
        let stream = if ctype == 0 {
            inner.clone()
        } else {
            stream(s, mem, &inner)?
        };
        let ulen = match s.opt_int("uncompressed_length")? {
            Some(_) => s.int_as("uncompressed_length")?,
            None => u32::try_from(inner.len()).map_err(|_| s.error("section over 4 GiB"))?,
        };
        let mut v = ulen.to_le_bytes().to_vec();
        v.push(ctype);
        v.extend(stream);
        v
    } else if s.get("guid").is_some() {
        let g = guid(s, "guid")?;
        let payload = if s.get("sections").is_some() {
            let inner = sections(s, mem)?;
            if s.get("codec").is_some() {
                stream(s, mem, &inner)?
            } else {
                inner
            }
        } else {
            data(s, mem, "data")?
        };
        let extra = if s.get("header").is_some() {
            s.bytes("header")?
        } else if g == u::CRC32_GUID {
            crate::format::gzip::crc32(&payload).to_le_bytes().to_vec()
        } else {
            Vec::new()
        };
        let h = header_for(20 + extra.len() + payload.len());
        let offset = u16::try_from(h.header_len() + 20 + extra.len())
            .map_err(|_| s.error("GUID section header over 64 KiB"))?;
        let mut v = g.to_vec();
        v.extend_from_slice(&offset.to_le_bytes());
        v.extend_from_slice(&s.int_as::<u16>("attributes")?.to_le_bytes());
        v.extend(extra);
        v.extend(payload);
        let mut out = h.write_to_vec();
        out.extend(v);
        return Ok(out);
    } else if s.get("subtype").is_some() {
        let mut v = guid(s, "subtype")?.to_vec();
        v.extend(data(s, mem, "data")?);
        v
    } else if s.get("adapter").is_some() {
        match s.str("adapter")? {
            "te" => crate::format::te::from_pe(&data(s, mem, "data")?)
                .ok_or_else(|| s.error("`data` isn't a PE a TE header can describe"))?,
            other => return Err(s.error(format!("unknown adapter {other:?}"))),
        }
    } else {
        data(s, mem, "data")?
    };
    let mut out = header_for(body.len()).write_to_vec();
    out.extend(body);
    Ok(out)
}
