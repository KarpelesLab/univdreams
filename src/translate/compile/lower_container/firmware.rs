//! Lower the smaller firmware wrappers (see the decompile side,
//! `decompile::container::firmware`).

use super::{Fields, Memory, Result, blob, lower_parts};
use crate::ast::{UdFile, Value};
use crate::format::lzma::{self, Props};

/// LZMA props from `lc`/`lp`/`pb`/`dict_size`, defaulting to EDK2's.
pub(super) fn lzma_props(s: &Fields) -> Result<Props> {
    Ok(Props {
        lc: s.opt_int("lc")?.map_or(Ok(3), |_| s.int_as("lc"))?,
        lp: s.opt_int("lp")?.map_or(Ok(0), |_| s.int_as("lp"))?,
        pb: s.opt_int("pb")?.map_or(Ok(2), |_| s.int_as("pb"))?,
        dict_size: s
            .opt_int("dict_size")?
            .map_or(Ok(1 << 24), |_| s.int_as("dict_size"))?,
    })
}

pub(super) fn lower_lzma(mut file: UdFile) -> Result<Vec<u8>> {
    let parts = lower_parts(&mut file, "lzma")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "lzma")?;
    let payload = mem
        .part("payload")
        .ok_or_else(|| b.error("no `payload` section"))?;
    let props = lzma_props(&b)?;
    // The kept stream while it still decodes to the payload, else the
    // payload compressed afresh.
    let kept = mem.part("stream").filter(|s| {
        lzma::decode_alone(s).is_some_and(|(_, out, n)| out == payload && n == s.len())
    });
    let mut out = match kept {
        Some(s) => s.to_vec(),
        None => lzma::encode_alone(payload, &props),
    };
    out.extend(blob(&b, &mem, "trailer")?);
    Ok(out)
}

pub(super) fn lower_macho_fat(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::macho::{FatArch, encode_fat_header};
    let parts = lower_parts(&mut file, "macho_fat")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "macho_fat")?;
    let is_64 = b.opt_int("fat64")?.unwrap_or(0) != 0;
    let size: usize = b.int_as("file_size")?;
    let mut out = vec![0u8; size];
    let mut place = |at: u64, data: &[u8]| -> Result<()> {
        let lo = usize::try_from(at).map_err(|_| b.error("offset out of range"))?;
        let hi = lo
            .checked_add(data.len())
            .filter(|&hi| hi <= size)
            .ok_or_else(|| b.error(format!("{} bytes at {at:#x} run past the file", data.len())))?;
        out[lo..hi].copy_from_slice(data);
        Ok(())
    };
    let mut archs = Vec::new();
    for (i, v) in b.list("archs")?.iter().enumerate() {
        let a = b.entry(v)?;
        let name = format!("slice_{i}");
        let data = mem
            .part(&name)
            .ok_or_else(|| b.error(format!("missing part `{name}`")))?;
        let offset = a.int("offset")?;
        place(offset, data)?;
        archs.push(FatArch {
            cputype: a.int_as("cputype")?,
            cpusubtype: a.int_as("cpusubtype")?,
            offset,
            size: data.len() as u64,
            align: a.int_as("align")?,
            reserved: a
                .opt_int("reserved")?
                .map_or(Ok(0), |_| a.int_as("reserved"))?,
        });
    }
    if b.get("gaps").is_some() {
        for v in b.list("gaps")? {
            let Value::Int(at) = v else {
                return Err(b.error("`gaps` holds offsets"));
            };
            place(*at, &blob(&b, &mem, &format!("gap_{at:x}"))?)?;
        }
    }
    let header =
        encode_fat_header(is_64, &archs).ok_or_else(|| b.error("a slice is past 4 GiB"))?;
    place(0, &header)?;
    Ok(out)
}

pub(super) fn lower_trx(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::trx::Trx;
    let parts = lower_parts(&mut file, "trx")?;
    let b = Fields::build(&file.module, "trx")?;
    let version: u16 = b.int_as("version")?;
    let n = if version == 2 { 4 } else { 3 };
    let partitions: Vec<&[u8]> = parts
        .iter()
        .filter(|p| p.name.starts_with("partition_"))
        .map(|p| p.bytes.as_slice())
        .collect();
    let mut t = Trx {
        len: 0,
        crc: 0,
        flags: b.int_as("flags")?,
        version,
        offsets: vec![0; n],
    };
    let mut at = t.header_len();
    for (slot, p) in t.offsets.iter_mut().zip(&partitions) {
        *slot = at;
        at += u32::try_from(p.len()).map_err(|_| b.error("partition over 4 GiB"))?;
    }
    if b.get("offsets").is_some() {
        t.offsets.clear();
        for v in b.list("offsets")? {
            match v {
                Value::Int(o) => t
                    .offsets
                    .push(u32::try_from(*o).map_err(|_| b.error("offset over 32 bits"))?),
                _ => return Err(b.error("`offsets` holds integers")),
            }
        }
    }
    t.len = match b.opt_int("len")? {
        Some(_) => b.int_as("len")?,
        None => at,
    };
    let mut out = t.header();
    for p in &partitions {
        out.extend_from_slice(p);
    }
    let end = (t.len as usize).min(out.len());
    let crc = if b.get("crc").is_some() {
        b.int_as("crc")?
    } else {
        !crate::format::gzip::crc32(&out[12..end])
    };
    out[8..12].copy_from_slice(&crc.to_le_bytes());
    out.extend(blob(&b, &Memory(&parts), "trailer")?);
    Ok(out)
}

pub(super) fn lower_dfu(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::dfu::{DfuSe, Element, Suffix, Target, crc};
    let parts = lower_parts(&mut file, "dfu")?;
    let b = Fields::build(&file.module, "dfu")?;
    let mut out = if b.get("targets").is_some() {
        let mut targets = Vec::new();
        for v in b.list("targets")? {
            let e = b.entry(v)?;
            let mut elements = Vec::new();
            for el in e.list("elements")? {
                let Value::String(name) = el else {
                    return Err(e.error("`elements` names parts"));
                };
                let p = parts
                    .iter()
                    .find(|p| &p.name == name)
                    .ok_or_else(|| e.error(format!("no part `{name}`")))?;
                elements.push(Element {
                    addr: u32::try_from(p.addr)
                        .map_err(|_| e.error(format!("`{name}` is past 4 GiB")))?,
                    data: p.bytes.clone(),
                });
            }
            let mut name = vec![0u8; 255];
            let given = e
                .text_or_bytes("name")?
                .ok_or_else(|| e.error("missing field `name`"))?;
            name.get_mut(..given.len())
                .ok_or_else(|| e.error("`name` is longer than 255 bytes"))?
                .copy_from_slice(&given);
            let mut t = Target {
                alternate: e.int_as("alternate")?,
                named: e.int_as("named")?,
                name,
                size: 0,
                elements,
            };
            t.size = match e.opt_int("size")? {
                Some(_) => e.int_as("size")?,
                None => t.derived_size(),
            };
            targets.push(t);
        }
        let mut d = DfuSe {
            version: b.int_as("dfuse_version")?,
            image_size: 0,
            targets,
        };
        let image = d.write_to_vec();
        d.image_size = match b.opt_int("image_size")? {
            Some(_) => b.int_as("image_size")?,
            None => u32::try_from(image.len()).map_err(|_| b.error("image over 4 GiB"))?,
        };
        d.write_to_vec()
    } else {
        Memory(&parts)
            .part("firmware")
            .ok_or_else(|| b.error("no `firmware` section"))?
            .to_vec()
    };
    let mut s = Suffix {
        device: b.int_as("device")?,
        product: b.int_as("product")?,
        vendor: b.int_as("vendor")?,
        dfu_version: b.int_as("dfu_version")?,
        length: 16,
        crc: 0,
    };
    out.extend_from_slice(&s.write_to_vec()[..12]);
    s.crc = match b.opt_int("crc")? {
        Some(_) => b.int_as("crc")?,
        None => crc(&out),
    };
    out.extend_from_slice(&s.crc.to_le_bytes());
    Ok(out)
}

pub(super) fn lower_uf2(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::uf2::{Block, DATA};
    let parts = lower_parts(&mut file, "uf2")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "uf2")?;
    let entries = b.list("blocks")?;
    let mut total = 0u64;
    for v in entries {
        total += b.entry(v)?.int("count")?;
    }
    let total = u32::try_from(total).map_err(|_| b.error("over 2^32 blocks"))?;
    let mut out = Vec::new();
    let mut index = 0u32;
    for v in entries {
        let e = b.entry(v)?;
        let (start, len) = (e.int("addr")?, e.int("len")?);
        for c in 0..e.int("count")? {
            let addr = start + c * len;
            let data = super::read_mem(&mem, &e, addr, len)?.to_vec();
            let pad = match e.get("pad") {
                Some(_) => e.bytes("pad")?,
                None => vec![0; DATA.saturating_sub(data.len())],
            };
            let block = Block {
                flags: e.int_as("flags")?,
                addr: u32::try_from(addr).map_err(|_| e.error("address past 4 GiB"))?,
                block_no: e
                    .opt_int("block_no")?
                    .map_or(Ok(index), |_| e.int_as("block_no"))?,
                num_blocks: e
                    .opt_int("num_blocks")?
                    .map_or(Ok(total), |_| e.int_as("num_blocks"))?,
                family: e.int_as("family")?,
                data,
                pad,
            };
            out.extend(block.write_to_vec());
            index += 1;
        }
    }
    Ok(out)
}

/// A fixed-size NUL-padded field: text or bytes, padded to `len`.
fn padded_bytes(b: &Fields, name: &str, len: usize) -> Result<Vec<u8>> {
    let mut v = b.text_or_bytes(name)?.unwrap_or_default();
    if v.len() > len {
        return Err(b.error(format!("`{name}` is longer than {len} bytes")));
    }
    v.resize(len, 0);
    Ok(v)
}

pub(super) fn lower_android_boot(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::android::{BootImage, HEADER_LEN};
    let parts = lower_parts(&mut file, "android_boot")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "android_boot")?;
    let image = |name: &str| mem.part(name).unwrap_or_default();
    let size = |name: &str| {
        u32::try_from(image(name).len()).map_err(|_| b.error(format!("`{name}` over 4 GiB")))
    };
    let img = BootImage {
        kernel_size: size("kernel")?,
        kernel_addr: b.int_as("kernel_addr")?,
        ramdisk_size: size("ramdisk")?,
        ramdisk_addr: b.int_as("ramdisk_addr")?,
        second_size: size("second")?,
        second_addr: b.int_as("second_addr")?,
        tags_addr: b.int_as("tags_addr")?,
        page_size: b.int_as("page_size")?,
        header_version: b.int_as("header_version")?,
        os_version: b.int_as("os_version")?,
        name: padded_bytes(&b, "name", 16)?,
        cmdline: padded_bytes(&b, "cmdline", 512)?,
        id: padded_bytes(&b, "id", 32)?,
        extra_cmdline: padded_bytes(&b, "extra_cmdline", 1024)?,
    };
    let page = img.page_size as usize;
    if page < HEADER_LEN {
        return Err(b.error("`page_size` is smaller than the header"));
    }
    let mut out = img.header();
    let rest = blob(&b, &mem, "header_rest")?;
    if rest.is_empty() {
        out.resize(page, 0);
    } else {
        out.extend(rest);
    }
    for name in ["kernel", "ramdisk", "second"] {
        out.extend_from_slice(image(name));
        let pad = blob(&b, &mem, &format!("{name}_pad"))?;
        if pad.is_empty() {
            out.resize(out.len().next_multiple_of(page), 0);
        } else {
            out.extend(pad);
        }
    }
    out.extend(blob(&b, &mem, "trailer")?);
    Ok(out)
}

pub(super) fn lower_xz(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::lzma::liblzma::Options;
    use crate::format::xz;
    let parts = lower_parts(&mut file, "xz")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "xz")?;
    let payload = mem
        .part("payload")
        .ok_or_else(|| b.error("no `payload` section"))?;
    let check: u8 = match b.opt_int("check")? {
        Some(_) => b.int_as("check")?,
        None => xz::CHECK_CRC64,
    };
    // The kept stream while it still decodes to the payload; else the
    // payload compressed by `xz -<preset>` (6 when none is named).
    if b.get("preset").is_none()
        && let Some(s) = mem.part("stream")
        && xz::decode(s).as_deref() == Some(payload)
    {
        return Ok(s.to_vec());
    }
    let level: u32 = match b.opt_int("preset")? {
        Some(_) => b.int_as("preset")?,
        None => 6,
    };
    let opts = Options::preset(level, b.get("extreme").is_some())
        .ok_or_else(|| b.error("`preset` is 4 to 9, or 3 to 9 with `extreme`"))?;
    xz::encode(payload, check, &opts).ok_or_else(|| b.error("`check` is 0, 1, 4 or 10"))
}

pub(super) fn lower_bzip2(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::bzip2;
    let parts = lower_parts(&mut file, "bzip2")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "bzip2")?;
    let payload = mem
        .part("payload")
        .ok_or_else(|| b.error("no `payload` section"))?;
    // The kept stream while it still decodes to the payload, else the
    // payload compressed afresh at `level`.
    let kept = mem
        .part("stream")
        .filter(|s| bzip2::decompress(s).is_some_and(|(out, n)| out == payload && n == s.len()));
    let mut out = match kept {
        Some(s) => s.to_vec(),
        None => bzip2::compress(payload, b.int_as("level")?),
    };
    out.extend(blob(&b, &mem, "trailer")?);
    Ok(out)
}

/// Field `name`: a part's bytes, inline bytes, or nothing.
fn bytes_or_part(f: &Fields, mem: &Memory, name: &str) -> Result<Vec<u8>> {
    match f.get(name) {
        Some(Value::String(part)) => mem
            .part(part)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| f.error(format!("no part `{part}`"))),
        _ => f.bytes(name),
    }
}

pub(super) fn lower_pci_rom(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::tiano::{self, Version};
    let parts = lower_parts(&mut file, "pci_rom")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "pci_rom")?;
    let mut out = Vec::new();
    for v in b.list("images")? {
        let e = b.entry(v)?;
        if e.get("part").is_some() {
            out.extend(bytes_or_part(&e, &mem, "part")?);
            continue;
        }
        out.extend(bytes_or_part(&e, &mem, "header")?);
        let pe = bytes_or_part(&e, &mem, "data")?;
        if e.get("codec").is_some() {
            let kept = bytes_or_part(&e, &mem, "stream")?;
            if !kept.is_empty() && tiano::decompress(&kept, Version::Efi).is_some_and(|d| d == pe) {
                out.extend(kept);
            } else {
                out.extend(tiano::compress(&pe, Version::Efi));
            }
        } else {
            out.extend(pe);
        }
        if e.get("pad_fill").is_some() {
            let fill: u8 = e.int_as("pad_fill")?;
            out.resize(out.len() + e.int_as::<usize>("pad_len")?, fill);
        } else {
            out.extend(bytes_or_part(&e, &mem, "pad")?);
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

pub(super) fn lower_ti_boot(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::text_records::Case;
    use crate::format::ti_boot::{AsciiHex, Block, BootTable, Endian, Header};
    let parts = lower_parts(&mut file, "ti_boot")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "ti_boot")?;
    let endian = match b.str("endian")? {
        "little" => Endian::Little,
        "big" => Endian::Big,
        _ => return Err(b.error("expected `little` or `big` byte order")),
    };
    let header = match b.str("target")? {
        "tms320c28x" => {
            let mut registers = [0; 8];
            let words = b.list("registers")?;
            if words.len() != registers.len() {
                return Err(b.error("expected eight C28x initialization words"));
            }
            for (r, w) in registers.iter_mut().zip(words) {
                let Value::Int(n) = w else {
                    return Err(b.error("expected an integer C28x initialization word"));
                };
                *r = u16::try_from(*n)
                    .map_err(|_| b.error("C28x initialization word over 16 bits"))?;
            }
            Header::C28x {
                key: b.int_as("key")?,
                registers,
            }
        }
        "tms320c6000" => Header::C6000,
        _ => return Err(b.error("expected `tms320c28x` or `tms320c6000` target")),
    };
    let mut blocks = Vec::new();
    for (i, v) in b.list("blocks")?.iter().enumerate() {
        let e = b.entry(v)?;
        let name = format!("block_{i}");
        let data = mem
            .part(&name)
            .ok_or_else(|| e.error(format!("missing part `{name}`")))?;
        blocks.push(Block {
            addr: e.int_as("addr")?,
            data: data.to_vec(),
            pad: e.bytes("pad")?,
        });
    }
    let ascii = if b.get("ascii").is_some() {
        let a = b.block("ascii")?;
        Some(AsciiHex {
            group: a.int_as("group")?,
            columns: a.int_as("columns")?,
            case: a.case("case", Case::Upper)?,
            separator: a.bytes("separator")?,
            line_break: a.bytes("line_break")?,
            prefix: a.bytes("prefix")?,
            suffix: a.bytes("suffix")?,
        })
    } else {
        None
    };
    let table = BootTable {
        ascii,
        header,
        endian,
        entry: b.int_as("entry")?,
        blocks,
        trailer: blob(&b, &mem, "trailer")?,
    };
    table.write_to_vec().map_err(|msg| b.error(msg))
}
