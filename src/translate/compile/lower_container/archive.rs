//! Lower archives (see the decompile side,
//! `decompile::container::archive`).

use super::{Fields, Memory, Result, blob, lower_parts};
use crate::ast::{UdFile, Value};

/// A fixed-width header field: text padded with spaces, or bytes.
fn padded<const N: usize>(e: &Fields, name: &str) -> Result<[u8; N]> {
    let bytes = match e.get(name) {
        Some(Value::String(s)) => {
            if s.len() > N {
                return Err(e.error(format!("`{name}` is longer than {N} bytes")));
            }
            format!("{s:<N$}").into_bytes()
        }
        _ => e.bytes(name)?,
    };
    bytes
        .try_into()
        .map_err(|_| e.error(format!("`{name}` should be {N} bytes")))
}

pub(super) fn lower_ar(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::ar::{ArFile, Member};
    let parts = lower_parts(&mut file, "ar")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "ar")?;
    let mut members = Vec::new();
    for v in b.list("members")? {
        let e = b.entry(v)?;
        let data = if e.get("part").is_some() {
            let name = e.str("part")?;
            mem.part(name)
                .ok_or_else(|| e.error(format!("no part `{name}`")))?
                .to_vec()
        } else {
            e.bytes("data")?
        };
        let size = if e.get("size").is_some() {
            padded::<10>(&e, "size")?
        } else {
            format!("{:<10}", data.len())
                .into_bytes()
                .try_into()
                .map_err(|_| e.error("member over 10 digits long"))?
        };
        let pad = match e.opt_int("pad")? {
            Some(0x100) => None,
            Some(_) => Some(e.int_as("pad")?),
            None if data.len() % 2 == 1 => Some(b'\n'),
            None => None,
        };
        members.push(Member {
            name: padded(&e, "name")?,
            date: padded(&e, "date")?,
            uid: padded(&e, "uid")?,
            gid: padded(&e, "gid")?,
            mode: padded(&e, "mode")?,
            size,
            fmag: if e.get("fmag").is_some() {
                padded(&e, "fmag")?
            } else {
                *b"`\n"
            },
            data,
            pad,
        });
    }
    let ar = ArFile {
        members,
        trailer: blob(&b, &mem, "trailer")?,
    };
    Ok(ar.write_to_vec())
}

pub(super) fn lower_tar(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::tar::{Entry, FIELDS, TarFile, checksum, checksum_field, size_field};
    let parts = lower_parts(&mut file, "tar")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "tar")?;
    let mut entries = Vec::new();
    for v in b.list("entries")? {
        let e = b.entry(v)?;
        let data = if e.get("part").is_some() {
            let name = e.str("part")?;
            mem.part(name)
                .ok_or_else(|| e.error(format!("no part `{name}`")))?
                .to_vec()
        } else {
            e.bytes("data")?
        };
        let mut header = [0u8; 512];
        for (name, at, len) in FIELDS {
            let value = match e.get(name) {
                Some(Value::String(s)) => s.as_bytes().to_vec(),
                Some(_) => e.bytes(name)?,
                None if name == "size" => size_field(data.len() as u64)
                    .ok_or_else(|| e.error("member over 8 GiB needs a `size`"))?
                    .to_vec(),
                None => Vec::new(),
            };
            if value.len() > len {
                return Err(e.error(format!("`{name}` is longer than {len} bytes")));
            }
            header[at..at + value.len()].copy_from_slice(&value);
        }
        if e.get("chksum").is_none() {
            let sum = checksum(&header);
            header[148..156].copy_from_slice(&checksum_field(sum));
        }
        let pad = if e.get("pad_bytes").is_some() {
            e.bytes("pad_bytes")?
        } else {
            vec![0; data.len().next_multiple_of(512) - data.len()]
        };
        entries.push(Entry { header, data, pad });
    }
    let trailer = match b.opt_int("end")? {
        Some(_) => vec![0; b.int_as("end")?],
        None => blob(&b, &mem, "trailer")?,
    };
    Ok(TarFile { entries, trailer }.write_to_vec())
}

/// Field `name`: a part's bytes or inline bytes.
fn zip_bytes(f: &Fields, mem: &Memory, name: &str) -> Result<Vec<u8>> {
    match f.get(name) {
        Some(Value::String(part)) => mem
            .part(part)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| f.error(format!("no part `{part}`"))),
        _ => f.bytes(name),
    }
}

/// An integer field, or `default` when absent.
fn int_or<T: TryFrom<u64>>(f: &Fields, name: &str, default: T) -> Result<T> {
    match f.opt_int(name)? {
        Some(_) => f.int_as(name),
        None => Ok(default),
    }
}

/// A ZIP entry as lowered: what its local header, data and central
/// record are written from.
struct Built {
    before: Vec<u8>,
    local: crate::format::zip::Common,
    name: Vec<u8>,
    extra: Vec<u8>,
    data: Vec<u8>,
    descriptor: Option<crate::format::zip::Descriptor>,
    central: crate::format::zip::Common,
    made_by: u16,
    cd_name: Vec<u8>,
    cd_extra: Vec<u8>,
    comment: Vec<u8>,
    disk: u16,
    internal: u16,
    external: u32,
    offset: u32,
}
fn entry_of(x: &Built) -> crate::format::zip::Entry<'_> {
    use crate::format::zip::Entry;
    Entry {
        before: &x.before,
        local: x.local,
        name: &x.name,
        extra: &x.extra,
        data: &x.data,
        descriptor: x.descriptor,
        central: x.central,
        made_by: x.made_by,
        central_name: &x.cd_name,
        central_extra: &x.cd_extra,
        comment: &x.comment,
        disk: x.disk,
        internal: x.internal,
        external: x.external,
        offset: x.offset,
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn lower_zip(mut file: UdFile) -> Result<Vec<u8>> {
    use crate::format::gzip::{self, Deflater};
    use crate::format::zip::{self as z, Common, Descriptor, End};
    let parts = lower_parts(&mut file, "zip")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "zip")?;
    let mut out = Vec::new();
    let mut built = Vec::new();
    for v in b.list("entries")? {
        let e = b.entry(v)?;
        let name = e
            .text_or_bytes("name")?
            .ok_or_else(|| e.error("missing field `name`"))?;
        let method: u16 = e.int_as("method")?;
        let (data, payload) = if e.get("raw").is_some() {
            (zip_bytes(&e, &mem, "raw")?, None)
        } else {
            let payload = zip_bytes(&e, &mem, "data")?;
            let data = if method == 8 {
                if e.get("deflate").is_some() {
                    Deflater::from_name(e.str("deflate")?, e.int_as("level")?)
                        .ok_or_else(|| {
                            e.error("`deflate` is \"zlib\" or \"gzip\", `level` 1 to 9")
                        })?
                        .deflate(&payload)
                } else {
                    match zip_bytes(&e, &mem, "stream") {
                        Ok(s)
                            if gzip::inflate(&s)
                                .is_some_and(|(o, n)| o == payload && n == s.len()) =>
                        {
                            s
                        }
                        _ => Deflater::Zlib(6).deflate(&payload),
                    }
                }
            } else {
                payload.clone()
            };
            (data, Some(payload))
        };
        let u32_of = |n: usize, what: &str| {
            u32::try_from(n).map_err(|_| e.error(format!("{what} over 4 GiB")))
        };
        let crc = match &payload {
            Some(p) => int_or(&e, "crc", gzip::crc32(p))?,
            None => e.int_as("crc")?,
        };
        let usize = match &payload {
            Some(p) => int_or(&e, "usize", u32_of(p.len(), "entry")?)?,
            None => e.int_as("usize")?,
        };
        let csize = u32_of(data.len(), "entry")?;
        let mut local = Common {
            version: e.int_as("version")?,
            flags: e.int_as("flags")?,
            method,
            time: e.int_as("time")?,
            date: e.int_as("date")?,
            crc,
            csize,
            usize,
        };
        if e.get("local_sizes").is_some() {
            (local.crc, local.csize, local.usize) = (0, 0, 0);
        } else if e.get("local_crc").is_some() {
            local.crc = e.int_as("local_crc")?;
            local.csize = e.int_as("local_csize")?;
            local.usize = e.int_as("local_usize")?;
        }
        let descriptor = match e.opt_int("descriptor")? {
            None => None,
            Some(kind) => Some(Descriptor {
                signature: kind & 1 != 0,
                wide: kind & 2 != 0,
                crc: int_or(&e, "descriptor_crc", crc)?,
                csize: int_or(&e, "descriptor_csize", u64::from(csize))?,
                usize: int_or(&e, "descriptor_usize", u64::from(usize))?,
            }),
        };
        let central = Common {
            version: int_or(&e, "cd_version", local.version)?,
            flags: int_or(&e, "cd_flags", local.flags)?,
            method: int_or(&e, "cd_method", local.method)?,
            time: int_or(&e, "cd_time", local.time)?,
            date: int_or(&e, "cd_date", local.date)?,
            crc: int_or(&e, "cd_crc", crc)?,
            csize: int_or(&e, "cd_csize", csize)?,
            usize: int_or(&e, "cd_usize", usize)?,
        };
        let before = zip_bytes(&e, &mem, "before")?;
        let offset = u32_of(out.len() + before.len(), "archive")?;
        if name.len() > 0xFFFF {
            return Err(e.error("`name` is longer than 65535 bytes"));
        }
        let entry = Built {
            before,
            local,
            extra: e.bytes("extra")?,
            data,
            descriptor,
            central,
            made_by: e.int_as("made_by")?,
            cd_name: e.text_or_bytes("cd_name")?.unwrap_or_else(|| name.clone()),
            cd_extra: e.bytes("cd_extra")?,
            comment: e.text_or_bytes("comment")?.unwrap_or_default(),
            disk: int_or(&e, "disk", 0)?,
            internal: e.int_as("internal")?,
            external: e.int_as("external")?,
            offset,
            name,
        };
        z::write_local(&mut out, &entry_of(&entry));
        built.push(entry);
    }
    out.extend(blob(&b, &mem, "gap")?);
    let cd_offset = u32::try_from(out.len()).map_err(|_| b.error("archive over 4 GiB"))?;
    for x in &built {
        z::write_central(&mut out, &entry_of(x));
    }
    let cd_size = u32::try_from(out.len()).map_err(|_| b.error("archive over 4 GiB"))? - cd_offset;
    out.extend(blob(&b, &mem, "zip64")?);
    let n = u16::try_from(built.len()).unwrap_or(u16::MAX);
    let end = End {
        disk: int_or(&b, "disk", 0)?,
        cd_disk: int_or(&b, "cd_disk", 0)?,
        disk_entries: int_or(&b, "disk_entries", n)?,
        entries: int_or(&b, "total_entries", n)?,
        cd_size,
        cd_offset,
    };
    z::write_end(
        &mut out,
        &end,
        &b.text_or_bytes("comment")?.unwrap_or_default(),
    );
    out.extend(blob(&b, &mem, "trailer")?);
    Ok(out)
}
