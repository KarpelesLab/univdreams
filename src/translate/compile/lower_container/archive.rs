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

pub(super) fn lower_ar(file: &UdFile) -> Result<Vec<u8>> {
    use crate::format::ar::{ArFile, Member};
    let parts = lower_parts(file, "ar")?;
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

pub(super) fn lower_tar(file: &UdFile) -> Result<Vec<u8>> {
    use crate::format::tar::{Entry, FIELDS, TarFile, checksum, checksum_field, size_field};
    let parts = lower_parts(file, "tar")?;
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
