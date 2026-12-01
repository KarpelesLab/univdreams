//! Lower Volkswagen group flash files (see the decompile side,
//! `decompile::container::vw`).

use super::{Fields, Memory, Result, blob, lower_parts};
use crate::ast::{UdFile, Value};
use crate::format::vw::{self, Sgo, SgoBlock};

/// The bytes of part `name`.
fn part<'m>(f: &Fields, mem: &'m Memory, name: &str) -> Result<&'m [u8]> {
    mem.part(name)
        .ok_or_else(|| f.error(format!("no part `{name}`")))
}

pub(super) fn lower_frf(mut file: UdFile) -> Result<Vec<u8>> {
    let parts = lower_parts(&mut file, "frf")?;
    let b = Fields::build(&file.module, "frf")?;
    Ok(vw::frf_crypt(part(&b, &Memory(&parts), "archive")?))
}

pub(super) fn lower_odx(mut file: UdFile) -> Result<Vec<u8>> {
    let parts = lower_parts(&mut file, "odx")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "odx")?;
    let mut out = Vec::new();
    for v in b.list("layout")? {
        match v {
            Value::String(s) => out.extend_from_slice(s.as_bytes()),
            Value::Block(_) => {
                let e = b.entry(v)?;
                if e.get("text").is_some() {
                    out.extend_from_slice(part(&e, &mem, e.str("text")?)?);
                } else {
                    let data = part(&e, &mem, e.str("data")?)?;
                    let packed = pack(&e, &mem, data)?;
                    out.extend(vw::encode_hex(&packed, e.get("lower").is_some()));
                }
            }
            _ => out.extend(
                v.as_bytes()
                    .ok_or_else(|| b.error("`layout` holds text, bytes and blocks"))?
                    .iter(),
            ),
        }
    }
    Ok(out)
}

/// A flash block's data compressed and encrypted as its fields say:
/// the kept stream while it still decompresses to the data, else the
/// data compressed afresh.
fn pack(e: &Fields, mem: &Memory, data: &[u8]) -> Result<Vec<u8>> {
    let kept = match e.get("stream") {
        Some(_) => Some(part(e, mem, e.str("stream")?)?),
        None => None,
    };
    let packed = match e.get("compress").map(|_| e.str("compress")).transpose()? {
        None => data.to_vec(),
        Some("lzss") => {
            if let Some(s) =
                kept.filter(|s| vw::lzss_decode(s, data.len()).is_some_and(|(d, _)| d == data))
            {
                s.to_vec()
            } else {
                let mut s = vw::lzss_encode(data);
                let tail = match e.opt_int("tail")? {
                    Some(_) => e.int_as::<usize>("tail")?,
                    None => s.len().next_multiple_of(16) - s.len(),
                };
                s.resize(s.len() + tail, 0);
                s
            }
        }
        Some("simos") => {
            let kept = kept.ok_or_else(|| e.error("a `simos` block keeps its `stream`"))?;
            if vw::simos_decode(kept).as_deref() == Some(data) {
                kept.to_vec()
            } else {
                let header = kept
                    .first_chunk()
                    .ok_or_else(|| e.error("the kept stream is shorter than its header"))?;
                vw::simos_literals(header, data)
            }
        }
        Some(other) => return Err(e.error(format!("unknown `compress` {other:?}"))),
    };
    match e.get("crypt").map(|_| e.str("crypt")).transpose()? {
        None => Ok(packed),
        Some("xor") => Ok(vw::simos_xor(&packed)),
        Some("aes") => {
            let name = e.str("key")?;
            let (aes, iv) =
                vw::aes_key(name).ok_or_else(|| e.error(format!("no AES key {name:?}")))?;
            aes.cbc_encrypt(&iv, &packed)
                .ok_or_else(|| e.error("AES data is not a whole number of blocks"))
        }
        Some(other) => Err(e.error(format!("unknown `crypt` {other:?}"))),
    }
}

/// A 24-bit field.
fn u24(e: &Fields, name: &str) -> Result<u32> {
    let n: u32 = e.int_as(name)?;
    if n >> 24 != 0 {
        return Err(e.error(format!("`{name}` = {n:#x} is over 24 bits")));
    }
    Ok(n)
}

pub(super) fn lower_sgo(mut file: UdFile) -> Result<Vec<u8>> {
    let parts = lower_parts(&mut file, "sgo")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "sgo")?;
    let mut records = [0u32; 5];
    let list = b.list("records")?;
    if list.len() != records.len() {
        return Err(b.error("`records` holds five offsets"));
    }
    for (r, v) in records.iter_mut().zip(list) {
        *r = match v {
            Value::Int(n) => {
                u32::try_from(*n).map_err(|_| b.error("record offset over 32 bits"))?
            }
            _ => return Err(b.error("`records` holds integers")),
        };
    }
    let mut blocks = Vec::new();
    for v in b.list("blocks")? {
        let e = b.entry(v)?;
        let shown = part(&e, &mem, e.str("data")?)?;
        let size = match e.get("size") {
            Some(_) => u24(&e, "size")?,
            None => u32::try_from(shown.len())
                .ok()
                .filter(|n| n >> 24 == 0)
                .ok_or_else(|| e.error("block over 16 MiB"))?,
        };
        let data = match e.get("zlib") {
            Some(_) => {
                let level: u8 = e.int_as("level")?;
                let deflater = crate::format::gzip::Deflater::from_name("zlib", level)
                    .ok_or_else(|| e.error("`level` is 1 to 9"))?;
                let mut z = e.bytes("zlib")?;
                z.extend(deflater.deflate(shown));
                z.extend(vw::adler32(shown).to_be_bytes());
                z
            }
            None => pack(&e, &mem, shown)?,
        };
        let check: u16 = e.int_as("check")?;
        blocks.push(SgoBlock {
            addr: u24(&e, "addr")?,
            format: e.int_as("format")?,
            size,
            erase_start: u24(&e, "erase_start")?,
            erase_end: u24(&e, "erase_end")?,
            check_start: u24(&e, "check_start")?,
            check_end: u24(&e, "check_end")?,
            checksum: check.to_be_bytes(),
            data,
        });
    }
    let mut sgo = Sgo {
        version: b.int_as("version")?,
        checksum: 0,
        records,
        meta: blob(&b, &mem, "meta")?,
        blocks,
    };
    Ok(match b.opt_int("checksum")? {
        Some(_) => {
            sgo.checksum = b.int_as("checksum")?;
            sgo.write_to_vec()
        }
        None => sgo.write_derived(),
    })
}
