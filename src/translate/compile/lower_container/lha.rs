//! Lower Award BIOS images / LHA member chains (see the decompile
//! side, `decompile::container::lha`).

use super::{Fields, Memory, Result, lower_parts};
use crate::ast::UdFile;
use crate::format::lha::{self, Header};
use crate::format::tiano::{self, Lh5Text, lh5_encode};

fn part<'m>(f: &Fields, mem: &'m Memory, name: &str) -> Result<&'m [u8]> {
    mem.part(name)
        .ok_or_else(|| f.error(format!("no part `{name}`")))
}

pub(super) fn lower_lha(mut file: UdFile) -> Result<Vec<u8>> {
    let parts = lower_parts(&mut file, "lha")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "lha")?;
    let mut out = Vec::new();
    // The text buffer ar002's encoder left after each member.
    let mut left: Vec<Lh5Text> = Vec::new();
    for v in b.list("items")? {
        let e = b.entry(v)?;
        if e.get("fill").is_some() {
            let fill: u8 = e.int_as("fill")?;
            out.resize(out.len() + e.int_as::<usize>("len")?, fill);
            continue;
        }
        if e.get("bytes").is_some() {
            out.extend(e.bytes("bytes")?);
            continue;
        }
        if e.get("part").is_some() {
            out.extend_from_slice(part(&e, &mem, e.str("part")?)?);
            continue;
        }
        let data = part(&e, &mem, e.str("data")?)?;
        let method = e.str("method")?;
        let mut state = if e.get("fresh").is_some() {
            Lh5Text::default()
        } else if e.get("after").is_some() {
            let k: usize = e.int_as("after")?;
            left.get(k)
                .cloned()
                .ok_or_else(|| e.error(format!("no member {k} before this one")))?
        } else {
            left.last().cloned().unwrap_or_default()
        };
        let made = lh5_encode(data, &mut state);
        left.push(state);
        let stream = match method {
            "lh5" => {
                let kept = match e.get("stream") {
                    Some(_) => Some(part(&e, &mem, e.str("stream")?)?).filter(|s| {
                        u32::try_from(data.len())
                            .ok()
                            .and_then(|n| lha::decode_lh5(s, n))
                            .as_deref()
                            == Some(data)
                    }),
                    None => None,
                };
                match (kept, made) {
                    (Some(s), _) => s.to_vec(),
                    (None, Some(s)) => s,
                    // ar002 would store data it can't pack; a stream
                    // all the same, from the EFI 1.1 compressor.
                    (None, None) => {
                        let c = tiano::compress(data, tiano::Version::Efi);
                        c[8..c.len() - 1].to_vec()
                    }
                }
            }
            // ar002 tried to pack it first: the buffer shows it.
            "lh0" => data.to_vec(),
            other => return Err(e.error(format!("unknown method `{other}`"))),
        };
        let name = e
            .text_or_bytes("name")?
            .ok_or_else(|| e.error("missing field `name`"))?;
        if name.len() > 230 {
            return Err(e.error("`name` is longer than 230 bytes"));
        }
        let size = |n: usize| u32::try_from(n).map_err(|_| e.error("member over 4 GiB"));
        let mut h = Header {
            method: *format!("-{method}-")
                .as_bytes()
                .first_chunk()
                .expect("5 bytes"),
            csize: size(stream.len())?,
            osize: size(data.len())?,
            time: e.int_as("time")?,
            attr: e.opt_int("attr")?.map_or(Ok(0x20), |_| e.int_as("attr"))?,
            name,
            crc: e
                .opt_int("crc")?
                .map_or_else(|| Ok(lha::crc16(data)), |_| e.int_as("crc"))?,
            os: e.opt_int("os")?.map_or(Ok(0x20), |_| e.int_as("os"))?,
            sum: 0,
        };
        h.sum = e
            .opt_int("sum")?
            .map_or_else(|| Ok(h.derived_sum()), |_| e.int_as("sum"))?;
        out.extend(h.write_to_vec());
        out.extend(stream);
    }
    Ok(out)
}
