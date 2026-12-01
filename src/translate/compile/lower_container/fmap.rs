//! Lower Chromium / coreboot flash images (see the decompile side,
//! `decompile::container::fmap`).

use super::{Fields, Memory, Result, lower_parts};
use crate::ast::UdFile;
use crate::format::fmap::{Area, Fmap};

/// A 32-byte NUL-padded name field.
fn name32(f: &Fields, name: &str) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    let given = f
        .text_or_bytes(name)?
        .ok_or_else(|| f.error(format!("missing field `{name}`")))?;
    out.get_mut(..given.len())
        .ok_or_else(|| f.error(format!("`{name}` is longer than 32 bytes")))?
        .copy_from_slice(&given);
    Ok(out)
}

pub(super) fn lower_fmap(mut file: UdFile) -> Result<Vec<u8>> {
    let parts = lower_parts(&mut file, "fmap")?;
    let mem = Memory(&parts);
    let b = Fields::build(&file.module, "fmap")?;
    let mut areas = Vec::new();
    for v in b.list("areas")? {
        let e = b.entry(v)?;
        areas.push(Area {
            offset: e.int_as("offset")?,
            size: e.int_as("size")?,
            name: name32(&e, "name")?,
            flags: e.int_as("flags")?,
        });
    }
    let mut map = Fmap {
        major: b.int_as("major")?,
        minor: b.int_as("minor")?,
        base: b.int("base")?,
        size: 0,
        name: name32(&b, "name")?,
        areas,
    };
    // Lay the pieces out with the map as a placeholder, then size and
    // write it.
    let mut out = Vec::new();
    let mut map_at = None;
    for v in b.list("layout")? {
        let e = b.entry(v)?;
        if e.get("map").is_some() {
            map_at = Some(out.len());
            out.resize(out.len() + map.len(), 0);
        } else if e.get("part").is_some() {
            let name = e.str("part")?;
            out.extend_from_slice(
                mem.part(name)
                    .ok_or_else(|| e.error(format!("no part `{name}`")))?,
            );
        } else {
            let fill: u8 = e.int_as("fill")?;
            out.resize(out.len() + e.int_as::<usize>("len")?, fill);
        }
    }
    let at = map_at.ok_or_else(|| b.error("`layout` has no `map` entry"))?;
    map.size = match b.opt_int("size")? {
        Some(_) => b.int_as("size")?,
        None => u32::try_from(out.len()).map_err(|_| b.error("image over 4 GiB"))?,
    };
    let table = map.write_to_vec();
    out[at..at + table.len()].copy_from_slice(&table);
    Ok(out)
}
