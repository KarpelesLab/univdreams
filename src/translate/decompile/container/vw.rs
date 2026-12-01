//! Volkswagen group flash files: ODIS `.frf` archives, the ODX flash
//! containers in them, and `.sgo` images (see [`crate::format::vw`]).

use super::archive::part_name;
use super::{Builder, INLINE_BLOB, byte_list, field, int};
use crate::ast::{Field, Value};
use crate::format::vw::{self, OdxPiece, Sgo};

/// An FRF file: the ZIP archive it decrypts to, part `archive`.
pub(super) fn frf(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    if !vw::is_frf(bytes) {
        return None;
    }
    let zip = vw::frf_crypt(bytes);
    crate::format::zip::Zip::parse(&zip)?;
    b.part("archive", 0, &zip);
    Some(Vec::new())
}

/// Whether an ODX `ENCRYPT-COMPRESS-METHOD` says the data is neither
/// compressed nor encrypted.
fn plain(method: Option<&str>) -> bool {
    method.is_none_or(|m| m.bytes().all(|c| c == b'0'))
}

/// An ODX flash container: its text in `layout`, each flash block's
/// data a part (code, when the block is neither compressed nor
/// encrypted).
pub(super) fn odx(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    if !vw::is_odx(bytes) {
        return None;
    }
    let pieces = vw::odx_pieces(bytes)?;
    let mut layout = Vec::new();
    let mut taken = Vec::new();
    for (i, p) in pieces.iter().enumerate() {
        match p {
            OdxPiece::Text(t) => match std::str::from_utf8(t) {
                Ok(s) => layout.push(Value::String(s.into())),
                Err(_) if t.len() <= INLINE_BLOB => layout.push(byte_list(t)),
                Err(_) => {
                    let name = format!("text_{i}");
                    b.raw_part(&name, t);
                    taken.push(name.clone());
                    layout.push(Value::Block(vec![field("text", Value::String(name))]));
                }
            },
            OdxPiece::Data {
                bytes,
                lower,
                method,
                name,
            } => {
                let part = part_name(name.unwrap_or(""), "data", i, &mut taken);
                if plain(*method) {
                    b.part(&part, 0, bytes);
                } else {
                    b.raw_part(&part, bytes);
                }
                let mut e = vec![field("data", Value::String(part))];
                if *lower {
                    e.push(int("lower", 1u64));
                }
                layout.push(Value::Block(e));
            }
        }
    }
    Some(vec![field("layout", Value::List(layout))])
}

/// An SGO file: its header fields, the bytes of its ident and KWP-2000
/// records, and its data blocks, each a part `block_<n>` with the
/// `0xFF` XOR undone (code at its address when the block is neither
/// compressed nor encrypted).
pub(super) fn sgo(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    let s = Sgo::parse(bytes)?;
    let mut fields = vec![
        int("version", s.version),
        field(
            "records",
            Value::List(s.records.iter().map(|&r| Value::Int(r.into())).collect()),
        ),
    ];
    if s.checksum != s.derived_checksum() {
        fields.push(int("checksum", s.checksum));
    }
    b.blob(&mut fields, "meta", &s.meta);
    let mut blocks = Vec::new();
    for (i, k) in s.blocks.iter().enumerate() {
        let name = format!("block_{i}");
        let mut e = vec![
            int("addr", k.addr),
            int("format", k.format),
            int("erase_start", k.erase_start),
            int("erase_end", k.erase_end),
            int("check_start", k.check_start),
            int("check_end", k.check_end),
            int("check", u16::from_be_bytes(k.checksum)),
        ];
        if k.size as usize != k.data.len() {
            e.push(int("size", k.size));
        }
        if k.format == 0 {
            b.part(&name, k.addr.into(), &k.data);
        } else {
            b.raw_part(&name, &k.data);
        }
        e.push(field("data", Value::String(name)));
        blocks.push(Value::Block(e));
    }
    fields.push(field("blocks", Value::List(blocks)));
    Some(fields)
}
