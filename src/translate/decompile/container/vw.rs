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
                size,
            } => {
                let part = part_name(name.unwrap_or(""), "data", i, &mut taken);
                let mut e = vec![field("data", Value::String(part.clone()))];
                if *lower {
                    e.push(int("lower", 1u64));
                }
                match unpack(*method, bytes, *size) {
                    Some(u) => {
                        b.part(&part, 0, &u.data);
                        e.extend(u.fields);
                        if let Some(stream) = u.kept {
                            let s = format!("{part}.stream");
                            b.raw_part(&s, &stream);
                            taken.push(s.clone());
                            e.push(field("stream", Value::String(s)));
                        }
                    }
                    None if plain(*method) => b.part(&part, 0, bytes),
                    None => b.raw_part(&part, bytes),
                }
                layout.push(Value::Block(e));
            }
        }
    }
    Some(vec![field("layout", Value::List(layout))])
}

/// A flash block's data decrypted and decompressed: the data, the
/// fields that say how, and the compressed stream when it has to be
/// kept.
struct Unpacked {
    data: Vec<u8>,
    fields: Vec<Field>,
    kept: Option<Vec<u8>>,
}

/// Undo an `ENCRYPT-COMPRESS-METHOD` with a published scheme: the
/// high digit the compression (`A` Simos LZSS, `1` legacy Simos, `0`
/// none), the low one the encryption (`0` none, `A` AES-128 under one
/// of the known keys, `1` Simos XOR). A decryption counts only when the
/// result decompresses to the size the data block declares (or the
/// stream's header does), the stream ending in at most 15 zero bytes.
fn unpack(method: Option<&str>, bytes: &[u8], size: Option<u64>) -> Option<Unpacked> {
    let m = method?.to_ascii_uppercase();
    let &[comp, crypt] = m.as_bytes() else {
        return None;
    };
    let text = |name: &str, v: &str| field(name, Value::String(v.into()));
    let mut tries: Vec<(Vec<Field>, Vec<u8>)> = Vec::new();
    match (comp, crypt) {
        (b'A' | b'1', b'0') => tries.push((Vec::new(), bytes.to_vec())),
        (b'A', b'A') => {
            for (name, key, iv) in &vw::AES_KEYS {
                let aes = crate::format::aes::Aes128::new(key);
                if let Some(plain) = aes.cbc_decrypt(iv, bytes) {
                    tries.push((vec![text("crypt", "aes"), text("key", name)], plain));
                }
            }
        }
        (b'1', b'1') => tries.push((vec![text("crypt", "xor")], vw::simos_xor(bytes))),
        // Nothing to check an uncompressed block against: the XOR
        // counts when it uncovers erased or zeroed flash.
        (b'0', b'1') => {
            let data = vw::simos_xor(bytes);
            return (blank(&data) > 2 * blank(bytes).max(bytes.len() / 64)).then(|| Unpacked {
                data,
                fields: vec![text("crypt", "xor")],
                kept: None,
            });
        }
        _ => return None,
    }
    for (mut fields, stream) in tries {
        if comp == b'A' {
            let size = usize::try_from(size?).ok()?;
            let Some((data, used)) = vw::lzss_decode(&stream, size) else {
                continue;
            };
            let tail = &stream[used..];
            if tail.len() >= 16 || tail.iter().any(|&b| b != 0) {
                continue;
            }
            fields.push(text("compress", "lzss"));
            if tail.len() != used.next_multiple_of(16) - used {
                fields.push(int("tail", tail.len() as u64));
            }
            let kept = (vw::lzss_encode(&data) != stream[..used]).then_some(stream);
            return Some(Unpacked { data, fields, kept });
        }
        if let Some(data) = vw::simos_decode(&stream) {
            fields.push(text("compress", "simos"));
            return Some(Unpacked {
                data,
                fields,
                kept: Some(stream),
            });
        }
    }
    None
}

/// How many of the first 64 KiB of `data` are `0x00` or `0xFF`.
fn blank(data: &[u8]) -> usize {
    data.iter()
        .take(1 << 16)
        .filter(|&&b| b == 0 || b == 0xFF)
        .count()
}

/// A zlib stream (the format's compression 1 when the data starts like
/// one) inflated, and the zlib level that re-makes it.
fn sgo_zlib(data: &[u8]) -> Option<(Vec<u8>, u8)> {
    use crate::format::gzip::{Deflater, inflate};
    let body = data.get(2..data.len().checked_sub(4)?)?;
    if data[0] != 0x78 || !u16::from_be_bytes([data[0], data[1]]).is_multiple_of(31) {
        return None;
    }
    let (out, used) = inflate(body)?;
    let adler = u32::from_be_bytes(data[data.len() - 4..].try_into().ok()?);
    if used != body.len() || vw::adler32(&out) != adler {
        return None;
    }
    let level = (1..=9)
        .rev()
        .find(|&l| Deflater::Zlib(l).deflate(&out) == body)?;
    Some((out, level))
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
        let zlib = (k.format >> 4 == 1).then(|| sgo_zlib(&k.data)).flatten();
        // The format byte is an ODX `ENCRYPT-COMPRESS-METHOD`.
        let unpacked = (zlib.is_none() && k.format != 0)
            .then(|| {
                let method = format!("{:02X}", k.format);
                unpack(Some(&method), &k.data, Some(k.size.into()))
            })
            .flatten();
        let shown = match (&zlib, &unpacked) {
            (Some((out, _)), _) => out.len(),
            (_, Some(u)) => u.data.len(),
            _ => k.data.len(),
        };
        if k.size as usize != shown {
            e.push(int("size", k.size));
        }
        if let Some((out, level)) = &zlib {
            e.push(field("zlib", super::byte_list(&k.data[..2])));
            e.push(int("level", *level));
            b.part(&name, k.addr.into(), out);
        } else if let Some(u) = unpacked {
            b.part(&name, k.addr.into(), &u.data);
            e.extend(u.fields);
            if let Some(stream) = u.kept {
                let s = format!("{name}.stream");
                b.raw_part(&s, &stream);
                e.push(field("stream", Value::String(s)));
            }
        } else if k.format == 0 {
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
