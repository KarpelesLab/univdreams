//! Archives: `ar` (`.a`, `.deb`), tar and ZIP — each member a part
//! decompiled as what it is.

use super::{Builder, INLINE_BLOB, byte_list, field, int, text_or_bytes};
use crate::ast::{Field, Value};

/// A space-padded text field: the text when re-padding it gives the
/// field back, else the bytes.
fn padded_text(name: &str, bytes: &[u8]) -> Field {
    let text = std::str::from_utf8(bytes)
        .ok()
        .map(|s| s.trim_end_matches(' '));
    match text {
        Some(t) if format!("{t:<width$}", width = bytes.len()).as_bytes() == bytes => {
            field(name, Value::String(t.into()))
        }
        _ => field(name, byte_list(bytes)),
    }
}

/// A part name for a member called `name`: the name made an
/// identifier (other characters become `_`), or `<fallback>_<i>` when
/// that is empty or taken.
pub(super) fn part_name(name: &str, fallback: &str, i: usize, taken: &mut Vec<String>) -> String {
    let mut id: String = name
        .trim_start_matches("./")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if id.starts_with(|c: char| c.is_ascii_digit() || c == '.') {
        id.insert(0, '_');
    }
    if id.is_empty()
        || taken.contains(&id)
        || ["deflate", "prefix", "trailer"].contains(&id.as_str())
    {
        id = format!("{fallback}_{i}");
    }
    taken.push(id.clone());
    id
}

pub(super) fn ar(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::ar::ArFile;
    let f = ArFile::parse(bytes)?;
    let mut members = Vec::new();
    let mut taken: Vec<String> = Vec::new();
    for (i, m) in f.members.iter().enumerate() {
        let mut e = vec![
            padded_text("name", &m.name),
            padded_text("date", &m.date),
            padded_text("uid", &m.uid),
            padded_text("gid", &m.gid),
            padded_text("mode", &m.mode),
        ];
        if format!("{:<10}", m.data.len()).as_bytes() != m.size {
            e.push(padded_text("size", &m.size));
        }
        if m.fmag != *b"`\n" {
            e.push(field("fmag", byte_list(&m.fmag)));
        }
        match (m.data.len() % 2 == 1, m.pad) {
            (true, Some(b'\n')) | (false, None) => {}
            (true, None) => e.push(int("pad", 0x100u64)),
            (_, Some(p)) => e.push(int("pad", p)),
        }
        if m.data.len() <= INLINE_BLOB {
            e.push(field("data", byte_list(&m.data)));
        } else {
            let shown = String::from_utf8_lossy(&m.name);
            let shown = shown.trim_end().trim_end_matches('/');
            let part = part_name(shown, "member", i, &mut taken);
            b.part(&part, 0, &m.data);
            e.push(field("part", Value::String(part)));
        }
        members.push(Value::Block(e));
    }
    let mut fields = vec![field("members", Value::List(members))];
    b.blob(&mut fields, "trailer", &f.trailer);
    Some(fields)
}

/// A NUL-padded text field: the text without its trailing NULs (when
/// UTF-8), else the bytes; `None` when it is all NULs.
fn nul_padded(name: &str, bytes: &[u8]) -> Option<Field> {
    let end = bytes.iter().rposition(|&c| c != 0)? + 1;
    Some(match std::str::from_utf8(&bytes[..end]) {
        Ok(s) => field(name, Value::String(s.into())),
        Err(_) => field(name, byte_list(bytes)),
    })
}

pub(super) fn tar(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::tar::{FIELDS, TarFile, checksum, checksum_field, size_field};
    let f = TarFile::parse(bytes)?;
    let mut entries = Vec::new();
    let mut taken: Vec<String> = Vec::new();
    for (i, t) in f.entries.iter().enumerate() {
        let h = &t.header;
        let mut e = Vec::new();
        for (name, at, len) in FIELDS {
            let value = &h[at..at + len];
            let derived = match name {
                "size" => size_field(t.data.len() as u64).is_some_and(|s| s == value),
                "chksum" => checksum_field(checksum(h)) == value,
                _ => false,
            };
            if !derived && let Some(fl) = nul_padded(name, value) {
                e.push(fl);
            }
        }
        if t.pad.iter().any(|&c| c != 0) {
            e.push(field("pad_bytes", byte_list(&t.pad)));
        }
        if t.data.len() <= INLINE_BLOB {
            if !t.data.is_empty() {
                e.push(field("data", byte_list(&t.data)));
            }
        } else {
            let path = String::from_utf8_lossy(&h[..100]);
            let path = path.trim_end_matches('\0');
            let part = part_name(path, "entry", i, &mut taken);
            b.part(&part, 0, &t.data);
            e.push(field("part", Value::String(part)));
        }
        entries.push(Value::Block(e));
    }
    let mut fields = vec![field("entries", Value::List(entries))];
    if !f.trailer.is_empty() && f.trailer.iter().all(|&c| c == 0) {
        fields.push(int("end", f.trailer.len() as u64));
    } else {
        b.blob(&mut fields, "trailer", &f.trailer);
    }
    Some(fields)
}

/// Deflated members larger than this aren't decompressed: the stream
/// is kept as it is.
const MAX_INFLATE: usize = 64 << 20;

/// Archives larger than this are left as bytes: inflating, re-deflating
/// and decompiling hundreds of megabytes of members takes too long.
const MAX_ZIP: usize = 64 << 20;

/// Members up to this size are tried at every compression level, not
/// just the one the entry's flags suggest.
const ALL_LEVELS: usize = 256 << 10;

/// The ported compressor that deflates `payload` to exactly `stream`:
/// the level the flags suggest first (normal 6, maximum 9, fast 2,
/// superfast 1), every level for small members.
fn find_deflater(
    payload: &[u8],
    stream: &[u8],
    flags: u16,
) -> Option<crate::format::gzip::Deflater> {
    use crate::format::gzip::Deflater;
    let hint = match (flags >> 1) & 3 {
        1 => 9,
        2 => 2,
        3 => 1,
        _ => 6,
    };
    let mut levels = vec![hint];
    if payload.len() <= ALL_LEVELS {
        levels.extend((1..=9).filter(|l| *l != hint));
    }
    levels
        .into_iter()
        .flat_map(|l| [Deflater::Zlib(l), Deflater::Gnu(l)])
        .find(|d| d.deflate(payload) == stream)
}

/// ZIP archives: each entry's header fields, its data (a deflated one
/// decompressed, the stream re-made by the zlib or GNU gzip port when
/// one reproduces it, else kept), its data descriptor and central
/// directory record; CRCs, sizes and offsets derived.
#[allow(clippy::many_single_char_names, clippy::too_many_lines)]
pub(super) fn zip(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::gzip::{crc32, inflate};
    use crate::format::zip::Zip;
    if bytes.len() > MAX_ZIP {
        return None;
    }
    let z = Zip::parse(bytes)?;
    let mut list = Vec::new();
    let mut taken = Vec::new();
    for (i, en) in z.entries.iter().enumerate() {
        let shown = String::from_utf8_lossy(en.name).into_owned();
        let name = part_name(&shown, "entry", i, &mut taken);
        let l = en.local;
        let mut e = vec![
            text_or_bytes("name", en.name),
            int("version", l.version),
            int("flags", l.flags),
            int("method", l.method),
            int("time", l.time),
            int("date", l.date),
        ];
        if !en.extra.is_empty() {
            e.push(field("extra", byte_list(en.extra)));
        }
        if en.before.len() > INLINE_BLOB {
            let p = format!("{name}.before");
            b.raw_part(&p, en.before);
            e.push(field("before", Value::String(p)));
        } else if !en.before.is_empty() {
            e.push(field("before", byte_list(en.before)));
        }
        // The payload, when the data is stored or deflated in the clear.
        let payload: Option<Vec<u8>> = match l.method {
            _ if l.flags & 1 != 0 => None,
            0 => Some(en.data.to_vec()),
            8 if (en.central.usize as usize) <= MAX_INFLATE => inflate(en.data)
                .filter(|(_, n)| *n == en.data.len())
                .map(|(o, _)| o),
            _ => None,
        };
        let (crc, usize) = if let Some(p) = &payload {
            (crc32(p), p.len() as u64)
        } else {
            e.push(int("crc", en.central.crc));
            e.push(int("usize", en.central.usize));
            (en.central.crc, u64::from(en.central.usize))
        };
        let csize = en.data.len() as u64;
        let real = (crc, csize, usize);
        // Local header values: the real ones, all zero, or as written.
        let lv = (l.crc, u64::from(l.csize), u64::from(l.usize));
        if lv == (0, 0, 0) && real != (0, 0, 0) {
            e.push(int("local_sizes", 0u64));
        } else if lv != real {
            e.push(int("local_crc", l.crc));
            e.push(int("local_csize", l.csize));
            e.push(int("local_usize", l.usize));
        }
        if let Some(d) = en.descriptor {
            e.push(int(
                "descriptor",
                u64::from(d.signature) + 2 * u64::from(d.wide),
            ));
            if (d.crc, d.csize, d.usize) != real {
                e.push(int("descriptor_crc", d.crc));
                e.push(int("descriptor_csize", d.csize));
                e.push(int("descriptor_usize", d.usize));
            }
        }
        match payload {
            Some(p) if l.method == 8 => {
                b.part(&name, 0, &p);
                e.push(field("data", Value::String(name.clone())));
                if let Some(d) = find_deflater(&p, en.data, l.flags) {
                    let (n, level) = d.name();
                    e.push(field("deflate", Value::String(n.into())));
                    e.push(int("level", level));
                } else {
                    let s = format!("{name}.stream");
                    b.raw_part(&s, en.data);
                    e.push(field("stream", Value::String(s)));
                }
            }
            Some(p) if p.len() > INLINE_BLOB => {
                b.part(&name, 0, &p);
                e.push(field("data", Value::String(name.clone())));
            }
            Some(p) => e.push(field("data", byte_list(&p))),
            None => {
                b.raw_part(&name, en.data);
                e.push(field("raw", Value::String(name.clone())));
            }
        }
        // The central directory record, where it differs.
        let c = en.central;
        e.push(int("made_by", en.made_by));
        for (k, lv, cv) in [
            ("cd_version", l.version, c.version),
            ("cd_flags", l.flags, c.flags),
            ("cd_method", l.method, c.method),
            ("cd_time", l.time, c.time),
            ("cd_date", l.date, c.date),
        ] {
            if lv != cv {
                e.push(int(k, cv));
            }
        }
        if (c.crc, u64::from(c.csize), u64::from(c.usize)) != real {
            e.push(int("cd_crc", c.crc));
            e.push(int("cd_csize", c.csize));
            e.push(int("cd_usize", c.usize));
        }
        if en.central_name != en.name {
            e.push(text_or_bytes("cd_name", en.central_name));
        }
        if !en.central_extra.is_empty() {
            e.push(field("cd_extra", byte_list(en.central_extra)));
        }
        if !en.comment.is_empty() {
            e.push(text_or_bytes("comment", en.comment));
        }
        if en.disk != 0 {
            e.push(int("disk", en.disk));
        }
        e.push(int("internal", en.internal));
        e.push(int("external", en.external));
        list.push(Value::Block(e));
    }
    let mut fields = vec![field("entries", Value::List(list))];
    b.blob(&mut fields, "gap", z.gap);
    b.blob(&mut fields, "zip64", z.zip64);
    let n = z.entries.len() as u64;
    let end = z.end;
    if (end.disk, end.cd_disk) != (0, 0) {
        fields.push(int("disk", end.disk));
        fields.push(int("cd_disk", end.cd_disk));
    }
    if (u64::from(end.disk_entries), u64::from(end.entries)) != (n, n) {
        fields.push(int("disk_entries", end.disk_entries));
        fields.push(int("total_entries", end.entries));
    }
    if !z.comment.is_empty() {
        fields.push(text_or_bytes("comment", z.comment));
    }
    b.blob(&mut fields, "trailer", z.trailer);
    Some(fields)
}
