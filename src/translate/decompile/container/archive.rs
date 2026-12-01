//! Archives: `ar` (`.a`, `.deb`) — each member a part decompiled as
//! what it is.

use super::{Builder, INLINE_BLOB, byte_list, field, int};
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
