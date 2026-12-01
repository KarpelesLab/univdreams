//! Firmware containers: files that wrap other images — Intel HEX,
//! S-records, TI-TXT, gzip, … — decompiled as the container's
//! structure plus each payload decompiled on its own.
//!
//! The `.ud` shape (lowered by
//! [`lower_any`](crate::translate::compile::lower_any)):
//!
//! ```text
//! @module {
//!     arch: "unknown",          // the payload's CPU, when known
//!     format: "ihex",
//!     build: {
//!         …how the container wraps its payload…,
//!         parts: {
//!             segment_0: { …the payload's own @module fields… },
//!         },
//!     },
//! }
//! @section("segment_0", 0x8000) {
//!     …the payload's items: functions, @raw, nested sections…
//! }
//! ```
//!
//! Each payload is whatever [`decompile_embedded`] makes of it — an
//! ELF or PE decompiled as such, another container, or a flat image
//! (disassembled when its CPU has a SLEIGH spec). The container's
//! fields describe everything else: record layout, line endings,
//! checksums, headers, compressed streams kept as bytes.
//!
//! [`decompile_container`] checks that the result compiles back to the
//! input byte for byte; if it doesn't, it retries with every payload
//! kept as plain bytes, then gives up.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

use std::collections::HashMap;

use crate::ast::{Field, Item, Module, UdFile, Value};
use crate::format::text_records::Case;

/// Containers nested deeper than this are kept as bytes.
const MAX_DEPTH: usize = 4;

/// Byte strings up to this size are written inline as lists; larger
/// ones become a part of their own.
const INLINE_BLOB: usize = 64;

/// Whether `bytes` start like one of the containers handled here (a
/// cheap check; [`decompile_container`] may still decline).
#[must_use]
pub fn looks_like_container(bytes: &[u8]) -> bool {
    let first = bytes
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace() && ![0xEF, 0xBB, 0xBF].contains(b));
    matches!(first, Some(b':' | b'S' | b'@')) || bytes.starts_with(&crate::format::gzip::MAGIC)
}

/// Decompile `bytes` as a container, if one of the known formats
/// parses it, checked to compile back byte for byte. `arch` names the
/// payload's CPU when the caller knows it.
#[must_use]
pub fn decompile_container(bytes: &[u8], arch: Option<&str>) -> Option<UdFile> {
    for opaque in [false, true] {
        let ast = build(bytes, arch, 0, opaque)?;
        if compiles_back(&ast, bytes) {
            return Some(ast);
        }
    }
    None
}

/// Whether `ast`, printed and parsed back, lowers to `bytes`.
fn compiles_back(ast: &UdFile, bytes: &[u8]) -> bool {
    let text = crate::ast::emit(ast);
    let Ok(parsed) = crate::translate::compile::parse(&text) else {
        return false;
    };
    crate::translate::compile::lower_any(&parsed).is_ok_and(|out| out == bytes)
}

/// Decompile an image found inside a container: an ELF, PE or Mach-O
/// as such, a nested container, otherwise a flat image of `arch` at
/// `load_addr`. With `opaque`, nested images are kept as bytes.
#[must_use]
pub fn decompile_embedded(
    bytes: &[u8],
    arch: Option<&str>,
    load_addr: u64,
    depth: usize,
    opaque: bool,
) -> UdFile {
    let flat = || super::decompile_raw_opaque(bytes, arch.unwrap_or("unknown"), load_addr);
    if opaque {
        return super::raw::decompile_raw_opaque(bytes, "unknown", load_addr);
    }
    if crate::format::elf::is_elf64_le(bytes) {
        if let Ok(elf) = crate::format::elf::Elf64File::parse(bytes)
            && let Ok(v) = super::decompile_verified(&elf, bytes)
        {
            return v.ast;
        }
        return flat();
    }
    if crate::format::pe::is_pe(bytes) && !crate::format::ne::is_ne(bytes) {
        if let Ok(pe) = crate::format::pe::PeFile::parse(bytes) {
            return super::decompile_pe_verified(&pe).ast;
        }
        return flat();
    }
    if depth < MAX_DEPTH
        && let Some(ast) = build(bytes, arch, depth + 1, false)
    {
        return ast;
    }
    flat()
}

/// A container's `build` fields from its bytes, its payloads added to
/// the [`Builder`]; `None` (with nothing added) if it isn't one.
type ParseFn = fn(&[u8], &mut Builder) -> Option<Vec<Field>>;

/// Every container format, tried in order.
const FORMATS: &[(&str, ParseFn)] = &[
    ("ihex", ihex),
    ("srec", srec),
    ("titxt", titxt),
    ("gzip", gzip),
];

/// The container `bytes` parse as, with each payload decompiled, not
/// yet checked.
fn build(bytes: &[u8], arch: Option<&str>, depth: usize, opaque: bool) -> Option<UdFile> {
    let mut b = Builder {
        arch,
        depth,
        opaque,
        parts: Vec::new(),
        items: Vec::new(),
    };
    for (format, parse) in FORMATS {
        if let Some(fields) = parse(bytes, &mut b) {
            return Some(b.finish(format, fields));
        }
    }
    None
}

/// Collects a container's payload sections and their `parts` entries.
struct Builder<'a> {
    arch: Option<&'a str>,
    depth: usize,
    opaque: bool,
    parts: Vec<Field>,
    items: Vec<Item>,
}

impl Builder<'_> {
    /// Add payload `name`, `bytes` at `addr`, decompiled as what it is.
    fn part(&mut self, name: &str, addr: u64, bytes: &[u8]) {
        let inner = decompile_embedded(bytes, self.arch, addr, self.depth, self.opaque);
        self.push(name, addr, inner);
    }

    /// Add `bytes` as part `name`, kept as bytes.
    fn raw_part(&mut self, name: &str, bytes: &[u8]) {
        let inner = super::raw::decompile_raw_opaque(bytes, "unknown", 0);
        self.push(name, 0, inner);
    }

    fn push(&mut self, name: &str, addr: u64, inner: UdFile) {
        self.parts
            .push(field(name, Value::Block(inner.module.fields)));
        self.items.push(Item::Section {
            name: name.into(),
            addr,
            items: inner.items,
        });
    }

    /// Add container bytes `name` to `fields` inline when small, as a
    /// part when large; nothing when empty.
    fn blob(&mut self, fields: &mut Vec<Field>, name: &str, bytes: &[u8]) {
        if bytes.is_empty() {
        } else if bytes.len() <= INLINE_BLOB {
            fields.push(field(name, byte_list(bytes)));
        } else {
            self.raw_part(name, bytes);
        }
    }

    fn finish(self, format: &str, mut fields: Vec<Field>) -> UdFile {
        fields.push(field("parts", Value::Block(self.parts)));
        UdFile {
            module: Module {
                fields: vec![
                    field("arch", Value::String(self.arch.unwrap_or("unknown").into())),
                    field("format", Value::String(format.into())),
                    field("build", Value::Block(fields)),
                ],
            },
            items: self.items,
        }
    }
}

fn field(name: &str, value: Value) -> Field {
    Field {
        name: name.into(),
        value,
    }
}

fn int(name: &str, n: impl Into<u64>) -> Field {
    field(name, Value::Int(n.into()))
}

fn byte_list(bytes: &[u8]) -> Value {
    Value::List(bytes.iter().map(|b| Value::Int(u64::from(*b))).collect())
}

/// `bytes` as a string field when they are UTF-8, else as a list.
fn text_or_bytes(name: &str, bytes: &[u8]) -> Field {
    match std::str::from_utf8(bytes) {
        Ok(s) => field(name, Value::String(s.into())),
        Err(_) => field(name, byte_list(bytes)),
    }
}

/// The most common of `items`, or `default` when there are none.
fn most_common<T: Copy + Eq + std::hash::Hash>(items: impl Iterator<Item = T>, default: T) -> T {
    let mut counts: HashMap<T, usize> = HashMap::new();
    let mut order = Vec::new();
    for i in items {
        let c = counts.entry(i).or_insert(0);
        if *c == 0 {
            order.push(i);
        }
        *c += 1;
    }
    // The first seen wins a tie.
    order
        .into_iter()
        .fold(None, |best: Option<T>, i| match best {
            Some(b) if counts[&b] >= counts[&i] => Some(b),
            _ => Some(i),
        })
        .unwrap_or(default)
}

/// Contiguous payload segments, in file order, from `(address, data)`
/// pieces; `None` if two segments overlap.
fn segments<'a>(pieces: impl Iterator<Item = (u64, &'a [u8])>) -> Option<Vec<(u64, Vec<u8>)>> {
    let mut segs: Vec<(u64, Vec<u8>)> = Vec::new();
    for (addr, data) in pieces {
        match segs.last_mut() {
            Some((start, bytes)) if *start + bytes.len() as u64 == addr => {
                bytes.extend_from_slice(data);
            }
            _ => segs.push((addr, data.to_vec())),
        }
    }
    let mut sorted: Vec<(u64, u64)> = segs
        .iter()
        .map(|(a, b)| (*a, a.checked_add(b.len() as u64)))
        .map(|(a, e)| e.map(|e| (a, e)))
        .collect::<Option<_>>()?;
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0].1 > w[1].0) {
        return None;
    }
    Some(segs)
}

/// Add each segment as part `segment_<n>`.
fn add_segments(b: &mut Builder, segs: &[(u64, Vec<u8>)]) {
    for (i, (addr, bytes)) in segs.iter().enumerate() {
        b.part(&format!("segment_{i}"), *addr, bytes);
    }
}

/// Fields for a record that differs from the file's defaults.
fn quirks(
    out: &mut Vec<Field>,
    case: Case,
    default_case: Case,
    eol: &str,
    default_eol: &str,
    checksum: Option<u8>,
) {
    if case != Case::Neutral && case != default_case {
        out.push(field("case", Value::String(case.name().into())));
    }
    if eol != default_eol {
        out.push(field("eol", Value::String(eol.into())));
    }
    if let Some(c) = checksum {
        out.push(int("checksum", c));
    }
}

/// A run of equal-length data records being collected.
struct Run {
    /// Index of the run's block in the record list.
    entry: usize,
    next_addr: u64,
    len: u64,
    count: u64,
    rtype: u8,
}

/// Extend the open run with a regular record at `addr` of `len` bytes,
/// or start a new entry. `regular` records have the default case and
/// line ending and a correct checksum; others get an entry of their
/// own.
fn add_data(
    entries: &mut Vec<Vec<Field>>,
    run: &mut Option<Run>,
    rtype: Option<u8>,
    addr: u64,
    len: u64,
    regular: bool,
    quirk_fields: Vec<Field>,
) {
    if regular
        && let Some(r) = run.as_mut()
        && r.next_addr == addr
        && r.len == len
        && rtype.is_none_or(|t| t == r.rtype)
    {
        r.count += 1;
        r.next_addr += len;
        let count = r.count;
        set_int(&mut entries[r.entry], "count", count);
        return;
    }
    let mut e = Vec::new();
    if let Some(t) = rtype {
        e.push(int("type", t));
    }
    e.push(int("addr", addr));
    e.push(int("len", len));
    e.push(int("count", 1u64));
    e.extend(quirk_fields);
    entries.push(e);
    *run = regular.then(|| Run {
        entry: entries.len() - 1,
        next_addr: addr + len,
        len,
        count: 1,
        rtype: rtype.unwrap_or(0),
    });
}

fn set_int(fields: &mut [Field], name: &str, n: u64) {
    if let Some(f) = fields.iter_mut().find(|f| f.name == name) {
        f.value = Value::Int(n);
    }
}

fn entry_list(entries: Vec<Vec<Field>>) -> Value {
    Value::List(entries.into_iter().map(Value::Block).collect())
}

fn ihex(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::ihex::IhexFile;
    let f = IhexFile::parse(bytes)?;
    if f.write_to_vec() != bytes {
        return None;
    }
    let data = f.records.iter().filter(|r| r.rtype == 0);
    let segs = segments(data.map(|r| (r.abs_addr(), r.data.as_slice())))?;
    let case = most_common(
        f.records
            .iter()
            .map(|r| r.case)
            .filter(|c| *c != Case::Neutral),
        Case::Upper,
    );
    let eol = most_common(f.records.iter().map(|r| r.eol), "\r\n");
    let mut entries = Vec::new();
    let mut run = None;
    for r in &f.records {
        let sum = (r.checksum != r.computed_checksum()).then_some(r.checksum);
        let mut q = Vec::new();
        quirks(&mut q, r.case, case, r.eol, eol, sum);
        if r.rtype == 0 {
            let regular = q.is_empty();
            add_data(
                &mut entries,
                &mut run,
                None,
                r.abs_addr(),
                r.data.len() as u64,
                regular,
                q,
            );
        } else {
            let mut e = vec![
                int("type", r.rtype),
                int("addr", r.addr),
                field("data", byte_list(&r.data)),
            ];
            e.extend(q);
            entries.push(e);
            run = None;
        }
    }
    let mut fields = vec![
        field("case", Value::String(case.name().into())),
        field("eol", Value::String(eol.into())),
    ];
    if !f.prefix.is_empty() {
        fields.push(field("prefix", byte_list(&f.prefix)));
    }
    fields.push(field("records", entry_list(entries)));
    b.blob(&mut fields, "trailer", &f.trailer);
    add_segments(b, &segs);
    Some(fields)
}

fn srec(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::srec::{SrecFile, is_data};
    let f = SrecFile::parse(bytes)?;
    if f.write_to_vec() != bytes {
        return None;
    }
    let data = f.records.iter().filter(|r| is_data(r.rtype));
    let segs = segments(data.map(|r| (r.addr, r.data.as_slice())))?;
    let case = most_common(
        f.records
            .iter()
            .map(|r| r.case)
            .filter(|c| *c != Case::Neutral),
        Case::Upper,
    );
    let eol = most_common(f.records.iter().map(|r| r.eol), "\r\n");
    let mut entries = Vec::new();
    let mut run = None;
    for r in &f.records {
        let sum = (r.checksum != r.computed_checksum()).then_some(r.checksum);
        let mut q = Vec::new();
        quirks(&mut q, r.case, case, r.eol, eol, sum);
        if is_data(r.rtype) {
            let regular = q.is_empty();
            if run.as_ref().is_some_and(|x: &Run| x.rtype != r.rtype) {
                run = None;
            }
            add_data(
                &mut entries,
                &mut run,
                Some(r.rtype),
                r.addr,
                r.data.len() as u64,
                regular,
                q,
            );
        } else {
            let mut e = vec![
                int("type", r.rtype),
                int("addr", r.addr),
                field("data", byte_list(&r.data)),
            ];
            e.extend(q);
            entries.push(e);
            run = None;
        }
    }
    let mut fields = vec![
        field("case", Value::String(case.name().into())),
        field("eol", Value::String(eol.into())),
    ];
    if !f.prefix.is_empty() {
        fields.push(field("prefix", byte_list(&f.prefix)));
    }
    fields.push(field("records", entry_list(entries)));
    b.blob(&mut fields, "trailer", &f.trailer);
    add_segments(b, &segs);
    Some(fields)
}

/// TI-TXT defaults: the most common case, line ending, separator and
/// line tail.
fn titxt_defaults(lines: &[crate::format::titxt::Line]) -> (Case, &'static str, &[u8], &[u8]) {
    use crate::format::titxt::Line;
    let data_lines = || {
        lines.iter().filter_map(|l| match l {
            Line::Data { sep, tail, .. } => Some((sep.as_slice(), tail.as_slice())),
            _ => None,
        })
    };
    let cases = lines.iter().filter_map(|l| match l {
        Line::Origin { case, .. } | Line::Data { case, .. } => Some(*case),
        Line::Other { .. } => None,
    });
    let eols = lines.iter().map(|l| match l {
        Line::Origin { eol, .. } | Line::Data { eol, .. } | Line::Other { eol, .. } => *eol,
    });
    (
        most_common(cases.filter(|c| *c != Case::Neutral), Case::Upper),
        most_common(eols, "\r\n"),
        most_common(data_lines().map(|(sep, _)| sep), b" "),
        most_common(data_lines().map(|(_, tail)| tail), b""),
    )
}

fn str_field(name: &str, bytes: &[u8]) -> Option<Field> {
    Some(field(
        name,
        Value::String(String::from_utf8(bytes.to_vec()).ok()?),
    ))
}

fn titxt(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::titxt::{Line, TiTxtFile};
    let file = TiTxtFile::parse(bytes)?;
    if file.write_to_vec() != bytes {
        return None;
    }
    let (case, eol, sep, tail) = titxt_defaults(&file.lines);
    let mut entries = Vec::new();
    let mut pieces = Vec::new();
    let mut run = None;
    let mut cursor = 0u64;
    for line in &file.lines {
        match line {
            Line::Origin {
                addr,
                digits,
                case: line_case,
                eol: line_eol,
            } => {
                let mut fs = vec![int("origin", *addr), int("digits", *digits)];
                quirks(&mut fs, *line_case, case, line_eol, eol, None);
                entries.push(fs);
                run = None;
                cursor = *addr;
            }
            Line::Data {
                data,
                sep: line_sep,
                tail: line_tail,
                case: line_case,
                eol: line_eol,
            } => {
                let mut quirk = Vec::new();
                quirks(&mut quirk, *line_case, case, line_eol, eol, None);
                if line_sep.as_slice() != sep && data.len() > 1 {
                    quirk.push(str_field("separator", line_sep)?);
                }
                if line_tail.as_slice() != tail {
                    quirk.push(str_field("line_tail", line_tail)?);
                }
                let regular = quirk.is_empty();
                let len = data.len() as u64;
                add_data(&mut entries, &mut run, None, cursor, len, regular, quirk);
                pieces.push((cursor, data.as_slice()));
                cursor += len;
            }
            Line::Other {
                text,
                eol: line_eol,
            } => {
                let mut fs = vec![str_field("text", text)?];
                quirks(&mut fs, Case::Neutral, case, line_eol, eol, None);
                entries.push(fs);
                run = None;
            }
        }
    }
    let segs = segments(pieces.iter().copied())?;
    let mut fields = vec![
        field("case", Value::String(case.name().into())),
        field("eol", Value::String(eol.into())),
        str_field("separator", sep)?,
        str_field("line_tail", tail)?,
    ];
    if !file.prefix.is_empty() {
        fields.push(field("prefix", byte_list(&file.prefix)));
    }
    fields.push(field("lines", entry_list(entries)));
    b.blob(&mut fields, "trailer", &file.trailer);
    add_segments(b, &segs);
    Some(fields)
}

fn gzip(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::gzip::GzipFile;
    let g = GzipFile::parse(bytes)?;
    if g.write_to_vec() != bytes {
        return None;
    }
    let h = &g.header;
    let mut fields = vec![
        int("flags", h.flags),
        int("mtime", h.mtime),
        int("xfl", h.xfl),
        int("os", h.os),
    ];
    if let Some(e) = &h.extra {
        fields.push(field("extra", byte_list(e)));
    }
    if let Some(n) = &h.name {
        fields.push(text_or_bytes("name", n));
    }
    if let Some(c) = &h.comment {
        fields.push(text_or_bytes("comment", c));
    }
    if let Some(c) = h.hcrc {
        fields.push(int("hcrc", c));
    }
    fields.push(int("crc32", g.crc32));
    fields.push(int("isize", g.isize));
    b.blob(&mut fields, "trailer", &g.trailer);
    b.part("payload", 0, &g.payload);
    b.raw_part("deflate", &g.stream);
    Some(fields)
}
