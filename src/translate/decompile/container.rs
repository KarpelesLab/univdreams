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

mod archive;
mod cbfs;
mod firmware;
mod fmap;
mod lha;
mod uefi;
mod vw;

/// Containers nested deeper than this are kept as bytes.
const MAX_DEPTH: usize = 8;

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
    matches!(first, Some(b':' | b'S' | b'@'))
        || crate::format::cyacd::looks_like_cyacd(bytes)
        || crate::format::ti_boot::looks_like_ti_boot(bytes)
        || bytes.starts_with(&crate::format::gzip::MAGIC)
        || bytes.starts_with(&crate::format::dtb::MAGIC.to_be_bytes())
        || bytes.starts_with(&crate::format::uimage::MAGIC.to_be_bytes())
        || crate::format::mbn::Mbn::parse(bytes).is_some()
        || bytes.starts_with(crate::format::ar::MAGIC)
        || bytes.starts_with(&crate::format::trx::MAGIC)
        || bytes.starts_with(&crate::format::xz::MAGIC)
        || firmware::bzip2_header(bytes)
        || bytes.starts_with(&crate::format::android::MAGIC)
        || crate::format::dfu::Suffix::parse(bytes).is_some()
        || crate::format::uf2::Block::parse(bytes).is_some()
        || firmware::lzma_header(bytes)
        || bytes
            .get(..512)
            .is_some_and(|h| crate::format::tar::is_header(h.try_into().expect("512 bytes")))
        || looks_like_uefi(bytes)
        || crate::format::fmap::find(bytes).is_some()
        || bytes.starts_with(crate::format::cbfs::MAGIC)
        || bytes.starts_with(&crate::format::zip::LOCAL_SIG)
        || crate::format::optionrom::images(bytes).is_some()
        || crate::format::vw::is_frf(bytes)
        || bytes.starts_with(crate::format::vw::SGO_MAGIC)
        || crate::format::vw::is_odx(bytes)
        || crate::format::macho::fat_archs(bytes).is_some()
        || crate::format::lha::Header::parse(bytes).is_some()
}

/// A UEFI capsule, firmware volume, or flash image holding one.
fn looks_like_uefi(bytes: &[u8]) -> bool {
    use crate::format::uefi;
    uefi::CapsuleHeader::parse(bytes).is_some()
        || uefi::FvHeader::parse(bytes).is_some_and(|h| h.is_ffs())
        || uefi::flash_regions(bytes).is_some()
        || uefi::find_volumes(bytes).iter().any(|(_, h)| h.is_ffs())
}

/// Decompile `bytes` as a container, if one of the known formats
/// parses it, checked to compile back byte for byte. `arch` names the
/// payload's CPU when the caller knows it.
#[must_use]
pub fn decompile_container(bytes: &[u8], arch: Option<&str>) -> Option<UdFile> {
    for opaque in [false, true] {
        let ast = build(bytes, arch, 0, 0, opaque)?;
        if compiles_back(&ast, bytes) {
            return Some(ast);
        }
    }
    None
}

/// Containers larger than this are checked without printing and
/// parsing their payloads' items (see [`compiles_back`]). The full check
/// of a 32 MiB capsule would add about 5 s and 1.7 GB of peak memory to
/// its decompile, for a check its payloads already had.
const FULL_CHECK: usize = 4 << 20;

/// Whether `ast`, printed and parsed back, lowers to `bytes`.
///
/// For a large container (a 32 MiB flash image prints to half a
/// gigabyte), printing and parsing everything takes longer than
/// building it: there the payloads' items — which the decompilers that
/// made them have checked through text already — are left out of the
/// print-and-parse check of the container's own fields, and the AST is
/// lowered as it is.
fn compiles_back(ast: &UdFile, bytes: &[u8]) -> bool {
    use crate::translate::compile::{lower_any, lower_any_owned, parse};
    if bytes.len() > FULL_CHECK {
        let outline = outline(ast);
        return parse(&crate::ast::emit(&outline)).is_ok_and(|p| p == outline)
            && lower_any(ast).is_ok_and(|out| out == bytes);
    }
    let text = crate::ast::emit(ast);
    parse(&text)
        .ok()
        .and_then(|parsed| lower_any_owned(parsed).ok())
        .is_some_and(|out| out == bytes)
}

/// `ast` with only its fields and its (nested) sections, no other
/// items.
fn outline(ast: &UdFile) -> UdFile {
    fn sections(items: &[Item]) -> Vec<Item> {
        items
            .iter()
            .filter_map(|i| match i {
                Item::Section { name, addr, items } => Some(Item::Section {
                    name: name.clone(),
                    addr: *addr,
                    items: sections(items),
                }),
                _ => None,
            })
            .collect()
    }
    UdFile {
        module: ast.module.clone(),
        items: sections(&ast.items),
    }
}

/// Decompile an image found inside a container: an ELF, PE or Mach-O
/// as such, a nested container, otherwise a flat image of `arch` (or of
/// the CPU it looks like) at `load_addr`. With `opaque`, nested images
/// are kept as bytes.
#[must_use]
pub fn decompile_embedded(
    bytes: &[u8],
    arch: Option<&str>,
    load_addr: u64,
    depth: usize,
    opaque: bool,
) -> UdFile {
    decompile_entered(bytes, arch, load_addr, None, depth, opaque)
}

/// [`decompile_embedded`], a flat image's code entered at `entry` if a
/// header says where.
fn decompile_entered(
    bytes: &[u8],
    arch: Option<&str>,
    load_addr: u64,
    entry: Option<u64>,
    depth: usize,
    opaque: bool,
) -> UdFile {
    // A payload whose CPU nothing names gets the one it looks like.
    let arch_named = arch.filter(|&a| a != "unknown");
    let flat = || match (arch_named, entry) {
        (_, Some(entry)) => super::raw::decompile_raw_entry(bytes, arch_named, load_addr, entry),
        (Some(arch), None) => super::decompile_raw_opaque(bytes, arch, load_addr),
        (None, None) => super::raw::decompile_raw_guessed(bytes, load_addr).0,
    };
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
    if crate::format::macho::is_thin_macho(bytes) {
        if let Ok(macho) = crate::format::macho::MachoFile::parse(bytes) {
            return super::decompile_macho_verified(&macho).ast;
        }
        return flat();
    }
    if depth < MAX_DEPTH
        && let Some(ast) = build(bytes, arch, load_addr, depth + 1, false)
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
    ("macho_fat", firmware::macho_fat),
    ("uefi_capsule", uefi::capsule),
    ("uefi_fv", uefi::volume),
    ("cbfs", cbfs::cbfs),
    ("sgo", vw::sgo),
    ("odx", vw::odx),
    ("lha", lha::lha),
    ("zip", archive::zip),
    ("pci_rom", firmware::pci_rom),
    ("gzip", gzip),
    ("uimage", uimage),
    ("dtb", dtb),
    ("mbn", mbn),
    ("ar", archive::ar),
    ("trx", firmware::trx),
    ("android_boot", firmware::android_boot),
    ("xz", firmware::xz),
    ("bzip2", firmware::bzip2),
    ("dfu", firmware::dfu),
    ("uf2", firmware::uf2),
    ("tar", archive::tar),
    ("ihex", ihex),
    ("srec", srec),
    ("titxt", titxt),
    ("cyacd", cyacd),
    ("lzma", firmware::lzma),
    ("fmap", fmap::fmap),
    ("uefi_image", uefi::image),
    ("frf", vw::frf),
    ("ti_boot", firmware::ti_boot),
];

/// The container `bytes` parse as, with each payload decompiled, not
/// yet checked.
fn build(
    bytes: &[u8],
    arch: Option<&str>,
    load_addr: u64,
    depth: usize,
    opaque: bool,
) -> Option<UdFile> {
    let mut b = Builder {
        arch,
        module_arch: None,
        load_addr,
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
    /// The CPU the container's header names, for its `@module.arch`.
    module_arch: Option<&'static str>,
    /// Where the container's outer image is loaded: a compressed
    /// payload is loaded there too.
    load_addr: u64,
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

    /// Add payload `name` like [`Builder::part`], a flat image of
    /// `arch` unless `--arch` said otherwise.
    fn part_of_arch(&mut self, name: &str, addr: u64, bytes: &[u8], arch: Option<&str>) {
        self.entered_part(name, addr, bytes, arch, None);
    }

    /// Add payload `name` like [`Builder::part_of_arch`], code a header
    /// says is entered at `entry`.
    fn entered_part(
        &mut self,
        name: &str,
        addr: u64,
        bytes: &[u8],
        arch: Option<&str>,
        entry: Option<u64>,
    ) {
        let arch = self.arch.or(arch);
        let inner = decompile_entered(bytes, arch, addr, entry, self.depth, self.opaque);
        self.push(name, addr, inner);
    }

    /// Add `bytes` as part `name`, a flat image of `arch` (unless
    /// `--arch` said otherwise) at `addr` entered at `entry`, not
    /// looked into further.
    fn flat_part(&mut self, name: &str, addr: u64, bytes: &[u8], arch: &str, entry: u64) {
        let arch = self.arch.unwrap_or(arch);
        let inner = if self.opaque {
            super::raw::decompile_raw_opaque(bytes, "unknown", addr)
        } else {
            super::raw::decompile_raw_entry(bytes, Some(arch), addr, entry)
        };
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
                    field(
                        "arch",
                        Value::String(self.arch.or(self.module_arch).unwrap_or("unknown").into()),
                    ),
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
    Value::byte_list(bytes)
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

/// A payload segment: its address and bytes.
type Segment = (u64, Vec<u8>);

/// Contiguous payload segments, in file order, from `(address, data)`
/// pieces, and whether any two overlap (a file that writes some
/// addresses twice); `None` if a segment runs past 2^64.
fn segments<'a>(pieces: impl Iterator<Item = (u64, &'a [u8])>) -> Option<(Vec<Segment>, bool)> {
    let mut segs: Vec<Segment> = Vec::new();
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
    let overlap = sorted.windows(2).any(|w| w[0].1 > w[1].0);
    Some((segs, overlap))
}

/// Name the segment each data-record entry reads from, for a file
/// whose segments overlap: an address alone doesn't say which.
/// Segments are rebuilt from the entries with the rule [`segments`]
/// uses.
fn pin_segments(entries: &mut [Vec<Field>]) {
    let get = |e: &[Field], name: &str| {
        e.iter().find_map(|f| match f.value {
            Value::Int(n) if f.name == name => Some(n),
            _ => None,
        })
    };
    let mut seg: Option<(usize, u64)> = None;
    for e in entries {
        let (Some(addr), Some(len), Some(count)) = (get(e, "addr"), get(e, "len"), get(e, "count"))
        else {
            continue;
        };
        let index = match seg {
            Some((i, end)) if end == addr => i,
            Some((i, _)) => i + 1,
            None => 0,
        };
        seg = Some((index, addr + len * count));
        e.push(field("part", Value::String(format!("segment_{index}"))));
    }
}

/// Add each segment as part `segment_<n>`.
fn add_segments(b: &mut Builder, segs: &[Segment]) {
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
    let (segs, overlap) = segments(data.map(|r| (r.abs_addr(), r.data.as_slice())))?;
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
    if overlap {
        pin_segments(&mut entries);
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
    let (segs, overlap) = segments(data.map(|r| (r.addr, r.data.as_slice())))?;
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
    if overlap {
        pin_segments(&mut entries);
    }
    fields.push(field("records", entry_list(entries)));
    b.blob(&mut fields, "trailer", &f.trailer);
    add_segments(b, &segs);
    Some(fields)
}

/// A run is consecutive, equal-sized rows in one flash array. Give
/// each run its own part, even for repeated writes to the same rows.
/// Offsets are relative to the array, including any ECC bytes.
fn cyacd(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::cyacd::CyacdFile;
    let f = CyacdFile::parse(bytes)?;
    let case = most_common(
        f.rows
            .iter()
            .map(|r| r.case)
            .filter(|c| *c != Case::Neutral),
        Case::Upper,
    );
    let eol = most_common(f.rows.iter().map(|r| r.eol), f.eol);
    let mut fields = vec![
        int("silicon_id", f.silicon_id),
        int("silicon_rev", f.silicon_rev),
        int("checksum_type", f.checksum_type),
        field("case", Value::String(case.name().into())),
        field("eol", Value::String(eol.into())),
    ];
    if f.case != Case::Neutral && f.case != case {
        fields.push(field("header_case", Value::String(f.case.name().into())));
    }
    if f.eol != eol {
        fields.push(field("header_eol", Value::String(f.eol.into())));
    }
    b.blob(&mut fields, "prefix", &f.prefix);
    let mut runs = Vec::new();
    for rows in f.rows.chunk_by(|a, b| {
        a.array == b.array && a.row.checked_add(1) == Some(b.row) && a.data.len() == b.data.len()
    }) {
        let first = &rows[0];
        let len = first.data.len() as u64;
        let mut entry = vec![
            int("array", first.array),
            int("row", first.row),
            int("len", len),
        ];
        let mut overrides = Vec::new();
        let mut payload = Vec::new();
        for (i, r) in rows.iter().enumerate() {
            payload.extend_from_slice(&r.data);
            let sum = (r.checksum != r.computed_checksum()).then_some(r.checksum);
            let mut q = Vec::new();
            quirks(&mut q, r.case, case, r.eol, eol, sum);
            if !q.is_empty() {
                q.insert(0, int("index", i as u64));
                overrides.push(q);
            }
        }
        if !overrides.is_empty() {
            entry.push(field("overrides", entry_list(overrides)));
        }
        b.part(
            &format!("segment_{}", runs.len()),
            u64::from(first.row) * len,
            &payload,
        );
        runs.push(entry);
    }
    fields.push(field("rows", entry_list(runs)));
    b.blob(&mut fields, "trailer", &f.trailer);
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
    let (segs, overlap) = segments(pieces.iter().copied())?;
    if overlap {
        pin_segments(&mut entries);
    }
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
    // CRC and size only when they aren't the payload's.
    if g.crc32 != crate::format::gzip::crc32(&g.payload) {
        fields.push(int("crc32", g.crc32));
    }
    if g.isize != g.payload.len() as u32 {
        fields.push(int("isize", g.isize));
    }
    // The compressor that reproduces the stream, or the stream as it
    // is.
    let deflater = crate::format::gzip::Deflater::find(&g.payload, &g.stream, h.xfl);
    if let Some(d) = deflater {
        let (name, level) = d.name();
        fields.push(field("deflate", Value::String(name.into())));
        fields.push(int("level", level));
    }
    b.blob(&mut fields, "trailer", &g.trailer);
    b.part("payload", b.load_addr, &g.payload);
    if deflater.is_none() {
        b.raw_part("deflate", &g.stream);
    }
    Some(fields)
}

/// Property values larger than this become a part of their own (a FIT
/// image's kernel, ramdisk, …), decompiled as what they are.
const FDT_PART_VALUE: usize = 1024;

fn dtb(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::dtb::{Fdt, Token};
    let fdt = Fdt::parse(bytes)?;
    if fdt.write_to_vec() != bytes {
        return None;
    }
    let h = fdt.header;
    let mut fields = vec![
        int("version", h.version),
        int("last_comp_version", h.last_comp_version),
    ];
    if h.version >= 2 {
        fields.push(int("boot_cpuid_phys", h.boot_cpuid_phys));
    }
    // Offsets and sizes only when they aren't the compact layout.
    let canon = fdt.canonical_layout();
    for (name, got, want) in [
        ("totalsize", h.totalsize, canon.totalsize),
        ("off_mem_rsvmap", h.off_mem_rsvmap, canon.off_mem_rsvmap),
        ("off_dt_struct", h.off_dt_struct, canon.off_dt_struct),
        ("off_dt_strings", h.off_dt_strings, canon.off_dt_strings),
        ("size_dt_strings", h.size_dt_strings, canon.size_dt_strings),
        ("size_dt_struct", h.size_dt_struct, canon.size_dt_struct),
    ] {
        if got != want {
            fields.push(int(name, got));
        }
    }
    if !fdt.rsvmap.is_empty() {
        let map = fdt
            .rsvmap
            .iter()
            .map(|&(a, s)| Value::List(vec![Value::Int(a), Value::Int(s)]));
        fields.push(field("rsvmap", Value::List(map.collect())));
    }
    fields.push(strings_field(&fdt.strings));
    let mut tokens = fdt.tokens.iter().peekable();
    let mut n_parts = 0usize;
    let tree = fdt_body(&fdt, &mut tokens, b, &mut n_parts, true)?;
    if tokens.next() != Some(&Token::End) || tokens.next().is_some() {
        return None;
    }
    fields.push(field("tree", Value::List(tree)));
    if !fdt.gaps.is_empty() {
        let gaps = fdt
            .gaps
            .iter()
            .map(|(at, g)| Value::List(vec![Value::Int(*at as u64), byte_list(g)]));
        fields.push(field("gaps", Value::List(gaps.collect())));
    }
    b.blob(&mut fields, "trailer", &fdt.trailer);
    Some(fields)
}

/// The strings block as a list of strings when it is a run of
/// NUL-terminated UTF-8 strings, else as bytes.
fn strings_field(block: &[u8]) -> Field {
    if block.last() == Some(&0) {
        let pieces: Option<Vec<Value>> = block[..block.len() - 1]
            .split(|&c| c == 0)
            .map(|s| std::str::from_utf8(s).ok().map(|s| Value::String(s.into())))
            .collect();
        if let Some(p) = pieces {
            return field("strings", Value::List(p));
        }
    }
    field("strings_bytes", byte_list(block))
}

/// The entries of one node body (or the top level, `top`) up to its
/// `FDT_END_NODE` (or `FDT_END`), which is consumed for a node.
fn fdt_body(
    fdt: &crate::format::dtb::Fdt,
    tokens: &mut std::iter::Peekable<std::slice::Iter<'_, crate::format::dtb::Token>>,
    b: &mut Builder,
    n_parts: &mut usize,
    top: bool,
) -> Option<Vec<Value>> {
    use crate::format::dtb::{Fdt, Token};
    let mut out = Vec::new();
    loop {
        match tokens.peek()? {
            Token::End if top => return Some(out),
            Token::End => return None,
            Token::EndNode if top => return None,
            Token::EndNode => {
                tokens.next();
                return Some(out);
            }
            Token::Nop => {
                tokens.next();
                out.push(Value::Block(vec![field("nop", Value::Int(1))]));
            }
            Token::BeginNode { name, pad } => {
                tokens.next();
                let name = std::str::from_utf8(name).ok()?.to_string();
                let body = fdt_body(fdt, tokens, b, n_parts, false)?;
                let mut e = vec![field("node", Value::String(name))];
                if !pad.is_empty() {
                    e.push(field("pad", byte_list(pad)));
                }
                e.push(field("body", Value::List(body)));
                out.push(Value::Block(e));
            }
            Token::Prop {
                nameoff,
                value,
                pad,
            } => {
                tokens.next();
                let mut e = Vec::new();
                let name = fdt
                    .name_at(*nameoff)
                    .and_then(|n| std::str::from_utf8(n).ok());
                match name {
                    Some(n) => {
                        e.push(field("prop", Value::String(n.into())));
                        if Fdt::first_offset_of(&fdt.strings, n.as_bytes()) != Some(*nameoff) {
                            e.push(int("nameoff", *nameoff));
                        }
                    }
                    None => e.push(int("nameoff", *nameoff)),
                }
                if value.len() > FDT_PART_VALUE {
                    let part = format!("data_{n_parts}");
                    *n_parts += 1;
                    b.part(&part, 0, value);
                    e.push(field("part", Value::String(part)));
                } else if !value.is_empty() {
                    e.push(prop_value(value));
                }
                if !pad.is_empty() {
                    e.push(field("pad", byte_list(pad)));
                }
                out.push(Value::Block(e));
            }
        }
    }
}

/// A property value as strings, 32-bit cells or bytes, whichever reads
/// best.
fn prop_value(value: &[u8]) -> Field {
    let printable = |s: &[u8]| !s.is_empty() && s.iter().all(|c| (0x20..0x7F).contains(c));
    if value.last() == Some(&0) && value[..value.len() - 1].split(|&c| c == 0).all(printable) {
        let strs = value[..value.len() - 1]
            .split(|&c| c == 0)
            .map(|s| Value::String(String::from_utf8_lossy(s).into_owned()));
        return field("str", Value::List(strs.collect()));
    }
    if value.len().is_multiple_of(4) {
        let cells = value
            .chunks(4)
            .map(|c| Value::Int(u64::from(u32::from_be_bytes([c[0], c[1], c[2], c[3]]))));
        return field("cells", Value::List(cells.collect()));
    }
    field("bytes", byte_list(value))
}

/// A fixed-size, NUL-padded name: a string when it is UTF-8 followed
/// by NULs only, else its bytes.
fn padded_name(name: &str, bytes: &[u8]) -> Field {
    let n = bytes.iter().position(|&c| c == 0).unwrap_or(bytes.len());
    match std::str::from_utf8(&bytes[..n]) {
        Ok(s) if bytes[n..].iter().all(|&c| c == 0) => field(name, Value::String(s.into())),
        _ => field(name, byte_list(bytes)),
    }
}

fn uimage(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    use crate::format::uimage::{HEADER_LEN, UImage};
    let img = UImage::parse(bytes)?;
    let end = HEADER_LEN + img.size as usize;
    let payload = &bytes[HEADER_LEN..end];
    let mut fields = vec![
        int("time", img.time),
        int("load", img.load),
        int("entry", img.entry),
        int("os", img.os),
        int("cpu", img.arch),
        int("type", img.image_type),
        int("comp", img.comp),
        padded_name("name", &img.name),
    ];
    if img.hcrc != img.computed_hcrc() {
        fields.push(int("hcrc", img.hcrc));
    }
    if img.dcrc != crate::format::gzip::crc32(payload) {
        fields.push(int("dcrc", img.dcrc));
    }
    b.blob(&mut fields, "trailer", &bytes[end..]);
    b.module_arch = img.arch_name();
    // Only an uncompressed or gzipped payload is code at its load
    // address.
    let arch = if img.comp <= 1 { img.arch_name() } else { None };
    b.part_of_arch("payload", u64::from(img.load), payload, arch);
    Some(fields)
}

fn mbn(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    let m = crate::format::mbn::Mbn::parse(bytes)?;
    let mut fields = vec![field(
        "header",
        Value::List(m.words.iter().map(|w| Value::Int(u64::from(*w))).collect()),
    )];
    let [code, sig, cert] = m.sizes().map(|s| s as usize);
    let mut at = m.header_len();
    b.part("code", u64::from(m.dest()), &bytes[at..at + code]);
    at += code;
    for (name, len) in [("signature", sig), ("cert_chain", cert)] {
        if len > 0 {
            b.raw_part(name, &bytes[at..at + len]);
        }
        at += len;
    }
    b.blob(&mut fields, "trailer", &bytes[at..]);
    Some(fields)
}
