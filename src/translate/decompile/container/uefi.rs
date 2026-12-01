//! UEFI firmware: capsules (`uefi_capsule`), flash images
//! (`uefi_image`) and firmware volumes (`uefi_fv`).
//!
//! A capsule is its header and the flash image. A flash image is laid
//! out as the firmware volumes found in it, each a part decompiled as
//! a `uefi_fv`, and the bytes between them, named after the flash
//! descriptor region they fall in. A volume is its header and its FFS
//! files; each file's sections are described in a tree under
//! `build.files`, and each leaf (a PE32 or TE image, raw data, a
//! nested volume) is a part decompiled as what it is. Compressed
//! sections show their decompressed sections; the stream is re-made by
//! the compressor that reproduces it, or kept as bytes.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{Builder, INLINE_BLOB, byte_list, field, int};
use crate::ast::{Field, UdFile, Value};
use crate::format::uefi::{self as u, Codec, FvHeader, SectionHeader, section};

pub(super) fn capsule(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    let h = u::CapsuleHeader::parse(bytes)?;
    let end = h.image_size as usize;
    // AMI Aptio capsules say where the ROM image starts, which can be
    // past the header.
    let mut rom = h.header_size as usize;
    if h.guid == u::AMI_CAPSULE_GUID
        && let Some(off) = bytes.get(0x1C..0x1E)
    {
        let off = usize::from(u16::from_le_bytes([off[0], off[1]]));
        if off > rom && off <= end {
            rom = off;
        }
    }
    let mut fields = vec![
        field("guid", Value::String(u::guid_to_string(&h.guid))),
        int("header_size", h.header_size),
        int("flags", h.flags),
    ];
    b.blob(&mut fields, "header", &bytes[28..rom]);
    b.blob(&mut fields, "trailer", &bytes[end..]);
    b.part("image", 0, &bytes[rom..end]);
    Some(fields)
}

pub(super) fn image(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    let volumes = u::find_volumes(bytes);
    let regions = u::flash_regions(bytes);
    if regions.is_none() && !volumes.iter().any(|(_, h)| h.is_ffs()) {
        return None;
    }
    // A lone volume is a `uefi_fv` of its own.
    if volumes.len() == 1 && volumes[0].0 == 0 && volumes[0].1.length == bytes.len() as u64 {
        return None;
    }
    let regions = regions.unwrap_or_default();
    let fv_ranges: Vec<(usize, usize)> = volumes
        .iter()
        .map(|(o, h)| (*o, o + h.length as usize))
        .collect();
    let inside_fv = |at: usize| fv_ranges.iter().any(|&(s, e)| s < at && at < e);
    let mut cuts: BTreeSet<usize> = [0, bytes.len()].into();
    for r in &regions {
        cuts.extend([r.start, r.end]);
    }
    for &(s, e) in &fv_ranges {
        cuts.extend([s, e]);
    }
    cuts.retain(|&c| !inside_fv(c));
    let cuts: Vec<usize> = cuts.into_iter().collect();
    let mut layout = Vec::new();
    // Volumes and the bytes between them, decompiled together.
    let mut tree = Tree { leaves: Vec::new() };
    let mut used_names: Vec<String> = Vec::new();
    let mut n_fv = 0;
    for w in cuts.windows(2) {
        let (s, e) = (w[0], w[1]);
        let piece = &bytes[s..e];
        if fv_ranges.iter().any(|&(fs, fe)| fs == s && fe == e) {
            let name = format!("fv_{n_fv}");
            n_fv += 1;
            tree.leaves
                .push((name.clone(), s as u64, piece.to_vec(), Leaf::Embedded));
            layout.push(Value::Block(vec![field("part", Value::String(name))]));
            continue;
        }
        if let Some(fill) = uniform(piece) {
            layout.push(Value::Block(vec![
                int("fill", fill),
                int("len", piece.len() as u64),
            ]));
            continue;
        }
        let base = regions
            .iter()
            .find(|r| r.start <= s && s < r.end)
            .map_or_else(|| "gap".to_string(), |r| u::region_name(r.index));
        let mut name = base.clone();
        let mut k = 1;
        while used_names.contains(&name) {
            name = format!("{base}_{k}");
            k += 1;
        }
        used_names.push(name.clone());
        tree.leaves
            .push((name.clone(), 0, piece.to_vec(), Leaf::Raw));
        layout.push(Value::Block(vec![field("part", Value::String(name))]));
    }
    tree.decompile_into(b);
    Some(vec![field("layout", Value::List(layout))])
}

/// The byte `bytes` is a run of, when it is one (and not empty).
fn uniform(bytes: &[u8]) -> Option<u8> {
    let first = *bytes.first()?;
    bytes.iter().all(|&c| c == first).then_some(first)
}

/// How a leaf part is decompiled.
enum Leaf {
    /// As what it is: a PE, a nested volume, a flat image.
    Embedded,
    /// Kept as bytes.
    Raw,
}

/// A volume's tree being built: leaf parts are collected and
/// decompiled together at the end.
struct Tree {
    leaves: Vec<(String, u64, Vec<u8>, Leaf)>,
}

impl Tree {
    /// Field `name` for `bytes`: inline when short, else a leaf part
    /// called `path`.
    fn data(&mut self, out: &mut Vec<Field>, name: &str, path: &str, bytes: &[u8], leaf: Leaf) {
        if bytes.len() <= INLINE_BLOB {
            out.push(field(name, byte_list(bytes)));
        } else {
            self.leaves
                .push((path.to_string(), 0, bytes.to_vec(), leaf));
            out.push(field(name, Value::String(path.to_string())));
        }
    }

    /// Fields for raw file data: a fill, or the bytes.
    fn raw(&mut self, out: &mut Vec<Field>, path: &str, bytes: &[u8]) {
        match uniform(bytes) {
            Some(fill) if bytes.len() > 1 => {
                out.push(int("fill", fill));
                out.push(int("len", bytes.len() as u64));
            }
            _ => self.data(out, "data", path, bytes, Leaf::Embedded),
        }
    }
}

pub(super) fn volume(bytes: &[u8], b: &mut Builder) -> Option<Vec<Field>> {
    let h = FvHeader::parse(bytes)?;
    if !h.is_ffs() {
        return None;
    }
    // More volumes after this one: a flash image that starts with a
    // volume (no flash descriptor, as on AMD boards).
    if bytes
        .get(h.length as usize..)
        .is_some_and(|rest| !u::find_volumes(rest).is_empty())
    {
        return None;
    }
    let (files, end) = u::fv_files(bytes, &h)?;
    let fv_end = h.length as usize;
    let erase = h.erase_byte();
    let mut fields = vec![
        field("fs", Value::String(u::guid_to_string(&h.fs_guid))),
        int("length", h.length),
        int("attributes", h.attributes),
        int("revision", h.revision),
    ];
    if h.zero_vector != [0; 16] {
        fields.push(field("zero_vector", byte_list(&h.zero_vector)));
    }
    if h.ext_header_offset != 0 {
        fields.push(int("ext_header_offset", h.ext_header_offset));
    }
    if h.reserved != 0 {
        fields.push(int("reserved", h.reserved));
    }
    let map = h
        .block_map
        .iter()
        .map(|&(n, l)| Value::List(vec![Value::Int(n.into()), Value::Int(l.into())]));
    fields.push(field("block_map", Value::List(map.collect())));
    if !h.extra.is_empty() {
        fields.push(field("header_extra", byte_list(&h.extra)));
    }
    if usize::from(h.header_length) != h.computed_header_length() {
        fields.push(int("header_length", h.header_length));
    }
    if h.checksum != h.computed_checksum() {
        fields.push(int("checksum", h.checksum));
    }
    let mut tree = Tree { leaves: Vec::new() };
    let mut entries = Vec::new();
    let mut at = usize::from(h.header_length);
    for (i, f) in files.iter().enumerate() {
        let mut e = Vec::new();
        let gap = &bytes[at..f.offset];
        if gap.iter().any(|&c| c != erase) {
            e.push(field("gap", byte_list(gap)));
        }
        file_entry(&mut tree, &mut e, f, erase, &format!("f{i}"));
        entries.push(Value::Block(e));
        at = f.offset + f.header.header_len() + f.data.len();
    }
    fields.push(field("files", Value::List(entries)));
    let free = &bytes[end..fv_end];
    if free.iter().any(|&c| c != erase) {
        tree.data(&mut fields, "free", "free", free, Leaf::Raw);
    }
    b.blob(&mut fields, "trailer", &bytes[fv_end..]);
    tree.decompile_into(b);
    Some(fields)
}

/// `ExtendedSize`-free default state of a file whose header and data
/// are valid, by erase polarity.
fn default_state(erase: u8) -> u8 {
    if erase == 0xFF { 0xF8 } else { 0x07 }
}

fn file_entry(tree: &mut Tree, e: &mut Vec<Field>, f: &u::FvFile, erase: u8, path: &str) {
    let h = &f.header;
    e.push(field("name", Value::String(u::guid_to_string(&h.name))));
    e.push(int("type", h.file_type));
    e.push(int("attributes", h.attributes));
    if h.state != default_state(erase) {
        e.push(int("state", h.state));
    }
    if h.extended_size.is_some() {
        e.push(int("large", 1u64));
    }
    if h.header_checksum != h.computed_header_checksum() {
        e.push(int("header_checksum", h.header_checksum));
    }
    if h.file_checksum != h.computed_file_checksum(f.data) {
        e.push(int("file_checksum", h.file_checksum));
    }
    if h.has_sections()
        && let Some(list) = section_list(tree, f.data, path)
    {
        e.extend(list);
        return;
    }
    tree.raw(e, path, f.data);
}

/// `sections` (and a `tail`) for the run of sections `bytes` holds;
/// `None` if it doesn't start with one.
fn section_list(tree: &mut Tree, bytes: &[u8], path: &str) -> Option<Vec<Field>> {
    let (secs, end) = u::sections(bytes);
    if secs.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let mut at = 0;
    for (j, s) in secs.iter().enumerate() {
        let mut e = Vec::new();
        let pad = &bytes[at..s.offset];
        if pad.iter().any(|&c| c != 0) {
            e.push(field("pad", byte_list(pad)));
        }
        let total = &bytes[s.offset..s.offset + s.header.header_len() + s.body.len()];
        section_entry(tree, &mut e, s, total, &format!("{path}.{j}"));
        out.push(Value::Block(e));
        at = s.offset + total.len();
    }
    let mut fields = vec![field("sections", Value::List(out))];
    if end < bytes.len() {
        tree.data(
            &mut fields,
            "tail",
            &format!("{path}.tail"),
            &bytes[end..],
            Leaf::Raw,
        );
    }
    Some(fields)
}

/// A UCS-2 string, NUL-terminated, of printable characters.
fn ucs2(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = bytes
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let (last, body) = units.split_last()?;
    if *last != 0 {
        return None;
    }
    let s = String::from_utf16(body).ok()?;
    s.chars()
        .all(|c| !c.is_control() && c != '\u{FFFD}')
        .then_some(s)
}

fn section_entry(tree: &mut Tree, e: &mut Vec<Field>, s: &u::Section, total: &[u8], path: &str) {
    let t = s.header.section_type;
    e.push(int("type", t));
    if s.header != SectionHeader::for_body(t, s.body.len()) {
        e.push(int("size", s.header.size));
        if let Some(x) = s.header.extended_size {
            e.push(int("extended_size", x));
        }
    }
    let body = s.body;
    match t {
        section::USER_INTERFACE => {
            if let Some(name) = ucs2(body) {
                e.push(field("ui", Value::String(name)));
                return;
            }
        }
        section::VERSION if body.len() >= 2 => {
            if let Some(v) = ucs2(&body[2..]) {
                e.push(int("build", u16::from_le_bytes([body[0], body[1]])));
                e.push(field("version", Value::String(v)));
                return;
            }
        }
        section::COMPRESSION if body.len() >= 5 => {
            if compression(tree, e, body, path) {
                return;
            }
        }
        section::GUID_DEFINED if body.len() >= 20 => {
            if guid_defined(tree, e, s, total, path) {
                return;
            }
        }
        section::FREEFORM_SUBTYPE_GUID if body.len() >= 16 => {
            let g: u::Guid = body[..16].try_into().expect("16 bytes");
            e.push(field("subtype", Value::String(u::guid_to_string(&g))));
            tree.data(e, "data", path, &body[16..], Leaf::Embedded);
            return;
        }
        section::DXE_DEPEX | section::PEI_DEPEX | section::MM_DEPEX => {
            tree.data(e, "data", path, body, Leaf::Raw);
            return;
        }
        // A TE image as the PE it was cut from.
        section::TE => {
            if let Some(pe) = te_as_pe(body) {
                e.push(field("adapter", Value::String("te".into())));
                tree.data(e, "data", path, &pe, Leaf::Embedded);
                return;
            }
        }
        _ => {}
    }
    tree.data(e, "data", path, body, Leaf::Embedded);
}

/// The PE a TE image converts to, when it converts back exactly and
/// parses.
fn te_as_pe(body: &[u8]) -> Option<Vec<u8>> {
    use crate::format::te;
    let pe = te::to_pe(body)?;
    (te::from_pe(&pe).as_deref() == Some(body) && crate::format::pe::PeFile::parse(&pe).is_ok())
        .then_some(pe)
}

/// The props fields an LZMA codec writes.
fn props_fields(c: Codec, e: &mut Vec<Field>) {
    if let Codec::Lzma(p)
    | Codec::LzmaF86(p)
    | Codec::LzmaSdk4(p)
    | Codec::LzmaF86Sdk4(p)
    | Codec::LzmaSdk19(p)
    | Codec::LzmaF86Sdk19(p) = c
    {
        if (p.lc, p.lp, p.pb) != (3, 0, 2) {
            e.push(int("lc", p.lc));
            e.push(int("lp", p.lp));
            e.push(int("pb", p.pb));
        }
        if p.dict_size != 1 << 24 {
            e.push(int("dict_size", p.dict_size));
        }
    }
}

/// The codec candidates for a stream, in the order tried.
fn candidates(stream: &[u8], lzma_kind: Option<bool>) -> Vec<Codec> {
    match lzma_kind {
        // 16.04's and 19.00's encoders never write an end marker
        // after a known size; SDK 4.43's as AMI ran it always does.
        Some(f86) => match crate::format::lzma::decode_alone_marked(stream) {
            Some((p, _, _, marked)) => {
                let known = stream.get(5..13).is_some_and(|s| s != [0xFF; 8]);
                match (marked && known, f86) {
                    (true, true) => vec![Codec::LzmaF86Sdk4(p)],
                    (true, false) => vec![Codec::LzmaSdk4(p)],
                    (false, true) => vec![Codec::LzmaF86(p), Codec::LzmaF86Sdk19(p)],
                    (false, false) => vec![Codec::Lzma(p), Codec::LzmaSdk19(p)],
                }
            }
            None => Vec::new(),
        },
        None => vec![Codec::Tiano, Codec::Efi],
    }
}

/// Decode `stream` with the first candidate that takes it, and say
/// whether that codec re-makes it exactly.
fn decode_stream(stream: &[u8], codecs: &[Codec]) -> Option<(Codec, Vec<u8>, bool)> {
    let mut first = None;
    for &c in codecs {
        let Some(out) = c.decode(stream) else {
            continue;
        };
        if c.remakes(&out, stream) {
            return Some((c, out, true));
        }
        first.get_or_insert((c, out, false));
    }
    first
}

/// Fields for an encapsulated stream: the codec that reproduces it, or
/// the stream kept as a part; then the decoded sections.
fn encapsulated(
    tree: &mut Tree,
    e: &mut Vec<Field>,
    stream: &[u8],
    codecs: &[Codec],
    path: &str,
) -> Option<usize> {
    let (codec, out, exact) = decode_stream(stream, codecs)?;
    let mut inner = Tree { leaves: Vec::new() };
    let list = section_list(&mut inner, &out, path)?;
    tree.leaves.append(&mut inner.leaves);
    e.push(field("codec", Value::String(codec.name().into())));
    props_fields(codec, e);
    if !exact {
        tree.data(e, "stream", &format!("{path}.stream"), stream, Leaf::Raw);
    }
    e.extend(list);
    Some(out.len())
}

fn compression(tree: &mut Tree, e: &mut Vec<Field>, body: &[u8], path: &str) -> bool {
    let ulen = u32::from_le_bytes(body[..4].try_into().expect("4 bytes"));
    let ctype = body[4];
    let data = &body[5..];
    let mut fields = vec![int("compression", ctype)];
    let decoded_len = match ctype {
        0 => {
            let Some(list) = section_list(tree, data, path) else {
                return false;
            };
            fields.extend(list);
            data.len()
        }
        1 => match encapsulated(tree, &mut fields, data, &candidates(data, None), path) {
            Some(n) => n,
            None => return false,
        },
        // AMI's customised compression: LZMA.
        2 => {
            let codecs = candidates(data, Some(false));
            match encapsulated(tree, &mut fields, data, &codecs, path) {
                Some(n) => n,
                None => return false,
            }
        }
        _ => return false,
    };
    if ulen as usize != decoded_len {
        fields.push(int("uncompressed_length", ulen));
    }
    e.extend(fields);
    true
}

fn guid_defined(
    tree: &mut Tree,
    e: &mut Vec<Field>,
    s: &u::Section,
    total: &[u8],
    path: &str,
) -> bool {
    let body = s.body;
    let hl = s.header.header_len();
    let g: u::Guid = body[..16].try_into().expect("16 bytes");
    let data_offset = usize::from(u16::from_le_bytes([body[16], body[17]]));
    let attributes = u16::from_le_bytes([body[18], body[19]]);
    if data_offset < hl + 20 || data_offset > total.len() {
        return false;
    }
    let extra = &total[hl + 20..data_offset];
    let data = &total[data_offset..];
    let mut fields = vec![
        field("guid", Value::String(u::guid_to_string(&g))),
        int("attributes", attributes),
    ];
    let crc_ok = g == u::CRC32_GUID
        && extra.len() == 4
        && extra == crate::format::gzip::crc32(data).to_le_bytes();
    if !crc_ok && !extra.is_empty() {
        fields.push(field("header", byte_list(extra)));
    }
    let ok = if g == u::LZMA_GUID || g == u::LZMA_F86_GUID {
        let codecs = candidates(data, Some(g == u::LZMA_F86_GUID));
        encapsulated(tree, &mut fields, data, &codecs, path).is_some()
    } else if g == u::TIANO_GUID {
        encapsulated(tree, &mut fields, data, &candidates(data, None), path).is_some()
    } else if g == u::CRC32_GUID {
        match section_list(tree, data, path) {
            Some(list) => {
                fields.extend(list);
                true
            }
            None => false,
        }
    } else {
        tree.data(&mut fields, "data", path, data, Leaf::Embedded);
        true
    };
    if ok {
        e.extend(fields);
    }
    ok
}

/// PE images larger than this are kept as bytes: the largest (setup
/// browsers, GOP drivers with built-in data) take the PE decompiler
/// longest and print to the most text, which a large flash image
/// holding hundreds of modules can't afford. At 1 MiB, AMI capsules
/// (1 in 100) decompile 270 more PEs for 14% more sweep time and the
/// same peak memory; with no limit the peak nearly triples and one
/// capsule takes over a minute.
const MAX_PE: usize = 1 << 20;

/// Threads decompiling leaves right now, across every volume.
static BUSY: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    /// Whether this thread is one of the leaf decompilers.
    static WORKER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// At most this many leaf-decompiling threads at once.
const MAX_THREADS: usize = 8;

impl Tree {
    /// Decompile every leaf (in parallel when threads are free) and add
    /// them to `b` in order.
    fn decompile_into(self, b: &mut Builder) {
        let (arch, depth, opaque) = (b.arch, b.depth, b.opaque);
        let one = |(_, addr, bytes, leaf): &(String, u64, Vec<u8>, Leaf)| -> UdFile {
            match leaf {
                // Large images take the PE decompiler too long.
                Leaf::Embedded if bytes.len() > MAX_PE && crate::format::pe::is_pe(bytes) => {
                    crate::translate::decompile::raw::decompile_raw_opaque(bytes, "unknown", 0)
                }
                Leaf::Embedded => super::decompile_embedded(bytes, arch, *addr, depth, opaque),
                Leaf::Raw => {
                    crate::translate::decompile::raw::decompile_raw_opaque(bytes, "unknown", 0)
                }
            }
        };
        // A worker thread waiting on these leaves doesn't count against
        // the budget meanwhile.
        let worker = WORKER.get();
        if worker {
            BUSY.fetch_sub(1, Ordering::Relaxed);
        }
        let want = std::thread::available_parallelism()
            .map_or(1, std::num::NonZero::get)
            .min(MAX_THREADS)
            .min(self.leaves.len());
        // Reserve threads from the shared budget.
        let mut got = 0;
        while got < want {
            let cur = BUSY.load(Ordering::Relaxed);
            if cur >= MAX_THREADS {
                break;
            }
            if BUSY
                .compare_exchange(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                got += 1;
            }
        }
        let mut done: Vec<Option<UdFile>> = (0..self.leaves.len()).map(|_| None).collect();
        if got <= 1 {
            BUSY.fetch_sub(got, Ordering::Relaxed);
            for (slot, l) in done.iter_mut().zip(&self.leaves) {
                *slot = Some(one(l));
            }
        } else {
            let next = AtomicUsize::new(0);
            let results = std::sync::Mutex::new(&mut done);
            std::thread::scope(|scope| {
                for _ in 0..got {
                    std::thread::Builder::new()
                        .stack_size(64 << 20)
                        .spawn_scoped(scope, || {
                            WORKER.set(true);
                            loop {
                                let i = next.fetch_add(1, Ordering::Relaxed);
                                let Some(l) = self.leaves.get(i) else {
                                    break;
                                };
                                let ast = one(l);
                                results.lock().expect("not poisoned")[i] = Some(ast);
                            }
                            // Done: the thread goes back to the budget.
                            BUSY.fetch_sub(1, Ordering::Relaxed);
                        })
                        .expect("spawn a thread");
                }
            });
        }
        if worker {
            BUSY.fetch_add(1, Ordering::Relaxed);
        }
        for ((name, addr, _, _), ast) in self.leaves.iter().zip(done) {
            b.push(name, *addr, ast.expect("decompiled"));
        }
    }
}
