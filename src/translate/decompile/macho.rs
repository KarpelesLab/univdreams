//! Decompile a parsed [`MachoFile`] into a `.ud` AST.
//!
//! The emitted AST captures the Mach-O header + load-command table +
//! interstitial padding in `@module`, then each non-empty segment's
//! file bytes as top-level `@raw(file_offset, [bytes])` blocks, except
//! its code sections: those are disassembled (arm64/arm64e, x86-64 and i386 via
//! [`super::native`], PowerPC via SLEIGH) into functions of pinned instructions, starting
//! at symbols, import stubs, the `LC_MAIN` entry, `LC_FUNCTION_STARTS` and call
//! targets. Fat (universal) files are a container of these
//! (`macho_fat`, [`super::container`]).
//!
//! `@module.format = "macho"` distinguishes the lower path from
//! ELF / PE so the same `.ud` file can hold any format and the
//! compiler routes correctly.
//!
//! [`MachoFile`]: crate::format::macho::MachoFile

use std::collections::{HashMap, HashSet};

use crate::arch::x86::Bitness;
use crate::ast::{Field, Item, Module, UdFile, Value};
use crate::format::macho::{
    LC_BUILD_VERSION, LC_DYSYMTAB, LC_FUNCTION_STARTS, LC_LOAD_DYLINKER, LC_MAIN, LC_SEGMENT,
    LC_SEGMENT_64, LC_SOURCE_VERSION, LC_SYMTAB, LC_UUID, LcBuildVersion, LcDylib, LcDylinker,
    LcDysymtab, LcLinkeditData, LcMain, LcSourceVersion, LcSymtab, LcUuid, LoadCommand, MachoCpu,
    MachoFile, Section64, Segment64, is_dylib_cmd, is_linkedit_data_cmd,
};
use crate::translate::decompile::native::{self, Native, Part};
use crate::translate::decompile::sleigh::{self, Known};

/// Build the AST for `macho`. Always succeeds — every byte of
/// the input is captured either via `@module` structured fields,
/// per-segment `@raw` blocks, or the pinned instructions of its code
/// sections (see [`decompile_macho_verified`] for the checked form).
#[must_use]
pub fn decompile_macho(macho: &MachoFile) -> UdFile {
    decompile_macho_keeping(macho, &macho.write_to_vec(), Some(&HashSet::new()))
}

/// [`decompile_macho`] of `macho`, whose bytes are `file`: its code
/// disassembled except for functions at `keep`'s file offsets, or none
/// of it without `keep`.
fn decompile_macho_keeping(macho: &MachoFile, file: &[u8], keep: Option<&HashSet<u64>>) -> UdFile {
    let module = build_macho_module(macho);
    let symbol_index = collect_symbol_index(macho, file);
    let mut items = build_macho_symbol_comments(macho, &symbol_index);
    let code = keep.and_then(|keep| code_items(macho, file, &symbol_index, keep));
    if code.is_none() {
        items.extend(build_macho_disassembly_comments(macho, &symbol_index));
    }
    items.extend(build_macho_items(macho, code.unwrap_or_default()));
    UdFile { module, items }
}

/// A Mach-O decompilation checked to compile back to the input's bytes.
#[derive(Debug)]
#[non_exhaustive]
pub struct VerifiedMacho {
    pub ast: UdFile,
    /// Functions kept as bytes because their source didn't compile
    /// back to them: (file offset, name).
    pub raw_functions: Vec<(u64, String)>,
    /// Set when the code couldn't be disassembled safely and is all
    /// kept as bytes: why.
    pub opaque: Option<String>,
}

/// [`decompile_macho`], compiled back and compared with the input: a
/// function whose source doesn't compile back to its bytes is kept as
/// bytes instead, and when the whole file still differs all code is.
#[must_use]
pub fn decompile_macho_verified(macho: &MachoFile) -> VerifiedMacho {
    let file = macho.write_to_vec();
    let mut keep: HashSet<u64> = HashSet::new();
    let mut names: HashMap<u64, String> = HashMap::new();
    let reason = loop {
        let ast = decompile_macho_keeping(macho, &file, Some(&keep));
        let culprits = match check(&ast, &file) {
            Ok(()) => {
                let mut raw_functions: Vec<(u64, String)> = keep
                    .iter()
                    .map(|&at| (at, names.get(&at).cloned().unwrap_or_default()))
                    .collect();
                raw_functions.sort_unstable();
                return VerifiedMacho {
                    ast,
                    raw_functions,
                    opaque: None,
                };
            }
            Err((culprits, reason)) => {
                if culprits.is_subset(&keep) {
                    break reason;
                }
                culprits
            }
        };
        for (at, name) in functions_of(&ast.items) {
            names.entry(at).or_insert_with(|| name.to_string());
        }
        keep.extend(culprits);
    };
    VerifiedMacho {
        ast: decompile_macho_keeping(macho, &file, None),
        raw_functions: Vec::new(),
        opaque: Some(reason),
    }
}

/// Each function's file offset and name.
fn functions_of(items: &[Item]) -> impl Iterator<Item = (u64, &str)> {
    items.iter().filter_map(|i| match i {
        Item::Function(f) => Some((f.addr?, f.name.as_str())),
        _ => None,
    })
}

/// Whether `ast` compiles back to `file`: if not, the functions at
/// fault (those that don't lower to their own bytes) and why.
fn check(ast: &UdFile, file: &[u8]) -> Result<(), (HashSet<u64>, String)> {
    // A second full AST and a copy of its source can more than
    // double peak memory. Check the text a batch at a time instead.
    // Once each batch parses back identically, the original AST is
    // also the parsed one. Keep the byte checks global so adjacent
    // functions on either side of a batch boundary still constrain
    // each other.
    check_text(ast)?;
    let culprits = misfits(ast, file);
    if !culprits.is_empty() {
        return Err((culprits, "functions don't compile back".into()));
    }
    match crate::translate::compile::lower_to_macho(ast) {
        Ok(out) if out == file => Ok(()),
        Ok(_) => Err((HashSet::new(), "differs where no function is".into())),
        Err(e) => Err((HashSet::new(), e.to_string())),
    }
}

/// A Mach-O with at least this many functions has them checked on
/// several threads.
const PARALLEL_FUNCTIONS: usize = 256;

/// Functions of `parsed` that don't lower to exactly the bytes of the
/// file at their address, within the range up to the next item.
fn misfits(parsed: &UdFile, file: &[u8]) -> HashSet<u64> {
    let Ok(codec) = crate::translate::compile::resolve_arch_codec(&parsed.module) else {
        return functions_of(&parsed.items).map(|(at, _)| at).collect();
    };
    // Each function with the end of its range.
    let starts: Vec<(usize, u64)> = parsed
        .items
        .iter()
        .enumerate()
        .filter_map(|(i, item)| match item {
            Item::Function(f) => Some((i, f.addr?)),
            Item::Raw { addr, .. } => Some((i, *addr)),
            _ => None,
        })
        .collect();
    let ranges: Vec<(&crate::ast::FnDecl, u64, u64)> = starts
        .iter()
        .enumerate()
        .filter_map(|(k, &(i, at))| {
            let Item::Function(f) = &parsed.items[i] else {
                return None;
            };
            let end = starts.get(k + 1).map_or(file.len() as u64, |&(_, e)| e);
            Some((f, at, end))
        })
        .collect();
    // A function ends at the next item or before: the last one of a
    // segment may be followed by padding the module holds.
    let fails = |&(f, at, end): &(&crate::ast::FnDecl, u64, u64)| -> bool {
        let Ok(lowered) = crate::translate::compile::lower_function_bytes(f, codec.as_ref()) else {
            return true;
        };
        let original = usize::try_from(at).ok().and_then(|lo| {
            let hi = lo.checked_add(lowered.len())?;
            (hi as u64 <= end).then(|| file.get(lo..hi))?
        });
        original != Some(lowered.as_slice())
    };
    let failed: Vec<bool> = if ranges.len() >= PARALLEL_FUNCTIONS {
        crate::common::par_map(&ranges, fails)
    } else {
        ranges.iter().map(fails).collect()
    };
    ranges
        .iter()
        .zip(failed)
        .filter(|(_, failed)| *failed)
        .map(|((_, at, _), _)| *at)
        .collect()
}

/// Print and reparse at most about 64K instructions or 1 MiB of raw
/// bytes at a time. Always finish the current function. Only the first
/// batch needs the complete module: the subsequent batches need its
/// arch and bitness but not the load commands or padding.
fn check_text(ast: &UdFile) -> Result<(), (HashSet<u64>, String)> {
    use crate::ast::emit_parts;
    use crate::translate::compile::parse;

    const BUDGET: usize = 64 * 1024;
    let brief = Module {
        fields: ast
            .module
            .fields
            .iter()
            .filter(|f| f.name != "build")
            .cloned()
            .collect(),
    };
    let mut module = &ast.module;
    let mut rest = ast.items.as_slice();
    loop {
        let mut count = 0;
        let mut cost = 0;
        for item in rest {
            cost += match item {
                Item::Function(f) => 1 + f.body.len(),
                Item::Raw { bytes, .. } => 1 + bytes.len() / 16,
                _ => 1,
            };
            count += 1;
            if cost >= BUDGET {
                break;
            }
        }
        let (batch, tail) = rest.split_at(count);
        let result = parse(&emit_parts(module, batch));
        let reason = match result {
            Ok(p) if p.module == *module && p.items == batch => None,
            Ok(_) => Some("source didn't parse back identically".to_owned()),
            Err(e) => Some(e.to_string()),
        };
        if let Some(reason) = reason {
            // Isolate just the functions that fail on their own.
            let culprits = batch
                .iter()
                .filter_map(|item| {
                    let Item::Function(f) = item else { return None };
                    let ok = parse(&emit_parts(&brief, [item]))
                        .is_ok_and(|p| p.items.first() == Some(item));
                    (!ok).then_some(f.addr?)
                })
                .collect();
            return Err((culprits, reason));
        }
        if tail.is_empty() {
            return Ok(());
        }
        rest = tail;
        module = &brief;
    }
}

/// `S_ATTR_PURE_INSTRUCTIONS` | `S_ATTR_SOME_INSTRUCTIONS`.
const INSTRUCTIONS: u32 = 0x8000_0400;

/// A section of instructions: its address, file offset and size.
#[derive(Debug, Clone, Copy)]
struct CodeSection {
    addr: u64,
    offset: u64,
    size: u64,
    /// For S_SYMBOL_STUBS, first indirect symbol index and stub size.
    stubs: Option<(u32, u32)>,
}

impl CodeSection {
    fn holds(&self, addr: u64) -> bool {
        (self.addr..self.addr + self.size).contains(&addr)
    }
}

/// The sections holding instructions with bytes in the file, sorted by
/// file offset and not overlapping.
fn code_sections(macho: &MachoFile) -> Vec<CodeSection> {
    let mut out: Vec<CodeSection> = Vec::new();
    for (seg, data) in macho.segments().iter().zip(macho.segment_data()) {
        let seg_end = seg.fileoff.saturating_add(data.len() as u64);
        for s in &seg.sections {
            // Zero-fill kinds have no bytes in the file.
            let zerofill = matches!(s.flags & 0xff, 0x01 | 0x0c | 0x12);
            let off = u64::from(s.offset);
            let stubs = (s.flags & 0xff == 0x08).then_some((s.reserved1, s.reserved2));
            if (s.flags & INSTRUCTIONS != 0 || stubs.is_some())
                && !zerofill
                && s.size > 0
                && off >= seg.fileoff
                && off.checked_add(s.size).is_some_and(|e| e <= seg_end)
                && s.addr.checked_add(s.size).is_some()
            {
                out.push(CodeSection {
                    addr: s.addr,
                    offset: off,
                    size: s.size,
                    stubs,
                });
            }
        }
    }
    out.sort_by_key(|s| s.offset);
    let mut end = 0;
    out.retain(|s| {
        let keep = s.offset >= end;
        if keep {
            end = s.offset + s.size;
        }
        keep
    });
    out
}

/// The indirect table in LC_DYSYMTAB holds indices into LC_SYMTAB.
/// A stub section indexes it from reserved1, one entry per reserved2
/// bytes. Look up the targets before decoding so calls across sections
/// and the stubs themselves use the same name.
fn name_stubs(
    macho: &MachoFile,
    file: &[u8],
    symbols: &[MachoSymbol],
    sections: &[CodeSection],
    known: &mut Known,
) {
    let Some(table) = macho
        .commands
        .iter()
        .find(|c| c.cmd == LC_DYSYMTAB)
        .and_then(|c| LcDysymtab::decode(&c.little_endian(&macho.header).body))
    else {
        return;
    };
    let Some(data) = file.get(table.indirectsymoff as usize..) else {
        return;
    };
    let count = (table.nindirectsyms as usize).min(data.len() / 4);
    for section in sections {
        let Some((first, width)) = section.stubs else {
            continue;
        };
        if first as usize >= count || width == 0 {
            continue;
        }
        let entries = &data[first as usize * 4..count * 4];
        for (i, index) in entries.as_chunks::<4>().0.iter().enumerate() {
            let offset = i as u64 * u64::from(width);
            if offset + u64::from(width) > section.size {
                break;
            }
            // LOCAL and ABS entries are flags, not symbol indices.
            let index = macho.header.word(index, 0);
            if index & 0xc000_0000 == 0
                && let Some(sym) = symbols.get(index as usize)
                && !sym.name.is_empty()
                && sym.name != "<bad strx>"
            {
                known
                    .entry(section.addr + offset)
                    .or_insert_with(|| sym.name.clone());
            }
        }
    }
}

/// Functions known before disassembly, by address: defined symbols
/// (external names first), the `LC_MAIN` entry and `LC_FUNCTION_STARTS`.
fn known_functions(
    macho: &MachoFile,
    file: &[u8],
    symbols: &[MachoSymbol],
    sections: &[CodeSection],
) -> Known {
    const N_STAB: u8 = 0xe0;
    const N_TYPE: u8 = 0x0e;
    const N_SECT: u8 = 0x0e;
    const N_EXT: u8 = 0x01;
    let in_code = |addr: u64| sections.iter().any(|s| s.holds(addr));
    let mut known = Known::new();
    for external in [true, false] {
        for s in symbols {
            if s.n_type & N_STAB == 0
                && s.n_type & N_TYPE == N_SECT
                && (s.n_type & N_EXT != 0) == external
                && !s.name.is_empty()
                && in_code(s.n_value)
            {
                known.entry(s.n_value).or_insert_with(|| s.name.clone());
            }
        }
    }
    name_stubs(macho, file, symbols, sections, &mut known);
    for cmd in &macho.commands {
        if cmd.cmd == LC_MAIN
            && let Some(main) = LcMain::decode(&cmd.little_endian(&macho.header).body)
            && let Some(s) = sections
                .iter()
                .find(|s| (s.offset..s.offset + s.size).contains(&main.entryoff))
        {
            known
                .entry(s.addr + (main.entryoff - s.offset))
                .or_insert_with(|| "_main".into());
        }
    }
    // Function starts: ULEB128 deltas from the start of `__TEXT`.
    let text = macho
        .segments()
        .into_iter()
        .find(|s| s.fileoff == 0 && s.filesize > 0);
    let starts = macho
        .commands
        .iter()
        .find(|c| c.cmd == LC_FUNCTION_STARTS)
        .and_then(|c| LcLinkeditData::decode(&c.little_endian(&macho.header).body))
        .and_then(|d| {
            file.get(d.dataoff as usize..(d.dataoff as usize).checked_add(d.datasize as usize)?)
        });
    if let (Some(text), Some(mut data)) = (text, starts) {
        let align = match macho.cpu() {
            Some(MachoCpu::Arm64 | MachoCpu::PowerPC) => 4,
            _ => 1,
        };
        let mut addr = text.vmaddr;
        while let Some((delta, rest)) = uleb128(data) {
            if delta == 0 {
                break;
            }
            data = rest;
            let Some(next) = addr.checked_add(delta) else {
                break;
            };
            addr = next;
            if addr % align == 0 && in_code(addr) {
                known.entry(addr).or_default();
            }
        }
    }
    known
}

/// A ULEB128 number at the start of `data`, and the bytes after it.
fn uleb128(data: &[u8]) -> Option<(u64, &[u8])> {
    let mut value = 0u64;
    for (i, &b) in data.iter().enumerate().take(10) {
        value |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Some((value, &data[i + 1..]));
        }
    }
    None
}

/// The code sections of `macho` disassembled, functions starting at
/// [`known_functions`] and call targets: per section, its file range
/// and its items at file offsets. Functions at a `keep` offset stay
/// bytes. `None` for a CPU without a decoder or no code sections.
fn code_items(
    macho: &MachoFile,
    file: &[u8],
    symbols: &[MachoSymbol],
    keep: &HashSet<u64>,
) -> Option<Vec<(u64, u64, Vec<Item>)>> {
    let sections = code_sections(macho);
    if sections.is_empty() {
        return None;
    }
    let known = known_functions(macho, file, symbols, &sections);
    let parts: Vec<Part<'_>> = sections
        .iter()
        .map(|s| {
            (
                s.addr,
                &file[s.offset as usize..(s.offset + s.size) as usize],
            )
        })
        .collect();
    let decoded = match macho.cpu()? {
        MachoCpu::X86_64 => native::code_parts(Native::X86(Bitness::Bits64), &known, &parts),
        MachoCpu::I386 => native::code_parts(Native::X86(Bitness::Bits32), &known, &parts),
        MachoCpu::Arm64 => native::code_parts(Native::Aarch64, &known, &parts),
        MachoCpu::PowerPC => {
            let language = sleigh::named_language("ppc")?;
            let codes: Vec<_> = parts
                .iter()
                .map(|&(at, bytes)| sleigh::disassemble(language, at, bytes, &[], &known))
                .collect();
            let names = sleigh::functions(&codes.iter().flatten().collect::<Vec<_>>(), &known);
            codes
                .into_iter()
                .map(|c| c.map(|c| c.into_items(&names)))
                .collect()
        }
    };
    let out = sections
        .iter()
        .zip(decoded)
        .filter_map(|(s, items)| {
            let mut items = items?;
            let to_file = |at: u64| at - s.addr + s.offset;
            for item in &mut items {
                match item {
                    Item::Function(f) => f.addr = f.addr.map(to_file),
                    Item::Raw { addr, .. } => *addr = to_file(*addr),
                    _ => {}
                }
            }
            let end = s.offset + s.size;
            let starts: Vec<u64> = items.iter().filter_map(item_addr).collect();
            for (i, item) in items.iter_mut().enumerate() {
                if let Item::Function(f) = item
                    && let Some(at) = f.addr.filter(|at| keep.contains(at))
                {
                    let next = starts.get(i + 1).copied().unwrap_or(end);
                    *item = Item::Raw {
                        addr: at,
                        bytes: file[at as usize..next as usize].to_vec(),
                    };
                }
            }
            Some((s.offset, end, items))
        })
        .collect();
    Some(out)
}

/// Where a function or `@raw` item starts.
fn item_addr(item: &Item) -> Option<u64> {
    match item {
        Item::Function(f) => f.addr,
        Item::Raw { addr, .. } => Some(*addr),
        _ => None,
    }
}

/// Convenience: build the AST and pretty-print it to canonical text.
#[must_use]
pub fn decompile_macho_to_text(macho: &MachoFile) -> String {
    crate::ast::emit_owned(decompile_macho(macho))
}

fn build_macho_module(macho: &MachoFile) -> Module {
    let arch = match macho.cpu() {
        Some(MachoCpu::X86_64) => "x86_64",
        Some(MachoCpu::I386) => "i386",
        Some(MachoCpu::PowerPC) => "ppc",
        Some(MachoCpu::Arm64) => "aarch64",
        None => "unknown",
    };

    // mach_header_64 adds one reserved word after mach_header.
    let mut header = vec![
        field("magic", Value::Int(u64::from(macho.header.magic))),
        field("cputype", Value::Int(u64::from(macho.header.cputype))),
        field("cpusubtype", Value::Int(u64::from(macho.header.cpusubtype))),
        field("filetype", Value::Int(u64::from(macho.header.filetype))),
        field("ncmds", Value::Int(u64::from(macho.header.ncmds))),
        field("sizeofcmds", Value::Int(u64::from(macho.header.sizeofcmds))),
        field("flags", Value::Int(u64::from(macho.header.flags))),
    ];
    if macho.header.is_64() {
        header.push(field(
            "reserved",
            Value::Int(u64::from(macho.header.reserved)),
        ));
    }
    let header_block = Value::Block(header);

    // Load-command table. Each command gets either a structured
    // sub-block whose fields name the meaningful parts (segments,
    // symbol table, entry point, dylib references, build version,
    // …) or, for cmd kinds we don't decode yet, the opaque
    // `body: [bytes]` carrying the original bytes verbatim. The
    // structured form re-serializes byte-identically on the lower
    // side, so swap-in is round-trip safe.
    let segments_by_idx: std::collections::BTreeMap<usize, Segment64> = macho
        .segments()
        .into_iter()
        .map(|s| (s.cmd_index, s))
        .collect();
    let commands_value = Value::List(
        macho
            .commands
            .iter()
            .enumerate()
            .map(|(idx, cmd)| command_block(cmd, idx, &segments_by_idx, &macho.header))
            .collect(),
    );

    // Padding stays as `{ offset, bytes }` blocks, same shape ELF
    // and PE use. All-zero padding could be elided here later
    // (matching the ELF optimisation), but for v1 we keep every
    // gap explicit so round-trip is unconditionally safe.
    let padding_value = Value::List(
        macho
            .padding()
            .iter()
            .map(|(offset, bytes)| {
                Value::Block(vec![
                    field("offset", Value::Int(*offset)),
                    field("bytes", byte_list(bytes)),
                ])
            })
            .collect(),
    );

    let build_block = Value::Block(vec![
        field("header", header_block),
        field("commands", commands_value),
        field("padding", padding_value),
        field("file_size", Value::Int(macho.file_size())),
    ]);

    Module {
        fields: vec![
            field("arch", Value::String(arch.into())),
            field("abi", Value::String("macho".into())),
            field("format", Value::String("macho".into())),
            field(
                "bits",
                Value::Int(if macho.header.is_64() { 64 } else { 32 }),
            ),
            field(
                "endian",
                Value::String(
                    if macho.header.is_big_endian() {
                        "big"
                    } else {
                        "little"
                    }
                    .into(),
                ),
            ),
            field("type", Value::Int(u64::from(macho.header.filetype))),
            field("build", build_block),
        ],
    }
}

/// One top-level `@raw(fileoff, [bytes])` per non-empty
/// `LC_SEGMENT_64`. Emitted in fileoff order so the parser can
/// drop each chunk straight into a `vec![0u8; file_size]` buffer
/// at its declared offset. The bytes overlap with the header +
/// load-command table for the leading `__TEXT` segment of an
/// executable — the lower path handles that the same way the
/// parser-side `MachoFile::write_to_vec` does (segments first,
/// then header / cmds / padding overlay).
/// A parsed `LC_SYMTAB` entry, materialised for use by both the
/// symbol-listing comments and the disassembly-arrow annotator.
#[derive(Debug, Clone)]
struct MachoSymbol {
    name: String,
    n_type: u8,
    n_sect: u8,
    n_desc: u16,
    n_value: u64,
}

/// Decode `LC_SYMTAB` once; returns the symbol vector + the
/// resolved string table so multiple downstream emitters can
/// share the work.
fn collect_symbol_index(macho: &MachoFile, file_view: &[u8]) -> Vec<MachoSymbol> {
    let Some(symtab_cmd) = macho.commands.iter().find(|c| c.cmd == LC_SYMTAB) else {
        return Vec::new();
    };
    let Some(symtab) = LcSymtab::decode(&symtab_cmd.little_endian(&macho.header).body) else {
        return Vec::new();
    };
    if symtab.nsyms == 0 {
        return Vec::new();
    }
    let n = symtab.nsyms as usize;
    let sym_start = symtab.symoff as usize;
    let stride = if macho.header.is_64() { 16 } else { 12 };
    let sym_end = sym_start.saturating_add(n.saturating_mul(stride));
    let str_start = symtab.stroff as usize;
    let str_end = str_start.saturating_add(symtab.strsize as usize);
    if sym_end > file_view.len() || str_end > file_view.len() {
        return Vec::new();
    }
    let sym_bytes = &file_view[sym_start..sym_end];
    let str_bytes = &file_view[str_start..str_end];
    let mut out = Vec::with_capacity(n);
    for sym in sym_bytes.chunks_exact(stride) {
        let n_strx = macho.header.word(sym, 0);
        let n_type = sym[4];
        let n_sect = sym[5];
        let desc = [sym[6], sym[7]];
        let n_desc = if macho.header.is_big_endian() {
            u16::from_be_bytes(desc)
        } else {
            u16::from_le_bytes(desc)
        };
        let n_value = if macho.header.is_64() {
            u64::from_le_bytes(sym[8..16].try_into().unwrap())
        } else {
            u64::from(macho.header.word(sym, 8))
        };
        let name = read_strtab_name(str_bytes, n_strx as usize);
        out.push(MachoSymbol {
            name,
            n_type,
            n_sect,
            n_desc,
            n_value,
        });
    }
    out
}

/// Emit one `@comment` per symbol at the top of the items list —
/// the Ghidra-equivalent "Symbol Table" / "Function Manager"
/// pane in a single readable header. Read-only annotation:
/// source-of-truth bytes still live in the surrounding `@raw`
/// for `__LINKEDIT`.
fn build_macho_symbol_comments(_macho: &MachoFile, symbols: &[MachoSymbol]) -> Vec<Item> {
    if symbols.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::with_capacity(symbols.len() + 1);
    lines.push(Item::Comment(
        "── symbols ── (decoded from LC_SYMTAB; informational, not round-trip source)".into(),
    ));
    for s in symbols {
        lines.push(Item::Comment(format_symbol_line(
            &s.name, s.n_type, s.n_sect, s.n_desc, s.n_value,
        )));
    }
    lines
}

/// Locate `__text` (typically inside `__TEXT`), disassemble its
/// bytes with the architecture's decoder, and emit one
/// `@comment` per instruction. Each row carries `addr  hex
/// bytes  mnemonic`, mirroring Ghidra's Listing view. Branch /
/// call targets are annotated with the resolved symbol name
/// where known.
fn build_macho_disassembly_comments(macho: &MachoFile, symbols: &[MachoSymbol]) -> Vec<Item> {
    let Some(cpu) = macho.cpu() else {
        return Vec::new();
    };
    // Map vmaddr → symbol name for branch-target annotation.
    let mut addr_to_name: std::collections::HashMap<u64, String> = std::collections::HashMap::new();
    for s in symbols {
        // Only defined-in-section, externally-visible symbols
        // make useful branch labels; undefined imports point at
        // address 0 and would clobber the map.
        if (s.n_type & 0x0e) == 0x0e && s.n_sect != 0 {
            addr_to_name.entry(s.n_value).or_insert(s.name.clone());
        }
    }

    // Find __text + its enclosing segment.
    let segments = macho.segments();
    let mut text: Option<(Segment64, Section64)> = None;
    for seg in &segments {
        for sec in &seg.sections {
            if cstr16(&sec.sectname) == "__text" {
                text = Some((seg.clone(), sec.clone()));
                break;
            }
        }
        if text.is_some() {
            break;
        }
    }
    let Some((seg, sec)) = text else {
        return Vec::new();
    };
    if sec.size == 0 {
        return Vec::new();
    }

    // segment_data is indexed in parallel with the LC_SEGMENT_64
    // command list; locate by matching cmd_index.
    let seg_indices = macho.segment_command_indices();
    let seg_data = macho.segment_data();
    let mut seg_data_idx: Option<usize> = None;
    for (i, &ci) in seg_indices.iter().enumerate() {
        if ci == seg.cmd_index {
            seg_data_idx = Some(i);
            break;
        }
    }
    let Some(data_idx) = seg_data_idx else {
        return Vec::new();
    };
    let data = &seg_data[data_idx];
    let Some(rel) = u64::from(sec.offset).checked_sub(seg.fileoff) else {
        return Vec::new();
    };
    let lo = rel as usize;
    let hi = lo.saturating_add(sec.size as usize);
    if hi > data.len() {
        return Vec::new();
    }
    let text_bytes = &data[lo..hi];

    let mut lines = Vec::new();
    lines.push(Item::Comment(format!(
        "── disassembly of __text @ 0x{:x} ({} bytes) ── (informational, not round-trip source)",
        sec.addr, sec.size,
    )));

    let rows: Vec<(u64, Vec<u8>, String)> = match cpu {
        MachoCpu::X86_64 => disasm_x86_rows(text_bytes, sec.addr, Bitness::Bits64),
        MachoCpu::I386 => disasm_x86_rows(text_bytes, sec.addr, Bitness::Bits32),
        MachoCpu::PowerPC => return Vec::new(),
        MachoCpu::Arm64 => disasm_aarch64_rows(text_bytes, sec.addr),
    };
    for (addr, bytes, mnemonic) in rows {
        let hex = bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let target_annot = branch_target_annotation(&mnemonic, &addr_to_name);
        lines.push(Item::Comment(format!(
            "0x{addr:016x}  {hex:<24}  {mnemonic}{target_annot}"
        )));
    }
    lines
}

fn cstr16(buf: &[u8; 16]) -> String {
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..nul]).into_owned()
}

fn disasm_x86_rows(bytes: &[u8], addr: u64, bits: Bitness) -> Vec<(u64, Vec<u8>, String)> {
    let insns = crate::arch::x86::decode_tolerant(bits, bytes, addr);
    insns
        .into_iter()
        .map(|insn| {
            let text = crate::arch::x86::format_intel(&insn.iced);
            (insn.iced.ip(), insn.original_bytes.clone(), text)
        })
        .collect()
}

fn disasm_aarch64_rows(bytes: &[u8], addr: u64) -> Vec<(u64, Vec<u8>, String)> {
    let Ok(insns) = crate::arch::aarch64::decode(bytes, addr) else {
        return Vec::new();
    };
    insns
        .into_iter()
        .map(|insn| {
            let text = crate::arch::aarch64::format_text(&insn);
            (insn.addr.0, insn.bytes.to_vec(), text)
        })
        .collect()
}

/// Try to extract a `0x...` immediate from a branch/call mnemonic
/// and look it up in the symbol map. Keeps disassembly lines
/// readable when the user wants to know "what's at this jmp
/// target."
fn branch_target_annotation(
    mnemonic: &str,
    addr_to_name: &std::collections::HashMap<u64, String>,
) -> String {
    if !is_branch_mnemonic(mnemonic) {
        return String::new();
    }
    // The Intel formatter renders branch targets as `0x<hex>`.
    let Some(start) = mnemonic.find("0x") else {
        return String::new();
    };
    let tail = &mnemonic[start + 2..];
    let hex_end = tail
        .find(|c: char| !c.is_ascii_hexdigit())
        .unwrap_or(tail.len());
    if hex_end == 0 {
        return String::new();
    }
    let Ok(target) = u64::from_str_radix(&tail[..hex_end], 16) else {
        return String::new();
    };
    addr_to_name
        .get(&target)
        .map(|name| format!("  → {name}"))
        .unwrap_or_default()
}

fn is_branch_mnemonic(mnemonic: &str) -> bool {
    let head = mnemonic.split_whitespace().next().unwrap_or("");
    matches!(
        head,
        "call"
            | "jmp"
            | "je"
            | "jne"
            | "jg"
            | "jge"
            | "jl"
            | "jle"
            | "ja"
            | "jae"
            | "jb"
            | "jbe"
            | "jo"
            | "jno"
            | "js"
            | "jns"
            | "jp"
            | "jnp"
            | "jz"
            | "jnz"
            | "bl"
            | "b"
            | "b.eq"
            | "b.ne"
            | "b.lt"
            | "b.le"
            | "b.gt"
            | "b.ge"
            | "cbz"
            | "cbnz"
            | "tbz"
            | "tbnz"
    )
}

/// Slice a NUL-terminated C string out of the string table.
/// Returns `"<bad strx>"` for out-of-bounds indices so the
/// listing stays readable even on malformed inputs.
fn read_strtab_name(str_bytes: &[u8], strx: usize) -> String {
    if strx >= str_bytes.len() {
        return "<bad strx>".into();
    }
    let tail = &str_bytes[strx..];
    let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    String::from_utf8_lossy(&tail[..nul]).into_owned()
}

/// Format one `nlist_64` row as a human-readable line:
/// `0x000000010000_3f70  T  EXT  _main       (sect 1)`.
/// Mirrors the columns Ghidra surfaces in its Symbol Table view.
fn format_symbol_line(name: &str, n_type: u8, n_sect: u8, n_desc: u16, n_value: u64) -> String {
    const N_STAB: u8 = 0xe0;
    const N_PEXT: u8 = 0x10;
    const N_TYPE: u8 = 0x0e;
    const N_EXT: u8 = 0x01;
    const N_UNDF: u8 = 0x0;
    const N_ABS: u8 = 0x2;
    const N_SECT: u8 = 0xe;
    const N_PBUD: u8 = 0xc;
    const N_INDR: u8 = 0xa;

    let kind = if n_type & N_STAB != 0 {
        "STAB"
    } else {
        match n_type & N_TYPE {
            N_UNDF => "UNDF",
            N_ABS => "ABS",
            N_SECT => "SECT",
            N_PBUD => "PBUD",
            N_INDR => "INDR",
            _ => "????",
        }
    };
    let mut flags = String::new();
    if n_type & N_EXT != 0 {
        flags.push_str(" EXT");
    }
    if n_type & N_PEXT != 0 {
        flags.push_str(" PEXT");
    }
    let display_name = if name.is_empty() {
        "<anon>".into()
    } else {
        name.to_string()
    };
    format!(
        "0x{n_value:016x}  {kind:4}{flags:<10}  sect={n_sect:<2} desc=0x{n_desc:04x}  {display_name}",
    )
}

fn build_macho_items(macho: &MachoFile, code: Vec<(u64, u64, Vec<Item>)>) -> Vec<Item> {
    // `segments()` returns segments in the same order as
    // `segment_data()`, with `cmd_index` pointing back to the
    // matching `LC_SEGMENT_64` command. The two iterators line
    // up element-for-element, so we can zip without indexing.
    let segments = macho.segments();
    let mut entries: Vec<(u64, &[u8])> = Vec::new();
    for (seg, data) in segments.iter().zip(macho.segment_data().iter()) {
        if data.is_empty() {
            continue;
        }
        entries.push((seg.fileoff, data));
    }
    entries.sort_by_key(|(offset, _)| *offset);
    // Each segment's bytes, the code sections inside it as their items.
    let mut code = code.into_iter().peekable();
    let mut items = Vec::new();
    for (addr, data) in entries {
        let seg_end = addr + data.len() as u64;
        let mut cursor = addr;
        // Code sections before this segment (inside an overlapping
        // earlier one) stay in that one's bytes.
        while code.next_if(|(lo, _, _)| *lo < cursor).is_some() {}
        while let Some((lo, hi, code_items)) = code.next_if(|(_, hi, _)| *hi <= seg_end) {
            if lo > cursor {
                items.push(Item::Raw {
                    addr: cursor,
                    bytes: data[(cursor - addr) as usize..(lo - addr) as usize].to_vec(),
                });
            }
            items.extend(code_items);
            cursor = hi;
        }
        if cursor < seg_end {
            items.push(Item::Raw {
                addr: cursor,
                bytes: data[(cursor - addr) as usize..].to_vec(),
            });
        }
    }
    items
}

fn field(name: &str, value: Value) -> Field {
    Field {
        name: name.into(),
        value,
    }
}

fn byte_list(bytes: &[u8]) -> Value {
    Value::byte_list(bytes)
}

/// Structurally emit an `LC_SEGMENT_64` body: segment header +
/// section list. The number of sections is derivable from
/// `sections.len()` on the lower side, so `nsects` is not emitted
/// separately.
fn segment_block(seg: &Segment64, wide: bool) -> Value {
    let sections = Value::List(
        seg.sections
            .iter()
            .map(|s| section_block(s, wide))
            .collect(),
    );
    Value::Block(vec![
        field("name", name_field(&seg.segname)),
        field("vmaddr", Value::Int(seg.vmaddr)),
        field("vmsize", Value::Int(seg.vmsize)),
        field("fileoff", Value::Int(seg.fileoff)),
        field("filesize", Value::Int(seg.filesize)),
        field("maxprot", Value::Int(u64::from(seg.maxprot))),
        field("initprot", Value::Int(u64::from(seg.initprot))),
        field("flags", Value::Int(u64::from(seg.flags))),
        field("sections", sections),
    ])
}

fn section_block(s: &Section64, wide: bool) -> Value {
    let mut fields = vec![
        field("name", name_field(&s.sectname)),
        field("segment", name_field(&s.segname)),
        field("addr", Value::Int(s.addr)),
        field("size", Value::Int(s.size)),
        field("offset", Value::Int(u64::from(s.offset))),
        field("align", Value::Int(u64::from(s.align))),
        field("reloff", Value::Int(u64::from(s.reloff))),
        field("nreloc", Value::Int(u64::from(s.nreloc))),
        field("flags", Value::Int(u64::from(s.flags))),
        field("reserved1", Value::Int(u64::from(s.reserved1))),
        field("reserved2", Value::Int(u64::from(s.reserved2))),
    ];
    if wide {
        fields.push(field("reserved3", Value::Int(u64::from(s.reserved3))));
    }
    Value::Block(fields)
}

/// Build one entry in `@module.build.commands`. Picks the
/// structured branch for command kinds with a known body layout;
/// falls back to opaque `body: [bytes]` otherwise. The
/// structured branch is gated on encode/decode round-tripping the
/// exact original bytes so byte-identity is never silently lost.
fn command_block(
    cmd: &LoadCommand,
    idx: usize,
    segments_by_idx: &std::collections::BTreeMap<usize, Segment64>,
    header: &crate::format::macho::MachHeader64,
) -> Value {
    let mut fields = vec![
        field("cmd", Value::Int(u64::from(cmd.cmd))),
        field("cmdsize", Value::Int(u64::from(cmd.cmdsize))),
    ];

    let structured = decode_structured(&cmd.little_endian(header), idx, segments_by_idx);
    if let Some((name, value)) = structured {
        fields.push(field(name, value));
    } else {
        fields.push(field("body", byte_list(&cmd.body)));
    }
    Value::Block(fields)
}

/// Try every structural decoder relevant to this command's `cmd`
/// value. Each decoder must produce bytes byte-equal to the
/// original body via its own encoder, or we fall through to
/// opaque — that way `parse → emit → parse → lower` is
/// guaranteed to recover the same bytes no matter which branch
/// the AST took.
fn decode_structured(
    cmd: &LoadCommand,
    idx: usize,
    segments_by_idx: &std::collections::BTreeMap<usize, Segment64>,
) -> Option<(&'static str, Value)> {
    match cmd.cmd {
        LC_SEGMENT | LC_SEGMENT_64 => {
            let seg = segments_by_idx.get(&idx)?;
            let wide = cmd.cmd == LC_SEGMENT_64;
            if seg.encode(wide).ok()? == cmd.body {
                Some(("segment", segment_block(seg, wide)))
            } else {
                None
            }
        }
        LC_SYMTAB => {
            let s = LcSymtab::decode(&cmd.body)?;
            if s.encode() == cmd.body {
                Some(("symtab", symtab_block(&s)))
            } else {
                None
            }
        }
        LC_DYSYMTAB => {
            let s = LcDysymtab::decode(&cmd.body)?;
            if s.encode() == cmd.body {
                Some(("dysymtab", dysymtab_block(&s)))
            } else {
                None
            }
        }
        LC_LOAD_DYLINKER => {
            let s = LcDylinker::decode(&cmd.body)?;
            if s.encode() == cmd.body {
                Some(("dylinker", dylinker_block(&s)))
            } else {
                None
            }
        }
        LC_UUID => {
            let s = LcUuid::decode(&cmd.body)?;
            if s.encode() == cmd.body {
                Some(("uuid", Value::String(format_uuid(&s.0))))
            } else {
                None
            }
        }
        LC_BUILD_VERSION => {
            let s = LcBuildVersion::decode(&cmd.body)?;
            if s.encode() == cmd.body {
                Some(("build_version", build_version_block(&s)))
            } else {
                None
            }
        }
        LC_SOURCE_VERSION => {
            let s = LcSourceVersion::decode(&cmd.body)?;
            if s.encode() == cmd.body {
                Some(("source_version", Value::Int(s.0)))
            } else {
                None
            }
        }
        LC_MAIN => {
            let s = LcMain::decode(&cmd.body)?;
            if s.encode() == cmd.body {
                Some(("main", main_block(&s)))
            } else {
                None
            }
        }
        c if is_dylib_cmd(c) => {
            let s = LcDylib::decode(&cmd.body)?;
            if s.encode() == cmd.body {
                Some(("dylib", dylib_block(&s)))
            } else {
                None
            }
        }
        c if is_linkedit_data_cmd(c) => {
            let s = LcLinkeditData::decode(&cmd.body)?;
            if s.encode() == cmd.body {
                Some(("linkedit_data", linkedit_data_block(s)))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn symtab_block(s: &LcSymtab) -> Value {
    Value::Block(vec![
        field("symoff", Value::Int(u64::from(s.symoff))),
        field("nsyms", Value::Int(u64::from(s.nsyms))),
        field("stroff", Value::Int(u64::from(s.stroff))),
        field("strsize", Value::Int(u64::from(s.strsize))),
    ])
}

fn dysymtab_block(s: &LcDysymtab) -> Value {
    Value::Block(vec![
        field("ilocalsym", Value::Int(u64::from(s.ilocalsym))),
        field("nlocalsym", Value::Int(u64::from(s.nlocalsym))),
        field("iextdefsym", Value::Int(u64::from(s.iextdefsym))),
        field("nextdefsym", Value::Int(u64::from(s.nextdefsym))),
        field("iundefsym", Value::Int(u64::from(s.iundefsym))),
        field("nundefsym", Value::Int(u64::from(s.nundefsym))),
        field("tocoff", Value::Int(u64::from(s.tocoff))),
        field("ntoc", Value::Int(u64::from(s.ntoc))),
        field("modtaboff", Value::Int(u64::from(s.modtaboff))),
        field("nmodtab", Value::Int(u64::from(s.nmodtab))),
        field("extrefsymoff", Value::Int(u64::from(s.extrefsymoff))),
        field("nextrefsyms", Value::Int(u64::from(s.nextrefsyms))),
        field("indirectsymoff", Value::Int(u64::from(s.indirectsymoff))),
        field("nindirectsyms", Value::Int(u64::from(s.nindirectsyms))),
        field("extreloff", Value::Int(u64::from(s.extreloff))),
        field("nextrel", Value::Int(u64::from(s.nextrel))),
        field("locreloff", Value::Int(u64::from(s.locreloff))),
        field("nlocrel", Value::Int(u64::from(s.nlocrel))),
    ])
}

fn dylinker_block(s: &LcDylinker) -> Value {
    let mut fields = vec![
        field("offset", Value::Int(u64::from(s.offset))),
        field("name", c_string_field(&s.name)),
    ];
    if !s.tail_padding.is_empty() {
        fields.push(field("tail_padding", byte_list(&s.tail_padding)));
    }
    Value::Block(fields)
}

fn dylib_block(s: &LcDylib) -> Value {
    let mut fields = vec![
        field("name", c_string_field(&s.name)),
        field("offset", Value::Int(u64::from(s.offset))),
        field("timestamp", Value::Int(u64::from(s.timestamp))),
        field("current_version", Value::Int(u64::from(s.current_version))),
        field(
            "compatibility_version",
            Value::Int(u64::from(s.compatibility_version)),
        ),
    ];
    if !s.tail_padding.is_empty() {
        fields.push(field("tail_padding", byte_list(&s.tail_padding)));
    }
    Value::Block(fields)
}

fn build_version_block(s: &LcBuildVersion) -> Value {
    let tools = Value::List(
        s.tools
            .iter()
            .map(|t| {
                Value::Block(vec![
                    field("tool", Value::Int(u64::from(t.tool))),
                    field("version", Value::Int(u64::from(t.version))),
                ])
            })
            .collect(),
    );
    Value::Block(vec![
        field("platform", Value::Int(u64::from(s.platform))),
        field("minos", Value::Int(u64::from(s.minos))),
        field("sdk", Value::Int(u64::from(s.sdk))),
        field("tools", tools),
    ])
}

fn main_block(s: &LcMain) -> Value {
    Value::Block(vec![
        field("entryoff", Value::Int(s.entryoff)),
        field("stacksize", Value::Int(s.stacksize)),
    ])
}

fn linkedit_data_block(s: LcLinkeditData) -> Value {
    Value::Block(vec![
        field("dataoff", Value::Int(u64::from(s.dataoff))),
        field("datasize", Value::Int(u64::from(s.datasize))),
    ])
}

/// Format a 16-byte UUID as the canonical 8-4-4-4-12 hex string.
fn format_uuid(uuid: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        uuid[0],
        uuid[1],
        uuid[2],
        uuid[3],
        uuid[4],
        uuid[5],
        uuid[6],
        uuid[7],
        uuid[8],
        uuid[9],
        uuid[10],
        uuid[11],
        uuid[12],
        uuid[13],
        uuid[14],
        uuid[15],
    )
}

/// Emit a NUL-trimmed C-string as a `Value::String` when the
/// bytes are valid UTF-8, otherwise fall back to a raw byte list.
fn c_string_field(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(s) => Value::String(s.into()),
        Err(_) => byte_list(bytes),
    }
}

/// Render a `char[16]` Mach-O name buffer as a readable string
/// when it's safely zero-padded ASCII; otherwise fall back to a
/// raw 16-byte list so the round-trip stays byte-identical. Real
/// Mach-O segment / section names (`__TEXT`, `__text`,
/// `__cstring`, …) take the readable branch; the fallback only
/// fires for pathological inputs that wouldn't survive a string
/// representation anyway.
fn name_field(buf: &[u8; 16]) -> Value {
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let head = &buf[..nul];
    let all_zero_after = buf[nul..].iter().all(|&b| b == 0);
    if all_zero_after && head.iter().all(u8::is_ascii) && !head.contains(&0) {
        let s = std::str::from_utf8(head).unwrap_or("");
        Value::String(s.into())
    } else {
        byte_list(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        let path = format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read(path).expect("fixture")
    }

    /// The functions of `ast`: file offset, name, instruction count.
    fn functions(ast: &UdFile) -> Vec<(u64, String, usize)> {
        ast.items
            .iter()
            .filter_map(|i| match i {
                Item::Function(f) => Some((f.addr?, f.name.clone(), f.body.len())),
                _ => None,
            })
            .collect()
    }

    fn compiles_back(ast: &UdFile, bytes: &[u8]) {
        let parsed = crate::translate::compile::parse(&crate::ast::emit(ast)).expect("parses");
        let out = crate::translate::compile::lower_to_macho(&parsed).expect("lowers");
        assert!(out == bytes, "differs");
    }

    /// `__text` and `__stubs` are disassembled: `_main` from the symbol
    /// table, the stub it calls from the indirect symbol table.
    #[test]
    fn code_is_disassembled_into_functions() {
        for (name, main, stub) in [
            ("hello-clang-macho-arm64", (0x460, 13), (0x494, 3)),
            ("hello-clang-macho-x86_64", (0x470, 0), (0x494, 1)),
        ] {
            let bytes = fixture(name);
            let macho = MachoFile::parse(&bytes).expect("parses");
            let v = decompile_macho_verified(&macho);
            assert!(v.opaque.is_none(), "{name}: {:?}", v.opaque);
            assert!(v.raw_functions.is_empty(), "{name}");
            let fns = functions(&v.ast);
            assert_eq!(fns.len(), 2, "{name}: {fns:?}");
            assert_eq!((fns[0].0, fns[0].1.as_str()), (main.0, "_main"), "{name}");
            assert_eq!((fns[1].0, fns[1].1.as_str()), (stub.0, "_puts"));
            let src = crate::ast::emit(&v.ast);
            assert!(
                src.contains("call _puts") || src.contains("bl _puts"),
                "{name}"
            );
            assert_eq!(fns[1].2, stub.1, "{name}");
            if main.1 > 0 {
                assert_eq!(fns[0].2, main.1, "{name}");
            }
            compiles_back(&v.ast, &bytes);
            assert_eq!(crate::ast::emit_owned(v.ast), src);
        }
    }

    #[test]
    fn indirect_stub_indices_are_checked() {
        let mut bytes = fixture("hello-clang-macho-x86_64");
        let macho = MachoFile::parse(&bytes).unwrap();
        let table = macho
            .commands
            .iter()
            .find(|c| c.cmd == LC_DYSYMTAB)
            .and_then(|c| LcDysymtab::decode(&c.little_endian(&macho.header).body))
            .unwrap();
        let off = table.indirectsymoff as usize;
        for index in [0x8000_0000_u32, 0x4000_0000, 0xc000_0000, 99] {
            bytes[off..off + 4].copy_from_slice(&index.to_le_bytes());
            let macho = MachoFile::parse(&bytes).unwrap();
            let ast = decompile_macho(&macho);
            assert_eq!(functions(&ast)[1].1, "sub_100000494");
            compiles_back(&ast, &bytes);
        }
    }

    /// A function the verifier keeps stays bytes, and the rest still
    /// compiles back; without code, everything is bytes.
    #[test]
    fn kept_functions_stay_bytes() {
        let bytes = fixture("hello-clang-macho-arm64");
        let macho = MachoFile::parse(&bytes).expect("parses");
        let keep: HashSet<u64> = [0x460].into();
        let ast = decompile_macho_keeping(&macho, &bytes, Some(&keep));
        let fns = functions(&ast);
        assert_eq!(fns.len(), 1);
        assert_eq!(fns[0].1, "_puts");
        compiles_back(&ast, &bytes);
        let ast = decompile_macho_keeping(&macho, &bytes, None);
        assert!(functions(&ast).is_empty());
        compiles_back(&ast, &bytes);
    }

    // A single code section beyond the former aggregate 32 MiB cut-off.
    // Put code at both ends of a large fill so this exercises the size
    // check without needing millions of instructions on CI.
    #[test]
    fn large_code_keeps_instructions_at_both_ends() {
        const SIZE: u32 = (32 << 20) + 2;
        let mut bytes = vec![0u8; 0x1000 + SIZE as usize];
        let mut put = |offset: usize, words: &[u32]| {
            for (i, word) in words.iter().enumerate() {
                let at = offset + 4 * i;
                bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
            }
        };
        put(0, &[0xfeed_face, 7, 3, 2, 1, 124, 1]); // mach_header
        put(28, &[LC_SEGMENT, 124]);
        put(52, &[0x1000, SIZE, 0x1000, SIZE, 7, 5, 1, 0]);
        put(116, &[0x1000, SIZE, 0x1000, 2, 0, 0, INSTRUCTIONS, 0, 0]);
        bytes[0x1000] = 0xc3;
        *bytes.last_mut().unwrap() = 0xc3;
        let macho = MachoFile::parse(&bytes).unwrap();
        let ast = decompile_macho(&macho);
        let fns = functions(&ast);
        assert_eq!(fns.len(), 2);
        assert_eq!(fns[0].0, 0x1000);
        assert_eq!(fns[1].0, bytes.len() as u64 - 1);
        assert!(crate::translate::compile::lower_to_macho(&ast).unwrap() == bytes);
    }

    #[test]
    fn uleb128_reads_numbers() {
        assert_eq!(uleb128(&[0x02, 9]), Some((2, &[9u8][..])));
        assert_eq!(uleb128(&[0xe5, 0x8e, 0x26]), Some((624_485, &[][..])));
        assert_eq!(uleb128(&[0x80]), None);
    }
}
