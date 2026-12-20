//! Decompile a parsed [`PeFile`] into a `.ud` AST.
//!
//! v0 scope: structural skeleton + raw bytes.
//!
//! The emitted AST captures enough PE metadata in `@module` for
//! [`lower_to_pe`](crate::translate::compile::lower_to_pe) to
//! reconstruct the file byte-identically. The actual content is laid
//! out as a sequence of `@raw(file_offset, [bytes])` items in
//! file-offset order, covering every byte of the input. No
//! instruction decoding happens here — that's a later iteration's
//! work, mirroring how the ELF decompile path grew.
//!
//! `@module.format = "pe"` distinguishes the lower path from the
//! ELF case so the same `.ud` file can hold either format and the
//! compiler routes correctly.
//!
//! [`PeFile`]: crate::format::pe::PeFile

use std::collections::{HashMap, HashSet};

use crate::arch::x86::{Bitness, lift_function};
use crate::ast::{Field, Item, Module, UdFile, Value};
use crate::format::pe::{
    COFF_SYM_CLASS_EXTERNAL, COFF_SYM_CLASS_STATIC, CoffSymbol, IMAGE_FILE_MACHINE_AMD64,
    IMAGE_FILE_MACHINE_I386, PeExport, PeFile, PeKind,
};

use crate::translate::decompile::build_function;

/// Build the AST for `pe`. Always succeeds — every byte of the input
/// is captured either via `@module` structured fields or via
/// per-region `@raw` blocks.
#[must_use]
pub fn decompile_pe(pe: &PeFile) -> UdFile {
    decompile_pe_keeping(pe, &Keep::None)
}

/// Which functions to keep as bytes rather than lift.
enum Keep<'a> {
    None,
    /// Those at these file offsets.
    These(&'a HashSet<u64>),
    All,
}

fn decompile_pe_keeping(pe: &PeFile, keep: &Keep<'_>) -> UdFile {
    let module = build_pe_module(pe);
    let items = build_pe_items(pe, keep);
    UdFile { module, items }
}

/// A PE decompilation checked to compile back to the input's bytes.
#[derive(Debug)]
#[non_exhaustive]
pub struct VerifiedPe {
    pub ast: UdFile,
    /// Functions kept as bytes because their source didn't compile
    /// back to them: (file offset, name).
    pub raw_functions: Vec<(u64, String)>,
    /// Set when no function could be lifted safely and all code is
    /// kept as bytes: why.
    pub opaque: Option<String>,
}

/// [`decompile_pe`], compiled back and compared with the input: a
/// function whose source doesn't parse, doesn't lower, or lowers to other
/// bytes is kept as bytes instead, and when the whole file still differs
/// all code is.
#[must_use]
pub fn decompile_pe_verified(pe: &PeFile) -> VerifiedPe {
    let bytes = pe.raw_bytes();
    let mut keep = HashSet::new();
    // Names of the functions kept, from when they were still lifted.
    let mut names: HashMap<u64, String> = HashMap::new();
    let reason = loop {
        let ast = decompile_pe_keeping(pe, &Keep::These(&keep));
        for (start, _, f) in function_ranges(&ast) {
            names.entry(start).or_insert_with(|| f.name.clone());
        }
        let mut culprits = failing_functions(&ast, bytes);
        if culprits.is_subset(&keep) {
            match whole_file_culprits(&ast, bytes) {
                Ok(()) => {
                    let mut raw_functions: Vec<(u64, String)> = keep
                        .iter()
                        .map(|&at| (at, names.get(&at).cloned().unwrap_or_default()))
                        .collect();
                    raw_functions.sort_unstable();
                    return VerifiedPe {
                        ast,
                        raw_functions,
                        opaque: None,
                    };
                }
                Err((found, reason)) => {
                    culprits = found;
                    if culprits.is_subset(&keep) {
                        break reason;
                    }
                }
            }
        }
        keep.extend(culprits);
    };
    VerifiedPe {
        ast: decompile_pe_keeping(pe, &Keep::All),
        raw_functions: Vec::new(),
        opaque: Some(reason),
    }
}

/// Every lifted function's file range: from its `@addr` to the next
/// item's.
fn function_ranges(ast: &UdFile) -> Vec<(u64, u64, &crate::ast::FnDecl)> {
    let mut starts: Vec<(u64, Option<&crate::ast::FnDecl>)> = ast
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Function(f) => Some((f.addr?, Some(f))),
            Item::Raw { addr, .. } => Some((*addr, None)),
            _ => None,
        })
        .collect();
    starts.sort_by_key(|(at, _)| *at);
    let mut out = Vec::new();
    for (i, (at, f)) in starts.iter().enumerate() {
        if let Some(f) = f {
            let end = starts.get(i + 1).map_or(u64::MAX, |(next, _)| *next);
            out.push((*at, end, *f));
        }
    }
    out
}

/// Functions whose source, emitted and parsed on its own, doesn't lower
/// to exactly the bytes it was lifted from.
fn failing_functions(ast: &UdFile, bytes: &[u8]) -> HashSet<u64> {
    // Only what the parser and codec need of the module.
    let module = Module {
        fields: ast
            .module
            .fields
            .iter()
            .filter(|f| {
                matches!(
                    f.name.as_str(),
                    "arch" | "format" | "bits" | "endian" | "build"
                )
            })
            .cloned()
            .collect(),
    };
    let fails = |&(start, end, f): &(u64, u64, &crate::ast::FnDecl)| -> bool {
        let one = UdFile {
            module: Module {
                fields: module
                    .fields
                    .iter()
                    .filter(|f| f.name != "build")
                    .cloned()
                    .collect(),
            },
            items: vec![Item::Function(f.clone())],
        };
        let reparsed = crate::translate::compile::parse_for_lowering(&crate::ast::emit(&one));
        let lowered = reparsed.ok().and_then(|file| {
            let Some(Item::Function(g)) = file.items.into_iter().next() else {
                return None;
            };
            crate::translate::compile::lower_pe_function(&module, &g).ok()
        });
        let original = usize::try_from(start).ok().and_then(|lo| {
            let len = lowered.as_ref()?.len();
            let hi = lo.checked_add(len)?;
            (hi as u64 <= end).then(|| bytes.get(lo..hi))?
        });
        lowered.is_none() || original.is_none() || lowered.as_deref() != original
    };
    // Each is checked on its own: side by side when there are many.
    let ranges = function_ranges(ast);
    let failed = if ranges.len() >= PARALLEL_FUNCTIONS {
        crate::common::par_map(&ranges, fails)
    } else {
        ranges.iter().map(fails).collect()
    };
    ranges
        .iter()
        .zip(failed)
        .filter(|(_, failed)| *failed)
        .map(|((start, _, _), _)| *start)
        .collect()
}

/// A PE with at least this many functions has them checked on several
/// threads.
const PARALLEL_FUNCTIONS: usize = 256;

/// Compile the whole of `ast` back: `Ok` if it gives `bytes`, else the
/// functions at fault (those holding differing bytes, or the one before
/// an overlap) and why.
fn whole_file_culprits(ast: &UdFile, bytes: &[u8]) -> Result<(), (HashSet<u64>, String)> {
    let ranges = function_ranges(ast);
    // The ranges are sorted and each ends where the next item starts:
    // only those sharing the last start at or before `at` can hold it.
    let containing = |at: u64| -> HashSet<u64> {
        let below = &ranges[..ranges.partition_point(|(start, _, _)| *start <= at)];
        let last = below.last().map(|(start, _, _)| *start);
        below
            .iter()
            .rev()
            .take_while(|(start, _, _)| Some(*start) == last)
            .filter(|(_, end, _)| at < *end)
            .map(|(start, _, _)| *start)
            .collect()
    };
    let text = crate::ast::emit(ast);
    let parsed = crate::translate::compile::parse_for_lowering(&text)
        .map_err(|e| (HashSet::new(), e.to_string()))?;
    match crate::translate::compile::lower_to_pe(&parsed) {
        Ok(rebuilt) if rebuilt == bytes => Ok(()),
        Ok(rebuilt) => {
            let mut found = HashSet::new();
            let len = rebuilt.len().max(bytes.len());
            for at in 0..len {
                if rebuilt.get(at) != bytes.get(at) {
                    found.extend(containing(at as u64));
                }
            }
            Err((
                found,
                "differs where no function is left to keep as bytes".into(),
            ))
        }
        Err(e) => {
            let found = match &e {
                crate::translate::compile::PeLowerError::OverlappingRaws { cursor, .. } => {
                    containing(cursor.saturating_sub(1))
                }
                _ => HashSet::new(),
            };
            Err((found, e.to_string()))
        }
    }
}

/// Convenience: build the AST and pretty-print it to canonical text.
#[must_use]
pub fn decompile_pe_to_text(pe: &PeFile) -> String {
    crate::ast::emit(&decompile_pe(pe))
}

#[allow(clippy::too_many_lines)]
fn build_pe_module(pe: &PeFile) -> Module {
    // Names match the convention `crate::arch::x86::codec::register`'s
    // factory uses (and what `build_module::build_module` emits for
    // ELF), so `resolve_arch_codec` finds the codec without extra
    // aliasing. "i386" not "x86" — the former is what the codec
    // factory and ELF EM_386 path use; emitting "x86" stranded
    // every 32-bit PE in the source round-trip path.
    let arch = match pe.coff.machine {
        IMAGE_FILE_MACHINE_I386 => "i386",
        IMAGE_FILE_MACHINE_AMD64 => "x86_64",
        other => pe_machine_name(other).unwrap_or("unknown"),
    };
    let bits = match pe.kind {
        PeKind::Pe32 => 32,
        PeKind::Pe32Plus => 64,
    };

    let coff_block = Value::Block(vec![
        field("machine", Value::Int(u64::from(pe.coff.machine))),
        field(
            "number_of_sections",
            Value::Int(u64::from(pe.coff.number_of_sections)),
        ),
        field(
            "time_date_stamp",
            Value::Int(u64::from(pe.coff.time_date_stamp)),
        ),
        field(
            "pointer_to_symbol_table",
            Value::Int(u64::from(pe.coff.pointer_to_symbol_table)),
        ),
        field(
            "number_of_symbols",
            Value::Int(u64::from(pe.coff.number_of_symbols)),
        ),
        field(
            "size_of_optional_header",
            Value::Int(u64::from(pe.coff.size_of_optional_header)),
        ),
        field(
            "characteristics",
            Value::Int(u64::from(pe.coff.characteristics)),
        ),
    ]);

    let sections_value = Value::List(
        pe.sections
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let name = pe.section_name(i).unwrap_or_default().to_string();
                Value::Block(vec![
                    field("name", Value::String(name)),
                    field("name_raw", byte_list(&s.name)),
                    field("virtual_size", Value::Int(u64::from(s.virtual_size))),
                    field("virtual_address", Value::Int(u64::from(s.virtual_address))),
                    field(
                        "size_of_raw_data",
                        Value::Int(u64::from(s.size_of_raw_data)),
                    ),
                    field(
                        "pointer_to_raw_data",
                        Value::Int(u64::from(s.pointer_to_raw_data)),
                    ),
                    field(
                        "pointer_to_relocations",
                        Value::Int(u64::from(s.pointer_to_relocations)),
                    ),
                    field(
                        "pointer_to_linenumbers",
                        Value::Int(u64::from(s.pointer_to_linenumbers)),
                    ),
                    field(
                        "number_of_relocations",
                        Value::Int(u64::from(s.number_of_relocations)),
                    ),
                    field(
                        "number_of_linenumbers",
                        Value::Int(u64::from(s.number_of_linenumbers)),
                    ),
                    field("characteristics", Value::Int(u64::from(s.characteristics))),
                ])
            })
            .collect(),
    );

    let functions_value = Value::List(build_function_blocks(pe));

    let dos_block = build_dos_block(&pe.dos);
    let dos_stub_value = byte_list(&pe.dos_stub);
    let optional_value = pe
        .optional
        .as_ref()
        .map_or(Value::Block(Vec::new()), build_optional_block);
    let data_directories_value = Value::List(
        pe.data_directories
            .iter()
            .map(|dd| {
                Value::Block(vec![
                    field("virtual_address", Value::Int(u64::from(dd.virtual_address))),
                    field("size", Value::Int(u64::from(dd.size))),
                ])
            })
            .collect(),
    );

    let build = Value::Block(vec![
        field("e_lfanew", Value::Int(u64::from(pe.e_lfanew))),
        field("file_size", Value::Int(pe.file_size())),
        field("dos", dos_block),
        field("dos_stub", dos_stub_value),
        field("coff", coff_block),
        field("optional", optional_value),
        field("data_directories", data_directories_value),
        field("sections", sections_value),
        field("functions", functions_value),
        field("vtables", Value::List(scan_vtables(pe))),
    ]);

    Module {
        fields: vec![
            field("arch", Value::String(arch.into())),
            field("format", Value::String("pe".into())),
            field("bits", Value::Int(bits)),
            field("endian", Value::String("little".into())),
            field("build", build),
        ],
    }
}

/// The CPU a PE `Machine` value names, for machines without a
/// hand-written decoder (Windows CE and NT on ARM, MIPS, SuperH,
/// PowerPC, …): the same names ELF's `e_machine` maps to.
fn pe_machine_name(machine: u16) -> Option<&'static str> {
    Some(match machine {
        0x01c0 | 0x01c2 | 0x01c4 => "arm",
        0x0162 | 0x0166 | 0x0168 | 0x0169 | 0x0266 | 0x0366 | 0x0466 => "mips",
        0x01a2 | 0x01a3 | 0x01a4 | 0x01a6 | 0x01a8 => "sh",
        0x01f0 | 0x01f1 => "ppc",
        0x0184 | 0x0284 => "alpha",
        0x0200 => "ia64",
        0x9041 => "m32r",
        0xaa64 => "aarch64",
        _ => return None,
    })
}

/// The SLEIGH language for a PE `Machine` value, and the context it
/// starts in (ARMNT, Windows on Thumb-2, is all Thumb).
fn pe_sleigh_language(machine: u16) -> Option<(&'static str, Vec<(&'static str, i64)>)> {
    Some(match machine {
        0x01c0 | 0x01c2 => ("ARM:LE:32:v8", Vec::new()),
        0x01c4 => ("ARM:LE:32:v8", vec![("TMode", 1)]),
        0x0162 | 0x0166 | 0x0168 | 0x0169 | 0x0366 | 0x0466 => ("MIPS:LE:32:default", Vec::new()),
        0x01a2 | 0x01a3 | 0x01a4 | 0x01a6 => ("SuperH4:LE:32:default", Vec::new()),
        0x01f0 | 0x01f1 => ("PowerPC:LE:32:default", Vec::new()),
        0x0184 | 0x0284 => ("21264:LE:64:nt", Vec::new()),
        0x0200 => (crate::translate::decompile::sleigh::IA64, Vec::new()),
        0x9041 => (crate::translate::decompile::sleigh::M32R_LE, Vec::new()),
        _ => return None,
    })
}

/// A code section of a machine without a hand-written decoder,
/// disassembled with SLEIGH: blocks of pinned instructions at file
/// offsets, decoded at their virtual addresses.
fn sleigh_section_items(
    pe: &PeFile,
    sec_idx: usize,
    file_off: usize,
    data: &[u8],
) -> Option<Vec<Item>> {
    const IMAGE_SCN_CNT_CODE: u32 = 0x20;
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    let sh = pe.sections.get(sec_idx)?;
    if sh.characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE) == 0 {
        return None;
    }
    let va = pe.image_base + u64::from(sh.virtual_address);
    if pe.coff.machine == IMAGE_FILE_MACHINE_ARM64 {
        return aarch64_section_items(pe, sec_idx, va, file_off, data);
    }
    let (language, context) = pe_sleigh_language(pe.coff.machine)?;
    let modes: Vec<(u64, crate::translate::decompile::sleigh::Mode)> = context
        .into_iter()
        .map(|(field, value)| {
            (
                va,
                crate::translate::decompile::sleigh::Mode::Context(field, value),
            )
        })
        .collect();
    // Functions the entry point, exports and COFF symbols name; ARM
    // marks Thumb code with the low bit.
    let mask = if matches!(pe.coff.machine, 0x01c0 | 0x01c2 | 0x01c4) {
        !1
    } else {
        !0
    };
    let known: crate::translate::decompile::sleigh::Known = group_functions_by_section(pe)
        .remove(&sec_idx)
        .unwrap_or_default()
        .into_iter()
        .map(|f| ((pe.image_base + u64::from(f.rva)) & mask, f.name))
        .collect();
    let mut items =
        crate::translate::decompile::sleigh::code_items_with(language, va, data, &modes, &known)?;
    for item in &mut items {
        if let Item::Function(f) = item {
            f.addr = f.addr.map(|at| at - va + file_off as u64);
        }
    }
    Some(items)
}

/// An AArch64 code section, disassembled with the native decoder (text
/// from Ghidra's specification): functions at the entry point, exports,
/// `.pdata` entries and `bl` targets, long runs of fill kept `@raw`.
fn aarch64_section_items(
    pe: &PeFile,
    sec_idx: usize,
    va: u64,
    file_off: usize,
    data: &[u8],
) -> Option<Vec<Item>> {
    use crate::translate::decompile::native::{Native, code_items};
    let known: crate::translate::decompile::sleigh::Known = group_functions_by_section(pe)
        .remove(&sec_idx)
        .unwrap_or_default()
        .into_iter()
        .map(|f| (pe.image_base + u64::from(f.rva), f.name))
        .collect();
    let mut items = code_items(Native::Aarch64, va, data, &known)?;
    let to_file = |at: u64| at - va + file_off as u64;
    for item in &mut items {
        match item {
            Item::Function(f) => f.addr = f.addr.map(to_file),
            Item::Raw { addr, .. } => *addr = to_file(*addr),
            _ => {}
        }
    }
    Some(items)
}

/// Function starts from the exception directory (`.pdata`) of an ARM64
/// image: each 8-byte `RUNTIME_FUNCTION` begins with the function's RVA.
fn add_pe_pdata(pe: &PeFile, out: &mut std::collections::HashMap<usize, Vec<PeFunctionRecord>>) {
    const DATA_DIR_EXCEPTION: usize = 3;
    if pe.coff.machine != IMAGE_FILE_MACHINE_ARM64 {
        return;
    }
    let Some(dir) = pe.data_directories.get(DATA_DIR_EXCEPTION) else {
        return;
    };
    let Some(table) = pe.slice_at_rva(dir.virtual_address, dir.size as usize & !7) else {
        return;
    };
    let mut seen: HashSet<u32> = out.values().flatten().map(|f| f.rva).collect();
    for entry in table.as_chunks::<8>().0 {
        let rva = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        if rva == 0 || !rva.is_multiple_of(4) || !seen.insert(rva) {
            continue;
        }
        let Some((idx, off)) = rva_to_section(pe, rva) else {
            continue;
        };
        out.entry(idx).or_default().push(PeFunctionRecord {
            name: format!("sub_{:x}", pe.image_base + u64::from(rva)),
            section_offset: off,
            rva,
        });
    }
}

/// `IMAGE_FILE_MACHINE_ARM64`.
const IMAGE_FILE_MACHINE_ARM64: u16 = 0xaa64;

/// Scan the read-only data sections for sequences of 4-byte
/// values that look like function pointers (each value lives
/// inside an executable section). A run of two or more such
/// values is reported as a candidate vtable.
///
/// Returns one `Value::Block({addr, count})` per vtable. The
/// addr is the section-relative VA of the first entry; count is
/// how many function-pointer entries the run contains. Used as
/// informational metadata in `@module.build.vtables` so the
/// reader can locate C++ virtual-function dispatch tables.
fn scan_vtables(pe: &PeFile) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let bits = match pe.kind {
        PeKind::Pe32 => 32,
        PeKind::Pe32Plus => 64,
    };
    let ptr_size = if bits == 64 { 8 } else { 4 };
    // Identify the executable sections' VA ranges. Code sections
    // are those whose IMAGE_SCN_MEM_EXECUTE (0x2000_0000) is set.
    let mut text_ranges: Vec<(u64, u64)> = Vec::new();
    for sh in &pe.sections {
        if sh.characteristics & 0x2000_0000 != 0 {
            let start = pe.image_base + u64::from(sh.virtual_address);
            let size = u64::from(sh.virtual_size.max(sh.size_of_raw_data));
            text_ranges.push((start, start + size));
        }
    }
    let in_text = |va: u64| text_ranges.iter().any(|(s, e)| va >= *s && va < *e);
    // Scan data sections (writable OR initialized-data) for
    // function-pointer runs.
    for (idx, sh) in pe.sections.iter().enumerate() {
        let is_data =
            sh.characteristics & 0x4000_0000 != 0 && sh.characteristics & 0x2000_0000 == 0;
        if !is_data {
            continue;
        }
        let Some(data) = pe.section_data(idx) else {
            continue;
        };
        let sec_base = pe.image_base + u64::from(sh.virtual_address);
        let mut i = 0usize;
        while i + ptr_size <= data.len() {
            let raw = &data[i..i + ptr_size];
            let val = if bits == 64 {
                u64::from_le_bytes(raw.try_into().unwrap_or([0; 8]))
            } else {
                u64::from(u32::from_le_bytes(raw[..4].try_into().unwrap_or([0; 4])))
            };
            if val != 0 && in_text(val) {
                let run_start = i;
                let mut count = 0usize;
                while i + ptr_size <= data.len() {
                    let raw = &data[i..i + ptr_size];
                    let val = if bits == 64 {
                        u64::from_le_bytes(raw.try_into().unwrap_or([0; 8]))
                    } else {
                        u64::from(u32::from_le_bytes(raw[..4].try_into().unwrap_or([0; 4])))
                    };
                    if val == 0 || !in_text(val) {
                        break;
                    }
                    count += 1;
                    i += ptr_size;
                }
                if count >= 2 {
                    out.push(Value::Block(vec![
                        field("addr", Value::Int(sec_base + run_start as u64)),
                        field("count", Value::Int(count as u64)),
                    ]));
                }
            } else {
                i += ptr_size;
            }
        }
    }
    out
}

/// Build the items list. Strategy: walk file-offset order, emit
/// `@raw` blocks for every contiguous byte range. Sections are
/// emitted as standalone `@raw` blocks (rather than nested under
/// `@section`) — the format lower path identifies them via the
/// section table in `@module.build.sections` rather than via
/// structural nesting.
///
/// Within a code section, the section's flat `@raw` is split by
/// COFF function boundaries: each detected function gets its own
/// `@raw` preceded by a `// fn <name> at 0x<rva>` comment.
/// Inter-function gaps (alignment, unknown content) get their own
/// `@raw` blocks. Round-trip is unchanged because the lower path
/// concatenates `@raw` blocks in offset order.
fn build_pe_items(pe: &PeFile, keep: &Keep<'_>) -> Vec<Item> {
    let bytes = pe.raw_bytes();
    let mut items: Vec<Item> = Vec::new();

    // Group functions by section index for fast lookup when we
    // emit each section's bytes.
    let funcs_by_section = group_functions_by_section(pe);

    // Collect structured byte regions in file-offset order. Each
    // region is `(start, end_exclusive, section_idx)`.
    let mut regions: Vec<(usize, usize, usize)> = Vec::new();
    for (idx, s) in pe.sections.iter().enumerate() {
        let start = s.pointer_to_raw_data as usize;
        let size = s.size_of_raw_data as usize;
        if size == 0 {
            continue; // uninitialised data has no on-disk presence
        }
        let end = start.saturating_add(size);
        if end > bytes.len() {
            continue; // skip out-of-range section data
        }
        regions.push((start, end, idx));
    }
    regions.sort_unstable_by_key(|(start, _, _)| *start);

    // The DOS header, DOS stub, COFF header, optional header,
    // data directories, and section table are all captured
    // structurally in `@module.build` and regenerated by the
    // PE lower path. Compute their end offset so the leading
    // @raw block starts past them — only the alignment padding
    // between the section table end and the first section's
    // raw data needs to ride along as bytes.
    let header_end = pe_header_region_end(pe);
    items.extend(header_drift(pe, header_end.min(bytes.len())));

    let mut cursor = header_end.min(bytes.len());
    for (start, end, sec_idx) in &regions {
        // Sections whose file data overlaps (a small one inside
        // `.rsrc`): the bytes already emitted aren't emitted again,
        // and the rest stays bytes.
        if *start < cursor {
            if *end > cursor {
                items.push(Item::Raw {
                    addr: cursor as u64,
                    bytes: bytes[cursor..*end].to_vec(),
                });
                cursor = *end;
            }
            continue;
        }
        if *start > cursor {
            // Trailing alignment between section table and
            // first section's raw data. Small, often a few
            // hundred bytes for file-alignment.
            items.push(Item::Raw {
                addr: cursor as u64,
                bytes: bytes[cursor..*start].to_vec(),
            });
        }
        // A section with a block the verifier keeps as bytes stays
        // bytes whole.
        let disassemble = match keep {
            Keep::None => true,
            Keep::These(at) => !at
                .iter()
                .any(|&a| (*start as u64..*end as u64).contains(&a)),
            Keep::All => false,
        };
        if let Some(code) = disassemble
            .then(|| sleigh_section_items(pe, *sec_idx, *start, &bytes[*start..*end]))
            .flatten()
        {
            items.extend(code);
        } else if let Some(funcs) = funcs_by_section.get(sec_idx) {
            emit_section_with_function_split(
                pe,
                *sec_idx,
                *start..*end,
                funcs,
                bytes,
                keep,
                &mut items,
            );
        } else {
            items.push(Item::Raw {
                addr: *start as u64,
                bytes: bytes[*start..*end].to_vec(),
            });
        }
        cursor = *end;
    }

    if cursor < bytes.len() {
        items.push(Item::Raw {
            addr: cursor as u64,
            bytes: bytes[cursor..].to_vec(),
        });
    }

    items
}

/// Function record local to this module: the COFF symbol's name plus
/// the function's offset within its section (the COFF symbol's
/// `value` field) and the RVA derived from the section's
/// `virtual_address`. We carry the RVA explicitly so the rendered
/// comment names the user-visible address rather than the file
/// offset.
struct PeFunctionRecord {
    name: String,
    section_offset: u32,
    rva: u32,
}

fn group_functions_by_section(
    pe: &PeFile,
) -> std::collections::HashMap<usize, Vec<PeFunctionRecord>> {
    let mut out: std::collections::HashMap<usize, Vec<PeFunctionRecord>> =
        std::collections::HashMap::new();
    for sym in pe.coff_symbols() {
        if !is_code_function(pe, &sym) {
            continue;
        }
        // is_code_function rejects section_number <= 0 already.
        #[allow(clippy::cast_sign_loss)]
        let idx = (sym.section_number - 1) as usize;
        let Some(sh) = pe.sections.get(idx) else {
            continue;
        };
        let rva = sh.virtual_address.wrapping_add(sym.value);
        out.entry(idx).or_default().push(PeFunctionRecord {
            name: sym.name,
            section_offset: sym.value,
            rva,
        });
    }
    // Supplement with optional-header entry point and Export
    // Address Table entries. This is the only function source for
    // stripped DLLs / EXEs.
    add_pe_entry_point(pe, &mut out);
    add_pe_exports(pe, &mut out);
    add_pe_pdata(pe, &mut out);
    // Walk direct `call` instructions reachable from those entries
    // and treat every target as another function. Stripped PE has
    // no symbol table to lean on; the call graph is the only
    // remaining signal.
    add_pe_call_graph_targets(pe, &mut out);
    for v in out.values_mut() {
        v.sort_by_key(|f| f.section_offset);
        v.dedup_by(|a, b| a.section_offset == b.section_offset && a.name == b.name);
    }
    out
}

/// PE `IMAGE_FILE_DLL` characteristic bit (0x2000). When set, the
/// entry point names `DllMain`; otherwise it's a plain `_start` /
/// `EntryPoint`.
const IMAGE_FILE_DLL: u16 = 0x2000;

/// Locate the section containing `rva` and return `(section_idx,
/// rva - section.virtual_address)`. None if `rva` is in no section
/// (e.g. inside a NOBITS region or past the end of the image).
fn rva_to_section(pe: &PeFile, rva: u32) -> Option<(usize, u32)> {
    for (idx, sh) in pe.sections.iter().enumerate() {
        let start = sh.virtual_address;
        let size = sh.virtual_size.max(sh.size_of_raw_data);
        if let Some(end) = start.checked_add(size)
            && rva >= start
            && rva < end
        {
            return Some((idx, rva - start));
        }
    }
    None
}

fn add_pe_entry_point(
    pe: &PeFile,
    out: &mut std::collections::HashMap<usize, Vec<PeFunctionRecord>>,
) {
    let ep = pe.address_of_entry_point;
    if ep == 0 {
        return;
    }
    let Some((idx, off)) = rva_to_section(pe, ep) else {
        return;
    };
    let already = out.get(&idx).is_some_and(|v| v.iter().any(|f| f.rva == ep));
    if already {
        return;
    }
    let name = if pe.coff.characteristics & IMAGE_FILE_DLL != 0 {
        "DllMain".to_string()
    } else {
        "_start".to_string()
    };
    out.entry(idx).or_default().push(PeFunctionRecord {
        name,
        section_offset: off,
        rva: ep,
    });
}

fn add_pe_exports(pe: &PeFile, out: &mut std::collections::HashMap<usize, Vec<PeFunctionRecord>>) {
    for export in pe.exports() {
        let Some((idx, off)) = rva_to_section(pe, export.rva) else {
            continue;
        };
        let already = out
            .get(&idx)
            .is_some_and(|v| v.iter().any(|f| f.rva == export.rva));
        if already {
            continue;
        }
        let name = export_function_name(&export);
        out.entry(idx).or_default().push(PeFunctionRecord {
            name,
            section_offset: off,
            rva: export.rva,
        });
    }
}

/// Transitive call-graph walk for stripped PE: from every seed
/// already in `out`, decode linearly up to the next function-end
/// instruction (RET / unconditional jump) and record every direct
/// `call` target. Each discovered target becomes a new seed
/// (named `sub_<rva>`). Repeat until the worklist drains.
///
/// The walk only follows targets that land inside the same section
/// as the seed (typically `.text`), since cross-section targets
/// are usually imports or jump-table references rather than local
/// functions.
/// Cap per-function decode length so a function with no clear exit
/// (e.g. unreachable padding after a tail call) doesn't sweep the
/// whole section.
const MAX_FUNCTION_BYTES: usize = 65536;

fn add_pe_call_graph_targets(
    pe: &PeFile,
    out: &mut std::collections::HashMap<usize, Vec<PeFunctionRecord>>,
) {
    let bitness = match pe.coff.machine {
        IMAGE_FILE_MACHINE_I386 => Bitness::Bits32,
        IMAGE_FILE_MACHINE_AMD64 => Bitness::Bits64,
        _ => return,
    };

    // Track every RVA we've ever decided is a function so we don't
    // re-walk the same one (cycles via recursion would loop
    // otherwise). Seeded from whatever's already in `out`.
    let mut known: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut worklist: Vec<u32> = Vec::new();
    for fns in out.values() {
        for f in fns {
            if known.insert(f.rva) {
                worklist.push(f.rva);
            }
        }
    }

    let raw = pe.raw_bytes();
    while let Some(rva) = worklist.pop() {
        let Some((sec_idx, _)) = rva_to_section(pe, rva) else {
            continue;
        };
        let Some(sec) = pe.sections.get(sec_idx) else {
            continue;
        };
        let Some(start_off) = pe.rva_to_file_offset(rva) else {
            continue;
        };
        let sec_raw_end_rva = sec.virtual_address.saturating_add(sec.size_of_raw_data);
        let in_section = (sec_raw_end_rva.saturating_sub(rva)) as usize;
        let read_len = in_section.min(MAX_FUNCTION_BYTES);
        let slice = &raw[start_off..start_off.saturating_add(read_len).min(raw.len())];
        let insns = crate::arch::x86::decode_tolerant(bitness, slice, u64::from(rva));
        if insns.is_empty() {
            continue;
        }
        // Build the CFG. This is what tells us "every instruction
        // reachable from `rva`" — including paths past early
        // returns, follow-the-conditional-branch paths, etc.
        let Ok(lifted) = lift_function(format!("seed_{rva:x}"), &insns) else {
            continue;
        };
        for block in &lifted.blocks {
            for ins in &block.insns {
                let Some(target_u64) = crate::arch::x86::direct_call_target(&ins.iced) else {
                    continue;
                };
                // The decoder's IP was set to `rva` (an RVA),
                // not `image_base + rva`, so iced's computed call
                // target is already an RVA. Just narrow to u32.
                let Ok(target_rva) = u32::try_from(target_u64) else {
                    continue;
                };
                let Some((tgt_sec, tgt_off)) = rva_to_section(pe, target_rva) else {
                    continue;
                };
                if tgt_sec != sec_idx {
                    continue;
                }
                if known.insert(target_rva) {
                    out.entry(tgt_sec).or_default().push(PeFunctionRecord {
                        name: format!("sub_{target_rva:x}"),
                        section_offset: tgt_off,
                        rva: target_rva,
                    });
                    worklist.push(target_rva);
                }
            }
        }
    }
}

fn export_function_name(export: &PeExport) -> String {
    export
        .name
        .clone()
        .unwrap_or_else(|| format!("Ord_{}", export.ordinal))
}

/// Emit one section whose contents are split by COFF function
/// boundaries. Each function gets a leading `// fn <name> at <rva>`
/// comment followed by an `@raw` covering its bytes; pre/inter/post-
/// function gaps (alignment, unknown content) get their own `@raw`
/// blocks so the byte coverage stays exhaustive.
/// A code section at least this large has its functions lifted on
/// several threads.
const PARALLEL_SECTION: usize = 1 << 20;

fn emit_section_with_function_split(
    pe: &PeFile,
    sec_idx: usize,
    range: std::ops::Range<usize>,
    funcs: &[PeFunctionRecord],
    bytes: &[u8],
    keep: &Keep<'_>,
    items: &mut Vec<Item>,
) {
    let (start, end) = (range.start, range.end);
    let _ = &pe.sections[sec_idx]; // bounds check; structural fields used via section_name below
    let section_size = (end - start) as u32;

    // Emit leading gap before the first function.
    let first_off = funcs
        .first()
        .map_or(section_size, |f| f.section_offset.min(section_size));
    if first_off > 0 {
        let lo = start;
        let hi = start + first_off as usize;
        items.push(Item::Raw {
            addr: lo as u64,
            bytes: bytes[lo..hi].to_vec(),
        });
    }

    let bitness = match pe.coff.machine {
        IMAGE_FILE_MACHINE_I386 => Some(Bitness::Bits32),
        IMAGE_FILE_MACHINE_AMD64 => Some(Bitness::Bits64),
        _ => None,
    };
    let name_at = pe_name_at(pe);
    // Each function's `(record, offset in the section, file range)`.
    let ranges: Vec<(&PeFunctionRecord, u32, usize, usize)> = funcs
        .iter()
        .enumerate()
        .filter_map(|(i, f)| {
            let off = f.section_offset.min(section_size);
            let next_off = funcs
                .get(i + 1)
                .map_or(section_size, |n| n.section_offset.min(section_size));
            // Zero-size or stacked symbols have no range.
            (next_off > off).then(|| (f, off, start + off as usize, start + next_off as usize))
        })
        .collect();
    // Try to lift each function body: the fn item plus an optional
    // trailing `@raw` covering bytes the decoder couldn't reach (jump
    // tables, padding, data-in-code); `None` on hard failures (zero
    // decoded bytes, unsupported machine type, CFG construction
    // failure), which keep the function as bytes.
    let lift = |&(f, _, lo, hi): &(&PeFunctionRecord, u32, usize, usize)| {
        let kept = match keep {
            Keep::None => false,
            Keep::These(at) => at.contains(&(lo as u64)),
            Keep::All => true,
        };
        let bn = bitness.filter(|_| !kept)?;
        lift_pe_function(pe, &f.name, lo as u64, f.rva, bn, &bytes[lo..hi], &name_at)
    };
    // Functions are lifted on their own, so a large code section's are
    // lifted side by side.
    let lifted: Vec<Option<Vec<Item>>> = if end - start >= PARALLEL_SECTION {
        crate::common::par_map(&ranges, lift)
    } else {
        ranges.iter().map(lift).collect()
    };
    for (&(f, off, lo, hi), emitted) in ranges.iter().zip(lifted) {
        let func_bytes = &bytes[lo..hi];
        if let Some(emitted) = emitted {
            items.extend(emitted);
            continue;
        }
        let section_name = pe.section_name(sec_idx).unwrap_or_default();
        items.push(Item::Comment(format!(
            "fn {} at {section_name}+0x{off:x} (rva 0x{:x}, {} bytes)",
            f.name,
            f.rva,
            hi - lo,
        )));
        items.push(Item::Raw {
            addr: lo as u64,
            bytes: func_bytes.to_vec(),
        });
    }

    // Emit trailing gap after the last function.
    let last_end = funcs.last().map_or(0u32, |f| {
        // The last function's end is the next-symbol boundary,
        // which the loop above used as `section_size`. So the
        // trailing gap is empty unless the last symbol's offset
        // was past section_size (defensive).
        let off = f.section_offset.min(section_size);
        off.max(section_size)
    });
    if (last_end as usize) < (end - start) {
        let lo = start + last_end as usize;
        items.push(Item::Raw {
            addr: lo as u64,
            bytes: bytes[lo..end].to_vec(),
        });
    }
}

fn field(name: &str, value: Value) -> Field {
    Field {
        name: name.to_string(),
        value,
    }
}

fn byte_list(bs: &[u8]) -> Value {
    Value::byte_list(bs)
}

/// File offset at which the PE skeleton (DOS header + DOS stub +
/// PE signature + COFF header + optional header + data
/// directories + section table) ends. Bytes from offset 0 up to
/// this point are fully covered by `@module.build` structured
/// fields, so the decompile path no longer emits an `@raw` for
/// them — the lower path reconstructs the bytes from the
/// structured fields via `PeFile::from_parts`.
/// `@raw` patches for header bytes the structured fields don't
/// rebuild. For example, an optional header sized for PE32+ but
/// marked PE32 (an IA-64 EFI loader) has bytes past the PE32
/// layout that no field holds. The header is rebuilt from the
/// parsed fields exactly as the lower path does, and every
/// differing run (runs less than 8 bytes apart are merged) is kept
/// as bytes.
fn header_drift(pe: &PeFile, header_end: usize) -> Vec<Item> {
    let bytes = pe.raw_bytes();
    let rebuilt = PeFile::from_parts(
        pe.kind,
        pe.dos,
        pe.dos_stub.clone(),
        pe.coff.clone(),
        pe.optional.clone(),
        pe.image_base,
        pe.address_of_entry_point,
        pe.data_directories.clone(),
        pe.sections.clone(),
        Vec::new(),
        bytes.len() as u64,
    )
    .write_to_vec();
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for i in 0..header_end {
        if rebuilt.get(i) == bytes.get(i) {
            continue;
        }
        match runs.last_mut() {
            Some((_, end)) if i < *end + 8 => *end = i + 1,
            _ => runs.push((i, i + 1)),
        }
    }
    runs.into_iter()
        .map(|(start, end)| Item::Raw {
            addr: start as u64,
            bytes: bytes[start..end].to_vec(),
        })
        .collect()
}

fn pe_header_region_end(pe: &PeFile) -> usize {
    const PE_SIG_SIZE: usize = 4;
    const COFF_HEADER_SIZE: usize = 20;
    let opt_size = pe.coff.size_of_optional_header as usize;
    let pe_off = pe.e_lfanew as usize;
    let opt_off = pe_off + PE_SIG_SIZE + COFF_HEADER_SIZE;
    let sec_off = opt_off + opt_size;
    sec_off + pe.sections.len() * crate::format::pe::SECTION_HEADER_SIZE
}

fn build_dos_block(dos: &crate::format::pe::DosHeader) -> Value {
    Value::Block(vec![
        field("e_magic", byte_list(&dos.e_magic)),
        field("e_cblp", Value::Int(u64::from(dos.e_cblp))),
        field("e_cp", Value::Int(u64::from(dos.e_cp))),
        field("e_crlc", Value::Int(u64::from(dos.e_crlc))),
        field("e_cparhdr", Value::Int(u64::from(dos.e_cparhdr))),
        field("e_minalloc", Value::Int(u64::from(dos.e_minalloc))),
        field("e_maxalloc", Value::Int(u64::from(dos.e_maxalloc))),
        field("e_ss", Value::Int(u64::from(dos.e_ss))),
        field("e_sp", Value::Int(u64::from(dos.e_sp))),
        field("e_csum", Value::Int(u64::from(dos.e_csum))),
        field("e_ip", Value::Int(u64::from(dos.e_ip))),
        field("e_cs", Value::Int(u64::from(dos.e_cs))),
        field("e_lfarlc", Value::Int(u64::from(dos.e_lfarlc))),
        field("e_ovno", Value::Int(u64::from(dos.e_ovno))),
        field(
            "e_res",
            Value::List(
                dos.e_res
                    .iter()
                    .map(|n| Value::Int(u64::from(*n)))
                    .collect(),
            ),
        ),
        field("e_oemid", Value::Int(u64::from(dos.e_oemid))),
        field("e_oeminfo", Value::Int(u64::from(dos.e_oeminfo))),
        field(
            "e_res2",
            Value::List(
                dos.e_res2
                    .iter()
                    .map(|n| Value::Int(u64::from(*n)))
                    .collect(),
            ),
        ),
        field("e_lfanew", Value::Int(u64::from(dos.e_lfanew))),
    ])
}

fn build_optional_block(opt: &crate::format::pe::OptionalHeader) -> Value {
    Value::Block(vec![
        field("magic", Value::Int(u64::from(opt.magic))),
        field(
            "major_linker_version",
            Value::Int(u64::from(opt.major_linker_version)),
        ),
        field(
            "minor_linker_version",
            Value::Int(u64::from(opt.minor_linker_version)),
        ),
        field("size_of_code", Value::Int(u64::from(opt.size_of_code))),
        field(
            "size_of_initialized_data",
            Value::Int(u64::from(opt.size_of_initialized_data)),
        ),
        field(
            "size_of_uninitialized_data",
            Value::Int(u64::from(opt.size_of_uninitialized_data)),
        ),
        field(
            "address_of_entry_point",
            Value::Int(u64::from(opt.address_of_entry_point)),
        ),
        field("base_of_code", Value::Int(u64::from(opt.base_of_code))),
        field("base_of_data", Value::Int(u64::from(opt.base_of_data))),
        field("image_base", Value::Int(opt.image_base)),
        field(
            "section_alignment",
            Value::Int(u64::from(opt.section_alignment)),
        ),
        field("file_alignment", Value::Int(u64::from(opt.file_alignment))),
        field(
            "major_operating_system_version",
            Value::Int(u64::from(opt.major_operating_system_version)),
        ),
        field(
            "minor_operating_system_version",
            Value::Int(u64::from(opt.minor_operating_system_version)),
        ),
        field(
            "major_image_version",
            Value::Int(u64::from(opt.major_image_version)),
        ),
        field(
            "minor_image_version",
            Value::Int(u64::from(opt.minor_image_version)),
        ),
        field(
            "major_subsystem_version",
            Value::Int(u64::from(opt.major_subsystem_version)),
        ),
        field(
            "minor_subsystem_version",
            Value::Int(u64::from(opt.minor_subsystem_version)),
        ),
        field(
            "win32_version_value",
            Value::Int(u64::from(opt.win32_version_value)),
        ),
        field("size_of_image", Value::Int(u64::from(opt.size_of_image))),
        field(
            "size_of_headers",
            Value::Int(u64::from(opt.size_of_headers)),
        ),
        field("check_sum", Value::Int(u64::from(opt.check_sum))),
        field("subsystem", Value::Int(u64::from(opt.subsystem))),
        field(
            "dll_characteristics",
            Value::Int(u64::from(opt.dll_characteristics)),
        ),
        field(
            "size_of_stack_reserve",
            Value::Int(opt.size_of_stack_reserve),
        ),
        field("size_of_stack_commit", Value::Int(opt.size_of_stack_commit)),
        field("size_of_heap_reserve", Value::Int(opt.size_of_heap_reserve)),
        field("size_of_heap_commit", Value::Int(opt.size_of_heap_commit)),
        field("loader_flags", Value::Int(u64::from(opt.loader_flags))),
        field(
            "number_of_rva_and_sizes",
            Value::Int(u64::from(opt.number_of_rva_and_sizes)),
        ),
    ])
}

/// Build the `name_at: addr -> name` map that arch-x86's call-site
/// analyzer uses to render call targets.
///
/// Keys are mixed: COFF symbols are keyed by RVA (matching iced's
/// direct-call target after IP=RVA decoding), while IAT slots are
/// keyed by their absolute virtual address (matching what an
/// indirect `call dword ptr [VA]` operand carries in the encoded
/// instruction). The two key spaces don't overlap in practice — an
/// IAT slot's VA includes `image_base` (e.g. `0x1C201030` for our
/// reference DLL), while RVAs are small section-relative offsets.
fn pe_name_at(pe: &PeFile) -> HashMap<u64, String> {
    let mut out = HashMap::new();
    for sym in pe.coff_symbols() {
        if !is_code_function(pe, &sym) {
            continue;
        }
        // is_code_function rejects section_number <= 0
        #[allow(clippy::cast_sign_loss)]
        let idx = (sym.section_number - 1) as usize;
        let Some(sh) = pe.sections.get(idx) else {
            continue;
        };
        let rva = u64::from(sh.virtual_address.wrapping_add(sym.value));
        out.insert(rva, sym.name);
    }
    // Inject import-table entries keyed by IAT-slot VA. The
    // rendered name for an import is just its function name; the
    // DLL name is informational only and elided unless the same
    // function name is imported from multiple DLLs (rare).
    let mut name_count: HashMap<String, u32> = HashMap::new();
    for imp in pe.imports() {
        if let Some(name) = &imp.name {
            *name_count.entry(name.clone()).or_default() += 1;
        }
    }
    for imp in pe.imports() {
        let label = match (&imp.name, imp.ordinal) {
            (Some(name), _) => {
                if name_count.get(name).copied().unwrap_or(0) > 1 && !imp.dll_name.is_empty() {
                    // Strip the `.dll` suffix for the qualifier so
                    // `KERNEL32.dll!HeapAlloc` reads as
                    // `KERNEL32!HeapAlloc`.
                    let stem = imp
                        .dll_name
                        .strip_suffix(".dll")
                        .or_else(|| imp.dll_name.strip_suffix(".DLL"))
                        .unwrap_or(&imp.dll_name);
                    format!("{stem}!{name}")
                } else {
                    name.clone()
                }
            }
            (None, Some(ord)) => {
                let stem = imp
                    .dll_name
                    .strip_suffix(".dll")
                    .or_else(|| imp.dll_name.strip_suffix(".DLL"))
                    .unwrap_or(&imp.dll_name);
                format!("{stem}@{ord}")
            }
            (None, None) => continue,
        };
        out.insert(imp.iat_va, label);
    }
    out
}

/// Decode + lift + build one PE function's body as a structured
/// `FnDecl`. Returns `None` on any decoder rejection so the caller
/// can fall back to a per-function `@raw` block.
/// Lift one PE function, tolerating a decoder failure mid-stream.
///
/// Returns a list of items: a `Function` for the bytes the decoder
/// could reach, followed by an `@raw` for the trailing bytes it
/// couldn't (jump tables embedded after a `ret`, alignment padding,
/// or true data-in-code). Returns `None` when there's nothing to
/// lift — empty decode result or a CFG construction failure.
fn lift_pe_function(
    pe: &PeFile,
    name: &str,
    file_offset: u64,
    rva: u32,
    bitness: Bitness,
    func_bytes: &[u8],
    name_at: &HashMap<u64, String>,
) -> Option<Vec<Item>> {
    let insns = crate::arch::x86::decode_tolerant(bitness, func_bytes, u64::from(rva));
    if insns.is_empty() {
        return None;
    }
    let consumed: usize = insns.iter().map(|i| i.original_bytes.len()).sum();
    let lifted = lift_function(name.to_string(), &insns).ok()?;
    let fn_decl =
        build_function::build_function(&lifted, None, name_at, pe, super::x86_types::Abi::Win64);
    let mut out = Vec::with_capacity(2);
    out.push(Item::Function(crate::ast::FnDecl {
        addr: Some(file_offset),
        name: name.to_string(),
        attrs: fn_decl.attrs,
        signature: fn_decl.signature,
        locals: fn_decl.locals,
        body: fn_decl.body,
    }));
    if consumed < func_bytes.len() {
        out.push(Item::Raw {
            addr: file_offset + consumed as u64,
            bytes: func_bytes[consumed..].to_vec(),
        });
    }
    Some(out)
}

/// `.ud` identifiers must start with an alpha character or `_` and
/// can contain `.` after that; COFF section-marker symbols (`.text`,
/// `.data`, etc.) start with `.` and would not parse back as
/// identifiers if we surfaced them as `fn` blocks. Filter them out
/// here before they reach the decompile output.
fn is_emittable_function_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first == '_' || first.is_ascii_alphabetic()) {
        return false;
    }
    chars.all(|c| c == '_' || c == '.' || c.is_ascii_alphanumeric())
}

fn build_function_blocks(pe: &PeFile) -> Vec<Value> {
    pe.coff_symbols()
        .iter()
        .filter(|s| is_code_function(pe, s))
        .map(|s| {
            // section_number is 1-indexed and >0 here (filter rejects
            // ABS/DEBUG/UNDEF), so the i16 → usize cast is non-lossy.
            #[allow(clippy::cast_sign_loss)]
            let section_idx = (s.section_number - 1) as usize;
            let section_va = pe
                .sections
                .get(section_idx)
                .map_or(0u32, |sh| sh.virtual_address);
            let rva = section_va.wrapping_add(s.value);
            // Likewise the section_number fits in u16 once positive.
            #[allow(clippy::cast_sign_loss)]
            let section = s.section_number as u16;
            Value::Block(vec![
                field("name", Value::String(s.name.clone())),
                field("rva", Value::Int(u64::from(rva))),
                field("section", Value::Int(u64::from(section))),
                field("section_offset", Value::Int(u64::from(s.value))),
                field("storage_class", Value::Int(u64::from(s.storage_class))),
            ])
        })
        .collect()
}

/// True for COFF symbols that look like functions in code sections —
/// the candidates for later body lifting. Filters out absolute (`-1`),
/// debug (`-2`), and undefined (`0`) section numbers, plus
/// section-marker symbols whose name doesn't make a valid `.ud`
/// identifier (`.text`, `.data`, etc.).
fn is_code_function(pe: &PeFile, sym: &CoffSymbol) -> bool {
    if sym.section_number <= 0 {
        return false;
    }
    if !is_emittable_function_name(&sym.name) {
        return false;
    }
    // section_number > 0 here, so subtracting 1 stays non-negative
    // and the cast to usize is non-lossy.
    #[allow(clippy::cast_sign_loss)]
    let section_idx = (sym.section_number - 1) as usize;
    let Some(sh) = pe.sections.get(section_idx) else {
        return false;
    };
    // IMAGE_SCN_MEM_EXECUTE
    let is_executable = sh.characteristics & 0x2000_0000 != 0;
    if !is_executable {
        return false;
    }
    // Either the symbol's Type field marks it a function (DT_FCN
    // high nibble), or its storage class is EXTERNAL/STATIC and it
    // sits in a code section. mingw frequently leaves Type = 0 even
    // for entries it generated, so we accept both forms.
    if sym.is_function() {
        return true;
    }
    matches!(
        sym.storage_class,
        COFF_SYM_CLASS_EXTERNAL | COFF_SYM_CLASS_STATIC
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PE32+ for ARM64: `.text` at RVA 0x1000 (file 0x200) and a
    /// `.pdata` naming the functions at 0x1000 and 0x1010.
    fn arm64_pe() -> Vec<u8> {
        let mut v = vec![0u8; 0x600];
        let put = |v: &mut Vec<u8>, at: usize, b: &[u8]| v[at..at + b.len()].copy_from_slice(b);
        put(&mut v, 0, b"MZ");
        put(&mut v, 0x3c, &0x40u32.to_le_bytes());
        put(&mut v, 0x40, b"PE\0\0");
        // COFF: machine, 2 sections, optional header size, executable.
        put(&mut v, 0x44, &IMAGE_FILE_MACHINE_ARM64.to_le_bytes());
        put(&mut v, 0x46, &2u16.to_le_bytes());
        put(&mut v, 0x54, &0xf0u16.to_le_bytes());
        put(&mut v, 0x56, &0x22u16.to_le_bytes());
        let opt = 0x58;
        put(&mut v, opt, &0x20bu16.to_le_bytes());
        put(&mut v, opt + 16, &0x1000u32.to_le_bytes()); // entry point
        put(&mut v, opt + 24, &0x1_4000_0000u64.to_le_bytes());
        put(&mut v, opt + 32, &0x1000u32.to_le_bytes());
        put(&mut v, opt + 36, &0x200u32.to_le_bytes());
        put(&mut v, opt + 56, &0x3000u32.to_le_bytes());
        put(&mut v, opt + 60, &0x200u32.to_le_bytes());
        put(&mut v, opt + 108, &16u32.to_le_bytes());
        // Exception directory: two RUNTIME_FUNCTIONs.
        put(&mut v, opt + 112 + 3 * 8, &0x2000u32.to_le_bytes());
        put(&mut v, opt + 112 + 3 * 8 + 4, &16u32.to_le_bytes());
        let sections: [(&[u8], u32, u32, u32, u32); 2] = [
            (b".text", 0x20, 0x1000, 0x200, 0x6000_0020),
            (b".pdata", 0x10, 0x2000, 0x400, 0x4000_0040),
        ];
        for (i, (name, vsize, va, ptr, flags)) in sections.into_iter().enumerate() {
            let at = opt + 0xf0 + i * 40;
            put(&mut v, at, name);
            put(&mut v, at + 8, &vsize.to_le_bytes());
            put(&mut v, at + 12, &va.to_le_bytes());
            put(&mut v, at + 16, &0x200u32.to_le_bytes());
            put(&mut v, at + 20, &ptr.to_le_bytes());
            put(&mut v, at + 36, &flags.to_le_bytes());
        }
        let code: [u32; 7] = [
            0xa9bf_7bfd, // 0x1000: stp x29, x30, [sp, #-16]!
            0x9400_0004, // 0x1004: bl 0x1014
            0xa8c1_7bfd, // 0x1008: ldp x29, x30, [sp], #16
            0xd65f_03c0, // 0x100c: ret
            0xd65f_03c0, // 0x1010: ret (only `.pdata` names it)
            0x5280_0540, // 0x1014: mov w0, #42 (only the `bl` names it)
            0xd65f_03c0, // 0x1018: ret
        ];
        for (i, w) in code.iter().enumerate() {
            put(&mut v, 0x200 + 4 * i, &w.to_le_bytes());
        }
        put(&mut v, 0x400, &0x1000u32.to_le_bytes());
        put(&mut v, 0x408, &0x1010u32.to_le_bytes());
        v
    }

    /// ARM64 code is disassembled: functions at the entry point, the
    /// `.pdata` entries and `bl` targets, and the source compiles back.
    #[test]
    fn arm64_code_is_disassembled_into_functions() {
        let bytes = arm64_pe();
        let pe = PeFile::parse(&bytes).expect("parses");
        let verified = decompile_pe_verified(&pe);
        assert!(verified.opaque.is_none(), "{:?}", verified.opaque);
        assert!(verified.raw_functions.is_empty());
        let fns: Vec<(u64, &str, usize)> = verified
            .ast
            .items
            .iter()
            .filter_map(|i| match i {
                Item::Function(f) => Some((f.addr?, f.name.as_str(), f.body.len())),
                _ => None,
            })
            .collect();
        assert_eq!(
            fns,
            [
                (0x200, "_start", 4),
                (0x210, "sub_140001010", 1),
                (0x214, "sub_140001014", 2)
            ]
        );
        let text = crate::ast::emit(&verified.ast);
        assert!(text.contains("@asm(\"ret\", [0xc0, 0x03, 0x5f, 0xd6])"));
        let parsed = crate::translate::compile::parse(&text).expect("parses back");
        let rebuilt = crate::translate::compile::lower_to_pe(&parsed).expect("lowers");
        assert_eq!(rebuilt, bytes);
    }
}
