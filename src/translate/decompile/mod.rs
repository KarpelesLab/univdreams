//! Decompile a parsed ELF into a `.ud` AST.
//!
//! The output of [`decompile`] is a [`crate::ast::UdFile`] in canonical
//! shape:
//!
//! * A `@module { … }` header pinned from the ELF header.
//! * A top-level `@section("name", 0x…) { … }` block per ELF section
//!   that has on-disk content (everything except NULL, NOBITS, and
//!   debug-info sections without a virtual address). Section bodies
//!   contain `fn` declarations for discovered functions and `@raw`
//!   blocks for everything between/around them — alignment padding,
//!   data section content, etc.
//! * `// note: …` comments at the top level for functions we know
//!   exist but couldn't locate bytes for (no recorded size, missing
//!   from any executable section).
//!
//! The byte-identity invariant the decompiler defends:
//!
//! > For every section emitted, concatenating the bytes of its items
//! > in source order reproduces the section's on-disk content exactly.
//!
//! This is the precondition for full source-level binary round-trip
//! once `phdr` / `shdr` metadata makes it into `@module` (next
//! iteration).
//!
//! [`decompile_to_text`] is the thin wrapper that calls
//! [`crate::ast::emit`] on the AST.

#![allow(clippy::cast_possible_truncation)]

mod aarch64;
mod args;
mod bpf;
mod bpf_args_ssa;
mod bpf_ssa;
mod build_function;
mod build_module;
pub mod container;
mod data_lookup;
pub mod evm;
pub(crate) mod evm_cfg;
pub(crate) mod evm_dispatch;
pub(crate) mod evm_lift;
mod expr;
mod idioms;
pub mod macho;
pub mod native;
pub mod ne;
mod patterns;
pub mod pe;
pub mod raw;
pub mod raw6502;
pub mod relocatable;
pub mod sleigh;
mod ssa;
mod stack_slots;
pub mod wasm;
mod wasm_disasm;
#[cfg(test)]
mod x86_round_trip_tests;
mod x86_types;

pub use container::decompile_container;
pub use data_lookup::DataLookup;
pub use evm::{decompile_evm, decompile_evm_to_text};
pub use macho::{
    VerifiedMacho, decompile_macho, decompile_macho_to_text, decompile_macho_verified,
};
pub use ne::{decompile_ne, decompile_ne_to_text};
pub use pe::{VerifiedPe, decompile_pe, decompile_pe_to_text, decompile_pe_verified};
pub use raw::{
    GUESS_DISASSEMBLY_LIMIT, decompile_raw_guessed, decompile_raw_opaque,
    decompile_raw_opaque_to_text,
};
pub use raw6502::{decompile_raw_6502, decompile_raw_6502_to_text};
pub use wasm::{decompile_wasm, decompile_wasm_to_text};

use std::collections::{HashMap, HashSet};

use crate::analysis::{FunctionMap, discover_functions};
use crate::arch::x86::{Bitness, decode, lift_function};
use crate::ast::{Item, UdFile};
use crate::debug::DebugFunction;
use crate::format::elf::{
    EM_386, EM_AARCH64, EM_ARM, EM_BPF, EM_SBF, EM_X86_64, Elf64File, ElfClass, SHF_EXECINSTR,
    Shdr64,
};

/// The modes SLEIGH decodes executable section `idx` (or a segment, for
/// `None`), `data` at `addr`, in: ARM's mapping symbols pick Thumb, ARM
/// and data.
fn sleigh_modes(
    elf: &Elf64File,
    arm_mapping: &[(usize, u64, crate::analysis::ArmMapping)],
    idx: Option<usize>,
    addr: u64,
    data: &[u8],
) -> Vec<(u64, sleigh::Mode)> {
    let mut modes = idx.map_or_else(Vec::new, |idx| sleigh::arm_modes(arm_mapping, idx));
    // No symbols at all: an odd entry point means Thumb code, and so
    // does code whose instructions look like Thumb's (an even entry
    // point can be A32 code that switches).
    if arm_mapping.is_empty()
        && elf.ehdr.e_machine == EM_ARM
        && (elf.ehdr.e_entry & 1 == 1
            || crate::analysis::cpu_detect::arm_is_thumb(data) == Some(true))
    {
        modes.push((addr, sleigh::Mode::Context("TMode", 1)));
    }
    modes
}

/// `e_type` of a relocatable object.
const ET_REL: u16 = 1;

/// Functions of an ELF known before disassembly: its function symbols
/// and its entry point (`_start` unless a symbol names it).
fn sleigh_known(elf: &Elf64File) -> sleigh::Known {
    const EM_MIPS: u16 = 8;
    const EM_MIPS_RS3_LE: u16 = 10;
    let mut known = sleigh::Known::new();
    // ARM and MIPS mark Thumb and MIPS16 code with the low bit.
    let mask = if matches!(elf.ehdr.e_machine, EM_ARM | EM_MIPS | EM_MIPS_RS3_LE) {
        !1
    } else {
        !0
    };
    for f in crate::analysis::discover_from_symbol_tables(elf).unwrap_or_default() {
        known.entry(f.addr.0 & mask).or_insert(f.name);
    }
    if elf.ehdr.e_entry != 0 {
        known
            .entry(elf.ehdr.e_entry & mask)
            .or_insert_with(|| "_start".into());
    }
    known
}

/// One range of code for [`sleigh_parts`]: address, bytes, modes.
type SleighPart<'a> = (u64, &'a [u8], Vec<(u64, sleigh::Mode)>);

/// Code disassembled with SLEIGH `language`: each part's items, `None`
/// where the engine can't. Functions start at the `known` ones and, if
/// `calls`, at call targets found across all parts, so a call from one
/// names a function in another.
fn sleigh_parts(
    language: &str,
    known: &sleigh::Known,
    parts: &[SleighPart<'_>],
    calls: bool,
) -> Vec<Option<Vec<Item>>> {
    let codes: Vec<Option<sleigh::Code>> = parts
        .iter()
        .map(|(addr, data, modes)| sleigh::disassemble(language, *addr, data, modes, known))
        .collect();
    let names = if calls {
        let all: Vec<&sleigh::Code> = codes.iter().flatten().collect();
        sleigh::functions(&all, known)
    } else {
        known.clone()
    };
    codes
        .into_iter()
        .map(|code| Some(code?.into_items(&names)))
        .collect()
}

/// The executable sections of `elf` disassembled with SLEIGH
/// `language`, by section index.
fn sleigh_sections(
    elf: &Elf64File,
    language: &str,
    arm_mapping: &[(usize, u64, crate::analysis::ArmMapping)],
) -> HashMap<usize, Vec<Item>> {
    let mut idxs = Vec::new();
    let mut parts = Vec::new();
    for (idx, sh, data) in elf.sections() {
        if section_is_emittable(sh) && sh.sh_flags & SHF_EXECINSTR != 0 && !data.is_empty() {
            idxs.push(idx);
            let modes = sleigh_modes(elf, arm_mapping, Some(idx), sh.sh_addr, data);
            parts.push((sh.sh_addr, data, modes));
        }
    }
    // An object's calls hold relocation placeholders, not targets.
    let calls = elf.ehdr.e_type != ET_REL;
    let mut ranges: Vec<(u64, u64)> = parts
        .iter()
        .map(|(addr, data, _)| (*addr, addr.saturating_add(data.len() as u64)))
        .collect();
    ranges.sort_unstable();
    let items = if !calls && ranges.windows(2).any(|w| w[1].0 < w[0].1) {
        // An object's sections sharing addresses (not laid out): each
        // on its own, as nothing tells their symbols apart. (A linked
        // image's overlays share addresses too, but its symbols are
        // addresses all the same.)
        parts
            .iter()
            .flat_map(|part| {
                sleigh_parts(
                    language,
                    &sleigh::Known::new(),
                    std::slice::from_ref(part),
                    calls,
                )
            })
            .collect()
    } else {
        sleigh_parts(language, &sleigh_known(elf), &parts, calls)
    };
    idxs.into_iter()
        .zip(items)
        .filter_map(|(idx, items)| Some((idx, items?)))
        .collect()
}

/// How an ELF without section headers has its segments' code read.
#[derive(Debug, Clone, Copy)]
enum SegmentDecoder<'a> {
    /// A SLEIGH language.
    Sleigh(&'a str),
    /// A hand-written decoder.
    Native(native::Native),
}

/// An ELF without section headers: its executable segments' bytes as
/// `@section` blocks the padding entries name, disassembled with
/// `decoder`.
fn segment_code(
    elf: &Elf64File,
    decoder: Option<SegmentDecoder<'_>>,
) -> (Vec<build_module::CodePadding>, Vec<Item>) {
    let Some(decoder) = decoder.filter(|_| elf.shdrs.is_empty()) else {
        return (Vec::new(), Vec::new());
    };
    let code = build_module::code_padding(elf);
    let mut found = Vec::new();
    for c in &code {
        // `code_padding` cut each part out of one padding region.
        let Some(data) = elf.padding().iter().find_map(|(off, bytes)| {
            let lo = usize::try_from(c.offset.checked_sub(*off)?).ok()?;
            bytes.get(lo..lo.checked_add(usize::try_from(c.len).ok()?)?)
        }) else {
            continue;
        };
        found.push((c, data));
    }
    let bodies = match decoder {
        SegmentDecoder::Sleigh(language) => {
            let parts: Vec<SleighPart<'_>> = found
                .iter()
                .map(|&(c, data)| (c.addr, data, sleigh_modes(elf, &[], None, c.addr, data)))
                .collect();
            sleigh_parts(language, &sleigh_known(elf), &parts, true)
        }
        SegmentDecoder::Native(native) => {
            let parts: Vec<native::Part<'_>> =
                found.iter().map(|&(c, data)| (c.addr, data)).collect();
            native::code_parts(native, &sleigh_known(elf), &parts)
        }
    };
    let items = found
        .iter()
        .zip(bodies)
        .map(|(&(c, data), body)| Item::Section {
            name: c.name.clone(),
            addr: c.addr,
            items: body.unwrap_or_else(|| {
                vec![Item::Raw {
                    addr: c.addr,
                    bytes: data.to_vec(),
                }]
            }),
        })
        .collect();
    (code, items)
}

/// Which arch backend to drive for a given ELF.
#[derive(Debug, Clone, Copy)]
enum Arch {
    X86 {
        bitness: Bitness,
    },
    Aarch64,
    Bpf {
        variant: crate::arch::bpf::BpfVariant,
    },
    /// No decoder yet: code stays `@raw`.
    Opaque,
}

/// Errors surfaced by the top-level entry point.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("only x86 ELF inputs are supported; got e_machine = {0}")]
    UnsupportedMachine(u16),

    #[error(transparent)]
    Analysis(#[from] crate::analysis::Error),

    #[error(transparent)]
    Decode(#[from] crate::arch::x86::Error),

    #[error(transparent)]
    Lift(#[from] crate::arch::x86::LiftError),

    #[error(transparent)]
    Debug(#[from] crate::debug::DebugError),

    #[error(transparent)]
    Aarch64Decode(crate::arch::aarch64::Error),

    #[error(transparent)]
    BpfDecode(crate::arch::bpf::Error),

    #[error(transparent)]
    BpfReloc(crate::analysis::bpf_relocs::BpfRelocError),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What [`decompile_with`] leaves as bytes instead of decoding.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Options {
    /// Functions, by start address, to keep as `@raw`.
    pub raw_functions: HashSet<u64>,
    /// Keep all code as `@raw`, as for an architecture without a
    /// decoder.
    pub opaque: bool,
}

/// Build the AST for `elf`. The structural form is the primary output
/// of decompilation; [`decompile_to_text`] is a thin convenience.
pub fn decompile(elf: &Elf64File) -> Result<UdFile> {
    decompile_with(elf, &Options::default())
}

/// [`decompile`], keeping what `options` names as bytes.
pub fn decompile_with(elf: &Elf64File, options: &Options) -> Result<UdFile> {
    let arch = if options.opaque {
        Arch::Opaque
    } else {
        arch_of(elf)
    };
    decompile_arch(elf, arch, options)
}

/// The backend that decodes `elf`'s code.
fn arch_of(elf: &Elf64File) -> Arch {
    match (elf.class, elf.ehdr.e_machine) {
        (ElfClass::Elf64, EM_X86_64) => Arch::X86 {
            bitness: Bitness::Bits64,
        },
        (ElfClass::Elf32, EM_386) => Arch::X86 {
            bitness: Bitness::Bits32,
        },
        (ElfClass::Elf64, EM_AARCH64) => Arch::Aarch64,
        // Linux eBPF — `e_machine = 247`. Always ELF64-LE
        // regardless of host endianness; SBF support below
        // covers the Solana-specific machine number.
        (ElfClass::Elf64, EM_BPF) => Arch::Bpf {
            variant: crate::arch::bpf::BpfVariant::Linux,
        },
        // Solana SBF — `e_machine = 263`. sBPFv1 vs sBPFv2 is
        // a runtime decision made by the loader from
        // `e_flags`; for the decompile path we default to
        // sBPFv1 since the encoding is shared and the variant
        // only changes a handful of mnemonics. A future pass
        // can sharpen this once a real sBPFv2 fixture lands.
        (ElfClass::Elf64, EM_SBF) => Arch::Bpf {
            variant: crate::arch::bpf::BpfVariant::Sbfv1,
        },
        _ => Arch::Opaque,
    }
}

#[allow(clippy::too_many_lines)]
fn decompile_arch(elf: &Elf64File, arch: Arch, options: &Options) -> Result<UdFile> {
    // No hand-written decoder: disassemble with SLEIGH when a spec
    // covers the machine (unless all code is to stay bytes).
    let sleigh_language = if matches!(arch, Arch::Opaque) && !options.opaque {
        sleigh::elf_language(
            elf.ehdr.e_machine,
            matches!(elf.class, ElfClass::Elf64),
            elf.ehdr.is_big_endian(),
        )
    } else {
        None
    };
    // No section headers: executable segments are code all the same.
    let segment_decoder = match arch {
        Arch::X86 { bitness } => Some(SegmentDecoder::Native(native::Native::X86(bitness))),
        Arch::Aarch64 => Some(SegmentDecoder::Native(native::Native::Aarch64)),
        Arch::Bpf { .. } | Arch::Opaque => sleigh_language.map(SegmentDecoder::Sleigh),
    };
    let (code_padding, segment_items) = segment_code(elf, segment_decoder);
    let module = build_module::build_module(elf, &code_padding);
    // A relocatable object is decompiled with its sections at
    // addresses of their own; its headers keep theirs.
    let object = relocatable::laid_out(elf);
    let relocs = object
        .as_ref()
        .map(relocatable::Relocs::read)
        .unwrap_or_default();
    let elf = object.as_ref().unwrap_or(elf);
    let lookup = data_lookup::ObjectData {
        elf,
        relocs: &relocs,
    };
    // ARM: mapping symbols say where Thumb code and literal pools are.
    let arm_mapping = if sleigh_language.is_some() && elf.ehdr.e_machine == EM_ARM {
        crate::analysis::arm_mapping(elf)
    } else {
        Vec::new()
    };
    // Without a decoder there's nothing to body: sections stay `@raw`.
    let (map, debug_by_addr) = if matches!(arch, Arch::Opaque) {
        (FunctionMap::default(), HashMap::new())
    } else {
        (
            discover_functions(elf)?,
            // Debug info only names things: a malformed one isn't
            // worth failing over. An object's isn't relocated yet.
            if object.is_some() {
                HashMap::new()
            } else {
                crate::debug::read_debug_info(elf).unwrap_or_default()
            },
        )
    };

    // Build an address → name map once; passed to every build_function so
    // call sites can be annotated with target names.
    let name_at: HashMap<u64, String> = map.iter().map(|f| (f.addr.0, f.name.clone())).collect();

    // BPF / SBF only: build a `call <imm> → symbol name` map
    // from `.rel.dyn`. This is layer 1 of the BPF
    // decompile-quality push — `call 0xeca` becomes
    // `call sol_log_` for every relocation-resolved import.
    // Non-BPF arches don't carry these relocations; the map
    // stays empty and the rewrite path is a no-op.
    let call_site_names: HashMap<u64, String> = match arch {
        Arch::Bpf { .. } => {
            crate::analysis::bpf_relocs::build_call_site_names(elf).map_err(Error::BpfReloc)?
        }
        _ => HashMap::new(),
    };

    let mut sleigh_code = sleigh_language
        .map(|lang| sleigh_sections(elf, lang, &arm_mapping))
        .unwrap_or_default();

    let mut items = Vec::new();
    if object.is_some() {
        items.push(Item::Comment(
            "relocatable object: each allocated section is shown at an address of its own, \
             as if linked; relocations aren't applied, so call targets are their placeholders"
                .into(),
        ));
    }

    // Top-level notes for functions we know about but can't body.
    for f in map.iter() {
        if f.size == 0 {
            items.push(Item::Comment(format!(
                "note: `{}` at 0x{:x} has no known size; not bodied",
                f.name, f.addr.0
            )));
        } else if !function_lives_in_a_section(elf, f.addr.0, f.size) {
            items.push(Item::Comment(format!(
                "note: `{}` at 0x{:x} not in any on-disk section; not bodied",
                f.name, f.addr.0
            )));
        }
    }

    // One @section block per ELF section worth emitting.
    for (idx, sh, data) in elf.sections() {
        if !section_is_emittable(sh) {
            continue;
        }
        let name = elf
            .section_name(idx)
            .map_or_else(|| format!("section{idx}"), str::to_string);
        let mut section_items = match sleigh_code.remove(&idx) {
            Some(items) => items,
            None => build_section_items(
                elf,
                sh,
                data,
                &map,
                &debug_by_addr,
                &name_at,
                &call_site_names,
                arch,
                &options.raw_functions,
                &lookup,
            )?,
        };
        drop_redundant_function_addrs(sh.sh_addr, &mut section_items);
        items.push(Item::Section {
            name,
            addr: sh.sh_addr,
            items: section_items,
        });
    }
    // After every section is built, harvest the jump-table
    // metadata from `Stmt::Switch` instances and replace the
    // corresponding `@raw` byte run in `.rodata` (or any other
    // section that holds the table) with an `@jump_table`
    // directive. This is the symbolic form — editing a case
    // target re-encodes the table at lower time.
    let tables = collect_switch_tables(&items);
    replace_raw_with_jump_tables(&mut items, &tables);

    // Drop the byte list from every `@asm("text", [bytes])`
    // statement whose text re-assembles to those exact bytes —
    // we can regenerate them at lower time from the text alone.
    // This shrinks the .ud source toward "minimal bytes": only
    // forms the assembler doesn't yet cover keep their pinned
    // bytes.
    let bitness = if let Arch::X86 { bitness } = arch {
        Some(bitness)
    } else {
        None
    };
    if let Some(bitness) = bitness {
        drop_regenerable_asm_bytes(&mut items, bitness);
    }
    // Framework byte-drop: try the codec's `encode_*` methods
    // against every lifted Stmt's pinned bytes. BPF picks up
    // Move / Return / Call / RegArith; x86 picks up Move for
    // the simple `var_X = LITERAL / reg = reg` shapes the
    // codec models. Anything `Unsupported` keeps its bytes.
    match arch {
        Arch::Bpf { variant } => {
            let codec = crate::arch::bpf::BpfCodec(variant);
            drop_regenerable_bytes(&mut items, &codec);
        }
        Arch::X86 { bitness } => {
            let codec = crate::arch::x86::X86Codec(bitness);
            drop_regenerable_bytes(&mut items, &codec);
        }
        Arch::Aarch64 | Arch::Opaque => {}
    }
    // Segments' code keeps its pinned bytes: it isn't functions the
    // lowering knows, just instructions.
    items.extend(segment_items);

    Ok(UdFile { module, items })
}

/// Generic byte-drop pass driven by an [`crate::arch::codec::ArchCodec`].
///
/// Walks every `Stmt::Asm` / `Stmt::IfBlock` / `Stmt::WhileBlock`
/// recursively, asks the codec to re-encode each one's
/// canonical text form, and clears the pinned bytes when the
/// codec reproduces them exactly. The byte-identity guard means
/// "drop only when the lower-time default reproduces these
/// bytes" — the same regen happens on both sides, so a passing
/// drop on this side guarantees round-trip.
///
/// Originally BPF-specific; the trait abstraction lets the same
/// loop service any fixed-width arch whose codec implements
/// `assemble_one`, `desymbolize`, `encode_cond_jump`, and
/// `encode_jump`. Arches without those methods return
/// `Unsupported` and the loop is a no-op for them.
#[allow(clippy::too_many_lines, clippy::items_after_statements)]
fn drop_regenerable_bytes(items: &mut [Item], arch: &dyn crate::arch::codec::ArchCodec) {
    // Probe the arch's fixed instruction width via a
    // self-relative jump-size query. BPF returns 8;
    // fixed-width arches return their natural width.
    let slot_size = arch.encoded_jump_size(0, 0, crate::arch::codec::EncodeHints::default()) as u64;

    /// Walk a slice of statements, threading the cursor IP
    /// so each @asm's address is known.
    fn visit_stmts(
        stmts: &mut [crate::ast::Stmt],
        ip: &mut u64,
        arch: &dyn crate::arch::codec::ArchCodec,
        slot_size: u64,
    ) {
        for stmt in stmts.iter_mut() {
            match stmt {
                crate::ast::Stmt::Asm { text, bytes } => {
                    let here = *ip;
                    if bytes.is_empty() {
                        *ip = ip.saturating_add(slot_size);
                        continue;
                    }
                    // Try the pure form first; symbolic forms
                    // (BPF's `call sub_<hex>`, `jeq …,
                    // label_<hex>`) need desymbolize first.
                    let mut dropped = false;
                    if let Ok(encoded) = arch.assemble_one(text, here)
                        && encoded == *bytes
                    {
                        bytes.clear();
                        dropped = true;
                    }
                    if !dropped {
                        let desym = arch.desymbolize(text, here);
                        if desym != *text
                            && let Ok(encoded) = arch.assemble_one(&desym, here)
                            && encoded == *bytes
                        {
                            bytes.clear();
                        }
                    }
                    *ip = ip.saturating_add(slot_size);
                }
                crate::ast::Stmt::Move { dst, src, bytes } => {
                    if !bytes.is_empty()
                        && let Ok(encoded) = arch.encode_move(dst, src)
                        && encoded == *bytes
                    {
                        bytes.clear();
                    }
                    // 1 slot for plain Move, 2 for LDDW Move
                    // (16 pinned bytes); after byte-drop bytes
                    // may be empty — assume 1 slot.
                    let slots = if bytes.is_empty() {
                        1
                    } else {
                        (bytes.len() as u64).max(slot_size) / slot_size
                    };
                    *ip = ip.saturating_add(slots * slot_size);
                }
                crate::ast::Stmt::RegArith {
                    dst,
                    op,
                    src,
                    bytes,
                } => {
                    if !bytes.is_empty()
                        && let Ok(encoded) = arch.encode_arith(dst, op, src)
                        && encoded == *bytes
                    {
                        bytes.clear();
                    }
                    *ip = ip.saturating_add(slot_size);
                }
                crate::ast::Stmt::Return { value, bytes } => {
                    if !bytes.is_empty()
                        && let Ok(encoded) = arch.encode_return(Some(*value))
                        && encoded == *bytes
                    {
                        bytes.clear();
                    }
                    *ip = ip.saturating_add(slot_size);
                }
                crate::ast::Stmt::Call {
                    bytes,
                    direct_target,
                    ..
                } => {
                    // Byte-drop is supported only for intra-
                    // program calls (direct_target is set
                    // AND the codec considers the bytes the
                    // complete instruction). Syscalls keep
                    // their pinned bytes — the imm carries a
                    // relocation hash the codec can't
                    // reproduce without external context.
                    if !bytes.is_empty()
                        && arch.direct_call_bytes_contain_call()
                        && let Some(target) = *direct_target
                    {
                        // BPF has two intra-program call
                        // shapes (0x8d Linux call_local
                        // vs 0x85 src=1 Solana sBPF
                        // call_internal). The codec's
                        // default regen at lower time is
                        // call_internal, so only drop
                        // bytes when the original ALSO
                        // used call_internal — call_local
                        // sites keep their pinned bytes
                        // so the lower-time regen doesn't
                        // silently switch encodings.
                        // Storing the original encoding
                        // in the AST is a follow-up if
                        // call_local sites become more
                        // common in real fixtures.
                        if bytes.first() == Some(&0x85)
                            && let Ok(encoded) = arch.encode_call(
                                *ip,
                                target,
                                crate::arch::codec::EncodeHints::default(),
                            )
                            && encoded == *bytes
                        {
                            bytes.clear();
                        }
                    }
                    *ip = ip.saturating_add(slot_size);
                }
                crate::ast::Stmt::IfBlock {
                    cond_text,
                    cond_bytes,
                    then_body,
                    then_tail_jmp,
                    else_body,
                } => {
                    // Cond_bytes: jcc skipping the then-body
                    // (and the tail ja) when cond_text is
                    // false. Target = past then_body + tail.
                    if !cond_bytes.is_empty() {
                        let cond_ip = *ip;
                        let then_body_size = build_function::lowered_body_size_at(
                            then_body,
                            cond_ip.saturating_add(cond_bytes.len() as u64),
                        );
                        let target = cond_ip
                            .saturating_add(slot_size)
                            .saturating_add(then_body_size)
                            .saturating_add(then_tail_jmp.len() as u64);
                        if let Ok(encoded) = arch.encode_cond_jump(
                            cond_text,
                            cond_ip,
                            target,
                            crate::arch::codec::EncodeHints::default(),
                        ) && encoded == *cond_bytes
                        {
                            cond_bytes.clear();
                        }
                    }
                    *ip = ip.saturating_add(slot_size);
                    visit_stmts(then_body, ip, arch, slot_size);
                    // then_tail_jmp: unconditional `ja` over
                    // the else body.
                    if !then_tail_jmp.is_empty() {
                        let ttj_ip = *ip;
                        let else_size = build_function::lowered_body_size_at(
                            else_body,
                            ttj_ip.saturating_add(slot_size),
                        );
                        let target = ttj_ip.saturating_add(slot_size).saturating_add(else_size);
                        if let Ok(encoded) = arch.encode_jump(
                            ttj_ip,
                            target,
                            crate::arch::codec::EncodeHints::default(),
                        ) && encoded == *then_tail_jmp
                        {
                            then_tail_jmp.clear();
                        }
                        *ip = ip.saturating_add(slot_size);
                    }
                    visit_stmts(else_body, ip, arch, slot_size);
                }
                crate::ast::Stmt::WhileBlock {
                    cond_text,
                    entry_bytes,
                    body: wb,
                    tail_bytes,
                } => {
                    let entry_ip = *ip;
                    if !entry_bytes.is_empty() {
                        let body_size = build_function::lowered_body_size_at(
                            wb,
                            entry_ip.saturating_add(entry_bytes.len() as u64),
                        );
                        let target = entry_ip
                            .saturating_add(slot_size)
                            .saturating_add(body_size)
                            .saturating_add(tail_bytes.len() as u64);
                        if let Ok(encoded) = arch.encode_cond_jump(
                            cond_text,
                            entry_ip,
                            target,
                            crate::arch::codec::EncodeHints::default(),
                        ) && encoded == *entry_bytes
                        {
                            entry_bytes.clear();
                        }
                    }
                    *ip = ip.saturating_add(slot_size);
                    visit_stmts(wb, ip, arch, slot_size);
                    if !tail_bytes.is_empty() {
                        let ja_ip = *ip;
                        // Back-edge: jump to entry_ip.
                        if let Ok(encoded) = arch.encode_jump(
                            ja_ip,
                            entry_ip,
                            crate::arch::codec::EncodeHints::default(),
                        ) && encoded == *tail_bytes
                        {
                            tail_bytes.clear();
                        }
                        *ip = ip.saturating_add(slot_size);
                    }
                }
                crate::ast::Stmt::IfBranch {
                    pre_body,
                    cond_bytes,
                    then_body,
                    else_body,
                    ..
                } => {
                    visit_stmts(pre_body, ip, arch, slot_size);
                    *ip = ip.saturating_add(cond_bytes.len() as u64);
                    visit_stmts(then_body, ip, arch, slot_size);
                    if let Some(eb) = else_body {
                        visit_stmts(eb, ip, arch, slot_size);
                    }
                }
                _ => {}
            }
        }
    }

    /// Recover the function's IP-space starting address.
    /// Order of preference:
    /// 1. `fd.addr` if set (`@addr(0x…)` survived the
    ///    `drop_redundant_function_addrs` pass).
    /// 2. Hex suffix of the name: `sub_<hex>` maps to the
    ///    address directly (this is the convention the
    ///    decompiler uses when no real symbol exists).
    /// 3. Zero — give up; the byte-drop won't fire for
    ///    address-dependent symbolic forms in this function.
    fn fn_base_addr(fd: &crate::ast::FnDecl) -> u64 {
        if let Some(a) = fd.addr {
            return a;
        }
        if let Some(rest) = fd.name.strip_prefix("sub_")
            && let Ok(a) = u64::from_str_radix(rest, 16)
        {
            return a;
        }
        0
    }

    /// Walk a section's items in order, threading a
    /// cursor through them so functions whose `@addr` was
    /// dropped (because their address equals the running
    /// cursor) still get their base IP recovered. Mirrors
    /// `drop_redundant_function_addrs` plus
    /// `build_function::lowered_body_size_at` — and
    /// matches exactly what the lower path does at
    /// recompile time.
    fn visit_section_items(
        section_addr: u64,
        items: &mut [Item],
        arch: &dyn crate::arch::codec::ArchCodec,
        slot_size: u64,
    ) {
        let mut cursor = section_addr;
        for item in items.iter_mut() {
            match item {
                Item::Function(fd) => {
                    let start = if let Some(a) = fd.addr {
                        a
                    } else if let Some(rest) = fd.name.strip_prefix("sub_") {
                        u64::from_str_radix(rest, 16).unwrap_or(cursor)
                    } else {
                        cursor
                    };
                    // CRITICAL: compute body_size BEFORE
                    // visit_stmts runs — visit_stmts drops
                    // bytes from @asm lines, which causes
                    // `lowered_body_size_at` to report 0
                    // for those (it sums `bytes.len()`).
                    let body_size = build_function::lowered_body_size_at(&fd.body, start);
                    let mut ip = start;
                    visit_stmts(&mut fd.body, &mut ip, arch, slot_size);
                    cursor = start.saturating_add(body_size);
                }
                Item::Raw { addr, bytes } => {
                    cursor = (*addr).saturating_add(bytes.len() as u64);
                }
                Item::Section { addr, items, .. } => {
                    visit_section_items(*addr, items, arch, slot_size);
                }
                _ => {}
            }
        }
    }

    for item in items.iter_mut() {
        match item {
            Item::Section { addr, items, .. } => {
                visit_section_items(*addr, items, arch, slot_size);
            }
            Item::Function(fd) => {
                let mut ip = fn_base_addr(fd);
                visit_stmts(&mut fd.body, &mut ip, arch, slot_size);
            }
            _ => {}
        }
    }
}

/// Walk every `Stmt::Asm` in the AST. For each, try to encode
/// `text` via the in-crate x86 assembler at the statement's
/// actual IP; if it succeeds and the encoded bytes equal the
/// pinned `bytes`, clear the byte list — lower will re-assemble
/// at the same IP and reproduce the same bytes.
///
/// The IP threading matters for RIP-relative encodings
/// (`jmp/call/push qword ptr [abs]` in 64-bit mode): the
/// emitted bytes carry `disp32 = target − (rip + insn_size)`,
/// so assembling at IP 0 would produce a different disp than
/// the original bytes at the real IP. Threading the cursor
/// through gives us both the regen path and the drop test
/// against the same fixed reference point.
#[allow(clippy::too_many_lines)]
fn drop_regenerable_asm_bytes(items: &mut [Item], bitness: crate::arch::x86::Bitness) {
    /// Return the encoded byte size of `stmt` so the cursor can
    /// step past it. For `Stmt::Asm`, the pinned bytes' length
    /// is the source of truth; for re-encoded forms the size is
    /// what our assembler would emit.
    fn asm_size(stmt: &crate::ast::Stmt, bitness: crate::arch::x86::Bitness, ip: u64) -> u64 {
        if let crate::ast::Stmt::Asm { text, bytes } = stmt {
            if !bytes.is_empty() {
                return bytes.len() as u64;
            }
            if let Ok(encoded) = crate::arch::x86::assemble_intel(bitness, text, ip) {
                return encoded.len() as u64;
            }
        }
        0
    }

    fn visit_stmts(
        stmts: &mut [crate::ast::Stmt],
        bitness: crate::arch::x86::Bitness,
        ip: &mut u64,
    ) {
        for stmt in stmts.iter_mut() {
            let here = *ip;
            match stmt {
                crate::ast::Stmt::Asm { text, bytes } => {
                    if bytes.is_empty() {
                        *ip = ip.saturating_add(asm_size(stmt, bitness, here));
                        continue;
                    }
                    if let Ok(encoded) = crate::arch::x86::assemble_intel(bitness, text, here)
                        && encoded == *bytes
                    {
                        bytes.clear();
                    }
                    *ip = ip.saturating_add(asm_size(stmt, bitness, here));
                }
                crate::ast::Stmt::IfBranch {
                    pre_body,
                    cond_bytes,
                    then_body,
                    else_body,
                    ..
                } => {
                    visit_stmts(pre_body, bitness, ip);
                    *ip = ip.saturating_add(cond_bytes.len() as u64);
                    visit_stmts(then_body, bitness, ip);
                    if let Some(eb) = else_body {
                        visit_stmts(eb, bitness, ip);
                    }
                }
                crate::ast::Stmt::Loop {
                    entry_jmp_bytes,
                    body,
                    tail_bytes,
                    ..
                } => {
                    if let Some(jmp) = entry_jmp_bytes {
                        *ip = ip.saturating_add(jmp.len() as u64);
                    }
                    visit_stmts(body, bitness, ip);
                    *ip = ip.saturating_add(tail_bytes.len() as u64);
                }
                other => {
                    // Conservative fallback: bump the cursor by
                    // any byte-bearing sub-field we know about.
                    // Inaccurate for some statement kinds but
                    // sufficient since RIP-relative forms only
                    // appear in `Stmt::Asm` today.
                    *ip = ip.saturating_add(stmt_min_size(other));
                }
            }
        }
    }

    fn auto_prologue_size(f: &crate::ast::FnDecl) -> u64 {
        let has_flag = f.attrs.iter().any(|a| {
            (a.key == "autogen_pro" || a.key == "autogen_pro_legacy")
                && matches!(a.value, crate::ast::AttrValue::Flag)
        });
        if !has_flag {
            return 0;
        }
        let profile = build_function::profile_inputs_from_fn(f);
        let cb = if profile.bits == 64 {
            crate::arch::x86::CodecBits::Bits64
        } else {
            crate::arch::x86::CodecBits::Bits32
        };
        let pro = crate::arch::x86::default_prologue(&profile);
        crate::arch::x86::encode_prologue(&pro, cb).len() as u64
    }

    fn auto_epilogue_size(f: &crate::ast::FnDecl) -> u64 {
        let has_flag = f.attrs.iter().any(|a| {
            (a.key == "autogen_pro" || a.key == "autogen_pro_legacy")
                && matches!(a.value, crate::ast::AttrValue::Flag)
        });
        if !has_flag {
            return 0;
        }
        let profile = build_function::profile_inputs_from_fn(f);
        let cb = if profile.bits == 64 {
            crate::arch::x86::CodecBits::Bits64
        } else {
            crate::arch::x86::CodecBits::Bits32
        };
        let epi = crate::arch::x86::default_epilogue(&profile);
        crate::arch::x86::encode_epilogue(&epi, cb).len() as u64
    }

    #[allow(clippy::enum_glob_use)]
    fn stmt_min_size(stmt: &crate::ast::Stmt) -> u64 {
        use crate::ast::Stmt::*;
        match stmt {
            Asm { bytes, .. }
            | Return { bytes, .. }
            | Prologue { bytes, .. }
            | Epilogue { bytes, .. }
            | Save { bytes, .. }
            | Restore { bytes, .. }
            | ReturnExpr { bytes, .. }
            | ArgSpill { bytes, .. }
            | LocalSet { bytes, .. }
            | LocalArith { bytes, .. }
            | LocalCompound { bytes, .. }
            | Move { bytes, .. }
            | Inc16 { bytes, .. }
            | SehInstall { bytes }
            | SehRestore { bytes } => bytes.len() as u64,
            Call {
                bytes,
                direct_target,
                ..
            } => bytes.len() as u64 + if direct_target.is_some() { 5 } else { 0 },
            Goto { wide, .. } => {
                if *wide {
                    5
                } else {
                    2
                }
            }
            IfGoto {
                cmp_bytes, wide, ..
            }
            | IfReturn {
                cmp_bytes, wide, ..
            } => cmp_bytes.len() as u64 + if *wide { 6 } else { 2 },
            _ => 0,
        }
    }

    fn visit_items(items: &mut [Item], bitness: crate::arch::x86::Bitness, section_cursor: u64) {
        let mut cursor = section_cursor;
        for item in items.iter_mut() {
            match item {
                Item::Function(f) => {
                    let fn_ip = f.addr.unwrap_or(cursor);
                    let mut ip = fn_ip;
                    // Account for the auto-generated prologue
                    // bytes the lower path will emit when
                    // `@autogen_pro` (or its legacy alias) is
                    // set — the first body statement's IP sits
                    // past those bytes.
                    ip = ip.saturating_add(auto_prologue_size(f));
                    visit_stmts(&mut f.body, bitness, &mut ip);
                    // The trailing autogen epilogue, when set,
                    // also lives in the function's bytes but
                    // emits after the body — for cursor
                    // tracking past the function, add it.
                    ip = ip.saturating_add(auto_epilogue_size(f));
                    cursor = ip;
                }
                Item::Section {
                    addr,
                    items: nested,
                    ..
                } => visit_items(nested, bitness, *addr),
                Item::Raw { addr, bytes } => {
                    cursor = (*addr).saturating_add(bytes.len() as u64);
                }
                Item::Strings { addr, strings } => {
                    cursor =
                        (*addr).saturating_add(strings.iter().map(|s| (s.len() + 1) as u64).sum());
                }
                Item::Notes { addr, .. } => {
                    cursor = *addr;
                }
                Item::JumpTable { addr, entries, .. } => {
                    cursor = (*addr).saturating_add((entries.len() as u64) * 4);
                }
                Item::Comment(_) => {}
            }
        }
    }
    visit_items(items, bitness, 0);
}

/// One switch-dispatch table harvested from a `Stmt::Switch`.
#[derive(Debug, Clone)]
struct SwitchTable {
    table_va: u64,
    dispatch: String,
    /// Case targets in source order — entry `[i]` is the address
    /// that case `i` dispatches to.
    cases: Vec<u64>,
}

fn collect_switch_tables(items: &[Item]) -> Vec<SwitchTable> {
    fn walk(items: &[Item], out: &mut Vec<SwitchTable>) {
        for item in items {
            match item {
                Item::Function(f) => collect_in_stmts(&f.body, out),
                Item::Section { items: nested, .. } => walk(nested, out),
                _ => {}
            }
        }
    }
    fn collect_in_stmts(stmts: &[crate::ast::Stmt], out: &mut Vec<SwitchTable>) {
        for s in stmts {
            match s {
                crate::ast::Stmt::Switch {
                    cases,
                    dispatch,
                    table_va,
                    ..
                } if *table_va != 0 && !cases.is_empty() => {
                    out.push(SwitchTable {
                        table_va: *table_va,
                        dispatch: dispatch.clone(),
                        cases: cases.clone(),
                    });
                }
                crate::ast::Stmt::IfBranch {
                    pre_body,
                    then_body,
                    else_body,
                    ..
                } => {
                    collect_in_stmts(pre_body, out);
                    collect_in_stmts(then_body, out);
                    if let Some(eb) = else_body {
                        collect_in_stmts(eb, out);
                    }
                }
                crate::ast::Stmt::Loop { body, .. } => collect_in_stmts(body, out),
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    walk(items, &mut out);
    out
}

/// Walk the section tree and, for every `@raw` block that fully
/// contains a known switch table's bytes, split it into:
///
/// ```text
/// @raw(<addr>, [prefix])
/// @jump_table(<table_va>, dispatch="…") { case_<i>: label_<target>; … }
/// @raw(<table_end>, [suffix])
/// ```
///
/// Zero-length prefix / suffix slices are omitted. Today the
/// known dispatch encodings (`gcc_pie_rel32`, `msvc_va32`) both
/// use 4-byte entries, so each table covers `4 * cases.len()`
/// bytes starting at `table_va`. Unknown dispatch kinds are
/// skipped (no replacement, no error).
fn replace_raw_with_jump_tables(items: &mut [Item], tables: &[SwitchTable]) {
    fn entry_size(dispatch: &str) -> Option<u64> {
        match dispatch {
            "gcc_pie_rel32" | "msvc_va32" => Some(4),
            _ => None,
        }
    }
    fn rewrite_section(section_items: &mut Vec<Item>, tables: &[SwitchTable]) {
        let mut i = 0;
        while i < section_items.len() {
            // Try each table; the first that fits splits this raw
            // block.
            let mut replacement: Option<(usize, Vec<Item>)> = None;
            if let Item::Raw { addr, bytes } = &section_items[i] {
                for t in tables {
                    let Some(esz) = entry_size(&t.dispatch) else {
                        continue;
                    };
                    let table_size = esz * (t.cases.len() as u64);
                    let raw_start = *addr;
                    let raw_end = raw_start.saturating_add(bytes.len() as u64);
                    let table_end = t.table_va.saturating_add(table_size);
                    if t.table_va < raw_start || table_end > raw_end {
                        continue;
                    }
                    // Slice the raw into prefix / table / suffix.
                    let prefix_len = (t.table_va - raw_start) as usize;
                    let table_len = table_size as usize;
                    let suffix_start = prefix_len + table_len;
                    let mut new_items: Vec<Item> = Vec::new();
                    if prefix_len > 0 {
                        new_items.push(Item::Raw {
                            addr: raw_start,
                            bytes: bytes[..prefix_len].to_vec(),
                        });
                    }
                    let entries = t
                        .cases
                        .iter()
                        .enumerate()
                        .map(|(idx, target)| crate::ast::JumpTableEntry {
                            case: idx as u64,
                            target: *target,
                        })
                        .collect();
                    new_items.push(Item::JumpTable {
                        addr: t.table_va,
                        dispatch: t.dispatch.clone(),
                        entries,
                    });
                    if suffix_start < bytes.len() {
                        new_items.push(Item::Raw {
                            addr: table_end,
                            bytes: bytes[suffix_start..].to_vec(),
                        });
                    }
                    replacement = Some((1, new_items));
                    break;
                }
            }
            if let Some((remove, mut new_items)) = replacement {
                section_items.remove(i);
                let added = new_items.len();
                for (off, it) in new_items.drain(..).enumerate() {
                    section_items.insert(i + off, it);
                }
                let _ = remove; // we always remove exactly one item
                i += added;
            } else {
                i += 1;
            }
        }
    }
    for item in items.iter_mut() {
        if let Item::Section { items: nested, .. } = item {
            rewrite_section(nested, tables);
        }
    }
}

/// Walk a section's items in declaration order and drop
/// `@addr(…)` from every `Function` whose address is exactly the
/// cumulative cursor — i.e., the function would fall in at the
/// expected position anyway. This removes noise from the
/// decompiled source: the addr-pinned shape is reserved for
/// items that diverge from the running cursor (functions
/// preceded by a deliberate alignment gap, or hand-edited
/// placements). On lower, items without an explicit addr take
/// the cumulative cursor automatically.
///
/// `Raw`, `Strings`, and `Notes` items keep their `addr` — those
/// are required by the AST today, and they're typically pinned
/// at section-relative offsets that matter for the binary's
/// data layout. We advance the cursor past them by recomputing
/// the on-disk byte size locally so subsequent function-addr
/// comparisons land at the right position.
fn drop_redundant_function_addrs(section_addr: u64, items: &mut [Item]) {
    let mut cursor = section_addr;
    for item in items.iter_mut() {
        match item {
            Item::Function(f) => {
                let body_size = build_function::lowered_body_size_at(&f.body, cursor);
                if f.addr == Some(cursor) {
                    f.addr = None;
                }
                cursor = cursor.saturating_add(body_size);
            }
            Item::Raw { addr, bytes } => {
                cursor = (*addr).saturating_add(bytes.len() as u64);
            }
            Item::Strings { addr, strings } => {
                cursor = (*addr).saturating_add(strings_byte_size(strings));
            }
            Item::Notes { addr, entries } => {
                cursor = (*addr).saturating_add(notes_byte_size(entries));
            }
            Item::JumpTable { addr, entries, .. } => {
                // Every supported dispatch encoding uses 4-byte
                // entries; case_count * 4 is the on-disk size.
                cursor = (*addr).saturating_add((entries.len() as u64) * 4);
            }
            Item::Comment(_) | Item::Section { .. } => {}
        }
    }
}

fn strings_byte_size(strings: &[String]) -> u64 {
    strings.iter().map(|s| (s.len() + 1) as u64).sum()
}

fn notes_byte_size(entries: &[crate::ast::NoteEntry]) -> u64 {
    let mut size: u64 = 0;
    for e in entries {
        size += 12; // Nhdr: name_size + desc_size + type
        let name_padded = ((e.name.len() + 1) + 3) & !3; // null-terminated, 4-aligned
        size += name_padded as u64;
        let desc_padded = (e.desc.len() + 3) & !3;
        size += desc_padded as u64;
    }
    size
}

/// Convenience: build the AST and pretty-print it to canonical text.
pub fn decompile_to_text(elf: &Elf64File) -> Result<String> {
    let ast = decompile(elf)?;
    Ok(crate::ast::emit(&ast))
}

/// A decompilation checked to compile back to the input.
#[derive(Debug)]
#[non_exhaustive]
pub struct Verified {
    pub ast: UdFile,
    /// Functions kept as `@raw` because their source didn't compile
    /// back to their bytes: `(address, name)`.
    pub raw_functions: Vec<(u64, String)>,
    /// Why all code was kept as `@raw`, when narrowing it down to
    /// functions wasn't enough.
    pub opaque: Option<String>,
}

/// [`Verified`], as source text.
#[derive(Debug)]
#[non_exhaustive]
pub struct VerifiedSource {
    pub text: String,
    /// As [`Verified::raw_functions`].
    pub raw_functions: Vec<(u64, String)>,
    /// As [`Verified::opaque`].
    pub opaque: Option<String>,
}

/// [`decompile_verified`]'s result as source text, which is what `ud
/// decompile` writes.
///
/// It is checked from the text it was printed to, its AST dropped
/// first, so the AST, its text and the parsed copy aren't all held at
/// once (millions of lines in a large image).
pub fn decompile_verified_source(elf: &Elf64File, bytes: &[u8]) -> Result<VerifiedSource> {
    if !matches!(arch_of(elf), Arch::Opaque) {
        let checked = verified_lifted(
            elf,
            bytes,
            |ast| crate::ast::emit(&ast),
            |text| text.as_str().into(),
        )?;
        return Ok(VerifiedSource {
            text: checked.out,
            raw_functions: checked.raw_functions,
            opaque: checked.opaque,
        });
    }
    let text = crate::ast::emit(&decompile(elf)?);
    let reason = match rebuild_text(elf, &FunctionMap::default(), &text) {
        Rebuilt::Bytes(rebuilt) if rebuilt == bytes => {
            return Ok(VerifiedSource {
                text,
                raw_functions: Vec::new(),
                opaque: None,
            });
        }
        Rebuilt::Bytes(_) => "differs".to_string(),
        Rebuilt::Failed { reason, .. } => reason,
    };
    drop(text);
    let opaque = decompile_with(
        elf,
        &Options {
            opaque: true,
            ..Options::default()
        },
    )?;
    Ok(VerifiedSource {
        text: crate::ast::emit(&opaque),
        raw_functions: Vec::new(),
        opaque: Some(reason),
    })
}

/// Decompile `elf`, whose file is `bytes`, so the result compiles back
/// to exactly `bytes`. A function whose source doesn't is kept as
/// `@raw` and listed in [`Verified::raw_functions`]; if the difference
/// can't be pinned on functions, or the source doesn't compile at all,
/// every function is kept as bytes.
pub fn decompile_verified(elf: &Elf64File, bytes: &[u8]) -> Result<Verified> {
    if matches!(arch_of(elf), Arch::Opaque) {
        // Code is bytes, or SLEIGH instructions with their bytes pinned:
        // check it all the same, and keep bytes if anything is off.
        let ast = decompile(elf)?;
        let reason = match rebuild(elf, &FunctionMap::default(), &ast) {
            Rebuilt::Bytes(rebuilt) if rebuilt == bytes => {
                return Ok(Verified {
                    ast,
                    raw_functions: Vec::new(),
                    opaque: None,
                });
            }
            Rebuilt::Bytes(_) => "differs".to_string(),
            Rebuilt::Failed { reason, .. } => reason,
        };
        return Ok(Verified {
            ast: decompile_with(
                elf,
                &Options {
                    opaque: true,
                    ..Options::default()
                },
            )?,
            raw_functions: Vec::new(),
            opaque: Some(reason),
        });
    }
    let checked = verified_lifted(elf, bytes, |ast| ast, |ast| crate::ast::emit(ast).into())?;
    Ok(Verified {
        ast: checked.out,
        raw_functions: checked.raw_functions,
        opaque: checked.opaque,
    })
}

/// [`decompile_verified`] of lifted code, the decompilation kept as
/// `out` makes it from the AST and checked as `text` prints it: the
/// result, the functions kept as bytes and, if all code is, why.
fn verified_lifted<T>(
    elf: &Elf64File,
    bytes: &[u8],
    out: impl Fn(UdFile) -> T,
    text: impl Fn(&T) -> std::borrow::Cow<'_, str>,
) -> Result<Checked<T>> {
    // Functions are found, and differences placed, in an object's
    // laid-out view, where `decompile_with` puts them.
    let object = relocatable::laid_out(elf);
    let view = object.as_ref().unwrap_or(elf);
    let map = discover_functions(view)?;
    let mut options = Options::default();
    let reason = loop {
        let made = out(decompile_with(elf, &options)?);
        let culprits = match rebuild_text(view, &map, &text(&made)) {
            Rebuilt::Bytes(rebuilt) if rebuilt == bytes => {
                let mut raw_functions: Vec<(u64, String)> = options
                    .raw_functions
                    .iter()
                    .map(|&a| (a, map.get(a).map(|f| f.name.clone()).unwrap_or_default()))
                    .collect();
                raw_functions.sort_unstable();
                return Ok(Checked {
                    out: made,
                    raw_functions,
                    opaque: None,
                });
            }
            Rebuilt::Bytes(rebuilt) => differing_functions(view, &map, bytes, &rebuilt)
                .ok_or_else(|| "differs outside of any function".to_string()),
            Rebuilt::Failed { culprits, .. } if !culprits.is_empty() => Ok(culprits),
            Rebuilt::Failed { reason, .. } => Err(reason),
        };
        match culprits {
            Ok(addrs) if !addrs.is_subset(&options.raw_functions) => {
                options.raw_functions.extend(addrs);
            }
            Ok(_) => break "differs where no function is left to keep as bytes".into(),
            Err(reason) => break reason,
        }
    };
    let ast = decompile_with(
        elf,
        &Options {
            opaque: true,
            ..Options::default()
        },
    )?;
    Ok(Checked {
        out: out(ast),
        raw_functions: Vec::new(),
        opaque: Some(reason),
    })
}

/// What [`verified_lifted`] made, as [`Verified`] has it.
struct Checked<T> {
    out: T,
    raw_functions: Vec<(u64, String)>,
    opaque: Option<String>,
}

/// The result of compiling a decompilation back.
enum Rebuilt {
    Bytes(Vec<u8>),
    /// It didn't compile. `culprits` are functions known to be at
    /// fault, if any.
    Failed {
        reason: String,
        culprits: HashSet<u64>,
    },
}

/// Compile `ast`'s source back, through its text as a user would.
/// Functions are checked one by one first, so every function at fault
/// is found in one pass rather than one failed compile at a time.
fn rebuild(elf: &Elf64File, map: &FunctionMap, ast: &UdFile) -> Rebuilt {
    rebuild_text(elf, map, &crate::ast::emit(ast))
}

/// [`rebuild`] from the source text.
fn rebuild_text(elf: &Elf64File, map: &FunctionMap, text: &str) -> Rebuilt {
    use crate::translate::compile::{ElfLowerError, LowerError};
    let parsed = match crate::translate::compile::parse_for_lowering(text) {
        Ok(parsed) => parsed,
        Err(e) => {
            return Rebuilt::Failed {
                reason: e.to_string(),
                culprits: HashSet::new(),
            };
        }
    };
    let culprits = mismatched_functions(elf, map, &parsed);
    if !culprits.is_empty() {
        return Rebuilt::Failed {
            reason: "functions don't compile back".into(),
            culprits,
        };
    }
    match crate::translate::compile::lower_to_elf(&parsed) {
        Ok(rebuilt) => Rebuilt::Bytes(rebuilt),
        Err(e) => {
            // The item before an overlap came out longer than it was.
            let culprits = match &e {
                ElfLowerError::Lower(LowerError::SectionOverlap { item_addr, .. }) => item_addr
                    .checked_sub(1)
                    .and_then(|at| map.containing(at))
                    .map(|f| HashSet::from([f.addr.0]))
                    .unwrap_or_default(),
                _ => HashSet::new(),
            };
            Rebuilt::Failed {
                reason: e.to_string(),
                culprits,
            }
        }
    }
}

/// Functions of `parsed` that don't lower to their bytes in `elf`.
fn mismatched_functions(elf: &Elf64File, map: &FunctionMap, parsed: &UdFile) -> HashSet<u64> {
    let Ok(arch) = crate::translate::compile::resolve_arch_codec(&parsed.module) else {
        return HashSet::new();
    };
    // Each function with where it starts and the bytes it must lower
    // to (`None` past the section's end); they are lowered after.
    let mut checks: Vec<(&crate::ast::FnDecl, u64, Option<&[u8]>)> = Vec::new();
    // Same-named sections (`.group` in objects) pair up in order.
    let mut seen: HashMap<&str, usize> = HashMap::new();
    for item in &parsed.items {
        let Item::Section { name, items, addr } = item else {
            continue;
        };
        let nth = seen.entry(name.as_str()).or_default();
        *nth += 1;
        let Some(data) = elf
            .sections()
            .filter(|&(idx, sh, _)| {
                section_is_emittable(sh) && elf.section_name(idx) == Some(name.as_str())
            })
            .nth(*nth - 1)
            .map(|(_, _, data)| data)
        else {
            continue;
        };
        // `addr..addr + len` of this section's original bytes.
        let original = |at: u64, len: u64| {
            let lo = usize::try_from(at.checked_sub(*addr)?).ok()?;
            data.get(lo..lo.checked_add(usize::try_from(len).ok()?)?)
        };
        // Where the next item starts, as `lower_section_bytes` places
        // it, while that's known.
        let mut cursor = Some(*addr);
        for item in items {
            match item {
                Item::Comment(_) => {}
                Item::Raw { addr, bytes } => cursor = Some(addr + bytes.len() as u64),
                Item::Function(f) => {
                    let Some(start) = f.addr.or(cursor) else {
                        continue;
                    };
                    let Some(func) = map.get(start).filter(|f| f.size > 0) else {
                        cursor = None;
                        continue;
                    };
                    checks.push((f, start, original(start, func.size)));
                    cursor = Some(start + func.size);
                }
                _ => cursor = None,
            }
        }
    }
    let differs = |&(f, start, original): &(&crate::ast::FnDecl, u64, Option<&[u8]>)| {
        crate::translate::compile::lower_function_bytes_at(f, Some(start), arch.as_ref())
            .ok()
            .as_deref()
            != original
    };
    // Many functions are lowered side by side.
    let differ = if checks.len() >= PARALLEL_FUNCTIONS {
        crate::common::par_map(&checks, differs)
    } else {
        checks.iter().map(differs).collect()
    };
    checks
        .iter()
        .zip(differ)
        .filter(|(_, differs)| *differs)
        .map(|((_, start, _), _)| *start)
        .collect()
}

/// A file with at least this many functions has them lowered on several
/// threads when it is checked.
const PARALLEL_FUNCTIONS: usize = 256;

const SHT_NOBITS: u32 = 8;

/// The functions covering every byte where `rebuilt` differs from
/// `original`, or `None` if a difference lies outside every function.
fn differing_functions(
    elf: &Elf64File,
    map: &FunctionMap,
    original: &[u8],
    rebuilt: &[u8],
) -> Option<HashSet<u64>> {
    let code: Vec<(u64, u64, u64)> = elf
        .shdrs
        .iter()
        .filter(|sh| sh.sh_flags & SHF_EXECINSTR != 0 && sh.sh_type != SHT_NOBITS)
        .map(|sh| {
            (
                sh.sh_offset,
                sh.sh_offset.saturating_add(sh.sh_size),
                sh.sh_addr,
            )
        })
        .collect();
    let len = original.len().max(rebuilt.len());
    let mut found = HashSet::new();
    let mut off = 0usize;
    while off < len {
        if original.get(off) == rebuilt.get(off) {
            off += 1;
            continue;
        }
        let at = off as u64;
        let (start, _, addr) = code.iter().find(|(s, e, _)| at >= *s && at < *e)?;
        let f = map.containing(addr + (at - start))?;
        found.insert(f.addr.0);
        // Skip to the end of the function in the file.
        off = usize::try_from(f.addr.0 + f.size - addr + start).ok()?;
    }
    Some(found)
}

/// Whether a section will be emitted as `@section`. Skips sections
/// without on-disk content (NULL, NOBITS, zero-size). Sections with
/// `sh_addr == 0` (debug info, `.comment`, `.symtab`, …) ARE emitted —
/// their items are addressed in [0, sh_size) since virtual addresses
/// don't apply, and the lower path matches them to shdrs by name.
fn section_is_emittable(sh: &Shdr64) -> bool {
    const SHT_NULL: u32 = 0;
    const SHT_NOBITS: u32 = 8;
    sh.sh_type != SHT_NULL && sh.sh_type != SHT_NOBITS && sh.sh_size > 0
}

fn function_lives_in_a_section(elf: &Elf64File, addr: u64, size: u64) -> bool {
    if size == 0 {
        return false;
    }
    let end = addr.saturating_add(size);
    for (_, sh, _) in elf.sections() {
        let sh_end = sh.sh_addr.saturating_add(sh.sh_size);
        if sh.sh_addr <= addr && end <= sh_end {
            return true;
        }
    }
    false
}

/// Decode an ELF `SHT_STRTAB` section as a list of null-terminated
/// strings. Returns `None` when any string contains non-UTF-8 bytes
/// or the section doesn't end on a terminator — in that case the
/// caller falls back to the opaque `@raw` form.
fn decode_strtab(data: &[u8]) -> Option<Vec<String>> {
    if data.is_empty() {
        return Some(Vec::new());
    }
    if *data.last().unwrap() != 0 {
        return None;
    }
    let mut out = Vec::new();
    for chunk in data.split(|&b| b == 0) {
        if chunk.is_empty() {
            out.push(String::new());
        } else {
            out.push(std::str::from_utf8(chunk).ok()?.to_string());
        }
    }
    // `split` on a trailing 0 produces a final empty chunk that
    // isn't a real entry — drop it so the encode round-trips.
    if out.last().is_some_and(String::is_empty) {
        out.pop();
    }
    Some(out)
}

/// Decode an ELF `SHT_NOTE` section into a flat list of notes.
/// Returns `None` on any structural mismatch (truncated header,
/// non-UTF-8 name, padding that doesn't round-trip cleanly).
fn decode_notes(data: &[u8]) -> Option<Vec<crate::ast::NoteEntry>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        if i + 12 > data.len() {
            return None;
        }
        let name_size = u32::from_le_bytes(data[i..i + 4].try_into().ok()?) as usize;
        let desc_size = u32::from_le_bytes(data[i + 4..i + 8].try_into().ok()?) as usize;
        let note_type = u32::from_le_bytes(data[i + 8..i + 12].try_into().ok()?);
        i += 12;
        if name_size == 0 || i + name_size > data.len() {
            return None;
        }
        // name_size includes the trailing NUL.
        let name_bytes = &data[i..i + name_size - 1];
        if data[i + name_size - 1] != 0 {
            return None;
        }
        let name = std::str::from_utf8(name_bytes).ok()?.to_string();
        i += name_size;
        // Pad to 4-byte boundary.
        while i % 4 != 0 {
            if i >= data.len() || data[i] != 0 {
                return None;
            }
            i += 1;
        }
        if i + desc_size > data.len() {
            return None;
        }
        let desc = data[i..i + desc_size].to_vec();
        i += desc_size;
        while i % 4 != 0 {
            if i >= data.len() || data[i] != 0 {
                return None;
            }
            i += 1;
        }
        out.push(crate::ast::NoteEntry {
            note_type,
            name,
            desc,
        });
    }
    Some(out)
}

/// Build the items inside one `@section` block: any functions whose
/// address range falls inside the section, plus `@raw` blocks for
/// every byte not covered by a function.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn build_section_items(
    elf: &Elf64File,
    sh: &Shdr64,
    data: &[u8],
    map: &FunctionMap,
    debug_by_addr: &HashMap<u64, DebugFunction>,
    name_at: &HashMap<u64, String>,
    call_site_names: &HashMap<u64, String>,
    arch: Arch,
    raw_functions: &HashSet<u64>,
    lookup: &(dyn DataLookup + Sync),
) -> Result<Vec<Item>> {
    // Structured-form sections short-circuit before the
    // function-coverage walk: ELF string tables and note sections
    // have a well-defined byte layout we can faithfully decode and
    // re-emit. When the structured decode covers the whole section
    // cleanly, prefer it over `@raw`. Round-trip safety comes from
    // the lower-side encoder producing the same bytes.
    const SHT_STRTAB: u32 = 3;
    const SHT_NOTE: u32 = 7;
    let section_name = elf
        .shdrs
        .iter()
        .position(|sh2| std::ptr::eq(sh2, sh))
        .and_then(|idx| elf.section_name(idx))
        .unwrap_or("");
    // `.interp` is `SHT_PROGBITS` by sh_type but always contains a
    // single null-terminated path to the dynamic linker. Decoding it
    // as a one-entry `@strings` matches the lower-side encoder.
    let is_interp = section_name == ".interp";
    if (sh.sh_type == SHT_STRTAB || is_interp)
        && let Some(strings) = decode_strtab(data)
    {
        return Ok(vec![Item::Strings {
            addr: sh.sh_addr,
            strings,
        }]);
    }
    // `@notes` encodes little-endian; a big-endian file's notes stay
    // `@raw`.
    if sh.sh_type == SHT_NOTE
        && !elf.ehdr.is_big_endian()
        && let Some(entries) = decode_notes(data)
    {
        return Ok(vec![Item::Notes {
            addr: sh.sh_addr,
            entries,
        }]);
    }

    let section_start = sh.sh_addr;
    let section_end = sh.sh_addr.saturating_add(sh.sh_size);

    // Functions whose entire range falls inside this section.
    // For relocatable object files (`.o`) multiple sections
    // share `sh_addr = 0`, so an address-range match alone
    // would pull `.text` functions into `.symtab` / `.strtab`
    // too. Filter on `SHF_EXECINSTR` first: data sections
    // never contain functions regardless of how their address
    // range overlaps.
    let is_exec = sh.sh_flags & SHF_EXECINSTR != 0;
    let mut funcs: Vec<_> = if is_exec {
        map.iter()
            .filter(|f| {
                f.size > 0
                    && f.addr.0 >= section_start
                    && f.addr.0.saturating_add(f.size) <= section_end
            })
            .collect()
    } else {
        Vec::new()
    };
    funcs.sort_by_key(|f| f.addr.0);

    // Each function is built on its own: those of a large code section
    // side by side.
    let build = |f: &&crate::analysis::Function| -> Option<Result<crate::ast::FnDecl>> {
        // Opaque arches have no functions (see `decompile`).
        if matches!(arch, Arch::Opaque) || raw_functions.contains(&f.addr.0) {
            return None;
        }
        let lo = (f.addr.0 - section_start) as usize;
        let slice = &data[lo..lo + f.size as usize];
        Some(decode_function(
            elf,
            f,
            slice,
            arch,
            debug_by_addr,
            name_at,
            call_site_names,
            lookup,
        ))
    };
    let mut built: Vec<Option<Result<crate::ast::FnDecl>>> = if data.len() >= PARALLEL_SECTION {
        crate::common::par_map(&funcs, build)
    } else {
        funcs.iter().map(build).collect()
    };

    let mut out = Vec::new();
    let mut cursor = section_start;

    for (f, built) in funcs.iter().zip(built.iter_mut()) {
        // Gap before this function — usually padding bytes, but
        // for stripped BPF binaries (Solana programs without a
        // `.symtab`) the gap is the whole program. Lift it as
        // anonymous BPF code instead of `@raw` so the output is
        // actually readable.
        if cursor < f.addr.0 {
            let lo = (cursor - section_start) as usize;
            let hi = (f.addr.0 - section_start) as usize;
            emit_gap(
                &mut out,
                arch,
                is_exec,
                cursor,
                &data[lo..hi],
                name_at,
                call_site_names,
                elf,
            )?;
        }
        // The function itself.
        let lo = (f.addr.0 - section_start) as usize;
        let hi = lo + f.size as usize;
        let slice = &data[lo..hi];
        // Opaque arches have no functions (see `decompile`).
        if matches!(arch, Arch::Opaque) {
            continue;
        }
        if raw_functions.contains(&f.addr.0) {
            out.push(Item::Raw {
                addr: f.addr.0,
                bytes: slice.to_vec(),
            });
        } else if let Some(built) = built.take() {
            out.extend(function_or_bytes(f, slice, built));
        }
        cursor = f.addr.0.saturating_add(f.size);
    }

    // Trailing gap to the section's end.
    if cursor < section_end {
        let lo = (cursor - section_start) as usize;
        emit_gap(
            &mut out,
            arch,
            is_exec,
            cursor,
            &data[lo..],
            name_at,
            call_site_names,
            elf,
        )?;
    }

    Ok(out)
}

/// A code section at least this large has its functions built on several
/// threads.
const PARALLEL_SECTION: usize = 1 << 20;

/// The item for a decoded function, or for its bytes, with a note on
/// why, when it couldn't be decoded.
fn function_or_bytes(
    f: &crate::analysis::Function,
    slice: &[u8],
    built: Result<crate::ast::FnDecl>,
) -> Vec<Item> {
    match built {
        Ok(fn_decl) => vec![Item::Function(fn_decl)],
        Err(e) => vec![
            Item::Comment(format!(
                "note: `{}` at 0x{:x} kept as bytes: {e}",
                f.name, f.addr.0
            )),
            Item::Raw {
                addr: f.addr.0,
                bytes: slice.to_vec(),
            },
        ],
    }
}

/// Decode, lift and build one function.
#[allow(clippy::too_many_arguments)]
fn decode_function(
    elf: &Elf64File,
    f: &crate::analysis::Function,
    slice: &[u8],
    arch: Arch,
    debug_by_addr: &HashMap<u64, DebugFunction>,
    name_at: &HashMap<u64, String>,
    call_site_names: &HashMap<u64, String>,
    lookup: &(dyn DataLookup + Sync),
) -> Result<crate::ast::FnDecl> {
    match arch {
        Arch::Opaque => Err(Error::UnsupportedMachine(elf.ehdr.e_machine)),
        Arch::X86 { bitness } => decode(bitness, slice, f.addr.0)
            .map_err(Error::from)
            .and_then(|insns| Ok(lift_function(f.name.clone(), &insns)?))
            .map(|lifted| {
                let debug = debug_by_addr.get(&f.addr.0);
                build_function::build_function(
                    &lifted,
                    debug,
                    name_at,
                    lookup,
                    x86_types::Abi::SysV,
                )
            }),
        Arch::Aarch64 => crate::arch::aarch64::decode(slice, f.addr.0)
            .map_err(Error::Aarch64Decode)
            .map(|insns| {
                let lifted = crate::arch::aarch64::lift_function(f.name.clone(), &insns);
                aarch64::build_function(&lifted, name_at, lookup)
            }),
        Arch::Bpf { variant } => crate::arch::bpf::decode(slice, f.addr.0, variant)
            .map_err(Error::BpfDecode)
            .map(|insns| {
                let lifted = crate::arch::bpf::lift_function(f.name.clone(), &insns);
                bpf::build_function(&lifted, name_at, call_site_names, variant, Some(elf))
            }),
    }
}

/// Emit a section gap. For non-executable sections or non-BPF
/// arches, the gap is preserved as `@raw` bytes (the historical
/// behaviour). For executable BPF sections, the gap is lifted
/// as anonymous BPF code under a synthetic `fragment_<addr>`
/// function so stripped Solana programs surface as readable
/// instructions instead of one giant byte blob.
///
/// BPF is the only arch we lift gaps for because BPF `.text`
/// is guaranteed to contain instruction-aligned 8-byte slots
/// only. x86 `.text` may mix jump-table data with code, so
/// blanket-decoding a gap there can produce nonsense; aarch64
/// is the same concern at a smaller scale. The fix slot in
/// `discover_functions` for x86 / aarch64 is call-site /
/// landing-pad-style function discovery, which is its own
/// project.
#[allow(clippy::too_many_arguments)]
fn emit_gap(
    out: &mut Vec<Item>,
    arch: Arch,
    is_exec: bool,
    addr: u64,
    bytes: &[u8],
    name_at: &HashMap<u64, String>,
    call_site_names: &HashMap<u64, String>,
    elf: &Elf64File,
) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    if is_exec && let Arch::Bpf { variant } = arch {
        // BPF slots are 8 bytes. If the gap doesn't align
        // to that, the leading misaligned bytes ride out as
        // `@raw` and the rest gets lifted. This usually
        // means the section has padding ahead of the first
        // instruction; rare on Solana programs but cheap
        // to defend against.
        let prefix_len = bytes.len() % crate::arch::bpf::INSN_SIZE;
        let (prefix, code) = bytes.split_at(prefix_len);
        if !prefix.is_empty() {
            out.push(Item::Raw {
                addr,
                bytes: prefix.to_vec(),
            });
        }
        let code_addr = addr + prefix_len as u64;
        if !code.is_empty() {
            let insns =
                crate::arch::bpf::decode(code, code_addr, variant).map_err(Error::BpfDecode)?;
            let lifted = crate::arch::bpf::lift_function(format!("fragment_{code_addr:x}"), &insns);
            out.push(Item::Function(bpf::build_function(
                &lifted,
                name_at,
                call_site_names,
                variant,
                Some(elf),
            )));
        }
        return Ok(());
    }
    out.push(Item::Raw {
        addr,
        bytes: bytes.to_vec(),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{FnDecl, Stmt};

    #[test]
    fn replace_raw_with_jump_table_splits_around_table_va() {
        // Synthetic section: a function with a Stmt::Switch
        // pointing at a `@raw` data block. The replacement
        // should split the raw into prefix + jump_table + suffix.
        let switch_stmt = Stmt::Switch {
            selector: "ecx".into(),
            cases: vec![0x117a, 0x1183, 0x118c],
            default_addr: 0x1200,
            dispatch: "gcc_pie_rel32".into(),
            table_va: 0x2008,
        };
        // .rodata starts at 0x2000 with 8 bytes of prefix,
        // 12 bytes of jump table (3 entries × 4 bytes), 4 bytes
        // of suffix.
        let raw_bytes = vec![
            // prefix (0x2000..0x2008)
            0x01, 0x00, 0x02, 0x00, 0x53, 0x75, 0x6e,
            0x00, // table (0x2008..0x2014) — bytes don't matter, will be replaced
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            // suffix (0x2014..0x2018)
            0xde, 0xad, 0xbe, 0xef,
        ];
        let mut items = vec![Item::Section {
            name: ".text".into(),
            addr: 0x1000,
            items: vec![Item::Function(FnDecl {
                addr: Some(0x1000),
                name: "f".into(),
                attrs: Vec::new(),
                signature: None,
                locals: Vec::new(),
                body: vec![switch_stmt],
            })],
        }];
        items.push(Item::Section {
            name: ".rodata".into(),
            addr: 0x2000,
            items: vec![Item::Raw {
                addr: 0x2000,
                bytes: raw_bytes,
            }],
        });
        let tables = collect_switch_tables(&items);
        assert_eq!(tables.len(), 1);
        replace_raw_with_jump_tables(&mut items, &tables);

        let Item::Section {
            items: ro_items, ..
        } = &items[1]
        else {
            panic!("expected .rodata section");
        };
        // Expect: [Raw(prefix 0x2000..0x2008), JumpTable(0x2008), Raw(suffix 0x2014..)]
        assert_eq!(ro_items.len(), 3);
        match &ro_items[0] {
            Item::Raw { addr, bytes } => {
                assert_eq!(*addr, 0x2000);
                assert_eq!(bytes.len(), 8);
            }
            other => panic!("expected Raw prefix, got {other:?}"),
        }
        match &ro_items[1] {
            Item::JumpTable {
                addr,
                dispatch,
                entries,
            } => {
                assert_eq!(*addr, 0x2008);
                assert_eq!(dispatch, "gcc_pie_rel32");
                assert_eq!(entries.len(), 3);
                assert_eq!(entries[0].target, 0x117a);
                assert_eq!(entries[2].target, 0x118c);
            }
            other => panic!("expected JumpTable, got {other:?}"),
        }
        match &ro_items[2] {
            Item::Raw { addr, bytes } => {
                assert_eq!(*addr, 0x2014);
                assert_eq!(bytes, &[0xde, 0xad, 0xbe, 0xef]);
            }
            other => panic!("expected Raw suffix, got {other:?}"),
        }
    }

    #[test]
    fn replace_raw_with_jump_table_skips_unknown_dispatch() {
        let switch_stmt = Stmt::Switch {
            selector: "ecx".into(),
            cases: vec![0x100, 0x200],
            default_addr: 0x300,
            dispatch: "bogus-dispatch".into(),
            table_va: 0x2000,
        };
        let mut items = vec![
            Item::Section {
                name: ".text".into(),
                addr: 0x1000,
                items: vec![Item::Function(FnDecl {
                    addr: Some(0x1000),
                    name: "f".into(),
                    attrs: Vec::new(),
                    signature: None,
                    locals: Vec::new(),
                    body: vec![switch_stmt],
                })],
            },
            Item::Section {
                name: ".rodata".into(),
                addr: 0x2000,
                items: vec![Item::Raw {
                    addr: 0x2000,
                    bytes: vec![0u8; 8],
                }],
            },
        ];
        let tables = collect_switch_tables(&items);
        replace_raw_with_jump_tables(&mut items, &tables);
        // Unknown dispatch → no replacement → raw stays intact.
        let Item::Section {
            items: ro_items, ..
        } = &items[1]
        else {
            panic!()
        };
        assert!(matches!(&ro_items[0], Item::Raw { .. }));
    }
}
