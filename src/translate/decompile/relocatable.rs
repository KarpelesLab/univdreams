//! Relocatable objects (`.o`, `.ko`: ELF `e_type` 1).
//!
//! Every section of an object starts at address 0 and its symbols are
//! offsets into their section, so addresses alone don't tell one
//! section's functions from another's. [`laid_out`] gives each
//! allocated section its own address range, as a linker would, and the
//! decompiler works on that view: functions are found from the symbol
//! table at `section base + st_value` (see
//! [`crate::analysis::discover_from_symbol_tables`]).
//!
//! The section headers written back keep their own `sh_addr` (0): the
//! `@section` blocks only use the made-up base to place their items.
//!
//! Relocations aren't applied: a call's displacement still holds its
//! placeholder, so its `#[target=…]` names whatever the placeholder
//! points at and the bytes stay as they were. [`Relocs`] names what
//! the relocation at an instruction refers to, for the reader.

use std::collections::BTreeMap;

use crate::format::elf::{
    EM_386, EM_BPF, EM_SBF, EM_X86_64, Elf64File, ElfClass, SHT_REL, SHT_RELA, SHT_SYMTAB,
};

/// `e_type` of a relocatable object.
pub const ET_REL: u16 = 1;
/// Section occupies memory when the program runs.
const SHF_ALLOC: u64 = 0x2;
/// `st_info & 0xf` of a section symbol.
const STT_SECTION: u8 = 3;
/// Section indices from here up are special (`SHN_ABS`, `SHN_COMMON`, …).
const SHN_LORESERVE: u64 = 0xff00;

/// `elf`, a relocatable object, with each allocated section at its own
/// address, in section order and aligned as the section asks. `None`
/// for anything else, or an object whose sections already have
/// addresses that don't overlap (some do: `ld -r` with a linker script
/// places Linux arm64 modules' `.plt` sections, and leaves the rest
/// at 0). eBPF objects keep their sections at 0: their programs are
/// one per section and their relocations are read as such.
#[must_use]
pub fn laid_out(elf: &Elf64File) -> Option<Elf64File> {
    if elf.ehdr.e_type != ET_REL || matches!(elf.ehdr.e_machine, EM_BPF | EM_SBF) {
        return None;
    }
    let alloc = |sh: &crate::format::elf::Shdr64| sh.sh_flags & SHF_ALLOC != 0;
    let mut ranges: Vec<(u64, u64)> = elf
        .shdrs
        .iter()
        .filter(|sh| alloc(sh) && sh.sh_size > 0)
        .map(|sh| (sh.sh_addr, sh.sh_addr.saturating_add(sh.sh_size)))
        .collect();
    ranges.sort_unstable();
    if ranges.windows(2).all(|w| w[0].1 <= w[1].0) {
        return None;
    }
    let mut view = elf.clone();
    let mut cursor = 0u64;
    let limit = match elf.class {
        ElfClass::Elf32 => u64::from(u32::MAX),
        ElfClass::Elf64 => u64::MAX,
    };
    for sh in view.shdrs.iter_mut().filter(|sh| alloc(sh)) {
        let align = sh.sh_addralign.max(1);
        cursor = cursor.checked_next_multiple_of(align)?;
        sh.sh_addr = cursor;
        cursor = cursor.checked_add(sh.sh_size)?;
        if cursor > limit {
            return None;
        }
    }
    Some(view)
}

/// One relocation of a laid-out object.
#[derive(Debug, Clone)]
struct Reloc {
    r_type: u32,
    /// The symbol's name; `None` for a section symbol.
    name: Option<String>,
    /// The symbol's address, when it is defined in a laid-out section.
    value: Option<u64>,
    /// `r_addend`, or the addend the field itself holds (`SHT_REL`).
    addend: i64,
}

/// What an instruction's relocation refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RelocRef {
    /// The symbol, with `+0x…` past it when the reference isn't to its
    /// start; `None` when the relocation is against a section.
    pub name: Option<String>,
    /// The address referred to, when it is known.
    pub addr: Option<u64>,
}

/// The relocations of a laid-out object, by the address they patch.
#[derive(Debug, Default)]
pub struct Relocs {
    at: BTreeMap<u64, Reloc>,
    machine: u16,
}

impl Relocs {
    /// Read the `SHT_REL` / `SHT_RELA` sections of `view` (from
    /// [`laid_out`]). Malformed tables contribute nothing.
    #[must_use]
    pub fn read(view: &Elf64File) -> Self {
        let mut out = Self {
            at: BTreeMap::new(),
            machine: view.ehdr.e_machine,
        };
        for (_, sh, data) in view.sections() {
            if sh.sh_type != SHT_REL && sh.sh_type != SHT_RELA {
                continue;
            }
            let Some(target) = view.shdrs.get(sh.sh_info as usize) else {
                continue;
            };
            if target.sh_flags & SHF_ALLOC == 0 {
                continue;
            }
            let Some(target_data) = view.section_data(sh.sh_info as usize) else {
                continue;
            };
            let symbols = Symbols::read(view, sh.sh_link as usize);
            out.read_table(
                view,
                sh.sh_type == SHT_RELA,
                data,
                target,
                target_data,
                &symbols,
            );
        }
        out
    }

    fn read_table(
        &mut self,
        view: &Elf64File,
        rela: bool,
        data: &[u8],
        target: &crate::format::elf::Shdr64,
        target_data: &[u8],
        symbols: &Symbols,
    ) {
        let be = view.ehdr.is_big_endian();
        let is_64 = matches!(view.class, ElfClass::Elf64);
        let word = if is_64 { 8 } else { 4 };
        let size = word * if rela { 3 } else { 2 };
        for entry in data.chunks_exact(size) {
            let offset = read(entry, 0, word, be);
            let info = read(entry, word, word, be);
            let (sym, r_type) = if is_64 {
                (info >> 32, (info & 0xffff_ffff) as u32)
            } else {
                (info >> 8, (info & 0xff) as u32)
            };
            let addend = if rela {
                sign_extend(read(entry, 2 * word, word, be), word)
            } else if view.ehdr.e_machine != EM_386 {
                // Elsewhere (ARM, MIPS) the addend is spread over the
                // instruction's bits.
                0
            } else {
                // i386: the 4-byte field holds the addend.
                let Some(field) = usize::try_from(offset)
                    .ok()
                    .and_then(|o| target_data.get(o..o.checked_add(4)?))
                else {
                    continue;
                };
                sign_extend(read(field, 0, 4, be), 4)
            };
            let Some((name, value)) = symbols.get(view, sym) else {
                continue;
            };
            let Some(at) = target.sh_addr.checked_add(offset) else {
                continue;
            };
            self.at.insert(
                at,
                Reloc {
                    r_type,
                    name,
                    value,
                    addend,
                },
            );
        }
    }

    /// What the relocation patching the instruction at `addr`, `len`
    /// bytes long, refers to.
    #[must_use]
    pub fn reference(&self, addr: u64, len: u64) -> Option<RelocRef> {
        let end = addr.checked_add(len)?;
        let (&at, r) = self.at.range(addr..end).next()?;
        // A PC-relative field counts from the end of the instruction.
        let pc_bias = if self.is_pc_relative(r.r_type) {
            i64::try_from(end - at).ok()?
        } else {
            0
        };
        let offset = r.addend.checked_add(pc_bias)?;
        let addr = r.value.and_then(|v| v.checked_add_signed(offset));
        let name = r.name.as_ref().map(|n| match offset {
            0 => n.clone(),
            o if o < 0 => format!("{n}-0x{:x}", o.unsigned_abs()),
            o => format!("{n}+0x{o:x}"),
        });
        Some(RelocRef { name, addr })
    }

    fn is_pc_relative(&self, r_type: u32) -> bool {
        match self.machine {
            // PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX.
            EM_X86_64 => matches!(r_type, 2 | 4 | 9 | 41 | 42),
            // PC32, PLT32.
            EM_386 => matches!(r_type, 2 | 4),
            _ => false,
        }
    }
}

/// A symbol table, read lazily.
struct Symbols<'a> {
    table: &'a [u8],
    strtab: &'a [u8],
}

impl<'a> Symbols<'a> {
    fn read(view: &'a Elf64File, idx: usize) -> Self {
        let table = view
            .shdrs
            .get(idx)
            .filter(|sh| sh.sh_type == SHT_SYMTAB)
            .and_then(|_| view.section_data(idx))
            .unwrap_or(&[]);
        let strtab = view
            .shdrs
            .get(idx)
            .and_then(|sh| view.section_data(sh.sh_link as usize))
            .unwrap_or(&[]);
        Self { table, strtab }
    }

    /// Symbol `n`'s name (`None` for a section symbol) and address.
    fn get(&self, view: &Elf64File, n: u64) -> Option<(Option<String>, Option<u64>)> {
        let be = view.ehdr.is_big_endian();
        let (size, name_at, info_at, shndx_at, value_at, word) = match view.class {
            ElfClass::Elf64 => (24, 0, 4, 6, 8, 8),
            ElfClass::Elf32 => (16, 0, 12, 14, 4, 4),
        };
        let lo = usize::try_from(n).ok()?.checked_mul(size)?;
        let sym = self.table.get(lo..lo + size)?;
        let st_name = read(sym, name_at, 4, be) as usize;
        let st_info = sym[info_at];
        let st_shndx = read(sym, shndx_at, 2, be);
        let st_value = read(sym, value_at, word, be);
        let base = (st_shndx != 0 && st_shndx < SHN_LORESERVE)
            .then(|| view.shdrs.get(st_shndx as usize))
            .flatten()
            .filter(|sh| sh.sh_flags & SHF_ALLOC != 0)
            .map(|sh| sh.sh_addr);
        let value = base.and_then(|b| b.checked_add(st_value));
        if st_info & 0xf == STT_SECTION {
            return Some((None, value));
        }
        let tail = self.strtab.get(st_name..)?;
        let name = &tail[..tail.iter().position(|&b| b == 0)?];
        let name = std::str::from_utf8(name).ok().filter(|n| !n.is_empty())?;
        Some((Some(name.to_string()), value))
    }
}

/// The `len`-byte field of `bytes` at `at`, in the file's byte order.
fn read(bytes: &[u8], at: usize, len: usize, be: bool) -> u64 {
    let field = &bytes[at..at + len];
    let mut v = 0u64;
    for i in 0..len {
        let b = if be { field[i] } else { field[len - 1 - i] };
        v = v << 8 | u64::from(b);
    }
    v
}

/// `v`, a `width`-byte two's-complement value, as an `i64`.
#[allow(clippy::cast_possible_wrap)]
fn sign_extend(v: u64, width: usize) -> i64 {
    let shift = 64 - 8 * width as u32;
    ((v << shift) as i64) >> shift
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Elf64File {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join(name);
        Elf64File::parse(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn sections_of_an_object_get_their_own_addresses() {
        let elf = fixture("comdat-groups-gcc-O0.o");
        let view = laid_out(&elf).unwrap();
        let addr = |name: &str| {
            let (_, sh, _) = view.section_by_name(name).unwrap();
            sh.sh_addr
        };
        assert_eq!(addr(".text"), 0);
        assert_eq!(addr(".text._Z5twiceILi2EEii"), 0x2e);
        assert_eq!(addr(".text._Z5twiceILi3EEii"), 0x40);
        // Already laid out: nothing to do.
        assert!(laid_out(&view).is_none());
    }

    #[test]
    fn a_section_with_an_address_of_its_own_does_not_stop_the_layout() {
        // As `ld -r` with Linux's arm64 module script places `.plt`.
        let mut elf = fixture("comdat-groups-gcc-O0.o");
        let (idx, _, _) = elf.section_by_name(".note.gnu.property").unwrap();
        elf.shdrs[idx].sh_addr = 0x1000;
        let view = laid_out(&elf).unwrap();
        let (_, sh, _) = view.section_by_name(".text._Z5twiceILi3EEii").unwrap();
        assert_eq!(sh.sh_addr, 0x40);
    }

    #[test]
    fn calls_name_their_relocation_symbol() {
        let view = laid_out(&fixture("comdat-groups-gcc-O0.o")).unwrap();
        let relocs = Relocs::read(&view);
        // `call` at 0x15 (5 bytes): R_X86_64_PLT32 _Z5twiceILi2EEii - 4.
        let r = relocs.reference(0x15, 5).unwrap();
        assert_eq!(r.name.as_deref(), Some("_Z5twiceILi2EEii"));
        assert_eq!(r.addr, Some(0x2e));
        assert!(relocs.reference(0x10, 5).is_none());
    }
}
