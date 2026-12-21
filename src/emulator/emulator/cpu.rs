//! The x86 CPU: rsemu's x86 core ([`rsemu_cpu_x86::X86`]) driven as a
//! user-mode guest.
//!
//! The core does the decoding and executing — 16-bit protected mode for
//! Win16, flat 32-bit protected mode for Win32 and Linux i386, and 64-bit
//! long mode for Linux amd64 — against the same address space as the
//! [`Mmu`]. Everything a guest can do that needs the host leaves the core
//! as an exit (`rsemu_core::exec`): a software interrupt or `syscall` becomes
//! [`Trap::SoftwareInterrupt`] / [`Trap::Syscall`] for the run loop to
//! service, and a fault becomes the matching [`Trap`]. There is no guest
//! interrupt table at all.
//!
//! This type keeps the shape the Win16 / Win32 / Linux layers were written
//! against: a register file the host reads and writes directly
//! ([`Cpu::regs`], copied to and from the core around each step), a linear
//! `eip` even in 16-bit mode (`CS` base + `IP`), and a selector table the
//! loaders fill with [`Cpu::define_selector`], which this type writes into
//! the GDT / LDT the core reads descriptors from.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsemu_core::exec::{Access, ExitMask, ExitReason, ExitingCore};
use rsemu_core::space::AddressSpace;
use rsemu_cpu_x86::isa::seg;
use rsemu_cpu_x86::prot::{SegReg, Sys, TableReg, ar, cr0, cr4, efer};
use rsemu_cpu_x86::{Config, FaultDetail, Features, VectorSet, X86, flags};

use super::Trap;
use super::mmu::{DESC_TABLES_BASE, DESC_TABLES_SIZE, Mmu, Perm};
use super::regs::{Flags, Reg32, Regs};

/// Sentinel return address pushed by host-initiated calls. When
/// `eip` reaches the sentinel after a `ret`, [`Cpu::run`] stops.
pub const RET_SENTINEL: u32 = 0xFFFF_FFF0;

/// Default instruction limit for [`Cpu::run`] — guards against a
/// runaway codec. The limit is configurable via
/// [`Cpu::set_instr_limit`] for tests that intentionally execute
/// long sequences.
pub const DEFAULT_INSTR_LIMIT: u64 = 10_000_000;

/// Outcome of `step` when there is no trap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StepOk {
    /// Normal advance.
    Continued,
    /// `eip` reached the [`RET_SENTINEL`]. [`Cpu::run`] stops.
    Halted,
}

/// A segment register.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Seg {
    Es,
    Cs,
    Ss,
    Ds,
    Fs,
    Gs,
}

impl Seg {
    /// The core's index for this register.
    const fn index(self) -> usize {
        (match self {
            Seg::Es => seg::ES,
            Seg::Cs => seg::CS,
            Seg::Ss => seg::SS,
            Seg::Ds => seg::DS,
            Seg::Fs => seg::FS,
            Seg::Gs => seg::GS,
        }) as usize
    }
}

/// Map the `Sreg` field encoding (0=ES, 1=CS, 2=SS, 3=DS, 4=FS, 5=GS).
fn seg_from_reg_field(which: u8) -> Seg {
    match which & 7 {
        0 => Seg::Es,
        1 => Seg::Cs,
        2 => Seg::Ss,
        4 => Seg::Fs,
        5 => Seg::Gs,
        _ => Seg::Ds,
    }
}

/// The execution mode the host put the CPU in.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Mode {
    /// Flat 32-bit protected mode (Win32, Linux i386).
    Flat32,
    /// 16-bit protected mode with real segment bases (Win16).
    Code16,
    /// 64-bit long mode (Linux amd64).
    Long64,
}

/// The part 16- and 32-bit guests see: a Pentium II's integer unit, x87
/// and MMX, no SSE — what the Win32 codecs this emulator was built for
/// detect and take their MMX paths on.
const FEATURES_32: Features = {
    let mut f = Features::NONE;
    f.extras_486 = true;
    f.cr4 = true;
    f.msr = true;
    f.fpu = true;
    f.cx8 = true;
    f.cmov = true;
    f.mmx = true;
    f
};

/// The part long-mode guests see: the x86-64 baseline (SSE2), which is
/// what an `x86_64-*-linux` toolchain targets.
const FEATURES_64: Features = Features::X86_64;

/// What leaves the core instead of being delivered inside the guest.
const EXITS: ExitMask = ExitMask::NONE
    .with(ExitReason::SYSCALL)
    .with(ExitReason::FAULT)
    .with(ExitReason::BREAKPOINT)
    .with(ExitReason::HALT)
    .with(ExitReason::SHUTDOWN);

/// Flat-mode selectors (GDT entries 3, 4 and 7, RPL 3), the ones Windows
/// itself uses for user code, data and the TEB.
const FLAT_CS: u16 = 0x1B;
const FLAT_DS: u16 = 0x23;
const FLAT_FS: u16 = 0x3B;
/// Long-mode selectors, Linux's `__USER_CS` / `__USER_DS`.
const USER64_CS: u16 = 0x33;
const USER64_DS: u16 = 0x2B;

/// Where the GDT and LDT sit inside [`DESC_TABLES_BASE`]'s window.
const GDT_BASE: u32 = DESC_TABLES_BASE;
const LDT_BASE: u32 = DESC_TABLES_BASE + 0x1_0000;
const TABLE_LIMIT: u32 = 0xFFFF;

/// The arithmetic flags [`Flags`] carries. The core keeps the others
/// (`IF`, `IOPL`, `TF`, …) itself.
const MIRRORED_FLAGS: u32 =
    flags::CF | flags::PF | flags::AF | flags::ZF | flags::SF | flags::DF | flags::OF | flags::ID;

const DPL3: u32 = 3 << ar::DPL_SHIFT;

/// A flat 4 GiB segment for 32- or 64-bit code.
const fn flat_seg(selector: u16, code: bool, long: bool) -> SegReg {
    let kind = if code {
        ar::CODE | if long { ar::L } else { ar::DB }
    } else {
        ar::DB
    };
    SegReg {
        selector,
        base: 0,
        limit: 0xFFFF_FFFF,
        ar: ar::PRESENT | ar::S | ar::RW | ar::ACCESSED | DPL3 | ar::GRANULAR | kind,
    }
}

/// The cached segment register a selector with `base` loads in `mode`:
/// 64 KiB 16-bit segments in Win16, 4 GiB 32-bit ones otherwise.
fn seg_for(mode: Mode, selector: u16, base: u32, code: bool) -> SegReg {
    match mode {
        Mode::Code16 => SegReg {
            selector,
            base: u64::from(base),
            limit: 0xFFFF,
            ar: ar::PRESENT
                | ar::S
                | ar::RW
                | ar::ACCESSED
                | DPL3
                | if code { ar::CODE } else { 0 },
        },
        _ => {
            let mut s = flat_seg(selector, code, mode == Mode::Long64);
            s.base = u64::from(base);
            s
        }
    }
}

/// `s` as the eight bytes of a descriptor.
fn descriptor(s: SegReg) -> u64 {
    let base = s.base as u32;
    let (limit, granular) = if s.ar & ar::GRANULAR != 0 {
        (s.limit >> 12, ar::GRANULAR)
    } else {
        (s.limit, 0)
    };
    let low = (limit & 0xFFFF) | (base << 16);
    let high = ((base >> 16) & 0xFF)
        | (s.ar & ar::MASK & !ar::GRANULAR)
        | granular
        | (limit & 0xF_0000)
        | (base & 0xFF00_0000);
    u64::from(low) | (u64::from(high) << 32)
}

/// A short name for the privileged instruction at the start of `bytes`
/// (past any prefixes), for [`Trap::PrivilegedOpcode`].
fn privileged_mnemonic(bytes: &[u8]) -> Option<&'static str> {
    let mut i = 0;
    while i < bytes.len()
        && matches!(
            bytes[i],
            0x66 | 0x67 | 0xF2 | 0xF3 | 0xF0 | 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65
        )
    {
        i += 1;
    }
    Some(match (bytes.get(i)?, bytes.get(i + 1)) {
        (0xF4, _) => "hlt",
        (0xFA, _) => "cli",
        (0xFB, _) => "sti",
        (0xE4..=0xE7 | 0xEC..=0xEF, _) => "in/out",
        (0x6C..=0x6F, _) => "ins/outs",
        (0xCF, _) => "iretd",
        (0xCC, _) => "int3",
        (0x0F, Some(0x20..=0x23)) => "mov cr/dr",
        (0x0F, Some(0x30)) => "wrmsr",
        (0x0F, Some(0x32)) => "rdmsr",
        (0x0F, Some(0x00 | 0x01)) => "system",
        (0x0F, Some(0x06)) => "clts",
        (0x0F, Some(0x08 | 0x09)) => "invd/wbinvd",
        _ => return None,
    })
}

/// A short mnemonic family for the first opcode byte (trace-exec events).
#[cfg(feature = "trace-exec")]
fn exec_mnemonic_hint(b: u8) -> &'static str {
    match b {
        0x00..=0x05 => "ADD",
        0x08..=0x0D => "OR",
        0x0F => "two-byte",
        0x10..=0x15 => "ADC",
        0x18..=0x1D => "SBB",
        0x20..=0x25 => "AND",
        0x28..=0x2D => "SUB",
        0x30..=0x35 => "XOR",
        0x38..=0x3D => "CMP",
        0x40..=0x4F => "INC/DEC",
        0x50..=0x57 => "PUSH r32",
        0x58..=0x5F => "POP r32",
        0x68 | 0x6A => "PUSH imm",
        0x69 | 0x6B => "IMUL imm",
        0x70..=0x7F => "Jcc rel8",
        0x80..=0x83 => "group1 r/m, imm",
        0x84..=0x85 => "TEST r/m, r",
        0x86..=0x87 => "XCHG r/m, r",
        0x88..=0x8B => "MOV r/m, r",
        0x8D => "LEA",
        0x8F => "POP r/m",
        0x90 => "NOP",
        0x9C => "PUSHF",
        0x9D => "POPF",
        0xA0..=0xA3 => "MOV moffs",
        0xA4..=0xA7 => "MOVS/CMPS",
        0xA8..=0xA9 => "TEST imm",
        0xAA..=0xAF => "STOS/LODS/SCAS",
        0xB0..=0xB7 => "MOV r8, imm8",
        0xB8..=0xBF => "MOV r32, imm32",
        0xC0..=0xC1 => "shift r/m, imm8",
        0xC2..=0xC3 => "RET",
        0xC6..=0xC7 => "MOV r/m, imm",
        0xC8 => "ENTER",
        0xC9 => "LEAVE",
        0xCC => "INT3",
        0xD0..=0xD3 => "shift r/m, 1/cl",
        0xD6 => "SALC",
        0xD8..=0xDF => "x87 FPU",
        0xE8 => "CALL rel32",
        0xE9 => "JMP rel32",
        0xEB => "JMP rel8",
        0xF4 => "HLT",
        0xF5 => "CMC",
        0xF6..=0xF7 => "group3 r/m",
        0xFA => "CLI",
        0xFB => "STI",
        0xFC => "CLD",
        0xFD => "STD",
        0xFE => "group4 r/m8",
        0xFF => "group5 r/m32",
        _ => "?",
    }
}

/// What one step of the core came back with, before it becomes a
/// [`StepOk`] or a [`Trap`].
enum Outcome {
    Done(Result<StepOk, Trap>),
    /// The host fixed what the instruction faulted on (a copy-on-write page,
    /// a selector it had not been told about); run it again.
    Retry,
}

/// CPU instance — owns its own register file and core. The [`Mmu`] is
/// passed by mutable reference into every step so that one MMU
/// can be shared by several CPUs (the threads of a guest process).
///
/// `Clone` copies the full architectural state (the Linux thread scheduler
/// uses it to spawn a child thread that shares the parent's [`Mmu`]) and
/// the instrumentation configuration.
pub struct Cpu {
    /// The register file. The host reads and writes it freely between
    /// steps; it is copied into the core before a step and back after.
    pub regs: Regs,
    /// Instructions executed so far.
    pub instr_count: u64,
    instr_limit: u64,
    core: X86,
    /// What [`Cpu::regs`] held when it was last copied to or from the core.
    synced: Regs,
    /// The address space the core is attached to (compared by identity).
    space: Option<Arc<AddressSpace>>,
    mode: Mode,
    /// The system registers need rebuilding before the next step.
    sys_dirty: bool,
    /// The selector table needs writing to the GDT / LDT before the next step.
    tables_dirty: bool,
    /// Loader-populated selector → (linear base, is code) map.
    selectors: BTreeMap<u16, (u32, bool)>,
    /// The cached segment registers, as of the last step (or as the host set
    /// them since).
    segs: [SegReg; 6],
    /// The last selector repair and how many times it was tried, so one
    /// that does not help is not retried forever: `(eip, selector, tries)`.
    last_repair: Option<(u32, u16, u8)>,
    /// The core's register file must be rewritten before the next step even
    /// if [`Self::regs`] did not change (the system registers were).
    force_push: bool,

    /// Ring buffer of recently-executed instruction starts (eip
    /// before opcode fetch). Used by trace mode to surface a "last N
    /// opcodes" log when a trap fires deep inside the codec body.
    /// Disabled by default.
    pub trace_ring: Vec<u32>,
    /// Cap on `trace_ring` capacity; once full the oldest entry
    /// rolls off. 0 disables.
    pub trace_ring_cap: usize,
    /// When `true`, every distinct entry-EIP is inserted into
    /// [`Self::visited_eips`].
    pub track_visited_eips: bool,
    /// Sorted set of every distinct entry-EIP observed while
    /// [`Self::track_visited_eips`] was on.
    pub visited_eips: BTreeSet<u32>,
    /// When an entry-EIP matches a key in this set, [`Self::step`] appends
    /// a snapshot of the integer register file to
    /// [`Self::register_snapshots`]. Populate via
    /// [`Self::add_register_watchpoint`].
    pub register_watchpoints: BTreeSet<u32>,
    /// Register snapshots captured at watchpoint hits:
    /// `(eip, [eax, ecx, edx, ebx, esp, ebp, esi, edi])`.
    pub register_snapshots: Vec<(u32, [u32; 8])>,
    /// Memory probes captured at watchpoint hits: `(eip, [(addr, value); 4])`
    /// for `[esp]`, `[esp+4]`, `[ebp+8]`, `[ebp-0x50]`.
    pub memory_snapshots: Vec<(u32, [(u32, u32); 4])>,
    /// Cap on `register_snapshots`. Default 16.
    pub register_snapshots_cap: usize,
    /// Caller-configured memory probes captured alongside every register
    /// snapshot: `(reg_index, offset, width)` with `reg_index` into the
    /// snapshot order and `width` ∈ {1, 4}.
    pub snapshot_probes: Vec<(u8, i32, u8)>,
    /// Parallel to [`Self::register_snapshots`]: one `Option<u64>` per
    /// configured probe (`None` when the address was unmapped).
    pub snapshot_probe_values: Vec<Vec<Option<u64>>>,
    /// Optional block dump `(eip, reg_index, byte_len)` — when a snapshot
    /// fires at `eip`, `byte_len` bytes at `[reg]` are copied into
    /// [`Self::snapshot_block_dumps`] as `(snapshot_index, bytes)`.
    pub snapshot_block_dump: Option<(u32, u8, u32)>,
    /// See [`Self::snapshot_block_dump`].
    pub snapshot_block_dumps: Vec<(usize, Vec<u8>)>,
}

impl Default for Cpu {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for Cpu {
    fn clone(&self) -> Self {
        let core = Self::new_core(self.mode == Mode::Long64);
        if let Some(space) = &self.space {
            core.attach_space(Arc::clone(space));
        }
        let mut regs = self.core.regs();
        self.push_into(&mut regs);
        core.set_regs(regs);
        core.set_sys(self.core.sys());
        core.set_x87(self.core.x87());
        core.set_sse(self.core.sse());
        Cpu {
            regs: self.regs.clone(),
            instr_count: self.instr_count,
            instr_limit: self.instr_limit,
            core,
            synced: self.regs.clone(),
            space: self.space.clone(),
            mode: self.mode,
            sys_dirty: self.sys_dirty,
            tables_dirty: self.tables_dirty,
            selectors: self.selectors.clone(),
            segs: self.segs,
            last_repair: None,
            force_push: true,
            trace_ring: self.trace_ring.clone(),
            trace_ring_cap: self.trace_ring_cap,
            track_visited_eips: self.track_visited_eips,
            visited_eips: self.visited_eips.clone(),
            register_watchpoints: self.register_watchpoints.clone(),
            register_snapshots: self.register_snapshots.clone(),
            memory_snapshots: self.memory_snapshots.clone(),
            register_snapshots_cap: self.register_snapshots_cap,
            snapshot_probes: self.snapshot_probes.clone(),
            snapshot_probe_values: self.snapshot_probe_values.clone(),
            snapshot_block_dump: self.snapshot_block_dump,
            snapshot_block_dumps: self.snapshot_block_dumps.clone(),
        }
    }
}

impl core::fmt::Debug for Cpu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cpu")
            .field("mode", &self.mode)
            .field("eip", &format_args!("{:#010x}", self.regs.eip))
            .field("instr_count", &self.instr_count)
            .finish_non_exhaustive()
    }
}

impl Cpu {
    /// A CPU in flat 32-bit protected mode at `eip = 0`, with no memory
    /// attached until the first [`step`](Self::step).
    pub fn new() -> Self {
        let mut cpu = Cpu {
            regs: Regs::new(),
            instr_count: 0,
            instr_limit: DEFAULT_INSTR_LIMIT,
            core: Self::new_core(false),
            synced: Regs::new(),
            space: None,
            mode: Mode::Flat32,
            sys_dirty: true,
            tables_dirty: true,
            selectors: BTreeMap::new(),
            segs: [SegReg::null(); 6],
            last_repair: None,
            force_push: true,
            trace_ring: Vec::new(),
            trace_ring_cap: 0,
            track_visited_eips: false,
            visited_eips: BTreeSet::new(),
            register_watchpoints: BTreeSet::new(),
            register_snapshots: Vec::new(),
            memory_snapshots: Vec::new(),
            register_snapshots_cap: 16,
            snapshot_probes: Vec::new(),
            snapshot_probe_values: Vec::new(),
            snapshot_block_dump: None,
            snapshot_block_dumps: Vec::new(),
        };
        cpu.reset_segments();
        cpu.synced = cpu.regs.clone();
        cpu
    }

    /// A core of the part for `long`, past its power-on reset (on a scratch
    /// space until the first step attaches the real one), exiting on
    /// everything a user-mode host services.
    fn new_core(long: bool) -> X86 {
        let features = if long { FEATURES_64 } else { FEATURES_32 };
        let core = X86::new(Config::X86_64.with_features(features));
        core.attach_space(Arc::new(AddressSpace::new("univdreams-none", 48)));
        core.complete_reset();
        core.set_exit_mask(EXITS);
        // Every `INT n` is the host's: DOS `INT 21h`, Linux `INT 0x80`, …
        core.set_syscall_vectors(VectorSet::ALL);
        core.set_syscall_exit_writes(false);
        let mut x87 = core.x87();
        x87.init();
        core.set_x87(x87);
        core
    }

    /// The segment registers a fresh thread starts with in the current mode.
    fn reset_segments(&mut self) {
        let fs = self.segs[Seg::Fs.index()].base;
        let gs = self.segs[Seg::Gs.index()].base;
        self.segs = match self.mode {
            Mode::Flat32 => {
                let d = flat_seg(FLAT_DS, false, false);
                let mut f = flat_seg(FLAT_FS, false, false);
                f.base = fs;
                let mut g = d;
                g.base = gs;
                [d, flat_seg(FLAT_CS, true, false), d, d, f, g]
            }
            Mode::Long64 => {
                let mut f = SegReg::null();
                f.base = fs;
                let mut g = SegReg::null();
                g.base = gs;
                [
                    SegReg::null(),
                    flat_seg(USER64_CS, true, true),
                    flat_seg(USER64_DS, false, false),
                    SegReg::null(),
                    f,
                    g,
                ]
            }
            Mode::Code16 => self.segs,
        };
        self.sys_dirty = true;
    }

    // ---- instrumentation ----------------------------------------------------

    /// Arm a register-snapshot watchpoint at `eip`. On the next
    /// [`Self::step`] entry at this address, the integer register file is
    /// appended to [`Self::register_snapshots`] (subject to
    /// [`Self::register_snapshots_cap`]).
    pub fn add_register_watchpoint(&mut self, eip: u32) {
        self.register_watchpoints.insert(eip);
    }

    /// Drain the captured snapshots and disarm every watchpoint. Returns
    /// the captures in fire order.
    pub fn clear_register_watchpoints(&mut self) -> Vec<(u32, [u32; 8])> {
        self.register_watchpoints.clear();
        let _ = std::mem::take(&mut self.memory_snapshots);
        std::mem::take(&mut self.register_snapshots)
    }

    /// Drain memory snapshots captured at watchpoint hits.
    pub fn take_memory_snapshots(&mut self) -> Vec<(u32, [(u32, u32); 4])> {
        std::mem::take(&mut self.memory_snapshots)
    }

    /// Drain the snapshot-time probe values (parallel to the register
    /// snapshots) and block dumps.
    pub fn take_snapshot_probes(&mut self) -> (Vec<Vec<Option<u64>>>, Vec<(usize, Vec<u8>)>) {
        (
            std::mem::take(&mut self.snapshot_probe_values),
            std::mem::take(&mut self.snapshot_block_dumps),
        )
    }

    /// Enable per-instruction unique-EIP tracking.
    pub fn enable_visited_eip_tracking(&mut self) {
        self.track_visited_eips = true;
    }

    /// Disable tracking. The accumulated set is preserved.
    pub fn disable_visited_eip_tracking(&mut self) {
        self.track_visited_eips = false;
    }

    /// Drain the accumulated set of visited EIPs.
    pub fn take_visited_eips(&mut self) -> BTreeSet<u32> {
        std::mem::take(&mut self.visited_eips)
    }

    /// Enable the instruction trace ring (capacity = `cap` last-executed
    /// instruction-start EIPs). Set 0 to disable.
    pub fn enable_trace_ring(&mut self, cap: usize) {
        self.trace_ring_cap = cap;
        self.trace_ring.clear();
        if cap > 0 {
            self.trace_ring.reserve(cap);
        }
    }

    /// Override the per-run instruction count limit.
    pub fn set_instr_limit(&mut self, n: u64) {
        self.instr_limit = n;
    }

    // ---- modes and segments -----------------------------------------------

    /// Configure the linear base of the FS segment (the TEB in Win32, the
    /// TLS block in Linux amd64).
    pub fn set_fs_base(&mut self, base: u32) {
        self.segs[Seg::Fs.index()].base = u64::from(base);
        self.sys_dirty = true;
    }

    /// Configure the linear base of the GS segment.
    pub fn set_gs_base(&mut self, base: u32) {
        self.segs[Seg::Gs.index()].base = u64::from(base);
        self.sys_dirty = true;
    }

    /// Enter (or leave) amd64 long mode, on a core with the x86-64 feature
    /// set. The Linux loader sets this for an `EM_X86_64` image.
    pub fn set_long64(&mut self, on: bool) {
        let mode = if on { Mode::Long64 } else { Mode::Flat32 };
        if mode == self.mode {
            return;
        }
        self.core = Self::new_core(on);
        self.space = None;
        self.mode = mode;
        self.reset_segments();
        self.synced = Regs::new();
    }

    /// True iff the CPU is in amd64 long mode.
    #[must_use]
    pub fn is_long64(&self) -> bool {
        self.mode == Mode::Long64
    }

    /// Enable 16-bit segmented (Win16) execution. After this, the
    /// default operand/address size is 16-bit and segment bases are
    /// applied to every access. Called by the NE loader.
    pub fn set_code16(&mut self, on: bool) {
        let mode = if on { Mode::Code16 } else { Mode::Flat32 };
        if mode != self.mode {
            self.mode = mode;
            if !on {
                self.reset_segments();
            }
            self.sys_dirty = true;
            self.tables_dirty = true;
        }
    }

    /// True if the CPU is in 16-bit segmented (Win16) mode.
    #[must_use]
    pub fn is_code16(&self) -> bool {
        self.mode == Mode::Code16
    }

    /// Register a selector → linear-base mapping for a data segment (NE
    /// loader, Win16 heap). A selector previously defined as code stays
    /// code.
    pub fn define_selector(&mut self, selector: u16, base: u32) {
        let code = self.selectors.get(&selector).is_some_and(|&(_, c)| c);
        self.selectors.insert(selector, (base, code));
        self.tables_dirty = true;
    }

    /// Register a selector → linear-base mapping for a code segment.
    pub fn define_code_selector(&mut self, selector: u16, base: u32) {
        self.selectors.insert(selector, (base, true));
        self.tables_dirty = true;
    }

    /// Base for a selector, if defined.
    fn selector_base(&self, selector: u16) -> Option<u32> {
        self.selectors.get(&selector).map(|&(b, _)| b)
    }

    /// Load a segment register with `selector`, from the selector table
    /// (unknown selectors map to base 0).
    pub(crate) fn load_segment(&mut self, which: Seg, selector: u16) {
        let base = self.selector_base(selector).unwrap_or(0);
        let eip = self.regs.eip;
        let old_cs = self.segs[Seg::Cs.index()].base as u32;
        let s = seg_for(self.mode, selector, base, which == Seg::Cs);
        let slot = &mut self.segs[which.index()];
        // In long mode FS / GS keep their MSR bases.
        if self.mode == Mode::Long64 && matches!(which, Seg::Fs | Seg::Gs) {
            slot.selector = selector;
        } else {
            *slot = s;
        }
        if which == Seg::Cs && self.mode == Mode::Code16 {
            // Keep IP: the linear eip moves with the new base.
            let ip = eip.wrapping_sub(old_cs) & 0xFFFF;
            self.regs.eip = base.wrapping_add(ip);
        }
        self.sys_dirty = true;
    }

    /// Selector currently in `which`.
    pub(crate) fn segment_selector(&self, which: Seg) -> u16 {
        self.segs[which.index()].selector
    }

    /// Linear base of segment `which`.
    pub(crate) fn seg_base(&self, which: Seg) -> u32 {
        self.segs[which.index()].base as u32
    }

    /// Set the entry point as a far `CS:IP` pair, resolving the CS base
    /// from the selector table and folding it into the linear `eip`.
    pub fn set_cs_ip(&mut self, cs_selector: u16, ip: u16) {
        self.load_segment(Seg::Cs, cs_selector);
        self.regs.eip = self.seg_base(Seg::Cs).wrapping_add(u32::from(ip));
    }

    /// Set `SS:SP` for the initial 16-bit stack.
    pub fn set_ss_sp(&mut self, ss_selector: u16, sp: u16) {
        self.load_segment(Seg::Ss, ss_selector);
        self.regs.set_esp(u32::from(sp));
    }

    /// Current DS selector (the DGROUP/auto-data segment in Win16).
    #[must_use]
    pub fn ds_selector(&self) -> u16 {
        self.segment_selector(Seg::Ds)
    }

    /// One-line dump of the segment registers + cached bases (debugging).
    #[must_use]
    pub fn seg_state(&self) -> String {
        let s = |w: Seg| (self.segment_selector(w), self.seg_base(w));
        let (cs, ds, es, ss) = (s(Seg::Cs), s(Seg::Ds), s(Seg::Es), s(Seg::Ss));
        format!(
            "cs={:#06x}/{:#x} ds={:#06x}/{:#x} es={:#06x}/{:#x} ss={:#06x}/{:#x}",
            cs.0, cs.1, ds.0, ds.1, es.0, es.1, ss.0, ss.1,
        )
    }

    /// Load segment register `which` (0=ES, 1=CS, 2=SS, 3=DS) with a
    /// selector — the Sreg encoding Win16 API stubs use to hand back
    /// `ES:BX`-style far results. CS reloads also refold `eip`.
    pub fn set_segment_reg(&mut self, which: u8, selector: u16) {
        self.load_segment(seg_from_reg_field(which), selector);
    }

    /// Linear address of a far pointer `selector:offset`, using the
    /// loader-populated selector table.
    #[must_use]
    pub fn far_to_linear(&self, selector: u16, offset: u16) -> u32 {
        self.selector_base(selector)
            .unwrap_or(0)
            .wrapping_add(u32::from(offset))
    }

    // ---- the host's own stack operations -----------------------------------

    fn stack_addr(&self, sp: u32) -> u32 {
        self.seg_base(Seg::Ss).wrapping_add(sp)
    }

    fn sp_mask(&self) -> u32 {
        if self.mode == Mode::Code16 {
            0xFFFF
        } else {
            u32::MAX
        }
    }

    fn dec_sp(&mut self, n: u32) -> u32 {
        let sp = self.regs.esp().wrapping_sub(n) & self.sp_mask();
        let esp = (self.regs.esp() & !self.sp_mask()) | sp;
        self.regs.set_esp(esp);
        sp
    }

    fn inc_sp(&mut self, n: u32) {
        let sp = self.regs.esp().wrapping_add(n) & self.sp_mask();
        let esp = (self.regs.esp() & !self.sp_mask()) | sp;
        self.regs.set_esp(esp);
    }

    /// Read a 16-bit word off the current stack at `SS:(SP + byte_off)`
    /// — the way Win16 FAR PASCAL stubs fetch their arguments.
    ///
    /// # Errors
    /// Propagates a memory fault if the stack slot is unmapped.
    pub fn stack_word(&self, mmu: &Mmu, byte_off: u32) -> Result<u16, Trap> {
        let sp = self.regs.esp().wrapping_add(byte_off) & 0xFFFF;
        mmu.load16(self.stack_addr(sp))
    }

    /// Read a 32-bit dword (e.g. a far pointer or `LONG`) off the stack
    /// at `SS:(SP + byte_off)`.
    ///
    /// # Errors
    /// Propagates a memory fault if the stack slot is unmapped.
    pub fn stack_dword(&self, mmu: &Mmu, byte_off: u32) -> Result<u32, Trap> {
        let lo = self.stack_word(mmu, byte_off)?;
        let hi = self.stack_word(mmu, byte_off + 2)?;
        Ok((u32::from(hi) << 16) | u32::from(lo))
    }

    /// Perform a Win16 FAR PASCAL return from a stub: pop the far
    /// return address (IP then CS), reload CS, and discard
    /// `clean_bytes` of caller-pushed arguments (callee-cleanup).
    ///
    /// # Errors
    /// Propagates a memory fault if the stack is unmapped.
    pub(crate) fn far_return_and_clean(
        &mut self,
        mmu: &mut Mmu,
        clean_bytes: u16,
    ) -> Result<(), Trap> {
        let ip = self.pop16(mmu)?;
        let cs = self.pop16(mmu)?;
        self.load_segment(Seg::Cs, cs);
        self.regs.eip = self.seg_base(Seg::Cs).wrapping_add(u32::from(ip));
        if clean_bytes != 0 {
            self.inc_sp(u32::from(clean_bytes));
        }
        Ok(())
    }

    /// Push a 32-bit value onto the guest stack.
    pub fn push32(&mut self, mmu: &mut Mmu, value: u32) -> Result<(), Trap> {
        let sp = self.dec_sp(4);
        mmu.store32(self.stack_addr(sp), value)
    }

    /// Pop a 32-bit value off the guest stack.
    pub fn pop32(&mut self, mmu: &mut Mmu) -> Result<u32, Trap> {
        let v = mmu.load32(self.stack_addr(self.regs.esp() & self.sp_mask()))?;
        self.inc_sp(4);
        Ok(v)
    }

    /// Push a 16-bit value onto the guest stack. Decrements SP by 2.
    pub fn push16(&mut self, mmu: &mut Mmu, value: u16) -> Result<(), Trap> {
        let sp = self.dec_sp(2);
        mmu.store16(self.stack_addr(sp), value)
    }

    /// Pop a 16-bit value off the guest stack. Increments SP by 2.
    pub fn pop16(&mut self, mmu: &mut Mmu) -> Result<u16, Trap> {
        let v = mmu.load16(self.stack_addr(self.regs.esp() & self.sp_mask()))?;
        self.inc_sp(2);
        Ok(v)
    }

    // ---- x87 ----------------------------------------------------------------

    /// The x87 control word.
    #[must_use]
    pub fn fpu_cw(&self) -> u16 {
        self.core.x87().control
    }

    /// Set the x87 control word.
    pub fn set_fpu_cw(&mut self, cw: u16) {
        let mut x = self.core.x87();
        x.control = cw;
        self.core.set_x87(x);
    }

    /// `ST(i)` as an `f64` (rounded to nearest).
    #[must_use]
    pub fn fpu_st(&self, i: u8) -> f64 {
        let x = self.core.x87();
        let (bits, _) =
            rsemu_float::x87::to_binary::<rsemu_float::B64>(x.raw(i), rsemu_float::Env::X87);
        f64::from_bits(bits)
    }

    /// Pop `ST(0)`, returning it as an `f64`.
    pub fn fpu_pop(&mut self) -> f64 {
        let v = self.fpu_st(0);
        let mut x = self.core.x87();
        x.pop();
        self.core.set_x87(x);
        v
    }

    /// Push `v` onto the x87 stack (`FLD`).
    pub fn fpu_push(&mut self, v: f64) {
        let (f, _) =
            rsemu_float::x87::from_binary::<rsemu_float::B64>(v.to_bits(), rsemu_float::Env::X87);
        let mut x = self.core.x87();
        x.dec_top();
        x.set(0, f);
        self.core.set_x87(x);
    }

    // ---- running --------------------------------------------------------------

    /// Run until the instruction at `eip` is the synthetic return
    /// sentinel (== [`RET_SENTINEL`]) or a trap is raised.
    pub fn run(&mut self, mmu: &mut Mmu) -> Result<(), Trap> {
        loop {
            if self.regs.eip == RET_SENTINEL {
                return Ok(());
            }
            if self.instr_count >= self.instr_limit {
                return Err(Trap::InstructionLimitExceeded {
                    eip: self.regs.eip,
                    count: self.instr_count,
                });
            }
            match self.step(mmu)? {
                StepOk::Continued => continue,
                StepOk::Halted => return Ok(()),
            }
        }
    }

    /// Execute one instruction. Returns [`StepOk::Halted`] when it left
    /// `eip` at [`RET_SENTINEL`] (a `ret` to the sentinel).
    pub fn step(&mut self, mmu: &mut Mmu) -> Result<StepOk, Trap> {
        self.prepare(mmu);
        self.before_instruction(mmu);
        for _ in 0..8 {
            self.push_regs();
            let (_, exit) = self.core.step_to_exit();
            self.pull_regs();
            match self.outcome(exit, mmu) {
                Outcome::Done(r) => {
                    self.instr_count += 1;
                    return r;
                }
                Outcome::Retry => self.prepare(mmu),
            }
        }
        self.instr_count += 1;
        Err(Trap::Exception {
            vector: 0xFF,
            error_code: None,
            eip: self.regs.eip,
        })
    }

    /// Attach the core to `mmu`'s address space and bring its system
    /// registers and descriptor tables up to date.
    fn prepare(&mut self, mmu: &mut Mmu) {
        let space = mmu.space();
        if !self.space.as_ref().is_some_and(|s| Arc::ptr_eq(s, space)) {
            self.core.attach_space(Arc::clone(space));
            self.space = Some(Arc::clone(space));
            self.tables_dirty = true;
            self.sys_dirty = true;
        }
        if self.tables_dirty {
            self.write_tables(mmu);
            self.tables_dirty = false;
        }
        if self.sys_dirty {
            let sys = self.build_sys(mmu);
            self.core.set_sys(sys);
            self.sys_dirty = false;
            self.force_push = true;
        }
    }

    /// Write the selector table into the GDT / LDT.
    fn write_tables(&mut self, mmu: &mut Mmu) {
        if self.mode == Mode::Long64 {
            return;
        }
        if !mmu.is_mapped(DESC_TABLES_BASE) {
            mmu.map(DESC_TABLES_BASE, DESC_TABLES_SIZE, Perm::R | Perm::W);
        }
        let mut put = |selector: u16, s: SegReg| {
            let table = if selector & 4 != 0 {
                LDT_BASE
            } else {
                GDT_BASE
            };
            let at = table + u32::from(selector & !7);
            let _ = mmu.write_initializer(at, &descriptor(s).to_le_bytes());
        };
        if self.mode == Mode::Flat32 {
            put(FLAT_CS, flat_seg(FLAT_CS, true, false));
            put(FLAT_DS, flat_seg(FLAT_DS, false, false));
            let mut fs = flat_seg(FLAT_FS, false, false);
            fs.base = self.segs[Seg::Fs.index()].base;
            put(FLAT_FS, fs);
        }
        for (&sel, &(base, code)) in &self.selectors {
            if sel & !7 != 0 || sel & 4 != 0 {
                put(sel, seg_for(self.mode, sel, base, code));
            }
        }
    }

    /// The system registers for the current mode and segment state.
    fn build_sys(&self, mmu: &mut Mmu) -> Sys {
        let mut sys = self.core.sys();
        let table = TableReg {
            base: u64::from(GDT_BASE),
            limit: TABLE_LIMIT,
        };
        match self.mode {
            Mode::Long64 => {
                sys.cr0 = cr0::PE | cr0::MP | cr0::ET | cr0::NE | cr0::WP | cr0::PG;
                sys.cr4 = cr4::PAE | cr4::OSFXSR | cr4::OSXMMEXCPT;
                sys.efer = efer::SCE | efer::LME | efer::LMA | efer::NXE;
                sys.cr3 = mmu.long_mode_tables();
                sys.ldtr = SegReg::null();
            }
            Mode::Flat32 | Mode::Code16 => {
                sys.cr0 = cr0::PE | cr0::MP | cr0::ET | cr0::NE;
                sys.cr4 = cr4::OSFXSR | cr4::OSXMMEXCPT;
                sys.efer = 0;
                sys.cr3 = 0;
                sys.ldtr = SegReg {
                    selector: 0x50,
                    base: u64::from(LDT_BASE),
                    limit: TABLE_LIMIT,
                    ar: ar::PRESENT | (2 << 8),
                };
            }
        }
        sys.gdtr = table;
        sys.segs = self.segs;
        sys.fs_base = self.segs[Seg::Fs.index()].base;
        sys.gs_base = self.segs[Seg::Gs.index()].base;
        sys
    }

    /// Copy [`Self::regs`] into `r` (a core register file).
    fn push_into(&self, r: &mut rsemu_cpu_x86::Regs) {
        let regs = &self.regs;
        let gp = |i: usize| -> u64 {
            if self.mode == Mode::Long64 {
                regs.gp64[i]
            } else {
                u64::from(regs.gp[i])
            }
        };
        r.rax = gp(0);
        r.rcx = gp(1);
        r.rdx = gp(2);
        r.rbx = gp(3);
        r.rsp = gp(4);
        r.rbp = gp(5);
        r.rsi = gp(6);
        r.rdi = gp(7);
        if self.mode == Mode::Long64 {
            r.r.copy_from_slice(&regs.gp64[8..16]);
        }
        r.rip = match self.mode {
            Mode::Long64 => regs.rip,
            Mode::Flat32 => u64::from(regs.eip),
            Mode::Code16 => u64::from(regs.eip.wrapping_sub(self.seg_base(Seg::Cs)) & 0xFFFF),
        };
        let mut eflags = (r.eflags & !MIRRORED_FLAGS) | (regs.flags.pack() & MIRRORED_FLAGS);
        if self.mode == Mode::Code16 {
            // Win16 programs `cli` / `sti` and `pushf` / `popf` freely, as
            // they could under Windows 3.x.
            eflags |= flags::IOPL;
        }
        r.eflags = eflags | flags::ALWAYS_SET;
        let sel = |w: Seg| self.segs[w.index()].selector;
        r.es = sel(Seg::Es);
        r.cs = sel(Seg::Cs);
        r.ss = sel(Seg::Ss);
        r.ds = sel(Seg::Ds);
        r.fs = sel(Seg::Fs);
        r.gs = sel(Seg::Gs);
    }

    /// Write the register file into the core if the host changed it.
    fn push_regs(&mut self) {
        if self.regs == self.synced && !self.force_push {
            return;
        }
        let mut r = self.core.regs();
        self.push_into(&mut r);
        self.core.set_regs(r);
        self.synced = self.regs.clone();
        self.force_push = false;
    }

    /// Copy the core's register file (and, in 16-bit mode, its segment
    /// registers) into [`Self::regs`].
    fn pull_regs(&mut self) {
        let r = self.core.regs();
        let full = [
            r.rax, r.rcx, r.rdx, r.rbx, r.rsp, r.rbp, r.rsi, r.rdi, r.r[0], r.r[1], r.r[2], r.r[3],
            r.r[4], r.r[5], r.r[6], r.r[7],
        ];
        let sel = |w: Seg| self.segs[w.index()].selector;
        if (
            sel(Seg::Es),
            sel(Seg::Cs),
            sel(Seg::Ss),
            sel(Seg::Ds),
            sel(Seg::Fs),
            sel(Seg::Gs),
        ) != (r.es, r.cs, r.ss, r.ds, r.fs, r.gs)
        {
            // The guest loaded a segment register.
            self.segs = self.core.sys().segs;
        }
        let regs = &mut self.regs;
        regs.gp64 = full;
        for (i, v) in full.iter().take(8).enumerate() {
            regs.gp[i] = *v as u32;
        }
        regs.flags = Flags::unpack(r.eflags);
        match self.mode {
            Mode::Long64 => {
                regs.rip = r.rip;
                regs.eip = r.rip as u32;
            }
            Mode::Flat32 => regs.eip = r.rip as u32,
            Mode::Code16 => {
                regs.eip =
                    (self.segs[Seg::Cs.index()].base as u32).wrapping_add(r.rip as u32 & 0xFFFF);
            }
        }
        self.synced = self.regs.clone();
    }

    /// The bookkeeping done at the start of every instruction: coverage,
    /// the trace ring, visited EIPs and register watchpoints.
    fn before_instruction(&mut self, mmu: &mut Mmu) {
        let entry_eip = self.regs.eip;
        #[cfg(feature = "trace")]
        mmu.trace.set_eip(entry_eip);
        mmu.coverage.record_exec(entry_eip, 1);
        mmu.dbg_eip = entry_eip;
        #[cfg(feature = "trace-exec")]
        if mmu.trace.exec_on && mmu.trace.has_sink() {
            let mut bytes = Vec::with_capacity(8);
            for i in 0..8u32 {
                match mmu.fetch_x8(entry_eip.wrapping_add(i)) {
                    Ok(b) => bytes.push(b),
                    Err(_) => break,
                }
            }
            let mnemonic = match bytes.first() {
                Some(b) => exec_mnemonic_hint(*b),
                None => "<unfetchable>",
            };
            let regs = [
                ("eax", self.regs.get32(Reg32::Eax)),
                ("ecx", self.regs.get32(Reg32::Ecx)),
                ("edx", self.regs.get32(Reg32::Edx)),
                ("ebx", self.regs.get32(Reg32::Ebx)),
                ("esp", self.regs.esp()),
                ("ebp", self.regs.get32(Reg32::Ebp)),
                ("esi", self.regs.get32(Reg32::Esi)),
                ("edi", self.regs.get32(Reg32::Edi)),
            ];
            mmu.trace.ev_exec(entry_eip, &bytes, mnemonic, &regs);
        }
        if self.trace_ring_cap > 0 {
            if self.trace_ring.len() == self.trace_ring_cap {
                self.trace_ring.remove(0);
            }
            self.trace_ring.push(entry_eip);
        }
        if self.track_visited_eips {
            self.visited_eips.insert(entry_eip);
        }
        if !self.register_watchpoints.is_empty()
            && self.register_snapshots.len() < self.register_snapshots_cap
            && self.register_watchpoints.contains(&entry_eip)
        {
            self.snapshot(entry_eip, mmu);
        }
    }

    /// Capture a register-watchpoint snapshot at `entry_eip`.
    fn snapshot(&mut self, entry_eip: u32, mmu: &Mmu) {
        let esp_now = self.regs.esp();
        let ebp_now = self.regs.get32(Reg32::Ebp);
        let snap = [
            self.regs.get32(Reg32::Eax),
            self.regs.get32(Reg32::Ecx),
            self.regs.get32(Reg32::Edx),
            self.regs.get32(Reg32::Ebx),
            esp_now,
            ebp_now,
            self.regs.get32(Reg32::Esi),
            self.regs.get32(Reg32::Edi),
        ];
        self.register_snapshots.push((entry_eip, snap));
        if !self.snapshot_probes.is_empty() {
            let vals = self
                .snapshot_probes
                .iter()
                .map(|(r, off, w)| {
                    let addr = snap[*r as usize].wrapping_add(*off as u32);
                    if *w == 1 {
                        mmu.load8(addr).ok().map(u64::from)
                    } else {
                        mmu.load32(addr).ok().map(u64::from)
                    }
                })
                .collect();
            self.snapshot_probe_values.push(vals);
        }
        if let Some((eip, r, len)) = self.snapshot_block_dump {
            if eip == entry_eip {
                let base = snap[r as usize];
                let bytes: Vec<u8> = (0..len)
                    .map(|k| mmu.load8(base.wrapping_add(k)).unwrap_or(0))
                    .collect();
                self.snapshot_block_dumps
                    .push((self.register_snapshots.len() - 1, bytes));
            }
        }
        let probe_addrs = [
            esp_now,
            esp_now.wrapping_add(4),
            ebp_now.wrapping_add(8),
            ebp_now.wrapping_sub(0x50),
        ];
        let mut mem_snap: [(u32, u32); 4] = [(0, 0); 4];
        for (i, addr) in probe_addrs.iter().enumerate() {
            mem_snap[i] = (*addr, mmu.load32(*addr).unwrap_or(0));
        }
        self.memory_snapshots.push((entry_eip, mem_snap));
    }

    /// The linear address of core program counter `pc`.
    fn linear(&self, pc: u64) -> u32 {
        match self.mode {
            Mode::Code16 => self.seg_base(Seg::Cs).wrapping_add(pc as u32 & 0xFFFF),
            _ => pc as u32,
        }
    }

    /// Up to `n` instruction bytes at linear `eip`, as far as they read.
    fn code_bytes(mmu: &Mmu, eip: u32, n: u32) -> Vec<u8> {
        (0..n)
            .map_while(|i| mmu.load8(eip.wrapping_add(i)).ok())
            .collect()
    }

    /// Turn what the core stopped for into a step result.
    fn outcome(&mut self, exit: Option<rsemu_core::exec::Exit>, mmu: &mut Mmu) -> Outcome {
        let Some(e) = exit else {
            self.last_repair = None;
            return Outcome::Done(Ok(if self.regs.eip == RET_SENTINEL {
                StepOk::Halted
            } else {
                StepOk::Continued
            }));
        };
        let at = self.linear(e.pc);
        let r = match e.reason {
            ExitReason::SYSCALL => {
                let bytes = Self::code_bytes(mmu, at, 4);
                // Skip prefixes to the opcode.
                let i = bytes
                    .iter()
                    .position(|b| !matches!(b, 0x66 | 0x67 | 0xF2 | 0xF3))
                    .unwrap_or(0);
                match (bytes.get(i), bytes.get(i + 1)) {
                    (Some(0xCD), Some(&num)) => Err(Trap::SoftwareInterrupt {
                        num,
                        eip: self.regs.eip,
                    }),
                    // `INTO` with OF set.
                    (Some(0xCE), _) => Err(Trap::SoftwareInterrupt {
                        num: 4,
                        eip: self.regs.eip,
                    }),
                    _ => Err(Trap::Syscall {
                        pc: if self.mode == Mode::Long64 {
                            self.regs.rip
                        } else {
                            u64::from(self.regs.eip)
                        },
                    }),
                }
            }
            ExitReason::BREAKPOINT | ExitReason::HALT => {
                let bytes = Self::code_bytes(mmu, at, 4);
                Err(Trap::PrivilegedOpcode {
                    eip: at,
                    mnemonic: privileged_mnemonic(&bytes).unwrap_or("int3"),
                })
            }
            ExitReason::FAULT => return self.fault(e, at, mmu),
            _ => Err(Trap::Exception {
                vector: 0xFF,
                error_code: None,
                eip: at,
            }),
        };
        Outcome::Done(r)
    }

    /// Map a fault exit onto a [`Trap`], or fix what it was about and retry.
    fn fault(&mut self, e: rsemu_core::exec::Exit, at: u32, mmu: &mut Mmu) -> Outcome {
        let d = FaultDetail::from_detail(e.detail);
        let err = d.error.unwrap_or(0);
        let addr = e.address as u32;
        let present = err & 1 != 0;
        let trap = match d.vector {
            // #DB: a single step the guest asked for with TF; the
            // instruction has completed.
            1 => {
                return Outcome::Done(Ok(if self.regs.eip == RET_SENTINEL {
                    StepOk::Halted
                } else {
                    StepOk::Continued
                }));
            }
            0 => Trap::DivideByZero { eip: at },
            6 => {
                let bytes = Self::code_bytes(mmu, at, 2);
                let opcode = match bytes.as_slice() {
                    [0x0F, b, ..] => 0x0F00 | u32::from(*b),
                    [b, ..] => u32::from(*b),
                    [] => 0,
                };
                Trap::UndefinedOpcode { eip: at, opcode }
            }
            14 => match e.access {
                Access::Write if present && mmu.resolve_write_fault(e.address) => {
                    return Outcome::Retry;
                }
                Access::Write if present => Trap::WriteProtectFault { addr },
                Access::Execute if present => Trap::ExecuteProtectFault { addr },
                Access::Read if present => Trap::ReadProtectFault { addr },
                _ => Trap::MemoryFault { addr },
            },
            10..=13 if err & !3 != 0 && self.mode != Mode::Long64 => {
                // A segment load the descriptor tables did not satisfy.
                let selector = (err & 0xFFFC) as u16;
                if self.repair_selector(selector, at) {
                    return Outcome::Retry;
                }
                Trap::Exception {
                    vector: d.vector,
                    error_code: d.error,
                    eip: at,
                }
            }
            13 => {
                let bytes = Self::code_bytes(mmu, at, 8);
                match privileged_mnemonic(&bytes) {
                    Some(mnemonic) => Trap::PrivilegedOpcode { eip: at, mnemonic },
                    None => Trap::Exception {
                        vector: 13,
                        error_code: d.error,
                        eip: at,
                    },
                }
            }
            v => Trap::Exception {
                vector: v,
                error_code: d.error,
                eip: at,
            },
        };
        Outcome::Done(Err(trap))
    }

    /// A guest segment load faulted on `selector`: define it if the loader
    /// never did (base 0, the old selector-table behaviour), else switch it
    /// between code and data. `false` if that was already tried here.
    fn repair_selector(&mut self, selector: u16, at: u32) -> bool {
        // Match whichever RPL the table holds the selector under.
        let key = self
            .selectors
            .keys()
            .copied()
            .find(|&s| s & !3 == selector)
            .unwrap_or(selector | 3);
        let tries = match self.last_repair {
            Some((a, k, n)) if (a, k) == (at, key) => n,
            _ => 0,
        };
        // Two: define it, then give it the other type.
        if tries >= 2 {
            return false;
        }
        self.last_repair = Some((at, key, tries + 1));
        match self.selectors.get_mut(&key) {
            Some((_, code)) => *code = !*code,
            None => {
                self.selectors.insert(key, (0, false));
            }
        }
        self.tables_dirty = true;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emulator::emulator::regs::Reg16;

    /// Code at `0x1000`, a stack at `0x4000..0x8000`, the sentinel pushed.
    fn flat(code: &[u8]) -> (Cpu, Mmu) {
        let mut mmu = Mmu::new();
        mmu.map(0x1000, 0x1000, Perm::R | Perm::X);
        mmu.map(0x4000, 0x4000, Perm::R | Perm::W);
        mmu.write_initializer(0x1000, code).unwrap();
        let mut cpu = Cpu::new();
        cpu.regs.eip = 0x1000;
        cpu.regs.set_esp(0x7FF0);
        cpu.push32(&mut mmu, RET_SENTINEL).unwrap();
        (cpu, mmu)
    }

    #[test]
    fn runs_to_the_sentinel() {
        // mov eax, 0x1234; add eax, 1; ret
        let (mut cpu, mut mmu) = flat(&[0xB8, 0x34, 0x12, 0, 0, 0x83, 0xC0, 0x01, 0xC3]);
        cpu.run(&mut mmu).unwrap();
        assert_eq!(cpu.regs.get32(Reg32::Eax), 0x1235);
        assert_eq!(cpu.regs.eip, RET_SENTINEL);
        assert_eq!(cpu.instr_count, 3);
    }

    #[test]
    fn host_register_writes_reach_the_guest() {
        // add eax, ebx; ret
        let (mut cpu, mut mmu) = flat(&[0x01, 0xD8, 0xC3]);
        cpu.regs.set32(Reg32::Eax, 40);
        cpu.regs.set32(Reg32::Ebx, 2);
        cpu.run(&mut mmu).unwrap();
        assert_eq!(cpu.regs.get32(Reg32::Eax), 42);
    }

    #[test]
    fn software_interrupt_reports_the_vector_past_the_instruction() {
        let (mut cpu, mut mmu) = flat(&[0xCD, 0x21, 0xC3]);
        match cpu.step(&mut mmu) {
            Err(Trap::SoftwareInterrupt { num: 0x21, eip }) => assert_eq!(eip, 0x1002),
            other => panic!("expected INT 21h, got {other:?}"),
        }
        assert_eq!(cpu.regs.eip, 0x1002);
    }

    #[test]
    fn unmapped_and_read_only_accesses_fault() {
        // mov eax, [0x9000]
        let (mut cpu, mut mmu) = flat(&[0xA1, 0x00, 0x90, 0, 0]);
        assert_eq!(cpu.step(&mut mmu), Err(Trap::MemoryFault { addr: 0x9000 }));
        assert_eq!(
            cpu.regs.eip, 0x1000,
            "a fault leaves eip at the instruction"
        );
        // mov [0x1800], eax — the code page is not writable.
        let (mut cpu, mut mmu) = flat(&[0xA3, 0x00, 0x18, 0, 0]);
        assert_eq!(
            cpu.step(&mut mmu),
            Err(Trap::WriteProtectFault { addr: 0x1800 })
        );
    }

    #[test]
    fn hlt_traps_as_privileged() {
        let (mut cpu, mut mmu) = flat(&[0xF4]);
        match cpu.step(&mut mmu) {
            Err(Trap::PrivilegedOpcode {
                mnemonic: "hlt", ..
            }) => {}
            other => panic!("expected a privileged hlt, got {other:?}"),
        }
    }

    #[test]
    fn cpuid_reports_mmx_without_sse() {
        // xor eax, eax; inc eax; cpuid; ret
        let (mut cpu, mut mmu) = flat(&[0x31, 0xC0, 0x40, 0x0F, 0xA2, 0xC3]);
        cpu.run(&mut mmu).unwrap();
        let edx = cpu.regs.get32(Reg32::Edx);
        assert_ne!(edx & (1 << 23), 0, "MMX");
        assert_eq!(edx & (1 << 25), 0, "no SSE");
        assert_ne!(edx & (1 << 15), 0, "CMOV");
    }

    #[test]
    fn x87_stack_round_trips_through_the_host() {
        // fld1; fadd st0, st0; ret — then the host reads 2.0 back.
        let (mut cpu, mut mmu) = flat(&[0xD9, 0xE8, 0xD8, 0xC0, 0xC3]);
        cpu.run(&mut mmu).unwrap();
        assert_eq!(cpu.fpu_st(0), 2.0);
        assert_eq!(cpu.fpu_pop(), 2.0);
        cpu.fpu_push(0.5);
        assert_eq!(cpu.fpu_st(0), 0.5);
        assert_eq!(cpu.fpu_cw(), 0x037F);
    }

    #[test]
    fn win16_far_return_through_the_sentinel_selector() {
        const CODE: u16 = (1 << 3) | 7;
        const STACK: u16 = (2 << 3) | 7;
        const SENTINEL: u16 = 0xFFFB;
        let mut mmu = Mmu::new();
        mmu.map(0x10_0000, 0x1_0000, Perm::R | Perm::W | Perm::X);
        mmu.map(0x11_0000, 0x1_0000, Perm::R | Perm::W);
        // mov ax, 0x1234; mov ds, cx; retf
        mmu.write_initializer(0x10_0100, &[0xB8, 0x34, 0x12, 0x8E, 0xD9, 0xCB])
            .unwrap();
        let mut cpu = Cpu::new();
        cpu.set_code16(true);
        cpu.define_code_selector(CODE, 0x10_0000);
        cpu.define_selector(STACK, 0x11_0000);
        cpu.define_code_selector(SENTINEL, RET_SENTINEL);
        cpu.set_ss_sp(STACK, 0xFFF0);
        cpu.push16(&mut mmu, SENTINEL).unwrap();
        cpu.push16(&mut mmu, 0).unwrap();
        cpu.set_cs_ip(CODE, 0x100);
        cpu.regs.set16(Reg16::Cx, STACK);
        assert_eq!(cpu.regs.eip, 0x10_0100, "eip is linear in 16-bit mode");
        cpu.run(&mut mmu).unwrap();
        assert_eq!(cpu.regs.get16(Reg16::Ax), 0x1234);
        assert_eq!(cpu.ds_selector(), STACK);
        assert_eq!(cpu.seg_base(Seg::Ds), 0x11_0000);
    }

    #[test]
    fn forked_memory_is_copy_on_write_for_guest_stores() {
        // mov dword [0x4000], 7; ret
        let (mut cpu, mut mmu) = flat(&[0xC7, 0x05, 0x00, 0x40, 0, 0, 7, 0, 0, 0, 0xC3]);
        mmu.store32(0x4000, 1).unwrap();
        let mut child = mmu.fork_copy();
        let mut child_cpu = cpu.clone();
        child_cpu.run(&mut child).unwrap();
        assert_eq!(child.load32(0x4000).unwrap(), 7);
        assert_eq!(mmu.load32(0x4000).unwrap(), 1, "the parent keeps its page");
        cpu.run(&mut mmu).unwrap();
        assert_eq!(mmu.load32(0x4000).unwrap(), 7);
    }
}
