//! Guest memory: a flat 4 GiB virtual address space with sparse 4 KiB
//! pages and per-page R / W / X permission bits.
//!
//! The bytes live in an rsemu level-3 address space
//! ([`rsemu_usermode::UserMemory`]), which is also what the CPU cores
//! execute against: a guest load, store or instruction fetch goes straight
//! to it, and the address space itself refuses a store to a page without
//! `W` or a fetch from a page without `X`. This type is the host's view of
//! the same memory — the accessors the Win16 / Win32 / Linux layers use on
//! the guest's behalf — with the permission checks, the coverage map and
//! the watchpoints those layers rely on.
//!
//! Permissions are kept twice on purpose: once in the address space, where
//! the cores see them, and once in a per-page shadow here, so a host access
//! (a stub reading a C string byte by byte) is checked without taking the
//! address space's mapping lock. Every change goes through [`Mmu`], so the
//! two cannot drift.
//!
//! Above the 4 GiB a guest can name, the space also holds the x86-64 page
//! tables the long-mode core walks; the
//! 32-bit accessors here cannot reach them.

use std::sync::Arc;

use rsemu_core::error::BusError;
use rsemu_core::space::{AddressSpace, MemAttrs};
use rsemu_core::value::Width;
use rsemu_usermode::{Prot, UserMemory};

use super::Trap;

/// 4 KiB pages — same as the host x86, by design.
pub const PAGE_SIZE: usize = 0x1000;

/// 32-bit address space → 2^20 pages.
pub const NUM_PAGES: usize = 1 << 20;

/// Mask for the page-offset bits.
pub const PAGE_MASK: u32 = (PAGE_SIZE as u32) - 1;

/// Bit shift for converting an address into a page index.
pub const PAGE_SHIFT: u32 = 12;

/// Default cap on a watchpoint log — a long decode can issue millions
/// of stores; past this the trace stops growing and counts drops.
pub const DEFAULT_WATCH_LIMIT: usize = 1_000_000;

/// Width of the underlying address space. 48 bits leaves room above the
/// guest's 4 GiB for the long-mode page tables.
const SPACE_BITS: u32 = 48;

/// Where the x86-64 identity page tables live: above anything a 32-bit
/// address (and so any [`Mmu`] accessor) can name.
const LONG_MODE_TABLES: u64 = 0x8000_0000_0000;

/// The window reserved for the x86 descriptor tables (GDT, LDT) the
/// protected-mode core reads segment descriptors from. It is guest memory —
/// in 32-bit protected mode a descriptor table has a 32-bit base — so it is
/// mapped like any other range, but [`Mmu::regions`] leaves it out.
pub(crate) const DESC_TABLES_BASE: u32 = 0xFFF0_0000;
/// Size of [`DESC_TABLES_BASE`]'s window: a 64 KiB GDT and a 64 KiB LDT.
pub(crate) const DESC_TABLES_SIZE: u32 = 0x2_0000;

/// Per-page permission bits.
///
/// A page may be flagged readable, writable, executable, or any
/// combination thereof. The PE loader assigns these per-section.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Perm(u8);

impl Perm {
    /// Page may be read.
    pub const R: Perm = Perm(1 << 0);
    /// Page may be written.
    pub const W: Perm = Perm(1 << 1);
    /// Page may be fetched-from for instruction execution.
    pub const X: Perm = Perm(1 << 2);

    /// Combine two permission sets (set-union of bits).
    pub const fn or(self, other: Perm) -> Perm {
        Perm(self.0 | other.0)
    }

    /// Construct from raw bits (R=1, W=2, X=4).
    pub const fn from_bits(bits: u8) -> Perm {
        Perm(bits & 0b111)
    }

    /// Raw bit pattern for tests / debug printing.
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Does this set contain `other`'s bits in full?
    pub const fn contains(self, other: Perm) -> bool {
        (self.0 & other.0) == other.0
    }

    /// The same bits as rsemu's `Perms` (R=1, W=2, X=4).
    const fn to_prot(self) -> Prot {
        rsemu_core::space::Perms(self.0)
    }
}

impl core::ops::BitOr for Perm {
    type Output = Perm;
    fn bitor(self, rhs: Perm) -> Perm {
        self.or(rhs)
    }
}

/// Shadow byte for a mapped page: bit 7 set, permission bits in 0..3.
const MAPPED: u8 = 0x80;

/// The emulator's memory.
pub struct Mmu {
    mem: Arc<UserMemory>,
    /// One byte per 4 KiB page of the 32-bit space: 0 for unmapped, else
    /// [`MAPPED`] | the [`Perm`] bits.
    shadow: Box<[u8]>,
    /// Reverse-engineering trace surface (gated on the `trace`
    /// Cargo feature). When the feature is on but no sink is
    /// configured, watchpoint scanning still happens but emits
    /// drop. See [`crate::emulator::trace::TraceState`] +
    /// `docs/winmf/winmf-emulator.md` §"Trace mode".
    #[cfg(feature = "trace")]
    pub trace: crate::emulator::trace::TraceState,
    /// Execution + write coverage map. The CPU records every executed
    /// instruction address here, and every store made through this type.
    /// Decompiler-side analysis reads this to detect unaligned code,
    /// packers, and self-modifying regions. See
    /// [`crate::emulator::coverage::CoverageMap`] for the contract.
    ///
    /// The guest's own stores are not yet visible to it: the CPU cores
    /// have no store observer (rsemu/rsemu#326).
    pub coverage: crate::emulator::coverage::CoverageMap,
    /// Debugging aid: the EIP of the instruction currently executing,
    /// set by the CPU so memory watchpoints can report the
    /// faulting instruction. Not load-bearing.
    pub dbg_eip: u32,
    /// Active memory watchpoints as `[start, end)` guest ranges. Empty
    /// by default (zero overhead on the store path); when non-empty,
    /// every store overlapping a range appends a [`WatchEvent`]
    /// to `watch_log`. Set via [`Mmu::add_watch`].
    watches: Vec<(u32, u32)>,
    /// Ordered write-trace of stores that hit a watchpoint.
    watch_log: Vec<WatchEvent>,
    /// Cap on `watch_log` length; further hits bump `watch_dropped`
    /// instead of growing unbounded on a long decode.
    watch_limit: usize,
    /// Monotonic ordinal assigned to every watched store (1-based),
    /// independent of the cap, so the trace shows true write order.
    watch_seq: u64,
    /// Count of watched stores dropped after `watch_limit` was reached.
    watch_dropped: u64,
    /// The CR3 of the long-mode page tables, once built.
    long_mode_cr3: Option<u64>,
}

/// One guest store that landed in a watched region — the raw material
/// for a byte-exact behavioral trace of the real codec: which
/// instruction wrote which value where, in order.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct WatchEvent {
    /// 1-based ordinal among all watched stores this run.
    pub seq: u64,
    /// Guest address written.
    pub addr: u32,
    /// Store width in bytes (1/2/4/8).
    pub width: u8,
    /// Value written (little-endian, zero-extended to 64 bits).
    pub value: u64,
    /// EIP of the instruction that performed the store.
    pub eip: u32,
}

impl Default for Mmu {
    fn default() -> Self {
        Self::new()
    }
}

/// Page-aligned `[start, end)` covering `addr..addr+size`, clipped to 4 GiB.
fn page_span(addr: u32, size: u32) -> (u64, u64) {
    let start = u64::from(addr) & !(PAGE_SIZE as u64 - 1);
    let end = (u64::from(addr) + u64::from(size))
        .div_ceil(PAGE_SIZE as u64)
        .saturating_mul(PAGE_SIZE as u64)
        .min(1 << 32);
    (start, end)
}

impl Mmu {
    /// Create an empty 4 GiB address space. No pages are mapped.
    pub fn new() -> Self {
        Self::with_memory(Arc::new(UserMemory::new(SPACE_BITS)), vec![0; NUM_PAGES])
    }

    fn with_memory(mem: Arc<UserMemory>, shadow: Vec<u8>) -> Self {
        Mmu {
            mem,
            shadow: shadow.into_boxed_slice(),
            #[cfg(feature = "trace")]
            trace: crate::emulator::trace::TraceState::new(),
            coverage: crate::emulator::coverage::CoverageMap::default(),
            dbg_eip: 0,
            watches: Vec::new(),
            watch_log: Vec::new(),
            watch_limit: DEFAULT_WATCH_LIMIT,
            watch_seq: 0,
            watch_dropped: 0,
            long_mode_cr3: None,
        }
    }

    /// An independent copy of the address space (for `fork`). The bytes are
    /// shared copy-on-write until either side writes them. Trace / coverage
    /// start clean in the copy; watchpoint configuration carries over with
    /// an empty log.
    ///
    /// # Panics
    /// If the copy cannot be built, which in practice means allocation.
    #[must_use]
    pub fn fork_copy(&self) -> Mmu {
        let mem = self.mem.duplicate().expect("duplicate guest memory");
        let mut copy = Self::with_memory(mem, self.shadow.to_vec());
        copy.dbg_eip = self.dbg_eip;
        copy.watches = self.watches.clone();
        copy.watch_limit = self.watch_limit;
        copy.long_mode_cr3 = self.long_mode_cr3;
        copy
    }

    /// The rsemu address space the CPU cores attach to.
    pub(crate) fn space(&self) -> &Arc<AddressSpace> {
        self.mem.space()
    }

    /// Make a store the address space refused for copy-on-write sharing
    /// possible again. `true` if it was such a fault and the access may be
    /// reissued.
    pub(crate) fn resolve_write_fault(&self, addr: u64) -> bool {
        self.mem.resolve_write_fault(addr).unwrap_or(false)
    }

    /// The `CR3` of an identity map of the low 4 GiB for an x86-64 core,
    /// building the tables on first use. Each 1 GiB page is user-writable;
    /// the address space's own per-range permissions still apply.
    pub(crate) fn long_mode_tables(&mut self) -> u64 {
        if let Some(cr3) = self.long_mode_cr3 {
            return cr3;
        }
        const LINK: u64 = 0b111; // present | writable | user
        const PS: u64 = 1 << 7; // a 1 GiB page in a PDPT entry
        let page = PAGE_SIZE as u64;
        let pdpt = LONG_MODE_TABLES + page;
        let mut bytes = vec![0u8; 2 * PAGE_SIZE];
        bytes[..8].copy_from_slice(&(pdpt | LINK).to_le_bytes());
        for gib in 0..4u64 {
            let at = PAGE_SIZE + (gib as usize) * 8;
            bytes[at..at + 8].copy_from_slice(&((gib << 30) | LINK | PS).to_le_bytes());
        }
        self.mem
            .map_at(LONG_MODE_TABLES, 2 * page, Prot::RW, "[x86-64 page tables]")
            .expect("the page-table window is free");
        self.mem
            .init_bytes(LONG_MODE_TABLES, &bytes)
            .expect("the page tables were just mapped");
        self.long_mode_cr3 = Some(LONG_MODE_TABLES);
        LONG_MODE_TABLES
    }

    // ---- watchpoints ------------------------------------------------------

    /// Arm a store watchpoint on `[start, start+len)`. Every subsequent
    /// store overlapping it is appended to the watch log (see
    /// [`Mmu::watch_log`]). Repeatable; a zero-length range is ignored.
    ///
    /// Only stores made through this type are seen for now: the CPU cores
    /// do not report the guest's own stores (rsemu/rsemu#326).
    pub fn add_watch(&mut self, start: u32, len: u32) {
        if len != 0 {
            self.watches.push((start, start.wrapping_add(len)));
        }
    }

    /// Cap the watch log at `limit` events (further hits are counted,
    /// not stored).
    pub fn set_watch_limit(&mut self, limit: usize) {
        self.watch_limit = limit;
    }

    /// True if any watchpoint is armed.
    #[must_use]
    pub fn has_watches(&self) -> bool {
        !self.watches.is_empty()
    }

    /// The ordered write-trace collected so far.
    #[must_use]
    pub fn watch_log(&self) -> &[WatchEvent] {
        &self.watch_log
    }

    /// Number of watched stores dropped after the cap was hit.
    #[must_use]
    pub fn watch_dropped(&self) -> u64 {
        self.watch_dropped
    }

    /// Disarm all watchpoints and clear the log.
    pub fn clear_watches(&mut self) {
        self.watches.clear();
        self.watch_log.clear();
        self.watch_seq = 0;
        self.watch_dropped = 0;
    }

    /// Record a store that overlaps a watchpoint. Cheap no-op when no
    /// watchpoint is armed (the common case): a single `is_empty` test.
    #[inline]
    fn note_watch(&mut self, addr: u32, width: u8, value: u64) {
        if self.watches.is_empty() {
            return;
        }
        let end = addr.wrapping_add(u32::from(width));
        let hit = self.watches.iter().any(|&(s, e)| addr < e && s < end);
        if !hit {
            return;
        }
        self.watch_seq += 1;
        if self.watch_log.len() < self.watch_limit {
            self.watch_log.push(WatchEvent {
                seq: self.watch_seq,
                addr,
                width,
                value,
                eip: self.dbg_eip,
            });
        } else {
            self.watch_dropped += 1;
        }
    }

    // ---- the map ------------------------------------------------------------

    fn set_shadow(&mut self, start: u64, end: u64, value: u8) {
        let (a, b) = ((start >> PAGE_SHIFT) as usize, (end >> PAGE_SHIFT) as usize);
        self.shadow[a..b].fill(value);
    }

    /// Map a contiguous range of pages with the given permissions.
    /// `addr` and `size` are rounded down/up to page boundaries.
    /// Existing pages in the range have their bytes preserved but
    /// their permissions overwritten — a deliberate match for the
    /// PE loader, which may set initial bytes via [`Self::write`]
    /// and then re-permission with `R+X` for code or `R+W` for
    /// data.
    ///
    /// # Panics
    /// If the address space refuses the change (out of memory).
    pub fn map(&mut self, addr: u32, size: u32, perm: Perm) {
        if size == 0 {
            return;
        }
        let (start, end) = page_span(addr, size);
        let prot = perm.to_prot();
        // Walk the range in runs of mapped / unmapped pages: re-permission
        // the mapped runs (keeping their bytes), create the unmapped ones.
        let mut p = start;
        while p < end {
            let mapped = self.shadow[(p >> PAGE_SHIFT) as usize] != 0;
            let mut q = p + PAGE_SIZE as u64;
            while q < end && (self.shadow[(q >> PAGE_SHIFT) as usize] != 0) == mapped {
                q += PAGE_SIZE as u64;
            }
            let res = if mapped {
                self.mem.protect(p, q - p, prot)
            } else {
                self.mem.map_at(p, q - p, prot, "anon")
            };
            res.expect("guest memory map");
            p = q;
        }
        self.set_shadow(start, end, MAPPED | perm.bits());
    }

    /// Like [`map`](Self::map) but **replaces** the pages with fresh zeroed
    /// ones — the semantics of an anonymous (`MAP_ANONYMOUS`) mapping, which the
    /// kernel always backs with zero pages even when it overlays a region that
    /// was previously file-backed (e.g. the dynamic linker zeroing a `.bss`
    /// tail it first mapped from the file).
    ///
    /// # Panics
    /// If the address space refuses the change (out of memory).
    pub fn map_zeroed(&mut self, addr: u32, size: u32, perm: Perm) {
        if size == 0 {
            return;
        }
        let (start, end) = page_span(addr, size);
        self.mem
            .map_at(start, end - start, perm.to_prot(), "anon")
            .expect("guest memory map");
        self.set_shadow(start, end, MAPPED | perm.bits());
    }

    /// True iff the page containing `addr` is mapped.
    pub fn is_mapped(&self, addr: u32) -> bool {
        self.shadow[(addr >> PAGE_SHIFT) as usize] != 0
    }

    /// True iff every page touched by `[addr, addr+size)` is
    /// currently unmapped. The VFS-DLL fallback loader uses
    /// this to decide whether the PE's preferred image base is
    /// free or whether the dep needs to be rebased.
    #[must_use]
    pub fn region_is_unmapped(&self, addr: u32, size: u32) -> bool {
        if size == 0 {
            return true;
        }
        let first = addr >> PAGE_SHIFT;
        let last = addr.wrapping_add(size - 1) >> PAGE_SHIFT;
        (first..=last).all(|p| self.shadow[p as usize] == 0)
    }

    /// Permissions on the page containing `addr`, or `None` if
    /// unmapped.
    pub fn perm_at(&self, addr: u32) -> Option<Perm> {
        match self.shadow[(addr >> PAGE_SHIFT) as usize] {
            0 => None,
            s => Some(Perm::from_bits(s)),
        }
    }

    /// Force-set the permission bits on the page containing
    /// `addr`. Panics if unmapped — callers should map first.
    pub fn set_perm(&mut self, addr: u32, perm: Perm) {
        assert!(
            self.is_mapped(addr),
            "mmu::set_perm on unmapped page {addr:#010x}"
        );
        let page = u64::from(addr & !PAGE_MASK);
        self.mem
            .protect(page, PAGE_SIZE as u64, perm.to_prot())
            .expect("guest memory protect");
        self.shadow[(addr >> PAGE_SHIFT) as usize] = MAPPED | perm.bits();
    }

    /// Coalesce contiguous mapped pages of equal permission into ascending
    /// `(start, end_exclusive, perm)` ranges. The end is a `u64` so the final
    /// region at the top of the address space doesn't wrap. Used to render
    /// `/proc/self/maps`. The descriptor-table window the CPU uses is left
    /// out.
    #[must_use]
    pub fn regions(&self) -> Vec<(u32, u64, Perm)> {
        let reserved = (DESC_TABLES_BASE >> PAGE_SHIFT) as usize
            ..((DESC_TABLES_BASE + DESC_TABLES_SIZE) >> PAGE_SHIFT) as usize;
        let mut out = Vec::new();
        let mut cur: Option<(u32, u8)> = None;
        for (i, &s) in self.shadow.iter().enumerate() {
            let s = if reserved.contains(&i) { 0 } else { s };
            let addr = (i as u64) << PAGE_SHIFT;
            match (cur, s) {
                (Some((_, perm)), here) if here == perm => {} // extend run
                (Some((start, perm)), here) => {
                    out.push((start, addr, Perm::from_bits(perm)));
                    cur = (here != 0).then_some((addr as u32, here));
                }
                (None, 0) => {}
                (None, here) => cur = Some((addr as u32, here)),
            }
        }
        if let Some((start, perm)) = cur {
            out.push((
                start,
                (NUM_PAGES as u64) << PAGE_SHIFT,
                Perm::from_bits(perm),
            ));
        }
        out
    }

    /// Unmap a contiguous range of pages — the inverse of
    /// [`Self::map`]. `addr` and `size` are rounded down/up to
    /// page boundaries. Pages not currently mapped are silently
    /// skipped. Used by `kernel32!VirtualFree`.
    ///
    /// # Panics
    /// If the address space refuses the change.
    pub fn unmap(&mut self, addr: u32, size: u32) {
        if size == 0 {
            return;
        }
        let (start, end) = page_span(addr, size);
        self.mem
            .unmap(start, end - start)
            .expect("guest memory unmap");
        self.set_shadow(start, end, 0);
    }

    /// Locate a contiguous range of `size` bytes (page-aligned)
    /// of unmapped pages within `[lo, hi)`. Used by
    /// `kernel32!VirtualAlloc` when the caller passes
    /// `lpAddress = NULL`.
    pub fn find_free_range(&self, lo: u32, hi: u32, size: u32) -> Option<u32> {
        if size == 0 {
            return Some(lo);
        }
        let need = u64::from(size).div_ceil(PAGE_SIZE as u64) as usize;
        let (lo_page, hi_page) = ((lo >> PAGE_SHIFT) as usize, (hi >> PAGE_SHIFT) as usize);
        let mut p = lo_page;
        while p + need <= hi_page {
            match self.shadow[p..p + need].iter().rposition(|&s| s != 0) {
                None => return Some((p as u32) << PAGE_SHIFT),
                Some(busy) => p += busy + 1,
            }
        }
        None
    }

    // ---- access on the guest's behalf -----------------------------------------

    /// Check that every page `[addr, addr+len)` touches is mapped and grants
    /// `need`, reporting the first offending byte the way a byte-by-byte
    /// access would.
    fn check(&self, addr: u32, len: u32, need: Perm) -> Result<(), Trap> {
        let mut a = addr;
        let end = u64::from(addr) + u64::from(len.max(1));
        loop {
            let s = self.shadow[(a >> PAGE_SHIFT) as usize];
            if s == 0 {
                return Err(Trap::MemoryFault { addr: a });
            }
            if !Perm::from_bits(s).contains(need) {
                return Err(if need == Perm::W {
                    Trap::WriteProtectFault { addr: a }
                } else if need == Perm::X {
                    Trap::ExecuteProtectFault { addr: a }
                } else {
                    Trap::ReadProtectFault { addr: a }
                });
            }
            let next = (u64::from(a) | u64::from(PAGE_MASK)) + 1;
            if next >= end {
                return Ok(());
            }
            a = next as u32;
        }
    }

    /// Read bytes the checks have already allowed.
    fn raw_read(&self, addr: u32, dst: &mut [u8]) -> Result<(), Trap> {
        self.space()
            .read_bytes(u64::from(addr), dst, MemAttrs::DEFAULT)
            .map_err(|_| Trap::MemoryFault { addr })
    }

    /// Read one little-endian value the checks have already allowed.
    fn raw_load(&self, addr: u32, width: Width) -> Result<u64, Trap> {
        let bytes = width.bytes() as u32;
        if (addr & PAGE_MASK) + bytes <= PAGE_SIZE as u32 {
            return self
                .space()
                .read(u64::from(addr), width, MemAttrs::DEFAULT)
                .map_err(|_| Trap::MemoryFault { addr });
        }
        let mut buf = [0u8; 8];
        self.raw_read(addr, &mut buf[..bytes as usize])?;
        Ok(u64::from_le_bytes(buf))
    }

    /// Write bytes the checks have already allowed, breaking copy-on-write
    /// sharing if the address space asks for it.
    fn raw_write(&mut self, addr: u32, src: &[u8]) -> Result<(), Trap> {
        let space = Arc::clone(self.space());
        for _ in 0..2 {
            match space.write_bytes(u64::from(addr), src, MemAttrs::DEFAULT) {
                Ok(()) => return Ok(()),
                Err(BusError::Protected) => {
                    // Copy-on-write: break every shared range the write
                    // touches, then reissue it.
                    let end = u64::from(addr) + src.len() as u64;
                    let mut p = u64::from(addr) & !(PAGE_SIZE as u64 - 1);
                    while p < end {
                        self.resolve_write_fault(p.max(u64::from(addr)));
                        p += PAGE_SIZE as u64;
                    }
                }
                Err(_) => break,
            }
        }
        Err(Trap::WriteProtectFault { addr })
    }

    /// Write a byte slice into emulator memory. Pages along the
    /// way must be mapped and writable; permission is checked
    /// per-page. Returns [`Trap::WriteProtectFault`] /
    /// [`Trap::MemoryFault`] on failure.
    pub fn write(&mut self, addr: u32, data: &[u8]) -> Result<(), Trap> {
        if data.is_empty() {
            return Ok(());
        }
        self.check(addr, data.len() as u32, Perm::W)?;
        self.raw_write(addr, data)?;
        self.coverage.record_write(addr, data.len() as u32);
        if !self.watches.is_empty() {
            for (i, b) in data.iter().enumerate() {
                self.note_watch(addr.wrapping_add(i as u32), 1, u64::from(*b));
            }
        }
        Ok(())
    }

    /// Read `len` bytes out of emulator memory into a fresh
    /// `Vec<u8>`. Pages must be readable.
    pub fn read(&self, addr: u32, len: usize) -> Result<Vec<u8>, Trap> {
        let mut out = vec![0u8; len];
        if len != 0 {
            self.check(addr, len as u32, Perm::R)?;
            self.raw_read(addr, &mut out)?;
        }
        Ok(out)
    }

    /// Allow the writer to bypass the per-page W permission check
    /// — used by the PE loader when populating section bytes
    /// before final permissions are stamped on.
    pub fn write_initializer(&mut self, addr: u32, data: &[u8]) -> Result<(), Trap> {
        if data.is_empty() {
            return Ok(());
        }
        // Existence is still required.
        self.check(addr, data.len() as u32, Perm::from_bits(0))?;
        // One range at a time: the address space writes behind a mapping's
        // permission only within that mapping.
        let mut off = 0usize;
        while off < data.len() {
            let a = u64::from(addr) + off as u64;
            let m = self
                .mem
                .mapping_at(a)
                .ok_or(Trap::MemoryFault { addr: a as u32 })?;
            let take = ((m.base + m.len - a) as usize).min(data.len() - off);
            self.mem
                .init_bytes(a, &data[off..off + take])
                .map_err(|_| Trap::MemoryFault { addr: a as u32 })?;
            off += take;
        }
        Ok(())
    }

    /// Fetch a byte for instruction decoding. Requires `X`.
    pub fn fetch_x8(&self, addr: u32) -> Result<u8, Trap> {
        self.check(addr, 1, Perm::X)?;
        Ok(self.raw_load(addr, Width::U8)? as u8)
    }

    /// Read a byte from emulator memory.
    pub fn load8(&self, addr: u32) -> Result<u8, Trap> {
        self.load(addr, Width::U8).map(|v| v as u8)
    }

    /// Read a 16-bit little-endian word from emulator memory.
    pub fn load16(&self, addr: u32) -> Result<u16, Trap> {
        self.load(addr, Width::U16).map(|v| v as u16)
    }

    /// Read a 32-bit little-endian dword.
    pub fn load32(&self, addr: u32) -> Result<u32, Trap> {
        self.load(addr, Width::U32).map(|v| v as u32)
    }

    /// Read a 64-bit little-endian qword.
    pub fn load64(&self, addr: u32) -> Result<u64, Trap> {
        self.load(addr, Width::U64)
    }

    fn load(&self, addr: u32, width: Width) -> Result<u64, Trap> {
        self.check(addr, width.bytes() as u32, Perm::R)?;
        let v = self.raw_load(addr, width)?;
        #[cfg(feature = "trace")]
        self.maybe_emit_read(addr, width.bytes() as u32, v);
        Ok(v)
    }

    /// Store a byte. Requires `W` permission.
    pub fn store8(&mut self, addr: u32, value: u8) -> Result<(), Trap> {
        self.store(addr, 1, u64::from(value))
    }

    /// Store a 16-bit little-endian word.
    pub fn store16(&mut self, addr: u32, value: u16) -> Result<(), Trap> {
        self.store(addr, 2, u64::from(value))
    }

    /// Store a 32-bit little-endian dword.
    pub fn store32(&mut self, addr: u32, value: u32) -> Result<(), Trap> {
        self.store(addr, 4, u64::from(value))
    }

    /// Store a 64-bit little-endian qword.
    pub fn store64(&mut self, addr: u32, value: u64) -> Result<(), Trap> {
        self.store(addr, 8, value)
    }

    fn store(&mut self, addr: u32, width: u8, value: u64) -> Result<(), Trap> {
        self.check(addr, u32::from(width), Perm::W)?;
        self.raw_write(addr, &value.to_le_bytes()[..usize::from(width)])?;
        self.coverage.record_write(addr, u32::from(width));
        self.note_watch(addr, width, value);
        #[cfg(feature = "trace")]
        self.maybe_emit_write(addr, u32::from(width), value);
        Ok(())
    }

    /// Trace-feature-gated probe: emit a `mem_read` event if any
    /// active watchpoint covers `[addr, addr+size)` in read mode.
    /// Takes `&self` via the [`crate::emulator::trace::TraceState`]'s
    /// `RefCell<sink>` interior mutability.
    #[cfg(feature = "trace")]
    fn maybe_emit_read(&self, addr: u32, size: u32, value: u64) {
        if self.trace.matched_for_read(addr, size).is_some() {
            self.trace
                .ev_mem_read(addr, size, value, self.trace.last_eip);
        }
    }

    /// Trace-feature-gated probe: emit a `mem_write` event if any
    /// active watchpoint covers `[addr, addr+size)` in write mode.
    #[cfg(feature = "trace")]
    fn maybe_emit_write(&self, addr: u32, size: u32, value: u64) {
        if self.trace.matched_for_write(addr, size).is_some() {
            self.trace
                .ev_mem_write(addr, size, value, self.trace.last_eip);
        }
    }
}

impl core::fmt::Debug for Mmu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mapped = self.shadow.iter().filter(|&&s| s != 0).count();
        f.debug_struct("Mmu")
            .field("mapped_pages", &mapped)
            .finish()
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perm_or_and_contains_compose() {
        let rw = Perm::R | Perm::W;
        assert!(rw.contains(Perm::R));
        assert!(rw.contains(Perm::W));
        assert!(!rw.contains(Perm::X));
        assert_eq!(rw.bits(), 0b011);
    }

    #[test]
    fn fresh_mmu_has_no_mapped_pages() {
        let mmu = Mmu::new();
        assert!(!mmu.is_mapped(0));
        assert!(!mmu.is_mapped(0x1000));
        assert!(!mmu.is_mapped(0xFFFF_F000));
    }

    #[test]
    fn map_marks_page_present() {
        let mut mmu = Mmu::new();
        mmu.map(0x1000, PAGE_SIZE as u32, Perm::R | Perm::W);
        assert!(mmu.is_mapped(0x1000));
        assert!(mmu.is_mapped(0x1FFF));
        assert!(!mmu.is_mapped(0x2000));
    }

    #[test]
    fn store_and_load_roundtrip_within_page() {
        let mut mmu = Mmu::new();
        mmu.map(0x1000, PAGE_SIZE as u32, Perm::R | Perm::W);
        mmu.store16(0x1000, 0xCAFE).unwrap();
        assert_eq!(mmu.load16(0x1000).unwrap(), 0xCAFE);
    }

    #[test]
    fn store32_load32_roundtrip_little_endian() {
        let mut mmu = Mmu::new();
        mmu.map(0x2000, PAGE_SIZE as u32, Perm::R | Perm::W);
        mmu.store32(0x2004, 0xDEAD_BEEF).unwrap();
        assert_eq!(mmu.load8(0x2004).unwrap(), 0xEF);
        assert_eq!(mmu.load8(0x2005).unwrap(), 0xBE);
        assert_eq!(mmu.load8(0x2006).unwrap(), 0xAD);
        assert_eq!(mmu.load8(0x2007).unwrap(), 0xDE);
        assert_eq!(mmu.load32(0x2004).unwrap(), 0xDEAD_BEEF);
    }

    #[test]
    fn watchpoint_records_overlapping_stores_only() {
        let mut mmu = Mmu::new();
        mmu.map(0x2000, PAGE_SIZE as u32, Perm::R | Perm::W);
        mmu.dbg_eip = 0xCAFE;
        mmu.add_watch(0x2010, 0x10); // watch [0x2010, 0x2020)

        mmu.store32(0x2000, 0x1111_1111).unwrap(); // outside: ignored
        mmu.store32(0x2010, 0xAAAA_AAAA).unwrap(); // hit #1
        mmu.store16(0x2014, 0xBBBB).unwrap(); // hit #2
        mmu.store8(0x2020, 0x33).unwrap(); // just past the end: ignored

        let log = mmu.watch_log();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].seq, 1);
        assert_eq!(log[0].addr, 0x2010);
        assert_eq!(log[0].width, 4);
        assert_eq!(log[0].value, 0xAAAA_AAAA);
        assert_eq!(log[0].eip, 0xCAFE);
        assert_eq!(log[1].seq, 2);
        assert_eq!(log[1].addr, 0x2014);
        assert_eq!(log[1].width, 2);
        assert_eq!(log[1].value, 0xBBBB);
    }

    #[test]
    fn watchpoint_cap_drops_excess_but_counts_them() {
        let mut mmu = Mmu::new();
        mmu.map(0x2000, PAGE_SIZE as u32, Perm::R | Perm::W);
        mmu.add_watch(0x2000, 0x100);
        mmu.set_watch_limit(3);
        for i in 0..10u32 {
            mmu.store8(0x2000 + i, i as u8).unwrap();
        }
        assert_eq!(mmu.watch_log().len(), 3);
        assert_eq!(mmu.watch_dropped(), 7);
    }

    #[test]
    fn store64_load64_roundtrip() {
        let mut mmu = Mmu::new();
        mmu.map(0x3000, PAGE_SIZE as u32, Perm::R | Perm::W);
        mmu.store64(0x3000, 0x0123_4567_89AB_CDEF).unwrap();
        assert_eq!(mmu.load64(0x3000).unwrap(), 0x0123_4567_89AB_CDEF);
    }

    #[test]
    fn load_from_unmapped_page_traps_memory_fault() {
        let mmu = Mmu::new();
        match mmu.load8(0x1000) {
            Err(Trap::MemoryFault { addr }) => assert_eq!(addr, 0x1000),
            other => panic!("expected MemoryFault, got {other:?}"),
        }
    }

    #[test]
    fn store_to_non_w_page_traps_write_protect() {
        let mut mmu = Mmu::new();
        mmu.map(0x1000, PAGE_SIZE as u32, Perm::R); // R only
        match mmu.store8(0x1000, 0x42) {
            Err(Trap::WriteProtectFault { addr }) => assert_eq!(addr, 0x1000),
            other => panic!("expected WriteProtectFault, got {other:?}"),
        }
    }

    #[test]
    fn read_from_non_r_page_traps_read_protect() {
        let mut mmu = Mmu::new();
        // X-only page: rare in practice, but exercises the perm
        // check independently of the W bit.
        mmu.map(0x1000, PAGE_SIZE as u32, Perm::X);
        match mmu.load8(0x1000) {
            Err(Trap::ReadProtectFault { addr }) => assert_eq!(addr, 0x1000),
            other => panic!("expected ReadProtectFault, got {other:?}"),
        }
    }

    #[test]
    fn fetch_x8_requires_x_bit() {
        let mut mmu = Mmu::new();
        mmu.map(0x1000, PAGE_SIZE as u32, Perm::R | Perm::W);
        match mmu.fetch_x8(0x1000) {
            Err(Trap::ExecuteProtectFault { addr }) => assert_eq!(addr, 0x1000),
            other => panic!("expected ExecuteProtectFault, got {other:?}"),
        }
        mmu.map(0x1000, PAGE_SIZE as u32, Perm::R | Perm::X);
        assert_eq!(mmu.fetch_x8(0x1000).unwrap(), 0);
    }

    #[test]
    fn cross_page_store_checks_each_pages_permissions() {
        let mut mmu = Mmu::new();
        mmu.map(0x1000, PAGE_SIZE as u32, Perm::R | Perm::W);
        mmu.map(0x2000, PAGE_SIZE as u32, Perm::R); // RO follower
        // dword straddles the page boundary at 0x2000
        match mmu.store32(0x1FFE, 0x1122_3344) {
            Err(Trap::WriteProtectFault { addr }) => {
                assert!(addr == 0x2000 || addr == 0x2001);
            }
            other => panic!("expected WriteProtectFault, got {other:?}"),
        }
    }

    #[test]
    fn write_initializer_bypasses_w_check() {
        let mut mmu = Mmu::new();
        // R+X page with no W — like a code section the loader is
        // populating.
        mmu.map(0x1000, PAGE_SIZE as u32, Perm::R | Perm::X);
        mmu.write_initializer(0x1000, &[0x90, 0x90, 0xC3]).unwrap();
        assert_eq!(mmu.load8(0x1000).unwrap(), 0x90);
        assert_eq!(mmu.load8(0x1002).unwrap(), 0xC3);
        // But the public write API still respects the bit.
        assert!(matches!(
            mmu.write(0x1000, &[0x00]),
            Err(Trap::WriteProtectFault { .. })
        ));
    }

    #[test]
    fn map_idempotent_preserves_existing_bytes() {
        let mut mmu = Mmu::new();
        mmu.map(0x4000, PAGE_SIZE as u32, Perm::R | Perm::W);
        mmu.store32(0x4000, 0xAABB_CCDD).unwrap();
        mmu.map(0x4000, PAGE_SIZE as u32, Perm::R); // re-permission
        assert_eq!(mmu.load32(0x4000).unwrap(), 0xAABB_CCDD);
    }

    #[test]
    fn unaligned_load_works_within_page() {
        let mut mmu = Mmu::new();
        mmu.map(0x5000, PAGE_SIZE as u32, Perm::R | Perm::W);
        mmu.store32(0x5001, 0x1234_5678).unwrap();
        assert_eq!(mmu.load32(0x5001).unwrap(), 0x1234_5678);
    }
}
