//! The AArch64 (ARM64) CPU: rsemu's A64 core ([`rsemu_cpu_arm::a64::Cpu`])
//! driven as a user-mode guest at EL0 with its MMU off, over the same
//! address space as the [`Mmu`]. `SVC` leaves the core and surfaces as
//! [`Trap::Syscall`] for the Linux engine to service; faults become the
//! matching memory [`Trap`].
//!
//! The register file ([`Aarch64Cpu::x`], `sp`, `pc`, `nzcv`, `tpidr`) is
//! the host's view, copied to and from the core around each step.

use std::sync::Arc;

use rsemu_core::exec::{Access, ExitMask, ExitReason, ExitingCore};
use rsemu_core::space::AddressSpace;
use rsemu_cpu_arm::a64::sysreg::El;
use rsemu_cpu_arm::a64::{Config, Cpu};

use super::cpu::StepOk;
use super::{Mmu, Trap};

/// Default per-program instruction budget (mirrors the x86 `Cpu`).
const DEFAULT_LIMIT: u64 = 200_000_000;

/// The ARM64 condition flags (PSTATE.NZCV).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Nzcv {
    pub n: bool,
    pub z: bool,
    pub c: bool,
    pub v: bool,
}

impl Nzcv {
    fn to_core(self) -> rsemu_cpu_arm::a64::isa::Nzcv {
        use rsemu_cpu_arm::a64::isa::Nzcv as C;
        let mut bits = 0;
        if self.n {
            bits |= C::N;
        }
        if self.z {
            bits |= C::Z;
        }
        if self.c {
            bits |= C::C;
        }
        if self.v {
            bits |= C::V;
        }
        C(bits)
    }

    fn from_core(n: rsemu_cpu_arm::a64::isa::Nzcv) -> Self {
        use rsemu_cpu_arm::a64::isa::Nzcv as C;
        Nzcv {
            n: n.0 & C::N != 0,
            z: n.0 & C::Z != 0,
            c: n.0 & C::C != 0,
            v: n.0 & C::V != 0,
        }
    }
}

/// The host-visible state, compared to see whether the host changed it.
type Visible = ([u64; 31], u64, u64, Nzcv, u64);

/// An AArch64 user-mode CPU: 31 general registers (`x0..x30`), a dedicated
/// stack pointer, the program counter, condition flags, and `TPIDR_EL0`
/// (the thread pointer libc uses for TLS).
pub struct Aarch64Cpu {
    /// `x0..x30`. There is no `x31`: register index 31 reads as the zero
    /// register (`XZR`) or the stack pointer depending on the instruction.
    pub x: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub nzcv: Nzcv,
    /// `TPIDR_EL0` — read via `MRS` for thread-local storage.
    pub tpidr: u64,
    pub instr_count: u64,
    instr_limit: u64,
    core: Cpu,
    space: Option<Arc<AddressSpace>>,
    /// The visible state as last copied to or from the core.
    synced: Visible,
}

impl core::fmt::Debug for Aarch64Cpu {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Aarch64Cpu")
            .field("pc", &format_args!("{:#x}", self.pc))
            .field("sp", &format_args!("{:#x}", self.sp))
            .field("instr_count", &self.instr_count)
            .finish_non_exhaustive()
    }
}

impl Default for Aarch64Cpu {
    fn default() -> Self {
        Self::new()
    }
}

impl Aarch64Cpu {
    /// A Cortex-A53 at EL0 with the FP / SIMD unit enabled and the MMU off.
    #[must_use]
    pub fn new() -> Self {
        let core = Cpu::new(Config::cortex_a53());
        core.attach_space(Arc::new(AddressSpace::new("univdreams-none", 48)));
        let mut s = core.sysregs();
        s.el = El::El0;
        s.cpacr = 0b11 << 20; // FP / SIMD not trapped
        s.sctlr = 0; // MMU off: the Mmu's map is the guest's address space
        s.daif = 0;
        core.set_sysregs(s);
        core.set_exit_mask(ExitMask::USER);
        let mut cpu = Self {
            x: [0; 31],
            sp: 0,
            pc: 0,
            nzcv: Nzcv::default(),
            tpidr: 0,
            instr_count: 0,
            instr_limit: DEFAULT_LIMIT,
            core,
            space: None,
            synced: ([0; 31], 0, 0, Nzcv::default(), 0),
        };
        // Force the first push.
        cpu.synced.2 = u64::MAX;
        cpu
    }

    /// Set the instruction budget (0 disables the limit).
    pub fn set_instr_limit(&mut self, limit: u64) {
        self.instr_limit = if limit == 0 { u64::MAX } else { limit };
    }

    fn visible(&self) -> Visible {
        (self.x, self.sp, self.pc, self.nzcv, self.tpidr)
    }

    fn push(&mut self) {
        let now = self.visible();
        if now == self.synced {
            return;
        }
        for (i, v) in self.x.iter().enumerate() {
            self.core.set_x(i as u32, *v);
        }
        let mut s = self.core.sysregs();
        s.nzcv = self.nzcv.to_core();
        s.tpidr_el0 = self.tpidr;
        self.core.set_sysregs(s);
        self.core.set_sp(self.sp);
        self.core.set_pc(self.pc);
        self.synced = now;
    }

    fn pull(&mut self) {
        for i in 0..31 {
            self.x[i] = self.core.x(i as u32);
        }
        let s = self.core.sysregs();
        self.nzcv = Nzcv::from_core(s.nzcv);
        self.tpidr = s.tpidr_el0;
        self.sp = self.core.sp();
        self.pc = self.core.pc();
        self.synced = self.visible();
    }

    /// Execute one instruction. Returns [`StepOk::Continued`] normally;
    /// errors carry a [`Trap`] (memory fault, `SVC` gate with `pc` past
    /// it, undefined opcode, or the instruction-limit guard).
    ///
    /// # Errors
    /// See [`Trap`].
    pub fn step(&mut self, mmu: &mut Mmu) -> Result<StepOk, Trap> {
        if self.instr_count >= self.instr_limit {
            return Err(Trap::InstructionLimitExceeded {
                eip: self.pc as u32,
                count: self.instr_count,
            });
        }
        let space = mmu.space();
        if !self.space.as_ref().is_some_and(|s| Arc::ptr_eq(s, space)) {
            self.core.attach_space(Arc::clone(space));
            self.space = Some(Arc::clone(space));
        }
        self.instr_count += 1;
        for _ in 0..4 {
            self.push();
            let (_, exit) = self.core.step_to_exit();
            self.pull();
            let Some(e) = exit else {
                return Ok(StepOk::Continued);
            };
            let addr = e.address as u32;
            return Err(match e.reason {
                ExitReason::SYSCALL => Trap::Syscall { pc: self.pc },
                ExitReason::FAULT => match e.access {
                    Access::Write if mmu.resolve_write_fault(e.address) => continue,
                    _ if e.access != Access::None && !mmu.is_mapped(addr) => {
                        Trap::MemoryFault { addr }
                    }
                    Access::Write => Trap::WriteProtectFault { addr },
                    Access::Read => Trap::ReadProtectFault { addr },
                    Access::Execute => Trap::ExecuteProtectFault { addr },
                    _ => Trap::UndefinedOpcode {
                        eip: e.pc as u32,
                        opcode: mmu.load32(e.pc as u32).unwrap_or(0),
                    },
                },
                _ => Trap::Exception {
                    vector: 0xFF,
                    error_code: Some(e.detail as u32),
                    eip: e.pc as u32,
                },
            });
        }
        Err(Trap::WriteProtectFault {
            addr: self.pc as u32,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emulator::emulator::Perm;

    /// Map a code page at `0x1000`, write `words` there, and run them through
    /// a fresh CPU until `count` instructions retire or a trap occurs.
    fn run(words: &[u32], count: usize) -> Aarch64Cpu {
        let mut mmu = Mmu::new();
        mmu.map(0x1000, 0x1000, Perm::R | Perm::W | Perm::X);
        mmu.map(0x2000, 0x1000, Perm::R | Perm::W); // scratch data
        for (i, w) in words.iter().enumerate() {
            mmu.store32(0x1000 + (i as u32) * 4, *w).unwrap();
        }
        let mut cpu = Aarch64Cpu::new();
        cpu.pc = 0x1000;
        for _ in 0..count {
            if cpu.step(&mut mmu).is_err() {
                break;
            }
        }
        cpu
    }

    fn movz(rd: u32, imm16: u32, hw: u32) -> u32 {
        0xD280_0000 | (hw << 21) | (imm16 << 5) | rd
    }
    fn movk(rd: u32, imm16: u32, hw: u32) -> u32 {
        0xF280_0000 | (hw << 21) | (imm16 << 5) | rd
    }

    #[test]
    fn movz_movk_compose_a_64bit_constant() {
        // x0 = 0x1234, then insert 0xABCD at bits[31:16] → 0xABCD1234.
        let cpu = run(&[movz(0, 0x1234, 0), movk(0, 0xABCD, 1)], 2);
        assert_eq!(cpu.x[0], 0xABCD_1234);
    }

    #[test]
    fn add_sub_immediate_and_flags() {
        // x1 = 5; x2 = x1 + 10 = 15; subs x3 = x2 - 15 = 0 (sets Z).
        let add = |rd: u32, rn: u32, imm: u32| 0x9100_0000 | (imm << 10) | (rn << 5) | rd;
        let subs = |rd: u32, rn: u32, imm: u32| 0xF100_0000 | (imm << 10) | (rn << 5) | rd;
        let cpu = run(&[movz(1, 5, 0), add(2, 1, 10), subs(3, 2, 15)], 3);
        assert_eq!(cpu.x[2], 15);
        assert_eq!(cpu.x[3], 0);
        assert!(cpu.nzcv.z, "SUBS of equal values sets Z");
    }

    #[test]
    fn logical_immediate_and_orr() {
        // x0 = 0xFF; and x1 = x0 & 0x0F = 0x0F; orr x2 = x1 | 0xF0 = 0xFF.
        // AND/ORR immediate use the bitmask encoding; 0x0F = (N=0,immr=0,imms=3)
        // for a 32-bit element of 4 low bits.
        // 64-bit logical immediates set N=1 (bit22); imms = (ones-1).
        let andi: u32 = 0x9240_0C00 | (0 << 5) | 1; // and x1, x0, #0xF (imms=3)
        let orri: u32 = 0xB240_1C00 | (1 << 5) | 2; // orr x2, x1, #0xFF (imms=7)
        let cpu = run(&[movz(0, 0xFF, 0), andi, orri], 3);
        assert_eq!(cpu.x[1], 0x0F);
        assert_eq!(cpu.x[2], 0xFF);
    }

    #[test]
    fn store_then_load_pair_round_trips() {
        // x0=0x1111, x1=0x2222; stp to [x5]; ldp back into x3,x4. Rt2 is
        // encoded at bits[14:10], base register at bits[9:5].
        let stp: u32 = 0xA900_0000 | (1 << 10) | (5 << 5); // stp x0,x1,[x5,#0]
        let ldp: u32 = 0xA940_0000 | (4 << 10) | (5 << 5) | 3; // ldp x3,x4,[x5,#0]
        let cpu = run(
            &[
                movz(0, 0x1111, 0),
                movz(1, 0x2222, 0),
                movz(5, 0x2000, 0),
                stp,
                ldp,
            ],
            5,
        );
        assert_eq!(cpu.x[3], 0x1111);
        assert_eq!(cpu.x[4], 0x2222);
    }
}
