//! Recover probable integer and pointer parameters without debug info.
//!
//! Track the origin of the value in each GPR, including exact copies
//! and stack spills. At a join keep only origins all paths agree on.
//! Collect evidence *after* that dataflow converges, so the order in
//! which the arms were visited cannot turn a temporary into a pointer
//! argument. These guesses only annotate the final declaration.

use std::collections::HashMap;

use crate::arch::x86::{
    DecodedInsn, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register, UsedRegister, signed_memory_displacement,
};
use crate::ast::{Param, Signature, Type};
use crate::ir::{Function, Terminator, ssa::block_successors};

/// Integer argument slots. For i386 consider only conventional stack
/// arguments (the caller excludes thiscall and fastcall).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Abi {
    SysV,
    Win64,
    Stack32,
}

impl Abi {
    fn registers(self) -> &'static [Register] {
        use Register::{R8, R9, RCX, RDI, RDX, RSI};
        match self {
            Self::SysV => &[RDI, RSI, RDX, RCX, R8, R9],
            Self::Win64 => &[RCX, RDX, R8, R9],
            Self::Stack32 => &[],
        }
    }
}

const SLOTS: usize = 6;

#[derive(Default)]
struct Argument {
    width: usize,
    signed: bool,
    pointee: Option<Type>,
}

impl Argument {
    fn read(&mut self, width: usize, signed: bool) {
        self.width = self.width.max(width);
        self.signed |= signed;
    }

    fn dereference(&mut self, ty: Type) {
        match &self.pointee {
            None => self.pointee = Some(ty),
            Some(prev) if *prev != ty => self.pointee = Some(Type::Unknown),
            _ => {}
        }
    }

    fn ty(&self) -> Type {
        self.pointee.as_ref().map_or_else(
            || integer(self.width, self.signed),
            |ty| Type::Pointer(Box::new(ty.clone())),
        )
    }
}

fn integer(width: usize, signed: bool) -> Type {
    match (width, signed) {
        (1, false) => Type::U8,
        (2, false) => Type::U16,
        (4, false) => Type::U32,
        (8, false) => Type::U64,
        (1, true) => Type::I8,
        (2, true) => Type::I16,
        (4, true) => Type::I32,
        (8, true) => Type::I64,
        _ => Type::Unknown,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scalar {
    Int(usize, bool),
    F32,
    F64,
}

impl Scalar {
    fn ty(self) -> Type {
        match self {
            Self::Int(n, signed) => integer(n, signed),
            Self::F32 => Type::F32,
            Self::F64 => Type::F64,
        }
    }

    fn memory(i: &Instruction) -> Self {
        let size = i.memory_size().size();
        match i.mnemonic() {
            Mnemonic::Movss | Mnemonic::Vmovss | Mnemonic::Fld | Mnemonic::Fst | Mnemonic::Fstp
                if size == 4 =>
            {
                Self::F32
            }
            Mnemonic::Movsd | Mnemonic::Vmovsd | Mnemonic::Fld | Mnemonic::Fst | Mnemonic::Fstp
                if size == 8 =>
            {
                Self::F64
            }
            _ => Self::Int(size, is_signed(i)),
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct State {
    regs: [Option<u8>; 16],
    /// One known spill per argument, relative to the entry SP.
    slots: [Option<i64>; SLOTS],
    frame: Option<i64>,
    /// Most recent plausible scalar return value.
    result: Option<Scalar>,
}

impl State {
    fn entry(abi: Abi) -> Self {
        let mut state = Self::default();
        if abi == Abi::Stack32 {
            for (i, slot) in state.slots.iter_mut().enumerate() {
                *slot = Some(4 * (i64::try_from(i).unwrap() + 1));
            }
        }
        for (i, reg) in abi.registers().iter().enumerate() {
            state.regs[reg.number()] = Some(i as u8);
        }
        state
    }

    fn join(&mut self, other: &Self) -> bool {
        let old = *self;
        for (a, b) in self.regs.iter_mut().zip(other.regs) {
            if *a != b {
                *a = None;
            }
        }
        for (a, b) in self.slots.iter_mut().zip(other.slots) {
            if *a != b {
                *a = None;
            }
        }
        if self.frame != other.frame {
            self.frame = None;
        }
        if self.result != other.result {
            self.result = None;
        }
        *self != old
    }

    fn origin(&self, r: Register) -> Option<u8> {
        if r.is_gpr() {
            self.regs[r.full_register().number()]
        } else {
            None
        }
    }

    fn slot(&self, i: &Instruction, sp: i64) -> Option<i64> {
        if i.memory_index() != Register::None {
            return None;
        }
        let base = match i.memory_base() {
            Register::EBP | Register::RBP => self.frame?,
            Register::ESP | Register::RSP => sp,
            _ => return None,
        };
        base.checked_add(signed_memory_displacement(i))
    }

    /// A store to even part of a saved pointer destroys its origin.
    fn invalidate_slots(&mut self, off: i64, size: usize, width: usize) {
        let end = off.saturating_add(i64::try_from(size).unwrap());
        let width = i64::try_from(width).unwrap();
        for tracked in &mut self.slots {
            if tracked.is_some_and(|t| t < end && off < t.saturating_add(width)) {
                *tracked = None;
            }
        }
    }

    // A value consumed as a scratch register (e.g. the address
    // of a store) is weak evidence for a return. Don't report it.
    fn track_result(&mut self, i: &Instruction, regs: &[UsedRegister], width: usize) {
        let dst = i.op0_register();
        // iced may list the destination before the address read
        // in `movzx eax, byte ptr [eax]`. The write wins either way.
        let mut accumulator = regs
            .iter()
            .filter(|r| r.register().full_register() == Register::RAX);
        if accumulator.clone().next().is_some() {
            self.result = (matches!(
                dst,
                Register::RAX | Register::EAX | Register::AX | Register::AL
            ) && accumulator
                .any(|r| matches!(r.access(), OpAccess::Write | OpAccess::ReadWrite)))
            .then(|| Scalar::Int(dst.size(), is_signed(i)));
        }
        if regs
            .iter()
            .any(|r| r.register().is_vector_register() && r.register().number() == 0)
        {
            self.result = None;
        }
        // x86-64 returns scalar floats in xmm0, i386 on the x87 stack.
        if (width == 8 && dst == Register::XMM0 && i.op1_kind() == OpKind::Memory)
            || (width == 4 && i.mnemonic() == Mnemonic::Fld)
        {
            self.result = match Scalar::memory(i) {
                float @ (Scalar::F32 | Scalar::F64) => Some(float),
                Scalar::Int(..) => None,
            };
        } else if matches!(i.mnemonic(), Mnemonic::Fst | Mnemonic::Fstp) {
            self.result = None;
        }
    }

    /// Update origins, optionally gathering evidence about their uses.
    fn step(
        &mut self,
        i: &Instruction,
        sp: i64,
        width: usize,
        factory: &mut InstructionInfoFactory,
        evidence: Option<&mut [Argument; SLOTS]>,
    ) {
        let info = factory.info(i);
        let slot = self.slot(i, sp);
        let loaded = slot.and_then(|s| self.slots.iter().position(|&x| x == Some(s)));
        let signed = is_signed(i);
        let size = i.memory_size().size();
        if let Some(args) = evidence {
            for used in info.used_registers() {
                let r = used.register();
                if reads(used.access())
                    && let Some(n) = self.origin(r)
                {
                    let bytes = if i.mnemonic() == Mnemonic::Lea {
                        r.size().min(i.op0_register().size())
                    } else {
                        r.size()
                    };
                    args[n as usize].read(
                        bytes,
                        signed && r != i.memory_base() && r != i.memory_index(),
                    );
                }
            }
            // LEA and multi-byte NOPs have a memory-shaped operand
            // but no actual memory access.
            if let Some(mem) = info.used_memory().first() {
                if let Some(n) = loaded
                    && reads(mem.access())
                    && size <= width
                {
                    args[n].read(size, signed);
                }
                if let Some(n) = self.origin(i.memory_base())
                    && i.memory_base().size() == width
                    && !matches!(i.segment_prefix(), Register::FS | Register::GS)
                {
                    args[n as usize].dereference(Scalar::memory(i).ty());
                }
            }
        }
        if matches!(
            i.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            *self = Self::default();
            return;
        }
        self.track_result(i, info.used_registers(), width);
        let mov = i.mnemonic() == Mnemonic::Mov;
        let src = match i.op1_kind() {
            OpKind::Register if mov && i.op1_register().size() == width => {
                self.origin(i.op1_register())
            }
            OpKind::Memory if mov && size == width => loaded.map(|n| n as u8),
            _ => None,
        };
        if let Some(off) = slot
            && info.used_memory().iter().any(|m| writes(m.access()))
        {
            self.invalidate_slots(off, size, width);
            if i.op0_kind() == OpKind::Memory
                && let Some(n) = src
            {
                self.slots[n as usize] = Some(off);
            }
        }
        for used in info.used_registers() {
            if !writes(used.access()) || !used.register().is_gpr() {
                continue;
            }
            let reg = used.register().full_register();
            self.regs[reg.number()] = None;
            if reg == Register::RBP {
                self.frame = (mov && matches!(i.op1_register(), Register::ESP | Register::RSP))
                    .then_some(sp);
            }
        }
        if mov
            && i.op0_kind() == OpKind::Register
            && i.op0_register().is_gpr()
            && i.op0_register().size() == width
        {
            self.regs[i.op0_register().number()] = src;
        }
    }
}

fn is_signed(i: &Instruction) -> bool {
    matches!(
        i.mnemonic(),
        Mnemonic::Movsx | Mnemonic::Movsxd | Mnemonic::Sar | Mnemonic::Idiv
    )
}

fn reads(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn writes(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

/// Only claim a contiguous prefix of observed integer slots. Floating
/// arguments, aggregate layout and a source-level void return cannot
/// in general be inferred this way.
pub(super) fn infer(
    f: &Function<DecodedInsn>,
    abi: Abi,
    sp: &HashMap<u64, i64>,
) -> Option<Signature> {
    if f.blocks.is_empty() || !f.blocks.iter().any(|b| b.terminator == Terminator::Return) {
        return None;
    }
    let width = if abi == Abi::Stack32 { 4 } else { 8 };
    let index = f
        .blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.addr, i))
        .collect();
    let mut incoming = vec![None; f.blocks.len()];
    incoming[0] = Some(State::entry(abi));
    let mut todo = vec![0];
    let mut factory = InstructionInfoFactory::new();
    while let Some(idx) = todo.pop() {
        let mut state = incoming[idx]?;
        let b = &f.blocks[idx];
        for insn in &b.insns {
            let i = &insn.iced;
            state.step(i, sp[&i.ip()], width, &mut factory, None);
        }
        for next in block_successors(b, &index) {
            if let Some(previous) = &mut incoming[next] {
                if previous.join(&state) {
                    todo.push(next);
                }
            } else {
                incoming[next] = Some(state);
                todo.push(next);
            }
        }
    }

    let mut args: [Argument; SLOTS] = Default::default();
    let mut result = None;
    for (b, entry) in f.blocks.iter().zip(incoming) {
        let Some(mut state) = entry else { continue };
        for insn in &b.insns {
            let i = &insn.iced;
            state.step(i, sp[&i.ip()], width, &mut factory, Some(&mut args));
        }
        if b.terminator == Terminator::Return {
            let ty = state.result.map_or(Type::Unknown, Scalar::ty);
            result = Some(if result.as_ref().is_none_or(|prev| *prev == ty) {
                ty
            } else {
                Type::Unknown
            });
        }
    }
    let params: Vec<_> = args
        .iter()
        .take_while(|a| a.width > 0)
        .enumerate()
        .map(|(idx, a)| {
            let location = abi.registers().get(idx).map_or_else(
                || format!("arg_{:x}", 8 + idx * 4),
                |r| format!("{r:?}").to_ascii_lowercase(),
            );
            Param {
                name: format!("arg{idx}"),
                location: Some(location),
                ty: a.ty(),
            }
        })
        .collect();
    if params.is_empty() {
        return None;
    }
    Some(Signature {
        params,
        return_type: result?,
    })
}
