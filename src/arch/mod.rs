//! Instruction-set backends: the shared [`codec`] interface and one module
//! per architecture.

pub mod aarch64;
pub mod bpf;
pub mod codec;
pub mod evm;
pub mod ia64;
pub mod mos6502;
pub mod opaque;
#[cfg(feature = "sleigh")]
pub mod sleigh;
pub mod x86;
