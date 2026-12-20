//! univdreams — byte-identical binary ↔ source round-tripping.
//!
//! - [`format`](mod@format): ELF, PE/COFF, Mach-O, NE, wasm and raw containers (parse +
//!   byte-identical write).
//! - [`arch`]: per-architecture decode / encode / lift behind
//!   [`arch::codec`].
//! - [`ir`], [`ast`]: the shared IR and the `.ud` source-language AST.
//! - [`analysis`], [`debug`], [`signatures`]: function discovery, DWARF /
//!   PDB metadata, byte-pattern signatures.
//! - [`translate`]: binary → `.ud` (decompile) and `.ud` → binary (compile).
//! - [`emulator`]: x86 emulator with Win16 / Win32 / Linux hosts.
//! - `wasm` (feature `wasm`): the browser bindings. The `ud` driver's
//!   library half (feature `cli`) is public only so the binary can use it;
//!   it is not part of the API.
//!
//! # Stability
//!
//! Until 1.0, a minor release (0.x → 0.x+1) may break the API; a patch
//! release does not. So that releases can still grow without breaking:
//!
//! - Records and enums that may gain fields or variants are
//!   `#[non_exhaustive]`: match them with a `..` / `_` arm, and build them
//!   with their constructor (`new`) or from `Default` and then set fields.
//!   Records whose layout a file format fixes (`FatArch`, the Mach-O
//!   load-command newtypes), value newtypes (`VAddr`, `DefId`) and
//!   enums closed by nature (byte order, hex-digit case, the EFI / Tiano
//!   algorithm pair) stay exhaustive.
//! - Traits only this crate implements (the emulator's FFI marshalling
//!   traits, the Linux back-end traits `LinuxAbi` / `GuestCpu` /
//!   `GuestMem`) are sealed and may gain methods. Traits you implement
//!   ([`arch::codec::ArchCodec`], [`ir::ArchInsn`], `DataLookup`,
//!   `InsnDecoder`, `MountFs`, `InstallSink`) only gain methods that have
//!   a default.
//! - The emulator's sandbox, context and mount table are `Send`; mount
//!   backends must be `Send`.
//!
//! Public dependencies (their types appear in this API): `iced-x86` 1
//! (x86 instructions, re-exported as [`iced_x86`]) and `serde` 1 (the
//! Win16 GUI state is `Serialize`); with feature `wasm`, `wasm-bindgen`.
//! The DWARF parser is wrapped ([`debug::DwarfError`]) and is not one.

pub mod analysis;
pub mod arch;
pub mod ast;
#[cfg(feature = "cli")]
#[doc(hidden)] // the `ud` binary's implementation; not part of the API
pub mod cli;
pub mod common;
pub mod debug;
pub mod emulator;
pub mod format;
pub mod ir;
pub mod signatures;
pub(crate) mod sleigh;
pub mod translate;
#[cfg(feature = "wasm")]
pub mod wasm;

/// The x86 decoder whose [`Instruction`](iced_x86::Instruction) the
/// [`arch::x86`] helpers take, at the version this crate uses.
pub use iced_x86;

/// Supertrait of the traits only this crate implements, so that methods
/// can be added to them without a breaking release.
mod sealed {
    pub trait Sealed {}
}
