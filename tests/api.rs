//! Compile-time checks of the auto traits and derives the public API
//! promises. Losing one of these is a breaking change: if this file stops
//! compiling, the change needs a minor-version bump (or undoing).

#![allow(dead_code)]

const fn send<T: Send>() {}
const fn send_sync<T: Send + Sync>() {}
const fn copy<T: Copy>() {}
const fn default<T: Default>() {}
const fn eq_hash<T: Eq + std::hash::Hash>() {}
const fn error<T: std::error::Error + Send + Sync + 'static>() {}

// Every error type: usable with `?` into `Box<dyn Error + Send + Sync>`.
const _: () = {
    error::<univdreams::analysis::EhFrameError>();
    error::<univdreams::analysis::Error>();
    error::<univdreams::analysis::PltError>();
    error::<univdreams::analysis::SymbolError>();
    error::<univdreams::analysis::bpf_relocs::BpfRelocError>();
    error::<univdreams::analysis::call_sites::CallSiteError>();
    error::<univdreams::arch::aarch64::Error>();
    error::<univdreams::arch::bpf::AssembleError>();
    error::<univdreams::arch::bpf::Error>();
    error::<univdreams::arch::codec::ArchError>();
    error::<univdreams::arch::evm::AssembleError>();
    error::<univdreams::arch::mos6502::Error>();
    error::<univdreams::arch::x86::AssembleError>();
    error::<univdreams::arch::x86::Error>();
    error::<univdreams::arch::x86::JumpEncodeError>();
    error::<univdreams::arch::x86::LiftError>();
    error::<univdreams::arch::x86::SwitchEncodeError>();
    error::<univdreams::common::Error>();
    error::<univdreams::debug::DebugError>();
    error::<univdreams::debug::DwarfError>();
    error::<univdreams::emulator::Error>();
    error::<univdreams::emulator::com::GuidParseError>();
    error::<univdreams::emulator::com::asf_amt::AsfParseError>();
    error::<univdreams::emulator::ne::NeLoadError>();
    error::<univdreams::emulator::win32::msiexec::Error>();
    error::<univdreams::format::elf::Error>();
    error::<univdreams::format::macho::Error>();
    error::<univdreams::format::ne::Error>();
    error::<univdreams::format::pe::Error>();
    error::<univdreams::format::raw::Error>();
    error::<univdreams::format::solana::Error>();
    error::<univdreams::format::wasm::Error>();
    error::<univdreams::translate::compile::ElfLowerError>();
    error::<univdreams::translate::compile::EvmEditError>();
    error::<univdreams::translate::compile::EvmLowerError>();
    error::<univdreams::translate::compile::LowerError>();
    error::<univdreams::translate::compile::MachoLowerError>();
    error::<univdreams::translate::compile::NeLowerError>();
    error::<univdreams::translate::compile::ParseError>();
    error::<univdreams::translate::compile::PeLowerError>();
    error::<univdreams::translate::compile::RawLowerError>();
    error::<univdreams::translate::compile::WasmLowerError>();
    error::<univdreams::translate::compile::lower_container::ContainerLowerError>();
    error::<univdreams::translate::decompile::Error>();
    error::<univdreams::translate::decompile::raw6502::Error>();
};

// Parsed binaries, the AST and analysis results cross threads.
const _: () = {
    send_sync::<univdreams::format::elf::Elf64File>();
    send_sync::<univdreams::format::pe::PeFile>();
    send_sync::<univdreams::ast::UdFile>();
    send_sync::<univdreams::analysis::FunctionMap>();
    send_sync::<Box<dyn univdreams::arch::codec::ArchCodec>>();
};

// The emulator can be moved to another thread (not shared: it is `!Sync`).
const _: () = {
    send::<univdreams::emulator::runtime::Sandbox>();
    send::<univdreams::emulator::context::Context>();
    send::<univdreams::emulator::fsmount::MountTable>();
    send::<Box<dyn univdreams::emulator::fsmount::MountFs>>();
};

// Value types.
const _: () = {
    copy::<univdreams::common::VAddr>();
    eq_hash::<univdreams::common::VAddr>();
    copy::<univdreams::ir::ssa::DefId>();
    eq_hash::<univdreams::ir::ssa::DefId>();
    copy::<univdreams::arch::codec::EncodeHints>();
};

// Records built from `Default` and then set field by field.
const _: () = {
    default::<univdreams::arch::codec::EncodeHints>();
    default::<univdreams::emulator::context::Context>();
    default::<univdreams::emulator::Bih>();
    default::<univdreams::emulator::win32::msiexec::InstallOptions>();
    default::<univdreams::format::android::BootImage>();
    default::<univdreams::format::cbfs::LegacyStage>();
    default::<univdreams::format::cbfs::Segment>();
    default::<univdreams::format::dfu::DfuSe>();
    default::<univdreams::format::dfu::Element>();
    default::<univdreams::format::dfu::Suffix>();
    default::<univdreams::format::dfu::Target>();
    default::<univdreams::format::fmap::Area>();
    default::<univdreams::format::fmap::Fmap>();
    default::<univdreams::format::lha::Header>();
    default::<univdreams::format::lzma::Props>();
    default::<univdreams::format::uefi::FileHeader>();
    default::<univdreams::format::uefi::FvHeader>();
    default::<univdreams::format::uf2::Block>();
    default::<univdreams::format::vw::Sgo>();
    default::<univdreams::format::vw::SgoBlock>();
};

// Every built-in codec can be built from outside the crate.
const _: () = {
    let _ = univdreams::arch::x86::X86Codec::new(univdreams::arch::x86::Bitness::Bits64);
    let _ = univdreams::arch::bpf::BpfCodec::new(univdreams::arch::bpf::BpfVariant::Linux);
    let _ = univdreams::arch::opaque::OpaqueCodec::new();
};
