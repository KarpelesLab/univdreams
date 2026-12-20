//! Library half of the `ud` CLI.
//!
//! The CLI binary is a thin wrapper over the functions exposed here; the
//! split lets integration tests call the same code path as the binary
//! without spawning a subprocess.

pub mod evm;
pub mod solana;

use std::path::Path;

use crate::common::{Error, Result, assert_bytes_equal};
use crate::translate::compile::{self, AsmWarning};

/// Run the round-trip pipeline on `input`, write the result to `output`,
/// and verify byte-equality with the input.
///
/// This checks the format readers and writers for ELF, NE, PE, thin
/// Mach-O and WebAssembly. Other inputs pass through unchanged.
/// Use [`roundtrip_through_source`] to exercise the source language,
/// including firmware containers and raw images.
pub fn roundtrip(input: &Path, output: &Path) -> Result<()> {
    let bytes = std::fs::read(input).map_err(|source| Error::Io {
        path: input.to_path_buf(),
        source,
    })?;

    let rebuilt = pipeline_bytes(&bytes);

    std::fs::write(output, &rebuilt).map_err(|source| Error::Io {
        path: output.to_path_buf(),
        source,
    })?;

    let written_back = std::fs::read(output).map_err(|source| Error::Io {
        path: output.to_path_buf(),
        source,
    })?;

    assert_bytes_equal(&bytes, &written_back)
}

/// Apply the round-trip pipeline to in-memory bytes and return the result.
///
/// Split out so it's directly testable without filesystem I/O.
fn pipeline_bytes(bytes: &[u8]) -> Vec<u8> {
    if crate::format::elf::is_elf64_le(bytes)
        && let Ok(elf) = crate::format::elf::Elf64File::parse(bytes)
    {
        return elf.write_to_vec();
    }
    // ELF that we still can't parse (e.g. malformed header sizes).
    // Fall through to byte-copy so the round-trip contract holds.
    // NE must be tested before PE: both carry an `MZ` DOS header, and
    // `is_pe` only checks that, so an NE would otherwise misroute.
    if crate::format::ne::is_ne(bytes)
        && let Ok(ne) = crate::format::ne::NeFile::parse(bytes)
    {
        return ne.write_to_vec();
    }
    // NE-shaped but invalid; fall through to byte-copy.
    if crate::format::pe::is_pe(bytes)
        && let Ok(pe) = crate::format::pe::PeFile::parse(bytes)
    {
        return pe.write_to_vec();
    }
    // PE-shaped but invalid; fall through to byte-copy.
    if crate::format::macho::is_thin_macho(bytes)
        && let Ok(macho) = crate::format::macho::MachoFile::parse(bytes)
    {
        return macho.write_to_vec();
    }
    // Mach-O-shaped but rejected (unsupported
    // cputype, fat wrapper); fall through to byte-copy.
    if crate::format::wasm::is_wasm(bytes)
        && let Ok(wasm) = crate::format::wasm::WasmFile::parse(bytes)
    {
        return wasm.write_to_vec();
    }
    // WASM-shaped but rejected; fall through to byte-copy.
    bytes.to_vec()
}

/// Result of [`roundtrip_through_source`].
#[derive(Debug, Clone)]
pub struct SourceRoundTripReport {
    /// Whether the rebuilt bytes equal the input bytes.
    pub byte_identical: bool,
    /// Length of the input in bytes.
    pub input_len: usize,
    /// Length of the rebuilt bytes.
    pub output_len: usize,
    /// Offset of the first byte that differs, when the round-trip
    /// failed; `None` when the result is byte-identical.
    pub first_diff_offset: Option<usize>,
    /// 16-byte excerpts of input and output bytes around the first
    /// divergence. Populated only on mismatch.
    pub diff_context: Option<DiffContext>,
    /// `verify_asm` findings produced during the round-trip. Empty
    /// for a clean decompile output; populated when the `.ud`
    /// in-flight had `@asm` lines whose text disagreed with their
    /// pinned bytes.
    pub warnings: Vec<AsmWarning>,
}

/// 16-byte windows of input vs rebuilt bytes around the first
/// divergence, with the divergence offset highlighted.
#[derive(Debug, Clone)]
pub struct DiffContext {
    pub window_start: usize,
    pub input_window: Vec<u8>,
    pub output_window: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SourceRoundTripError {
    #[error("input is not a recognised binary format")]
    UnknownFormat,
    #[error(transparent)]
    Io(std::io::Error),
    #[error(transparent)]
    Decompile(#[from] crate::translate::decompile::Error),
    #[error(transparent)]
    Decompile6502(#[from] crate::translate::decompile::raw6502::Error),
    #[error(transparent)]
    ElfFormat(#[from] crate::format::elf::Error),
    #[error(transparent)]
    PeFormat(#[from] crate::format::pe::Error),
    #[error(transparent)]
    MachoFormat(#[from] crate::format::macho::Error),
    #[error(transparent)]
    NeFormat(#[from] crate::format::ne::Error),
    #[error(transparent)]
    WasmFormat(#[from] crate::format::wasm::Error),
    #[error("parse of decompile output failed: {0}")]
    Parse(String),
    #[error(transparent)]
    ElfLower(#[from] crate::translate::compile::ElfLowerError),
    #[error(transparent)]
    PeLower(#[from] crate::translate::compile::PeLowerError),
    #[error(transparent)]
    MachoLower(#[from] crate::translate::compile::MachoLowerError),
    #[error(transparent)]
    NeLower(#[from] crate::translate::compile::NeLowerError),
    #[error(transparent)]
    RawLower(#[from] crate::translate::compile::RawLowerError),
    #[error(transparent)]
    WasmLower(#[from] crate::translate::compile::WasmLowerError),
    #[error(transparent)]
    EvmLower(#[from] crate::translate::compile::EvmLowerError),
    #[error(transparent)]
    ContainerLower(#[from] crate::translate::compile::ContainerLowerError),
}

/// Keep the original file as the comparison target. In particular, EVM
/// hex text must keep its framing, so only binary EVM is lifted here.
fn decompile_for_roundtrip(
    bytes: &[u8],
) -> std::result::Result<crate::ast::UdFile, SourceRoundTripError> {
    use crate::format::{elf, evm, macho, ne, pe, raw, wasm};
    use crate::translate::decompile::{self, container, raw::RawLayout};

    Ok(if elf::is_elf64_le(bytes) {
        decompile::decompile(&elf::Elf64File::parse(bytes)?)?
    } else if ne::is_ne(bytes) {
        // NE and PE share the MZ header. Test NE first.
        decompile::decompile_ne(&ne::NeFile::parse(bytes)?)
    } else if pe::is_pe(bytes) {
        decompile::decompile_pe(&pe::PeFile::parse(bytes)?)
    } else if macho::is_thin_macho(bytes) {
        decompile::decompile_macho(&macho::MachoFile::parse(bytes)?)
    } else if wasm::is_wasm(bytes) {
        decompile::decompile_wasm(&wasm::WasmFile::parse(bytes)?)
    } else if container::looks_like_container(bytes)
        && let Some(ast) = decompile::decompile_container(bytes, None)
    {
        ast
    } else if evm::looks_like_evm(bytes) {
        decompile::decompile_evm(bytes)
    } else if crate::analysis::load_addr::cortex_m(bytes).is_none()
        && let Some(load_addr) = raw_6502_load_addr(bytes)
    {
        decompile::decompile_raw_6502(&raw::RawImage::new(bytes.to_vec(), load_addr))?
    } else {
        RawLayout::detect(bytes, None, None).decompile(bytes)
    })
}

/// Decompile `input` to source text, parse it, verify pinned assembly
/// and rebuild the binary using the format declared in the source.
///
/// Always emits the rebuilt binary. Verification warnings are collected
/// in the report and don't fail the call. Byte differences between input
/// and rebuilt also don't fail the call — they appear in the report so
/// the caller can decide what to do (warn, abort, persist anyway).
pub fn roundtrip_through_source(
    input: &Path,
    output: &Path,
) -> std::result::Result<SourceRoundTripReport, SourceRoundTripError> {
    let input_bytes = std::fs::read(input).map_err(SourceRoundTripError::Io)?;

    let text = crate::ast::emit_owned(decompile_for_roundtrip(&input_bytes)?);
    // Keep individual statements for verification, but release the source
    // text before lowering large images.
    let parsed = compile::parse(&text).map_err(|e| SourceRoundTripError::Parse(e.to_string()))?;
    drop(text);
    let warnings = compile::verify_asm(&parsed);
    // Preserve the format-specific error variants for existing callers.
    let rebuilt = match compile::lower_container::module_str(&parsed.module, "format") {
        Some("elf") => compile::lower_to_elf(&parsed)?,
        Some("ne") => compile::lower_to_ne(&parsed)?,
        Some("pe") => compile::lower_to_pe(&parsed)?,
        Some("macho") => compile::lower_to_macho(&parsed)?,
        Some("wasm") => compile::lower_to_wasm(&parsed)?,
        Some("evm") => compile::lower_to_evm(&parsed)?,
        Some("raw") => compile::lower_to_raw(&parsed)?,
        _ => compile::lower_any_owned(parsed)?,
    };

    std::fs::write(output, &rebuilt).map_err(SourceRoundTripError::Io)?;

    let first_diff_offset = first_byte_diff(&input_bytes, &rebuilt);
    let diff_context = first_diff_offset.map(|off| make_diff_context(off, &input_bytes, &rebuilt));
    Ok(SourceRoundTripReport {
        byte_identical: first_diff_offset.is_none() && input_bytes.len() == rebuilt.len(),
        input_len: input_bytes.len(),
        output_len: rebuilt.len(),
        first_diff_offset,
        diff_context,
        warnings,
    })
}

fn make_diff_context(off: usize, input: &[u8], output: &[u8]) -> DiffContext {
    let window_start = off.saturating_sub(8);
    let window_end_in = (off + 8).min(input.len());
    let window_end_out = (off + 8).min(output.len());
    DiffContext {
        window_start,
        input_window: input[window_start..window_end_in].to_vec(),
        output_window: output[window_start..window_end_out].to_vec(),
    }
}

/// Detect "this is a 6502 raw ROM image" inputs. The convention is
/// that 6502 binaries place vectors (NMI/RESET/IRQ) at the top of
/// the 16-bit address space, $FFFA-$FFFF. For an image of length L,
/// the natural load address is `0x10000 - L` so the image extends
/// exactly to $FFFF.
///
/// See [`crate::arch::mos6502::raw_image_load_addr`] for the checks.
#[must_use]
pub fn raw_6502_load_addr(bytes: &[u8]) -> Option<u64> {
    crate::arch::mos6502::raw_image_load_addr(bytes)
}

fn first_byte_diff(a: &[u8], b: &[u8]) -> Option<usize> {
    a.iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .or_else(|| (a.len() != b.len()).then_some(a.len().min(b.len())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_passes_through_non_elf_bytes() {
        let bytes = b"\x00\x01\x02\x03not an elf";
        assert_eq!(pipeline_bytes(bytes), bytes);
    }

    #[test]
    fn source_roundtrip_recognises_firmware_containers() {
        let cyacd = b"0A71119A0201\r\n:01010200030102A650";
        let ti = b"\x02\n10aa 0000 0000 0000 0000 0000 0000 0000 0000 003f 8000 0001 003f 8000 1234 0000\n\x03";
        for (bytes, format) in [(cyacd.as_slice(), "cyacd"), (ti.as_slice(), "ti_boot")] {
            let ast = decompile_for_roundtrip(bytes).unwrap();
            assert_eq!(
                compile::lower_container::module_str(&ast.module, "format"),
                Some(format)
            );
            let parsed = compile::parse(&crate::ast::emit_owned(ast)).unwrap();
            assert_eq!(compile::lower_any_owned(parsed).unwrap(), bytes);
        }
    }

    #[test]
    fn source_roundtrip_uses_thumb_vectors() {
        let mut image = [0u8; 68];
        for (word, v) in image.as_chunks_mut::<4>().0.iter_mut().zip([
            0x2001_0000u32,
            0x0800_4041,
            0x0800_4043,
            0x0800_4043,
        ]) {
            word.copy_from_slice(&v.to_le_bytes());
        }
        image[64..].copy_from_slice(&[0x70, 0x47, 0xfe, 0xe7]);
        let ast = decompile_for_roundtrip(&image).unwrap();
        assert_eq!(
            compile::lower_container::module_str(&ast.module, "arch"),
            Some("thumb")
        );
        let text = crate::ast::emit_owned(ast);
        assert!(text.contains("load_addr: 0x8004000"), "{text}");
        assert_eq!(
            compile::lower_to_raw(&compile::parse(&text).unwrap()).unwrap(),
            image
        );
    }

    #[test]
    fn pipeline_passes_through_invalid_elf32() {
        // The ELF32 header is missing its version and header size.
        let mut bytes = vec![0u8; 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4] = 1; // ELFCLASS32
        bytes[5] = 1; // ELFDATA2LSB
        let out = pipeline_bytes(&bytes);
        assert_eq!(out, bytes);
    }

    #[test]
    fn roundtrip_on_a_temp_file_succeeds() {
        let dir = std::env::temp_dir();
        let input = dir.join("ud-cli-rt-in");
        let output = dir.join("ud-cli-rt-out");
        std::fs::write(&input, b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00").unwrap();
        roundtrip(&input, &output).expect("identity round-trip should succeed");
        let _ = std::fs::remove_file(&input);
        let _ = std::fs::remove_file(&output);
    }
}
