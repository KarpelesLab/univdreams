//! WebAssembly bindings for the univdreams pipeline.
//!
//! Exposes two functions to the JS playground at `site/playground/`:
//!
//! * [`decompile`] takes binary bytes and a format hint, dispatches
//!   to the appropriate format-specific decompiler, and returns
//!   `.ud` source text.
//! * [`compile`] takes `.ud` source text, parses it, reads
//!   `@module.format` to pick a backend, and returns the rebuilt
//!   binary bytes.
//!
//! Errors get stringified at the JS boundary — the playground only
//! ever needs a human-readable message.

use wasm_bindgen::prelude::*;

use crate::ast::{Module, Value};
use crate::format::solana::LoaderKind;
use crate::translate::compile::AsmWarning;

/// Decompile a binary blob to `.ud` source.
///
/// `format` picks the decompile path:
///
/// * `"auto"` — header-detect ELF64-LE, PE, thin Mach-O, or WASM.
///   Refuses inputs without a recognisable header so that arbitrary
///   bytes (which 6502 raw images, by definition, are) can't be
///   silently misinterpreted as code.
/// * `"elf"` — force ELF64-LE.
/// * `"pe"` — force PE/COFF.
/// * `"macho"` — force thin 64-bit Mach-O.
/// * `"wasm"` — force a WebAssembly module.
/// * `"evm"` — EVM contract bytecode, raw bytes or hex text, lifted
///   to statements.
/// * `"evm-listing"` — the same as an editable instruction listing.
/// * `"raw-6502"` — interpret as a raw 6502 image whose load address
///   is derived from the file length (top of the 16-bit address
///   space).
/// * `"raw"` — opaque bytes of an unknown architecture, kept as
///   `@raw` blocks. `"auto"` falls back to this.
///
/// `"auto"` also picks EVM bytecode when
/// [`looks_like_evm`](crate::format::evm::looks_like_evm) accepts it
/// (metadata trailer, solc / Vyper entry sequence, EIP-1167 clone,
/// EIP-7702 designator) or it arrives as hex text. Creation code
/// decompiles with the runtime it deploys as a nested section.
#[wasm_bindgen]
pub fn decompile(bytes: &[u8], format: &str) -> Result<String, JsError> {
    set_panic_hook();
    match format {
        "auto" => decompile_auto(bytes),
        "elf" => decompile_as_elf(bytes),
        "pe" => decompile_as_pe(bytes),
        "macho" => decompile_as_macho(bytes),
        "wasm" => decompile_as_wasm(bytes),
        "evm" => Ok(decompile_as_evm(bytes, false)),
        "evm-listing" => Ok(decompile_as_evm(bytes, true)),
        "raw-6502" => decompile_as_raw_6502(bytes),
        "raw" => Ok(crate::translate::decompile::decompile_raw_opaque_to_text(
            bytes, "unknown", 0,
        )),
        other => Err(JsError::new(&format!(
            "unsupported format hint {other:?} (expected \"auto\", \"elf\", \"pe\", \"macho\", \"wasm\", \"evm\", \"evm-listing\", \"raw-6502\", or \"raw\")"
        ))),
    }
}

fn decompile_auto(bytes: &[u8]) -> Result<String, JsError> {
    if crate::format::elf::is_elf64_le(bytes) {
        return decompile_as_elf(bytes);
    }
    if crate::format::pe::is_pe(bytes) {
        return decompile_as_pe(bytes);
    }
    if crate::format::macho::is_macho64(bytes) {
        return decompile_as_macho(bytes);
    }
    if crate::format::wasm::is_wasm(bytes) {
        return decompile_as_wasm(bytes);
    }
    if crate::format::evm::looks_like_evm(bytes)
        || crate::format::evm::decode_hex_text(bytes).is_some()
    {
        return Ok(decompile_as_evm(bytes, false));
    }
    if crate::translate::decompile::container::looks_like_container(bytes)
        && let Some(ast) = crate::translate::decompile::decompile_container(bytes, None)
    {
        return Ok(crate::ast::emit(&ast));
    }
    // Nothing recognised it: opaque bytes, which always round-trip.
    // Pick "raw-6502" explicitly for a 6502 image.
    Ok(crate::translate::decompile::decompile_raw_opaque_to_text(
        bytes, "unknown", 0,
    ))
}

/// Hex text is decoded first; anything else is taken as raw code.
fn decompile_as_evm(bytes: &[u8], listing: bool) -> String {
    let code = crate::format::evm::decode_hex_text(bytes).unwrap_or_else(|| bytes.to_vec());
    if listing {
        crate::translate::decompile::evm::decompile_evm_listing_to_text(&code)
    } else {
        crate::translate::decompile::decompile_evm_to_text(&code)
    }
}

fn decompile_as_elf(bytes: &[u8]) -> Result<String, JsError> {
    let elf = crate::format::elf::Elf64File::parse(bytes)
        .map_err(|e| JsError::new(&format!("parse ELF: {e}")))?;
    crate::translate::decompile::decompile_verified(&elf, bytes)
        .map(|v| crate::ast::emit(&v.ast))
        .map_err(|e| JsError::new(&format!("decompile ELF: {e}")))
}

fn decompile_as_pe(bytes: &[u8]) -> Result<String, JsError> {
    let pe = crate::format::pe::PeFile::parse(bytes)
        .map_err(|e| JsError::new(&format!("parse PE: {e}")))?;
    let verified = crate::translate::decompile::decompile_pe_verified(&pe);
    Ok(crate::ast::emit(&verified.ast))
}

fn decompile_as_macho(bytes: &[u8]) -> Result<String, JsError> {
    let macho = crate::format::macho::MachoFile::parse(bytes)
        .map_err(|e| JsError::new(&format!("parse Mach-O: {e}")))?;
    Ok(crate::translate::decompile::decompile_macho_to_text(&macho))
}

fn decompile_as_wasm(bytes: &[u8]) -> Result<String, JsError> {
    let wasm = crate::format::wasm::WasmFile::parse(bytes)
        .map_err(|e| JsError::new(&format!("parse WASM: {e}")))?;
    Ok(crate::translate::decompile::decompile_wasm_to_text(&wasm))
}

fn decompile_as_raw_6502(bytes: &[u8]) -> Result<String, JsError> {
    let load_addr = raw_6502_load_addr(bytes).ok_or_else(|| {
        JsError::new(
            "6502 raw image: file must be 6..=65536 bytes and the reset vector at $FFFC must point inside the image",
        )
    })?;
    let image = crate::format::raw::RawImage::new(bytes.to_vec(), load_addr);
    crate::translate::decompile::decompile_raw_6502_to_text(&image)
        .map_err(|e| JsError::new(&format!("decompile 6502 raw: {e}")))
}

/// Compile `.ud` source to binary bytes. Dispatches on the parsed
/// `@module.format` field — `"elf"` → ELF, `"pe"` → PE, `"raw"` →
/// raw image. Missing or unknown formats fail.
///
/// `verify_asm` warnings are appended to the JS error message when
/// the lower step itself fails, so the playground surfaces both
/// the hard failure and the soft mismatches together.
#[wasm_bindgen]
pub fn compile(source: &str) -> Result<Vec<u8>, JsError> {
    set_panic_hook();
    let ast = crate::translate::compile::parse(source)
        .map_err(|e| JsError::new(&format!("parse .ud: {e}")))?;
    let format = read_string(&ast.module, "format").ok_or_else(|| {
        JsError::new(
            "missing `@module.format` (expected \"elf\", \"pe\", \"macho\", \"wasm\", \"evm\", or \"raw\")",
        )
    })?;
    let warnings = crate::translate::compile::verify_asm(&ast);
    let bytes = match format.as_str() {
        "elf" => crate::translate::compile::lower_to_elf(&ast)
            .map_err(|e| JsError::new(&with_warnings(&format!("lower to ELF: {e}"), &warnings))),
        "pe" => crate::translate::compile::lower_to_pe(&ast)
            .map_err(|e| JsError::new(&with_warnings(&format!("lower to PE: {e}"), &warnings))),
        "macho" => crate::translate::compile::lower_to_macho(&ast)
            .map_err(|e| JsError::new(&with_warnings(&format!("lower to Mach-O: {e}"), &warnings))),
        "wasm" => crate::translate::compile::lower_to_wasm(&ast)
            .map_err(|e| JsError::new(&with_warnings(&format!("lower to WASM: {e}"), &warnings))),
        "evm" => crate::translate::compile::lower_to_evm(&ast)
            .map_err(|e| JsError::new(&with_warnings(&format!("lower to EVM: {e}"), &warnings))),
        "raw" => crate::translate::compile::lower_to_raw(&ast)
            .map_err(|e| JsError::new(&with_warnings(&format!("lower to raw: {e}"), &warnings))),
        // Firmware containers (Intel HEX, S-records, gzip, …).
        container if crate::translate::compile::lower_container::FORMATS.contains(&container) => {
            crate::translate::compile::lower_any_owned(ast)
                .map_err(|e| JsError::new(&with_warnings(&e.to_string(), &warnings)))
        }
        other => Err(JsError::new(&format!(
            "unsupported `@module.format` value {other:?} (expected \"elf\", \"pe\", \"macho\", \"wasm\", \"evm\", or \"raw\")"
        ))),
    }?;
    Ok(bytes)
}

/// Return verify-asm warnings without invoking the lower step.
/// Surfaced as a separate JS function so the playground can show
/// them inline as the user types, distinct from compile failures.
#[wasm_bindgen]
pub fn verify(source: &str) -> Result<String, JsError> {
    set_panic_hook();
    let ast = crate::translate::compile::parse(source)
        .map_err(|e| JsError::new(&format!("parse .ud: {e}")))?;
    let warnings = crate::translate::compile::verify_asm(&ast);
    Ok(format_warnings(&warnings))
}

/// Classify a Solana account's owner pubkey against the three
/// loaders univdreams knows how to strip.
///
/// `owner` is the base58 string Solana RPC returns in the
/// `value.owner` field of `getAccountInfo`. The browser
/// playground passes it through verbatim — no decoding
/// needed.
///
/// Returns one of `"bpf_loader_2"`, `"upgradeable"`,
/// `"loader_v4"`, or `"unknown"`. The JS side dispatches on
/// the result: BpfLoader2 / LoaderV4 strip immediately,
/// Upgradeable requires a second RPC fetch (see
/// [`solana_programdata_pubkey_base58`]).
#[wasm_bindgen]
#[must_use]
pub fn solana_classify_loader(owner: &str) -> String {
    set_panic_hook();
    match crate::format::solana::classify_loader(owner) {
        LoaderKind::BpfLoader2 => "bpf_loader_2",
        LoaderKind::Upgradeable => "upgradeable",
        LoaderKind::LoaderV4 => "loader_v4",
        LoaderKind::Unknown => "unknown",
    }
    .to_string()
}

/// For an upgradeable Program account, return the base58
/// pubkey of the ProgramData account it points at. JS uses
/// this to issue the second `getAccountInfo` call.
#[wasm_bindgen]
pub fn solana_programdata_pubkey_base58(program_data: &[u8]) -> Result<String, JsError> {
    set_panic_hook();
    let pk = crate::format::solana::programdata_pubkey(program_data)
        .map_err(|e| JsError::new(&format!("Solana Program account: {e}")))?;
    Ok(bs58::encode(pk).into_string())
}

/// Strip the loader-state wrapping. `loader` is one of the
/// strings [`solana_classify_loader`] returns
/// (`"bpf_loader_2"`, `"upgradeable"`, `"loader_v4"`). For
/// the upgradeable kind, pass the **ProgramData** account's
/// raw data (NOT the original Program account's) — JS is
/// responsible for fetching that account first.
#[wasm_bindgen]
pub fn solana_strip_elf(account_data: &[u8], loader: &str) -> Result<Vec<u8>, JsError> {
    set_panic_hook();
    let stripped: &[u8] = match loader {
        "bpf_loader_2" => crate::format::solana::strip_bpf_loader_v2(account_data)
            .map_err(|e| JsError::new(&format!("BPFLoader2: {e}")))?,
        "upgradeable" => crate::format::solana::strip_bpf_loader_upgradeable(account_data)
            .map_err(|e| JsError::new(&format!("BPFLoaderUpgradeable: {e}")))?,
        "loader_v4" => crate::format::solana::strip_loader_v4(account_data)
            .map_err(|e| JsError::new(&format!("LoaderV4: {e}")))?,
        other => {
            return Err(JsError::new(&format!(
                "unknown loader hint {other:?} (expected \"bpf_loader_2\", \"upgradeable\", \"loader_v4\")"
            )));
        }
    };
    Ok(stripped.to_vec())
}

fn with_warnings(msg: &str, warnings: &[AsmWarning]) -> String {
    if warnings.is_empty() {
        msg.into()
    } else {
        let mut out = String::from(msg);
        out.push('\n');
        out.push_str(&format_warnings(warnings));
        out
    }
}

fn format_warnings(warnings: &[AsmWarning]) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    for (i, w) in warnings.iter().enumerate() {
        if i > 0 {
            s.push('\n');
        }
        let _ = write!(s, "{w:?}");
    }
    s
}

fn read_string(module: &Module, name: &str) -> Option<String> {
    module.fields.iter().find_map(|f| {
        if f.name != name {
            return None;
        }
        let Value::String(s) = &f.value else {
            return None;
        };
        Some(s.clone())
    })
}

/// 6502 raw-image load-address heuristic (see
/// [`crate::arch::mos6502::raw_image_load_addr`]).
fn raw_6502_load_addr(bytes: &[u8]) -> Option<u64> {
    crate::arch::mos6502::raw_image_load_addr(bytes)
}

/// Wire the panic hook AND populate the arch-codec registry once.
///
/// Every exported entry point calls this at the top to make sure
/// both the panic-trace plumbing and the arch dispatch are ready.
/// `Once::call_once` deduplicates so the registry only grows once
/// per wasm instance regardless of how many entry points fire.
fn set_panic_hook() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        console_error_panic_hook::set_once();
        crate::translate::register_all_arches();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompile_then_compile_elf_round_trips() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/hello-gcc13-O0");
        let Ok(bytes) = std::fs::read(path) else {
            return; // fixture missing; skip
        };
        let text = decompile(&bytes, "auto").expect("decompile");
        let rebuilt = compile(&text).expect("compile");
        assert_eq!(
            rebuilt,
            bytes,
            "round-trip diverged: input {} bytes, rebuilt {} bytes",
            bytes.len(),
            rebuilt.len()
        );
    }

    /// The playground's EVM path: creation code as `0x` hex text (how
    /// JSON-RPC and explorers hand it out), auto-detected, in both
    /// forms, compiles back to the same bytes.
    #[test]
    fn evm_hex_text_round_trips() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/initcode-immutable-mainnet.evm"
        );
        let Ok(bytes) = std::fs::read(path) else {
            return; // fixture missing; skip
        };
        if bytes.starts_with(b"version https://") {
            return; // LFS pointer; skip
        }
        let mut hex = String::from("0x");
        for b in &bytes {
            let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
        }
        for format in ["auto", "evm", "evm-listing"] {
            let text = decompile(hex.as_bytes(), format).expect("decompile");
            assert!(text.contains("@section(\"runtime\""), "{format}");
            assert_eq!(compile(&text).expect("compile"), bytes, "{format}");
        }
    }

    // Error-path tests can't run natively: `JsError::new` is a
    // wasm-bindgen import that panics on non-wasm targets. The
    // success-path round-trip above exercises both functions
    // through the full pipeline, which is what we actually care
    // about. The auto-refuses-6502 behaviour is tested manually
    // in the playground.
}
