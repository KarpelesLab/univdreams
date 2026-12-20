//! Headerless images of an architecture univdreams can't decode yet.
//!
//! The whole image becomes `@raw` blocks under a `format: "raw"`
//! module naming its architecture, so it compiles back byte for byte
//! and the architecture is recorded for when a decoder lands.

use super::sleigh::Known;
use crate::ast::{Field, Item, Module, UdFile, Value};

/// `@raw` blocks are split at this size so the source stays editable
/// and diffable.
const BLOCK: usize = 4096;

/// ARM's decoder state for Thumb code.
const THUMB: &[super::sleigh::Mode] = &[super::sleigh::Mode::Context("TMode", 1)];

/// Decompile `bytes`, loaded at `load_addr`, as opaque code or data of
/// `arch` (`"unknown"` when nothing says what it is).
#[must_use]
pub fn decompile_raw_opaque(bytes: &[u8], arch: &str, load_addr: u64) -> UdFile {
    decompile_raw(bytes, arch, load_addr, true, &Known::new())
}

/// [`decompile_raw_opaque`] (or [`decompile_raw_guessed`] without an
/// `arch`) for code a header says is entered at `entry`: a function
/// named `entry` starts there.
#[must_use]
pub fn decompile_raw_entry(bytes: &[u8], arch: Option<&str>, load_addr: u64, entry: u64) -> UdFile {
    let known = Known::from([(entry, "entry".to_string())]);
    match arch {
        Some(arch) => decompile_raw(bytes, arch, load_addr, true, &known),
        None => guessed(bytes, load_addr, &known).0,
    }
}

/// Largest image disassembled for a guessed CPU; larger ones (whole
/// flash dumps, archives nothing unpacked) are labelled but kept as
/// bytes, as a wrong guess on one would cost minutes for a garbage
/// listing.
pub const GUESS_DISASSEMBLY_LIMIT: usize = 16 << 20;

/// How to read a headerless image, with the evidence for any guesses.
/// Use this only where no container header specifies the layout.
#[derive(Debug)]
pub struct RawLayout<'a> {
    pub arch: &'a str,
    pub load_addr: u64,
    pub cpu_guess: Option<crate::analysis::cpu_detect::CpuGuess>,
    pub evidence: Option<crate::analysis::load_addr::Evidence>,
    disassemble: bool,
}

impl<'a> RawLayout<'a> {
    /// Infer missing fields. A Cortex-M vector table can identify
    /// Thumb even in code too short for statistical CPU detection.
    #[must_use]
    pub fn detect(bytes: &[u8], arch: Option<&'a str>, load_addr: Option<u64>) -> Self {
        use crate::analysis::{cpu_detect, load_addr};
        let vectors = arch
            .is_none_or(|a| a.eq_ignore_ascii_case("thumb"))
            .then(|| load_addr::cortex_m(bytes))
            .flatten();
        let cpu_guess = if arch.is_none() && vectors.is_none() {
            cpu_detect::detect_cpu(bytes)
        } else {
            None
        };
        let name = arch.unwrap_or_else(|| {
            if vectors.is_some() {
                "thumb"
            } else {
                cpu_guess.map_or("unknown", |g| g.cpu.arch)
            }
        });
        let address = if load_addr.is_none() {
            vectors.or_else(|| load_addr::detect(bytes, name))
        } else {
            vectors.filter(|v| Some(v.base) == load_addr)
        };
        Self {
            arch: name,
            load_addr: load_addr.or(address.map(|a| a.base)).unwrap_or(0),
            cpu_guess,
            evidence: address.map(|a| a.evidence),
            disassemble: arch.is_some() || bytes.len() <= GUESS_DISASSEMBLY_LIMIT,
        }
    }

    /// Preserve vector words as data and split the reset handler
    /// out as a named function.
    #[must_use]
    pub fn decompile(&self, bytes: &[u8]) -> UdFile {
        if let Some(crate::analysis::load_addr::Evidence::CortexM { reset }) = self.evidence {
            let known = Known::from([(reset, "reset".to_string())]);
            if let Some((vectors, code)) = bytes.split_at_checked(64) {
                let mut items = vec![Item::Raw {
                    addr: self.load_addr,
                    bytes: vectors.to_vec(),
                }];
                items.extend(raw_items(
                    code,
                    self.arch,
                    self.load_addr + 64,
                    self.disassemble,
                    &known,
                ));
                return UdFile {
                    module: raw_module(bytes, self.arch, self.load_addr),
                    items,
                };
            }
        }
        decompile_raw(
            bytes,
            self.arch,
            self.load_addr,
            self.disassemble,
            &Known::new(),
        )
    }
}

/// [`decompile_raw_opaque`] for an image whose CPU nothing names: the
/// one [`crate::analysis::cpu_detect::detect_cpu`] finds, if any
/// (disassembled up to [`GUESS_DISASSEMBLY_LIMIT`]), else `"unknown"`.
#[must_use]
pub fn decompile_raw_guessed(
    bytes: &[u8],
    load_addr: u64,
) -> (UdFile, Option<crate::analysis::cpu_detect::CpuGuess>) {
    guessed(bytes, load_addr, &Known::new())
}

fn guessed(
    bytes: &[u8],
    load_addr: u64,
    known: &Known,
) -> (UdFile, Option<crate::analysis::cpu_detect::CpuGuess>) {
    let guess = crate::analysis::cpu_detect::detect_cpu(bytes);
    let arch = guess.map_or("unknown", |g| g.cpu.arch);
    let disassemble = bytes.len() <= GUESS_DISASSEMBLY_LIMIT;
    (
        decompile_raw(bytes, arch, load_addr, disassemble, known),
        guess,
    )
}

/// `bytes` at `load_addr` as a raw image of `arch`, disassembled if
/// `disassemble` and a decoder reads `arch`, functions starting at the
/// `known` ones.
fn decompile_raw(
    bytes: &[u8],
    arch: &str,
    load_addr: u64,
    disassemble: bool,
    known: &Known,
) -> UdFile {
    UdFile {
        module: raw_module(bytes, arch, load_addr),
        items: raw_items(bytes, arch, load_addr, disassemble, known),
    }
}

fn raw_module(bytes: &[u8], arch: &str, load_addr: u64) -> Module {
    let field = |name: &str, value| Field {
        name: name.into(),
        value,
    };
    Module {
        fields: vec![
            field("arch", Value::String(arch.into())),
            field("format", Value::String("raw".into())),
            field("load_addr", Value::Int(load_addr)),
            field(
                "build",
                Value::Block(vec![field("file_size", Value::Int(bytes.len() as u64))]),
            ),
        ],
    }
}

fn raw_items(
    bytes: &[u8],
    arch: &str,
    load_addr: u64,
    disassemble: bool,
    known: &Known,
) -> Vec<Item> {
    // x86 and AArch64: the hand-written decoders.
    if let Some(native) = super::native::Native::from_arch(arch)
        && disassemble
        && !bytes.is_empty()
        && let Some(items) = super::native::code_items(native, load_addr, bytes, known)
    {
        return items;
    }
    // Disassembled when a SLEIGH spec covers `arch`; Thumb is ARM's
    // language started in Thumb mode.
    let (language, modes) = match arch.to_ascii_lowercase().as_str() {
        "thumb" => (Some("ARM:LE:32:v8"), THUMB),
        "thumbeb" => (Some("ARM:BE:32:v8"), THUMB),
        _ => (super::sleigh::named_language(arch), &[][..]),
    };
    let modes: Vec<_> = modes.iter().map(|&m| (load_addr, m)).collect();
    let code = language
        .filter(|_| disassemble && !bytes.is_empty())
        .and_then(|lang| super::sleigh::code_items_with(lang, load_addr, bytes, &modes, known));
    if let Some(items) = code {
        return items;
    }
    bytes
        .chunks(BLOCK)
        .enumerate()
        .map(|(i, chunk)| Item::Raw {
            addr: load_addr + (i * BLOCK) as u64,
            bytes: chunk.to_vec(),
        })
        .collect()
}

/// [`decompile_raw_opaque`], pretty-printed.
#[must_use]
pub fn decompile_raw_opaque_to_text(bytes: &[u8], arch: &str, load_addr: u64) -> String {
    crate::ast::emit(&decompile_raw_opaque(bytes, arch, load_addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(bytes: &[u8], arch: &str) -> String {
        let text = decompile_raw_opaque_to_text(bytes, arch, 0x1000);
        let parsed = crate::translate::compile::parse(&text).unwrap();
        let lowered = crate::translate::compile::lower_to_raw(&parsed).unwrap();
        assert_eq!(lowered, bytes, "{text}");
        text
    }

    #[test]
    fn any_arch_name_compiles_back() {
        // No codec claims these names; the pinned bytes still lower.
        round_trip(&[0x0d, 0x00, 0x80, 0x01, 0x00, 0x90], "tricore");
        round_trip(&[0xcb, 0x00, 0xdb, 0x00], "c166");
    }

    #[cfg(feature = "sleigh")]
    #[test]
    fn thumb_decodes_in_thumb_mode() {
        // push {r4, lr}; movs r0, #1; pop {r4, pc}; bx lr
        let text = round_trip(&[0x10, 0xb5, 0x01, 0x20, 0x10, 0xbd, 0x70, 0x47], "thumb");
        assert!(text.contains("bx lr"), "{text}");
        assert!(text.contains("push"), "{text}");
        let text = round_trip(&[0xb5, 0x10, 0x20, 0x01, 0xbd, 0x10, 0x47, 0x70], "thumbeb");
        assert!(text.contains("bx lr"), "{text}");
    }
}
