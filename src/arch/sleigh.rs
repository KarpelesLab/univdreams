//! Instruction decoding through Ghidra's SLEIGH processor specifications.
//!
//! The specifications (`sleigh-specs/`, Apache-2.0, from Ghidra) are
//! embedded when the `sleigh` feature is on, and compiled on first use
//! by the vendored SLEIGH engine (from icicle-emu). Every language their
//! `.ldefs` files declare is available by its Ghidra id, such as
//! `ARM:LE:32:v8` or `Hexagon:LE:32:default`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use crate::sleigh::runtime::{Runtime, RuntimeConfig, SleighData};

/// Every embedded spec file: (path under `sleigh-specs/`, contents).
static FILES: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/sleigh_specs.rs"));

/// A language a `.ldefs` file declares.
#[derive(Debug, Clone)]
pub struct LanguageDef {
    /// Ghidra's id: `processor:endian:size:variant`.
    pub id: String,
    pub processor: String,
    pub big_endian: bool,
    /// Address size in bits.
    pub size: u32,
    pub variant: String,
    /// The directory under `sleigh-specs/` holding its files.
    dir: String,
    slaspec: String,
    pspec: String,
}

/// Every language the embedded specifications declare.
#[must_use]
pub fn languages() -> &'static [LanguageDef] {
    static LANGUAGES: OnceLock<Vec<LanguageDef>> = OnceLock::new();
    LANGUAGES.get_or_init(|| {
        FILES
            .iter()
            .filter(|(path, _)| {
                std::path::Path::new(path)
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("ldefs"))
            })
            .flat_map(|(path, text)| {
                let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
                parse_ldefs(dir, text)
            })
            .collect()
    })
}

/// The `<language>` entries of an `.ldefs` file in `dir`.
fn parse_ldefs(dir: &str, text: &str) -> Vec<LanguageDef> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<language ") {
        rest = &rest[start..];
        let Some(end) = rest.find('>') else { break };
        let attrs = attributes(&rest[..end]);
        rest = &rest[end..];
        let get = |name: &str| attrs.get(name).cloned().unwrap_or_default();
        let slafile = get("slafile");
        out.push(LanguageDef {
            id: get("id"),
            processor: get("processor"),
            big_endian: get("endian") == "big",
            size: get("size").parse().unwrap_or(0),
            variant: get("variant"),
            dir: dir.to_string(),
            slaspec: format!(
                "{}.slaspec",
                slafile.strip_suffix(".sla").unwrap_or(&slafile)
            ),
            pspec: get("processorspec"),
        });
    }
    out
}

/// The `name="value"` attributes of an XML start tag.
fn attributes(tag: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut rest = tag;
    while let Some(eq) = rest.find("=\"") {
        let name = rest[..eq]
            .rsplit(|c: char| c.is_whitespace())
            .next()
            .unwrap_or("");
        let value_start = eq + 2;
        let Some(len) = rest[value_start..].find('"') else {
            break;
        };
        out.insert(
            name.to_string(),
            rest[value_start..value_start + len].to_string(),
        );
        rest = &rest[value_start + len + 1..];
    }
    out
}

/// The initial context values a `.pspec` sets: `(field, value)`.
fn pspec_context(text: &str) -> Vec<(String, i64)> {
    let Some(start) = text.find("<context_set") else {
        return Vec::new();
    };
    let body = &text[start..];
    let body = &body[..body.find("</context_set>").unwrap_or(body.len())];
    body.split("<set ")
        .skip(1)
        .filter_map(|set| {
            let attrs = attributes(&set[..set.find('>').unwrap_or(set.len())]);
            let val = attrs.get("val")?;
            let val = match val.strip_prefix("0x") {
                Some(hex) => i64::from_str_radix(hex, 16).ok()?,
                None => val.parse().ok()?,
            };
            Some((attrs.get("name")?.clone(), val))
        })
        .collect()
}

fn file(path: &str) -> Option<&'static str> {
    FILES
        .iter()
        .find(|(p, _)| *p == path)
        .map(|(_, text)| *text)
}

/// The spec files of one directory, for the SLEIGH preprocessor.
struct Embedded {
    dir: String,
}

/// `name` in `dir`, or in its parent: deprecated languages' `.ldefs`
/// sit in an `old/` subdirectory but name the main specs.
fn file_in(dir: &str, name: &str) -> Option<&'static str> {
    file(&format!("{dir}/{name}")).or_else(|| {
        let (parent, _) = dir.rsplit_once('/')?;
        file(&format!("{parent}/{name}"))
    })
}

impl crate::sleigh::parse::Input for Embedded {
    fn open(&mut self, name: &str) -> std::io::Result<String> {
        // A last line without its newline (HC12.slaspec, ending on its
        // `@include`) is still a line to the preprocessor.
        file_in(&self.dir, name)
            .map(|text| format!("{text}\n"))
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, name.to_string()))
    }
}

/// A compiled language.
pub struct Language {
    pub def: LanguageDef,
    sleigh: SleighData,
    initial_ctx: u128,
    /// The [`HALFSLOT`] context field, if the language has one.
    halfslot: Option<crate::sleigh::runtime::ContextField>,
    /// Per constructor: whether its p-code branches.
    branches: Vec<bool>,
}

/// Context field that univdreams' own specs (M32R) use for "this
/// instruction starts in the second halfword of a word". Ghidra flows it
/// from one instruction to the next with `globalset`; the decoder here
/// sets it from the address itself, so bytes that don't decode can't
/// put the code after them out of step.
pub const HALFSLOT: &str = "halfslot";

impl std::fmt::Debug for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Language")
            .field("def", &self.def)
            .finish_non_exhaustive()
    }
}

/// A language compiled, or why it couldn't be.
type Compiled = Result<Arc<Language>, String>;

/// Ghidra's AArch64 language. A64 instructions are little-endian
/// whatever the data byte order, so this one reads every image's code.
pub const AARCH64: &str = "AARCH64:LE:64:v8A";

/// [`AARCH64`] compiled once for the life of the process, if it
/// compiles.
#[must_use]
pub fn aarch64() -> Option<&'static Language> {
    static LANG: OnceLock<Option<Arc<Language>>> = OnceLock::new();
    LANG.get_or_init(|| language(AARCH64).ok()).as_deref()
}

/// The text of the A64 instruction `word` at `addr`, as Ghidra's
/// specification writes it; `None` if it doesn't decode (unallocated
/// encodings, or ones the specification lacks).
#[must_use]
pub fn aarch64_text(word: u32, addr: u64) -> Option<String> {
    use std::cell::RefCell;
    thread_local! {
        static D: RefCell<Option<Disassembler<'static>>> =
            RefCell::new(aarch64().map(Language::disassembler));
    }
    D.with(|d| {
        let mut d = d.borrow_mut();
        let d = d.as_mut()?;
        // The engine asserts on some encodings: a word it can't handle
        // has no text.
        let decoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            d.decode(&word.to_le_bytes(), addr)
        }));
        let Ok(decoded) = decoded else {
            // Start again from a clean state.
            *d = d.lang.disassembler();
            return None;
        };
        let (len, text) = decoded?;
        (len == 4).then_some(text)
    })
}

/// Compile (once) the language with Ghidra id `id`.
pub fn language(id: &str) -> Result<Arc<Language>, String> {
    static CACHE: OnceLock<Mutex<HashMap<String, Compiled>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Mutex::default);
    if let Some(found) = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(id)
    {
        return found.clone();
    }
    // The engine asserts on some inputs it doesn't support; a spec it
    // can't handle is an error, not a crash.
    let compiled = std::panic::catch_unwind(|| compile(id))
        .unwrap_or_else(|_| Err(format!("SLEIGH engine panicked compiling `{id}`")))
        .map(Arc::new);
    cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(id.to_string(), compiled.clone());
    compiled
}

fn compile(id: &str) -> Result<Language, String> {
    let def = languages()
        .iter()
        .find(|l| l.id == id)
        .ok_or_else(|| format!("no SLEIGH language `{id}`"))?
        .clone();
    let mut parser = crate::sleigh::parse::Parser::new(
        Embedded {
            dir: def.dir.clone(),
        },
        &["ICICLE"],
    );
    if let Err(e) = parser.include_file(def.slaspec.clone()) {
        return Err(format!("{}", parser.error_formatter(e)));
    }
    // `SLEIGH_VERBOSE=1` prints the constructors the engine leaves out.
    let verbose = std::env::var_os("SLEIGH_VERBOSE").is_some();
    let sleigh = crate::sleigh::compile::build_inner(parser, verbose)?;
    let mut initial_ctx = 0u128;
    let pspec = file_in(&def.dir, &def.pspec).unwrap_or("");
    for (name, val) in pspec_context(pspec) {
        if let Some(field) = sleigh.get_context_field(&name) {
            field.field.set(&mut initial_ctx, val);
        }
    }
    let halfslot = sleigh.get_context_field(HALFSLOT);
    let branches = sleigh
        .constructors
        .iter()
        .map(|c| {
            let (lo, hi) = c.semantics;
            sleigh
                .semantics
                .get(lo as usize..hi as usize)
                .unwrap_or_default()
                .iter()
                .any(|a| {
                    matches!(
                        a,
                        crate::sleigh::runtime::semantics::SemanticAction::Op {
                            op: crate::sleigh::pcode::Op::Branch(_),
                            ..
                        }
                    )
                })
        })
        .collect();
    Ok(Language {
        def,
        sleigh,
        initial_ctx,
        halfslot,
        branches,
    })
}

impl Language {
    /// The spec's `define alignment`: instructions start at multiples of
    /// it.
    #[must_use]
    pub fn alignment(&self) -> usize {
        usize::from(self.sleigh.alignment).max(1)
    }

    /// Whether instructions are grouped in packets (Hexagon): words
    /// decode in the context of the ones before them in their packet,
    /// and [`Disassembler::ends_packet`] says where a packet ends.
    #[must_use]
    pub fn has_packets(&self) -> bool {
        self.def.processor == "Hexagon"
    }

    /// Whether code addresses count bytes: false for word-addressed code
    /// (AVR, PIC), whose branch targets aren't byte addresses.
    #[must_use]
    pub fn byte_addressed(&self) -> bool {
        self.sleigh.default_space_word_size <= 1
    }

    /// A disassembler starting from the language's initial context.
    #[must_use]
    pub fn disassembler(&self) -> Disassembler<'_> {
        Disassembler {
            lang: self,
            visited: Vec::new(),
            runtime: Runtime::new_with_config(&RuntimeConfig {
                context: self.initial_ctx,
                ignore_delay_slots: true,
                ..RuntimeConfig::default()
            }),
        }
    }
}

/// Where an instruction sends execution, from its p-code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Flow {
    /// The constant address a `CALL` goes to.
    pub call: Option<u64>,
    /// The constant address a branch (conditional or not) goes to.
    pub jump: Option<u64>,
    /// Execution never goes on to the next instruction: an
    /// unconditional jump or return.
    pub ends: bool,
}

/// Decodes instructions one at a time.
pub struct Disassembler<'a> {
    lang: &'a Language,
    runtime: Runtime,
    /// The constructors of the last instruction, for [`Self::flow`].
    visited: Vec<u32>,
}

impl std::fmt::Debug for Disassembler<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Disassembler")
            .field("lang", &self.lang.def.id)
            .finish_non_exhaustive()
    }
}

impl Disassembler<'_> {
    /// Set context field `name` (ARM's `TMode`) for the instructions
    /// decoded from now on. False if the language has no such field.
    pub fn set_context(&mut self, name: &str, value: i64) -> bool {
        let Some(field) = self.lang.sleigh.get_context_field(name) else {
            return false;
        };
        field.field.set(&mut self.runtime.context, value);
        true
    }

    /// Back to the language's initial context: the start of a packet,
    /// with no constant extender pending.
    pub fn reset(&mut self) {
        self.runtime.context = self.lang.initial_ctx;
    }

    /// For a language with packets, whether the word at the start of
    /// `bytes` ends its packet: Hexagon's parse bits (15:14) are `11`,
    /// or `00` for a duplex, which is always last.
    #[must_use]
    pub fn ends_packet(&self, bytes: &[u8]) -> bool {
        bytes.get(1).is_none_or(|&b| matches!(b >> 6, 0b00 | 0b11))
    }

    /// The instruction at the start of `bytes`, loaded at `addr`: its
    /// length and text. `None` if the bytes don't decode.
    pub fn decode(&mut self, bytes: &[u8], addr: u64) -> Option<(usize, String)> {
        // The engine copies what it's given; no instruction is longer
        // than this, and copying the rest of a large image per
        // instruction would make a sweep quadratic.
        const WINDOW: usize = 64;
        let bytes = &bytes[..bytes.len().min(WINDOW)];
        let sleigh = &self.lang.sleigh;
        if let Some(field) = self.lang.halfslot {
            field
                .field
                .set(&mut self.runtime.context, i64::from(addr & 2 != 0));
        }
        let insn = self.runtime.decode(sleigh, addr, bytes)?;
        let mut len = usize::try_from(insn.inst_next.checked_sub(insn.inst_start)?).ok()?;
        // With delay slots ignored, the engine counts the slot as one
        // more instruction of the same size; it's decoded on its own.
        if insn.has_delay_slot() {
            len /= 2;
        }
        if len == 0 || len > bytes.len() {
            return None;
        }
        let text = self.runtime.disasm(sleigh)?.trim_end().to_string();
        Some((len, text))
    }

    /// The [`Flow`] of the instruction [`Self::decode`] last decoded,
    /// from its p-code; the default if it doesn't lift.
    pub fn flow(&mut self) -> Flow {
        use crate::sleigh::pcode::{BranchHint, Op, Value};
        let mut flow = Flow::default();
        // Lifting costs: only instructions whose p-code branches are.
        self.visited.clear();
        self.runtime
            .get_instruction()
            .root(&self.lang.sleigh)
            .append_visited_constructors(&mut self.visited);
        let branches = &self.lang.branches;
        if !self
            .visited
            .iter()
            .any(|&c| branches.get(c as usize).copied().unwrap_or(true))
        {
            return flow;
        }
        let Ok(block) = self.runtime.lift(&self.lang.sleigh) else {
            return flow;
        };
        let mut conditional = false;
        let mut unconditional = false;
        for insn in &block.instructions {
            match insn.op {
                Op::Branch(hint) => {
                    let [cond, target] = insn.inputs.get();
                    let always = matches!(cond, Value::Const(c, _) if c != 0);
                    if let Value::Const(to, _) = target {
                        match hint {
                            BranchHint::Call => flow.call = flow.call.or(Some(to)),
                            _ => flow.jump = flow.jump.or(Some(to)),
                        }
                    }
                    if hint != BranchHint::Call {
                        if always {
                            unconditional = true;
                        } else {
                            conditional = true;
                        }
                    }
                }
                Op::PcodeBranch(_) => conditional = true,
                _ => {}
            }
        }
        flow.ends = unconditional && !conditional;
        flow
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn languages_are_declared() {
        let ids: Vec<&str> = languages().iter().map(|l| l.id.as_str()).collect();
        for id in ["ARM:LE:32:v8", "MIPS:BE:32:default", "Xtensa:LE:32:default"] {
            assert!(
                ids.contains(&id),
                "{id} missing from {} languages",
                ids.len()
            );
        }
    }

    #[test]
    fn arm_decodes() {
        let arm = language("ARM:LE:32:v8").expect("compile ARM");
        let mut d = arm.disassembler();
        // mov r0, #1 ; bx lr
        let code = [0x01, 0x00, 0xa0, 0xe3, 0x1e, 0xff, 0x2f, 0xe1];
        let (len, text) = d.decode(&code, 0x1000).unwrap();
        assert_eq!(len, 4);
        assert_eq!(text, "mov r0,#0x1");
        let (len, text) = d.decode(&code[4..], 0x1004).unwrap();
        assert_eq!(len, 4);
        assert_eq!(text, "bx lr");
        assert!(d.flow().ends);
    }

    #[test]
    fn flow_from_pcode() {
        // ARM: bl 0x2000 ; bne 0x1000 ; b 0x1000
        let arm = language("ARM:LE:32:v8").unwrap();
        let mut d = arm.disassembler();
        let check = |d: &mut Disassembler<'_>, code: &[u8], at: u64, want: Flow| {
            d.decode(code, at).unwrap();
            assert_eq!(d.flow(), want, "{code:02x?}");
        };
        let call = |to| Flow {
            call: Some(to),
            ..Flow::default()
        };
        check(&mut d, &[0xfe, 0x03, 0x00, 0xeb], 0x1000, call(0x2000));
        let jump = |to, ends| Flow {
            jump: Some(to),
            ends,
            ..Flow::default()
        };
        check(
            &mut d,
            &[0xfe, 0xff, 0xff, 0x1a],
            0x1000,
            jump(0x1000, false),
        );
        check(
            &mut d,
            &[0xfe, 0xff, 0xff, 0xea],
            0x1000,
            jump(0x1000, true),
        );
        // MIPS: jal 0x400100 (its delay slot decodes on its own)
        let mips = language("MIPS:BE:32:default").unwrap();
        let mut d = mips.disassembler();
        check(
            &mut d,
            &[0x0c, 0x10, 0x00, 0x40],
            0x40_0000,
            call(0x40_0100),
        );
        // jr ra
        d.decode(&[0x03, 0xe0, 0x00, 0x08], 0x40_0000).unwrap();
        assert!(d.flow().ends);
        // SH-4: bsr (disp 0x10 words) ; rts
        let sh = language("SuperH4:BE:32:default").unwrap();
        let mut d = sh.disassembler();
        check(&mut d, &[0xb0, 0x10], 0x1000, call(0x1024));
        d.decode(&[0x00, 0x0b], 0x1000).unwrap();
        assert!(d.flow().ends);
        assert!(arm.byte_addressed());
        assert!(!language("avr8:LE:16:extended").unwrap().byte_addressed());
    }

    #[test]
    fn languages_with_engine_gaps_decode() {
        // Each names registers outside the register space (CSRs, I/O,
        // system registers).
        for (id, code, want) in [
            // addi a0,a0,0x1 ; ret
            (
                "RISCV:LE:32:default",
                &[0x13, 0x05, 0x15, 0x00][..],
                "addi a0,a0,0x1",
            ),
            ("RISCV:LE:64:default", &[0x67, 0x80, 0x00, 0x00][..], "ret"),
            // csrr a0,mstatus
            ("RISCV:LE:32:default", &[0x73, 0x25, 0x00, 0x30][..], "csrr"),
            // AVR: ret, pop r16 (their p-code doesn't build in the
            // engine; they still decode)
            ("avr8:LE:16:extended", &[0x08, 0x95][..], "ret"),
            ("avr8:LE:16:extended", &[0x0f, 0x91][..], "pop R16"),
            // ARM blx #imm: a globalset to a computed address
            ("ARM:LE:32:v8", &[0x00, 0x00, 0x00, 0xfa][..], "blx"),
            // Context wider than 64 bits: Hexagon `jumpr LR`, PA-RISC `bv (rp)`
            (
                "Hexagon:LE:32:default",
                &[0x00, 0xc0, 0x9f, 0x52][..],
                "jumpr LR",
            ),
            (
                "pa-risc:BE:32:default",
                &[0xe8, 0x40, 0xc0, 0x00][..],
                "BV (rp)",
            ),
            // V850: jmp [lp]
            ("V850:LE:32:default", &[0x7f, 0x00][..], "jmp"),
            // Alpha (third-party spec): ret zero,(ra),1
            ("21264:LE:64:unix", &[0x01, 0x80, 0xfa, 0x6b][..], "RET"),
            // ... and its branches: `loc`, a register, set by a
            // disassembly action. br at,-0x24
            (
                "21264:LE:64:unix",
                &[0xf7, 0xff, 0x9f, 0xc3][..],
                "BR at, 0xfe0",
            ),
            // z/Architecture (generated from LLVM): stmg %r6,%r15,48(%r15)
            (
                "s390:BE:64:default",
                &[0xeb, 0x6f, 0xf0, 0x30, 0x00, 0x24][..],
                "stmg %r6,%r15,0x30(%r15)",
            ),
            // vgef: a vector index register in the address
            (
                "s390:BE:64:default",
                &[0xe7, 0x12, 0x23, 0x45, 0x00, 0x13][..],
                "vgef %v1,0x345(%v2,%r2),0x0",
            ),
            // An unknown opcode still has the length its top bits say.
            (
                "s390:BE:32:default",
                &[0xe7, 0x12, 0x23, 0x45, 0x00, 0xff][..],
                ".byte 0xe7, 0x12",
            ),
        ] {
            let lang = language(id).unwrap_or_else(|e| panic!("{id}: {e}"));
            let (len, text) = lang
                .disassembler()
                .decode(code, 0x1000)
                .unwrap_or_else(|| panic!("{id}: {code:02x?} doesn't decode"));
            assert_eq!(len, code.len(), "{id}: {text}");
            assert!(text.starts_with(want), "{id}: {text}");
        }
    }

    #[test]
    fn languages_with_grammar_gaps_compile() {
        // Each used a construct the vendored parser lacked: `if` with a
        // compound condition (SH-4, MCS96), a store to a computed address
        // (TriCore), `return [expr]` (PIC24), a sizeless call target
        // (M16C), space attributes out of order (PIC-16), `_` in attach
        // values (80251), a last line without newline (HC12), partially
        // overlapping registers (CR16C, Dalvik).
        for id in [
            "SuperH4:LE:32:default",
            "MCS96:LE:16:default",
            "tricore:LE:32:default",
            "PIC-24F:LE:24:default",
            "M16C/60:LE:16:default",
            "PIC-16:LE:16:PIC-16F",
            "80251:BE:24:default",
            "HC-12:BE:16:default",
            "CR16C:LE:16:default",
            "Dalvik:LE:32:default",
        ] {
            language(id).unwrap_or_else(|e| panic!("{id}: {e}"));
        }
        // SH-4: rts ; nop -- the delay slot decodes on its own.
        let sh4 = language("SuperH4:LE:32:default").unwrap();
        let mut d = sh4.disassembler();
        let code = [0x0b, 0x00, 0x09, 0x00];
        assert_eq!(d.decode(&code, 0x1000), Some((2, "rts".to_string())));
        assert_eq!(d.decode(&code[2..], 0x1002), Some((2, "nop".to_string())));
    }

    /// Decode `code` with `id` from `addr`: each instruction's length and
    /// text.
    fn listing(id: &str, code: &[u8], addr: u64) -> Vec<(usize, String)> {
        let lang = language(id).unwrap_or_else(|e| panic!("{id}: {e}"));
        let mut d = lang.disassembler();
        let mut out = Vec::new();
        let mut off = 0;
        while off < code.len() {
            let (len, text) = d
                .decode(&code[off..], addr + off as u64)
                .unwrap_or_else(|| panic!("{id}: {:02x?} doesn't decode", &code[off..]));
            out.push((len, text));
            off += len;
        }
        out
    }

    #[test]
    fn constraints_after_a_prefix_subtable() {
        // A constraint after a subtable (`PAGE2; op=0x22`, `op0_8=0xdd;
        // op0_8=0xcb; ixMem8; op0_8=0xde`) is checked past the subtable's
        // bytes; it was checked at the subtable's start, so these didn't
        // decode.
        let got = listing(
            "6809:BE:16:default",
            &[
                0x10, 0x22, 0x00, 0x10, 0x10, 0x8e, 0x12, 0x34, 0x11, 0x83, 0x00, 0x01,
            ],
            0,
        );
        let want = [(4, "LBHI 0x14"), (4, "LDY #0x1234"), (4, "CMPU #0x1")];
        let got: Vec<(usize, &str)> = got.iter().map(|(n, t)| (*n, t.as_str())).collect();
        assert_eq!(got, want);
        let got = listing(
            "z80:LE:16:default",
            &[0xdd, 0xcb, 0x02, 0xde, 0xfd, 0xcb, 0x00, 0x7e],
            0,
        );
        let want = [(4, "SET 0x3,(IX+0x2)"), (4, "BIT 0x7,(IY+0x0)")];
        let got: Vec<(usize, &str)> = got.iter().map(|(n, t)| (*n, t.as_str())).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn c166_decodes() {
        // mov r4,#0x1234 ; jmpr cc_NZ,+2 words ; bset psw.11 ;
        // mov [r0+#0x8],r10 ; calls 0x82,0x4 ; extp r5,#2 ; rets
        let code = [
            0xe6, 0xf4, 0x34, 0x12, 0x3d, 0x02, 0xbf, 0x88, 0xc4, 0xa0, 0x08, 0x00, 0xda, 0x82,
            0x04, 0x00, 0xdc, 0x55, 0xdb, 0x00,
        ];
        let got = listing("C166:LE:24:default", &code, 0x80_0000);
        let want = [
            (4, "mov r4,#0x1234"),
            (2, "jmpr cc_NZ,0x80000a"),
            (2, "bset psw.11"),
            (4, "mov [r0+#0x8],r10"),
            (4, "calls 0x820004"),
            (2, "extp r5,#0x2"),
            (2, "rets"),
        ];
        let got: Vec<(usize, &str)> = got.iter().map(|(n, t)| (*n, t.as_str())).collect();
        assert_eq!(got, want);
        // A byte constraint after an operand: MOVB reg,#data8 needs a zero
        // fourth byte.
        let lang = language("C166:LE:24:default").unwrap();
        assert_eq!(
            lang.disassembler().decode(&[0xe7, 0xf8, 0xff, 0x01], 0),
            None
        );
    }

    #[test]
    fn m32r_decodes() {
        // ld24 r0,#0x1234 ; [mv r1,r2 || add r3,r4] ; bra 0x0 ; ld r5,@(8,sp)
        // ; jmp lr -> nop
        let code = [
            0xe0, 0x00, 0x12, 0x34, 0x11, 0x82, 0x83, 0xa4, 0x7f, 0xfe, 0x70, 0x00, 0xa5, 0xcf,
            0x00, 0x08, 0x1f, 0xce, 0x70, 0x00,
        ];
        let got = listing("M32R:BE:32:default", &code, 0);
        let want = [
            (4, "ld24 r0,#0x1234"),
            (2, "mv r1,r2"),
            (2, "add r3,r4"),
            (2, "bra 0x0"),
            (2, "nop"),
            (4, "ld r5,@(0x8,sp)"),
            (2, "jmp lr"),
            (2, "nop"),
        ];
        let got: Vec<(usize, &str)> = got.iter().map(|(n, t)| (*n, t.as_str())).collect();
        assert_eq!(got, want);
        // The second slot is 16-bit whatever its first bit says; a word
        // starting with it set is one 32-bit instruction.
        let lang = language("M32R:BE:32:default").unwrap();
        let mut d = lang.disassembler();
        assert_eq!(d.decode(&[0x83, 0xa4], 2), Some((2, "add r3,r4".into())));
        assert_eq!(
            d.decode(&[0x83, 0xa4, 0, 0], 0),
            Some((4, "add3 r3,r4,#0x0".into()))
        );
    }

    #[test]
    fn arc_decodes() {
        // 32-bit instructions are two little-endian halfwords, high one
        // first; a source register 62 is a long immediate after them.
        // mov r1,pcl ; nop_s ; add r16,r13,0x803c30 ;
        // ld_s r1,[r15,0x5c] ; bl.d (s25) ; j_s [blink]
        let code = [
            0x0a, 0x21, 0xc0, 0x0f, 0xe0, 0x78, 0x00, 0x25, 0x90, 0x1f, 0x80, 0x00, 0x30, 0x3c,
            0x37, 0x87, 0x7e, 0x09, 0xe0, 0x08, 0xe0, 0x7e,
        ];
        for id in ["ARC:LE:32:ARCompact", "ARC:LE:32:ARCv2"] {
            let got = listing(id, &code, 0);
            let lens: Vec<usize> = got.iter().map(|(n, _)| *n).collect();
            assert_eq!(lens, [4, 2, 8, 2, 4, 2], "{id}: {got:?}");
            assert_eq!(got[2].1, "add r16,r13,0x803c30", "{id}");
            assert_eq!(got[5].1, "j_s [blink]", "{id}");
        }
        // Majors 0x08-0x0B are 32-bit in ARCompact, 16-bit in ARCv2:
        // mov_s r8,r0 (ARCv2), with h = 30 a long immediate.
        let v2 = language("ARC:LE:32:ARCv2").unwrap();
        let mut d = v2.disassembler();
        assert_eq!(d.decode(&[0x08, 0x40], 0), Some((2, "mov_s r8,r0".into())));
        let (len, text) = d.decode(&[0xc3, 0x40, 0x34, 0x12, 0x78, 0x56], 0).unwrap();
        assert_eq!((len, text.as_str()), (6, "mov_s r0,0x12345678"));
        let compact = language("ARC:LE:32:ARCompact").unwrap();
        let (len, _) = compact
            .disassembler()
            .decode(&[0x08, 0x40, 0, 0], 0)
            .unwrap();
        assert_eq!(len, 4);
    }

    #[test]
    fn aarch64_decodes() {
        let lang = aarch64().expect("AArch64 compiles");
        assert_eq!(lang.alignment(), 4);
        let mut d = lang.disassembler();
        for (word, want) in [
            (0xa9bf_7bfd_u32, "stp x29, x30, [sp, #-0x10]!"),
            (0x9100_03fd, "mov x29, sp"),
            (0xf940_0000, "ldr x0, [x0]"),
            (0x5280_0020, "mov w0, #0x1"),
            (0x531a_6408, "lsl w8, w0, #0x6"),
            // Preferred aliases, as GNU objdump picks them (univdreams'
            // changes to the specification).
            (0x3306_0509, "bfi w9, w8, #0x1a, #0x2"),
            (0xb37f_03e0, "bfc x0, #0x1, #0x1"),
            (0x321d_03e0, "orr w0, wzr, #0x8"),
            (0xb240_bfe0, "orr x0, xzr, #0xffffffffffff"),
            (0x3200_c3ea, "mov w10, #0x1010101"),
            (0xb240_7fe0, "mov x0, #0xffffffff"),
            (0x4ea1_1c20, "mov v0.16B, v1.16B"),
            (0xd538_521c, "mrs x28, esr_el1"),
            (0xd503_233f, "paciasp"),
            (0xd503_201f, "nop"),
        ] {
            let got = d.decode(&word.to_le_bytes(), 0x1000);
            assert_eq!(got, Some((4, want.to_string())), "{word:08x}");
            assert_eq!(d.flow(), Flow::default(), "{word:08x}");
        }
        // Flow from p-code: bl +8 is a call, b.ne a jump, ret an end.
        d.decode(&0x9400_0002_u32.to_le_bytes(), 0x1000).unwrap();
        assert_eq!(d.flow().call, Some(0x1008));
        d.decode(&0x5400_0041_u32.to_le_bytes(), 0x1000).unwrap();
        assert_eq!((d.flow().jump, d.flow().ends), (Some(0x1008), false));
        assert_eq!(
            d.decode(&0xd65f_03c0_u32.to_le_bytes(), 0x1000),
            Some((4, "ret".into()))
        );
        assert!(d.flow().ends);
        // The shared per-thread decoder.
        assert_eq!(
            aarch64_text(0x9400_0002, 0x4000).as_deref(),
            Some("bl 0x4008")
        );
    }

    #[test]
    fn deprecated_languages_find_their_specs() {
        language("RISCV:LE:64:RV64I").expect("compile");
    }

    #[test]
    fn pspec_context_values() {
        let ctx = pspec_context(
            r#"<context_data><context_set space="ram">
            <set name="TMode" val="0" description="x"/><set name="LRset" val="0x1"/>
            </context_set></context_data>"#,
        );
        assert_eq!(ctx, [("TMode".into(), 0), ("LRset".into(), 1)]);
    }
}
#[cfg(test)]
mod survey {
    #[test]
    #[ignore = "survey"]
    fn compile_all() {
        let mut seen = std::collections::HashSet::new();
        for l in super::languages() {
            if !seen.insert((l.dir.clone(), l.slaspec.clone())) {
                continue;
            }
            let t = std::time::Instant::now();
            match super::language(&l.id) {
                Ok(lang) if std::env::var_os("SURVEY_PATTERNS").is_some() => {
                    for (m, matcher) in lang.sleigh.matchers.iter().enumerate() {
                        for (pos, c) in matcher.cases.iter().enumerate() {
                            println!(
                                "PAT {} {m} {pos} {} {:x}/{:x} {:x}/{:x}",
                                l.id,
                                c.constructor,
                                c.token.bits,
                                c.token.mask,
                                c.context.bits,
                                c.context.mask
                            );
                        }
                    }
                }
                Ok(_) => println!("OK   {:40} {:?}", l.id, t.elapsed()),
                Err(e) if std::env::var_os("SURVEY_FULL").is_some() => {
                    println!("FAIL {:40} {e}", l.id);
                }
                Err(e) => println!(
                    "FAIL {:40} {}",
                    l.id,
                    e.lines()
                        .next()
                        .unwrap_or("")
                        .chars()
                        .take(150)
                        .collect::<String>()
                ),
            }
        }
    }
}
