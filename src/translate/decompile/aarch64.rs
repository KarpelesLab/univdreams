//! AArch64 function-body builder.
//!
//! v0 mirrors the shape of `build_function` for x86 but is much
//! simpler: the aarch64 backend doesn't yet do prologue/epilogue
//! lifting, call-site analysis, or if/else grouping. Each decoded
//! instruction emits one `@asm` line whose text comes from
//! [`crate::arch::aarch64::format_text`] (a placeholder that names
//! recognised flow-control mnemonics and falls back to
//! `<arm64 0xXXXXXXXX>` for everything else).
//!
//! Direct calls and unconditional branches still get the standard
//! `// -> name` annotations when the target is a known function —
//! that's format-agnostic and uses `name_at` only.

use std::collections::HashMap;

use crate::arch::aarch64::{DecodedInsn, InsnKind, format_text};
use crate::ast::{FnDecl, Stmt};
use crate::ir::Function;
use crate::translate::decompile::data_lookup::DataLookup;

/// Build a `FnDecl` from a lifted AArch64 function.
#[must_use]
pub fn build_function(
    f: &Function<DecodedInsn>,
    name_at: &HashMap<u64, String>,
    data: &dyn DataLookup,
) -> FnDecl {
    let mut body = Vec::new();
    for block in &f.blocks {
        for insn in &block.insns {
            body.push(Stmt::asm(format_text(insn), insn.bytes.to_vec()));
            if let Some(annotation) = call_or_branch_annotation(insn, name_at, data) {
                body.push(Stmt::Comment(annotation));
            }
        }
    }
    FnDecl {
        addr: Some(f.addr.0),
        name: f.name.clone(),
        attrs: Vec::new(),
        locals: Vec::new(),
        signature: None,
        body,
    }
}

/// Format-agnostic annotation for direct branches/calls whose
/// target is a known function. In an object, the relocation names the
/// target; the encoded offset is only a placeholder.
fn call_or_branch_annotation(
    insn: &DecodedInsn,
    name_at: &HashMap<u64, String>,
    data: &dyn DataLookup,
) -> Option<String> {
    let (InsnKind::BranchLink { target } | InsnKind::BranchDirect { target }) = insn.kind else {
        return None;
    };
    let name = match data.reloc_ref(insn.addr.0, insn.bytes.len() as u64) {
        Some(r) => r
            .name
            .or_else(|| r.addr.and_then(|a| name_at.get(&a).cloned()))?,
        None => name_at.get(&target)?.clone(),
    };
    Some(format!("-> {name}"))
}
