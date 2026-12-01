use crate::sleigh::parse::ast;
use crate::sleigh::runtime::{DisplaySegment, semantics::Local};

use crate::sleigh::compile::{Context, constructor::Scope, symbols::SymbolKind};

pub(crate) fn resolve(
    ctx: &mut Context,
    scope: &Scope,
    constructor: &ast::Constructor,
    address: Option<(u32, u8)>,
) -> Result<(u32, u32), String> {
    let mut display = vec![];
    if let Some(mnemonic) = &constructor.mnemonic {
        display.push(DisplaySegment::Literal(ctx.add_string(mnemonic)));
    }

    for entry in &constructor.display {
        display.push(resolve_segment(ctx, scope, entry)?);
    }

    // univdreams: a constructor whose one operand shown is the field it
    // exports as an address shows an address, as Ghidra does (it "fixes"
    // the constant into the exported handle).
    if let Some((field, size)) = address {
        let mut operands = display
            .iter_mut()
            .filter(|x| matches!(x, DisplaySegment::Field(_) | DisplaySegment::Subtable(_)));
        if let (Some(only), None) = (operands.next(), operands.next()) {
            if *only == DisplaySegment::Field(field) {
                *only = DisplaySegment::Address(field, size);
            }
        }
    }

    Ok(ctx.cache.add_display_segment(&display, &mut ctx.data))
}

fn resolve_segment(
    ctx: &mut Context,
    scope: &Scope,
    entry: &ast::DisplaySegment,
) -> Result<DisplaySegment, String> {
    Ok(match entry {
        ast::DisplaySegment::Ident(ident) => match scope.lookup(*ident) {
            Some(Local::Field(field)) => DisplaySegment::Field(field),
            Some(Local::Subtable(index)) => DisplaySegment::Subtable(index),
            _ => {
                // Registers in the display segment are just treated as literals
                let _ = scope
                    .globals
                    .lookup_kind(*ident, SymbolKind::Register)
                    .map_err(|e| format!("Error resolving segment: {e}"))?;
                DisplaySegment::Literal(ctx.add_string(scope.globals.parser.get_ident_str(*ident)))
            }
        },
        ast::DisplaySegment::Literal(value) => DisplaySegment::Literal(ctx.add_string(value)),
    })
}
