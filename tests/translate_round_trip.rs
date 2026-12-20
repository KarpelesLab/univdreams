//! Source-level round-trip property tests.
//!
//! These defend the contract:
//!
//! > * `parse(emit(ast))` is structurally equal to `ast`.
//! > * `emit(parse(canonical_text))` is byte-equal to `canonical_text`.

use univdreams::ast::{Field, FnDecl, Item, Module, Stmt, UdFile, Value, emit};
use univdreams::translate::compile::parse;

fn sample_ast() -> UdFile {
    UdFile::new(
        Module::new(vec![
            Field::new("arch", Value::String("x86_64".into())),
            Field::new("abi", Value::String("sysv".into())),
            Field::new("bits", Value::Int(64)),
            Field::new(
                "build",
                Value::Block(vec![
                    Field::new("e_flags", Value::Int(0)),
                    Field::new(
                        "e_ident",
                        Value::List(vec![Value::Int(0x7f), Value::Int(0x45)]),
                    ),
                ]),
            ),
        ]),
        vec![
            Item::Comment("note: handcrafted".into()),
            Item::Function(FnDecl::new(
                Some(0x1080),
                "_start",
                vec![
                    Stmt::asm("endbr64", vec![0xf3, 0x0f, 0x1e, 0xfa]),
                    Stmt::Comment("block: 0x1084".into()),
                    Stmt::asm("xor rax, rax", vec![0x48, 0x31, 0xc0]),
                    Stmt::asm("ret", vec![0xc3]),
                ],
            )),
            Item::Function(FnDecl::new(
                Some(0x1100),
                "main",
                vec![Stmt::asm("ret", vec![0xc3])],
            )),
        ],
    )
}

#[test]
fn parse_of_emit_equals_ast() {
    let ast = sample_ast();
    let text = emit(&ast);
    let reparsed = parse(&text).expect("parse emitted text");
    assert_eq!(
        reparsed, ast,
        "parse(emit(ast)) was not structurally equal to ast"
    );
}

#[test]
fn emit_of_parse_is_idempotent() {
    let ast = sample_ast();
    let text = emit(&ast);
    let reparsed = parse(&text).expect("parse");
    let reemitted = emit(&reparsed);
    assert_eq!(
        reemitted, text,
        "emit(parse(canonical)) diverged from canonical"
    );
}

/// Negative test: malformed input is rejected with a position.
#[test]
fn missing_closing_brace_errors_with_line() {
    let src = "@module {\n    arch: \"x86_64\",\n";
    let err = parse(src).unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("line"),
        "expected error message to mention a line, got {msg:?}"
    );
}
