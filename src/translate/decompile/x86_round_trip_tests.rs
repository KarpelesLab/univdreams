//! x86 functions lifted to source and compiled back, one at a time, the
//! way `decompile_verified` checks them: each shape here once lost or
//! changed bytes, which kept its function as `@raw`.

use std::collections::HashMap;

use crate::arch::x86::{Bitness, X86Codec, decode, lift_function};
use crate::ast::{Field, Item, Module, UdFile, Value};
use crate::translate::decompile::build_function::build_function;
use crate::translate::decompile::data_lookup::DataLookup;

/// One data section, `.rodata`, at `addr`.
struct Data {
    addr: u64,
    bytes: Vec<u8>,
}

impl DataLookup for Data {
    fn section_at(&self, vaddr: u64) -> Option<(&str, &[u8], usize)> {
        let off = usize::try_from(vaddr.checked_sub(self.addr)?).ok()?;
        (off < self.bytes.len()).then_some((".rodata", self.bytes.as_slice(), off))
    }
}

const NO_DATA: Data = Data {
    addr: 0,
    bytes: Vec::new(),
};

/// Lift `bytes` at `addr`, emit the source, parse and lower it back.
fn rebuild(bitness: Bitness, bytes: &[u8], addr: u64) -> (String, Vec<u8>) {
    rebuild_with(bitness, bytes, addr, &NO_DATA)
}

fn rebuild_with(bitness: Bitness, bytes: &[u8], addr: u64, data: &Data) -> (String, Vec<u8>) {
    let insns = decode(bitness, bytes, addr).expect("decode");
    let lifted = lift_function("f".into(), &insns).expect("lift");
    let f = build_function(
        &lifted,
        None,
        &HashMap::new(),
        data,
        super::x86_types::Abi::SysV,
    );
    let (arch, bits) = match bitness {
        Bitness::Bits64 => ("x86_64", 64),
        _ => ("i386", 32),
    };
    let field = |name: &str, value| Field {
        name: name.into(),
        value,
    };
    let text = crate::ast::emit(&UdFile {
        module: Module {
            fields: vec![
                field("arch", Value::String(arch.into())),
                field("bits", Value::Int(bits)),
            ],
        },
        items: vec![Item::Function(f)],
    });
    let parsed = crate::translate::compile::parse(&text).expect("parse");
    let Some(Item::Function(g)) = parsed.items.into_iter().next() else {
        panic!("no function in {text}");
    };
    let codec = match bitness {
        Bitness::Bits64 => X86Codec::BITS64,
        _ => X86Codec::BITS32,
    };
    let lowered = crate::translate::compile::lower_function_bytes_at(&g, Some(addr), &codec)
        .unwrap_or_else(|e| panic!("lower: {e}\n{text}"));
    (text, lowered)
}

fn assert_round_trips(bitness: Bitness, bytes: &[u8], addr: u64) {
    let (text, lowered) = rebuild(bitness, bytes, addr);
    assert_eq!(lowered, bytes, "{text}");
}

#[test]
fn compound_condition_keeps_a_block_before_the_inner_test() {
    // The then-arm of `jl` is two blocks: `mov eax, ebx`, then
    // `test eax, eax; jns` (a jump target of its own). Folding the
    // two jccs into one `||` condition dropped the `mov`.
    let bytes = [
        0x48, 0x81, 0xfb, 0x00, 0x00, 0x00, 0x80, // cmp rbx, -0x80000000
        0x7c, 0x06, // jl 0x100f
        0x89, 0xd8, // mov eax, ebx
        0x85, 0xc0, // 0x100b: test eax, eax
        0x79, 0x04, // jns 0x1013
        0x31, 0xc0, // 0x100f: xor eax, eax
        0xeb, 0xf8, // jmp 0x100b
        0xc3, // 0x1013: ret
    ];
    assert_round_trips(Bitness::Bits64, &bytes, 0x1000);
}

#[test]
fn padded_call_keeps_its_prefixes() {
    // The TLS general-dynamic sequence pads `call __tls_get_addr`
    // with `66 66 48`; regenerating it as a plain `e8 rel32` lost them.
    let bytes = [
        0x48, 0x83, 0xec, 0x08, // sub rsp, 8
        0x66, 0x48, 0x8d, 0x3d, 0x00, 0x01, 0x00, 0x00, // lea rdi, [rip+0x100]
        0x66, 0x66, 0x48, 0xe8, 0xeb, 0x0f, 0x00, 0x00, // call 0x2000
        0x48, 0x8b, 0x00, // mov rax, [rax]
        0x48, 0x83, 0xc4, 0x08, // add rsp, 8
        0xc3, // ret
    ];
    assert_round_trips(Bitness::Bits64, &bytes, 0x1000);
}

#[test]
fn switch_dispatch_the_encoder_wouldnt_give_back_stays_asm() {
    // gcc's i386 jump-table dispatch: `cmp eax, 2; ja short`, here
    // also after a `lea esi, [esi]` nop. Regenerated, the dispatch
    // came out with a `ja rel32` and without the nop.
    let table = Data {
        addr: 0x2000,
        bytes: [0x1010_u32, 0x1011, 0x1012]
            .iter()
            .flat_map(|t| t.to_le_bytes())
            .collect(),
    };
    let dispatch = [
        0x83, 0xf8, 0x02, // cmp eax, 2
        0x77, 0x00, // ja (patched below)
        0xff, 0x24, 0x85, 0x00, 0x20, 0x00, 0x00, // jmp [eax*4+0x2000]
    ];
    for lead in [&[][..], &[0x8d, 0x74, 0x26, 0x00][..]] {
        let mut bytes = lead.to_vec();
        bytes.extend_from_slice(&dispatch);
        // Pad so the cases sit at 0x1010.., `ja` to the first.
        bytes.resize(0x10, 0x90);
        bytes.extend_from_slice(&[0x40, 0x40, 0xc3]); // inc eax; inc eax; ret
        let ja = lead.len() + 3;
        bytes[ja + 1] = u8::try_from(0x10 - (ja + 2)).unwrap();
        let (text, lowered) = rebuild_with(Bitness::Bits32, &bytes, 0x1000, &table);
        assert_eq!(lowered, bytes, "{text}");
    }
}

#[test]
fn a_ret_right_after_another_isnt_left_to_regenerate() {
    // The last `ret` matched the default epilogue and was dropped
    // for the compiler to regenerate, but the body then ended in the
    // `ret` before it, and lowering regenerates only after a body
    // that doesn't end in one.
    assert_round_trips(Bitness::Bits32, &[0x77, 0x01, 0xc3, 0xc3], 0x1000);
    assert_round_trips(Bitness::Bits32, &[0x77, 0x02, 0xc3, 0xc3, 0xc3], 0x1000);
}

#[test]
fn branch_targets_wrap_around_the_address_space() {
    // `call` / `jmp` back past address 0 land near the top: modulo
    // 2^32 in 32-bit code, 2^64 in 64-bit. Encoding them back took
    // the distance without the wrap, out of `rel32` range.
    let bytes = [
        0xe8, 0xfb, 0xdf, 0xff, 0xff, // call (0x1005 - 0x2000)
        0x85, 0xc0, // test eax, eax
        0x74, 0x05, // je 0x100e
        0xe9, 0xf2, 0xdf, 0xff, 0xff, // jmp (0x100e - 0x2000)
        0xc3, // ret
    ];
    assert_round_trips(Bitness::Bits32, &bytes, 0x1000);
    assert_round_trips(Bitness::Bits64, &bytes, 0x1000);
}

#[test]
fn switch_after_a_short_jcc_sees_its_own_address() {
    // Switch recognition sized the `je` ahead of it as if at address
    // 0, a `jcc rel32`: four bytes too many, so the dispatch's `ja`
    // was decoded from the wrong address and lowered to the wrong
    // displacement.
    let table = Data {
        addr: 0x2000,
        bytes: [0x1015_u32, 0x1016, 0x1017]
            .iter()
            .flat_map(|t| t.to_le_bytes())
            .collect(),
    };
    let bytes = [
        0x85, 0xc0, // test eax, eax
        0x74, 0x14, // je 0x1018
        0x40, // 0x1004: inc eax
        0x83, 0xf8, 0x02, // cmp eax, 2
        0x0f, 0x87, 0xf6, 0xff, 0xff, 0xff, // ja 0x1004
        0xff, 0x24, 0x85, 0x00, 0x20, 0x00, 0x00, // jmp [eax*4+0x2000]
        0x40, 0x40, 0x40, // inc eax (x3)
        0xc3, // ret
    ];
    let (text, lowered) = rebuild_with(Bitness::Bits32, &bytes, 0x1000, &table);
    assert!(text.contains("switch (eax)"), "{text}");
    assert_eq!(lowered, bytes, "{text}");
}

#[test]
fn a_jmp_into_a_loop_not_lifted_as_one_stays() {
    // The then-arm ends with the `jmp` to the test of a loop whose
    // body is the else-arm. The loop would carry that `jmp`, so it
    // was left out of the arm, but the loop doesn't fit in the arm
    // and isn't lifted: the `jmp` was lost.
    let bytes = [
        0x85, 0xc0, // test eax, eax
        0x74, 0x03, // je 0x1007
        0x40, // inc eax
        0xeb, 0x01, // jmp 0x1008
        0x48, // 0x1007: dec eax
        0x85, 0xc0, // 0x1008: test eax, eax
        0x75, 0xfb, // jne 0x1007
        0xc3, // ret
    ];
    assert_round_trips(Bitness::Bits32, &bytes, 0x1000);
}

#[test]
fn a_jmp_the_encoder_wouldnt_give_back_stays_asm() {
    // CET's `bnd jmp` (the `f2` prefix): as a `goto` it was encoded
    // back without the prefix.
    let bytes = [
        0x85, 0xc0, // test eax, eax
        0x74, 0x06, // je 0x100a
        0xf2, 0xe9, 0x01, 0x00, 0x00, 0x00, // bnd jmp 0x100b
        0xff, 0xc0, // 0x100a: inc eax
        0xc3, // ret
    ];
    assert_round_trips(Bitness::Bits32, &bytes, 0x1000);
    assert_round_trips(Bitness::Bits64, &bytes, 0x1000);
}

#[test]
fn types_from_abi_slots_and_accesses_survive_recompilation() {
    for (bits, bytes, expected) in [
        // movsx eax,word ptr [rdi+rsi*2]; ret
        (
            Bitness::Bits64,
            &[0x0f, 0xbf, 0x04, 0x77, 0xc3][..],
            "arg0: ptr<i16> @rdi, arg1: u64 @rsi) -> i32",
        ),
        // mov eax,[esp+4]; movzx eax,byte ptr [eax]; ret
        (
            Bitness::Bits32,
            &[0x8b, 0x44, 0x24, 4, 0x0f, 0xb6, 0, 0xc3],
            "arg0: ptr<u8> @arg_8) -> u32",
        ),
        // frame, mov eax,[ebp+8]; mov [eax],ecx; pop ebp; ret
        (
            Bitness::Bits32,
            &[0x55, 0x89, 0xe5, 0x8b, 0x45, 8, 0x89, 8, 0x5d, 0xc3],
            "arg0: ptr<u32> @arg_8) -> unknown",
        ),
        // Spill rdi, reload into rax, read float at [rax].
        (
            Bitness::Bits64,
            &[
                0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0x48, 0x8b, 0x45, 0xf8, 0xf3, 0x0f,
                0x10, 0x00, 0x5d, 0xc3,
            ],
            "arg0: ptr<f32> @rdi) -> f32",
        ),
        // mov eax,[esp+4]; fld dword ptr [eax]; ret
        (
            Bitness::Bits32,
            &[0x8b, 0x44, 0x24, 4, 0xd9, 0, 0xc3],
            "arg0: ptr<f32> @arg_8) -> f32",
        ),
        // lea eax,[rdi+rsi]; ret. No dereference.
        (
            Bitness::Bits64,
            &[0x8d, 0x04, 0x37, 0xc3],
            "arg0: u32 @rdi, arg1: u32 @rsi) -> u32",
        ),
    ] {
        let (text, lowered) = rebuild(bits, bytes, 0x1000);
        assert_eq!(lowered, bytes, "{text}");
        assert!(
            text.contains(expected) && text.contains("inferred"),
            "{text}"
        );
    }
}

#[test]
fn arguments_distinguish_windows_registers_and_defer_to_debug_info() {
    use super::x86_types::Abi;
    use crate::ast::{Param, Type};
    // movzx eax,word ptr [rcx]; ret
    let bytes = [0x0f, 0xb7, 0x01, 0xc3];
    let f = lift_function(
        "fetch".into(),
        &decode(Bitness::Bits64, &bytes, 0x1000).unwrap(),
    )
    .unwrap();
    let build = |debug, abi| build_function(&f, debug, &HashMap::new(), &NO_DATA, abi);
    let win = build(None, Abi::Win64).signature.unwrap();
    assert_eq!(win.params[0].ty, Type::Pointer(Box::new(Type::U16)));
    assert_eq!(win.params[0].location.as_deref(), Some("rcx"));
    assert!(build(None, Abi::SysV).signature.is_none());
    let debug = crate::debug::DebugFunction {
        addr: 0x1000,
        name: "fetch".into(),
        return_type: Type::I64,
        params: vec![Param {
            name: "data".into(),
            ty: Type::Pointer(Box::new(Type::I16)),
            location: None,
        }],
    };
    let decl = build(Some(&debug), Abi::Win64);
    assert_eq!(decl.signature.unwrap().params, debug.params);
    assert!(!decl.attrs.iter().any(|a| a.key == "inferred"));
}

#[test]
fn conflicting_accesses_and_dead_origins_do_not_invent_pointee_types() {
    for (bytes, expected) in [
        // Byte then dword loads, one pointer to different widths.
        (
            &[0x0f, 0xb6, 0x07, 0x8b, 0x47, 4, 0xc3][..],
            "arg0: ptr<unknown>",
        ),
        // test edi,edi; je use; mov edi,1; use: mov eax,[rdi]; ret
        (
            &[0x85, 0xff, 0x74, 5, 0xbf, 1, 0, 0, 0, 0x8b, 7, 0xc3],
            "arg0: u32 @rdi",
        ),
        // First use after a call is not the incoming argument.
        (&[0xe8, 0, 0, 0, 0, 0x8b, 7, 0xc3], "fn f()"),
        // Overwriting edi kills the entire rdi alias.
        (&[0x31, 0xff, 0x8b, 7, 0xc3], "fn f()"),
        // A partial overwrite of a pointer spilled in the red zone.
        (
            &[
                0x48, 0x89, 0x7c, 0x24, 0xf8, 0xc6, 0x44, 0x24, 0xfa, 0, 0x48, 0x8b, 0x44, 0x24,
                0xf8, 0x8b, 0, 0xc3,
            ],
            "arg0: u64 @rdi",
        ),
        // One reachable exit writes eax, another leaves rax alone.
        (&[0x85, 0xff, 0x74, 3, 0x89, 0xf8, 0xc3, 0xc3], "-> unknown"),
    ] {
        let (text, lowered) = rebuild(Bitness::Bits64, bytes, 0x1000);
        assert_eq!(lowered, bytes, "{text}");
        assert!(text.contains(expected), "{text}");
    }
}
