# univdreams

[![CI](https://github.com/KarpelesLab/univdreams/actions/workflows/ci.yml/badge.svg)](https://github.com/KarpelesLab/univdreams/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/univdreams.svg)](https://crates.io/crates/univdreams)
[![docs.rs](https://img.shields.io/docsrs/univdreams)](https://docs.rs/univdreams)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A universal compiler **and** decompiler suite. The premise:

> Given a compiled binary `B`, produce source `S` such that compiling `S` reproduces `B` **byte for byte**.

**Try it in your browser:** <https://karpeleslab.github.io/univdreams/>

Most decompilers paraphrase. They lose the choices a compiler made — register allocation, instruction encoding, instruction order, padding, jump-table layout — and a recompile of their output is structurally similar but not identical to the input. univdreams treats those choices as first-class information in the source language: they live in attributes/directives that pin the compiler back to the same shape on the way out.

## Status

This README describes `master`. See the [changelog](CHANGELOG.md) for the features in each release.

The round-trip tests compare the rebuilt file with the input, including headers, code, padding and signature blobs. The amount of recovered structure depends on the target. A function can contain expressions, control flow, assembly with pinned bytes, or a mixture. Unrecognised regions stay in `@raw` blocks.

Try the full pipeline on a committed fixture.

```bash
cargo run --bin ud -- decompile testdata/hello-clang-macho-x86_64 -o /tmp/hello.ud
cargo run --bin ud -- compile /tmp/hello.ud -o /tmp/hello.rebuilt
cmp testdata/hello-clang-macho-x86_64 /tmp/hello.rebuilt
```

- **Native code.** The x86 lifter recovers expressions, stack variables, calls, branches, loops and switches. DWARF supplies typed signatures where available. On x86 ELF and PE files, `#[inferred]` marks signatures estimated from register and stack accesses. The [source language guide](docs/source-language.md#inferred-x86-signatures) explains how to read them.
- **Firmware.** The default `sleigh` feature embeds processor specifications for disassembly. The CLI can recognise CPUs and estimate load addresses in headerless images. Containers expose individual payloads as nested sections.
- **Large inputs.** The parser reads tokens on demand. For immediate compilation, `ud compile` uses `parse_for_lowering` to combine the bytes of eligible functions made entirely of pinned assembly. Use `parse` to keep instruction text and individual statements for editing or inspection.
- **Validation.** CI runs tests, rustfmt, Clippy, documentation builds and a Rust 1.89 compatibility check. The [browser playground](https://karpeleslab.github.io/univdreams/) runs the WebAssembly build.

The [roadmap](docs/roadmap.md) tracks remaining work, including composite types, broader runtime signatures and length-changing native edits. Preserve an original binary when editing signed files. The compiler retains existing signature bytes and cannot regenerate a valid signature for changed code.

## What it does today

An abbreviated PE listing shows the lifted control flow.

```bash
$ ud decompile testdata/external/wmpcdcs8-mpg4c32.dll
@module {
    arch: "x86",
    format: "pe",
    bits: 0x20,
    endian: "little",
    build: { … coff, sections, optional_header, padding, file_size … },
}

fn DriverProc(…) #[abi="stdcall", …] {
    let arg_8: u32;
    let arg_c: u32;
    let arg_10: u32;
    let arg_14: u32;
    let arg_18: u32;
    let eax: u32, edx: u32, ecx: u32 @reg;

    eax = arg_10 [0x8b, 0x45, 0x10]
    edx = arg_14 [0x8b, 0x55, 0x14]
    ecx = 0x4004 [0xb9, 0x04, 0x40, 0x00, 0x00]
    if (eax >u ecx) goto label_2116;
    if (eax == ecx) goto label_2103;
    ecx = &[eax - 1]
    switch (ecx) {
        case 0: goto label_209d;
        case 1: goto label_20fb;
        …
    }

label_209d:
    if (dword ptr [0x1c262194] == 0) {
        GetDriverModuleHandle(arg_c)
        [0x1c262194] = eax
    }
    dword ptr [0x1c26219c] = dword ptr [0x1c26219c] + 1
    goto label_20fb;

label_2288:
    eax = arg_14
    pushed_args([eax], [eax + 4], [eax + 8], [eax + 0x24], [eax + 0x28], …, [eax + 0x20])
    sub_3469(arg_8)
    goto label_2466;

    …
}
```

For Mach-O, the indirect symbol table names import stubs and the calls that target them. These excerpts come from `testdata/hello-clang-macho-x86_64`. The addresses on the functions are file offsets.

```ud
@addr(0x470)
fn _main() {
    …
    @asm("call _puts", [0xe8, 0x09, 0x00, 0x00, 0x00])
    …
}

@addr(0x494)
fn _puts() {
    @asm("jmp qword ptr [100001000h]", [0xff, 0x25, 0x66, 0x0b, 0x00, 0x00])
}
```

Run the source round trip and compare the rebuilt file in one command.

```bash
$ ud roundtrip --through-source testdata/hello-clang-macho-x86_64 --out /tmp/hello.rebuilt
source round-trip ok: testdata/hello-clang-macho-x86_64 == /tmp/hello.rebuilt (8440 bytes)
```

For automated checks, use `cmp` as in the first example. The CLI prints the first differing offset on a mismatch and still exits successfully.

EVM contracts lift to functions over named stack slots — internal calls, storage variables named after their public getters, `require`, events. Here is mainnet WETH9's `withdraw`, fetched by address (each statement's pinned byte list elided):

```bash
$ ud evm 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2
…
// selector 0x2e1a7d4d: withdraw(uint256 param0)
fn withdraw() {
    require(!msg.value)
    sub_09d9(param0)
    stop()
}
// internal function: 1 argument(s), 0 return value(s); called from withdraw
fn sub_09d9() {
    v3 = balanceOf[address(msg.sender)]
    require((v3 >= arg0))
    v3 = &balanceOf[address(msg.sender)]
    v6 = sload(v3)
    v2 = v6 - arg0
    sstore(v3, v2)
    …
    v6 = msg.sender.send(arg0)
    require(bool(v6))
    // event Withdrawal(address,uint256)
    emit(Withdrawal(address(msg.sender), arg0))
    return;
}
```

External calls fold their ABI encoding — the selector and argument stores, solc's `extcodesize` check and the re-raise of a failed call's revert data — into the call they make. From the Uniswap V2 router:

```text
v13 = IWETH(0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2).withdraw(v8)
v13 = IERC20(calldataload((0x20 * v12) + v10)).balanceOf(address(v6))
```

and, where the code checks the success flag itself, `v2 = arg0.staticcall(IERC20.balanceOf(address(this)))`. Structs decoded into memory read back by field — Uniswap v4's `swap(PoolKey key, …)` shows `v13 = param0.hooks` and `keccak256(abi.encode(param0))` for `key.toId()` — and dynamic parameters by their parts, `param2.length` / `param2.offset`.

Lifted statements are editable: change `require((v3 >= arg0))` to `require((v3 >= (arg0 + 0x64)))`, add `require(param1 != 0x0, "zero amount")` or `balanceOf[msg.sender] = 0x2a` (no byte list) to a function, or edit an `sstore`, assignment (including its target), `return abi.encode(…)`, `emit` or `if` condition, edit, add or delete an internal call (`sub_09d9(param0 / 0x2)`) or an external `call(…)` / `staticcall(…)` / `delegatecall(…)` / `to.send(v)`, or comment a statement out (keeping its byte list) to delete it, and `ud compile` generates EVM code for it and relocates every jump in the contract (and, for creation code, adjusts the length and immutables the constructor deploys). Unedited files still recompile byte-identically. Unreachable code and higher-level external-call forms aren't editable yet and are reported as errors. `--listing` gives the instruction-level form instead, where mnemonics and immediates are edited directly.

## Targets

| Format | Coverage |
|---|---|
| ELF32 and ELF64 | Both byte orders, relocatable objects, executables and libraries. Structured x86 lifting, AArch64, eBPF and Solana SBF, plus disassembly for ARM/Thumb, MIPS, PowerPC and other architectures. |
| PE/COFF and Windows NE | x86 PE lifting, ARM64 and other PE instruction listings, 16-bit NE segments, imports and exports. |
| Thin and universal Mach-O | x86-64, arm64, arm64e, i386 and big-endian 32-bit PowerPC. The default `sleigh` feature enables PowerPC disassembly. Each universal slice has its own section. |
| Firmware and archives | Intel HEX, S-records, TI-TXT, Cypress CYACD v1, TI C28x and C6000 boot tables, UEFI, coreboot, DFU, UF2, ZIP and [other containers](docs/source-language.md#firmware-containers). |
| Raw images | 6502 lifting and instruction listings for supported native and SLEIGH targets. The CLI accepts an explicit CPU and load address. |
| EVM | Editable lifted Solidity and Vyper bytecode, selector dispatch, internal calls, creation code and embedded contracts. |
| WebAssembly | Module sections and instruction listings. |

### Headerless firmware

```bash
ud guess-arch -v firmware.bin
ud decompile firmware.bin -o firmware.ud
ud decompile firmware.bin --arch thumb --load-addr 0x08004000 -o override.ud
```

A little-endian Cortex-M vector table can identify Thumb and the reset handler even in a small image. The detector assumes at least one handler lies in the first 4 KiB of the image. On supported 32- and 64-bit CPUs, distinct absolute pointers to strings can also identify a page-aligned base. The CLI reports the evidence when it makes a guess. Check the result against the board's memory map. An explicit `--load-addr` always wins, including zero. Use `--arch none` to keep a headerless image as bytes.

## Use cases driving the design

- **Reverse engineering and patching**: edit a function, recompile, ship a binary indistinguishable from the original except for your edit.
- **Education / research / CTF**: see what the compiler actually did, in a language that explains itself.
- **Reproducible-build verification** (later): independently compile a vendor's source and verify it matches their shipped binary.

Binary porting between architectures is *not* in v1. A faithful round-trip on one arch is the precondition for cross-arch porting later.

## Implementation language

Rust. Reasoning, briefly:
- Strong type system catches IR-transformation bugs that are otherwise silent.
- The ecosystem is the best fit: [`iced-x86`](https://crates.io/crates/iced-x86) for x86 enc/dec, [`gimli`](https://crates.io/crates/gimli) for DWARF / `.eh_frame`, hand-rolled ELF / PE / Mach-O readers / writers for round-trip control.
- Memory safety matters when parsing untrusted binaries.

## Repository layout

```
.
├── README.md
├── Cargo.toml                  # the single `univdreams` crate
├── docs/
│   ├── architecture.md         # pipeline, IR, how directives preserve info
│   ├── roadmap.md              # phased milestones, what's done
│   ├── source-language.md      # the .ud language, directives, examples
│   ├── round-trip-contract.md  # what "identical bytes" means precisely
│   └── installers.md           # running Win32 installers under `ud analyze --monitor`
└── src/                        # one crate, one module per subsystem
    ├── common/                 # shared types: VAddr, Result, byte helpers
    ├── format/                 # binary formats, firmware containers and compression codecs
    ├── arch/
    │   ├── codec/              # the arch-codec trait + registry every backend implements
    │   ├── x86/                # x86 decode + lift + Intel formatter + assembler
    │   ├── aarch64/            # AArch64 decode + lift
    │   ├── mos6502/            # 6502 decode + lift + assembler
    │   ├── bpf/                # eBPF / Solana SBF decode + lift
    │   └── evm/                # EVM decode + assembler + keccak-256
    ├── sleigh/                 # processor specification parser and instruction decoder
    ├── ir/                     # Function, BasicBlock, Terminator (generic over arch)
    ├── analysis/               # function discovery, CPU and load-address detection
    ├── signatures/             # byte-pattern DB (CRT helpers) + EVM ABI selector / event / slot names
    ├── debug/                  # DWARF reader → typed signatures
    ├── ast/                    # .ud AST + canonical pretty-printer
    ├── translate/              # .ud → binary lowering + binary → .ud decompile (all formats)
    ├── emulator/               # x86 sandbox: MMU, CPU, PE/NE/ELF loaders, Win16/Win32/Linux hosts
    ├── cli/                    # library side of the `ud` driver (feature `cli`, on by default)
    ├── wasm/                   # wasm-bindgen bindings for the browser playground (feature `wasm`)
    └── bin/ud/                 # the `ud` binary
```

## Quick start

```bash
# Build
cargo build

# Run end-to-end byte-identical round-trip on the test corpus
cargo test

# Decompile a supported binary to .ud
cargo run --bin ud -- decompile path/to/binary

# Fetch + decompile an on-chain program: Solana by program ID, EVM by address
# (any EVM chain via --rpc; Ethereum mainnet by default), or an EVM deployment's
# creation code by transaction hash (constructor + nested runtime)
cargo run --bin ud -- solana <program-id>
cargo run --bin ud -- evm 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2
cargo run --bin ud -- evm <0x…64-hex-digit deployment tx hash>

# Round-trip a native fixture through source and check byte equality
cargo run --bin ud -- roundtrip --through-source testdata/hello-clang-macho-x86_64 --out /tmp/hello.rebuilt

# Check pinned x86-64 assembly against its bytes
cargo run --bin ud -- verify path/to/file.ud
```

## Library use: drive a guest like a foreign library

`univdreams::emulator` ships an FFI-shaped front end over the underlying sandbox. A Rust consumer can drive a Windows DLL the same way they would `dlopen` a shared library — useful for codec analysis, malware triage, and any "load this 32-bit Win32 binary safely and tell me what it does" workflow. All in safe Rust; no `unsafe`, no host filesystem, network, or registry access from the guest unless an emulation [`Context`] explicitly attaches a virtual one.

```rust
use univdreams::emulator::Guest;

let bytes = std::fs::read("codec.dll")?;
let mut guest = Guest::load("codec.dll", &bytes)?;       // dlopen-shaped: also runs DllMain

// Call an exported function like an extern fn — typed in, typed out.
let version: u32 = guest.call("GetCodecVersion", ())?;

// Marshal a buffer into guest memory, pass the pointer, read it back.
let payload = vec![0u8; 4096];
let ptr = guest.alloc(&payload)?;
let rc: i32 = guest.call("Decompress", (ptr, payload.len() as u32))?;
let decoded = guest.read(ptr, payload.len())?;
```

| FFI concept | `Guest` API |
|---|---|
| `dlopen` / `LoadLibrary` | `Guest::load(name, bytes)` |
| calling an `extern fn` | `guest.call("Export", (a, b, c))` |
| typed arguments | tuples (`()`–8-arity) of `u32` / `i32` / `u16` / `u8` / `bool` |
| typed return | `R: FromRet` — `u32` / `i32` / `bool` / `()`, inferred |
| `*const T` | `guest.alloc(&bytes)` → guest pointer |
| `*const c_char` | `guest.alloc_cstr("…")` |
| reading an out-param | `guest.read(ptr, len)` after the call |

The default call convention is **stdcall** (the Win32 norm — args pushed right-to-left, callee cleans the stack). cdecl exports work too: the run-loop unwinds to a synthetic return sentinel, so who-cleans-the-stack doesn't change the observed return. The underlying `Sandbox` stays reachable via `guest.sandbox()` / `sandbox_mut()` for coverage maps, the `Context` VFS/registry, and the VfW `IC*` helpers (`ic_open`, `ic_decompress_*`, `ic_compress_*`).

Pre-built variants for less-common cases: `Guest::load_raw` skips `DllMain` (useful when you want to instrument the module before any guest code runs); `Guest::load_into` / `load_raw_into` accept a caller-provided `Sandbox` so you can attach a `Context`, set an instruction budget, or seed coverage tracking before loading.

See `cargo doc --open` (the `emulator` module) for the full API.

## How to read this repo

If you're skimming, read this README and skim [docs/source-language.md](docs/source-language.md) — the directives in the example are the load-bearing idea.

If you want the full design and current state:

1. [docs/architecture.md](docs/architecture.md) — pipeline, crate roles, how the pieces fit.
2. [docs/round-trip-contract.md](docs/round-trip-contract.md) — what we promise to preserve and at which layer it's tested.
3. [docs/source-language.md](docs/source-language.md) — directive vocabulary with worked examples.
4. [docs/roadmap.md](docs/roadmap.md) — what's shipped, what's in progress, what's still ahead.
5. [docs/installers.md](docs/installers.md) — running Win32 installers under `ud analyze --monitor`; how to extract an installer's payload + capture its install effects (files, registry).

## License

MIT. Copyright (c) 2026 Karpeles Lab Inc. See [LICENSE](LICENSE).
