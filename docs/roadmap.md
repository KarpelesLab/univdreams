# Roadmap

Phases are ordered by dependency, not calendar. Each phase has a definition of done; the suite of tests defending the contract is the gate.

## Phase 0 — Foundations ✅

- [x] Project plan, README, design docs.
- [x] Cargo workspace skeleton.
- [x] CI: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`.
- [x] Round-trip test harness running on real fixtures.
- [x] License (MIT, 2026 Karpeles Lab Inc).

## Phase 1 — ELF + x86-64 instruction-level round-trip ✅

- [x] `ud-format-elf`: hand-rolled ELF64-LE reader + writer, byte-identical.
- [x] `arch::x86`: iced-x86 integration; decode + dual-path emit (preserved bytes for round-trip; `BlockEncoder` for analysis-then-edit).
- [x] CLI: `ud roundtrip <bin>` runs the loop and reports diffs.

The phase exposed iced's canonicalization of redundant prefixes (e.g. drops the `66` data16 on alignment NOPs). The fix shaped the design: structured form ≠ encoder source; original bytes preserve fidelity.

## Phase 2 — Function discovery + IR lifting ✅

- [x] `.symtab` / `.dynsym` consumer (`analysis::discover_from_symbol_tables`).
- [x] `.eh_frame` parser (`analysis::discover_from_eh_frame`).
- [x] Function-boundary fusion via `FunctionMap` merge logic.
- [x] `ir`: generic `Function<I>` / `BasicBlock<I>` / `Terminator` over an `ArchInsn` trait.
- [x] x86 → IR lifter with CFG construction (leaders / blocks / terminators) using iced flow-control.
- [x] Default `sub_<hex_addr>` naming with `@addr` ordering preserved.

## Phase 3 — Source language v0 ✅

- [x] `ast`: AST types + canonical pretty-printer.
- [x] `ud-compile`: hand-rolled lexer + recursive-descent parser; ParseError with line/col diagnostics.
- [x] Round-trip property tests on parser/emitter (synthetic + against real decompile output).
- [x] Directives wired up: `@module`, `@section`, `@addr`, `@asm` (with optional pinned bytes), `@raw`, top-level and section-level comments.
- [x] AST extended with typed function signatures (`Type`, `Param`, `Signature`).

## Phase 4 — Whole-binary source round-trip ✅

- [x] AST / parser / emitter handle complete ELF metadata in `@module.build`: ehdr fields, phdrs, shdrs (with resolved names), padding regions.
- [x] `ud-format-elf::Elf64File::from_parts` exposed for reconstructive callers.
- [x] `ud-compile::lower_to_elf` reads the AST and produces a byte-identical ELF.
- [x] Whole-binary round-trip property defended on every push: `lower_to_elf(parse(decompile_to_text(elf)))` byte-equals the input. Verified across both x86_64 fixtures (33,680 bytes).

This phase wasn't in the original numbering — the original Phase 3 was "structured control flow." Whole-binary round-trip turned out to be the right next step because it's the precondition for everything that follows: edits, signature recovery, type recovery, etc.

## Phase 5 — Type recovery and stdlib signatures (in progress)

What's done:

- [x] `signatures` module with byte-pattern matcher (exact + wildcard) and DB for x86-64 CRT helpers (`deregister_tm_clones`, `register_tm_clones`, `__do_global_dtors_aux`, `frame_dummy`).
- [x] Size-filling pass for size-less discovery sources (signatures, symtab entries with `st_size = 0`).
- [x] `debug` module with DWARF reader. `DW_TAG_subprogram` walks yield typed function signatures: parameter and return types via `DW_TAG_base_type` (size+encoding) and `DW_TAG_pointer_type` (recursive).
- [x] Decompile attaches DWARF signatures to `FnDecl` AST nodes.

Still ahead:

- [ ] Conservative confidence scoring for signature matches (currently always-trusts-the-DB).
- [ ] Static-link fixture corpus + libc primitive signatures (`memcpy`, `memmove`, `memset`, `strlen`, `strcpy`, `strcmp`, `strncmp`, `malloc`, `free`, `printf`-family) for glibc/musl.
- [ ] Type recovery from access patterns when DWARF is absent.
- [ ] Composite types (structs, unions, arrays) in the AST type vocabulary.

## Phase 6 — `-O2 scalar` correctness (not started)

Goal: cleanly handle the optimizations scalar `-O2` performs — register allocation, instruction reordering, tail calls, dead-store elimination effects, common subexpression elimination, peephole choices. Mostly about *preserving* what the compiler did, not redoing it.

- [ ] Reordering directives (`@no_reorder`, ordering hints).
- [ ] Register-allocation pinning (`@reg(rN)`).
- [ ] Tail-call recognition (`@tail`).
- [ ] Calling-convention inference covering common variations.
- [ ] Sufficient corpus diversity to catch regressions.

## Phase 7 — Structured statement lifting (not started)

Function bodies today are sequences of `@asm("text", [bytes])` lines. This phase replaces some of those with typed expressions where the lifter can recover them safely:

- [ ] `let x: T = expr;`
- [ ] `return expr;`
- [ ] Simple arithmetic via DWARF + iced semantics.
- [ ] If / while / for from CFG structuring (Sharir, Cifuentes-style).
- [ ] Switch-table recognition (jump tables in `.rodata`).
- [ ] Short-circuit boolean rebuild for `&&` / `||`.

The escape hatch (`@asm` with bytes) remains available at every level of incomplete recovery. Round-trip is preserved by construction — the bytes are still pinned.

## Phase 8 — Edit-aware lower (not started)

Editing semantics are not yet defined. Concretely:

- [ ] Warn (but don't fail) when an `@asm` line's text and pinned bytes disagree.
- [ ] When a function's lowered length changes due to an edit, surface the change so the user can decide whether to repack.
- [ ] Provide a "drop bytes, re-encode from text" mode behind a flag for users who want canonical encodings (paying the cost of losing redundant-prefix preservation).

## Phase 9 — Second arch and second format (not started)

- [ ] PE/COFF reader/writer or Mach-O reader/writer.
- [ ] arm64 backend (or x86 32-bit on the existing format).
- [ ] Toolchain-specific runtime/CRT signatures for the new target.

The arch-trait abstraction (`ArchInsn`) is in place; adding a backend is mostly a question of writing the decoder/encoder/lifter for the new arch and shipping signatures.

### NE (16-bit Windows New Executable) — round-trip + readable listing ✅

- [x] `format::ne`: hand-rolled NE reader (DOS stub, 64-byte NE header, segment / entry / resident+non-resident name / module-reference tables) with byte-identical `write_to_vec`.
- [x] `translate::decompile::decompile_ne`: `@module.format = "ne"` with the full structural decode in `build{}`, plus Ghidra-style `//` listings — imported modules (KERNEL/GDI/USER/…), exported entry points, and a per-segment 16-bit disassembly (`Bitness::Bits16`).
- [x] `translate::compile::lower_to_ne`: reconstructs the file from the authoritative `@raw` coverage; whole-binary source round-trip defended via the `SITEX10.EXE` external fixture.
- [ ] Structured 16-bit lifting (segment:offset addressing, NE relocation records as imports, `if`/`switch`/`goto`) — the natural next increment, mirroring how PE/ELF grew from "skeleton + raw" into structured lifts.

### NE (Win16) execution — Phase 1: loader + 16-bit segmented CPU ✅

`ud analyze --monitor` can now load and *run* a 16-bit Windows NE binary, not
just decode it — reusing the existing Sandbox / Context VFS+registry /
fail-soft-thunk / monitor-report machinery.

- [x] 16-bit segmented mode in the i386 executor (`emulator::isa_int`): a
  `code16` flag making the default operand/address size 16-bit, real segment
  bases (`seg_translate` extended from the FS/GS-only model), 16-bit ModR/M
  addressing (`decode::resolve_modrm16`), far `CALL`/`JMP`/`RETF` and
  `MOV Sreg`, and a selector→base table. The flat 32-bit codec path is
  behaviour-identical (all bases 0, default size 32-bit); 235 emulator unit
  tests stay green.
- [x] NE loader (`ne::load_ne`): reuses `univdreams::format::ne::NeFile`, maps each
  segment to a 64 KiB linear window, applies internal + imported-ordinal
  relocations (imports → fail-soft thunks via `register_unknown_fallback`),
  and returns an `NeImage` (entry `CS:IP`, `SS:SP`, selector table).
- [x] `Sandbox::load_ne_fail_soft` + `call_ne_entry` drive the entry in 16-bit
  mode through the existing `run_until_sentinel` loop; `ud analyze --monitor`
  detects NE before PE and reports the Win16 call surface.
- Demonstrated on `SITEX10.EXE` (StuffIt Expander 1.0 Setup): loads 3 segments
  + 227 imported ordinals, executes the entry prologue, and reaches the first
  Win16 call (`KERNEL.91` = `InitTask`), surfaced as a fail-soft trap.
### NE (Win16) execution — Phase 2: FAR PASCAL API layer (in progress)

- [x] **FAR PASCAL call ABI** in `win32::dispatch_stub` (it branches on the CPU's
  16-bit mode): arguments read left-to-right as 16-bit words / far pointers,
  return value in `DX:AX`, far return (`RETF n`) with callee stack cleanup.
  `Registry::register_far_pascal` registers stubs keyed by `(module, "@ord")`.
- [x] **Win16 stub module** (`win16`): KERNEL `InitTask` (91, the keystone —
  returns the task's `AX/CX/DX/SI/DI/ES:BX` register block), `WaitEvent` (23),
  `GetVersion` (3); the NE loader resolves known ordinals to these stubs and
  only falls back to trap-on-call for the rest.
- [x] **DOS `INT 21h`** serviced in the run loop (`Trap::SoftwareInterrupt` →
  `win16::service_interrupt`): get-version, current-drive, get/set-vector, …
- [x] Fixed a CPU bug surfaced by real code: the `MOV moffs` opcodes
  (`A0`–`A3`) now use a 16-bit offset in 16-bit address mode.
- Result: `SITEX10.EXE` now executes its MFC / C-runtime startup through
  `InitTask → WaitEvent → GetVersion → INT 21h` (34 instructions, was 3),
  stopping at the next unimplemented ordinal (`KERNEL.30`).
- [ ] Remaining Phase 2: the rest of the KERNEL startup surface, then USER /
  GDI (window class, message loop, dialog procs).
- [ ] **Phase 3** — drive the installer's silent path + capture the extracted
  `EXPANDER.EXE` via `--dump-vfs`.

### EVM bytecode — round-trip, lifted + editable source ✅

- [x] `arch::evm`: opcode table through Fusaka (`PUSH0`, `TLOAD`/`TSTORE`/`MCOPY`/`BLOBHASH`/`BLOBBASEFEE`, `CLZ`), linear decoder that keeps truncated trailing `PUSH`es byte-exact, and a text assembler — `@asm` lines carry no pinned bytes, so edited mnemonics and immediates recompile.
- [x] `format::evm`: CBOR metadata trailer (solc / vyper, including Vyper's trailer followed by appended immutables), EIP-7702 delegation designators, EIP-1167 minimal proxies (with or without appended arguments), ERC-5202 blueprints (`0xFE71` preamble, optional data section), Vyper ≥0.3.10's initcode trailer (whose length counts its own two bytes), hex-text input; headerless detection from solc and Vyper 0.1–0.4 entry sequences.
- [x] `translate::decompile::evm` / `compile::lower_to_evm`: data regions from constant-offset `CODECOPY`s and the metadata trailer become `@raw`; the Solidity selector dispatcher (and Vyper's chained `PUSH4 sel; …; EQ; ISZERO` / `XOR` tests, private functions skipped over, and Vyper ≥0.3.10's selector tables — sparse bucket heads with chained tests, or dense bucket headers and `selector ‖ label ‖ flags` entries — read from the data section, shown as `@raw`, and handed to the CFG as the targets of the dispatcher's computed jump) yields one function per entry point, named from `signatures::evm` (ABI signatures — a curated list plus the [`evmabiless`](https://github.com/KarpelesLab/evmabiless) crate's table — hashed with an in-tree keccak-256) or `fn_<selector>`; `JUMPDEST` labels and jump-target / selector / event-topic / ERC-1967- and ZeppelinOS-slot annotations. An EIP-1167 clone renders as `return delegatecall(<implementation>, msg.data);`.
- [x] `ud evm <address> [--rpc URL]` fetches runtime code via `eth_getCode` (cached per chain ID); `ud evm <tx-hash>` fetches a deployment's creation code (`eth_getTransactionByHash`; calls through the CREATE2 deterministic-deployment proxy have their salt stripped); playground "EVM chain" tab takes either, also as `?contract=`, with the RPC endpoint overridable by `?evm_rpc=`.
- [x] Creation code: the runtime a constructor `CODECOPY`s out and `RETURN`s (and any other embedded contract, e.g. a factory's child initcode) is decompiled recursively as a nested `@section("runtime", 0x…)` whose items are addressed from 0, as the code runs once deployed; `lower_to_evm` lowers sections in place. A contract a factory creates has no initcode of its own on chain: a Solidity factory embeds it (the Uniswap V2 factory's `UniswapV2Pair` initcode, itself holding the pair runtime, two sections deep), and a Vyper factory deploys from an ERC-5202 blueprint, which `ud evm <blueprint>` decompiles as `@section("initcode", 0x3)` (resizable, since the factory copies it whole) with the runtime inside. Constructor arguments after the runtime (`CODECOPY(…, codesize - n)`) are labelled as such.
- [x] Whole-contract round-trip defended on mainnet WETH9 (solc 0.4), USDC's ZeppelinOS proxy (solc 0.4.24), Uniswap V2 Router02 (solc 0.6.6), Uniswap v4 PoolManager (solc 0.8.26 via-IR), Curve 3pool (vyper 0.2), crvUSD (vyper 0.3.7), the Curve StableSwap-NG plain-pool blueprint (vyper 0.3.10, dense selector table) and math library (sparse table), the Uniswap V2 factory with its embedded pair, an EIP-1167 clone, and two deployments' creation code (solc 0.8.24 with a constructor argument, 0.8.35 with an immutable), for both output forms below.

**Lifted output (the default)** — `translate::decompile::evm_cfg` + `evm_lift`:

- [x] Internal functions: call sites seeded from `PUSH ret … PUSH f; JUMP`, then a per-function abstract interpretation (entry stack `[ret, args…]`, call sites summarised so cost doesn't multiply along call chains) resolves returns, argument / return counts, cross-block calls, masked targets (`PUSH4 0xffffffff; …; AND`), reused continuations, tail calls, and optimizer-shared tails that return to each caller's own continuation. A function that returns through an "argument" has its frame size corrected. Vyper 0.2's convention — return address `PC + n` pushed above the arguments, spilled to memory and returned through with `MLOAD; JUMP` — is followed (the reload is part of the `return` statement, editable too), and functions whose every path halts are marked as never returning.
- [x] Counted stack loops: Vyper 0.2 saves and restores its memory frame around private calls (and returns arrays) with loops that push or pop one word per trip over a pointer kept in memory. Each such loop is run concretely from the pointer's initial store to its constant bound, and the abstract walk steps over it with the net push / pop count, so the blocks after it keep frame-relative names and the callee's return count is known (Curve 3pool: lines with entry-relative `sN` names 460 → 41, all inside the loops themselves).
- [x] Stack slots named per frame (`ret`, `arg0…`, `vN`) so blocks read as code over variables; pure ops fold into infix expressions with constant folding; state reads bind to variables; side effects as `sstore`/`mstore`/`log`/`call` statements.
- [x] Structure: `if` / `else` over single-entry regions, `while` (top-tested) and `do … while` (bottom-tested) loops, `&&` / `||` short-circuits.
- [x] Idioms: `msg.sig` (also when Vyper's dispatcher keeps it in a stack slot across cases), `msg.sender` & co., `address(x)` masks, `mapping(slot, key)` slots, `require(cond[, "reason"])`, `assert(cond)`, `revert("reason")` (including solc 0.4's word-by-word long reasons), `revert(CustomError(args))`, `panic(code)`, `Name.selector`, `codecopy`'d revert strings, event names, ERC-1967 slots.
- [x] ABI plumbing folded: static-word encodings into fresh memory become `return abi.encode(…)` and `emit(Event(indexed…, data…))`; external functions name their parameters (`withdraw(uint256 param0)`, `calldataload(0x4)` → `param0`); single-use temporaries fold into their use (`v3 = sload(mapping(…))`).
- [x] Storage variables named from public getters: a function whose known signature is `name(k0, …)` and that returns `sload(slot)` or `sload(mapping(…(slot, k0)…))` keyed by its parameters in order — inline or through an internal accessor, whose return values are summarised over two analysis passes — names that slot. Reads render as `balanceOf[k]` / `allowance[a][b]` / `owner`, slot computations as `&balanceOf[k]`, stores as `owner = …`. Conflicting claims and ERC-1967 slots stay unnamed.
- [x] Parameters for every compiler's decoder: known stack values flow between blocks (constants, parameters, `msg.*`), so solc 0.5–0.7's `headStart` in a stack slot folds (`calldataload(v2 + 0x20)` → `param1`), and via-IR's shared decoder helpers are recognised from their return summaries (`param0 = sub_2d3f()`, later uses read `param0`). Head words follow the signature's ABI layout — dynamic parameters are their offset word, static tuples / fixed arrays `paramK.fJ` per member — and unknown signatures use `param0…`.
- [x] Stipend-only value transfers (`call(!v * 2300, to, v, p, 0, p, 0)`) read as `to.send(v)`; with the `require` that follows, Solidity's `to.transfer(v)`.
- [x] Dynamic parameters decoded from calldata: for a `bytes` / `string` / `T[]` parameter (head word `paramK`, the offset of its encoding), `calldataload(4 + paramK)` reads as `paramK.length` and `4 + paramK + 0x20` as `paramK.offset`, its data's calldata offset — inline in solc ≤0.7's decoder, and through via-IR's decoder helpers, whose summaries return both (`param2.offset, param2.length = sub_2f4d(…)`). Both names compile back in edits. A revert's error is the selector stored where its payload starts, so a selector nested in its data (v4's `HookCallFailed` inside `WrappedError`) isn't taken for it.
- [x] Structs decoded into memory: words stored at memory the function allocated (or was passed) are followed across blocks while they hold call-wide values — calls into internal functions known (from an earlier pass) to leave the caller's memory alone keep them, as do allocation helpers — and an internal function that returns memory it allocated and filled is summarised as such (`alloc(w0, …)`), so via-IR's `PoolKey` decoder hands its fields to the caller. Reads of such memory render as the parameter (`v13 = param0.hooks`), and a hash of a whole struct parameter as `keccak256(abi.encode(param0))` (`PoolId`). Well-known tuples name their members from `signatures::evm` (`PoolKey`'s `currency0` … `hooks`, `SwapParams`, `ModifyLiquidityParams`); others stay `paramK.fJ`.
- [x] External calls with static arguments: a `CALL` / `STATICCALL` whose input is a selector word (Solidity's left-aligned, Vyper's right-aligned in the word before the data) and ABI words stored just before it reads as `t.call(IERC20.transfer(a, n))` — the encoding statements folded in, the target, value (`.value(v)`) and gas (`.gas(g)`) shown — and, once a following check re-raises the revert data (solc) or reverts (Vyper), as the high-level `IERC20(t).transfer(a, n)`; unknown selectors as `t.call(0xsel, a, …)`. Buffers are followed through free-memory-pointer reads (`mload(0x40)` reads in one epoch share a value) and pointer arithmetic, and a block ending in a guard whose failure block and continuation come next is lifted together with the continuation when that makes a call, so solc ≤0.8's setup / `extcodesize` check / call split reads as one statement. Interfaces (`IERC20`, `IWETH`, `IUniswapV2Pair`, …) come from `signatures::evm`; folded calls are rejected as edits, naming the statement.
- [x] Editable lifted statements (`compile::evm_edit`): the lowerer re-lifts the pinned bytes and compares each statement's text with its canonical rendering; edited statements, and statements added without bytes, compile from their text. Unedited files still lower to the pinned bytes, byte for byte.
  - Expressions (`compile::evm_expr` / `evm_emit`): constants, every infix / unary operator the lifter prints, `msg.*` / `block.*` / `tx.*`, ABI parameters by their head-word names, storage variables (`owner`, `balanceOf[k]`, `&allowance[a][b]`), `address(x)`, `bool(x)`, `mapping(slot, key)` (keccak over scratch memory, Vyper's `slot ‖ key` order for Vyper code), `Name.selector`, `L_xxxx` labels and side-effect-free opcodes by name (`sload`, `calldataload`, `keccak256`, …). Stack names (`v6`, `arg2`, `t1`) resolve through a trace of the slot names the lifter used at each instruction; a value already on the stack is `DUP`ed.
  - Statements: assignments to stack variables and named storage (`balanceOf[k] = v`), `sstore` / `mstore` / `mstore8` / `tstore`, `require(cond[, "reason"])`, `assert`, `revert()` / `revert("reason")` / `revert(o, n)` / `panic(code)` / `stop()` / `invalid()`, `return abi.encode(…)` / `return memory(o, n)`, internal `return a, b;` values, `emit` arguments, and `if` / `while` / `do … while` conditions. Added statements: the same kinds (no `emit`), plus `if` / `else` blocks around them.
  - Each edited statement's original instructions are run symbolically; the new code does what the text says, then rebuilds the stack those instructions left (`DUP` / `SWAP` / `POP`, recomputing pure values), so unedited neighbours are untouched. When the condition's operands were consumed by bytes the lifter attributed to the previous statement, the replacement starts there.
  - Deleting: a statement commented out in place (`// sstore(v3, v2) [0x90, 0x55]`, keeping its byte list) is dropped — its effects go, the stack it left is rebuilt, and a deleted `require` / `assert` continues where its check passes. A variable only it assigned must not be read elsewhere. Removing a line outright is still an error (its bytes are the original code).
  - Renaming: an assignment may write another stack variable or a storage variable (`v2 = v6 - arg0` → `balanceOf[address(0xb0b)] = v6 - arg0`, or `allowance[a][b]` → `allowance[b][a]`); the targets it no longer writes keep their previous values.
  - Embedded contracts: an edit that moves code inside a `@section` adjusts the deploying code — the constant length its `CODECOPY` copies and the `RETURN` / `CREATE` after it use, and the offsets it writes immutables to (`mstore(dest + off, v)` after the copy, into solc's `PUSH32 0` placeholders). Initcode that reads its constructor arguments as `codesize() - n` gets the new `n` (the arguments' data region, or the code's end). Defended by growing both initcode fixtures' runtimes and deploying them on the interpreter.
  - Calls: internal calls (`sub_09d9(param0 / 0x2)`, `v1 = sub_068c(a, b, n)`, `_, v2 = sub_04dd()`) compile from the callee's CFG summary — arguments below / above the return address, return count — as `PUSH ret; args…; PUSH f; JUMP`, returning straight to the old continuation when the results land where it expects them; raw `call` / `callcode` / `staticcall` / `delegatecall` and `to.send(v)` / `send(to, v)` compile in place of the opcode. Both kinds can be edited (arguments, callee, kind), added and deleted. An EIP-1167 clone's `return delegatecall(<implementation>, msg.data);` takes a new implementation address.
- [x] Relocation: any edit re-lays out the contract with symbolic labels — every `JUMPDEST`, every `PUSH` that a block jumps to or leaves on the stack as a known return address / target, constant `CODECOPY` source offsets, and the code / table offsets in a Vyper ≥0.3.10 selector table — so code that grows or shrinks keeps every jump valid (defended by growing each fixture's entry code and re-lifting). Vyper's `PUSH d; PC; ADD` return addresses stay as they are while the code between them and their target keeps its size; otherwise (and inside edited code) they become a `PUSH2` of the target's label.
- [ ] Editing or deleting folded external calls (`IERC20(t).transfer(a, n)`, `t.call(Iface.f(…))`), calls inside expressions, tail calls (`return sub_x(…);`) and calls to functions that never return, moving statements (delete and re-add them instead), deleting statements that end a block, statements in code the lifter couldn't reach, moving a `PC` that isn't a return address, `CODESIZE` other than as `codesize() - n` (constructor arguments) once the size changes, and moving the code of an embedded contract whose deploying code copies it with a computed length or isn't in lifted form — all rejected with an error naming the statement. The listing form's jump targets stay absolute.
- [ ] ABI encodings of dynamic values (`bytes`, strings, arrays) into returns, events and reverts (solc's copy loops; errors with dynamic arguments, such as v4's `WrappedError`, stay as their stores), element reads of calldata arrays (`path[i]`), external calls with dynamic arguments (hook calls, `pair.swap(…, data)`) or a selector computed at run time, and decoding a call's return data.

### Firmware corpus — every file round-trips (in progress)

Driven by a corpus of a few thousand firmware blobs (raw images and ELF, for ARM / Thumb, Hexagon, NDS32, Z80, ARC, AArch64, Dalvik, C166, 6502, 8051, MIPS, Xtensa and a long tail).

- [x] Opaque architectures: ELF of any `e_machine` keeps its headers, sections and segments, with code as `@raw` until a decoder lands, and names its CPU (`arch: "hexagon"`); headerless inputs nothing recognises become a `format: "raw"` image of `@raw` blocks; `ud decompile --arch <cpu> --load-addr <addr>` labels a headerless input instead of guessing.
- [x] Headerless images guess their CPU (`analysis::cpu_detect`): per-ISA instruction signatures (returns, prologues, epilogues, stack adjustments) scored against the image's own byte statistics, answering only when one CPU stands out; `ud decompile` disassembles what it detects (up to 16 MiB; `--arch none` doesn't guess), as do container payloads that name no CPU (Intel HEX, S-records, MBN, …); ARM ELF code without mapping symbols is read as Thumb when it looks like Thumb, not only for an odd entry point and prints the guess, `ud guess-arch [-v] [--explain <cpu>]` shows the scores. ARM / Thumb (both byte orders), AArch64, MIPS, PowerPC, SPARC, SuperH, 68000, Hexagon, ARC, Xtensa, RISC-V, TriCore, V850, C166, NDS32, M32R, H8, Alpha, z/Architecture, MCS-96, x86, 8051, Z80, 68HC16, STM8. Corpus raw images (2 × 1-in-20, 6,173 files, labels from another heuristic): 85.9–86.8% the labelled CPU, 0.1–0.3% another (mostly disputed labels), the rest unknown (calibration data, waveforms, compressed BIOS modules, CPUs without a candidate).
  - [ ] Load-address detection; candidates for the long tail (68HC11, 6502 beyond the reset-vector heuristic, IA-64, PIC, C-SKY); telling ARCv2 from ARCompact.
- [x] 6502 raw images: the image heuristic checks that the reset code decodes; bytes before the first function and a truncated last instruction stay `@raw`; unnamed zero-page stores (`$0D = A`) parse back.
- [x] ELF decompiles are verified: `ud decompile` compiles the source back, and a function whose source doesn't rebuild its bytes (or that doesn't decode) is kept as `@raw` and reported; `--no-verify` skips it.
- [x] Big-endian ELF (MIPS, PowerPC, SPARC, S/390, …) round-trips; a truncated or malformed ELF falls back to a raw image labelled with its header's CPU.
- [x] Relocatable objects with several sections of one name (COMDAT `.group`) round-trip.
- [x] PE decompiles are verified like ELF's: each lifted function is emitted, parsed and lowered on its own, then the whole file; a function that doesn't give its bytes back is kept as `@raw` (32-bit PE in the corpus sample: 339 → 916 of 916). Calls to targets that aren't names (imports by ordinal, `COREDLL@199`; mangled `?f@@YAXXZ`; `&sym`) are quoted; sections whose file data overlaps round-trip.
- [x] No x86 function of an executable, library or PE is kept as `@raw` for not compiling back (1-in-20 corpus sample: 1,573 functions in 466 files → none). The lifter only folds what lowering gives back byte for byte: a `goto`, `switch` dispatch or direct call re-encodes to its original bytes or stays `@asm` (`bnd jmp`, gcc's short-`ja` dispatch, the padded TLS `call`); compound conditions, loop entry `jmp`s and default epilogues no longer drop bytes; passes size jumps at their own address; branches wrap around the address space; a function ends where the next starts (an FDE spanning two symbols).
- [x] PE for Windows CE / NT on ARM (ARMNT as Thumb), MIPS, SuperH and PowerPC names its CPU and disassembles code sections with SLEIGH.
- [x] Functions of relocatable objects: the allocated sections are laid out at addresses of their own, as a linker would (the headers keep their `sh_addr`), and functions come from the symbol table at section base + `st_value`, so `-ffunction-sections`, `.init.text`/`.exit.text` (kernel modules, including arm64 ones whose `.plt` already has an address) and COMDAT code decodes; calls, tail calls, `lea`s and AArch64 `bl`/`b` are named by their relocation (section symbols resolved to the function or string they point at) while their placeholder displacements stay pinned. Corpus objects (1 in 8 of 46,283, all identical before and after): function symbols lifted x86-64 82,424 → 167,528 of 174,716, AArch64 33,610 → 70,244 of 71,594, i386 9,638 → 11,438 of 11,716; objects with all code kept as bytes 648 → 0.
  - [x] SLEIGH-disassembled objects (ARM, MIPS, …) are split into a function per symbol of the laid-out view (their calls are relocation placeholders, so they don't start functions): 1-in-20 sample, 164 objects, 1,749 `code_` blocks → 4,799 functions and 65 blocks.
- [x] Firmware containers decompile to their structure plus each payload decompiled on its own (`build.parts` holds each payload's module, a `@section` of the same name its items; the payload's ELF, PE, nested container or flat image — disassembled when `--arch` names a SLEIGH CPU); the whole file is checked to compile back, else payloads are kept as bytes: Intel HEX, S-records and TI-TXT (record runs, digit case, line endings, wrong checksums, trailing bytes, records that write an address twice), gzip (header fields; the deflate stream is re-made by a port of zlib's or GNU gzip's compressor when one at some level reproduces it exactly, so an edited payload is recompressed; otherwise kept as bytes while it still inflates to the payload, an edited payload stored), device trees (nodes and properties as strings, cells or bytes; non-compact layouts, reservations, padding; large values such as FIT images' as payloads), U-Boot legacy images (header fields and CPU; an uncompressed or gzipped payload disassembled at its load address), Qualcomm MBN (header words; code at its load address, signature and certificates as bytes). Device-tree tokens keep non-zero padding.
- [x] UEFI firmware: capsules (header, AMI's ROM offset), flash images (the firmware volumes found in them, the bytes between named after their Intel flash descriptor region, runs of one byte as fills) and firmware volumes (header fields; FFS files with their sections as a tree; checksums, sizes, header length and CRC-32 sections derived; gaps, padding and free space kept when not erase bytes or zeros). Each leaf is a part: PE32 images (up to 256 KiB) decompiled as PEs, nested volumes as volumes, TE images and raw data as bytes. Compressed sections show their sections; the stream is re-made by a port of EDK2's TianoCompress / EfiCompress or of LZMA SDK 16.04's encoder (`LzmaCompress`, also LZMA with the x86 filter and AMI's type-2 compression) when that reproduces it, so an edited section is recompressed; otherwise it is kept as bytes while it still decodes to the sections. AMI capsules (1 in 100 of 8,498): 79 of 79 identical, all structured (before: raw bytes). In 11 of them: 3,440 PE32 sections, 3,433 PE parts decompiled as PEs (the rest over 256 KiB); 1,231 compressed streams re-made (189 Tiano, 1,026 LZMA, 16 EFI), 464 kept as bytes.
  - [x] Aptio IV images (H81, H97 boards) hold LZMA streams no 16.04 port re-makes (232 per image): they are LZMA SDK 4.43's C++ encoder at `lzma e` defaults (128 fast bytes, BT4), the real size in the header and an end marker after it. Ported (`codec: "lzma_sdk4"`, inputs within its first window): AMI capsules 1 in 100: 79 of 79 identical, kept streams 1,328 → 615, 713 re-made by it.
  - [x] Newer Aptio V images hold LZMA streams from LZMA SDK 19.00 (EDK2's `LzmaCompress` since 2019), which the 16.04 port doesn't re-make. Ported (`codec: "lzma_sdk19"`, `"lzma_f86_sdk19"`; its rewritten optimal parser, price-table refresh counts and the hash table sized from the input), checked byte for byte against a build of the SDK on 3,200 synthetic inputs (dictionaries of 4 KiB, 64 KiB and 16 MiB) and 213 streams cut from the sample (199 of them the SDK's). Both LZMA ports stop at the first byte that differs from the stream being re-made, so trying 16.04 first costs little: AMI capsules 1 in 100: 79 of 79 identical, kept streams 635 → 2 (633 re-made by it), sweep time unchanged (258 s against 262 s). The 2 left are one stream each in an AMITSE file, which neither port re-makes.
  - [x] Flash images with no Intel descriptor that start with a volume (AMD boards such as the M5A97's, and some newer AMI images) were taken for that one volume with the rest as a trailer: a volume followed by more volumes is now a flash image of all of them. AMI capsules 1 in 100: 79 of 79 identical; volumes 686 → 717, PE parts 27,677 → 29,106.
  - [x] TE images decompile as the PE they were cut from (`adapter: "te"`): headers of exactly `StrippedSize` bytes are rebuilt from the TE header, the section table and the rest kept, and the TE header is cut back from the compiled PE; kept as bytes when it doesn't convert back exactly.
  - [ ] PE32 images over 1 MiB are kept as bytes (256 KiB before linear PE lifting: AMI capsules 1 in 100 now decompile 26,772 PEs instead of 26,502, sweep 176 s → 200 s, peak memory 2.9 → 3.0 GB). With no limit, 27,030 PEs, but the peak reaches 8.3 GB and one capsule's decompile 69 s: its largest modules still cost the most.
- [x] Archives and small firmware wrappers decompile to their structure, each member or payload a part decompiled as what it is: `ar` (`.a`, `.deb`; header fields as text, part names made identifiers), tar (NUL-padded header fields; sizes and header checksums derived), Broadcom TRX (partitions; offsets, length and CRC derived), `.lzma` streams (re-made by the LZMA SDK encoder when that reproduces them, else kept and shown decoded), USB DFU and ST DfuSe (suffix, targets, elements at their address; CRC and sizes derived), UF2 (block runs over contiguous segments). Corpus (all files, `ar` and flash descriptors 1 in 10): ar 122/122, tar 38/39 (a 526 MB Samsung tar timed out under sweep load; 13 s + 30 s alone, as before), TRX 29/29, DfuSe 25/25, DFU 17/17, UF2 12/12, Intel flash descriptor images 83/83 (as `uefi_image`), UEFI firmware volumes 48/48 (as `uefi_fv`) identical, all structured (before: raw bytes).
- [x] Android boot images (header versions 0 to 2: header fields, kernel and ramdisk at their load addresses, sizes derived): 56 of 56 identical, 54 structured (the 2 version-3/4 images stay raw). xz files: the payload shown decoded and the file re-made by a port of xz-utils' liblzma LZMA2 encoder (normal mode, `xz -4` … `-9` and `-e`; single-threaded output, one block without sizes; checked byte for byte against liblzma 5.2 and 5.8), else the stream kept and an edited payload compressed at `-6`: 79 of 79 identical, all structured, 77 re-made (the other 2 are from multi-threaded or other encoders). bzip2 files: re-made by a port of bzip2 1.0's compressor at the header's level, else kept: 38 of 38 identical, all structured. Payloads over 16 MiB (xz) and 64 MiB (bzip2) are shown as bytes, 4 MiB before (xz files: sweep 93 s → 84 s, peak 1.0 → 3.5 GB, 157 ELF and 1,080 raw parts instead of 147 and 408; at 64 MiB one tarball took two minutes and 6.9 GB; bzip2 files: 44 s → 33 s, peak 1.0 → 1.5 GB); every xz preset is tried up to 4 MiB, the likeliest past it.
- [x] Chromium / coreboot flash images (`fmap`): the flash map's areas, the image cut at every area boundary into pieces named after the innermost area (decompiled as what they are), the map written from its fields: 1 in 10 of 710, 71 of 71 identical, all structured (before: raw bytes).
  - [x] CBFS (coreboot's file system inside `COREBOOT` / `FW_MAIN_*` areas): files with their attributes, legacy and attribute stages at their load address, SELF payload segments; LZMA data re-made with cbfstool's settings (the 16.04 encoder at lc 1, pb 0, 273 fast bytes, dictionary the input's size; matches cbfstool's LZMA SDK 9.x), LZ4 decoded. Fmap images 1 in 10: 71 of 71 identical (as before); 151 CBFS regions, 2,584 LZMA streams re-made where all were bytes.
  - [x] LZ4-compressed CBFS data is re-made by a port of the LZ4 r131 library cbfstool carries (LZ4HC at level 16 through `LZ4F_compressFrame`: independent blocks of up to 4 MiB, the block size shrunk to the input, stored blocks when one doesn't shrink), so an edited LZ4 payload compiles. Checked byte for byte against the r131 C on 1,600 synthetic inputs, two of 5 and 9 MB, and the 102 frames cut from the sample. Fmap images 1 in 10: 71 of 71 identical, kept streams 114 → 12 (all 102 LZ4 ones re-made), sweep 436 s → 401 s. CBFS stages are labelled with the master header's CPU; x86 and AArch64 ones are disassembled with the hand-written decoders, a function `entry` at the stage's entry point.
- [x] PCI option ROMs (`pci_rom`): each image a part — legacy x86 code as `x86_16`, EFI drivers decompiled as PEs, EfiCompress-ed ones re-made by the ported compressor — then the bytes after the last image. All 229 option ROMs identical (as before), all structured (before: raw bytes); 14 EFI drivers re-made and decompiled. Legacy images are disassembled as real-mode x86 from a function `entry` at offset 3 (all 229 still identical; 214 had no instructions before).
- [x] ZIP archives (`zip`): entries with their local and central header fields, data descriptors, extra fields and comments; deflated members inflated and re-made by the zlib / GNU gzip ports (the level the flags suggest, every level for members up to 256 KiB), else the stream kept; CRCs, sizes and offsets derived. All 157 ZIP files identical (as before), 151 structured (before: raw bytes); 204 deflate streams kept (mostly 7-Zip / Windows-made). Archives over 64 MiB stay bytes (a 412 MB one took over 10 minutes).
- [ ] Containers: Cypress CYACD, TI ROM boot tables; gzip streams from other compressors (busybox, pigz, 7-Zip) are kept as bytes; VW FRF/SGO (encrypted).
- [ ] Decoders for the corpus' CPUs from Ghidra's SLEIGH processor specs (a pure-Rust SLEIGH engine), so instructions round-trip as `@asm` with pinned bytes; encoders and lifting after.
  - [x] icicle-emu's SLEIGH engine vendored (`src/sleigh/`), Ghidra's specs for 32 processors embedded (`sleigh-specs/`, feature `sleigh`); all 126 languages compile, with a 128-bit context register (Hexagon and PA-RISC need more than 64 bits). Engine extensions for Ghidra's grammar: names in non-register spaces, compound `if` conditions and store addresses, `[expr]` branch targets, sizeless constant targets, space attributes in any order, `_` in attach values, partially overlapping registers (own storage), named p-code sections and `crossbuild` (Hexagon, accepted, not modelled); constructors whose p-code the engine can't type, or that `globalset` a computed address, still decode without p-code. Delay slots decode as their own instruction.
  - [x] Hexagon packets: each packet (parse bits 15:14 end it) is one `@asm("{ a ; b ; … }", [bytes])`; its words decode in the packet context the spec carries with `globalset` (slot offset, `immext` constant extenders, `.new` register slots), and a packet cut short by bytes that don't decode leaves its words on their own and restarts the context. The spec now records the `.new` slot for conditional loads, `Rx.H`/`Rx.L` and compound `Rd16 = … ; jump` (`# univdreams:`). Checked against `llvm-objdump --triple=hexagon` on five libraries: same packet boundaries everywhere both decode, same `.new` registers and extended constants (HVX's own display gaps aside: raw `Vuu_0812` field names, `vtmp.new`).
  - [ ] Engine gaps: p-code for the constructors above; Hexagon `crossbuild`; a context change reading a token field placed after a subtable reads it before the subtable's bytes.
  - [x] A constraint after a subtable operand in a `;` sequence is checked past the subtable's bytes, where Ghidra's `TokenPattern::doCat` puts it (it was checked at the subtable's start; one whose constructors differ in length is rejected, as Ghidra does). Stock specs were silently wrong: 6809/6309 page-2/3 opcodes (`LDY`, `CMPU`, long branches) and Z80 `DD CB`/`FD CB` bit operations never decoded. Corpus Z80 sample (55 raw images, all identical before and after): 4,376 instructions become 1,850 (`.byte 0xdd` + `RLC D` → `SET 0x3,(IX+0x2)`); on 12 images, instructions starting where binutils objdump's do 127,566 → 127,714, all of the same length and mnemonic.
  - [x] A field a constructor exports as an address (`export *[ram]:4 reloc`, the one operand it shows) is shown as Ghidra's `Constructor.printList` shows it: unsigned and wrapped to the space (`b 0xfffffffc`, `jsr 0x80001000.l`; were `b -0x4`, `jsr -0x7ffff000.l`). Values computed past the space wrap too (TriCore `loop a7,0x10000000a` → `0xa`, Xtensa `l32r a2, 0x400000008` → `0x8`). Other values, and a register a field names (`@R0`, `[r0]`), keep their form; `@asm` pins the bytes either way. Corpus sample (698 SLEIGH files, 1 in 240): all identical before and after; texts changed on 8051, ARC, ARM, Hexagon, M32R, 68k, MCS-96, MIPS, SPARC, TriCore, V850, Xtensa and Z80.
  - [x] univdreams' own SLEIGH specs for CPUs Ghidra lacks, checked against binutils: C166/C167/ST10/XC16x (`--arch c166`, ELF `EM_XC16X`), M32R/M32RX/M32R2 big-endian (`--arch m32r`, ELF `EM_M32R`; a `halfslot` context field set from the address keeps 16-bit pairs in step), ARC ARCompact and ARCv2 (`--arch arc700` / `arcv2`, ELF `EM_ARC`, `EM_ARC_COMPACT`, `EM_ARC_COMPACT2`; long immediates included). Their lengths agree with objdump on every instruction of the corpus files compared, bar NPS-400 extensions binutils decodes as ARC700.
  - [x] Little-endian M32R (Ghidra has no M32R; PE machine 0x9041, little-endian ELF `EM_M32R`, `--arch m32rle`): each 32-bit word is stored little-endian, its first 16-bit instruction in the high half, so it is read by the big-endian spec a word at a time, one `@asm` per word with binutils' pairing (`mv r1,r2 || add r3,r4`, `jmp lr -> nop`). The corpus has no such file; a corpus M32R image word-swapped reads exactly as `objdump -m m32r -EL` (63,240 words; objdump's `...` zero runs aside).
  - [ ] Not covered: C166 MAC (CoXXX) instructions, ARC FPU/DSP extension mnemonics (they decode by format as `extMSS`); ARC ELF `$d` mapping symbols aren't used to skip data.
  - [x] Opaque ELF code (ARM, MIPS, PowerPC, SPARC, 68k, Xtensa, SuperH, TriCore, Hexagon, PA-RISC, RISC-V, V850, NDS32, AVR, 8051, HCS12, MSP430, Z80, LoongArch) and `--arch` raw images disassemble to `@asm` with pinned bytes, in functions (below).
  - [x] ARM/Thumb interworking: `$a`/`$t`/`$d` mapping symbols (or Thumb function symbols, or an odd entry point) switch between ARM, Thumb and literal-pool data.
  - [x] ELF without section headers: executable `PT_LOAD` bytes become `@section` blocks that padding entries name (`{ offset, section: "segment2@0x1000" }`), disassembled.
  - [x] CPUs Ghidra has no spec for: DEC Alpha (Apache-2.0 spec from kkaempf/ghidra-alpha; ELF `e_machine` 41 and 0x9026, PE 0x184/0x284) and IBM S/390 / z/Architecture (a disassembly-only spec generated from LLVM's SystemZ tables by `scripts/gen-s390-sleigh.py`: 2341 instructions, unknown opcodes keep the length their top bits give; ELF 22, 31- or 64-bit by class). Corpus sample (1 in 20): Alpha 192, S/390 255, z/Arch 172 ELF all identical with code as `@asm` (were `@raw`); mnemonics agree with binutils objdump except aliases (`BIS`/`or`).
  - [x] IA-64 (Itanium): a hand-written bundle decoder (`src/arch/ia64.rs`, from the Itanium SDM vol. 3 encodings), one `@asm("{ .mii a; b ;; c }")` per 16-byte bundle with objdump's syntax and pseudo-ops; ELF 50, PE 0x200, `--arch ia64`. Corpus sample: 238 ELF identical, 3.1M bundles, and on 40 files every one of 1.8M slots reads exactly as binutils objdump (random bundles: 97%, the rest reserved encodings and Itanium 9500 additions).
  - [x] Memory on large images: the parser lexes each `@asm("text", [bytes])` and each byte list as one token (two tokens per byte before), borrows the source instead of copying it, and a disassembled ELF is checked from its text with its AST dropped first. A 26 MB MIPS ELF: 5.0 → 0.96 GB peak to decompile, 4.5 → 0.88 GB to compile; a 50 MB raw image compiles in 0.4 GB, not 6.1. SLEIGH's constructor matcher indexes its cases by the token and context bits that split them best (Hexagon decodes about twice as fast).
  - [x] Function boundaries: SLEIGH code (ELF, ELF without section headers, PE on ARM/MIPS/SuperH/PowerPC, `--arch` raw images) is split into functions at function symbols, PE exports and COFF symbols, the entry point, and the targets of direct calls read from the p-code (`CALL` with a constant target) — a target called once must follow code that doesn't run on into it (return or jump, delay slot, `nop` padding), so calls decoded from data don't cut functions. Instructions are decoded so none runs across a known function. Functions are named by symbol or `sub_<addr>`, and direct calls and branches to one name it in the `@asm` text (bytes stay pinned); code before the first function stays in `code_<addr>` blocks. Word-addressed code (AVR, PIC) isn't split by calls. 1-in-20 sample of SLEIGH ELF and PE (6,232 files, all identical before and after): `code_` blocks 576,792 → 24,189, with 704,605 named and 976,498 `sub_` functions. IA-64 bundles split at symbols too.
  - [x] x86 (16-, 32- and 64-bit) and AArch64 code the lifters don't reach — headerless images, ELF without section headers, container payloads — is disassembled with the hand-written decoders through the same instruction stream and function splitting as SLEIGH code (an `InsnDecoder` trait): one `@asm` per instruction in Intel syntax with its bytes pinned, `.byte` for what doesn't decode, functions at symbols, the entry point and call targets (`call 00401020h` names `sub_401020` too); runs of 64 or more equal bytes (erased flash, zero fill) stay `@raw`. Corpus raw images labelled x86/AArch64 (1 in 20, 407 files, all identical before and after): 222 disassembled (140 x86, 81 AArch64, 1 real-mode), were all `@raw` (69M instructions); the rest are images the CPU detector doesn't recognise (compressed or data). ELF without section headers (1 in 4, 383 x86/AArch64): all identical, 246 disassembled (243 AArch64), the rest header-only `.mdt`/`.b00` splits. All identical too, with more code disassembled: Qualcomm MBN 17 of 224 (AArch64), uImage 5 of 5, option ROMs 225 of 229, flash images (FMAP, Intel descriptor; 1 in 10) 118 of 154, 98M → 140M instructions.
  - [ ] AArch64 instructions other than branches still show as `<arm64 0x…>`: the native decoder only classifies flow control. x86 raw images are decoded linearly from their first byte, so data in code can put instructions out of step until a known function start.
  - [x] Time on large inputs: x86 PE and ELF functions are built and checked on up to 8 threads (`common::par_map`; one thread where there are none, as in wasm), SSA renaming, phi inputs, dead-move folding and a PE's whole-file check are linear, a lifted ELF is checked from its text with its AST dropped, byte lists of 1 KiB or more are held a byte each (`Value::Bytes`, read and printed as the `Int` list it stands for), and the lexer reads plain byte lists straight from the text (about 340 MB/s; a 32 MiB UEFI capsule's 470 MB source compiles in 15 s, not 36, mostly LZMA). Forwarded register values substitute in a fixed order, so x86 output no longer varies from run to run. Corpus, 610 files over 10 MB (all 355 over 50 MB, 250 sampled below): steps over 120 s 15 → 0 (storcli.efi 13 MB: over 20 min → 90–105 s under load; i386 ELFs of 130–310 MB that are mostly trailing data: 160–240 s and 22–32 GB → 4–6 s and under 3.5 GB), peak 32 → 12 GB, total decompile time 12,765 → 5,363 s, every file round-trips, and text identical where the code didn't change otherwise.
  - [ ] The AST itself (a 144-byte `Stmt` plus two allocations per instruction) and the parser's token list (56 bytes a token, all held at once) are now most of what's left on large images: an 82 MB x86-64 ELF with 49 MB of code peaks at 10 GB to decompile and 9 GB to compile, storcli.efi at 11 GB. A 10 MB run of data storcli.efi's call graph leaves as one "function" is lifted serially (about 70 s of its time). A target called once after a call that doesn't return stays inside the previous function.

## Beyond v1

In open consideration once Phases 5–9 stabilize:

- SIMD/vectorized code lifting.
- Cross-arch porting via shared semantic IR (deliberate lossy step).
- LTO/PGO output.
- Packed/obfuscated binaries.
- GUI / IDE integration.
- Decompiling more non-CPU bytecode (Java, Python `.pyc`, MSIL) — same architecture, new backends.
