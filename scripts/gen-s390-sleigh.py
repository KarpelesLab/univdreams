#!/usr/bin/env python3
"""Generate the IBM S/390 / z/Architecture SLEIGH spec (sleigh-specs/s390/s390.sinc).

The instruction table comes from LLVM's SystemZ target description
(llvm/lib/Target/SystemZ/*.td, Apache-2.0 WITH LLVM-exception), dumped
as JSON by llvm-tblgen:

    llvm-tblgen --dump-json -I <llvm>/include -I <llvm>/lib/Target/SystemZ \
        <llvm>/lib/Target/SystemZ/SystemZ.td -o systemz.json
    python3 scripts/gen-s390-sleigh.py systemz.json sleigh-specs/s390/s390.sinc

Every instruction the LLVM disassembler knows (not pseudo, not
codegen- or asm-parser-only) becomes one constructor: its fixed bits are
the pattern, its operands display as LLVM's printer shows them
(`%r1`, `%f0`, `%v17`, `d(x,b)`, `d(l,b)`, branch targets as addresses).
The constructors carry no p-code semantics: they only disassemble.
"""

import json
import re
import sys

LLVM_TAG = "llvmorg-22.1.8"

REG_CLASSES = {
    "GR32": "r", "GR64": "r", "GRH32": "r", "GRX32": "r", "GR128": "r",
    "ADDR32": "r", "ADDR64": "r", "ADDR128": "r",
    "FP16": "f", "FP32": "f", "FP64": "f", "FP128": "f",
    "AR32": "a", "CR64": "c",
}
VEC_CLASSES = {"VR32", "VR64", "VR128", "VF128"}

# Memory operands: their sub-operand names in order (B, D, X/L/R/V).
ADDR_KINDS = {
    "bdaddr12only": "bd", "bdaddr12pair": "bd", "bdaddr20only": "bd",
    "bdaddr20pair": "bd", "shift12only": "bd", "shift20only": "bd",
    "mviaddr12pair": "bd", "mviaddr20pair": "bd",
    "bdxaddr12only": "bdx", "bdxaddr12pair": "bdx", "bdxaddr20only": "bdx",
    "bdxaddr20pair": "bdx", "laaddr12pair": "bdx", "laaddr20pair": "bdx",
    "lxaaddr20only": "bdx",
    "bdladdr12onlylen4": "bdl", "bdladdr12onlylen8": "bdl",
    "bdraddr12only": "bdr", "bdvaddr12only": "bdv",
}


class Gen:
    def __init__(self):
        self.fields = {}  # name -> (size, lo, hi, signed)
        self.attach = {}  # field name -> list of names
        self.tables = {}  # subtable name -> list of constructor lines

    def field(self, size, lo, hi, signed=False, cls=""):
        name = f"{cls or 'u'}{size}_{lo}_{hi}{'s' if signed else ''}"
        self.fields[name] = (size, lo, hi, signed)
        if cls:
            prefix = {"r": "%r", "f": "%f", "a": "%a", "c": "%c", "v": "%v", "w": "%v"}[cls]
            base = 16 if cls == "w" else 0
            self.attach[name] = [f'"{prefix}{base + i}"' for i in range(1 << (hi - lo + 1))]
        return name

    def table(self, name, lines):
        self.tables.setdefault(name, lines)
        return name


def chunks(bits):
    """[(lo, hi, value_offset)] runs of consecutive bits of one var,
    bits being {var_index: inst_bit}."""
    runs = []
    for idx in sorted(bits):
        pos = bits[idx]
        if runs and runs[-1][1] == pos - 1 and runs[-1][3] == idx - 1:
            runs[-1][1] = pos
            runs[-1][3] = idx
        else:
            runs.append([pos, pos, idx, idx])
    return [(lo, hi, off) for lo, hi, off, _ in runs]


def var_bits(inst):
    out = {}
    for pos, b in enumerate(inst):
        if isinstance(b, dict):
            out.setdefault(b["var"], {})[b["index"]] = pos
    return out


def value(g, size, bits, signed, tag):
    """A displayable value of var `bits`: a field, or a subtable composing
    several runs. Returns (symbol, pattern)."""
    runs = chunks(bits)
    top = max(runs, key=lambda r: r[2])
    if len(runs) == 1:
        f = g.field(size, runs[0][0], runs[0][1], signed)
        return f, f
    parts = []
    fs = []
    for lo, hi, off in runs:
        f = g.field(size, lo, hi, signed and (lo, hi, off) == top)
        fs.append(f)
        parts.append(f"({f} << {off})" if off else f)
    name = f"{tag}{size}_" + "_".join(f"{lo}_{hi}" for lo, hi, _ in runs)
    g.table(name, [f"{name}: val is {' & '.join(fs)} [ val = {' | '.join(parts)}; ] {{ }}"])
    return name, name


def register(g, size, bits, cls):
    runs = chunks(bits)
    if cls in VEC_CLASSES:
        lo4 = [r for r in runs if r[2] == 0]
        hi1 = [r for r in runs if r[2] == 4]
        if len(lo4) != 1 or len(hi1) != 1 or lo4[0][1] - lo4[0][0] != 3:
            raise ValueError(f"vector register layout {runs}")
        lo, hi, _ = lo4[0]
        rxb = g.field(size, hi1[0][0], hi1[0][0])
        v = g.field(size, lo, hi, cls="v")
        w = g.field(size, lo, hi, cls="w")
        name = f"V{size}_{lo}_{hi}_{hi1[0][0]}"
        g.table(name, [f"{name}: {v} is {rxb}=0 & {v} {{ }}", f"{name}: {w} is {rxb}=1 & {w} {{ }}"])
        return name
    if len(runs) != 1:
        raise ValueError(f"register layout {runs}")
    return g.field(size, runs[0][0], runs[0][1], cls=REG_CLASSES[cls])


def address(g, size, kind, subs, vb, cls_of_sub):
    """A memory operand `d(x,b)`, `d(b)`, `d(l,b)`, `d(r,b)`, `d(v,b)`."""
    shape = ADDR_KINDS[kind]
    b, d = subs[0], subs[1]
    third = subs[2] if len(subs) > 2 else None
    druns = chunks(vb[d])
    disp, dpat = value(g, size, vb[d], len(druns) > 1, "D")
    breg = register(g, size, vb[b], "ADDR64")
    bzero = f"{breg}=0"
    key = f"{shape}{size}_" + "_".join(
        f"{lo}_{hi}" for v in subs for lo, hi, _ in chunks(vb[v])
    )
    name = "M" + key
    lines = []
    if shape == "bd":
        lines.append(f"{name}: {disp} is {dpat} & {bzero} {{ }}")
        lines.append(f'{name}: {disp}^"("^{breg}^")" is {dpat} & {breg} {{ }}')
    elif shape == "bdx":
        xreg = register(g, size, vb[third], "ADDR64")
        lines.append(f"{name}: {disp} is {dpat} & {xreg}=0 & {bzero} {{ }}")
        lines.append(f'{name}: {disp}^"("^{breg}^")" is {dpat} & {xreg}=0 & {breg} {{ }}')
        lines.append(f'{name}: {disp}^"("^{xreg}^",0)" is {dpat} & {xreg} & {bzero} {{ }}')
        lines.append(f'{name}: {disp}^"("^{xreg}^","^{breg}^")" is {dpat} & {xreg} & {breg} {{ }}')
    elif shape == "bdl":
        (lo, hi, _), = chunks(vb[third])
        lf = g.field(size, lo, hi)
        lines.append(f'{name}: {disp}^"("^len^")" is {dpat} & {lf} & {bzero} [ len = {lf} + 1; ] {{ }}')
        lines.append(f'{name}: {disp}^"("^len^","^{breg}^")" is {dpat} & {lf} & {breg} [ len = {lf} + 1; ] {{ }}')
    else:
        other = register(g, size, vb[third], "VR128" if shape == "bdv" else "GR64")
        lines.append(f'{name}: {disp}^"("^{other}^",0)" is {dpat} & {other} & {bzero} {{ }}')
        lines.append(f'{name}: {disp}^"("^{other}^","^{breg}^")" is {dpat} & {other} & {breg} {{ }}')
    g.table(name, lines)
    return name


def operand(g, size, arg, vb):
    """(display symbol, pattern) for one operand, or None if it isn't encoded."""
    if arg.get("kind") == "dag":
        kind = arg["operator"]["def"]
        subs = [a[1] for a in arg["args"]]
        if kind not in ADDR_KINDS or any(s not in vb for s in subs):
            raise ValueError(f"address {kind}")
        sym = address(g, size, kind, subs, vb, None)
        return sym
    cls = arg["def"]
    raise AssertionError(cls)


def simple(g, size, cls, bits):
    if cls in REG_CLASSES or cls in VEC_CLASSES:
        return register(g, size, bits, cls)
    if cls.startswith("brtarget") or cls == "pcrel32":
        runs = chunks(bits)
        if len(runs) != 1:
            raise ValueError("branch layout")
        lo, hi, _ = runs[0]
        f = g.field(size, lo, hi, True)
        name = f"T{size}_{lo}_{hi}"
        g.table(name, [f"{name}: tgt is {f} [ tgt = inst_start + {f} * 2; ] {{ }}"])
        return name
    signed = "sx" in cls or cls.startswith("simm")
    if not (cls.startswith("imm") or cls.startswith("uimm") or cls.startswith("simm") or cls.startswith("cond")):
        raise ValueError(f"operand class {cls}")
    sym, _ = value(g, size, bits, signed, "I")
    return sym


def asm_variant(s):
    """Variant 0 of an LLVM asm string: `{a|b}` -> `a`."""
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "{" and not s[i - 1 : i] == "$":
            end = s.index("}", i)
            out.append(s[i + 1 : end].split("|")[0])
            i = end + 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def main():
    src, dst = sys.argv[1], sys.argv[2]
    j = json.load(open(src))
    g = Gen()
    roots = []
    seen = {}
    skipped = []
    for name in j["!instanceof"]["Instruction"]:
        r = j[name]
        inst = r.get("Inst")
        if (
            r.get("isPseudo") or r.get("isCodeGenOnly") or r.get("isAsmParserOnly")
            or not isinstance(inst, list) or r.get("Size") not in (2, 4, 6)
        ):
            continue
        size = len(inst)
        vb = var_bits(inst)
        fixed = [(pos, b) for pos, b in enumerate(inst) if isinstance(b, int)]
        args = {}
        for lst in ("OutOperandList", "InOperandList"):
            for arg, nm in r[lst]["args"]:
                args.setdefault(nm, arg)
        text = asm_variant(r["AsmString"])
        mnem, _, ops = text.partition("\t")
        mnem = mnem.strip()
        if "$" in mnem or not re.fullmatch(r"[a-z0-9]+", mnem):
            skipped.append((name, "mnemonic " + mnem))
            continue
        try:
            display = []
            pattern = []
            for tok in re.split(r"(\$\{?\w+\}?)", ops):
                if not tok.startswith("$"):
                    display.append(tok.replace(" ", ""))
                    continue
                opn = tok.strip("${}")
                arg = args[opn]
                if arg.get("kind") == "dag":
                    sym = operand(g, size, arg, vb)
                else:
                    if opn not in vb:
                        raise ValueError(f"operand {opn} not encoded")
                    sym = simple(g, size, arg["def"], vb[opn])
                display.append(sym)
                pattern.append(sym)
        except (ValueError, KeyError) as e:
            skipped.append((name, str(e)))
            continue
        # Fixed bits, as runs of the instruction's fields.
        runs = []
        for pos, b in fixed:
            if runs and runs[-1][1] == pos - 1:
                runs[-1][1] = pos
                runs[-1][2] |= b << (pos - runs[-1][0])
            else:
                runs.append([pos, pos, b])
        cons = [f"{g.field(size, lo, hi)}=0x{v:x}" for lo, hi, v in runs]
        key = (size, tuple(fixed))
        if key in seen:
            skipped.append((name, "same encoding as " + seen[key]))
            continue
        seen[key] = name
        pat = " & ".join(cons + sorted(set(pattern), key=pattern.index))
        disp = "".join(display)
        # Adjacent symbols need `^` between them.
        roots.append((name, f":{mnem} {disp} is {pat} {{ }}"))

    # Anything else is still as long as its opcode's top two bits say:
    # bytes, but the decoder stays in step with the instructions after.
    for size, top in ((16, [0]), (32, [1, 2]), (48, [3])):
        nbytes = size // 8
        bs = [g.field(size, size - 8 * (i + 1), size - 8 * i - 1) for i in range(nbytes)]
        sel = g.field(size, size - 2, size - 1)
        for t in top:
            roots.append(
                (f"{nbytes}-byte opcode {t:02b}xxxxxx",
                 f":.byte {', '.join(bs)} is {sel}={t} & {' & '.join(bs)} {{ }}")
            )

    out = []
    out.append(f"# IBM S/390 and z/Architecture instructions, generated by")
    out.append(f"# scripts/gen-s390-sleigh.py from LLVM's SystemZ target description")
    out.append(f"# ({LLVM_TAG}, llvm/lib/Target/SystemZ/*.td). That data is")
    out.append(f"# licensed under the Apache License v2.0 with LLVM Exceptions:")
    out.append(f"# see https://llvm.org/LICENSE.txt. Disassembly only: no p-code.")
    out.append("")
    for size in (16, 32, 48):
        fs = sorted((n for n, f in g.fields.items() if f[0] == size), key=lambda n: (g.fields[n][1], g.fields[n][2], n))
        out.append(f"define token insn{size}({size})")
        for n in fs:
            _, lo, hi, signed = g.fields[n]
            out.append(f"    {n} = ({lo},{hi}){' signed' if signed else ''}")
        out.append(";")
        out.append("")
    for n in sorted(g.attach):
        out.append(f"attach names [ {n} ] [ {' '.join(g.attach[n])} ];")
    out.append("")
    # A subtable is defined before the memory operands using it.
    for n in sorted(g.tables, key=lambda n: (n.startswith("M"), n)):
        out.extend(g.tables[n])
    out.append("")
    for name, line in roots:
        out.append(f"# {name}")
        out.append(line)
    open(dst, "w").write("\n".join(out) + "\n")
    print(f"{len(roots)} instructions, {len(g.tables)} subtables, {len(skipped)} skipped", file=sys.stderr)
    for s in skipped:
        if not s[1].startswith("same encoding"):
            print("skipped", *s, file=sys.stderr)


if __name__ == "__main__":
    main()
