#!/usr/bin/env python3
"""Generate sleigh-specs/ARC/ARC.sinc, the SLEIGH instruction tables for
Synopsys ARC (ARCompact: ARC600/ARC700, and ARCv2: EM/HS).

The irregular parts are written out below; the generator expands the
repetitive ones (register groups, the general-operation formats of
majors 4 and 5 and their mnemonic tables). Run it from the repository
root after editing:

    python3 scripts/gen_arc_sleigh.py > sleigh-specs/ARC/ARC.sinc
"""

# Register names, by number. r62 is the long-immediate marker and r63
# the word-aligned PC; neither appears through these lists.
def regs(v2):
    names = [f"r{i}" for i in range(64)]
    names[26:32] = ["gp", "fp", "sp", "ilink" if v2 else "ilink1", "r30" if v2 else "ilink2", "blink"]
    names[60] = "lp_count"
    names[63] = "pcl"
    return names


# Mnemonics of major 4's general operations, by sub-opcode.
# Classes:
#   alu   op a,b,c   (b and c sources, a or b the destination)
#   mov   op b,c     (b destination)
#   tst   op b,c     (both sources, no destination; F must be set)
#   jmp   op [c]     (jumps; the delay-slot forms take no long immediate)
ALU4 = {
    0x00: "add", 0x01: "adc", 0x02: "sub", 0x03: "sbc", 0x04: "and",
    0x05: "or", 0x06: "bic", 0x07: "xor", 0x08: "max", 0x09: "min",
    0x0E: "rsub", 0x0F: "bset", 0x10: "bclr", 0x12: "bxor", 0x13: "bmsk",
    0x14: "add1", 0x15: "add2", 0x16: "add3", 0x17: "sub1", 0x18: "sub2",
    0x19: "sub3", 0x1A: "mpy", 0x1D: "mpyu",
}
ALU4_COMPACT = {0x1B: "mpyh", 0x1C: "mpyhu"}
ALU4_V2 = {
    0x1B: "mpym", 0x1C: "mpymu", 0x1E: "mpyw", 0x1F: "mpyuw",
    0x2C: "bmskn", 0x2D: "xbfu",
    0x38: "seteq", 0x39: "setne", 0x3A: "setlt", 0x3B: "setge",
    0x3C: "setlo", 0x3D: "seths", 0x3E: "setle", 0x3F: "setgt",
}
TST4 = {0x0B: "tst", 0x0C: "cmp", 0x0D: "rcmp", 0x11: "btst"}

# Single-operand operations (major 4 sub-opcode 0x2F, the a field).
SOP4 = {0x00: "asl", 0x01: "asr", 0x02: "lsr", 0x03: "ror", 0x04: "rrc",
        0x05: "sexb", 0x07: "extb", 0x09: "abs", 0x0A: "not", 0x0B: "rlc"}
SOP4_COMPACT = {0x06: "sexw", 0x08: "extw", 0x0C: "ex"}
SOP4_V2 = {0x06: "sexh", 0x08: "exth", 0x0D: "rol", 0x10: "llock"}
# Those whose b operand is a source (ex/scond store it).
SOP4_V2_BSRC = {0x0C: "ex", 0x11: "scond"}

# Major 5.
ALU5_COMPACT = {
    0x00: "asl", 0x01: "lsr", 0x02: "asr", 0x03: "ror", 0x06: "adds",
    0x07: "subs", 0x08: "divaw", 0x0A: "asls", 0x0B: "asrs",
    0x0C: "muldw", 0x0D: "muludw", 0x0E: "mulrdw", 0x10: "macdw",
    0x11: "macudw", 0x12: "macrdw", 0x14: "msubdw", 0x26: "adcs",
    0x27: "sbcs", 0x28: "addsdw", 0x29: "subsdw", 0x2C: "crc",
    0x30: "mululw", 0x31: "mullw", 0x32: "mulflw", 0x33: "maclw",
    0x34: "macflw", 0x35: "machulw", 0x36: "machlw", 0x37: "machflw",
    0x38: "mulhlw", 0x39: "mulhflw",
}
SOP5_COMPACT = {0x00: "swap", 0x01: "norm", 0x02: "sat16", 0x03: "rnd16",
                0x04: "abssw", 0x05: "abss", 0x06: "negsw", 0x07: "negs",
                0x08: "normw", 0x09: "swape"}
ALU5_V2 = {
    0x00: "asl", 0x01: "lsr", 0x02: "asr", 0x03: "ror", 0x04: "div",
    0x05: "divu", 0x06: "adds", 0x07: "subs", 0x08: "rem", 0x09: "remu",
    0x0A: "asls", 0x0B: "asrs", 0x0C: "asrsr", 0x0D: "setacc", 0x0E: "mac",
    0x0F: "macu", 0x10: "dmpyh", 0x11: "dmpyhu", 0x12: "dmach",
    0x13: "dmachu", 0x14: "vadd2h", 0x15: "vsub2h", 0x16: "vaddsub2h",
    0x17: "vsubadd2h", 0x18: "mpyd", 0x19: "mpydu", 0x1A: "macd",
    0x1B: "macdu", 0x1C: "vmpy2h", 0x1D: "vmpy2hu", 0x1E: "vmac2h",
    0x1F: "vmac2hu", 0x20: "vmpy2hwf", 0x21: "vasl2h", 0x22: "vasr2h",
    0x23: "vlsr2h", 0x24: "vadd4b", 0x25: "vsub4b", 0x26: "adcs",
    0x27: "sbcs", 0x28: "dmpyhwf", 0x29: "vpack2hl", 0x2A: "dmpyhf",
    0x2B: "dmpyhfr", 0x2C: "dmachf", 0x2D: "dmachfr", 0x2E: "vperm",
}
SOP5_V2 = {
    0x00: "swap", 0x01: "norm", 0x02: "sath", 0x03: "rndh", 0x04: "abssh",
    0x05: "abss", 0x06: "negsh", 0x07: "negs", 0x08: "normh",
    0x09: "swape", 0x0A: "lsl16", 0x0B: "lsr16", 0x0C: "asr16",
    0x0D: "asr8", 0x0E: "lsr8", 0x0F: "lsl8", 0x10: "rol8", 0x11: "ror8",
    0x12: "ffs", 0x13: "fls", 0x18: "getacc", 0x19: "normacc",
    0x1A: "satf", 0x1C: "vpack2hbl", 0x1D: "vpack2hbm",
    0x1E: "vpack2hblf", 0x1F: "vpack2hbmf", 0x20: "vext2bhlf",
    0x21: "vext2bhmf", 0x22: "vrep2hl", 0x23: "vrep2hm", 0x24: "vext2bhl",
    0x25: "vext2bhm", 0x26: "vsext2bhl", 0x27: "vsext2bhm",
    0x28: "vabs2h", 0x29: "vabss2h", 0x2A: "vneg2h", 0x2B: "vnegs2h",
    0x2C: "vnorm2h", 0x2E: "bspeek", 0x2F: "bspop", 0x30: "sqrt",
    0x31: "sqrtf", 0x3E: "modapp",
}

out = []
w = out.append


def alu(maj, sub, name, compact_only=None):
    """The five operand formats of a three-operand operation."""
    op = f"maj={maj} & subop={sub:#04x}"
    w(f":{name}^fl adst,bsrc,csrc is ({op} & p=0 ; fl & adst & csrc) & bsrc {{ }}")
    w(f":{name}^fl adst,bsrc,u6 is ({op} & p=1 ; fl & adst & u6) & bsrc {{ }}")
    w(f":{name}^fl bdst,bsrc,s12 is ({op} & p=2 ; fl & s12) & bsrc & bdst {{ }}")
    w(f":{name}^dcc^fl bdst,bsrc,csrc is ({op} & p=3 ; fl & m=0 & dcc & csrc) & bsrc & bdst {{ }}")
    w(f":{name}^dcc^fl bdst,bsrc,u6 is ({op} & p=3 ; fl & m=1 & dcc & u6) & bsrc & bdst {{ }}")


def mov(maj, sub, name):
    op = f"maj={maj} & subop={sub:#04x}"
    w(f":{name}^fl bdst,csrc is ({op} & p=0 ; fl & csrc) & bdst {{ }}")
    w(f":{name}^fl bdst,u6 is ({op} & p=1 ; fl & u6) & bdst {{ }}")
    w(f":{name}^fl bdst,s12 is ({op} & p=2 ; fl & s12) & bdst {{ }}")
    w(f":{name}^dcc^fl bdst,csrc is ({op} & p=3 ; fl & m=0 & dcc & csrc) & bdst {{ }}")
    w(f":{name}^dcc^fl bdst,u6 is ({op} & p=3 ; fl & m=1 & dcc & u6) & bdst {{ }}")


def tst(maj, sub, name):
    op = f"maj={maj} & subop={sub:#04x}"
    w(f":{name} bsrc,csrc is ({op} & p=0 ; F=1 & a=0 & csrc) & bsrc {{ }}")
    w(f":{name} bsrc,u6 is ({op} & p=1 ; F=1 & a=0 & u6) & bsrc {{ }}")
    w(f":{name} bsrc,s12 is ({op} & p=2 ; F=1 & s12) & bsrc {{ }}")
    w(f":{name}^dcc bsrc,csrc is ({op} & p=3 ; F=1 & m=0 & dcc & csrc) & bsrc {{ }}")
    w(f":{name}^dcc bsrc,u6 is ({op} & p=3 ; F=1 & m=1 & dcc & u6) & bsrc {{ }}")


def sop(maj, num, name, bsrc=False):
    b = "bsrc" if bsrc else "bdst"
    op = f"maj={maj} & subop=0x2f"
    w(f":{name}^fl {b},csrc is ({op} & p=0 ; fl & a={num:#04x} & csrc) & {b} {{ }}")
    w(f":{name}^fl {b},u6 is ({op} & p=1 ; fl & a={num:#04x} & u6) & {b} {{ }}")


def sop_mem(maj, num, name, bsrc=False):
    b = "bsrc" if bsrc else "bdst"
    op = f"maj={maj} & subop=0x2f"
    w(f":{name}^fl {b},[csrc] is ({op} & p=0 ; fl & a={num:#04x} & csrc) & {b} {{ }}")
    w(f":{name}^fl {b},[u6] is ({op} & p=1 ; fl & a={num:#04x} & u6) & {b} {{ }}")


def section(title):
    w("")
    w("#" * 64)
    w(f"# {title}")
    w("#" * 64)
    w("")


def ifv2(f_v2, f_compact):
    w("@ifdef ARCV2")
    f_v2()
    w("@else")
    f_compact()
    w("@endif")


# ---------------------------------------------------------------- header
w("# Generated by scripts/gen_arc_sleigh.py; edit that, not this file.")
w("#")
w("# Synopsys ARC instruction tables, shared by ARCompact.slaspec")
w("# (ARC600/ARC700) and ARCv2.slaspec (EM/HS, which defines ARCV2).")
w("#")
w("# Instructions are 16 or 32 bits, optionally followed by a 32-bit long")
w("# immediate (limm) when a source register field holds 62. Both the")
w("# 32-bit instructions and the limm are stored as two little-endian")
w("# halfwords, most significant first, so each is matched as two 16-bit")
w("# tokens: hw0 (bits 31-16) and hw1 (bits 15-0). Operands that take")
w("# bits from both (the b register, branch offsets) are two-token")
w("# subtables ANDed onto the whole instruction.")
w("")
w("define endian=little;")
w("define alignment=2;")
w("")
w("define space ram type=ram_space size=4 default;")
w("define space register type=register_space size=4;")
w("")


def reg_block(v2):
    names = regs(v2)
    w("define register offset=0x000 size=4 [")
    for i in range(0, 64, 8):
        w("    " + " ".join(names[i:i + 8]))
    w("];")


ifv2(lambda: reg_block(True), lambda: reg_block(False))
w("define register offset=0x200 size=4 [ status32 pc lp_start lp_end nul ];")
w("")
w("""# A 16-bit instruction, or the first halfword of a 32-bit one.
define token hw0 (16)
    maj = (11,15)
    # 32-bit fields (instruction bits 31-16)
    blo = (8,10)
    bg0 = (8,10)
    bg1 = (8,10)
    bg2 = (8,10)
    bg3 = (8,10)
    bg4 = (8,10)
    bg5 = (8,10)
    bg6 = (8,10)
    bg7 = (8,10)
    p = (6,7)
    subop = (0,5)
    bit16 = (0,0)
    bit17 = (1,1)
    s21lo = (1,10)
    s21lobl = (2,10)
    s9lo = (0,7)
    brs9lo = (1,7)
    # 16-bit fields
    b3 = (8,10)
    c3 = (5,7)
    a3 = (0,2)
    i2 = (3,4)
    u3 = (0,2)
    sub5 = (0,4)
    sub3 = (5,7)
    zop3 = (8,10)
    hlo = (5,7)
    hg0 = (5,7)
    hg1 = (5,7)
    hg2 = (5,7)
    hg3 = (5,7)
    hg4 = (5,7)
    hg5 = (5,7)
    hg6 = (5,7)
    hg7 = (5,7)
    hhi = (0,2)
    hhi2 = (0,1)
    bit2 = (2,2)
    i3 = (2,4)
    glo = (8,10)
    gg0 = (8,10)
    gg1 = (8,10)
    gg2 = (8,10)
    gg3 = (8,10)
    ghi = (3,4)
    s3 = (8,10) signed
    u5 = (0,4)
    u6s = (0,5)
    u7s = (0,6)
    u8 = (0,7)
    s9s = (0,8) signed
    s10s = (0,8) signed
    s7s = (0,5) signed
    s13s = (0,10) signed
    s8s = (0,6) signed
    s11s = (0,8) signed
    bit7 = (7,7)
    i2b = (9,10)
    cc3 = (6,8)
    bit5 = (5,5)
    bit8 = (8,8)
    bits9 = (9,10)
    r03 = (8,9)
    bit10 = (10,10)
    u10s = (0,9)
    u6e = (0,5)
    u6hi = (5,10)
    s6hi = (5,10) signed
    bits34odd = (3,3)
    bit0h = (0,0)
    hw = (0,15)
    bit4 = (4,4)
    lo4 = (0,3)
    ;

# The second halfword of a 32-bit instruction.
define token hw1 (16)
    F = (15,15)
    bhi = (12,14)
    c = (6,11)
    u6 = (6,11)
    a = (0,5)
    m = (5,5)
    q = (0,4)
    n = (5,5)
    s12hi = (0,5) signed
    s21hi = (6,15) signed
    s25top = (0,3) signed
    res4 = (4,4)
    s9top = (15,15) signed
    ldi = (11,11)
    ldaa = (9,10)
    ldzz = (7,8)
    ldx = (6,6)
    stdi = (5,5)
    staa = (3,4)
    stzz = (1,2)
    stimm = (0,0)
    w6 = (6,11) signed
    isu6 = (4,4)
    brcc = (0,3)
    brcc3 = (0,2)
    brt = (3,3)
    hwlo = (0,15)
    ;

define token limmhi (16) lhi = (0,15);
define token limmlo (16) llo = (0,15);
""")


def attach_block(v2):
    names = regs(v2)
    w("attach variables [ c a ] [")
    for i in range(0, 64, 8):
        w("    " + " ".join(names[i:i + 8]))
    w("];")
    for g in range(8):
        w(f"attach variables [ bg{g} hg{g} ] [ {' '.join(names[g * 8:g * 8 + 8])} ];")
    for g in range(4):
        w(f"attach variables [ gg{g} ] [ {' '.join(names[g * 8:g * 8 + 8])} ];")


ifv2(lambda: attach_block(True), lambda: attach_block(False))
w("attach variables [ b3 c3 a3 ] [ r0 r1 r2 r3 r12 r13 r14 r15 ];")
w("attach variables [ r03 ] [ r0 r1 r2 r3 ];")

# ---------------------------------------------------------------- operands
section("Operands")
w("# A long immediate, after the instruction.")
w("limm: val is lhi; llo [ val = (lhi << 16) | llo; ] { export *[const]:4 val; }")
w("")
w("# The b register: b[2:0] in hw0, b[5:3] in hw1. As a source, 62 means")
w("# the long immediate; as a destination, a discarded result.")
for g in range(8):
    w(f"bsrc: bg{g} is bg{g} ; bhi={g} {{ export bg{g}; }}")
w("bsrc: limm is blo=6 ; bhi=7 ; limm { export limm; }")
for g in range(8):
    w(f"bdst: bg{g} is bg{g} ; bhi={g} {{ export bg{g}; }}")
w('bdst: "0" is blo=6 ; bhi=7 { export nul; }')
w("")
w("# The c register (hw1), and a (hw1, a destination).")
w("csrc: c is c { export c; }")
w("csrc: limm is c=62 ; limm { export limm; }")
w("cnolimm: c is c { export c; }")
w("adst: a is a { export a; }")
w('adst: "0" is a=62 { export nul; }')
w("")
w("# Signed 12-bit immediate: s12[11:6] in a, s12[5:0] in c.")
w("s12: val is s12hi & u6 [ val = (s12hi << 6) | u6; ] { export *[const]:4 val; }")
w("")
w("# Flag-setting and delay-slot suffixes.")
w("fl: is F=0 { }")
w('fl: ".f" is F=1 { }')
w("nd: is n=0 { }")
w('nd: ".d" is n=1 { }')
w("")
CONDS = ["", "eq", "ne", "p", "n", "c", "nc", "v", "nv", "gt", "ge", "lt", "le",
         "hi", "ls", "pnz"] + [""] * 16
CONDS[0x15] = "nj"
CONDS[0x17] = "nm"
CONDS[0x18] = "nt"
w("# Condition codes: dcc for operations (\".eq\"), bcc for branches (\"eq\").")
for i, name in enumerate(CONDS):
    if name:
        w(f'dcc: ".{name}" is q={i} {{ }}')
        w(f'bcc: "{name}" is q={i} {{ }}')
    else:
        w(f"dcc: is q={i} {{ }}")
        w(f"bcc: is q={i} {{ }}")
w("")
w("# Branch targets, relative to the word-aligned PC.")
w("rel21: tgt is s21lo ; s21hi [ tgt = (inst_start & ~3) + ((s21hi << 11) | (s21lo << 1)); ] { export *:4 tgt; }")
w("rel25: tgt is s21lo ; s21hi & s25top [ tgt = (inst_start & ~3) + ((s25top << 21) | (s21hi << 11) | (s21lo << 1)); ] { export *:4 tgt; }")
w("rel21bl: tgt is s21lobl ; s21hi [ tgt = (inst_start & ~3) + ((s21hi << 11) | (s21lobl << 2)); ] { export *:4 tgt; }")
w("rel25bl: tgt is s21lobl ; s21hi & s25top [ tgt = (inst_start & ~3) + ((s25top << 21) | (s21hi << 11) | (s21lobl << 2)); ] { export *:4 tgt; }")
w("rel9: tgt is brs9lo ; s9top [ tgt = (inst_start & ~3) + ((s9top << 8) | (brs9lo << 1)); ] { export *:4 tgt; }")
w("s9: val is s9lo ; s9top [ val = (s9top << 8) | s9lo; ] { export *[const]:4 val; }")
w("")
w("# 16-bit forms: the h register (6 bits in ARCompact, 5 in ARCv2).")
w("@ifdef ARCV2")
for g in range(4):
    w(f"hsrc: hg{g} is hg{g} & hhi2={g} {{ export hg{g}; }}")
w("hsrc: limm is hlo=6 & hhi2=3 ; limm { export limm; }")
for g in range(4):
    w(f"hdst: hg{g} is hg{g} & hhi2={g} {{ export hg{g}; }}")
w('hdst: "0" is hlo=6 & hhi2=3 { export nul; }')
w("# ARCv2 major 0x08: the g register, g[4:3] in bits 4-3.")
for g in range(4):
    w(f"gdst: gg{g} is gg{g} & ghi={g} {{ export gg{g}; }}")
w("@else")
for g in range(8):
    w(f"hsrc: hg{g} is hg{g} & hhi={g} {{ export hg{g}; }}")
w("hsrc: limm is hlo=6 & hhi=7 ; limm { export limm; }")
for g in range(8):
    w(f"hdst: hg{g} is hg{g} & hhi={g} {{ export hg{g}; }}")
w('hdst: "0" is hlo=6 & hhi=7 { export nul; }')
w("@endif")
w("")
w("rel10s: tgt is s10s [ tgt = (inst_start & ~3) + (s10s << 1); ] { export *:4 tgt; }")
w("rel7s: tgt is s7s [ tgt = (inst_start & ~3) + (s7s << 1); ] { export *:4 tgt; }")
w("rel8s: tgt is s8s [ tgt = (inst_start & ~3) + (s8s << 1); ] { export *:4 tgt; }")
w("rel13s: tgt is s13s [ tgt = (inst_start & ~3) + (s13s << 2); ] { export *:4 tgt; }")

# ---------------------------------------------------------------- majors 0-3
section("Branches (majors 0 and 1)")
w(":b^bcc^nd rel21 is (maj=0 & bit16=0 ; nd & bcc) & rel21 { goto rel21; }")
w(":b^nd rel25 is (maj=0 & bit16=1 ; nd) & rel25 { goto rel25; }")
w(":bl^bcc^nd rel21bl is (maj=1 & bit16=0 & bit17=0 ; nd & bcc) & rel21bl { blink = inst_next; call rel21bl; }")
w(":bl^nd rel25bl is (maj=1 & bit16=0 & bit17=1 ; nd) & rel25bl { blink = inst_next; call rel25bl; }")
BR = ["breq", "brne", "brlt", "brge", "brlo", "brhs"]
w("@ifdef ARCV2")
w("# ARCv2: cc in bits 2-0 (6, 7: bbit0, bbit1), bit 3 a static hint.")
w("brhint: \".nt\" is brt=0 { }")
w("brhint: \".t\" is brt=1 { }")
for i, name in enumerate(BR + ["bbit0", "bbit1"]):
    w(f":{name}^nd^brhint bsrc,csrc,rel9 is (maj=1 & bit16=1 ; nd & isu6=0 & brcc3={i} & brhint & csrc) & bsrc & rel9 {{ goto rel9; }}")
    w(f":{name}^nd^brhint bsrc,u6,rel9 is (maj=1 & bit16=1 ; nd & isu6=1 & brcc3={i} & brhint & u6) & bsrc & rel9 {{ goto rel9; }}")
w("@else")
for i, name in list(enumerate(BR)) + [(14, "bbit0"), (15, "bbit1")]:
    w(f":{name}^nd bsrc,csrc,rel9 is (maj=1 & bit16=1 ; nd & isu6=0 & brcc={i} & csrc) & bsrc & rel9 {{ goto rel9; }}")
    w(f":{name}^nd bsrc,u6,rel9 is (maj=1 & bit16=1 ; nd & isu6=1 & brcc={i} & u6) & bsrc & rel9 {{ goto rel9; }}")
w("@endif")

section("Loads and stores (majors 2 and 3)")
w("tldx: is ldx=0 { }")
w('tldx: ".x" is ldx=1 { }')
w("lddi: is ldi=0 { }")
w('lddi: ".di" is ldi=1 { }')
w("tldaa: is ldaa=0 { }")
w('tldaa: ".aw" is ldaa=1 { }')
w('tldaa: ".ab" is ldaa=2 { }')
w('tldaa: ".as" is ldaa=3 { }')
w("tstdi: is stdi=0 { }")
w('tstdi: ".di" is stdi=1 { }')
w("tstaa: is staa=0 { }")
w('tstaa: ".aw" is staa=1 { }')
w('tstaa: ".ab" is staa=2 { }')
w('tstaa: ".as" is staa=3 { }')
for zz, name in enumerate(["ld", "ldb", "ldh"]):
    w(f":{name}^lddi^tldaa^tldx adst,[bsrc,s9] is (maj=2 ; ldzz={zz} & lddi & tldaa & tldx & adst) & bsrc & s9 {{ }}")
w(":prefetch^lddi^tldaa [bsrc,s9] is (maj=2 ; ldzz=0 & lddi & tldaa & ldx=0 & a=62) & bsrc & s9 { }")
w("@ifdef ARCV2")
for zz, name in enumerate(["st", "stb", "sth"]):
    w(f":{name}^tstdi^tstaa csrc,[bsrc,s9] is (maj=3 ; stzz={zz} & tstdi & tstaa & stimm=0 & csrc) & bsrc & s9 {{ }}")
    w(f":{name}^tstdi^tstaa w6,[bsrc,s9] is (maj=3 ; stzz={zz} & tstdi & tstaa & stimm=1 & w6) & bsrc & s9 {{ }}")
w("@else")
for zz, name in enumerate(["st", "stb", "sth"]):
    w(f":{name}^tstdi^tstaa csrc,[bsrc,s9] is (maj=3 ; stzz={zz} & tstdi & tstaa & csrc) & bsrc & s9 {{ }}")
w("@endif")

# ---------------------------------------------------------------- major 4
section("General operations (major 4)")
for sub, name in sorted(ALU4.items()):
    alu(4, sub, name)
w("@ifdef ARCV2")
for sub, name in sorted(ALU4_V2.items()):
    alu(4, sub, name)
w("@else")
for sub, name in sorted(ALU4_COMPACT.items()):
    alu(4, sub, name)
w("@endif")
mov(4, 0x0A, "mov")
w(":nop is maj=4 & subop=0x0a & p=1 & blo=6 ; bhi=7 & F=0 & u6=0 & a=0 { }")
for sub, name in sorted(TST4.items()):
    if sub in (0x0C, 0x0D):
        continue
    tst(4, sub, name)
for sub, name in ((0x0C, "cmp"), (0x0D, "rcmp")):
    op = f"maj=4 & subop={sub:#04x}"
    w(f":{name} bsrc,csrc is ({op} & p=0 ; F=1 & a=0 & csrc) & bsrc {{ }}")
    w(f":{name} bsrc,u6 is ({op} & p=1 ; F=1 & a=0 & u6) & bsrc {{ }}")
    w(f":{name} bsrc,s12 is ({op} & p=2 ; F=1 & s12) & bsrc {{ }}")
    w(f":{name}^dcc bsrc,csrc is ({op} & p=3 ; F=1 & m=0 & dcc & csrc) & bsrc {{ }}")
    w(f":{name}^dcc bsrc,u6 is ({op} & p=3 ; F=1 & m=1 & dcc & u6) & bsrc {{ }}")
w("@ifdef ARCV2")
w("# DBNZ shares CMP's and RCMP's opcodes, with F clear.")
w("dbnzrel: tgt is s12hi & u6 [ tgt = (inst_start & ~3) + ((s12hi << 6) | u6) * 2; ] { export *:4 tgt; }")
w(":dbnz bdst,dbnzrel is (maj=4 & subop=0x0c & p=2 ; F=0) & bdst & dbnzrel { }")
w(":dbnz.d bdst,dbnzrel is (maj=4 & subop=0x0d & p=2 ; F=0) & bdst & dbnzrel { }")
w("@endif")
w("")
w("# Jumps. The delay-slot forms (.d) take no long immediate.")
w("dsuf0: is m { }")
w('dsuf1: ".d" is m { }')
for sub, name, link, dly in ((0x20, "j", False, False), (0x21, "j", False, True),
                             (0x22, "jl", True, False), (0x23, "jl", True, True)):
    d = ".d" if dly else ""
    c = "cnolimm" if dly else "csrc"
    op = f"maj=4 & subop={sub:#04x}"
    sem = "{ blink = inst_next; call [%s]; }" if link else "{ goto [%s]; }"
    mn = name + d
    w(f":{mn}^fl [{c}] is ({op} & p=0 ; fl & {c}) " + sem % c)
    w(f":{mn}^fl u6 is ({op} & p=1 ; fl & u6) {{ }}")
    w(f":{mn}^fl s12 is ({op} & p=2 ; fl & s12) {{ }}")
    w(f":{name}^bcc^fl^dsuf{d and 1 or 0} [{c}] is ({op} & p=3 ; fl & m=0 & bcc & {c} & dsuf{d and 1 or 0}) " + sem % c)
    w(f":{name}^bcc^fl^dsuf{d and 1 or 0} u6 is ({op} & p=3 ; fl & m=1 & bcc & u6 & dsuf{d and 1 or 0}) {{ }}")
w("")
w("# Loop setup: the end address, relative to the word-aligned PC.")
w("lprel12: tgt is s12hi & u6 [ tgt = (inst_start & ~3) + ((s12hi << 6) | u6) * 2; ] { export *:4 tgt; }")
w("lprel6: tgt is u6 [ tgt = (inst_start & ~3) + u6 * 2; ] { export *:4 tgt; }")
w(":lp lprel6 is maj=4 & subop=0x28 & p=1 ; lprel6 { }")
w(":lp lprel12 is maj=4 & subop=0x28 & p=2 ; lprel12 { }")
w(":lp^bcc lprel6 is maj=4 & subop=0x28 & p=3 ; m=1 & bcc & lprel6 { }")
w("")
w("@ifdef ARCV2")
w(":kflag csrc is (maj=4 & subop=0x29 & p=0 ; F=1 & csrc) { }")
w(":kflag u6 is (maj=4 & subop=0x29 & p=1 ; F=1 & u6) { }")
w(":kflag s12 is (maj=4 & subop=0x29 & p=2 ; F=1 & s12) { }")
w(":kflag^dcc csrc is (maj=4 & subop=0x29 & p=3 ; F=1 & m=0 & dcc & csrc) { }")
w(":kflag^dcc u6 is (maj=4 & subop=0x29 & p=3 ; F=1 & m=1 & dcc & u6) { }")
w(":flag csrc is (maj=4 & subop=0x29 & p=0 ; F=0 & csrc) { }")
w(":flag u6 is (maj=4 & subop=0x29 & p=1 ; F=0 & u6) { }")
w(":flag s12 is (maj=4 & subop=0x29 & p=2 ; F=0 & s12) { }")
w(":flag^dcc csrc is (maj=4 & subop=0x29 & p=3 ; F=0 & m=0 & dcc & csrc) { }")
w(":flag^dcc u6 is (maj=4 & subop=0x29 & p=3 ; F=0 & m=1 & dcc & u6) { }")
w(":bi [csrc] is (maj=4 & subop=0x24 & p=0 ; csrc) { }")
w(":bih [csrc] is (maj=4 & subop=0x25 & p=0 ; csrc) { }")
for sub, name, b in ((0x26, "ldi", "bdst"), (0x27, "aex", "bsrc")):
    op = f"maj=4 & subop={sub:#04x}"
    w(f":{name} {b},[csrc] is ({op} & p=0 ; csrc) & {b} {{ }}")
    w(f":{name} {b},[u6] is ({op} & p=1 ; u6) & {b} {{ }}")
    w(f":{name} {b},[s12] is ({op} & p=2 ; s12) & {b} {{ }}")
    w(f":{name}^dcc {b},[csrc] is ({op} & p=3 ; m=0 & dcc & csrc) & {b} {{ }}")
    w(f":{name}^dcc {b},[u6] is ({op} & p=3 ; m=1 & dcc & u6) & {b} {{ }}")
w("@else")
w(":flag^fl csrc is (maj=4 & subop=0x29 & p=0 ; fl & csrc) { }")
w(":flag^fl u6 is (maj=4 & subop=0x29 & p=1 ; fl & u6) { }")
w(":flag^fl s12 is (maj=4 & subop=0x29 & p=2 ; fl & s12) { }")
w(":flag^dcc^fl csrc is (maj=4 & subop=0x29 & p=3 ; fl & m=0 & dcc & csrc) { }")
w(":flag^dcc^fl u6 is (maj=4 & subop=0x29 & p=3 ; fl & m=1 & dcc & u6) { }")
w("@endif")
w("")
w("# Auxiliary registers.")
w(":lr bdst,[csrc] is (maj=4 & subop=0x2a & p=0 ; csrc) & bdst { }")
w(":lr bdst,[u6] is (maj=4 & subop=0x2a & p=1 ; u6) & bdst { }")
w(":lr bdst,[s12] is (maj=4 & subop=0x2a & p=2 ; s12) & bdst { }")
w(":sr bsrc,[csrc] is (maj=4 & subop=0x2b & p=0 ; csrc) & bsrc { }")
w(":sr bsrc,[u6] is (maj=4 & subop=0x2b & p=1 ; u6) & bsrc { }")
w(":sr bsrc,[s12] is (maj=4 & subop=0x2b & p=2 ; s12) & bsrc { }")
w("")
w("# Single-operand operations (sub-opcode 0x2F, the a field).")
for num, name in sorted(SOP4.items()):
    sop(4, num, name)
w("@ifdef ARCV2")
for num, name in sorted(SOP4_V2.items()):
    if name == "llock":
        sop_mem(4, num, name)
    else:
        sop(4, num, name)
for num, name in sorted(SOP4_V2_BSRC.items()):
    sop_mem(4, num, name, bsrc=True)
w("@else")
for num, name in sorted(SOP4_COMPACT.items()):
    if name == "ex":
        sop_mem(4, num, name, bsrc=True)
    else:
        sop(4, num, name)
w("@endif")
w("")
w("# No-operand operations (a = 0x3F, the b field).")
ZOP = {2: "swi", 3: "sync", 4: "rtie", 5: "brk"}
op = "maj=4 & subop=0x2f"
for pp in (0, 1):
    w(f":sleep csrc is {op} & p=0 & blo=1 ; bhi=0 & F=0 & a=0x3f & csrc {{ }}" if pp == 0 else
      f":sleep u6 is {op} & p=1 & blo=1 ; bhi=0 & F=0 & a=0x3f & u6 {{ }}")
    for num, name in sorted(ZOP.items()):
        w(f":{name} is {op} & p={pp} & blo={num} ; bhi=0 & F=0 & a=0x3f & c=0 {{ }}")
w("@ifdef ARCV2")
for num, name in ((6, "seti"), (7, "clri"), (8, "wevt"), (24, "nexttask")):
    lo, hi = num & 7, num >> 3
    w(f":{name} csrc is {op} & p=0 & blo={lo} ; bhi={hi} & F=0 & a=0x3f & csrc {{ }}")
    w(f":{name} u6 is {op} & p=1 & blo={lo} ; bhi={hi} & F=0 & a=0x3f & u6 {{ }}")
w(f":dsync is {op} & p=1 & blo=2 ; bhi=1 & F=0 & a=0x3f & u6 {{ }}")
w(f":dmb u6 is {op} & p=1 & blo=3 ; bhi=1 & F=0 & a=0x3f & u6 {{ }}")
w("@endif")
w("")
w("# Loads with a register offset: sub-opcodes 0x30-0x35, aa in P, di in F.")
w("rraa: is p=0 { }")
w('rraa: ".aw" is p=1 { }')
w('rraa: ".ab" is p=2 { }')
w('rraa: ".as" is p=3 { }')
w("rrdi: is F=0 { }")
w('rrdi: ".di" is F=1 { }')
w("rrx0: is m { }")
w('rrx1: ".x" is m { }')
for sub in range(0x30, 0x36):
    zz = ["ld", "ldb", "ldh"][(sub - 0x30) >> 1]
    x = sub & 1
    for pp in range(4):
        w(f":{zz}^rrdi^rraa^rrx{x} adst,[bsrc,csrc] is (maj=4 & subop={sub:#04x} & p={pp} & rraa ; rrdi & adst & csrc & rrx{x}) & bsrc {{ }}")

# ---------------------------------------------------------------- major 5
section("Extension operations (major 5)")
w("@ifdef ARCV2")
for sub, name in sorted(ALU5_V2.items()):
    alu(5, sub, name)
for num, name in sorted(SOP5_V2.items()):
    sop(5, num, name)
w("@else")
for sub, name in sorted(ALU5_COMPACT.items()):
    alu(5, sub, name)
for num, name in sorted(SOP5_COMPACT.items()):
    sop(5, num, name)
w("@endif")

section("Other extension instructions (majors 4-7): the generic format")
w("# Opcodes without a mnemonic here still have the standard operand")
w("# layout, so their length (with or without a long immediate) is known.")
w("extc: csrc is m=0 & csrc { export csrc; }")
w("extc: u6 is m=1 & u6 { export *[const]:4 u6; }")
w("extop: val is maj & subop [ val = (maj << 8) | subop; ] { export *[const]:2 val; }")
for mj in range(4, 8):
    w(f":ext^extop^fl adst,bsrc,csrc is (maj={mj} & extop & p=0 ; fl & adst & csrc) & bsrc {{ }}")
    w(f":ext^extop^fl adst,bsrc,u6 is (maj={mj} & extop & p=1 ; fl & adst & u6) & bsrc {{ }}")
    w(f":ext^extop^fl bdst,bsrc,s12 is (maj={mj} & extop & p=2 ; fl & s12) & bsrc & bdst {{ }}")
    w(f":ext^extop^dcc^fl bdst,bsrc,extc is (maj={mj} & extop & p=3 ; fl & dcc & extc) & bsrc & bdst {{ }}")

# ---------------------------------------------------------------- 16-bit
w("@ifndef ARCV2")
w("# ARCompact majors 0x08-0x0B: 32-bit extension instructions of no")
w("# standard layout.")
for mj in range(8, 12):
    w(f":ext{mj:02x} hw is maj={mj} & hw ; hwlo {{ }}")
w("@endif")
section("16-bit instructions")
w("@ifdef ARCV2")
w("# ARCv2 majors 0x08-0x0B.")
w(":mov_s gdst,hsrc is maj=0x08 & bit2=0 & gdst & hsrc { }")
w("u5ld: val is bit10 & ghi [ val = ((bit10 << 2) | ghi) << 2; ] { export *[const]:4 val; }")
for g in range(3):
    w(f"hnl: hg{g} is hg{g} & hhi2={g} {{ export hg{g}; }}")
w("hnl: hg3 is hg3 & hhi2=3 & hlo!=6 { export hg3; }")
w(":ld_s r03,[hnl,u5ld] is maj=0x08 & bit2=1 & r03 & hnl & u5ld { }")
w(":ld_s.as a3,[b3,c3] is maj=0x09 & i2=0 & a3 & b3 & c3 { }")
w("u7x: val is bit4 & sub3 & u3 [ val = (sub3 << 4) | (bit4 << 3) | u3; ] { export *[const]:4 val; }")
w(":add_s r0,b3,u7x is maj=0x09 & bits34odd=1 & b3 & u7x & r0 { }")
w(":sub_s a3,b3,c3 is maj=0x09 & i2=2 & a3 & b3 & c3 { }")
w("gp9: val is s6hi & u3 [ val = ((s6hi << 3) | u3) << 2; ] { export *[const]:4 val; }")
w(":ld_s r1,[gp,gp9] is maj=0x0a & i2=0 & gp9 & r1 & gp { }")
w(":st_s r0,[gp,gp9] is maj=0x0a & i2=2 & gp9 & r0 & gp { }")
w(":ldi_s b3,[u7x] is maj=0x0a & bits34odd=1 & b3 & u7x { }")
w(":jli_s u10s is maj=0x0b & bit10=0 & u10s { }")
w(":ei_s u10s is maj=0x0b & bit10=1 & u10s { }")
w("@endif")
w("")
w("@ifdef ARCV2")
w(':ld_s a3,[b3,c3] is maj=0x0c & i2=0 & a3 & b3 & c3 { }')
w(':ldb_s a3,[b3,c3] is maj=0x0c & i2=1 & a3 & b3 & c3 { }')
w(':ldh_s a3,[b3,c3] is maj=0x0c & i2=2 & a3 & b3 & c3 { }')
w("@else")
w(':ld_s a3,[b3,c3] is maj=0x0c & i2=0 & a3 & b3 & c3 { }')
w(':ldb_s a3,[b3,c3] is maj=0x0c & i2=1 & a3 & b3 & c3 { }')
w(':ldw_s a3,[b3,c3] is maj=0x0c & i2=2 & a3 & b3 & c3 { }')
w("@endif")
w(':add_s a3,b3,c3 is maj=0x0c & i2=3 & a3 & b3 & c3 { }')
for i, name in enumerate(["add_s", "sub_s", "asl_s", "asr_s"]):
    w(f":{name} c3,b3,u3 is maj=0x0d & i2={i} & c3 & b3 & u3 {{ }}")
w("@ifdef ARCV2")
w(":add_s b3,b3,hsrc is maj=0x0e & i3=0 & b3 & hsrc { }")
w(":add_s hdst,hsrc,s3 is maj=0x0e & i3=1 & hdst & hsrc & s3 { }")
w(":mov_s hdst,s3 is maj=0x0e & i3=3 & hdst & s3 { }")
w(":cmp_s b3,hsrc is maj=0x0e & i3=4 & b3 & hsrc { }")
w(":cmp_s hsrc,s3 is maj=0x0e & i3=5 & hsrc & s3 { }")
w(":mov_s.ne b3,hsrc is maj=0x0e & i3=7 & b3 & hsrc { }")
w("@else")
w(":add_s b3,b3,hsrc is maj=0x0e & i2=0 & b3 & hsrc { }")
w(":mov_s b3,hsrc is maj=0x0e & i2=1 & b3 & hsrc { }")
w(":cmp_s b3,hsrc is maj=0x0e & i2=2 & b3 & hsrc { }")
w(":mov_s hdst,b3 is maj=0x0e & i2=3 & b3 & hdst { }")
w("@endif")
w("")
w("# Major 0x0F: sub-opcode in bits 4-0.")
w(":j_s [b3] is maj=0x0f & sub5=0 & sub3=0 & b3 { goto [b3]; }")
w(":j_s.d [b3] is maj=0x0f & sub5=0 & sub3=1 & b3 { goto [b3]; }")
w(":jl_s [b3] is maj=0x0f & sub5=0 & sub3=2 & b3 { blink = inst_next; call [b3]; }")
w(":jl_s.d [b3] is maj=0x0f & sub5=0 & sub3=3 & b3 { blink = inst_next; call [b3]; }")
w(":sub_s.ne b3,b3,b3 is maj=0x0f & sub5=0 & sub3=6 & b3 { }")
w(":nop_s is maj=0x0f & sub5=0 & sub3=7 & zop3=0 { }")
w(":unimp_s is maj=0x0f & sub5=0 & sub3=7 & zop3=1 { }")
w("@ifdef ARCV2")
w(":swi_s is maj=0x0f & sub5=0 & sub3=7 & zop3=2 { }")
w("@endif")
w(":jeq_s [blink] is maj=0x0f & sub5=0 & sub3=7 & zop3=4 & blink { }")
w(":jne_s [blink] is maj=0x0f & sub5=0 & sub3=7 & zop3=5 & blink { }")
w(":j_s [blink] is maj=0x0f & sub5=0 & sub3=7 & zop3=6 & blink { return [blink]; }")
w(":j_s.d [blink] is maj=0x0f & sub5=0 & sub3=7 & zop3=7 & blink { return [blink]; }")
GEN16 = {0x02: "sub_s", 0x04: "and_s", 0x05: "or_s", 0x06: "bic_s",
         0x07: "xor_s", 0x0B: "tst_s", 0x0D: "sexb_s", 0x0F: "extb_s",
         0x11: "abs_s", 0x12: "not_s", 0x13: "neg_s", 0x14: "add1_s",
         0x15: "add2_s", 0x16: "add3_s", 0x18: "asl_s", 0x19: "lsr_s",
         0x1A: "asr_s", 0x1B: "asl_s", 0x1C: "asr_s", 0x1D: "lsr_s"}
for sub, name in sorted(GEN16.items()):
    if sub in (0x02, 0x04, 0x05, 0x06, 0x07, 0x14, 0x15, 0x16, 0x18, 0x19, 0x1A):
        w(f":{name} b3,b3,c3 is maj=0x0f & sub5={sub:#04x} & b3 & c3 {{ }}")
    else:
        w(f":{name} b3,c3 is maj=0x0f & sub5={sub:#04x} & b3 & c3 {{ }}")
w("@ifdef ARCV2")
w(":mpyw_s b3,b3,c3 is maj=0x0f & sub5=0x09 & b3 & c3 { }")
w(":mpyuw_s b3,b3,c3 is maj=0x0f & sub5=0x0a & b3 & c3 { }")
w(":mpy_s b3,b3,c3 is maj=0x0f & sub5=0x0c & b3 & c3 { }")
w(":sexh_s b3,c3 is maj=0x0f & sub5=0x0e & b3 & c3 { }")
w(":exth_s b3,c3 is maj=0x0f & sub5=0x10 & b3 & c3 { }")
w(":swi_s u6hi is maj=0x0f & sub5=0x1f & u6hi { }")
w("@else")
w(":sexw_s b3,c3 is maj=0x0f & sub5=0x0e & b3 & c3 { }")
w(":extw_s b3,c3 is maj=0x0f & sub5=0x10 & b3 & c3 { }")
w("@endif")
w("trapnum: val is b3 & c3 [ val = (b3 << 3) | c3; ] { export *[const]:1 val; }")
w(":trap_s trapnum is maj=0x0f & sub5=0x1e & trapnum { }")
w(":brk_s is maj=0x0f & sub5=0x1f & zop3=7 & sub3=7 { }")
w("")
w("# Loads and stores with an offset.")
w("u7: val is u5 [ val = u5 << 2; ] { export *[const]:4 val; }")
w("u6h: val is u5 [ val = u5 << 1; ] { export *[const]:4 val; }")
w(":ld_s c3,[b3,u7] is maj=0x10 & c3 & b3 & u7 { }")
w(":ldb_s c3,[b3,u5] is maj=0x11 & c3 & b3 & u5 { }")
w("@ifdef ARCV2")
w(":ldh_s c3,[b3,u6h] is maj=0x12 & c3 & b3 & u6h { }")
w(":ldh_s.x c3,[b3,u6h] is maj=0x13 & c3 & b3 & u6h { }")
w(":sth_s c3,[b3,u6h] is maj=0x16 & c3 & b3 & u6h { }")
w("@else")
w(":ldw_s c3,[b3,u6h] is maj=0x12 & c3 & b3 & u6h { }")
w(":ldw_s.x c3,[b3,u6h] is maj=0x13 & c3 & b3 & u6h { }")
w(":stw_s c3,[b3,u6h] is maj=0x16 & c3 & b3 & u6h { }")
w("@endif")
w(":st_s c3,[b3,u7] is maj=0x14 & c3 & b3 & u7 { }")
w(":stb_s c3,[b3,u5] is maj=0x15 & c3 & b3 & u5 { }")
for i, name in enumerate(["asl_s", "lsr_s", "asr_s", "sub_s", "bset_s", "bclr_s", "bmsk_s", "btst_s"]):
    if name == "btst_s":
        w(f":{name} b3,u5 is maj=0x17 & sub3={i} & b3 & u5 {{ }}")
    else:
        w(f":{name} b3,b3,u5 is maj=0x17 & sub3={i} & b3 & u5 {{ }}")
w("")
w("# SP-relative (major 0x18).")
w(":ld_s b3,[sp,u7] is maj=0x18 & sub3=0 & b3 & u7 & sp { }")
w(":ldb_s b3,[sp,u7] is maj=0x18 & sub3=1 & b3 & u7 & sp { }")
w(":st_s b3,[sp,u7] is maj=0x18 & sub3=2 & b3 & u7 & sp { }")
w(":stb_s b3,[sp,u7] is maj=0x18 & sub3=3 & b3 & u7 & sp { }")
w(":add_s b3,sp,u7 is maj=0x18 & sub3=4 & b3 & u7 & sp { }")
w(":add_s sp,sp,u7 is maj=0x18 & sub3=5 & b3=0 & u7 & sp { sp = sp + u7; }")
w(":sub_s sp,sp,u7 is maj=0x18 & sub3=5 & zop3=1 & u7 & sp { sp = sp - u7; }")
w(":pop_s b3 is maj=0x18 & sub3=6 & b3 & u5=1 { }")
w(":pop_s blink is maj=0x18 & sub3=6 & u5=0x11 & blink { }")
w(":push_s b3 is maj=0x18 & sub3=7 & b3 & u5=1 { }")
w(":push_s blink is maj=0x18 & sub3=7 & u5=0x11 & blink { }")
w("@ifdef ARCV2")
w("# ENTER_S/LEAVE_S: register count in bits 4-1, blink, fp and pcl flags.")
w(':enter_s "[...]" is maj=0x18 & sub3=7 & bit0h=0 & bit10=0 & b3 { }')
w(':leave_s "[...]" is maj=0x18 & sub3=6 & bit0h=0 & b3 { }')
w("@endif")
w("")
w("# GP-relative (major 0x19).")
w("gp11: val is s11s [ val = s11s << 2; ] { export *[const]:4 val; }")
w("gp10: val is s11s [ val = s11s << 1; ] { export *[const]:4 val; }")
w("gp9b: val is s11s [ val = s11s; ] { export *[const]:4 val; }")
w(":ld_s r0,[gp,gp11] is maj=0x19 & i2b=0 & gp11 & r0 & gp { }")
w(":ldb_s r0,[gp,gp9b] is maj=0x19 & i2b=1 & gp9b & r0 & gp { }")
w("@ifdef ARCV2")
w(":ldh_s r0,[gp,gp10] is maj=0x19 & i2b=2 & gp10 & r0 & gp { }")
w("@else")
w(":ldw_s r0,[gp,gp10] is maj=0x19 & i2b=2 & gp10 & r0 & gp { }")
w("@endif")
w(":add_s r0,gp,gp11 is maj=0x19 & i2b=3 & gp11 & r0 & gp { }")
w("")
w("pclu10: addr is u8 [ addr = (inst_start & ~3) + (u8 << 2); ] { export *:4 addr; }")
w(":ld_s b3,[pcl,pclu10] is maj=0x1a & b3 & pclu10 { }")
w(":mov_s b3,u8 is maj=0x1b & b3 & u8 { }")
w(":add_s b3,b3,u7s is maj=0x1c & bit7=0 & b3 & u7s { }")
w(":cmp_s b3,u7s is maj=0x1c & bit7=1 & b3 & u7s { }")
w(":breq_s b3,0,rel8s is maj=0x1d & bit7=0 & b3 & rel8s { if (b3 == 0) goto rel8s; }")
w(":brne_s b3,0,rel8s is maj=0x1d & bit7=1 & b3 & rel8s { if (b3 != 0) goto rel8s; }")
w(":b_s rel10s is maj=0x1e & i2b=0 & rel10s { goto rel10s; }")
w(":beq_s rel10s is maj=0x1e & i2b=1 & rel10s { }")
w(":bne_s rel10s is maj=0x1e & i2b=2 & rel10s { }")
for i, name in enumerate(["bgt_s", "bge_s", "blt_s", "ble_s", "bhi_s", "bhs_s", "blo_s", "bls_s"]):
    w(f":{name} rel7s is maj=0x1e & i2b=3 & cc3={i} & rel7s {{ }}")
w(":bl_s rel13s is maj=0x1f & rel13s { blink = inst_next; call rel13s; }")

print("\n".join(out))
