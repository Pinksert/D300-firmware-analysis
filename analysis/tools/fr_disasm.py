#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Fujitsu FR family disassembler - Python port of MAME's frdasm.cpp
(BSD-3-Clause, copyright AJR). Opcode table is authoritative.
Returns (text, size, canon) where canon uses RELATIVE branch targets
so instruction streams can be compared across address shifts.
"""

def _u8(v):   return "#0x%02X" % v
def _i8(v):   return ("#0x%X" % v) if v >= 0x0a else ("#%d" % v)
def _u10(v):  return ("#0x%X" % v) if v >= 0x0a else ("#%d" % v)
def _i20(v):  return "#0x%05X" % v
def _i32(v):  return "#0x%08X" % v
def _label(a):return "0x%X" % a
def _dir(a):  return ("@0x%03X" % a) if a >= 0x100 else ("@0x%02X" % a)
def _ac(rj):  return "@(R13, R%d)" % rj
def _sp(d):   return "@(R15, %d)" % d

_RS = {0:"TBR",1:"RP",2:"SSP",3:"USP",4:"MDH",5:"MDL"}
def _rs(r):   return _RS.get(r,"reserved")

def _disp(offs, shift):
    if offs & 0x80:
        d = (0x100 - offs) << shift
        return "-" + (("0x%X" % d) if d >= 0x0a else ("%d" % d))
    d = offs << shift
    return ("0x%X" % d) if d >= 0x0a else ("%d" % d)

def _i4(opcode, inst):
    v = (opcode & 0x00f0) >> 4
    s = ""
    if opcode & 0x0200:
        s = "-"; v = 0x10 - v
    vv = ("0x%X" % v) if v >= 0x0a else ("%d" % v)
    return "%-8s#%s%s, R%d" % (inst, s, vv, opcode & 0x000f)

def _shift(opcode, inst):
    return "%-8s#%d, R%d" % (inst, (opcode & 0x01f0) >> 4, opcode & 0x000f)

def _rrop(opcode, inst):
    return "%-8sR%d, R%d" % (inst, (opcode & 0x00f0) >> 4, opcode & 0x000f)

def _ld_fp(opcode, inst, shift):
    return "%-8s@(R14, %s), R%d" % (inst, _disp((opcode & 0x0ff0) >> 4, shift), opcode & 0x000f)

def _st_fp(opcode, inst, shift):
    return "%-8sR%d, @(R14, %s)" % (inst, opcode & 0x000f, _disp((opcode & 0x0ff0) >> 4, shift))

def _ldstm(opcode, inst):
    base = 8 if (opcode & 0x0100) else 0
    regs = []
    for i in range(8):
        if opcode & (1 << i):
            regs.append("R%d" % ((base + 7 - i) if (opcode & 0x0200) else (base + i)))
    return "%-8s(%s)" % (inst, ", ".join(regs))

def _bop(opcode, inst):
    return "%-8s#0x%X, @R%d" % (inst, (opcode & 0x00f0) >> 4, opcode & 0x000f)

def _invalid(opcode):
    return "%-8s0x%04X" % (".DATA.H", opcode)

def _call(pc, inst, disp):
    tgt = (pc + 2 - 0x1000 + disp) if disp >= 0x800 else (pc + 2 + disp)
    return "%-8s%s" % (inst, _label(tgt)), ("CALLREL", disp - 0x1000 if disp >= 0x800 else disp)

def _branch(pc, inst, disp):
    tgt = (pc + 2 - 0x200 + disp) if disp >= 0x100 else (pc + 2 + disp)
    rel = disp - 0x200 if disp >= 0x100 else disp
    return "%-8s%s" % (inst, _label(tgt)), (inst.strip() + "REL", rel)

def _r16(d, pc):
    return (d[pc] << 8) | d[pc+1] if pc+1 < len(d) else 0

def _r32(d, pc):
    return (_r16(d,pc) << 16) | _r16(d,pc+2) if pc+3 < len(d) else 0

def disasm(d, pc):
    """Return (text, size, canon). canon replaces absolute branch targets with relative ones."""
    if pc + 1 >= len(d):
        return "???", 2, "???"
    op = _r16(d, pc)
    hi = op >> 8
    lo = op & 0x000f
    rel = None
    mnem = ""
    size = 2

    def setm(text, m=None, sz=2):
        nonlocal mnem, size
        mnem = text.strip()
        size = sz
        return text

    if hi == 0x00:  t = "%-8s%s, R%d" % ("LD", _ac((op&0xf0)>>4), lo)
    elif hi == 0x01: t = "%-8s%s, R%d" % ("LDUH", _ac((op&0xf0)>>4), lo)
    elif hi == 0x02: t = "%-8s%s, R%d" % ("LDUB", _ac((op&0xf0)>>4), lo)
    elif hi == 0x03: t = "%-8s%s, R%d" % ("LD", _sp((op&0xf0)>>2), lo)
    elif hi == 0x04: t = "%-8s@R%d, R%d" % ("LD",(op&0xf0)>>4,lo)
    elif hi == 0x05: t = "%-8s@R%d, R%d" % ("LDUH",(op&0xf0)>>4,lo)
    elif hi == 0x06: t = "%-8s@R%d, R%d" % ("LDUB",(op&0xf0)>>4,lo)
    elif hi == 0x07:
        sub = op & 0x00f0
        if sub == 0x00:   t = "%-8s@R15+, R%d" % ("LD",lo)
        elif sub == 0x10: t = "%-8sR%d, PS" % ("MOV",lo)
        elif sub == 0x80: t = "%-8s@R15+, %s" % ("LD",_rs(lo))
        elif sub == 0x90: t = "%-8s@R15+, PS" % ("MOV",)
        else: t = _invalid(op)
    elif hi == 0x08: t = "%-8s%s, R13" % ("DMOV",_dir((op&0xff)<<2))
    elif hi == 0x09: t = "%-8s%s, R13" % ("DMOVH",_dir((op&0xff)<<1))
    elif hi == 0x0a: t = "%-8s%s, R13" % ("DMOVB",_dir(op&0xff))
    elif hi == 0x0b: t = "%-8s%s, @-R15" % ("DMOV",_dir((op&0xff)<<2))
    elif hi == 0x0c: t = "%-8s%s, @R13+" % ("DMOV",_dir((op&0xff)<<2))
    elif hi == 0x0d: t = "%-8s%s, @R13+" % ("DMOVH",_dir((op&0xff)<<1))
    elif hi == 0x0e: t = "%-8s%s, @R13+" % ("DMOVB",_dir(op&0xff))
    elif hi == 0x0f: t = "%-8s%s" % ("ENTER",_u10((op&0xff)<<2))
    elif hi == 0x10: t = "%-8sR%d, %s" % ("ST",lo,_ac((op&0xf0)>>4))
    elif hi == 0x11: t = "%-8sR%d, %s" % ("STH",lo,_ac((op&0xf0)>>4))
    elif hi == 0x12: t = "%-8sR%d, %s" % ("STB",lo,_ac((op&0xf0)>>4))
    elif hi == 0x13: t = "%-8sR%d, %s" % ("ST",lo,_sp((op&0xf0)>>2))
    elif hi == 0x14: t = "%-8sR%d, @R%d" % ("ST",lo,(op&0xf0)>>4)
    elif hi == 0x15: t = "%-8sR%d, @R%d" % ("STH",lo,(op&0xf0)>>4)
    elif hi == 0x16: t = "%-8sR%d, @R%d" % ("STB",lo,(op&0xf0)>>4)
    elif hi == 0x17:
        sub = op & 0x00f0
        if sub == 0x00:   t = "%-8sR%d, @-R15" % ("ST",lo)
        elif sub == 0x10: t = "%-8sPS, R%d" % ("MOV",lo)
        elif sub == 0x80: t = "%-8s%s, @-R15" % ("ST",_rs(lo))
        elif sub == 0x90: t = "%-8sPS, @-R15" % ("ST",)
        else: t = _invalid(op)
    elif hi == 0x18: t = "%-8sR13, %s" % ("DMOV",_dir((op&0xff)<<2))
    elif hi == 0x19: t = "%-8sR13, %s" % ("DMOVH",_dir((op&0xff)<<1))
    elif hi == 0x1a: t = "%-8sR13, %s" % ("DMOVB",_dir(op&0xff))
    elif hi == 0x1b: t = "%-8s@R15+, %s" % ("DMOV",_dir((op&0xff)<<2))
    elif hi == 0x1c: t = "%-8s@R13+, %s" % ("DMOV",_dir((op&0xff)<<2))
    elif hi == 0x1d: t = "%-8s@R13+, %s" % ("DMOVH",_dir((op&0xff)<<1))
    elif hi == 0x1e: t = "%-8s@R13+, %s" % ("DMOVB",_dir(op&0xff))
    elif hi == 0x1f: t = "%-8s%s" % ("INT",_u8(op&0xff))
    elif 0x20 <= hi <= 0x2f: t = _ld_fp(op,"LD",2)
    elif 0x30 <= hi <= 0x3f: t = _st_fp(op,"ST",2)
    elif 0x40 <= hi <= 0x4f: t = _ld_fp(op,"LDUH",1)
    elif 0x50 <= hi <= 0x5f: t = _st_fp(op,"STH",1)
    elif 0x60 <= hi <= 0x6f: t = _ld_fp(op,"LDUB",0)
    elif 0x70 <= hi <= 0x7f: t = _st_fp(op,"STB",0)
    elif hi == 0x80: t = _bop(op,"BANDL")
    elif hi == 0x81: t = _bop(op,"BANDH")
    elif hi == 0x82: t = _rrop(op,"AND")
    elif hi == 0x83: t = "%-8s%s" % ("ANDCCR",_u8(op&0xff))
    elif hi == 0x84: t = "%-8sR%d, @R%d" % ("AND",(op&0xf0)>>4,lo)
    elif hi == 0x85: t = "%-8sR%d, @R%d" % ("ANDH",(op&0xf0)>>4,lo)
    elif hi == 0x86: t = "%-8sR%d, @R%d" % ("ANDB",(op&0xf0)>>4,lo)
    elif hi == 0x87: t = "%-8s%s" % ("STILM",_u8(op&0xff))
    elif hi == 0x88: t = _bop(op,"BTSTL")
    elif hi == 0x89: t = _bop(op,"BTSTH")
    elif hi == 0x8a: t = "%-8s@R%d, R%d" % ("XCHB",(op&0xf0)>>4,lo)
    elif hi == 0x8b: t = _rrop(op,"MOV")
    elif hi == 0x8c: t = _ldstm(op,"LDM0")
    elif hi == 0x8d: t = _ldstm(op,"LDM1")
    elif hi == 0x8e: t = _ldstm(op,"STM0")
    elif hi == 0x8f: t = _ldstm(op,"STM1")
    elif hi == 0x90: t = _bop(op,"BORL")
    elif hi == 0x91: t = _bop(op,"BORH")
    elif hi == 0x92: t = _rrop(op,"OR")
    elif hi == 0x93: t = "%-8s%s" % ("ORCCR",_u8(op&0xff))
    elif hi == 0x94: t = "%-8sR%d, @R%d" % ("OR",(op&0xf0)>>4,lo)
    elif hi == 0x95: t = "%-8sR%d, @R%d" % ("ORH",(op&0xf0)>>4,lo)
    elif hi == 0x96: t = "%-8sR%d, @R%d" % ("ORB",(op&0xf0)>>4,lo)
    elif hi == 0x97:
        sub = op & 0xf0
        if sub == 0x00: t = "%-8s@R%d" % ("JMP",lo)
        elif sub == 0x10: t = "%-8s@R%d" % ("CALL",lo)
        elif sub == 0x20 and lo == 0: t = "RET"
        elif sub == 0x30 and lo == 0: t = "RETI"
        elif sub == 0x40: t = "%-8sR%d" % ("DIV0S",lo)
        elif sub == 0x50: t = "%-8sR%d" % ("DIV0U",lo)
        elif sub == 0x60: t = "%-8sR%d" % ("DIV1",lo)
        elif sub == 0x70: t = "%-8sR%d" % ("DIV2",lo)
        elif sub == 0x80: t = "%-8sR%d" % ("EXTSB",lo)
        elif sub == 0x90: t = "%-8sR%d" % ("EXTUB",lo)
        elif sub == 0xa0: t = "%-8sR%d" % ("EXTSH",lo)
        elif sub == 0xb0: t = "%-8sR%d" % ("EXTUH",lo)
        else: t = _invalid(op)
    elif hi == 0x98: t = _bop(op,"BEORL")
    elif hi == 0x99: t = _bop(op,"BEORH")
    elif hi == 0x9a: t = _rrop(op,"EOR")
    elif hi == 0x9b:
        imm = ((op & 0x00f0) << 12) | _r16(d, pc+2)
        t = "%-8s%s, R%d" % ("LDI",_i20(imm),lo); size = 4
    elif hi == 0x9c: t = "%-8sR%d, @R%d" % ("EOR",(op&0xf0)>>4,lo)
    elif hi == 0x9d: t = "%-8sR%d, @R%d" % ("EORH",(op&0xf0)>>4,lo)
    elif hi == 0x9e: t = "%-8sR%d, @R%d" % ("EORB",(op&0xf0)>>4,lo)
    elif hi == 0x9f:
        sub = op & 0xf0
        if sub == 0x00: t = "%-8s@R%d" % ("JMP:D",lo)
        elif sub == 0x10: t = "%-8s@R%d" % ("CALL:D",lo)
        elif sub == 0x20 and lo == 0: t = "RET:D"
        elif sub == 0x30 and lo == 0: t = "INTE"
        elif sub == 0x60 and lo == 0: t = "DIV3"
        elif sub == 0x70 and lo == 0: t = "DIV4S"
        elif sub == 0x80:
            t = "%-8s%s, R%d" % ("LDI",_i32(_r32(d,pc+2)),lo); size = 6
        elif sub == 0x90 and lo == 0: t = "LEAVE"
        elif sub == 0xa0 and lo == 0: t = "NOP"
        elif sub in (0xc0,0xd0,0xe0,0xf0):
            name = {0xc0:"COPOP",0xd0:"COPLD",0xe0:"COPST",0xf0:"COPSV"}[sub]
            op2 = _r16(d,pc+2)
            crj = "" if sub==0xd0 else "C"; cri = "" if sub==0xe0 or sub==0xf0 else "C"
            t = "%-8s#%d, %s, %sR%d, %sR%d" % (name,lo&0xf,_u8((op2&0xff00)>>8),crj,(op2&0xf0)>>4,cri,op2&0xf); size=4
        else: t = _invalid(op)
    elif hi in (0xa0,0xa1): t = _i4(op,"ADDN")
    elif hi == 0xa2: t = _rrop(op,"ADDN")
    elif hi == 0xa3: t = "%-8s%s" % ("ADDSP",_disp(op&0xff,2))
    elif hi in (0xa4,0xa5): t = _i4(op,"ADD")
    elif hi == 0xa6: t = _rrop(op,"ADD")
    elif hi == 0xa7: t = _rrop(op,"ADDC")
    elif hi in (0xa8,0xa9): t = _i4(op,"CMP")
    elif hi == 0xaa: t = _rrop(op,"CMP")
    elif hi == 0xab: t = _rrop(op,"MULH")
    elif hi == 0xac: t = _rrop(op,"SUB")
    elif hi == 0xad: t = _rrop(op,"SUBC")
    elif hi == 0xae: t = _rrop(op,"SUBN")
    elif hi == 0xaf: t = _rrop(op,"MUL")
    elif hi in (0xb0,0xb1): t = _shift(op,"LSR")
    elif hi == 0xb2: t = _rrop(op,"LSR")
    elif hi == 0xb3: t = "%-8sR%d, %s" % ("MOV",lo,_rs((op&0xf0)>>4))
    elif hi in (0xb4,0xb5): t = _shift(op,"LSL")
    elif hi == 0xb6: t = _rrop(op,"LSL")
    elif hi == 0xb7: t = "%-8s%s, R%d" % ("MOV",_rs((op&0xf0)>>4),lo)
    elif hi in (0xb8,0xb9): t = _shift(op,"ASR")
    elif hi == 0xba: t = _rrop(op,"ASR")
    elif hi == 0xbb: t = _rrop(op,"MULUH")
    elif hi == 0xbc: t = "%-8s@R%d+, #%d" % ("LDRES",lo,(op&0xf0)>>4)
    elif hi == 0xbd: t = "%-8s#%d, @R%d+" % ("STRES",(op&0xf0)>>4,lo)
    elif hi == 0xbf: t = _rrop(op,"MULU")
    elif 0xc0 <= hi <= 0xcf: t = "%-8s%s, R%d" % ("LDI",_i8((op&0x0ff0)>>4),lo)
    elif 0xd0 <= hi <= 0xd7: t,rel = _call(pc,"CALL",(op&0x07ff)<<1)
    elif 0xd8 <= hi <= 0xdf: t,rel = _call(pc,"CALL:D",(op&0x07ff)<<1)
    elif hi == 0xe0: t,rel = _branch(pc,"BRA",(op&0xff)<<1)
    elif hi == 0xe1: t,rel = _branch(pc,"BNO",(op&0xff)<<1)
    elif hi == 0xe2: t,rel = _branch(pc,"BEQ",(op&0xff)<<1)
    elif hi == 0xe3: t,rel = _branch(pc,"BNE",(op&0xff)<<1)
    elif hi == 0xe4: t,rel = _branch(pc,"BC",(op&0xff)<<1)
    elif hi == 0xe5: t,rel = _branch(pc,"BNC",(op&0xff)<<1)
    elif hi == 0xe6: t,rel = _branch(pc,"BN",(op&0xff)<<1)
    elif hi == 0xe7: t,rel = _branch(pc,"BP",(op&0xff)<<1)
    elif hi == 0xe8: t,rel = _branch(pc,"BV",(op&0xff)<<1)
    elif hi == 0xe9: t,rel = _branch(pc,"BNV",(op&0xff)<<1)
    elif hi == 0xea: t,rel = _branch(pc,"BLT",(op&0xff)<<1)
    elif hi == 0xeb: t,rel = _branch(pc,"BGE",(op&0xff)<<1)
    elif hi == 0xec: t,rel = _branch(pc,"BLE",(op&0xff)<<1)
    elif hi == 0xed: t,rel = _branch(pc,"BGT",(op&0xff)<<1)
    elif hi == 0xee: t,rel = _branch(pc,"BLS",(op&0xff)<<1)
    elif hi == 0xef: t,rel = _branch(pc,"BHI",(op&0xff)<<1)
    elif hi == 0xf0: t,rel = _branch(pc,"BRA:D",(op&0xff)<<1)
    elif hi == 0xf1: t,rel = _branch(pc,"BNO:D",(op&0xff)<<1)
    elif hi == 0xf2: t,rel = _branch(pc,"BEQ:D",(op&0xff)<<1)
    elif hi == 0xf3: t,rel = _branch(pc,"BNE:D",(op&0xff)<<1)
    elif hi == 0xf4: t,rel = _branch(pc,"BC:D",(op&0xff)<<1)
    elif hi == 0xf5: t,rel = _branch(pc,"BNC:D",(op&0xff)<<1)
    elif hi == 0xf6: t,rel = _branch(pc,"BN:D",(op&0xff)<<1)
    elif hi == 0xf7: t,rel = _branch(pc,"BP:D",(op&0xff)<<1)
    elif hi == 0xf8: t,rel = _branch(pc,"BV:D",(op&0xff)<<1)
    elif hi == 0xf9: t,rel = _branch(pc,"BNV:D",(op&0xff)<<1)
    elif hi == 0xfa: t,rel = _branch(pc,"BLT:D",(op&0xff)<<1)
    elif hi == 0xfb: t,rel = _branch(pc,"BGE:D",(op&0xff)<<1)
    elif hi == 0xfc: t,rel = _branch(pc,"BLE:D",(op&0xff)<<1)
    elif hi == 0xfd: t,rel = _branch(pc,"BGT:D",(op&0xff)<<1)
    elif hi == 0xfe: t,rel = _branch(pc,"BLS:D",(op&0xff)<<1)
    elif hi == 0xff: t,rel = _branch(pc,"BHI:D",(op&0xff)<<1)
    else: t = _invalid(op)

    mnem = t.strip().split()[0] if t.strip() else "???"
    if rel is not None:
        canon = "%s %+d" % (rel[0], rel[1])
    else:
        canon = t.strip()
    return t.rstrip(), size, canon

def linear_disasm(d, start=0, end=None):
    """Linear sweep decode (no control-flow following). Returns list of (pc,text,size,canon)."""
    if end is None: end = len(d)
    out = []
    pc = start
    while pc + 1 < end:
        text, size, canon = disasm(d, pc)
        out.append((pc, text, size, canon))
        pc += size
    return out

if __name__ == "__main__":
    import os
    p = os.path.join(os.path.dirname(__file__), "..", "..", "firmware-archive",
                     "v1.11", "A3000111.bin")
    d = open(p, "rb").read()
    for pc,text,size,canon in linear_disasm(d,0x40,0x100):
        print("%06X: %s" % (pc,text))
