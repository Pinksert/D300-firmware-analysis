#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
函数级指令比对：用 AF-P 仓库的 d300a_funcs.txt（799 个函数，Ghidra 基址 0x40000），
在每个函数内部做精确指令序列比对（函数小，可用 difflib）。
找出：完全相同的函数 / 有改动的函数 / 新增函数。
"""
import os, sys, re, difflib

ROOT = os.environ.get("D300_WORKSPACE", os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
OUT = os.path.join(ROOT, "fr_tools", "out")
FUNC_TBL = os.path.join(ROOT, "Nikon-DSLR-AF-P-Fujitsu-FR", "data", "d300a_funcs.txt")
BASE = 0x40000
RAW_RE = re.compile(r'^[0-9A-F]{8}\s+[0-9a-f]+\s+(\S+)\s*(.*)$')

def load_insns(path):
    """按文件偏移索引指令文本"""
    ins = {}
    for ln in open(path, encoding="utf-8", errors="replace"):
        m = RAW_RE.match(ln)
        if not m: continue
        off = int(ln[:8], 16)
        mn = m.group(1)
        ops = m.group(2).split(";")[0].strip()
        ops = re.sub(r'\*(?:0x[0-9A-Fa-f]+|-?\d+)', '*REL', ops)
        ins[off] = (mn + " " + ops).strip()
    return ins

def canon(ops):
    """归一化地址常量（重定位会变），保留结构"""
    return re.sub(r'0x[0-9A-Fa-f]{3,}', '0xADDR', ops)

def load_funcs():
    out = []
    for ln in open(FUNC_TBL, encoding="utf-8"):
        parts = ln.strip().split(",")
        if len(parts) < 2: continue
        addr = int(parts[0], 16) - BASE
        size = int(parts[1])
        out.append((addr, size, parts[2] if len(parts) > 2 else ""))
    return out

def func_seq(ins, addr, size, step=2):
    seq = []
    p = addr
    while p < addr + size and p in ins:
        seq.append(canon(ins[p]))
        # 推进：找下一个存在的偏移（指令长度不一）
        p += 2
        while p < addr + size and p not in ins:
            p += 2
    return seq

def compare(label, pa, pb, rng=256):
    ia, ib = load_insns(pa), load_insns(pb)
    funcs = load_funcs()
    same = changed = missing = 0
    detail = []
    for addr, size, name in funcs:
        sa = func_seq(ia, addr, size)
        if not sa: continue
        # 在新镜像中找同偏移或 ±rng 内最相似的序列
        best = (0, None)
        for sh in range(-rng, rng+1, 2):
            sb = func_seq(ib, addr+sh, size)
            if not sb: continue
            sm = difflib.SequenceMatcher(None, sa, sb, autojunk=False)
            r = sm.ratio()
            if r > best[0]: best = (r, sh)
        r, sh = best
        if sh is None:
            missing += 1
        elif r >= 0.98:
            same += 1
        else:
            changed += 1
            detail.append((name, addr, size, r, sh))
    print(f"\n=== {label}")
    print(f"  函数总数 {len(funcs)}  完全相同(≥98%)={same}  有改动={changed}  缺失={missing}")
    detail.sort(key=lambda x: x[3])
    print(f"  改动最大的 {min(20,len(detail))} 个函数:")
    for name, addr, size, r, sh in detail[:20]:
        print(f"    {name} @file:{addr:#08x} size={size} 相似度={r:.2f} shift={sh:+d}")

def main():
    print("########## 函数级指令比对（A 固件）##########")
    for x,y in [("A1.02","A1.03"),("A1.03","A1.10"),("A1.10","A1.11")]:
        compare(f"A {x}->{y}", os.path.join(OUT,f"{x}_asm.txt"), os.path.join(OUT,f"{y}_asm.txt"))

if __name__ == "__main__":
    main()
