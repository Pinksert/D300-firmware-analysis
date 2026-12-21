#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
精确指令级比对：在已知整体平移量的前提下，逐指令对齐比较。
对 A 固件和 B 固件分别枚举平移量，找使指令匹配率最高的 shift，
然后输出：不变指令数 / 改变的指令数 / 改变位置与新旧指令对照。
"""
import os, sys, re

ROOT = os.environ.get("D300_WORKSPACE", os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
OUT = os.path.join(ROOT, "fr_tools", "out")
RAW_RE = re.compile(r'^[0-9A-F]{8}\s+[0-9a-f]+\s+(\S+)\s*(.*)$')

def load_ops(path):
    """提取每条指令的 (助记符, 操作数列表) —— 操作数含寄存器/立即数"""
    seq = []
    for ln in open(path, encoding="utf-8", errors="replace"):
        m = RAW_RE.match(ln)
        if not m:
            seq.append(("??", "")); continue
        mn = m.group(1)
        ops = m.group(2).split(";")[0].strip()
        ops = re.sub(r'\*(?:0x[0-9A-Fa-f]+|-?\d+)', '*REL', ops)
        seq.append((mn, ops))
    return seq

def norm_addr(ops):
    """把 0xNNNNN 地址常量归一化（版本号/地址重定位会变），保留结构"""
    return re.sub(r'0x[0-9A-Fa-f]{3,}', '0xADDR', ops)

def best_shift(a, b, norm=True, rng=(-4096, 4097, 1)):
    fa = [norm_addr(o) if norm else o for _,o in a]
    fb = [norm_addr(o) if norm else o for _,o in b]
    best = (-1, 0)
    n = min(len(fa), len(fb))
    for s in range(*rng):
        match = 0; total = 0
        for i in range(n):
            j = i + s
            if 0 <= j < n:
                total += 1
                if fa[i] == fb[j]: match += 1
        r = match/total if total else 0
        if r > best[0]: best = (r, s)
    return best

def detailed(a, b, shift, norm=True, maxshow=30):
    fa = [(m, norm_addr(o) if norm else o) for m,o in a]
    fb = [(m, norm_addr(o) if norm else o) for m,o in b]
    total = match = 0
    changed = []
    for i in range(len(fa)):
        j = i + shift
        if 0 <= j < len(fb):
            total += 1
            if fa[i] == fb[j]: match += 1
            else: changed.append((i, j, fa[i], fb[j]))
    return match, total, changed

def report(name, pa, pb, rng=(-4096,4097,1), maxshow=25):
    a, b = load_ops(pa), load_ops(pb)
    r, s = best_shift(a, b, norm=True, rng=rng)
    match, total, changed = detailed(a, b, s, norm=True)
    print(f"\n=== {name}")
    print(f"  最佳指令平移 shift={s:+d} 条  匹配率={r*100:.1f}%")
    print(f"  对齐后 {match}/{total} 条指令完全一致（地址常量归一化后）")
    print(f"  实际改变指令 {len(changed)} 条 ({len(changed)/total*100:.1f}%)")
    # 聚合成连续改动区
    runs = []
    st = prev = None
    for i,j,oa,ob in changed:
        if st is None: st = i; prev = i
        elif i <= prev + 3: prev = i
        else: runs.append((st,prev)); st = prev = i
    if st is not None: runs.append((st,prev))
    runs.sort(key=lambda x: x[1]-x[0], reverse=True)
    print(f"  改动聚为 {len(runs)} 个连续区，最大 {maxshow} 个:")
    for s1,e1 in runs[:maxshow]:
        print(f"    指令#{s1}-#{e1} ({e1-s1+1} 条)")
        for i,j,oa,ob in changed:
            if s1 <= i <= min(e1, s1+2):
                print(f"      old[{i}]: {oa[0]} {oa[1]}")
                print(f"      new[{j}]: {ob[0]} {ob[1]}")
    return r, s, len(changed)

def main():
    print("########## A 固件：精确指令对齐（地址常量归一化）##########")
    for x,y in [("A1.02","A1.03"),("A1.03","A1.10"),("A1.10","A1.11")]:
        report(f"A {x}->{y}", os.path.join(OUT,f"{x}_asm.txt"), os.path.join(OUT,f"{y}_asm.txt"), rng=(-2048,2049,1))
    print("\n\n########## B 固件：精确指令对齐 ##########")
    for x,y in [("B1.03","B1.10"),("B1.10","B1.11")]:
        report(f"B {x}->{y}", os.path.join(OUT,f"{x}_asm.txt"), os.path.join(OUT,f"{y}_asm.txt"), rng=(-4096,4097,2))

if __name__ == "__main__":
    main()
