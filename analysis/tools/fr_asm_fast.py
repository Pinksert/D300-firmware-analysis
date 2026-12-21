#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
快速指令级比对：k-mer 锚点 + 单调链（LIS）对齐，适合 10 万+ 指令流。
复用已生成的 *_asm.txt（由 CGEN TABLE 解码）。
"""
import os, sys, re, bisect

ROOT = os.environ.get("D300_WORKSPACE", os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
OUT = os.path.join(ROOT, "fr_tools", "out")

CANON_RE = re.compile(r'^[0-9A-F]{8}\s+[0-9a-f]+\s+(\S+)\s*(.*)$')

def load_canon(path):
    seq = []
    for ln in open(path, encoding="utf-8", errors="replace"):
        m = CANON_RE.match(ln)
        if not m:
            seq.append("??"); continue
        mn, ops = m.group(1), m.group(2).strip()
        # 去注释（保留完整操作数：寄存器号+立即数是区分代码的关键）
        ops = ops.split(";")[0].strip()
        ops = re.sub(r'\*(?:0x[0-9A-Fa-f]+|-?\d+)', '*REL', ops)  # 分支目标相对化
        seq.append((mn + " " + ops).strip())
    return seq

def anchors(a, b, k=6):
    """唯一 k-mer 锚点，返回 [(i,j)] 严格单调链"""
    from collections import defaultdict
    ia = defaultdict(list); ib = defaultdict(list)
    for i in range(len(a)-k+1):
        ia[tuple(a[i:i+k])].append(i)
    for j in range(len(b)-k+1):
        ib[tuple(b[j:j+k])].append(j)
    cand = []
    for key in ia.keys() & ib.keys():
        if len(ia[key]) == 1 and len(ib[key]) == 1:
            cand.append((ia[key][0], ib[key][0], k))
    cand.sort()
    # 贪心选不重叠锚点：i、j 都严格递增至少 k
    chain = []
    last_i = last_j = -k
    for i,j,kk in cand:
        if i >= last_i + kk and j >= last_j + kk:
            chain.append((i,j,kk))
            last_i, last_j = i, j
    return chain, len(cand)

def diff_report(name, pa, pb, limit=12):
    a, b = load_canon(pa), load_canon(pb)
    chain, ncand = anchors(a, b)
    print(f"\n=== {name}")
    print(f"  指令数 old={len(a)} new={len(b)}  唯一k-mer锚点={ncand}  单调链={len(chain)}")
    matched = sum(x[2] for x in chain)
    print(f"  链覆盖 old={matched/len(a)*100:.1f}% new={matched/len(b)*100:.1f}%")
    # 锚点之间的间隙 = 真实差异区
    gaps = []
    pi = pj = 0
    for i,j,k in chain + [(len(a),len(b),0)]:
        if i-pi > 8 or j-pj > 8:
            gaps.append((i-pi, j-pj, pi, pj, i, j))
        pi = i+k; pj = j+k
    gaps.sort(key=lambda x: max(x[0],x[1]), reverse=True)
    print(f"  显著间隙(>8指令) {len(gaps)} 处，最大 {limit} 处:")
    for da,db,i1,j1,i2,j2 in gaps[:limit]:
        print(f"    old[{i1}:{i2}] new[{j1}:{j2}]  Δold={da} Δnew={db}")
        for x in a[i1:min(i2,i1+5)]: print("      - " + x)
        for x in b[j1:min(j2,j1+5)]: print("      + " + x)

def main():
    A = ["A1.02","A1.03","A1.10","A1.11"]
    B = ["B1.03","B1.10","B1.11"]
    print("########## A 固件指令级差异 ##########")
    for x,y in [("A1.02","A1.03"),("A1.03","A1.10"),("A1.10","A1.11")]:
        diff_report(f"A {x}->{y}", os.path.join(OUT,f"{x}_asm.txt"), os.path.join(OUT,f"{y}_asm.txt"))
    print("\n\n########## B 固件指令级差异 ##########")
    for x,y in [("B1.03","B1.10"),("B1.10","B1.11")]:
        diff_report(f"B {x}->{y}", os.path.join(OUT,f"{x}_asm.txt"), os.path.join(OUT,f"{y}_asm.txt"), limit=15)

if __name__ == "__main__":
    main()
