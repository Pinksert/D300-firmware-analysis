#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
D300 固件 FR 指令级反汇编比对。
复用 D300-emulator-analysis/emu/fr_dis.py (CGEN TABLE 解码，已实测验证)。
输出：每个固件代码区的指令清单 + 规范化指令流 + 跨版本序列对齐差异。
"""
import os, sys, re, difflib, json

ROOT = os.environ.get("D300_WORKSPACE", os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))))
EMU = os.path.join(ROOT, "D300-emulator-analysis", "emu")
sys.path.insert(0, EMU)
import fr_dis

FW = {
    "A1.02": "D300-firmware-analysis/firmware-archive/v1.02/A3000102.bin",
    "A1.03": "D300-firmware-analysis/firmware-archive/v1.03/A3000103.bin",
    "A1.10": "D300-firmware-analysis/firmware-archive/v1.10/A3000110.bin",
    "A1.11": "D300-firmware-analysis/firmware-archive/v1.11/A3000111.bin",
    "B1.03": "D300-firmware-analysis/firmware-archive/v1.03/B3000103.bin",
    "B1.10": "D300-firmware-analysis/firmware-archive/v1.10/B3000110.bin",
    "B1.11": "D300-firmware-analysis/firmware-archive/v1.11/B3000111.bin",
}
# 代码区（来自根 README 的区域布局分析）
A_CODE = (0x40, 0x60000)      # A 固件程序主体
B_CODE = (0xE0000, 0x227E14)  # B 固件主代码段 (+ 图像参数)

CANON_RE = re.compile(r'^[0-9A-F]{8}\s+[0-9a-f]+\s+(\S+)\s*(.*)$')

def decode_stream(path, lo, hi, base=0):
    """线性扫描，返回 [(offset, text, size, (mnem, canon))]"""
    d = open(path, 'rb').read()
    out = []
    off = lo
    while off < hi and off + 1 < len(d):
        text, size = fr_dis.line(d, off, base)
        m = CANON_RE.match(text)
        if m:
            mn, ops = m.group(1), m.group(2).strip()
        else:
            mn, ops = "??", text
        # 规范化：去立即数具体值、去分支目标，保留助记符+操作数结构
        canon_ops = re.sub(r'#[0-9A-Fa-fx+-]+', '#N', ops)
        canon_ops = re.sub(r'\*[0-9A-Fa-fx+-]+', '*REL', canon_ops)
        canon_ops = re.sub(r'r\d+', 'rN', canon_ops)
        canon = (mn.split(':')[0] + " " + canon_ops).strip()
        out.append((off, text, size, mn, canon))
        off += size
    return out

def mnemonic_hist(stream):
    from collections import Counter
    return Counter(x[3].split(':')[0] for x in stream)

def compare(a, b, sa, sb, label, maxshow=25):
    """序列对齐两条规范化指令流"""
    ca = [x[4] for x in sa]
    cb = [x[4] for x in sb]
    sm = difflib.SequenceMatcher(None, ca, cb, autojunk=False)
    ratio = sm.ratio()
    ops = sm.get_opcodes()
    ins = sum(i2-i1 for t,i1,i2,j1,j2 in ops if t in ('insert','replace'))
    dele = sum(i2-i1 for t,i1,i2,j1,j2 in ops if t in ('delete','replace'))
    print(f"\n=== {label}")
    print(f"  指令数: old={len(sa)} new={len(sb)}  规范化序列相似度={ratio:.3f}")
    print(f"  新增/替换指令≈{ins}  删除/替换指令≈{dele}  对齐块={len(ops)}")
    # 列出最大的 8 个差异块
    diffs = [(t,i1,i2,j1,j2) for t,i1,i2,j1,j2 in ops if t!='equal']
    diffs.sort(key=lambda x: max(x[2]-x[1], x[4]-x[3]), reverse=True)
    for t,i1,i2,j1,j2 in diffs[:8]:
        print(f"  -- {t}: old[{i1}:{i2}] → new[{j1}:{j2}]")
        for x in sa[i1:min(i2,i1+4)]:
            print(f"     - {x[0]:06X} {x[1].split('  ',2)[-1]}")
        for x in sb[j1:min(j2,j1+4)]:
            print(f"     + {x[0]:06X} {x[1].split('  ',2)[-1]}")
    return ratio, ins, dele

def main():
    os.makedirs(os.path.join(ROOT, "fr_tools", "out"), exist_ok=True)
    streams = {}
    for k, rel in FW.items():
        path = os.path.join(ROOT, rel)
        lo, hi = A_CODE if k.startswith('A') else B_CODE
        s = decode_stream(path, lo, hi)
        streams[k] = s
        hist = mnemonic_hist(s)
        print(f"{k}: {len(s)} 条指令 @[{lo:#x},{hi:#x})  顶部助记符: {hist.most_common(6)}")
        # 导出完整指令清单
        with open(os.path.join(ROOT,"fr_tools","out",f"{k}_asm.txt"),"w",encoding="utf-8") as f:
            for off,text,size,mn,canon in s:
                f.write(text + "\n")

    print("\n\n########## A 固件指令级比对 ##########")
    for a,b in [("A1.02","A1.03"),("A1.03","A1.10"),("A1.10","A1.11")]:
        compare(a,b,streams[a],streams[b],f"A {a}->{b}")

    print("\n\n########## B 固件指令级比对 ##########")
    for a,b in [("B1.03","B1.10"),("B1.10","B1.11")]:
        compare(a,b,streams[a],streams[b],f"B {a}->{b}")

    # 统计长期不变的指令比例（A 四版共有）
    print("\n\n########## 指令集合稳定性 ##########")
    from collections import Counter
    for grp in [["A1.02","A1.03","A1.10","A1.11"],["B1.03","B1.10","B1.11"]]:
        sets = [set(x[4] for x in streams[k]) for k in grp]
        common = set.intersection(*sets)
        union = set.union(*sets)
        print(f"  {grp}: 共有规范指令 {len(common)} / 并集 {len(union)} ({len(common)/len(union)*100:.1f}%)")

if __name__ == "__main__":
    main()
