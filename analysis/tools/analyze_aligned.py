#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对齐后重新 diff，剥离整体偏移，暴露真实改动"""
import os, re
ROOT = os.environ.get("D300_FW_DIR", os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "firmware-archive"))
D = {
    "A1.02": open(os.path.join(ROOT,"v1.02/A3000102.bin"),'rb').read(),
    "A1.03": open(os.path.join(ROOT,"v1.03/A3000103.bin"),'rb').read(),
    "A1.10": open(os.path.join(ROOT,"v1.10/A3000110.bin"),'rb').read(),
    "A1.11": open(os.path.join(ROOT,"v1.11/A3000111.bin"),'rb').read(),
    "B1.03": open(os.path.join(ROOT,"v1.03/B3000103.bin"),'rb').read(),
    "B1.10": open(os.path.join(ROOT,"v1.10/B3000110.bin"),'rb').read(),
    "B1.11": open(os.path.join(ROOT,"v1.11/B3000111.bin"),'rb').read(),
}

def aligned_diff(a, b, shift, label):
    """把 a 的内容平移 shift 后与 b 比较。shift>0 表示 b = a 向后移 shift"""
    da, db = D[a], D[b]
    n = min(len(da), len(db))
    diff = 0; total = 0
    for i in range(n):
        j = i + shift
        if 0 <= j < n:
            total += 1
            if da[i] != db[j]: diff += 1
    print(f"  {label}: 对齐 shift={shift:+d} 后 {diff}/{total} 不同 ({diff/total*100:.1f}%)")

# 文本区对齐验证（0x340000-0x470000 之间抽样）
def region_aligned(a, b, shift, lo, hi, label):
    da, db = D[a], D[b]
    diff=0; total=0
    for i in range(lo, hi):
        j = i + shift
        if 0 <= j < len(db):
            total += 1
            if da[i] != db[j]: diff += 1
    print(f"  {label} [{hex(lo)}-{hex(hi)}] shift={shift:+d}: {diff}/{total} 不同 ({diff/total*100:.1f}%)")

print("########## B1.10 -> B1.11 全局对齐（真实改动量）##########")
aligned_diff("B1.10","B1.11", -52, "全文件")
region_aligned("B1.10","B1.11", -52, 0x340000, 0x470000, "多语言文本区")
region_aligned("B1.10","B1.11", -52, 0x0, 0x20000, "启动代码区")
region_aligned("B1.10","B1.11", -52, 0x4d0000, 0x510000, "高熵数据区")
# 无对齐对照
region_aligned("B1.10","B1.11", 0, 0x340000, 0x470000, "文本区(无对齐对照)")

print("\n########## 找出对齐后仍不同的区域（真实功能改动位置）##########")
da, db = D["B1.10"], D["B1.11"]
shift = -52
lo, hi = 0x0, 0x510000
runs=[]; st=None
for i in range(lo, hi):
    j = i + shift
    diff = (da[i] != db[j]) if 0 <= j < len(db) else True
    if diff:
        if st is None: st=i
    else:
        if st is not None and i-st >= 64: runs.append((st,i))
        st=None
if st is not None: runs.append((st,hi))
runs.sort(key=lambda x:x[1]-x[0], reverse=True)
print(f"  对齐后仍不同的连续区(>=64字节)共 {len(runs)} 段，最大的 20 段:")
for s,e in runs[:20]:
    print(f"    0x{s:06x}-0x{e:06x}  {e-s} 字节")

print("\n########## A 固件对齐后 diff ##########")
aligned_diff("A1.02","A1.03", 636, "A1.02->A1.03")
aligned_diff("A1.03","A1.10", 11516, "A1.03->A1.10")
aligned_diff("A1.10","A1.11", 88, "A1.10->A1.11")
