#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""验证：高字节 diff 是否由整体地址偏移造成"""
import os, re
from collections import Counter

ROOT = os.environ.get("D300_FW_DIR", os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "firmware-archive"))
FW = {
    "A1.02": "v1.02/A3000102.bin", "A1.03": "v1.03/A3000103.bin",
    "A1.10": "v1.10/A3000110.bin", "A1.11": "v1.11/A3000111.bin",
    "B1.03": "v1.03/B3000103.bin", "B1.10": "v1.10/B3000110.bin",
    "B1.11": "v1.11/B3000111.bin",
}
D = {k: open(os.path.join(ROOT, v), 'rb').read() for k, v in FW.items()}

def strings_with_pos(d, minlen=10):
    """返回 {规范化字符串: [偏移列表]}"""
    out = {}
    for m in re.finditer(rb'[\x20-\x7e]{%d,}' % minlen, d):
        s = m.group().decode('ascii', 'ignore').strip()
        if len(s) >= minlen:
            out.setdefault(s, []).append(m.start())
    return out

def offset_analysis(a, b):
    pa, pb = strings_with_pos(D[a]), strings_with_pos(D[b])
    common = set(pa) & set(pb)
    deltas = []
    for s in common:
        # 只取各出现一次的串，避免多语言包重复导致配对歧义
        if len(pa[s]) == 1 and len(pb[s]) == 1:
            deltas.append(pb[s][0] - pa[s][0])
    c = Counter(deltas)
    print(f"\n=== {a} -> {b}: 唯一出现且共有的串 {len(deltas)} 个")
    print(f"    偏移差众数 (top 12):")
    for delta, cnt in c.most_common(12):
        print(f"      delta={delta:+d} (0x{delta:+x})  出现 {cnt} 次 ({cnt/len(deltas)*100:.1f}%)")
    # 按区域统计偏移差
    print(f"    按 {a} 字符串所在区域的偏移差中位数:")
    regions = [(0,0x20000,"启动/代码"),(0x340000,0x470000,"多语言文本"),(0x470000,0x510000,"高熵数据")]
    for lo, hi, name in regions:
        ds = [d for d in deltas if lo <= (pa[next(s for s in common if pa[s][0] and pb[s][0]-pa[s][0]==d)][0]) < hi] if False else []
        # 简化：用 delta 反推位置
    # 直接统计：文本区串（出现在 0x34-0x47）的 delta
    text_deltas = []
    for s in common:
        if len(pa[s]) == 1 and len(pb[s]) == 1 and 0x340000 <= pa[s][0] < 0x470000:
            text_deltas.append(pb[s][0] - pa[s][0])
    if text_deltas:
        tc = Counter(text_deltas)
        print(f"      文本区 ({len(text_deltas)} 串): " + ", ".join(f"{d:+d}×{n}" for d,n in tc.most_common(8)))

for a, b in [("B1.03","B1.10"),("B1.10","B1.11"),("A1.02","A1.03"),("A1.03","A1.10"),("A1.10","A1.11")]:
    offset_analysis(a, b)

# 精确验证：B1.10 的文本区整体平移后与 B1.11 的匹配率
print("\n\n########## 平移匹配率验证（文本区 0x340000-0x470000）##########")
lo, hi = 0x340000, 0x470000
a, b = D["B1.10"], D["B1.11"]
for delta in range(-16, 17):
    matched = 0; total = 0
    for i in range(lo, hi, 97):  # 抽样
        j = i + delta
        if 0 <= j < len(b):
            total += 1
            if a[i] == b[j]: matched += 1
    if total and matched/total > 0.5:
        print(f"  delta={delta:+d}: 匹配率 {matched/total*100:.1f}%")
