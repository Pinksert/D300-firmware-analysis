#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D300 固件深度差异：规范化字符串对比 + 关键词取证"""
import os, re, binascii

ROOT = os.environ.get("D300_FW_DIR", os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "firmware-archive"))
FW = {
    "A1.02": "v1.02/A3000102.bin", "A1.03": "v1.03/A3000103.bin",
    "A1.10": "v1.10/A3000110.bin", "A1.11": "v1.11/A3000111.bin",
    "B1.03": "v1.03/B3000103.bin", "B1.10": "v1.10/B3000110.bin",
    "B1.11": "v1.11/B3000111.bin",
}
D = {k: open(os.path.join(ROOT, v), 'rb').read() for k, v in FW.items()}

def norm_strings(d, minlen=6):
    """规范化：去首尾空白，只保留真实内容不同的串"""
    out = set()
    for m in re.finditer(rb'[\x20-\x7e]{%d,}' % minlen, d):
        s = m.group().decode('ascii', 'ignore').strip()
        if len(s) >= minlen:
            out.add(s)
    return out

def keyword_hits(label, d, kws):
    print(f"\n--- 关键词命中: {label}")
    for kw in kws:
        b = kw.encode('ascii')
        pos = []
        st = 0
        while True:
            i = d.find(b, st)
            if i < 0: break
            pos.append(i); st = i + 1
            if len(pos) >= 6: break
        print(f"    {kw!r:40} -> {len(pos)} 处 {[hex(p) for p in pos]}")

print("########## A. 头部字段逐版本 ##########")
for k in ["A1.02","A1.03","A1.10","A1.11"]:
    d = D[k]
    print(f"  {k}: byte[0:8]={d[:8].hex(' ')}  [0:2]BCD版本  [2:4]={d[2:4].hex()}  [4:8]BCD日期")

print("\n########## B. 800mm 镜头 / 功能关键词（1.11 新增取证）##########")
kws = ["800mm", "f/5.6E", "5.6E", "NIKKOR", "TC-E2", "Teleconverter", "VR", "Copyright", "COPYRIGHT",
       "Beijing", "Hong Kong", "Singapore", "UTC+8", "UTC+9", "ISO", "5200", "5400", "AUTO", "Bkt"]
for k in ["B1.03","B1.10","B1.11"]:
    keyword_hits(k, D[k], kws)

print("\n\n########## C. 规范化字符串集合差异（过滤地址偏移假象）##########")
for a, b in [("B1.03","B1.10"),("B1.10","B1.11"),("A1.02","A1.03"),("A1.03","A1.10"),("A1.10","A1.11")]:
    sa, sb = norm_strings(D[a]), norm_strings(D[b])
    add = sorted(sb - sa); rem = sorted(sa - sb)
    print(f"\n=== {a} -> {b}: 规范串 +{len(add)} / -{len(rem)}")
    # 只打印可读的、长的、含关键词的
    def useful(s):
        letters = sum(c.isalpha() for c in s)
        return letters >= 4 and len(s) >= 8
    ua = [s for s in add if useful(s)]
    ur = [s for s in rem if useful(s)]
    print(f"    有效新增串 {len(ua)} 条:")
    for s in ua[:80]: print("      + " + s[:160])
    print(f"    有效删除串 {len(ur)} 条:")
    for s in ur[:80]: print("      - " + s[:160])

print("\n\n########## D. 签名块版本串精确提取 ##########")
for k in ["B1.03","B1.10","B1.11"]:
    d = D[k]
    m = re.search(rb'Ver\.[0-9]+\s*[A-Z]?\s+D300[^\x00]{0,60}', d)
    if m:
        s = m.group().decode('ascii','ignore')
        print(f"  {k}: {s!r} @ {hex(m.start())}")
