#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""D300 固件跨版本二进制差异分析"""
import os, binascii, hashlib, re, sys

ROOT = os.environ.get("D300_FW_DIR", os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "firmware-archive"))
FW = [
    ("A 1.02", "v1.02/A3000102.bin"),
    ("A 1.03", "v1.03/A3000103.bin"),
    ("A 1.10", "v1.10/A3000110.bin"),
    ("A 1.11", "v1.11/A3000111.bin"),
    ("B 1.03", "v1.03/B3000103.bin"),
    ("B 1.10", "v1.10/B3000110.bin"),
    ("B 1.11", "v1.11/B3000111.bin"),
]

def bcd(b):
    return ''.join(f'{x:02x}' for x in b)

def load(rel):
    with open(os.path.join(ROOT, rel), 'rb') as f:
        return f.read()

def info(label, d):
    n = len(d)
    stored = int.from_bytes(d[-2:], 'big')
    calc = binascii.crc_hqx(d[:-2], 0)
    print(f"--- {label}  size={n} (0x{n:x})  md5={hashlib.md5(d).hexdigest()}")
    print(f"    CRC stored=0x{stored:04x} calc=0x{calc:04x}  {'OK' if stored==calc else 'FAIL'}")
    if label.startswith('A'):
        print(f"    head[:16] = {d[:16].hex(' ')}")
        print(f"    BCD ver @0x00 = {bcd(d[0:2])}   BCD date @0x04 = {bcd(d[4:8])}")
        m = re.search(rb'D300 Firmware A Copyright Nikon Corp\.', d[:64])
        print(f"    A-ident @ {hex(m.start()) if m else 'none'}")
    else:
        key = b'D300FirmwareSignature'
        idx = d.find(key)
        print(f"    signature @ {hex(idx) if idx >= 0 else 'none'}")
        if idx >= 0:
            chunk = d[idx:idx+100]
            s = ''.join(chr(c) if 32 <= c < 127 else '.' for c in chunk)
            print(f"    area: {s}")

def dif(h1, d1, h2, d2):
    n = min(len(d1), len(d2))
    diff = 0
    blocks = []
    st = None
    for i in range(n):
        if d1[i] != d2[i]:
            diff += 1
            if st is None:
                st = i
        else:
            if st is not None:
                blocks.append((st, i)); st = None
    if st is not None:
        blocks.append((st, n))
    print(f"\n=== {h1} -> {h2}: {diff} / {n} bytes differ ({diff/n*100:.2f}%), {len(blocks)} contiguous blocks")
    big = sorted(blocks, key=lambda b: b[1]-b[0], reverse=True)[:12]
    for s, e in big:
        print(f"    0x{s:06x}-0x{e:06x}  {e-s} bytes")
    CH = 0x10000
    parts = []
    for off in range(0, n, CH):
        hi = min(off+CH, n)
        c = sum(1 for i in range(off, hi) if d1[i] != d2[i])
        if c:
            pct = c/(hi-off)*100
            parts.append(f"{hex(off)}:{c}({pct:.0f}%)")
    print("    64KB buckets: " + " ".join(parts))

def strings(d, minlen=6):
    return set(m.group().decode('ascii', 'ignore') for m in re.finditer(rb'[\x20-\x7e]{%d,}' % minlen, d))

def strdiff(h1, d1, h2, d2, limit=60):
    s1, s2 = strings(d1), strings(d2)
    add = sorted(s2 - s1); rem = sorted(s1 - s2)
    print(f"\n    strings {h1}->{h2}: +{len(add)} / -{len(rem)}")
    print("    ADDED (in new):")
    for s in add[:limit]:
        print("      + " + s[:150])
    print("    REMOVED (in old):")
    for s in rem[:limit]:
        print("      - " + s[:150])

data = {label: load(rel) for label, rel in FW}

print("########## 1. FILE INFO ##########")
for label, _ in FW:
    info(label, data[label])

print("\n\n########## 2. BYTE DIFFS (A) ##########")
for a, b in [("A 1.02","A 1.03"),("A 1.03","A 1.10"),("A 1.10","A 1.11"),("A 1.02","A 1.11")]:
    dif(a, data[a], b, data[b])

print("\n\n########## 3. BYTE DIFFS (B) ##########")
for a, b in [("B 1.03","B 1.10"),("B 1.10","B 1.11"),("B 1.03","B 1.11")]:
    dif(a, data[a], b, data[b])

print("\n\n########## 4. STRING DIFFS (A) ##########")
for a, b in [("A 1.02","A 1.03"),("A 1.03","A 1.10"),("A 1.10","A 1.11")]:
    strdiff(a, data[a], b, data[b], limit=50)

print("\n\n########## 5. STRING DIFFS (B) ##########")
for a, b in [("B 1.03","B 1.10"),("B 1.10","B 1.11")]:
    strdiff(a, data[a], b, data[b], limit=80)
