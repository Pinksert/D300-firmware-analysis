#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""B 固件 DPOF / PictBridge 打印脚本参数解析链（纯静态、本机 Windows 原生 Python）。

坐实 1.10 新增的 24 条 Hi/Lo 档位标签表的功能归属：
  它是 DPOF 打印脚本中「拍摄参数字符串 → u16 内部码」解析器的一部分。

分析对象：B1.03 / B1.10 / B1.11，虚拟地址 va = foff + 0x40000。

链条（B1.11 口径）：
  A:\MISC\AUTPRINT.MRK / [JOB] / [HDR] ...  DPOF 打印脚本字符串字典 (0x1C5862..0x1C5Cxx)
  0x1F1B8E  拍摄参数字符串 → u16 内部码解析器
      ├─ 0x1B74AC  前缀比较子串 ("Hi " / "Lo ")
      └─ 0x1F2760  档位标签表查表函数（线性字符串比对，命中返回 u16 编号，未命中 0xFFFF）
           └─ 0x1C6058  24 条档位标签表（ptr(u32)+code(u16)+pad(u16)，ptr==0 终止）

依赖：D300-emulator-analysis/emu/fr_dis.py（fr_dis 解码器），可用 D300_WORKSPACE 指定工作区根。

用法：
  python dpof_print_params.py            # 打印报告
  python dpof_print_params.py --md FILE  # 另存 Markdown
"""

import os
import re
import sys
import struct
import argparse

ROOT = os.environ.get("D300_WORKSPACE", os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "..")))
sys.path.insert(0, os.path.join(ROOT, "D300-emulator-analysis", "emu"))
import fr_dis  # noqa: E402

BASE = 0x40000
P = os.path.join(os.path.dirname(__file__), "..", "..", "firmware-archive")
VERS = ["B1.03", "B1.10", "B1.11"]
FILES = {
    "B1.03": "v1.03/B3000103.bin",
    "B1.10": "v1.10/B3000110.bin",
    "B1.11": "v1.11/B3000111.bin",
}
PTR_LO, PTR_HI = 0x1C0000, 0x1D0000  # B 固件字符串/数据表所在 va 区间


def load():
    return {v: open(os.path.join(P, FILES[v]), "rb").read() for v in VERS}


def cstr(data, va, n=40):
    o = va - BASE
    if o < 0 or o >= len(data):
        return b""
    return data[o:o + n].split(b"\0")[0]


def dis(data, va, limit=600):
    """从 va 线性解码，返回 [(va, mnemonic, operands, size)]。"""
    off = va - BASE
    out = []
    for _ in range(limit):
        if off >= len(data) - 2:
            break
        try:
            t, sz = fr_dis.line(data, off, BASE)
        except Exception:
            break
        parts = t.split(None, 3)  # va, hex-bytes, mnemonic, operands
        mn = parts[2] if len(parts) > 2 else ""
        ops = parts[3].strip() if len(parts) > 3 else ""
        out.append((va, mn, ops, sz))
        off += sz
        va += sz
    return out


def refs_ldi32(data, va):
    """扫描 ldi:32（0x9F 8<reg> + u32 立即数）引用 va 的指令地址。"""
    pat = struct.pack(">I", va)
    hits, p = [], 0
    while True:
        k = data.find(pat, p)
        if k < 0:
            break
        p = k + 1
        if k >= 2 and data[k - 2] == 0x9F and (data[k - 1] & 0xF0) == 0x80:
            hits.append(k - 2 + BASE)
    return hits


def find_ascii(data, needle, limit=6):
    hits, p = [], 0
    while True:
        k = data.find(needle, p)
        if k < 0:
            break
        hits.append(k + BASE)
        p = k + 1
        if len(hits) >= limit:
            break
    return hits


def scan_label_table(data, min_len=8):
    """扫描 ptr(u32)+code(u16)+pad(u16=0) 的 stride-8 表，ptr==0 终止。"""
    res, i, n = [], 0, len(data)
    while i < n - 8:
        items, j, term = [], i, None
        while j + 8 <= n:
            ptr, code, pad = struct.unpack(">IHH", data[j:j + 8])
            if ptr == 0:
                term = j
                break
            if pad != 0 or not (PTR_LO <= ptr < PTR_HI):
                break
            lb = cstr(data, ptr, 16)
            if not lb or not all(32 <= c < 127 for c in lb):
                break
            items.append((ptr, code, lb.decode("ascii")))
            j += 8
        if len(items) >= min_len and term is not None:
            res.append((i + BASE, term + BASE, items))
            i = term + 8
        else:
            i += 2
    return res


def extract_parser_map(data, parser_va, end_va):
    """提取解析器内「ldi:32 字符串 → 紧随的 ldi:20 #code, r7」映射。"""
    out, cur = [], None
    for va, mn, ops, _sz in dis(data, parser_va, limit=900):
        if va >= end_va:
            break
        m = re.search(r"ldi:32\s+#(0x[0-9A-Fa-f]+)", ops)
        if m:
            x = int(m.group(1), 16)
            s = cstr(data, x, 20)
            if s and all(32 <= c < 127 for c in s):
                cur = (va, x, s.decode("ascii"))
        mc = re.search(r"ldi:20\s+#(0x[0-9A-Fa-f]+),\s*r7", ops)
        if mc and cur:
            out.append((cur[1], cur[2], int(mc.group(1), 16), va))
            cur = None
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--md", help="另存 Markdown 报告")
    args = ap.parse_args()
    D = load()
    L = []
    P_ = lambda s="": L.append(s)

    # 解析器入口（引用各版 MATRIX 串的第二处 = 参数解析器）
    PARSER = {"B1.03": 0x1EDC9C, "B1.10": 0x1F1BB4, "B1.11": 0x1F1B8E}
    LOOKUP = {"B1.10": 0x1F27DA, "B1.11": 0x1F2760}  # 0x1F2760 入口见实测

    P_("# D300 B 固件 DPOF 打印参数解析链（档位标签表归属坐实）")
    P_("")
    P_("> 由 `analysis/tools/dpof_print_params.py` 生成（纯静态、本机 Windows 原生 Python，")
    P_("> `va = foff + 0x40000`）。本文坐实 1.10 新增的 24 条 Hi/Lo 档位标签表并非孤立数据，")
    P_("> 而是 DPOF / PictBridge 打印脚本「拍摄参数字符串 → u16 内部码」解析器的一环。")
    P_("")

    # 1. DPOF 字符串字典
    P_("## 1. DPOF / PictBridge 打印脚本字符串字典")
    P_("")
    P_("B 固件在 `0x1C58xx–0x1C5Cxx`（B1.11 口径）存有一整套打印脚本关键字与拍摄参数值字符串：")
    P_("")
    P_("| 类别 | 字符串样例 |")
    P_("|---|---|")
    P_("| 自动打印标记 | `A:\\MISC\\AUTPRINT.MRK` |")
    P_("| DPOF 节名 | `[JOB]`、`[HDR]` |")
    P_("| 打印配置键 | `VUQ VNM=`、`VUQ RGN=`、`CFG ROT=`、`CFG TRM=`、`CFG DSC=` |")
    P_("| 打印控制 | `PRT PSL=`、`PRT QTY=`、`PRT TYP=STD`、`PRT PID=` |")
    P_("| 生成信息 | `GEN DTM=`、`GEN CRT=\"NIKON D300\"`、`GEN REV=01.10` |")
    P_("| 拍摄参数值 | `MATRIX` / `CENTER` / `SPOT`（测光）、`PROGRAM` / `SHUTTER` / `APERTURE` / `MANUAL`（曝光）、`RAW` / `RGB` / `YCbCr` / `RAW+`（格式）、`AF-S` / `AF-C`、白平衡串 |")
    P_("| 曝光补偿档位 | `Lo ` / `Hi ` 前缀 + `Hi 3`…`Hi 0.3`、`Lo 3`…`Lo 0.3` 共 24 档 |")
    P_("")
    P_("三版中该字典的关键串定位（va）：")
    P_("")
    keys = [
        ("AUTPRINT.MRK", b"AUTPRINT.MRK"),
        ("[JOB]", b"[JOB]"),
        ("GEN CRT=", b"GEN CRT="),
        ("GEN REV=", b"GEN REV="),
        ("PRT PSL=", b"PRT PSL="),
        ("Lo \\0Hi \\0", b"Lo \x00Hi \x00"),
        ("Hi 3\\0", b"Hi 3\x00"),
    ]
    P_("| 关键字 | B1.03 | B1.10 | B1.11 |")
    P_("|---|---|---|---|")
    for label, kw in keys:
        row = []
        for v in VERS:
            h = find_ascii(D[v], kw, 1)
            row.append("`0x%X`" % h[0] if h else "—")
        P_("| `%s` | %s |" % (label, " | ".join(row)))
    P_("")
    P_("**1.03 已有完整 DPOF 打印脚本字典，但不含 `Lo `/`Hi ` 前缀与 `Hi 3` 等档位串；")
    P_("1.10 起才新增整套 Hi/Lo 档位标签，1.11 原样保留。**")
    P_("")

    # 2. 档位标签表
    P_("## 2. 24 条 Hi/Lo 档位标签表")
    P_("")
    P_("条目布局 `+0 ptr(u32) +4 code(u16) +6 pad(u16=0)`，`ptr==0` 为终止哨兵（不计条目）。")
    P_("")
    tables = {}
    P_("| 版本 | 表首 va | 终止哨兵 | 条数 | code 范围 | 查表函数引用 |")
    P_("|---|---|---|---|---|---|")
    for v in VERS:
        rs = scan_label_table(D[v])
        tables[v] = rs
        if not rs:
            P_("| %s | — | — | 0 | — | — |" % v)
            continue
        va, term, items = rs[0]
        refs = refs_ldi32(D[v], va)
        P_("| %s | `0x%X` | `0x%X` | %d | `0x%X`–`0x%X` | %s |" % (
            v, va, term, len(items),
            min(c for _, c, _ in items), max(c for _, c, _ in items),
            "、".join("`0x%X`" % r for r in refs) if refs else "无"))
    P_("")
    P_("B1.11 完整条目（B1.10 内容完全相同，仅表首为 `0x1C60F0`）：")
    P_("")
    if tables["B1.11"]:
        items = tables["B1.11"][0][2]
        for k in range(0, len(items), 6):
            chunk = items[k:k + 6]
            P_("- " + "、".join("`%s`=`0x%X`" % (lb, c) for _, c, lb in chunk))
    P_("")
    P_("编号呈两段连续递减：`Hi 3=0x839C … Hi 0.3=0x8391`（12 档），")
    P_("`Lo 3=0x83A8 … Lo 0.3=0x839D`（12 档），共 24 档，对应曝光补偿 ±0.3…±3.0 EV 的 1/3 档步进。")
    P_("")

    # 3. 查表函数
    P_("## 3. 查表函数与调用链")
    P_("")
    for v in ["B1.10", "B1.11"]:
        if not tables[v]:
            continue
        va = tables[v][0][0]
        refs = refs_ldi32(D[v], va)
        if not refs:
            continue
        fn = refs[0]
        head = dis(D[v], fn, limit=3)
        P_("- **%s** 查表函数 `0x%X` 首条 `%s %s` 加载表首 `0x%X`；" % (
            v, fn, head[0][1], head[0][2], va))
    P_("")
    P_("以 B1.11 `0x1F2760` 为例，反汇编确认其逻辑：")
    P_("")
    P_("```")
    P_("001F2760  ldi:32 #0x1C6058, r5   ; r5 = 档位表首")
    P_("001F2766  ld r5, r0              ; r0 = 标签串指针")
    P_("001F2768  cmp #0x0, r0")
    P_("001F276A  beq *38                ; ptr==0 哨兵 → 未命中")
    P_("  ... 逐字节字符串比对（输入串 vs 标签串）...")
    P_("001F2788  lduh r5, r4            ; 命中 → 取 u16 编号")
    P_("001F278A  add #0x8, r5           ; 下一表项")
    P_("001F2792  ldi:20 #0xFFFF, r4     ; 未命中返回 0xFFFF")
    P_("001F2796  ret")
    P_("```")
    P_("")
    P_("查表函数被 `0x1F1B8E`（B1.11）在 `0x1F1EB8` 唯一调用；调用前后先以 `0x1B74AC`")
    P_("比较 `\"Hi \"` / `\"Lo \"` 前缀，命中查表结果非 `0xFFFF` 时置 `r11=1`（表示识别为有效档位）。")
    P_("")
    P_("## 4. 拍摄参数字符串 → u16 内部码解析器")
    P_("")
    P_("`0x1F1B8E`（B1.11；B1.10 `0x1F1BB4`、B1.03 `0x1EDC9C`）把打印脚本里的参数字符串")
    P_("转成内部 u16 码，覆盖测光 / 曝光 / 曝光补偿档位等类别。实测字符串→码映射：")
    P_("")
    P_("| 参数类别 | 字符串 | u16 内部码 |")
    P_("|---|---|---|")
    seen = set()
    for _x, s, code, _va in extract_parser_map(D["B1.11"], PARSER["B1.11"], 0x1F1F00):
        if (s, code) in seen:
            continue
        seen.add((s, code))
        cat = ("测光模式" if s in ("MATRIX", "CENTER", "SPOT") else
               "曝光模式" if s in ("PROGRAM", "SHUTTER", "APERTURE", "MANUAL") else
               "档位/其他")
        P_("| %s | `%s` | `0x%X` |" % (cat, s, code))
    P_("")
    P_("Hi/Lo 档位的码即第 2 节表内 `0x8391`–`0x83A8`，由 `0x1F2760` 查表返回，")
    P_("与上表同类参数码共处 `0x81xx`–`0x84xx` 区间，互相印证。")
    P_("")

    # 5. 证据边界
    P_("## 5. 结论与证据边界")
    P_("")
    P_("- **已坐实**：24 条 Hi/Lo 档位标签表是 DPOF / PictBridge 打印脚本参数解析的一部分，")
    P_("  由 `0x1F2760`（B1.10 `0x1F27DA`）查表、`0x1F1B8E` 调用，把 `\"Hi 0.7\"` 等串转为 `0x8393` 等内部码；")
    P_("  1.03 无此表与 `Lo `/`Hi ` 串，1.10 新增，1.11 原样保留。")
    P_("- **仍属推断**：Hi/Lo 档位按数值步进（±0.3…±3.0 EV）与尼康曝光/闪光补偿档位一致，")
    P_("  但内部码 `0x839x` 最终驱动哪一路显示或打印字段，尚无仿真交叉验证，不下定论。")
    P_("- 与 `GEN REV=01.10` 字符串（见 `aperture-drive-analysis.md` 的 DPOF 误判讨论）同源，")
    P_("  均属 B 固件内嵌的 DPOF 打印脚本处理逻辑。")
    P_("")

    report = "\n".join(L)
    if args.md:
        with open(args.md, "w", encoding="utf-8", newline="\n") as f:
            f.write(report + "\n")
    else:
        print(report)


if __name__ == "__main__":
    main()
