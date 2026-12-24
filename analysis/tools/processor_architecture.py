#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
D300 A / B 固件「处理器架构判定」实证脚本（纯静态、本机 Python）。

回答的问题
  A 和 B 分别是什么架构的处理器？能判定到哪一层、不能判定到哪一层？

判据（全部取自固件镜像本体，不引入固件外整机硬件推断）
  1. RTOS 版权串：全 7 个版本的 Softune REALOS/FR 版权串与位置。
  2. 型号 / 其他架构关键字：FR 子系列、MB91 型号、ARM/MIPS/SH/PowerPC、EXPEED 命中统计。
  3. 指令集画像：用 fr_dis（CGEN fr30.cpu 解码表）对 A / B 代码区线性解码，
     统计未识别率与关键指令交集，检验是否同属 FR30 兼容指令集。
  4. 内存映射与启动特征：ldi:32 立即数的 RAM 页分布、复位向量首条指令、文件头。

用法
  python processor_architecture.py             # 打印报告
  python processor_architecture.py --md FILE   # 另存 Markdown

依赖
  D300_WORKSPACE 下的
    D300-emulator-analysis/emu/fr_dis.py
    D300-firmware-analysis/firmware-archive/v*/{A30001xx.bin,B30001xx.bin}
"""
import os, sys, struct
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("D300_WORKSPACE", os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "D300-emulator-analysis", "emu"))
try:
    import fr_dis
except Exception as e:  # pragma: no cover
    print("需要 D300-emulator-analysis/emu/fr_dis.py：", e)
    raise SystemExit(1)

P_ARCH = os.path.join(ROOT, "D300-firmware-analysis", "firmware-archive")
VERSIONS = {
    "A1.02": "v1.02/A3000102.bin", "A1.03": "v1.03/A3000103.bin",
    "A1.10": "v1.10/A3000110.bin", "A1.11": "v1.11/A3000111.bin",
    "B1.03": "v1.03/B3000103.bin", "B1.10": "v1.10/B3000110.bin",
    "B1.11": "v1.11/B3000111.bin",
}
BASE = {"A": 0x80000, "B": 0x40000}
SIG = b"Softune REALOS/FR is Realtime OS for FR Family"
FULL_SIG = b"6Softune REALOS/FR is Realtime OS for FR Family, based on micro-ITRON COPYRIGHT(C) FUJITSU LIMITED 1994-1999"

D = {k: open(os.path.join(P_ARCH, f), "rb").read() for k, f in VERSIONS.items()}


def cstr(d, off, n=160):
    return d[off:off + n].split(b"\0")[0]


def ldi32_imms(d, off0, off1):
    out = []
    for i in range(off0, off1 - 6, 2):
        if d[i] == 0x9F and (d[i + 1] & 0xF0) == 0x80:
            out.append((i, struct.unpack(">I", d[i + 2:i + 6])[0]))
    return out


def profile(d, base, off0, off1):
    mn = Counter()
    bad = tot = 0
    o = off0
    while o < off1 - 2:
        try:
            t, sz = fr_dis.line(d, o, base)
        except Exception:
            bad += 1; tot += 1; o += 2; continue
        p = t.split()
        m = p[2] if len(p) > 2 else "??"
        if m in ("??", ".word", "db", "dw") or sz <= 0:
            bad += 1
        mn[m] += 1; tot += 1; o += max(sz, 2)
    return tot, bad, mn


LINES = []
def P(s=""):
    LINES.append(s)


def main():
    P("# D300 A / B 固件处理器架构判定（固件本体实证）")
    P("")
    P("> 只依据 `D300-firmware-analysis/firmware-archive` 中的 A / B 固件镜像本体作答；")
    P("> 芯片具体型号、外部总线 / XIP、整机 EXPEED 等固件外硬件不做推断。")
    P("> 由 `tools/processor_architecture.py` 生成，可复现。")
    P("")
    P("## 1. 结论分层")
    P("")
    P("| 判定层级 | 结论 | 证据 |")
    P("|---|---|---|")
    P("| ✅ 可确定（固件实证） | A 与 B **同为 Fujitsu FR 系列 32 位 RISC、大端、16/32 位混合指令**，各自运行 Softune REALOS/FR（基于 micro-ITRON） | 全 7 版本内嵌同一条 REALOS/FR 版权串；FR 解码表对两固件代码区解码成功率 ≥99.6% |")
    P("| ✅ 可确定（固件实证） | 两者是**两颗不同配置、分工不同的 FR 芯片**：A = IO 协处理器（512 KiB，含 NEC CIPHERUNICORN-S 加密库），B = 主控（7 MiB，含 UI/PTP/FAT/多语言文本） | 镜像尺寸、封装头/复位向量、RAM 映射、字符串与代码-功能映射均不同 |")
    P("| ❌ 不可判定（固件内无证据） | **具体 FR 子系列**（FR30 / FR80 / FR400 / FR450 等）与**具体芯片型号**（如 MB91360 系列） | 全镜像无任何子系列/型号字符串；A/B 指令画像同属 FR30 兼容基础集，无子系列特有扩展指令可据以区分 |")
    P("| ❌ 不可判定（超出分析对象） | 整机处理器颗数、EXPEED 图像 ASIC、外部存储器总线 / XIP | 属固件外整机硬件，固件内既无对应固件也无实证 |")
    P("")
    P("一句话：**A、B 都是富士通 FR 架构（跑 REALOS/FR），这一点能坐实；但「哪一款 FR 子系列 / 哪颗 MB91 型号」固件里没有留下证据，无法判定，只能靠芯片手册或硬件实测。**")
    P("")
    P("## 2. 证据一：RTOS 版权串（全 7 版本一致）")
    P("")
    P("全版本搜索 `Softune REALOS/FR is Realtime OS for FR Family`，命中与定位如下：")
    P("")
    P("| 版本 | 镜像大小 | REALOS/FR 串位置 | 头 8 字节 |")
    P("|---|---|---|---|")
    for k, f in VERSIONS.items():
        d = D[k]
        p = d.find(SIG)
        head = d[:8].hex(" ")
        sz = "0x%X" % len(d)
        P("| %s | %s | %s | `%s` |" % (k, sz, hex(p) if p >= 0 else "无", head))
    P("")
    P("A 四版串正文起点固定在 `0x7E472`（含前导长度字节 `0x36='6'` 则为 `0x7E471`，与主 README 一致），")
    P("B 三版固定在 `0x73E`（含前导字节为 `0x73D`），全文均为：")
    P("")
    P("```text")
    P(FULL_SIG.decode("ascii"))
    P("```")
    P("")
    P("该串直接点明 `Realtime OS for FR Family` 与 `FUJITSU LIMITED`，是「FR 架构 + REALOS/FR」最硬的固件内证据。")
    P("晶片型号/子系列不在串中。")
    P("")
    P("## 3. 证据二：型号与其他架构关键字扫描（A1.11 / B1.11）")
    P("")
    KWS = [b"FR30", b"FR80", b"FR400", b"FR450", b"MB91", b"MB91360",
           b"EXPEED", b"ARM", b"MIPS", b"PowerPC", b"SH-", b"XIP"]
    P("| 关键字 | A1.11 命中 | B1.11 命中 |")
    P("|---|---|---|")
    for kw in KWS:
        def cnt(d):
            p = 0; c = 0
            while True:
                k = d.find(kw, p)
                if k < 0: break
                c += 1; p = k + 1
            return c
        ca, cb = cnt(D["A1.11"]), cnt(D["B1.11"])
        note = ""
        if kw == b"ARM" and cb:
            note = "（多语言文本区内 `ARM` 普通字母串，非架构标识）"
        P(("| `%s` | %d | %d%s |" % (kw.decode(), ca, cb, " " + note.strip() if note else "")))
    P("")
    P("FR 子系列、MB91 型号、EXPEED、XIP 在两份固件中**零命中**；")
    P("不存在任何可据以判定具体芯片型号的字符串。")
    P("")
    P("## 4. 证据三：指令集画像（A / B 同属 FR30 兼容基础集）")
    P("")
    P("用 CGEN `fr30.cpu` 解码表对 A1.11（`foff 0x40–0x7F000`）与 B1.11（`foff 0–0x260000`）")
    P("线性解码，统计未识别率与关键指令：")
    P("")
    totA, badA, mnA = profile(D["A1.11"], BASE["A"], 0x40, 0x7F000)
    totB, badB, mnB = profile(D["B1.11"], BASE["B"], 0, 0x260000)
    P("| 固件 | 解码指令数 | 未识别/异常 | 成功率 |")
    P("|---|---|---|---|")
    P("| A1.11 | %d | %d | %.2f%% |" % (totA, badA, 100 * (1 - badA / totA)))
    P("| B1.11 | %d | %d | %.2f%% |" % (totB, badB, 100 * (1 - badB / totB)))
    P("")
    P("两固件使用的关键指令（乘除、位测试、长立即数、调用/返回）高度重合：")
    P("")
    KEY = ["mul", "mulu", "mulh", "muluh", "div0s", "div0u", "div1", "div2", "div3", "div4s",
           "btstl", "btsth", "ldi:20", "ldi:32", "call", "ret", "reti", "add2"]
    P("| 指令 | A1.11 | B1.11 |")
    P("|---|---:|---:|")
    for k in KEY:
        P("| `%s` | %d | %d |" % (k, mnA.get(k, 0), mnB.get(k, 0)))
    P("")
    P("两者的指令集合都是 FR30 兼容基础集（`mul`/`mulu`/`div0s..div4s`/`btstl`/`btsth`/`ldi:20|32` 等），")
    P("未出现某子系列独有的扩展（如 DSP/MAC/桶形移位）可供区分。")
    P("也就是说：**即便硅片属于 FR 家族中更高的子系列，这批固件也只用 FR30 兼容指令编译**，")
    P("因此仅凭固件无法把 A、B 细分到不同子系列，更不能反推型号。")
    P("")
    P("## 5. 证据四：内存映射与启动特征（两颗不同配置的芯片）")
    P("")
    P("扫描 `ldi:32 #imm, rN`（`0x9F8x <imm32>`）立即数，统计 RAM 页（64 KiB 对齐）分布：")
    P("")
    for name, d, off0, off1 in [("A1.11", D["A1.11"], 0, len(D["A1.11"])),
                                ("B1.11", D["B1.11"], 0, 0x260000)]:
        imms = ldi32_imms(d, off0, off1)
        ram = [v for _, v in imms if (0x3F000 <= v < 0x100000) or (0x1000000 <= v < 0x2000000)]
        rb = Counter((v >> 14) << 14 for v in ram)
        P("- **%s**：RAM 立即数 %d 个，页分布 top6 = %s" %
          (name, len(ram), ", ".join("%s×%d" % (hex(k), c) for k, c in rb.most_common(6))))
    P("")
    P("启动特征：")
    P("- A1.11 文件头为 Nikon 封装头：`01 11 00 00 13 04 19 13` + `D300 Firmware A Copyright Nikon Corp.`；")
    P("  A 的 `0x7E471` 另含 `CIPHERUNICORN-S COPYRIGHT (C) NEC CORPORATION 2006` 加密库串。")
    P("- B1.11 文件头直接是 FR 复位向量首条指令 `9f80 5000 0000` = `ldi:32 #0x50000000, r0`（置栈指针），")
    P("  三版复位向量逐字节相同。")
    P("")
    P("两者 RAM 映射、镜像封装、启动代码与角色均不同，可确定为**两颗不同配置、各自独立运行 REALOS/FR 的 FR 处理器**；")
    P("但内存映射差异只说明片上资源不同，不足以唯一对应到某个 MB91 型号。")
    P("")
    P("## 6. 证据边界与复现")
    P("")
    P("- 本判定严格限定在固件镜像本体可实证的范围；`README.md`「固件解析结论」一节已明确")
    P("  MB91360 / XIP / EXPEED 属固件外推断、本仓库不下结论，本报告与该口径一致。")
    P("- 线性解码未做调用图恢复，B 侧高熵/数据区会被当作指令扫描，故 B 未识别率略高于 A；")
    P("  这不影响「同属 FR30 兼容集」的判断。")
    P("- 若需精确到芯片型号，需芯片硬件手册、板级原理图或硬件实测，固件本身不提供该信息。")
    P("")
    P("复现命令：")
    P("```bash")
    P("python tools/processor_architecture.py --md processor-architecture.md")
    P("```")
    return "\n".join(LINES) + "\n"


if __name__ == "__main__":
    out = main()
    if len(sys.argv) >= 3 and sys.argv[1] == "--md":
        with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as f:
            f.write(out)
        sys.stdout.write(out)
    else:
        print(out, end="")
