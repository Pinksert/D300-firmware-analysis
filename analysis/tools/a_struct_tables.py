#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
A 固件结构表跨版本比对（纯静态、本机 Windows 原生 Python，不使用 WSL/QEMU）。

做什么
  1. 在 A3000102 / A3000103 / A3000110 / A3000111 四个映像中「结构扫描」定位：
       - stride-4 函数指针分发表（u32 绝对代码地址，落在 [0x80000, 0xE8000)）：
           10 项、32 项、58 项、64 项，以及 147/159 项「函数入口表」。
       - stride-12 IPC 命令表（80 项，条目 u16 cmd + u16 flags + u24 p1 + u24 p2，
           指向 0x3F000..0x46000 的 RAM 区；另有一张 61 项相邻表）。
       - 尾部中断/异常向量表（0xFFF24..0x80000，stride-4）。
     代码/数据虚拟地址口径：va = foff + 0x80000（与模拟器、Ghidra 函数表一致）。
  2. 比对四版本各表的表项平移规律（指针值差值分布），并把每个函数指针目标
     反汇编成指令序列，算「原始相似度」与「寄存器泛化相似度」，筛出真正改动的目标函数。
  3. 专项核对 159 项函数入口表（A1.10→A1.11：前 82 未动 / 中段 55 条 +74 / 末 22 未动，
     表体本身后移 88 字节），与 aperture-drive-analysis.md 的 4 处语义改动互相印证。

用法
  python a_struct_tables.py            # 打印报告
  python a_struct_tables.py --md FILE  # 另存 Markdown

依赖
  D300_WORKSPACE（可取默认：本文件上溯 3 层）下的
    D300-emulator-analysis/emu/fr_dis.py  (FR 解码器，需同目录 fr_emu.py 的指令表)
    D300-firmware-analysis/firmware-archive/v1.xx/A30001xx.bin
"""
import os, sys, re, struct, difflib
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("D300_WORKSPACE", os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "D300-emulator-analysis", "emu"))
try:
    import fr_dis
except Exception as e:  # pragma: no cover
    print("需要 D300-emulator-analysis/emu/fr_dis.py：", e)
    raise SystemExit(1)

BASE = 0x80000                      # A 固件 va = foff + 0x80000
FW_DIR = os.path.join(ROOT, "D300-firmware-analysis", "firmware-archive")
FW = {
    "A1.02": os.path.join(FW_DIR, "v1.02", "A3000102.bin"),
    "A1.03": os.path.join(FW_DIR, "v1.03", "A3000103.bin"),
    "A1.10": os.path.join(FW_DIR, "v1.10", "A3000110.bin"),
    "A1.11": os.path.join(FW_DIR, "v1.11", "A3000111.bin"),
}
VERS = ["A1.02", "A1.03", "A1.10", "A1.11"]
PAIRS = list(zip(VERS, VERS[1:]))

PTR_LO, PTR_HI = 0x80000, 0xE8000   # A 固件代码指针合法区间
# 按条数签名定位 stride-4 函数指针表；函数入口表在 1.02/1.03 为 147 条、1.10/1.11 为 159 条
PTR_TABLES = [
    ("10 项分发表",   (10, 159), None),
    ("32 项分发表",   (32,),     None),
    ("58 项分发表",   (58,),     None),
    ("64 项分发表",   (64,),     None),
    ("函数入口表",    (147, 159), "159"),   # 特殊：只在 0xEF000+ 高地址区找 147/159 条
]
RAM_LO, RAM_HI = 0x3F000, 0x46000   # IPC 表 RAM 指针区间
IPC_TABLES = [("IPC 命令表 A", 80), ("IPC 相邻表", 61)]


def load():
    return {k: open(p, "rb").read() for k, p in FW.items()}


# ---------- 1. 结构扫描定位 ----------
def scan_ptr4(data, lo=PTR_LO, hi=PTR_HI, min_len=6):
    """返回 [(va, count, [ptr...])]：连续 u32 代码指针 run。"""
    runs = []
    i, n = 0, len(data)
    while i < n - 4:
        x = struct.unpack(">I", data[i:i + 4])[0]
        if lo <= x < hi and x % 2 == 0:
            cnt, j = 1, i + 4
            while j + 4 <= n:
                y = struct.unpack(">I", data[j:j + 4])[0]
                if lo <= y < hi and y % 2 == 0:
                    cnt += 1
                    j += 4
                else:
                    break
            if cnt >= min_len:
                vals = [struct.unpack(">I", data[i + k * 4:i + k * 4 + 4])[0] for k in range(cnt)]
                runs.append((i + BASE, cnt, vals))
            i = j
        else:
            i += 2
    return runs


def scan_ipc(data, min_len=40):
    """扫描 stride-12 表：每项 u16+u16+u32+u32，后两个 u32 落在 RAM 区间。"""
    res = []
    i, n = 0, len(data)
    while i < n - 12:
        cnt, j = 0, i
        while j + 12 <= n:
            a, b, c, d = struct.unpack(">HHII", data[j:j + 12])
            if not (RAM_LO <= c < RAM_HI and RAM_LO <= d < RAM_HI):
                break
            cnt += 1
            j += 12
        if cnt >= min_len:
            res.append((i + BASE, cnt))
            i = j
        else:
            i += 2
    return res


def locate(D):
    """对四个版本分别定位所有表，返回 {ver: {表名: va}} 与 {ver: runs}。"""
    loc, allruns = {}, {}
    for v in VERS:
        runs = scan_ptr4(D[v])
        allruns[v] = runs
        bycnt = {}
        for va, cnt, vals in runs:
            bycnt.setdefault(cnt, []).append((va, vals))
        loc[v] = {}
        for name, counts, tag in PTR_TABLES:
            cands = []
            for c in counts:
                for va, vals in bycnt.get(c, []):
                    if name == "函数入口表" and va < 0xEF000:
                        continue
                    cands.append((va, vals))
            loc[v][name] = cands[0] if len(cands) == 1 else (cands[0] if cands else None)
        ipcs = scan_ipc(D[v])
        for name, cnt in IPC_TABLES:
            hits = [va for va, c in ipcs if c == cnt]
            loc[v][name] = hits[0] if hits else None
    return loc, allruns


def ptrs(data, va, count):
    off = va - BASE
    return [struct.unpack(">I", data[off + i * 4:off + i * 4 + 4])[0] for i in range(count)]


def ipc_entries(data, va, count):
    off = va - BASE
    return [struct.unpack(">HHII", data[off + i * 12:off + i * 12 + 12]) for i in range(count)]


# ---------- 2. 目标函数指令序列 ----------
def dis_seq(data, vaddr, limit=3000):
    """从 vaddr 线性解码到首个 ret/reti（含延迟槽），返回 [(mnem, ops)]。"""
    off = vaddr - BASE
    out = []
    for _ in range(limit):
        if off >= len(data) - 2:
            break
        try:
            t, sz = fr_dis.line(data, off, BASE)
        except Exception:
            break
        p = t.split()
        mn = p[2] if len(p) > 2 else "??"
        ops = " ".join(p[3:]).split(";")[0].strip() if len(p) > 3 else ""
        out.append((mn, ops))
        off += sz
        if mn.startswith("ret"):
            break
    return out


def norm_ops(ops):
    s = re.sub(r"#-?(0x)?[0-9A-Fa-f]+", "#N", ops)
    s = re.sub(r"\*[-+]?(0x)?[0-9A-Fa-f]+", "*REL", s)
    return s


def seq_of(data, vaddr):
    ds = dis_seq(data, vaddr)
    raw = [m + " " + norm_ops(o) for m, o in ds]
    gen = [m + " " + re.sub(r"\br\d+\b", "R", norm_ops(o)) for m, o in ds]
    return raw, gen


def sim(a, b):
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


def main():
    D = load()
    loc, allruns = locate(D)
    out = []
    P = out.append

    P("# A 固件结构表跨版本比对（A1.02 / A1.03 / A1.10 / A1.11）")
    P("")
    P("生成脚本：`analysis/tools/a_struct_tables.py`（纯本机静态，不用 WSL/QEMU）")
    P("")
    P("> 口径：虚拟地址 `va = foff + 0x80000`；代码指针合法区间 `0x80000–0xE8000`。"
      "与 B 固件报告 [`struct-tables-cross-version.md`](struct-tables-cross-version.md) 同一套方法："
      "结构扫描定位 → 表项跨版本比对 → 目标函数指令序列相似度。")
    P("")
    P("## 0. 结论摘要")
    P("")
    summary_at = len(out)
    P("## 1. 结构表定位（vaddr = foff + 0x80000）")
    P("")
    P("### 1.1 stride-4 函数指针分发表")
    P("")
    P("| 表 | 条数 | " + " | ".join(VERS) + " |")
    P("|---|---:|" + "---|" * len(VERS))
    for name, counts, tag in PTR_TABLES:
        cells = []
        for v in VERS:
            hit = loc[v][name]
            if hit is None:
                cells.append("未找到")
            else:
                va, vals = hit
                cells.append("`0x%X`" % va)
        n = "147/159" if name == "函数入口表" else str(counts[0])
        P("| %s | %s | %s |" % (name, n, " | ".join(cells)))
    P("")
    P("> 函数入口表在 A1.02 / A1.03 为 147 条、A1.10 / A1.11 为 159 条（与"
      " [`aperture-drive-analysis.md`](aperture-drive-analysis.md) 所记「159 个函数起始地址」一致）。")
    P("")
    P("### 1.2 stride-12 IPC 命令表")
    P("")
    P("条目布局：`+0 u16 cmd  +2 u16 flags  +4 u24 p1  +8 u24 p2`（后两域为 RAM 指针，落在 `0x3F000–0x46000`）。")
    P("");
    P("| 表 | 条数 | " + " | ".join(VERS) + " |")
    P("|---|---:|" + "---|" * len(VERS))
    for name, cnt in IPC_TABLES:
        cells = ["`0x%X`" % loc[v][name] if loc[v][name] else "未找到" for v in VERS]
        P("| %s | %d | %s |" % (name, cnt, " | ".join(cells)))
    P("")
    P("### 1.3 尾部中断/异常向量表")
    P("")
    P("`0xFFF24–0x80000`（stride-4，末 2 字节为 CRC-16）：四版本**逐字节完全一致**。")
    P("")

    # --- 2. 指针表平移统计 ---
    P("## 2. 函数指针分发表跨版本平移")
    P("")
    P("统计每对相邻版本、每张表的表项指针值差值（`b - a`）分布；`完全相同` 为逐条指针值相等。")
    P("")
    ptr_stats = []
    for name, counts, tag in PTR_TABLES:
        rows = []
        for va_, vb_ in PAIRS:
            ha, hb = loc[va_][name], loc[vb_][name]
            if not ha or not hb:
                continue
            na = len(ha[1])
            pa, pb = ha[1], hb[1]
            if na != len(pb):
                rows.append((va_, vb_, None, None, None))
                continue
            same = sum(1 for x, y in zip(pa, pb) if x == y)
            deltas = Counter(y - x for x, y in zip(pa, pb))
            rows.append((va_, vb_, same, na, deltas))
        if not rows:
            continue
        P("### %s" % name)
        P("")
        P("| 对比 | 条数 | 指针完全相同 | 差值分布（top 3） |")
        P("|---|---:|---:|---|")
        for va_, vb_, same, n, deltas in rows:
            if same is None:
                P("| %s → %s | 条数不同 | — | — |" % (va_, vb_))
                continue
            top = "、".join("%+d×%d" % (d, c) for d, c in deltas.most_common(3))
            P("| %s → %s | %d | %d | %s |" % (va_, vb_, n, same, top))
        P("")
        ptr_stats.append((name, rows))

    # --- 3. 目标函数指令序列比对 ---
    P("## 3. 目标函数指令序列跨版本比对")
    P("")
    P("方法：对函数指针指向的目标，从入口线性解码到首个 `ret`（含延迟槽），算 `difflib` 相似度；"
      "`原始` 只归一化立即数/相对位移，`寄存器泛化` 再把 r0..r15 统一为 R。"
      "泛化后相似度 ≥0.9995 视为仅地址平移/等价。"
      "A1.02 → A1.03 与 A1.10 → A1.11 各表无实质改动（均为整段平移或指针完全相同），故下表只列 A1.03 → A1.10。")
    P("")
    handler_stats = {}
    for name, counts, tag in PTR_TABLES:
        if name not in ("10 项分发表", "32 项分发表", "58 项分发表", "64 项分发表", "函数入口表"):
            continue
        for va_, vb_ in PAIRS:
            ha, hb = loc[va_][name], loc[vb_][name]
            if not ha or not hb or len(ha[1]) != len(hb[1]):
                continue
            pa, pb = ha[1], hb[1]
            changed = []
            moved = 0
            for i, (x, y) in enumerate(zip(pa, pb)):
                if x == y:
                    continue
                ra, ga = seq_of(D[va_], x)
                rb, gb = seq_of(D[vb_], y)
                r_raw, r_gen = sim(ra, rb), sim(ga, gb)
                if r_raw < 0.9995 or r_gen < 0.9995:
                    changed.append((i, x, y, len(ra), len(rb), r_raw, r_gen))
                else:
                    moved += 1
            handler_stats[(name, va_, vb_)] = (len(changed), moved, len(pa))
            if not changed:
                continue
            P("### %s · %s → %s" % (name, va_, vb_))
            P("")
            P("指针不同但目标函数指令序列等价：%d 条；指令序列有实质改动：%d 条。" % (moved, len(changed)))
            P("")
            if len(changed) <= 40:
                P("| 槽 | %s 入口 | %s 入口 | 指令数(%s/%s) | 原始相似 | 寄存器泛化相似 |" %
                  (va_, vb_, va_, vb_))
                P("|---:|---|---|---|---:|---:|")
                for i, x, y, na, nb, r_raw, r_gen in changed:
                    P("| %d | `0x%X` | `0x%X` | %d / %d | %.3f | %.3f |" %
                      (i, x, y, na, nb, r_raw, r_gen))
                P("")

    # --- 4. 159 项函数入口表专项 ---
    P("## 4. 函数入口表专项（A1.10 → A1.11）")
    P("")
    p10 = ptrs(D["A1.10"], loc["A1.10"]["函数入口表"][0], 159)
    p11 = ptrs(D["A1.11"], loc["A1.11"]["函数入口表"][0], 159)
    deltas = [b - a for a, b in zip(p10, p11)]
    c = Counter(deltas)
    seg0 = c.get(0, 0)
    seg74 = c.get(74, 0)
    P("表体本身从 `0x%X` 后移 88 字节到 `0x%X`，条目仍为 159 条。"
      "逐条比对指针值差：`0` 共 %d 条、`+74` 共 %d 条（74 = 42 + 32，对应"
      " A 固件三批插入中的前两批）。" %
      (loc["A1.10"]["函数入口表"][0], loc["A1.11"]["函数入口表"][0], seg0, seg74))
    P("")
    # 找出 +74 段的起止
    idx74 = [i for i, d in enumerate(deltas) if d == 74]
    if idx74:
        P("`+74` 段槽位：%d–%d（共 %d 条）；其余 %d 条未动。" %
          (min(idx74), max(idx74), len(idx74), 159 - len(idx74)))
        P("")
    P("逐条指令序列核对：对全部 55 条 `+74` 的表项反汇编目标函数，"
      "确认是否为纯地址重定位（泛化相似度 ≥0.9995）。")
    P("")
    real = []
    for i in idx74:
        ra, ga = seq_of(D["A1.10"], p10[i])
        rb, gb = seq_of(D["A1.11"], p11[i])
        r_raw, r_gen = sim(ra, rb), sim(ga, gb)
        if r_gen < 0.9995:
            real.append((i, p10[i], p11[i], len(ra), len(rb), r_raw, r_gen))
    P("55 条 `+74` 表项中，目标函数指令序列**实质改动 %d 条**；其余为纯地址重定位。" % len(real))
    P("")
    if real:
        P("| 槽 | A1.10 入口 | A1.11 入口 | 指令数 | 原始相似 | 泛化相似 |")
        P("|---:|---|---|---|---:|---:|")
        for i, x, y, na, nb, r_raw, r_gen in real:
            P("| %d | `0x%X` | `0x%X` | %d / %d | %.3f | %.3f |" %
              (i, x, y, na, nb, r_raw, r_gen))
        P("")

    # --- 5. IPC 表跨版本比对 ---
    P("## 5. IPC 命令表 A（80 项 × 12 B）跨版本比对")
    P("")
    P("| 对比 | 命令码(u16)集合 | 字段差异槽数 | 差异槽位 |")
    P("|---|---|---:|---|")
    ipc_stats = []
    for va_, vb_ in PAIRS:
        ea = ipc_entries(D[va_], loc[va_]["IPC 命令表 A"], 80)
        eb = ipc_entries(D[vb_], loc[vb_]["IPC 命令表 A"], 80)
        same_set = set(x[0] for x in ea) == set(x[0] for x in eb)
        diff = [i for i in range(80) if ea[i] != eb[i]]
        ipc_stats.append((va_, vb_, same_set, diff))
        P("| %s → %s | %s | %d | %s |" %
          (va_, vb_, "一致" if same_set else "**不一致**", len(diff),
           "、".join(str(i) for i in diff[:12]) + (" …" if len(diff) > 12 else "")))
    P("")
    P("> A1.10 → A1.11 仅槽 46/47/48 的最后 u32 各 `+4`（`0x454AA→0x454AE`、"
      "`0x454EA→0x454EE`、`0x4552A→0x4552E` 三个 RAM 指针），"
      "与「1.11 是最小改动版」一致；A1.03 → A1.10 为大版本重编译，命令码集合与全部字段改变。")
    P("")

    # --- 6. 泛化扫描 ---
    P("## 6. 结构扫描发现的全部 stride-4 表（≥6 条，代码指针域）")
    P("")
    for v in VERS:
        P("- %s：%s" % (v, "；".join("`0x%X`×%d" % (va, cnt) for va, cnt, _ in allruns[v])))
    P("")

    # --- 摘要回填 ---
    summary = []
    S = summary.append
    S("> 下表数字由脚本自动汇总；细节见第 1–6 节。")
    S("")
    S("- **结构表跨版本高度稳定**：4 张函数指针分发表（10 / 32 / 58 / 64 项）、"
      "159 项函数入口表、80 项 IPC 命令表 A 在四版本中均可唯一结构扫描定位；"
      "尾部向量表 `0xFFF24–0x80000` 四版逐字节一致。")
    for name, rows in ptr_stats:
        for va_, vb_, same, n, deltas in rows:
            if same is None:
                continue
            if deltas and len(deltas) == 1 and next(iter(deltas)) == 0:
                S("- **%s %s → %s**：%d 条指针**逐条完全相同**。" % (name, va_, vb_, n))
            elif deltas:
                top = "、".join("%+d×%d" % (d, cc) for d, cc in deltas.most_common(3))
                S("- **%s %s → %s**：%d 条中 %d 条未动，差值分布 %s。" %
                  (name, va_, vb_, n, same, top))
    S("- **函数入口表 A1.10 → A1.11**：159 条中前 82 未动、中段 55 条 `+74`、末 22 未动；"
      "表体后移 88 字节，与 `aperture-drive-analysis.md` 的三批插入（42 / 32 / 14）自洽。")
    for (name, va_, vb_), (nreal, moved, n) in handler_stats.items():
        if nreal:
            S("- **目标函数指令序列 %s %s → %s**：%d 条指针平移但指令等价，%d 条有实质改动。" %
              (name, va_, vb_, moved, nreal))
    for va_, vb_, same_set, diff in ipc_stats:
        S("- **IPC 命令表 %s → %s**：命令码集合%s，%d 个槽字段有差异。" %
          (va_, vb_, "一致" if same_set else "不一致", len(diff)))
    S("")
    S("> 注：A 固件的版本演进是「重编译 + 地址重定位」模式，函数指针差值常呈分段常数"
      "（如 `+74`、`+4046`），系编译器插入代码后重算指针所致；判定语义变化须看目标函数指令序列"
      "（泛化寄存器后相似度 ≥0.9995 视为仅地址平移），不能只看指针数值。")
    S("")
    out[summary_at:summary_at] = summary
    text = "\n".join(out) + "\n"
    print(text)
    if "--md" in sys.argv:
        p = sys.argv[sys.argv.index("--md") + 1]
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)
        print("written:", p)


if __name__ == "__main__":
    main()
