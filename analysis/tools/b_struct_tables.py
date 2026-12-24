#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
B 固件结构表跨版本比对（纯静态、本机 Windows 原生 Python，不使用 WSL/QEMU）。

做什么
  1. 在 B3000103 / B3000110 / B3000111 三个映像中「结构扫描」定位 PTP 相关表：
       - 标准命令表   (code 0x1001.. , 19 条)
       - 厂商命令表   (code 0x90C0.. , 21 条)
       - 4 条子表     (code 0x9801.. ,  4 条)
       - 事件表       (code 0x0400.. , 19 条)
       - 属性表       (code 0xFC01.. , 64 条)
       - 死表         (code 0x90E8.. , 16 条)
     条目格式 8 字节大端：u16 code + u16 pad(0) + u32 handler。
  2. 比对三版本的 code 集合与 handler 地址，并把 handler 反汇编成指令序列，
     算「原样相似度」与「寄存器名泛化相似度」，筛出真正有改动的处理函数。
  3. 定位 UI 显示描述符表（70 槽 × 16 B）：格式
       +0x00 状态字节指针 u32（0 = 空槽） +0x04 数值 u32 +0x08 方式 u32(0/1/2) +0x0C 处理函数 u32
     比对三版本的槽位语义差异。
  4. 扫描 1.10/1.11 新增、1.03 不存在的档位标签表（24 条 × 8 B）：
     条目为 u32 标签指针 + u16 编号 + u16 填充，ptr==0 终止；
     编号 0x839C..0x8391 对应 "Hi 3".."Hi 0.3"，0x83A8..0x839D 对应 "Lo 3".."Lo 0.3"。
     同时扫描代码中对表首的 ldi:32 引用。

用法
  python b_struct_tables.py            # 打印报告
  python b_struct_tables.py --md FILE   # 另存 Markdown

依赖
  D300_WORKSPACE（可取默认：本文件上溯 4 层）下的
    D300-emulator-analysis/emu/fr_dis.py  (FR 解码器，需同目录 fr_emu.py 的指令表)
    D300-firmware-analysis/firmware-archive/v1.xx/Bxxxx.bin
"""
import os, sys, re, struct, difflib

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("D300_WORKSPACE", os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "D300-emulator-analysis", "emu"))
try:
    import fr_dis
except Exception as e:  # pragma: no cover
    print("需要 D300-emulator-analysis/emu/fr_dis.py：", e)
    raise SystemExit(1)

BASE = 0x40000                      # B 固件 va = foff + 0x40000
FW_DIR = os.path.join(ROOT, "D300-firmware-analysis", "firmware-archive")
FW = {
    "B1.03": os.path.join(FW_DIR, "v1.03", "B3000103.bin"),
    "B1.10": os.path.join(FW_DIR, "v1.10", "B3000110.bin"),
    "B1.11": os.path.join(FW_DIR, "v1.11", "B3000111.bin"),
}
VERS = ["B1.03", "B1.10", "B1.11"]

# 表定义：(显示名, 首 code, 条数)
PTP_TABLES = [
    ("标准命令表", 0x1001, 19),
    ("厂商命令表", 0x90C0, 21),
    ("4 条子表",   0x9801,  4),
    ("事件表",     0x0400, 19),
    ("属性表",     0xFC01, 64),
    ("死表",       0x90E8, 16),
]
PTR_LO, PTR_HI = 0x100000, 0x240000   # B 固件 handler 合法区间


def load():
    return {k: open(p, "rb").read() for k, p in FW.items()}


def rd(off, data):
    return struct.unpack(">H", data[off:off + 2])[0], struct.unpack(">I", data[off + 4:off + 8])[0]


# ---------- 1. 结构扫描定位 ----------
def locate_table(data, first_code, count):
    """找首 code 匹配、且后续 count 条结构合法的位置（返回 vaddr 列表）"""
    hits = []
    pat = struct.pack(">HH", first_code, 0)
    idx = 0
    while True:
        i = data.find(pat, idx)
        if i < 0:
            break
        if i % 2 == 0 and i + 8 * count <= len(data):
            ok = True
            for j in range(count):
                pad = struct.unpack(">H", data[i + j * 8 + 2:i + j * 8 + 4])[0]
                ptr = struct.unpack(">I", data[i + j * 8 + 4:i + j * 8 + 8])[0]
                if pad != 0 or ptr % 2 or not (PTR_LO <= ptr < PTR_HI):
                    ok = False
                    break
            if ok:
                hits.append(i + BASE)
        idx = i + 1
    return hits


def table_entries(data, table_va, count):
    off = table_va - BASE
    return [(rd(off + i * 8, data)[0], rd(off + i * 8, data)[1]) for i in range(count)]


# ---------- 2. handler 指令序列 ----------
def dis_seq(data, vaddr, limit=4000):
    """从 vaddr 线性解码到首个 ret/reti（含 ret:d 延迟槽），返回 [(addr, mnem, ops)]"""
    off = vaddr - BASE
    out = []
    a = vaddr
    for _ in range(limit):
        if off >= len(data) - 2:
            break
        t, sz = fr_dis.line(data, off, BASE)
        p = t.split()
        mn = p[2] if len(p) > 2 else "??"
        ops = " ".join(p[3:]).split(";")[0].strip() if len(p) > 3 else ""
        out.append((a, mn, ops))
        a += sz
        off += sz
        if mn.startswith("ret"):
            break
    return out


def norm_ops(ops):
    s = re.sub(r"#-?(0x)?[0-9A-Fa-f]+", "#N", ops)
    s = re.sub(r"\*[-+]?(0x)?[0-9A-Fa-f]+", "*REL", s)
    return s


def seq_of(data, vaddr):
    raw = [m + " " + norm_ops(o) for _, m, o in dis_seq(data, vaddr)]
    gen = [m + " " + re.sub(r"\br\d+\b", "R", norm_ops(o)) for m, o in
           ((a[1], a[2]) for a in dis_seq(data, vaddr))]
    return raw, gen


def sim(a, b):
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


def compare_handlers(D, va, vb, tables_a, tables_b):
    """对每张表逐条比对 handler 指令序列，返回有改动的条目列表"""
    rows = []
    for name, first, cnt in PTP_TABLES:
        ea = table_entries(D[va], tables_a[name], cnt)
        eb = table_entries(D[vb], tables_b[name], cnt)
        if [c for c, _ in ea] != [c for c, _ in eb]:
            rows.append((name, "code集合不一致", None))
            continue
        for (code, ha), (_, hb) in zip(ea, eb):
            if ha == hb:
                continue
            ra, ga = seq_of(D[va], ha)
            rb, gb = seq_of(D[vb], hb)
            r_raw, r_gen = sim(ra, rb), sim(ga, gb)
            rows.append((name, code, dict(ha=ha, hb=hb, na=len(ra), nb=len(rb),
                                          r_raw=r_raw, r_gen=r_gen)))
    return rows


# ---------- 3. UI 显示描述符表 ----------
def locate_display(data, count=70):
    """结构扫描：count 个 16 B 槽，val<=255、mode<=2、ptr 为 0 或落在 RAM 0x9F000000 区"""
    res = []
    for off in range(0, len(data) - 16 * count, 4):
        ok = True
        for i in range(count):
            p, v, m, h = struct.unpack(">IIII", data[off + i * 16:off + i * 16 + 16])
            if v > 255 or m > 2:
                ok = False
                break
            if p != 0 and not (0x9F000000 <= p < 0x9FA00000):
                ok = False
                break
            if p == 0 and h == 0:
                continue
        if ok:
            # 校准：空槽数应为 5、不同处理函数数应为 44（与模拟器文档一致）
            slots = [struct.unpack(">IIII", data[off + i * 16:off + i * 16 + 16]) for i in range(count)]
            empt = [i for i, s in enumerate(slots) if s[0] == 0]
            if len(empt) == 5 and len({s[3] for s in slots if s[3]}) == 44:
                res.append(off + BASE)
    return res


def display_slots(data, va, count=70):
    off = va - BASE
    return [struct.unpack(">IIII", data[off + i * 16:off + i * 16 + 16]) for i in range(count)]


def diff_display(sa, sb):
    """语义差异：状态指针按「相对基址的偏移向量」处理，只看 值/方式/空槽/指针值本身"""
    out = []
    for i, (x, y) in enumerate(zip(sa, sb)):
        if x == y:
            continue
        tag = []
        if x[0] != y[0]:
            tag.append("状态指针 %08X→%08X" % (x[0], y[0]))
        if x[1] != y[1]:
            tag.append("值 %d→%d" % (x[1], y[1]))
        if x[2] != y[2]:
            tag.append("方式 %d→%d" % (x[2], y[2]))
        if x[3] != y[3]:
            tag.append("处理函数 %08X→%08X (Δ%+d)" % (x[3], y[3], y[3] - x[3]))
        out.append((i, "；".join(tag)))
    return out


# ---------- 4. 泛化扫描：找出不在已知表里的 stride-8 表 ----------
def scan_runs(data, min_len=6):
    runs = []
    i = 0
    n = len(data)
    while i < n - 8:
        cnt = 0
        while i + 8 * (cnt + 1) <= n:
            pad = struct.unpack(">H", data[i + cnt * 8 + 2:i + cnt * 8 + 4])[0]
            ptr = struct.unpack(">I", data[i + cnt * 8 + 4:i + cnt * 8 + 8])[0]
            if pad != 0 or ptr % 2 or not (PTR_LO <= ptr < PTR_HI):
                break
            cnt += 1
        if cnt >= min_len:
            runs.append((i + BASE, cnt))
            i += cnt * 8
        else:
            i += 2
    return runs


# ---------- 4b. 字符串引用表（code -> ASCII 标签）扫描 ----------
def _is_label(data, ptr, maxlen=16):
    """ptr 指向的数据是否为可打印 ASCII 标签（NUL 结尾、长度≤maxlen）"""
    off = ptr - BASE
    if off < 0 or off >= len(data):
        return None
    end = data.find(b"\x00", off, off + maxlen + 1)
    if end < 0 or end == off:
        return None
    raw = data[off:end]
    if not all(0x20 <= c < 0x7F for c in raw):
        return None
    return raw.decode("ascii")


def scan_label_tables(data, min_len=8):
    """扫描「ptr(u32) + code(u16) + pad(u16)」的 stride-8 表，ptr==0 为终止哨兵。

    返回 [(vaddr, n, [(code, label)], end_vaddr)]。
    """
    res = []
    i = 0
    n = len(data)
    while i < n - 8:
        items = []
        j = i
        term = None
        while j + 8 <= n:
            ptr = struct.unpack(">I", data[j:j + 4])[0]
            code = struct.unpack(">H", data[j + 4:j + 6])[0]
            pad = struct.unpack(">H", data[j + 6:j + 8])[0]
            if ptr == 0:
                term = j
                break
            if pad != 0 or not (PTR_LO <= ptr < PTR_HI):
                break
            lb = _is_label(data, ptr)
            if not lb:
                break
            items.append((code, lb))
            j += 8
        if len(items) >= min_len and term is not None:
            res.append((i + BASE, len(items), items, term + BASE))
            i = term + 8
        else:
            i += 2
    return res


def scan_table_refs(data, vaddr):
    """扫描代码里以 ldi:32（0x9F 8<reg> + u32 立即数）引用该地址的位置，返回 [指令 vaddr]。"""
    pat = struct.pack(">I", vaddr)
    hits = []
    p = 0
    while True:
        k = data.find(pat, p)
        if k < 0:
            break
        p = k + 1
        if k >= 2 and data[k - 2] == 0x9F and (data[k - 1] & 0xF0) == 0x80:
            hits.append(k - 2 + BASE)
    return hits


def main():
    D = load()
    out = []
    P = out.append

    P("# B 固件结构表跨版本比对（B1.03 / B1.10 / B1.11）")
    P("")
    P("生成脚本：`analysis/tools/b_struct_tables.py`（纯本机静态，不用 WSL/QEMU）")
    P("")
    P("## 0. 结论摘要")
    P("")
    P("> 下表数字由脚本自动汇总；细节见第 1–6 节。")
    P("")
    summary_at = len(out)
    handler_stats, disp_stats, label_stats, run_stats = {}, {}, {}, {}
    # --- 1. 定位 ---
    P("## 1. PTP 相关表定位（vaddr = foff + 0x40000）")
    P("")
    P("| 表 | 条数 | " + " | ".join(VERS) + " |")
    P("|---|---:|" + "---|" * len(VERS))
    loc = {}
    for name, first, cnt in PTP_TABLES:
        loc[name] = {}
        cells = []
        for v in VERS:
            hs = locate_table(D[v], first, cnt)
            loc[name][v] = hs[0] if hs else 0
            cells.append("`0x%X`%s" % (hs[0], "" if len(hs) == 1 else " (候选%d)" % len(hs)) if hs else "未找到")
        P("| %s | %d | %s |" % (name, cnt, " | ".join(cells)))
    P("")

    # --- 2. code 集合一致性 ---
    P("## 2. 命令码集合跨版本一致性")
    P("")
    for name, first, cnt in PTP_TABLES:
        if not all(loc[name].values()):
            continue
        sets = {v: set(c for c, _ in table_entries(D[v], loc[name][v], cnt)) for v in VERS}
        same = sets[VERS[0]] == sets[VERS[1]] == sets[VERS[2]]
        P("- %s：%s（%s）" % (name, "三版完全一致" if same else "**不一致**",
                             "、".join("0x%04X" % c for c in sorted(sets[VERS[2]]))))
    P("")

    # --- 3. handler 序列比对 ---
    P("## 3. 处理函数指令序列跨版本比对")
    P("")
    P("方法：从 handler 入口线性解码到首个 `ret`（含 `ret:d` 延迟槽），")
    P("算 `difflib` 相似度；`原始` 为只归一化立即数/相对位移，`寄存器泛化` 再把 r0..r15 统一为 R。")
    P("")
    for va, vb in [(VERS[0], VERS[1]), (VERS[1], VERS[2])]:
        rows = compare_handlers(D, va, vb,
                                {t[0]: loc[t[0]][va] for t in PTP_TABLES},
                                {t[0]: loc[t[0]][vb] for t in PTP_TABLES})
        if not rows:
            P("所有表项 handler 地址完全一致（无改动）。")
            P("")
            continue
        real = [(n, c, d) for n, c, d in rows if d is not None and
                (d["r_raw"] < 0.9995 or d["r_gen"] < 0.9995)]
        moved = len(rows) - len(real)
        handler_stats[(va, vb)] = (len(real), moved)
        P("### %s → %s" % (va, vb))
        P("")
        P("handler 地址随版本平移、但指令序列 **100%% 相同** 的条目：%d 个（已省略）。" % max(moved, 0))
        P("指令序列有改动的条目：%d 个。" % len(real))
        P("")
        if real:
            P("| 表 | code | %s 入口 | %s 入口 | 指令数(%s/%s) | 原始相似 | 寄存器泛化相似 |" % (va, vb, va, vb))
            P("|---|---|---|---|---|---:|---:|")
            for name, code, d in real:
                P("| %s | `0x%04X` | `0x%X` | `0x%X` | %d / %d | %.3f | %.3f |" %
                  (name, code, d["ha"], d["hb"], d["na"], d["nb"], d["r_raw"], d["r_gen"]))
            P("")
        P("")

    # --- 4. UI 显示描述符表 ---
    P("## 4. UI 显示描述符表（70 槽 × 16 B）")
    P("")
    P("| 版本 | vaddr | 结束 vaddr | 空槽位 | 不同处理函数数 | 方式分布 |")
    P("|---|---|---|---|---:|---|")
    disp = {}
    for v in VERS:
        hs = locate_display(D[v])
        vaddr = hs[0]
        disp[v] = display_slots(D[v], vaddr)
        empt = [i for i, s in enumerate(disp[v]) if s[0] == 0]
        modes = {}
        for s in disp[v]:
            modes[s[2]] = modes.get(s[2], 0) + 1
        P("| %s | `0x%X` | `0x%X` | %s | %d | %s |" %
          (v, vaddr, vaddr + 70 * 16, empt, len({s[3] for s in disp[v] if s[3]}),
           ", ".join("%d:%d" % kv for kv in sorted(modes.items()))))
    P("")
    for va, vb in [(VERS[0], VERS[1]), (VERS[1], VERS[2])]:
        sa, sb = disp[va], disp[vb]
        # 处理函数偏移的众数 = 整体平移量
        deltas = [y[3] - x[3] for x, y in zip(sa, sb) if x[3] != y[3]]
        base_delta = max(set(deltas), key=deltas.count) if deltas else 0
        sem, shifted, ptr_moved, h_changed = [], 0, 0, 0
        for i, (x, y) in enumerate(zip(sa, sb)):
            if x == y:
                continue
            # 状态字节指针是运行期 RAM 地址，版本间会整体重排：只记“指针迁移”，不算语义变化
            if x[0] != y[0]:
                ptr_moved += 1
            empty_changed = (x[0] == 0) != (y[0] == 0)
            # 各 handler 的平移量并不统一，因此以指令序列相似度判断是否真的改过
            h_sem, hsim = False, None
            if x[3] != y[3] and x[3] and y[3]:
                ra, ga = seq_of(D[va], x[3])
                rb, gb = seq_of(D[vb], y[3])
                hsim = sim(ga, gb)
                if hsim < 0.9995:
                    h_sem = True
                    h_changed += 1
            elif x[3] != y[3]:
                h_sem = True
                h_changed += 1
            if empty_changed or (x[1], x[2]) != (y[1], y[2]) or h_sem:
                sem.append((i, x, y, h_sem, hsim))
            else:
                shifted += 1
        disp_stats[(va, vb)] = (base_delta, shifted, len(sem), ptr_moved, h_changed)
        P("### 显示描述符 %s → %s" % (va, vb))
        P("")
        P("处理函数整体平移量（众数）：%+d B；语义不变槽：%d 个（其中 %d 个仅状态指针随 RAM 布局迁移）。"
          % (base_delta, shifted, ptr_moved))
        P("**语义有变化的槽：%d 个**（值 / 方式 / 空槽状态变化，或处理函数指令序列有实质改动）" % len(sem))
        P("")
        if sem:
            P("| 槽 | 值 | 方式 | 状态指针 | 处理函数 %s → %s | handler 相似度 |" % (va, vb))
            P("|---:|---|---|---|---|---:|")
            for i, x, y, h_sem, hsim in sem:
                P("| %d | %s | %s → %s | %s → %s | `0x%X` → `0x%X` | %s |" %
                  (i,
                   "%d → %d" % (x[1], y[1]) if x[1] != y[1] else str(x[1]),
                   x[2], y[2],
                   "空" if (x[0] == 0) else "非空", "空" if (y[0] == 0) else "非空",
                   x[3], y[3],
                   ("%.3f（有改动）" % hsim) if h_sem else
                   ("%.3f（仅地址平移）" % hsim if hsim is not None else "—")))
            P("")

    # --- 4b. 标签表（ptr + code + pad）---
    P("## 5. 档位标签表（标签字符串 → u16 编号，stride-8）")
    P("")
    P("条目布局：`+0 ptr(u32，指向 NUL 结尾 ASCII 标签)  +4 code(u16)  +6 pad(u16=0)`；`ptr==0` 为终止哨兵（不计条目）。")
    P("")
    labels = {}
    for v in VERS:
        rs = scan_label_tables(D[v])
        labels[v] = rs
        if not rs:
            P("- **%s**：未发现该表" % v)
            continue
        for va, n, items, term in rs:
            P("- **%s** `0x%X`：%d 条，终止哨兵 `0x%X`" % (v, va, n, term))
            P("  - `code` 范围：`0x%X`（%s）→ `0x%X`（%s）" %
              (items[0][0], items[0][1], items[-1][0], items[-1][1]))
            P("  - 条目：%s" % "、".join("`%s`=`0x%X`" % (lb, c) for c, lb in items))
            refs = scan_table_refs(D[v], va)
            P("  - 代码引用（`ldi:32` 立即数为表首）：%s" %
              ("、".join("`0x%X`" % r for r in refs) if refs else "无"))
    P("")
    for va, vb in [(VERS[0], VERS[1]), (VERS[1], VERS[2])]:
        ka = [tuple(lb for _, lb in items) for _, _, items, _t in labels[va]]
        kb = [tuple(lb for _, lb in items) for _, _, items, _t in labels[vb]]
        P("- %s → %s：%s" % (va, vb, "标签表内容相同" if ka == kb else
                             ("%s 无标签表" % va if not ka else "存在差异")))
    P("")

    # --- 5. 泛化扫描 ---
    P("## 6. 结构扫描发现的全部 stride-8 表（≥6 条，handler 指针域）")
    P("")
    for v in VERS:
        rs = scan_runs(D[v])
        P("- %s：%s" % (v, "；".join("`0x%X`×%d" % r for r in rs)))
    P("")

    summary = []
    S = summary.append
    same_sets = all(
        all(loc[n].values()) and
        len({frozenset(c for c, _ in table_entries(D[v], loc[n][v], c0)) for v in VERS}) == 1
        for n, _, c0 in PTP_TABLES)
    S("- **命令面跨三版不变**：6 张 PTP 表共 143 条（19+21+4+19+64+16），三版命令码集合%s。" %
      ("完全一致" if same_sets else "存在差异"))
    for (va, vb), (nreal, moved) in handler_stats.items():
        S("- **%s → %s**：%d 条表项的 handler 地址平移但指令序列等价，%d 条指令序列有实质改动。" %
          (va, vb, moved, nreal))
    for (va, vb), (bd, shifted, nsem, ptr_moved, h_changed) in disp_stats.items():
        S("- **显示描述符表 %s → %s**：处理函数整体平移 %+d B；%d 槽仅状态指针随 RAM 布局迁移；语义变化 **%d 槽**（其中 handler 指令真正改动 %d 个）。" %
          (va, vb, bd, ptr_moved, nsem, h_changed))
    for va, vb in [(VERS[0], VERS[1]), (VERS[1], VERS[2])]:
        ka = labels[va]
        kb = labels[vb]
        if ka and kb:
            S("- **标签表 %s → %s**：%s。" % (va, vb, "内容相同" if
              [x[2] for x in ka] == [x[2] for x in kb] else "存在差异"))
        elif kb and not ka:
            S("- **档位标签表 %s → %s**：%s 新增 `0x%X`（%d 条，`0x%X`–`0x%X`，Hi/Lo 档位标签），%s 没有。" %
              (va, vb, vb, kb[0][0], kb[0][1], kb[0][2][0][0], kb[0][2][-1][0], va))
    S("")
    S("> 注：状态字节指针是运行期 RAM 地址，版本间会整体重排，不能直接当作语义变化；")
    S("> 判定语义变化只看 值 / 方式 / 空槽状态，以及处理函数指令序列是否等价（泛化寄存器后相似度 ≥0.9995 视为仅地址平移）。")
    S("")
    out[summary_at:summary_at] = summary
    text = "\n".join(out) + "\n"
    print(text)
    if "--md" in sys.argv:
        p = sys.argv[sys.argv.index("--md") + 1]
        open(p, "w", encoding="utf-8").write(text)
        print("written:", p)


if __name__ == "__main__":
    main()
