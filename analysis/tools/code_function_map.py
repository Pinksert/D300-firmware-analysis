#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
D300 A / B 固件「代码位置 ↔ 功能」映射（纯静态、本机 Windows 原生 Python，不用 WSL/QEMU）。

做什么
  汇总已有分析（模拟器 133 篇专题报告、结构表跨版本比对、光圈驱动专题、
  Ghidra 函数表/命令构造函数表、主 README 熵与字符串分析）中经交叉验证的
  「地址 → 功能」锚点，统一地址口径，逐条用反汇编首条指令 / 特征字节复核，
  生成一份代码-功能地图 Markdown 报告。

地址口径（重要）
  - 文件偏移 foff：从 .bin 文件头算起的字节偏移，唯一无歧义，作主键。
  - A 固件虚拟地址 va = foff + 0x80000（模拟器 / a_struct_tables.py / d300a_funcs.txt
    三处一致；已用 0x0A7160→foff 0x27160 反汇编出 0x26 命令构造核实）。
  - B 固件虚拟地址 va = foff + 0x40000（模拟器 / b_struct_tables.py 一致）。
  - 例外：aperture-drive-analysis.md 的 FUN_xxxxxx 编号沿用旧 Ghidra 0x40000 基址，
    其 4 处改动偏移（0x05B900 等）本身是文件偏移，与 va 无关。
  - 主 README.md 4.1 的 0x182C37 / 0x182C50 是文件偏移；对应虚拟地址
    0x1C2C37 / 0x1C2C50（+0x40000）。

用法
  python code_function_map.py            # 打印报告
  python code_function_map.py --md FILE  # 另存 Markdown

依赖
  D300_WORKSPACE（可取默认：本文件上溯 3 层）下的
    D300-emulator-analysis/emu/fr_dis.py
    D300-firmware-analysis/firmware-archive/v1.11/{A3000111.bin,B3000111.bin}
"""
import os, sys, struct

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.environ.get("D300_WORKSPACE", os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
sys.path.insert(0, os.path.join(ROOT, "D300-emulator-analysis", "emu"))
try:
    import fr_dis
except Exception as e:  # pragma: no cover
    print("需要 D300-emulator-analysis/emu/fr_dis.py：", e)
    raise SystemExit(1)

FW_DIR = os.path.join(ROOT, "D300-firmware-analysis", "firmware-archive")
A = open(os.path.join(FW_DIR, "v1.11", "A3000111.bin"), "rb").read()
B = open(os.path.join(FW_DIR, "v1.11", "B3000111.bin"), "rb").read()
BASE_A, BASE_B = 0x80000, 0x40000

# ---- 锚点数据 ----
# 每项：(模块, 功能, 文件偏移 foff, 核验类型, 证据来源)
# 核验类型: "code" 反汇编首条指令; "bytes" 取 12 字节; "str" 取 ASCII 串
# 证据来源: 静=本次静态复核 / 结构=结构表报告 / 光圈=光圈专题 / 仿真=模拟器专题报告
#           / 参考=FR 参考仓库数据表 / 主=主 README
A_ANCHORS = [
    ("文件头", "版本/日期 BCD、A 版权串", 0x00000, "bytes", "静/主"),
    ("文件头", "NEC CIPHERUNICORN-S 版权串（用途未验证）", 0x6352C, "str", "静/主"),
    ("RTOS 内核", "Softune REALOS/FR 版权串", 0x7E471, "str", "静/主"),
    ("中断/向量", "尾部中断/异常向量表（四版逐字节一致）", 0x7FF24, "bytes", "结构"),
    ("中断/向量", "vec 0x23 ISR（0x080D8A 附近）", 0x00D8A, "code", "仿真"),
    ("任务/调度", "Task1 入口 / 调度首命中（wai_flg(3)）", 0x0133A, "code", "仿真"),
    ("任务/调度", "默认空回调 0x081336（仅 ret）", 0x01336, "code", "仿真"),
    ("任务/调度", "Task5 set_flg(3) 站点", 0x263AC, "code", "仿真"),
    ("任务/调度", "vec 0x23 回调槽 0x3F074 → wup_tsk(5) 处理器", 0x26938, "code", "仿真"),
    ("任务/调度", "Task8 协议任务入口", 0x2CC32, "code", "仿真"),
    ("任务/调度", "0x3F15C 25×4B handler 表派发器", 0x2D112, "code", "仿真"),
    ("任务/调度", "0x3F15C handler 表填表函数", 0x2D144, "code", "仿真"),
    ("任务/调度", "UART1 RX ISR（0x080C52，0x595 bit0 门控）", 0x00C52, "code", "仿真"),
    ("A↔B IPC 协议", "0x26 命令构造器（镜头/光圈查询，tx=1 rx=8）", 0x27160, "code", "参考/静"),
    ("A↔B IPC 协议", "0xC2 命令构造器（tx=1 rx=4）", 0x27180, "code", "参考/静"),
    ("A↔B IPC 协议", "0xE7 命令构造器", 0x2719A, "code", "参考/静"),
    ("A↔B IPC 协议", "0xD6 命令构造器（tx=6）", 0x272D8, "code", "参考/静"),
    ("A↔B IPC 协议", "0xF1 命令构造器（tx=1 rx=26）", 0x279C4, "code", "参考/静"),
    ("A↔B IPC 协议", "0x40 命令构造器（tx=1 rx=7）", 0x27A74, "code", "参考/静"),
    ("A↔B IPC 协议", "0xDB 命令构造器（D600 无此命令）", 0x27B7E, "code", "参考/静"),
    ("A↔B IPC 协议", "0xDC 命令构造器（tx=1 rx=2）", 0x27BA2, "code", "参考/静"),
    ("A↔B IPC 协议", "80 项 IPC 命令表 A（stride-12）", 0x66908, "bytes", "结构"),
    ("A↔B IPC 协议", "61 项 IPC 相邻表", 0x66600, "bytes", "结构"),
    ("镜头/光圈驱动", "1.11 新增 bit6 电磁光圈开关（btsth #4）", 0x5B900, "code", "光圈/静"),
    ("镜头/光圈驱动", "镜头数据多读一字段 + ×195 乘法", 0x5BA80, "code", "光圈/静"),
    ("镜头/光圈驱动", "初始化多写常量 90", 0x5CA70, "code", "光圈/静"),
    ("镜头/光圈驱动", "写回位宽 sth→stb（光圈位置打包精度）", 0x63EEA, "code", "光圈/静"),
    ("结构表", "10 项函数指针分发表", 0x6EC1C, "bytes", "结构"),
    ("结构表", "32 项函数指针分发表", 0x66CC8, "bytes", "结构"),
    ("结构表", "58 项函数指针分发表", 0x6BCBC, "bytes", "结构"),
    ("结构表", "64 项函数指针分发表", 0x6BDC0, "bytes", "结构"),
    ("结构表", "159 项函数入口表", 0x72118, "bytes", "结构"),
]
# 注：上面几处「结构表」foff 由 a-struct-tables-cross-version.md 的 va - 0x80000 得到：
#   10项 0xEEC1C-0x80000=0x6EC1C; 32项 0xE6CC8-0x80000=0x66CC8;
#   58项 0xEBCBC-0x80000=0x6BCBC; 64项 0xEBDC0-0x80000=0x6BDC0;
#   159项 0xF2118-0x80000=0x72118; IPC表A 0xE6908-0x80000=0x66908; 相邻表 0xE6600-0x80000=0x66600;
#   尾部向量表 0xFFF24-0x80000=0x7FF24。

B_ANCHORS = [
    ("启动/初始化", "REALOS/FR 串所在启动区（0x00073D）", 0x0073D, "str", "主"),
    ("固件升级", "升级主函数（0x17AC50）", 0x13AC50, "code", "仿真"),
    ("固件升级", "根目录扫描 NCSETUP/D300FIRMWARE（0x17A60E）", 0x13A60E, "code", "仿真"),
    ("固件升级", "整包读（0x17AE04）", 0x13AE04, "code", "仿真"),
    ("固件升级", "升级校验（签名/大小/版本，0x17B52E）", 0x13B52E, "code", "仿真"),
    ("固件升级", "CRC-16 例程（0x125A42）", 0x0E5A42, "code", "仿真"),
    ("固件升级", "菜单升级入口（0x21C1F6）", 0x1DC1F6, "code", "仿真"),
    ("固件升级", "签名块 D300FirmwareSignature（0x1C2C38）", 0x182C38, "str", "主/静"),
    ("固件升级", "版本串 Ver.1.11 ...（0x1C2C50）", 0x182C50, "str", "主/静"),
    ("文件系统(FAT)", "FAT 挂载链（0x1B2C1E → ldi:32 #0x1B1570）", 0x172C1E, "code", "仿真/静"),
    ("文件系统(FAT)", "FAT 分发器（0x1B1570）", 0x171570, "code", "仿真"),
    ("文件系统(FAT)", "FAT12 处理（0x1AFD48）", 0x16FD48, "code", "仿真"),
    ("PTP/USB", "标准 PTP 命令表 19 条（0x1CA028）", 0x18A028, "bytes", "结构/静"),
    ("PTP/USB", "厂商 PTP 命令表 21 条（0x1C9F78）", 0x189F78, "bytes", "结构/静"),
    ("PTP/USB", "4 条子表 0x9801..0x9805（0x1C9F50）", 0x189F50, "bytes", "结构"),
    ("PTP/USB", "PTP 事件表 19 条（0x1CA42C）", 0x18A42C, "bytes", "结构"),
    ("PTP/USB", "PTP 属性表 64 条（0x1CA570）", 0x18A570, "bytes", "结构"),
    ("PTP/USB", "静态死表 16 条（0x1CADB0）", 0x18ADB0, "bytes", "结构/静"),
    ("PTP/USB", "0x100C 命令 handler（0x167EC0）", 0x127EC0, "code", "仿真"),
    ("PTP/USB", "GP 收帧链首（0x1641C4）", 0x1241C4, "code", "仿真/静"),
    ("UI/显示", "UI 显示描述符表 70 槽（0x1BC020）", 0x17C020, "bytes", "结构/静"),
    ("UI/显示", "档位标签表 24 条 Hi/Lo（0x1C6058）", 0x186058, "bytes", "结构/静"),
    ("UI/显示", "档位标签查表函数（0x1F2760 → ldi:32 #0x1C6058）", 0x1B2760, "code", "结构/静"),
    ("UI/显示", "调用查表的 UI 函数（0x1F1B8E）", 0x1B1B8E, "code", "结构/静"),
    ("UI/显示", "UI 绘制入口（0x1FB206）", 0x1BB206, "code", "仿真"),
    ("UI/显示", "屏 261 回调（0x248D66）", 0x208D66, "code", "仿真"),
    ("UI/显示", "显示对象 0x9F5A0D00 写者区 / \"Lo \"\"Hi \"串（0x1C5C14）", 0x185C14, "str", "结构/静"),
    ("按键/输入", "按键码表 ROM（0x26F56C）", 0x22F56C, "bytes", "仿真/静"),
    ("按键/输入", "按键处理（访问 0x70000008 EXPEED，0x137BE2）", 0x0F7BE2, "code", "仿真/静"),
    ("按键/输入", "A0284 bit7 置位（按键 T19 门控，0x1961E8）", 0x1561E8, "code", "仿真/静"),
    ("任务/调度", "任务 7 派发器（0x17525A）", 0x13525A, "code", "仿真"),
    ("任务/调度", "记录链入口（0x198B88）", 0x158B88, "code", "仿真/静"),
    ("任务/调度", "任务 21 启动链（0x15C880 / 0x15C89A）", 0x11C89A, "code", "仿真"),
    ("任务/调度", "任务 24 上台门（0x19AEBE）", 0x15AEBE, "code", "仿真"),
    ("多语言文本", "15 语言包起点（语言选择菜单 @0x346330）", 0x306330, "bytes", "主"),
    ("资源/数据", "高熵压缩数据块（字库/图形，约 0x4D0000 起）", 0x4D0000, "bytes", "主"),
]

def verify(data, foff, kind):
    if not (0 <= foff < len(data) - 2):
        return "OUT_OF_RANGE"
    if kind == "code":
        try:
            t, sz = fr_dis.line(data, foff, 0)  # base 只影响显示，不影响解码
            # 取助记符 + 操作数
            parts = t.strip().split()
            return " ".join(parts[2:]) if len(parts) > 2 else t.strip()
        except Exception as e:
            return "解码失败:%s" % e
    if kind == "bytes":
        return data[foff:foff + 12].hex(" ")
    if kind == "str":
        seg = data[foff:foff + 60].split(b"\x00")[0]
        try:
            return repr(seg.decode("ascii"))
        except Exception:
            return seg[:24].hex(" ")
    return "?"

def render_table(anchors, data, base):
    lines = ["| 模块 | 功能 | 文件偏移 foff | 虚拟地址 va | 静态复核（首条指令/首 12 字节） | 证据 |",
             "|---|---|---|---|---|---|"]
    for mod, func, foff, kind, ev in anchors:
        va = foff + base
        v = verify(data, foff, kind)
        v = v.replace("|", "\\|")
        lines.append("| %s | %s | `0x%X` | `0x%X` | `%s` | %s |" % (mod, func, foff, va, v, ev))
    return "\n".join(lines)

def main():
    out = []
    P = out.append
    P("# D300 A / B 固件「代码位置 ↔ 功能」映射")
    P("")
    P("> 由 `analysis/tools/code_function_map.py` 汇总已有分析并经静态复核生成（纯本机 Python，不用 WSL/QEMU）。")
    P("> 每条锚点的「静态复核」列由本次脚本对 `v1.11` 镜像反汇编首条指令或读取特征字节得到，可作为地址正确性的 determinstic 证据。")
    P("")
    P("## 0. 口径与读法")
    P("")
    P("固件以 A / B 两个独立明文镜像发布。下表统一以**文件偏移 `foff`** 为主键（唯一无歧义），并给出虚拟地址 `va`：")
    P("")
    P("| 镜像 | 角色 | 大小 | 虚拟地址口径 | 代码指针合法域 |")
    P("|---|---|---|---|---|")
    P("| A (`A3000111.bin`) | IO 协处理器：测光 / 对焦 / 按键 / 镜头通信 / 光圈驱动 | `0x80002`（512 KiB） | `va = foff + 0x80000` | `0x80000–0xE8000` |")
    P("| B (`B3000111.bin`) | 主控：UI / 图像处理 / PTP / FAT / 多语言文本 / 固件升级 | `0x700000`（7 MiB） | `va = foff + 0x40000` | `0x40000–0x770000` |")
    P("")
    P("**两套 A 口径的来历（务必区分）**：")
    P("- 模拟器报告、`a-struct-tables-cross-version.md`、`Nikon-DSLR-AF-P-Fujitsu-FR/data/d300a_funcs.txt` 及 `d300a_command_table.tsv` 均用 `va = foff + 0x80000`。已用 `0x0A7160 → foff 0x27160` 反汇编出 `ldi:20 #0x4561D, r0`（`0x26` 命令构造器）核实。")
    P("- `aperture-drive-analysis.md` 的 `FUN_0009c9ce` 等编号沿用旧 Ghidra `0x40000` 基址（`foff = FUN - 0x40000`）；但文中 4 处改动偏移 `0x05B900 / 0x05BA80 / 0x05CA70 / 0x063EEA` 本身是**文件偏移**，与 va 口径无关。")
    P("- 主 `README.md` §4.1 的 `0x182C37 / 0x182C50` 是**文件偏移**，对应 B 虚拟地址 `0x1C2C37 / 0x1C2C50`（+0x40000）。")
    P("")
    P("**证据分级**：`静`=本次脚本静态复核；`结构`=结构表跨版本比对；`光圈`=光圈驱动专题；`仿真`=D300-emulator-analysis 133 篇专题报告（QEMU/FR 仿真交叉验证）；`参考`=FR 参考仓库数据表；`主`=主 README 熵/字符串分析。")
    P("")
    P("## 1. 总体分区（按文件偏移）")
    P("")
    P("### A 固件（512 KiB）")
    P("")
    P("| foff 范围 | 大小 | 熵/性质 | 主要功能 |")
    P("|---|---|---|---|")
    P("| `0x00000–0x00040` | 64 B | 头部 | 版本/日期 BCD、`D300 Firmware A Copyright Nikon Corp.` |")
    P("| `0x00040–0x60000` | ≈384 KiB | 6.6–6.8 机器码 | FR 程序主体：RTOS 内核、任务、A↔B IPC 协议、镜头/光圈驱动、命令构造函数群 |")
    P("| `0x60000–0x70000` | 64 KiB | 6.02 数据表 | 函数指针分发表、IPC 命令表、函数入口表（foff `0x66000–0x72118` 一带） |")
    P("| `0x70000–0x80000` | 64 KiB | 4.57 稀疏表 + 0xFF | 尾部中断/异常向量表 `0x7FF24–0x80000`，其余填充 |")
    P("| `0x80000–0x80002` | 2 B | — | CRC-16 = `0x4F36` |")
    P("")
    P("### B 固件（7 MiB）")
    P("")
    P("| foff 范围（va = foff+0x40000） | 大小 | 熵/性质 | 主要功能 |")
    P("|---|---|---|---|")
    P("| `0x000000–0x0152DC` | ≈86 KiB | 6.71 机器码 | 启动/初始化代码（含 REALOS/FR 串 @`0x00073D`） |")
    P("| `0x0152DC–0x0A0000` | ≈570 KiB | 0xFF 填充 | 地址空洞 / 分区对齐 |")
    P("| `0x0E0000–0x227E14` | ≈1.29 MiB | 6.4–6.7 机器码 | 主代码段：固件升级、FAT、PTP handler、UI 绘制、任务调度、按键、IPC 收帧 |")
    P("| `0x182C38` 附近 | — | 签名块 | `D300FirmwareSignature` / `Ver.1.11 ...`（嵌入主代码段内） |")
    P("| `0x17C000–0x18B000` | ≈44 KiB | 数据表 | PTP 6 张表、UI 显示描述符表、档位标签表（va `0x1BC020–0x1CAE3C`） |")
    P("| `0x240000–0x330000` | ≈960 KiB | 1.9–5.9 低熵表 | 图像处理/参数数据表，含多处 0x00 区 |")
    P("| `0x346330–0x470000` | ≈1.14 MiB | 4.8–5.9 | 15 套多语言 UI 文本表（尼康自定义压缩编码） |")
    P("| `0x4D0000–0x50E60F` | ≈253 KiB | 7.69–7.92 | 高熵压缩数据块（字库/图形） |")
    P("| `0x6FFFFE–0x700000` | 2 B | — | CRC-16 = `0x9F23` |")
    P("")
    P("## 2. A 固件（IO 协处理器）代码 → 功能映射")
    P("")
    P(render_table(A_ANCHORS, A, BASE_A))
    P("")
    P("> 命令构造函数群集中在 foff `0x27160–0x27BBA`（va `0x0A7160–0x0A7BBA`），每条对应一个 A↔B IPC 命令码（`d300a_command_table.tsv` 共 23 条）。Task5/Task8 与回调表位于 foff `0x26000–0x2D144`。镜头/光圈驱动代码在 foff `0x5B000–0x64000`，1.11 相对 1.10 的 4 处语义改动全部落在此区间。")
    P("")
    P("## 3. B 固件（主控）代码 → 功能映射")
    P("")
    P(render_table(B_ANCHORS, B, BASE_B))
    P("")
    P("> 主控代码高度集中在 foff `0x0E0000–0x228000`（va `0x120000–0x268000`）：升级链 `0x13AC50` 一带、FAT `0x16F000–0x173000`、PTP handler `0x126000–0x18B000`、UI 绘制与屏幕回调 `0x1BB000–0x209000`、按键门控 `0x0F7BE2 / 0x1561E8`。PTP 与 UI 结构表集中在 foff `0x17C000–0x18B000`。")
    P("")
    P("## 4. A ↔ B 协同：IPC 命令面")
    P("")
    P("- A 侧 foff `0x66908`（va `0xE6908`，80 项，stride-12：`u16 cmd + u16 flags + u24 p1 + u24 p2`）是 A↔B IPC 命令表；B 侧 PTP 命令面是 foff `0x18A028` 一带的 6 张表（va `0x1CA028` 等），两者用途不同。A↔B 双 CPU 通信经 UART3 / CTR5C Socket，命令码集合 59/70 一致、11 项差异（见模拟器报告 `d300_ab_ipc_static_audit.md`）。")
    P("- A 侧 `0x26 / 0xC2 / 0xD3 / 0xE7 ...` 命令由 foff `0x27160` 起的构造函数群装配（tx/rx 长度见 `d300a_command_table.tsv`），Task8（foff `0x2CC32`）负责协议收发，`0x3F15C` handler 表（填表函数 foff `0x2D144`）做回调派发。")
    P("- 光圈驱动由 A 侧主导（bit6 电磁光圈开关 foff `0x5B900`），B 侧只负责 UI 文案与 PTP 命令透传；1.11 的 4 处语义改动全在 A，B 的 15 语言文案一字未改。")
    P("")
    P("## 5. 证据边界（未证实项）")
    P("")
    P("- 绝大多数函数无符号名，上表按**已验证的功能归属**组织，不代表对整段机器码的逐函数语义还原；799 个 A 函数边界见 `Nikon-DSLR-AF-P-Fujitsu-FR/data/d300a_funcs.txt`（仅边界，无功能名）。")
    P("- 光圈驱动 4 处改动可精确到偏移与指令，但 bit6 的官方命名、常量 90 / 乘数 195 的单位、镜头数据字段偏移 6/15/21 的官方字段名仍未证实（见 `aperture-drive-analysis.md` 结论边界）。")
    P("- B 侧 0x240000–0x330000 低熵区与 0x4D0000 高熵块只按熵和字符串特征定性为「参数表」「字库/图形」，未逐项解码。")
    P("- 模拟器专题报告中的地址均为运行时虚拟地址，已换算为文件偏移并复核首条指令；个别报告中的 `0x182C37` 一类数值系文件偏移误标为 va，本表已按 `va = foff + 0x40000` 更正。")
    P("")
    P("## 6. 复现方法")
    P("")
    P("```bash")
    P("cd D300-firmware-analysis")
    P("python analysis/tools/code_function_map.py --md analysis/code-function-map.md")
    P("```")
    P("")
    P("依赖 `D300-emulator-analysis/emu/fr_dis.py`（CGEN FR 解码器）与 `firmware-archive/v1.11/` 下两个镜像；脚本对每条锚点反汇编首条指令 / 取特征字节，重复运行结果确定。")
    P("")

    text = "\n".join(out)
    md = sys.argv[sys.argv.index("--md") + 1] if "--md" in sys.argv else None
    if md:
        with open(md, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print("已写出", md, "(%d 行)" % len(out))
    else:
        print(text)

if __name__ == "__main__":
    main()
