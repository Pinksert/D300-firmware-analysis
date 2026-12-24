# D300 固件差异分析（跨版本）

本目录收录对 `firmware-archive/` 中 7 个固件镜像（4 个 A 固件 + 3 个 B 固件）的跨版本差异分析，分两个层次：

| 文件 | 层次 | 内容 |
|---|---|---|
| `firmware-diff-analysis.md` | 字节级 | CRC 校验、头部字段、逐字节 diff、字符串偏移、对齐后真实差异 |
| `fr-asm-analysis.md` | 指令级 | Fujitsu FR 反汇编、函数级指令比对，定位到具体函数与指令 |
| `func-diff-report.txt` | 原始证据 | A 固件 799 个函数逐函数比对的完整结果 |
| `aperture-drive-analysis.md` | 指令级（1.10→1.11 专题） | 光圈驱动 / 电磁光圈：1.11 相对 1.10 的 4 处语义改动与机械/电磁光圈分流开关（已合并原专栏文案的推理与踩坑记录） |
| `struct-tables-cross-version.md` | 结构表级（B 固件三版） | PTP 6 张功能表 + UI 显示描述符表 + 档位标签表 + stride-8 结构扫描，跨版本语义比对 |
| `a-struct-tables-cross-version.md` | 结构表级（A 固件四版） | 4 张 stride-4 函数指针分发表 + 159 项函数入口表 + 80 项 IPC 命令表 + 尾部向量表，跨版本平移与指令序列比对 |
| `code-function-map.md` | 代码-功能映射（A / B） | 汇总各来源已验证的「代码地址 ↔ 功能」锚点，统一 A/B 地址口径并逐条静态复核，附总体分区与证据分级 |
| `dpof-print-params.md` | 功能归属（B 固件专题） | 坐实 1.10 新增的 24 条 Hi/Lo 档位标签表归属 DPOF/PictBridge 打印脚本：字符串字典、查表函数 `0x1F2760`、参数解析器 `0x1F1B8E` 与字符串→内部码映射 |
| `processor-architecture.md` | 架构判定（A / B） | 从固件本体实证 A/B 处理器架构：可确定为 Fujitsu FR 系列 + REALOS/FR，具体子系列/型号无证据不可判定；含版权串、指令集画像、内存映射四类证据 |
| `tools/*.py` | 复现脚本 | 上述分析所用的 Python 脚本（含 `b_struct_tables.py`、`a_struct_tables.py`、`code_function_map.py`、`dpof_print_params.py`、`processor_architecture.py`） |

## 核心结论速览

- **1.11 是最小改动版**：A 固件 799 个函数中仅 `FUN_0009c9ce` 一个实质改动（新增 0x10 字节判定、0x005A 半字写入、寄存器扩展），对应官方「新增 800mm f/5.6E 镜头支持」。B 固件文本区整体平移 −52 字节，对齐后真实差异仅 3.1%。
- **1.03 → 1.10 是真正的大版本**：A 固件约 80% 代码重写，B 固件大规模重排、UI 文本净增约 954 条，对应 21 项功能改进。
- **字节 diff 会虚高**：A 固件版本演进是「重编译 + 地址重定位」模式，大量 RAM 地址（0x3Fxxx EEPROM 区）随版本递增，须按平移量对齐或做函数级语义比对才能看清真实改动。
- **1.11 的 4 处语义改动全部落在 A 固件的镜头 / 光圈驱动代码**（见 `aperture-drive-analysis.md`）：新增「电磁光圈」状态位（bit 6）跳过机械光圈流程、镜头数据多读一个字段并新增 ×195 乘法、初始化多写常量 90、写回位宽 `sth`→`stb`；光圈行程常量 `7812 / 17578 / 17969` 未变，B 固件 15 种语言文案未改。
- **结构表面在三版之间基本冻结**（见 `struct-tables-cross-version.md`）：6 张 PTP 表共 143 条命令码三版完全一致；handler 指令有实质改动的只有 1.03→1.10 的 5 条与 1.10→1.11 的 4 条；UI 显示描述符表 1.10→1.11 零语义变化、1.03→1.10 仅 9 槽（含 4 个值/方式改动、5 个 handler 重写）。
- **A 固件结构表跨四版同样高度稳定**（见 `a-struct-tables-cross-version.md`）：4 张 stride-4 函数指针分发表、159 项函数入口表、80 项 IPC 命令表均可唯一结构扫描定位，尾部向量表四版逐字节一致；1.10→1.11 的 4 张分发表指针逐条完全相同，159 项函数入口表仅中段 55 条 `+74`（纯地址重定位，指令序列零实质改动），IPC 表仅 3 槽 RAM 指针各 `+4`；改动集中在 1.03→1.10 大版本。
- **1.10 新增的 24 条 Hi/Lo 档位标签表归属已坐实**（见 `dpof-print-params.md`）：`Hi 3`–`Hi 0.3`、`Lo 3`–`Lo 0.3`（编号 `0x8391`–`0x83A8`，1.03 没有，1.11 原样保留）并非孤立数据，而是 B 固件 DPOF / PictBridge 打印脚本「拍摄参数字符串 → u16 内部码」解析器的一环——由 `0x1F2760`（B1.10 `0x1F27DA`）查表、`0x1F1B8E` 调用，与 `MATRIX`/`MANUAL` 等同属 `0x81xx`–`0x84xx` 参数码区间。
- 7 个镜像 CRC-16/CCITT-FALSE 全部校验通过。

## 复现方法

脚本位于 `tools/`，分两类：

### 纯字节分析（`analyze_*.py`，4 个）

只依赖本仓库的 `firmware-archive/`，无需外部库，直接运行即可：

```bash
python tools/analyze_fw_diffs.py    # 逐字节 diff、头部解析
python tools/analyze_fw_deep.py     # 字符串规范化对比
python tools/analyze_offset.py      # 字符串偏移统计
python tools/analyze_aligned.py     # 按平移量对齐后重算差异
```

固件目录默认从脚本位置推导（仓库根的 `firmware-archive/`）；也可用环境变量 `D300_FW_DIR` 指定。

### FR 指令级分析（`fr_*.py`，5 个）

依赖两个同作者的外部仓库（因解码器/函数表体积较大，未纳入本仓库）：

- `Pinksert/D300-emulator-analysis` → `emu/fr_dis.py` + `emu/fr_emu.py` 的 CGEN（GNU binutils fr30.cpu）解码表，经 frbox 仿真器 22/22 PASS 验证。
- `Pinksert/Nikon-DSLR-AF-P-Fujitsu-FR` → `data/d300a_funcs.txt`（799 个函数，Ghidra 基址 0x40000）。

按如下布局放置后运行（或用环境变量 `D300_WORKSPACE` 指向工作区根）：

```
<workspace>/
├── D300-firmware-analysis/          # 本仓库
├── D300-emulator-analysis/          # 提供 emu/fr_dis.py
└── Nikon-DSLR-AF-P-Fujitsu-FR/      # 提供 data/d300a_funcs.txt
```

```bash
python tools/fr_asm_diff.py      # 导出 7 份完整反汇编清单到 <workspace>/fr_tools/out/
python tools/fr_asm_fast.py      # k-mer 锚点快速比对
python tools/fr_asm_shift.py     # 精确平移对齐
python tools/fr_func_diff.py     # 函数级指令比对（核心结果）
python tools/fr_disasm.py        # MAME frdasm.cpp 的 Python 移植（备用解码器，自包含）
```

注：完整反汇编清单共约 237 万行 / 99 MB，未纳入本仓库，可用 `fr_asm_diff.py` 重新生成。

### 结构表级比对（`b_struct_tables.py`、`a_struct_tables.py`，2 个）

同样依赖 `D300-emulator-analysis/emu/fr_dis.py` 解码器（用于目标函数指令序列相似度）；加 `--md FILE` 可另存 Markdown 报告：

```bash
python tools/b_struct_tables.py --md struct-tables-cross-version.md   # B 固件三版
python tools/a_struct_tables.py --md a-struct-tables-cross-version.md # A 固件四版
python tools/code_function_map.py --md code-function-map.md           # A/B 代码-功能映射
python tools/dpof_print_params.py --md dpof-print-params.md           # DPOF 打印参数解析链
python tools/processor_architecture.py --md processor-architecture.md # A/B 处理器架构判定
```
