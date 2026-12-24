# 尼康 D300 官方固件解析（Nikon D300 Firmware Analysis）

尼康 **D300**（2007 年发布）官方固件的逆向解析。固件以 A / B 两个独立镜像发布，均为**明文**——与后续 D300S 的加密固件形成鲜明对比。

- **A 固件**（`A3000111.bin`，约 512 KB）：IO 协处理器，负责测光 / 对焦 / 按键等。
- **B 固件**（`B3000111.bin`，约 7 MB）：主控，负责 UI、图像处理与多语言文本。

## 仓库结构

| 路径 | 说明 |
|---|---|
| `README.md` | 固件逆向分析报告（本文） |
| `firmware-archive/` | D300 各版本固件存档、版本谱系与升级内容，详见该目录 README |
| `analysis/` | 固件深度分析：字节级 + FR 指令级跨版本差异、A/B 结构表跨版本比对、A/B 代码-功能映射、光圈驱动专题（原 D300-electromagnetic-aperture-analysis），含复现脚本，详见该目录 README |
| `D300_NT(Sc)04.pdf` | 官方说明书（简体中文，452 页，供交叉印证固件发现） |

固件镜像均已归入 `firmware-archive/v1.11/`，即本文分析所用的 A/B 固件。

## 固件版本谱系

| 版本 | 日期 | 要点 |
|---|---|---|
| 1.11 | 2013-05-21 | 末版，新增 AF-S 800mm f/5.6E 镜头支持 |
| 1.10 | 2008-10-30 | 大版本，21 项功能改进与修复 |
| 1.03 | 2008-07-02 | 修复电池指示灯误闪 |
| 1.02 | 2008-02-18 | 修复慢速快门垂直条纹 |
| 1.01 / 1.00 | 2007 | 早期版本，固件未收录 |

各版本升级内容与下载来源见 `firmware-archive/README.md`。

## 处理器平台（固件解析结论）

> 本节只列**从 D300 A/B 两份固件镜像本体直接得出的结论**（指令解码 + 内嵌字符串）。
> 芯片具体型号（如 MB91360）、外部总线 / XIP、以及 EXPEED 图像 ASIC 等整机硬件属于固件之外的推断，
> 本仓库不分析其固件、不下结论。

- **架构（固件实证）**：Fujitsu **FR 系列 32 位 RISC，大端**，16/32 位混合指令；
  RTOS = Softune **REALOS/FR**（micro-ITRON）。依据：A 固件 `0x7E471`、B 固件 `0x00073D`
  内嵌的 `Softune REALOS/FR ... based on micro-ITRON ... FUJITSU LIMITED` 版权串，以及 FR 指令解码结果。
- **双镜像分工（固件实证）**：A / B 均为 FR 架构、各自独立运行 REALOS/FR；
  A（512 KiB，IO 协处理器）负责测光 / 对焦 / 按键 / 镜头与光圈驱动，
  B（7 MiB，主控）负责 UI、图像处理、PTP、FAT 与多语言文本（详见 [`analysis/code-function-map.md`](analysis/code-function-map.md)）。

## 固件 bin 文件分析报告

分析对象：`firmware-archive/v1.11/A3000111.bin` 与 `B3000111.bin`（来自 F-D300-V111W.exe） · 分析方式：静态二进制分析（熵扫描 / 字符串提取 / 校验和验证）

### 一、总体结论

这是 D300 Ver.1.11 固件升级包解包后的两个主体镜像。尼康把固件拆成两块独立烧写的映像：

- **Firmware A**（512 KiB）——**IO 协处理器**的程序代码映像，含 FR 机器码、RTOS 内核、A↔B IPC 协议、镜头/光圈驱动与命令构造函数群，另有一段 NEC CIPHERUNICORN-S 版权串（用途未验证，见 3.4）。
- **Firmware B**（7 MiB）——**主控**的程序代码 + 资源数据映像，含启动/升级、FAT、PTP、UI 绘制等主代码段，以及多语言 UI 文本表、图像处理参数表、ICC 色彩配置、DPOF/PictBridge 打印脚本、GPS 与 WT-4 字符串，以及一块高熵压缩数据。

> 注：以上 A/B 角色分工是后续经指令级 / 结构表 / 仿真交叉验证后的结论（见 [`analysis/code-function-map.md`](analysis/code-function-map.md)）；
> 早期仅凭熵与字符串曾把 A 粗略称为「主控程序」、B 称为「资源/数据」，已按实测更正。

两个文件**均未加密**，尾部各带 2 字节 CRC-16 且校验值完全匹配，说明文件完整未被篡改。

### 二、校验和机制（已验证）

末 2 字节为 CRC-16 值，算法 **CRC-16/CCITT-FALSE**（poly `0x1021`，init `0x0000`，非反射，无输出异或），大端存放，覆盖除末 2 字节外的全部数据。Python 验证：`binascii.crc_hqx(data[:-2], 0)`

| 文件 | 文件长度 | 参与校验长度 | 存储值 | 计算值 | 结果 |
| --- | --- | --- | --- | --- | --- |
| `A3000111.bin` | `0x80002` | `0x80000` | `4F 36` | `4F 36` | ✔ 通过 |
| `B3000111.bin` | `0x700000` | `0x6FFFFE` | `9F 23` | `9F 23` | ✔ 通过 |

### 三、A3000111.bin（Firmware A）解析

#### 3.1 文件头（0x00 – 0x3F）

```
00000000  01 11 00 00 13 04 19 13  44 33 30 30 20 46 69 72  |........D300 Fir|
00000010  6d 77 61 72 65 20 41 20  43 6f 70 79 72 69 67 68  |mware A Copyrigh|
00000020  74 20 4e 69 6b 6f 6e 20  43 6f 72 70 2e 00 06 0f  |t Nikon Corp....|
00000030  00 00 00 00 00 00 00 00  00 00 00 00 00 00 17 00  |................|
```

| 偏移 | 含义 |
| --- | --- |
| `0x00` | `01 11`，BCD 版本号 → Ver. 1.11 |
| `0x04` | `13 04 19 13`，BCD 构建日期 → 2013/04/19 |
| `0x08` | `D300 Firmware A Copyright Nikon Corp.` 标识串（0x2C 处 NUL 结束） |
| `0x3E` | `17 00`，小端 0x0017 (23)，疑为头部长度/条目数 |

#### 3.2 区域布局

| 偏移范围 | 大小 | 香农熵 | 性质 |
| --- | --- | --- | --- |
| `0x00000 – 0x00040` | 64 B | — | 文件头 |
| `0x00040 – 0x60000` | ≈384 KiB | 6.63 – 6.78 | FR 机器码主体（程序） |
| `0x60000 – 0x70000` | 64 KiB | 6.02 | 数据表，约 26% 为 0x00 |
| `0x70000 – 0x80000` | 64 KiB | 4.57 | 稀疏数据表 + 41% 0xFF 填充 |
| `0x80000 – 0x80002` | 2 B | 1.00 | CRC-16 = 0x4F36 |

符合「代码段 + 数据段 + 对齐填充」的典型嵌入式映像布局。

#### 3.3 关键内嵌字符串

| 偏移 | 内容 |
| --- | --- |
| `0x000008` | `D300 Firmware A Copyright Nikon Corp.` |
| `0x06352C` | `CIPHERUNICORN-S COPYRIGHT (C) NEC CORPORATION 2006`（见 3.4） |
| `0x07E471` | `Softune REALOS/FR ... based on micro-ITRON ... FUJITSU LIMITED 1994-1999` |

#### 3.4 关于 CIPHERUNICORN-S（结论已更正）

早期曾据此推断它是「尼康后期机型的固件加密/签名校验例程」，**该结论已推翻**。把同系列已解出的 A 固件全部扫描一遍后，该串与发布包是否加密完全不相关：

| 机型 | 年份 | A 固件含该串 | 发布包 |
| --- | --- | --- | --- |
| D40 / D300 / D90 | 2006–2008 | 有 | 明文 |
| D3 / D700 | 2007–2008 | 无 | 明文 |
| D300S / D3S | 2009 | 有 / 无 | 加密 |

带该串的机器全是明文；加密的 D3S 反而没有该串。因此：

- ❌ 不是尼康的固件加密体系，A 固件里也不存在解密例程；
- ✅ 能确认的只有：这台机器链接了 NEC 的商用分组密码库，用途**未验证**，本仓库不下结论。

作为对照，D300S 的加密实为逐字节异或的三层密钥流（周期 2²⁴，见第五节），与 128 bit 分组密码结构不符。

### 四、B3000111.bin（Firmware B）解析

#### 4.1 签名块

B 文件没有 ASCII 明文头，0x00 处直接是机器码；版本信息以签名块形式放在映像中部：

- 签名串 `D300FirmwareSignature` @ `0x182C37`
- 版本串 `Ver.1.11  D300 2013/04/11 for mass production` @ `0x182C50`

#### 4.2 区域布局（64 KiB 分块熵值）

| 偏移范围 | 大小 | 熵 | 内容 |
| --- | --- | --- | --- |
| `0x000000 – 0x0152DC` | ≈86 KiB | 6.71 | 启动/初始化代码（含 REALOS/FR 串 @0x00073D） |
| `0x0152DC – 0x0AFBF0` | 618 KiB | 0 | 全 0xFF 填充（地址空洞/分区对齐） |
| `0x00E0000 – 0x0227E14` | ≈1.29 MiB | 6.4 – 6.7 | 主代码段 + 图像处理参数表 |
| `0x0240000 – 0x0330000` | ≈960 KiB | 1.9 – 5.9 | 低熵数据表，含多处 0x00 区 |
| `0x0346330 – 0x0470000` | ≈1.14 MiB | 4.8 – 5.9 | 多语言 UI 文本表 |
| `0x04D0000 – 0x050E60F` | ≈253 KiB | 7.69 – 7.92 | 高熵压缩数据块（字库/图形） |
| `0x06FFFFE – 0x0700000` | 2 B | — | CRC-16 = 0x9F23 |

#### 4.3 多语言 UI 文本表

文本区起点附近是「语言选择菜单」的原生语言名列表，共出现 **15 次**（15 个语言包各存一份），已确认德 / 英 / 西 / 芬 / 法 / 意 / 荷 / 波 / 葡 / 俄 / 瑞典及 CJK 多块（起始 @`0x346330`）。

UI 文本并非 ASCII/UTF-8，而是尼康自定义压缩编码：常用 ASCII 占 1 字节；带重音拉丁字母及西里尔、CJK 用双字节转义（如 `a4 00` = ñ、`9c 00` = ç），`0F 07` 等为特殊符号。故直接 `strings` 只能看到拼接的碎片。

#### 4.4 资源与功能性字符串（抽样）

| 类别 | 样例 |
| --- | --- |
| 机型 | `NIKON D300`、`NIKON CORPORATION` |
| 白平衡 | `DAYLIGHT / SHADE / CLOUDY / INCANDESCENT / FLASH / SUNNY` |
| 优化校准 | `PICTURE CNTRL / SHARPENING / CONTRAST / BRIGHTNESS / SATURATION` |
| 润饰菜单 | `IMAGE OVERLAY / D-LIGHTING / SMALL PICTURE / SEPIA / RED-EYE` |
| 兼容机型 | `D40X / D40 / D80 / D200 / D100 / D3 / D2Hs / D2X / D300` |
| ICC 色彩 | `Nikon Adobe RGB 4.0.0.3000` |
| 打印 | DPOF `GEN CRT="NIKON D300"`、PictBridge `HDISCVRY.DPS / getCapability` |
| 无线 (WT-4) | `SSID / WEP / WPA2-PSK / TKIP / AES / FTP / PASV` |
| 文件系统 | `A:\DCIM\100ND300\ · DSC_1234 · NCSETUP1.BIN` |
| 第三方库 | `FotoNation RedEye Library v2.10.0.0` |

### 五、与 D300S 加密包的对比

[D300S 仓库](https://github.com/Pinksert/D300S-firmware-analysis) 的 `D300S102.bin` 揭示了打包方式的演进：

| 项目 | D300 (V1.11) | D300S (V1.02) |
| --- | --- | --- |
| 文件数 | 2 个（A + B 分开发布） | 1 个（容器内封 A + B） |
| 净固件体积 | `0x780002`（A+B） | 同为 `0x780002` |
| 整包大小 | — | `0x780082`，多出 128 B 容器头尾 |
| 内容 | 明文 | 密文，逐字节异或三层密钥流 |
| CRC | 通过 | 解密后两名成员各自校验通过 |

容器解出后的明文布局：标识头（首字节 `91 87`）→ 成员数 2 → 首个成员偏移 `0x70` → 2×32 字节目录项 → `a810_010200.bin` / `b810_102_.bin` → 16 B 包尾；`32+4+4+8+64+16 = 128`，正好是多出的那 128 字节。

关于「包是被谁锁上的」：早先「A 固件携带的 CIPHERUNICORN-S 即加密体系」的结论**已撤回**（见 3.4）。此外，解出的两份固件本身有 **86%（A）/ 73%（B）的字节不同**，是重写过的机器，不只是换了个盒子。

### 六、平台信息汇总

| 项目 | 结论 |
| --- | --- |
| 处理器 | Fujitsu FR 系列（32 位 RISC，大端，16/32 位混合指令） |
| 操作系统 | Softune REALOS/FR（micro-ITRON） |
| 开发工具链 | Fujitsu Softune |
| 第三方组件 | FotoNation RedEye Library v2.10.0.0；NEC CIPHERUNICORN-S（仅版权串，用途未验证） |
| 校验算法 | CRC-16/CCITT-FALSE（poly 0x1021，init 0x0000，末 2 字节大端存放） |
| 填充字节 | 未使用区为 0xFF（Flash 擦除态），少量 0x00 |
| 功能覆盖 | 多语言 UI、优化校准、白平衡、闪光/CLS、LiveView、多重曝光、间隔拍摄、GPS、WT-4 无线/FTP、PictBridge/DPOF |

### 七、附：可复现的分析方法

```python
import binascii
d = open('firmware-archive/v1.11/A3000111.bin', 'rb').read()
print(hex(binascii.crc_hqx(d[:-2], 0)), d[-2:].hex())   # 0x4f36  '4f36'
# 分块香农熵 → 定位代码段/数据表/填充区/压缩包
# 连续相同字节 runs → 定位 0xFF 空洞
# 正则 [\x20-\x7e]{5,} 提取 ASCII 串；带重音与 CJK 为双字节转义
```

## 相关仓库

- D300S 加密固件解析：<https://github.com/Pinksert/D300S-firmware-analysis>
- D300 1.10 / 1.11 指令级比对（光圈驱动 · 电磁光圈）：已合入本仓库 [`analysis/aperture-drive-analysis.md`](analysis/aperture-drive-analysis.md)；原仓库 <https://github.com/Pinksert/D300-electromagnetic-aperture-analysis> 作为历史来源保留

## 免责声明

本仓库内容仅供学习与研究使用。固件版权归尼康（Nikon）所有，请勿用于任何商业或侵权行为。
