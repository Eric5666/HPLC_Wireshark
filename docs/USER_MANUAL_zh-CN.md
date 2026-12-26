# BPLC STA Monitor 使用说明书

适用版本：`v1.3.0`  
适用平台：Windows

## 1. 工具简介

BPLC STA Monitor 是 BPLC/HRF（HPLC）协议 STA 报文监控上位机。它用于：

- 从调试串口实时捕获固件输出的 `0x3C ... 0x3E` 封装帧。
- 回放 `.bin` 原始帧文件或裸 hex 文本文件。
- 按 BEACON、SOF、ACK、COORD、SEARCH、SWITCH 等帧类型展示报文列表。
- 解析 FCH、MPDU、PB、MSDU、MMe、APP 等协议字段。
- 将协议字段与十六进制原始字节联动高亮，便于定位字段来源。
- 将捕获结果导出为可再次回放的 `.bin` 文件或裸 hex 文本。
- 统计帧类型、丢帧数量和已重组 MSDU 数量。
- 支持国网 GW_2022 与南网 NW_2021 双协议解析，运行时可随时切换协议。
- 独立 TOPO 拓扑窗口：按 NID 绘制 CCO/STA 拓扑、路由变更记录、TEI→MAC 映射表。
- 支持拖放导入 `.bin` 或裸 hex 文件。
- 支持导出 CSV 表格（含本地编码，Excel 可直接打开）。
- 崩溃时自动生成 minidump 转储（`*.dmp`），可配置上报 Sentry。
- MCP 服务接入 AI agent：独立小工具只读解析抓包，见第 13 章。

### 1.1 南网新协议（NW_2026/SPLC）帧解析策略

上位机对南网双模帧（BPLC 2021 / SPLC 2026）按帧类型采用如下解析策略：

1. **SOF 帧**：按 FCH 标准版本号（表16，byte12 高 4bit）区分——`1`=BPLC 走旧协议（NW_2021）解析，`2`=SPLC 走新协议（NW_2026）解析（新旧 PB/TMI 布局差异大，须按版本分派）。
2. **信标 / ACK / COORD 帧**：不判断版本号，默认按新协议（SPLC）解析——SPLC 相对 BPLC 为"保留位启用"补充（信标 表119→表18、ACK 表7→表30、COORD 表15→表41 均为保留位启用，新旧字段无冲突），新解析器兼容旧帧。
3. **自动回退**：非 SOF 帧若新协议解析失败（结构不完整/载荷不足等），自动回退到旧协议（BPLC/NW_2021）解析。
4. **国网差异**：国网侧对非 1.0 版本号的帧按 GW_2026（HDC 2.0）布局尝试解析。

## 2. 安装与启动

### 2.1 使用安装包

安装包位于 `dist/`，文件名类似：

```text
BPLC_STA_Monitor_Setup_v1.3.0.exe
```

安装特点：

- 当前用户安装，默认目录为：

```text
%LOCALAPPDATA%\Programs\BPLC_STA_Monitor
```

- 不需要管理员权限，不触发 UAC。
- 自动创建桌面快捷方式和开始菜单项。
- 升级安装会先关闭正在运行的程序，并覆盖旧程序文件。
- 升级时保留已有 `config.ini`；卸载时会删除安装目录，请先备份需要保留的配置或导出数据。

### 2.2 直接运行便携版

如果 `release/` 或安装目录中已经包含 Qt 运行库 DLL，可直接运行：

```text
BPLC_STA_Monitor.exe
```

程序配置文件和导出文件默认位于程序目录或用户选择的位置。

### 2.3 Linux（压缩包 / AppImage）

发布页提供两种 x86_64 Linux 包，任选其一：

- 压缩包 `BPLC_STA_Monitor_v<版本>_linux_x86_64.tar.gz`，解压即用：

```bash
tar -xzf BPLC_STA_Monitor_v<版本>_linux_x86_64.tar.gz
cd usr/bin
./run.sh
```

  请经 `run.sh` 启动（它设置库路径与 Qt 插件路径），不要直接运行 `BPLC_STA_Monitor`。配置文件、日志（`logs/`）、崩溃库（`crashpad_db/`）和市场安装的插件（`plugins/`）都在 `usr/bin/` 下。

- AppImage `BPLC_STA_Monitor_v<版本>_linux_x86_64.AppImage`，单文件：

```bash
chmod +x BPLC_STA_Monitor_v<版本>_linux_x86_64.AppImage
./BPLC_STA_Monitor_v<版本>_linux_x86_64.AppImage
```

  没有 FUSE 的环境（容器、部分精简系统）加 `--appimage-extract-and-run` 参数运行。镜像挂载点只读，配置文件改放用户配置目录 `~/.config/ZbMonitor/BPLC_STA_Monitor/config.ini`；日志（`logs/`）、崩溃库（`crashpad_db/`）和市场安装的插件（`plugins/`）改放用户数据目录 `~/.local/share/ZbMonitor/BPLC_STA_Monitor/`。两处分别遵循 `XDG_CONFIG_HOME`、`XDG_DATA_HOME`。

系统要求与注意事项：

- 在 Ubuntu 24.04（glibc 2.39）上构建，需要 glibc 2.39 或更新的发行版；更老的系统启动时会报 `GLIBC_2.xx not found`。
- glibc、OpenGL、X11/xcb 核心库、fontconfig/freetype、dbus/glib 等系统库不随包，由系统提供，常见桌面发行版均已自带。
- 例外：`libgpg-error.so.0` 留在包内，精简系统也能直接启动。
- 程序内置更新下载的是压缩包；使用 AppImage 的，请到发布页手动下载新版 AppImage 替换。
- MCP 小工具随两种包同发：压缩包在 `usr/bin/hplc_mcp_server`，AppImage 在镜像内，均由主程序 MCP 菜单拉起（见第 13 章）。

## 3. 快速开始

### 3.1 实时串口采集

1. 连接 STA 调试串口。
2. 点击工具栏“开始”，或按 `Ctrl+E`。
3. 在“通讯口设置”中选择“实时串口”。
4. 选择 COM 口和波特率。当前采集端实际使用 `8` 数据位、`1` 停止位、无校验。
5. 点击“开始捕获”。
6. 新帧会按时间顺序进入帧列表。
7. 点击“停止”结束采集。

### 3.2 回放 `.bin` 文件

1. 点击“开始”。
2. 数据源类型选择“文件回放 (.bin)”。
3. 选择 `.bin` 文件。
4. 点击“开始捕获”。
5. 程序自动识别文件或分段前的 8 字节 BCD 时间标签，并尽可能恢复原始捕获时间。

### 3.3 回放裸 hex 文本

1. 点击“开始”。
2. 数据源类型选择“裸 hex 文本”。
3. 选择 `.txt` 或 `.hex` 文件。
4. 点击“开始捕获”。
5. 文件中的 `TIME: yyyy-MM-dd HH:mm:ss.zzz` 行用于建立该段的时间基准。

### 3.4 查看一帧

1. 在帧列表中选择一行。
2. 底部左侧显示协议字段树。
3. 点击协议树中的字段，例如 `Net ID`、`PB CRC24`、`MSDU CRC32`。
4. 底部右侧十六进制视图会高亮该字段覆盖的原始字节。
5. 右侧“原始报文”区域显示当前帧完整的 `0x3C ... 0x3E` 原始数据。

## 4. 主界面说明

### 4.1 工具栏

| 按钮 | 功能 |
|------|------|
| 开始 | 打开数据源对话框并开始串口采集、文件回放或裸 hex 导入 |
| 停止 | 停止当前采集 |
| 暂停 | 暂停向帧列表写入新帧；再次点击恢复 |
| 清空 | 清空帧列表、统计、协议树和字节视图 |
| 导出 | 将全部帧导出为 `.bin` 或裸 hex 文本 |
| 设置 | 打开通讯口/语言/主题设置对话框 |
| 拓扑 | 打开 TOPO 拓扑窗口（按 NID 绘制拓扑、查看路由变更记录） |
| 显示过滤器 | 输入表达式并按“应用”或回车筛选帧列表 |

工具栏按钮为彩色多色字体图标加文字（开始/停止/暂停/清空/导出/设置/拓扑/自动列宽/应用/跳转，发现新版本时的“立即更新”按钮同款图标）；暂停选中时呈琥珀边框底色，禁用按钮图标转灰，深浅主题下图标配色不变。

串口拔插会经系统托盘发系统通知（文案带口名与设备描述，托盘不支持时回退状态栏），可在通讯口设置中关闭“串口拔插系统通知”（`config.ini` 的 `app/serial_notify`）；设置对话框开着时串口列表随拔插自动刷新。采集中串口被拔出会停止采集并通知、状态栏明示，不自动重连，插回后重新点击“开始”。

### 4.2 帧列表

帧列表列为：

| 列 | 说明 |
|----|------|
| `#` | 从 1 开始的帧序号；清空后重新计数 |
| `Time` | 帧时间。回放时优先使用文件/分段时间标签；实时采集使用本地接收时间 |
| `Delta` | 与上一帧的时间差，单位为秒 |
| `Orig Src` | MSDU 原始源 TEI，显示为 `CCO` 或 `STA-N` |
| `Source` | MPDU 源 TEI；无法解析时显示 `PLC`、`HRF` 或 `DROP` |
| `Destination` | MPDU 目的 TEI；广播显示为 `BROADCAST` |
| `Orig Dst` | MSDU 原始目的 TEI，显示为 `CCO`、`STA-N` 或 `BCAST` |
| `Dir` | 方向：`↑` 上行、`↓` 下行、`→` 广播、`*` 未知或其他 |
| `Protocol` | `HPLC` 或 `HRF`；坏帧显示 `ERR` |
| `Frame Type` | `BEACON`、`SOF`、`ACK`、`COORD`、`SEARCH`、`SWITCH` 等 |
| `MSDU Type` | 完整重组后的 MSDU/MMe/APP 类型摘要 |
| `MSDU Seq` | MSDU 序号 |
| `Length` | 当前记录保存的原始字节长度 |
| `Info` | NetID、TEI、TMI、PBNum、MSDU 长度或丢帧原因 |

帧颜色按报文类别分色，便于区分管理消息与应用数据：

- 管理消息（MMe）：暖色系（黄、橙、棕等，按消息类型区分）
- 应用数据（APP）：冷色系（青、蓝、紫等，按 BID 区分）
- COORD 协调帧：紫色
- DROP/错误帧：灰色
- 红色仅用于异常报文：ACK 校验失败、APP 否定确认（NACK）

列表默认自动跟随最新帧。用户向上滚动后会暂停自动跟随；滚动回底部后恢复。

选中两行（按住 Ctrl 或 Shift）时，状态栏中间显示两帧之间的时间差（优先使用帧内 NTB 差值，偏差过大时降级为本地时间差）。

### 4.2.1 信道时间轴

帧列表上方是信道时间轴：载波与无线双泳道，实心块为每帧按帧长换算的信道占用窗，颜色区分帧型（信标/数据/确认/协调/搜索/切换），错误帧红边，重叠占用加深，ACK 只作小标记不重复计占用。头部显示最近 1 秒与 10 秒分媒介占用率。实时跟随时新帧从右侧进入；滚轮横向回看、拖动平移、Ctrl 加滚轮以光标为中心缩放，点击“回到实时”恢复跟随。点击占用块定位到对应帧，悬停停留显示该帧摘要。清空、新采集或协议切换时断段（轴上以断段界标示，占用不跨段连接）。在“分析”菜单勾选“信道时间轴”可折叠或展开，状态存入 `config.ini` 的 `app/channel_timeline`。

### 4.3 协议树

协议树按层级展示：

- Physical：媒介、NTB 时间戳、信道/频段、PHR MCS、Option、FrameTime。
- MPDU Base：Frame Type、Net Type、Net ID、Version、FCH CRC24。
- BEACON：时间戳、源 TEI、TMI、Symbol Num、Line、信标载荷条目和 CRC。
- SOF：源/目的 TEI、Link ID、帧长、PB 数、广播/重发/加密标志、TMI、TMI_EXT。
- SOF PB：每块的 Header、Body、Padding 和 CRC24。
- MSDU：重组后的公用头、MMe/APP 字段树、MSDU CRC32。
- ACK：常规 ACK、Search、Sync、切频等扩展字段。
- COORD：TimeDuration、NextTimeSlotShift、NeighbourNID、NetRfChannel。

字段名后的 `[Nb]` 表示字段位宽。

### 4.4 十六进制与原始报文

十六进制区域格式为：

```text
偏移  byte0 ... byte7  byte8 ... byte15  ASCII
```

- 无对应原始字节的协议分组节点不会产生高亮。
- 同一 MSDU 跨多个 PB 时，只有能够映射到当前帧连续字节范围的字段才可高亮。
- 右键十六进制区域可复制当前高亮字节：
  - `复制 Hex(N 字节)`
  - `复制为 0x 前缀(N 字节)`
- 右键“原始报文”区域可复制整帧：
  - `复制(含 0x 前缀)`
  - `复制(纯 hex)`

### 4.5 状态栏

状态栏左侧显示当前操作状态、采集源、回放进度或错误信息。右侧显示：

- `Total`
- `BEACON`
- `SOF`
- `ACK`
- `COORD`
- `Drop`
- `MSDU`

其中 `MSDU` 表示已完成重组的 MSDU 计数，`Total` 是各类统计值之和，不等同于帧列表行数。

状态栏中间是收帧流水线动画：收帧、解析、分发、入表四节点，令牌粒子流速随帧率变化，右侧显示最新帧序号、每秒帧数、待入表队列深度与丢帧数；丢帧增长时入表节点闪红，空闲或暂停时停住变灰。选中两行时中间让位显示两帧时间差，取消选中后恢复流水线。

### 4.6 TOPO 拓扑窗口

点击工具栏"拓扑"按钮打开独立拓扑窗口，用于可视化组网结构：

- 按 NID 下拉切换网络，动态绘制 CCO 与各 STA 的树形拓扑。下拉项显示 NID、CCO 的 MAC 地址与该网络首次识别的时间（取首次出现该 NID 的帧时间戳），便于区分同一 CCO MAC 下的新旧网络。
- 节点图标区分四类：CCO 路由器、STA 在线、STA 入网中、STA 离线。
- 节点标签三行：节点标题（CCO/STA-N）、MAC 地址、接入方式（载波 PLC / 无线 RF）。
- 支持鼠标拖拽平移、滚轮缩放。
- 悬停节点显示提示：TEI、MAC、父 TEI、状态、上行/下行通讯成功率、接入方式。
- 右侧"路由变更记录"表：按时间正序记录拓扑事件，首列"序号"对应主界面帧列表的帧号；事件类型包括关联请求/关联确认/关联指示（南网）/关联汇总指示/发现节点列表/代理变更/批量代理变更/离线指示/延迟离线指示（南网）/CCO 重启警告/STA 重启警告，含时间点、类型、NID、变更说明，支持关键字过滤；滚动逻辑与主界面一致（在底部时跟随最新，向上翻阅时保持位置）。
- CCO 重启检测：发现列表由 CCO 本人发出（源 TEI=1）时，其 MSDU 头重启次数若发生变化，记录"警告CCO重启过！"（仅警告，不清空拓扑）。
- STA 重启检测：关联请求由 STA 本人发出，其 MSDU 头重启次数若发生变化，记录"警告STA重启过！"。
- 设备重上电再次发起关联请求时，同一 MAC 的旧节点状态会被先移除，避免"在线"与"入网中"双状态并存。
- 右侧"TEI→MAC"映射表：列出各节点的 TEI 与 MAC 对应关系。
- 拓扑数据随报文实时刷新（约 200ms 节流，避免高速灌帧时卡顿）。
- 帧动画：实时模式下数据帧以蜜蜂沿弧线飞向目的节点、广播或管理帧以喇叭标记、ACK 失败以红叉标记；高速灌帧时同类事件采样合并，不逐帧播放。历史回放、暂停或窗口隐藏时不播放。
- 星形布局：节点较多时子节点围绕父节点星形排布，减少连线交叉；拖拽平移与滚轮缩放照常可用。

### 4.7 TOPO 历史回放调试

- 单击主界面帧列表的任意历史帧：TOPO 进入历史回放模式，拓扑图/路由变更表/TEI→MAC 表冻结为该帧时刻的快照，顶部显示"历史回放 @ #帧号"；单击最新帧或点击"回到实时"按钮恢复实时跟随。
- 双击主界面帧列表的任意帧（含最新帧）：强制进入历史追溯并冻结在该帧，不再跟随实时。
- 双击 TOPO 底部"路由变更记录"表的任意行：TOPO 冻结到该行对应的帧，同时主界面帧列表同步选中并滚动居中到该帧，方便查看该帧上下的报文。
- 历史回放模式下，路由变更记录表保留全部记录（含目标帧之后的），仅用高亮标出冻结位置；回到实时后清除高亮。

## 5. 帧操作

### 5.1 暂停

“暂停”只暂停把新解析结果加入帧列表。采集线程仍会继续运行，因此暂停期间到达的帧不会保存在列表中，也不会在恢复后补写。

### 5.2 清空

“清空”会清除：

- 当前帧列表
- 待写入列表
- 帧统计
- 协议树
- 十六进制视图
- 帧序号

清空不会停止串口采集。

### 5.3 停止

“停止”会关闭串口或结束当前数据源任务。回放文件打开后会尽快结束并回到待机状态。

## 6. 显示过滤器

### 6.1 基本语法

- `&` 表示 AND。
- `|` 表示 OR。
- `&` 优先于 `|`。
- 不支持括号。

示例：

```text
a & b | c
```

等价于：

```text
(a 且 b) 或 c
```

按“应用”或按回车执行过滤器。过滤器会应用到已有帧以及之后新增的帧，并保存到 `config.ini`，下次启动自动恢复。

### 6.2 可匹配内容

| 内容 | 写法 | 示例 |
|------|------|------|
| 帧类型，精确匹配 | `beacon`、`sof`、`ack`、`coord`、`search`、`switch` | `sof` |
| NetID | 十六进制，可带 `0x` | `cda1d5`、`0xcda1d5` |
| 源或目的 | `cco`、`sta-N`、`broadcast` | `sta-2` |
| 媒介 | `hplc`、`hrf` | `hplc` |
| MSDU/MMe/APP 摘要 | 报文摘要文本 | `assoc`、`event` |
| 帧序号 | 十进制数字，按子串匹配 | `42` |
| 丢帧 | `drop`、`err` 或丢帧原因文本 | `drop` |
| 字段名 | `f:` 前缀，只搜字段树节点名，中英文均可 | `f:万年历`、`f:calendar` |
| 消息名 | `msg:` 前缀，只搜消息名，中英文均可 | `msg:Assoc` |
| 子串或名字 | `f+:` 前缀，普通子串搜索或字段名、消息名任一命中 | `f+:calendar` |

示例：

```text
beacon & cda1d5
```

只显示 NetID 为 `cda1d5` 的 BEACON。

```text
sof & sta-2 | ack
```

显示“SOF 且源/目的包含 STA-2”或所有 ACK。

```text
coord & 0xcda1d5
```

显示指定网络的 COORD。

```text
hplc & beacon
```

只显示 HPLC 媒介的 BEACON。

普通词只搜摘要等列，默认不匹配字段名或消息名。`f:` 只搜字段树节点名，`msg:` 只搜消息名，两者中英文均可，中文词可反查命中英文节点。`f+:` 表示普通子串搜索或字段名、消息名任一命中，例如 `f+:calendar` 既可命中摘要等列，也可命中名称含该词的字段或消息。名称已经归一化，序号、位宽等变体不作为名称命中依据。

## 7. 导出

点击"导出"，然后选择：

- 回放文件 `*.bin`
- 裸 hex 文本 `*.txt`
- CSV 表格 `*.csv`（含本地编码，Excel 可直接打开；可勾选"附完整字段树列"，每帧多一列缩进文本的完整字段树，单元格内多行显示，超长截断并标注）

勾选"压缩为 ZIP 文件"可把任一格式打包为 `.zip`（如 `*.bin.zip`），减小传递体积；导入时拖入或选择该 ZIP 即可，程序按内层条目类型透明解压回放，MCP 小工具的打开抓包同样支持 ZIP。

导出范围是当前会话中的全部帧，不受当前显示过滤器影响。文件默认名称格式为：

```text
BPLC_yyyyMMdd_HHmmss.bin
```

### 7.1 回放 `.bin`

导出文件保留每帧的原始 `0x3C ... 0x3E` 数据。在首个帧和每个新时间分段前写入 8 字节 BCD 时间标签，用于回放时恢复时间轴。

### 7.2 裸 hex 文本

每行是一条完整的原始帧：

```text
0x3C 0x.. ... 0x3E
```

帧前可包含时间行：

```text
TIME: 2026-09-07 18:43:00.123
```

该文件可直接重新导入“裸 hex 文本”模式。

## 8. 配置文件

配置文件位置：

```text
<程序目录>\config.ini
```

首次启动时自动创建。删除后下次启动会重新生成默认配置。AppImage 方式运行时为 `~/.config/ZbMonitor/BPLC_STA_Monitor/config.ini`（遵循 `XDG_CONFIG_HOME`）。

主要配置项：

```ini
[general]
lang=auto
update_url=https://raw.githubusercontent.com/aron566/HPLC_Wireshark/main/update.json
mirror_mode=auto
mirror_list=
filter=
theme=auto
protocol=gw_2022

[reader]
mode=0
com=COM3
baud=460800
file_path=
time_tag=false

[crash]
backend=auto
dsn=
db_path=
```

| 配置项 | 取值 |
|--------|------|
| `lang` | `auto`、`zh`、`en` |
| `protocol` | `gw_2022` 国网、`nw_2021` 南网 |
| `theme` | `auto`、`dark`、`light` |
| `filter` | 帧列表显示过滤器 |
| `update_url` | `update.json` 更新清单地址 |
| `mirror_mode` | 更新下载加速：`auto`（默认，按出口 IP 区域自动选路）、`native`（始终直连 GitHub）、`proxy`（始终走代理） |
| `mirror_list` | 代理前缀列表（逗号分隔，按序探活、首个可用生效）；留空使用内置：`https://ghfast.top/`、`https://gh-proxy.com/`、`https://ghproxy.net/` |
| `mode` | `0` 串口、`1` `.bin` 回放、`2` 裸 hex |
| `com` | 串口名称 |
| `baud` | 波特率 |
| `file_path` | 回放或导入文件路径 |
| `time_tag` | 保留字段，程序当前不读取；BCD 时间标签自动识别 |
| `backend` | 崩溃转储后端：`auto`（默认，优先 sentry）、`sentry`、`crashpad` |
| `dsn` | Sentry DSN，填了崩溃自动上报，空=只本地落盘 |
| `db_path` | 崩溃转储目录，空=exe 同级 `crashpad_db` |

语言和主题在“开始”对话框修改后通常会立即保存；部分窗口框架文本在重启程序后完全生效。

### 8.1 崩溃转储

程序崩溃时自动生成 minidump 转储文件（`*.dmp`），便于定位问题：

- 默认使用 crashpad 后端，崩溃后 dump 落在 exe 同目录 `crashpad_db\pending\` 下（可用 `[crash] db_path` 改路径）；AppImage 方式运行时落在用户数据目录 `~/.local/share/ZbMonitor/BPLC_STA_Monitor/crashpad_db/pending/` 下（遵循 `XDG_DATA_HOME`）。
- 在 `[crash] dsn` 填入 Sentry DSN（或设环境变量 `SENTRY_DSN`）后，崩溃会自动上报到 Sentry 服务端；不填则只本地落盘，不产生网络流量。
- `backend` 可选 `auto`（默认，优先 sentry）、`sentry`、`crashpad`；所选后端安装失败时会自动回退，程序照常启动，只是无崩溃捕获。
- 命令行加 `--self-crash-test` 可触发一次确定性崩溃，用于验证转储功能是否正常（会生成一份 dump）。
- 拿到 dump 后，用 `scripts/symbolize.sh <dump> --symdir <符号目录>` 可符号化定位到崩溃的函数名与源码行。

## 9. 检查更新

操作路径：

```text
帮助 -> 检查更新
```

程序从 `config.ini` 的 `general/update_url` 获取更新清单，比较版本号。发现新版本后会提示下载并运行安装包。

更新清单格式：

```json
{
  "updates": {
    "windows": {
      "latest-version": "1.3.0",
      "download-url": "https://example.com/BPLC_STA_Monitor_Setup_v1.3.0.exe",
      "changelog": "Release notes",
      "mandatory-update": false
    }
  }
}
```

程序内置下载器直接下载并打开安装包，不做 SHA-256 校验（旧清单里的 `sha256` 字段会被忽略）。如需自行核对完整性，可在 GitHub Release 下载页取与安装包同列的 `SHA256SUMS.txt`，执行 `sha256sum -c SHA256SUMS.txt --ignore-missing`（Windows 可用 `certutil -hashfile <安装包> SHA256` 对照）。

更新说明字符串支持 `<br/>`。

### 9.1 更新下载加速（中国网络自动走代理）

每次检查更新前，程序先识别当前网络出口 IP 所在区域（`general/mirror_mode=auto`，默认）：

- 出口在中国时，按 `general/mirror_list` 的顺序逐个代理探活——用更新清单地址实际请求，必须返回合法清单才算可用；第一个可用的代理同时用于清单获取和安装包下载，非中国出口则直连 GitHub。
- 区域识别失败、代理全部不可用或代理中途失效时，自动回退直连 GitHub，不会让检查更新比不加速时更差；整个选路过程可在日志中以 `[update-mirror]` 前缀查看。
- `mirror_mode=native` 可强制始终直连；`mirror_mode=proxy` 可强制始终走代理（例如排查代理可用性时）。某个内置代理失效时，可直接编辑 `mirror_list` 换成其他可用前缀（每项以 `/` 结尾、逗号分隔），无需更新程序。

## 10. 输入文件格式

### 10.1 帧边界

串口和 `.bin` 文件使用：

```text
0x3C <data> 0x3E
```

数据中的 `0x3C`、`0x3E`、`0x3D` 必须转义：

| 原始字节 | 转义后 |
|----------|--------|
| `0x3C` | `0x3D 0xC3` |
| `0x3E` | `0x3D 0xC1` |
| `0x3D` | `0x3D 0xC2` |

反转义规则为 `0x3D` 后面的字节取反：`原始字节 = 0xFF - 转义字节`。

### 10.2 帧内数据

反转义后的数据布局：

```text
[dlen 2B LE][ts 4B LE][phr_mcs 1B][option 1B][channel 1B][isRF 1B][MPDU...]
```

| 字段 | 说明 |
|------|------|
| `dlen` | `MPDU 长度 + 4`，读取端不校验 |
| `ts` | NTB tick，小端 32 位，40 ns/tick，约 171.8 秒回绕 |
| `phr_mcs` | HRF 物理层 MCS/调制信息 |
| `option` | 物理层选项 |
| `channel` | HRF 信道号或 PLC 频段 |
| `isRF` | `0` 表示 PLC，非 `0` 表示 HRF |
| `MPDU` | FCH 和后续 PB/载荷 |

### 10.3 `.bin` 时间标签

`.bin` 文件头部或分段前可插入一个独立的 8 字节 BCD 时间标签：

| 字节 | 内容 |
|------|------|
| 0 | 年减 2000 |
| 1 | 月 |
| 2 | 日 |
| 3 | 时 |
| 4 | 分 |
| 5 | 秒 |
| 6 | 毫秒百位 |
| 7 | 毫秒低两位 |

### 10.4 裸 hex 文本

- 独立时间行必须能解析为 `yyyy-MM-dd HH:mm:ss[.zzz]`，推荐使用 `TIME:` 前缀。
- 帧行必须是一条完整、带 `0x3C` 和 `0x3E` 的原始帧。
- 支持 `0x01 0xd5` 和 `01 d5` 两种字节写法。
- 帧行必须包含完整的 `0x3C/0x3E` 哨兵。

## 11. 常见问题

### 11.1 串口打不开

- 确认 COM 口未被其他程序占用。
- 确认 STA 调试串口已连接。
- 默认波特率为 `460800`。
- 当前版本实际串口格式为 `8-N-1`。

### 11.2 文件回放没有记录

- `.bin` 必须使用 `0x3C ... 0x3E` 帧格式。
- 裸 hex 文本每行必须包含完整哨兵。
- 检查文件是否为空，或数据是否被转换工具改写。

### 11.3 帧显示为 DROP

常见原因：

- FCH CRC24 错误
- PB 配置非法
- 帧长过短
- 链路、NetID、TEI 或帧类型被解析过滤器拒绝

查看 `Info` 列中的拒绝原因。

PB 块未收全（帧长不足以容纳声明的 PB）不会 DROP：帧照常显示 FCH/SOF 字段，已收到的 MAC 字段尽量解析，`Info` 标注「截断」，行标红；截断帧不参与拓扑学习。

### 11.4 Delta 异常

- 实时串口在长时间无报文或跨 171.8 秒 NTB 回绕后会标记新分段。
- 文件回放依赖 BCD/TIME 时间标签恢复绝对时间。
- 没有时间标签时会回退到本地时间。

### 11.5 协议字段无法高亮

- 该协议节点是分组节点，本身不对应字节。
- MSDU 跨多个 PB，字段跨 PB 边界，无法映射到当前帧的连续字节。
- 帧被丢弃或载荷不完整。

## 12. 快捷键

| 快捷键 | 功能 |
|--------|------|
| `Ctrl+E` | 开始 |
| `Ctrl+.` | 停止 |
| `Ctrl+P` | 切换暂停菜单项 |
| `Ctrl+L` | 清空 |
| `Ctrl+F` | 应用显示过滤器 |
| `Enter` | 在过滤器输入框中应用过滤器 |

当前版本的菜单暂停项与工具栏暂停按钮状态没有完全同步。需要可靠暂停时，优先使用工具栏“暂停/继续”按钮。

## 13. MCP 服务（接入 AI agent）

随包独立小工具 `hplc_mcp_server`（与主程序同目录；AppImage 方式下在镜像内）
把抓包解析能力做成 MCP 服务器，供 AI agent 调用。工具全部只读，结论可回溯到
具体帧号与字段。

### 13.1 启动与接入

1. 主程序「MCP」菜单启动 MCP 服务器，默认监听回环 `127.0.0.1:9477`，
   端点为 MCP Streamable HTTP 的 `POST /mcp`。
2. 启动成功后弹出 Agent 配置提示词，复制粘贴给 agent 即可自行添加并连接；
   菜单「复制 Agent 配置提示词」可随时再打开。
3. 首次连接密码与管理密码均为默认值，弹框明示，请尽快到管理网页修改；
   配置只存密码哈希（`mcp_server.json`，压缩包/安装版在程序同目录，
   AppImage 在用户配置目录 `~/.config/ZbMonitor/BPLC_STA_Monitor/`）。
   允许打开抓包的目录默认为文档目录。
4. 也可独立启动：`hplc_mcp_server --config <配置文件>`，或命令行直启
   （`--listen/--port/--password/--allow-dir`，明文密码仅供本地调试）。
   外部已启动实例时，主程序只打开管理页、不接管；主程序退出会停掉自己
   拉起的进程。

### 13.2 登录与工具

agent 连接后先登录（调用 `login` 工具，或请求头自动登录，见 13.5），
登录成功才可调用其余工具；每个会话是一个隔离句柄，各自打开的抓包互不影响，多用户可并发
调用。共十一个工具：

| 工具 | 说明 |
|---|---|
| `login` / `logout` | 登录绑定句柄 / 注销释放抓包 |
| `open_capture` | 打开并解析抓包（路径 + 协议必填：GW_2022/GW_2026/NW_2021/NW_2026，抓包文件不带协议标识） |
| `capture_summary` | 摘要：总数、接受/拒收、标红帧、帧型/协议分布 |
| `query_frames` | 显示过滤查询（与界面同语法），分页返回 |
| `get_frame_tree` | 单帧 MSDU/信标字段树 + MPDU 标量（FCH/MPDU 位域树暂不含） |
| `get_context_frames` | 中心帧前后上下文行 |
| `get_topology` | 按 NID 的节点（TEI/MAC/父/角色/在线）、待入网、异常汇总 |
| `list_anomalies` | 异常帧清单：标红/拒收（带原因）/severity>=2 节点 |
| `analyze_capture` | 一站式分析：成功率（总/帧型/站点/ACK 接收）、广播与信标数量及周期、冲突嫌疑窗推断（推断非实测，给证据帧号）、各层级节点数与邻居数、源到目的逐跳耗时 |
| `search_protocol_docs` | 检索用户自备协议文档（见 13.4） |

帧引用一律 1 起帧序号，与主界面行号一致。

### 13.3 管理网页与安全

管理网页由小工具自带，同端口 `/admin`，独立管理密码。功能：登录者列表
（用户名/IP/连接与活动时间/状态/当前抓包）、剔除、改连接密码（只影响新
登录）、改管理密码、黑名单（保存即断命中会话）、白名单开关与名单（启用即
断名单外会话）；默认白名单关、黑名单空。主程序拉起时打开管理页免登录
（一次性票据）。

安全口径：打开抓包只允许配置的允许目录清单内文件；非回环监听强制 TLS
（管理页与 MCP 均须 HTTPS），明文仅限回环；登录失败限流锁定；工具全部
只读，不改抓包与配置（管理页改动除外）。

### 13.4 协议文档

协议文档不随包（提取件与原件都不带）。`search_protocol_docs` 仅当用户
自备文档目录（md 文件）并在配置 `docs_dir` 指定时才有内容；未配置或目录
不存在时返回空命中加说明，不报错。

### 13.5 magpie 统一入口（自动登录）

用 magpie 管理多个 agent 时，可把本服务加进 magpie 资源库统一分发，
连接即自动登录，不用每个 agent 粘贴密码提示词：

1. magpie 资源库（Library → MCP）添加 URL 型服务器，名称
   `hplc-wireshark`，地址 `http://127.0.0.1:9477/mcp`（按实际监听改）。
2. 条目加请求头：`X-Hplc-Password: <连接密码>` 与
   `X-Hplc-User: <agent 名称>`（用户名按 agent 区分，管理页与审计
   日志据此辨认）。资源库条目请用 `X-Hplc-Password`，不要用
   `Authorization: Bearer`：实测经 magpie 分发后 Codex 握手发送
   失败，三家均以 `X-Hplc-Password` 通过；`Authorization: Bearer`
   仅留直连客户端。
3. 勾选要给的 agent，可选打开 MCP 路由（各 agent 只剩一个 magpie
   入口）；重启 agent 后直接调工具。

请求头登录与 `login` 工具同一校验（限流、黑白名单）；密码错返回
401。请求头密码仅在 TLS 或回环对端接受，明文对外拒绝。改连接密码
后须同步改 magpie 资源库请求头。路由打开后，拿到 magpie 网关密钥
的人可调用库内全部服务器，密钥勿外给。

## 14. 当前版本限制

- 南网 NW_2021 协议解析基于标准报批稿实现，暂无真实现场样本帧回归验证。
- 详细协议树重点支持 BEACON、SOF、ACK、COORD；SEARCH、SWITCH 可出现在列表中，但没有同等完整的专用载荷解析。
- 过滤器不支持括号。
- 导出始终导出全部帧，不导出“仅当前过滤结果”。
- 暂停期间新到达的帧不会缓存。
- 工具栏“设置”按钮在当前源码版本中未接线。
- 串口数据位、停止位和校验位界面选项当前未真正写入采集配置，实际按 8-N-1 工作。

## 15. 构建与打包

环境：

| 组件 | 版本 |
|------|------|
| Qt | 6.11.3 mingw_64 |
| MinGW | 13.1.0 |
| 构建 | qmake + mingw32-make |

构建：

```bash
export PATH="/c/Qt/Tools/mingw1310_64/bin:/c/Qt/6.11.3/mingw_64/bin:$PATH"
qmake BPLC_STA_Monitor.pro
mingw32-make -j4
```

产物：

```text
release/BPLC_STA_Monitor.exe
```

打包：

```bash
bash scripts/package.sh 1.3.0
```

产物：

```text
dist/BPLC_STA_Monitor_Setup_v1.3.0.exe
```
