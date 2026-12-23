# 插件进程 IPC 的 Protobuf 封套

当前插件架构为主程序分别连接各自的 `bplc-plugin-host`；插件之间没有
直接 socket 或地址发现，插件间通信经主程序中转的最小总线
（`PluginMessage`，按插件名寻址，见下表与 `ipluginbus.h`）。

## 线格式

仍使用本机 `QLocalSocket` 和 4 字节大端长度前缀。长度后的完整帧现为
`src/plugin/ipc/plugin_wire.proto` 中的 `bplc.plugin.ipc.Envelope`：

| 字段 | 含义 |
|---|---|
| `wire_format_version` | IPC 格式版本；当前为 11，最小支持 11（低于拒绝、高于照常接受） |
| `message_type` | `plugin_ipc::MsgType` 的数值，沿用既有类型编号 |
| `payload` | `plugin_wire.proto` 中对应具名 message 的序列化字节 |

Envelope 由 `plugin_ipc::encode_frame` / `decode_frame` 统一编码和校验。
非法 Protobuf、wire 版本低于最小支持（11）或超出消息类型范围的帧会按
协议错误断开，拒绝文案写明双方版本；高于宿主的 wire 版本照常接受
（未知字段由 protobuf 容忍）。既有长度上限仍用于限制不可信对端输入。
未知 `message_type` 只忽略计数、不停用插件。

消息类型（`plugin_ipc::MsgType`，数值稳定、只增不改）：

| 值 | 名称 | 方向 | 说明 |
|---|---|---|---|
| 1 | `Hello` | host→app | 握手：api_version（最低要求）、name、protocol_id、wire_version、capabilities 能力位、min_host_wire |
| 2 | `HelloAck` | app→host | 握手应答：ok、reason、registration_id、host_wire_version、host_api_version |
| 10 | `ParseRequest` | app→host | 解析请求 |
| 11 | `ParseResponse` | host→app | 解析应答（`{seq, ok, result, msdu_state}`） |
| 12 | `MsduInfoFeed` | app→host | A-1 MsduInfo feed，best-effort，只发声明 `subscribe_msdu_info` 的插件 |
| 13 | `ParserActivated` | app→host | A-2 外置解析器激活/切回通知，best-effort |
| 20 / 21 | `Ping` / `Pong` | 双向 | 心跳 |
| 30 | `Shutdown` | app→host | 优雅退出 |
| 31 | `ResetDissector` | app→host | A-9 解剖重置广播，best-effort |
| 40 | （退役 reserved） | — | 原 Error 死类型已退役，编号永不复用 |
| 50–54 | `RenderRequest` 等 | 双向 | 图形插件渲染/事件/请求重绘 |
| 60 | `PluginMessage` | 双向 | 插件总线：`{from, to, topic, payload}`，主程序中转、按插件名寻址，payload 上限 1 MiB、每发送方 100 条/秒，超限丢弃计数 |

## 消息体与兼容性

消息体已全切 `plugin_wire.proto` 具名 message（wire 11）：帧、解析树、
状态、图形（`RenderResponse.image_png` 为 PNG 字节）一律 protobuf，
发布的 `.proto` 是唯一契约，native/js/lua/第三方自带进程都按它编解码；
宿主内部 C++ 结构体经 `plugin_proto_convert` 转换，字段树深度 64 /
节点 10000 预算在转换层执行，超限按损坏响应停用插件。旧 Qt
`QDataStream` 编解码（`plugin_serialization`）已删除。

兼容只设最小支持版本：插件在 Hello 声明最低要求的 api/wire
（`min_host_wire`），宿主 ≥ 即加载、无上限，宿主演进有义务保持兼容；
wire 低于 11 拒绝，文案写明双方版本。新增字段只用新字段号，
`message_type` 编号稳定、只增不改。

## 订阅 MsduInfo feed（二次分析）

`MsduInfoFeed`（MsgType 12）是主程序向订阅插件广播的逐帧解析结果，
供帧周期、信号覆盖率一类二次分析使用。载荷格式即
`plugin_wire.proto` 的 `MsduInfoFeed{FrameMeta meta, MsduInfo msdu}`，
每字段含义与哨兵值（-1 / 0xFF / 0xFFFF = 缺失）写在 `.proto` 注释里，
第三方按发布 `.proto` 生成代码即可解码。

订阅方法：

1. 清单 `plugin.json` 声明 `"subscribe_msdu_info": true`；握手 Hello
   的 capabilities 带 bit1（`kCapabilitySubscribeMsduInfo`）。两者须
   一致，未声明的插件一条 feed 都收不到。
2. 进程外插件在 socket 上收 MsgType 12 帧，payload 按
   `MsduInfoFeed` 解码；进程内插件对应入口：js/lua 脚本定义全局
   `on_msdu_info(msdu)`（元信息挂 `msdu.meta`，字段名 camelCase），
   native 插件实现 `IMsduFeedPlugin::on_msdu_info`（收到的是同一
   `MsduInfoFeed` 的 protobuf 字节）。

发送口径：

- 只发被接受且 `msdu.present == true` 的帧；拒帧与 present=false
  不发。内容为标量 + 摘要 + TEI/MAC 学习对 + 拓扑事件，不含字段树
  （`tree`）与原始 MSDU 体（`msdu_body`），两槽在 feed 里恒空。
- 内置与外置解析器都发（用户 2026-12-22 定版）：外置（Ext）解析器
  生效时，广播的是其 `ParseResult` 里带的 `MsduInfo`，选外置解析器
  看帧不影响其他订阅者拿数据。来源看 `FrameMeta.protocol` 的插件位
  `0x80`（置位 = 外置解析）；`FrameMeta.sof_kind` 为源帧 SOF 分类。
- 广播给全部订阅者、不特判来源：解析器插件自己订阅了，也会收到
  自己帧的广播。
- best-effort、无 seq、无确认、不重传：慢订阅者在背压下被跳过
  （上限见下节），丢帧不影响解析；关联显示行用
  `(meta.epoch_ms, meta.ntb_timestamp, meta.arrival_us)`。

## 外置解析器与 TOPO/导入导出

外置（Ext）解析器的 `ParseResult` 与内置解析器走同一条链进 TOPO、
列表与导出：宿主不另跑内置解析补字段，填什么就显示什么。第三方
解析器要让 TOPO/导入导出正常工作，按下表填 `ParseResult`
（字段级注释与哨兵值以 `plugin_wire.proto` 为准，本节是流程口径）。

### TOPO 总闸与拓扑事件

- `mpdu.net_id` 是 TOPO 总闸：为 0 的帧不进 TOPO（事件丢弃、不做
  信道观测与重启采样），只进帧列表与 feed。事件里的 `nid` 填什么
  都会被宿主覆写为 `mpdu.net_id`。
- 拓扑事件填 `msdu.topo_event`（首事件）与 `msdu.topo_extra_events`
  （多站点帧的其余事件，消费方两者都读）。**不填 = 无拓扑事件**：
  帧照常进列表/feed，但 TOPO 不产生任何节点变化。proto3 枚举缺省
  0 是 `DISCOVER_LIST` 不是「无事件」——宿主把缺席或全空的
  `topo_event`（及 `topo_extra_events` 的空元素）归一为
  `kind=OTHER` 加哨兵缺省，不产生幻影发现列表；裸
  `kind=DISCOVER_LIST` 不带载荷字段不上线、与不填不可区分，同样
  按无事件处理，真实发现列表必须带 `nodes`/`routes` 等载荷。
  `beacon.topo_event` 不进 TOPO。
- 每种 `kind` 必填载荷见 `.proto` 枚举注释（关联请求
  `nodes={(tei 或 0, mac)}`、关联确认/指示/汇总 `nodes+routes+
  cco_mac`、离网 `leaves`、成功率 `comm_rates`、断电
  `nodes={(tei,0)}` 或 `leaves`、上电只记录不改状态等）。
  `CCO_RESTART`/`STA_RESTART`/`CHANNEL_INFO` 是宿主内部生成的
  记录，解析器不得填。
- 宿主覆写：事件 `nid`、`epoch_ms`、`frame_index` 以帧为准；
  `is_rf/is_rf_known` 由 `link_type`、协议与物理介质推导。
  `desc` 原样保留，进路由变更表。
- 在网节点数口径：只统计 `status == Online` 的 STA，不含 CCO
  （TEI=1）、入网中与离线（后两者另行小字显示）。

### 哨兵值必须显式写

proto3 标量无 presence：一旦填了 `msdu`/`topo_event`，没写的标量
读出来是 0，不是哨兵，宿主无法区分「没填」与「真值 0」、不猜。
缺失字段必须显式写哨兵：`proxy_tei=0xFFFF`、各速率/
`link_type`/`restart_count=-1`、`module_type=0xFF`、
`msdu_src_tei/msdu_dst_tei/msdu_send_type=-1`、
`msdu.restart_count` 等 0xFF 组、`mme_type=0xFFFF`、
`total_len=-1`（全表见 `.proto` 注释）。写错的后果是具体的：
`restart_count` 不写读作 0，会被当真实重启计数采样；
`link_type` 不写读作 0（载波），在关联确认类事件上会被锁定为
入网链路。唯一例外：`proxy_tei=0`（TEI 0 未分配）TOPO 按「无
代理」处理，不建占位节点、不假复活。不填 `msdu`/`beacon` 子
message 时宿主保留 C++ 缺省（`present=false` 加整组哨兵）。

### simple_head 信道观测与逐帧采样

- `msdu.present=true` 且 `simple_head=true` 时，宿主还从
  `topo_event` 读信道观测（`neighbor_rates`/`neighbor_snrs`/
  `rssi_entries`/`proxy_tei` 站点属性），`kind=OTHER` 也读；
  上报方取 `mpdu.src_tei`。真实观测会把上报节点置在线（离线
  节点复活并留「信道观测」记录），所以这些字段只能填帧内真实
  数据；不填观测字段则无此路径，不会凭空建节点或假复活。
- 每帧 `present=true` 还采样发送方身份
  （`msdu_src_tei`/`msdu_src_mac`/`restart_count`）：普通数据帧
  发送方与离线节点吻合时复活该节点（留「普通数据帧」记录），
  重启计数变化按发送方 MAC 跟踪。身份或计数未知时留
  `msdu_src_mac=0` / `restart_count=0xFF`，不要填猜测值。

### 导入导出与字段树

- 导出 `.bin`/`.txt` 只存原始帧、不存解析字段与协议 id；导入按
  当前选中协议重解析，同插件重导入靠重算无损，换协议导入无标记
  提醒。解析器须把请求帧的 `raw_wire` 与 `payload_for_log` 原样
  回填到 `ParseResult`，宿主不兜底：两者都空的帧被 `.bin` 导出
  静默跳过；`payload_for_log` 空还会让裸 hex 文本导出跳过该帧、
  Hex 视图与字段树坐标无基准。只填 `payload_for_log` 时 `.bin`
  导出按它重构帧体（时间标注另写），只填 `raw_wire` 时 `.bin`
  原样导出但裸 hex 文本跳过。
- 宿主界面协议树与 CSV 字段树列渲染的是 `dissect_fields`
  （坐标相对 `payload_for_log`）；只填 `msdu.tree` 不渲染，界面
  显示占位文案。`dissect_fields` 不进换页盘块，换页后宿主重新
  调解析器解剖该帧重建。

### js/lua 解析器现状

js/lua 脚本解析器的 `parse()` 返回面只有
`accept/mpdu(frameType/srcTei/dstTei/netId)/summary/fields`，
没有 `topo_event`/`tei_mac_pairs`/MSDU 标量的回填通道（宿主侧
回填 `raw_wire`/`payload_for_log`，`msdu.present` 恒 true）。
因此 js/lua 外置解析器生效时 TOPO 与列表 TEI↔MAC 学习必然为空、
字段树只有占位文案，这是当前实现边界、无提示，补通道单列待定；
需要 TOPO 的解析器请走进程外或 native 契约填 `topo_event`。

## 构建

`3rdparty/protobuf/protobuf.pri` 独立负责 Protobuf C++ runtime 的 include/link
设置；应用、独立宿主和 IPC 集成测试都引用该 pri。runtime 来自源码编库
（vendored protobuf v36.2 + abseil-cpp 20250512.1，静态链接，两个子库
各钉一个 commit，见 `3rdparty/protobuf/README.md`）：

```sh
git submodule update --init --depth 1 3rdparty/protobuf-src 3rdparty/abseil-cpp
bash 3rdparty/build_protobuf.sh
```

产物装到 `3rdparty/install/{protobuf,absl}`。普通构建不需要手动跑脚本：
`protobuf.pri` 会在哨兵缺失时在 qmake 期同步构建，失败则 `error()` 中断。
生成的 C++ 文件已纳入仓库，普通构建不需要 `protoc`；重生成必须用子库
编出的 `protoc`（签入代码是 protoc 36.2 产的，3.12/3.21 的生成代码与
v36.2 头文件不兼容）：

```sh
./3rdparty/install/protobuf/bin/protoc -Isrc/plugin/ipc --cpp_out=src/plugin/ipc src/plugin/ipc/plugin_wire.proto
```

如需用外部安装前缀代替 vendored 库，设置 `PROTOBUF_ROOT` 指向其安装
前缀（不要混用不同大版本的 protoc 生成代码与运行库）。
子库升级是显式的人工动作，永不自动拉最新（流程见
`3rdparty/protobuf/README.md`）。Windows 侧 MinGW 一次编过尚未实测，
见该 README 与本仓库的待核实清单。

## 背压、超帧与状态

- feed 与插件总线为 best-effort:入队字节与 socket 待写字节均有界,
  超限丢弃并计数,不阻塞解析请求;声明 `has_parser` 的插件与解析
  请求共用 socket,其 best-effort 上限为 64 KiB,其余插件待写上限
  256 KiB、排队上限 1 MiB。
- 超过 IPC 帧上限(1 MiB)的帧(如大 RenderResponse)被流式丢弃,
  不断开连接、不停用插件,后续帧照常处理;声明长度超过 64 MiB
  视为流失步并断开。
- 清单 `has_parser` 缺省为 false:未声明的插件不注册外置解析器、
  不进协议下拉框,仍可作面板/二次分析/feed 订阅者。
- 插件 SDK 头文件(`src/plugin/plugin_api/`)纯标准库:只依赖
  C++ 标准库,不依赖 Qt 与仓内头。native 插件导出
  `bplc_create_plugin`/`bplc_destroy_plugin` 工厂符号,经
  `query_interface` 暴露能力接口,parse/feed/图形事件/总线全传
  本契约的 protobuf 字节(render 回 PNG 字节);旧结构体接口插件
  无工厂符号,加载时明确拒绝。清单 `abi` 只保留
  qt/编译器/架构展示段,不作加载门槛。
- 生效/选中的外置解析器进入任何非 ready 状态时主程序停止采集并
  在状态栏提示(空闲时只提示不可用),不静默回退内置解析器。
