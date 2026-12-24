# 插件开发指南（SDK）

第三方从零写一个 BPLC STA Monitor 插件的入口文档。契约只有一份：
发布的 `plugin_wire.proto`（wire 11）。native / js / lua 三种插件
跨边界只传 protobuf 字节（脚本侧由宿主桥成对象），不传 C++ 结构体、
不传 Qt 类型。字段级定义与哨兵值以 `.proto` 注释为准；线格式与
兼容规则见同目录 `PROTOBUF_IPC.md`，脚本 `host.*` API 与对象形状见
`HOST_API.md`，市场 feed 与安装链见 `MARKET.md`。本文只讲流程，
与那三份冲突时以那三份和 `.proto` 为准。

## 0. SDK 随包内容

发行包（Linux 压缩包/AppImage、Windows 安装包）根目录下有 `sdk/`：

```
sdk/
  plugin_wire.proto     # 发布契约（唯一）
  plugin_api/           # native 纯标准库头（7 个，零 Qt 依赖）
  docs/                 # 本指南 + PROTOBUF_IPC / HOST_API / MARKET
  examples/             # 9 个示例插件源码（native 2 / js 3 / lua 4）
```

仓内对应位置：`src/plugin/ipc/plugin_wire.proto`、
`src/plugin/plugin_api/`、`src/plugin/docs/`、`src/plugin/examples/`。
示例的 `.pro` 是仓内构建文件（引用仓内相对路径），在 SDK 包里
照 §5 的独立命令构建，不要直接跑 `.pro`。

## 1. 三种 runtime 与进程模型

`plugin.json` 的 `runtime` 只能是 `native` / `js` / `lua`：

| runtime | 入口 | 你写什么 | 依赖 |
|---|---|---|---|
| `native` | 动态库（`.so`/`.dll`） | C++17，导出工厂符号，protobuf 字节进出 | `plugin_api` 头 + 自己生成的 proto 代码 + protobuf 运行库 |
| `js` | `.js` 脚本 | `get_info()` + `parse(frame)` 等全局函数 | 无（宿主 QJSEngine） |
| `lua` | `.lua` 脚本 | 同上（Lua 形状） | 无（宿主沙箱 Lua，见 MARKET.md） |

进程模型：每个插件由主程序拉起一个独立的 `bplc-plugin-host`
进程加载（插件崩溃不带崩主程序），主程序与 host 之间走本机
socket + 长度前缀的 protobuf `Envelope`。**没有「自带可执行文件」
的 runtime**：第三方进程不能直接接 socket，插件代码必须以
native 库或 js/lua 脚本形态被 host 加载；线上的 Hello/ParseRequest
等消息由 host 按你的清单与接口代发代收（§4），你不需要自己实现
socket 帧。理解线格式的意义是理解能力位、超时与停用语义。

外置解析器（`has_parser: true`）在协议下拉框里以
`<protocol_id> (Ext)` 出现，与同名内置解析器并列两条；插件不能
覆盖内置解析器。选中并应用后该插件成为生效解析器；它崩溃/超时/
协议错误时主程序**停止采集并在状态栏提示，不静默回退内置**，
等用户重新选择。正常拒帧（`accept=false`）不停采集。

## 2. 清单 plugin.json

插件包根目录必须有 `plugin.json`。最小解析器清单：

```json
{
  "name": "my-proto",
  "version": "1.0.0",
  "runtime": "native",
  "entry": "my_proto",
  "api_version": 1,
  "protocol_id": "MYPROTO_2024",
  "display_name": "我的协议",
  "display_name_en": "My Protocol",
  "description": "...",
  "author": "...",
  "has_parser": true
}
```

字段（解析见 `src/plugin/common/plugin_manifest.h`，必填缺失即
清单无效、插件不加载，原因在插件列表可见）：

| 字段 | 必填 | 说明 |
|---|---|---|
| `name` | 是 | 唯一标识，须匹配 `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`；总线按此名寻址；同名后加载者胜 |
| `version` | 是 | 语义化版本字符串 |
| `runtime` | 是 | `native` / `js` / `lua` |
| `entry` | 是 | 入口文件（相对插件目录，不得越出插件目录）。native 可填裸库名（`my_proto` → Unix `libmy_proto.so` / Windows `my_proto.dll`，多平台一个 zip 靠这个）或显式文件名；脚本填确切文件名 |
| `api_version` | 是 | 要求的**最低**宿主 api（当前宿主 api=1）；≤0 无效。见 §3 |
| `protocol_id` | 是 | 协议唯一标识（如 `MYPROTO_2024`）；非解析器插件也须填一个（示例图形/面板插件同样填） |
| `display_name` / `display_name_en` | 否 | 显示名；英文缺省回退中文 |
| `description` / `description_en` / `author` | 否 | 市场与详情展示 |
| `has_parser` | 否 | 提供外置解析器：握手能力位 bit0，进下拉框 (Ext)。缺省 false = 不注册解析器，仍可作面板/feed 订阅者 |
| `subscribe_msdu_info` | 否 | 订阅 MsduInfo feed：能力位 bit1。见 §8 |
| `provides_windows` | 否 | 外置解析器自带窗口：能力位 bit2。见 §4 |
| `graphics` | 否 | 提供图形面板（`render`/`render_png`）。声明了但后端无图形实现则加载明确失败、不静默降级 |
| `panel` | 否 | 主界面面板类型：`topo`/`replay`/`diag`/`report`/`stats` |
| `panel_function` | 否 | 文本类面板调用的脚本函数名 |
| `settings` | 否 | 可配置项数组，市场对话框生成设置表单，脚本 `host.getSetting` 读。形状见 MARKET.md |
| `abi` | 否 | native 展示标识（`qt<大版本>-<编译器>-<架构>`，可按平台写对象）；**不作加载门槛**，缺失/不符都不拒绝。脚本插件不需要 |

最小支持版本声明：`api_version` 即要求的最低宿主 api；
另可选填 `min_wire_version`（整数，要求的最低宿主 wire，
当前宿主 wire=11）与 `min_app_version`（点分数字串，要求的
最低主程序版本，与市场 feed 同名字段同语义）。三者都是
「宿主 ≥ 声明值即加载、无上限」，不要写版本区间；缺省不声明
恒接受，写了但形态非法（负数/非整数/非点分数字）按无效
清单拒绝。市场 feed 版本条目另可填 `min_api_version`/
`min_wire_version`/`min_app_version`，下载前预检、包内
清单安装前复检，不足拒装且文案写明双方版本。

## 3. 兼容规则（最小支持版本）

- 只设最小支持版本：插件声明最低要求，宿主 api/wire ≥ 声明值
  即加载、无上限；往后宿主版本自动兼容旧插件，宿主演进有义务
  保持兼容。声明高于宿主才拒绝，拒绝文案写明双方版本。
- 当前宿主 api=1、wire=11，最小支持 wire=11：旧架构（wire ≤10、
  QDataStream 载荷、结构体直传 native 接口）不兼容，明确拒绝。
- `.proto` 字段只增不改：新字段用新字段号，删字段须 `reserved`
  号与名，禁止改类型/改语义；MsgType 编号与能力位只增不改，
  退役编号（40）永不复用。未知字段/未知消息类型/未知能力位
  一律容忍，不拒绝、不停用。
- 新功能靠能力位区分发给谁，不靠版本号猜。写插件时只声明你
  实际用到的能力位；读 proto 时对未知字段保持默认容忍
  （生成代码默认即如此，不要开严格未知字段检查）。

## 4. 握手 Hello 与能力位

host 进程加载你的插件后，主程序与 host 握手：host 按清单生成
`Hello{api_version（最低要求）, name, protocol_id, wire_version,
capabilities, min_host_wire}`，主程序回
`HelloAck{ok, reason, registration_id, host_wire_version,
host_api_version}`。能力位来自清单三字段：

| 位 | 清单字段 | 作用 |
|---|---|---|
| bit0 | `has_parser` | 注册外置解析器、进下拉框 (Ext)，拿到 registration_id 后才可被选中 |
| bit1 | `subscribe_msdu_info` | 订阅 MsduInfo feed（§8） |
| bit2 | `provides_windows` | 自带窗口：被选中时宿主隐藏自有五视图（tableview/goto/过滤/字段树/字节视图，TOPO 独立窗口不动），并在选择应用时（不等首帧）发 `ParserActivated{active=true}`，切走发 `false`；插件收到后自己开/关窗 |

无 `provides_windows` 时宿主不隐藏五视图、也不发激活通知，
你的 `ParseResult` 直接渲染在宿主界面里——多数解析器走这条。
native 对应可选接口 `IParserActivatedPlugin`，脚本对应
`on_parser_activated(active)`（仅 `provides_windows` 插件收到）。

其余线消息（Ping/Pong 心跳、Shutdown、ResetDissector 解剖重置、
RenderRequest/Response、GraphicsEventMsg/EventAck、RequestRedraw、
PluginMessage 总线）方向与语义见 `PROTOBUF_IPC.md` 消息表；
native/脚本侧入口在 §8–§10。单帧上限 1 MiB；超帧被流式丢弃、
不断开不停用（大 `ParseResponse` 超帧按协议错误停用插件，
字段树别无节制膨胀）。

## 5. native 插件从零（以 echo_parser 为例）

接口头在 `sdk/plugin_api/`，纯标准库。根接口 `IPlugin`
（id/display_name/version/description/author/initialize/shutdown
+ `query_interface` 查可选能力接口），能力接口按
`InterfaceKind` 查：Parser=1、Graphics=2、MsduFeed=3、
ParserActivated=4、DissectReset=5、Bus=6。虚表只尾部追加。
插件导出两个工厂符号（旧 QPluginLoader/IID 结构体接口不兼容，
无工厂符号的库加载时明确拒绝）：

```cpp
BPLC_PLUGIN_EXPORT bplc_plugin::IPlugin* bplc_create_plugin() {
    return new MyPlugin();
}
BPLC_PLUGIN_EXPORT void bplc_destroy_plugin(bplc_plugin::IPlugin* p) {
    delete p;
}
```

解析器实现 `IProtocolParserPlugin::create_parser()` 返回独立
`IParserInstance`，其 `parse(request_bytes, &response_bytes,
&error)` 入参是 `ParseRequest` 序列化字节、出参填
`ParseResponse` 序列化字节（§6）。完整可运行实现看
`sdk/examples/echo_parser/echo_parser.cpp`（接受所有帧、回演示
字段树）；图形 + 解析合一的完整例看 `cpp_coverage`。

### 独立构建（SDK 包内，Linux 已验证）

需要 protobuf 工具链：`protoc` 与运行库同大版本（宿主 vendored
的是 v36.2；生成代码与运行库不要混大版本，如 3.21 的生成代码
配 v36 头文件不兼容）。设 `PROTOBUF_ROOT` 指向 protobuf 安装
前缀（含 `bin/protoc`、`include/`、`lib/`）；若该前缀的
libprotobuf 依赖 abseil 静态库，再设 `ABSL_ROOT` 指向 abseil
安装前缀。以下命令在解压后的包根目录执行，把 echo_parser
构建成可安装的插件目录：

```bash
export SDK="$PWD/sdk"
export PROTOBUF_ROOT=/path/to/protobuf   # 改成你的安装前缀
export ABSL_ROOT=/path/to/absl           # 无 abseil 依赖时可不设
mkdir -p build/echo-parser/gen
"$PROTOBUF_ROOT/bin/protoc" -I"$SDK" \
    --cpp_out=build/echo-parser/gen "$SDK/plugin_wire.proto"
g++ -std=c++17 -fPIC -shared \
    -DPROTOBUF_MESSAGE_GLOBALS_TEMPORARY_OPTOUT \
    -I"$SDK/plugin_api" -Ibuild/echo-parser/gen \
    -I"$PROTOBUF_ROOT/include" ${ABSL_ROOT:+-I"$ABSL_ROOT/include"} \
    "$SDK/examples/echo_parser/echo_parser.cpp" \
    build/echo-parser/gen/plugin_wire.pb.cc \
    -Wl,--start-group -L"$PROTOBUF_ROOT/lib" -lprotobuf \
    ${ABSL_ROOT:+"$ABSL_ROOT"/lib/libabsl_*.a} \
    -L"$PROTOBUF_ROOT/lib" -lutf8_validity -Wl,--end-group \
    -lpthread -o build/echo-parser/libecho_parser.so
cp "$SDK/examples/echo_parser/plugin.json" build/echo-parser/
```

说明：

- `-DPROTOBUF_MESSAGE_GLOBALS_TEMPORARY_OPTOUT` 是 protobuf
  v36.2 的 ABI 开关，与宿主侧一致；换 protobuf 大版本时复核
  该宏是否还存在/需要。
- 系统包管理器装的共享 libprotobuf（如 `-lprotobuf` 能直接链上）
  可省 `ABSL_ROOT` 与 `--start-group` 一段；静态库单遍链接有
  顺序要求，abseil 的 `.a` 须包在 `--start-group/--end-group` 里。
- Windows 用 MinGW 工具链同理：产物 `echo_parser.dll`，
  链接段另加 `-ladvapi32 -ldbghelp`（后者在 `--end-group` 之后）。
  清单 `entry` 填裸名 `echo_parser` 时同一 zip 可放
  `libecho_parser.so` + `echo_parser.dll` 双平台二进制
  （feed 里 `platforms` 声明支持平台，见 §11）。
- 插件内部可用任意库（含 Qt 绘图生成 PNG，见 cpp_coverage），
  接口边界只认字节；但引入 Qt 就要自己保证目标机 Qt 运行库
  可用，纯标准库 + protobuf 是最省事的形态。

构建产物目录即插件目录：`plugin.json` + 入口库。打包成 zip
（根目录直接是 `plugin.json`，不要多套一层目录）即可离线安装
或上市场（§11）。

## 6. ParseRequest / ParseResponse 怎么填

`ParseRequest{seq, frame(BplcFrame), msdu_state, filter,
display_context}`：`frame.data` 是去转义后的帧体、`raw_wire`
原始线上字节、`meta` 物理层信息、`mpdu` 宿主已解的帧头字段；
`msdu_state` 是跨帧重组状态（你上一帧回传的原样带回，含
`reasm_proto` 代际标记，必须往返）；`filter` 是用户过滤条件；
`display_context{row_index, now_ms}` 是显示上下文。

`ParseResponse{seq, ok, result(ParseResult), msdu_state}`：

- `seq` 必须回填请求值；`msdu_state` 回传更新后的重组状态。
- 正常拒帧：`ok=true` 且 `result.accept=false` +
  `reject_reason`。`parse()` 返回 false / `ok=false` 是插件
  错误（协议错误路径，可能停用插件），不要用它表达拒帧。
- `result.raw_wire` 与 `result.payload_for_log` 必须原样回填
  请求帧的对应字节，宿主不兜底：两者都空的帧被 `.bin` 导出
  静默跳过，`payload_for_log` 空还让裸 hex 导出跳过、字段树
  坐标无基准（细节见 PROTOBUF_IPC.md「导入导出与字段树」）。
- 界面协议树与 CSV 字段树列渲染的是 `result.dissect_fields`
  （坐标相对 `payload_for_log`）；只填 `msdu.tree`（坐标相对
  `msdu_body`）界面不渲染、显示占位文案。两个都填或只填
  `dissect_fields`。字段树深度上限 64、节点 10000，超限按
  损坏响应停用插件；`severity` 0 无 / 1 提示 / 2 警告 / 3 错误。
- `result.msdu`（`present=true`）是进 TOPO/feed/列表的解析
  结果：`summary`、`tei_mac_pairs` 学习对、`topo_event` 等。
  feed 广播的就是这份 `MsduInfo`（不含 tree/msdu_body 两槽）。

### 回 topo_event（让 TOPO 正常显示）

- `mpdu.net_id` 是 TOPO 总闸：为 0 的帧不进 TOPO（只进列表与
  feed）。事件 `nid`/`epoch_ms`/`frame_index` 由宿主覆写。
- 拓扑事件填 `msdu.topo_event`（首事件）与
  `msdu.topo_extra_events`（多站点帧其余事件）。**不填 = 无
  事件**，TOPO 不产生节点变化。proto3 枚举缺省 0 是
  `DISCOVER_LIST` 不是「无事件」；裸 `kind=DISCOVER_LIST` 不带
  `nodes`/`routes` 等载荷按无事件处理，真实发现列表必须带载荷。
  每种 `kind` 的必填载荷见 `.proto` 枚举注释；
  `CCO_RESTART`/`STA_RESTART`/`CHANNEL_INFO` 是宿主内部记录，
  解析器不得填。`beacon.topo_event` 不进 TOPO。
- 哨兵值必须显式写：proto3 标量无 presence，填了 `msdu`/
  `topo_event` 后没写的标量读作 0 不是哨兵，宿主不猜。缺失
  字段写哨兵（`proxy_tei=0xFFFF`、速率/`link_type`/
  `restart_count=-1`、`module_type=0xFF`、`mme_type=0xFFFF`、
  `total_len=-1` 等，全表见 `.proto` 注释）。写错的后果具体：
  `restart_count` 不写读作 0 会被当真实重启计数采样。
- `simple_head=true` 且 `present=true` 时宿主还从 `topo_event`
  读信道观测（邻居速率/SNR/RSSI/代理），真实观测会把上报节点
  置在线——只能填帧内真实数据；每帧还采样发送方身份
  （`msdu_src_tei/mac`、`restart_count`），未知就留
  `msdu_src_mac=0` / `restart_count=0xFF`，不要填猜测值。

echo_parser 是最小演示（不填 `net_id`/拓扑事件，帧只进列表）；
要 TOPO 显示照上表补 `mpdu.net_id` + `msdu.topo_event` +
哨兵，端到端口径见 PROTOBUF_IPC.md「外置解析器与 TOPO/导入导出」。

## 7. js / lua 插件从零

脚本插件不需要构建：`plugin.json` + 入口脚本打 zip 即可。
入口脚本定义全局函数（形状细节与别名表见 HOST_API.md §3/§4）：

```js
function get_info() {
    return { protocolId: "MYPROTO_2024", displayName: "My Protocol" };
}
function parse(frame) {
    // frame.data: number[]；另有 meta/mpdu（proto 全字段 camelCase）/
    // msduState/filter/displayContext/rawWire/index/epochMs/topoEvent
    if (!frame.data || frame.data.length === 0)
        return { accept: false, rejectReason: "empty frame" };
    return {
        accept: true,
        summary: "MyProto: " + frame.data.length + " bytes",
        mpdu: { frameType: 1 },
        fields: [{ name: "MyFrame", value: "", relStart: 0,
                   relLen: frame.data.length, children: [] }]
    };
}
```

Lua 同形（`frame.data` 是 1-based 数组，字段名相同）。要点：

- `parse(frame)` 返回可带 `accept/rejectReason/summary/mpdu/
  fields/msduState/msdu/topoEvent`：`msdu` 是 `MsduInfo` proto
  全字段 camelCase（含 `teiMacPairs`、`topoExtraEvents`），
  顶层 `topoEvent` 等价 `msdu.topoEvent`、驱动 TOPO 与在网数
  （`kind` 可填可读字符串如 `"assocCnf"`，MAC 可填
  `"aa:bb:.."` 字符串）；未填标量保留宿主哨兵缺省（脚本侧不
  需要手写哨兵）。`raw_wire`/`payload_for_log` 由宿主回填，
  `msdu.present` 恒 true。`fields` 节点可带 `severity`，
  嵌套上限 64 层（JS/Lua 一致，超限该帧报错、后端仍可用）。
- 旧形状（只 `accept/summary/fields`、旧字段名别名）行为不变；
  新 proto 字段自动出现在对象里，返回对象里未知键被忽略。
- `host.*` API：`host.jumpToFrame(i)`、`host.getSetting(k, d)`、
  `host.getEnv(name)`、`host.showTable(...)`（仅 JS）、
  `host.sendPluginMessage(to, topic, text)`。全部 fire-and-forget、
  无返回值（getSetting/getEnv 除外），参数非法静默忽略。
- 回调（定义了才调）：`on_frame_selected(index, forceHistory)`、
  `on_msdu_info(msdu)`（§8）、`on_parser_activated(active)`、
  `on_dissect_reset()`、`on_plugin_message(from, topic, text)`。
- 图形脚本定义 `render(p, w, h)` + `on_event(type, x, y, button,
  modifiers, delta, width, height)`，`p` 是宿主 painter 桥
  （`clear/set_font/set_pen/fill_rect/draw_rect/draw_text` 等，
  见 js_graphics/lua_graphics 示例）；宿主把绘制结果转 PNG
  走同一条 RenderResponse 路径（§9）。
- 沙箱与预算：Lua 只开受限标准库（无 io/debug/os.execute，
  require 只限插件目录内、只接受文本 chunk）；每调用有预算
  （Lua 2 亿指令、JS 3 秒），超限该帧被拒、插件继续运行。
  细节见 MARKET.md。脚本在 worker 线程跑，不要做长阻塞。

最小可运行例：`sdk/examples/js_echo/`、`lua_echo/`（回显解析器）；
图形例 `js_graphics/`、`lua_graphics/`；面板例 `js_topo/`
（topo 面板 + settings）、`lua_diag/`、`lua_report/`。

## 8. 订阅 MsduInfo feed（二次分析）

帧周期、信号覆盖率一类二次分析订阅 feed，不需要自己做解析器：

1. 清单声明 `"subscribe_msdu_info": true`（握手能力位 bit1）。
   未声明一条都收不到。
2. 入口：native 实现 `IMsduFeedPlugin::on_msdu_info(bytes)`
   （`MsduInfoFeed` protobuf 字节）；js/lua 定义
   `on_msdu_info(msdu)`（proto 全字段 camelCase + `msdu.meta`，
   旧字段名别名保留，差异表见 HOST_API.md §3）。
3. 发送口径：只发被接受且 `msdu.present=true` 的帧；内容为
   标量 + 摘要 + TEI/MAC 学习对 + 拓扑事件，不含字段树与原始
   MSDU 体（两槽恒空）。内置与外置解析器都发：Ext 生效时广播
   其 `ParseResult` 里的 `MsduInfo`，来源看
   `FrameMeta.protocol` 插件位 `0x80`。广播给全部订阅者，
   解析器自己订阅也收到自己帧。
4. best-effort：无 seq、无确认、不重传，慢订阅者背压下被跳过；
   回调须快速返回。关联显示行用
   `(meta.epoch_ms, meta.ntb_timestamp, meta.arrival_us)`。

## 9. 图形面板与 PNG

- native：实现 `IGraphicsPlugin`（`has_graphics/preferred_size/
  render_png(w,h,&png,&error)/handle_event(GraphicsEvent 字节)`），
  `render_png` 回 PNG 字节（内部可用任意绘图库，含 Qt）；
  `handle_event` 返回 true 表示需要重绘；`set_redraw_callback`
  注入主动重绘回调，`set_dark` 收主题切换。完整例 cpp_coverage。
- js/lua：`render(p,w,h)` 用 painter 桥绘制，宿主转 PNG；
  线上同为 `RenderRequest{seq,width,height}` →
  `RenderResponse{seq,ok,image_png}`。
- 清单声明 `"graphics": true`（可再加 `"panel": "topo"` 等
  面板类型）；声明了但无图形实现 = 加载失败点名原因。
  native 有接口但 `has_graphics()` 返回 false 时进程内面板
  降级为 stats、解析保留。

## 10. 插件总线

插件间通讯经主程序中转、按插件 `name` 寻址，无直接 socket：
`PluginMessage{from,to,topic,payload}`，`from` 由主程序覆写
防冒充，目标不存在静默丢弃。限额：单条 payload ≤512 KiB、每
发送方 ≤100 条/秒，超限丢弃计数。入口：native
`IPluginBusAware`（`set_bus_sender` 注入发送函数 +
`on_plugin_message(from,topic,payload字节)`）；脚本
`host.sendPluginMessage(to,topic,text)` +
`on_plugin_message(from,topic,text)`（JS 文本 UTF-8，Lua 原始
字节串）。payload 不透明，约定 UTF-8 JSON 自行协商。

## 11. 打包、上市场与离线安装

插件包 = zip，根目录直接放 `plugin.json` + 入口文件（及你需要的
资源文件；`README.md` 放包内会在市场详情优先展示）：

```bash
cd build/echo-parser && zip -r ../echo-parser-1.0.0.zip plugin.json libecho_parser.so
```

- 离线安装：主程序「插件 → 插件市场 → 从文件安装」选 zip；
  校验清单有效 + 入口文件存在后装入
  `<程序目录>/plugins/<name>/`（AppImage 改用户数据目录）。
  同名重装 = 更新；`meta.json` 的 `enabled` 是用户启用开关。
- 上市场：市场 feed（`market.json`）每版本条目带 `version/url/
  sha256/size/min_app_version/updated_at/platforms`（形状见
  MARKET.md）。`sha256` 是 zip 文件的十六进制摘要，市场安装
  强制校验、对不上拒装，feed 条目没写有效 sha256 的版本不可
  安装——发布时算好填上：`sha256sum echo-parser-1.0.0.zip`。
  `platforms` 填支持平台（`linux-x86_64`/`windows-x86_64`/
  `linux-arm64`/`windows-arm64`/`macos-arm64`/`macos-x86_64`），
  缺省 = 全平台（脚本插件）；native 一个 zip 放多平台二进制 +
  裸名 `entry` 即可。`min_app_version` 是要求的最低主程序
  版本，低于它的宿主不装。
- zip 安全限制：条目路径不得绝对/带盘符/反斜杠/`..`；至多
  4096 条目、单条 64 MB、总计 256 MB，超限整包拒绝。
- 开发期免打包：把插件目录放进程序目录 `plugins/<name>/`
  （或 `--plugins-dir` 指定目录），重启/重载插件即加载；
  同名时后加载者胜（市场目录后于 CLI 目录）。

## 12. 示例索引

| 示例 | runtime | 演示什么 |
|---|---|---|
| `echo_parser` | native | 最小外置解析器：工厂符号 + ParseRequest/Response 字节 |
| `cpp_coverage` | native | 解析 + 图形面板（render 回 PNG）、topo 面板 |
| `js_echo` / `lua_echo` | js/lua | 最小脚本解析器：get_info + parse + 字段树 |
| `js_graphics` / `lua_graphics` | js/lua | 图形面板：render(p) + on_event |
| `js_topo` | js | topo 面板 + settings + host.jumpToFrame |
| `lua_diag` / `lua_report` | lua | diag/report 文本面板 |

示例均未声明 `subscribe_msdu_info`/`provides_windows`（能力位
缺省关）；要试 feed/自带窗口，在示例清单上加对应字段并实现
§8/§4 入口即可。

## 13. 故障排查

- 插件列表里状态不是 ready：状态串点名原因（清单无效/入口
  缺失/版本高于宿主/握手失败/host 退出等）。先核 `plugin.json`
  必填字段与 `entry` 文件是否真在包里、native 库依赖是否齐
  （`ldd` 看 not found）、工厂符号是否导出
  （`nm -D lib*.so | grep bplc_`）。
- 下拉框里没有你的协议：`has_parser` 没声明，或握手未 ready；
  只有声明且 ready 的插件才注册 (Ext) 条目。
- 选中后停采集：生效解析器崩溃/超时/协议错误（大响应超帧、
  字段树超预算、seq 不回填、返回非法 protobuf 都算协议错误），
  不自动回退；修好后重新选择协议。正常拒帧用
  `accept=false`，不要返回错误。
- TOPO 没节点：先查 `mpdu.net_id` 是否为 0、`topo_event`
  是否填了载荷、哨兵是否显式写（§6）。
- feed 收不到：`subscribe_msdu_info` 是否声明；拒帧与
  `present=false` 帧本来就不发。
- 导出丢帧/字段树占位：`raw_wire`/`payload_for_log` 没回填，
  或只填了 `msdu.tree` 没填 `dissect_fields`（§6）。
