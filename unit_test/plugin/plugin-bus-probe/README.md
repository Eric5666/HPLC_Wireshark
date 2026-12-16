# plugin-bus-probe（插件间通讯总线）

插件间通讯最小总线（arch `c52ed850` 移植）的 manager 侧路由：
插件按名（`plugin.json` 的 `name`）互发 `PluginMessage`，主进程
中转——`route_plugin_message` 信号广播 + host→host 直投（自寻址
不直投），MainWindow 经信号补投进程内引擎实例，同名多实例全部
收到。`from` 不信线上自报，manager 按运行时清单名覆写（防冒充）。
脚本侧 `host.sendPluginMessage(toName, topic, text)` +
`on_plugin_message(from, topic, text)`；native 经
`IPluginBusAware`。本探针不建 MainWindow（同 A-1/A-2 取舍），
只验 manager 路由与门控。

## 机制

- 可执行文件自复制为 `bplc-plugin-host`，`--socket` 参数进入
  fake-host 模式（同 A-2 探针的做法）。
- fake host 按清单声明发 Hello；收到 `PluginMessage` 后把
  `from|topic|payload` 逐行追加进插件目录 `bus.txt`，原始字节
  另追加 `bus_raw.bin`（供 NUL payload 核对）。
- 插件目录出现 `trigger.txt`（内容 `to|topic|text|from`）时，
  fake host 按内容发一条 `PluginMessage` 并删触发文件——确定性
  触发 host 侧发送，不靠时序。`text` 特殊值：`@oversized` =
  上限+1 字节（手写原始帧模拟恶意 host，见下）、`@nul` = 含
  NUL 字节串。
- 三个夹具 `bus-a` / `bus-b` / `bus-c` 均声明 `has_parser` →
  ready 并注册（`bus-c` 专供超大原始帧，会被帧长守卫停用）。

## 断言

1. `send_plugin_message("bus-b", ...)` 投递到达，内容完整；
2. 发往未知名字返回 false；
3. `bus-a` 发给 `bus-b` 且 `from` 冒充 `evil-name`：`bus-b`
   收到的 `from` 被覆写为 `bus-a`，信号 `from` 同为 `bus-a`；
4. `bus-a` 自寻址：信号照常发出，但 host→host 不直投；
5. 防灌限额（1 MiB/条、100 条/秒/发送方）：超大 payload 经
   `send_plugin_message` 返回 false 且不投递；`bus-c` 手写超大
   原始帧（总线 payload 上限与 IPC 帧上限同为 1 MiB，真实 host
   编不出此帧）被帧长守卫拦截，目标收不到、信号不发；同发送方
   突发 150 条恰放行 100、目标恰收 100，另一发送方不受影响；
6. 含 NUL 的 payload 经 route 字节原样到达（`bus_raw.bin` 核对）。

## 运行

```bash
bash build.sh   # ASan+UBSan 构建到 ./build/plugin_bus_probe/
./build/plugin_bus_probe/plugin_bus_probe
```

预期 `RESULT: ALL PASS (0 failures)`，exit 0。
`probe_suite.sh` 的 `p_plugin_plugin_bus_probe` 同样跑它。
必须以 ASan+UBSan 构建运行（build.sh 已加）。
