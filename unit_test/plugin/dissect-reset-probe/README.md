# dissect-reset-probe (A-9)

解剖重置广播 `ResetDissector`（arch `c52ed850` 移植）的发送门控。
新采集/回放/协议切换/导入重建分发器时，MainWindow 调
`PluginManager::reset_dissectors()` 广播，插件清跨帧状态（外置解析器
重组、feed 订阅者累计等）；脚本全局 `on_dissect_reset()`、native 可选
接口 `IDissectResetPlugin::dissect_reset()`。本探针只验 manager 侧
广播门控（MainWindow 挂点靠代码复核，不建 MainWindow，同 A-1/A-2
探针取舍）。

## 机制

- 可执行文件自复制为 `bplc-plugin-host`，`--socket` 参数进入 fake-host
  模式（同 A-2 探针的做法）。
- fake host 按清单声明发 Hello；收到 `ResetDissector` 后往插件目录的
  `reset.txt` 追加一行，供主程序侧断言到达与次数。
- 两个夹具：
  - `a9-ready`：声明 `has_parser` → ready 并注册；
  - `a9-silent`：清单带 `no_hello:true`，fake host 只连接不发 Hello
    → 运行时存在且 connected（`connected.txt` 落盘证明），永不 ready。

## 断言

1. `reset_dissectors()` 后 ready 的 fake host 收到一次；
2. 再广播一次，第二次也到达（每次重建都清状态）；
3. 未 ready 的运行时什么都收不到。

## 运行

```bash
bash build.sh   # ASan+UBSan 构建到 ./build/dissect_reset_probe/
./build/dissect_reset_probe/dissect_reset_probe
```

预期 `RESULT: ALL PASS (0 failures)`，exit 0。
`probe_suite.sh` 的 `p_plugin_dissect_reset_probe` 同样跑它。
必须以 ASan+UBSan 构建运行（build.sh 已加）。
