# plugin-proxy-fallback-probe

外置解析器失效不回退:插件协议不可用时,代理拒收并点明
"plugin unavailable",不拿同 id 内置或其他协议顶替(用户 2026-12-19
定:崩溃/超时停采集、用户重新选择,不自动回退续跑)。

## 机制

- 直接构造 `PluginParserProxy`(无运行时、无 host 进程),喂 BEACON 帧
  (帧构造抄 plugin-unregister-fallback-probe 的 build_frame)。
- GW_2022 好/坏 CRC 帧 → 一律拒收 "plugin unavailable",不经内置解析。
- GW_2022 注册一个 Ext 条目(计数替身)后仍拒收,替身 0 次调用。
- 无内置的新 id PROBE_PURE_NEW → 同样拒收。

## 运行

```bash
./build.sh
./build/plugin_proxy_fallback_probe/plugin_proxy_fallback_probe
```

预期 `RESULT: ALL PASS (0 failures)`,exit 0。
旧代码跑本探针:好帧被内置回退接受,断言 FAIL。
