# host-error-probe (A-10)

host 异常隔离：native 插件 `parse()` 抛 C++ 异常时，`PluginHost`
接住并以 `accept=false` + `plugin exception: <what>` 回复，host
存活、后续请求照常应答。修复前异常穿过 host 事件循环
`std::terminate` 杀掉 host 进程，帧丢失、插件被当崩溃停用。
通知类入口（`on_msdu_info` / `on_parser_activated` /
`on_dissect_reset` / `on_plugin_message`）与图形入口
（render/图形事件）同样隔离（告警或失败回复）。

## 机制

真实链路（非 fake host）：

- `thrower/` 是探针自带 native 插件，`parse()` 隔次抛
  `std::runtime_error("boom from thrower")`，偶数次正常 accept
  （结构同 `src/plugin/examples/echo_parser`）。
- `build.sh` 构建三样：探针 exe（ASan+UBSan）、thrower 动态库、
  真实 `bplc-plugin-host`（`PLUGIN_HOST` 环境变量已给则复用，
  probe_suite/CI 走这条），并把 host 与动态库拷到探针 exe 旁。
- 探针运行时把动态库拷进临时插件目录作夹具，经
  `PluginManager::load_all` 拉起真实 host，worker 线程调
  `parse_via_plugin` 两次。

## 断言

1. 第一次 parse 有回复（`parse_via_plugin` 返回 true），
   `accept=false`，`reject_reason` 含 `plugin exception:` 与
   `boom from thrower`；
2. 插件仍注册在册（host 没死、没被停用）；
3. 第二次 parse 照常应答且 `accept=true`。

## 运行

```bash
bash build.sh   # 构建到 ./build/host_error_probe/(含 host 与 thrower 库)
./build/host_error_probe/host_error_probe
```

预期 `RESULT: ALL PASS (0 failures)`，exit 0。
`probe_suite.sh` 的 `p_plugin_host_error_probe` 同样跑它。
