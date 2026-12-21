# ipc-decode-probe

插件 IPC 反序列化防护回归探针（proto 口径，wire 11）。插件宿主进程不可信，
它发来的 `ParseResponse` 在主程序里经 protobuf 解析 + `plugin_proto_convert`
转换。防护面：

- 字段树深度 64 / 单棵树节点 10000 预算在转换层执行，超限按损坏响应处理；
- 极深嵌套由 protobuf 解析器递归上限先行拒绝，不栈溢出；
- 长度前缀声明巨额（`0xFFFFFFFD`）而正文截断：解析失败，不巨额分配；
- 截断切在长度定界字段中间必解析失败；切在字段边界至多得到部分结果，
  绝不等于完整结果、不崩溃。

损坏响应（解析失败或转换预算超限）⇒ parse 失败、丢弃结果并停用插件
（状态 `protocol-error-disabled`）；坏 Envelope 与坏帧长的停用原因文案可区分。

用例：

1. 单元（每例 fork 子进程解码；非 ASan 构建子进程 `RLIMIT_AS=1 GiB`）：
   完整往返逐字段相等（含 `MsduFieldNode.severity` 0-3 档）；64 层 / 10000 节点
   接受，65 层 / 10001 节点拒绝；5 万层嵌套拒绝；各字段巨额长度拒绝；
   `ParseFilter.nid_list` 巨额长度；截断拒绝或部分结果。
2. 端到端：探针把自己复制成 `bplc-plugin-host` 充当恶意宿主（对每个 ParseRequest
   回插件目录里的 `response.bin`，可解析的改真 seq、不可解析的原样发），
   `PluginManager` 真实收包：合法响应照常；巨额长度 / 深嵌套 / 10001 节点 /
   截断 ⇒ parse 失败、无半棵树、插件停用、主程序不崩，其他插件不受影响。

```
bash build.sh                    # QT_ROOT=<Qt 前缀>
./build/ipc_decode_probe/ipc_decode_probe   # 期望 RESULT: ALL PASS (0 failures)
```

CI：`unit_test/ci/probe_suite.sh plugin/ipc-decode-probe`（protocol-regression.yml runtime-probes-linux）。
