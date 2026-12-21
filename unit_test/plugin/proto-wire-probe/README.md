# proto-wire-probe

统一 protobuf 阶段1 回归：消息体全切 proto（wire 11）、兼容只设最小支持版本。

- wire-old：Hello `wire_version=10`（低于最小支持 11）⇒ 拒绝，HelloAck
  `ok=false` 且 reason 写明双方版本，状态文案同样带双方版本，不 ready；
- wire-future：Hello 与 Envelope 均为 wire 12、`min_host_wire=11` ⇒ 照常接受，
  解析全链可用（新插件跑在旧宿主）；
- api-new / min-host-new：声明的最低要求高于宿主 ⇒ 拒绝，文案含双方版本；
- wire-good：v11 全链 ParseRequest/Response 逐字段往返（summary / 字段树 /
  severity / 学习对 / topo / msdu_state / 插件位）；Hello 与 ParseResponse
  各带未知字段 99 照常接受；未知 MsgType 99 忽略计数不停用；伪造 Pong
  （seq 超前）计数、不停用；
- 信封单元：wire 10 解码拒绝且 error 含双方版本，wire 12 解码接受。

探针自复制为 `bplc-plugin-host`，`--socket` 进入 fake-host 模式，按清单
`wire_mode` 决定 Hello 版本声明。

```
bash build.sh                    # QT_ROOT=<Qt 前缀>
./build/proto_wire_probe/proto_wire_probe   # 期望 RESULT: ALL PASS (0 failures)
```

CI：`unit_test/ci/probe_suite.sh plugin/proto-wire-probe`（protocol-regression.yml runtime-probes-linux）。
