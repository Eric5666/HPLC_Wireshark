# compat-probe

统一 protobuf 阶段 4 兼容探针：钉死最小支持口径。

- 模拟未来宿主（api=2/wire=12，经 `plugin_ipc` 判定函数注入，
  不改生产版本号）加载旧插件（api=1/wire=11）接受；声明高于
  宿主拒绝且文案含双方版本；wire 低于最小支持拒绝。
- 未知能力位忽略不拒（已知位照常注册/订阅/解析）；只有未知位
  或旧版 Hello（capabilities/min_host_wire 缺席）ready 不注册。
- 能力不足降级标注：无 provides_windows/subscribe 的旧插件
  caps 断言 + 不收 feed；js 后端 api 过新、声明 graphics 无
  render 的 initialize 失败文案。
- 其余消息未知字段容忍；ParseResponse 不填 topo_event 无幻影。

与既有探针去重：拒绝三路/未知 MsgType 见 proto-wire-probe，
能力位注册见 hello-capabilities-probe，订阅门控见
msdu-feed-probe，TOPO 端到端见 ext-topo-probe，激活门控见
parser-activation-probe。

运行：`bash build.sh` 后在运行目录执行 `compat_probe`
（自复制为 bplc-plugin-host 充当 fake host），或经
`unit_test/ci/probe_suite.sh plugin/compat-probe`。
预期 `RESULT: ALL PASS (0 failures)`。
