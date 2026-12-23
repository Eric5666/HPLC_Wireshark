# 字段契约 P2 Ext→TOPO 端到端探针

验证外置（Ext）解析器回的 `ParseResult` 经真实链路驱动 TOPO：
进程外 fake host（自复制为 `bplc-plugin-host`，按请求帧首字节
opcode 回不同 `ParseResult`）→ 真实 `PluginManager` +
`PluginParserProxy` → `PacketEntry`（`prepare_entry` 同口径）→
`make_topo_frame_input` → 真实 `TopoReplayWorker`，断言节点
入网中/在线/离线与在网数口径（只算 `status==Online` 的 STA，
不含 CCO TEI=1/入网中/离线）。

## 运行

```bash
bash build.sh   # ASan+UBSan 构建到 ./build/ext_topo_probe/
./build/ext_topo_probe/ext_topo_probe
```

`probe_suite.sh` 的 `p_plugin_ext_topo_probe` 会构建并运行它，
CI 在 protocol-regression 的 runtime probes 清单里。

## 场景

- 关联请求（pending）/关联确认 + `topo_extra_events` 多事件/
  离网指示：在网数逐步断言。
- 不填 `topo_event` + `simple_head`、显式 `kind=OTHER` 裸填与
  契约填 + `simple_head`：不产生幻影发现列表、不假复活离线节点
  （字段契约 P0 回归；旧代码无条件转换时假复活断言 FAIL）。
- 真实信道观测（`proxy_tei` 站点属性 + 邻居接收率）正常复活并
  校正 parent，留 ChannelInfo 复活记录。
- 普通数据帧发送方身份复活、断电离线/上电只记录、发现列表
  复活、`net_id=0` 总闸、空 extra 元素无幻影重启事件。
- 导出往返变体：`raw_wire`/`payload_for_log` 回填与否决定
  `.bin`/裸 hex 文本导出是否跳帧（契约钉死现状，见
  `src/plugin/docs/PROTOBUF_IPC.md`「外置解析器与 TOPO/导入导出」）。
