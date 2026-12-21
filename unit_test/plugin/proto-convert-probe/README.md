# proto-convert-probe

统一 protobuf 阶段 0（契约与转换层）探针：域结构体 ↔ `plugin_wire.proto`
message 经序列化字节往返后逐字段等值。

覆盖：PhysicalMeta / MsduState（reasm_proto）/ MpduInfo（74 字段 +
sof_stations）/ TopoEvent（全字段 + 哨兵缺省）/ MsduInfo（含 tree 与
feed 不带 tree 两路）/ BplcFrame / ParseFilter / ParseResult
（display_delta_us）/ GraphicsEvent / DisplayContext / ParseRequest 与
Hello 消息形状 / 字段树深度预算拒绝 / 未知 proto 字段容忍。

每结构体全字段填充互异值，含此前 QDataStream 路径悄悄丢弃的字段
（PhysicalMeta 8、MpduInfo 17、TopoEvent 19 等），防 A-1 式丢字段回归。

运行：`bash unit_test/ci/probe_suite.sh plugin/proto-convert-probe`
（ASan container-overflow 误报说明见 probe_suite.sh 该条目注释）。
