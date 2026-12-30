# golden

PacketEntry 块序列化 golden（盘块换页格式 `pser::encode_block` / `decode_block`）：合成 1/57/250/1000
条目块，与入库的 `v<block_version>_n<N>.bin` 比对。

## 构建与运行

```
./build.sh
mkdir -p build/run && cd build/run
../golden/golden --check ../..      # CI 门禁
```

`--check <dir>` 逐档检查：

1. 编码 → `decode_block` → 再编码，逐字节一致（无损往返、条目数正确）；
2. 当前读取器能解 `<dir>/v<ver>_n<N>.bin`（`<ver>` = `pser::block_version()`）；
3. 解出的 golden 用当前编码器重编码 == 本次编码（按内容比对：块内字符串池经 `qCompress`
   用系统 zlib，不同 zlib 实现压缩字节可能不同而内容相同；字节不同但内容相同时只打印 note）。

预期 `RESULT: ALL PASS (0 failures)`，exit 0。CI：`protocol-regression.yml` 的 `protocol-probes-linux` job。

## 格式有意变更时

`packetentry_serialize.h` 改了块格式就必须 bump `block_version()`（读取器只接受
22–25，旧版缺字段降级：v22 名字未索引、v22/v23 `sof_kind=None`、v22–v24 `slot_plan` 为空），
然后重录 golden 并删除旧版本文件（`v22/v23/v24_n57.bin` 旧块回退夹具除外；新版本升级时把上一版 `_n57` 留作夹具并在 `--check` ④里加上）：

```
cd build/run && ../golden/golden --record ../.. && git rm ../../v<旧版本>_n*.bin
```

格式变了却没 bump 版本 ⇒ 第 2/3 项失败（golden 解不出或内容不同）；bump 了没重录 ⇒
`golden v<新版本>_n<N>.bin present` 失败。

无参数运行保持旧行为：在 CWD 写 `v<ver>_n<N>.bin` 并打印 sha256，**不要在用例根目录无参运行**。

## 历史

归集时入库的是 v3 格式 golden（`v3_n*.bin`），格式已演进到 v20，旧文件早已无法被读取器解码、
再生字节也全部不同（README 记为"已过期"）。2026-11 起改为按 `block_version` 命名并重录 v20、
删除 v3 文件，同时加 `--check` 模式接入 CI。
2026-12-06：`block_version` 升到 21（`MsduInfo::business_id` u8→u16）后重录 v21、删除 v20 文件。
2026-12-11：`block_version` 升到 22（`MsduFieldNode::severity` 字段标红标志，GW_2026 应用层非法字段）后重录 v22、删除 v21 文件；合成条目每 4 条带一个 severity=3 节点，覆盖标红往返。
2026-12-19：`block_version` 升到 23（轻量索引补 name_set + 本地名字/集合表段）后重录 v23；
保留 `v22_n57.bin` 一份作旧块未索引回退夹具（name-index-probe 用），其余 v22 文件删除。
2026-12-22：`block_version` 升到 24（`MpduInfo::sof_kind` SOF 分类，合成条目全枚举轮换）
后重录 v24、删除 v23 文件；保留 `v22_n57.bin` 旧块回退夹具，读取器接受 22/23/24。
2026-12-29：`block_version` 升到 25（`MsduInfo::slot_plan` CCO 时隙分配，示波器时隙分割线保存重开不丢；合成条目每 5 条带一份规划）
后重录 v25、删除 v24 文件；保留 `v22_n57.bin` 旧块回退夹具，读取器接受 22–25。
2026-12-30：合成规划补 TDMA 时长（半数非 0）、截短标志（每 15 条一份 complete=false）与 MSDU 侧规划（每 15 条），重录 v25（格式未变，不 bump）。
2026-12-30：从历史提交恢复 `v23_n57.bin`、`v24_n57.bin`，与 `v22_n57.bin` 一起作旧块回退夹具；`--check` 新增第④项：三份旧块能被当前读取器解出，缺失字段按降级口径（v22/v23 `sof_kind=None`，v22–v24 `slot_plan` 为空）处理后，与当前合成条目内容一致。
