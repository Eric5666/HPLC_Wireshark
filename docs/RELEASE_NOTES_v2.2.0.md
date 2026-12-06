# 发版说明 v2.2.0

自 v2.1.0 以来共合入 **116 笔提交**（fix 48 / docs 35 / feat 8 / chore 8 / test 7 / 其他 10）。本版主线是 **国网 HDC2.0（GW_2026）按 4-2 V6 全面对齐**：C++ 解析器与 Wireshark Lua 解剖器同口径，并补齐应用层字段树。

## 升级须知

- `update.json` 的 `latest-version` 在 Release 资产就绪后抬到 `2.2.0`，内置更新器随即提示升级。
- 无配置项删除或改名；`config.ini` 可直接沿用；旧抓包可直接打开。
- 内部盘块格式 `block_version` 20 → 21（`MsduInfo::business_id` u8→u16）。盘块只存在于会话临时目录、进程结束即清理，不影响用户文件。
- 部分 GW_2026 Lua 过滤器字段名有变化（如 RF SACK byte8 由 `sack.rsv0` 改为 `gw_2026.sack.rf_rsv8`；gw_2026 删除死字段 `sack_pb_count`，gw_2022 保留）。依赖旧过滤器表达式的着色规则需同步。

## GW_2026（HDC2.0）协议解析

- 按 4-2 V6 对齐 MAC/物理层：表7/12/14/21/24/27/36/96-101；信标按 V6 表21 分版本；表83 邻居条目 Option、MMType 16bit 分发；表99 载荷调制参数 LSB-first。
- **P6 聚合 MAC 帧拆分**，R1/R2 PB 规格约束。
- 应用层字段树：新增 7 个业务 ID、PacketID 安全机制掩码（16bit 整值 + business_id 子字段）；0x0005/0x0020/0x00E6 上行按表16 确认报文渲染；六个非标业务 ID 显示名加注「（非标）」。
- 表52 只解析首个任务与首个数据项，其余字节占位显示，不做边界猜测；表78/79 过零 NTB 差值按规约不丢值并标注异常。
- 0x00E7/0x00E8 上行补 CRC16 校验域（MODBUS，小端存储）。
- SACK：`ack_rx_pb_num`/保留位按各协议分别定义；RF SACK 保留位掩码修正。
- 截断帧一律「保留并标注」，各分支入口截断节点与 C++ 同口径。
- 全量核对 V6-2 原稿表号（C++ 28 处、Lua 22 处）。

## Wireshark Lua 解剖器

- gw2026 Lua A/B 批对齐 V6（位域显示、相线双语义等）；报文头长度改 uint16 + 掩码 0x0FC0。
- 修复位域字段重复掩码（26 处改传原字节）、`mme_bl_train_band`/`sof_train_band` 跨字节掩码、app-header 位字段显示。
- 修复 OFDMA/TDA PB 大小告警格式串导致整帧解析中断的问题。
- gw2022 Lua 应用层报文 ID 值表补齐至与 C++ 一致（30 项），非标 ID 同步加注。

## 工具与回放

- 新增 `tools/frame_wrap`：原始报文 → 0x3C/0x3E 封装 GUI 工具。
- 回放时间戳保持一致（#30），回放格式历史措辞清理（#31）。

## 质量门禁

- gw2026 dissect 探针 489 条（zh/en/C 三语言 locale 全过）、gw2026-mme-probe 接入 protocol-regression、无头字段探针接入 CI。
- 存储 golden 按 `block_version` 21 重录。

## 已知说明

- NTB 时钟维持 25 MHz（40 ns/tick）。
- 内置更新器不校验安装包 SHA-256；`SHA256SUMS.txt` 随 Release 发布，供下载页手动核对。
