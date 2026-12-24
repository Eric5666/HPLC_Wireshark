# 发版说明 v2.4.5 / Release Notes v2.4.5

自 v2.4.4 以来：南网信标站点能力条目补 RF 跳数字段，精简条目坐标修正，网站与手册补过滤前缀说明。
Since v2.4.4: NW beacon station-capability entries gain the RF hop field, lite-entry coordinates are corrected, and the site and manuals document the filter prefixes.

## 修正 / Fixes

- 站点能力条目内容字节十一高四比特为链路上 RF 跳数：NW2021 与 NW2026 程序侧原误标保留、脚本侧缺节点，四处补齐，尾部保留重新编号。
  The high nibble of content byte 11 in station-capability entries is the RF hop count: previously mislabelled as reserved in the program and missing in the scripts for both NW2021 and NW2026; all four places are fixed and the trailing reserved field is renumbered.
- 精简条目 RF 跳数、CSMA 开始与长度坐标原少两字节，程序与脚本修正；载波频段取值坐标与精简层级数掩码一并修正。
  Lite-entry RF hop, CSMA start and length coordinates were two bytes short in program and scripts and are corrected, together with the carrier-band value coordinate and the lite level mask.
- 网站与中英文手册补字段名前缀、消息名前缀与带加号前缀的过滤说明，含普通词默认不匹配名字、中文反查英文节点与名称归一化。
  The site and both manuals now document the field-name, message-name and plus filter prefixes, including plain terms not matching names by default, Chinese terms matching English nodes, and name normalization.

## 升级须知 / Upgrade notes

- 盘块格式与插件接口不变。
  Disk-block format and plugin interface unchanged.
- `update.json` 的 `latest-version` 在 Release 资产就绪后抬到 `2.4.5`。
  `latest-version` in `update.json` is raised to `2.4.5` once release assets are ready.
