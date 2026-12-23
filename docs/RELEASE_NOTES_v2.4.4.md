# 发版说明 v2.4.4 / Release Notes v2.4.4

自 v2.4.3 以来：信息列补块大小与无线选项、导出与列表信息列同源、提示文案裸表号补文档名、主界面清空一并清原始数据显示。
Since v2.4.3: Info column gains PB size and RF option, CSV Info shares the list implementation, prompt texts cite protocol documents, and Clear now also clears the RAW DATA view.

## 修正 / Fixes

- 起始帧信息列补物理块大小，无线帧显示调制编码与选项；块大小无效时省略。
  SOF Info now shows PB size; RF frames show MCS and Option; an invalid PB size is omitted.
- 导出表格信息列改调与界面列表同一实现：信标补全速率与块大小，普通起始帧补校验后缀。
  CSV Info now uses the same implementation as the packet list: beacons gain rate and PB size, plain SOF gains the CRC suffix.
- 提示文案中的裸表号补协议文档名，中英文、程序与脚本同步，无逻辑改动。
  Bare table numbers in prompt texts now cite their protocol documents, in both languages and on both program and script sides; no logic change.
- 主界面点击清空时一并清原始报文显示与右键复制缓存，此前只清协议树与十六进制视图。
  Clear now also clears the RAW DATA view and its copy cache; previously only the protocol tree and hex view were cleared.

## 升级须知 / Upgrade notes

- 盘块格式与插件接口不变。
  Disk-block format and plugin interface unchanged.
- `update.json` 的 `latest-version` 在 Release 资产就绪后抬到 `2.4.4`。
  `latest-version` in `update.json` is raised to `2.4.4` once release assets are ready.
