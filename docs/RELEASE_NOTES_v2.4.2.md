# 发版说明 v2.4.2 / Release Notes v2.4.2

自 v2.4.1 以来：信息列分类、字段树单位、信标高亮与版本回退解析。
Since v2.4.1: Info-column classification, field-tree units, beacon highlight, and version-fallback parsing.

## 修正 / Fixes

- 信息列训练帧与多站判据分协议，国网不再套南网坐标；分类由解析器给出，列表与导出信息列一致，含校验后缀。
  Training and multi-station Info criteria are per-protocol; GW no longer uses NW coordinates. The parser supplies the classification and list and export agree, including CRC suffixes.
- 字段树单位移至数值右侧，不再写在字段名左侧。
  Field-tree units sit right of values, not in field names.
- 未识别信标条目载荷补字节范围，联动高亮恢复。
  Unknown beacon-entry payloads carry a byte range again, restoring linked highlight.

## 版本回退解析 / Version-fallback parsing

- 旧版帧中旧版保留、新版定义的信标条目与管理消息按新版解析：国网标二级警告并进异常清单，南网不警告。校验失败不回退，脚本回退默认关闭、显式开启才生效。
  Entries and management messages reserved in the old version but defined in the new one are parsed per the new version: GW marks a level-2 warning entering the anomaly list, NW does not warn. No fallback on CRC failure; script fallback is off by default.

## 升级须知 / Upgrade notes

- 盘块格式升二十四版，旧二十二、二十三版可读，分类降级为空。插件接口不变。
  Disk-block format is v24; v22/v23 remain readable with empty classification. Plugin interface unchanged.
- `update.json` 的 `latest-version` 在 Release 资产就绪后抬到 `2.4.2`。
  `latest-version` in `update.json` is raised to `2.4.2` once release assets are ready.
