# 发版说明 v2.4.3 / Release Notes v2.4.3

自 v2.4.2 以来：信标条目与管理消息回退警告注释去重。
Since v2.4.2: de-duplicated fallback warning notes on beacon entries and management messages.

## 修正 / Fixes

- 国网版本回退解析中，信标条目父分组与管理消息父分组保留警告色与说明，条目头与消息类型子节点不再重复警告色与注释。父分组严重度不变，异常清单口径不变。
  In GW version-fallback parsing, the beacon-entry and management-message parent groups keep the warning colour and note; the ItemHead and MMType child rows no longer repeat them. Parent severity is unchanged, so the anomaly list is unaffected.

## 升级须知 / Upgrade notes

- 盘块格式与插件接口不变。
  Disk-block format and plugin interface unchanged.
- `update.json` 的 `latest-version` 在 Release 资产就绪后抬到 `2.4.3`。
  `latest-version` in `update.json` is raised to `2.4.3` once release assets are ready.
