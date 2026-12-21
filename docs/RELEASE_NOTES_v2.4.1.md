# 发版说明 v2.4.1 / Release Notes v2.4.1

自 v2.4.0 以来：应用层地址显示字节序修正。
Since v2.4.0: application-layer address display byte-order fixes.

## 应用层地址显示序 / Application-layer address display order

- 电能表地址小端传输，字段树显示翻转；站点地址大端传输，保持帧内顺序。国网与南网、程序与脚本一致。
  Meter addresses are little-endian on the wire and shown reversed; station addresses are big-endian and shown in frame order. GW and NW, program and scripts agree.
- 发生事件站点地址与设备地址按电表类翻转；源、目的地址，设备标识，台区地址与正确隶属中心地址保持帧序。
  Event station address and device address are reversed as meter-class; source/destination, device identifier, area address and correct-affiliation centre address keep frame order.
- 链路层与管理层地址未改；六四五与六九八内层地址原本已倒序，未重复翻转。
  Link and management layer addresses are unchanged; inner 645/698 addresses were already reversed and are not flipped again.

## 升级须知 / Upgrade notes

- 仅显示序修正，无盘块格式与插件接口变化。
  Display-order fix only; no disk-block or plugin-interface change.
- `update.json` 的 `latest-version` 在 Release 资产就绪后抬到 `2.4.1`。
  `latest-version` in `update.json` is raised to `2.4.1` once release assets are ready.
