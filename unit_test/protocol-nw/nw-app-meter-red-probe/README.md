# nw-app-meter-red-probe

南网应用层载荷内嵌电表帧的**整行标红判据**回归探针。

## 覆盖

- **公共模块**：内嵌帧的识别、校验和字段树都走 `src/protocol/common/nw_meter_frame.h`（底层是 `meter_frame.h` / `meter_frame_tree.h`，与 GW_2022 / GW_2026 同口径）。输出挂在「MeterFrame [N B]」分组下，分组值为识别出的规约名，失败字段 `severity = 3`。
- **标红判据**：`frame_crc_red()` 经 `app_check_failed_scan()` 判红，条件是 MeterFrame 分组内存在 `severity >= 3` 的字段。分组名或标红方式一改，「应红」用例就会失败。
- **期望规约**：先自动识别（645/698 须完整校验通过）。识别不出且起始符为 `0x68` 时，第 1、8 字节都是 `0x68` 选 645，否则选 698，再逐字段校验。698 地址第 3 字节为 `0x68` 的合法帧须识别为 698（G1）。
- **698 L bit14**：按千字节换算（公共模块口径）。换算后超出本载荷时判「长度域 L 与实际不符」并标红（G2）。

每个用例都在中文和英文显示下各跑一遍，NW_2021 与 NW_2026 解析器也各跑一遍。`--dump` 打印每个用例的 MeterFrame 子树。

## 用例

| 用例 | 内容 | 规约 | 期望 |
|---|---|---|---|
| A1 | 645 全帧 CS OK | DL/T 645 | 不红 |
| A2 | 645 CS 错 | DL/T 645 | 红 |
| A3 | 645 数据长度超出载荷 | DL/T 645 | 红 |
| B1 | 698 HCS/FCS OK | DL/T 698.45 | 不红 |
| B2 | 698 HCS 错 | DL/T 698.45 | 红 |
| B3 | 698 FCS 错 | DL/T 698.45 | 红 |
| B4 | 698 L 超出载荷 | DL/T 698.45 | 红 |
| G1 | 698 地址第 3 字节为 68H | DL/T 698.45 | 不红 |
| G2 | 698 L bit14 换算后超出载荷 | DL/T 698.45 | 红 |

载荷与 `test/lua-tshark/app_cases.json` 同源；B3、B4 由 B1 派生。

## 运行

```bash
QT_ROOT=/usr/lib/qt6 bash build.sh
./build/nw_app_meter_red_probe/nw_app_meter_red_probe   # exit 0 = 全部通过
```
