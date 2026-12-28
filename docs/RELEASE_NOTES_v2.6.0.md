# 发版说明 v2.6.0 / Release Notes v2.6.0

自 v2.4.5 直升 v2.6.0，无 v2.5：界面彩色图标与方块圆角布局、信道示波器、拓扑动画、串口拔插通知，以及南网 SNID 口径修正与全仓枚举化。
From v2.4.5 straight to v2.6.0, with no v2.5: colourful icons and rounded-card layout, channel oscilloscope, topology animation, serial hot-plug notices, plus the NW SNID correction and repo-wide enum conversion.

## 界面 / Interface

- 工具栏改彩色多色字体图标（Material Icons 子集分层叠色绘制）；主界面与拓扑窗口各面板装进方块圆角容器，块间留间隙分层。
  The toolbar uses colourful layered Material Icons glyphs; main-window and topology panels sit in rounded-card containers with gaps between blocks.
- 状态流水线同步窗口标题后缀与托盘悬浮明细，捕获状态一眼可见，无帧时恢复原标题。
  The status pipeline is mirrored in the window-title suffix and tray hover detail, restoring the plain title when no frames are captured.

## 信道示波器 / Channel oscilloscope

- 双泳道（载波 / 无线）信道占用示波器，可停靠也可独立展开为浮动窗口；时间轴为与帧列表 Time 列同源的绝对时间，持续平滑滚动，历史可翻看至首帧。
  A dual-lane (carrier / RF) channel-occupancy oscilloscope, dockable or floating; its absolute time axis shares the frame list Time source, scrolls continuously, and history reaches back to the first frame.
- 时基 1/2/5 步进、最细 1ms/格，测量双光标、框选、键盘与十字线齐全，悬浮显示字段树；聚合占用测量与悬浮解压在工作线程完成，主线程只绘制与交互。
  Timebase steps 1/2/5 down to 1 ms/div, with dual measurement cursors, box selection, keyboard control, crosshair and hover field tree; aggregation and hover decoding run on worker threads, the main thread only draws and interacts.

## 拓扑动画 / Topology animation

- 蜜蜂、喇叭与红叉动画：去程未播放不飞回程，回程等去程到达再飞，合并计数徽标；中继转发同样播放并带标记。星形布局子节点围绕父节点且不重叠，千节点动画走工作线程布局与静态层缓存。
  Bee, horn and red-cross animation: no return flight without an outbound one, returns wait for arrival, merged counts get a badge, relayed frames animate with a marker. Star layout rings children around parents without overlap; thousand-node animation uses worker-thread layout and a static-layer cache.
- CCO 单双模与站点同一检测逻辑与显示；无无线证据时显「未见无线」，不称单模。
  CCO single/dual-mode detection and display match stations; with no RF evidence it shows "no RF seen" rather than claiming single-mode.

## 串口通知 / Serial notices

- 串口新接入与拔出系统通知，带端口名与描述，设置可关、默认开；捕获中拔掉停捕获，重插不自动重连。
  System notices on serial plug and unplug with port name and description, on by default and switchable in settings; unplugging during capture stops capture, replugging does not auto-reconnect.

## 协议修正与枚举化 / Protocol fixes and enums

- 南网 SNID 五位仅 SPLC 标准版本号 2 合并高位，NW2021 去除保留位合并，程序与脚本口径一致。
  The five-bit NW SNID merges its high bit only under SPLC standard version 2; NW2021 no longer merges the reserved bit, in program and scripts alike.
- 全仓类型判断裸数字改枚举 / 具名常量（脚本具名常量对齐），行为与线格式不变；界值按用途命名并注文档表号。
  Bare numeric type comparisons across the repo became enums / named constants (scripts aligned), with behaviour and wire format unchanged; bounds are named by purpose with document and table references.

## 升级须知 / Upgrade notes

- 盘块格式与插件接口不变，旧抓包与现有插件照常使用。
  Disk-block format and plugin interface are unchanged; existing captures and plugins keep working.
- 南网保留字段名改 RSV 加序号（按出现顺序编号），存量显示过滤器若引用旧保留字段名将失效，需改用新名。
  NW reserved fields are renamed to RSV plus a sequence number in appearance order; saved display filters referencing the old reserved names will stop matching and need the new names.
- SNID 口径变化见上：除 SPLC 标准版本号 2 外，其余南网帧的 SNID 显示值可能与旧版不同。
  SNID handling changed as above: displayed SNID values for NW frames other than SPLC standard version 2 may differ from earlier releases.
- `update.json` 的 `latest-version` 在 Release 资产就绪后抬到 `2.6.0`。
  `latest-version` in `update.json` is raised to `2.6.0` once release assets are ready.
- Windows 真机尚未验证本版界面动画与通知，欢迎反馈。
  This release's interface animation and notices are not yet verified on a real Windows machine; feedback is welcome.
