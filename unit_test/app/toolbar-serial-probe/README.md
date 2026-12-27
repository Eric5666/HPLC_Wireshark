# toolbar-serial-probe

工具栏彩色多色字体图标(`src/app/toolbaricons.*`,Material Icons 子集字体
分层叠色)与串口拔插差集/防抖纯逻辑(`src/app/serialwatch.h`)的回归探针。

覆盖:字体加载与族名、12 个枚举图标渲染非空且至少两色、禁用转灰降透明、
暂停 On 态与 Off 不同、QIcon 多倍图;快照规范化/差集(增删带描述)、
防抖状态机假快照(基线不报、单次变化不报、连续两次一致才报、抖动回退、
描述变化不报、同报增删、重置基线)。

```sh
QT_ROOT=~/qt/6.11.3/gcc_64 bash build.sh
QT_QPA_PLATFORM=offscreen ./build/toolbar_serial_probe/toolbar_serial_probe
```

真机拔插、Windows 通知横幅、GNOME 托盘不在本探针范围(需真机验证)。
