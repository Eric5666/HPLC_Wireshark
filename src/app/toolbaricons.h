/// @file toolbaricons.h
/// @brief 主窗口工具栏彩色多色字体图标(分层叠色绘制 Material Icons 字形)
/// @details 图标字体:Material Icons Regular 1.017(Google,Apache-2.0),
///          子集化后随仓嵌入资源(见 iconfont/LICENSE-MaterialIcons.txt 与
///          iconfont/README.md,含上游版本/校验和/码点表)。每个图标由
///          2-3 层同/不同字形叠色(缩放/偏移/裁剪)生成 QIcon,含
///          Normal/Active/Selected/Disabled 与 On/Off 状态及多倍图;
///          多色为固定配色,深/浅主题切换无需重刷,禁用态转灰。
#ifndef BPLC_TOOLBARICONS_H
#define BPLC_TOOLBARICONS_H

#include <QIcon>
#include <QPixmap>
#include <QString>

/// @brief 图标枚举(主工具栏按钮与拓扑窗口布局选择共用)
enum class ToolbarIcon {
    Start,     ///< 开始:绿圆 + 白三角
    Stop,      ///< 停止:红方块 + 白方块
    Pause,     ///< 暂停:琥珀方块 + 白双杠(选中态带琥珀描边底)
    Clear,     ///< 清空:橙盖 + 红桶身
    Export,    ///< 导出:青箭头 + 蓝托盘
    Settings,  ///< 设置:紫齿轮 + 琥珀轴心
    Topology,  ///< 拓扑:蓝连线 + 绿/橙/蓝节点
    AutoFit,   ///< 自动列宽:橙/青/蓝三列
    Apply,     ///< 应用:绿圆 + 白勾
    Goto,      ///< 跳转:紫回转箭头 + 橙三角
    Update,    ///< 更新:青/蓝双弧
    StarLayout,///< 星形布局:蓝 hub 连线 + 橙中心 + 绿/青节点(拓扑窗口布局选择)
};

namespace toolbar_icons {

/// @brief 图标字体是否已成功加载(资源缺失/损坏时为 false,图标为空)
bool font_loaded();

/// @brief 已加载的图标字体族名(未加载时为空串)
QString font_family();

/// @brief 取某枚举的彩色多色 QIcon(进程内缓存,主题切换不重建)
QIcon icon(ToolbarIcon which);

/// @brief 按指定像素尺寸/模式/状态渲染单张图(探针与截图核对用)
QPixmap render(ToolbarIcon which, int size,
               QIcon::Mode mode = QIcon::Normal,
               QIcon::State state = QIcon::Off);

}  // namespace toolbar_icons

#endif  // BPLC_TOOLBARICONS_H
