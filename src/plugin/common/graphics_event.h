/// @file graphics_event.h
/// @brief 宿主内部图形事件结构体(manager/host/backend 共用)
/// @details 跨插件边界只传 plugin_wire.proto GraphicsEvent 字节;
///          本结构体是宿主内部镜像,不进 plugin_api SDK。
#ifndef BPLC_GRAPHICS_EVENT_H
#define BPLC_GRAPHICS_EVENT_H

#include <QMetaType>
#include <QtGlobal>

/// @brief 图形事件类型(主进程 → 插件;数值与 proto 枚举对齐)
enum class GraphicsEventType : quint8 {
    MousePress = 0,
    MouseRelease = 1,
    MouseMove = 2,      ///< 悬停/拖动
    Wheel = 3,          ///< delta_y: 滚轮增量(1/8 度)
    Resize = 4,         ///< 视图尺寸变化
    Leave = 5,          ///< 鼠标离开视图
    MouseDblClick = 6   ///< 鼠标双击
};

/// @brief 图形事件(宿主内部;线上为 proto GraphicsEvent)
struct GraphicsEvent {
    GraphicsEventType type = GraphicsEventType::MouseMove;
    int x = 0;            ///< 逻辑像素
    int y = 0;
    int button = 0;       ///< Qt::MouseButton
    int modifiers = 0;    ///< Qt::KeyboardModifiers
    int delta_y = 0;      ///< Wheel: 1/8 度
    int width = 0;        ///< Resize: 新宽
    int height = 0;       ///< Resize: 新高
};

Q_DECLARE_METATYPE(GraphicsEvent)

#endif  // BPLC_GRAPHICS_EVENT_H
