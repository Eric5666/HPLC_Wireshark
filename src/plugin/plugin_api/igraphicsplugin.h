/// @file igraphicsplugin.h
/// @brief 图形插件接口(字节传参,纯标准库)
/// @details render 回 PNG 字节(与线上 RenderResponse.image_png 同
///          口径),不再 QPainter 直绘;事件入参是 plugin_wire.proto
///          GraphicsEvent 的 protobuf 字节。插件内部可用任意绘图库
///          (含 Qt)生成 PNG,接口本身只认字节。
#ifndef BPLC_IGRAPHICSPLUGIN_H
#define BPLC_IGRAPHICSPLUGIN_H

#include "iplugin.h"

#include <functional>

namespace bplc_plugin {

/// @brief 图形能力接口(query_interface(InterfaceKind::Graphics))
class IGraphicsPlugin {
public:
    virtual ~IGraphicsPlugin() = default;

    /// @brief 是否提供图形能力
    virtual bool has_graphics() const = 0;
    /// @brief 首选初始尺寸(逻辑像素)
    virtual void preferred_size(int* width, int* height) const = 0;
    /// @brief 绘制 width*height 画面,出参 png 填 PNG 字节。
    /// @return false=绘制失败,error 填原因
    virtual bool render_png(int width, int height, std::string* png,
                            std::string* error) = 0;
    /// @brief 处理图形事件(GraphicsEvent protobuf 字节)。
    /// @return true=需要重绘
    virtual bool handle_event(const uint8_t* event, size_t event_len) = 0;
    /// @brief 注入重绘回调(插件主动请求重绘时调)。缺省忽略
    virtual void set_redraw_callback(std::function<void()> /*cb*/) {}
    /// @brief 主界面主题切换(深色?)。缺省忽略
    virtual void set_dark(bool /*dark*/) {}
};

}  // namespace bplc_plugin

#endif  // BPLC_IGRAPHICSPLUGIN_H
