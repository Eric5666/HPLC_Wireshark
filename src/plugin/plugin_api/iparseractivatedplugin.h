/// @file iparseractivatedplugin.h
/// @brief A-2 外置解析器激活:native 插件可选接口
/// @details 本插件的外置解析器成为/不再是生效解析器时调用。
///          窗口显示在选择协议并应用时确定,不等首帧:active=true
///          开自己的窗口(宿主已隐藏其五视图),active=false 自己
///          关窗。清单须声明 has_parser + provides_windows。
///          通知无回复,实现须快速返回。
#ifndef BPLC_IPARSERACTIVATEDPLUGIN_H
#define BPLC_IPARSERACTIVATEDPLUGIN_H

#include "iplugin.h"

namespace bplc_plugin {

/// @brief 激活通知接口(query_interface(InterfaceKind::ParserActivated))
class IParserActivatedPlugin {
public:
    virtual ~IParserActivatedPlugin() = default;
    /// @brief true=本插件被选中(开窗),false=切走(关窗)
    virtual void on_parser_activated(bool active) = 0;
};

}  // namespace bplc_plugin

#endif  // BPLC_IPARSERACTIVATEDPLUGIN_H
