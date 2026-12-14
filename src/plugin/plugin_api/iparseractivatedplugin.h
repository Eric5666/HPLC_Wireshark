/// @file iparseractivatedplugin.h
/// @brief A-2 外置解析器激活:native 插件可选接口
/// @details 插件根实例同时实现此接口时,后端在本插件的外置解析器成为/
///          不再是生效解析器时调 on_parser_activated;不实现则静默忽略。
///          清单须声明 has_parser + provides_windows 才会被选中为生效
///          解析器并收到激活通知(能力位门控在 manager/MainWindow)。
///          窗口显示在选择协议并应用时确定,不等首帧:active=true 开自己
///          的窗口(宿主已隐藏其五视图),active=false 自己关窗(宿主不杀
///          插件进程)。实现者须快速返回(通知,无回复)。
///          本接口独立于 IProtocolParserPlugin(不继承 IPlugin,避免多重
///          继承的菱形基类,与 IMsduFeedPlugin 同款)。
#ifndef BPLC_IPARSERACTIVATEDPLUGIN_H
#define BPLC_IPARSERACTIVATEDPLUGIN_H

#include <QtPlugin>

/// @brief 外置解析器激活插件接口 IID
#define BPLC_PARSER_ACTIVATED_PLUGIN_IID "com.bplc.monitor.ParserActivatedPlugin/1.0"

/// @brief 外置解析器激活通知的 native 插件接口(可选)
class IParserActivatedPlugin {
public:
    virtual ~IParserActivatedPlugin() = default;
    /// @brief 生效解析器切换通知:true=本插件被选中(开窗),false=切走(关窗)
    virtual void on_parser_activated(bool active) = 0;
};

Q_DECLARE_INTERFACE(IParserActivatedPlugin, BPLC_PARSER_ACTIVATED_PLUGIN_IID)

#endif // BPLC_IPARSERACTIVATEDPLUGIN_H
