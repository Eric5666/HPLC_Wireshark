/// @file idissectresetplugin.h
/// @brief A-9 解剖重置:native 插件可选接口(arch c52ed850 移植)
/// @details 插件根实例同时实现此接口时,主程序在新采集/回放/协议切换/
///          导入重建分发器时调 dissect_reset(),插件清跨帧状态(重组、
///          累计统计等);不实现则静默忽略。实现者须快速返回(通知,
///          无回复)。本接口独立于 IProtocolParserPlugin(不继承
///          IPlugin,避免多重继承的菱形基类,与 IMsduFeedPlugin /
///          IParserActivatedPlugin 同款);arch 的
///          IDissectorPlugin::dissect_reset() 抽为独立接口,因 ipc 无
///          解剖器接口、feed 订阅者同样需要重置通知。
#ifndef BPLC_IDISSECTRESETPLUGIN_H
#define BPLC_IDISSECTRESETPLUGIN_H

#include <QtPlugin>

/// @brief 解剖重置插件接口 IID
#define BPLC_DISSECT_RESET_PLUGIN_IID "com.bplc.monitor.DissectResetPlugin/1.0"

/// @brief 解剖重置通知的 native 插件接口(可选)
class IDissectResetPlugin {
public:
    virtual ~IDissectResetPlugin() = default;
    /// @brief 主程序开始新采集/回放等重建分发器时调用:清除跨帧状态
    virtual void dissect_reset() = 0;
};

Q_DECLARE_INTERFACE(IDissectResetPlugin, BPLC_DISSECT_RESET_PLUGIN_IID)

#endif // BPLC_IDISSECTRESETPLUGIN_H
