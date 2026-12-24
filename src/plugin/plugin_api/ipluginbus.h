/// @file ipluginbus.h
/// @brief 插件间通讯接口(可选,主进程总线中转)
/// @details 寻址用插件名(plugin.json 的 name),topic 自定义,
///          payload 为不透明字节(约定 UTF-8 JSON)。目标不存在时
///          主进程静默丢弃。防灌限额(主进程入口强制,超限静默
///          丢弃):单条 payload 至多 512 KiB,每发送方至多 100 条/秒。
///          脚本 API 形态按后端而异:Lua 字节串原样,JS UTF-8 文本。
#ifndef BPLC_IPLUGINBUS_H
#define BPLC_IPLUGINBUS_H

#include "iplugin.h"

#include <functional>

namespace bplc_plugin {

/// @brief 总线接口(query_interface(InterfaceKind::Bus))
class IPluginBusAware {
public:
    virtual ~IPluginBusAware() = default;

    /// @brief 发送函数类型(宿主注入;to=目标插件名,payload 原样字节)
    using SendFn = std::function<void(const std::string& to,
                                      const std::string& topic,
                                      const std::string& payload)>;

    /// @brief 宿主注入发送函数(加载后调用一次)
    virtual void set_bus_sender(SendFn fn) = 0;

    /// @brief 收到其他插件的消息(payload 原样字节,含 NUL 不截断)
    virtual void on_plugin_message(const std::string& from,
                                   const std::string& topic,
                                   const uint8_t* payload,
                                   size_t payload_len) = 0;
};

}  // namespace bplc_plugin

#endif  // BPLC_IPLUGINBUS_H
