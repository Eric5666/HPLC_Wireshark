/// @file iplugin.h
/// @brief native 插件基础接口(统一 protobuf 架构,纯标准库)
/// @details 发布契约只有 plugin_wire.proto:跨插件边界只传 protobuf
///          字节,本目录头文件只依赖 C++ 标准库(第三方零 Qt)。
///          native 插件导出两个 extern "C" 工厂符号:
///            bplc_plugin::IPlugin* bplc_create_plugin();
///            void bplc_destroy_plugin(bplc_plugin::IPlugin*);
///          宿主解析符号创建根实例,再经 query_interface 查可选
///          能力接口(解析/图形/feed/激活/重置/总线)。
///          旧架构(QPluginLoader + IID + 结构体直传)插件不兼容:
///          无工厂符号的库加载时明确拒绝。
///          兼容口径:只设最小支持版本(plugin.json api_version 为
///          插件要求的最低宿主 api,宿主 >= 即加载);本接口虚表只
///          尾部追加,已发布插件不被打断。
#ifndef BPLC_IPLUGIN_H
#define BPLC_IPLUGIN_H

#include <cstddef>
#include <cstdint>
#include <string>

namespace bplc_plugin {

/// @brief 可选能力接口种类(query_interface 的键,数值冻结只增)
enum class InterfaceKind : uint32_t {
    Parser = 1,           ///< IProtocolParserPlugin
    Graphics = 2,         ///< IGraphicsPlugin
    MsduFeed = 3,         ///< IMsduFeedPlugin
    ParserActivated = 4,  ///< IParserActivatedPlugin
    DissectReset = 5,     ///< IDissectResetPlugin
    Bus = 6,              ///< IPluginBusAware
};

/// @brief native 插件根接口
class IPlugin {
public:
    virtual ~IPlugin() = default;

    /// @brief 插件唯一标识(小写,如 "my-proto")
    virtual std::string id() const = 0;
    /// @brief 插件显示名
    virtual std::string display_name() const = 0;
    /// @brief 插件版本(语义化版本,如 "1.0.0")
    virtual std::string version() const = 0;
    /// @brief 插件描述
    virtual std::string description() const = 0;
    /// @brief 插件作者
    virtual std::string author() const = 0;

    /// @brief 初始化(加载后调用,返回 false 则插件被拒绝)
    virtual bool initialize() = 0;
    /// @brief 清理(卸载前调用)
    virtual void shutdown() = 0;

    /// @brief 查可选能力接口:实现则返回对应接口指针,否则 nullptr。
    ///        返回指针不拥有,生命周期同根实例。
    virtual void* query_interface(InterfaceKind /*kind*/) { return nullptr; }
};

/// @brief 工厂符号类型(插件导出,宿主解析)
using CreatePluginFn = IPlugin* (*)();
using DestroyPluginFn = void (*)(IPlugin*);

}  // namespace bplc_plugin

/// @brief 工厂符号名(冻结)
#define BPLC_PLUGIN_CREATE_SYMBOL "bplc_create_plugin"
#define BPLC_PLUGIN_DESTROY_SYMBOL "bplc_destroy_plugin"

/// @brief 插件侧导出宏:BPLC_PLUGIN_EXPORT IPlugin* bplc_create_plugin()
#if defined(_WIN32)
#define BPLC_PLUGIN_EXPORT extern "C" __declspec(dllexport)
#else
#define BPLC_PLUGIN_EXPORT extern "C" __attribute__((visibility("default")))
#endif

#endif  // BPLC_IPLUGIN_H
