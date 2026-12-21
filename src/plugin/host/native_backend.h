/// @file native_backend.h
/// @brief NativeBackend:QPluginLoader 加载 C++ 插件
#ifndef BPLC_NATIVE_BACKEND_H
#define BPLC_NATIVE_BACKEND_H

#include <QPluginLoader>

#include "plugin_backend.h"
#include "igraphicsplugin.h"
#include "iprotocolparserplugin.h"
#include "imsdufeedplugin.h"
#include "iparseractivatedplugin.h"
#include "idissectresetplugin.h"
#include "ipluginbus.h"

/// @brief native (C++) 插件后端
class NativeBackend : public IPluginBackend {
public:
    NativeBackend() = default;
    ~NativeBackend() override;

    bool initialize(const PluginManifest& m, QString* err) override;
    void shutdown() override;
    QString protocol_id() const override;
    ParseResult parse(const BplcFrame& frame, MsduState& msdu,
                      const ParseFilter& filter, QString* err) override;
    void set_display_context(const DisplayContext& ctx) override;

    /// @brief A-1 feed:转发给实现 IMsduFeedPlugin 的插件实例;未实现则忽略
    void on_msdu_info(const MsduInfo& msdu,
                      const plugin_ipc::MsduFeedMeta& meta) override;
    /// @brief A-2:转发给实现 IParserActivatedPlugin 的插件实例;未实现则忽略
    void on_parser_activated(bool active) override;
    /// @brief A-9:转发给实现 IDissectResetPlugin 的插件实例;未实现则忽略
    void on_dissect_reset() override;
    /// @brief 插件间通讯:注入总线发送函数给实现 IPluginBusAware 的实例
    void set_bus_send_callback(BusSendCallback cb) override;
    /// @brief 插件间通讯:转发给实现 IPluginBusAware 的插件实例;未实现则忽略
    void on_plugin_message(const QString& from, const QString& topic,
                           const QByteArray& payload) override;

    // ---- 图形(Phase3) ----
    bool has_graphics() const override;
    QSize graphics_preferred_size() const override;
    QImage render_graphics(int w, int h, QString* err) override;
    bool handle_graphics_event(const GraphicsEvent& e, QString* err) override;
    void set_ui_dark(bool dark) override;  ///< 主题跟随 → 转发给 native 图形插件

private:
    QPluginLoader m_loader;
    QObject* m_instance = nullptr;              ///< 拥有(插件根实例,
                                                ///< shutdown 先于 unload 删除)
    IProtocolParserPlugin* m_plugin = nullptr;  ///< 不拥有(可空,纯图形插件)
    IGraphicsPlugin* m_graphics = nullptr;      ///< 不拥有(可空)
    IMsduFeedPlugin* m_feed = nullptr;          ///< 不拥有(可空,未实现 feed 接口)
    IParserActivatedPlugin* m_activated = nullptr;  ///< 不拥有(可空,未实现激活接口)
    IDissectResetPlugin* m_reset = nullptr;  ///< 不拥有(可空,未实现重置接口)
    IPluginBusAware* m_bus_aware = nullptr;  ///< 不拥有(可空,未实现总线接口)
    IProtocolParser* m_parser = nullptr;        ///< 拥有(可空)
    QString m_protocol_id;
};

#endif // BPLC_NATIVE_BACKEND_H
