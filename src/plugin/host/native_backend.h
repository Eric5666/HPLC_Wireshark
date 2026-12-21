/// @file native_backend.h
/// @brief NativeBackend:工厂符号加载 C++ 插件,字节接口适配
/// @details 插件导出 bplc_create_plugin/bplc_destroy_plugin
///          (plugin_api/iplugin.h),能力接口全字节传参;本后端把
///          宿主内部结构体经 plugin_proto_convert 转成
///          plugin_wire.proto 字节再调插件,回程反转。js/lua
///          后端仍结构体(阶段 3 统一),native 边界已无结构体。
#ifndef BPLC_NATIVE_BACKEND_H
#define BPLC_NATIVE_BACKEND_H

#include <QLibrary>

#include "graphics_event.h"
#include "idissectresetplugin.h"
#include "igraphicsplugin.h"
#include "imsdufeedplugin.h"
#include "iparseractivatedplugin.h"
#include "ipluginbus.h"
#include "iprotocolparserplugin.h"
#include "plugin_backend.h"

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

    void on_msdu_info(const MsduInfo& msdu,
                      const plugin_ipc::MsduFeedMeta& meta) override;
    void on_parser_activated(bool active) override;
    void on_dissect_reset() override;
    void set_bus_send_callback(BusSendCallback cb) override;
    void on_plugin_message(const QString& from, const QString& topic,
                           const QByteArray& payload) override;

    bool has_graphics() const override;
    QSize graphics_preferred_size() const override;
    QImage render_graphics(int w, int h, QString* err) override;
    bool handle_graphics_event(const GraphicsEvent& e, QString* err) override;
    void set_ui_dark(bool dark) override;

private:
    void inject_bus_sender();

    QLibrary m_lib;
    bplc_plugin::IPlugin* m_root = nullptr;  ///< 拥有(destroy 符号释放)
    bplc_plugin::DestroyPluginFn m_destroy = nullptr;
    bplc_plugin::IProtocolParserPlugin* m_plugin = nullptr;  ///< 不拥有
    bplc_plugin::IGraphicsPlugin* m_graphics = nullptr;
    bplc_plugin::IMsduFeedPlugin* m_feed = nullptr;
    bplc_plugin::IParserActivatedPlugin* m_activated = nullptr;
    bplc_plugin::IDissectResetPlugin* m_reset = nullptr;
    bplc_plugin::IPluginBusAware* m_bus_aware = nullptr;
    bplc_plugin::IParserInstance* m_parser = nullptr;  ///< 拥有
    DisplayContext m_display;
    QString m_protocol_id;
};

#endif  // BPLC_NATIVE_BACKEND_H
