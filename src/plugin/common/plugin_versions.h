/// @file plugin_versions.h
/// @brief 宿主插件版本常量(api/wire)唯一来源(轻头,无 protobuf 依赖)
/// @details plugin_ipc.h 的 kApiVersion/kWireFormatVersion/
///          kMinSupportedWireVersion 别名到本头;市场层(plugin_market)
///          与清单校验只需版本号、不应拖入 protobuf,故常量放 common。
///          兼容口径(用户 2026-12-21 定):只设最小支持版本——插件
///          声明其要求的最低宿主版本,宿主 >= 声明值即加载/安装、
///          无上限,往后版本自动兼容旧插件;声明高于宿主才拒绝,
///          文案写明双方版本,不静默。
#ifndef BPLC_PLUGIN_VERSIONS_H
#define BPLC_PLUGIN_VERSIONS_H

/// @brief 宿主插件 API 版本(plugin.json api_version 的最低要求口径)
constexpr int kPluginHostApiVersion = 1;
/// @brief 宿主 IPC wire 版本(plugin.json min_wire_version 口径)
constexpr int kPluginHostWireVersion = 11;
/// @brief 宿主接受的最小 wire 版本(旧架构 v<=10 不兼容,拒绝)
constexpr int kPluginMinSupportedWireVersion = 11;

#endif // BPLC_PLUGIN_VERSIONS_H
