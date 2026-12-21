/// @file fake_host_proto.h
/// @brief 插件探针 fake host 共用 proto 载荷构造(wire 11)
/// @details 各探针自复制为 bplc-plugin-host 时按发布契约
///          plugin_wire.proto 说话:Hello 声明最低版本、Ping 回 Pong。
#ifndef BPLC_FAKE_HOST_PROTO_H
#define BPLC_FAKE_HOST_PROTO_H

#include <QByteArray>
#include <QString>

#include "plugin_ipc.h"

namespace fake_host {

namespace pb = ::bplc::plugin::ipc;

/// @brief 构造 Hello payload(api/wire 为最低要求声明)
inline QByteArray make_hello(const QString& name, const QString& protocol_id,
                             quint32 caps,
                             int api_version = plugin_ipc::kApiVersion,
                             int wire_version = plugin_ipc::kWireFormatVersion,
                             int min_host_wire = plugin_ipc::kMinSupportedWireVersion) {
    pb::Hello hello;
    hello.set_api_version(uint32_t(api_version));
    hello.set_name(name.toStdString());
    hello.set_protocol_id(protocol_id.toStdString());
    hello.set_wire_version(uint32_t(wire_version));
    hello.set_capabilities(caps);
    hello.set_min_host_wire(uint32_t(min_host_wire));
    return plugin_ipc::serialize_message(hello);
}

/// @brief Ping payload → Pong payload(解析失败返回空)
inline QByteArray make_pong(const QByteArray& ping_payload) {
    pb::Ping ping;
    if (!plugin_ipc::parse_message(ping_payload, &ping)) return {};
    pb::Pong pong;
    pong.set_seq(ping.seq());
    return plugin_ipc::serialize_message(pong);
}

/// @brief 解析 HelloAck:ok/reason/registration_id(解析失败返回 false)
inline bool parse_hello_ack(const QByteArray& payload, bool* ok,
                            QString* reason, QString* registration_id) {
    pb::HelloAck ack;
    if (!plugin_ipc::parse_message(payload, &ack)) return false;
    if (ok) *ok = ack.ok();
    if (reason) *reason = QString::fromStdString(ack.reason());
    if (registration_id)
        *registration_id = QString::fromStdString(ack.registration_id());
    return true;
}

}  // namespace fake_host

#endif  // BPLC_FAKE_HOST_PROTO_H
