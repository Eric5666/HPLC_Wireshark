/// @file plugin_ipc.h
/// @brief 插件 IPC 协议定义(主程序 ↔ bplc-plugin-host)
/// @details 传输:QLocalSocket;帧格式:[quint32 总长][Protobuf Envelope];
///          Envelope 内载荷为 plugin_wire.proto 对应 message 的 protobuf
///          字节(发布的 .proto 是唯一契约,跨插件边界不传结构体)。
#ifndef BPLC_PLUGIN_IPC_H
#define BPLC_PLUGIN_IPC_H

#include <QByteArray>
#include <QCoreApplication>
#include <QDataStream>
#include <QElapsedTimer>
#include <QHash>
#include <QIODevice>
#include <QMutex>
#include <QQueue>
#include <QString>
#include <QtGlobal>
#include "../common/plugin_versions.h"
#include "plugin_wire.pb.h"

namespace plugin_ipc {

/// @brief A-1 feed 条目元信息(proto FrameMeta 的宿主内部镜像;
///        跨插件边界只传 MsduInfoFeed 字节,本结构体不进 SDK)
struct MsduFeedMeta {
    qint64  epoch_ms = 0;
    quint32 ntb_timestamp = 0;
    qint64  arrival_us = 0;
    quint32 net_id = 0;
    quint32 channel = 0;
    bool    is_rf = false;
    quint32 protocol = 0;
    bool    accepted = false;
    quint32 sof_kind = 0;  // MpduInfo::SofKind 值(FrameMeta 字段 9)
};

using Envelope = ::bplc::plugin::ipc::Envelope;

/// @brief 宿主插件 API 版本。兼容口径(用户 2026-12-21 定):只设最小
///        支持版本——插件清单/Hello 的 api_version 是其要求的最低宿主
///        api,宿主 api >= 声明值即加载、无上限,往后版本自动兼容旧插件;
///        声明高于宿主才拒绝(文案写明双方版本)。
constexpr int kApiVersion = kPluginHostApiVersion;

/// @brief IPC Protobuf Envelope / 载荷格式版本。
/// @details 与 kApiVersion 分开:kApiVersion 是插件清单声明的 API 级别;本项
///          标识 Protobuf 信封及其承载的 app↔host 消息体布局。兼容口径:
///          只设最小支持版本 kMinSupportedWireVersion,插件 wire >= 最小值
///          即接受(新功能靠 capabilities 能力位区分,不靠版本号猜);
///          低于最小值(旧架构)拒绝并写明双方版本,不静默错位。
///          v1:旧布局(MsduInfo 无 route_hops_left、ParseResult 无 protocol)
///          v2:MsduInfo 增 route_hops_left、ParseResult 增 protocol
///          v3:三线合流并集,MpduInfo 增 pb_num_field(GW 线载波块数/无线大小码)
///          v4:MpduInfo 增 beacon_rsv(信标保留原始值)
///          v5:MpduInfo 增 pblen(南网无线载荷PB大小索引)
///          v6:MpduInfo 增 mcs(无线 MCS)
///          v7:ParseResult 增 dissect_fields(插件通用字段树);MpduInfo 删死字段
///             pb_index/coord_option/ack_search_freq
///          v8:MsduInfo::business_id u8→u16(与盘块 v21 同因)
///          v9:MsduFieldNode 增 severity(标红/警告;与盘块 v22 同因,原生插件填的 severity 不再被清零)
// v10: ParseResponse 统一布局 {seq,ok,result,msdu}
// v11: 全部消息体 payload 换 plugin_wire.proto message(统一契约);
//      Hello 增 min_host_wire,HelloAck 增 host 版本;Error=40 退役 reserved
constexpr int kWireFormatVersion = kPluginHostWireVersion;

/// @brief 宿主接受的最小 wire 版本(旧架构 v<=10 不兼容,拒绝)
constexpr int kMinSupportedWireVersion = kPluginMinSupportedWireVersion;


/// @brief plugin_status_changed 状态串唯一来源(manager 发、MainWindow/
///        market 判,禁止各处手抄字面量)。disable_plugin 发
///        kStatusDisabledPrefix + reason,reason 亦用下方常量。
inline constexpr auto kStatusReady = "ready";
inline constexpr auto kStatusTimeoutDisabled = "timeout-disabled";
inline constexpr auto kStatusProtocolErrorDisabled = "protocol-error-disabled";
inline constexpr auto kStatusDisabledPrefix = "disabled: ";
inline constexpr auto kReasonHostDisconnected = "host disconnected";
inline constexpr auto kReasonHostExited = "host process exited unexpectedly";
inline constexpr auto kReasonHostError = "host process error";
inline constexpr auto kReasonHeartbeatTimeout = "heartbeat timeout";
inline constexpr auto kReasonHandshakeFailed = "handshake failed";
inline constexpr auto kReasonRestartRequested = "restart requested";
inline constexpr auto kReasonDisabledInMeta = "disabled in meta.json";
inline constexpr auto kReasonFrameLengthInvalid = "ipc frame length invalid";
inline constexpr auto kReasonEnvelopeInvalid = "ipc envelope invalid";
inline constexpr auto kReasonCorruptResponse = "ipc protocol error (corrupt response)";
/// @brief 状态是否超时类(状态栏措辞区分超时/其余停用)
inline bool status_is_timeout(const QString& s) {
    return s == QLatin1String(kStatusTimeoutDisabled) ||
           s == QLatin1String(kStatusDisabledPrefix) +
                    QLatin1String(kReasonHeartbeatTimeout);
}

/// @brief Hello 能力位(capabilities 字段,quint32 位掩码;缺省 = 0,即未声明)
/// @details 未声明能力位按 0 对待:仍可 ready(面板/
///          二次分析),但不注册外置解析器。位含义:
///          bit0 has_parser:提供外置解析器,进协议下拉框(Ext);
///          bit1 subscribe_msdu_info:订阅 A-1 MsduInfo feed(Subscribe
///          MsduInfo;见 MsgType::MsduInfoFeed);
///          bit2 provides_windows:外置解析器自带窗口(供 A-2 隐藏宿主视图时判断)。
///          能力位由清单声明(host 按 plugin.json 生成),manager 只信线上的值。
constexpr quint32 kCapabilityHasParser = 1u << 0;
constexpr quint32 kCapabilitySubscribeMsduInfo = 1u << 1;
constexpr quint32 kCapabilityProvidesWindows = 1u << 2;

/// @brief IPC 消息类型(payload 均为 plugin_wire.proto 同名 message)
/// @details 类型号只增不改;40(原 Error,死类型)已退役 reserved,永不复用。
///          未知类型:通知类忽略并计数告警,不停用插件。
enum class MsgType : quint8 {
    Hello = 1,          ///< host→app: Hello{api_version=最低要求,name,protocol_id,wire_version,capabilities,min_host_wire}
    HelloAck = 2,       ///< app→host: HelloAck{ok,reason,registration_id,host_wire_version,host_api_version}
    ParseRequest = 10,  ///< app→host: ParseRequest{seq,frame,msdu_state,filter,display_context}
    ParseResponse = 11, ///< host→app: ParseResponse{seq,ok,result,msdu_state}
    /// @brief A-1 MsduInfo feed:app→host,protobuf MsduInfoFeed 载荷(见
    ///        plugin_wire.proto)。best-effort:无 seq、无 ack、无回复;
    ///        只发给声明了 subscribe_msdu_info 能力位的插件;只发
    ///        present==true 的完整 MSDU 帧;不含字段树与原始 MSDU 体。
    ///        行号不进 feed(解析时尚未分配,见 a1-feed-design.md §1.4),
    ///        关联键为 (epoch_ms, ntb_timestamp, arrival_us)。
    MsduInfoFeed = 12,
    /// @brief A-2 外置解析器激活:app→host,ParserActivated{active}。
    ///        窗口显示在选择协议并应用时确定,不等首帧(用户 2026-12-14 定):
    ///        该插件的外置解析器成为生效解析器且声明了 provides_windows
    ///        时发 true,插件开自己的窗口;切回内置/注销/能力消失时发
    ///        false,插件收到后自己关窗。宿主不杀插件进程(插件可能还担
    ///        feed 等别的角色)。best-effort:无 seq、无 ack、无回复;
    ///        只发给已握手且注册 id 匹配的运行时(见
    ///        PluginManager::notify_parser_activated)。
    ParserActivated = 13,
    Ping = 20,          ///< app→host: Ping{seq} 心跳
    Pong = 21,          ///< host→app: Pong{seq}
    Shutdown = 30,      ///< app→host: Shutdown{} 优雅退出
    /// @brief A-9 解剖重置:app→host,{} 空载荷(arch c52ed850 同值)。
    ///        新采集/回放/协议切换/导入重建分发器时广播,插件清跨帧
    ///        状态(外置解析器的重组、feed 订阅者的累计统计等)。
    ///        best-effort:无 seq、无 ack、无回复;只发给已握手就绪的
    ///        运行时(见 PluginManager::reset_dissectors)。
    ResetDissector = 31,
    // 40 已退役(原 Error,host 无发送点的死类型),reserved 永不复用
    // 图形插件(Phase3)
    RenderRequest = 50,  ///< app→host: RenderRequest{seq,width,height} 请求重绘
    RenderResponse = 51, ///< host→app: RenderResponse{seq,ok,image_png} 显式 PNG 字节
    GraphicsEventMsg = 52, ///< app→host: GraphicsEventMsg{seq,event} 鼠标/滚轮/缩放
    EventAck = 53,       ///< host→app: EventAck{seq,needs_redraw}
    RequestRedraw = 54,  ///< host→app: RequestRedraw{} 插件主动请求重绘(如动画/数据更新)
    /// @brief 插件间通讯(最小总线,arch c52ed850 同值):双向,
    ///        PluginMessage{from,to,topic,payload}。寻址用插件名(plugin.json 的 name),
    ///        topic 自定义,payload 不透明字节(约定 UTF-8 JSON,脚本侧
    ///        为文本);主进程中转,目标不存在静默丢弃。host→app 的
    ///        from 由 manager 按运行时清单名覆写,不信线上自报(防冒充)。
    PluginMessage = 60,
};


/// @brief 单个长度前缀帧的 Protobuf Envelope 上限,超过视为协议错误
/// @details 帧头长度来自对端进程,不可信。上限 1 MB:覆盖解析结果与常规尺寸的图形帧。
constexpr qint64 kMaxIpcFrame = 1 * 1024 * 1024;

/// @brief try_take_frame 的结果
/// @brief 将消息类型和兼容载荷编码为 Protobuf Envelope。
inline QByteArray encode_envelope(quint8 type, const QByteArray& payload,
                                  QString* error = nullptr) {
    Envelope envelope;
    envelope.set_wire_format_version(kWireFormatVersion);
    envelope.set_message_type(type);
    envelope.set_payload(payload.constData(), size_t(payload.size()));
    std::string encoded;
    if (!envelope.SerializeToString(&encoded)) {
        if (error) *error = QStringLiteral("protobuf envelope serialization failed");
        return {};
    }
    return QByteArray(encoded.data(), int(encoded.size()));
}

/// @brief 解码 Protobuf Envelope 并校验最小支持 wire 版本与消息类型。
/// @details wire < kMinSupportedWireVersion(旧架构)拒绝,error 写明
///          双方版本;wire 高于宿主版本照常接受(proto 未知字段容忍,
///          新功能靠能力位区分)——往后版本自动兼容旧插件的落点。
inline bool decode_envelope(const QByteArray& encoded, quint8* type,
                            QByteArray* payload, QString* error,
                            int min_supported_wire, int host_wire) {
    Envelope envelope;
    if (!envelope.ParseFromArray(encoded.constData(), encoded.size())) {
        if (error) *error = QStringLiteral("invalid protobuf envelope");
        return false;
    }
    if (envelope.wire_format_version() < uint32_t(min_supported_wire)) {
        if (error)
            *error = QStringLiteral(
                "wire_format_version %1 below minimum supported %2 (host wire %3)")
                         .arg(envelope.wire_format_version())
                         .arg(min_supported_wire)
                         .arg(host_wire);
        return false;
    }
    if (envelope.message_type() > 0xFFu) {
        if (error) *error = QStringLiteral("message_type out of range");
        return false;
    }
    if (type) *type = quint8(envelope.message_type());
    if (payload) *payload = QByteArray(envelope.payload().data(),
                                       int(envelope.payload().size()));
    return true;
}

/// @brief decode_envelope 的生产口径重载(最小支持/宿主版本取常量)
/// @details 带参版是兼容探针的注入点:以模拟的未来宿主版本
///          (host_api/host_wire 更高)验证旧插件仍被接受,不改
///          生产版本号。判定逻辑只有这一处,探针与生产共用。
inline bool decode_envelope(const QByteArray& encoded, quint8* type,
                            QByteArray* payload, QString* error = nullptr) {
    return decode_envelope(encoded, type, payload, error,
                           kMinSupportedWireVersion, kWireFormatVersion);
}

/// @brief api 最小支持判定:声明最低要求 <= 宿主 api 即接受(空串)
/// @details 拒绝文案写明双方版本。host_api 可注入(兼容探针模拟
///          未来宿主);生产调用方不传,取 kApiVersion。
inline QString api_version_rejection(int declared_min_api,
                                     int host_api = kApiVersion) {
    if (declared_min_api <= host_api) return QString();
    return QStringLiteral(
               "api_version too new: plugin requires >= %1, host api %2")
        .arg(declared_min_api)
        .arg(host_api);
}

/// @brief Hello 版本最小支持判定(空串 = 接受)
/// @details api/min_host_wire 是插件要求的最低宿主版本,宿主 >=
///          即接受、无上限;wire_version 低于最小支持(旧架构)
///          拒绝。min_host_wire=0(未声明)按 wire_version 对待。
///          拒绝文案写明双方版本。host_*/min_supported 可注入,
///          兼容探针以此模拟未来宿主加载旧插件。
inline QString hello_version_rejection(
    int api_ver, int wire_ver, int min_host_wire,
    int host_api = kApiVersion, int host_wire = kWireFormatVersion,
    int min_supported_wire = kMinSupportedWireVersion) {
    if (const QString r = api_version_rejection(api_ver, host_api);
        !r.isEmpty())
        return r;
    if (wire_ver < min_supported_wire)
        return QStringLiteral(
                   "wire_version %1 below minimum supported %2 (host wire %3)")
            .arg(wire_ver)
            .arg(min_supported_wire)
            .arg(host_wire);
    const int min_host = min_host_wire != 0 ? min_host_wire : wire_ver;
    if (min_host > host_wire)
        return QStringLiteral(
                   "plugin requires host wire >= %1, host wire %2")
            .arg(min_host)
            .arg(host_wire);
    return QString();
}

/// @brief 编码一个带长度头的 IPC 帧。
inline QByteArray encode_frame(quint8 type, const QByteArray& payload,
                               QString* error = nullptr) {
    const QByteArray body = encode_envelope(type, payload, error);
    if (body.isEmpty() || body.size() + 4 > kMaxIpcFrame + 4) return {};
    QByteArray frame;
    QDataStream ds(&frame, QIODevice::WriteOnly);
    ds.setByteOrder(QDataStream::BigEndian);
    ds << quint32(body.size());
    frame.append(body);
    return frame;
}

/// @brief 将完整长度前缀帧解码为消息类型与消息载荷。
inline bool decode_frame(const QByteArray& frame, quint8* type, QByteArray* payload,
                         QString* error = nullptr) {
    return decode_envelope(frame, type, payload, error);
}

/// @brief 序列化一个 proto message 为 payload 字节(失败返回空)
template <typename Message>
inline QByteArray serialize_message(const Message& msg) {
    std::string s;
    if (!msg.SerializeToString(&s)) return {};
    return QByteArray(s.data(), int(s.size()));
}

/// @brief 解析 payload 字节为 proto message(未知字段容忍,proto3 默认)
template <typename Message>
inline bool parse_message(const QByteArray& payload, Message* msg) {
    return msg && msg->ParseFromArray(payload.constData(),
                                      int(payload.size()));
}

enum class FrameTake {
    Ok,        ///< 取出一帧,out 为 [type][payload]
    NeedMore,  ///< 数据不足,等待更多字节
    Bad,       ///< 帧长为 0 或超过 kMaxIpcFrame:调用方必须断开连接
};

/// @brief 从接收缓冲取出一帧 [quint32 len][Protobuf Envelope]
/// @details 主程序与 host 共用。长度统一按 qint64 比较,避免 4 + len 回绕。
/// @param buf 接收缓冲,成功时移除已取出的字节
/// @param out 输出帧(不含长度头)
/// @return 见 FrameTake; out 为 Envelope 序列化字节,随后由 decode_frame 解码
inline FrameTake try_take_frame(QByteArray& buf, QByteArray& out) {
    if (buf.size() < 4) return FrameTake::NeedMore;
    const auto* p = reinterpret_cast<const uchar*>(buf.constData());
    const qint64 len = (qint64(p[0]) << 24) | (qint64(p[1]) << 16) |
                       (qint64(p[2]) << 8) | qint64(p[3]);   // QDataStream 大端
    if (len < 1 || len > kMaxIpcFrame) return FrameTake::Bad;
    if (qint64(buf.size()) < 4 + len) return FrameTake::NeedMore;
    out = buf.mid(4, qsizetype(len));
    buf.remove(0, qsizetype(4 + len));
    return FrameTake::Ok;
}

/// @brief 窥视 Envelope 头部的 message_type(不解整帧)
/// @details 超帧上限帧流式丢弃前先看类型:ParseResponse 超限是协议
///          错误须立即唤醒等待方,其余(如大 RenderResponse)静默丢弃。
///          只解析 protobuf 字段头(varint 字段跳过、length-delimited
///          字段即 payload 起点),不要求整帧到齐。
/// @return 类型值;数据不足返回 -2;无法识别返回 -1
inline int peek_envelope_type(const QByteArray& buf) {
    const auto* p = reinterpret_cast<const uchar*>(buf.constData());
    qint64 i = 0;
    auto varint = [&](quint64* v) -> int {  // 1 ok, 0 need more, -1 bad
        *v = 0;
        for (int shift = 0; shift < 64; shift += 7) {
            if (i >= buf.size()) return 0;
            const uchar b = p[i++];
            *v |= quint64(b & 0x7F) << shift;
            if (!(b & 0x80)) return 1;
        }
        return -1;
    };
    for (;;) {
        quint64 tag = 0;
        const int r = varint(&tag);
        if (r == 0) return -2;
        if (r < 0) return -1;
        const quint64 field = tag >> 3, wire = tag & 7;
        if (wire == 0) {
            quint64 v = 0;
            const int r2 = varint(&v);
            if (r2 == 0) return -2;
            if (r2 < 0) return -1;
            if (field == 2) return v > 0xFF ? -1 : int(v);
        } else if (wire == 2) {
            return -1;  // 已到 payload 仍未见类型字段
        } else {
            return -1;
        }
    }
}

/// @brief 本机 socket 名(主程序按插件 id + 进程号 + 序号生成唯一名)
/// @details 只带 plugin_id + PID 时,同一插件在"旧 host 尚未退出、新 host 已启动"的
///          重启窗口内会算出同一个名字:start_plugin 先 removeServer 再 listen,
///          旧 host 仍连着旧 server,新 host 连到新 server,两边同名 → 旧连接被
///          误判/新连接被拒。加一个单调递增的序号,每次 start_plugin 都得到新名字,
///          重启窗口内新旧 socket 互不覆盖。
/// @param plugin_id 插件 id
/// @param seq 本次启动的序号(PluginManager 单调递增;0 = 兼容旧调用)
inline QString socket_name(const QString& plugin_id, quint64 seq = 0) {
    return QStringLiteral("bplc_plugin_%1_%2_%3")
        .arg(plugin_id)
        .arg(QCoreApplication::applicationPid())
        .arg(seq);
}

/// @brief 插件总线单条 payload 上限(字节);超限消息在主进程入口直接丢弃
/// @details 总线 payload 约定为 UTF-8 JSON 文本(见 ipluginbus.h),512 KiB
///          对插件间控制/状态消息绰绰有余;设上限是防出错或恶意插件用
///          巨型 payload 灌主线程与目标插件。数值 512 KiB,维护者 2026-12-24 定。
constexpr int kMaxPluginMessagePayloadBytes = 512 * 1024;

/// @brief 总线消息整帧是否装得进 IPC 帧上限(payload 上限之外再算头部)
/// @details payload 上限 512 KiB 小于 kMaxIpcFrame(1 MiB),帧还要装
///          Protobuf Envelope 头与 PluginMessage 的 from/to/topic 三个
///          string(UTF-8 字节 + tag/长度 varint)及 payload 字段头:
///          from/to/topic 异常长时仍可能编不出来。发送端(host 总线回调、
///          manager 投递)先按本函数核算拒绝,避免 encode 失败被误判为
///          连接故障而 abort 断开、插件被停用。核算按 proto 实际编码
///          长度(ByteSizeLong 口径):空 string 字段不占字节。
inline bool plugin_message_fits_frame(const QString& from,
                                      const QString& to,
                                      const QString& topic,
                                      qsizetype payload_bytes) {
    if (payload_bytes > kMaxPluginMessagePayloadBytes) return false;
    auto varint_len = [](qint64 v) {
        qint64 n = 1;
        for (; v >= 128; v >>= 7) ++n;
        return n;
    };
    auto field_bytes = [&](qint64 n) {  // tag 1B + 长度 varint + 内容;空字段不编码
        return n == 0 ? qint64(0) : 1 + varint_len(n) + n;
    };
    const qint64 body_bytes =
        field_bytes(from.toUtf8().size()) + field_bytes(to.toUtf8().size()) +
        field_bytes(topic.toUtf8().size()) + field_bytes(payload_bytes);
    // Envelope:wire_format_version/message_type 两 varint 字段各 2B,
    // payload 字段 tag 1B + 长度 varint + body
    const qint64 envelope_bytes = 2 + 2 + 1 + varint_len(body_bytes) + body_bytes;
    return envelope_bytes <= kMaxIpcFrame;
}

/// @brief 插件总线每发送方限流(条/秒);超限消息在主进程入口直接丢弃
/// @details 按发送方插件名计,不按 topic、不做全局总量。100 条/秒对
///          插件间状态同步足够,高频灌消息会被截到这个速率。评审定。
constexpr int kPluginMessageRatePerSecond = 100;

/// @brief 总线限流裁决
enum class PluginMessageVerdict {
    kAllow,        ///< 放行(已计入滑动窗口配额)
    kOversized,    ///< payload 超 kMaxPluginMessagePayloadBytes,丢弃(不占配额)
    kRateLimited,  ///< 最近 1 秒配额已满,丢弃
};

/// @brief 插件总线每发送方滑动窗口限流器(主进程侧共用)
/// @details 滑动窗口日志:任意 1 秒区间内至多放行
///          kPluginMessageRatePerSecond 条(旧固定窗口在窗口边界可
///          放行 2 倍突发,L7 整改)。每发送方只留最近 1 秒内已放行
///          条目的时刻队列(至多上限条),过期即淘汰。快速突发恰好
///          放行上限条数(确定性,探针可断言精确值)。超限/超大丢弃
///          的告警节流:每发送方每秒至多告警一次(check 的 warn 出参)。
///          线程:host 来源在 manager IPC 线程收包点限流(入 GUI 队列
///          之前),进程内来源经 send_plugin_message(任意线程契约),
///          故内部加锁,不依赖调用方线程。
///          PluginManager 与 LocalPluginEngine 各持一个实例(进程内→
///          进程内路径不经 manager,须在引擎入口同样设防)。
class PluginMessageRateLimiter {
public:
    PluginMessageRateLimiter() { m_clock.start(); }

    /// @brief 检查一条总线消息是否放行
    /// @param sender 发送方插件名(限流键)
    /// @param payload_bytes payload 字节数
    /// @param warn 出参:本次丢弃是否应告警(每秒每发送方至多一次);
    ///             放行时恒为 false
    PluginMessageVerdict check(const QString& sender, qsizetype payload_bytes,
                               bool* warn = nullptr) {
        return check_at(sender, payload_bytes, m_clock.elapsed(), warn);
    }

    /// @brief 同 check,但时刻由调用方给出(探针确定性断言窗口边界)
    /// @param now_ms 单调毫秒时刻(与 QElapsedTimer::elapsed 同口径)
    PluginMessageVerdict check_at(const QString& sender,
                                  qsizetype payload_bytes, qint64 now_ms,
                                  bool* warn = nullptr) {
        if (warn) *warn = false;
        QMutexLocker lock(&m_mutex);
        Window& w = m_windows[sender];
        while (!w.admitted_ms.isEmpty() &&
               now_ms - w.admitted_ms.head() >= 1000)
            w.admitted_ms.dequeue();
        auto drop = [&](PluginMessageVerdict v) {
            if (warn && now_ms - w.last_warn_ms >= 1000) {
                *warn = true;
                w.last_warn_ms = now_ms;
            }
            return v;
        };
        if (payload_bytes > kMaxPluginMessagePayloadBytes)
            return drop(PluginMessageVerdict::kOversized);
        if (w.admitted_ms.size() >= kPluginMessageRatePerSecond)
            return drop(PluginMessageVerdict::kRateLimited);
        w.admitted_ms.enqueue(now_ms);
        return PluginMessageVerdict::kAllow;
    }

private:
    struct Window {
        QQueue<qint64> admitted_ms;    ///< 最近 1 秒内已放行时刻(升序)
        qint64 last_warn_ms = -1000;   ///< 上次丢弃告警时刻(节流)
    };
    QElapsedTimer m_clock;
    QHash<QString, Window> m_windows;
    QMutex m_mutex;
};

} // namespace plugin_ipc

#endif // BPLC_PLUGIN_IPC_H
