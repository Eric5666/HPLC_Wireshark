/// @file script_proto_bridge.h
/// @brief 脚本对象 ↔ protobuf message 通用桥(js/lua 统一阶段)
/// @details 发布的 plugin_wire.proto 是唯一契约:脚本侧对象形状由
///          proto descriptor 驱动生成/解析,字段名 snake_case 转
///          camelCase(如 msdu_state→msduState、rel_start→relStart),
///          bytes 为数字数组,enum 为数字(kind 另接受可读字符串),
///          int64/uint64 为 double(48-bit MAC 与 epoch ms 在 2^53 内
///          精确)。新增 proto 字段自动进脚本面,无需再逐字段手写
///          两套转换。旧脚本形状的别名(srcTei→msdu_src_tei、
///          routes 的 child/parent、MAC "aa:bb:.." 字符串等)在读入
///          方向兼容,见 .cpp。
#ifndef BPLC_SCRIPT_PROTO_BRIDGE_H
#define BPLC_SCRIPT_PROTO_BRIDGE_H

#include <QJSValue>
#include <QString>

struct lua_State;

namespace google {
namespace protobuf {
class Message;
} // namespace protobuf
} // namespace google

namespace script_proto {

/// @brief proto message → JS 对象(全字段,含缺省值)
QJSValue to_js(QJSEngine& engine, const google::protobuf::Message& msg);

/// @brief JS 对象 → proto message。未知键忽略(向前兼容);
///        类型不符/嵌套超深返回 false 并置 err。
bool from_js(const QJSValue& value, google::protobuf::Message* msg,
             QString* err);

/// @brief proto message → Lua 表压栈(全字段,含缺省值)
void push_lua(lua_State* L, const google::protobuf::Message& msg);

/// @brief Lua 表(栈 idx 处,原始访问不触发元方法)→ proto message。
///        未知键忽略;类型不符/嵌套超深返回 false 并置 err。
bool from_lua(lua_State* L, int idx, google::protobuf::Message* msg,
              QString* err);

/// @brief MsduInfoFeed → JS 对象(on_msdu_info 的 msdu 参数)
/// @details 形状与 parse 桥一致:proto MsduInfo 全字段 camelCase
///          (msduSrcTei/msduSrcMac 数字等),meta 挂 .meta(FrameMeta
///          全字段)。旧 feed 形状保留为别名叠加,旧脚本零改动:
///          srcTei/dstTei/sendType 数字别名,srcMac/dstMac/staMac 与
///          topoEvent.ccoMac/senderMac、学习对 mac 为
///          "aa:bb:.." 字符串(0 → null),topoEvent.kind 为可读
///          字符串、kind=OTHER 时 topoEvent=null,routes/upRoutes
///          元素另带 child/parent、sta/nextHop,leaves 为字符串数组。
///          同名冲突处(staMac/ccoMac/senderMac/kind/leaves/mac)
///          旧表示胜出;其余桥字段(msduSrcMac 数字等)照常可读。
///          新增 proto 字段自动进 feed 脚本面。
QJSValue feed_to_js(QJSEngine& engine,
                    const google::protobuf::Message& msdu,
                    const google::protobuf::Message& meta);

/// @brief MsduInfoFeed → Lua 表压栈(形状同 feed_to_js;null 为 nil)
void push_feed_lua(lua_State* L, const google::protobuf::Message& msdu,
                   const google::protobuf::Message& meta);

/// @brief 脚本字段树最大嵌套层数(js/lua 共用,与转换层预算一致)
constexpr int kMaxScriptFieldDepth = 64;

} // namespace script_proto

#endif // BPLC_SCRIPT_PROTO_BRIDGE_H
