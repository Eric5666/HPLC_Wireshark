/// @file script_proto_bridge.cpp
#include "script_proto_bridge.h"

#include <QJSEngine>

#include <google/protobuf/descriptor.h>
#include <google/protobuf/message.h>
#include <google/protobuf/reflection.h>

extern "C" {
#include "lua.h"
#include "lauxlib.h"
}

namespace {

using google::protobuf::Descriptor;
using google::protobuf::FieldDescriptor;
using google::protobuf::Message;
using google::protobuf::Reflection;

constexpr int kMaxDepth = script_proto::kMaxScriptFieldDepth;
constexpr int kMaxRepeated = 100000;

// snake_case → camelCase(msdu_state→msduState,rel_start→relStart)
QString camel_name(std::string_view snake) {
    QString out;
    bool upper = false;
    for (char c : snake) {
        if (c == '_') { upper = true; continue; }
        out += upper ? QChar::fromLatin1(c).toUpper() : QChar::fromLatin1(c);
        upper = false;
    }
    return out;
}

// 旧脚本形状别名:脚本键 → proto 字段名(按 message 名限定,避免误伤)
const char* alias_field(std::string_view msg_name, const QString& key) {
    if (msg_name == "MsduInfo") {
        if (key == QLatin1String("srcTei")) return "msdu_src_tei";
        if (key == QLatin1String("dstTei")) return "msdu_dst_tei";
        if (key == QLatin1String("sendType")) return "msdu_send_type";
        if (key == QLatin1String("srcMac")) return "msdu_src_mac";
        if (key == QLatin1String("dstMac")) return "msdu_dst_mac";
    }
    if (msg_name == "TeiValuePair") {
        // routes {child,parent} / upRoutes {sta,nextHop} 旧形状
        if (key == QLatin1String("child") || key == QLatin1String("sta"))
            return "tei";
        if (key == QLatin1String("parent") || key == QLatin1String("nextHop"))
            return "value";
    }
    return nullptr;
}

// "aa:bb:cc:dd:ee:ff"(帧内字节序,与 feed 形状一致)→ 48-bit MAC
bool parse_mac_string(const QString& s, quint64* out) {
    const QStringList parts = s.split(QLatin1Char(':'));
    if (parts.size() != 6) return false;
    quint64 v = 0;
    for (int i = 0; i < 6; ++i) {
        bool ok = false;
        const uint b = parts[i].toUInt(&ok, 16);
        if (!ok || b > 0xFF) return false;
        v |= quint64(b) << (8 * i);
    }
    *out = v;
    return true;
}

// TopoEventKind 可读名 → 枚举值(与 frame.topoEvent.kind 形状一致)
bool topo_kind_value(const QString& name, int* out) {
    static const struct { const char* name; int value; } kKinds[] = {
        {"discoverList", 0}, {"assocReq", 1}, {"assocCnf", 2},
        {"assocGatherInd", 3}, {"assocInd", 4}, {"changeProxyReq", 5},
        {"changeProxyCnf", 6}, {"leaveInd", 7}, {"successRate", 8},
        {"ccoRestart", 9}, {"staRestart", 10}, {"other", 11},
        {"channelInfo", 12}, {"powerOff", 13}, {"powerOn", 14},
    };
    for (const auto& k : kKinds) {
        if (name == QLatin1String(k.name)) { *out = k.value; return true; }
    }
    return false;
}

bool fail(QString* err, const QString& msg) {
    if (err) *err = msg;
    return false;
}

// ---------------- proto → JS ----------------

QJSValue scalar_to_js(QJSEngine& e, const Message& msg,
                      const FieldDescriptor* f, int index) {
    const Reflection* r = msg.GetReflection();
    const bool rep = f->is_repeated();
    switch (f->cpp_type()) {
    case FieldDescriptor::CPPTYPE_BOOL:
        return QJSValue(rep ? r->GetRepeatedBool(msg, f, index)
                            : r->GetBool(msg, f));
    case FieldDescriptor::CPPTYPE_INT32:
        return QJSValue(rep ? r->GetRepeatedInt32(msg, f, index)
                            : r->GetInt32(msg, f));
    case FieldDescriptor::CPPTYPE_UINT32:
        return QJSValue(rep ? r->GetRepeatedUInt32(msg, f, index)
                            : r->GetUInt32(msg, f));
    case FieldDescriptor::CPPTYPE_INT64:
        return QJSValue(static_cast<double>(
            rep ? r->GetRepeatedInt64(msg, f, index) : r->GetInt64(msg, f)));
    case FieldDescriptor::CPPTYPE_UINT64:
        return QJSValue(static_cast<double>(
            rep ? r->GetRepeatedUInt64(msg, f, index) : r->GetUInt64(msg, f)));
    case FieldDescriptor::CPPTYPE_FLOAT:
        return QJSValue(rep ? r->GetRepeatedFloat(msg, f, index)
                            : r->GetFloat(msg, f));
    case FieldDescriptor::CPPTYPE_DOUBLE:
        return QJSValue(rep ? r->GetRepeatedDouble(msg, f, index)
                            : r->GetDouble(msg, f));
    case FieldDescriptor::CPPTYPE_ENUM:
        return QJSValue(rep ? r->GetRepeatedEnumValue(msg, f, index)
                            : r->GetEnumValue(msg, f));
    case FieldDescriptor::CPPTYPE_STRING: {
        const std::string s = rep ? r->GetRepeatedString(msg, f, index)
                                   : r->GetString(msg, f);
        if (f->type() == FieldDescriptor::TYPE_BYTES) {
            QJSValue arr = e.newArray(int(s.size()));
            for (int i = 0; i < int(s.size()); ++i)
                arr.setProperty(i, static_cast<quint8>(s[size_t(i)]));
            return arr;
        }
        return QJSValue(QString::fromUtf8(s.data(), int(s.size())));
    }
    case FieldDescriptor::CPPTYPE_MESSAGE:
        return QJSValue();  // 调用方处理
    }
    return QJSValue();
}

QJSValue message_to_js(QJSEngine& e, const Message& msg, int depth) {
    QJSValue obj = e.newObject();
    if (depth > kMaxDepth) return obj;
    const Descriptor* d = msg.GetDescriptor();
    const Reflection* r = msg.GetReflection();
    for (int i = 0; i < d->field_count(); ++i) {
        const FieldDescriptor* f = d->field(i);
        const QString key = camel_name(f->name());
        if (f->is_repeated()) {
            const int n = r->FieldSize(msg, f);
            QJSValue arr = e.newArray(n);
            for (int j = 0; j < n; ++j) {
                if (f->cpp_type() == FieldDescriptor::CPPTYPE_MESSAGE)
                    arr.setProperty(j, message_to_js(
                        e, r->GetRepeatedMessage(msg, f, j), depth + 1));
                else
                    arr.setProperty(j, scalar_to_js(e, msg, f, j));
            }
            obj.setProperty(key, arr);
        } else if (f->cpp_type() == FieldDescriptor::CPPTYPE_MESSAGE) {
            obj.setProperty(key, message_to_js(e, r->GetMessage(msg, f),
                                               depth + 1));
        } else {
            obj.setProperty(key, scalar_to_js(e, msg, f, 0));
        }
    }
    return obj;
}

// ---------------- JS → proto ----------------

bool scalar_from_js(const QJSValue& v, Message* msg,
                    const FieldDescriptor* f, QString* err);

bool message_from_js(const QJSValue& value, Message* msg, QString* err,
                     int depth) {
    if (depth > kMaxDepth)
        return fail(err, QStringLiteral("script object nested too deep (max %1 levels)")
                             .arg(kMaxDepth));
    if (!value.isObject())
        return fail(err, QStringLiteral("expected object for %1")
                             .arg(QString::fromUtf8(msg->GetDescriptor()->name().data(),
                                 int(msg->GetDescriptor()->name().size()))));
    const Descriptor* d = msg->GetDescriptor();
    const Reflection* r = msg->GetReflection();
    for (int i = 0; i < d->field_count(); ++i) {
        const FieldDescriptor* f = d->field(i);
        QJSValue v = value.property(camel_name(f->name()));
        if (v.isUndefined()) {
            // 旧形状别名逐个试
            static const char* kAliasKeys[] = {
                "srcTei", "dstTei", "sendType", "srcMac", "dstMac",
                "child", "parent", "sta", "nextHop"};
            for (const char* k : kAliasKeys) {
                const char* target = alias_field(d->name(),
                                                 QString::fromLatin1(k));
                if (target && f->name() == target) {
                    v = value.property(QString::fromLatin1(k));
                    if (!v.isUndefined()) break;
                }
            }
        }
        if (v.isUndefined() || v.isNull()) continue;  // 未填保留缺省
        if (f->is_repeated()) {
            if (!v.isArray())
                return fail(err, QStringLiteral("%1 must be an array")
                                     .arg(camel_name(f->name())));
            const quint32 n = v.property(QStringLiteral("length")).toUInt();
            if (n > quint32(kMaxRepeated))
                return fail(err, QStringLiteral("%1 too large")
                                     .arg(camel_name(f->name())));
            r->ClearField(msg, f);
            for (quint32 j = 0; j < n; ++j) {
                const QJSValue elem = v.property(j);
                if (f->cpp_type() == FieldDescriptor::CPPTYPE_MESSAGE) {
                    if (!message_from_js(elem, r->AddMessage(msg, f), err,
                                         depth + 1))
                        return false;
                } else if (!scalar_from_js(elem, msg, f, err)) {
                    return false;
                }
            }
        } else if (f->cpp_type() == FieldDescriptor::CPPTYPE_MESSAGE) {
            if (!message_from_js(v, r->MutableMessage(msg, f), err,
                                 depth + 1))
                return false;
        } else if (!scalar_from_js(v, msg, f, err)) {
            return false;
        }
    }
    return true;
}

bool scalar_from_js(const QJSValue& v, Message* msg,
                    const FieldDescriptor* f, QString* err) {
    const Reflection* r = msg->GetReflection();
    const bool rep = f->is_repeated();
    const QString key = camel_name(f->name());
    switch (f->cpp_type()) {
    case FieldDescriptor::CPPTYPE_BOOL: {
        if (!v.isBool() && !v.isNumber())
            return fail(err, key + QStringLiteral(" must be boolean"));
        if (rep) r->AddBool(msg, f, v.toBool());
        else r->SetBool(msg, f, v.toBool());
        return true;
    }
    case FieldDescriptor::CPPTYPE_INT32:
    case FieldDescriptor::CPPTYPE_ENUM: {
        int value = 0;
        if (v.isString() && f->name() == "kind") {
            if (!topo_kind_value(v.toString(), &value))
                return fail(err, QStringLiteral("unknown topo kind: %1")
                                     .arg(v.toString()));
        } else if (v.isNumber()) {
            value = v.toInt();
        } else {
            return fail(err, key + QStringLiteral(" must be number"));
        }
        if (f->cpp_type() == FieldDescriptor::CPPTYPE_ENUM) {
            if (rep) r->AddEnumValue(msg, f, value);
            else r->SetEnumValue(msg, f, value);
        } else {
            if (rep) r->AddInt32(msg, f, value);
            else r->SetInt32(msg, f, value);
        }
        return true;
    }
    case FieldDescriptor::CPPTYPE_UINT32: {
        if (!v.isNumber())
            return fail(err, key + QStringLiteral(" must be number"));
        if (rep) r->AddUInt32(msg, f, v.toUInt());
        else r->SetUInt32(msg, f, v.toUInt());
        return true;
    }
    case FieldDescriptor::CPPTYPE_INT64: {
        if (!v.isNumber())
            return fail(err, key + QStringLiteral(" must be number"));
        const qint64 value = static_cast<qint64>(v.toNumber());
        if (rep) r->AddInt64(msg, f, value);
        else r->SetInt64(msg, f, value);
        return true;
    }
    case FieldDescriptor::CPPTYPE_UINT64: {
        quint64 value = 0;
        if (v.isString()) {  // MAC 字符串旧形状
            if (!parse_mac_string(v.toString(), &value))
                return fail(err, key + QStringLiteral(" bad MAC string"));
        } else if (v.isNumber()) {
            value = static_cast<quint64>(v.toNumber());
        } else {
            return fail(err, key + QStringLiteral(" must be number"));
        }
        if (rep) r->AddUInt64(msg, f, value);
        else r->SetUInt64(msg, f, value);
        return true;
    }
    case FieldDescriptor::CPPTYPE_FLOAT:
    case FieldDescriptor::CPPTYPE_DOUBLE: {
        if (!v.isNumber())
            return fail(err, key + QStringLiteral(" must be number"));
        if (f->cpp_type() == FieldDescriptor::CPPTYPE_FLOAT) {
            if (rep) r->AddFloat(msg, f, float(v.toNumber()));
            else r->SetFloat(msg, f, float(v.toNumber()));
        } else {
            if (rep) r->AddDouble(msg, f, v.toNumber());
            else r->SetDouble(msg, f, v.toNumber());
        }
        return true;
    }
    case FieldDescriptor::CPPTYPE_STRING: {
        if (f->type() == FieldDescriptor::TYPE_BYTES) {
            QByteArray bytes;
            if (v.isArray()) {
                const quint32 n = v.property(QStringLiteral("length")).toUInt();
                if (n > quint32(kMaxRepeated))
                    return fail(err, key + QStringLiteral(" too large"));
                bytes.resize(int(n));
                for (quint32 j = 0; j < n; ++j)
                    bytes[int(j)] = char(v.property(j).toUInt() & 0xFF);
            } else if (v.isString()) {
                bytes = v.toString().toUtf8();
            } else {
                return fail(err, key + QStringLiteral(" must be byte array"));
            }
            const std::string s(bytes.constData(), size_t(bytes.size()));
            if (rep) r->AddString(msg, f, s);
            else r->SetString(msg, f, s);
            return true;
        }
        if (!v.isString() && !v.isNumber())
            return fail(err, key + QStringLiteral(" must be string"));
        const QByteArray utf8 = v.toString().toUtf8();
        const std::string s(utf8.constData(), size_t(utf8.size()));
        if (rep) r->AddString(msg, f, s);
        else r->SetString(msg, f, s);
        return true;
    }
    case FieldDescriptor::CPPTYPE_MESSAGE:
        return fail(err, key + QStringLiteral(" is a message field"));
    }
    return false;
}

// ---------------- proto → Lua ----------------

void push_scalar_lua(lua_State* L, const Message& msg,
                     const FieldDescriptor* f, int index) {
    const Reflection* r = msg.GetReflection();
    const bool rep = f->is_repeated();
    switch (f->cpp_type()) {
    case FieldDescriptor::CPPTYPE_BOOL:
        lua_pushboolean(L, rep ? r->GetRepeatedBool(msg, f, index)
                               : r->GetBool(msg, f));
        break;
    case FieldDescriptor::CPPTYPE_INT32:
        lua_pushinteger(L, rep ? r->GetRepeatedInt32(msg, f, index)
                               : r->GetInt32(msg, f));
        break;
    case FieldDescriptor::CPPTYPE_UINT32:
        lua_pushinteger(L, rep ? r->GetRepeatedUInt32(msg, f, index)
                               : r->GetUInt32(msg, f));
        break;
    case FieldDescriptor::CPPTYPE_INT64:
        lua_pushinteger(L, static_cast<lua_Integer>(
            rep ? r->GetRepeatedInt64(msg, f, index) : r->GetInt64(msg, f)));
        break;
    case FieldDescriptor::CPPTYPE_UINT64:
        lua_pushnumber(L, static_cast<lua_Number>(
            rep ? r->GetRepeatedUInt64(msg, f, index) : r->GetUInt64(msg, f)));
        break;
    case FieldDescriptor::CPPTYPE_FLOAT:
        lua_pushnumber(L, rep ? r->GetRepeatedFloat(msg, f, index)
                              : r->GetFloat(msg, f));
        break;
    case FieldDescriptor::CPPTYPE_DOUBLE:
        lua_pushnumber(L, rep ? r->GetRepeatedDouble(msg, f, index)
                              : r->GetDouble(msg, f));
        break;
    case FieldDescriptor::CPPTYPE_ENUM:
        lua_pushinteger(L, rep ? r->GetRepeatedEnumValue(msg, f, index)
                               : r->GetEnumValue(msg, f));
        break;
    case FieldDescriptor::CPPTYPE_STRING: {
        const std::string s = rep ? r->GetRepeatedString(msg, f, index)
                                   : r->GetString(msg, f);
        if (f->type() == FieldDescriptor::TYPE_BYTES) {
            lua_newtable(L);
            for (int i = 0; i < int(s.size()); ++i) {
                lua_pushinteger(L, static_cast<quint8>(s[size_t(i)]));
                lua_seti(L, -2, i + 1);
            }
        } else {
            lua_pushlstring(L, s.data(), s.size());
        }
        break;
    }
    case FieldDescriptor::CPPTYPE_MESSAGE:
        lua_pushnil(L);
        break;
    }
}

void push_message_lua(lua_State* L, const Message& msg, int depth) {
    lua_newtable(L);
    if (depth > kMaxDepth) return;
    const Descriptor* d = msg.GetDescriptor();
    const Reflection* r = msg.GetReflection();
    for (int i = 0; i < d->field_count(); ++i) {
        const FieldDescriptor* f = d->field(i);
        const QByteArray key = camel_name(f->name()).toUtf8();
        if (f->is_repeated()) {
            const int n = r->FieldSize(msg, f);
            lua_newtable(L);
            for (int j = 0; j < n; ++j) {
                if (f->cpp_type() == FieldDescriptor::CPPTYPE_MESSAGE)
                    push_message_lua(L, r->GetRepeatedMessage(msg, f, j),
                                     depth + 1);
                else
                    push_scalar_lua(L, msg, f, j);
                lua_seti(L, -2, j + 1);
            }
        } else if (f->cpp_type() == FieldDescriptor::CPPTYPE_MESSAGE) {
            push_message_lua(L, r->GetMessage(msg, f), depth + 1);
        } else {
            push_scalar_lua(L, msg, f, 0);
        }
        lua_setfield(L, -2, key.constData());
    }
}

// ---------------- Lua → proto ----------------
// 原始访问(rawget),不触发 __index 等元方法:脚本给表设元表时
// 不能在 pcall 外跑用户代码(与 lua_backend 既有口径一致)。

int raw_get(lua_State* L, int idx, const char* key) {
    idx = lua_absindex(L, idx);
    lua_pushstring(L, key);
    return lua_rawget(L, idx);
}

bool scalar_from_lua(lua_State* L, int idx, Message* msg,
                     const FieldDescriptor* f, QString* err);

bool message_from_lua(lua_State* L, int idx, Message* msg, QString* err,
                      int depth) {
    if (depth > kMaxDepth)
        return fail(err, QStringLiteral("script table nested too deep (max %1 levels)")
                             .arg(kMaxDepth));
    idx = lua_absindex(L, idx);
    if (!lua_istable(L, idx))
        return fail(err, QStringLiteral("expected table for %1")
                             .arg(QString::fromUtf8(msg->GetDescriptor()->name().data(),
                                 int(msg->GetDescriptor()->name().size()))));
    if (!lua_checkstack(L, 4))
        return fail(err, QStringLiteral("Lua stack exhausted"));
    const Descriptor* d = msg->GetDescriptor();
    const Reflection* r = msg->GetReflection();
    for (int i = 0; i < d->field_count(); ++i) {
        const FieldDescriptor* f = d->field(i);
        const QByteArray key = camel_name(f->name()).toUtf8();
        int t = raw_get(L, idx, key.constData());
        if (t == LUA_TNIL) {
            lua_pop(L, 1);
            static const char* kAliasKeys[] = {
                "srcTei", "dstTei", "sendType", "srcMac", "dstMac",
                "child", "parent", "sta", "nextHop"};
            for (const char* k : kAliasKeys) {
                const char* target = alias_field(d->name(),
                                                 QString::fromLatin1(k));
                if (target && f->name() == target) {
                    t = raw_get(L, idx, k);
                    if (t != LUA_TNIL) break;
                    lua_pop(L, 1);
                }
            }
            if (t == LUA_TNIL) continue;  // 未填保留缺省(栈已清)
        }
        bool ok = true;
        if (f->is_repeated()) {
            if (!lua_istable(L, -1)) {
                ok = fail(err, QStringLiteral("%1 must be a table")
                                   .arg(camel_name(f->name())));
            } else {
                const lua_Integer n =
                    static_cast<lua_Integer>(lua_rawlen(L, -1));
                if (n > kMaxRepeated) {
                    ok = fail(err, QStringLiteral("%1 too large")
                                       .arg(camel_name(f->name())));
                } else {
                    r->ClearField(msg, f);
                    for (lua_Integer j = 1; j <= n && ok; ++j) {
                        lua_rawgeti(L, -1, j);
                        if (f->cpp_type() ==
                            FieldDescriptor::CPPTYPE_MESSAGE)
                            ok = message_from_lua(L, -1, r->AddMessage(msg, f),
                                                  err, depth + 1);
                        else
                            ok = scalar_from_lua(L, -1, msg, f, err);
                        lua_pop(L, 1);
                    }
                }
            }
        } else if (f->cpp_type() == FieldDescriptor::CPPTYPE_MESSAGE) {
            ok = message_from_lua(L, -1, r->MutableMessage(msg, f), err,
                                  depth + 1);
        } else {
            ok = scalar_from_lua(L, -1, msg, f, err);
        }
        lua_pop(L, 1);  // 字段值
        if (!ok) return false;
    }
    return true;
}

bool scalar_from_lua(lua_State* L, int idx, Message* msg,
                     const FieldDescriptor* f, QString* err) {
    const Reflection* r = msg->GetReflection();
    const bool rep = f->is_repeated();
    const QString key = camel_name(f->name());
    idx = lua_absindex(L, idx);
    switch (f->cpp_type()) {
    case FieldDescriptor::CPPTYPE_BOOL: {
        if (!lua_isboolean(L, idx) && !lua_isnumber(L, idx))
            return fail(err, key + QStringLiteral(" must be boolean"));
        const bool value = lua_toboolean(L, idx);
        if (rep) r->AddBool(msg, f, value);
        else r->SetBool(msg, f, value);
        return true;
    }
    case FieldDescriptor::CPPTYPE_INT32:
    case FieldDescriptor::CPPTYPE_ENUM: {
        int value = 0;
        if (lua_type(L, idx) == LUA_TSTRING && f->name() == "kind") {
            if (!topo_kind_value(QString::fromUtf8(lua_tostring(L, idx)),
                                 &value))
                return fail(err, QStringLiteral("unknown topo kind: %1")
                                     .arg(QString::fromUtf8(
                                         lua_tostring(L, idx))));
        } else if (lua_isnumber(L, idx)) {
            value = int(lua_tointeger(L, idx));
        } else {
            return fail(err, key + QStringLiteral(" must be number"));
        }
        if (f->cpp_type() == FieldDescriptor::CPPTYPE_ENUM) {
            if (rep) r->AddEnumValue(msg, f, value);
            else r->SetEnumValue(msg, f, value);
        } else {
            if (rep) r->AddInt32(msg, f, value);
            else r->SetInt32(msg, f, value);
        }
        return true;
    }
    case FieldDescriptor::CPPTYPE_UINT32: {
        if (!lua_isnumber(L, idx))
            return fail(err, key + QStringLiteral(" must be number"));
        const quint32 value = quint32(lua_tointeger(L, idx));
        if (rep) r->AddUInt32(msg, f, value);
        else r->SetUInt32(msg, f, value);
        return true;
    }
    case FieldDescriptor::CPPTYPE_INT64: {
        if (!lua_isnumber(L, idx))
            return fail(err, key + QStringLiteral(" must be number"));
        const qint64 value = qint64(lua_tointeger(L, idx));
        if (rep) r->AddInt64(msg, f, value);
        else r->SetInt64(msg, f, value);
        return true;
    }
    case FieldDescriptor::CPPTYPE_UINT64: {
        quint64 value = 0;
        if (lua_type(L, idx) == LUA_TSTRING) {
            if (!parse_mac_string(QString::fromUtf8(lua_tostring(L, idx)),
                                  &value))
                return fail(err, key + QStringLiteral(" bad MAC string"));
        } else if (lua_isnumber(L, idx)) {
            value = quint64(lua_tonumber(L, idx));
        } else {
            return fail(err, key + QStringLiteral(" must be number"));
        }
        if (rep) r->AddUInt64(msg, f, value);
        else r->SetUInt64(msg, f, value);
        return true;
    }
    case FieldDescriptor::CPPTYPE_FLOAT:
    case FieldDescriptor::CPPTYPE_DOUBLE: {
        if (!lua_isnumber(L, idx))
            return fail(err, key + QStringLiteral(" must be number"));
        if (f->cpp_type() == FieldDescriptor::CPPTYPE_FLOAT) {
            if (rep) r->AddFloat(msg, f, float(lua_tonumber(L, idx)));
            else r->SetFloat(msg, f, float(lua_tonumber(L, idx)));
        } else {
            if (rep) r->AddDouble(msg, f, lua_tonumber(L, idx));
            else r->SetDouble(msg, f, lua_tonumber(L, idx));
        }
        return true;
    }
    case FieldDescriptor::CPPTYPE_STRING: {
        if (f->type() == FieldDescriptor::TYPE_BYTES) {
            QByteArray bytes;
            if (lua_istable(L, idx)) {
                const lua_Integer n =
                    static_cast<lua_Integer>(lua_rawlen(L, idx));
                if (n > kMaxRepeated)
                    return fail(err, key + QStringLiteral(" too large"));
                bytes.resize(int(n));
                for (lua_Integer j = 1; j <= n; ++j) {
                    lua_rawgeti(L, idx, j);
                    bytes[int(j) - 1] = char(lua_tointeger(L, -1) & 0xFF);
                    lua_pop(L, 1);
                }
            } else if (lua_type(L, idx) == LUA_TSTRING) {
                size_t len = 0;
                const char* s = lua_tolstring(L, idx, &len);
                bytes = QByteArray(s, int(len));
            } else {
                return fail(err, key + QStringLiteral(" must be byte table"));
            }
            const std::string s(bytes.constData(), size_t(bytes.size()));
            if (rep) r->AddString(msg, f, s);
            else r->SetString(msg, f, s);
            return true;
        }
        if (lua_type(L, idx) != LUA_TSTRING && !lua_isnumber(L, idx))
            return fail(err, key + QStringLiteral(" must be string"));
        size_t len = 0;
        const char* s = lua_tolstring(L, idx, &len);
        const std::string value(s ? s : "", s ? len : 0);
        if (rep) r->AddString(msg, f, value);
        else r->SetString(msg, f, value);
        return true;
    }
    case FieldDescriptor::CPPTYPE_MESSAGE:
        return fail(err, key + QStringLiteral(" is a message field"));
    }
    return false;
}


// ---------------- MsduInfoFeed → 脚本(桥形状 + 旧别名) ----------------
// 底座是 descriptor 驱动的 proto 全字段对象;旧 feed 形状(srcTei /
// MAC 字符串 / kind 字符串 / topoEvent=null 等)以别名叠加,旧脚本
// 零改动,新脚本读桥字段(msduSrcTei/msduSrcMac 数字等)。同名冲突
// 处旧表示胜出(staMac/ccoMac/senderMac/kind/leaves/学习对 mac)。

const FieldDescriptor* field_of(const Message& msg, const char* name) {
    return msg.GetDescriptor()->FindFieldByName(name);
}

qint64 get_int(const Message& msg, const char* name) {
    const FieldDescriptor* f = field_of(msg, name);
    if (!f) return 0;
    const Reflection* r = msg.GetReflection();
    if (f->cpp_type() == FieldDescriptor::CPPTYPE_UINT32)
        return qint64(r->GetUInt32(msg, f));
    if (f->cpp_type() == FieldDescriptor::CPPTYPE_ENUM)
        return qint64(r->GetEnumValue(msg, f));
    return qint64(r->GetInt32(msg, f));
}

quint64 get_u64(const Message& msg, const char* name) {
    const FieldDescriptor* f = field_of(msg, name);
    return f ? msg.GetReflection()->GetUInt64(msg, f) : 0;
}

// MAC 48-bit → "aa:bb:cc:dd:ee:ff"(帧内字节序,旧 feed 惯例)
QString format_mac(quint64 v) {
    QString s;
    for (int i = 0; i < 6; ++i) {
        s += QStringLiteral("%1").arg((v >> (8 * i)) & 0xFF, 2, 16,
                                      QChar('0'));
        if (i < 5) s += QLatin1Char(':');
    }
    return s;
}

const char* topo_kind_name(int kind) {
    static const char* kNames[] = {
        "discoverList", "assocReq",    "assocCnf",  "assocGatherInd",
        "assocInd",     "changeProxyReq", "changeProxyCnf", "leaveInd",
        "successRate",  "ccoRestart",  "staRestart", "other",
        "channelInfo",  "powerOff",    "powerOn"};
    return (kind >= 0 && kind < int(sizeof(kNames) / sizeof(kNames[0])))
               ? kNames[kind]
               : "other";
}

constexpr int kTopoKindOther = 11;

// --- JS 叠加 ---
QJSValue mac_or_null(quint64 mac) {
    return mac == 0 ? QJSValue(QJSValue::NullValue)
                    : QJSValue(format_mac(mac));
}

// 学习对数组元素 mac 数字 → 字符串/null(旧形状)
void overlay_pairs_js(QJSValue arr, const Message& msg, const char* name) {
    const FieldDescriptor* f = field_of(msg, name);
    if (!f || !arr.isArray()) return;
    const Reflection* r = msg.GetReflection();
    const int n = r->FieldSize(msg, f);
    for (int i = 0; i < n; ++i) {
        QJSValue elem = arr.property(i);
        elem.setProperty(QStringLiteral("mac"),
                         mac_or_null(get_u64(
                             r->GetRepeatedMessage(msg, f, i), "mac")));
        arr.setProperty(i, elem);
    }
}

// routes/upRoutes 元素另带旧键 child/parent、sta/nextHop
void overlay_routes_js(QJSValue arr, const Message& topo, const char* name,
                       const char* k1, const char* k2) {
    const FieldDescriptor* f = field_of(topo, name);
    if (!f || !arr.isArray()) return;
    const Reflection* r = topo.GetReflection();
    const int n = r->FieldSize(topo, f);
    for (int i = 0; i < n; ++i) {
        const Message& pair = r->GetRepeatedMessage(topo, f, i);
        QJSValue elem = arr.property(i);
        elem.setProperty(QString::fromLatin1(k1),
                         QJSValue(int(get_int(pair, "tei"))));
        elem.setProperty(QString::fromLatin1(k2),
                         QJSValue(int(get_int(pair, "value"))));
        arr.setProperty(i, elem);
    }
}

void overlay_topo_js(QJSEngine& e, QJSValue evt, const Message& topo) {
    evt.setProperty(QStringLiteral("kind"),
                    QJSValue(QString::fromLatin1(
                        topo_kind_name(int(get_int(topo, "kind"))))));
    evt.setProperty(QStringLiteral("ccoMac"),
                    mac_or_null(get_u64(topo, "cco_mac")));
    evt.setProperty(QStringLiteral("senderMac"),
                    mac_or_null(get_u64(topo, "sender_mac")));
    overlay_pairs_js(evt.property(QStringLiteral("nodes")), topo, "nodes");
    overlay_routes_js(evt.property(QStringLiteral("routes")), topo,
                      "routes", "child", "parent");
    overlay_routes_js(evt.property(QStringLiteral("upRoutes")), topo,
                      "up_routes", "sta", "nextHop");
    const FieldDescriptor* leaves = field_of(topo, "leaves");
    if (leaves) {
        const Reflection* r = topo.GetReflection();
        const int n = r->FieldSize(topo, leaves);
        QJSValue arr = e.newArray(n);
        for (int i = 0; i < n; ++i)
            arr.setProperty(i, QJSValue(format_mac(
                                   r->GetRepeatedUInt64(topo, leaves, i))));
        evt.setProperty(QStringLiteral("leaves"), arr);
    }
}

// --- Lua 叠加(表在栈顶;lua_getfield/setfield,自建表无元方法) ---
void lua_set_mac_or_nil(lua_State* L, quint64 mac, const char* key) {
    if (mac == 0) {
        lua_pushnil(L);
    } else {
        const QByteArray m = format_mac(mac).toUtf8();
        lua_pushlstring(L, m.constData(), m.size());
    }
    lua_setfield(L, -2, key);
}

void overlay_pairs_lua(lua_State* L, const Message& msg, const char* name,
                       const char* key) {
    const FieldDescriptor* f = field_of(msg, name);
    if (!f) return;
    lua_getfield(L, -1, key);  // 数组表
    if (!lua_istable(L, -1)) { lua_pop(L, 1); return; }
    const Reflection* r = msg.GetReflection();
    const int n = r->FieldSize(msg, f);
    for (int i = 0; i < n; ++i) {
        lua_rawgeti(L, -1, i + 1);
        if (lua_istable(L, -1)) {
            lua_set_mac_or_nil(
                L, get_u64(r->GetRepeatedMessage(msg, f, i), "mac"), "mac");
            lua_rawseti(L, -2, i + 1);
        } else {
            lua_pop(L, 1);
        }
    }
    lua_setfield(L, -2, key);
}

void overlay_routes_lua(lua_State* L, const Message& topo, const char* name,
                        const char* key, const char* k1, const char* k2) {
    const FieldDescriptor* f = field_of(topo, name);
    if (!f) return;
    lua_getfield(L, -1, key);
    if (!lua_istable(L, -1)) { lua_pop(L, 1); return; }
    const Reflection* r = topo.GetReflection();
    const int n = r->FieldSize(topo, f);
    for (int i = 0; i < n; ++i) {
        const Message& pair = r->GetRepeatedMessage(topo, f, i);
        lua_rawgeti(L, -1, i + 1);
        if (lua_istable(L, -1)) {
            lua_pushinteger(L, lua_Integer(get_int(pair, "tei")));
            lua_setfield(L, -2, k1);
            lua_pushinteger(L, lua_Integer(get_int(pair, "value")));
            lua_setfield(L, -2, k2);
            lua_rawseti(L, -2, i + 1);
        } else {
            lua_pop(L, 1);
        }
    }
    lua_setfield(L, -2, key);
}

// evt 表在栈顶
void overlay_topo_lua(lua_State* L, const Message& topo) {
    lua_pushstring(L, topo_kind_name(int(get_int(topo, "kind"))));
    lua_setfield(L, -2, "kind");
    lua_set_mac_or_nil(L, get_u64(topo, "cco_mac"), "ccoMac");
    lua_set_mac_or_nil(L, get_u64(topo, "sender_mac"), "senderMac");
    overlay_pairs_lua(L, topo, "nodes", "nodes");
    overlay_routes_lua(L, topo, "routes", "routes", "child", "parent");
    overlay_routes_lua(L, topo, "up_routes", "upRoutes", "sta", "nextHop");
    const FieldDescriptor* leaves = field_of(topo, "leaves");
    if (leaves) {
        const Reflection* r = topo.GetReflection();
        const int n = r->FieldSize(topo, leaves);
        lua_newtable(L);
        for (int i = 0; i < n; ++i) {
            const QByteArray m =
                format_mac(r->GetRepeatedUInt64(topo, leaves, i)).toUtf8();
            lua_pushlstring(L, m.constData(), m.size());
            lua_rawseti(L, -2, i + 1);
        }
        lua_setfield(L, -2, "leaves");
    }
}

} // namespace

namespace script_proto {

QJSValue to_js(QJSEngine& engine, const Message& msg) {
    return message_to_js(engine, msg, 0);
}

bool from_js(const QJSValue& value, Message* msg, QString* err) {
    return message_from_js(value, msg, err, 0);
}

void push_lua(lua_State* L, const Message& msg) {
    push_message_lua(L, msg, 0);
}

bool from_lua(lua_State* L, int idx, Message* msg, QString* err) {
    return message_from_lua(L, idx, msg, err, 0);
}

QJSValue feed_to_js(QJSEngine& engine, const Message& msdu,
                    const Message& meta) {
    QJSValue o = message_to_js(engine, msdu, 0);
    o.setProperty(QStringLiteral("meta"), message_to_js(engine, meta, 0));
    // 旧 feed 别名
    o.setProperty(QStringLiteral("srcTei"),
                  QJSValue(int(get_int(msdu, "msdu_src_tei"))));
    o.setProperty(QStringLiteral("dstTei"),
                  QJSValue(int(get_int(msdu, "msdu_dst_tei"))));
    o.setProperty(QStringLiteral("sendType"),
                  QJSValue(int(get_int(msdu, "msdu_send_type"))));
    o.setProperty(QStringLiteral("srcMac"),
                  mac_or_null(get_u64(msdu, "msdu_src_mac")));
    o.setProperty(QStringLiteral("dstMac"),
                  mac_or_null(get_u64(msdu, "msdu_dst_mac")));
    o.setProperty(QStringLiteral("staMac"),
                  mac_or_null(get_u64(msdu, "sta_mac")));
    overlay_pairs_js(o.property(QStringLiteral("teiMacPairs")), msdu,
                     "tei_mac_pairs");
    overlay_pairs_js(o.property(QStringLiteral("origSrcs")), msdu,
                     "orig_srcs");
    overlay_pairs_js(o.property(QStringLiteral("origDsts")), msdu,
                     "orig_dsts");
    const FieldDescriptor* topo_f = field_of(msdu, "topo_event");
    if (topo_f) {
        const Message& topo =
            msdu.GetReflection()->GetMessage(msdu, topo_f);
        if (get_int(topo, "kind") == kTopoKindOther) {
            o.setProperty(QStringLiteral("topoEvent"),
                          QJSValue(QJSValue::NullValue));
        } else {
            QJSValue evt = o.property(QStringLiteral("topoEvent"));
            overlay_topo_js(engine, evt, topo);
            o.setProperty(QStringLiteral("topoEvent"), evt);
        }
    }
    const FieldDescriptor* extra_f = field_of(msdu, "topo_extra_events");
    if (extra_f) {
        const Reflection* r = msdu.GetReflection();
        QJSValue arr = o.property(QStringLiteral("topoExtraEvents"));
        const int n = r->FieldSize(msdu, extra_f);
        for (int i = 0; i < n && arr.isArray(); ++i) {
            QJSValue evt = arr.property(i);
            overlay_topo_js(engine, evt,
                            r->GetRepeatedMessage(msdu, extra_f, i));
            arr.setProperty(i, evt);
        }
        o.setProperty(QStringLiteral("topoExtraEvents"), arr);
    }
    return o;
}

void push_feed_lua(lua_State* L, const Message& msdu, const Message& meta) {
    push_message_lua(L, msdu, 0);  // msdu 表在栈顶
    push_message_lua(L, meta, 0);
    lua_setfield(L, -2, "meta");
    // 旧 feed 别名
    lua_pushinteger(L, lua_Integer(get_int(msdu, "msdu_src_tei")));
    lua_setfield(L, -2, "srcTei");
    lua_pushinteger(L, lua_Integer(get_int(msdu, "msdu_dst_tei")));
    lua_setfield(L, -2, "dstTei");
    lua_pushinteger(L, lua_Integer(get_int(msdu, "msdu_send_type")));
    lua_setfield(L, -2, "sendType");
    lua_set_mac_or_nil(L, get_u64(msdu, "msdu_src_mac"), "srcMac");
    lua_set_mac_or_nil(L, get_u64(msdu, "msdu_dst_mac"), "dstMac");
    lua_set_mac_or_nil(L, get_u64(msdu, "sta_mac"), "staMac");
    overlay_pairs_lua(L, msdu, "tei_mac_pairs", "teiMacPairs");
    overlay_pairs_lua(L, msdu, "orig_srcs", "origSrcs");
    overlay_pairs_lua(L, msdu, "orig_dsts", "origDsts");
    const FieldDescriptor* topo_f = field_of(msdu, "topo_event");
    if (topo_f) {
        const Message& topo =
            msdu.GetReflection()->GetMessage(msdu, topo_f);
        if (get_int(topo, "kind") == kTopoKindOther) {
            lua_pushnil(L);
            lua_setfield(L, -2, "topoEvent");
        } else {
            lua_getfield(L, -1, "topoEvent");
            if (lua_istable(L, -1)) {
                overlay_topo_lua(L, topo);
                lua_setfield(L, -2, "topoEvent");
            } else {
                lua_pop(L, 1);
            }
        }
    }
    const FieldDescriptor* extra_f = field_of(msdu, "topo_extra_events");
    if (extra_f) {
        const Reflection* r = msdu.GetReflection();
        lua_getfield(L, -1, "topoExtraEvents");
        if (lua_istable(L, -1)) {
            const int n = r->FieldSize(msdu, extra_f);
            for (int i = 0; i < n; ++i) {
                lua_rawgeti(L, -1, i + 1);
                if (lua_istable(L, -1)) {
                    overlay_topo_lua(
                        L, r->GetRepeatedMessage(msdu, extra_f, i));
                    lua_rawseti(L, -2, i + 1);
                } else {
                    lua_pop(L, 1);
                }
            }
            lua_setfield(L, -2, "topoExtraEvents");
        } else {
            lua_pop(L, 1);
        }
    }
}

} // namespace script_proto
