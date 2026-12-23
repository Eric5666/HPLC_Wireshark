/// @file lua_backend.cpp
#include "lua_backend.h"

#include <QDebug>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QImage>
#include <QPainter>

#include <cstdio>
#include <cstring>
#include <exception>

#include <atomic>

#include "plugin_env.h"
#include "plugin_ipc.h"
#include "plugin_proto_convert.h"
#include "plugin_wire.pb.h"
#include "script_painter.h"
#include "script_proto_bridge.h"

extern "C" {
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
}

/// @brief 单次脚本调用的指令计数(lua_getextraspace 存其指针,协程继承)
struct LuaBudget {
    quint64 used = 0;
    quint64 limit = 0;
    lua_State* main = nullptr;  ///< 主线程(超限时一并切逐条触发)
    QString fatal_cpp_error;    ///< N2:protected_entry 兜底接住的 C++ 异常信息(run_protected 消费)
};

namespace {
// ---- 指令预算(M10):每个脚本入口一次 pcall 的指令数上限 ----
// count hook 每 kLuaHookStep 条 VM 指令触发一次,累计超过预算即在脚本内
// 抛 Lua 错误;死循环(含 pcall 包裹的死循环:超限后每次 hook 都再抛)
// 在有限时间内结束,宿主进程不再被单个插件占满 CPU。
constexpr int kLuaHookStep = 1000;
constexpr quint64 kDefaultLuaInstrBudget = 200000000ull;  // ~1-3 s
/// @brief 每次调用的指令预算;环境变量 BPLC_LUA_INSTR_BUDGET 可覆盖(测试用)
quint64 lua_instr_budget() {
    bool ok = false;
    const quint64 v = qEnvironmentVariable("BPLC_LUA_INSTR_BUDGET").toULongLong(&ok);
    return (ok && v >= quint64(kLuaHookStep)) ? v : kDefaultLuaInstrBudget;
}
LuaBudget* budget_of(lua_State* L) {
    return *static_cast<LuaBudget**>(lua_getextraspace(L));
}
void budget_hook(lua_State* L, lua_Debug*) {
    LuaBudget* b = budget_of(L);
    if (!b) return;
    const int step = lua_gethookcount(L);
    b->used += quint64(step > 0 ? step : kLuaHookStep);
    if (b->used > b->limit) {
        // 超限后把主线程和当前协程都切到“每条指令都触发”:错误若被脚本内
        // pcall/xpcall/协程接住,外层下一条指令立即再抛,最终逃出脚本入口
        if (b->main) lua_sethook(b->main, budget_hook, LUA_MASKCOUNT, 1);
        lua_sethook(L, budget_hook, LUA_MASKCOUNT, 1);
        luaL_error(L, "instruction budget exceeded (%I instructions per call)",
                   static_cast<lua_Integer>(b->limit));
    }
    if (step != kLuaHookStep)  // 上次超限遗留的逐条触发:新一次调用恢复步长
        lua_sethook(L, budget_hook, LUA_MASKCOUNT, kLuaHookStep);
}
/// @brief 所有脚本入口统一走这里:清零本次预算再 lua_pcall
int guarded_pcall(lua_State* L, int nargs, int nresults) {
    if (LuaBudget* b = budget_of(L)) b->used = 0;
    lua_sethook(L, budget_hook, LUA_MASKCOUNT, kLuaHookStep);
    return lua_pcall(L, nargs, nresults, 0);
}
/// @brief Lua 调起的 C 函数里的 C++ 异常 → Lua 错误(N2)。
///        必须在这里接住(此时 pcall 帧仍在栈上,longjmp 是正常报错路径):异常
///        一旦越过 lua_pcall 帧再转错,longjmp 目标已是展开过的栈帧(实测段错误)。
template <typename F>
int call_guarded(lua_State* L, F&& f) {
    try {
        return f();
    } catch (const std::exception& e) {
        return luaL_error(L, "C++ exception in plugin host call: %s", e.what());
    } catch (...) {
        return luaL_error(L, "unknown C++ exception in plugin host call");
    }
}
// ---- 受保护入口(L12):每个入口的 body 都在 lua_pcall 调起的 C 函数里执行,
// body 内任何未被内层 guarded_pcall 接住的 Lua 错误都回到这一层 pcall,状态保持一致、
// 插件照常可用;不再依赖 lua_atpanic + setjmp/longjmp 越过 C++ 栈帧(会跳过析构)。
// 另外 body 里不再有能运行用户 Lua 代码的 API(全局查找/设置走 raw,结果表 raw 读),
// 剩下能抛错的只有内存不足;需析构的 C++ 对象在这些调用之后才构造(见 render)。
// 例外(N2):宿主回调(m_redraw_cb 等)可能抛 C++ 异常,主修是在各 Lua 回调入口
// (见 call_guarded)接住转 Lua 错误;这里只留最后一道兜底——异常若已越过内层
// pcall 帧(如 body 自身分配失败),此时调 luaL_error 会往已展开的栈帧 longjmp
// (实测段错误),故只记下错误,由 run_protected 关停后端并报出,状态不再复用。
int protected_entry(lua_State* L) {
    const auto* body = static_cast<const std::function<void()>*>(lua_touserdata(L, 1));
    lua_settop(L, 0);
    try {
        (*body)();
    } catch (const std::exception& e) {
        // 记错误信息本身也可能分配失败(正好是 bad_alloc 时):再兜一层,不再抛
        try {
            if (LuaBudget* b = budget_of(L)) b->fatal_cpp_error = QString::fromUtf8(e.what());
        } catch (...) {
            if (LuaBudget* b = budget_of(L))
                b->fatal_cpp_error = QStringLiteral("C++ exception (message unavailable)");
        }
    } catch (...) {
        if (LuaBudget* b = budget_of(L))
            b->fatal_cpp_error = QStringLiteral("unknown C++ exception");
    }
    return 0;
}
// 兜底:理论上不再有 pcall 外的错误;万一出现只记录(Lua 随后 abort,便于发现)
int lua_panic_handler(lua_State* L) {
    const char* msg = lua_type(L, -1) == LUA_TSTRING ? lua_tostring(L, -1) : "non-string error object";
    std::fprintf(stderr, "Lua panic outside a protected host call: %s\n", msg ? msg : "");
    return 0;
}
/// @brief 原始取全局(不触发 _G 的 __index 元方法:脚本可给 _G 设元表,
///        lua_getglobal 会在 pcall 外跑用户代码)。值压栈,返回类型
int raw_getglobal(lua_State* L, const char* name) {
    lua_rawgeti(L, LUA_REGISTRYINDEX, LUA_RIDX_GLOBALS);
    lua_pushstring(L, name);
    const int t = lua_rawget(L, -2);
    lua_remove(L, -2);
    return t;
}
/// @brief 原始设全局(栈顶值出栈;不触发 _G 的 __newindex)
void raw_setglobal(lua_State* L, const char* name) {
    lua_rawgeti(L, LUA_REGISTRYINDEX, LUA_RIDX_GLOBALS);
    lua_insert(L, -2);           // _G, value
    lua_pushstring(L, name);
    lua_insert(L, -2);           // _G, name, value
    lua_rawset(L, -3);
    lua_pop(L, 1);
}
/// @brief Lua fields 表的最大嵌套层数(与主程序 IPC 解码的 pser::kMaxFieldDepth 一致,超了主程序会拒收)
constexpr int kMaxLuaFieldDepth = 64;
/// @brief 原始取字段(lua_rawget,不触发 __index 等元方法),值压栈,返回类型
int raw_getfield(lua_State* L, int idx, const char* key) {
    idx = lua_absindex(L, idx);
    lua_pushstring(L, key);
    return lua_rawget(L, idx);
}
// QByteArray → Lua 数组表(1-based),留在栈顶
void push_byte_table(lua_State* L, const QByteArray& b) {
    lua_newtable(L);
    for (int i = 0; i < b.size(); ++i) {
        lua_pushinteger(L, static_cast<unsigned char>(b[i]));
        lua_seti(L, -2, i + 1);
    }
}
// 栈顶错误 → QString 并清栈
QString pop_lua_error(lua_State* L) {
    QString e = QString::fromUtf8(lua_tostring(L, -1));
    lua_pop(L, 1);
    return e;
}
// QVariant → Lua 值压栈(保留 bool/number/string 类型)
void push_qvariant(lua_State* L, const QVariant& v) {
    switch (v.typeId()) {
    case QMetaType::Bool:
        lua_pushboolean(L, v.toBool());
        break;
    case QMetaType::Int:
    case QMetaType::UInt:
    case QMetaType::LongLong:
    case QMetaType::ULongLong:
    case QMetaType::Double:
        lua_pushnumber(L, v.toDouble());
        break;
    default:
        lua_pushstring(L, v.toString().toUtf8().constData());
        break;
    }
}

// TopoEventKind → Lua 可读字符串
const char* topo_kind_name_lua(TopoEventKind k) {
    switch (k) {
    case TopoEventKind::DiscoverList:   return "discoverList";
    case TopoEventKind::AssocReq:       return "assocReq";
    case TopoEventKind::AssocCnf:       return "assocCnf";
    case TopoEventKind::AssocGatherInd: return "assocGatherInd";
    case TopoEventKind::AssocInd:       return "assocInd";
    case TopoEventKind::ChangeProxyReq: return "changeProxyReq";
    case TopoEventKind::ChangeProxyCnf: return "changeProxyCnf";
    case TopoEventKind::LeaveInd:      return "leaveInd";
    case TopoEventKind::SuccessRate:    return "successRate";
    case TopoEventKind::CcoRestart:     return "ccoRestart";
    case TopoEventKind::StaRestart:     return "staRestart";
    case TopoEventKind::ChannelInfo:    return "channelInfo";
    case TopoEventKind::PowerOff:       return "powerOff";
    case TopoEventKind::PowerOn:        return "powerOn";
    default:                           return "other";
    }
}

// MAC 48-bit → "aa:bb:cc:dd:ee:ff"(帧内字节序,与原版 TopoWindow 一致)
QString format_mac_lua(quint64 v) {
    QString s;
    for (int i = 0; i < 6; ++i) {
        s += QStringLiteral("%1").arg((v >> (8 * i)) & 0xFF, 2, 16, QChar('0'));
        if (i < 5) s += QLatin1Char(':');
    }
    return s;
}
inline void push_mac_field(lua_State* L, quint64 mac, const char* key) {
    const QByteArray m = format_mac_lua(mac).toUtf8();
    lua_pushlstring(L, m.constData(), m.size());
    lua_setfield(L, -2, key);
}

// TopoEvent → Lua evt 表,留在栈顶
void push_topo_event_table(lua_State* L, const TopoEvent& e) {
    lua_newtable(L);
    lua_pushstring(L, topo_kind_name_lua(e.kind));
    lua_setfield(L, -2, "kind");
    lua_pushinteger(L, e.nid);
    lua_setfield(L, -2, "nid");
    // ccoMac:无 CCO 的事件置 nil(零 MAC 不发 "00:.." 字符串,避免脚本误判)
    if (e.cco_mac != 0)
        push_mac_field(L, e.cco_mac, "ccoMac");
    else {
        lua_pushnil(L);
        lua_setfield(L, -2, "ccoMac");
    }
    lua_newtable(L);  // nodes: {{tei, mac}...}
    for (int i = 0; i < e.nodes.size(); ++i) {
        lua_newtable(L);
        lua_pushinteger(L, e.nodes[i].tei);
        lua_setfield(L, -2, "tei");
        push_mac_field(L, e.nodes[i].mac, "mac");
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "nodes");
    lua_newtable(L);  // routes: {{child, parent}...}
    for (int i = 0; i < e.routes.size(); ++i) {
        lua_newtable(L);
        lua_pushinteger(L, e.routes[i].first);
        lua_setfield(L, -2, "child");
        lua_pushinteger(L, e.routes[i].second);
        lua_setfield(L, -2, "parent");
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "routes");
    lua_newtable(L);  // upRoutes: {{sta, nextHop}...},仅 RouteType=3
    for (int i = 0; i < e.up_routes.size(); ++i) {
        lua_newtable(L);
        lua_pushinteger(L, e.up_routes[i].first);
        lua_setfield(L, -2, "sta");
        lua_pushinteger(L, e.up_routes[i].second);
        lua_setfield(L, -2, "nextHop");
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "upRoutes");
    lua_pushinteger(L, e.discover_src_tei);
    lua_setfield(L, -2, "discoverSrcTei");
    lua_newtable(L);  // neighborTeis
    for (int i = 0; i < e.neighbor_teis.size(); ++i) {
        lua_pushinteger(L, e.neighbor_teis[i]);
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "neighborTeis");
    lua_newtable(L);  // leaves: {"aa:bb:.."...}
    for (int i = 0; i < e.leaves.size(); ++i) {
        const QByteArray m = format_mac_lua(e.leaves[i]).toUtf8();
        lua_pushlstring(L, m.constData(), m.size());
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "leaves");
    lua_newtable(L);  // commRates: {{tei, down, up}...}
    for (int i = 0; i < e.comm_rates.size(); ++i) {
        lua_newtable(L);
        lua_pushinteger(L, e.comm_rates[i].tei);
        lua_setfield(L, -2, "tei");
        lua_pushinteger(L, e.comm_rates[i].down);
        lua_setfield(L, -2, "down");
        lua_pushinteger(L, e.comm_rates[i].up);
        lua_setfield(L, -2, "up");
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "commRates");
    lua_pushboolean(L, e.is_rf);
    lua_setfield(L, -2, "isRf");
    lua_pushinteger(L, e.restart_count);
    lua_setfield(L, -2, "restartCount");
    const QByteArray desc = e.desc.toUtf8();
    lua_pushlstring(L, desc.constData(), desc.size());
    lua_setfield(L, -2, "desc");
    lua_pushnumber(L, static_cast<lua_Number>(e.epoch_ms));
    lua_setfield(L, -2, "epochMs");
    lua_pushnumber(L, static_cast<lua_Number>(e.frame_index));
    lua_setfield(L, -2, "frameIndex");
}

// ---- A-1 feed 转换:与 parse() 的 topoEvent 转换分开 ----
// (理由同 js_backend.cpp:feed 须带完整 TopoEvent,parse() 只转展示子集)
template <typename T>
void push_tei_value_pairs_lua(lua_State* L, const QVector<QPair<quint16, T>>& pairs) {
    lua_newtable(L);
    for (int i = 0; i < pairs.size(); ++i) {
        lua_newtable(L);
        lua_pushinteger(L, pairs[i].first);
        lua_setfield(L, -2, "tei");
        lua_pushinteger(L, int(pairs[i].second));
        lua_setfield(L, -2, "value");
        lua_seti(L, -2, i + 1);
    }
}

void push_tei_mac_pairs_lua(lua_State* L, const QVector<TeiMacPair>& pairs) {
    lua_newtable(L);
    for (int i = 0; i < pairs.size(); ++i) {
        lua_newtable(L);
        lua_pushinteger(L, pairs[i].tei);
        lua_setfield(L, -2, "tei");
        if (pairs[i].mac == 0) {
            lua_pushnil(L);
        } else {
            const QByteArray m = format_mac_lua(pairs[i].mac).toUtf8();
            lua_pushlstring(L, m.constData(), m.size());
        }
        lua_setfield(L, -2, "mac");
        lua_seti(L, -2, i + 1);
    }
}

inline void push_mac_field_or_nil(lua_State* L, quint64 mac, const char* key) {
    if (mac == 0) {
        lua_pushnil(L);
    } else {
        const QByteArray m = format_mac_lua(mac).toUtf8();
        lua_pushlstring(L, m.constData(), m.size());
    }
    lua_setfield(L, -2, key);
}

// TopoEvent(全字段) → Lua evt 表,留在栈顶
void push_feed_topo_event_table(lua_State* L, const TopoEvent& e) {
    lua_newtable(L);
    lua_pushstring(L, topo_kind_name_lua(e.kind));
    lua_setfield(L, -2, "kind");
    lua_pushinteger(L, e.nid);
    lua_setfield(L, -2, "nid");
    push_mac_field_or_nil(L, e.cco_mac, "ccoMac");
    push_tei_mac_pairs_lua(L, e.nodes);
    lua_setfield(L, -2, "nodes");
    lua_newtable(L);  // routes: {{child, parent}...}
    for (int i = 0; i < e.routes.size(); ++i) {
        lua_newtable(L);
        lua_pushinteger(L, e.routes[i].first);
        lua_setfield(L, -2, "child");
        lua_pushinteger(L, e.routes[i].second);
        lua_setfield(L, -2, "parent");
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "routes");
    lua_newtable(L);  // upRoutes: {{sta, nextHop}...}
    for (int i = 0; i < e.up_routes.size(); ++i) {
        lua_newtable(L);
        lua_pushinteger(L, e.up_routes[i].first);
        lua_setfield(L, -2, "sta");
        lua_pushinteger(L, e.up_routes[i].second);
        lua_setfield(L, -2, "nextHop");
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "upRoutes");
    lua_pushinteger(L, e.discover_src_tei);
    lua_setfield(L, -2, "discoverSrcTei");
    lua_newtable(L);  // neighborTeis
    for (int i = 0; i < e.neighbor_teis.size(); ++i) {
        lua_pushinteger(L, e.neighbor_teis[i]);
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "neighborTeis");
    lua_pushboolean(L, e.neighbor_teis_present);
    lua_setfield(L, -2, "neighborTeisPresent");
    lua_newtable(L);  // leaves: {"aa:bb:.."...}
    for (int i = 0; i < e.leaves.size(); ++i) {
        const QByteArray m = format_mac_lua(e.leaves[i]).toUtf8();
        lua_pushlstring(L, m.constData(), m.size());
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "leaves");
    lua_newtable(L);  // commRates: {{tei, down, up}...}
    for (int i = 0; i < e.comm_rates.size(); ++i) {
        lua_newtable(L);
        lua_pushinteger(L, e.comm_rates[i].tei);
        lua_setfield(L, -2, "tei");
        lua_pushinteger(L, e.comm_rates[i].down);
        lua_setfield(L, -2, "down");
        lua_pushinteger(L, e.comm_rates[i].up);
        lua_setfield(L, -2, "up");
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "commRates");
    lua_pushboolean(L, e.is_rf);
    lua_setfield(L, -2, "isRf");
    lua_pushboolean(L, e.is_rf_known);
    lua_setfield(L, -2, "isRfKnown");
    push_tei_value_pairs_lua(L, e.rssi_entries);
    lua_setfield(L, -2, "rssiEntries");
    push_tei_value_pairs_lua(L, e.neighbor_rates);
    lua_setfield(L, -2, "neighborRates");
    push_tei_value_pairs_lua(L, e.neighbor_snrs);
    lua_setfield(L, -2, "neighborSnrs");
    lua_pushinteger(L, e.proxy_tei);
    lua_setfield(L, -2, "proxyTei");
    lua_pushinteger(L, e.proxy_up_rate);
    lua_setfield(L, -2, "proxyUpRate");
    lua_pushinteger(L, e.proxy_down_rate);
    lua_setfield(L, -2, "proxyDownRate");
    lua_pushinteger(L, e.min_link_rate);
    lua_setfield(L, -2, "minLinkRate");
    lua_pushinteger(L, e.rf_hop);
    lua_setfield(L, -2, "rfHop");
    lua_pushinteger(L, e.rf_role);
    lua_setfield(L, -2, "rfRole");
    lua_pushinteger(L, e.link_type);
    lua_setfield(L, -2, "linkType");
    lua_pushinteger(L, e.module_type);
    lua_setfield(L, -2, "moduleType");
    push_tei_value_pairs_lua(L, e.node_link_types);
    lua_setfield(L, -2, "nodeLinkTypes");
    lua_pushinteger(L, e.proxy_comm_rate);
    lua_setfield(L, -2, "proxyCommRate");
    lua_pushinteger(L, e.proxy_down_comm_rate);
    lua_setfield(L, -2, "proxyDownCommRate");
    lua_pushinteger(L, e.min_comm_rate);
    lua_setfield(L, -2, "minCommRate");
    lua_newtable(L);  // childTeis
    for (int i = 0; i < e.child_teis.size(); ++i) {
        lua_pushinteger(L, e.child_teis[i]);
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "childTeis");
    lua_pushinteger(L, e.restart_count);
    lua_setfield(L, -2, "restartCount");
    push_mac_field_or_nil(L, e.sender_mac, "senderMac");
    const QByteArray desc = e.desc.toUtf8();
    lua_pushlstring(L, desc.constData(), desc.size());
    lua_setfield(L, -2, "desc");
    lua_pushnumber(L, static_cast<lua_Number>(e.epoch_ms));
    lua_setfield(L, -2, "epochMs");
    lua_pushnumber(L, static_cast<lua_Number>(e.frame_index));
    lua_setfield(L, -2, "frameIndex");
}

// MsduInfo + feed 元信息 → Lua msdu 表,留在栈顶(与 JS API 对齐,表用 {})
void push_msdu_info_table(lua_State* L, const MsduInfo& m,
                          const plugin_ipc::MsduFeedMeta& meta) {
    lua_newtable(L);
    lua_pushboolean(L, m.present);
    lua_setfield(L, -2, "present");
    lua_pushboolean(L, m.simple_head);
    lua_setfield(L, -2, "simpleHead");
    lua_pushinteger(L, m.msdu_seq);
    lua_setfield(L, -2, "msduSeq");
    lua_pushinteger(L, m.msdu_src_tei);
    lua_setfield(L, -2, "srcTei");
    lua_pushinteger(L, m.msdu_dst_tei);
    lua_setfield(L, -2, "dstTei");
    lua_pushinteger(L, m.msdu_send_type);
    lua_setfield(L, -2, "sendType");
    push_mac_field_or_nil(L, m.msdu_src_mac, "srcMac");
    push_mac_field_or_nil(L, m.msdu_dst_mac, "dstMac");
    push_mac_field_or_nil(L, m.sta_mac, "staMac");
    lua_pushinteger(L, m.vlan_tag);
    lua_setfield(L, -2, "vlanTag");
    lua_pushinteger(L, m.msdu_type);
    lua_setfield(L, -2, "msduType");
    lua_pushinteger(L, m.restart_count);
    lua_setfield(L, -2, "restartCount");
    lua_pushinteger(L, m.broadcast_direction);
    lua_setfield(L, -2, "broadcastDirection");
    lua_pushinteger(L, m.route_hops_left);
    lua_setfield(L, -2, "routeHopsLeft");
    lua_pushinteger(L, m.business_id);
    lua_setfield(L, -2, "businessId");
    lua_pushinteger(L, m.app_packet_type);
    lua_setfield(L, -2, "appPacketType");
    lua_pushinteger(L, m.mme_type);
    lua_setfield(L, -2, "mmeType");
    lua_pushinteger(L, m.trans_direction_flag);
    lua_setfield(L, -2, "transDirectionFlag");
    lua_pushinteger(L, m.total_len);
    lua_setfield(L, -2, "totalLen");
    lua_pushboolean(L, m.cascade);
    lua_setfield(L, -2, "cascade");
    lua_pushinteger(L, m.cascade_break_len);
    lua_setfield(L, -2, "cascadeBreakLen");
    const QByteArray summary = m.summary.toUtf8();
    lua_pushlstring(L, summary.constData(), summary.size());
    lua_setfield(L, -2, "summary");
    push_tei_mac_pairs_lua(L, m.tei_mac_pairs);
    lua_setfield(L, -2, "teiMacPairs");
    push_tei_mac_pairs_lua(L, m.orig_srcs);
    lua_setfield(L, -2, "origSrcs");
    push_tei_mac_pairs_lua(L, m.orig_dsts);
    lua_setfield(L, -2, "origDsts");
    if (m.topo_event.kind != TopoEventKind::Other) {
        push_feed_topo_event_table(L, m.topo_event);
    } else {
        lua_pushnil(L);
    }
    lua_setfield(L, -2, "topoEvent");
    lua_newtable(L);  // topoExtraEvents
    for (int i = 0; i < m.topo_extra_events.size(); ++i) {
        push_feed_topo_event_table(L, m.topo_extra_events[i]);
        lua_seti(L, -2, i + 1);
    }
    lua_setfield(L, -2, "topoExtraEvents");
    lua_newtable(L);  // meta:关联键 epochMs/ntbTimestamp/arrivalUs
    lua_pushnumber(L, static_cast<lua_Number>(meta.epoch_ms));
    lua_setfield(L, -2, "epochMs");
    lua_pushinteger(L, meta.ntb_timestamp);
    lua_setfield(L, -2, "ntbTimestamp");
    lua_pushnumber(L, static_cast<lua_Number>(meta.arrival_us));
    lua_setfield(L, -2, "arrivalUs");
    lua_pushinteger(L, meta.net_id);
    lua_setfield(L, -2, "netId");
    lua_pushinteger(L, meta.channel);
    lua_setfield(L, -2, "channel");
    lua_pushboolean(L, meta.is_rf);
    lua_setfield(L, -2, "isRf");
    lua_pushinteger(L, meta.protocol);
    lua_setfield(L, -2, "protocol");
    lua_pushboolean(L, meta.accepted);
    lua_setfield(L, -2, "accepted");
    lua_pushinteger(L, meta.sof_kind);
    lua_setfield(L, -2, "sofKind");
    lua_setfield(L, -2, "meta");
}

// ---- Lua 绘图绑定: p 表的 C 函数,QPainter* 经 upvalue 传入 ----
namespace {
ScriptPainter* painter_upvalue(lua_State* L) {
    return static_cast<ScriptPainter*>(lua_touserdata(L, lua_upvalueindex(1)));
}
int l_set_pen(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->set_pen(QString::fromUtf8(luaL_checkstring(L, 1)),
                                    luaL_optnumber(L, 2, 1.0));
        return 0;
    });
}
int l_set_brush(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->set_brush(QString::fromUtf8(luaL_checkstring(L, 1)));
        return 0;
    });
}
int l_no_brush(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->no_brush();
        return 0;
    });
}
int l_no_pen(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->no_pen();
        return 0;
    });
}
int l_set_font(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->set_font(QString::fromUtf8(luaL_checkstring(L, 1)),
                                     static_cast<int>(luaL_checkinteger(L, 2)),
                                     lua_toboolean(L, 3));
        return 0;
    });
}
int l_clear(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->clear(QString::fromUtf8(luaL_checkstring(L, 1)));
        return 0;
    });
}
int l_draw_line(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->draw_line(luaL_checknumber(L, 1), luaL_checknumber(L, 2),
                                      luaL_checknumber(L, 3), luaL_checknumber(L, 4));
        return 0;
    });
}
int l_draw_rect(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->draw_rect(luaL_checknumber(L, 1), luaL_checknumber(L, 2),
                                      luaL_checknumber(L, 3), luaL_checknumber(L, 4));
        return 0;
    });
}
int l_fill_rect(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->fill_rect(luaL_checknumber(L, 1), luaL_checknumber(L, 2),
                                      luaL_checknumber(L, 3), luaL_checknumber(L, 4),
                                      QString::fromUtf8(luaL_checkstring(L, 5)));
        return 0;
    });
}
int l_draw_ellipse(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->draw_ellipse(luaL_checknumber(L, 1), luaL_checknumber(L, 2),
                                         luaL_checknumber(L, 3), luaL_checknumber(L, 4));
        return 0;
    });
}
int l_draw_text(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->draw_text(luaL_checknumber(L, 1), luaL_checknumber(L, 2),
                                      QString::fromUtf8(luaL_checkstring(L, 3)));
        return 0;
    });
}
int l_text_width(lua_State* L) {
    return call_guarded(L, [&] {
        lua_pushnumber(L, painter_upvalue(L)->text_width(
                              QString::fromUtf8(luaL_checkstring(L, 1))));
        return 1;
    });
}
int l_draw_point(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->draw_point(luaL_checknumber(L, 1), luaL_checknumber(L, 2));
        return 0;
    });
}
int l_draw_icon(lua_State* L) {
    return call_guarded(L, [&] {
        painter_upvalue(L)->draw_icon(QString::fromUtf8(luaL_checkstring(L, 1)),
                                      luaL_checknumber(L, 2), luaL_checknumber(L, 3),
                                      luaL_checknumber(L, 4), luaL_checknumber(L, 5));
        return 0;
    });
}
const luaL_Reg kPainterFuncs[] = {
    {"set_pen", l_set_pen}, {"set_brush", l_set_brush},
    {"no_brush", l_no_brush}, {"no_pen", l_no_pen},
    {"set_font", l_set_font}, {"clear", l_clear},
    {"draw_line", l_draw_line}, {"draw_rect", l_draw_rect},
    {"fill_rect", l_fill_rect}, {"draw_ellipse", l_draw_ellipse},
    {"draw_text", l_draw_text}, {"text_width", l_text_width},
    {"draw_point", l_draw_point},
    {"draw_icon", l_draw_icon},
    {nullptr, nullptr}
};
/// @brief 压入绘图 p 表(函数 upvalue 绑定 bridge)
void push_painter_table(lua_State* L, ScriptPainter* bridge) {
    lua_newtable(L);
    lua_pushlightuserdata(L, bridge);
    luaL_setfuncs(L, kPainterFuncs, 1);
}
} // namespace
} // namespace

namespace {
// ===== 插件 Lua 沙箱 =====
// 插件脚本来自市场/离线包,不可信:只开放 base/package/coroutine/table/string/
// math/utf8 与 os 的只读时间函数;不开放 io/debug、os.execute/exit/remove/rename/
// getenv/tmpname/setlocale、C 模块加载(package.loadlib/cpath/C searcher);
// dofile/loadfile 只能读插件目录内的文件;load/loadfile/dofile 只接受文本 chunk
// (恶意字节码可绕过 Lua VM 校验)。环境变量请用 host.getEnv。

/// 解析插件目录内的脚本路径(相对路径相对插件目录)。
/// 二态返回:Ok 或 Denied。
/// @details 拒绝原因(词法越界 / symlink 越界 / 不存在 / 悬空链接)对脚本必须
///          不可区分:旧实现先 canonicalFilePath,不存在报 NotFound、存在但越界
///          报 Outside,插件拿 "../../etc/passwd" 与不存在的路径一比,就能探出
///          沙箱外任意文件是否存在。现在:
///          1) 先做纯词法检查(cleanPath(绝对路径) 必须在插件目录下),词法越界
///             直接拒,不触碰文件系统——"../../etc/passwd" 不再有 stat/realpath
///             的时间差可测;
///          2) 词法在内的,再 canonicalFilePath 一次(单次解析,TOCTOU 性质不变)
///             校验 symlink 逃逸;不存在、悬空链接、canonical 越界都归 Denied。
///          所有调用点对 Denied 报同一条消息、同一种返回形态。
enum class SandboxPathStatus { Ok, Denied };
struct SandboxPath {
    SandboxPathStatus status = SandboxPathStatus::Denied;
    QString path;
};
/// @brief sandbox_plugin_path 调用次数(仅探针用:断言单次解析)
/// @details 探针在工作线程里跑脚本、主线程读计数,普通 int 的 ++ 与读是数据竞争
///          (UB,TSAN 会报)。同 PR 的 g_unzip_call_count 已改 atomic,这里对齐。
std::atomic<int> g_sandbox_path_resolve_count{0};
/// @brief 纯词法判断 path 是否在 dir 之下(两者都应已 cleanPath,dir 不以 '/' 结尾)
bool lexically_under(const QString& path, const QString& dir) {
    if (dir.isEmpty()) return false;
    if (dir == QLatin1String("/")) return path.startsWith(QLatin1Char('/')) && path.size() > 1;
    return path.startsWith(dir + QLatin1Char('/'));
}
SandboxPath sandbox_plugin_path(lua_State* L, const char* fname) {
    ++g_sandbox_path_resolve_count;
    const QString dir = QDir::cleanPath(QString::fromUtf8(lua_tostring(L, lua_upvalueindex(1))));
    // root 只取决于插件目录本身、与 fname 无关,解析它不泄露任何沙箱外信息
    const QString root = QFileInfo(dir).canonicalFilePath();
    const QString lexical = QDir::cleanPath(QDir(dir).absoluteFilePath(QString::fromUtf8(fname)));
    // 1) 词法检查:不碰文件系统。插件目录的写法与其 canonical 形式都认
    //    (如 /tmp 与 /private/tmp),两者都只由插件目录决定。
    if (!lexically_under(lexical, dir) && !lexically_under(lexical, root))
        return {SandboxPathStatus::Denied, QString()};
    // 2) 单次 canonical 解析:不存在 / 悬空链接 → 空串;symlink 逃逸 → 不在 root 下。
    //    两种都与词法越界同归 Denied,脚本不可区分。
    const QString real = QFileInfo(lexical).canonicalFilePath();
    if (real.isEmpty() || !lexically_under(real, root))
        return {SandboxPathStatus::Denied, QString()};
    return {SandboxPathStatus::Ok, real};
}

/// loadfile(filename [, mode [, env]]):仅插件目录内、仅文本 chunk
int l_sandbox_loadfile(lua_State* L) {
    return call_guarded(L, [&] {
        const char* fname = luaL_optstring(L, 1, nullptr);
        const bool has_env = !lua_isnone(L, 3);
        if (!fname) {
            luaL_pushfail(L);
            lua_pushliteral(L, "loadfile: stdin is not available to plugins");
            return 2;
        }
        const SandboxPath resolved = sandbox_plugin_path(L, fname);
        if (resolved.status != SandboxPathStatus::Ok) {
            luaL_pushfail(L);
            // 不存在 / 越界同一条消息(不得泄露沙箱外文件是否存在)
            lua_pushfstring(L, "loadfile: cannot open '%s' (not found or not allowed)", fname);
            return 2;
        }
        const QByteArray p = resolved.path.toUtf8();  // 与入口脚本加载同口径
        if (luaL_loadfilex(L, p.constData(), "t") != LUA_OK) {
            luaL_pushfail(L);
            lua_insert(L, -2);
            return 2;  // nil, message
        }
        if (has_env) {
            lua_pushvalue(L, 3);
            if (!lua_setupvalue(L, -2, 1)) lua_pop(L, 1);  // 设为首个 upvalue(_ENV)
        }
        return 1;
    });
}

/// dofile(filename):仅插件目录内、仅文本 chunk
int l_sandbox_dofile(lua_State* L) {
    return call_guarded(L, [&] {
        const char* fname = luaL_checkstring(L, 1);
        // L12:路径只解析一次(两次解析之间换 symlink 可越界,TOCTOU)。
        // 状态与路径串在同一内层作用域取:路径串压进 Lua 栈由 Lua 持有,
        // QString/QByteArray 在 luaL_error 之前已析构(longjmp 会跳过栈上
        // C++ 对象的析构)。
        // 不存在与越界同报一条消息(防探测沙箱外文件是否存在);状态只在内层
        // 作用域取,结构体随之析构。
        const SandboxPathStatus resolved_status = [&] {
            const SandboxPath resolved = sandbox_plugin_path(L, fname);
            if (resolved.status != SandboxPathStatus::Ok) return resolved.status;
            lua_settop(L, 1);
            const QByteArray p = resolved.path.toUtf8();
            lua_pushlstring(L, p.constData(), (size_t)p.size());
            return SandboxPathStatus::Ok;
        }();
        if (resolved_status != SandboxPathStatus::Ok)
            return luaL_error(L, "dofile: cannot open '%s' (not found or not allowed)", fname);
        // 路径串在 Lua 栈上,后续加载/调用抛错 longjmp 时栈上无待析构的
        // C++ 对象;加载完弹出,不进入返回值。
        const char* path_c = lua_tostring(L, -1);
        if (luaL_loadfilex(L, path_c, "t") != LUA_OK) return lua_error(L);
        lua_remove(L, -2);  // 弹出路径串,栈恢复为 [fname, chunk]
        lua_call(L, 0, LUA_MULTRET);
        return lua_gettop(L) - 1;
    });
}

/// load(chunk [, chunkname [, mode [, env]]]):转调原 load,mode 强制 "t"
int l_sandbox_load(lua_State* L) {
    return call_guarded(L, [&] {
        const bool has_env = lua_gettop(L) >= 4;  // 不传 env 时保持「无 env」语义
        lua_settop(L, 4);                         // chunk, chunkname, mode, env(缺省补 nil)
        lua_pushvalue(L, lua_upvalueindex(1));    // 原 load
        lua_pushvalue(L, 1);
        lua_pushvalue(L, 2);
        lua_pushliteral(L, "t");
        if (has_env) lua_pushvalue(L, 4);
        lua_call(L, has_env ? 4 : 3, LUA_MULTRET);
        return lua_gettop(L) - 4;
    });
}

/// setmetatable 的沙箱包装:拒绝带 __gc 的元表
/// @details __gc 会在 GC 时回调任意 Lua 函数,而 GC 可能发生在宿主正在
///          拆状态/切线程的时刻;沙箱里没有理由需要它,直接拒。
int l_sandbox_setmetatable(lua_State* L) {
    return call_guarded(L, [&] {
        if (lua_gettop(L) >= 2 && lua_istable(L, 2)) {
            lua_getfield(L, 2, "__gc");
            const bool has_gc = !lua_isnil(L, -1);
            lua_pop(L, 1);
            if (has_gc)
                return luaL_error(L, "sandbox: metatable with __gc is not allowed");
        }
        lua_pushvalue(L, lua_upvalueindex(1));   // 原 setmetatable
        lua_insert(L, 1);
        lua_call(L, lua_gettop(L) - 1, LUA_MULTRET);
        return lua_gettop(L);
    });
}

/// require 的 Lua 文件搜索器:按 package.path 查找,但只加载插件目录内的文本 chunk
int l_sandbox_lua_searcher(lua_State* L) {
    return call_guarded(L, [&] {
        const char* name = luaL_checkstring(L, 1);
        lua_settop(L, 1);
        // 自己按 package.path 找文件,不再调 package.searchpath:
        // searchpath 是 package 库的公开函数,沙箱里已置 nil(见 open_sandboxed_libs),
        // 这里若还依赖它,要么被 nil 打断,要么就得把它留着给插件脚本用。
        lua_getglobal(L, LUA_LOADLIBNAME);   // 2
        lua_getfield(L, 2, "path");          // 3
        const char* path_tmpl = lua_tostring(L, 3);
        QString mod = QString::fromUtf8(name);
        mod.replace(QLatin1Char('.'), QLatin1Char('/'));
        QString found;
        if (path_tmpl) {
            const QStringList tmpls =
                QString::fromUtf8(path_tmpl).split(QLatin1Char(';'));
            for (const QString& t : tmpls) {
                if (t.isEmpty()) continue;
                QString cand = t;
                cand.replace(QStringLiteral("?"), mod);
                const QByteArray cand_u8 = cand.toUtf8();
                const SandboxPath sp = sandbox_plugin_path(L, cand_u8.constData());
                if (sp.status == SandboxPathStatus::Ok) { found = sp.path; break; }
            }
        }
        lua_pop(L, 2);   // 弹掉 path 与 package 表,栈回到 [name]
        if (found.isEmpty()) {
            lua_pushfstring(L, "\n\tno file for module '%s' in package.path", name);
            return 1;
        }
        const QByteArray found_u8 = found.toUtf8();
        lua_pushlstring(L, found_u8.constData(), (size_t)found_u8.size());  // 2: 路径串
        const char* fname = lua_tostring(L, 2);
        // 路径已在上面经 sandbox_plugin_path 解析并校验过一次(TOCTOU 窗口内不再重解析)。
        const char* path_c = lua_tostring(L, -1);
        if (luaL_loadfilex(L, path_c, "t") != LUA_OK)
            return luaL_error(L, "error loading module '%s' from file '%s':\n\t%s",
                              name, fname, lua_tostring(L, -1));
        lua_remove(L, -2);  // 弹出路径串,栈恢复为 [.., chunk]
        lua_pushstring(L, fname);  // 第二返回值:文件名(传给模块)
        return 2;
    });
}

/// 打开受限标准库并装好沙箱(替代 luaL_openlibs)
void open_sandboxed_libs(lua_State* L, const QString& plugin_dir) {
    static const luaL_Reg kLibs[] = {
        {LUA_GNAME, luaopen_base},          {LUA_LOADLIBNAME, luaopen_package},
        {LUA_COLIBNAME, luaopen_coroutine}, {LUA_TABLIBNAME, luaopen_table},
        {LUA_STRLIBNAME, luaopen_string},   {LUA_MATHLIBNAME, luaopen_math},
        {LUA_UTF8LIBNAME, luaopen_utf8},    {LUA_OSLIBNAME, luaopen_os},
        {nullptr, nullptr}};
    for (const luaL_Reg* lib = kLibs; lib->func; ++lib) {
        luaL_requiref(L, lib->name, lib->func, 1);
        lua_pop(L, 1);
    }
    // os:只保留 clock/date/difftime/time
    lua_getglobal(L, LUA_OSLIBNAME);
    for (const char* k : {"execute", "exit", "getenv", "remove", "rename",
                          "setlocale", "tmpname"}) {
        lua_pushnil(L);
        lua_setfield(L, -2, k);
    }
    lua_pop(L, 1);

    const QByteArray dir = QDir(plugin_dir).absolutePath().toUtf8();
    // package:require 只搜插件目录内的 Lua 文件;禁止 C 模块
    lua_getglobal(L, LUA_LOADLIBNAME);
    lua_pushfstring(L, "%s/?.lua;%s/?/init.lua", dir.constData(), dir.constData());
    lua_setfield(L, -2, "path");
    lua_pushliteral(L, "");
    lua_setfield(L, -2, "cpath");
    lua_pushnil(L);
    lua_setfield(L, -2, "loadlib");
    // searchpath 是 package 库的公开函数:留着它,插件脚本就能拿它探任意路径
    // (它只做文件存在性检查,不经过 sandbox_plugin_path 的越界判定)。
    // 沙箱自己的 searcher 已改为直接读 package.path,不再依赖它。
    lua_pushnil(L);
    lua_setfield(L, -2, "searchpath");
    lua_getfield(L, -1, "searchers");  // {preload, Lua, C, Croot} → preload + 受限 Lua 搜索器
    if (lua_istable(L, -1)) {
        for (lua_Integer i = luaL_len(L, -1); i > 2; --i) {
            lua_pushnil(L);
            lua_seti(L, -2, i);
        }
        lua_pushstring(L, dir.constData());
        lua_pushcclosure(L, l_sandbox_lua_searcher, 1);
        lua_seti(L, -2, 2);
    }
    lua_pop(L, 2);

    // base:dofile/loadfile 限插件目录;load 只收文本
    lua_pushstring(L, dir.constData());
    lua_pushcclosure(L, l_sandbox_loadfile, 1);
    lua_setglobal(L, "loadfile");
    lua_pushstring(L, dir.constData());
    lua_pushcclosure(L, l_sandbox_dofile, 1);
    lua_setglobal(L, "dofile");
    lua_getglobal(L, "load");
    lua_pushcclosure(L, l_sandbox_load, 1);
    lua_setglobal(L, "load");
    // base:setmetatable 拒绝带 __gc 的元表(GC 回调可能落在宿主拆状态/切线程的时刻)
    lua_getglobal(L, "setmetatable");
    lua_pushcclosure(L, l_sandbox_setmetatable, 1);
    lua_setglobal(L, "setmetatable");
}
}  // namespace

LuaBackend::LuaBackend() = default;

LuaBackend::~LuaBackend() {
    shutdown();
}

int LuaBackend::sandbox_path_resolve_count() { return g_sandbox_path_resolve_count.load(); }

void LuaBackend::reset_sandbox_path_resolve_count() { g_sandbox_path_resolve_count.store(0); }

bool LuaBackend::initialize(const PluginManifest& m, QString* err) {
    // api_version 是插件要求的最低宿主 api:宿主 >= 声明值即加载
    if (m.api_version > plugin_ipc::kApiVersion) {
        *err = QStringLiteral("api_version too new: plugin requires >= %1, host api %2")
                   .arg(m.api_version).arg(plugin_ipc::kApiVersion);
        return false;
    }
    m_lua = luaL_newstate();
    if (!m_lua) {
        *err = QStringLiteral("luaL_newstate failed");
        return false;
    }
    m_budget.reset(new LuaBudget);
    m_budget->limit = lua_instr_budget();
    m_budget->main = m_lua;
    *static_cast<LuaBudget**>(lua_getextraspace(m_lua)) = m_budget.get();
    lua_sethook(m_lua, budget_hook, LUA_MASKCOUNT, kLuaHookStep);
    lua_atpanic(m_lua, lua_panic_handler);   // 未受保护的错误不再 abort() 宿主
    bool ok = false;
    if (!run_protected([&] { ok = initialize_impl(m, err); }, err)) return false;
    return ok;
}

bool LuaBackend::initialize_impl(const PluginManifest& m, QString* err) {
    m_plugin_dir = m.dir_path;
    open_sandboxed_libs(m_lua, m_plugin_dir);   // 受限标准库(不再 luaL_openlibs)

    // 加载时再做一次包含检查(防 manifest 校验后入口被替换为越界符号链接)
    const QString lua_path = plugin_contained_entry_path(m.dir_path, m.runtime, m.entry);
    if (lua_path.isEmpty()) {
        *err = QStringLiteral("entry outside plugin dir: %1").arg(m.entry);
        return false;
    }
    const QByteArray path_utf8 = lua_path.toUtf8();
    if (luaL_loadfilex(m_lua, path_utf8.constData(), "t") != LUA_OK) {  // 只收文本(拒字节码)
        *err = QStringLiteral("load %1: %2").arg(m.entry, pop_lua_error(m_lua));
        return false;
    }
    if (guarded_pcall(m_lua, 0, 0) != LUA_OK) {
        *err = QStringLiteral("run %1: %2").arg(m.entry, pop_lua_error(m_lua));
        return false;
    }

    // get_info()
    raw_getglobal(m_lua, "get_info");
    if (!lua_isfunction(m_lua, -1)) {
        *err = QStringLiteral("missing function get_info()");
        lua_pop(m_lua, 1);
        return false;
    }
    if (guarded_pcall(m_lua, 0, 1) != LUA_OK) {
        *err = QStringLiteral("get_info: %1").arg(pop_lua_error(m_lua));
        return false;
    }
    if (!lua_istable(m_lua, -1)) {
        *err = QStringLiteral("get_info() must return a table");
        lua_pop(m_lua, 1);
        return false;
    }
    m_protocol_id = table_str("protocolId");
    m_display_name = table_str("displayName");
    lua_pop(m_lua, 1);
    if (m_protocol_id.isEmpty()) {
        *err = QStringLiteral("get_info() missing protocolId");
        return false;
    }
    if (m_protocol_id != m.protocol_id) {
        *err = QStringLiteral("protocolId mismatch: manifest=%1 script=%2")
                   .arg(m.protocol_id, m_protocol_id);
        return false;
    }

    raw_getglobal(m_lua, "parse");
    if (!lua_isfunction(m_lua, -1)) {
        *err = QStringLiteral("missing function parse(frame)");
        lua_pop(m_lua, 1);
        return false;
    }
    lua_pop(m_lua, 1);  // 每次 parse 重新取(脚本可能热替换)

    // 图形函数(可选,manifest graphics=true 时必需)
    raw_getglobal(m_lua, "render");
    m_has_graphics = lua_isfunction(m_lua, -1);
    lua_pop(m_lua, 1);
    if (m.graphics && !m_has_graphics) {
        *err = QStringLiteral("manifest graphics=true but missing function render(p,w,h)");
        return false;
    }

    // 全局 request_redraw():脚本主动请求重绘
    LuaBackend* self = this;
    lua_pushlightuserdata(m_lua, self);
    lua_pushcclosure(m_lua, [](lua_State* L) -> int {
        return call_guarded(L, [&] {
            auto* backend = static_cast<LuaBackend*>(lua_touserdata(L, lua_upvalueindex(1)));
            if (backend->m_redraw_cb) backend->m_redraw_cb();
            return 0;
        });
    }, 1);
    raw_setglobal(m_lua, "request_redraw");

    // host 界面控制表:host.jumpToFrame(frameIndex)
    // + 插件设置 host.getSetting(key, default)
    // + 公共环境变量 host.getEnv(name)
    lua_newtable(m_lua);
    lua_pushlightuserdata(m_lua, self);
    lua_pushcclosure(m_lua, [](lua_State* L) -> int {
        return call_guarded(L, [&] {
            auto* backend = static_cast<LuaBackend*>(lua_touserdata(L, lua_upvalueindex(1)));
            const qint64 idx = static_cast<qint64>(lua_tonumber(L, 1));
            if (backend->m_host_jump_cb) backend->m_host_jump_cb(idx);
            return 0;
        });
    }, 1);
    lua_setfield(m_lua, -2, "jumpToFrame");
    // host.sendPluginMessage(toName, topic, text):插件间通讯
    lua_pushlightuserdata(m_lua, self);
    lua_pushcclosure(m_lua, [](lua_State* L) -> int {
        return call_guarded(L, [&] {
            auto* backend = static_cast<LuaBackend*>(lua_touserdata(L, lua_upvalueindex(1)));
            const char* to = lua_tostring(L, 1);
            const char* topic = lua_tostring(L, 2);
            // payload 带长度读:Lua 字符串可含 NUL/任意字节,tostring +
            // QByteArray(const char*) 会在首个 NUL 截断。to/topic 是
            // 名字/主题文本,仍按 UTF-8 QString。
            size_t text_len = 0;
            const char* text = lua_tolstring(L, 3, &text_len);
            // 先按总线 payload 上限拒绝再 cast:超 2 GiB 时 int(text_len)
            // 截断/变负,QByteArray 构造未定义;超限本就会被主进程丢弃,
            // 在此告警丢弃与总线语义一致。
            if (text && text_len > size_t(plugin_ipc::kMaxPluginMessagePayloadBytes)) {
                qWarning() << "LuaBackend: sendPluginMessage payload"
                           << qulonglong(text_len)
                           << "bytes exceeds bus cap, dropped";
                return 0;
            }
            if (backend->m_bus_send_cb && to && topic && text)
                backend->m_bus_send_cb(QString::fromUtf8(to),
                                       QString::fromUtf8(topic),
                                       QByteArray(text, int(text_len)));
            return 0;
        });
    }, 1);
    lua_setfield(m_lua, -2, "sendPluginMessage");
    lua_pushlightuserdata(m_lua, self);
    lua_pushcclosure(m_lua, [](lua_State* L) -> int {
        return call_guarded(L, [&] {
            auto* backend = static_cast<LuaBackend*>(lua_touserdata(L, lua_upvalueindex(1)));
            const QString key =
                QString::fromUtf8(lua_tostring(L, 1));
            QVariant def;
            if (!lua_isnoneornil(L, 2)) {
                if (lua_isboolean(L, 2))
                    def = QVariant(bool(lua_toboolean(L, 2)));
                else if (lua_isnumber(L, 2))
                    def = QVariant(lua_tonumber(L, 2));
                else
                    def = QVariant(QString::fromUtf8(lua_tostring(L, 2)));
            }
            const QVariant v =
                plugin_setting_value(backend->m_plugin_dir, key, def);
            push_qvariant(L, v.isValid() ? v : def);
            return 1;
        });
    }, 1);
    lua_setfield(m_lua, -2, "getSetting");
    lua_pushlightuserdata(m_lua, self);
    lua_pushcclosure(m_lua, [](lua_State* L) -> int {
        return call_guarded(L, [&] {
            auto* backend = static_cast<LuaBackend*>(lua_touserdata(L, lua_upvalueindex(1)));
            const QString name =
                QString::fromUtf8(lua_tostring(L, 1));
            lua_pushstring(
                L, plugin_env_value(name, backend->m_plugin_dir,
                                    backend->m_ui_english).toUtf8().constData());
            return 1;
        });
    }, 1);
    lua_setfield(m_lua, -2, "getEnv");
    raw_setglobal(m_lua, "host");
    return true;
}

void LuaBackend::shutdown() {
    if (m_lua) {
        lua_close(m_lua);
        m_lua = nullptr;
    }
    m_budget.reset();
    m_has_graphics = false;
}

QString LuaBackend::protocol_id() const {
    return m_protocol_id;
}

bool LuaBackend::has_graphics() const {
    return m_has_graphics;
}

QSize LuaBackend::graphics_preferred_size() const {
    return QSize(400, 300);
}

QImage LuaBackend::render_graphics_impl(int w, int h, QString* err) {
    if (!m_has_graphics) {
        *err = QStringLiteral("no graphics");
        return QImage();
    }
    if (w <= 0 || h <= 0 || w > 4096 || h > 4096) {
        *err = QStringLiteral("bad size");
        return QImage();
    }
    // 先做 Lua 侧查找,再构造需析构的 C++ 对象(QImage/QPainter):查找之后能抛错的只剩
    // 内存不足,且 body 在 run_protected 的 pcall 内,不会再越过这些对象 longjmp 到 panic
    raw_getglobal(m_lua, "render");
    if (!lua_isfunction(m_lua, -1)) {
        *err = QStringLiteral("render() not found");
        lua_pop(m_lua, 1);
        return QImage();
    }
    QImage img(w, h, QImage::Format_ARGB32);
    img.fill(Qt::white);
    QPainter painter(&img);
    painter.setRenderHint(QPainter::Antialiasing);
    ScriptPainter bridge(&painter);
    push_painter_table(m_lua, &bridge);
    lua_pushinteger(m_lua, w);
    lua_pushinteger(m_lua, h);
    if (guarded_pcall(m_lua, 3, 0) != LUA_OK) {
        *err = QStringLiteral("render: %1").arg(pop_lua_error(m_lua));
        return QImage();
    }
    painter.end();
    return img;
}

bool LuaBackend::handle_graphics_event_impl(const GraphicsEvent& e, QString* err) {
    if (!m_has_graphics) return false;
    raw_getglobal(m_lua, "on_event");
    if (!lua_isfunction(m_lua, -1)) {
        lua_pop(m_lua, 1);
        return false;
    }
    lua_pushinteger(m_lua, static_cast<int>(e.type));
    lua_pushinteger(m_lua, e.x);
    lua_pushinteger(m_lua, e.y);
    lua_pushinteger(m_lua, e.button);
    lua_pushinteger(m_lua, e.modifiers);
    lua_pushinteger(m_lua, e.delta_y);
    lua_pushinteger(m_lua, e.width);
    lua_pushinteger(m_lua, e.height);
    if (guarded_pcall(m_lua, 8, 1) != LUA_OK) {
        *err = QStringLiteral("on_event: %1").arg(pop_lua_error(m_lua));
        return false;
    }
    const bool redraw = lua_toboolean(m_lua, -1);
    lua_pop(m_lua, 1);
    return redraw;
}

QString LuaBackend::table_str(const char* key, const QString& d) {
    QString r = d;
    if (raw_getfield(m_lua, -1, key) == LUA_TSTRING)
        r = QString::fromUtf8(lua_tostring(m_lua, -1));
    lua_pop(m_lua, 1);
    return r;
}

quint64 LuaBackend::table_uint(const char* key, quint64 d) {
    quint64 r = d;
    raw_getfield(m_lua, -1, key);
    if (lua_isinteger(m_lua, -1))
        r = static_cast<quint64>(lua_tointeger(m_lua, -1));
    else if (lua_isnumber(m_lua, -1))
        r = static_cast<quint64>(lua_tonumber(m_lua, -1));
    lua_pop(m_lua, 1);
    return r;
}

bool LuaBackend::convert_fields(QVector<MsduFieldNode>* out, QString* err, int depth) {
    if (!lua_istable(m_lua, -1)) {
        *err = QStringLiteral("fields must be a table");
        return false;
    }
    // 每层压 2 个槽(field 表 + 子字段);深嵌套超出保证的栈空间即越界写。
    // lua_checkstack 失败只返回 0(不抛错);深度上限与主程序解码一致
    if (depth >= kMaxLuaFieldDepth || !lua_checkstack(m_lua, 4)) {
        *err = QStringLiteral("fields nested too deep (max %1 levels)").arg(kMaxLuaFieldDepth);
        return false;
    }
    const lua_Integer n = static_cast<lua_Integer>(lua_rawlen(m_lua, -1));
    for (lua_Integer i = 1; i <= n; ++i) {
        lua_rawgeti(m_lua, -1, i);  // field 表
        if (!lua_istable(m_lua, -1)) {
            *err = QStringLiteral("field #%1 must be a table").arg(i);
            lua_pop(m_lua, 1);
            return false;
        }
        MsduFieldNode node;
        node.name = table_str("name");
        node.value = table_str("value");
        // relStart/relLen 可选
        raw_getfield(m_lua, -1, "relStart");
        node.rel_start = lua_isinteger(m_lua, -1)
            ? static_cast<int>(lua_tointeger(m_lua, -1)) : -1;
        lua_pop(m_lua, 1);
        raw_getfield(m_lua, -1, "relLen");
        node.rel_len = lua_isinteger(m_lua, -1)
            ? static_cast<int>(lua_tointeger(m_lua, -1)) : 0;
        lua_pop(m_lua, 1);
        raw_getfield(m_lua, -1, "severity");
        node.severity = lua_isinteger(m_lua, -1)
            ? static_cast<quint8>(lua_tointeger(m_lua, -1)) : 0;
        lua_pop(m_lua, 1);
        // children 可选(递归)
        if (raw_getfield(m_lua, -1, "children") == LUA_TTABLE) {
            if (!convert_fields(&node.children, err, depth + 1)) {
                lua_pop(m_lua, 2);  // children + field
                return false;
            }
        }
        lua_pop(m_lua, 1);  // children 或 nil
        lua_pop(m_lua, 1);  // field 表
        out->append(node);
    }
    return true;
}

ParseResult LuaBackend::parse_impl(const BplcFrame& frame, MsduState& msdu,
                              const ParseFilter& filter, QString* err) {
    ParseResult r;
    r.meta = frame.meta;
    r.raw_wire = frame.raw_wire;
    r.arrival_us = frame.arrival_us;
    r.payload_for_log = frame.data;

    raw_getglobal(m_lua, "parse");
    if (!lua_isfunction(m_lua, -1)) {
        *err = QStringLiteral("parse() not found");
        lua_pop(m_lua, 1);
        r.accept = false; r.reject_reason = *err;
        return r;
    }
    // frame 表(旧字段形状不变;js/lua 统一阶段新增 proto 契约全量
    // 字段:meta/mpdu 全字段/msduState/filter/displayContext)
    lua_newtable(m_lua);
    push_byte_table(m_lua, frame.data);
    lua_setfield(m_lua, -2, "data");
    push_byte_table(m_lua, frame.raw_wire);
    lua_setfield(m_lua, -2, "rawWire");
    lua_pushnumber(m_lua, static_cast<lua_Number>(frame.arrival_us));
    lua_setfield(m_lua, -2, "arrivalUs");
    {
        namespace pb = bplc::plugin::ipc;
        pb::PhysicalMeta meta;
        plugin_proto::to_proto(frame.meta, &meta);
        script_proto::push_lua(m_lua, meta);
        lua_setfield(m_lua, -2, "meta");
        pb::MpduInfo mpdu;
        plugin_proto::to_proto(frame.mpdu, &mpdu);
        script_proto::push_lua(m_lua, mpdu);
        lua_pushboolean(m_lua, true);  // 旧形状 mpdu.ok 保留
        lua_setfield(m_lua, -2, "ok");
        lua_setfield(m_lua, -2, "mpdu");
        pb::MsduState state;
        plugin_proto::to_proto(msdu, &state);
        script_proto::push_lua(m_lua, state);
        lua_setfield(m_lua, -2, "msduState");
        pb::ParseFilter flt;
        plugin_proto::to_proto(filter, &flt);
        script_proto::push_lua(m_lua, flt);
        lua_setfield(m_lua, -2, "filter");
        pb::DisplayContext ctx;
        plugin_proto::to_proto(m_display, &ctx);
        script_proto::push_lua(m_lua, ctx);
        lua_setfield(m_lua, -2, "displayContext");
    }
    // 主程序解码信息(单入口):帧序号/时间戳/本帧拓扑事件(无事件=nil)
    lua_pushnumber(m_lua, static_cast<lua_Number>(frame.decoded_index));
    lua_setfield(m_lua, -2, "index");
    lua_pushnumber(m_lua, static_cast<lua_Number>(frame.decoded_epoch_ms));
    lua_setfield(m_lua, -2, "epochMs");
    if (frame.topo_event.kind != TopoEventKind::Other) {
        push_topo_event_table(m_lua, frame.topo_event);
    } else {
        lua_pushnil(m_lua);
    }
    lua_setfield(m_lua, -2, "topoEvent");
    // 标量透传:主程序解析真值(接受状态/MSDU 摘要)
    lua_pushboolean(m_lua, frame.accepted);
    lua_setfield(m_lua, -2, "accepted");
    lua_pushstring(m_lua, frame.error_reason.toUtf8().constData());
    lua_setfield(m_lua, -2, "rejectReason");
    lua_pushboolean(m_lua, frame.msdu_present);
    lua_setfield(m_lua, -2, "msduPresent");
    lua_pushstring(m_lua, frame.msdu_summary.toUtf8().constData());
    lua_setfield(m_lua, -2, "msduSummary");

    if (guarded_pcall(m_lua, 1, 1) != LUA_OK) {
        *err = QStringLiteral("parse: %1").arg(pop_lua_error(m_lua));
        r.accept = false; r.reject_reason = *err;
        return r;
    }
    if (!lua_istable(m_lua, -1)) {
        *err = QStringLiteral("parse() must return a table");
        lua_pop(m_lua, 1);
        r.accept = false; r.reject_reason = *err;
        return r;
    }
    const int result_idx = lua_absindex(m_lua, -1);
    auto reject = [&](const QString& reason) {
        lua_pop(m_lua, 1);  // result 表
        r.accept = false;
        r.reject_reason = reason;
        return r;
    };

    raw_getfield(m_lua, result_idx, "accept");
    r.accept = lua_toboolean(m_lua, -1);
    lua_pop(m_lua, 1);
    if (!r.accept) {
        const QString reason = table_str("rejectReason",
                                         QStringLiteral("rejected by plugin"));
        return reject(reason);
    }

    // mpdu 可选(proto 全字段可填,旧四字段形状不变)
    if (raw_getfield(m_lua, result_idx, "mpdu") == LUA_TTABLE) {
        namespace pb = bplc::plugin::ipc;
        pb::MpduInfo proto_mpdu;
        plugin_proto::to_proto(r.mpdu, &proto_mpdu);
        const bool ok = script_proto::from_lua(m_lua, -1, &proto_mpdu, err);
        lua_pop(m_lua, 1);
        if (!ok) return reject(*err);
        plugin_proto::from_proto(proto_mpdu, &r.mpdu);
    } else {
        lua_pop(m_lua, 1);
        if (!frame.data.isEmpty()) r.mpdu.frame_type = 1;
    }

    // MSDU:旧 summary/fields 形状 + 新 msdu 表(proto MsduInfo 全字段,
    // 含 topoEvent/topoExtraEvents/学习对)。先以 C++ 默认预填 proto
    // (哨兵值),脚本未填字段保留哨兵不读 0。
    r.msdu.present = true;
    r.msdu.summary = table_str("summary");
    const int msdu_t = raw_getfield(m_lua, result_idx, "msdu");
    const bool has_msdu = (msdu_t == LUA_TTABLE);
    lua_pop(m_lua, 1);
    const int topo_t = raw_getfield(m_lua, result_idx, "topoEvent");
    const bool has_topo = (topo_t == LUA_TTABLE);
    lua_pop(m_lua, 1);
    if (has_msdu || has_topo) {
        namespace pb = bplc::plugin::ipc;
        pb::MsduInfo proto_msdu;
        if (!plugin_proto::to_proto(r.msdu, &proto_msdu))
            return reject(QStringLiteral("msdu defaults encode failed"));
        if (has_msdu) {
            raw_getfield(m_lua, result_idx, "msdu");
            const bool ok =
                script_proto::from_lua(m_lua, -1, &proto_msdu, err);
            lua_pop(m_lua, 1);
            if (!ok) return reject(*err);
        }
        if (has_topo) {
            raw_getfield(m_lua, result_idx, "topoEvent");
            const bool ok = script_proto::from_lua(
                m_lua, -1, proto_msdu.mutable_topo_event(), err);
            lua_pop(m_lua, 1);
            if (!ok) return reject(*err);
        }
        MsduInfo decoded;
        if (!plugin_proto::from_proto(proto_msdu, &decoded))
            return reject(
                QStringLiteral("msdu result exceeds field-tree budget"));
        const QString summary = r.msdu.summary;
        r.msdu = decoded;
        if (!summary.isEmpty()) r.msdu.summary = summary;
        r.msdu.present = true;
    }
    if (raw_getfield(m_lua, result_idx, "fields") == LUA_TTABLE) {
        if (!convert_fields(&r.msdu.tree, err)) {
            lua_pop(m_lua, 1);  // fields
            r.msdu.tree.clear();
            return reject(*err);
        }
    }
    lua_pop(m_lua, 1);  // fields 或 nil
    // 跨帧重组状态回传(可选)
    if (raw_getfield(m_lua, result_idx, "msduState") == LUA_TTABLE) {
        namespace pb = bplc::plugin::ipc;
        pb::MsduState proto_state;
        plugin_proto::to_proto(msdu, &proto_state);
        const bool ok =
            script_proto::from_lua(m_lua, -1, &proto_state, err);
        lua_pop(m_lua, 1);
        if (!ok) return reject(*err);
        plugin_proto::from_proto(proto_state, &msdu);
    } else {
        lua_pop(m_lua, 1);
    }
    lua_pop(m_lua, 1);  // result 表
    return r;
}

QString LuaBackend::call_text_function_impl(const char* name, QString* err) {
    raw_getglobal(m_lua, name);
    if (!lua_isfunction(m_lua, -1)) {
        lua_pop(m_lua, 1);
        *err = QStringLiteral("function %1 not found").arg(QLatin1String(name));
        return QString();
    }
    if (guarded_pcall(m_lua, 0, 1) != LUA_OK) {
        *err = QStringLiteral("%1: %2")
                   .arg(QLatin1String(name), pop_lua_error(m_lua));
        return QString();
    }
    QString s;
    if (lua_isstring(m_lua, -1))
        s = QString::fromUtf8(lua_tostring(m_lua, -1));
    else
        *err = QStringLiteral("%1 must return a string").arg(QLatin1String(name));
    lua_pop(m_lua, 1);
    return s;
}

void LuaBackend::notify_frame_selected_impl(qint64 frameIndex, bool force_history) {
    raw_getglobal(m_lua, "on_frame_selected");
    if (!lua_isfunction(m_lua, -1)) {
        lua_pop(m_lua, 1);
        return;  // 脚本不关心帧选中:静默忽略
    }
    lua_pushinteger(m_lua, static_cast<lua_Integer>(frameIndex));
    lua_pushboolean(m_lua, force_history);
    if (guarded_pcall(m_lua, 2, 0) != LUA_OK) {
        qWarning() << "LuaBackend::notify_frame_selected:"
                   << pop_lua_error(m_lua);
    }
}

// ---- 受保护入口:body 整体在 lua_pcall 内执行(L12) ----
bool LuaBackend::run_protected(const std::function<void()>& body, QString* err) {
    if (!m_lua) {
        if (err) *err = QStringLiteral("Lua plugin is not initialized");
        return false;
    }
    const int top = lua_gettop(m_lua);
    if (!lua_checkstack(m_lua, 2)) {   // 不抛错
        if (err) *err = QStringLiteral("Lua stack exhausted");
        return false;
    }
    // 轻量 C 函数 + 轻量用户数据:压栈不分配内存,pcall 之外不会抛错
    lua_pushcfunction(m_lua, protected_entry);
    lua_pushlightuserdata(m_lua, const_cast<std::function<void()>*>(&body));
    const int rc = lua_pcall(m_lua, 1, 0, 0);
    if (rc == LUA_OK) {
        // N2 兜底:protected_entry 接住的 C++ 异常(已越过内层 pcall,状态不可信):
        // 关停后端、不再复用该 Lua 状态,报出错误
        if (m_budget && !m_budget->fatal_cpp_error.isEmpty()) {
            const QString msg = m_budget->fatal_cpp_error;
            m_budget->fatal_cpp_error.clear();
            shutdown();
            qWarning() << "LuaBackend: C++ exception escaped protected entry:" << msg;
            if (err)
                *err = QStringLiteral("C++ exception escaped plugin host call (%1); backend shut down")
                           .arg(msg);
            return false;
        }
        lua_settop(m_lua, top);
        return true;
    }
    // body 中未被内层 pcall 接住的错误(实际只剩内存不足):状态由 pcall 复原,插件仍可用
    const QString msg = pop_lua_error(m_lua);
    lua_settop(m_lua, top);
    qWarning() << "LuaBackend: unprotected Lua error caught by entry pcall:" << msg;
    if (err) *err = QStringLiteral("Lua error: %1").arg(msg);
    return false;
}

ParseResult LuaBackend::parse(const BplcFrame& frame, MsduState& msdu,
                              const ParseFilter& filter, QString* err) {
    ParseResult r;
    if (!run_protected([&] { r = parse_impl(frame, msdu, filter, err); }, err)) {
        r = ParseResult();
        r.meta = frame.meta;
        r.raw_wire = frame.raw_wire;
        r.arrival_us = frame.arrival_us;
        r.payload_for_log = frame.data;
        r.accept = false;
        r.reject_reason = err ? *err : QStringLiteral("Lua error");
    }
    return r;
}

QImage LuaBackend::render_graphics(int w, int h, QString* err) {
    QImage img;
    if (!run_protected([&] { img = render_graphics_impl(w, h, err); }, err)) return QImage();
    return img;
}

bool LuaBackend::handle_graphics_event(const GraphicsEvent& e, QString* err) {
    bool redraw = false;
    if (!run_protected([&] { redraw = handle_graphics_event_impl(e, err); }, err)) return false;
    return redraw;
}

QString LuaBackend::call_text_function(const char* name, QString* err) {
    QString s;
    if (!run_protected([&] { s = call_text_function_impl(name, err); }, err)) return QString();
    return s;
}

void LuaBackend::notify_frame_selected(qint64 frameIndex, bool force_history) {
    QString err;
    if (!run_protected([&] { notify_frame_selected_impl(frameIndex, force_history); }, &err))
        qWarning() << "LuaBackend::notify_frame_selected:" << err;
}

void LuaBackend::on_msdu_info_impl(const MsduInfo& msdu,
                                   const plugin_ipc::MsduFeedMeta& meta) {
    raw_getglobal(m_lua, "on_msdu_info");
    if (!lua_isfunction(m_lua, -1)) {
        lua_pop(m_lua, 1);
        return;  // 脚本不订阅 feed:静默忽略
    }
    push_msdu_info_table(m_lua, msdu, meta);
    if (guarded_pcall(m_lua, 1, 0) != LUA_OK) {
        qWarning() << "LuaBackend::on_msdu_info:"
                   << pop_lua_error(m_lua);
    }
}

void LuaBackend::on_msdu_info(const MsduInfo& msdu,
                              const plugin_ipc::MsduFeedMeta& meta) {
    QString err;
    if (!run_protected([&] { on_msdu_info_impl(msdu, meta); }, &err))
        qWarning() << "LuaBackend::on_msdu_info:" << err;
}

void LuaBackend::on_parser_activated_impl(bool active) {
    raw_getglobal(m_lua, "on_parser_activated");
    if (!lua_isfunction(m_lua, -1)) {
        lua_pop(m_lua, 1);
        return;  // 脚本不关心激活:静默忽略
    }
    lua_pushboolean(m_lua, active);
    if (guarded_pcall(m_lua, 1, 0) != LUA_OK) {
        qWarning() << "LuaBackend::on_parser_activated:"
                   << pop_lua_error(m_lua);
    }
}

void LuaBackend::on_parser_activated(bool active) {
    QString err;
    if (!run_protected([&] { on_parser_activated_impl(active); }, &err))
        qWarning() << "LuaBackend::on_parser_activated:" << err;
}

void LuaBackend::on_dissect_reset_impl() {
    raw_getglobal(m_lua, "on_dissect_reset");
    if (!lua_isfunction(m_lua, -1)) {
        lua_pop(m_lua, 1);
        return;  // 脚本不关心重置:静默忽略
    }
    if (guarded_pcall(m_lua, 0, 0) != LUA_OK) {
        qWarning() << "LuaBackend::on_dissect_reset:"
                   << pop_lua_error(m_lua);
    }
}

void LuaBackend::on_dissect_reset() {
    QString err;
    if (!run_protected([&] { on_dissect_reset_impl(); }, &err))
        qWarning() << "LuaBackend::on_dissect_reset:" << err;
}

void LuaBackend::on_plugin_message_impl(const QString& from,
                                        const QString& topic,
                                        const QByteArray& payload) {
    raw_getglobal(m_lua, "on_plugin_message");
    if (!lua_isfunction(m_lua, -1)) {
        lua_pop(m_lua, 1);
        return;  // 脚本未定义回调:静默忽略
    }
    lua_pushstring(m_lua, from.toUtf8().constData());
    lua_pushstring(m_lua, topic.toUtf8().constData());
    // payload 按字节原样投递:Lua 字符串是字节串,pushlstring 带长度,
    // 含 NUL/非 UTF-8 字节不截断不替换(经 QString::fromUtf8 会坏)。
    lua_pushlstring(m_lua, payload.constData(), size_t(payload.size()));
    if (guarded_pcall(m_lua, 3, 0) != LUA_OK) {
        qWarning() << "LuaBackend::on_plugin_message:"
                   << pop_lua_error(m_lua);
    }
}

void LuaBackend::on_plugin_message(const QString& from, const QString& topic,
                                   const QByteArray& payload) {
    QString err;
    if (!run_protected(
            [&] { on_plugin_message_impl(from, topic, payload); }, &err))
        qWarning() << "LuaBackend::on_plugin_message:" << err;
}
