/// @file script_proto_probe.cpp
/// @brief js/lua 统一阶段探针:脚本 proto 桥
/// @details 覆盖:frame 全量字段(meta/mpdu 全字段/msduState/filter/
///          displayContext)进脚本;parse 返回 msduState 跨帧重组回传、
///          msdu 标量/学习对、topoEvent 回 TOPO(TopoState 在网数)、
///          fields severity;字段树深度上限 64 触发拒绝不崩且后端
///          可继续用;旧形状脚本(只 summary/fields)行为不变;
///          on_msdu_info 桥形状(proto 全字段 msduSrcTei/msduSrcMac
///          数字/meta.sofKind/tree 空)+ 旧 feed 别名(srcTei/srcMac
///          字符串/staMac null/kind 字符串/routes child/topoEvent
///          null)同对象共存。
///          JS 与 Lua 各一遍。
#include <QFile>
#include <QGuiApplication>
#include <QTemporaryDir>
#include <cstdio>

#include "js_backend.h"
#include "plugin_ipc.h"
#include "lua_backend.h"
#include "plugin_manifest.h"
#include "topo_state.h"

namespace {
int g_pass = 0;
int g_fail = 0;
void check(bool ok, const QString& name, const QString& detail = {}) {
    if (ok) ++g_pass; else ++g_fail;
    printf("  [%s] %s%s%s\n", ok ? "PASS" : "FAIL", qPrintable(name),
           detail.isEmpty() ? "" : " - ", qPrintable(detail));
    fflush(stdout);
}

const char* kJs = R"JS(
var feedSeen = "";
function on_msdu_info(m) {
  feedSeen += [m.msduSrcTei, m.srcTei, m.srcMac, typeof m.msduSrcMac,
    m.staMac === null ? "null" : m.staMac, m.teiMacPairs[0].mac,
    m.topoEvent ? m.topoEvent.kind : "null",
    m.topoEvent ? m.topoEvent.routes[0].child + "/" +
                  m.topoEvent.routes[0].tei + "/" + m.topoEvent.ccoMac : "-",
    m.meta.sofKind, m.tree.length].join("|") + ";";
}
function get_info() { return {protocolId: "SCRIPTPROTO", displayName: "sp"}; }
function parse(frame) {
  if (frame.data[0] === 0xDD) {  // 深嵌套 fields:应被深度上限拒绝
    var node = {name: "leaf", value: "v"};
    for (var i = 0; i < 100; i++) node = {name: "n" + i, value: "", children: [node]};
    return {accept: true, summary: "deep", fields: [node]};
  }
  var st = frame.msduState;
  var seen = [frame.meta.channel, frame.mpdu.sofKind, frame.filter.allowSof,
              frame.displayContext.rowIndex, st.receivedCount,
              st.buffer.length, st.reasmProto].join("|");
  st.buffer.push(0xAB);
  st.receivedCount += 1;
  st.expectedLen = 4;
  st.complete = st.receivedCount >= 2;
  return {
    accept: true,
    summary: "seen:" + seen + " feed:" + feedSeen,
    mpdu: {frameType: 1, srcTei: 5, dstTei: 1, netId: 0xCDA1D5},
    msdu: {present: true, simpleHead: true, srcTei: 5, dstTei: 1,
           mmeType: 0x0011,
           teiMacPairs: [{tei: 5, mac: "11:22:33:44:55:66"}]},
    topoEvent: {kind: "assocCnf", nid: 0xCDA1D5,
                ccoMac: "aa:bb:cc:dd:ee:ff",
                nodes: [{tei: 5, mac: "11:22:33:44:55:66"}],
                routes: [{child: 5, parent: 1}]},
    fields: [{name: "F", value: "v", relStart: 0, relLen: 1, severity: 2}],
    msduState: st
  };
}
)JS";

const char* kLua = R"LUA(
feedSeen = ""
function on_msdu_info(m)
  local topo = "null"
  local route = "-"
  if m.topoEvent then
    topo = m.topoEvent.kind
    route = m.topoEvent.routes[1].child .. "/" ..
            m.topoEvent.routes[1].tei .. "/" .. m.topoEvent.ccoMac
  end
  feedSeen = feedSeen .. table.concat({
    m.msduSrcTei, m.srcTei, m.srcMac, type(m.msduSrcMac),
    m.staMac or "null", m.teiMacPairs[1].mac, topo, route,
    m.meta.sofKind, #m.tree}, "|") .. ";"
end
function get_info() return {protocolId = "SCRIPTPROTO", displayName = "sp"} end
function parse(frame)
  if frame.data[1] == 0xDD then
    local node = {name = "leaf", value = "v"}
    for i = 1, 100 do node = {name = "n" .. i, value = "", children = {node}} end
    return {accept = true, summary = "deep", fields = {node}}
  end
  local st = frame.msduState
  local seen = table.concat({frame.meta.channel, frame.mpdu.sofKind,
    tostring(frame.filter.allowSof), frame.displayContext.rowIndex,
    st.receivedCount, #st.buffer, st.reasmProto}, "|")
  st.buffer[#st.buffer + 1] = 0xAB
  st.receivedCount = st.receivedCount + 1
  st.expectedLen = 4
  st.complete = st.receivedCount >= 2
  return {
    accept = true,
    summary = "seen:" .. seen .. " feed:" .. feedSeen,
    mpdu = {frameType = 1, srcTei = 5, dstTei = 1, netId = 0xCDA1D5},
    msdu = {present = true, simpleHead = true, srcTei = 5, dstTei = 1,
            mmeType = 0x0011,
            teiMacPairs = {{tei = 5, mac = "11:22:33:44:55:66"}}},
    topoEvent = {kind = "assocCnf", nid = 0xCDA1D5,
                 ccoMac = "aa:bb:cc:dd:ee:ff",
                 nodes = {{tei = 5, mac = "11:22:33:44:55:66"}},
                 routes = {{child = 5, parent = 1}}},
    fields = {{name = "F", value = "v", relStart = 0, relLen = 1, severity = 2}},
    msduState = st
  }
end
)LUA";

const char* kJsLegacy = R"JS(
function get_info() { return {protocolId: "SCRIPTPROTO", displayName: "sp"}; }
function parse(frame) {
  return {accept: true, summary: "legacy",
          fields: [{name: "A", value: "1", children: [{name: "B", value: "2"}]}]};
}
)JS";

bool write_plugin(const QString& dir, const QString& runtime,
                  const QString& entry, const QString& code) {
    QFile mj(dir + "/plugin.json");
    if (!mj.open(QIODevice::WriteOnly)) return false;
    mj.write(QStringLiteral(
        "{\"name\":\"sp\",\"version\":\"1.0.0\",\"runtime\":\"%1\","
        "\"entry\":\"%2\",\"api_version\":1,\"protocol_id\":\"SCRIPTPROTO\"}")
        .arg(runtime, entry).toUtf8());
    mj.close();
    QFile sf(dir + "/" + entry);
    if (!sf.open(QIODevice::WriteOnly)) return false;
    sf.write(code.toUtf8());
    sf.close();
    return true;
}

void run_case(const QString& runtime, const QString& entry,
              const QString& code) {
    QTemporaryDir tmp;
    check(tmp.isValid() && write_plugin(tmp.path(), runtime, entry, code),
          runtime + " write plugin");
    QString err;
    PluginManifest m = read_plugin_manifest(tmp.path());
    IPluginBackend* backend = nullptr;
    if (runtime == QStringLiteral("js")) backend = new JsBackend();
    else backend = new LuaBackend();
    const bool init = backend->initialize(m, &err);
    check(init, runtime + " initialize", err);
    if (!init) { delete backend; return; }

    DisplayContext ctx;
    ctx.row_index = 7;
    ctx.now_ms = 1700000000000LL;
    backend->set_display_context(ctx);

    BplcFrame frame;
    frame.data = QByteArray::fromHex("0102");
    frame.meta.channel = 3;
    frame.mpdu.sof_kind = MpduInfo::SofKind::NwUlOfdmaData;
    MsduState state;
    state.buffer = QByteArray::fromHex("AA");
    state.received_count = 1;
    state.reasm_proto = 1;
    ParseFilter filter;
    filter.allow_sof = true;

    // on_msdu_info 桥形状 + 旧别名:带 topo 一帧、无 topo 一帧
    {
        MsduInfo feed;
        feed.present = true;
        feed.msdu_src_tei = 5;
        feed.msdu_src_mac = 0x665544332211ULL;  // "11:22:33:44:55:66"
        feed.sta_mac = 0;                       // 旧别名 staMac = null/nil
        feed.tei_mac_pairs.append({5, 0x665544332211ULL});
        feed.topo_event.kind = TopoEventKind::AssocCnf;
        feed.topo_event.cco_mac = 0xFFEEDDCCBBAAULL;
        feed.topo_event.routes.append({5, 1});
        plugin_ipc::MsduFeedMeta meta;
        meta.sof_kind = 6;
        backend->on_msdu_info(feed, meta);
        feed.topo_event = TopoEvent{};  // kind=Other → topoEvent null/nil
        backend->on_msdu_info(feed, meta);
    }

    ParseResult r = backend->parse(frame, state, filter, &err);
    check(err.isEmpty() && r.accept, runtime + " parse1", err);
    check(r.msdu.summary.contains(QStringLiteral("3|5|true|7|1|1|1")),
          runtime + " frame full fields in", r.msdu.summary);
    check(r.msdu.summary.contains(QStringLiteral(
              "feed:5|5|11:22:33:44:55:66|number|null|"
              "11:22:33:44:55:66|assocCnf|5/5/aa:bb:cc:dd:ee:ff|6|0;"
              "5|5|11:22:33:44:55:66|number|null|"
              "11:22:33:44:55:66|null|-|6|0;")),
          runtime + " on_msdu_info bridge shape + legacy aliases",
          r.msdu.summary);
    check(state.received_count == 2 && state.buffer.size() == 2
              && quint8(state.buffer[1]) == 0xAB && state.complete
              && state.expected_len == 4 && state.reasm_proto == 1,
          runtime + " msduState round-trip");
    check(r.msdu.tei_mac_pairs.size() == 1
              && r.msdu.tei_mac_pairs[0].tei == 5
              && r.msdu.tei_mac_pairs[0].mac != 0
              && r.msdu.mme_type == 0x0011 && r.msdu.simple_head,
          runtime + " msdu scalars + learning pair");
    check(r.msdu.topo_event.kind == TopoEventKind::AssocCnf
              && r.msdu.topo_event.nodes.size() == 1
              && r.msdu.topo_event.routes.size() == 1
              && r.msdu.topo_event.routes[0].second == 1
              && r.msdu.topo_event.cco_mac != 0,
          runtime + " topoEvent returned");
    check(r.msdu.topo_event.proxy_tei == kTeiInvalid
              && r.msdu.topo_event.restart_count == -1,
          runtime + " topo sentinels preserved");
    check(r.msdu.tree.size() == 1 && r.msdu.tree[0].severity == 2,
          runtime + " fields severity");

    // topo 事件进 TOPO:关联确认后 STA-5 在网
    TopoState topo;
    TopoEvent evt = r.msdu.topo_event;
    evt.nid = r.mpdu.net_id;
    topo.apply(evt);
    check(topo.online_counts().online == 1,
          runtime + " topo online count",
          QStringLiteral("online=%1").arg(topo.online_counts().online));

    // 第二帧:状态续传
    err.clear();
    ParseResult r2 = backend->parse(frame, state, filter, &err);
    check(err.isEmpty() && r2.accept
              && r2.msdu.summary.contains(QStringLiteral("|2|2|1")),
          runtime + " parse2 state continued", r2.msdu.summary);

    // 深嵌套 fields:拒绝不崩,后端可继续用
    BplcFrame deep;
    deep.data = QByteArray(1, char(0xDD));
    err.clear();
    ParseResult rd = backend->parse(deep, state, filter, &err);
    check(!rd.accept && err.contains(QStringLiteral("too deep")),
          runtime + " deep fields rejected", err);
    err.clear();
    ParseResult r3 = backend->parse(frame, state, filter, &err);
    check(err.isEmpty() && r3.accept, runtime + " backend usable after deep",
          err);
    delete backend;
}

void run_legacy() {
    QTemporaryDir tmp;
    check(tmp.isValid()
              && write_plugin(tmp.path(), QStringLiteral("js"),
                              QStringLiteral("legacy.js"),
                              QString::fromUtf8(kJsLegacy)),
          "legacy write plugin");
    QString err;
    PluginManifest m = read_plugin_manifest(tmp.path());
    JsBackend backend;
    check(backend.initialize(m, &err), "legacy initialize", err);
    BplcFrame frame;
    frame.data = QByteArray::fromHex("0102");
    MsduState state;
    ParseFilter filter;
    ParseResult r = backend.parse(frame, state, filter, &err);
    check(err.isEmpty() && r.accept
              && r.msdu.summary == QStringLiteral("legacy")
              && r.msdu.tree.size() == 1
              && r.msdu.tree[0].children.size() == 1
              && r.msdu.topo_event.kind == TopoEventKind::Other,
          "legacy script unchanged", err);
}

} // namespace

int main(int argc, char* argv[]) {
    QGuiApplication app(argc, argv);
    run_case(QStringLiteral("js"), QStringLiteral("sp.js"),
             QString::fromUtf8(kJs));
    run_case(QStringLiteral("lua"), QStringLiteral("sp.lua"),
             QString::fromUtf8(kLua));
    run_legacy();
    printf("RESULT: %s (%d failures)\n",
           g_fail == 0 ? "ALL PASS" : "FAILURES", g_fail);
    return g_fail == 0 ? 0 : 1;
}
