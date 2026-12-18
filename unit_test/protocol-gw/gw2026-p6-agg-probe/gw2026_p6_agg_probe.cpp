// GW_2026 P6 聚合 MAC 帧拆分探针(V6 §6.4.6): 造帧见 gw2026_craft_p6.py(复用
// gw2026-learn-probe 的 gw2026_craft 框架)。断言:
//  1. 首子帧正常显示(摘要含聚合标记) + 后续子帧成组 "Aggregate MAC Frame[0]" 且起点正确;
//  2. 每个子帧独立学习: topo_event=首子帧事件, topo_extra_events=后续子帧事件;
//  3. 子帧 body 学习对均合并(tei_mac_pairs 含两子帧的 sta TEI)。
#include <cstdio>
#include <cstring>
#include <QCoreApplication>
#include <QByteArray>
#include <QString>
#include "bplcframe.h"
#include "iprotocolparser.h"
#include "gw_protocol/gw_2026/gw_2026_parser.h"
#include "i18n.h"

static int fails = 0;
static void check(const char* name, bool ok) {
    std::printf("%s %s: %s\n", ok ? "PASS" : "FAIL", name, ok ? "" : "(see above)");
    if (!ok) ++fails;
}

static bool tree_has_name(const QVector<MsduFieldNode>& nodes, const char* name) {
    for (const auto& n : nodes) {
        if (n.name == QLatin1String(name)) return true;
        if (tree_has_name(n.children, name)) return true;
    }
    return false;
}

static const MsduFieldNode* tree_find_name(const QVector<MsduFieldNode>& nodes, const char* name) {
    for (const auto& n : nodes) {
        if (n.name == QLatin1String(name)) return &n;
        if (const auto* f = tree_find_name(n.children, name)) return f;
    }
    return nullptr;
}

#include "review_cases.h"

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    if (argc < 2) { std::fprintf(stderr, "usage: %s <gw2026_p6_agg.bin>\n", argv[0]); return 2; }
    FILE* in = std::fopen(argv[1], "rb");
    if (!in) { std::fprintf(stderr, "cannot open %s\n", argv[1]); return 2; }

    unsigned char lb[4];
    if (std::fread(lb, 1, 4, in) != 4) return 2;
    const uint32_t len = (uint32_t)lb[0] | ((uint32_t)lb[1] << 8)
                       | ((uint32_t)lb[2] << 16) | ((uint32_t)lb[3] << 24);
    QByteArray body((int)len, 0);
    if (len > 0 && std::fread(body.data(), 1, len, in) != len) return 2;
    std::fclose(in);

    BplcFrame fr;
    fr.meta.from_raw = true;
    fr.data = body;   // [isRF 1B][MPDU]
    fr.meta.is_rf = (len > 0 && body[0] != 0);
    trl::set_enabled(false);  // 中文界面:同类型聚合摘要应压缩为 ×N(子帧摘要同口径双语)
    GW_2026_Parser parser;
    MsduState msdu_state;
    ParseFilter filt;
    ParseResult r = parser.parse(fr, msdu_state, filt);

    std::printf("accept=%d summary=%s\n", (int)r.accept, qPrintable(r.msdu.summary));
    std::printf("topo_event=%d extra=%d pairs=%d\n",
                (int)r.msdu.topo_event.kind,
                (int)r.msdu.topo_extra_events.size(),
                (int)r.msdu.tei_mac_pairs.size());

    // 1. 帧接受 + 首子帧显示 + 聚合组挂树
    check("P6 frame accepted", r.accept);
    check("P6 summary is aggregate (聚合帧)", r.msdu.summary.contains(QStringLiteral("聚合帧")));
    check("P6 summary counts 2 frames", r.msdu.summary.contains(QStringLiteral("2 帧")));
    check("P6 zh same-type aggregate compressed with x2",
          r.msdu.summary.contains(QStringLiteral("×2"))
              && !r.msdu.summary.contains(QStringLiteral("Association")));
    check("P6 tree has Aggregate MAC Frame[0]",
          tree_has_name(r.msdu.tree, "Aggregate MAC Frame[0]"));
    // 后续子帧成组显示,且组起点=首子帧总长(旧实现只显示首帧,后续子帧整段丢失)
    const MsduFieldNode* sub_grp = tree_find_name(r.msdu.tree, "Aggregate MAC Frame[0]");
    check("P6 second subframe group starts after first subframe",
          sub_grp && sub_grp->rel_start == r.msdu.total_len && sub_grp->rel_len > 0);
    // 2. 每个子帧独立学习: 首子帧事件 + 后续子帧事件(topo_extra_events)
    check("P6 topo_event = AssocCnf (first subframe)",
          r.msdu.topo_event.kind == TopoEventKind::AssocCnf);
    check("P6 topo_extra_events has 1 (second subframe)",
          r.msdu.topo_extra_events.size() == 1);
    check("P6 extra event kind = AssocCnf",
          r.msdu.topo_extra_events.size() == 1
              && r.msdu.topo_extra_events[0].kind == TopoEventKind::AssocCnf);
    // 3. 子帧学习对合并: 两子帧的站点 TEI 27/28 都学到
    bool has27 = false, has28 = false;
    for (const auto& p : r.msdu.tei_mac_pairs) {
        if (p.tei == 27) has27 = true;
        if (p.tei == 28) has28 = true;
    }
    check("P6 learned sub1 sta TEI 27", has27);
    check("P6 learned sub2 sta TEI 28", has28);

    review_cases();

    std::printf("RESULT: %s\n", fails == 0 ? "ALL PASS" : "FAILURES");
    return fails == 0 ? 0 : 1;
}
