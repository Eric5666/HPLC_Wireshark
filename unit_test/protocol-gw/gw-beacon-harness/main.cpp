// 国网信标分介质验证:解析器断言 + 字段树渲染
#include <QApplication>
#include <QTreeWidget>
#include <cstdio>
#include "bplcframe.h"
#include "gw_2022_parser.h"
#include "gw_2026_beacon_parser.h"
#include "gw_2022_tree.h"
#include "gw_2022_pb_table.h"
#include "common/fieldtools.h"
#include "crc.h"

static void fix_fch_crc(quint8* p) {
    p[13] = p[14] = p[15] = 0;
    quint32 c = crc24_lsb(p, 16);
    p[13] = (quint8)(c & 0xFF); p[14] = (quint8)((c >> 8) & 0xFF); p[15] = (quint8)((c >> 16) & 0xFF);
}
static QTreeWidgetItem* find_item(QTreeWidgetItem* it, const QString& name) {
    // 位域节点名带宽度后缀(如 "RxStatus [4b]"),按名称前缀匹配
    const QString t = it->text(0);
    if (t == name || t.startsWith(name + QLatin1Char(' '))) return it;
    for (int i = 0; i < it->childCount(); ++i)
        if (auto* r = find_item(it->child(i), name)) return r;
    return nullptr;
}
static void dump(QTreeWidgetItem* it, int depth) {
    std::printf("%*s%s | %s\n", depth * 2, "", qPrintable(it->text(0)), qPrintable(it->text(1)));
    for (int i = 0; i < it->childCount(); ++i) dump(it->child(i), depth + 1);
}


static const MsduFieldNode* find_node(const QVector<MsduFieldNode>& nodes, const QString& name) {
    for (const auto& n : nodes) {
        if (n.name == name) return &n;
        if (auto* r = find_node(n.children, name)) return r;
    }
    return nullptr;
}

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    int fails = 0;
    GW_2022_Parser parser;
    // --- RF 信标(表27):MCS=5、PB 大小码=3 ---
    ParseResult rf;
    {
        QByteArray mpdu(16 + 120, 0);
        quint8* p = reinterpret_cast<quint8*>(mpdu.data());
        p[0] = 0x00;                                   // BEACON
        set_bits(p, 8, 0, 12, 1);                      // 源 TEI
        set_bits(p, 9, 4, 4, 5);                       // MCS=5
        p[10] = 0xF3;                                  // PB 大小码=3,保留高4=F
        p[11] = 0xAB;                                  // 保留
        p[12] = 0x19;                                  // 保留低4=9,版本=1
        fix_fch_crc(p);
        BplcFrame in; in.meta.from_raw = true;
        in.data = QByteArray(1, (char)1) + mpdu;
        MsduState st; ParseFilter f;
        rf = parser.parse(in, st, f);
        bool ok = rf.accept && rf.mpdu.mcs == 5 && rf.mpdu.pb_num_field == 3
                  && rf.mpdu.pb_size == 136 && rf.mpdu.symbol_num == 0 && rf.mpdu.beacon_line == 0;
        std::printf("[RF BEACON parser] accept=%d mcs=%d code=%d pbsize=%d sym=%d line=%d => %s\n",
                    rf.accept, rf.mpdu.mcs, rf.mpdu.pb_num_field, rf.mpdu.pb_size,
                    rf.mpdu.symbol_num, rf.mpdu.beacon_line, ok ? "PASS" : "FAIL");
        if (!ok) ++fails;
    }
    // --- 选择确认帧分介质(HDC1.0 4-2 表23 载波 / 表34 无线),同一组 FCH 字节分别按两种介质解析 ---
    // 字节4=0xA1:接收结果=1,高 4 位载波为接收状态、无线为保留;字节8=0x5B:载波为
    // 接收物理块个数(3b)+保留(5b)、无线整字节保留;字节9=0x3C:载波为信噪比、无线为信号强度
    {
        QByteArray mpdu(16, 0);
        quint8* p = reinterpret_cast<quint8*>(mpdu.data());
        p[0] = 0x02;                                   // 定界符类型 2 = 选择确认
        p[4] = 0xA1;
        set_bits(p, 5, 0, 12, 0x123);                  // 源 TEI
        set_bits(p, 6, 4, 12, 0x456);                  // 目的 TEI
        p[8] = 0x5B; p[9] = 0x3C; p[10] = 0x07; p[11] = 0x22;
        p[12] = 0x00;                                  // 扩展帧类型 0,版本 0
        fix_fch_crc(p);
        GW_2022_TreeBuilder ack_builder;
        auto ack_tree_val = [&](const ParseResult& r, const char* name, bool& found) {
            PacketEntry e;
            e.meta = r.meta; e.mpdu = r.mpdu; e.raw_bytes = mpdu;
            QTreeWidget tw; auto* root = new QTreeWidgetItem(&tw);
            ack_builder.build(root, e);
            auto* ack = find_item(root, QStringLiteral("ACK"));
            auto* it = ack ? find_item(ack, QString::fromUtf8(name)) : nullptr;
            found = (it != nullptr);
            return it ? it->text(1) : QString();
        };
        for (int media = 0; media < 2; ++media) {
            const bool is_rf = (media == 1);
            BplcFrame in; in.meta.from_raw = true;
            in.data = QByteArray(1, (char)(is_rf ? 1 : 0)) + mpdu;
            MsduState st; ParseFilter f;
            ParseResult r = parser.parse(in, st, f);
            bool has_status = false, has_pbnum = false, has_sig = false, has_chq = false;
            ack_tree_val(r, "RxStatus", has_status);
            ack_tree_val(r, "RxPBNum", has_pbnum);
            const QString sig = ack_tree_val(r, "Signal Strength", has_sig);
            ack_tree_val(r, "ChannelQuality", has_chq);
            bool ok = r.accept && r.mpdu.frame_type == 2 && r.mpdu.ack_rx_res == 1
                      && r.mpdu.src_tei == 0x123 && r.mpdu.dst_tei == 0x456
                      && r.mpdu.ack_channel_quality == 0x3C && r.mpdu.ack_sta_load == 7;
            if (is_rf)
                ok = ok && r.mpdu.ack_rx_status == 0 && r.mpdu.ack_rx_pb_num == 0
                        && r.mpdu.ack_rsv0 == 0x5B
                        && !has_status && !has_pbnum && !has_chq
                        && has_sig && sig == QStringLiteral("60");
            else
                ok = ok && r.mpdu.ack_rx_status == 0xA && r.mpdu.ack_rx_pb_num == 3
                        && r.mpdu.ack_rsv0 == 0x0B
                        && has_status && has_pbnum && has_chq && !has_sig;
            std::printf("[%s SACK] accept=%d res=%d status=0x%x pbnum=%d rsv0=0x%x chq=%d "
                        "tree(RxStatus=%d RxPBNum=%d ChQ=%d Sig=%d) => %s\n",
                        is_rf ? "RF" : "PLC", r.accept, r.mpdu.ack_rx_res, r.mpdu.ack_rx_status,
                        r.mpdu.ack_rx_pb_num, r.mpdu.ack_rsv0, r.mpdu.ack_channel_quality,
                        has_status, has_pbnum, has_chq, has_sig, ok ? "PASS" : "FAIL");
            if (!ok) ++fails;
        }
    }
    // --- 载波信标(表17):TMI=3、符号数=300、相线=2 ---
    ParseResult plc;
    {
        QByteArray mpdu(16 + 120, 0);
        quint8* p = reinterpret_cast<quint8*>(mpdu.data());
        p[0] = 0x00;
        set_bits(p, 8, 0, 12, 1);
        set_bits(p, 9, 4, 4, 3);                       // TMI=3
        set_bits(p, 10, 0, 9, 300);                    // 符号数
        set_bits(p, 11, 1, 2, 2);                      // 相线
        p[11] |= 0xF8;                                 // 保留区置垃圾
        p[12] = 0x15;                                  // 保留低4=5,版本=1
        fix_fch_crc(p);
        BplcFrame in; in.meta.from_raw = true;
        in.data = QByteArray(1, (char)0) + mpdu;
        MsduState st; ParseFilter f;
        plc = parser.parse(in, st, f);
        bool ok = plc.accept && plc.mpdu.pb_size == gw_2022_pb_size(3)
                  && plc.mpdu.symbol_num == 300 && plc.mpdu.beacon_line == 2;
        std::printf("[PLC BEACON parser] accept=%d pbsize=%d sym=%d line=%d => %s\n",
                    plc.accept, plc.mpdu.pb_size, plc.mpdu.symbol_num, plc.mpdu.beacon_line,
                    ok ? "PASS" : "FAIL");
        if (!ok) ++fails;
    }
    // --- RF 精简中央信标实抓(HDC1.0 4-2 表27/表29/表56):MCS=1、PB 大小码=1(40B)、类型=2、NetSN=95 ---
    // 旧代码把 (9,4,4) 的 MCS=1 当 TMI 查载波表得 520,长度门拦住致载荷全跳过;
    // 新代码按 (10,0,4) 查无线表得 40,载荷应解析出固定头/管理条目/CRC32 成功。
    ParseResult rf_lite;
    QByteArray rf_lite_mpdu;
    {
        static const quint8 kMpdu[] = {
            0x00, 0x21, 0x3b, 0x87, 0x46, 0x6a, 0xd1, 0x4e, 0x01, 0x10, 0x01, 0x00,
            0x00, 0xc6, 0x00, 0x10, 0xd2, 0x5f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12,
            0xca, 0x3a, 0x05, 0x00, 0x01, 0x05, 0x13, 0x01, 0x00, 0x00, 0x04, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x12, 0x00, 0x34, 0xf7, 0xed, 0x4e, 0x85, 0x07,
            0x00, 0xb7, 0x42, 0xcd, 0xe4, 0xa7, 0xbb, 0x36
        };
        rf_lite_mpdu = QByteArray(reinterpret_cast<const char*>(kMpdu), int(sizeof(kMpdu)));
        BplcFrame in; in.meta.from_raw = true;
        in.data = QByteArray(1, (char)1) + rf_lite_mpdu;
        MsduState st; ParseFilter f;
        rf_lite = parser.parse(in, st, f);
        bool ok = rf_lite.accept && rf_lite.beacon.present
                  && rf_lite.mpdu.beacon_type == 2 && rf_lite.mpdu.beacon_netsn == 95
                  && rf_lite.mpdu.beacon_cco_mac == 0x120000000000ULL
                  && rf_lite.mpdu.beacon_period_cnt == 342730
                  && rf_lite.mpdu.beacon_item_num == 1
                  && rf_lite.beacon.tei_mac_pairs.size() == 1
                  && rf_lite.beacon.tei_mac_pairs[0].tei == 1
                  && rf_lite.beacon.tei_mac_pairs[0].mac == 0x120000000000ULL;
        std::printf("[RF LITE BEACON load] accept=%d present=%d type=%d netsn=%d period=%u items=%d pairs=%d => %s\n",
                    rf_lite.accept, (int)rf_lite.beacon.present, rf_lite.mpdu.beacon_type,
                    rf_lite.mpdu.beacon_netsn, rf_lite.mpdu.beacon_period_cnt,
                    rf_lite.mpdu.beacon_item_num, (int)rf_lite.beacon.tei_mac_pairs.size(),
                    ok ? "PASS" : "FAIL");
        if (!ok) ++fails;
    }

    // --- 未识别信标条目 Payload 联动高亮:条目头改厂家自定义 0x80,内容区须带字节范围 ---
    {
        QByteArray mpdu = rf_lite_mpdu;
        mpdu[29] = (char)0x80;   // gb[13] 条目头(原 0x05 精简站点信息)
        BplcFrame in; in.meta.from_raw = true;
        in.data = QByteArray(1, (char)1) + mpdu;
        MsduState st; ParseFilter f;
        ParseResult r = parser.parse(in, st, f);
        const MsduFieldNode* pay = find_node(r.beacon.tree, QStringLiteral("Payload"));
        bool ok = r.accept && pay && pay->rel_start == 15 && pay->rel_len == 17;
        std::printf("[GW2022 UNKNOWN ITEM payload range] accept=%d found=%d start=%d len=%d => %s\n",
                    r.accept, pay != nullptr, pay ? pay->rel_start : -1,
                    pay ? pay->rel_len : 0, ok ? "PASS" : "FAIL");
        if (!ok) ++fails;
    }
    // --- GW2026 未识别信标条目 Payload 联动高亮(HDC2.0 标准信标,厂家自定义 0x80) ---
    {
        QByteArray mpdu(16 + 136, 0);
        quint8* p = reinterpret_cast<quint8*>(mpdu.data());
        p[0] = 0x00;                                   // BEACON
        set_bits(p, 9, 4, 4, 2);                       // 分集拷贝模式=2 -> PB 136B
        p[12] = 0x10;                                  // 版本=1(HDC2.0)
        fix_fch_crc(p);
        quint8* gb = p + 16;
        gb[0] = 0x02;                                  // 中央信标,非精简
        gb[16] = 1;                                    // ItemNum(标准固定头 16B)
        gb[17] = 0x80;                           // 未识别/厂家自定义条目头
        gb[18] = 7;                                    // len_raw = 内容 5B + 2
        gb[19] = 0x11; gb[20] = 0x22; gb[21] = 0x33; gb[22] = 0x44; gb[23] = 0x55;
        const quint32 crc32 = crc32_le(gb, 133);
        for (int i = 0; i < 4; ++i) gb[129 + i] = quint8((crc32 >> (8 * i)) & 0xFF);
        const quint32 pb_crc = crc24_lsb(gb, 136);
        for (int i = 0; i < 3; ++i) gb[133 + i] = quint8((pb_crc >> (8 * i)) & 0xFF);
        const MsduInfo beacon = GW_2026_BeaconParser::parse_beacon(mpdu, false);
        const MsduFieldNode* pay = find_node(beacon.tree, QStringLiteral("Payload"));
        bool ok = beacon.present && pay && pay->rel_start == 19 && pay->rel_len == 5
                  && pay->value == QStringLiteral("11 22 33 44 55");
        std::printf("[GW2026 UNKNOWN ITEM payload range] present=%d found=%d start=%d len=%d => %s\n",
                    beacon.present, pay != nullptr, pay ? pay->rel_start : -1,
                    pay ? pay->rel_len : 0, ok ? "PASS" : "FAIL");
        if (!ok) ++fails;
    }
    // --- 树渲染 ---
    GW_2022_TreeBuilder builder;
    auto render = [&](const ParseResult& r, const QByteArray& raw, const char* tag) {
        PacketEntry e;
        e.meta = r.meta; e.mpdu = r.mpdu; e.beacon = r.beacon; e.raw_bytes = raw;
        QTreeWidget tw; auto* root = new QTreeWidgetItem(&tw);
        builder.build(root, e);
        std::printf("=== %s ===\n", tag); dump(root, 0);
    };
    {
        QByteArray raw(16, 0);
        quint8* p = reinterpret_cast<quint8*>(raw.data());
        set_bits(p, 9, 4, 4, 5); p[10] = 0xF3; p[11] = 0xAB; p[12] = 0x19;
        render(rf, raw, "RF BEACON tree");
    }
    {
        QByteArray raw(16, 0);
        quint8* p = reinterpret_cast<quint8*>(raw.data());
        set_bits(p, 9, 4, 4, 3); set_bits(p, 10, 0, 9, 300); set_bits(p, 11, 1, 2, 2);
        p[11] |= 0xF8; p[12] = 0x15;
        render(plc, raw, "PLC BEACON tree");
    }
    render(rf_lite, rf_lite_mpdu, "RF LITE BEACON tree");
    std::printf("RESULT: %s\n", fails == 0 ? "PASS" : "FAIL");
    return fails;
}
