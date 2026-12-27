// nw2026-version-fallback-probe
// NW_2026 会话的 BPLC 版本回退(用户需求 2026-12-21):
//   FCH 标准版本号=1(BPLC)的帧中,信标条目(BPLC-2 表142 / SPLC-4 表59)与管理消息
//   (BPLC-2 表158 / SPLC-4 表77)在 BPLC 为保留值、SPLC 已定义时,按 SPLC 解析;SPLC 向下兼容 BPLC,
//   不标警告(用户 2026-12-22)。整棵字段树均不得出现 severity=2。
//   无线 version=1 SOF 承载 SPLC 扩展 MMe 现与载波同样留在 NW_2026 本地解析(原仅载波);
//   仅标准版本号 == 1 回退,版本 0/3-15(保留)不回退;无线 BPLC SOF byte12 bit0-3 按 BPLC-2 表131
//   保留解读,不当 SNID 高位并入 net_id(SPLC-4 表45 才有)。
// 全部为合成帧(真实 FCCS / PB CRC24 / BPCS / MAC 帧 CRC32)。
// 命中子树中英各一遍与 golden.txt / golden_en.txt 逐行比对(--write-golden 重生成)。
#include <cstdio>
#include <cstring>
#include <functional>
#include <QCoreApplication>
#include <QByteArray>
#include <QFile>
#include <QString>
#include <QStringList>
#include <QTextStream>
#include "bplcframe.h"
#include "fieldtools.h"
#include "crc.h"
#include "i18n.h"
#include "nw_2026_parser.h"
#include "nw_2021_parser.h"
#include "nw_2026_msdu_parser.h"
#include "nw_2026_tree.h"
#include <QTreeWidgetItem>

static int g_fails = 0;
static int g_total = 0;
static void check(const char* name, bool ok) {
    ++g_total;
    std::printf("  %-72s %s\n", name, ok ? "PASS" : "FAIL");
    if (!ok) ++g_fails;
}
static void put_crc24(QByteArray& b, int off, quint32 c) {
    b[off] = char(c & 0xFF); b[off + 1] = char((c >> 8) & 0xFF); b[off + 2] = char((c >> 16) & 0xFF);
}
static void put_u32le(QByteArray& b, int off, quint32 v) {
    for (int i = 0; i < 4; ++i) b[off + i] = char((v >> (8 * i)) & 0xFF);
}
static void seal_fch(QByteArray& mpdu) {
    put_crc24(mpdu, 13, crc24_lsb(reinterpret_cast<const quint8*>(mpdu.constData()), 16));
}

// ---- 载波信标:TMI=2(FCH byte10 bit4-7)→ PB 136B;固定头 6B(SPLC-4 表51),ItemNum@gb[6] ----
struct Item { quint8 head; QByteArray data; };
static QByteArray nw_beacon(int version, const QVector<Item>& items) {
    const int pbsize = 136;
    QByteArray mpdu(16 + pbsize, '\0');
    mpdu[0] = 0x00;                       // 定界符类型 0 = 信标
    mpdu[9] = 0x01;                       // 源 TEI=1(9,0,12)
    mpdu[10] = 0x20;                      // TMI=2
    mpdu[12] = char(version << 4);        // 标准版本号
    seal_fch(mpdu);
    QByteArray gb(pbsize - 3, '\0');
    int pos = 6;
    gb[pos++] = char(items.size());
    for (const Item& it : items) {
        gb[pos++] = char(it.head);
        if (it.head == 0x02 || it.head == 0x10) {   // 时隙分配/代理角色:长度 2B,总长 = 头1 + 长度2 + 内容
            const int len = 3 + it.data.size();
            gb[pos++] = char(len & 0xFF); gb[pos++] = char(len >> 8);
        } else {
            gb[pos++] = char(2 + it.data.size());
        }
        for (char c : it.data) gb[pos++] = c;
    }
    // BPCS:覆盖 gb 前 size-5 字节,存 gb[size-5..size-2](小端),末字节保留
    put_u32le(gb, gb.size() - 5, crc32_le(reinterpret_cast<const quint8*>(gb.constData()), gb.size() - 1));
    QByteArray blk = gb + QByteArray(3, '\0');
    put_crc24(blk, pbsize - 3, crc24_lsb(reinterpret_cast<const quint8*>(blk.constData()), pbsize));
    mpdu.replace(16, pbsize, blk);
    return mpdu;
}

// ---- 长头 MAC 帧(32B,版本 1)+ MSDU 头 18B(VLAN 0x8100 + 类型 0x88E1)+ MMe + CRC32 ----
static QByteArray nw_mac_mme(quint16 mm_type, const QByteArray& body) {
    QByteArray mme(6, 0);
    mme[0] = 0x01;                                    // MMe 版本 1
    mme[1] = char(mm_type & 0xFF); mme[2] = char(mm_type >> 8);
    mme.append(body);
    const int msdu_len = 18 + mme.size();
    QByteArray f(32 + msdu_len + 4, 0);
    quint8* p = reinterpret_cast<quint8*>(f.data());
    p[0] = 0x02;                                      // 版本 1,长头
    p[2] = quint8(msdu_len & 0xFF); p[3] = quint8((msdu_len >> 8) & 0xFF);
    p[4] = 0x01;                                      // 目的 TEI 1
    p[5] = 0x50;                                      // 源 TEI 低 4 位 = 5
    p[10] = 0xEE; p[11] = 0x64;
    for (int i = 0; i < 6; ++i) { p[32 + i] = quint8(0xA0 + i); p[38 + i] = quint8(0xB0 + i); }
    p[44] = 0x00; p[45] = 0x81;                       // VLAN 0x8100
    p[48] = 0xE1; p[49] = 0x88;                       // MSDU 类型 0x88E1
    std::memcpy(p + 50, mme.constData(), mme.size());
    const quint32 crc = crc32_le(p + 32, msdu_len + 4);
    put_u32le(f, 32 + msdu_len, crc);
    return f;
}

// ---- SOF 单块 136B(缺省 version=1):载波按 BPLC 表20(PBNum(7,0,4)=1/TMI(7,4,4)=2),
//      无线按 SPLC-4 表45 / BPLC-2 表131(载荷 PB 大小(6,4,4)=3)。PB = 头 4B + 体 128B + 保留 1B + CRC24 3B。
//      b12lo = FCH byte12 低半字节(无线:SPLC-4 表45 bit0=SNID 高位 / BPLC-2 表131 整段保留)----
static QByteArray nw_sof_v1(const QByteArray& mac, bool is_rf, int version = 1, quint8 b12lo = 0) {
    const int pbsize = 136;
    QByteArray mpdu(16 + pbsize, '\0');
    mpdu[0] = 0x01;                                   // SOF
    mpdu[1] = 0x01;                                   // 源 TEI(1,0,12)低 8 位 = 1
    mpdu[3] = 0x05;                                   // 目的 TEI(2,4,12)高 8 位
    if (is_rf) mpdu[6] = 0x30;                        // 载荷 PB 大小 3 → 136B
    else       mpdu[7] = 0x21;                        // PBNum=1 / TMI=2 → 136B
    mpdu[12] = char((version << 4) | (b12lo & 0x0F)); // 标准版本号(缺省 1 = BPLC)
    seal_fch(mpdu);
    QByteArray blk(pbsize, '\0');
    blk[0] = 0x00; blk[1] = 0x00;                     // 序列号 0
    blk[2] = 0x00;                                    // 非聚合
    blk.replace(4, mac.size(), mac);
    put_crc24(blk, pbsize - 3, crc24_lsb(reinterpret_cast<const quint8*>(blk.constData()), pbsize));
    mpdu.replace(16, pbsize, blk);
    return mpdu;
}

static ParseResult parse26(const QByteArray& mpdu, bool is_rf) {
    NW_2026_Parser p; MsduState st; ParseFilter f;
    BplcFrame in;
    in.data = QByteArray(1, char(is_rf ? 1 : 0)) + mpdu;
    in.meta.from_raw = true;
    in.meta.has_time_tag = false;
    in.meta.frame_time = QDateTime::currentDateTime();
    return p.parse(in, st, f);
}

static ParseResult parse21(const QByteArray& mpdu, bool is_rf) {
    NW_2021_Parser p; MsduState st; ParseFilter f;
    BplcFrame in;
    in.data = QByteArray(1, char(is_rf ? 1 : 0)) + mpdu;
    in.meta.from_raw = true;
    in.meta.has_time_tag = false;
    in.meta.frame_time = QDateTime::currentDateTime();
    return p.parse(in, st, f);
}

static const MsduFieldNode* find_first(const QVector<MsduFieldNode>& nodes, const QString& prefix) {
    for (const MsduFieldNode& n : nodes) {
        if (n.name.startsWith(prefix)) return &n;
        if (const MsduFieldNode* r = find_first(n.children, prefix)) return r;
    }
    return nullptr;
}
static const MsduFieldNode* child(const MsduFieldNode* n, const QString& prefix) {
    return n ? find_first(n->children, prefix) : nullptr;
}
static bool any_warn(const QVector<MsduFieldNode>& nodes) {
    for (const MsduFieldNode& n : nodes)
        if (n.severity == 2 || any_warn(n.children)) return true;
    return false;
}
static void dump(const QVector<MsduFieldNode>& nodes, int depth, QStringList& out) {
    for (const MsduFieldNode& n : nodes) {
        out << QStringLiteral("%1%2 = %3%4").arg(QString(depth * 2, QLatin1Char(' ')), n.name, n.value,
                                                 n.severity == 2 ? QStringLiteral(" [WARN]")
                                                 : n.severity >= 3 ? QStringLiteral(" [ERR]") : QString());
        dump(n.children, depth + 1, out);
    }
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    // 用法:<probe> [--write-golden] [golden.txt [golden_en.txt]]
    const bool write_golden = (argc > 1 && QString(argv[1]) == QLatin1String("--write-golden"));
    const int a0 = write_golden ? 2 : 1;
    const QString gz = (argc > a0) ? QString(argv[a0]) : QStringLiteral("golden.txt");
    const QString ge = (argc > a0 + 1) ? QString(argv[a0 + 1]) : QStringLiteral("golden_en.txt");

    const QVector<Item> items = {
        {0x0F, QByteArray::fromHex("01" "04030201")},   // 信标机制切换(SPLC-4 表71):分散机制 / NTB
        {0x10, QByteArray::fromHex("236145")},          // 代理角色(SPLC-4 表72):TEI 0x123 / 0x456
        {0x20, QByteArray::fromHex("aabb")},            // BPLC/SPLC 均保留
        {0x07, QByteArray::fromHex("01" "e8030000")},   // 频段变更(BPLC 已定义)
    };
    const QByteArray b1 = nw_beacon(1, items);
    const QByteArray b2 = nw_beacon(2, items);
    // 0x0083 站点TEI列表请求(SPLC-4 表160):请求序号 9 / 源 MAC / 1 个站点 MAC
    const QByteArray mac83 = nw_mac_mme(0x0083, QByteArray::fromHex("09" "112233445566" "01" "aabbccddeeff"));
    const QByteArray s83_plc = nw_sof_v1(mac83, false);
    const QByteArray s83_rf  = nw_sof_v1(mac83, true);

    QStringList dz, de;
    for (int pass = 0; pass < 2; ++pass) {
        const bool en = (pass == 1);
        trl::set_enabled(en);
        QStringList& dd = en ? de : dz;
        std::printf("== pass %s ==\n", en ? "en" : "zh");

        // ---------- 信标条目 ----------
        {
            const ParseResult r = parse26(b1, false);
            check("B: BPLC(v1)信标 accept,NW_2026 本地按 SPLC 解析",
                  r.accept && r.protocol == ProtocolVariant::NW_2026 && r.beacon.present);
            const MsduFieldNode* mg = find_first(r.beacon.tree, QStringLiteral("Beacon Mgmt Info"));
            check("B: Beacon Mgmt Info 4 条目", mg && mg->children.size() == 5);
            if (!mg) continue;
            const MsduFieldNode* i0 = &mg->children[1];
            check("B: 0x0F 信标机制切换 按 SPLC 解析,无警告",
                  i0->severity == 0 && !any_warn(i0->children) && !i0->value.contains(QLatin1String("SPLC")));
            check("B: 0x0F MechID=1(按 SPLC-4 表71 解析)",
                  child(i0, "MechID") && child(i0, "MechID")->value.startsWith(QLatin1String("1 - ")));
            const MsduFieldNode* i1 = &mg->children[2];
            check("B: 0x10 代理角色 无警告,TEI 291/1110",
                  i1->severity == 0 && !any_warn(i1->children) && child(i1, "ProxyTEI[0]") && child(i1, "ProxyTEI[1]")
                  && child(child(i1, "ProxyTEI[0]"), "TEI")->value == QLatin1String("291")
                  && child(child(i1, "ProxyTEI[1]"), "TEI")->value == QLatin1String("1110"));
            const MsduFieldNode* i2 = &mg->children[3];
            check("B: 0x20 两版均保留 → 原文 hex,无警告",
                  i2->severity == 0 && !any_warn(i2->children) && child(i2, "Content"));
            const MsduFieldNode* i3 = &mg->children[4];
            check("B: 0x07 BPLC 已定义 → 无警告", i3->severity == 0 && !any_warn(i3->children));
            dd << QStringLiteral("## beacon (NW_2026 session, BPLC v1)");
            dump(QVector<MsduFieldNode>{*mg}, 0, dd);

            const ParseResult r2 = parse26(b2, false);
            check("B: SPLC(v2)信标同条目 → 不标警告",
                  r2.accept && r2.beacon.present && !any_warn(r2.beacon.tree));
        }

        // ---------- 管理消息 ----------
        {
            const ParseResult r = parse26(s83_plc, false);
            check("M: 载波 v1 SOF 0x0083 accept,NW_2026 本地解析",
                  r.accept && r.protocol == ProtocolVariant::NW_2026 && r.msdu.present);
            const MsduFieldNode* mt = find_first(r.msdu.tree, QStringLiteral("MMe Type"));
            check("M: 载波 0x0083 MMe Type 无警告",
                  mt && mt->severity == 0 && !mt->value.contains(QLatin1String("SPLC")) && !any_warn(r.msdu.tree));
            check("M: 载波 0x0083 按 SPLC-4 表160 解析 RequestSeq=9 StationNum=1",
                  find_first(r.msdu.tree, QStringLiteral("RequestSeq"))
                  && find_first(r.msdu.tree, QStringLiteral("RequestSeq"))->value == QLatin1String("9")
                  && find_first(r.msdu.tree, QStringLiteral("Station[0] MAC")));
            check("M: 载波 0x0083 MAC 帧 CRC32 OK",
                  find_first(r.msdu.tree, QStringLiteral("MSDU CRC32"))
                  && find_first(r.msdu.tree, QStringLiteral("MSDU CRC32"))->value.contains(QLatin1String("OK")));
            dd << QStringLiteral("## mme 0x0083 PLC (NW_2026 session, BPLC v1)") << r.msdu.summary;
            dump(r.msdu.tree, 0, dd);

            const ParseResult rr = parse26(s83_rf, true);
            const MsduFieldNode* mtr = find_first(rr.msdu.tree, QStringLiteral("MMe Type"));
            check("M: 无线 v1 SOF 0x0083 也留本地按 SPLC 解析,无警告",
                  rr.accept && rr.protocol == ProtocolVariant::NW_2026 && mtr && !any_warn(rr.msdu.tree));

            // 复核意见 2:无线 BPLC SOF byte12 bit0=1(BPLC-2 表131 保留)不得并入 SNID 高位;字段树不出 SNID High
            {
                const ParseResult rh = parse26(nw_sof_v1(mac83, true, 1, 0x1), true);
                bool has_snid_hi = false;
                if (rh.accept) {
                    PacketEntry e;
                    e.accepted = rh.accept; e.raw_bytes = rh.payload_for_log; e.meta = rh.meta;
                    e.mpdu = rh.mpdu; e.msdu = rh.msdu; e.protocol = kProtocolNw2026;
                    e.msdu_body = rh.msdu_body; e.msdu_raw_base = rh.msdu_raw_base;
                    QTreeWidgetItem root;
                    NW_2026_TreeBuilder().build(&root, e);
                    std::function<void(QTreeWidgetItem*)> walk = [&](QTreeWidgetItem* it) {
                        for (int i = 0; i < it->childCount(); ++i) {
                            if (it->child(i)->text(0).startsWith(QLatin1String("SNID High"))) has_snid_hi = true;
                            walk(it->child(i));
                        }
                    };
                    walk(&root);
                }
                check("M: 无线 BPLC SOF byte12 bit0=1 → net_id 无高位(<16),树无 SNID High",
                      rh.accept && rh.protocol == ProtocolVariant::NW_2026 && rh.mpdu.net_id < 16 && !has_snid_hi);
            }
            // 复核意见 5:标准版本号 0 / 3(保留)承载 0x0083 → 不回退,整帧委托 NW_2021
            for (int v : {0, 3}) {
                const ParseResult r0 = parse26(nw_sof_v1(mac83, false, v), false);
                check(v == 0 ? "M: 版本 0(保留)载波 SOF 0x0083 → 不回退(委托 NW_2021)"
                             : "M: 版本 3(保留)载波 SOF 0x0083 → 不回退(委托 NW_2021)",
                      r0.protocol != ProtocolVariant::NW_2026);
            }

            // 直测 MSDU 解析器:SPLC(版本 2)不标;BPLC 已定义的 0x0030 不标
            const MsduInfo v2 = NW_2026_MsduParser::parse(mac83, 2);
            check("M: 同 MAC 帧按 SPLC(版本 2)解析 → 无警告",
                  v2.present && find_first(v2.tree, QStringLiteral("MMe Type")) && !any_warn(v2.tree));
            const MsduInfo a30 = NW_2026_MsduParser::parse(nw_mac_mme(0x0030, QByteArray(62, '\0')), 1);
            check("M: BPLC 已定义 0x0030 关联请求(版本 1)→ 无警告",
                  a30.present && find_first(a30.tree, QStringLiteral("MMe Type")) && !any_warn(a30.tree));
            const MsduInfo r99 = NW_2026_MsduParser::parse(nw_mac_mme(0x0099, QByteArray(4, '\0')), 1);
            check("M: 两版均保留 0x0099(版本 1)→ 无警告",
                  r99.present && !any_warn(r99.tree));
        }
    }
    trl::set_enabled(false);

    // ---------- 站点能力 RF 跳数 + 精简条目坐标(NW_2021/NW_2026 两侧) ----------
    // 站点能力(计量自动化系统双模通信技术规范第2部分 表144 / SPLC 第4部分 表61):
    //   内容 byte11 高 4b = 链路上 RF 跳数(此处 0xA),低 4b 为代理 TEI 高位;
    //   尾部 32b 为该条目唯一保留字段 RSV0。
    // 精简条目(计量自动化系统双模通信技术规范第2部分 表155 / SPLC 第4部分 表74):
    //   内容 byte10 = RF 跳数 7 + 载波频段 1,byte11-14 CSMA 开始 NTB,byte15-16 长度 500。
    {
        const QVector<Item> cap_lite = {
            {0x01, QByteArray::fromHex("01024001" "112233445566" "34a5" "64000000" "00000000")},
            {0x0E, QByteArray::fromHex("02300421" "112233445566" "17" "04030201" "f401")},
        };
        const ParseResult r26 = parse26(nw_beacon(2, cap_lite), false);
        const ParseResult r21 = parse21(nw_beacon(1, cap_lite), false);
        const struct { const char* tag; const ParseResult* r; } sides[] = {
            {"NW_2026", &r26}, {"NW_2021", &r21}};
        for (const auto& s : sides) {
            const MsduFieldNode* mg = find_first(s.r->beacon.tree, QStringLiteral("Beacon Mgmt Info"));
            const bool shape = s.r->accept && s.r->beacon.present && mg && mg->children.size() == 3;
            check(qPrintable(QStringLiteral("%1 站点能力+精简条目信标 accept").arg(QLatin1String(s.tag))), shape);
            if (!shape) continue;
            const MsduFieldNode* cap = &mg->children[1];
            const MsduFieldNode* lite = &mg->children[2];
            check(qPrintable(QStringLiteral("%1 站点能力 RFLinkHop=10 且尾部保留为 RSV0").arg(QLatin1String(s.tag))),
                  child(cap, "RFLinkHop") && child(cap, "RFLinkHop")->value == QLatin1String("10")
                  && child(cap, "RSV0") && !child(cap, "RSV1"));
            check(qPrintable(QStringLiteral("%1 精简条目 RFLinkHop=7 CarrierBand=1").arg(QLatin1String(s.tag))),
                  child(lite, "RFLinkHop") && child(lite, "RFLinkHop")->value == QLatin1String("7")
                  && child(lite, "CarrierBand")
                  && child(lite, "CarrierBand")->value.startsWith(QLatin1String("1 - ")));
            check(qPrintable(QStringLiteral("%1 精简条目 CSMA 开始/长度坐标 byte11/15").arg(QLatin1String(s.tag))),
                  child(lite, "CSMASlotStartNTB")
                  && child(lite, "CSMASlotStartNTB")->value.contains(QLatin1String("01020304"))
                  && child(lite, "CSMASlotLen")
                  && child(lite, "CSMASlotLen")->value.startsWith(QLatin1String("500")));
        }
    }

    // ---------- 选择确认 SNID 高位坐标(C++ 侧断言) ----------
    // 载波(SPLC 第4部分 表30):高位字节4 bit0;无线(SPLC 第4部分 表46):高位字节1 bit4,
    // 字节4 为保留;NW_2021 无线(双模通信技术规范第2部分 表132):字节1高半字节全保留,
    // 无高位,保留位不得并入。低位均取 3,合并后应为 0x13 / 0x13 / 0x03。
    {
        const auto ack = [](int version, quint8 b1, quint8 b4) {
            QByteArray mpdu(16, '\0');
            mpdu[0] = 0x32;                       // ACK,SNID 低位 3
            mpdu[1] = char(b1);                   // 接收结果低半字节 + 高半字节
            mpdu[2] = 0x07;                       // 目的 TEI 7
            mpdu[4] = char(b4);
            mpdu[12] = char(version << 4);        // 标准版本号,扩展帧类型 0
            seal_fch(mpdu);
            return mpdu;
        };
        const ParseResult plc26 = parse26(ack(2, 0x00, 0x01), false);
        check("ACK 载波 SNID 高位取字节4 bit0 合并为 0x13",
              plc26.accept && plc26.mpdu.net_id == 0x13);
        const ParseResult rf26 = parse26(ack(2, 0x10, 0x00), true);
        check("ACK 无线 SNID 高位取字节1 bit4 合并为 0x13",
              rf26.accept && rf26.mpdu.net_id == 0x13);
        const ParseResult rf21 = parse21(ack(1, 0xF0, 0x01), true);
        check("NW_2021 无线 ACK 无 SNID 高位,保留位不合并 net_id=0x03",
              rf21.accept && rf21.mpdu.net_id == 0x03);
        const ParseResult plc21 = parse21(ack(1, 0x00, 0x01), false);
        check("NW_2021 载波 ACK 字节4 bit0 保留不合并 net_id=0x03",
              plc21.mpdu.net_id == 0x03);
        const ParseResult plc26v1 = parse26(ack(1, 0x00, 0x01), false);
        check("NW_2026 版本1 载波 ACK 不合并高位 net_id=0x03",
              plc26v1.mpdu.net_id == 0x03);
        const ParseResult rf26v1 = parse26(ack(1, 0x10, 0x00), true);
        check("NW_2026 版本1 无线 ACK 不合并高位 net_id=0x03",
              rf26v1.mpdu.net_id == 0x03);
    }
    // ---------- SNID 高位版本门控:信标/SOF/COORD ----------
    // BPLC(双模通信技术规范第2部分)SNID 仅 4bit 无高位;SPLC 第4部分版本2 才合并。
    // 低位均取 3,保留位/高位比特置 1:旧版应为 0x03,版本2 应为 0x13。
    {
        const auto fch = [](quint8 dt, int version, quint8 b5, quint8 b12lo) {
            QByteArray mpdu(16, '\0');
            mpdu[0] = char(dt | 0x30);            // SNID 低位 3
            mpdu[5] = char(b5);
            mpdu[12] = char((version << 4) | (b12lo & 0x0F));
            seal_fch(mpdu);
            return mpdu;
        };
        check("NW_2021 信标载波字节12 bit1 保留不合并 net_id=0x03",
              parse21(fch(0, 1, 0, 0x02), false).mpdu.net_id == 0x03);
        check("NW_2021 信标无线字节12 bit0 保留不合并 net_id=0x03",
              parse21(fch(0, 1, 0, 0x01), true).mpdu.net_id == 0x03);
        check("NW_2021 载波 SOF 字节5 bit0 保留不合并 net_id=0x03",
              parse21(fch(1, 1, 0x01, 0), false).mpdu.net_id == 0x03);
        check("NW_2021 COORD 字节12 bit0 保留不合并 net_id=0x03",
              parse21(fch(3, 1, 0, 0x01), false).mpdu.net_id == 0x03);
        check("NW_2026 版本1 信标不合并高位 net_id=0x03",
              parse26(fch(0, 1, 0, 0x02), false).mpdu.net_id == 0x03);
        check("NW_2026 版本1 COORD 不合并高位 net_id=0x03",
              parse26(fch(3, 1, 0, 0x01), false).mpdu.net_id == 0x03);
        // 信标须完整帧:FCH-only 信标结构性失败回退旧解析器,不走版本2 合并路径
        QByteArray bcn26 = nw_beacon(2, {});
        bcn26[0] = 0x30; bcn26[12] = char(0x20 | 0x02); seal_fch(bcn26);
        check("NW_2026 版本2 信标载波合并高位 net_id=0x13",
              parse26(bcn26, false).mpdu.net_id == 0x13);
        QByteArray bcn26rf = nw_beacon(2, {});
        bcn26rf[0] = 0x30; bcn26rf[12] = char(0x20 | 0x01); seal_fch(bcn26rf);
        check("NW_2026 版本2 信标无线合并高位 net_id=0x13",
              parse26(bcn26rf, true).mpdu.net_id == 0x13);
        check("NW_2026 版本2 COORD 合并高位 net_id=0x13",
              parse26(fch(3, 2, 0, 0x01), false).mpdu.net_id == 0x13);
    }

    const auto cmp = [&](const QString& path, const QStringList& got, const char* tag) {
        if (write_golden) {
            QFile f(path);
            if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) { check("golden 写入", false); return; }
            QTextStream ts(&f);
            for (const QString& l : got) ts << l << '\n';
            std::printf("  wrote %s (%lld lines)\n", qPrintable(path), (long long)got.size());
            return;
        }
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly)) { std::printf("  cannot open %s\n", qPrintable(path)); check(tag, false); return; }
        const QStringList want = QString::fromUtf8(f.readAll()).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        bool ok = (want.size() == got.size());
        for (int i = 0; ok && i < want.size(); ++i) {
            if (want[i] != got[i]) {
                std::printf("  golden diff @%d\n    want: %s\n    got:  %s\n", i + 1,
                            qPrintable(want[i]), qPrintable(got[i]));
                ok = false;
            }
        }
        if (want.size() != got.size())
            std::printf("  golden size want=%lld got=%lld\n", (long long)want.size(), (long long)got.size());
        check(tag, ok);
    };
    cmp(gz, dz, "golden.txt 逐行一致(中文)");
    cmp(ge, de, "golden_en.txt 逐行一致(英文)");

    std::printf(g_fails ? "RESULT: %d FAIL (%d checks)\n" : "RESULT: ALL PASS (%d checks)\n",
                g_fails ? g_fails : g_total, g_total);
    return g_fails ? 1 : 0;
}
