// gw2026-version-fallback-probe
// GW_2026 会话的 HDC 1.0 版本回退(用户需求 2026-12-21):
//   FC 标准版本号=0(HDC 1.0)的帧委托 GW_2022 解析;信标条目(HDC1.0-4.2 表46 / HDC2.0-4.2 表23)与管理消息
//   (HDC1.0-4.2 表59 / HDC2.0-4.2 表40)在 1.0 为保留值、HDC 2.0 已定义时,改按 HDC 2.0 解析,命中节点
//   severity=2(警告色)并附说明;两版都保留的值保持原状;GW_2022 会话不回退;信标 BPCS FAIL 不回退;
//   代理角色条目(HDC2.0-4.2 表34)TEI 不越条目内容边界。
// 全部为合成帧(真实 FC CRC24 / PB CRC24 / 信标 CRC32 / MSDU CRC32)。
// 回退子树中英各一遍与 golden.txt / golden_en.txt 逐行比对(--write-golden 重生成)。
#include <cstdio>
#include <QCoreApplication>
#include <QByteArray>
#include <QFile>
#include <QString>
#include <QStringList>
#include <QTextStream>
#include <QTreeWidgetItem>
#include "bplcframe.h"
#include "fieldtools.h"
#include "crc.h"
#include "i18n.h"
#include "gw_protocol/gw_2026/gw_2026_parser.h"
#include "gw_protocol/gw_2022/gw_2022_parser.h"
#include "gw_protocol/gw_2022/gw_2022_tree.h"

static int g_fails = 0;
static int g_total = 0;
static void check(const char* name, bool ok) {
    ++g_total;
    std::printf("  %-72s %s\n", name, ok ? "PASS" : "FAIL");
    if (!ok) ++g_fails;
}

static QByteArray u32le(quint32 v) {
    QByteArray b(4, 0);
    for (int i = 0; i < 4; ++i) b[i] = char((v >> (8 * i)) & 0xFF);
    return b;
}
static void put_crc24(QByteArray& b, int off, quint32 c) {
    b[off] = char(c & 0xFF); b[off + 1] = char((c >> 8) & 0xFF); b[off + 2] = char((c >> 16) & 0xFF);
}
// FC 16B:CRC24 覆盖前 13B,存 byte13-15(小端);版本号 byte12 bit4-7
static void seal_fc(QByteArray& mpdu) {
    put_crc24(mpdu, 13, crc24_lsb(reinterpret_cast<const quint8*>(mpdu.constData()), 16));
}

// ---- HDC 1.0 载波标准信标(HDC1.0-4.2 表38):TMI=2 → PB 136B;固定头 20B,ItemNum@20 ----
struct Item { quint8 head; QByteArray data; };
static QByteArray hdc1_beacon(const QVector<Item>& items, bool bad_bpcs = false) {
    const int pbsize = 136;
    QByteArray mpdu(16 + pbsize, '\0');
    mpdu[0] = 0x00;          // FrameType=0 信标
    mpdu[1] = 0x34; mpdu[2] = 0x12;
    mpdu[8] = 0x01;          // 源 TEI=1
    mpdu[9] = 0x20;          // TMI=2(byte9 bit4-7)→ 136B
    mpdu[12] = 0x00;         // 标准版本号=0(HDC 1.0)
    seal_fc(mpdu);
    QByteArray gb(pbsize - 3, '\0');
    gb[0] = 0x02;            // 中央信标,标准信标
    gb[1] = 0x05;            // NetSN
    for (int i = 0; i < 6; ++i) gb[2 + i] = char(0x11 * (i + 1));  // CCO MAC
    int pos = 20;
    gb[pos++] = char(items.size());
    for (const Item& it : items) {
        gb[pos++] = char(it.head);
        if (it.head >= 0xC0) {
            const int len = 3 + it.data.size();
            gb[pos++] = char(len & 0xFF); gb[pos++] = char(len >> 8);
        } else {
            gb[pos++] = char(2 + it.data.size());
        }
        for (char c : it.data) gb[pos++] = c;
    }
    quint32 c32 = crc32_le(reinterpret_cast<const quint8*>(gb.constData()), gb.size());
    if (bad_bpcs) c32 ^= 0x1u;   // 故意写坏 BPCS(复核意见 4:CRC FAIL 不回退)
    gb.replace(gb.size() - 4, 4, u32le(c32));
    QByteArray blk = gb + QByteArray(3, '\0');
    put_crc24(blk, pbsize - 3, crc24_lsb(reinterpret_cast<const quint8*>(blk.constData()), pbsize));
    mpdu.replace(16, pbsize, blk);
    return mpdu;
}

// ---- 标准 MSDU(16B 头,版本 0)+ MMe_BASE(4B)+ 体 + CRC32 ----
static QByteArray mme_msdu(quint16 mm_type, const QByteArray& mme_body) {
    QByteArray payload(4, 0);
    payload[0] = char(mm_type & 0xFF);
    payload[1] = char((mm_type >> 8) & 0xFF);
    payload.append(mme_body);
    QByteArray hdr(16, 0);
    quint8* h = reinterpret_cast<quint8*>(hdr.data());
    set_bits(h, 0, 4, 12, 5);          // src_tei=5
    set_bits(h, 2, 0, 12, 1);          // dst_tei=1
    set_bits(h, 5, 0, 16, 7);          // seq=7
    h[7] = 0;                          // MSDU 类型 0 = 网络管理消息
    set_bits(h, 8, 0, 11, payload.size());
    const quint32 crc = crc32_le(reinterpret_cast<const quint8*>(payload.constData()),
                                 payload.size() + 4);
    return hdr + payload + u32le(crc);
}

// ---- HDC 1.0 无线 SOF(HDC1.0-4.2 表30):载荷 PB 大小码 3 → 136B,单块 ----
static QByteArray hdc1_rf_sof(const QByteArray& msdu) {
    const int pbsize = 136;
    QByteArray mpdu(16 + pbsize, '\0');
    mpdu[0] = 0x01;          // FrameType=1 SOF
    mpdu[1] = 0x34; mpdu[2] = 0x12;
    mpdu[4] = 0x05;          // 源 TEI=5
    mpdu[5] = 0x10;          // 目的 TEI=1
    mpdu[9] = 0x30;          // 载荷 PB 大小码=3(byte9 bit4-7)→ 136B
    mpdu[12] = 0x00;         // 标准版本号=0
    seal_fc(mpdu);
    QByteArray blk(pbsize, '\0');
    blk[0] = char(0xC0);     // PB 头 START|END,序列号 0
    blk.replace(1, msdu.size(), msdu);
    put_crc24(blk, pbsize - 3, crc24_lsb(reinterpret_cast<const quint8*>(blk.constData()), pbsize));
    mpdu.replace(16, pbsize, blk);
    return mpdu;
}

static BplcFrame raw_frame(const QByteArray& mpdu, bool is_rf) {
    BplcFrame in;
    in.data = QByteArray(1, char(is_rf ? 1 : 0)) + mpdu;
    in.meta.from_raw = true;
    in.meta.has_time_tag = false;
    in.meta.frame_time = QDateTime::currentDateTime();
    return in;
}
static ParseResult parse26(const QByteArray& mpdu, bool is_rf) {
    GW_2026_Parser p; MsduState st; ParseFilter f;
    return p.parse(raw_frame(mpdu, is_rf), st, f);
}
static ParseResult parse22(const QByteArray& mpdu, bool is_rf) {
    GW_2022_Parser p; MsduState st; ParseFilter f;
    return p.parse(raw_frame(mpdu, is_rf), st, f);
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
static QTreeWidgetItem* find_item(QTreeWidgetItem* it, const QString& prefix) {
    for (int i = 0; i < it->childCount(); ++i) {
        QTreeWidgetItem* c = it->child(i);
        if (c->text(0).startsWith(prefix)) return c;
        if (QTreeWidgetItem* r = find_item(c, prefix)) return r;
    }
    return nullptr;
}
static void dump(const QVector<MsduFieldNode>& nodes, int depth, QStringList& out) {
    for (const MsduFieldNode& n : nodes) {
        out << QStringLiteral("%1%2 = %3%4").arg(QString(depth * 2, QLatin1Char(' ')), n.name, n.value,
                                                 n.severity == 2 ? QStringLiteral(" [WARN]")
                                                 : n.severity >= 3 ? QStringLiteral(" [ERR]") : QString());
        dump(n.children, depth + 1, out);
    }
}

static QVector<Item> beacon_items() {
    return {
        {0x06, QByteArray::fromHex("78563412" "f0debc9a")},     // 万年历(HDC2.0-4.2 表32)
        {0xC1, QByteArray::fromHex("02" "236145")},              // 代理角色(HDC2.0-4.2 表34):2 个 TEI 0x123/0x456
        {0x09, QByteArray::fromHex("aabb")},                     // 1.0/2.0 均保留
        {0x03, QByteArray::fromHex("0a03")},                     // 1.0 无线路由参数(1.0 已定义)
        {0x07, QByteArray::fromHex("01" "04030201")},           // 信标机制切换(HDC2.0-4.2 表33)
        {0x08, QByteArray::fromHex("10" "3412" "aabbccddeeff" "01" "02")},  // 台区多网络(HDC2.0-4.2 表36)
        {0xC2, QByteArray::fromHex("010203")},                   // 发现列表条目(HDC2.0-4.2 表23,内容 hex)
    };
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    // 用法:<probe> [--write-golden] [golden.txt [golden_en.txt]]
    const bool write_golden = (argc > 1 && QString(argv[1]) == QLatin1String("--write-golden"));
    const int a0 = write_golden ? 2 : 1;
    const QString gz = (argc > a0) ? QString(argv[a0]) : QStringLiteral("golden.txt");
    const QString ge = (argc > a0 + 1) ? QString(argv[a0 + 1]) : QStringLiteral("golden_en.txt");

    const QByteArray bcn = hdc1_beacon(beacon_items());
    const QByteArray bcn_bad = hdc1_beacon(beacon_items(), /*bad_bpcs=*/true);
    // 短 0xC1:声明 3 个 TEI,内容 3B 仅容 2 个(12b×2),其后紧接 0x06 万年历
    const QByteArray bcn_short_c1 = hdc1_beacon({
        {0xC1, QByteArray::fromHex("03" "236145")},
        {0x06, QByteArray::fromHex("78563412" "f0debc9a")},
    });
    // 0x0011 信道评估请求(HDC2.0-4.2 表98):源 TEI 5 / 目的 TEI 1 / 子载波组 1 / 训练频段 2
    const QByteArray sof11 = hdc1_rf_sof(mme_msdu(0x0011, QByteArray::fromHex("051000" "09")));
    // 0x0014 分组确认(HDC2.0-4.2 表105/106):组代理 TEI 7 / 保留 5B / 1 个组员 TEI 9
    const QByteArray sof14 = hdc1_rf_sof(mme_msdu(0x0014, QByteArray::fromHex("070000" "0000000000" "01" "0900")));
    // 0x0030:1.0/2.0 均保留 → 不回退
    const QByteArray sof30 = hdc1_rf_sof(mme_msdu(0x0030, QByteArray::fromHex("0102")));
    // 0x0050:1.0 已定义(路由请求)→ 不回退(按 1.0 解析)
    const QByteArray sof50 = hdc1_rf_sof(mme_msdu(0x0050, QByteArray(12, '\0')));

    QStringList dz, de;
    for (int pass = 0; pass < 2; ++pass) {
        const bool en = (pass == 1);
        trl::set_enabled(en);
        QStringList& dd = en ? de : dz;
        std::printf("== pass %s ==\n", en ? "en" : "zh");

        // ---------- 信标条目 ----------
        {
            const ParseResult r = parse26(bcn, false);
            check("B: GW_2026 会话 HDC 1.0 信标 accept 且委托 GW_2022",
                  r.accept && r.protocol == ProtocolVariant::GW_2022 && r.beacon.present);
            const MsduFieldNode* mg = find_first(r.beacon.tree, QStringLiteral("Beacon Mgmt Info"));
            check("B: Beacon Mgmt Info 存在且 7 条目", mg && mg->children.size() == 8);
            if (!mg) continue;
            const auto item = [&](int i) { return (i + 1 < mg->children.size()) ? &mg->children[i + 1] : nullptr; };
            const MsduFieldNode* i0 = item(0);
            check("B: 0x06 → Perpetual Calendar Item(警告色)",
                  i0 && i0->name.contains(QLatin1String("Perpetual Calendar Item")) && i0->severity == 2);
            check("B: 0x06 ItemHead 不重复警告色与 HDC 2.0 说明(父分组已警告)",
                  child(i0, "ItemHead") && child(i0, "ItemHead")->severity == 0
                  && !child(i0, "ItemHead")->value.contains(QLatin1String("HDC 2.0")));
            check("B: 0x06 CalendarSeconds=305419896 s",
                  child(i0, "CalendarSeconds") && child(i0, "CalendarSeconds")->value.startsWith(QLatin1String("305419896")));
            const MsduFieldNode* i1 = item(1);
            check("B: 0xC1 → Proxy Role Item(警告色)",
                  i1 && i1->name.contains(QLatin1String("Proxy Role Item")) && i1->severity == 2);
            check("B: 0xC1 ProxyTEI[1]=291 ProxyTEI[2]=1110",
                  child(i1, "ProxyTEI[1]") && child(i1, "ProxyTEI[1]")->value == QLatin1String("291")
                  && child(i1, "ProxyTEI[2]") && child(i1, "ProxyTEI[2]")->value == QLatin1String("1110"));
            const MsduFieldNode* i2 = item(2);
            check("B: 0x09 两版均保留 → 保持 Reserved + Payload hex,无警告",
                  i2 && i2->name.contains(QLatin1String("Reserved")) && i2->severity == 0
                  && child(i2, "Payload") && child(i2, "Payload")->value == QLatin1String("aa bb")
                  && child(i2, "ItemHead")->severity == 0);
            const MsduFieldNode* i3 = item(3);
            check("B: 0x03 1.0 已定义 → 按 1.0 解析,无警告",
                  i3 && i3->name.contains(QLatin1String("RF Route Parameter Item")) && i3->severity == 0);
            const MsduFieldNode* i4 = item(4);
            check("B: 0x07 → Beacon Mechanism Switch Item,TargetMechanismID=1",
                  i4 && i4->severity == 2 && child(i4, "TargetMechanismID")
                  && child(i4, "TargetMechanismID")->value.startsWith(QLatin1String("1 - ")));
            const MsduFieldNode* i5 = item(5);
            check("B: 0x08 → Multi-network Parameters Item,Network[0] 存在",
                  i5 && i5->severity == 2 && child(i5, "Network[0]") && child(i5, "OperatingBand"));
            const MsduFieldNode* i6 = item(6);
            check("B: 0xC2 → Discover List Item(警告色,内容 hex)",
                  i6 && i6->name.contains(QLatin1String("Discover List Item")) && i6->severity == 2
                  && child(i6, "Payload") && child(i6, "Payload")->value == QLatin1String("01 02 03"));
            dd << QStringLiteral("## beacon (GW_2026 session, HDC 1.0)");
            dump(QVector<MsduFieldNode>{*mg}, 0, dd);

            // 字段树渲染:警告色(橙)落到 QTreeWidgetItem 前景色
            PacketEntry e;
            e.accepted = r.accept; e.raw_bytes = r.payload_for_log; e.meta = r.meta; e.mpdu = r.mpdu;
            e.beacon = r.beacon; e.protocol = kProtocolGw2022;
            QTreeWidgetItem root;
            GW_2022_TreeBuilder().build(&root, e);
            QTreeWidgetItem* ti = find_item(&root, QStringLiteral("Item[0]"));
            QTreeWidgetItem* tr = find_item(&root, QStringLiteral("Item[2]"));
            check("B: 字段树 Item[0] 前景色 = 警告橙 #b07000",
                  ti && ti->foreground(0).color() == QColor(0xb0, 0x70, 0x00));
            check("B: 字段树 Item[2](双保留)不着警告色",
                  tr && tr->foreground(0).color() != QColor(0xb0, 0x70, 0x00));

            // 复核意见 4:信标载荷 BPCS 校验失败 → 不按 HDC 2.0 重解释(保持 1.0 Reserved、无警告)
            {
                const ParseResult rb = parse26(bcn_bad, false);
                const MsduFieldNode* mb = find_first(rb.beacon.tree, QStringLiteral("Beacon Mgmt Info"));
                bool clean = (mb != nullptr);
                if (mb) for (const auto& g : mb->children) if (g.severity != 0) clean = false;
                const MsduFieldNode* crc = find_first(rb.beacon.tree, QStringLiteral("BeaconCRC32"));
                check("B: BPCS 校验失败 → 不回退(0x06 仍 Reserved,无警告)",
                      rb.accept && clean && crc && crc->value == QLatin1String("FAIL")
                      && mb->children.size() == 8 && mb->children[1].name.contains(QLatin1String("Reserved")));
            }
            // 复核意见 9:短 0xC1 后接 0x06,TEI 只取条目内容内的 2 个,0x06 不受影响
            {
                const ParseResult rs = parse26(bcn_short_c1, false);
                const MsduFieldNode* ms = find_first(rs.beacon.tree, QStringLiteral("Beacon Mgmt Info"));
                const MsduFieldNode* c1 = (ms && ms->children.size() == 3) ? &ms->children[1] : nullptr;
                const MsduFieldNode* c6 = (ms && ms->children.size() == 3) ? &ms->children[2] : nullptr;
                check("B: 短 0xC1(声明 3/容 2)只出 ProxyTEI[1..2],无 [3]",
                      c1 && c1->severity == 2 && child(c1, "ProxyTEI[1]") && child(c1, "ProxyTEI[2]")
                      && child(c1, "ProxyTEI[2]")->value == QLatin1String("1110") && !child(c1, "ProxyTEI[3]"));
                check("B: 短 0xC1 后 0x06 CalendarSeconds=305419896",
                      c6 && child(c6, "CalendarSeconds")
                      && child(c6, "CalendarSeconds")->value.startsWith(QLatin1String("305419896")));
            }

            // GW_2022 会话:同一帧不回退
            const ParseResult r22 = parse22(bcn, false);
            const MsduFieldNode* m22 = find_first(r22.beacon.tree, QStringLiteral("Beacon Mgmt Info"));
            bool none = m22 != nullptr;
            if (m22) for (const auto& g : m22->children) if (g.severity != 0) none = false;
            check("B: GW_2022 会话不回退(0x06 仍 Reserved,无警告)",
                  none && m22->children.size() == 8
                  && m22->children[1].name.contains(QLatin1String("Reserved")));
        }

        // ---------- 管理消息 ----------
        {
            const ParseResult r = parse26(sof11, true);
            check("M: 0x0011 HDC 1.0 SOF accept 且委托 GW_2022",
                  r.accept && r.protocol == ProtocolVariant::GW_2022 && r.msdu.present);
            const MsduFieldNode* g = find_first(r.msdu.tree, QStringLiteral("MMe: "));
            check("M: 0x0011 MMe 分组警告色且附说明",
                  g && g->severity == 2 && g->value.contains(QLatin1String("HDC 2.0")));
            check("M: 0x0011 MMType 不重复警告色与 HDC 2.0 说明(父分组已警告)",
                  child(g, "MMType") && child(g, "MMType")->severity == 0
                  && !child(g, "MMType")->value.contains(QLatin1String("HDC 2.0")));
            check("M: 0x0011 按 HDC2.0-4.2 表98 解析 DestinationTEI=1 TrainSeqFreqBand=2",
                  child(g, "DestinationTEI") && child(g, "DestinationTEI")->value.startsWith(QLatin1String("1"))
                  && child(g, "TrainSeqFreqBand") && child(g, "TrainSeqFreqBand")->value.startsWith(QLatin1String("2")));
            check("M: 0x0011 摘要换成 2.0 名(非 Unknown)",
                  !r.msdu.summary.startsWith(QLatin1String("Unknown")) && !r.msdu.summary.isEmpty());
            check("M: 0x0011 MSDU 头仍按 1.0(RSV1 字段名,无 SendFrameSeq)",
                  find_first(r.msdu.tree, QStringLiteral("RSV1")) && !find_first(r.msdu.tree, QStringLiteral("SendFrameSeq")));
            check("M: 0x0011 MSDU CRC32 OK 保留在末尾",
                  !r.msdu.tree.isEmpty() && r.msdu.tree.last().name == QLatin1String("MSDU CRC32")
                  && r.msdu.tree.last().value.endsWith(QLatin1String("OK")));
            dd << QStringLiteral("## mme 0x0011 (GW_2026 session, HDC 1.0)") << r.msdu.summary;
            dump(r.msdu.tree, 0, dd);

            const ParseResult r14 = parse26(sof14, true);
            const MsduFieldNode* g14 = find_first(r14.msdu.tree, QStringLiteral("MMe: "));
            check("M: 0x0014 分组确认回退,GroupProxyTEI=7",
                  g14 && g14->severity == 2 && child(g14, "GroupProxyTEI")
                  && child(g14, "GroupProxyTEI")->value == QLatin1String("7"));
            dd << QStringLiteral("## mme 0x0014 (GW_2026 session, HDC 1.0)") << r14.msdu.summary;
            dump(r14.msdu.tree, 0, dd);

            const ParseResult r30 = parse26(sof30, true);
            const MsduFieldNode* g30 = find_first(r30.msdu.tree, QStringLiteral("MMe: "));
            check("M: 0x0030 两版均保留 → 不回退(Unknown、无警告)",
                  r30.accept && g30 && g30->severity == 0 && g30->name.contains(QLatin1String("Unknown"))
                  && r30.msdu.summary.startsWith(QLatin1String("Unknown")));
            const ParseResult r50 = parse26(sof50, true);
            const MsduFieldNode* g50 = find_first(r50.msdu.tree, QStringLiteral("MMe: "));
            check("M: 0x0050 1.0 已定义(路由请求)→ 按 1.0,无警告",
                  r50.accept && g50 && g50->severity == 0 && !g50->name.contains(QLatin1String("Unknown")));

            const ParseResult r22 = parse22(sof11, true);
            const MsduFieldNode* g22 = find_first(r22.msdu.tree, QStringLiteral("MMe: "));
            check("M: GW_2022 会话 0x0011 不回退(Unknown、无警告)",
                  r22.accept && g22 && g22->severity == 0 && g22->name.contains(QLatin1String("Unknown")));
        }
    }
    trl::set_enabled(false);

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
