// gw2026_mme_probe.cpp
// GW_2026 MMe 字段树回归:直接测 GW_2026_MsduParser::parse 的三个 V6 修复。
//   ① 表83 无线信道冲突上报(0x0080):每邻居 2B(ch + Option),不是 1B;
//   ② MMType 16 位分发:0x010A(高字节非 0)不得被当 0x000A 深解析;
//   ③ 表46 关联确认路由表:代理条目 rel_start 累加前序代理的子站点字节(变长)。
// 另含 rfdl-le:发现列表 2B 信息单元长度小端(GW_2022 委托帧实抓 + GW_2026 构造帧);
// rfdl-topo:单跳发现列表置 DiscoverList,发送方 TEI 取 MPDU 源 TEI 回填并学 TEI→MAC
// 与版本 0 字段树注释 "0 (HDC 1.0)"。
// 全部合成帧写真实 MSDU CRC32;CRC FAIL 会清空字段树(msdu_crc_gate),故必须正确。
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <QCoreApplication>
#include <QByteArray>
#include <QString>
#include "bplcframe.h"
#include "fieldtools.h"
#include "crc.h"
#include "gw_protocol/gw_2026/gw_2026_msdu_parser.h"
#include "gw_protocol/gw_2026/gw_2026_parser.h"
#include "gw_protocol/gw_2022/gw_2022_tree.h"
#include <QTreeWidgetItem>

static int g_fails = 0;
static void check(const char* name, bool ok) {
    std::printf("%-72s %s\n", name, ok ? "PASS" : "FAIL");
    if (!ok) ++g_fails;
}

static QByteArray u32le(quint32 v) {
    QByteArray b(4, 0);
    b[0] = char(v & 0xFF);
    b[1] = char((v >> 8) & 0xFF);
    b[2] = char((v >> 16) & 0xFF);
    b[3] = char((v >> 24) & 0xFF);
    return b;
}

// 标准 16B MSDU 头 + MSDU 数据区(payload) + 尾 4B CRC32。
// msdu_type=0(NET_MANAGEMENT);payload = MMe_BASE(4B: MMType 2B LE + RSV 2B) + MMe 体。
static QByteArray mme_msdu(quint16 mm_type, const QByteArray& mme_body) {
    QByteArray payload(4, 0);
    payload[0] = char(mm_type & 0xFF);        // MMType 低字节
    payload[1] = char((mm_type >> 8) & 0xFF); // MMType 高字节
    payload[2] = 0;                           // RSV
    payload[3] = 0;                           // RSV
    payload.append(mme_body);

    QByteArray hdr(16, 0);
    quint8* h = reinterpret_cast<quint8*>(hdr.data());
    set_bits(h, 0, 4, 12, 1);          // src_tei=1 (CCO)
    set_bits(h, 2, 0, 12, 5);          // dst_tei=5
    set_bits(h, 5, 0, 16, 1);          // seq=1
    h[7] = 0;                          // msdu_type = NET_MANAGEMENT
    set_bits(h, 8, 0, 11, payload.size());

    const quint32 crc = crc32_le(reinterpret_cast<const quint8*>(payload.constData()),
                                 payload.size() + 4);
    return hdr + payload + u32le(crc);
}

// 递归收集树中 name 前缀匹配的节点引用(按遍历序)。
static void collect(const QVector<MsduFieldNode>& nodes, const QString& prefix,
                    QVector<const MsduFieldNode*>& out) {
    for (const MsduFieldNode& n : nodes) {
        if (n.name.startsWith(prefix)) out.append(&n);
        collect(n.children, prefix, out);
    }
}
static const MsduFieldNode* find_first(const QVector<MsduFieldNode>& nodes,
                                       const QString& prefix) {
    for (const MsduFieldNode& n : nodes) {
        if (n.name.startsWith(prefix)) return &n;
        if (const MsduFieldNode* r = find_first(n.children, prefix)) return r;
    }
    return nullptr;
}


// 字段树(QTreeWidgetItem)按名称前缀找首个节点的值
static QString tree_value(QTreeWidgetItem* it, const QString& prefix) {
    for (int i = 0; i < it->childCount(); ++i) {
        QTreeWidgetItem* c = it->child(i);
        if (c->text(0).startsWith(prefix)) return c->text(1);
        const QString v = tree_value(c, prefix);
        if (!v.isNull()) return v;
    }
    return QString();
}

// RF 单跳发现列表帧走 GW_2026_Parser(from_raw:行首 isRF=1 + 纯 MPDU)
static ParseResult parse_rf_mpdu(const QByteArray& mpdu) {
    static GW_2026_Parser parser;
    MsduState st;
    ParseFilter f;
    BplcFrame in;
    in.data = QByteArray(1, char(1)) + mpdu;
    in.meta.from_raw = true;
    in.meta.has_time_tag = false;
    in.meta.frame_time = QDateTime::currentDateTime();
    return parser.parse(in, st, f);
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);

    // ── ① 表83 无线信道冲突上报(0x0080):每邻居 2B(ch + Option) ──
    // MMe 体: CCO MAC(6B) + 邻居数(1B) + 每邻居 2B。
    // 邻居0 ch=5/opt=1,邻居1 ch=9/opt=2。旧代码每邻居 1B → 邻居1 ch 会错读成 opt0。
    {
        QByteArray body(11, 0);
        body[6] = 2;                    // NeighbourNetWorkCount = 2
        body[7] = 5;  body[8]  = 1;     // 邻居0: ch=5 opt=1
        body[9] = 9;  body[10] = 2;     // 邻居1: ch=9 opt=2
        const MsduInfo m = GW_2026_MsduParser::parse(mme_msdu(0x0080, body));
        check("t83: present", m.present);
        check("t83: summary 无线信道冲突上报", m.summary.contains(QStringLiteral("无线信道冲突上报")));
        QVector<const MsduFieldNode*> nbs;
        collect(m.tree, QStringLiteral("Neighbour["), nbs);
        check("t83: 2 neighbours parsed", nbs.size() == 2);
        check("t83: neighbour[0] ch=5 opt=1",
              nbs.size() == 2 && nbs[0]->value == QStringLiteral("ch=5 opt=1"));
        check("t83: neighbour[1] ch=9 opt=2 (not Option顶替)",
              nbs.size() == 2 && nbs[1]->value == QStringLiteral("ch=9 opt=2"));
        check("t83: neighbour[1] rel_len==2",
              nbs.size() == 2 && nbs[1]->rel_len == 2);
    }

    // ── ② MMType 16 位分发:0x010A 高字节非 0 → 未知,不得深解析为 0x000A ──
    // 0x000A = MME_NETWORK_CONFLICT_REPORT(网络冲突上报);0x010A = 未定义。
    {
        const MsduInfo m = GW_2026_MsduParser::parse(mme_msdu(0x010A, QByteArray(16, 0)));
        check("mmtype: 0x010A present", m.present);
        check("mmtype: 0x010A mme_type==0x010A (16bit, 非 0x000A)",
              m.mme_type == 0x010A);
        check("mmtype: 0x010A summary Unknown(不深解析为网络冲突上报)",
              m.summary.contains(QStringLiteral("Unknown")));
        // 0x010A 不得产出「网络冲突上报」的深解析字段(CCOMACAddr 等)
        check("mmtype: 0x010A 无网络冲突深解析字段",
              find_first(m.tree, QStringLiteral("NeighbourNetworkNIDList")) == nullptr);

        // 0x000A 正常帧仍正确深解析
        const MsduInfo m2 = GW_2026_MsduParser::parse(mme_msdu(0x000A, QByteArray(16, 0)));
        check("mmtype: 0x000A mme_type==0x000A", m2.mme_type == 0x000A);
        check("mmtype: 0x000A summary 网络冲突上报",
              m2.summary.contains(QStringLiteral("网络冲突上报")));
    }

    // ── ③ 表46 关联确认路由表:代理 rel_start 累加前序代理子站点字节 ──
    // 固定头 40B + RouteInfo(8B 头) + 直连站点(0) + 2 代理。
    // 代理0: child=2(2 子站点,各 2B);代理1: child=0。
    // rel_start 基准 rel0 = head_size(16) + 4(MMe_BASE) + 40(固定头) = 60。
    // 表46 变长: 代理[i] 起点 = rel0 + 8 + 2*N + Σ_{k<i}(4 + 2*Mk)。
    // N=sta_sum=0,M0=2 → PCO[1].rel_start = 60 + 8 + 0 + (4 + 2*2) = 76。
    // 旧代码 i*4 → 60 + 8 + 0 + 4 = 72(漏代理0 的 2×2B 子站点)。
    {
        const int head_size = 16;
        const int rel0 = head_size + 4 + 40;   // = 60
        QByteArray body(40 + 8 + 8 + 4, 0);    // 固定40 + 路由头8 + 代理0(4+2*2) + 代理1(4)
        quint8* b = reinterpret_cast<quint8*>(body.data());
        // RouteInfo 头: sta_sum=0, pco_sum=2, route_sz, rsv
        set_bits(b, 40, 0, 16, 0);   // 直连发现站点数 = 0
        set_bits(b, 42, 0, 16, 2);   // 直连代理站点数 = 2
        // 代理0(off=48): tei=0x20A, plink=0, child=2;子站点 0x301/0x302
        set_bits(b, 48, 0, 12, 0x20A);   // 代理0 TEI
        set_bits(b, 49, 4, 1, 0);        // 链路类型
        set_bits(b, 50, 0, 16, 2);       // 子站点数 = 2
        set_bits(b, 52, 0, 12, 0x301);   // 子站点0 TEI
        set_bits(b, 54, 0, 12, 0x302);   // 子站点1 TEI
        // 代理1(off=56): tei=0x40B, plink=0, child=0
        set_bits(b, 56, 0, 12, 0x40B);   // 代理1 TEI
        set_bits(b, 57, 4, 1, 0);        // 链路类型
        set_bits(b, 58, 0, 16, 0);       // 子站点数 = 0

        const MsduInfo m = GW_2026_MsduParser::parse(mme_msdu(0x0001, body));
        check("t46: present", m.present);
        check("t46: summary 关联确认", m.summary.contains(QStringLiteral("关联确认")));
        QVector<const MsduFieldNode*> pcos;
        collect(m.tree, QStringLiteral("PCO["), pcos);
        check("t46: 2 PCO parsed", pcos.size() == 2);
        if (pcos.size() == 2) {
            const int want_pco1 = rel0 + 8 + 2 * 0 + 4 + 2 * 2;   // = 76
            std::printf("  [rel_start] PCO[0]=%d PCO[1]=%d (期望 PCO[1]=%d)\n",
                        pcos[0]->rel_start, pcos[1]->rel_start, want_pco1);
            check("t46: PCO[1].rel_start == rel0+8+2N+4+2*M0 (变长累加)",
                  pcos[1]->rel_start == want_pco1);
            check("t46: PCO[0].rel_start == rel0+8 (首个代理无前序)",
                  pcos[0]->rel_start == rel0 + 8);
            // 子节点 rel_start 随之正确:代理1 无子站点,代理0 有 2 子站点
            QVector<const MsduFieldNode*> children;
            collect(pcos[0]->children, QStringLiteral("Child["), children);
            check("t46: PCO[0] 有 2 子站点", children.size() == 2);
            if (children.size() == 2) {
                // 子站点0 rel_start = pco0.rel_start + 4 + 0 = 68 + 4 = 72
                check("t46: Child[0].rel_start == pco0.rel_start+4",
                      children[0]->rel_start == pcos[0]->rel_start + 4);
            }
        }
    }

    // ── N-R2-5: 载波频段字典(4-1 表19) 11.963 / 6.103 文案 ──
    // 关联确认(表44) byte15 bit5-7 = 载波频段;值为 6/0 时确认 4-1 表19 文案
    {
        QByteArray body(40, '\0');
        set_bits(reinterpret_cast<quint8*>(body.data()), 15, 5, 3, 6);
        const MsduInfo m = GW_2026_MsduParser::parse(mme_msdu(0x0001, body));
        QVector<const MsduFieldNode*> cf;
        collect(m.tree, QStringLiteral("CarrierFreq"), cf);
        check("n-r2-5: 载波频段节点存在(值6)", cf.size() == 1);
        if (cf.size() == 1) {
            check("n-r2-5: 值6 文案=6 - 6.103-11.963MHz",
                  cf[0]->value == QStringLiteral("6 - 6.103-11.963MHz"));
        }
    }
    {
        QByteArray body(40, '\0');
        const MsduInfo m = GW_2026_MsduParser::parse(mme_msdu(0x0001, body));
        QVector<const MsduFieldNode*> cf;
        collect(m.tree, QStringLiteral("CarrierFreq"), cf);
        check("n-r2-5: 载波频段节点存在(值0)", cf.size() == 1);
        if (cf.size() == 1) {
            check("n-r2-5: 值0 文案=0 - 1.953-11.963MHz",
                  cf[0]->value == QStringLiteral("0 - 1.953-11.963MHz"));
        }
    }

    // ── m17: 厂商代码纯 ASCII(关联请求站点版本信息, 字节 48-49) ──
    // C++ 侧已改纯 ASCII(与 Lua 侧一致);旧值带 0x HEX4 后缀, 新值应恰为 "AB"。
    {
        QByteArray body(90, '\0');
        body[48] = 'A'; body[49] = 'B';   // 厂商代码 2 字节 ASCII
        const MsduInfo m = GW_2026_MsduParser::parse(mme_msdu(0x0000, body));
        check("m17: 关联请求 present", m.present);
        const MsduFieldNode* mf = find_first(m.tree, QStringLiteral("ManufacturerID"));
        check("m17: C++ 侧厂商代码=AB(纯 ASCII, 无 0x 后缀)",
              mf && mf->value == QStringLiteral("AB"));
    }


    // ── rfdl-le:发现列表信息单元 2B 长度小端(HDC1.0 表123/125;HDC2.0 表85) ──
    // 实抓 GW_2026 会话下版本=0 的 HRF 单跳无线发现列表帧:IE[1]=0x82(类型2 非位图,
    // 长度类型 2B)长度 04 00。旧码大端读成 1024 越界截断,邻居信道信息整段丢失。
    {
        const QByteArray real = QByteArray::fromHex(
            "01213b8701f0ff01b9200022002c6910"
            "c001001e0000000000001290000e0000000000120040006464644009820400040260a582ed1c08000025"
            "000000000000000000000000000000000000000000000000000000eb3bd8");
        const ParseResult r = parse_rf_mpdu(real);
        check("rfdl-le: 版本0帧 accept", r.accept);
        check("rfdl-le: 版本0帧委托 GW_2022", r.protocol == ProtocolVariant::GW_2022);
        check("rfdl-le: 发现列表 present", r.msdu.present);
        const MsduFieldNode* l1 = find_first(r.msdu.tree, QStringLiteral("IE[1] Len"));
        check("rfdl-le: GW_2022 IE[1] Len [16b]=4(小端)", l1 && l1->value == QStringLiteral("4"));
        check("rfdl-le: GW_2022 邻居信道信息解出",
              find_first(r.msdu.tree, QStringLiteral("IE[1] Neighbor Ch Info")) != nullptr);
        const MsduFieldNode* nt = find_first(r.msdu.tree, QStringLiteral("Neighbor[0]"));
        const MsduFieldNode* tei = nt ? find_first(nt->children, QStringLiteral("TEI")) : nullptr;
        check("rfdl-le: GW_2022 Neighbor[0] TEI=2", tei && tei->value == QStringLiteral("2"));
        // 字段树 SNR 原始档位=10(与 Lua R14 对齐);拓扑采集值:接收率 86%、SNR 取档位下限 12 dB
        const MsduFieldNode* sn = nt ? find_first(nt->children, QStringLiteral("SNR")) : nullptr;
        check("rfdl-le: GW_2022 Neighbor[0] SNR 档位=10",
              sn && sn->value.startsWith(QStringLiteral("10 ")));
        bool rate_ok = false, snr_ok = false;
        for (const auto& pr : r.msdu.topo_event.neighbor_rates)
            if (pr.first == 2 && pr.second == 86) rate_ok = true;
        for (const auto& pr : r.msdu.topo_event.neighbor_snrs)
            if (pr.first == 2 && pr.second == 12) snr_ok = true;
        check("rfdl-le: GW_2022 邻居2 接收率=86", rate_ok);
        check("rfdl-le: GW_2022 邻居2 拓扑 SNR=12dB(档位10 下限)", snr_ok);

        // rfdl-topo:无线发现列表置 DiscoverList,发送节点 TEI 取 MPDU 源 TEI(本帧=1,CCO),
        // MAC 取表123 头(字节 12 00 00 00 00 00 → 0x000000000012 按小端位域)
        const quint64 smac = get_bits(r.msdu_body, 4, 0, 48);
        check("rfdl-topo: 实抓帧 MPDU 源 TEI=1", r.mpdu.src_tei == 1);
        check("rfdl-topo: 实抓帧发送方 MAC 非 0", smac != 0);
        check("rfdl-topo: GW_2022 kind=DiscoverList",
              r.msdu.topo_event.kind == TopoEventKind::DiscoverList);
        bool node_ok = false, tei0_left = false;
        for (const auto& p : r.msdu.topo_event.nodes) {
            if (p.tei == 1 && p.mac == smac) node_ok = true;
            if (p.tei == 0) tei0_left = true;
        }
        check("rfdl-topo: GW_2022 nodes 含 {1, 发送方 MAC}", node_ok);
        check("rfdl-topo: GW_2022 TEI=0 占位已回填", !tei0_left);
        bool pair_ok = false;
        for (const auto& p : r.msdu.tei_mac_pairs)
            if (p.tei == 1 && p.mac == smac) pair_ok = true;
        check("rfdl-topo: GW_2022 tei_mac_pairs 学到 {1, MAC}", pair_ok);
        check("rfdl-topo: GW_2022 源 TEI=CCO 时 cco_mac=发送方 MAC",
              r.msdu.topo_event.cco_mac == smac);

        // 版本号注释:委托帧走 GW_2022 字段树,版本 0 须标明 HDC 1.0
        PacketEntry e;
        e.accepted = r.accept;
        e.raw_bytes = r.payload_for_log;
        e.meta = r.meta;
        e.mpdu = r.mpdu;
        e.msdu_body = r.msdu_body;
        e.msdu = r.msdu;
        e.msdu_raw_base = r.msdu_raw_base;
        e.protocol = kProtocolGw2022;
        QTreeWidgetItem root;
        GW_2022_TreeBuilder().build(&root, e);
        check("rfdl-le: 版本0 字段树注释=0 (HDC 1.0)",
              tree_value(&root, QStringLiteral("Version [4b]")) == QStringLiteral("0 (HDC 1.0)"));
    }
    // HDC 2.0(版本=1)同一发现列表:GW_2026 自身的 parse_rfdl 同样须按小端
    {
        QByteArray mpdu(16 + 72, '\0');
        mpdu[0] = 0x01; mpdu[9] = 0x20; mpdu[12] = 0x10;   // SOF / 无线 PB 大小码2=72B(表18) / 版本=1
        const quint32 fc = crc24_lsb(reinterpret_cast<const quint8*>(mpdu.constData()), 16);
        mpdu[13] = char(fc & 0xFF); mpdu[14] = char((fc >> 8) & 0xFF); mpdu[15] = char((fc >> 16) & 0xFF);
        const QByteArray msdu = QByteArray::fromHex("000000000012" "90" "820400" "040260a5");
        QByteArray body;
        body.append(char(0xC0));                              // PB 头 START|END
        body.append(QByteArray::fromHex("0100"));             // 单跳头:版本1 / 消息类型0
        body.append(char(msdu.size())); body.append(char(0));  // MSDU 长度 11bit
        body.append(msdu);
        body.append(u32le(crc32_le(reinterpret_cast<const quint8*>(msdu.constData()), msdu.size() + 4)));
        body.append(QByteArray(72 - 3 - body.size(), '\0'));
        body.append(QByteArray(3, '\0'));
        const quint32 pc = crc24_lsb(reinterpret_cast<const quint8*>(body.constData()), 72);
        body[69] = char(pc & 0xFF); body[70] = char((pc >> 8) & 0xFF); body[71] = char((pc >> 16) & 0xFF);
        mpdu.replace(16, 72, body);
        const ParseResult r = parse_rf_mpdu(mpdu);
        check("rfdl-le: HDC2.0 帧 accept 且不委托", r.accept && r.protocol == ProtocolVariant::GW_2026);
        const MsduFieldNode* l0 = find_first(r.msdu.tree, QStringLiteral("IE[0] Len"));
        check("rfdl-le: GW_2026 IE[0] Len [16b]=4(小端)", l0 && l0->value == QStringLiteral("4"));
        const MsduFieldNode* nt = find_first(r.msdu.tree, QStringLiteral("Neighbor[0]"));
        const MsduFieldNode* tei = nt ? find_first(nt->children, QStringLiteral("TEI")) : nullptr;
        check("rfdl-le: GW_2026 Neighbor[0] TEI=2", tei && tei->value == QStringLiteral("2"));
        // 源 TEI=0(无效):仍是 DiscoverList,但不学假对、不留 TEI=0 占位
        check("rfdl-topo: GW_2026 kind=DiscoverList",
              r.msdu.topo_event.kind == TopoEventKind::DiscoverList);
        check("rfdl-topo: GW_2026 源 TEI=0 不学 TEI→MAC",
              r.msdu.topo_event.nodes.isEmpty() && r.msdu.tei_mac_pairs.isEmpty());
    }
    // HDC 2.0 同帧、源 TEI=5(STA):回填 {5, MAC},不置 cco_mac
    {
        QByteArray mpdu(16 + 72, '\0');
        mpdu[0] = 0x01; mpdu[4] = 0x05; mpdu[9] = 0x20; mpdu[12] = 0x10;   // 源 TEI=5
        const quint32 fc = crc24_lsb(reinterpret_cast<const quint8*>(mpdu.constData()), 16);
        mpdu[13] = char(fc & 0xFF); mpdu[14] = char((fc >> 8) & 0xFF); mpdu[15] = char((fc >> 16) & 0xFF);
        const QByteArray msdu = QByteArray::fromHex("665544332211" "90" "820400" "040260a5");
        QByteArray body;
        body.append(char(0xC0));
        body.append(QByteArray::fromHex("0100"));
        body.append(char(msdu.size())); body.append(char(0));
        body.append(msdu);
        body.append(u32le(crc32_le(reinterpret_cast<const quint8*>(msdu.constData()), msdu.size() + 4)));
        body.append(QByteArray(72 - 3 - body.size(), '\0'));
        body.append(QByteArray(3, '\0'));
        const quint32 pc = crc24_lsb(reinterpret_cast<const quint8*>(body.constData()), 72);
        body[69] = char(pc & 0xFF); body[70] = char((pc >> 8) & 0xFF); body[71] = char((pc >> 16) & 0xFF);
        mpdu.replace(16, 72, body);
        const ParseResult r = parse_rf_mpdu(mpdu);
        const quint64 smac = get_bits(msdu, 0, 0, 48);
        check("rfdl-topo: STA 帧 accept 且源 TEI=5", r.accept && r.mpdu.src_tei == 5);
        check("rfdl-topo: GW_2026 kind=DiscoverList",
              r.msdu.topo_event.kind == TopoEventKind::DiscoverList);
        check("rfdl-topo: GW_2026 nodes={5, MAC}",
              r.msdu.topo_event.nodes.size() == 1 && r.msdu.topo_event.nodes[0].tei == 5
              && r.msdu.topo_event.nodes[0].mac == smac);
        bool pair_ok = false;
        for (const auto& p : r.msdu.tei_mac_pairs)
            if (p.tei == 5 && p.mac == smac) pair_ok = true;
        check("rfdl-topo: GW_2026 tei_mac_pairs 学到 {5, MAC}", pair_ok);
        check("rfdl-topo: STA 源不置 cco_mac", r.msdu.topo_event.cco_mac == 0);
    }

    std::printf(g_fails ? "RESULT: %d FAIL\n" : "RESULT: ALL PASS\n", g_fails);
    return g_fails ? 1 : 0;
}
