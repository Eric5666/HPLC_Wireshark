/// @file review_cases.h
/// @brief HDC2.0 协议复核回归:聚合边界、表21/31/36/79/98字段。
#ifndef GW2026_REVIEW_CASES_H
#define GW2026_REVIEW_CASES_H

#include <string>

#include "crc.h"
#include "fieldtools.h"
#include "common/msdu_crc_state.h"
#include "gw_protocol/gw_2026/gw_2026_msdu_parser.h"
#include "gw_protocol/gw_2026/beacon/gw_2026_beacon_parser.h"

static const MsduFieldNode* review_node(const QVector<MsduFieldNode>& nodes, const char* prefix) {
    for (const auto& n : nodes) {
        if (n.name.startsWith(QLatin1String(prefix))) return &n;
        if (const auto* found = review_node(n.children, prefix)) return found;
    }
    return nullptr;
}

static const MsduFieldNode* review_node_utf8(const QVector<MsduFieldNode>& nodes, const char* prefix) {
    const QString want = QString::fromUtf8(prefix);
    for (const auto& n : nodes) {
        if (n.name.startsWith(want)) return &n;
        if (const auto* found = review_node_utf8(n.children, prefix)) return found;
    }
    return nullptr;
}

static void review_put_le(QByteArray& b, int off, quint32 value, int size) {
    for (int i = 0; i < size; ++i) b[off + i] = char(value >> (8 * i));
}

static void review_crc24(QByteArray& b, int off, int len) {
    const quint32 crc = crc24_lsb(reinterpret_cast<const quint8*>(b.constData()) + off, len);
    review_put_le(b, off + len - 3, crc, 3);
}

static QByteArray review_mac(quint16 type, const QByteArray& data, bool aggregate = false) {
    QByteArray b(20 + data.size() + 4, 0);
    b[4] = aggregate ? char(0x20) : 0;
    review_put_le(b, 8, 4 + data.size(), 2);
    review_put_le(b, 16, type, 2);
    b.replace(20, data.size(), data);
    review_put_le(b, b.size() - 4,
                  crc32_le(reinterpret_cast<const quint8*>(b.constData()) + 16, b.size() - 16), 4);
    return b;
}

static ParseResult review_parse(const QByteArray& mpdu) {
    BplcFrame frame;
    frame.meta.from_raw = true;
    frame.data = QByteArray(1, 0) + mpdu;
    GW_2026_Parser parser;
    MsduState state;
    ParseFilter filter;
    return parser.parse(frame, state, filter);
}

static QByteArray review_sof(const QByteArray& data) {
    QByteArray b(16 + 520, 0);
    b[0] = 1;
    b[12] = 0x10;
    b[16] = char(0xC0);
    b.replace(17, data.size(), data);
    review_crc24(b, 0, 16);
    review_crc24(b, 16, 520);
    return b;
}

static QByteArray review_short_mac(bool aggregate) {
    QByteArray b(4 + 20 + 4, 0);
    b[0] = 1;
    b[1] = char(129);  // IPv4,20B头
    b[2] = 20;
    b[3] = aggregate ? char(0x80) : 0;
    b[4] = 0x45;
    review_put_le(b, b.size() - 4,
                  crc32_le(reinterpret_cast<const quint8*>(b.constData()) + 4, b.size() - 4), 4);
    return b;
}

static void review_cases() {
    // 首/中/末子帧混合头格式,聚合标识1/1/0,末帧必须被解析。
    const QByteArray standard = review_mac(0x004F, QByteArray::fromHex("0100"));
    const QByteArray aggregate_standard = review_mac(0x004F, QByteArray::fromHex("0100"), true);
    for (bool short_head : {false, true}) {
        const QByteArray first = short_head ? review_short_mac(true) : aggregate_standard;
        const QByteArray last = short_head ? review_short_mac(false) : standard;
        const auto r = review_parse(review_sof(first + aggregate_standard + last));
        check("Review aggregate 3 frames accepted", r.accept);
        check("Review aggregate last frame displayed", tree_has_name(r.msdu.tree, "Aggregate MAC Frame[1]"));
        check("Review aggregate summary counts 3", r.msdu.summary.contains(QStringLiteral("3 帧")));
        const auto two = review_parse(review_sof(first + last));
        check("Review aggregate 2 frames unchanged", tree_has_name(two.msdu.tree, "Aggregate MAC Frame[0]"));
        check("Review no extra frame from padding", !tree_has_name(two.msdu.tree, "Aggregate MAC Frame[1]"));
    }
    QByteArray bad = aggregate_standard;
    bad[bad.size() - 1] ^= 1;
    const auto rejected_crc = review_parse(review_sof(bad + standard));
    check("Review bad first CRC retains evidence", msdu_crc_state(rejected_crc.msdu) == MsduCrcState::Fail);
    check("Review bad first CRC no negative-offset subframe", !tree_has_name(rejected_crc.msdu.tree, "Aggregate MAC Frame[0]"));
    check("Review bad first CRC no learning", rejected_crc.msdu.tei_mac_pairs.isEmpty()
          && rejected_crc.msdu.topo_extra_events.isEmpty());
    const auto bad_middle = review_parse(review_sof(aggregate_standard + bad + standard));
    check("Review bad middle CRC stops safely", !tree_has_name(bad_middle.msdu.tree, "Aggregate MAC Frame[0]"));
    QByteArray truncated = aggregate_standard;
    truncated[8] = char(0xFF); truncated[9] = 7;
    const auto short_frame = review_parse(review_sof(aggregate_standard + truncated));
    check("Review truncated declared length no subframe", !tree_has_name(short_frame.msdu.tree, "Aggregate MAC Frame[0]"));

    // 表36:两个网络条目,每条10B;表31:6B;表21 bit4与管理区byte16。
    QByteArray beacon(16 + 136, 0);
    beacon[9] = 0x20;
    beacon[12] = 0x10;
    beacon[16 + 13] = 0x10;
    beacon[16 + 16] = 2;
    beacon[16 + 17] = 8;
    beacon[16 + 18] = 23;
    const QByteArray networks = QByteArray::fromHex("213412010203040506040578561112131415160601");
    beacon.replace(16 + 19, networks.size(), networks);
    const int rf_entry = 16 + 19 + networks.size();
    beacon[rf_entry] = 4;
    beacon[rf_entry + 1] = 8;
    beacon.replace(rf_entry + 2, 6, QByteArray::fromHex("023978563412"));
    auto finish_beacon = [](QByteArray& b) {
        review_put_le(b, 16 + 129, crc32_le(reinterpret_cast<const quint8*>(b.constData()) + 16, 133), 4);
        review_crc24(b, 16, 136);
        review_crc24(b, 0, 16);
    };
    finish_beacon(beacon);
    const auto r = review_parse(beacon);
    check("Review beacon accepted", r.accept && r.beacon.present);
    check("Review beacon scalar item count byte16", r.mpdu.beacon_item_num == 2);
    const auto* tf = review_node(r.beacon.tree, "DiscoverListTFEn [");
    check("Review discovery TF parsed and mapped", tf && tf->value == QLatin1String("1") && tf->rel_start == 13);
    const auto* count = review_node(r.beacon.tree, "NetworkCount [");
    check("Review multi-network count", count && count->value == QLatin1String("2"));
    const auto* second = review_node(r.beacon.tree, "Network[1]");
    const auto* id = second ? review_node(second->children, "NetworkID [") : nullptr;
    check("Review second network ID", id && id->value.contains(QLatin1String("5678")));
    check("Review second network highlight", id && id->rel_start == 30 && id->rel_len == 2);
    const auto* channel = review_node(r.beacon.tree, "TargetChannel [");
    check("Review table31 target channel", channel && channel->value == QLatin1String("57"));
    const auto* time = review_node(r.beacon.tree, "ChSwitchRemainTime [");
    check("Review table31 switch time", time && time->value.startsWith(QLatin1String("305419896")));
    // 缩短0x08内容,后续条目不应被当成第二个网络的一部分。
    beacon[16 + 18] = 5;
    finish_beacon(beacon);
    const auto short_network = GW_2026_BeaconParser::parse_beacon(beacon, false);
    check("Review truncated network marked", review_node(short_network.tree, "Truncated") != nullptr);
    check("Review truncated network not fabricated", review_node(short_network.tree, "Network[0]") == nullptr);

    // 表26 频段通知条目 0x02:此前零探针覆盖,同时验证条目长度不越界。
    QByteArray band_beacon(16 + 136, 0);
    band_beacon[9] = 0x20;
    band_beacon[12] = 0x10;
    band_beacon[16 + 16] = 1;
    band_beacon[16 + 17] = 2;
    band_beacon[16 + 18] = 7;
    band_beacon.replace(16 + 19, 5, QByteArray::fromHex("0378563412"));
    finish_beacon(band_beacon);
    const auto band = review_parse(band_beacon);
    const auto* target_band = review_node(band.beacon.tree, "TargetBand [");
    const auto* band_time = review_node(band.beacon.tree, "SwitchRemainTime [");
    check("Review table26 target band", target_band && target_band->value.startsWith(QLatin1String("3")));
    check("Review table26 switch time", band_time && band_time->value.startsWith(QLatin1String("305419896")));

    for (int edge : {1, 2}) {
        QByteArray body(10, 0);
        body[1] = char(edge << 4);
        body[2] = 0;  // 无差值(null 口径:la+lb+lc = total = 0)
        const auto info = GW_2026_MsduParser::parse(review_mac(0x000C, body));
        const auto* n = review_node(info.tree, "EdgeInfo [");
        check("Review zero-cross edge parsed", n && n->value.startsWith(QString::number(edge)));
        const auto* reserved = review_node(info.tree, "RSV0 [2b]");
        check("Review zero-cross edge not reserved", reserved && reserved->value == QLatin1String("0"));
    }
    for (int band : {0, 5, 6}) {
        QByteArray body(4, 0);
        body[3] = char(band << 2);
        const auto info = GW_2026_MsduParser::parse(review_mac(0x0011, body));
        const auto* n = review_node(info.tree, "TrainSeqFreqBand [");
        const char* expected = band == 0 ? "1.953~11.96 MHz" : band == 5 ? "0.781~11.96 MHz" : "6.08~11.962 MHz";
        check("Review training frequency uses table98", n && n->value.endsWith(QLatin1String(expected)));
    }
    // 表100:载荷调制参数 5bit,bit7 为低位(旧清单 9.7 方向相反;首字节 bit7 是该值 bit0,次字节 bit0-3 为高位)。
    // sat[0]=0x80/0x01: bit7=1 | bit0-3=1 -> 3;0x80/0x00 -> 1。
    for (const auto& pair : {QByteArray::fromHex("8001"), QByteArray::fromHex("8000")}) {
        QByteArray body(3, 0);
        body[0] = 0x04;  // BRU SNR 无效, SAT 配置长度 = 2
        body[1] = pair[0];
        body[2] = pair[1];
        const auto info = GW_2026_MsduParser::parse(review_mac(0x0015, body));
        const auto* tmi = review_node_utf8(info.tree, "Payload Mod Param [5b]");
        if (!tmi) tmi = review_node_utf8(info.tree, "载荷调制参数 [5b]");
        const auto* gain = review_node(info.tree, "Data Payload Gain [4b]");
        const int expect = pair[1] == 0x01 ? 3 : 1;
        const std::string label = QString("Review table100 payload modulation bit7 is LSB [%1]")
                                      .arg(tmi ? tmi->value : QStringLiteral("<null>")).toStdString();
        check(label.c_str(), tmi && tmi->value == QString::number(expect));
        check("Review table100 payload gain high nibble", gain && gain->value == QLatin1String("0"));
    }
    // BRU SNR 有效:报文 byte1-4 为 BRU SNR 表,载荷调制参数整段后移 4 字节(byte5 bit7/byte6 bit0-3),
    // 不是后移 1 字节;此处锁死该偏移。
    {
        QByteArray body(7, 0);
        body[0] = 0x05;  // BRU SNR 有效, SAT 配置长度 = 2
        body[1] = 0x11; body[2] = 0x22; body[3] = 0x33; body[4] = 0x44;
        body[5] = char(0x80);  // SAT 块 byte0: bit7 = 1(低位)
        body[6] = 0x01;        // SAT 块 byte1: bit0-3 = 1(高 4 位) -> 3; bit4-7 = 增益 0
        const auto info = GW_2026_MsduParser::parse(review_mac(0x0015, body));
        const auto* tmi = review_node_utf8(info.tree, "Payload Mod Param [5b]");
        if (!tmi) tmi = review_node_utf8(info.tree, "载荷调制参数 [5b]");
        check("Review table100 BRU-valid shifts SAT block by 4B",
              tmi && tmi->value == QLatin1String("3"));
    }
}
#endif
