// Info 列 CRC 状态探针(截断误报 CRC OK 回归)。
// 截断帧(已收块全过、pb_crc_ok=false 且实收块少于声明块)的 Info 不得报
// CRC OK,须报 CRC 不完整(截断);PB 序号乱序导致的重组失败不得误报截断;
// 完整全好仍报 CRC OK;失败仍报 CRC FAIL(n/m);
// oks 为空不报任何 CRC 文案。OFDMA 多站分支 pb_crc_ok 未定义,
// 故不在此探针断言(另案:多站 pb_crc_ok 语义 + 截断检测)。
// Exit 0 iff every check passes.
#include <cstdio>
#include <QCoreApplication>
#include <QByteArray>
#include <QString>
#include <QVector>
#include "bplcframe.h"
#include "packetlistmodel.h"

static int g_fails = 0;
static void check(bool ok, const char* what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++g_fails;
}

// 合成 SOF 条目:默认国网 GW_2022(protocol=0)走默认分支;
// 南网 SPLC 训练/多站须显式 protocol=kProtocolNw2026 + version=2。
static PacketEntry sof_entry(int pb_num, QVector<bool> oks, bool pb_crc_ok,
                             quint8 version, quint8 raw4,
                             quint8 protocol = kProtocolGw2022, quint8 raw5 = 0) {
    PacketEntry e;
    e.accepted = true;
    e.protocol = protocol;
    e.mpdu.frame_type = 1;  // SOF
    e.mpdu.version = version;
    e.meta.is_rf = false;
    e.mpdu.net_id = 1;
    e.mpdu.src_tei = 5;
    e.mpdu.dst_tei = 0xFFF;
    e.mpdu.tmi = 9;
    e.mpdu.pb_num = pb_num;
    e.mpdu.pb_crc_oks = oks;
    e.mpdu.pb_crc_ok = pb_crc_ok;
    e.raw_bytes = QByteArray(16, 0);
    e.raw_bytes[4] = (char)raw4;
    e.raw_bytes[5] = (char)raw5;
    return e;
}

/// 合成多站 SOF 条目:raw_size 字节的 raw_bytes,1 个站点(pb_size=16,msdu 首字节 0)。
/// 南网 SPLC:raw4 bit0=多站标识,bit1-2=OFDMA 类型(0x03 → 类型1 DL-SACK 判据);
/// raw_size<=5 时无 raw_bytes[4],走默认分支(不得读 at(4),L1)。
static PacketEntry multi_entry(int raw_size, quint8 raw4) {
    PacketEntry e = sof_entry(0, {}, false, 2, 0x00, kProtocolNw2026);
    SofStationPb st;
    st.tei = 2;
    st.pb_size = 16;
    st.msdu = QByteArray(1, char(0));
    e.mpdu.sof_stations.append(st);
    e.raw_bytes = QByteArray(raw_size, 0);
    if (raw_size > 5) e.raw_bytes[4] = (char)raw4;
    return e;
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    PacketListModel model;
    model.append_packets(QVector<PacketEntry>{
        sof_entry(2, {true}, false, 1, 0x00),        // 0: 截断全好(默认分支)
        sof_entry(2, {true, true}, true, 1, 0x00),   // 1: 完整全好
        sof_entry(2, {true, false}, false, 1, 0x00), // 2: 块 CRC 失败
        sof_entry(2, {}, false, 1, 0x00),            // 3: oks 为空
        sof_entry(2, {true, true}, false, 1, 0x00),  // 4: PB 序号乱序/重组失败
        sof_entry(2, {true}, false, 2, 0x02, kProtocolNw2026),        // 5: 南网训练分支截断
        sof_entry(2, {true}, true, 2, 0x02, kProtocolNw2026),         // 6: 南网训练分支完整
        multi_entry(16, 0x03),                       // 7: 南网多站 DL-SACK(正常多站)
        multi_entry(4, 0x00),                        // 8: L1 多站截断(raw 4B)
        // 9: 国网实帧回归(GW_2026 选协议/HDC1.0 版,src TEI=2 → raw4=0x02,raw5=0x10):
        // byte4 是源 TEI 低字节,不得误标训练帧(MIMO)
        sof_entry(1, {true}, true, 0, 0x02, kProtocolGw2026, 0x10),
        sof_entry(0, {}, false, 2, 0x02, kProtocolNw2026, 0x01),      // 10: 南网 Bitloading 训练
        sof_entry(0, {}, false, 1, 0x02, kProtocolNw2026),            // 11: 南网 BPLC 版不套 SPLC 训练判据
    });
    {
        // 12/13: 国网多站 OFDMA/TDA 下行,raw4 故意放南网类型坐标
        // (0x07=南网类型3 UL-SACK / 0x05=南网类型2 trigger),不得按南网坐标标注
        PacketEntry gw_ofdma = multi_entry(16, 0x07);
        gw_ofdma.protocol = kProtocolGw2026;
        gw_ofdma.mpdu.version = 1;
        gw_ofdma.mpdu.sof_data_type = 2;
        PacketEntry gw_tda = multi_entry(16, 0x05);
        gw_tda.protocol = kProtocolGw2026;
        gw_tda.mpdu.version = 1;
        gw_tda.mpdu.sof_data_type = 3;
        model.append_packets(QVector<PacketEntry>{gw_ofdma, gw_tda});
    }
    model.set_display_filter(QString());
    const auto info = [&](int row) {
        return model.data(model.index(row, PacketListModel::COL_INFO), Qt::DisplayRole).toString();
    };
    const QString trunc = info(0);
    check(trunc.contains(QStringLiteral("CRC 不完整")) && !trunc.contains(QStringLiteral("CRC OK")),
          "info truncated all-good reports incomplete, not CRC OK");
    check(info(1).contains(QStringLiteral("CRC OK")), "info complete all-good CRC OK unchanged");
    check(info(2).contains(QStringLiteral("CRC FAIL(1/2)")) && !info(2).contains(QStringLiteral("CRC OK")),
          "info block fail CRC FAIL unchanged");
    check(!info(3).contains(QStringLiteral("CRC")), "info empty oks no CRC claim");
    check(info(4).contains(QStringLiteral("CRC 不完整（重组失败）"))
              && !info(4).contains(QStringLiteral("截断"))
              && !info(4).contains(QStringLiteral("CRC OK")),
          "info PB reassembly failure is not reported as truncation");
    check(info(5).contains(QStringLiteral("CRC 不完整（截断）"))
              && !info(5).contains(QStringLiteral("CRC OK")),
          "info training branch truncated reports incomplete");
    check(info(6).contains(QStringLiteral("CRC OK")), "info training branch complete CRC OK");
    check(info(7).contains(QStringLiteral("DL-OFDMA SACK")),
          "info multi-station DL-SACK unchanged by length guard");
    check(info(8).contains(QStringLiteral("NetID=0x000001")) &&
              !info(8).contains(QStringLiteral("DL-OFDMA")),
          "L1 truncated multi-station frame falls back, no raw_bytes.at(4) read");
    check(info(5).contains(QStringLiteral("训练帧(MIMO)")),
          "NW SPLC training frame still labelled MIMO");
    check(!info(9).contains(QStringLiteral("训练帧")) &&
              info(9).contains(QStringLiteral("TMI=9")),
          "GW src TEI bit1 set is not a training frame");
    check(info(10).contains(QStringLiteral("训练帧(Bitloading)")),
          "NW SPLC training frame bitloading labelled");
    check(!info(11).contains(QStringLiteral("训练帧")),
          "NW BPLC version frame not labelled SPLC training");
    check(info(12).contains(QStringLiteral("OFDMA下行")) &&
              !info(12).contains(QStringLiteral("UL-OFDMA")),
          "GW OFDMA downlink by sof_data_type, not NW byte4 type");
    check(info(13).contains(QStringLiteral("TDA下行")) &&
              !info(13).contains(QStringLiteral("trigger")),
          "GW TDA downlink by sof_data_type, not NW byte4 type");

    std::printf("RESULT: %s (%d failures)\n", g_fails == 0 ? "ALL PASS" : "FAIL", g_fails);
    return g_fails == 0 ? 0 : 1;
}
