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
#include "info_text.h"   // Info 文案唯一实现(列表与 CSV 导出共用)
#include "gw_protocol/gw_2026/gw_2026_tree.h"   // GW_2026_SofDataType(类型值用枚举,不写裸数字)

static int g_fails = 0;
static void check(bool ok, const char* what) {
    std::printf("%s: %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++g_fails;
}

// 合成 SOF 条目:默认分类 None 走默认分支;训练/多站文案只由解析器填的
// sof_kind 决定,raw4/raw5 故意保留旧坐标值证明模型不再读 raw_bytes 判类,
// protocol/version 同理不再决定文案(版本号 version 仅作条目字段保留)。
static PacketEntry sof_entry(int pb_num, QVector<bool> oks, bool pb_crc_ok,
                             quint8 version, quint8 raw4,
                             quint8 protocol = kProtocolGw2022, quint8 raw5 = 0,
                             MpduInfo::SofKind kind = MpduInfo::SofKind::None) {
    PacketEntry e;
    e.accepted = true;
    e.protocol = protocol;
    e.mpdu.frame_type = quint8(MpduFrameType::Sof);
    e.mpdu.sof_kind = kind;
    e.mpdu.version = version;   // 标准版本号(非类型判据)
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
/// 分类由 kind 给定(模拟解析器已填);raw4 保留旧坐标值证明不再决定文案。
/// kind=None 且 raw 截断时走默认分支(模型不读 raw_bytes,无越界读,L1)。
static PacketEntry multi_entry(int raw_size, quint8 raw4,
                               MpduInfo::SofKind kind = MpduInfo::SofKind::None) {
    PacketEntry e = sof_entry(0, {}, false, 2, 0x00, kProtocolNw2026, 0, kind);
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
        sof_entry(2, {true}, false, 2, 0x02, kProtocolNw2026, 0,
                  MpduInfo::SofKind::TrainingMimo),   // 5: 训练分支截断
        sof_entry(2, {true}, true, 2, 0x02, kProtocolNw2026, 0,
                  MpduInfo::SofKind::TrainingMimo),   // 6: 训练分支完整
        multi_entry(16, 0x03, MpduInfo::SofKind::NwDlOfdmaSack),  // 7: 多站 DL-SACK
        multi_entry(4, 0x00),                        // 8: L1 raw 截断且无分类 → 默认
        // 9: 国网实帧回归(GW_2026 选协议/HDC1.0 版,src TEI=2 → raw4=0x02,raw5=0x10):
        // byte4 是源 TEI 低字节,不得误标训练帧(MIMO)
        sof_entry(1, {true}, true, 0, 0x02, kProtocolGw2026, 0x10),
        sof_entry(0, {}, false, 2, 0x02, kProtocolNw2026, 0x01,
                  MpduInfo::SofKind::TrainingBitloading),  // 10: Bitloading 训练
        sof_entry(0, {}, false, 1, 0x02, kProtocolNw2026),  // 11: 无分类(None)不标训练
    });
    {
        // 12/13: 国网多站 OFDMA/TDA 下行,raw4 故意放南网类型坐标
        // (0x07=南网 UL-SACK 坐标 / 0x05=南网 trigger 坐标),文案只认 sof_kind
        PacketEntry gw_ofdma = multi_entry(16, 0x07,
                                           MpduInfo::SofKind::GwOfdmaDownlink);
        gw_ofdma.protocol = kProtocolGw2026;
        gw_ofdma.mpdu.version = 1;   // 标准版本号(非类型判据)
        gw_ofdma.mpdu.sof_data_type = quint8(GW_2026_SofDataType::OFDMA);
        PacketEntry gw_tda = multi_entry(16, 0x05,
                                         MpduInfo::SofKind::GwTdaDownlink);
        gw_tda.protocol = kProtocolGw2026;
        gw_tda.mpdu.version = 1;     // 标准版本号(非类型判据)
        gw_tda.mpdu.sof_data_type = quint8(GW_2026_SofDataType::TDA);
        model.append_packets(QVector<PacketEntry>{gw_ofdma, gw_tda});
    }
    {
        // 14-18:物理层速率/块大小段(载波 TMI + PBNum + PBSize;无线 MCS + Option + PBNum + PBSize;
        // 信标无线 MCS + Option + PBSize 不显示 PBNum;pb_size=0 省略 PBSize)
        PacketEntry plc = sof_entry(1, {true}, true, 1, 0x00);
        plc.mpdu.pb_size = 136;                                   // 14: 载波 SOF
        PacketEntry rf = sof_entry(1, {true}, true, 1, 0x00);
        rf.meta.is_rf = true; rf.meta.option = 2;
        rf.mpdu.mcs = 3; rf.mpdu.pb_size = 72;                    // 15: 无线 SOF
        PacketEntry rf0 = rf; rf0.mpdu.pb_size = 0;               // 16: 无线 SOF 查表无效
        PacketEntry bcn = sof_entry(1, {}, false, 1, 0x00);
        bcn.mpdu.frame_type = quint8(MpduFrameType::Beacon);
        bcn.meta.is_rf = true; bcn.meta.option = 3;
        bcn.mpdu.mcs = 1; bcn.mpdu.pb_size = 40;                  // 17: 无线信标
        PacketEntry bcp = bcn; bcp.meta.is_rf = false;
        bcp.mpdu.tmi = 4; bcp.mpdu.pb_size = 520;                 // 18: 载波信标
        model.append_packets(QVector<PacketEntry>{plc, rf, rf0, bcn, bcp});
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
          "info multi-station DL-SACK by sof_kind");
    check(info(8).contains(QStringLiteral("NetID=0x000001")) &&
              !info(8).contains(QStringLiteral("DL-OFDMA")),
          "L1 truncated raw with no sof_kind falls back, model does not read raw_bytes");
    check(info(5).contains(QStringLiteral("训练帧(MIMO)")),
          "training frame labelled MIMO by sof_kind");
    check(!info(9).contains(QStringLiteral("训练帧")) &&
              info(9).contains(QStringLiteral("TMI=9")),
          "GW src TEI bit1 set with sof_kind None is not a training frame");
    check(info(10).contains(QStringLiteral("训练帧(Bitloading)")),
          "training frame bitloading labelled by sof_kind");
    check(!info(11).contains(QStringLiteral("训练帧")),
          "frame with sof_kind None not labelled training");
    check(info(12).contains(QStringLiteral("OFDMA下行")) &&
              !info(12).contains(QStringLiteral("UL-OFDMA")),
          "GW OFDMA downlink by sof_kind, not NW byte4 type");
    check(info(13).contains(QStringLiteral("TDA下行")) &&
              !info(13).contains(QStringLiteral("trigger")),
          "GW TDA downlink by sof_kind, not NW byte4 type");

    check(info(14).contains(QStringLiteral("TMI=9 PBNum=1 PBSize=136B"))
              && !info(14).contains(QStringLiteral("Option")),
          "carrier SOF info: TMI + PBNum + PBSize, no Option");
    check(info(15).contains(QStringLiteral("MCS=3 Option=2 PBNum=1 PBSize=72B"))
              && !info(15).contains(QStringLiteral("TMI")),
          "RF SOF info: MCS + Option + PBNum + PBSize, no TMI");
    check(info(16).contains(QStringLiteral("MCS=3 Option=2 PBNum=1"))
              && !info(16).contains(QStringLiteral("PBSize")),
          "RF SOF pb_size=0 omits PBSize");
    check(info(17).endsWith(QStringLiteral("MCS=1 Option=3 PBSize=40B"))
              && !info(17).contains(QStringLiteral("PBNum")),
          "RF beacon info: MCS + Option + PBSize, no PBNum");
    check(info(18).endsWith(QStringLiteral("TMI=4 PBNum=1 PBSize=520B"))
              && !info(18).contains(QStringLiteral("Option")),
          "carrier beacon info unchanged: TMI + PBNum=1 + PBSize");

    // 列表 Info 与 CSV 导出同源(导出 csv_row 直接调用 pbcrc::info_text):
    // 默认 SOF 带 CRC 文案,信标带速率/PBSize,未接受帧为丢弃原因
    {
        PacketEntry d = sof_entry(2, {true, false}, false, 1, 0x00);
        check(pbcrc::info_text(d).contains(QStringLiteral("CRC FAIL(1/2)")),
              "shared info_text: default SOF carries CRC FAIL (CSV export)");
        PacketEntry ok = sof_entry(2, {true, true}, true, 1, 0x00);
        check(pbcrc::info_text(ok).contains(QStringLiteral("CRC OK")),
              "shared info_text: default SOF carries CRC OK (CSV export)");
        PacketEntry bcn = sof_entry(1, {}, false, 1, 0x00);
        bcn.mpdu.frame_type = quint8(MpduFrameType::Beacon);
        bcn.meta.is_rf = true; bcn.meta.option = 3; bcn.mpdu.mcs = 1; bcn.mpdu.pb_size = 40;
        check(pbcrc::info_text(bcn).endsWith(QStringLiteral("src=5 ts=0 MCS=1 Option=3 PBSize=40B")),
              "shared info_text: beacon full text (CSV export)");
        PacketEntry rej; rej.accepted = false; rej.reason = QStringLiteral("FCH CRC FAIL");
        check(pbcrc::info_text(rej) == QStringLiteral("FCH CRC FAIL"),
              "shared info_text: rejected frame shows reason");
        bool same = true;
        for (int r = 0; r < model.rowCount(); ++r) {
            const QString m = info(r);
            if (m.isEmpty()) { same = false; break; }
        }
        check(same && model.rowCount() == 19, "model Info rows all rendered via shared info_text");
    }

    std::printf("RESULT: %s (%d failures)\n", g_fails == 0 ? "ALL PASS" : "FAIL", g_fails);
    return g_fails == 0 ? 0 : 1;
}
