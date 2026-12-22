/// @file info_text.h
/// @brief 列表 Info 列文案唯一实现(界面 PacketListModel 与 CSV 导出共用,逐字一致)
/// @details 信标:NetID/src/ts + 速率段 + PBSize;SOF 按解析器填的 sof_kind 分多站/训练/默认,
///          均附 PB CRC 文案(CRC OK / CRC FAIL(n/m) / CRC 不完整);未接受帧为丢弃原因。
#pragma once
#include "pb_crc_text.h"

namespace pbcrc {

inline QString info_text(const PacketEntry& e) {
    if (!e.accepted) return e.reason;
    QString nid = QString::number(e.mpdu.net_id, 16).toUpper().rightJustified(6, QChar('0'));
    if (e.mpdu.frame_type == quint8(MpduFrameType::Beacon)) {
        // 信标帧 Info:载波(HPLC)显示 TMI + PBNum(单块恒 1,信标 FCH 无 PBNum 字段)
        // + PBSize;无线(HRF)显示 MCS + Option + PBSize(无线不显示 PBNum)。
        // pb_size<=0(查表无效)时省略 PBSize 段,不占位瞎显。
        // ts 保留:信标时间戳是网络基准时间,有业务意义。
        QString info = QStringLiteral("NetID=0x%1 src=%2 ts=%3 ")
                       .arg(nid).arg(e.mpdu.src_tei).arg(e.meta.timestamp)
                       + phy_rate_text(e);
        if (!e.meta.is_rf)
            info += QStringLiteral(" PBNum=1");
        info += pb_size_text(e.mpdu);
        return info;
    }
    if (e.mpdu.frame_type == quint8(MpduFrameType::Sof)) {
        // SOF 分类由解析器按自家坐标填写(MpduInfo::sof_kind),
        // Info 列只按分类显示文案:不读 raw_bytes、不按
        // protocol/version/is_rf 判国网/南网训练/多站。
        using SofKind = MpduInfo::SofKind;
        QString kind;   // 多站类文案;空=非多站类
        switch (e.mpdu.sof_kind) {
            case SofKind::GwOfdmaDownlink: kind = trl::L("OFDMA下行"); break;
            case SofKind::GwTdaDownlink:   kind = trl::L("TDA下行"); break;
            case SofKind::NwDlOfdma:       kind = trl::L("DL-OFDMA"); break;
            case SofKind::NwDlOfdmaSack:   kind = trl::L("DL-OFDMA SACK"); break;
            case SofKind::NwUlOfdmaData:   kind = trl::L("UL-OFDMA 数据帧"); break;
            case SofKind::NwUlOfdmaDataNeedsTrigger:
                kind = trl::L("UL-OFDMA 数据帧（需触发）"); break;
            case SofKind::NwUlOfdmaTrigger: kind = trl::L("UL-OFDMA trigger"); break;
            case SofKind::NwUlOfdmaSack:    kind = trl::L("UL-OFDMA SACK"); break;
            default: break;
        }
        if (!kind.isEmpty()) {
            // 逐站按序列号落位判定:CRC 失败 > 缺块(k) > 序号异常 > 乱序已重排 > OK
            const QString crc_str = multi_station_crc_text(e.mpdu, pb_seq_mask(e));
            return QStringLiteral("NetID=0x%1 src=%2 dst=%3 %4")
                   .arg(nid).arg(e.mpdu.src_tei).arg(e.mpdu.dst_tei)
                   .arg(kind)
                   + (crc_str.isEmpty() ? QString() : QStringLiteral(" ") + crc_str);
        }
        if (e.mpdu.sof_kind == SofKind::TrainingMimo
            || e.mpdu.sof_kind == SofKind::TrainingBitloading) {
            // CRC 状态:oks 为空不断言 CRC OK(避免与红行矛盾)。
            // pb_crc_ok=false 还可能是 PB 序号乱序导致的重组失败，
            // 只有已收块少于声明块时才标记为截断。
            const QString crc_str = single_station_crc_text(e.mpdu, pb_seq_mask(e));
            return QStringLiteral("NetID=0x%1 src=%2 dst=%3 %4 PBNum=%5")
                   .arg(nid).arg(e.mpdu.src_tei).arg(e.mpdu.dst_tei)
                   .arg(e.mpdu.sof_kind == SofKind::TrainingBitloading
                            ? trl::L("训练帧(Bitloading)")
                            : trl::L("训练帧(MIMO)"))
                   .arg(e.mpdu.pb_num)
                   + (crc_str.isEmpty() ? QString() : QStringLiteral(" ") + crc_str);
        }
        // 默认情况 (含其他 SOF 帧)
        {
            // CRC 状态:同训练分支，区分载荷截断和 PB 重组失败。
            const QString crc_str = single_station_crc_text(e.mpdu, pb_seq_mask(e));
            QString msdu = e.msdu_body.isEmpty() ? QString() :
                           QStringLiteral(" MSDU[%1B]").arg(e.msdu_body.size());
            // 载波:TMI + PBNum + PBSize;无线:MCS + Option + PBNum + PBSize
            return QStringLiteral("NetID=0x%1 src=%2 dst=%3 %4 PBNum=%5")
                   .arg(nid).arg(e.mpdu.src_tei).arg(e.mpdu.dst_tei)
                   .arg(phy_rate_text(e))
                   .arg(e.mpdu.pb_num)
                   + pb_size_text(e.mpdu)
                   + (crc_str.isEmpty() ? QString() : QStringLiteral(" ") + crc_str)
                   + msdu;
        }
    }
    return QStringLiteral("NetID=0x%1 src=%2 dst=%3")
           .arg(nid).arg(e.mpdu.src_tei).arg(e.mpdu.dst_tei);
}

}  // namespace pbcrc
