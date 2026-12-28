/**
 * @file frame_palette.h
 * @brief 帧类型配色唯一实现:帧列表(PacketListModel)与信道示波器共用
 * @details 帧列表按行前景色区分帧类型,示波器按列主导帧型着色;两处
 *          同一帧同一颜色,看示波器色块即可对上表格行。CRC 失败红与
 *          DROP 灰同样只在此处定义。
 */
#ifndef BPLC_FRAME_PALETTE_H
#define BPLC_FRAME_PALETTE_H

#include <QColor>
#include "bplcframe.h"

namespace frame_palette {

/// @brief CRC 失败/校验未过红(表格整行红、示波器错误标记)
inline QColor crc_fail() { return QColor(224, 64, 64); }
/// @brief DROP 行灰(未被接受的帧)
inline QColor dropped() { return QColor(128, 128, 128); }
/// @brief 其他/未分类帧型灰
inline QColor other() { return QColor(170, 170, 170); }

/// @brief 帧类型基础色(不含 CRC/ACK 失败、管理消息、业务 ID 的覆盖色)
inline QColor frame_type(MpduFrameType t) {
    switch (t) {
        case MpduFrameType::Beacon: return QColor(86, 156, 214);   // 信标:蓝
        case MpduFrameType::Sof:    return QColor(106, 153, 78);   // SOF:绿
        case MpduFrameType::Ack:    return QColor(196, 181, 79);   // 选择确认:黄
        case MpduFrameType::Coord:  return QColor(140, 110, 190);  // 网间协调:紫(非异常,不用红)
        // 搜索/切换:规范定界符仅定义 0-3,5/6 按自定义类型保留着色,
        // 沿用示波器原青/玫红,表格同步生效
        case MpduFrameType::Search: return QColor(0x06, 0xB6, 0xD4);  // 搜索:青
        case MpduFrameType::Switch: return QColor(0xF4, 0x3F, 0x5E);  // 切换:玫红
    }
    return other();
}

}  // namespace frame_palette

#endif  // BPLC_FRAME_PALETTE_H
