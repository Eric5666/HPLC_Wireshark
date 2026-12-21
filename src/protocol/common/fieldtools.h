/// @file fieldtools.h
/// @brief 位域取值/设置 + 通用十六进制/MAC 格式化(协议无关公共工具)
/// @details 从原 fieldspec.h 抽取的纯位域工具。位序为 LSB(与 Python BitDefine 一致):
///          start_byte/start_bit 为起始坐标,bit_len 为位长,跨字节按位连续。
#ifndef BPLC_FIELDTOOLS_H
#define BPLC_FIELDTOOLS_H

#include <QByteArray>
#include <QString>

#include "mac_format.h"  // 48-bit MAC 格式化唯一实现(src/common)

/// 取位域值(LSB 位序)
/// @warning 裸指针版,不做边界检查:调用方须自行保证
///          [start_byte,start_bit) 起 bit_len 位全在缓冲区内,否则越界读。
///          需要边界检查时用 QByteArray 版 get_bits(越界返回 0)。
inline quint64 get_bits_unchecked(const quint8* d, int start_byte, int start_bit, int bit_len) {
    quint64 v = 0;
    int total = start_byte * 8 + start_bit;
    for (int i = 0; i < bit_len; ++i) {
        int byte = (total + i) / 8;
        int bit  = (total + i) % 8;
        if ((d[byte] >> bit) & 1) v |= (1ULL << i);
    }
    return v;
}

inline quint64 get_bits(const QByteArray& d, int start_byte, int start_bit, int bit_len) {
    // 集中边界检查(新 H1):越界返回 0,不读出缓冲区;bit_len>64 顺带挡住
    // 1ULL<<i 的移位 UB(M2 的 QByteArray 路径)。裸指针版
    // get_bits_unchecked 不做检查,调用方如需区分"真 0"与"越界"须自行先查长度。
    // last_byte 用 qint64 算:int 加法在 start_byte=INT_MAX-2 时会溢出回绕成
    // 负数、绕过检查(UBSan 已复现),改 64 位后超大偏移直接返 0。
    if (start_byte < 0 || start_bit < 0 || bit_len <= 0 || bit_len > 64)
        return 0;   // 越界:返回 0,由调用方的长度检查决定是否标记"截断"
    const qint64 last_byte = qint64(start_byte) + (qint64(start_bit) + bit_len - 1) / 8;
    if (last_byte >= d.size())
        return 0;   // 越界:返回 0,由调用方的长度检查决定是否标记"截断"

    return get_bits_unchecked(reinterpret_cast<const quint8*>(d.constData()),
                    start_byte, start_bit, bit_len);
}

/// 置位域值(LSB 位序),仅修改 [start_byte,start_bit) 起的 bit_len 位
inline void set_bits(quint8* d, int start_byte, int start_bit, int bit_len, quint64 v) {
    int total = start_byte * 8 + start_bit;
    for (int i = 0; i < bit_len; ++i) {
        int byte = (total + i) / 8;
        int bit  = (total + i) % 8;
        if ((v >> i) & 1) d[byte] |=  (1 << bit);
        else              d[byte] &= ~(1 << bit);
    }
}

/// 十六进制格式化(固定位宽,补零)
inline QString hex6(quint64 v)  { return QString("0x%1").arg(v, 6, 16, QChar('0')); }
inline QString hex8(quint64 v)  { return QString("0x%1").arg(v, 8, 16, QChar('0')); }
inline QString hex12(quint64 v) { return QString("0x%1").arg(v, 12, 16, QChar('0')); }
inline QString hex4(quint64 v)  { return QString("0x%1").arg(v, 4, 16, QChar('0')); }

/// 48-bit MAC:帧内原始字节序显示(低字节在前);唯一实现见 common/mac_format.h
inline QString mac_str(quint64 v) { return format_mac_u64(v); }

/// 应用层电表/设备类地址字段:小端(低字节在前)传输,如 01 00 00 00 00 00 为地址 1,
/// 显示高字节在前(00:00:00:00:00:01),与 DL/T 645 地址域同口径。
/// 链路层 MAC(MAC 帧头、管理消息)按网络字节序(大端)传输,走 mac_str 帧序显示;
/// 应用层源/目的 MAC 地址大端传输,台区户变关系识别 MAC 地址规约明写大端(HDC2.0-4.3 表28),
/// 设备 ID 为站点 MAC 身份,均走 mac_str 帧序显示。
inline QString meter_addr_str(quint64 v) {
    QString s;
    for (int i = 5; i >= 0; --i) {
        s += QStringLiteral("%1").arg((v >> (8 * i)) & 0xFF, 2, 16, QChar('0'));
        if (i > 0) s += QLatin1Char(':');
    }
    return s;
}

/// 48-bit 地址字节翻转:应用层小端地址 ⇄ 链路层网络字节序 MAC 的帧序 u64,
/// 用于应用层地址与链路层 MAC 的比对(如拓扑匹配),满足 mac_str(swap48(v)) == meter_addr_str(v)。
inline quint64 swap48(quint64 v) {
    quint64 r = 0;
    for (int i = 0; i < 6; ++i) r |= ((v >> (8 * i)) & 0xFFull) << (8 * (5 - i));
    return r;
}

#endif  // BPLC_FIELDTOOLS_H
