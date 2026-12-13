/// @file crc.h
/// @brief 协议公共 CRC(CRC32 / CRC24 / CRC16-MODBUS),国网南网共用(协议无关)
/// @details 从原 fieldspec.h 抽取。算法:
///   - crc32_le:poly=0xEDB88320,init=0xFFFFFFFF,LSB 先行,末取反;遍历前 len-4 字节
///   - crc24_lsb:poly=0xC60001,init=0,LSB 先行;遍历前 len-3 字节,存储末 3B(低字节在前)
///   - crc16_modbus:poly=0x8005(MSB 先行,反射算法 0xA001),init=0xFFFF,末不取反;
///     输入即待校验数据本身(长度由调用方给定)——GW2026 采集汇聚上行报文 CRC16 校验
#ifndef BPLC_CRC_H
#define BPLC_CRC_H

#include <QtGlobal>

/// 通用 CRC32(poly=0xEDB88320, init=0xFFFFFFFF, LSB 先行, 末取反);
/// 遍历前 len-4 字节,存储值为末 4B(小端)——MSDU/信标载荷 CRC32 同算法
inline quint32 crc32_le(const quint8* d, int len) {
    const quint32 poly = 0xEDB88320;
    quint32 crc = 0xFFFFFFFF;
    for (int i = 0; i < len - 4; ++i) {
        for (int j = 0; j < 8; ++j) {
            quint32 bit_in  = (d[i] >> j) & 0x1;
            quint32 bit_lsb = crc & 0x1;
            crc >>= 1;
            if (bit_in ^ bit_lsb) crc ^= poly;
        }
    }
    return (~crc) & 0xFFFFFFFF;
}

/// 通用 CRC24(poly=0xC60001, init=0, LSB 先行);遍历前 len-3 字节,
/// 存储值为末 3B(低字节在前)——FCH/PB 物理块检查序列同算法
inline quint32 crc24_lsb(const quint8* d, int len) {
    const quint32 poly = 0xC60001;
    quint32 crc = 0;
    for (int i = 0; i < len - 3; ++i) {
        for (int j = 0; j < 8; ++j) {
            quint32 bit_in  = (d[i] >> j) & 0x1;
            quint32 bit_lsb = crc & 0x1;
            crc >>= 1;
            if (bit_in ^ bit_lsb) crc ^= poly;
        }
    }
    return crc & 0xFFFFFF;
}

/// 通用 CRC-16/X-25(poly=0x8408(0x1021 反射),init=0xFFFF,xorout=0xFFFF,LSB 先行);
/// DL/T 698.45-2017 附录 A:HCS(覆盖帧长度+控制域+地址域)与 FCS(覆盖帧长度至
/// 链路用户数据末)同算法,校验值 2B 低字节在前——NW_2026 应用层 698 报文校验
inline quint16 crc16_x25(const quint8* d, int len) {
    quint16 crc = 0xFFFF;
    for (int i = 0; i < len; ++i) {
        crc ^= d[i];
        for (int j = 0; j < 8; ++j)
            crc = (crc & 0x0001) ? quint16((crc >> 1) ^ 0x8408) : quint16(crc >> 1);
    }
    return quint16(crc ^ 0xFFFF);
}

/// 通用 CRC-16/MODBUS(poly=0x8005,反射 0xA001,init=0xFFFF,末不取反,LSB 先行);
/// GW2026 应用层采集任务数据汇聚/数据项抄读汇聚上行报文 CRC16 校验域同算法
/// (HDC2.0-4.3 表51/表55:范围从响应数据长度到数据结束,校验对象长度由调用方给定)
inline quint16 crc16_modbus(const quint8* d, int len) {
    const quint16 poly = 0xA001;   // 0x8005 的反射多项式
    quint16 crc = 0xFFFF;
    for (int i = 0; i < len; ++i) {
        crc ^= d[i];
        for (int j = 0; j < 8; ++j) {
            if (crc & 0x0001)
                crc = (crc >> 1) ^ poly;
            else
                crc >>= 1;
        }
    }
    return crc;
}

#endif  // BPLC_CRC_H
