/// @file meter_frame.h
/// @brief 电表/采集类规约帧识别与校验公共实现(协议无关,GW_2022 / GW_2026 / NW_2021 / NW_2026 共用;南网经 nw_meter_frame.h 适配)
/// @details 作用于字节区间 (const quint8* d, int n):所有偏移都是相对 d[0] 的下标,
///          读越界(off < 0 或 off >= n)一律按 0 处理,与各解析器 ctx.u8() 口径一致。
///          帧检测只看字节结构,不出字段树;字段树见 meter_frame_tree.h(模板,按解析器节点助手实例化)。
///          Lua 侧同口径实现:wireshark_support_plugins/hplc_meter_frame.lua。
///
///          识别规则(用户 2026-12-11 裁定,原 gw_2022/gw_2026 两份 app_fwd_* 合并于此,行为不变):
///            · 先跳过任意个前导 0xFE;
///            · 645 = 68 + 6B 地址 + 68(第 1、8 字节均为 0x68);
///            · 698 = 68 + L(2B,bit0-13 长度,bit14 单位 0 字节/1 千字节),68 后第 L+1 字节为 0x16,
///              且(需要时)HCS = CRC-16/PPP 正确;
///            · 首帧:期望 645 ⇒ 645 → 698(HCS 正确) → 645;期望 698 ⇒ 698(HCS 正确) → 698(仅结构) →
///              698(HCS 正确) → 645;后续帧只认与首帧同规约(698 须 HCS 正确)。
///          校验(字段树见 meter_frame_tree.h):
///            · 645:两个 0x68、L 与实际一致、CS = 第一个 0x68 至 CS 前字节和 mod 256、结束符 0x16;
///              DL/T 645-1997 与 -2007 帧结构相同,一并支持;可连续多帧,逐帧解析为「第N帧」;
///            · 698:L 与实际一致、HCS/FCS = CRC-16/PPP(低字节在前)、结束符 0x16;
///              L/C/AF 各位按 DL/T 698.45—2017 拆子字段(见 meter_frame_tree.h tree_698_head);
///              声明 698 而 L 指向数据之外或所指字节不是 0x16:若起始符 0x68 且 HCS 正确 ⇒ 仍按 698 出帧头,
///              L 标红「长度域 L 与实际不符」、其余 hex(bad_len);HCS 也错 ⇒ 维持「实际帧结构无法识别」。
///              自动识别(透明传输/0x0041)维持严格规则:HCS + FCS 都正确才认(用户确认)。
///            · 645 控制码 C:D7 传送方向、D6 从站应答标志、D5 后续帧标志、D4-D0 功能码(645—2007 / —1997 名称);
///            · 通过 ⇒ 帧字段 + 「校验结果 = 校验正确」;失败字段标红写明原因(如「CS 计算值 0x5A，帧中 0x5B」)。
///          声明 645/698 而首帧都不像时,再依次试 DLMS HDLC(起止 0x7E + HCS/FCS 至少一个正确)→
///          DLMS wrapper(版本 1 + 长度恰好)→ Modbus RTU(CRC-16/MODBUS 必须正确)(用户 2026-12-13 裁定)。
///          用户 2026-12-14 追加:HDLC 还须帧格式类型 = 0xA;Modbus 还须功能码在公共功能码白名单(含异常响应
///          0x80|fc)且按功能码结构推得的帧长与实际自洽(见 modbus_len)。不满足则不识别(出 hex,不标红)。
/// @note 头文件常驻 inline,无 .cpp(与 pb_assembler.h 同款,免去给每个探针/工程追加源文件)。
#ifndef BPLC_METER_FRAME_H
#define BPLC_METER_FRAME_H

#include "crc.h"
#include <QtGlobal>

namespace meter_frame {

/// 帧规约种类(Dlms = DLMS/COSEM HDLC 帧,DlmsWrapper = IEC 62056-47 wrapper)
enum class MeterFrameKind { None = 0, Dlt645, Dlt698, Modbus, Dlms, DlmsWrapper };

/// DL/T 645 / DL/T 698.45 帧定界字节(DL/T 645—2007《多功能电能表通信协议》「帧结构」、
/// DL/T 698.45—2017《面向对象的用电信息数据交换协议》链路层「帧结构」;仓库无两规约原件,
/// 表号未核实,不引表号)
enum class DltFrameMarker : quint8 {
    Preamble = 0xFE,  ///< 前导字节
    Start    = 0x68,  ///< 起始符
    End      = 0x16,  ///< 结束符
};

/// DL/T 645 版本(功能码名称分派;Unknown = 自动识别/保留规约类型,按 2007 表)
enum class Dlt645Version : int { Unknown = 0, V1997 = 1997, V2007 = 2007 };

/// DL/T 645—2007 控制码 C 功能码 D4-D0(DL/T 645—2007「帧结构」控制码 C;表号未核实,不引表号)
enum class Dlt645FunctionCode2007 : quint8 {
    SecurityAuthentication = 0x03,  ///< 安全认证
    BroadcastTimeSync      = 0x08,  ///< 广播校时
    ReadData               = 0x11,  ///< 读数据
    ReadFollowingData      = 0x12,  ///< 读后续数据
    ReadCommAddress        = 0x13,  ///< 读通信地址
    WriteData              = 0x14,  ///< 写数据
    WriteCommAddress       = 0x15,  ///< 写通信地址
    Freeze                 = 0x16,  ///< 冻结命令
    ChangeBaudRate         = 0x17,  ///< 更改通信速率
    ChangePassword         = 0x18,  ///< 修改密码
    ClearMaxDemand         = 0x19,  ///< 最大需量清零
    ClearMeter             = 0x1A,  ///< 电表清零
    ClearEvent             = 0x1B,  ///< 事件清零
    TripCloseAlarmPower    = 0x1C,  ///< 跳合闸、报警、保电
    MultifunctionTerminal  = 0x1D,  ///< 多功能端子输出控制
};

/// DL/T 645—1997 控制码 C 功能码 D4-D0(DL/T 645—1997《多功能电能表通信规约》「帧格式」;表号未核实,不引表号)
enum class Dlt645FunctionCode1997 : quint8 {
    ReadData          = 0x01,  ///< 读数据
    ReadFollowingData = 0x02,  ///< 读后续数据
    RereadData        = 0x03,  ///< 重读数据
    WriteData         = 0x04,  ///< 写数据
    BroadcastTimeSync = 0x08,  ///< 广播校时
    WriteDeviceAddress = 0x0A,  ///< 写设备地址
    ChangeBaudRate    = 0x0C,  ///< 更改通信速率
    ChangePassword    = 0x0F,  ///< 修改密码
    ClearMaxDemand    = 0x10,  ///< 最大需量清零
};

/// DL/T 698.45—2017 控制域 C 功能码 bit0-2(链路层「帧结构」;表号未核实,不引表号)
enum class Dlt698FunctionCode : quint8 {
    LinkManagement = 1,  ///< 链路管理
    UserData       = 3,  ///< 用户数据
};

/// DL/T 698.45—2017 地址标志 AF 地址类型 bit6-7(链路层「帧结构」;表号未核实,不引表号)
enum class Dlt698AddressType : quint8 {
    Single    = 0,  ///< 单地址
    Wildcard  = 1,  ///< 通配地址
    Group     = 2,  ///< 组地址
    Broadcast = 3,  ///< 广播地址
};

/// Modbus 公共功能码(Modbus Application Protocol Specification V1.1b3 §5.1「Public Function
/// Code Definition」、§6「Function codes descriptions」)
enum class ModbusFunctionCode : quint8 {
    ReadCoils              = 0x01,  ///< 读线圈
    ReadDiscreteInputs     = 0x02,  ///< 读离散输入
    ReadHoldingRegisters   = 0x03,  ///< 读保持寄存器
    ReadInputRegisters     = 0x04,  ///< 读输入寄存器
    WriteSingleCoil        = 0x05,  ///< 写单个线圈
    WriteSingleRegister    = 0x06,  ///< 写单个寄存器
    ReadExceptionStatus    = 0x07,  ///< 读异常状态
    Diagnostics            = 0x08,  ///< 诊断
    GetCommEventCounter    = 0x0B,  ///< 读通信事件计数
    GetCommEventLog        = 0x0C,  ///< 读通信事件记录
    WriteMultipleCoils     = 0x0F,  ///< 写多个线圈
    WriteMultipleRegisters = 0x10,  ///< 写多个寄存器
    ReportSlaveId          = 0x11,  ///< 报告从站标识
    ReadFileRecord         = 0x14,  ///< 读文件记录
    WriteFileRecord        = 0x15,  ///< 写文件记录
    MaskWriteRegister      = 0x16,  ///< 屏蔽写寄存器
    ReadWriteMultipleRegisters = 0x17,  ///< 读写多个寄存器
    ReadFifoQueue          = 0x18,  ///< 读 FIFO 队列
    EncapsulatedInterface  = 0x2B,  ///< 封装接口传输
};

/// Modbus 异常码(Modbus Application Protocol Specification V1.1b3 §7「MODBUS Exception Responses」)
enum class ModbusExceptionCode : quint8 {
    IllegalFunction        = 0x01,  ///< 非法功能
    IllegalDataAddress     = 0x02,  ///< 非法数据地址
    IllegalDataValue       = 0x03,  ///< 非法数据值
    SlaveDeviceFailure     = 0x04,  ///< 从站设备故障
    Acknowledge            = 0x05,  ///< 确认(已受理)
    SlaveDeviceBusy        = 0x06,  ///< 从站设备忙
    MemoryParityError      = 0x08,  ///< 存储奇偶差错
    GatewayPathUnavailable = 0x0A,  ///< 网关路径不可用
    GatewayTargetFailed    = 0x0B,  ///< 网关目标设备响应失败
};

/// Modbus 封装接口传输 MEI 类型(V1.1b3 §6.21;仅 0x0E 有长度结构)
enum class ModbusMeiType : quint8 {
    ReadDeviceIdentification = 0x0E,  ///< 读设备标识
};

/// Modbus 诊断子功能(V1.1b3 §6.8;仅 0x0000 回送任意数据有整段长度结构)
enum class ModbusDiagnosticsSubfunction : quint16 {
    ReturnQueryData = 0x0000,  ///< 回送查询数据
};

/// Modbus 从站地址特殊值(Modbus over Serial Line Specification V1.02 §2.2「MODBUS Addressing rules」)
enum class ModbusSlaveAddress : quint8 {
    Broadcast = 0,  ///< 广播
};

/// Modbus 写单个线圈输出值(V1.1b3 §6.5)
enum class ModbusCoilValue : quint16 {
    Off = 0x0000,
    On  = 0xFF00,
};

/// DLMS/COSEM HDLC 帧定界与帧格式类型(IEC 62056-46 数据链路层「帧格式」;表号未核实,不引表号)
enum class HdlcFrameMarker : quint8 {
    Flag = 0x7E,  ///< 起止标志
};
enum class HdlcFrameFormatType : quint8 {
    Type3 = 0xA,  ///< IEC 62056-46 只定义类型 3
};

/// HDLC 控制域帧类低位判据(IEC 62056-46 控制域:bit0=0 为 I 帧,低 2 位=01 为 S 帧,其余为 U 帧)
enum class HdlcControlFrameKind : quint8 {
    InformationLowBit  = 0,  ///< (ctl & 1) == 0:I 帧
    SupervisoryLowBits = 1,  ///< (ctl & 3) == 1:S 帧
};

/// HDLC 监督帧(S 帧)类型(IEC 62056-46 控制域;表号未核实,不引表号)
enum class HdlcSupervisoryType : quint8 {
    ReceiveReady    = 0x01,  ///< RR
    ReceiveNotReady = 0x05,  ///< RNR
};

/// HDLC 无编号帧(U 帧)类型,控制域屏蔽 P/F 位后比较(IEC 62056-46 控制域;表号未核实,不引表号)
enum class HdlcUnnumberedType : quint8 {
    Ui   = 0x03,
    Dm   = 0x0F,
    Disc = 0x43,
    Ua   = 0x63,
    Snrm = 0x83,
    Frmr = 0x87,
};

/// LLC 头字节(IEC 62056-46 信息域 LLC 头;命令/响应取既有文案,控制字节名称未核实,见存疑清单)
enum class LlcHeaderByte : quint8 {
    ControlUi = 0x00,
    Command   = 0xE6,  ///< 命令
    Response  = 0xE7,  ///< 响应
};

/// DLMS/COSEM wrapper 版本(IEC 62056-47 COSEM 传输层「wrapper」协议数据单元;表号未核实,不引表号)
enum class DlmsWrapperVersion : quint16 {
    Version1 = 0x0001,
};

/// DLMS/COSEM APDU 标签(IEC 62056-53 COSEM 应用层 xDLMS/ACSE APDU;表号未核实,不引表号)。
/// GloFirst..GloLast / DedFirst..DedLast 为加密 APDU 标签区间界。
enum class DlmsApduTag : quint8 {
    Aarq = 0x60,
    Aare = 0x61,
    Rlrq = 0x62,
    Rlre = 0x63,
    GetRequest  = 0xC0,
    SetRequest  = 0xC1,
    EventNotificationRequest = 0xC2,
    ActionRequest  = 0xC3,
    GetResponse    = 0xC4,
    SetResponse    = 0xC5,
    ActionResponse = 0xC7,
    GloFirst = 0xC8,
    GloLast  = 0xCF,
    DedFirst = 0xD0,
    DedLast  = 0xD7,
    ExceptionResponse = 0xD8,
    GeneralGloCiphering = 0xDB,
    GeneralDedCiphering = 0xDC,
    GeneralCiphering    = 0xDD,
};

/// xDLMS 请求/响应类型(IEC 62056-53;各标签类型表首项均为 Normal,见 meter_frame_tree.h)
enum class DlmsApduType : quint8 {
    Normal = 1,
};

/// 越界读按 0(与解析器 ctx.u8 一致)
inline int u8(const quint8* d, int n, int off) { return (off >= 0 && off < n) ? int(d[off]) : 0; }

/// CRC-16/PPP(FCS16,DL/T 698.45 HCS/FCS):反射多项式 0x8408、初值 0xFFFF、结果取反;[off, off+len)
inline int fcs16_698(const quint8* d, int n, int off, int len) {
    unsigned fcs = 0xFFFF;
    for (int i = 0; i < len; ++i) {
        fcs ^= unsigned(u8(d, n, off + i));
        for (int k = 0; k < 8; ++k) fcs = (fcs & 1u) ? ((fcs >> 1) ^ 0x8408u) : (fcs >> 1);
    }
    return int((~fcs) & 0xFFFFu);
}

/// DL/T 645 CS:[off, off+len) 字节和 mod 256
inline int cs645(const quint8* d, int n, int off, int len) {
    int sum = 0;
    for (int i = off; i < off + len; ++i) sum += u8(d, n, i);
    return sum & 0xFF;
}

/// p 起连续 0xFE 个数(不越过 end)
inline int fe_count(const quint8* d, int n, int p, int end) {
    int k = 0;
    while (p + k < end && u8(d, n, p + k) == int(DltFrameMarker::Preamble)) ++k;
    return k;
}

/// 645 帧结构:p 与 p+7 均为 0x68(p+7 < end)
inline bool is645(const quint8* d, int n, int p, int end) {
    return p + 7 < end && u8(d, n, p) == int(DltFrameMarker::Start) && u8(d, n, p + 7) == int(DltFrameMarker::Start);
}

/// 698 帧末结束符位置(0x16 所在字节);不像 698 返回 -1。need_hcs:还要求 HCS 正确
inline int find698_last(const quint8* d, int n, int p, int end, bool need_hcs) {
    if (p + 3 > end || u8(d, n, p) != int(DltFrameMarker::Start)) return -1;
    const int lraw = u8(d, n, p + 1) | (u8(d, n, p + 2) << 8);
    const int flen = (lraw & 0x3FFF) * ((lraw & 0x4000) ? 1024 : 1);
    const int last = p + 1 + flen;
    if (flen < 3 || last >= end || u8(d, n, last) != int(DltFrameMarker::End)) return -1;
    if (!need_hcs) return last;
    const int alen = (u8(d, n, p + 4) & 0x0F) + 1;
    const int hcs = p + 6 + alen;
    if (hcs + 4 > last) return -1;
    if ((u8(d, n, hcs) | (u8(d, n, hcs + 1) << 8)) != fcs16_698(d, n, p + 1, hcs - (p + 1))) return -1;
    return last;
}

/// 698 帧头 HCS 校验(不看 L):起始符 0x68 + AF 给出的地址长度下帧头完整且 HCS 正确 ⇒ 返回 HCS 偏移,否则 -1。
/// 用于「声明 698 但长度域 L 指向数据之外 / 所指字节不是 0x16」的判定:帧头可信 ⇒ 报 L 与实际不符(而非整帧无法识别)。
inline int hdr698_hcs(const quint8* d, int n, int p, int end) {
    if (p + 5 > end || u8(d, n, p) != int(DltFrameMarker::Start)) return -1;
    const int alen = (u8(d, n, p + 4) & 0x0F) + 1;
    const int hcs = p + 6 + alen;
    if (hcs + 2 > end) return -1;
    if ((u8(d, n, hcs) | (u8(d, n, hcs + 1) << 8)) != fcs16_698(d, n, p + 1, hcs - (p + 1))) return -1;
    return hcs;
}

/// 大端 16 位
inline int be16(const quint8* d, int n, int off) { return (u8(d, n, off) << 8) | u8(d, n, off + 1); }
/// 小端 16 位
inline int le16(const quint8* d, int n, int off) { return u8(d, n, off) | (u8(d, n, off + 1) << 8); }

/// 645 完整校验通过(自动识别用,比声明路径的结构识别更严):两个 0x68、L 不越界、CS 正确、结束符 0x16。
/// 返回帧末(不含),否则 -1
inline int valid645_end(const quint8* d, int n, int q, int end) {
    if (!is645(d, n, q, end) || q + 10 > end) return -1;
    const int L = u8(d, n, q + 9);
    const int fe = q + 12 + L;
    if (fe > end) return -1;
    if (cs645(d, n, q, 10 + L) != u8(d, n, q + 10 + L) || u8(d, n, q + 11 + L) != int(DltFrameMarker::End)) return -1;
    return fe;
}
/// 698 完整校验通过(自动识别用):结构 + HCS + FCS 均正确。返回结束符位置,否则 -1
inline int valid698_last(const quint8* d, int n, int q, int end) {
    const int last = find698_last(d, n, q, end, true);
    if (last < 0) return -1;
    if (le16(d, n, last - 2) != fcs16_698(d, n, q + 1, last - 2 - (q + 1))) return -1;
    return last;
}

// ---------------- Modbus RTU ----------------
// Modbus Application Protocol Specification V1.1b3 §6「Function codes descriptions」(01/02/03/04/05/06/0F/10/17)
// 与 §7「MODBUS Exception Responses」;RTU 帧(地址 1B + 功能码 + 数据 + CRC-16 低字节在前)与从站地址 1-247
// 见 Modbus over Serial Line Specification and Implementation Guide V1.02 §2.2「MODBUS Addressing rules」、
// §2.5.1「RTU Transmission Mode」及附录 B「LRC/CRC Generation」
/// CRC-16/MODBUS([off, off+len),须在 [0, n) 内),复用 crc.h
inline int crc16_modbus_at(const quint8* d, int n, int off, int len) {
    if (off < 0 || len < 0 || off + len > n) return -1;
    return int(crc16_modbus(d + off, len));
}
/// 字段树逐字段拆解的功能码(非异常):01/02/03/04/05/06/0F/10/17;其余公共功能码只出名称 + 数据 hex
inline bool modbus_fc_known(int fc) {
    switch (ModbusFunctionCode(fc)) {
    case ModbusFunctionCode::ReadCoils: case ModbusFunctionCode::ReadDiscreteInputs: case ModbusFunctionCode::ReadHoldingRegisters: case ModbusFunctionCode::ReadInputRegisters: case ModbusFunctionCode::WriteSingleCoil: case ModbusFunctionCode::WriteSingleRegister: case ModbusFunctionCode::WriteMultipleCoils: case ModbusFunctionCode::WriteMultipleRegisters: case ModbusFunctionCode::ReadWriteMultipleRegisters: return true;
    default: return false;
    }
}
/// 公共功能码白名单(Modbus Application Protocol Specification V1.1b3 §5.1「Public Function Code Definition」):
/// 01/02/03/04/05/06/07/08/0B/0C/0F/10/11/14/15/16/17/18/2B(用户 2026-12-14 裁定:自动识别只认白名单及其异常响应)
inline bool modbus_fc_public(int fc) {
    switch (ModbusFunctionCode(fc)) {
    case ModbusFunctionCode::ReadCoils: case ModbusFunctionCode::ReadDiscreteInputs: case ModbusFunctionCode::ReadHoldingRegisters: case ModbusFunctionCode::ReadInputRegisters: case ModbusFunctionCode::WriteSingleCoil: case ModbusFunctionCode::WriteSingleRegister: case ModbusFunctionCode::ReadExceptionStatus: case ModbusFunctionCode::Diagnostics: case ModbusFunctionCode::GetCommEventCounter: case ModbusFunctionCode::GetCommEventLog:
    case ModbusFunctionCode::WriteMultipleCoils: case ModbusFunctionCode::WriteMultipleRegisters: case ModbusFunctionCode::ReportSlaveId: case ModbusFunctionCode::ReadFileRecord: case ModbusFunctionCode::WriteFileRecord: case ModbusFunctionCode::MaskWriteRegister: case ModbusFunctionCode::ReadWriteMultipleRegisters: case ModbusFunctionCode::ReadFifoQueue: case ModbusFunctionCode::EncapsulatedInterface: return true;
    default: return false;
    }
}
/// 0x2B / MEI 0x0E(Read Device Identification,V1.1b3 §6.21)响应帧长:
/// 地址 + 功能码 + MEI + 读设备标识码 + 一致性等级 + 后续标志 + 下一对象标识 + 对象个数 + N×(对象标识 + 长度 + 值) + CRC。
/// 对象越出 [q, end) 返回 -1
inline int modbus_mei0e_rsp_len(const quint8* d, int n, int q, int end) {
    if (q + 8 > end) return -1;
    const int num = u8(d, n, q + 7);
    int p = q + 8;
    for (int i = 0; i < num; ++i) {
        if (p + 2 > end) return -1;
        p += 2 + u8(d, n, p + 1);
    }
    return p + 2 - q;
}
/// Modbus RTU 识别(用户 2026-12-14 裁定,三项同时满足才认,否则不识别 ⇒ 出 hex、不标红):
///   ① 功能码在公共功能码白名单内,或为其异常响应 0x80|fc;
///   ② 长度自洽:按功能码结构(V1.1b3 §6 各功能码请求/响应 PDU)推得的帧长 = 实际帧长(CRC 所在位置),
///      请求/响应二义时任一自洽即可:
///        01-04:请求 8 / 响应 5+字节数;05/06:8;07:请求 4 / 响应 5;08:8(子功能 0x0000 回送任意数据 ⇒
///        [q, end) 整段,至少 6);0B:请求 4 / 响应 8;0C/11:请求 4 / 响应 5+字节数;0F/10:请求 9+字节数 /
///        响应 8;14/15:5+字节数(请求响应同构);16:10;17:请求 13+写字节数 / 响应 5+字节数(此前误为 11+,被整段兜底掩盖);
///        18:请求 6 / 响应 6+字节数(2B);2B:仅 MEI 0x0E,请求 7 / 响应按对象列表逐项累加(MEI 0x0D 无长度结构不认);
///        异常响应:5;
///   ③ 末 2B CRC-16/MODBUS(低字节在前)正确。
/// 不再以 [q, end) 整段兜底(08/0000 除外);可连续多帧,后续帧同样须满足 ①②③。返回帧长,否则 -1。
inline int modbus_len(const quint8* d, int n, int q, int end) {
    if (q + 4 > end) return -1;
    const int fc = u8(d, n, q + 1);
    int cand[3];
    int nc = 0;
    if (fc & 0x80) {
        if (!modbus_fc_public(fc & 0x7F)) return -1;
        cand[nc++] = 5;
    } else {
        switch (ModbusFunctionCode(fc)) {
        case ModbusFunctionCode::ReadCoils: case ModbusFunctionCode::ReadDiscreteInputs: case ModbusFunctionCode::ReadHoldingRegisters: case ModbusFunctionCode::ReadInputRegisters: cand[nc++] = 8; cand[nc++] = 5 + u8(d, n, q + 2); break;
        case ModbusFunctionCode::WriteSingleCoil: case ModbusFunctionCode::WriteSingleRegister: cand[nc++] = 8; break;
        case ModbusFunctionCode::ReadExceptionStatus: cand[nc++] = 4; cand[nc++] = 5; break;
        case ModbusFunctionCode::Diagnostics:
            cand[nc++] = 8;
            if (be16(d, n, q + 2) == int(ModbusDiagnosticsSubfunction::ReturnQueryData) && end - q >= 6) cand[nc++] = end - q;
            break;
        case ModbusFunctionCode::GetCommEventCounter: cand[nc++] = 4; cand[nc++] = 8; break;
        case ModbusFunctionCode::GetCommEventLog: case ModbusFunctionCode::ReportSlaveId: cand[nc++] = 4; cand[nc++] = 5 + u8(d, n, q + 2); break;
        case ModbusFunctionCode::WriteMultipleCoils: case ModbusFunctionCode::WriteMultipleRegisters: cand[nc++] = 9 + u8(d, n, q + 6); cand[nc++] = 8; break;
        case ModbusFunctionCode::ReadFileRecord: case ModbusFunctionCode::WriteFileRecord: cand[nc++] = 5 + u8(d, n, q + 2); break;
        case ModbusFunctionCode::MaskWriteRegister: cand[nc++] = 10; break;
        case ModbusFunctionCode::ReadWriteMultipleRegisters: cand[nc++] = 13 + u8(d, n, q + 10); cand[nc++] = 5 + u8(d, n, q + 2); break;
        case ModbusFunctionCode::ReadFifoQueue: cand[nc++] = 6; cand[nc++] = 6 + be16(d, n, q + 2); break;
        case ModbusFunctionCode::EncapsulatedInterface:
            if (u8(d, n, q + 2) != int(ModbusMeiType::ReadDeviceIdentification)) return -1;
            cand[nc++] = 7;
            { const int r = modbus_mei0e_rsp_len(d, n, q, end); if (r > 0) cand[nc++] = r; }
            break;
        default: return -1;
        }
    }
    for (int i = 0; i < nc; ++i) {
        const int len = cand[i];
        if (len < 4 || q + len > end) continue;
        if (crc16_modbus_at(d, n, q, len - 2) == le16(d, n, q + len - 2)) return len;
    }
    return -1;
}

// ---------------- DLMS/COSEM HDLC(IEC 62056-46)----------------
// IEC 62056-46 数据链路层(HDLC)「帧格式」:起止标志 0x7E、帧格式域(类型 + 分段位 S + 11bit 帧长度)、
// 目的/源地址(扩展地址,末字节 LSB=1)、控制域、HCS、信息域、FCS(HCS/FCS 为 CRC-16/X.25)
/// HDLC 地址域长度:逐字节直到 LSB = 1,只接受 1/2/4 字节;否则 -1
inline int hdlc_addr_len(const quint8* d, int n, int p, int lim) {
    for (int k = 0; k < 4 && p + k < lim; ++k) {
        if (u8(d, n, p + k) & 1) {
            const int len = k + 1;
            return (len == 3) ? -1 : len;
        }
    }
    return -1;
}
/// HDLC 帧结构(检测与字段树共用)。close = 结束标志位置
struct HdlcLayout {
    int close = -1;
    int dl = 0, sl = 0;   ///< 目的/源地址长度
    int hdr = 0;          ///< 帧格式 + 地址 + 控制域字节数(HCS 覆盖范围)
    bool has_hcs = false;
    bool hcs_ok = false;
    bool fcs_ok = false;
};
/// 以 close 为结束标志计算布局;结构不成立返回 false
inline bool hdlc_layout(const quint8* d, int n, int q, int close, HdlcLayout& h) {
    h = HdlcLayout();
    h.dl = hdlc_addr_len(d, n, q + 3, close);
    if (h.dl < 0) return false;
    h.sl = hdlc_addr_len(d, n, q + 3 + h.dl, close);
    if (h.sl < 0) return false;
    h.hdr = 2 + h.dl + h.sl + 1;
    const int A = close - q - 1;   // 两标志之间的实际字节数
    if (A < h.hdr + 2) return false;
    h.close = close;
    h.has_hcs = A > h.hdr + 2;
    if (h.has_hcs && A < h.hdr + 4) return false;
    if (h.has_hcs) h.hcs_ok = le16(d, n, q + 1 + h.hdr) == fcs16_698(d, n, q + 1, h.hdr);
    h.fcs_ok = le16(d, n, close - 2) == fcs16_698(d, n, q + 1, A - 2);
    return true;
}
/// DLMS HDLC 识别:起止标志 0x7E + 帧格式类型 0xA + 地址域合法 + HCS/FCS(CRC-16/X.25,与 698 FCS16 同算法)至少一个正确。
/// 结束标志候选:帧长度字段给出的位置,其次 [q, end) 末字节。返回结束标志位置,否则 -1
inline int hdlc_close(const quint8* d, int n, int q, int end) {
    if (q + 9 > end || u8(d, n, q) != int(HdlcFrameMarker::Flag)) return -1;
    // 帧格式域高 4 位 = 帧格式类型,IEC 62056-46 只定义类型 3(0xA);不符不识别为 HDLC(用户 2026-12-14 裁定)
    if ((u8(d, n, q + 1) >> 4) != int(HdlcFrameFormatType::Type3)) return -1;
    const int L = be16(d, n, q + 1) & 0x7FF;
    const int c1 = q + 1 + L;
    const int cands[2] = {c1, end - 1};
    for (int i = 0; i < 2; ++i) {
        const int close = cands[i];
        if (i == 1 && close == c1) break;
        if (close < q + 8 || close >= end || u8(d, n, close) != int(HdlcFrameMarker::Flag)) continue;
        HdlcLayout h;
        if (!hdlc_layout(d, n, q, close, h)) continue;
        if (h.fcs_ok || (h.has_hcs && h.hcs_ok)) return close;
    }
    return -1;
}

// ---------------- DLMS/COSEM wrapper(IEC 62056-47)----------------
// IEC 62056-47 COSEM 传输层「wrapper」协议数据单元:版本 0x0001、源 wPort、目的 wPort、长度(各 2B 大端)
/// 版本号 0x0001 + 源/目的 wPort + 长度(大端),且 8 + 长度恰为 [q, end) 剩余字节。返回帧末(不含),否则 -1
inline int wrapper_end(const quint8* d, int n, int q, int end) {
    // 头 8B 即可:数据长度为 0 的 wrapper 合法(此前要求 q+9 ≤ end 漏识别)
    if (q + 8 > end || be16(d, n, q) != int(DlmsWrapperVersion::Version1)) return -1;
    const int len = be16(d, n, q + 6);
    return (q + 8 + len == end) ? end : -1;
}

/// 一次识别结果:fe = 前导 0xFE 个数,start = 帧首(跳过 FE 后),
/// last = 698 结束符 / HDLC 结束标志位置(其他 -1),flen = Modbus 帧长 / wrapper 帧长(其他 0)
struct MeterFrameHit {
    MeterFrameKind kind = MeterFrameKind::None;
    int fe = 0;
    int start = -1;
    int last = -1;
    int flen = 0;
    bool bad_len = false;   ///< Dlt698 且 L 与实际不符(仅帧头 + HCS 可信;仅声明 698 的首帧)
};

/// 在 q 处按指定规约识别(new kinds:Dlms/DlmsWrapper/Modbus);成功填 h 返回 true
inline bool detect_kind_at(const quint8* d, int n, int q, int end, MeterFrameKind k, MeterFrameHit& h) {
    switch (k) {
    case MeterFrameKind::Dlms: {
        const int close = hdlc_close(d, n, q, end);
        if (close < 0) return false;
        h.kind = k; h.last = close; return true;
    }
    case MeterFrameKind::DlmsWrapper: {
        const int fe = wrapper_end(d, n, q, end);
        if (fe < 0) return false;
        h.kind = k; h.flen = fe - q; return true;
    }
    case MeterFrameKind::Modbus: {
        const int len = modbus_len(d, n, q, end);
        if (len < 0) return false;
        h.kind = k; h.flen = len; return true;
    }
    default: return false;
    }
}

/// 在 [p, end) 识别一帧。
///   want = Dlt645/Dlt698(声明路径):首帧先按原 645/698 顺序结构识别(见文件头),都不像再依次试
///          DLMS HDLC → DLMS wrapper → Modbus RTU;
///   want = None(自动识别,透明传输/保留/0x0041 报文内容):698(HCS+FCS 正确)→ 645(CS/结束符正确)→
///          DLMS HDLC → DLMS wrapper → Modbus RTU;
///   follow = true 为后续帧:只认 want(= 首帧规约;698 须 HCS 正确,自动识别时 645/698 仍须完整校验)。
inline MeterFrameHit detect_meter_frame(const quint8* d, int n, int p, int end, MeterFrameKind want, bool follow,
                                        bool strict = false) {
    MeterFrameHit h;
    h.fe = fe_count(d, n, p, end);
    h.start = p + h.fe;
    const int q = h.start;
    if (follow) {
        if (want == MeterFrameKind::Dlt645) {
            if (strict ? valid645_end(d, n, q, end) >= 0 : is645(d, n, q, end)) h.kind = MeterFrameKind::Dlt645;
        } else if (want == MeterFrameKind::Dlt698) {
            if ((h.last = strict ? valid698_last(d, n, q, end) : find698_last(d, n, q, end, true)) >= 0)
                h.kind = MeterFrameKind::Dlt698;
            else h.last = -1;
        } else {
            detect_kind_at(d, n, q, end, want, h);
        }
        return h;
    }
    int last = -1;
    if (want == MeterFrameKind::None) {
        if ((last = valid698_last(d, n, q, end)) >= 0) { h.kind = MeterFrameKind::Dlt698; h.last = last; return h; }
        if (valid645_end(d, n, q, end) >= 0) { h.kind = MeterFrameKind::Dlt645; return h; }
    } else {
        if (want == MeterFrameKind::Dlt645 && is645(d, n, q, end)) h.kind = MeterFrameKind::Dlt645;
        else if (want == MeterFrameKind::Dlt698 && (last = find698_last(d, n, q, end, true)) >= 0) h.kind = MeterFrameKind::Dlt698;
        else if (want == MeterFrameKind::Dlt698 && (last = find698_last(d, n, q, end, false)) >= 0) h.kind = MeterFrameKind::Dlt698;
        else if ((last = find698_last(d, n, q, end, true)) >= 0) h.kind = MeterFrameKind::Dlt698;
        else if (is645(d, n, q, end)) h.kind = MeterFrameKind::Dlt645;
        if (h.kind != MeterFrameKind::None) {
            h.last = (h.kind == MeterFrameKind::Dlt698) ? last : -1;
            return h;
        }
        // 声明 698:L 与实际不符但帧头 + HCS 正确(HCS 也错 ⇒ 仍判无法识别)⇒ L 标红。排在 645 结构兜底之后:
        // 实为 645 帧时 HCS 位置 CRC16 偶然命中(约 1/65536)不再误报「698 长度不符」
        if (want == MeterFrameKind::Dlt698 && hdr698_hcs(d, n, q, end) >= 0) {
            h.kind = MeterFrameKind::Dlt698;
            h.bad_len = true;
            return h;
        }
    }
    const MeterFrameKind order[3] = {MeterFrameKind::Dlms, MeterFrameKind::DlmsWrapper, MeterFrameKind::Modbus};
    for (MeterFrameKind k : order)
        if (detect_kind_at(d, n, q, end, k, h)) return h;
    return h;
}

}  // namespace meter_frame

#endif  // BPLC_METER_FRAME_H
