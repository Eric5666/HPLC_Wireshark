/// @file nw_app_bid.h
/// @brief 南网应用层业务标识(表9)与传输方向(表8)释义 —— nw_2021 / nw_2026 共用(单一实现)
/// @details 应用层协议两版是同一套(2026 为 2021 的超集),表9 释义只在本文件维护一份,
///          两版 parse_app 都调这里 —— 补业务时只改这一处,不会各自漂移。
///
///          为什么做成 header-only(而非 .h + .cpp):本模块既有约定是 header-only
///          (crc.h / bcd.h / fieldspec.h / fieldtools.h / pb_assembler.h 全是),
///          原因是全仓 30 多个探针的 .pro / build.sh 直接编译 msdu parser 源文件;
///          若引入 .cpp 就必须逐个改这些构建文件,漏一个即 undefined reference。
///
///          入参用**纯数值**,不依赖任一协议自己的枚举,调用方 static_cast<quint8> 传入。
#ifndef BPLC_NW_APP_BID_H
#define BPLC_NW_APP_BID_H

#include "i18n.h"

#include <QString>
#include <QtGlobal>

/// 南网应用层报文端口号(SPLC 第5部分 6.1 表1;与 NW_2021_PortNum/NW_2026_PortNum 同值同义)
enum class NwAppPort : quint8 {
    Business = 0x11,  ///< 业务报文端口
    Mgmt     = 0x13,  ///< 管理报文端口
};

/// 南网应用层报文标识符(SPLC 第5部分 6.2;与 NW_2021_PacketId/NW_2026_PacketId 同值同义)
enum class NwAppPacketId : quint16 {
    AppPacket = 0x0101,  ///< CCO-STA 应用层报文
};

/// 南网应用层帧类型域(SPLC 第5部分 6.3.1.3 表7;与 NW_2021_PacketType/NW_2026_PacketType 同值同义)
enum class NwAppPacketType : quint8 {
    AckNack     = 0x0,  ///< 确认/否认
    DataForward = 0x1,  ///< 数据转发帧
    Command     = 0x2,  ///< 命令帧
    EventReport = 0x3,  ///< 主动上报帧
    ReaderFrame = 0x4,  ///< 抄控器相关协议
    BroadcastCmd = 0x5,  ///< 广播命令帧
    DataSubscribe = 0x6,  ///< 数据订阅路由帧
    Test        = 0xE,  ///< 厂家调试帧
    FactoryFrame = 0xF,  ///< 厂测帧
};

/// 确认/否认帧业务标识(SPLC 第5部分 表9,报文端口 0x11;与 NW_2021_AckNackBid 同值同义)
enum class NwAckNackBid : quint8 { Confirm = 0x00, Deny = 0x01 };

/// 数据转发帧业务标识(SPLC 第5部分 表9,按端口联合判定;与 NW_2021_DataForwardBid 同值同义)
enum class NwDataForwardBid : quint8 {
    ToDevice = 0x00,               ///< 数据透传至设备(端口 0x11)
    ToModule = 0x01,               ///< 数据透传至模块(端口 0x13)
    ConcurrentMeterReading = 0x02,  ///< 并发抄读端设备(端口 0x11)
    InterStationComm = 0x03,       ///< 站点间通信(端口 0x13)
};

/// 命令帧业务标识(SPLC 第5部分 表9;与 NW_2021_CommandBid 同值同义)
enum class NwCommandBid : quint8 {
    QuerySearchResult = 0x00,   ///< 查询终端搜索结果(0x11)
    IssueSearchList = 0x01,     ///< 下发搜索终端列表(0x11)
    FileTransfer = 0x02,        ///< 文件传输(0x11)
    EnableDisableNodeEv = 0x03,  ///< 允许/禁止从节点事件(0x11)
    NodeRestart = 0x04,         ///< 从节点重启(0x11)
    NodeInfoQuery = 0x05,       ///< 从节点信息查询(0x11)
    IssueCommAddrMap = 0x06,    ///< 下发通信地址映射表列表(0x11)
    QueryNodeRunStatus = 0x07,  ///< 查询从节点运行状态信息(0x13)
    QueryNodeChannelInfo = 0x08,  ///< 查询从节点信道信息(0x13)
    QueryModuleRunParam = 0x09,  ///< 查询模块运行参数(0x13)
    PhaseIdent = 0x10,          ///< 台区户变关系/相位识别(0x11)
    TestFrame = 0xF0,           ///< 测试帧(0x11)
};

/// 主动上报帧业务标识(SPLC 第5部分 表9;与 NW_2021_EventReportBid 同值同义)
enum class NwEventReportBid : quint8 {
    MeterEvent = 0x00,   ///< 电表事件主动上报(0x11)
    PowerOnOff = 0x01,   ///< 停上电事件上报(0x13)
    DeviceEvent = 0x02,  ///< 设备事件主动上报(0x11)/通信模块事件上报(0x13)
};

/// 抄控器协议帧业务标识(SPLC 第5部分 表9,报文端口 0x11;与 NW_2021_ReaderFrameBid 同值同义)
enum class NwReaderFrameBid : quint8 {
    CcoProtocol = 0x00,    ///< 抄控器-CCO 协议
    SerialForward = 0x01,  ///< 数据透传串口转发
};

/// 广播命令帧业务标识(SPLC 第5部分 表9;与 NW_2021_BroadcastCmdBid 同值同义)
enum class NwBroadcastCmdBid : quint8 {
    NodeRestart = 0x04,          ///< 从节点重启(0x11)
    NodeInfoQuery = 0x05,        ///< 从节点信息查询(0x11)
    QueryNodeRunStatus = 0x07,   ///< 查询从节点运行状态信息(0x13)
    QueryNodeChannelInfo = 0x08,  ///< 查询从节点信道信息(0x13)
};

/// 数据订阅帧业务标识(SPLC 第5部分 表9:仅 0x11/0x00)
enum class NwDataSubscribeBid : quint8 { DataSubscribe = 0x00 };

/// 南网应用层传输方向(SPLC 第5部分 表8:D15=0 下行 / D15=1 上行)
enum class NwTransDirection : quint8 { Downlink = 0, Uplink = 1 };

namespace nw_app_bid_detail {

/// @brief i18n 中→英注册(只执行一次;文案与 trl::L 同在本文件,成对维护)
inline void ensure_i18n() {
    static const bool kOnce = [] {
        trl::register_en("确认", "ACK");
        trl::register_en("否认", "NACK");
        trl::register_en("数据透传至设备", "Data Forward to Device");
        trl::register_en("数据透传至模块", "Data Forward to Module");
        trl::register_en("并发抄读端设备", "Concurrent Meter Reading");
        trl::register_en("站点间通信", "Inter-Station Communication");
        trl::register_en("查询终端搜索结果", "Query Meter Search Result");
        trl::register_en("下发搜索终端列表", "Distribute Meter Search List");
        trl::register_en("文件传输", "File Transmission");
        trl::register_en("允许/禁止从节点事件", "Enable/Disable Node Event");
        trl::register_en("从节点重启", "Reboot Node");
        trl::register_en("从节点信息查询", "Query Node Info");
        trl::register_en("下发通信地址映射表列表", "Distribute Address Map");
        trl::register_en("查询从节点运行状态信息", "Query Node Running Status");
        trl::register_en("查询从节点信道信息", "Query Node Channel Info");
        trl::register_en("查询模块运行参数", "Query Module Running Parameters");
        trl::register_en("台区户变关系/相位识别", "Station/Phase Identification");
        trl::register_en("测试帧", "Test Frame");
        trl::register_en("电表事件主动上报", "Meter Event Report");
        trl::register_en("停上电事件上报", "Power On/Off Event Report");
        trl::register_en("设备事件主动上报", "Device Event Report");
        trl::register_en("通信模块事件上报", "Comm Module Event Report");
        trl::register_en("抄控器-CCO协议", "Reader-CCO Protocol");
        trl::register_en("数据透传串口转发", "Data Forward via UART");
        trl::register_en("数据订阅业务", "Data Subscription");
        return true;
    }();
    (void)kOnce;
}

}  // namespace nw_app_bid_detail

/// @brief 传输方向位(6.3.1.6 表8)符号:D15=0 下行 ↓ / D15=1 上行 ↑
inline QString nw_app_dir_symbol(quint8 trans_direction_flag) {
    return trans_direction_flag ? QStringLiteral("↑") : QStringLiteral("↓");
}

/// @brief 应用层业务标识释义(应用层 6.3.2 表9;2021/2026 共用,2026 为超集)
/// @param port_num    报文端口号(6.1 表1:0x11 业务报文 / 0x13 管理报文)
/// @param packet_type 帧类型域(6.3.1.3 表7:0 确认/否认、1 数据传输、2 命令、3 主动上报、
///                     4 抄控器协议、5 广播命令、6 数据订阅业务、0xE 厂家调试、0xF 厂测)
/// @param business_id 业务标识(6.3.2 表9)
/// @return 业务名;当"报文端口号+业务标识"组合在表9 中标 "-" 时属保留,返回空 QString,
///         调用方只显示裸 BID(不带业务名、不带方向)
/// @note   表9 必须按 (端口号, 业务标识) **联合判定**:同一 BID 在不同端口下含义不同
///         (如 0x00:0x11 = 数据透传至设备、0x13 = 其它),端口与 BID 不匹配即是保留组合。
inline QString nw_app_bid_name(quint8 port_num, quint8 packet_type, quint8 business_id) {
    nw_app_bid_detail::ensure_i18n();
    const bool business_port = (NwAppPort(port_num) == NwAppPort::Business);
    const bool mgmt_port     = (NwAppPort(port_num) == NwAppPort::Mgmt);
    switch (NwAppPacketType(packet_type)) {
    case NwAppPacketType::AckNack:   // 确认/否认(表9:仅端口 0x11)
        if (!business_port) return QString();
        if (business_id == quint8(NwAckNackBid::Confirm)) return trl::L("确认");
        if (business_id == quint8(NwAckNackBid::Deny)) return trl::L("否认");
        return QString();                                  // 0x02~0xFF 保留
    case NwAppPacketType::DataForward:   // 数据传输(表9 四组合,端口必须匹配)
        if (business_id == quint8(NwDataForwardBid::ToDevice)) return business_port ? trl::L("数据透传至设备") : QString();
        if (business_id == quint8(NwDataForwardBid::ToModule)) return mgmt_port     ? trl::L("数据透传至模块") : QString();
        if (business_id == quint8(NwDataForwardBid::ConcurrentMeterReading)) return business_port ? trl::L("并发抄读端设备") : QString();
        if (business_id == quint8(NwDataForwardBid::InterStationComm)) return mgmt_port     ? trl::L("站点间通信")     : QString();
        return QString();                                  // 0x04~0xFF 保留
    case NwAppPacketType::Command:   // 命令(表9:端口号,BID 联合判定)
        switch (NwCommandBid(business_id)) {
        // 表9 通信管理业务(端口 0x11)
        case NwCommandBid::QuerySearchResult: return business_port ? trl::L("查询终端搜索结果") : QString();
        case NwCommandBid::IssueSearchList: return business_port ? trl::L("下发搜索终端列表") : QString();
        // 表9 功能性业务(端口 0x11)
        case NwCommandBid::FileTransfer: return business_port ? trl::L("文件传输") : QString();
        case NwCommandBid::EnableDisableNodeEv: return business_port ? trl::L("允许/禁止从节点事件") : QString();
        // 表9 通信管理业务(端口 0x11)
        case NwCommandBid::NodeRestart: return business_port ? trl::L("从节点重启") : QString();
        case NwCommandBid::NodeInfoQuery: return business_port ? trl::L("从节点信息查询") : QString();
        case NwCommandBid::IssueCommAddrMap: return business_port ? trl::L("下发通信地址映射表列表") : QString();
        // 表9 通信管理业务(端口 0x13)
        case NwCommandBid::QueryNodeRunStatus: return mgmt_port ? trl::L("查询从节点运行状态信息") : QString();
        case NwCommandBid::QueryNodeChannelInfo: return mgmt_port ? trl::L("查询从节点信道信息") : QString();
        case NwCommandBid::QueryModuleRunParam: return mgmt_port ? trl::L("查询模块运行参数") : QString();
        // 表9 通信管理业务(端口 0x11)
        case NwCommandBid::PhaseIdent: return business_port ? trl::L("台区户变关系/相位识别") : QString();
        case NwCommandBid::TestFrame: return business_port ? trl::L("测试帧") : QString();
        default:   return QString();
        }
    case NwAppPacketType::EventReport:   // 主动上报(表9:端口号,BID 联合判定)
        if (business_id == quint8(NwEventReportBid::MeterEvent)) return business_port ? trl::L("电表事件主动上报") : QString();
        if (business_id == quint8(NwEventReportBid::PowerOnOff)) return mgmt_port ? trl::L("停上电事件上报") : QString();
        // 0x02 双端口:0x11=设备事件、0x13=通信模块事件(表9 两个端口各一行)
        if (business_id == quint8(NwEventReportBid::DeviceEvent)) {
            if (mgmt_port) return trl::L("通信模块事件上报");
            if (business_port) return trl::L("设备事件主动上报");
        }
        return QString();                                  // 0x03~0xFF 保留
    case NwAppPacketType::ReaderFrame:   // 抄控器协议(表9:仅端口 0x11)
        if (!business_port) return QString();
        if (business_id == quint8(NwReaderFrameBid::CcoProtocol)) return trl::L("抄控器-CCO协议");
        if (business_id == quint8(NwReaderFrameBid::SerialForward)) return trl::L("数据透传串口转发");
        return QString();
    case NwAppPacketType::BroadcastCmd:     // 广播命令(表9:端口号,BID 联合判定)
        switch (NwBroadcastCmdBid(business_id)) {
        case NwBroadcastCmdBid::NodeRestart: return business_port ? trl::L("从节点重启") : QString();             // 0x11
        case NwBroadcastCmdBid::NodeInfoQuery: return business_port ? trl::L("从节点信息查询") : QString();         // 0x11
        case NwBroadcastCmdBid::QueryNodeRunStatus: return mgmt_port ? trl::L("查询从节点运行状态信息") : QString();     // 0x13
        case NwBroadcastCmdBid::QueryNodeChannelInfo: return mgmt_port ? trl::L("查询从节点信道信息") : QString();         // 0x13
        default:   return QString();
        }
    case NwAppPacketType::DataSubscribe:     // 数据订阅业务(表9:仅 0x11/0x00)
        if (business_port && business_id == quint8(NwDataSubscribeBid::DataSubscribe)) return trl::L("数据订阅业务");
        return QString();                                  // 其余保留
    default:
        return QString();
    }
}

#endif  // BPLC_NW_APP_BID_H
