// gw2026_app_fieldtrees_probe.cpp
// GW_2026 应用层字段树回归:直接测 GW_2026_MsduParser::parse 的 APP 分支
// (V6 新增 7 个业务 ID 字段树 + PacketID 高 4bit 安全机制)。
//   ① 安全机制掩码:PacketID 0x2004 → 校时 + 数据完整性保护;
//      0x3032 → 传输文件数据 + 数据全面保护;低 12bit 才是业务 ID;
//   ② 0x0005 单向业务/0x0020 确认否认/0x00E2 分钟采集任务配置(表41-43);
//   ③ 0x00E3 分钟采集任务数据读取(表44/45 下/上行);
//   ④ 0x00E5 多用户应用聚合帧(表58/59)/0x00E6 告警温度门限(表60);
//   ⑤ 0x00E7 采集任务数据汇聚(表46-52 设置下/上行、读取下/上行 + CRC16 OK/FAIL);
//   ⑥ 0x00E8 数据项抄读汇聚(表53-56 下/上行 + CRC16 + 压缩标注);
//   ⑦ 截断标注 + 未识别 ID 回落 Payload hex。
// 报文头长度 6bit 跨 byte0 bits6-7 + byte1 bits0-3(LSB 位序)→ 用 set_bits(0,6,6,n) 编码。
// 注意:QByteArray append 可能重分配,指针须在全部 append 后重取。
// 全部合成帧写真实 MSDU CRC32;CRC FAIL 会清空字段树(msdu_crc_gate),故必须正确。
#include <cstdio>
#include <cstdint>
#include <QCoreApplication>
#include <QByteArray>
#include <QString>
#include "bplcframe.h"
#include "fieldtools.h"
#include "crc.h"
#include "gw_protocol/gw_2026/gw_2026_msdu_parser.h"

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
// msdu_type=48(APPLICATION);payload = APP_BASE(4B: PortNum 1B + PacketID 2B +
// PacketCtrWord 1B) + APP 体(app_body,即解析器里的 b)。
static QByteArray app_msdu(quint16 packet_id, const QByteArray& app_body) {
    QByteArray payload(4, 0);
    payload[0] = 0x11;                      // PortNum = 管理/抄表端口
    payload[1] = char(packet_id & 0xFF);     // PacketID 低字节
    payload[2] = char((packet_id >> 8) & 0xFF);   // PacketID 高字节(含安全机制 4bit)
    payload[3] = 0;                         // PacketCtrWord
    payload.append(app_body);

    QByteArray hdr(16, 0);
    quint8* h = reinterpret_cast<quint8*>(hdr.data());
    set_bits(h, 0, 4, 12, 1);          // src_tei=1 (CCO)
    set_bits(h, 2, 0, 12, 5);          // dst_tei=5
    set_bits(h, 5, 0, 16, 1);          // seq=1
    h[7] = 48;                         // msdu_type = APPLICATION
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
// 精确名匹配(避免"转发数据"被"转发数据长度"前缀抢先)。
static const MsduFieldNode* find_exact(const QVector<MsduFieldNode>& nodes,
                                        const QString& name) {
    for (const MsduFieldNode& n : nodes) {
        if (n.name == name) return &n;
        if (const MsduFieldNode* r = find_exact(n.children, name)) return r;
    }
    return nullptr;
}

// APP 节点下精确名匹配(保留字段 RSVn 只在 APP 子树内查,避免命中 MAC/MSDU 头同名 RSV 字段)。
static const MsduFieldNode* find_app_exact(const QVector<MsduFieldNode>& tree, const QString& name) {
    for (const MsduFieldNode& n : tree)
        if (n.name == QStringLiteral("APP")) return find_exact(n.children, name);
    return nullptr;
}

// BCD 打包:两位十进制 → 1 字节(如 26 → 0x26)
static quint8 bcd(int v) { return quint8(((v / 10) % 10) << 4 | (v % 10)); }

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);

    // ── ① 安全机制掩码:PacketID = 高 4bit 安全机制 + 低 12bit 业务 ID ──
    // 0x2004:安全机制 2(数据完整性保护) + 业务 ID 0x004(校时)
    {
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x2004, QByteArray(2, 0)));
        check("sec: 0x2004 present", m.present);
        check("sec: 0x2004 business_id==0x004(低12bit)", m.business_id == 0x004);
        check("sec: 0x2004 summary 含校时",
              m.summary.contains(QStringLiteral("校时")));
        const MsduFieldNode* sec = find_first(m.tree, QStringLiteral("Security Mechanism"));
        check("sec: 0x2004 安全机制节点存在", sec != nullptr);
        check("sec: 0x2004 安全机制=2-数据完整性保护",
              sec && sec->value == QStringLiteral("2 - 数据完整性保护"));
        const MsduFieldNode* pid = find_first(m.tree, QStringLiteral("Packet ID"));
        check("sec: 0x2004 PacketID 注释 004 校时",
              pid && pid->value.contains(QStringLiteral("校时"))
                 && pid->value.contains(QStringLiteral("004")));
    }
    // 0x3032:安全机制 3(数据全面保护) + 业务 ID 0x032(传输文件数据)
    {
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x3032, QByteArray(2, 0)));
        check("sec: 0x3032 present", m.present);
        check("sec: 0x3032 business_id==0x032", m.business_id == 0x032);
        check("sec: 0x3032 summary 含传输文件数据",
              m.summary.contains(QStringLiteral("传输文件数据")));
        const MsduFieldNode* sec = find_first(m.tree, QStringLiteral("Security Mechanism"));
        check("sec: 0x3032 安全机制=3-数据全面保护",
              sec && sec->value == QStringLiteral("3 - 数据全面保护"));
    }
    // 安全机制 1(机密性):0x1006 → 业务 ID 0x006 通信测试
    {
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x1006, QByteArray(2, 0)));
        const MsduFieldNode* sec = find_first(m.tree, QStringLiteral("Security Mechanism"));
        check("sec: 0x1006 安全机制=1-数据机密性保护",
              sec && sec->value == QStringLiteral("1 - 数据机密性保护"));
        check("sec: 0x1006 business_id==0x006", m.business_id == 0x006);
    }
    // 安全机制 0(明文):0x0011 → 业务 ID 0x011 查询从节点主动注册
    {
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0011, QByteArray(2, 0)));
        const MsduFieldNode* sec = find_first(m.tree, QStringLiteral("Security Mechanism"));
        check("sec: 0x0011 安全机制=0-明文传输",
              sec && sec->value == QStringLiteral("0 - 明文传输"));
    }

    // ── ② 0x0005 单向业务报文(表57) ──
    // 规约类型=3(698.45) + 转发数据长度=4 + 报文序号=0x1234 + 转发数据 4B
    {
        QByteArray b(10, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 6);       // 报文头长度 = 6(表57 布局期望值;原填 0 会带头长异常节点)
        // 表57 byte1 bit4-7 保留:合入后 bit4 为方向位(§5.15.2 上行=表16 确认报文,方向位=1 分派),
        // 下行帧该位须为 0,故保留值取 8(bit7=1、bit4=0),不取 9(会误判为上行确认报文)
        set_bits(p, 1, 4, 4, 8);       // 表57 byte1 bit4-7 保留 = 8
        p[2] = 0x3;                    // 规约类型(4b)=3 → 698.45
        set_bits(p, 2, 4, 12, 4);       // 转发数据长度 12b=4(LSB-first:byte2 bit4-7 低 4bit,byte3 高 8bit)
        set_bits(p, 4, 0, 16, 0x1234);  // 报文序号
        p[6] = 0x68; p[7] = 0xAA; p[8] = 0x55; p[9] = 0x16;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0005, b));
        check("t57: present", m.present);
        const MsduFieldNode* hl = find_first(m.tree, QStringLiteral("Header Length"));
        check("t57: 报文头长度 6", hl && hl->value == QStringLiteral("6"));
        check("t57: 无报文头长度异常节点",
              find_first(m.tree, QStringLiteral("(Header Length Abnormal)")) == nullptr);
        const MsduFieldNode* rsv = find_app_exact(m.tree, QStringLiteral("RSV0 [4b]"));
        check("t57: 表57 byte1 bit4-7 保留=8", rsv && rsv->value == QStringLiteral("8"));
        const MsduFieldNode* proto = find_first(m.tree, QStringLiteral("Forward Data Protocol Type"));
        check("t57: 规约类型 3-698.45",
              proto && proto->value == QStringLiteral("3 - DL/T 698.45"));
        const MsduFieldNode* dlen = find_first(m.tree, QStringLiteral("Forward Data Length"));
        check("t57: 转发数据长度 12b==4", dlen && dlen->value == QStringLiteral("4"));
        const MsduFieldNode* seq = find_first(m.tree, QStringLiteral("Message Sequence"));
        check("t57: 报文序号 0x1234==4660",
              seq && seq->value == QStringLiteral("4660"));
        // 精确匹配(前缀会先命中"转发数据长度")
        const MsduFieldNode* data = find_exact(m.tree, QStringLiteral("Forward Data [4B]"));
        check("t57: 转发数据 hex", data && data->value == QStringLiteral("68 aa 55 16"));
    }

    // ── ② 0x0020 确认/否认(表16):上行确认 + 报文序号 ──
    {
        QByteArray b(4, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[1] = 0x30;                   // 方向位(1,4)=1 上行;确认位(1,5)=1 确认
        set_bits(p, 0, 6, 6, 4);       // 报文头长度 = 4(表16 布局期望值;原填 0 会带头长异常节点)
        set_bits(p, 2, 0, 16, 0x55AA); // 报文序号
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0020, b));
        check("t16: present", m.present);
        const MsduFieldNode* hl = find_first(m.tree, QStringLiteral("Header Length"));
        check("t16: 报文头长度 4", hl && hl->value == QStringLiteral("4"));
        check("t16: 无报文头长度异常节点",
              find_first(m.tree, QStringLiteral("(Header Length Abnormal)")) == nullptr);
        const MsduFieldNode* dir = find_first(m.tree, QStringLiteral("Direction Bit"));
        check("t16: 方向位 1-上行", dir && dir->value == QStringLiteral("1 - 上行"));
        const MsduFieldNode* cf = find_first(m.tree, QStringLiteral("Confirm Bit"));
        check("t16: 确认位 1-确认", cf && cf->value == QStringLiteral("1 - 确认"));
        const MsduFieldNode* seq = find_first(m.tree, QStringLiteral("Message Sequence"));
        check("t16: 报文序号 0x55AA==21930",
              seq && seq->value == QStringLiteral("21930"));
        // 下行否认对照:方向 0/确认 0
        QByteArray b2(4, 0);
        const MsduInfo m2 = GW_2026_MsduParser::parse(app_msdu(0x0020, b2));
        const MsduFieldNode* dir2 = find_first(m2.tree, QStringLiteral("Direction Bit"));
        check("t16: 全 0 方向位 0-下行", dir2 && dir2->value == QStringLiteral("0 - 下行"));
        const MsduFieldNode* cf2 = find_first(m2.tree, QStringLiteral("Confirm Bit"));
        check("t16: 全 0 确认位 0-否认", cf2 && cf2->value == QStringLiteral("0 - 否认"));
    }

    // ── ② 0x00E2 分钟采集任务配置 下行(表41/42) ──
    // 报文头长度 6bit 跨 byte0 bits6-7 + byte1 bits0-3(LSB 位序)→ set_bits(0,6,6,16)
    {
        QByteArray b(16 + 10, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 16);      // 报文头长度 = 16
        set_bits(p, 1, 4, 4, 10);      // 表41 byte1 bit4-7 保留 = 10
        set_bits(p, 2, 0, 32, 0x11223344);   // 报文序号 32b
        for (int i = 0; i < 6; ++i) p[6 + i] = quint8(0x11 * (i + 1));  // 目的MAC
        p[12] = 3;                     // 任务号=3(有效)
        p[13] = quint8(0x1 | (3 << 1) | (1 << 4));  // 启动 + 698.45 + 三相表
        p[14] = 15;                    // 采集周期 15 分钟
        p[15] = 2;                     // 数据项个数 n=2
        p[16] = 0x00; p[17] = 0x01; p[18] = 0x02; p[19] = 0x03;  // 数据项0 标识
        p[20] = 4;                     // 数据项0 回复长度
        p[21] = 0x00; p[22] = 0x01; p[23] = 0x02; p[24] = 0x04;  // 数据项1 标识
        p[25] = 8;                     // 数据项1 回复长度
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E2, b));
        check("t41: present", m.present);
        const MsduFieldNode* seq = find_first(m.tree, QStringLiteral("Message Sequence"));
        check("t41: 报文序号 32b", seq && seq->value == QStringLiteral("287454020"));
        const MsduFieldNode* mac = find_first(m.tree, QStringLiteral("Destination MAC"));
        check("t41: 目的MAC 大端帧序",
              mac && mac->value == QStringLiteral("11:22:33:44:55:66"));
        const MsduFieldNode* task = find_first(m.tree, QStringLiteral("Task Number"));
        check("t41: 任务号 3-有效", task && task->value == QStringLiteral("3 - 有效"));
        const MsduFieldNode* sd = find_first(m.tree, QStringLiteral("Start/Delete Flag"));
        check("t41: 启动/删除标志 1-启用", sd && sd->value == QStringLiteral("1 - 启用"));
        const MsduFieldNode* pt = find_first(m.tree, QStringLiteral("Protocol Type"));
        check("t41: 协议类型 3-698.45",
              pt && pt->value == QStringLiteral("3 - DL/T 698.45"));
        const MsduFieldNode* mt = find_first(m.tree, QStringLiteral("Meter Type"));
        check("t41: 表类型 1-三相表", mt && mt->value == QStringLiteral("1 - 三相表"));
        const MsduFieldNode* cyc = find_first(m.tree, QStringLiteral("Collection Period"));
        check("t41: 采集周期 15 min", cyc && cyc->value == QStringLiteral("15 min"));
        QVector<const MsduFieldNode*> items;
        collect(m.tree, QStringLiteral("Data Item ["), items);
        check("t41: 2 数据项", items.size() == 2);
        const MsduFieldNode* id0 = find_first(m.tree, QStringLiteral("Data Item ID"));
        check("t41: 数据项0 标识 hex",
              id0 && id0->value == QStringLiteral("00 01 02 03"));
        const MsduFieldNode* rl0 = find_first(m.tree, QStringLiteral("Data Item Reply Length"));
        check("t41: 数据项0 回复长度 4", rl0 && rl0->value == QStringLiteral("4"));
        const MsduFieldNode* rsv41 = find_app_exact(m.tree, QStringLiteral("RSV0 [4b]"));
        check("t41: 表41 byte1 bit4-7 保留=10", rsv41 && rsv41->value == QStringLiteral("10"));
    }
    // 0x00E2 上行(表43):报文头长度 15
    {
        QByteArray b(15, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 15);      // 报文头长度 = 15
        set_bits(p, 2, 0, 32, 0x99AABBCC);   // 报文序号 32b
        for (int i = 0; i < 6; ++i) p[6 + i] = quint8(0x22 * (i + 1));  // 源MAC
        p[12] = 0xFF;                  // 任务号=0xFF 全部任务
        p[13] = quint8(0x1 | (1 << 1));  // 启动 + 结果 bit1=1 设置失败
        p[14] = 30;                    // 采集周期
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E2, b));
        check("t43: present", m.present);
        const MsduFieldNode* mac = find_first(m.tree, QStringLiteral("Source MAC"));
        check("t43: 源MAC 大端帧序",
              mac && mac->value == QStringLiteral("22:44:66:88:aa:cc"));
        const MsduFieldNode* task = find_first(m.tree, QStringLiteral("Task Number"));
        check("t43: 任务号 255-全部任务",
              task && task->value == QStringLiteral("255 - 全部任务"));
        const MsduFieldNode* rslt = find_first(m.tree, QStringLiteral("Result"));
        check("t43: 结果 1-设置失败",
              rslt && rslt->value == QStringLiteral("1 - 设置失败"));
    }

    // ── ③ 0x00E3 分钟采集任务数据读取 下行(表44) ──
    {
        QByteArray b(20, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 2, 0, 32, 7);      // 报文序号
        p[6] = quint8(3 | (2 << 3));   // 协议类型=3(698.45) + 电表类型=2(其他表计)
        for (int i = 0; i < 6; ++i) p[7 + i] = quint8(0x10 + i);  // 目的MAC
        p[13] = 9;                     // 任务号
        p[14] = bcd(26); p[15] = bcd(11); p[16] = bcd(30);   // 冻结时刻 26-11-30
        p[17] = bcd(8);  p[18] = bcd(45); p[19] = bcd(0);     // 08:45:00
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E3, b));
        check("t44: present", m.present);
        const MsduFieldNode* pt = find_first(m.tree, QStringLiteral("Protocol Type"));
        check("t44: 协议类型 3-698.45",
              pt && pt->value == QStringLiteral("3 - DL/T 698.45"));
        const MsduFieldNode* mt = find_first(m.tree, QStringLiteral("Meter Type"));
        check("t44: 电表类型 2-其他表计",
              mt && mt->value == QStringLiteral("2 - 其他表计"));
        const MsduFieldNode* mac = find_first(m.tree, QStringLiteral("Destination MAC"));
        check("t44: 目的MAC 大端帧序", mac && mac->value == QStringLiteral("10:11:12:13:14:15"));
        const MsduFieldNode* fz = find_first(m.tree, QStringLiteral("Freeze Time"));
        check("t44: 冻结时刻 BCD 26-11-30 08:45:00",
              fz && fz->value == QStringLiteral("26-11-30 08:45:00"));
    }
    // 0x00E3 上行(表45):方向位(1,4)=1 + 响应结果(6,5,3)=0 成功 + 报文条数/数据长度/数据内容
    {
        QByteArray b(23 + 5, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[1] = 0xB0;                   // 方向位=1 上行 + 表45 byte1 bit5-7 保留=5
        set_bits(p, 2, 0, 32, 8);      // 报文序号
        p[6] = quint8(3 | (1 << 3));   // 协议=698.45 + 电表类型=1 三相
        for (int i = 0; i < 6; ++i) p[7 + i] = quint8(0x20 + i);  // 源MAC
        p[13] = 2;                     // 任务号
        p[14] = bcd(26); p[15] = bcd(11); p[16] = bcd(30);
        p[17] = bcd(9);  p[18] = bcd(15); p[19] = bcd(30);
        p[20] = 1;                      // 报文条数
        p[21] = 5; p[22] = 0;          // 数据长度 = 5(LSB 16bit)
        p[23] = 0xDE; p[24] = 0xAD; p[25] = 0xBE; p[26] = 0xEF; p[27] = 0x00;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E3, b));
        check("t45: present", m.present);
        const MsduFieldNode* rslt = find_first(m.tree, QStringLiteral("Response Result"));
        check("t45: 响应结果 0-响应成功",
              rslt && rslt->value == QStringLiteral("0 - 响应成功"));
        const MsduFieldNode* mac = find_first(m.tree, QStringLiteral("Source MAC"));
        check("t45: 源MAC 大端帧序", mac && mac->value == QStringLiteral("20:21:22:23:24:25"));
        const MsduFieldNode* cnt = find_first(m.tree, QStringLiteral("Message Count"));
        check("t45: 报文条数 1", cnt && cnt->value == QStringLiteral("1"));
        const MsduFieldNode* dl = find_first(m.tree, QStringLiteral("Data Length"));
        check("t45: 数据长度 5", dl && dl->value == QStringLiteral("5"));
        const MsduFieldNode* dc = find_first(m.tree, QStringLiteral("Data Content"));
        check("t45: 数据内容 hex",
              dc && dc->value == QStringLiteral("de ad be ef 00"));
        const MsduFieldNode* rsv45 = find_app_exact(m.tree, QStringLiteral("RSV0 [3b]"));
        check("t45: 表45 byte1 bit5-7 保留=5", rsv45 && rsv45->value == QStringLiteral("5"));
    }

    // ── ④ 0x00E5 多用户应用聚合帧(表58/59) ──
    {
        QByteArray b(4, 0);
        b[2] = 0;                       // 保留
        b[3] = 2;                        // 聚合帧数量 n=2
        // 聚合帧0: 目的地址 6B + 长度L 2B(LE) + DATA 3B
        b.append(QByteArray::fromRawData("\x01\x02\x03\x04\x05\x06", 6));
        char l0[2] = { char(3), char(0) };
        b.append(l0, 2);
        b.append(QByteArray::fromRawData("\xAA\xBB\xCC", 3));
        // 聚合帧1: 目的地址 + 长度L=2 + DATA 2B
        b.append(QByteArray::fromRawData("\x11\x22\x33\x44\x55\x66", 6));
        char l1[2] = { char(2), char(0) };
        b.append(l1, 2);
        b.append(QByteArray::fromRawData("\xDD\xEE", 2));
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E5, b));
        check("t58: present", m.present);
        const MsduFieldNode* n = find_first(m.tree, QStringLiteral("Aggregate Frame Count"));
        check("t58: 聚合帧数量 2", n && n->value == QStringLiteral("2"));
        QVector<const MsduFieldNode*> aggs;
        collect(m.tree, QStringLiteral("Aggregate Frame ["), aggs);
        check("t58: 2 聚合帧", aggs.size() == 2);
        if (aggs.size() == 2) {
            const MsduFieldNode* a0mac = find_first(aggs[0]->children, QStringLiteral("Destination Address"));
            check("t58: 聚合帧0 目的地址(应用层小端反序)", a0mac && a0mac->value == QStringLiteral("06:05:04:03:02:01"));
            const MsduFieldNode* a0len = find_first(aggs[0]->children, QStringLiteral("Length L"));
            check("t58: 聚合帧0 长度L=3", a0len && a0len->value == QStringLiteral("3"));
            const MsduFieldNode* a0data = find_first(aggs[0]->children, QStringLiteral("DATA"));
            check("t58: 聚合帧0 DATA hex",
                  a0data && a0data->value == QStringLiteral("aa bb cc"));
            const MsduFieldNode* a1len = find_first(aggs[1]->children, QStringLiteral("Length L"));
            check("t58: 聚合帧1 长度L=2", a1len && a1len->value == QStringLiteral("2"));
        }
    }

    // ── ④ 0x00E6 告警温度门限(表60):数据(2-3) BCD XXX.X ℃ 小端在前 ──
    // 85.0℃ → BCD 850 → nibbles 千百十个 = 0850 → raw=0x0850 → b[2]=0x50, b[3]=0x08
    {
        QByteArray b(4, 0);
        b[0] = char(0x81);               // 协议版本号 1 + 报文头长度 2(表60 规定值;不符时门限值不解析)
        b[2] = 0x50; b[3] = 0x08;        // 小端在前:低字节在前
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E6, b));
        check("t60: present", m.present);
        const MsduFieldNode* th = find_first(m.tree, QStringLiteral("Alarm Threshold"));
        check("t60: 报警门限值 85.0 ℃",
              th && th->value == QStringLiteral("85.0 ℃"));
        // 12.5℃ → BCD 125 → raw=0x0125 → b[2]=0x25, b[3]=0x01
        QByteArray b2(4, 0);
        b2[0] = char(0x81);
        b2[2] = 0x25; b2[3] = 0x01;
        const MsduInfo m2 = GW_2026_MsduParser::parse(app_msdu(0x00E6, b2));
        const MsduFieldNode* th2 = find_first(m2.tree, QStringLiteral("Alarm Threshold"));
        check("t60: 报警门限值 12.5 ℃",
              th2 && th2->value == QStringLiteral("12.5 ℃"));
    }

    // ── ⑤ 0x00E7 采集任务数据汇聚 设置下行(表46/47):报文头长度 6 ──
    {
        QByteArray b(16 + 10, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 6);       // 报文头长度 = 6
        set_bits(p, 1, 4, 4, 7);       // 表46 byte1 bit4-7 保留 = 7
        set_bits(p, 2, 0, 32, 0xAABBCCDD);   // 报文序号
        for (int i = 0; i < 6; ++i) p[6 + i] = quint8(0x30 + i);  // 电表MAC
        p[12] = 7;                     // 任务号
        p[13] = quint8(0x1 | (1 << 1) | (0 << 4) | (1 << 6));  // 添加 + 698.45 + 电表 + 主动上报
        p[14] = 20;                    // 采集周期 [15s]
        p[15] = 2;                     // 数据项个数
        p[16] = 0x00; p[17] = 0x00; p[18] = 0x00; p[19] = 0x01;  // 数据项0 标识
        p[20] = 4;                     // 数据项0 回复长度
        p[21] = 0x00; p[22] = 0x00; p[23] = 0x00; p[24] = 0x02;  // 数据项1 标识
        p[25] = 8;                     // 数据项1 回复长度
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        check("t46: present", m.present);
        const MsduFieldNode* seq = find_first(m.tree, QStringLiteral("Message Sequence"));
        check("t46: 报文序号 32b", seq && seq->value == QStringLiteral("2864434397"));
        const MsduFieldNode* mac = find_first(m.tree, QStringLiteral("Meter MAC"));
        check("t46: 电表MAC(电表地址语义反序)", mac && mac->value == QStringLiteral("35:34:33:32:31:30"));
        const MsduFieldNode* task = find_first(m.tree, QStringLiteral("Task Number"));
        check("t46: 任务号 7-有效", task && task->value == QStringLiteral("7 - 有效"));
        const MsduFieldNode* ad = find_first(m.tree, QStringLiteral("Add/Delete Flag"));
        check("t46: 添加/删除标志 1-添加", ad && ad->value == QStringLiteral("1 - 添加"));
        const MsduFieldNode* pt = find_first(m.tree, QStringLiteral("Protocol Type"));
        check("t46: 协议类型 1-698.45(0x00E7 编码≠0x00E2)",
              pt && pt->value == QStringLiteral("1 - DL/T 698.45"));
        const MsduFieldNode* dt = find_first(m.tree, QStringLiteral("Device Type"));
        check("t46: 设备类型 0-电表", dt && dt->value == QStringLiteral("0 - 电表"));
        const MsduFieldNode* tt = find_first(m.tree, QStringLiteral("Task Type"));
        check("t46: 任务类型 1-主动上报",
              tt && tt->value == QStringLiteral("1 - 主动上报"));
        const MsduFieldNode* cyc = find_first(m.tree, QStringLiteral("Collection Period"));
        check("t46: 采集周期 20 ×15s", cyc && cyc->value == QStringLiteral("20 ×15s"));
        QVector<const MsduFieldNode*> items;
        collect(m.tree, QStringLiteral("Data Item ["), items);
        check("t46: 2 数据项", items.size() == 2);
        const MsduFieldNode* rsv46 = find_app_exact(m.tree, QStringLiteral("RSV0 [4b]"));
        check("t46: 表46 byte1 bit4-7 保留=7", rsv46 && rsv46->value == QStringLiteral("7"));
    }
    // 0x00E7 设置上行(表48):报文头长度 15
    {
        QByteArray b(15, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 15);      // 报文头长度 = 15
        set_bits(p, 2, 0, 32, 0x55667788);
        for (int i = 0; i < 6; ++i) p[6 + i] = quint8(0x40 + i);  // 电表MAC
        p[12] = 7;                     // 任务号
        p[13] = quint8(0x1 | (0 << 1)); // 添加 + 结果=0 设置成功
        p[14] = 20;                    // 采集周期
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        check("t48: present", m.present);
        const MsduFieldNode* rslt = find_first(m.tree, QStringLiteral("Result"));
        check("t48: 结果 0-设置成功",
              rslt && rslt->value == QStringLiteral("0 - 设置成功"));
        const MsduFieldNode* ad = find_first(m.tree, QStringLiteral("Add/Delete Flag"));
        check("t48: 添加/删除标志 1-添加", ad && ad->value == QStringLiteral("1 - 添加"));
    }
    // 0x00E7 读取下行(表49/50):报文头长度 4 + 方向位(1,4)=0
    {
        QByteArray b(11 + 7 + 2, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 4);       // 报文头长度 = 4
        set_bits(p, 2, 0, 16, 0x7788); // 报文序号 16b
        p[4] = bcd(26); p[5] = bcd(11); p[6] = bcd(30);   // 冻结时标
        p[7] = bcd(10); p[8] = bcd(0);  p[9] = bcd(0);
        p[10] = 1;                      // 抄读表个数
        // 表0: MAC 6B + 任务个数 1B + 任务号 2B
        for (int i = 0; i < 6; ++i) p[11 + i] = quint8(0x50 + i);
        p[17] = 2;                      // 任务个数
        p[18] = 3; p[19] = 4;          // 任务号1/2
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        check("t49: present", m.present);
        const MsduFieldNode* seq = find_first(m.tree, QStringLiteral("Message Sequence"));
        check("t49: 报文序号 16b 0x7788",
              seq && seq->value == QStringLiteral("30600"));
        const MsduFieldNode* fz = find_first(m.tree, QStringLiteral("Freeze Timestamp"));
        check("t49: 冻结时标 26-11-30 10:00:00",
              fz && fz->value == QStringLiteral("26-11-30 10:00:00"));
        const MsduFieldNode* cnt = find_first(m.tree, QStringLiteral("Read Meter Count"));
        check("t49: 抄读表个数 1", cnt && cnt->value == QStringLiteral("1"));
        QVector<const MsduFieldNode*> mgs;
        collect(m.tree, QStringLiteral("Read Meter ["), mgs);
        check("t49: 1 抄读表组", mgs.size() == 1);
        if (mgs.size() == 1) {
            const MsduFieldNode* t1 = find_first(mgs[0]->children, QStringLiteral("Task Number 1"));
            check("t49: 任务号1=3", t1 && t1->value == QStringLiteral("3"));
            const MsduFieldNode* t2 = find_first(mgs[0]->children, QStringLiteral("Task Number 2"));
            check("t49: 任务号2=4", t2 && t2->value == QStringLiteral("4"));
        }
    }
    // 0x00E7 读取上行(表51/52):报文头长度 14 + 方向位(1,4)=1 + 压缩标志(1,5,3)
    // 未压缩 comp=0:响应 = 2 表(第一表任务成功含数据项;第二表任务不存在)
    {
        QByteArray b(14, 0);
        {
            quint8* p = reinterpret_cast<quint8*>(b.data());
            set_bits(p, 0, 6, 6, 14);   // 报文头长度 = 14
            set_bits(p, 1, 4, 1, 1);   // 方向位 = 1 上行
            set_bits(p, 1, 5, 3, 0);   // 数据压缩标志 = 0 不启用
            set_bits(p, 2, 0, 16, 0x1122); // 报文序号
            p[4] = bcd(26); p[5] = bcd(11); p[6] = bcd(30);
            p[7] = bcd(11); p[8] = bcd(22); p[9] = bcd(33);
        }
        // 电表0 响应: byte0(协议0/设备0电表) + MAC(1-6) + 任务个数(7)=1
        //   + 任务0: 任务号 + 结果0 成功 + 数据项1长度 4 + 数据 4B
        b.append(8, 0);
        {
            quint8* r0 = reinterpret_cast<quint8*>(b.data()) + 14;
            r0[0] = 0;                 // 协议 645 + 设备电表
            for (int i = 0; i < 6; ++i) r0[1 + i] = quint8(0x60 + i);
            r0[7] = 1;                 // 任务个数
        }
        b.append(QByteArray("\x07\x00\x04\x01\x02\x03\x04", 7));  // 任务7 成功 项长4 数据4B
        // 电表1 响应: 协议 1(698.45) + 设备模块 + MAC + 任务个数 1 + 任务号 + 结果1(不存在)
        b.append(8, 0);
        {
            quint8* r1 = reinterpret_cast<quint8*>(b.data()) + 14 + 15;
            r1[0] = quint8(1 | (1 << 4));  // 协议 1 + 设备类型 bit4=1 模块
            for (int i = 0; i < 6; ++i) r1[1 + i] = quint8(0x70 + i);
            r1[7] = 1;                  // 任务个数
        }
        b.append(QByteArray("\x08\x01", 2));  // 任务8 + 结果1 任务不存在
        // append 可能重分配 → 全部 append 完成后重取指针再写长度/CRC
        const int total = b.size() - 14;
        {
            quint8* p2 = reinterpret_cast<quint8*>(b.data());
            p2[12] = quint8(total & 0xFF); p2[13] = quint8((total >> 8) & 0xFF);
            const quint16 crc = crc16_modbus(reinterpret_cast<const quint8*>(b.constData()) + 12,
                                             b.size() - 12);
            p2[10] = quint8(crc & 0xFF); p2[11] = quint8((crc >> 8) & 0xFF);
        }
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        check("t51: present", m.present);
        const MsduFieldNode* comp = find_first(m.tree, QStringLiteral("Data Compression Flag"));
        check("t51: 压缩标志 0-不启用",
              comp && comp->value == QStringLiteral("0 - 不启用"));
        const MsduFieldNode* seq = find_first(m.tree, QStringLiteral("Message Sequence"));
        check("t51: 报文序号 16b", seq && seq->value == QStringLiteral("4386"));
        const MsduFieldNode* crcN = find_first(m.tree, QStringLiteral("CRC16 Check"));
        check("t51: CRC16 OK",
              crcN && crcN->value.contains(QStringLiteral("OK")));
        check("t51: CRC16 显示存储值",
              crcN && crcN->value.startsWith(QStringLiteral("0x")));
        const MsduFieldNode* tlen = find_first(m.tree, QStringLiteral("Response Data Total Length"));
        check("t51: 响应数据整体长度", tlen && tlen->value == QString::number(total));
        QVector<const MsduFieldNode*> mtrs;
        collect(m.tree, QStringLiteral("Meter [1] Response"), mtrs);
        check("t51: 电表0 响应组存在", mtrs.size() == 1);
        if (mtrs.size() == 1) {
            const MsduFieldNode* pt = find_first(mtrs[0]->children, QStringLiteral("Protocol Type"));
            check("t51: 电表0 协议 0-645",
                  pt && pt->value == QStringLiteral("0 - DL/T 645—2007"));
            const MsduFieldNode* dt = find_first(mtrs[0]->children, QStringLiteral("Device Type"));
            check("t51: 电表0 设备 0-电表", dt && dt->value == QStringLiteral("0 - 电表"));
            const MsduFieldNode* t0 = find_first(mtrs[0]->children, QStringLiteral("Task [1] Response"));
            check("t51: 电表0 任务0 组存在", t0 != nullptr);
            if (t0) {
                const MsduFieldNode* rslt = find_first(t0->children, QStringLiteral("Response Result"));
                check("t51: 任务0 响应结果 0-响应成功",
                      rslt && rslt->value == QStringLiteral("0 - 响应成功"));
                const MsduFieldNode* ilen = find_first(t0->children, QStringLiteral("Data Item 1 Length"));
                check("t51: 任务0 数据项1长度 4",
                      ilen && ilen->value == QStringLiteral("4"));
                const MsduFieldNode* idata = find_first(t0->children, QStringLiteral("Data Item 1 Data"));
                check("t51: 任务0 数据项1数据 hex",
                      idata && idata->value == QStringLiteral("01 02 03 04"));
            }
        }
        // 表52 简单彻底方案(用户 2026-12-05 裁定):只解析首个电表的首个任务与首个数据项,
        // 其余字节一律任务[*]/数据项[*]占位,后续电表不再解析为电表组。
        QVector<const MsduFieldNode*> mtrs1;
        collect(m.tree, QStringLiteral("Meter [2] Response"), mtrs1);
        check("t51: 电表1 不再解析为电表组", mtrs1.size() == 0);
        const MsduFieldNode* ph = find_first(m.tree, QStringLiteral("Task [*] Response"));
        const MsduFieldNode* phd = ph ? find_first(ph->children, QStringLiteral("Data Item [*] Data")) : nullptr;
        check("t51: 其余字节任务星号占位 10 字节", phd && phd->rel_len == 10);
        check("t51: 无任务[2]响应分组", find_exact(m.tree, QStringLiteral("Task [2] Response")) == nullptr);
        check("t51: 其余字节占位不误报截断", find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr);
        // CRC16 FAIL 对照:翻转 stored CRC 一个字节
        QByteArray bad = b;
        bad[10] = char(quint8(bad[10]) ^ 0xFF);
        const MsduInfo mb = GW_2026_MsduParser::parse(app_msdu(0x00E7, bad));
        const MsduFieldNode* crcB = find_first(mb.tree, QStringLiteral("CRC16 Check"));
        check("t51: CRC16 FAIL 标注",
              crcB && crcB->value.contains(QStringLiteral("FAIL")));
    }

    // 0x00E7 读取上行 压缩(comp=1 LZ4):仅标注算法,不做深解析
    {
        QByteArray b(14, 0);
        {
            quint8* p = reinterpret_cast<quint8*>(b.data());
            set_bits(p, 0, 6, 6, 14);   // 报文头长度 = 14
            set_bits(p, 1, 4, 1, 1);   // 方向位 = 1 上行
            set_bits(p, 1, 5, 3, 1);   // 数据压缩标志 = 1 LZ4
            set_bits(p, 2, 0, 16, 0x0099);
            p[4] = bcd(26); p[5] = bcd(11); p[6] = bcd(30);
            p[7] = bcd(12); p[8] = bcd(34); p[9] = bcd(56);
        }
        b.append(6, 0);
        {
            quint8* z = reinterpret_cast<quint8*>(b.data()) + 14;
            for (int i = 0; i < 6; ++i) z[i] = quint8(0xA0 + i);  // 伪压缩数据
        }
        const int total = b.size() - 14;
        {
            quint8* p2 = reinterpret_cast<quint8*>(b.data());
            p2[12] = quint8(total & 0xFF); p2[13] = quint8((total >> 8) & 0xFF);
            const quint16 crc = crc16_modbus(reinterpret_cast<const quint8*>(b.constData()) + 12,
                                             b.size() - 12);
            p2[10] = quint8(crc & 0xFF); p2[11] = quint8((crc >> 8) & 0xFF);
        }
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        check("t51c: present", m.present);
        const MsduFieldNode* comp = find_first(m.tree, QStringLiteral("Data Compression Flag"));
        check("t51c: 压缩标志 1-LZ4算法",
              comp && comp->value == QStringLiteral("1 - LZ4算法"));
        const MsduFieldNode* zdata = find_first(m.tree, QStringLiteral("Meter Response Data (Compressed)"));
        check("t51c: 压缩载荷标注存在", zdata != nullptr);
        check("t51c: 压缩标注含 LZ4算法",
              zdata && zdata->value.contains(QStringLiteral("LZ4算法")));
        check("t51c: 压缩载荷不做电表深解析",
              find_first(m.tree, QStringLiteral("Meter [1] Response")) == nullptr);
        const MsduFieldNode* crcN = find_first(m.tree, QStringLiteral("CRC16 Check"));
        check("t51c: CRC16 OK(压缩帧同样校验)",
              crcN && crcN->value.contains(QStringLiteral("OK")));
    }

    // ── ⑥ 0x00E8 数据项抄读汇聚 下行(表53/54) ──
    {
        QByteArray b(11 + 7 + 2, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        // 方向位(1,4)=0 下行(报文头长度字段无约束,按字段顺序解析)
        set_bits(p, 1, 5, 3, 6);    // 表53 byte1 bit5-7 保留 = 6
        set_bits(p, 2, 0, 16, 0x3344); // 报文序号 16b
        p[4] = bcd(26); p[5] = bcd(11); p[6] = bcd(30);
        p[7] = bcd(23); p[8] = bcd(59); p[9] = bcd(1);
        p[10] = 1;                      // 抄读表个数
        for (int i = 0; i < 6; ++i) p[11 + i] = quint8(0x80 + i);  // MAC
        p[17] = 2;                      // 数据项个数
        p[18] = 0x0F; p[19] = 0x1E;    // 数据项标识1/2
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E8, b));
        check("t53: present", m.present);
        const MsduFieldNode* seq = find_first(m.tree, QStringLiteral("Message Sequence"));
        check("t53: 报文序号 16b 0x3344",
              seq && seq->value == QStringLiteral("13124"));
        const MsduFieldNode* fz = find_first(m.tree, QStringLiteral("Freeze Timestamp"));
        check("t53: 冻结时标 26-11-30 23:59:01",
              fz && fz->value == QStringLiteral("26-11-30 23:59:01"));
        QVector<const MsduFieldNode*> mgs;
        collect(m.tree, QStringLiteral("Read Meter ["), mgs);
        check("t53: 1 抄读表组", mgs.size() == 1);
        if (mgs.size() == 1) {
            const MsduFieldNode* ic = find_first(mgs[0]->children, QStringLiteral("Data Item Count"));
            check("t53: 数据项个数 2", ic && ic->value == QStringLiteral("2"));
            const MsduFieldNode* id1 = find_first(mgs[0]->children, QStringLiteral("Data Item ID 1"));
            check("t53: 数据项标识1 0f(hex)", id1 && id1->value == QStringLiteral("0f"));
            const MsduFieldNode* id2 = find_first(mgs[0]->children, QStringLiteral("Data Item ID 2"));
            check("t53: 数据项标识2 1e(hex)", id2 && id2->value == QStringLiteral("1e"));
        }
        const MsduFieldNode* rsv53 = find_app_exact(m.tree, QStringLiteral("RSV0 [3b]"));
        check("t53: 表53 byte1 bit5-7 保留=6", rsv53 && rsv53->value == QStringLiteral("6"));
    }
    // 0x00E8 上行(表55/56):方向位(1,4)=1 + comp=0 + CRC16 OK + 2 数据项
    {
        QByteArray b(14, 0);
        {
            quint8* p = reinterpret_cast<quint8*>(b.data());
            set_bits(p, 1, 4, 1, 1);    // 方向位=1 上行(0x00E8 不依赖报文头长度)
            set_bits(p, 1, 5, 3, 0);   // 压缩标志 = 0
            set_bits(p, 2, 0, 16, 0x2145); // 报文序号
            p[4] = bcd(26); p[5] = bcd(11); p[6] = bcd(30);
            p[7] = bcd(6);  p[8] = bcd(30); p[9] = bcd(0);
        }
        // 电表0: byte0(协议1/设备0) + MAC + 数据项个数 2 + (长度+数据)×2
        b.append(8, 0);
        {
            quint8* r0 = reinterpret_cast<quint8*>(b.data()) + 14;
            r0[0] = 1;                  // 协议 1(698.45),设备 0 电表
            for (int i = 0; i < 6; ++i) r0[1 + i] = quint8(0x90 + i);
            r0[7] = 2;                  // 数据项个数
        }
        b.append(QByteArray("\x02\xAB\xCD\x03\x12\x34\x56", 7));  // 项1 长2 数据2B;项2 长3 数据3B
        const int total = b.size() - 14;
        {
            quint8* p2 = reinterpret_cast<quint8*>(b.data());
            p2[12] = quint8(total & 0xFF); p2[13] = quint8((total >> 8) & 0xFF);
            const quint16 crc = crc16_modbus(reinterpret_cast<const quint8*>(b.constData()) + 12,
                                             b.size() - 12);
            p2[10] = quint8(crc & 0xFF); p2[11] = quint8((crc >> 8) & 0xFF);
        }
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E8, b));
        check("t55: present", m.present);
        const MsduFieldNode* crcN = find_first(m.tree, QStringLiteral("CRC16 Check"));
        check("t55: CRC16 OK", crcN && crcN->value.contains(QStringLiteral("OK")));
        QVector<const MsduFieldNode*> mtrs;
        collect(m.tree, QStringLiteral("Meter [1] Response"), mtrs);
        check("t55: 电表0 响应组存在", mtrs.size() == 1);
        if (mtrs.size() == 1) {
            const MsduFieldNode* pt = find_first(mtrs[0]->children, QStringLiteral("Protocol Type"));
            check("t55: 协议 1-698.45",
                  pt && pt->value == QStringLiteral("1 - DL/T 698.45"));
            const MsduFieldNode* l1 = find_first(mtrs[0]->children, QStringLiteral("Data Item 1 Length"));
            check("t55: 数据项1长度 2", l1 && l1->value == QStringLiteral("2"));
            const MsduFieldNode* d1 = find_first(mtrs[0]->children, QStringLiteral("Data Item 1 Data"));
            check("t55: 数据项1数据 hex",
                  d1 && d1->value == QStringLiteral("ab cd"));
            const MsduFieldNode* l2 = find_first(mtrs[0]->children, QStringLiteral("Data Item 2 Length"));
            check("t55: 数据项2长度 3", l2 && l2->value == QStringLiteral("3"));
            const MsduFieldNode* d2 = find_first(mtrs[0]->children, QStringLiteral("Data Item 2 Data"));
            check("t55: 数据项2数据 hex",
                  d2 && d2->value == QStringLiteral("12 34 56"));
        }
    }

    // ── ⑦ 截断标注 + 未识别 ID 回落 ──
    // 0x00E2 下行声明 n=2 但只给 1 个完整数据项 + 2 残余字节(截断标注)
    {
        QByteArray b(16 + 5 + 2, 0);   // 23B:数据项0 完整(5B) + 残余 2B
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 16);      // 报文头长度 = 16
        p[15] = 2;                     // 数据项个数 n=2(实际只放 1 个)
        p[16] = 0; p[17] = 0; p[18] = 0; p[19] = 1; p[20] = 4;  // 数据项0(标识+长度)
        p[21] = 0xEE; p[22] = 0xFF;   // 残余 2B(不足一个数据项)
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E2, b));
        check("trunc: present", m.present);
        const MsduFieldNode* tn = find_first(m.tree, QStringLiteral("(Message truncated)"));
        check("trunc: 0x00E2 数据项截断标注", tn != nullptr);
        // 需再 5B(off=21 → 期望 26),实际 23B
        check("trunc: 截断标注含期望 26 与实际 23",
              tn && tn->value.contains(QStringLiteral("26"))
                 && tn->value.contains(QStringLiteral("23")));
    }
    // 0x00E7 读取上行帧体不足 14B → 截断标注
    {
        QByteArray b(11, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 14);      // 报文头长度 = 14
        set_bits(p, 1, 4, 1, 1);       // 方向位 = 1 上行
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        const MsduFieldNode* tn = find_first(m.tree, QStringLiteral("(Message truncated)"));
        check("trunc: 0x00E7 读取上行不足14B 截断标注", tn != nullptr);
        check("trunc: 截断标注含期望 14 与实际 11",
              tn && tn->value.contains(QStringLiteral("14"))
                 && tn->value.contains(QStringLiteral("11")));
    }
    // 未识别 ID(0x0099)→ Payload hex 回落(business_id 为 quint16 低 12bit,取未实现 ID)
    {
        QByteArray b(3, 0);
        b[0] = 0xAB; b[1] = 0xCD; b[2] = 0xEF;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0099, b));
        check("fallback: present", m.present);
        check("fallback: business_id==0x99", m.business_id == 0x99);
        const MsduFieldNode* pl = find_exact(m.tree, QStringLiteral("Payload [3B]"));   // 原文按实际字节「[NB]」
        check("fallback: Payload hex 回落",
              pl && pl->value == QStringLiteral("ab cd ef"));
    }

    // ================= 第四轮: APP 公共头/保留位/异常标注 =================
    // M3: 安全机制节点 rel_start 应为 head_size+2(LSB-first 下 PacketID 高字节在 msdu_body[2])
    {
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x2004, QByteArray(2, 0)));
        const MsduFieldNode* sec = find_first(m.tree, QStringLiteral("Security Mechanism"));
        check("r4: 安全机制节点存在", sec != nullptr);
        check("r4: 安全机制 rel_start == head_size+2", sec && sec->rel_start == 18);
    }
    // 协议版本号/报文头长度节点(表60, hlen=2)
    {
        QByteArray b(4, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 0, 6, 1);
        set_bits(p, 0, 6, 6, 2);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E6, b));
        const MsduFieldNode* ver = find_first(m.tree, QStringLiteral("Protocol Version"));
        const MsduFieldNode* hl = find_first(m.tree, QStringLiteral("Header Length"));
        check("r4: 协议版本号值=1", ver && ver->value == QStringLiteral("1"));
        check("r4: 报文头长度值=2", hl && hl->value == QStringLiteral("2"));
        const MsduFieldNode* rsv = find_exact(m.tree, QStringLiteral("RSV0 [4b]"));
        check("r4: 表60 byte1 bit4-7 保留节点 RSV0", rsv && rsv->rel_len == 1);
    }
    // 表16 byte1 bit6-7 保留(0x0020)
    {
        QByteArray b(4, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 1, 6, 2, 3);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0020, b));
        const MsduFieldNode* rsv = find_app_exact(m.tree, QStringLiteral("RSV0 [2b]"));
        check("r4: 表16 byte1 bit6-7 保留=3", rsv && rsv->value == QStringLiteral("3"));
    }
    // 表42 byte13 bit6-7 保留(0x00E2 下行, hlen=16)
    {
        QByteArray b(16, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 16);
        set_bits(p, 13, 6, 2, 2);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E2, b));
        const MsduFieldNode* rsv = find_app_exact(m.tree, QStringLiteral("RSV1 [2b]"));
        check("r4: 表42 byte13 bit6-7 保留=2", rsv && rsv->value == QStringLiteral("2"));
    }
    // 表43 byte13 bit2-7 保留(0x00E2 上行, hlen=15)
    {
        QByteArray b(15, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 15);
        set_bits(p, 13, 2, 6, 0x15);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E2, b));
        const MsduFieldNode* rsv = find_app_exact(m.tree, QStringLiteral("RSV1 [6b]"));
        check("r4: 表43 byte13 bit2-7 保留=21", rsv && rsv->value == QStringLiteral("21"));
    }
    // 表44 byte6 bit5-7 保留(0x00E3 下行, hlen=20)
    {
        QByteArray b(20, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 20);
        set_bits(p, 1, 4, 1, 0);
        set_bits(p, 6, 5, 3, 5);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E3, b));
        const MsduFieldNode* rsv = find_app_exact(m.tree, QStringLiteral("RSV1 [3b]"));
        check("r4: 表44 byte6 bit5-7 保留=5", rsv && rsv->value == QStringLiteral("5"));
    }
    // 表47 byte13 bit7 保留(0x00E7 设置下行, hlen=6)
    {
        QByteArray b(16, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 6);
        set_bits(p, 13, 7, 1, 1);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        const MsduFieldNode* rsv = find_app_exact(m.tree, QStringLiteral("RSV1 [1b]"));
        check("r4: 表47 byte13 bit7 保留=1", rsv && rsv->value == QStringLiteral("1"));
    }
    // 表48 byte13 bit2-7 保留(0x00E7 设置上行, hlen=15)
    {
        QByteArray b(15, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 15);
        set_bits(p, 13, 2, 6, 0x20);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        const MsduFieldNode* rsv = find_app_exact(m.tree, QStringLiteral("RSV1 [6b]"));
        check("r4: 表48 byte13 bit2-7 保留=32", rsv && rsv->value == QStringLiteral("32"));
    }
    // 表52 byte0 bit5-7 保留(0x00E7 读取上行: 14B 头 + 1 电表, 任务数 0)
    {
        QByteArray b(22, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 14);
        set_bits(p, 1, 4, 1, 1);
        set_bits(p, 1, 5, 3, 0);
        p[14] = char(0x60);
        p[21] = 0;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        const MsduFieldNode* rsv = find_app_exact(m.tree, QStringLiteral("RSV0 [3b]"));
        check("r4: 表52 byte0 bit5-7 保留=3", rsv && rsv->value == QStringLiteral("3"));
    }
    // 表56 byte0 bit5-7 保留(0x00E8 上行: 14B 头 + 1 电表, 数据项数 0)
    {
        QByteArray b(22, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 14);
        set_bits(p, 1, 4, 1, 1);
        set_bits(p, 1, 5, 3, 0);
        p[14] = char(0x60);
        p[21] = 0;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E8, b));
        const MsduFieldNode* rsv = find_app_exact(m.tree, QStringLiteral("RSV0 [3b]"));
        check("r4: 表56 byte0 bit5-7 保留=3", rsv && rsv->value == QStringLiteral("3"));
    }
    // 0x0005 dlen 超余量 -> 截断标注
    {
        QByteArray b(10, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 2, 4, 12, 50);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0005, b));
        check("r4: 0x0005 dlen 超余量截断标注",
              find_first(m.tree, QStringLiteral("(Message truncated)")) != nullptr);
    }
    // 报文头长度异常(表60 hlen=5)
    {
        QByteArray b(4, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 5);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E6, b));
        const MsduFieldNode* hl = find_first(m.tree, QStringLiteral("Header Length"));
        // 0x00E6 下行按本组规则:报文头长度不符 ⇒ 该字段标红写明原因,数据起点不确定 ⇒ byte2 起「未解析数据」
        check("r4: 0x00E6 报文头长度不符标红",
              hl && hl->value == QStringLiteral("5 (规约应为 2)") && hl->severity == 3
              && find_first(m.tree, QStringLiteral("(Header Length Abnormal)")) == nullptr);
        const MsduFieldNode* un = find_first(m.tree, QStringLiteral("Unparsed Data"));
        check("r4: 0x00E6 报文头长度不符 byte2 起未解析数据",
              un && un->value == QStringLiteral("00 00") && un->rel_len == 2
              && find_first(m.tree, QStringLiteral("Alarm Threshold")) == nullptr);
    }
    // 响应数据整体长度异常(0x00E7 上行: 声明 99, 实际 8)
    {
        QByteArray b(22, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 14);
        set_bits(p, 1, 4, 1, 1);
        p[12] = char(99);
        p[21] = 0;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        const MsduFieldNode* rl = find_first(m.tree, QStringLiteral("Response Data Total Length"));
        check("r4: 响应数据整体长度异常内联标注",
              rl && rl->value.startsWith(QStringLiteral("99 (异常,实际 ")));
    }
    // BCD 非法半字节(0x00E6 门限值 0xFF 0xFF)
    {
        QByteArray b(4, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 2);
        p[2] = char(0xFF); p[3] = char(0xFF);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E6, b));
        const MsduFieldNode* v = find_first(m.tree, QStringLiteral("Alarm Threshold"));
        // 非法 BCD ⇒ 值显示原文 hex 并标红写明原因(同 0x0008 表14 上报温度)
        check("r4: BCD 非法门限值原文 hex 标红",
              v && v->value == QStringLiteral("ff ff (报警门限值 BCD 编码非法)") && v->severity == 3
              && v->rel_len == 2);
    }
    // 任务列表恰好铺满缓冲区末尾 -> 不得误报截断
    {
        QByteArray b(24, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 14);
        set_bits(p, 1, 4, 1, 1);
        p[21] = 1;
        p[22] = char(7);
        p[23] = 1;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        check("r4: 恰好铺满不误报截断",
              find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr);
        check("r4: 任务0 存在", find_first(m.tree, QStringLiteral("Task [1] Response")) != nullptr);
    }
    // 电表后残留字节 -> 截断标注
    {
        QByteArray b(25, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 14);
        set_bits(p, 1, 4, 1, 1);
        p[21] = 0;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        check("r4: 残留字节截断标注",
              find_first(m.tree, QStringLiteral("(Message truncated)")) != nullptr);
    }

    // ================= 第四轮复核后修: N-R3-10 剩余覆盖缺口 =================
    // 0x0005 头长非 6 -> 报文头长度异常节点(值含规约期望 6)
    {
        QByteArray b(10, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        // 头长字段保持 0(不填 6);规约类型 3 + 转发数据长度 4 + 序号, 与 t57 同构
        p[2] = 0x3;
        set_bits(p, 2, 4, 12, 4);  // 转发数据长度 12b=4(LSB-first:byte2 bit4-7 低 4bit,byte3 高 8bit)
        set_bits(p, 4, 0, 16, 0x1234);
        p[6] = 0x68; p[7] = 0xAA; p[8] = 0x55; p[9] = 0x16;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0005, b));
        const MsduFieldNode* an = find_first(m.tree, QStringLiteral("Header Length"));
        check("r4b: 0x0005 头长非 6 无独立异常节点",
              find_first(m.tree, QStringLiteral("(Header Length Abnormal)")) == nullptr);
        check("r4b: 0x0005 头长异常内联=0(规约应为 6)",
              an && an->value == QStringLiteral("0 (异常,规约应为 6)"));
    }
    // 0x0005 体不足 6B -> 截断节点(期望 6, 实际 5)
    {
        QByteArray b(5, 0);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0005, b));
        const MsduFieldNode* tn = find_first(m.tree, QStringLiteral("(Message truncated)"));
        check("r4b: 0x0005 小于 6B 截断节点", tn != nullptr);
        check("r4b: 0x0005 截断标注含期望 6 与实际 5",
              tn && tn->value.contains(QStringLiteral("6"))
                 && tn->value.contains(QStringLiteral("5")));
    }
    // N-R7-4: 短载荷下行在渲染头字段之前置解析失败:无协议版本号/报文头长度节点;
    // 0x0005 下行有截断节点(期望 6);0x00E5 下行只静默置解析失败、无截断节点;
    // 两者均回落 Payload 节点。足长对照:头字段节点应出现、无截断节点。
    // (0x00E6 下行改按本组规则,见下方 e6 段:实际 < 报文头长度 2 才整体回退,2-3B 头照常、门限值标红)
    {
        struct ShortCase { quint16 bid; QByteArray body; bool trunc; const char* tag; };
        const ShortCase cases[] = {
            {0x0005, QByteArray::fromHex("0101"), true, "0x0005 下行 2B"},
            {0x0005, QByteArray(5, 0), true, "0x0005 下行 5B"},
            {0x00E5, QByteArray::fromHex("0101"), false, "0x00E5 下行 2B"},
            {0x00E5, QByteArray::fromHex("010100"), false, "0x00E5 下行 3B"},
        };
        for (const ShortCase& c : cases) {
            const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(c.bid, c.body));
            char nm[128];
            std::snprintf(nm, sizeof nm, "N-R7-4: %s 无协议版本号节点", c.tag);
            check(nm, find_exact(m.tree, QStringLiteral("Protocol Version [6b]")) == nullptr);
            std::snprintf(nm, sizeof nm, "N-R7-4: %s 无报文头长度节点", c.tag);
            check(nm, find_exact(m.tree, QStringLiteral("Header Length [6b]")) == nullptr);
            std::snprintf(nm, sizeof nm, "N-R7-4: %s %s截断节点", c.tag, c.trunc ? "有" : "无");
            check(nm, (find_first(m.tree, QStringLiteral("(Message truncated)")) != nullptr) == c.trunc);
            std::snprintf(nm, sizeof nm, "N-R7-4: %s 回落 Payload 节点", c.tag);
            check(nm, find_exact(m.tree, QStringLiteral("Payload [%1B]").arg(c.body.size())) != nullptr);
        }
        const ShortCase full[] = {
            {0x0005, QByteArray(6, 0), true, "0x0005 下行 6B"},
            {0x00E5, QByteArray(4, 0), false, "0x00E5 下行 4B"},
            {0x00E6, QByteArray(4, 0), false, "0x00E6 下行 4B"},
        };
        for (const ShortCase& c : full) {
            const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(c.bid, c.body));
            char nm[128];
            std::snprintf(nm, sizeof nm, "N-R7-4: %s 有协议版本号节点", c.tag);
            check(nm, find_exact(m.tree, QStringLiteral("Protocol Version [6b]")) != nullptr);
            std::snprintf(nm, sizeof nm, "N-R7-4: %s 有报文头长度节点", c.tag);
            check(nm, find_exact(m.tree, QStringLiteral("Header Length [6b]")) != nullptr);
            std::snprintf(nm, sizeof nm, "N-R7-4: %s 无截断节点", c.tag);
            check(nm, find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr);
        }
    }
    // e6: 0x00E6 下行(表60)长度规则(与 Lua app_spec.temp_threshold 同口径):
    // 实际 < 报文头长度 2 ⇒ 整体回退(回退原因 + Payload,范围 = 整个载荷);
    // 2-3B ⇒ 报文头照常,报警门限值按实际字节 hex 并标红;> 4B ⇒「多余字节」标红;均无截断节点
    {
        const MsduInfo m1 = GW_2026_MsduParser::parse(app_msdu(0x00E6, QByteArray::fromHex("81")));
        const MsduFieldNode* fb = find_exact(m1.tree, QStringLiteral("(Raw Fallback) [1B]"));
        check("e6: 0x00E6 下行 1B 整体回退", fb && fb->value == QStringLiteral("载荷长度 1 字节，不足报文头长度 2 字节")
                                              && fb->rel_len == 1);
        const MsduFieldNode* pl = find_exact(m1.tree, QStringLiteral("Payload [1B]"));
        check("e6: 0x00E6 下行 1B 回落 Payload", pl && pl->value == QStringLiteral("81") && pl->rel_len == 1);
        check("e6: 0x00E6 下行 1B 无协议版本号", find_exact(m1.tree, QStringLiteral("Protocol Version [6b]")) == nullptr);
        struct E6Len { const char* hex; const char* val; int rlen; const char* tag; };
        const E6Len shorts[] = {
            {"8100", "载荷长度 2 字节，按规约应为 4 字节", 0, "2B"},
            {"810000", "00 (载荷长度 3 字节，按规约应为 4 字节)", 1, "3B"},
        };
        for (const E6Len& e : shorts) {
            const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E6, QByteArray::fromHex(e.hex)));
            char nm[128];
            std::snprintf(nm, sizeof nm, "e6: 0x00E6 下行 %s 有协议版本号/报文头长度", e.tag);
            check(nm, find_exact(m.tree, QStringLiteral("Protocol Version [6b]")) != nullptr
                      && find_exact(m.tree, QStringLiteral("Header Length [6b]")) != nullptr);
            const MsduFieldNode* th = find_first(m.tree, QStringLiteral("Alarm Threshold"));
            std::snprintf(nm, sizeof nm, "e6: 0x00E6 下行 %s 门限值按实际字节 hex 标红", e.tag);
            check(nm, th && th->value == QString::fromUtf8(e.val) && th->severity == 3
                      && (e.rlen == 0 ? th->rel_start < 0 : th->rel_len == e.rlen));
            std::snprintf(nm, sizeof nm, "e6: 0x00E6 下行 %s 无截断节点、无 Payload", e.tag);
            check(nm, find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr
                      && find_first(m.tree, QStringLiteral("Payload")) == nullptr);
        }
        const MsduInfo m6 = GW_2026_MsduParser::parse(app_msdu(0x00E6, QByteArray::fromHex("81000001aabb")));
        const MsduFieldNode* th6 = find_exact(m6.tree, QStringLiteral("Alarm Threshold [16b] [BCD XXX.X ℃]"));
        check("e6: 0x00E6 下行 6B 门限值 10.0 ℃ 不标红", th6 && th6->value == QStringLiteral("10.0 ℃") && th6->severity == 0);
        const MsduFieldNode* ex = find_exact(m6.tree, QStringLiteral("Extra Bytes [2B]"));
        check("e6: 0x00E6 下行 6B 多余字节标红", ex && ex->value == QStringLiteral("aa bb (载荷长度 6 字节，按规约应为 4 字节)")
                                                  && ex->severity == 3 && ex->rel_len == 2);
    }
    // 0x0020 头长非 4 -> 报文头长度异常节点(值含规约期望 4)
    {
        QByteArray b(4, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[1] = 0x30;                   // 方向位=1 上行;确认位=1 确认;头长字段保持 0
        set_bits(p, 2, 0, 16, 0x55AA); // 报文序号
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0020, b));
        const MsduFieldNode* an = find_first(m.tree, QStringLiteral("Header Length"));
        check("r4b: 0x0020 头长非 4 无独立异常节点",
              find_first(m.tree, QStringLiteral("(Header Length Abnormal)")) == nullptr);
        check("r4b: 0x0020 头长异常内联=0(规约应为 4)",
              an && an->value == QStringLiteral("0 (异常,规约应为 4)"));
    }
    // 0x0005 声明长度小于余量 -> (转发数据长度与余量不符)节点
    {
        QByteArray b(10, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 6);       // 报文头长度 = 6
        p[2] = 0x3;                    // 规约类型 3
        set_bits(p, 2, 4, 12, 2);  // 声明转发数据长度 2(LSB-first:byte2 bit4-7 低 4bit,byte3 高 8bit), 实际余量 4
        set_bits(p, 4, 0, 16, 0x1234);
        p[6] = 0x68; p[7] = 0xAA; p[8] = 0x55; p[9] = 0x16;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0005, b));
        const MsduFieldNode* an = find_first(m.tree, QStringLiteral("Forward Data Length"));
        check("r4b: 0x0005 声明长度小于余量无独立异常节点",
              find_first(m.tree, QStringLiteral("(Forward Data Length Mismatch)")) == nullptr);
        check("r4b: 0x0005 长度不符内联=2(实际余量 4)",
              an && an->value == QStringLiteral("2 (异常,实际余量 4)"));
    }
    // 0x00E2 下行数据项个数超限(n=17): 超限节点 + 只解析前 16 项
    {
        QByteArray b(16 + 17 * 5, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 16);      // 报文头长度 = 16(下行)
        p[15] = 17;                    // 数据项个数 n=17(表42 注2 最大 16)
        for (int i = 0; i < 17; ++i) p[16 + i * 5 + 4] = quint8(i + 1);  // 各回复长度
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E2, b));
        const MsduFieldNode* an = find_first(m.tree, QStringLiteral("Data Item Count n"));
        check("r4b: 0x00E2 数据项个数超限无独立节点",
              find_first(m.tree, QStringLiteral("(Data Item Count Exceeded)")) == nullptr);
        check("r4b: 0x00E2 超限内联=17(规约最大 16)",
              an && an->value == QStringLiteral("17 (异常,规约最大 16)"));
        QVector<const MsduFieldNode*> items;
        collect(m.tree, QStringLiteral("Data Item ["), items);
        check("r4b: 0x00E2 超限后仍解析 16 数据项", items.size() == 16);
    }
    // 0x00E2 头长既非 16 又非 15 -> 异常节点, 且保留节点不渲染(保留位非零以证无节点不是值恰为 0)
    {
        QByteArray b(16, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 10);      // 报文头长度 = 10
        set_bits(p, 1, 4, 4, 5);       // byte1 bit4-7 保留 = 5
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E2, b));
        const MsduFieldNode* an = find_first(m.tree, QStringLiteral("Header Length"));
        check("r4b: 0x00E2 头长非 16/15 无独立异常节点",
              find_first(m.tree, QStringLiteral("(Header Length Abnormal)")) == nullptr);
        check("r4b: 0x00E2 头长异常内联=10(规约应为 16/15)",
              an && an->value == QStringLiteral("10 (异常,规约应为 16/15)"));
        check("r4b: 0x00E2 头长不符无保留节点",
              find_app_exact(m.tree, QStringLiteral("RSV0 [4b]")) == nullptr);
    }
    // 0x00E2 单字节体 -> 头长守卫前即退出, 无保留节点
    {
        QByteArray b(1, 0);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E2, b));
        check("r4b: 0x00E2 单字节无保留节点",
              find_app_exact(m.tree, QStringLiteral("RSV0 [4b]")) == nullptr);
        check("r4b: 0x00E2 单字节无头长异常节点",
              find_first(m.tree, QStringLiteral("(Header Length Abnormal)")) == nullptr);
    }
    // 0x00E8 上行去 16 封顶后 17 表仍全解析(每表 0 数据项)
    {
        QByteArray b(14 + 17 * 8, 0);
        {
            quint8* p = reinterpret_cast<quint8*>(b.data());
            set_bits(p, 0, 6, 6, 14);  // 报文头长度 = 14(表55 按字段布局,用户裁定)
            set_bits(p, 1, 4, 1, 1);   // 方向位=1 上行
            set_bits(p, 1, 5, 3, 0);   // 压缩标志 = 0
            set_bits(p, 2, 0, 16, 0x2145); // 报文序号
            p[4] = bcd(26); p[5] = bcd(11); p[6] = bcd(30);
            p[7] = bcd(6);  p[8] = bcd(30); p[9] = bcd(0);
        }
        for (int i = 0; i < 17; ++i) {
            quint8* r = reinterpret_cast<quint8*>(b.data()) + 14 + i * 8;
            r[0] = 1;                  // 协议 1(698.45), 设备 0 电表
            for (int k = 0; k < 6; ++k) r[1 + k] = quint8(0x90 + i);
            r[7] = 0;                  // 数据项个数 0
        }
        const int total = b.size() - 14;
        {
            quint8* p2 = reinterpret_cast<quint8*>(b.data());
            p2[12] = quint8(total & 0xFF); p2[13] = quint8((total >> 8) & 0xFF);
            const quint16 crc = crc16_modbus(reinterpret_cast<const quint8*>(b.constData()) + 12,
                                             b.size() - 12);
            p2[10] = quint8(crc & 0xFF); p2[11] = quint8((crc >> 8) & 0xFF);
        }
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E8, b));
        QVector<const MsduFieldNode*> mtrs;
        collect(m.tree, QStringLiteral("Meter ["), mtrs);
        check("r4b: 0x00E8 上行 17 表全解析", mtrs.size() == 17);
        check("r4b: 0x00E8 电表[16]响应组存在",
              find_first(m.tree, QStringLiteral("Meter [16] Response")) != nullptr);
        check("r4b: 0x00E8 17 表无截断标注",
              find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr);
    }
    // 0x00E7 读取上行成功任务缺长度字节 -> 截断节点(期望 25, 实际 24)
    {
        QByteArray b(24, 0);
        {
            quint8* p = reinterpret_cast<quint8*>(b.data());
            set_bits(p, 0, 6, 6, 14);  // 报文头长度 = 14
            set_bits(p, 1, 4, 1, 1);   // 方向位 = 1 上行
            set_bits(p, 1, 5, 3, 0);   // 数据压缩标志 = 0 不启用
            set_bits(p, 2, 0, 16, 0x1122); // 报文序号
            p[4] = bcd(26); p[5] = bcd(11); p[6] = bcd(30);
            p[7] = bcd(11); p[8] = bcd(22); p[9] = bcd(33);
        }
        // 电表0 响应: byte0(协议0/设备0电表) + MAC(1-6) + 任务个数(7)=1
        //   + 任务0: 任务号 7 + 结果 0 成功, 其后无长度字节(帧到此结束)
        {
            quint8* r0 = reinterpret_cast<quint8*>(b.data()) + 14;
            r0[0] = 0;
            for (int i = 0; i < 6; ++i) r0[1 + i] = quint8(0x60 + i);
            r0[7] = 1;                 // 任务个数
        }
        b[22] = 0x07; b[23] = 0x00;    // 任务号 7 + 响应结果 0 成功
        const int total = b.size() - 14;
        {
            quint8* p2 = reinterpret_cast<quint8*>(b.data());
            p2[12] = quint8(total & 0xFF); p2[13] = quint8((total >> 8) & 0xFF);
            const quint16 crc = crc16_modbus(reinterpret_cast<const quint8*>(b.constData()) + 12,
                                             b.size() - 12);
            p2[10] = quint8(crc & 0xFF); p2[11] = quint8((crc >> 8) & 0xFF);
        }
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        const MsduFieldNode* tn = find_first(m.tree, QStringLiteral("(Message truncated)"));
        check("r4b: 0x00E7 成功任务缺长度字节截断节点", tn != nullptr);
        check("r4b: 0x00E7 截断标注含期望 25 与实际 24",
              tn && tn->value.contains(QStringLiteral("25"))
                 && tn->value.contains(QStringLiteral("24")));
    }
    // ── 第五轮复核回归 ──
    // 0x0005 dlen 位序:byte2=0x40(低 4bit=4)、byte3=0x01(高 8bit=1) → 12b = 0x014 = 20
    {
        QByteArray b(6 + 20, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[2] = 0x40; p[3] = 0x01;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0005, b));
        const MsduFieldNode* dlen = find_first(m.tree, QStringLiteral("Forward Data Length"));
        check("r5: 0x0005 dlen LSB-first==20", dlen && dlen->value == QStringLiteral("20"));
        check("r5: 0x0005 dlen 与余量一致不误报截断",
              find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr
              && !find_first(m.tree, QStringLiteral("Forward Data Length"))->value.contains(QStringLiteral("异常")));
    }
    // 0x00E7 读取上行:电表0 任务成功(1 数据项) + 电表1 byte0=0x00(645 电表)→ 不得被吞为数据项
    {
        QByteArray b(14, 0);
        {
            quint8* p = reinterpret_cast<quint8*>(b.data());
            set_bits(p, 0, 6, 6, 14);
            set_bits(p, 1, 4, 1, 1);
        }
        QByteArray m0(8, 0); m0[7] = 1;
        for (int i = 0; i < 6; ++i) m0[1 + i] = char(0x60 + i);
        b.append(m0);
        b.append(QByteArray("\x07\x00\x04\x01\x02\x03\x04", 7));
        QByteArray m1(8, 0); m1[0] = 0; m1[7] = 1;      // 协议 645 + 设备电表
        for (int i = 0; i < 6; ++i) m1[1 + i] = char(0x70 + i);
        b.append(m1);
        b.append(QByteArray("\x08\x01", 2));
        {
            quint8* p2 = reinterpret_cast<quint8*>(b.data());
            const int total = b.size() - 14;
            p2[12] = quint8(total & 0xFF); p2[13] = quint8((total >> 8) & 0xFF);
            const quint16 crc = crc16_modbus(reinterpret_cast<const quint8*>(b.constData()) + 12,
                                             b.size() - 12);
            p2[10] = quint8(crc & 0xFF); p2[11] = quint8((crc >> 8) & 0xFF);
        }
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        QVector<const MsduFieldNode*> m0s, m1s;
        collect(m.tree, QStringLiteral("Meter [1] Response"), m0s);
        collect(m.tree, QStringLiteral("Meter [2] Response"), m1s);
        check("r5: 多电表 电表0 无数据项2", m0s.size() == 1
              && find_first(m0s[0]->children, QStringLiteral("Data Item 2 Length")) == nullptr);
        // 表52 简单彻底方案(用户 2026-12-05 裁定):后续电表不再解析为电表组,
        // 其余字节一律任务[*]/数据项[*]占位。
        check("r5: 多电表 电表1 不再解析为电表组", m1s.size() == 0);
        const MsduFieldNode* ph5 = find_first(m.tree, QStringLiteral("Task [*] Response"));
        const MsduFieldNode* phd5 = ph5 ? find_first(ph5->children, QStringLiteral("Data Item [*] Data")) : nullptr;
        check("r5: 多电表 其余字节占位 10 字节", phd5 && phd5->rel_len == 10);
        check("r5: 多电表 不误报截断", find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr);
        check("r5: 0x00E7 读取上行 方向位节点",
              find_first(m.tree, QStringLiteral("Direction Bit")) != nullptr);
    }
    // 0x00E2 下行 n=2 只有 1 项且恰好到帧尾 → 仍须标截断(循环提前停)
    {
        QByteArray b(16 + 5, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 16);
        p[15] = 2;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E2, b));
        check("r5: 0x00E2 少一项且铺满仍标截断",
              find_first(m.tree, QStringLiteral("(Message truncated)")) != nullptr);
    }
    // 0x00E3 上行数据内容按数据长度定界:声明 2,余量 5 → 只取 2B + 不符标注
    {
        QByteArray b(23 + 5, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 23);
        set_bits(p, 1, 4, 1, 1);
        p[21] = 2; p[22] = 0;
        p[23] = 0xAA; p[24] = 0xBB; p[25] = 0xCC;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E3, b));
        const MsduFieldNode* dc = find_first(m.tree, QStringLiteral("Data Content"));
        check("r5: 0x00E3 上行数据内容按长度定界", dc && dc->value == QStringLiteral("aa bb"));
        check("r5: 0x00E3 上行数据长度不符标注",
              find_first(m.tree, QStringLiteral("Data Length [16b]"))->value == QStringLiteral("2 (异常,实际余量 5)"));
        check("r5: 0x00E3 方向位节点", find_first(m.tree, QStringLiteral("Direction Bit")) != nullptr);
    }
    // 0x00E8 下行方向位节点
    {
        QByteArray b(11, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        set_bits(p, 0, 6, 6, 4);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E8, b));
        const MsduFieldNode* d = find_first(m.tree, QStringLiteral("Direction Bit"));
        check("r5: 0x00E8 下行方向位=0", d && d->value.startsWith(QStringLiteral("0 - ")));
    }

    // ── r6: 0x0005 / 0x00E6 上行(§5.15.2 / §5.17.2)= 表16 确认报文,按方向位分派 ──
    for (quint16 bid : {quint16(0x0005), quint16(0x00E6)}) {
        const char* tag = bid == 0x0005 ? "0x0005" : "0x00E6";
        char nm[96];
        QByteArray b(4, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[0] = 0x01;                 // 版本 1, 报文头长度低 2bit=0
        set_bits(p, 1, 4, 1, 1);     // 方向位 = 1(上行)
        set_bits(p, 1, 5, 1, 1);     // 确认位 = 1
        p[2] = 0x34; p[3] = 0x12;    // 报文序号 0x1234
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(bid, b));
        const MsduFieldNode* fmt = find_first(m.tree, QStringLiteral("Uplink Format"));
        std::snprintf(nm, sizeof nm, "r6: %s 上行识别为表16 确认报文", tag);
        check(nm, fmt != nullptr);
        const MsduFieldNode* d = find_first(m.tree, QStringLiteral("Direction Bit"));
        std::snprintf(nm, sizeof nm, "r6: %s 上行方向位=1", tag);
        check(nm, d && d->value.startsWith(QStringLiteral("1 - ")));
        const MsduFieldNode* c = find_first(m.tree, QStringLiteral("Confirm Bit"));
        std::snprintf(nm, sizeof nm, "r6: %s 上行确认位=1", tag);
        check(nm, c && c->value.startsWith(QStringLiteral("1 - ")));
        const MsduFieldNode* sq = find_first(m.tree, QStringLiteral("Message Sequence"));
        std::snprintf(nm, sizeof nm, "r6: %s 上行报文序号=4660", tag);
        check(nm, sq && sq->value == QStringLiteral("4660"));
        std::snprintf(nm, sizeof nm, "r6: %s 上行不出下行字段", tag);
        check(nm, find_first(m.tree, QStringLiteral("Alarm Threshold")) == nullptr
                  && find_first(m.tree, QStringLiteral("Forward Data")) == nullptr);
        // 上行不足 4B → 截断标注
        const MsduInfo m2 = GW_2026_MsduParser::parse(app_msdu(bid, b.left(3)));
        std::snprintf(nm, sizeof nm, "r6: %s 上行不足4B截断", tag);
        check(nm, find_first(m2.tree, QStringLiteral("(Message truncated)")) != nullptr);
    }
    // 0x0020 确认/否认重构后行为不变
    {
        QByteArray b(4, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[0] = 0x01; set_bits(p, 1, 4, 1, 1); p[2] = 0x02; p[3] = 0x00;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0020, b));
        const MsduFieldNode* c = find_first(m.tree, QStringLiteral("Confirm Bit"));
        const MsduFieldNode* sq = find_first(m.tree, QStringLiteral("Message Sequence"));
        check("r6: 0x0020 否认 序号=2", c && c->value.startsWith(QStringLiteral("0 - "))
                                       && sq && sq->value == QStringLiteral("2"));
        check("r6: 0x0020 无上行格式标注", find_first(m.tree, QStringLiteral("Uplink Format")) == nullptr);
    }

    // ── r7: 字段树展示顺序/命名(保留位核对后修复) ──
    {
        // APP 头:安全机制紧跟 PacketID(它是 PacketID 高 4bit)
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x2004, QByteArray(2, 0)));
        const MsduFieldNode* app = find_first(m.tree, QStringLiteral("APP"));
        int ip = -1, is = -1;
        if (app) for (int i = 0; i < app->children.size(); ++i) {
            if (app->children[i].name.startsWith(QStringLiteral("Packet ID"))) ip = i;
            if (app->children[i].name.startsWith(QStringLiteral("Security Mechanism"))) is = i;
        }
        check("r7: 安全机制紧跟 PacketID", ip >= 0 && is == ip + 1);
    }
    {
        // 0x00E5:byte2 保留(RSV1 [8b])
        QByteArray b(4, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[0] = 0x01; set_bits(p, 0, 6, 6, 4); p[2] = 0xA5; p[3] = 0;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E5, b));
        const MsduFieldNode* r = find_app_exact(m.tree, QStringLiteral("RSV1 [8b]"));
        check("r7: 0x00E5 RSV1 [8b](byte2)=165", r && r->value == QStringLiteral("165"));
    }
    for (int up = 0; up < 2; ++up) {
        // 0x00E3:byte1 bit5-7 保留紧跟方向位、排在报文序号之前
        QByteArray b(up ? 23 : 20, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[0] = 0x01; set_bits(p, 0, 6, 6, up ? 23 : 20);
        set_bits(p, 1, 4, 1, up); set_bits(p, 1, 5, 3, 5);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E3, b));
        const MsduFieldNode* app = find_first(m.tree, QStringLiteral("APP"));
        int idir = -1, irsv = -1, iseq = -1;
        if (app) for (int i = 0; i < app->children.size(); ++i) {
            const QString& n = app->children[i].name;
            if (n.startsWith(QStringLiteral("Direction Bit"))) idir = i;
            if (n == QStringLiteral("RSV0 [3b]")) irsv = i;
            if (n.startsWith(QStringLiteral("Message Sequence"))) iseq = i;
        }
        char nm[96];
        std::snprintf(nm, sizeof nm, "r7: 0x00E3 %s byte1 保留紧跟方向位且在序号前", up ? "上行" : "下行");
        check(nm, idir >= 0 && irsv == idir + 1 && iseq > irsv
                  && app->children[irsv].value == QStringLiteral("5"));
    }
    for (int up = 0; up < 2; ++up) {
        // 0x00E3 截断帧:byte1 保留仍显示
        QByteArray b(6, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[0] = 0x01; set_bits(p, 1, 4, 1, up); set_bits(p, 1, 5, 3, 7);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E3, b));
        const MsduFieldNode* r = find_app_exact(m.tree, QStringLiteral("RSV0 [3b]"));
        char nm[96];
        std::snprintf(nm, sizeof nm, "r7: 0x00E3 %s截断时 byte1 保留仍显示=7", up ? "上行" : "下行");
        check(nm, r && r->value == QStringLiteral("7"));
    }

    // ── r8: 值解释风格统一(异常内联 / 1 基编号 / 标识 hex / 单位不丢 / 8bit 两位 hex) ──
    {
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x0011, QByteArray(2, 0)));
        const MsduFieldNode* pn = find_first(m.tree, QStringLiteral("Port Number"));
        check("r8: PortNum 两位 hex", pn && pn->value.startsWith(QStringLiteral("0x11 - ")));
        const MsduFieldNode* cw = find_first(m.tree, QStringLiteral("PacketCtrWord"));
        check("r8: PacketCtrWord 两位 hex", cw && cw->value == QStringLiteral("0x00"));
    }
    {
        // 协议版本号异常内联(版本 0)
        QByteArray b(4, 0);
        set_bits(reinterpret_cast<quint8*>(b.data()), 0, 6, 6, 2);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E6, b));
        const MsduFieldNode* v = find_first(m.tree, QStringLiteral("Protocol Version"));
        // 0x00E6 下行按本组规则:版本号≠1 ⇒ 标红写明原因
        check("r8: 0x00E6 协议版本号不符标红", v && v->value == QStringLiteral("0 (规约应为 1)") && v->severity == 3);
    }
    {
        // 0x00E7 未知报文头长度 → 报文头长度值内联,不另起节点
        QByteArray b(16, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[0] = 0x01; set_bits(p, 0, 6, 6, 9);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        const MsduFieldNode* hl = find_first(m.tree, QStringLiteral("Header Length"));
        check("r8: 0x00E7 未知头长内联", hl && hl->value == QStringLiteral("9 (异常,规约应为 6/15/4/14)"));
    }
    {
        // 0x00E2 数据项个数 n=17 超限 → 内联;数据项编号 1 基
        QByteArray b(16 + 5, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[0] = 0x01; set_bits(p, 0, 6, 6, 16);
        p[15] = 17;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E2, b));
        const MsduFieldNode* n = find_first(m.tree, QStringLiteral("Data Item Count n"));
        check("r8: 数据项个数超限内联", n && n->value == QStringLiteral("17 (异常,规约最大 16)"));
        check("r8: 数据项编号 1 基", find_exact(m.tree, QStringLiteral("Data Item [1]")) != nullptr
                                    && find_exact(m.tree, QStringLiteral("Data Item [0]")) == nullptr);
    }
    {
        // 0x00E7 设置下行 被动采集:采集周期单位在数值右侧
        QByteArray b(16, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[0] = 0x01; set_bits(p, 0, 6, 6, 6);
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        const MsduFieldNode* c = find_first(m.tree, QStringLiteral("Collection Period"));
        check("r8: 被动采集 采集周期保留单位",
              c && c->name == QStringLiteral("Collection Period [8b]")
                && c->value.startsWith(QStringLiteral("0 ×15s (")));
    }
    {
        // 0x00E5 聚合帧编号 1 基
        QByteArray b(4 + 6 + 2 + 1, 0);
        quint8* p = reinterpret_cast<quint8*>(b.data());
        p[0] = 0x01; set_bits(p, 0, 6, 6, 4); p[3] = 1; p[10] = 1;
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E5, b));
        check("r8: 聚合帧编号 1 基", find_exact(m.tree, QStringLiteral("Aggregate Frame [1]")) != nullptr
                                    && find_exact(m.tree, QStringLiteral("Aggregate Frame [0]")) == nullptr);
    }

    {
        // r9: 0x00E8 上行头长按字段布局 14:14 不标异常,12 标「(异常,规约应为 14)」
        for (int hl : {14, 12}) {
            QByteArray b(14, 0);
            quint8* p = reinterpret_cast<quint8*>(b.data());
            p[0] = 0x01; set_bits(p, 0, 6, 6, hl); set_bits(p, 1, 4, 1, 1);
            const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00E8, b));
            const MsduFieldNode* h = find_first(m.tree, QStringLiteral("Header Length"));
            if (hl == 14)
                check("r9: 0x00E8 上行头长 14 无异常", h && h->value == QStringLiteral("14"));
            else
                check("r9: 0x00E8 上行头长 12 标异常(规约应为 14)",
                      h && h->value == QStringLiteral("12 (异常,规约应为 14)"));
        }
    }

    // r10: 表52 简单彻底方案(用户 2026-12-05 裁定,不猜测边界):只解析首个任务
    // 与首个数据项,其余字节一律任务[*]/数据项[*]占位;不再试探下一任务头。
    {
        auto mk = [&](const QByteArray& tasks, int tcnt) {
            QByteArray b(14, 0);
            quint8* p = reinterpret_cast<quint8*>(b.data());
            p[0] = 0x81; set_bits(p, 0, 6, 6, 14); set_bits(p, 1, 4, 1, 1);
            QByteArray mh(8, 0); mh[7] = char(tcnt);
            for (int i = 0; i < 6; ++i) mh[1 + i] = char(0x60 + i);
            b.append(mh); b.append(tasks);
            quint8* p2 = reinterpret_cast<quint8*>(b.data());
            const int total = b.size() - 14;
            p2[12] = quint8(total & 0xFF); p2[13] = quint8((total >> 8) & 0xFF);
            const quint16 crc = crc16_modbus(reinterpret_cast<const quint8*>(b.constData()) + 12,
                                             b.size() - 12);
            p2[10] = quint8(crc & 0xFF); p2[11] = quint8((crc >> 8) & 0xFF);
            return GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        };
        // 任务1(号 2, 成功): 项1 len3 + 项2 len0x20 + 任务2(号 3, 结果 1)
        QByteArray t;
        t.append(QByteArray("\x02\x00", 2));
        t.append(QByteArray("\x03\xAA\xBB\xCC", 4));
        QByteArray it2(1 + 0x20, char(0x5A)); it2[0] = char(0x20);
        t.append(it2);
        t.append(QByteArray("\x03\x01", 2));
        const MsduInfo m = mk(t, 2);
        const MsduFieldNode* t1 = find_exact(m.tree, QStringLiteral("Task [1] Response"));
        check("r10: 任务1 只解析首项", t1 && find_first(t1->children, QStringLiteral("Data Item 1 Length"))
              && !find_first(t1->children, QStringLiteral("Data Item 2 Length")));
        const MsduFieldNode* n1 = t1 ? find_first(t1->children, QStringLiteral("Task Number")) : nullptr;
        check("r10: 任务1 任务号=2", n1 && n1->value == QStringLiteral("2"));
        check("r10: 任务2 不再解析", find_exact(m.tree, QStringLiteral("Task [2] Response")) == nullptr);
        const MsduFieldNode* ph = find_first(m.tree, QStringLiteral("Task [*] Response"));
        const MsduFieldNode* phd = ph ? find_first(ph->children, QStringLiteral("Data Item [*] Data")) : nullptr;
        check("r10: 其余字节占位 35 字节", phd && phd->rel_len == 35);
        check("r10: 不误报截断", find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr);

        // 项1 之后紧跟合法任务头(号 5, 结果 0) → 同样占位,不续读
        QByteArray u;
        u.append(QByteArray("\x02\x00", 2));
        u.append(QByteArray("\x03\xAA\xBB\xCC", 4));
        u.append(QByteArray("\x05\x00\x02\x11\x22", 5));
        const MsduInfo m2 = mk(u, 2);
        const MsduFieldNode* a1 = find_exact(m2.tree, QStringLiteral("Task [1] Response"));
        check("r10: 下一任务头亦占位不续读", a1 && find_first(a1->children, QStringLiteral("Data Item 1 Length"))
              && !find_first(a1->children, QStringLiteral("Data Item 2 Length")));
        check("r10: 任务2 不再解析(帧二)", find_exact(m2.tree, QStringLiteral("Task [2] Response")) == nullptr);
        const MsduFieldNode* ph2 = find_first(m2.tree, QStringLiteral("Task [*] Response"));
        const MsduFieldNode* phd2 = ph2 ? find_first(ph2->children, QStringLiteral("Data Item [*] Data")) : nullptr;
        check("r10: 其余字节占位 5 字节", phd2 && phd2->rel_len == 5);
        check("r10: 不误报截断(帧二)", find_first(m2.tree, QStringLiteral("(Message truncated)")) == nullptr);

        // 任务号 >15 不像任务头 → 旧启发式按数据项续读;新方案一律占位
        QByteArray v;
        v.append(QByteArray("\x02\x00", 2));
        v.append(QByteArray("\x01\xAA", 2));
        v.append(QByteArray("\x10\x01", 2));   // 0x10=16 >15: 不是任务头
        v.append(QByteArray("\x04\x02", 2));
        const MsduInfo m3 = mk(v, 2);
        const MsduFieldNode* c1 = find_exact(m3.tree, QStringLiteral("Task [1] Response"));
        check("r10: 续读放不下亦占位", c1 && find_first(c1->children, QStringLiteral("Data Item 1 Length"))
              && !find_first(c1->children, QStringLiteral("Data Item 2 Length")));
        check("r10: 任务2 不再解析(帧三)", find_exact(m3.tree, QStringLiteral("Task [2] Response")) == nullptr);
        const MsduFieldNode* ph3 = find_first(m3.tree, QStringLiteral("Task [*] Response"));
        const MsduFieldNode* phd3 = ph3 ? find_first(ph3->children, QStringLiteral("Data Item [*] Data")) : nullptr;
        check("r10: 其余字节占位 4 字节", phd3 && phd3->rel_len == 4);
        check("r10: 不误报截断(帧三)", find_first(m3.tree, QStringLiteral("(Message truncated)")) == nullptr);
    }

    // r11: 表52 占位方案回归(N-R5-1 三帧误判帧 + N-R5-2 + N-R5-3 Case F + 首项越界):
    // 不再出现幻影任务与假截断,首个任务与首个数据项加占位。
    {
        auto mk2 = [&](const QByteArray& resp) {
            QByteArray b(14, 0);
            quint8* p = reinterpret_cast<quint8*>(b.data());
            p[0] = 0x81; set_bits(p, 0, 6, 6, 14); set_bits(p, 1, 4, 1, 1);
            b.append(resp);
            quint8* p2 = reinterpret_cast<quint8*>(b.data());
            const int total = b.size() - 14;
            p2[12] = quint8(total & 0xFF); p2[13] = quint8((total >> 8) & 0xFF);
            const quint16 crc = crc16_modbus(reinterpret_cast<const quint8*>(b.constData()) + 12,
                                             b.size() - 12);
            p2[10] = quint8(crc & 0xFF); p2[11] = quint8((crc >> 8) & 0xFF);
            return GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        };
        auto mh1 = [&](int tcnt) {
            QByteArray mh(8, 0); mh[7] = char(tcnt);
            for (int i = 0; i < 6; ++i) mh[1 + i] = char(0x60 + i);
            return mh;
        };
        // N-R5-1 情形一:任务 0 项 2 长度字节 2 且首数据字节 1,长得像下一任务头(号 2,结果 1)
        {
            QByteArray resp = mh1(2);
            resp.append(QByteArray("\x00\x00\x02\xAB\xCD\x02\x01\x02\x01\x00\x01\xFF", 12));
            const MsduInfo m = mk2(resp);
            const MsduFieldNode* t1 = find_exact(m.tree, QStringLiteral("Task [1] Response"));
            const MsduFieldNode* n1 = t1 ? find_first(t1->children, QStringLiteral("Task Number")) : nullptr;
            check("r11: N-R5-1 情形一 任务1 任务号=0", n1 && n1->value == QStringLiteral("0"));
            check("r11: N-R5-1 情形一 只解析首项", t1 && find_first(t1->children, QStringLiteral("Data Item 1 Length"))
                  && !find_first(t1->children, QStringLiteral("Data Item 2 Length")));
            check("r11: N-R5-1 情形一 无任务[2]响应", find_exact(m.tree, QStringLiteral("Task [2] Response")) == nullptr);
            const MsduFieldNode* ph = find_first(m.tree, QStringLiteral("Task [*] Response"));
            const MsduFieldNode* phd = ph ? find_first(ph->children, QStringLiteral("Data Item [*] Data")) : nullptr;
            check("r11: N-R5-1 情形一 占位 7 字节", phd && phd->rel_len == 7);
            check("r11: N-R5-1 情形一 不误报截断", find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr);
        }
        // N-R5-1 情形二:645 风格标识 00 00 01 00 ee(任务 1 第 2 项 len5)
        {
            QByteArray resp = mh1(2);
            resp.append(QByteArray("\x01\x00\x02\xAB\xCD\x05\x00\x00\x01\x00\xEE\x02\x00\x01\xFF", 15));
            const MsduInfo m = mk2(resp);
            const MsduFieldNode* t1 = find_exact(m.tree, QStringLiteral("Task [1] Response"));
            const MsduFieldNode* n1 = t1 ? find_first(t1->children, QStringLiteral("Task Number")) : nullptr;
            check("r11: N-R5-1 情形二 任务1 任务号=1", n1 && n1->value == QStringLiteral("1"));
            check("r11: N-R5-1 情形二 只解析首项", t1 && find_first(t1->children, QStringLiteral("Data Item 1 Length"))
                  && !find_first(t1->children, QStringLiteral("Data Item 2 Length")));
            check("r11: N-R5-1 情形二 无任务[2]响应", find_exact(m.tree, QStringLiteral("Task [2] Response")) == nullptr);
            const MsduFieldNode* ph = find_first(m.tree, QStringLiteral("Task [*] Response"));
            const MsduFieldNode* phd = ph ? find_first(ph->children, QStringLiteral("Data Item [*] Data")) : nullptr;
            check("r11: N-R5-1 情形二 占位 10 字节", phd && phd->rel_len == 10);
            check("r11: N-R5-1 情形二 不误报截断", find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr);
        }
        // N-R5-1 边界情形:长度恰为 15、次字节 0x02,长得像任务头(号 15,结果 2)
        {
            QByteArray resp = mh1(2);
            resp.append(QByteArray("\x01\x00\x02\xAB\xCD", 5));
            QByteArray it2(1 + 15, 0); it2[0] = char(15); it2[1] = char(0x02);
            resp.append(it2);
            resp.append(QByteArray("\x02\x00\x01\xFF", 4));
            const MsduInfo m = mk2(resp);
            const MsduFieldNode* t1 = find_exact(m.tree, QStringLiteral("Task [1] Response"));
            const MsduFieldNode* n1 = t1 ? find_first(t1->children, QStringLiteral("Task Number")) : nullptr;
            check("r11: N-R5-1 边界 任务1 任务号=1", n1 && n1->value == QStringLiteral("1"));
            check("r11: N-R5-1 边界 只解析首项", t1 && find_first(t1->children, QStringLiteral("Data Item 1 Length"))
                  && !find_first(t1->children, QStringLiteral("Data Item 2 Length")));
            check("r11: N-R5-1 边界 无任务[2]响应", find_exact(m.tree, QStringLiteral("Task [2] Response")) == nullptr);
            const MsduFieldNode* ph = find_first(m.tree, QStringLiteral("Task [*] Response"));
            const MsduFieldNode* phd = ph ? find_first(ph->children, QStringLiteral("Data Item [*] Data")) : nullptr;
            check("r11: N-R5-1 边界 占位 20 字节", phd && phd->rel_len == 20);
            check("r11: N-R5-1 边界 不误报截断", find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr);
        }
        // N-R5-2:项 2 声明长度 7,读完恰好留够后续任务头 2 字节;旧守卫放行并吞掉任务 1 头,
        // 任务 1 被误读为号 1、结果 255 保留且无截断标注
        {
            QByteArray resp = mh1(2);
            resp.append(QByteArray("\x00\x00\x02\xAB\xCD\x07\x11\x22\x33\x44\x55\x01\x00\x01\xFF", 15));
            const MsduInfo m = mk2(resp);
            const MsduFieldNode* t1 = find_exact(m.tree, QStringLiteral("Task [1] Response"));
            const MsduFieldNode* n1 = t1 ? find_first(t1->children, QStringLiteral("Task Number")) : nullptr;
            check("r11: N-R5-2 任务1 任务号=0", n1 && n1->value == QStringLiteral("0"));
            check("r11: N-R5-2 只解析首项", t1 && find_first(t1->children, QStringLiteral("Data Item 1 Length"))
                  && !find_first(t1->children, QStringLiteral("Data Item 2 Length")));
            check("r11: N-R5-2 无任务[2]响应", find_exact(m.tree, QStringLiteral("Task [2] Response")) == nullptr);
            const MsduFieldNode* ph = find_first(m.tree, QStringLiteral("Task [*] Response"));
            const MsduFieldNode* phd = ph ? find_first(ph->children, QStringLiteral("Data Item [*] Data")) : nullptr;
            check("r11: N-R5-2 占位 10 字节", phd && phd->rel_len == 10);
            check("r11: N-R5-2 不误报截断", find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr);
        }
        // N-R5-3 Case F:电表 1 末任务 2 项,电表 2 跟随;旧 8B 条件提前截断并继发幻影电表与幻影任务
        {
            QByteArray resp;
            QByteArray m1h(8, 0); m1h[0] = 0x01;
            for (int i = 0; i < 6; ++i) m1h[1 + i] = char(0x11 + i);
            m1h[7] = 1;
            resp.append(m1h);
            resp.append(QByteArray("\x01\x00\x02\xAB\xCD\x01\xEE", 7));
            QByteArray m2h(8, 0); m2h[0] = 0x01;
            for (int i = 0; i < 6; ++i) m2h[1 + i] = char(0x21 + i);
            m2h[7] = 1;
            resp.append(m2h);
            resp.append(QByteArray("\x03\x00\x01\xFF", 4));
            const MsduInfo m = mk2(resp);
            QVector<const MsduFieldNode*> meters;
            collect(m.tree, QStringLiteral("Meter ["), meters);
            check("r11: N-R5-3 仅一电表组", meters.size() == 1);
            const MsduFieldNode* t1 = find_exact(m.tree, QStringLiteral("Task [1] Response"));
            const MsduFieldNode* n1 = t1 ? find_first(t1->children, QStringLiteral("Task Number")) : nullptr;
            check("r11: N-R5-3 任务1 任务号=1", n1 && n1->value == QStringLiteral("1"));
            check("r11: N-R5-3 无任务[2]响应", find_exact(m.tree, QStringLiteral("Task [2] Response")) == nullptr);
            const MsduFieldNode* ph = find_first(m.tree, QStringLiteral("Task [*] Response"));
            const MsduFieldNode* phd = ph ? find_first(ph->children, QStringLiteral("Data Item [*] Data")) : nullptr;
            check("r11: N-R5-3 占位 14 字节", phd && phd->rel_len == 14);
            check("r11: N-R5-3 不误报截断", find_first(m.tree, QStringLiteral("(Message truncated)")) == nullptr);
        }
        // 首项声明长度超出剩余字节:不得越界读,只附截断说明、不另占位(避免同一字节两种解释)
        {
            QByteArray resp = mh1(1);
            resp.append(QByteArray("\x01\x00\x0A\xAA\xBB\xCC", 6));
            const MsduInfo m = mk2(resp);
            const MsduFieldNode* t1 = find_exact(m.tree, QStringLiteral("Task [1] Response"));
            const MsduFieldNode* n1 = t1 ? find_first(t1->children, QStringLiteral("Task Number")) : nullptr;
            check("r11: 越界 任务1已解析", n1 && n1->value == QStringLiteral("1"));
            check("r11: 越界 数据项1不解析", t1 && !find_first(t1->children, QStringLiteral("Data Item 1 Length")));
            const MsduFieldNode* ph = find_first(m.tree, QStringLiteral("Task [*] Response"));
            const MsduFieldNode* phd = ph ? find_first(ph->children, QStringLiteral("Data Item [*] Data")) : nullptr;
            check("r11: 越界 不另占位", phd == nullptr);
            check("r11: 越界 附截断说明", find_first(m.tree, QStringLiteral("(Message truncated)")) != nullptr);
            check("r11: 越界 无任务[2]响应", find_exact(m.tree, QStringLiteral("Task [2] Response")) == nullptr);
        }
    }

    // r12: N-R5-9 0x00B3 显示名拆分 (用户 2026-12-05 06:57 裁定 0x00B3 属非标 ID):
    // 0x00B3 PacketID 注释含"终端主动并发抄表（非标）";0x0003 不受影响,注释不含"（非标）"
    {
        const MsduInfo m = GW_2026_MsduParser::parse(app_msdu(0x00B3, QByteArray()));
        const MsduFieldNode* pid = find_first(m.tree, QStringLiteral("Packet ID"));
        check("r12: 0x00B3 PacketID 注释含非标",
              pid && pid->value.contains(QStringLiteral("终端主动并发抄表（非标）")));
        const MsduInfo m3 = GW_2026_MsduParser::parse(app_msdu(0x0003, QByteArray()));
        const MsduFieldNode* pid3 = find_first(m3.tree, QStringLiteral("Packet ID"));
        check("r12: 0x0003 PacketID 注释不含非标",
              pid3 && pid3->value.contains(QStringLiteral("终端主动并发抄表"))
                  && !pid3->value.contains(QStringLiteral("（非标）")));
    }

    // r13: 表52 占位边界:首项长度越界只标截断不另占位;任务个数=0 时余下完整电表头在 APP 层以 电表[*] 占位
    {
        auto mk = [&](const QByteArray& tasks, int tcnt) {
            QByteArray b(14, 0); quint8* p = reinterpret_cast<quint8*>(b.data());
            p[0] = 0x81; set_bits(p, 0, 6, 6, 14); set_bits(p, 1, 4, 1, 1);
            QByteArray mh(8, 0); mh[7] = char(tcnt); b.append(mh); b.append(tasks);
            quint8* p2 = reinterpret_cast<quint8*>(b.data()); const int total = b.size() - 14;
            p2[12] = quint8(total & 0xFF); p2[13] = quint8((total >> 8) & 0xFF);
            const quint16 crc = crc16_modbus(reinterpret_cast<const quint8*>(b.constData()) + 12,
                                             b.size() - 12);
            p2[10] = quint8(crc & 0xFF); p2[11] = quint8((crc >> 8) & 0xFF);
            return GW_2026_MsduParser::parse(app_msdu(0x00E7, b));
        };
        const MsduInfo m = mk(QByteArray("\x02\x00\x09\xAA\xBB", 5), 1);
        check("r13: 首项越界标截断", find_first(m.tree, QStringLiteral("(Message truncated)")) != nullptr);
        check("r13: 首项越界不另占位", find_first(m.tree, QStringLiteral("Task [*] Response")) == nullptr);

        QByteArray nm(8, 0);
        for (int i = 0; i < 6; ++i) nm[1 + i] = char(0x70 + i);
        nm[7] = 1;
        const MsduInfo m2 = mk(nm, 0);
        check("r13: 任务个数0 不挂 任务[*]", find_first(m2.tree, QStringLiteral("Task [*] Response")) == nullptr);
        const MsduFieldNode* mp = find_first(m2.tree, QStringLiteral("Meter [*] Response"));
        const MsduFieldNode* md = mp ? find_first(mp->children, QStringLiteral("Meter [*] Data")) : nullptr;
        check("r13: 任务个数0 余下 8B 以 电表[*] 占位", md && md->rel_len == 8);
        // 严格断言:电表[*]响应与电表[1]响应挂在同一父节点(应用层节点)下;
        // 旧或关系会放行误挂到应用层之外顶层的形态(后一析取查顶层节点本身)。
        const MsduFieldNode* star_parent = nullptr;
        const MsduFieldNode* m1_parent = nullptr;
        for (const auto& n : m2.tree)
            for (const auto& c : n.children) {
                if (c.name.startsWith(QStringLiteral("Meter [*] Response"))) star_parent = &n;
                if (c.name == QStringLiteral("Meter [1] Response")) m1_parent = &n;
            }
        check("r13: 电表[*] 与 电表[1] 同级", star_parent && star_parent == m1_parent);
        // N-R7-2: 再锚定父节点就是 APP 节点;两者同被误挂到同一非 APP 父节点下时,
        // 同级断言会放行,本断言抓住(父指针须指向字段树中名为 APP 的顶层节点)。
        const MsduFieldNode* app_node = nullptr;
        for (const auto& n : m2.tree)
            if (n.name == QStringLiteral("APP")) app_node = &n;
        check("r13: 电表[*] 与 电表[1] 父节点为 APP",
              app_node && star_parent == app_node && m1_parent == app_node);
        check("r13: 任务个数0 不误报截断", find_first(m2.tree, QStringLiteral("(Message truncated)")) == nullptr);
        QByteArray sh(5, 0);
        const MsduInfo m3 = mk(sh, 0);
        check("r13: 任务个数0 余下不足 8B 仍标截断", find_first(m3.tree, QStringLiteral("(Message truncated)")) != nullptr
              && find_exact(m3.tree, QStringLiteral("Meter [*] Response")) == nullptr);
    }

    std::printf(g_fails ? "RESULT: %d FAIL\n" : "RESULT: ALL PASS\n", g_fails);
    return g_fails ? 1 : 0;
}
