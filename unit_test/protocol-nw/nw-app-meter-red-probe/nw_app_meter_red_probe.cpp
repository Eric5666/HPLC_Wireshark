/// 探针:南网应用层内嵌 DL/T 645-2007 / DL/T 698.45-2017 帧的整行标红判据
/// 口径:
///   - 内嵌电表帧走公共模块(common/nw_meter_frame.h → meter_frame.h / meter_frame_tree.h),
///     输出挂在「MeterFrame [NB]」分组下,值为识别出的规约名;失败字段 severity = 3。
///   - 整行标红由 frame_crc_red() → app_check_failed_scan() 决定:MeterFrame 分组内有
///     severity >= 3 字段即红。分组名或标红方式一改,本探针的「应红」用例会失败。
///   - 期望规约:透传电表入口(数据透传至设备、并发抄读、透传至模块且业务代码 0x00)自动识别出的规约走声明
///     路径(帧后垃圾、第二帧损坏标红);识别不出而以 0x68 起始按 645 结构(第 1、8 字节均为 0x68)选 645,
///     否则选 698,逐字段校验;非 68H 起始或 698 建不出字段 ⇒「无法识别」标红。其他业务只收无失败字段的
///     自动识别结果(H1-H3)。698 地址第 3 字节为 0x68 的合法帧须识别为 698(G1)。
///   - 结构用例(H 组,common/nw_app_sdu.h):声明长度作内容边界(TrailingBytes)、帧长/转发/列表/报文长度
///     为 0 而有数据标非法、头不足标非法、业务扩展域按声明长度精确定位(透传)/候选不唯一不切分/未定位标红;
///     报文头固定取值(报文标识符/保留位/应用版本号/表9 组合)不符只告警(H22/H23);
///     报文列表条数大于实际、条目之外剩余字节标红,条目长度高 4 位非 0 只告警(H24-H26);
///     应用层报文不足 12 B 标红(H27)。
///   - 698 L bit14 置位按千字节换算(公共模块口径);换算后超出本载荷 ⇒ 长度域 L 与实际不符,标红(G2)。
///   - 每个用例分别在中文与英文显示下各跑一遍,NW_2021 与 NW_2026 解析器各跑一遍。
/// 载荷:应用层报文(端口 0x11、数据转发、BID 0x00 数据透传至设备,表12),
///       包成单跳帧(表113 Version=2)并填真实 MSDU CRC32,避免 CRC 失败掩盖应用层判据。
/// 用法:./nw_app_meter_red_probe ; exit 0 = 全部断言通过
#include "nw_2021_msdu_parser.h"
#include "nw_2026_msdu_parser.h"
#include "crc.h"
#include <cstring>
#include "msdu_crc_state.h"
#include "i18n.h"

#include <QCoreApplication>
#include <QByteArray>
#include <QString>
#include <cstdio>

static int g_fail = 0;
static int g_pass = 0;
static void check(bool ok, const QString& name) {
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name.toUtf8().constData());
    if (ok) ++g_pass; else ++g_fail;
}

/// @brief 应用层报文 → 单跳帧 body(MSDU Type=1,MSDULength 低字节在前,尾部 CRC32 真值)
static QByteArray make_body(const QByteArray& app) {
    QByteArray body;
    body.append(char(0x04));                       // 表113 Version(bits1-2)=2 → 单跳帧
    body.append(char(0x01));                       // 表114 MSDU Type=1 应用层报文
    body.append(char(app.size() & 0xFF));
    body.append(char((app.size() >> 8) & 0xFF));
    body.append(app);
    QByteArray tmp = app;
    tmp.append(4, '\0');
    // crc.h 约定:crc32_le 遍历 len-4 字节(末 4B 为 CRC 自身)
    const quint32 c = crc32_le(reinterpret_cast<const quint8*>(tmp.constData()), tmp.size());
    for (int i = 0; i < 4; ++i) body.append(char((c >> (8 * i)) & 0xFF));
    return body;
}

static QString strip_size_suffix(QString name) {
    if (!name.endsWith(QLatin1Char(']'))) return name;
    const int start = int(name.lastIndexOf(QLatin1String(" [")));
    if (start < 0) return name;
    const int digit_start = start + 2;
    const int unit = int(name.size()) - 2;
    if (unit <= digit_start || (name[unit] != QLatin1Char('b') && name[unit] != QLatin1Char('B'))) return name;
    for (int i = digit_start; i < unit; ++i)
        if (!name[i].isDigit() || name[i].unicode() >= 128) return name;
    return name.left(start);
}

static const MsduFieldNode* find_node(const QVector<MsduFieldNode>& nodes, const QString& expected) {
    const bool expected_has_size = strip_size_suffix(expected) != expected;
    for (const MsduFieldNode& n : nodes) {
        const bool matches = expected_has_size ? n.name == expected : strip_size_suffix(n.name) == expected;
        if (matches) return &n;
        if (const MsduFieldNode* r = find_node(n.children, expected)) return r;
    }
    return nullptr;
}

static bool row_red(const MsduInfo& m) {
    PacketEntry e;
    e.msdu = m;
    return frame_crc_red(e);
}

struct Case {
    const char* name;
    const char* hex;
    bool red;             ///< 期望整行标红
    const char* kind;     ///< MeterFrame 分组值(识别出的规约名)
};

// 载荷与 test/lua-tshark/app_cases.json 同源(A1/A2/A3/B1/B2/G1/G2),B3/B4 由 B1 派生
static const Case kCases[] = {
    { "A1 645 全帧 CS OK",
      "1101010001000001010020000000000000001122334455660500100068123456789012681104333334336816",
      false, "DL/T 645" },
    { "A2 645 CS FAIL",
      "1101010001000001010020000000000000001122334455660500100068123456789012681104333334336916",
      true, "DL/T 645" },
    { "A3 645 帧截断",
      "110101000100000101001E0000000000000011223344556605000E006812345678901268112833333433",
      true, "DL/T 645" },
    { "B1 698 HCS/FCS OK",
      "110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005B4F0501000010020000D51D16",
      false, "DL/T 698.45" },
    { "B2 698 HCS FAIL",
      "110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005C4F0501000010020000D51D16",
      true, "DL/T 698.45" },
    { "B3 698 FCS FAIL",
      "110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005B4F0501000010020000D61D16",
      true, "DL/T 698.45" },
    { "B4 698 L 帧截断",
      "110101000100000101002600000000000000112233445566050016006817004345AAAAAAAAAAAA005B4F0501000010020000",
      true, "DL/T 698.45" },
    { "G1 698 地址第3字节为 68H 识别为 698",
      "110101000100000101002900000000000000112233445566050019006817004345AAAA68AAAAAA00A4120501000010020000D51D16",
      false, "DL/T 698.45" },
    { "G2 698 L bit14 千字节换算后超出载荷",
      "110101000100000101002600000000000000112233445566050016006801404345AAAAAAAAAAAA00129A0501000010020000",
      true, "DL/T 698.45" },
};

/// 结构用例:载荷与 test/lua-smoke/app_smoke.lua H 组同源
struct StructCase {
    const char* name;
    const char* hex;
    bool red;             ///< 期望整行标红
    bool meter;           ///< 期望存在 MeterFrame 分组
    const char* node;     ///< 期望存在的节点名前缀(nullptr = 不查)
};
static const StructCase kStructCases[] = {
    { "H1 命令帧 68H 坏帧不嗅探不标红",
      "11010100020005010100100068123456789012681104333334336916",
      false, false, nullptr },
    { "H2 透传至模块 BizCode=0x01 坏帧不标红",
      "1301010001000101010020000000000000001122334455660001100068123456789012681104333334336916",
      false, false, nullptr },
    { "H3 抄控器协议端口非 0x11 不按透传",
      "1301010004000001010014000007100068123456789012681104333334336916",
      false, false, nullptr },
    { "H4 转发长度小于可用 余字节不解析",
      "110101000100000101002200000000000000112233445566050010006812345678901268110433333433681668AA",
      false, true, "TrailingBytes" },
    { "H5 转发长度为 0 其后有字节标非法",
      "1101010001000001010020000000000000001122334455660500000068123456789012681104333334336916",
      true, false, "TrailingBytes" },
    { "H6 并发抄读列表长度 0",
      "110101000100020101001200000000000000112233445566000A05000000",
      false, false, "Message List Length" },
    { "H7 报文长度为 0 标非法",
      "110101000100020101001500000000000000112233445566000A05000300010000",
      true, false, "Message Length" },
    { "H8 透传扩展域长度字节为 0 标非法",
      "110101000110000101002100000000000000112233445566050010006812345678901268110433333433681600",
      true, true, "Ext Domain" },
    { "H9 扩展域定位",
      "110101000110000101002300000000000000112233445566050010006812345678901268110433333433681602AABB",
      false, true, "Ext Domain" },
    { "H10 业务数据单元头不足",
      "1101010001000001010008000000000000001122",
      true, false, "Forward Data Length" },
    { "H11 帧长为 0 而有载荷标非法",
      "1101010001000001010000000000000000001122334455660500100068123456789012681104333334336816",
      true, false, "Packet Length" },
    { "H12 抄控器报文长度 0 其后有字节标非法",
      "1101010004000001010014000007000068123456789012681104333334336816",
      true, false, "Message Length" },
    { "H13 并发抄读列表长度 0 其后有字节标非法",
      "110101000100020101002500000000000000112233445566000A0500000001100068123456789012681104333334336816",
      true, false, "Message List Length" },
    { "H14 强制入口非 68H 起始标红",
      "11010100010000010100180000000000000011223344556605000800AABBCCDD11223344",
      true, true, "MeterFrame" },
    { "H15 强制入口 68H 但非 645 且 698 不自洽标红",
      "110101000100000101001800000000000000112233445566050008006801020304050607",
      true, true, "MeterFrame" },
    { "H16 首帧合法其后垃圾标红",
      "1101010001000001010022000000000000001122334455660500120068123456789012681104333334336816AABB",
      true, true, "MeterFrame" },
    { "H17 第二帧损坏标红",
      "110101000100000101003000000000000000112233445566050020006812345678901268110433333433681668123456789012681104333334336916",
      true, true, "MeterFrame" },
    { "H18 两帧均合法不标红",
      "110101000100000101003000000000000000112233445566050020006812345678901268110433333433681668123456789012681104333334336816",
      false, true, "MeterFrame" },
    { "H19 透传长扩展域按声明长度精确定位",
      "110101000110000101002700000000000000112233445566050010006812345678901268110433333433681606112233024455",
      false, true, "Ext Domain [7B]" },
    { "H20 非透传扩展域候选不唯一不切分不标红",
      "110101000210050101000900112206112233024455",
      false, false, "Ext Domain" },
    { "H21 非透传扩展域未定位标红",
      "11010100021005010100040011223344",
      true, false, "Ext Domain" },
    { "H22 报文头固定值不符只告警不标红",
      "1102010151000002010020000000000000001122334455660500100068123456789012681104333334336816",
      false, true, "Packet ID" },
    { "H23 表9 未定义组合只告警",
      "1301010001000001010020000000000000001122334455660500100068123456789012681104333334336916",
      false, false, "Business ID (BID)" },
    { "H24 报文条数大于实际标红",
      "110101000100020101002500000000000000112233445566000A0500130002100068123456789012681104333334336816",
      true, true, "MsgCount" },
    { "H25 列表内条目之外剩余字节标红",
      "110101000100020101002700000000000000112233445566000A0500150001100068123456789012681104333334336816AABB",
      true, true, "ListRemainder" },
    { "H26 条目长度高 4 位非 0 只告警",
      "110101000100020101002500000000000000112233445566000A0500130001101068123456789012681104333334336816",
      false, true, "Message Length" },
    { "H27 应用层报文不足 12 B 标红",
      "1101010001000001",
      true, false, "Channel Control Info + Business Header" },
    { "H28 转发长度截断电表帧 字段值不读边界外字节",
      "11010100010000010100200000000000000011223344556605000C0068123456789012681104333334336816",
      true, true, "MeterFrame" },
    { "P1 停上电位图",
      "130101000380010101000400010500C0",
      false, false, "Power On/Off Event" },
    { "P2 停上电地址",
      "130101000380010101001100030200010203040506000A0B0C0D0E0F01",
      false, false, "Power On/Off Event" },
    { "P3 停上电电表个数大于实际标红",
      "130101000380010101000A0003030001020304050600",
      true, false, "MeterCount" },
    { "P4 停上电体限定在帧长内",
      "130101000380010101000A00030100010203040506000A0B0C0D0E0F01",
      false, false, "Power On/Off Event" },
};

static bool g_dump = false;   ///< --dump:打印每例 MeterFrame 子树(排查用)
static void dump(const QVector<MsduFieldNode>& nodes, int depth) {
    for (const MsduFieldNode& n : nodes) {
        std::printf("%*s%s: %s%s\n", depth * 2, "", n.name.toUtf8().constData(),
                    n.value.toUtf8().constData(), n.severity >= 3 ? "  <ERR>" : "");
        dump(n.children, depth + 1);
    }
}

static bool has_sev3(const QVector<MsduFieldNode>& nodes) {
    for (const MsduFieldNode& n : nodes)
        if (n.severity >= 3 || has_sev3(n.children)) return true;
    return false;
}

template <typename Parser>
static void run_all(const char* tag, bool en) {
    trl::set_enabled(en);
    const char* lang = en ? "en" : "zh";
    for (const Case& c : kCases) {
        const QByteArray app = QByteArray::fromHex(c.hex);
        const MsduInfo m = Parser::parse(make_body(app));
        const QString p = QStringLiteral("[%1/%2] %3: ").arg(tag, lang, QString::fromUtf8(c.name));
        const MsduFieldNode* crc = find_node(m.tree, QStringLiteral("MSDU CRC32"));
        check(crc && crc->value.contains(QLatin1String("OK")), p + "MSDU CRC32 OK(隔离应用层判据)");
        const MsduFieldNode* g = find_node(m.tree, QStringLiteral("MeterFrame"));
        check(g != nullptr, p + "存在 MeterFrame 分组");
        if (g && g_dump) dump(QVector<MsduFieldNode>{*g}, 1);
        if (g) {
            check(g->value == QString::fromUtf8(c.kind), p + "MeterFrame 值为 " + c.kind + " (实际: " + g->value + ")");
            check(has_sev3(g->children) == c.red, p + (c.red ? "分组内有标红字段" : "分组内无标红字段"));
        }
        check(app_check_failed_scan(m.tree) == c.red, p + (c.red ? "应用层判据为红" : "应用层判据不红"));
        check(row_red(m) == c.red, p + (c.red ? "整行标红" : "整行不标红"));
    }
    for (const StructCase& c : kStructCases) {
        const QByteArray app = QByteArray::fromHex(c.hex);
        const MsduInfo m = Parser::parse(make_body(app));
        const QString p = QStringLiteral("[%1/%2] %3: ").arg(tag, lang, QString::fromUtf8(c.name));
        const MsduFieldNode* crc = find_node(m.tree, QStringLiteral("MSDU CRC32"));
        check(crc && crc->value.contains(QLatin1String("OK")), p + "MSDU CRC32 OK(隔离应用层判据)");
        const bool meter = find_node(m.tree, QStringLiteral("MeterFrame")) != nullptr;
        check(meter == c.meter, p + (c.meter ? "存在 MeterFrame 分组" : "无 MeterFrame 分组"));
        if (c.node) {
            const MsduFieldNode* n = find_node(m.tree, QString::fromUtf8(c.node));
            check(n != nullptr, p + "存在节点 " + QString::fromUtf8(c.node));
            // 报文头固定取值核对:不符只告警(severity 2),不标整行红
            if (n && !c.red && (std::strcmp(c.node, "Packet ID") == 0 || std::strcmp(c.node, "Business ID (BID)") == 0
                                || std::strcmp(c.node, "Message Length") == 0))
                check(n->severity == 2, p + QString::fromUtf8(c.node) + " 告警(severity 2)");
        }
        check(row_red(m) == c.red, p + (c.red ? "整行标红" : "整行不标红"));
        if (g_dump) dump(m.tree, 1);
    }
}

/// I 组覆盖 SPLC 第5部分 表22/表24 位域、响应状态警告及标准版本号未知时的 BPLC 控制域布局。
/// 控制域标准版本 2 按 SPLC 第5部分 表3 展示任务优先级;标准版本 1/未知按双模第2部分 表274 展示 D11~D4 保留位。
/// 载荷与 test/lua-smoke/app_smoke*.lua I1-I8 同源。
static const char* kI1 = "110101000100020101001200000000000000112233445566F50A05000000";   // 配置字 0xF5
static const char* kI2 = "1101010001800201010011001122334455660000000000000000000000";     // 应答状态 0x00(正常)
static const char* kI3 = "110101000103020101001200000000000000112233445566F00A05000000";   // 控制域 D11~D8=3,配置字 0xF0
static const char* kI4 = "1101010001800201010011001122334455660000000000001100000000";     // 状态码与 RSV0 均非 0
static const char* kI5 = "1101010001800201010011001122334455660000000000001000000000";     // 状态码非 0、RSV0 为 0
static bool g_show = false;   ///< --show:打印 I 组业务报文头/业务数据单元子树(报告摘录用)
static void show(const char* title, const MsduInfo& m) {
    if (!g_show) return;
    std::printf("---- %s\n", title);
    for (const MsduFieldNode& n : m.tree)
        if (strip_size_suffix(n.name) == QLatin1String("Business Header")
            || find_node(n.children, QStringLiteral("Config Word"))
            || find_node(n.children, QStringLiteral("Response State"))
            || find_node(n.children, QStringLiteral("Source Address")))
            dump(QVector<MsduFieldNode>{n}, 1);
}
template <typename Parser>
static void run_ctrl(const char* tag, bool en) {
    trl::set_enabled(en);
    const QString p = QStringLiteral("[%1/%2] ").arg(QLatin1String(tag), QLatin1String(en ? "en" : "zh"));
    {   // I1 配置字 D4/D5/D6-D7 与低 4 位保留字段分别展示
        const MsduInfo m = Parser::parse(make_body(QByteArray::fromHex(kI1)), 2);
        show("I1 v2", m);
        const MsduFieldNode* n = find_node(m.tree, QStringLiteral("Config Word [8b]"));
        const MsduFieldNode* unack = find_node(m.tree, QStringLiteral("No-Reply Retry Flag D4 [1b]"));
        const MsduFieldNode* deny = find_node(m.tree, QStringLiteral("Denial Retry Flag D5 [1b]"));
        const MsduFieldNode* max_retry = find_node(m.tree, QStringLiteral("Maximum Retry Count D6-D7 [2b]"));
        const MsduFieldNode* reserved = find_node(m.tree, QStringLiteral("RSV0 D0-D3 [4b]"));
        check(n && n->value == QStringLiteral("0xF5") && n->severity == 0, p + "I1 Config Word 父节点保留原始字节且不告警");
        check(unack && unack->value == (en ? QStringLiteral("1 - Retry") : QStringLiteral("1 - 重试")), p + "I1 D4 未应答重试标志=1");
        check(deny && deny->value == (en ? QStringLiteral("1 - Retry") : QStringLiteral("1 - 重试")), p + "I1 D5 否认重试标志=1");
        check(max_retry && max_retry->value == QStringLiteral("3"), p + "I1 D6-D7 最大重试次数=3");
        check(reserved && reserved->value == (en ? QStringLiteral("0x0005 (Mismatch: reserved bits should be 0)")
                                                   : QStringLiteral("0x0005 (不符:保留位应为 0)")) && reserved->severity == 2,
              p + "I1 RSV0=0x5 且独立告警");
        check(!row_red(m), p + "I1 整行不标红");
    }
    {   // I2 应答状态 D7-D4 与 D0-D3 独立展示;SPLC 第5部分 表24明确状态 0=正常应答
        const MsduInfo m = Parser::parse(make_body(QByteArray::fromHex(kI2)), 2);
        show("I2 v2", m);
        const MsduFieldNode* n = find_node(m.tree, QStringLiteral("Response State [8b]"));
        const MsduFieldNode* code = find_node(m.tree, QStringLiteral("Response State Code D7-D4 [4b]"));
        const MsduFieldNode* reserved = find_node(m.tree, QStringLiteral("RSV0 D0-D3 [4b]"));
        check(n && n->value == QStringLiteral("0x00"), p + "I2 Response State 父节点保留原始字节");
        check(code && code->value == (en ? QStringLiteral("0 - Normal Response") : QStringLiteral("0 - 正常应答")), p + "I2 D7-D4 状态0标注正常应答");
        check(reserved && reserved->value == QStringLiteral("0x0000") && reserved->severity == 0,
              p + "I2 D0-D3 保留字段=0 无告警");
        check(n && n->severity == 0, p + "I2 Response State 保留位为 0 无告警");
    }
    {   // I4 状态码和低位 RSV0 均非 0,分别显示警告且不把未定义码解释为特定状态
        const MsduInfo m = Parser::parse(make_body(QByteArray::fromHex(kI4)), 2);
        show("I4 v2", m);
        const MsduFieldNode* code = find_node(m.tree, QStringLiteral("Response State Code D7-D4 [4b]"));
        const MsduFieldNode* reserved = find_node(m.tree, QStringLiteral("RSV0 D0-D3 [4b]"));
        const QString code_warning = en
            ? QStringLiteral("1 (Nonzero response status; the spec only identifies 0 as a normal response)")
            : QStringLiteral("1 (不符:应答状态码非 0；规约仅说明 0 为正常应答)");
        const QString rsv_warning = en
            ? QStringLiteral("0x0001 (Mismatch: reserved bits should be 0)")
            : QStringLiteral("0x0001 (不符:保留位应为 0)");
        check(code && code->value == code_warning && code->severity == 2, p + "I4 非零状态码只按非 0 告警");
        check(reserved && reserved->value == rsv_warning && reserved->severity == 2,
              p + "I4 RSV0 非 0 独立告警");
        check(!row_red(m), p + "I4 severity 2 告警不标整行红");
    }
    {   // I5 非零状态码且 RSV0=0,只报告规约中有依据的状态码异常
        const MsduInfo m = Parser::parse(make_body(QByteArray::fromHex(kI5)), 2);
        const MsduFieldNode* code = find_node(m.tree, QStringLiteral("Response State Code D7-D4 [4b]"));
        const MsduFieldNode* reserved = find_node(m.tree, QStringLiteral("RSV0 D0-D3 [4b]"));
        check(code && code->severity == 2, p + "I5 非零状态码有 severity 2 告警");
        check(reserved && reserved->value == QStringLiteral("0x0000") && reserved->severity == 0,
              p + "I5 RSV0 为 0 且无告警");
    }
    {   // I6 截断配置字/应答状态时不展开位域,与 Lua 的头长门槛一致
        const QByteArray cfg_short = QByteArray::fromHex(kI1).left(29);  // 业务数据单元 17B,SPLC 第5部分 表22 头长 18B
        const QByteArray resp_short = QByteArray::fromHex(kI4).left(28); // 业务数据单元 16B,SPLC 第5部分 表24 头长 17B
        const MsduInfo cm = Parser::parse(make_body(cfg_short), 2);
        const MsduInfo rm = Parser::parse(make_body(resp_short), 2);
        check(find_node(cm.tree, QStringLiteral("No-Reply Retry Flag D4 [1b]")) == nullptr,
              p + "I6 截断配置字不展开 D4");
        check(find_node(rm.tree, QStringLiteral("Response State Code D7-D4 [4b]")) == nullptr,
              p + "I6 截断应答状态不展开状态码");
    }
    for (int ver : { 2, 1, 0, -1 }) {   // I3 控制域按标准版本号分派
        const MsduInfo m = Parser::parse(make_body(QByteArray::fromHex(kI3)), ver);
        show(ver == 2 ? "I3 v2" : ver == 1 ? "I3 v1" : ver == 0 ? "I3 v0" : "I3 unknown", m);
        const QString q = p + QStringLiteral("I3 标准版本号 %1: ").arg(ver);
        const MsduFieldNode* tp = find_node(m.tree, QStringLiteral("Task Priority"));
        const MsduFieldNode* r4 = find_node(m.tree, QStringLiteral("RSVBits1 [4b]"));
        const MsduFieldNode* r8 = find_node(m.tree, QStringLiteral("RSVBits1 [8b]"));
        const MsduFieldNode* cw = find_node(m.tree, QStringLiteral("Config Word [8b]"));
        const MsduFieldNode* cr = find_node(m.tree, QStringLiteral("RSV0 D0-D3 [4b]"));
        check(cw && cw->value == QStringLiteral("0xF0") && cw->severity == 0 && cr && cr->value == QStringLiteral("0x0000"),
              q + "Config Word 父字段与 D0-D3 保留字段均无告警");
        if (ver == 2) {
            check(tp && tp->name == QStringLiteral("Task Priority [4b]") && tp->value == QStringLiteral("3"), q + "Task Priority [4b] = 3");
            check(r4 && !r8 && r4->severity == 0, q + "RSVBits1 [4b](D7~D4)无告警");
        } else {
            check(!tp && r8 && !r4, q + "RSVBits1 [8b](D11~D4),无 Task Priority");
            check(r8 && r8->severity == 2, q + "RSVBits1 [8b] 非 0 告警(severity 2)");
        }
        check(!row_red(m), q + "整行不标红");
    }
}


/// 地址序(SPLC 第5部分):透传/并发抄读源/目的为「主节点+实际电表」配对,电表侧
/// 低字节在前反序显示、主节点侧帧序;站点间通信(表25/26)源/目的均为 STA MAC 不反序;
/// 停上电地址方式电表地址反序。
template <typename Parser>
static void run_addr_order(const char* tag, bool en) {
    trl::set_enabled(en);
    const QString p = QStringLiteral("[%1/%2] 地址序: ").arg(QLatin1String(tag), QLatin1String(en ? "en" : "zh"));
    {   // 数据透传至设备下行(表12):源=主节点 010203040506 帧序,目的=电表 112233445566 反序
        const MsduInfo m = Parser::parse(make_body(QByteArray::fromHex(
            "1101010001000001010020000102030405061122334455660500100068123456789012681104333334336816")));
        const MsduFieldNode* src = find_node(m.tree, QStringLiteral("Source Address [48b]"));
        const MsduFieldNode* dst = find_node(m.tree, QStringLiteral("Destination Address [48b]"));
        check(src && src->value == QStringLiteral("01:02:03:04:05:06"), p + "下行源(主节点)不反序");
        check(dst && dst->value == QStringLiteral("66:55:44:33:22:11"), p + "下行目的(电表)反序");
    }
    {   // 并发抄读上行(表24,I2 派生):源=电表 112233445566 反序,目的=主节点 010203040506 帧序
        const MsduInfo m = Parser::parse(make_body(QByteArray::fromHex(
            "11010100018002010100110011223344556601020304050600000000")));
        const MsduFieldNode* src = find_node(m.tree, QStringLiteral("Source Address [48b]"));
        const MsduFieldNode* dst = find_node(m.tree, QStringLiteral("Destination Address [48b]"));
        check(src && src->value == QStringLiteral("66:55:44:33:22:11"), p + "上行源(电表)反序");
        check(dst && dst->value == QStringLiteral("01:02:03:04:05:06"), p + "上行目的(主节点)不反序");
    }
    {   // 站点间通信下行(表25):源/目的均为 STA MAC,两侧帧序不反序
        const MsduInfo m = Parser::parse(make_body(QByteArray::fromHex(
            "13010100010003010100100001020304050611223344556605000000")));
        const MsduFieldNode* src = find_node(m.tree, QStringLiteral("Source Address [48b]"));
        const MsduFieldNode* dst = find_node(m.tree, QStringLiteral("Destination Address [48b]"));
        check(src && src->value == QStringLiteral("01:02:03:04:05:06"), p + "站点间源(STA MAC)不反序");
        check(dst && dst->value == QStringLiteral("11:22:33:44:55:66"), p + "站点间目的(STA MAC)不反序");
    }
    {   // 停上电地址方式(P2):电表地址 010203040506 反序
        const MsduInfo m = Parser::parse(make_body(QByteArray::fromHex(
            "130101000380010101001100030200010203040506000A0B0C0D0E0F01")));
        const MsduFieldNode* a = find_node(m.tree, QStringLiteral("MeterAddr [48b]"));
        check(a && a->value == QStringLiteral("06:05:04:03:02:01"), p + "停上电电表地址反序");
    }
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    g_dump = argc > 1 && QByteArray(argv[1]) == "--dump";
    g_show = argc > 1 && QByteArray(argv[1]) == "--show";
    for (bool en : { false, true }) {
        run_all<NW_2021_MsduParser>("NW_2021", en);
        run_all<NW_2026_MsduParser>("NW_2026", en);
        run_ctrl<NW_2021_MsduParser>("NW_2021", en);
        run_ctrl<NW_2026_MsduParser>("NW_2026", en);
        run_addr_order<NW_2021_MsduParser>("NW_2021", en);
        run_addr_order<NW_2026_MsduParser>("NW_2026", en);
    }
    trl::set_enabled(false);
    std::printf("RESULT: %s (%d pass, %d fail)\n", g_fail ? "FAILED" : "ALL PASS", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
