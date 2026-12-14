/// 探针:南网应用层内嵌 DL/T 645-2007 / DL/T 698.45-2017 帧的整行标红判据
/// 口径:
///   - 内嵌电表帧走公共模块(common/nw_meter_frame.h → meter_frame.h / meter_frame_tree.h),
///     输出挂在「MeterFrame [N B]」分组下,值为识别出的规约名;失败字段 severity = 3。
///   - 整行标红由 frame_crc_red() → app_check_failed_scan() 决定:MeterFrame 分组内有
///     severity >= 3 字段即红。分组名或标红方式一改,本探针的「应红」用例会失败。
///   - 期望规约:先自动识别(645/698 完整校验通过);识别不出而起始符为 0x68 时按 645 结构
///     (第 1、8 字节均为 0x68)选 645,否则选 698,逐字段校验。
///     698 地址第 3 字节为 0x68 的合法帧须识别为 698(G1)。
///   - 698 L bit14 置位按千字节换算(公共模块口径);换算后超出本载荷 ⇒ 长度域 L 与实际不符,标红(G2)。
///   - 每个用例分别在中文与英文显示下各跑一遍,NW_2021 与 NW_2026 解析器各跑一遍。
/// 载荷:应用层报文(端口 0x11、数据转发、BID 0x00 数据透传至设备,表12),
///       包成单跳帧(表113 Version=2)并填真实 MSDU CRC32,避免 CRC 失败掩盖应用层判据。
/// 用法:./nw_app_meter_red_probe ; exit 0 = 全部断言通过
#include "nw_2021_msdu_parser.h"
#include "nw_2026_msdu_parser.h"
#include "crc.h"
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

static const MsduFieldNode* find_node(const QVector<MsduFieldNode>& nodes, const QString& prefix) {
    for (const MsduFieldNode& n : nodes) {
        if (n.name.startsWith(prefix)) return &n;
        if (const MsduFieldNode* r = find_node(n.children, prefix)) return r;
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
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    g_dump = argc > 1 && QByteArray(argv[1]) == "--dump";
    for (bool en : { false, true }) {
        run_all<NW_2021_MsduParser>("NW_2021", en);
        run_all<NW_2026_MsduParser>("NW_2026", en);
    }
    trl::set_enabled(false);
    std::printf("RESULT: %s (%d pass, %d fail)\n", g_fail ? "FAILED" : "ALL PASS", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
