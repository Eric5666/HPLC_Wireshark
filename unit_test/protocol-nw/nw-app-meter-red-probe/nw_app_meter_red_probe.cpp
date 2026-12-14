/// 探针:南网应用层内嵌 DL/T 645-2007 / DL/T 698.45-2017 帧的整行标红判据
/// 口径:
///   - 整行标红由 frame_crc_red() → app_check_failed_scan() 决定:节点名前缀
///     (PacketLen/FwdLen/MsgLen/ListLen/"645 "/"698 ")且值含 "FAIL" 即红。
///     任何文案或节点名改动若让该判据失效,本探针的"应红"用例会失败。
///   - 645/698 判别:645 结构自洽 → 698 帧头 HCS 自洽 → 回落 68H@7。
///     698 地址第 3 字节为 0x68 时不得误判为 645。
///   - 698 L bit14 置位时长度单位为千字节:声明超出本载荷按分段展示,不判截断、不标红。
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
    bool red;                 ///< 期望整行标红
    const char* must_node;    ///< 必须存在的节点名前缀
    const char* must_value;   ///< must_node 值须含的子串(中英文共有部分;可空)
    const char* forbid_node;  ///< 不得存在的节点名前缀(可空)
};

// 载荷与 test/lua-tshark/app_cases.json 同源(A1/A2/A3/B1/B2/G1/G2),B3/B4 由 B1 派生
static const Case kCases[] = {
    { "A1 645 全帧 CS OK",
      "1101010001000001010020000000000000001122334455660500100068123456789012681104333334336816",
      false, "645 CS", "OK", "698 " },
    { "A2 645 CS FAIL",
      "1101010001000001010020000000000000001122334455660500100068123456789012681104333334336916",
      true, "645 CS", "FAIL", nullptr },
    { "A3 645 帧截断",
      "110101000100000101001E0000000000000011223344556605000E006812345678901268112833333433",
      true, "645 Len", "FAIL", nullptr },
    { "B1 698 HCS/FCS OK",
      "110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005B4F0501000010020000D51D16",
      false, "698 FCS", "OK", "645 " },
    { "B2 698 HCS FAIL",
      "110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005C4F0501000010020000D51D16",
      true, "698 HCS", "FAIL", nullptr },
    { "B3 698 FCS FAIL",
      "110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005B4F0501000010020000D61D16",
      true, "698 FCS", "FAIL", nullptr },
    { "B4 698 L 帧截断",
      "110101000100000101002600000000000000112233445566050016006817004345AAAAAAAAAAAA005B4F0501000010020000",
      true, "698 L", "FAIL", "698 FCS" },
    { "G1 698 地址第3字节为 68H 不误判为 645",
      "110101000100000101002900000000000000112233445566050019006817004345AAAA68AAAAAA00A4120501000010020000D51D16",
      false, "698 FCS", "OK", "645 " },
    { "G2 698 L bit14 千字节单位不判截断",
      "110101000100000101002600000000000000112233445566050016006801404345AAAAAAAAAAAA00129A0501000010020000",
      false, "698 L", "KB", "698 FCS" },
};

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
        const MsduFieldNode* n = find_node(m.tree, QString::fromUtf8(c.must_node));
        check(n != nullptr, p + "存在节点 " + c.must_node);
        if (n && c.must_value && *c.must_value)
            check(n->value.contains(QString::fromUtf8(c.must_value)),
                  p + c.must_node + " 值含 " + c.must_value + " (实际: " + n->value + ")");
        if (c.forbid_node)
            check(find_node(m.tree, QString::fromUtf8(c.forbid_node)) == nullptr,
                  p + "不存在节点 " + c.forbid_node);
        check(app_check_failed_scan(m.tree) == c.red, p + (c.red ? "应用层判据为红" : "应用层判据不红"));
        check(row_red(m) == c.red, p + (c.red ? "整行标红" : "整行不标红"));
    }
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    for (bool en : { false, true }) {
        run_all<NW_2021_MsduParser>("NW_2021", en);
        run_all<NW_2026_MsduParser>("NW_2026", en);
    }
    trl::set_enabled(false);
    std::printf("RESULT: %s (%d pass, %d fail)\n", g_fail ? "FAILED" : "ALL PASS", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
