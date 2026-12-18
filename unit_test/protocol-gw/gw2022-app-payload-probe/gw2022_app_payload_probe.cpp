// gw2022_app_payload_probe.cpp
// GW_2022 应用层按规约解析回归(HDC1.0-4.3,Q/GDW 12087.43—2020 §5.2-§5.13):
//   0x0001-0x0004/0x0006/0x0008/0x0011-0x0013/0x0030-0x0036/0x0040/0x0041/0x00A1-0x00A3,
//   以及转发数据的 DL/T 645(规约类型 1 = 645—1997、2 = 645—2007)/ DL/T 698.45 帧校验;
//   0x0020/0x00A0/0x00A4/非标 ID 保持载荷 hex 原文(hex: 向量)。
// 输入 vectors.txt(gen_vectors.py 生成,与 Lua 探针 unit_test/wireshark-lua/gw2022-app-payload-probe 共用),
// 每条向量构造 16B MSDU 头 + APP_BASE + 载荷 + MSDU CRC32,经 GW_2022_MsduParser::parse 后:
//   ① 把 APP 节点(PortNum/PacketID/安全机制/PacketCtrWord 之后)按「缩进 名 = 值 @载荷偏移+长度[ [ERR]]」
//      输出(标红节点 severity=3 行尾加 [ERR];APP 头 PortNum 标红时首行输出「(APP PortNum) [ERR]」),
//      与 golden.txt 逐行比对(Lua 探针比对同一份 golden ⇒ 两边节点名/值/高亮范围/标红一致);
//   ② 全部向量:每个节点的高亮范围在载荷实际长度之内,且不越出最近一个带范围的祖先节点;
//      ok: 无回退、无标红;bad: 无整体回退、至少一个标红节点(用户 2026-12-11 规则:局部 hex + 标红);
//      short:/sec: 整体回退(实际 < 报文头长度 / 安全机制非明文)只有「(回退为原文)」+ Payload 两个节点,
//      两者 rel_start=载荷起点、rel_len=载荷长度;hex: 只有 Payload 一个节点(原文 hex,高亮 = 整个载荷);
//      crc: MSDU CRC32 FAIL ⇒ 字段树只留 CRC 证据节点;
//   ③ 英文界面(trl::set_enabled(true))再跑一遍,与 golden_en.txt 比对(Lua 以 HPLC_RF_LANG=en 比对同一份);
//   ④ v2ok:/v2bad:(HDC1.0-4.3 表2 无、仅 HDC2.0-4.3 表2 有的 0x0005/0x00E2/0x00E3/0x00E5/0x00E6/0x00E7/0x00E8,
//      用户 2026-12-12 规则「按 2.0 解析,报文 ID 字段树标记 2.0」):golden 首行「(APP PacketID) = 名称 (HDC2.0 定义)」;
//      v2ok: 无回退、无标红、无「异常」内联、无截断节点、不补 Payload;v2bad: 至少一处异常(标红 / 「异常」内联 /
//      截断 / 回退 / CRC16 FAIL / 未按格式解析补 Payload);其余向量的 PacketID 不得带该标记;
//      每个此类 ID 至少一条 v2ok 与一条 v2bad。
// 用法: gw2022_app_payload_probe <vectors.txt> <golden.txt> <golden_en.txt> [--write-golden]
#include <cstdio>
#include <cstdint>
#include <QCoreApplication>
#include <QByteArray>
#include <QFile>
#include <QString>
#include <QStringList>
#include <QSet>
#include <QTextStream>
#include "bplcframe.h"
#include "i18n.h"
#include "fieldtools.h"
#include "crc.h"
#include "gw_protocol/gw_2022/gw_2022_msdu_parser.h"

static int g_fails = 0;
static int g_checks = 0;
static void check(const QString& name, bool ok) {
    ++g_checks;
    std::printf("%-78s %s\n", name.toUtf8().constData(), ok ? "PASS" : "FAIL");
    if (!ok) ++g_fails;
}

static const int kHeadSize = 16;            // 标准 MSDU 头(MACAddrFlag=0)
static const int kPayloadStart = kHeadSize + 4;   // 应用层载荷在 MSDU 帧内的起点

struct Vec {
    QString tag;
    quint16 packet_id = 0;
    quint8 port = 0;
    int src = 0;
    int dst = 0;
    bool crc_ok = true;
    QByteArray body;
};

static QByteArray build_msdu(const Vec& v) {
    QByteArray payload(4, 0);
    payload[0] = char(v.port);
    payload[1] = char(v.packet_id & 0xFF);
    payload[2] = char((v.packet_id >> 8) & 0xFF);
    payload[3] = 0;
    payload.append(v.body);
    QByteArray hdr(kHeadSize, 0);
    quint8* h = reinterpret_cast<quint8*>(hdr.data());
    set_bits(h, 0, 4, 12, quint64(v.src));
    set_bits(h, 2, 0, 12, quint64(v.dst));
    set_bits(h, 5, 0, 16, 1);
    h[7] = 48;   // MSDUType = 应用层
    set_bits(h, 8, 0, 11, quint64(payload.size()));
    quint32 crc = crc32_le(reinterpret_cast<const quint8*>(payload.constData()), payload.size() + 4);
    if (!v.crc_ok) crc ^= 0x5A5A5A5Au;
    QByteArray tail(4, 0);
    for (int i = 0; i < 4; ++i) tail[i] = char((crc >> (8 * i)) & 0xFF);
    return hdr + payload + tail;
}

// 整段载荷原文节点:「Payload」「EventPacket Payload」,有高亮时带「[NB]」(用户 2026-12-16)
static bool is_payload_name(const QString& n) {
    return n == QStringLiteral("Payload") || n.startsWith(QStringLiteral("Payload ["))
        || n == QStringLiteral("EventPacket Payload") || n.startsWith(QStringLiteral("EventPacket Payload ["));
}
// golden 记作「Payload」+ 原名的大小标注(Lua 侧 app_payload 同口径)
static QString payload_golden_name(const QString& n) {
    const int i = int(n.indexOf(QStringLiteral(" [")));
    return QStringLiteral("Payload") + (i >= 0 ? n.mid(i) : QString());
}
static bool is_fallback_name(const QString& n) {
    return n.startsWith(QStringLiteral("(回退为原文)")) || n.startsWith(QStringLiteral("(Raw Fallback)"));
}

static void dump(const QVector<MsduFieldNode>& nodes, int depth, QStringList& out) {
    for (const MsduFieldNode& n : nodes) {
        const QString name = is_payload_name(n.name) ? payload_golden_name(n.name) : n.name;
        // 0 长节点(rel_len <= 0)无高亮:同 GUI tree_msdu_raw_ranges(rel_len <= 0 不出区间)与 Lua render
        // (0 长按无范围节点添加),按无范围「-」记录
        const QString rng = (n.rel_start < 0 || n.rel_len <= 0) ? QStringLiteral("-")
            : QStringLiteral("%1+%2").arg(n.rel_start - kPayloadStart).arg(n.rel_len);
        out << QStringLiteral("%1%2 = %3 @%4%5").arg(QString(depth * 2, QChar(' '))).arg(name).arg(n.value).arg(rng)
                   .arg(n.severity >= 3 ? QStringLiteral(" [ERR]") : QString());
        dump(n.children, depth + 1, out);
    }
}

/// 每个节点的范围在 [lo, hi) 内(lo/hi 初值 = 载荷 [0, len),带范围的节点收紧为其子节点的父范围)
static bool all_in_range(const QVector<MsduFieldNode>& nodes, int lo, int hi, QString* bad = nullptr) {
    for (const MsduFieldNode& n : nodes) {
        int clo = lo, chi = hi;
        if (n.rel_start >= 0 && n.rel_len > 0) {   // 0 长节点无高亮,不参与范围检查(见 dump)
            const int s = n.rel_start - kPayloadStart;
            if (s < lo || n.rel_len <= 0 || s + n.rel_len > hi) {
                if (bad) *bad = QStringLiteral("%1 @%2+%3 越出 [%4,%5)").arg(n.name).arg(s).arg(n.rel_len).arg(lo).arg(hi);
                return false;
            }
            clo = s; chi = s + n.rel_len;
        }
        if (!all_in_range(n.children, clo, chi, bad)) return false;
    }
    return true;
}
static int count_err(const QVector<MsduFieldNode>& nodes) {
    int k = 0;
    for (const MsduFieldNode& n : nodes) k += (n.severity >= 3 ? 1 : 0) + count_err(n.children);
    return k;
}
/// APP 头 4 节点中 PortNum 标红 ⇒ golden 首行「(APP PortNum) [ERR]」(Lua 同口径)
static bool port_err(const MsduFieldNode& app) {
    for (int i = 0; i < 4 && i < app.children.size(); ++i)
        if (app.children[i].name.startsWith(QStringLiteral("Port Number")) && app.children[i].severity >= 3) return true;
    return false;
}

/// HDC2.0-only 异常判定(见文件头 ④):标红 / 「异常」内联 / 截断节点 / 回退 / CRC16 FAIL / 补 Payload
static bool v2_anomaly(const QVector<MsduFieldNode>& nodes) {
    for (const MsduFieldNode& n : nodes) {
        if (n.severity >= 3 || n.value.contains(QStringLiteral("(异常")) || n.name == QStringLiteral("(Message truncated)")
            || is_fallback_name(n.name) || n.value.endsWith(QStringLiteral(" FAIL"))
            || is_payload_name(n.name))
            return true;
        if (v2_anomaly(n.children)) return true;
    }
    return false;
}
/// APP 头 PacketID 节点值
static QString packet_id_value(const MsduFieldNode& app) {
    for (int i = 0; i < 4 && i < app.children.size(); ++i)
        if (app.children[i].name.startsWith(QStringLiteral("Packet ID"))) return app.children[i].value;
    return QString();
}

static const MsduFieldNode* find_app(const QVector<MsduFieldNode>& tree) {
    for (const MsduFieldNode& n : tree)
        if (n.name == QStringLiteral("APP")) return &n;
    return nullptr;
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    if (argc < 4) { std::fprintf(stderr, "usage: %s <vectors.txt> <golden.txt> <golden_en.txt> [--write-golden]\n", argv[0]); return 2; }
    const bool write_golden = argc > 4 && QString::fromLocal8Bit(argv[4]) == QStringLiteral("--write-golden");
    QFile vf(QString::fromLocal8Bit(argv[1]));
    if (!vf.open(QIODevice::ReadOnly)) { std::fprintf(stderr, "cannot open vectors\n"); return 2; }
    QVector<Vec> vecs;
    for (const QByteArray& raw : vf.readAll().split('\n')) {
        const QString line = QString::fromUtf8(raw).trimmed();
        if (line.isEmpty() || line.startsWith(QLatin1Char('#'))) continue;
        const QStringList p = line.split(QLatin1Char('|'));
        if (p.size() != 7) { std::fprintf(stderr, "bad vector line: %s\n", raw.constData()); return 2; }
        Vec v;
        v.tag = p[0];
        v.packet_id = quint16(p[1].toUInt(nullptr, 16));
        v.port = quint8(p[2].toUInt(nullptr, 16));
        v.src = p[3].toInt();
        v.dst = p[4].toInt();
        v.crc_ok = p[5] == QStringLiteral("ok");
        v.body = QByteArray::fromHex(p[6].toLatin1());
        vecs.append(v);
    }
    check(QStringLiteral("vectors loaded (>= 120)"), vecs.size() >= 120);

    QStringList actual;
    QStringList actual_en;
    QSet<quint16> ok_ids;
    QSet<quint16> v2ok_ids;
    QSet<quint16> v2bad_ids;
    const QString v2mark = QStringLiteral("(HDC2.0 定义)");
    for (const Vec& v : vecs) {
        if (!v.tag.startsWith(QStringLiteral("crc:"))) {
            // 英文界面同一帧(只出 dump,断言在中文一遍里做)
            trl::set_enabled(true);
            const MsduInfo me = GW_2022_MsduParser::parse(build_msdu(v));
            trl::set_enabled(false);
            actual_en << QStringLiteral("## %1").arg(v.tag);
            if (const MsduFieldNode* an = find_app(me.tree)) {
                if (v.tag.startsWith(QStringLiteral("v2")))
                    actual_en << QStringLiteral("(APP PacketID) = %1").arg(packet_id_value(*an).section(QStringLiteral(" - "), 1));
                if (port_err(*an)) actual_en << QStringLiteral("(APP PortNum) [ERR]");
                QVector<MsduFieldNode> body;
                for (int i = 4; i < an->children.size(); ++i) body.append(an->children[i]);
                dump(body, 0, actual_en);
            }
        }
        const MsduInfo m = GW_2022_MsduParser::parse(build_msdu(v));
        const quint16 bid = v.packet_id & 0x0FFF;
        if (v.tag.startsWith(QStringLiteral("crc:"))) {
            const MsduFieldNode* crc = nullptr;
            for (const MsduFieldNode& n : m.tree)
                if (n.name == QStringLiteral("MSDU CRC32")) crc = &n;
            check(v.tag + QStringLiteral(" CRC32 校验不通过"), crc && crc->value.endsWith(QStringLiteral("FAIL")));
            check(v.tag + QStringLiteral(" 门控后无 APP 字段"), find_app(m.tree) == nullptr);
            continue;
        }
        const MsduFieldNode* app_node = find_app(m.tree);
        check(v.tag + QStringLiteral(" 有 APP 节点"), app_node != nullptr);
        if (!app_node) continue;
        // APP 头 4 节点之后为载荷节点
        QVector<MsduFieldNode> body;
        for (int i = 4; i < app_node->children.size(); ++i) body.append(app_node->children[i]);
        actual << QStringLiteral("## %1").arg(v.tag);
        const QString pidv = packet_id_value(*app_node);
        const bool is_v2 = v.tag.startsWith(QStringLiteral("v2"));
        if (is_v2) {
            actual << QStringLiteral("(APP PacketID) = %1").arg(pidv.section(QStringLiteral(" - "), 1));
            check(v.tag + QStringLiteral(" 报文ID 标记 HDC2.0"), pidv.endsWith(QStringLiteral(" ") + v2mark));
        } else {
            check(v.tag + QStringLiteral(" 报文ID 无 HDC2.0 标记"), !pidv.contains(v2mark));
        }
        const bool perr = port_err(*app_node);
        if (perr) actual << QStringLiteral("(APP PortNum) [ERR]");
        dump(body, 0, actual);
        const int len = v.body.size();
        const bool fallback = !body.isEmpty() && is_fallback_name(body[0].name);
        QString why;
        check(v.tag + QStringLiteral(" 全部节点高亮范围在载荷/父节点内"), all_in_range(body, 0, len, &why));
        if (!why.isEmpty()) std::printf("    %s\n", why.toUtf8().constData());
        const int nerr = count_err(body) + (perr ? 1 : 0);
        if (v.tag.startsWith(QStringLiteral("v2ok:"))) {
            v2ok_ids.insert(bid);
            check(v.tag + QStringLiteral(" 按 2.0 解析(无回退/标红/异常/截断/补 Payload)"),
                  !body.isEmpty() && nerr == 0 && !v2_anomaly(body));
            check(v.tag + QStringLiteral(" 首节点为协议版本号或上行报文格式"),
                  !body.isEmpty() && (body[0].name == QStringLiteral("Protocol Version [6b]")
                                      || body[0].name == QStringLiteral("Uplink Format")));
        } else if (v.tag.startsWith(QStringLiteral("v2bad:"))) {
            v2bad_ids.insert(bid);
            // 端口号标红(APP 头 PortNum)也算异常,与 Lua v2_anomaly(nodes, nerr) 同口径
            check(v.tag + QStringLiteral(" 至少一处异常"), v2_anomaly(body) || nerr > 0);
        } else if (v.tag.startsWith(QStringLiteral("ok:"))) {
            ok_ids.insert(bid);
            check(v.tag + QStringLiteral(" 按规约解析(无回退)"), !body.isEmpty() && !fallback);
            check(v.tag + QStringLiteral(" 无标红节点"), nerr == 0);
            check(v.tag + QStringLiteral(" 首节点为协议版本号或协议类型"),
                  !body.isEmpty() && (body[0].name == QStringLiteral("Protocol Version [6b]")
                                      || body[0].name == QStringLiteral("Protocol Type [8b]")));
        } else if (v.tag.startsWith(QStringLiteral("bad:"))) {
            check(v.tag + QStringLiteral(" 不整体回退(局部 hex)"), !body.isEmpty() && !fallback);
            check(v.tag + QStringLiteral(" 至少一个标红节点"), nerr > 0);
        } else if (v.tag.startsWith(QStringLiteral("hex:"))) {
            // 无格式定义 / 保持原逻辑的 ID:只有载荷原文 hex,无标红
            check(v.tag + QStringLiteral(" 只有 Payload hex 原文 + 高亮 = 整个载荷"),
                  body.size() == 1 && is_payload_name(body[0].name)
                  && body[0].rel_start == kPayloadStart && body[0].rel_len == len
                  && body[0].value == QString(v.body.toHex(' ')));
            check(v.tag + QStringLiteral(" 无标红节点"), nerr == 0);
        } else {
            check(v.tag + QStringLiteral(" 回退原因节点"), fallback && !body[0].value.isEmpty());
            check(v.tag + QStringLiteral(" 回退只留原因 + Payload"), body.size() == 2);
            check(v.tag + QStringLiteral(" 原因高亮 = 整个载荷"),
                  fallback && body[0].rel_start == kPayloadStart && body[0].rel_len == len);
            check(v.tag + QStringLiteral(" Payload hex 原文 + 高亮 = 整个载荷"),
                  body.size() == 2 && is_payload_name(body[1].name)
                  && body[1].rel_start == kPayloadStart && body[1].rel_len == len
                  && body[1].value == QString(v.body.toHex(' ')));
            std::printf("    reason: %s\n", fallback ? body[0].value.toUtf8().constData() : "?");
        }
    }
    // 每个业务 ID 至少一个合法帧
    const quint16 ids[] = {0x0001, 0x0002, 0x0003, 0x0004, 0x0006, 0x0008, 0x0011, 0x0012, 0x0013,
                           0x0030, 0x0031, 0x0032, 0x0033, 0x0034, 0x0035, 0x0036, 0x0040, 0x0041,
                           0x00A1, 0x00A2, 0x00A3};
    for (quint16 id : ids)
        check(QStringLiteral("coverage: 0x%1 有合法帧").arg(id, 4, 16, QChar('0')), ok_ids.contains(id));
    // 仅 HDC2.0 有的 ID:每个至少一条合法 + 一条异常
    const quint16 v2ids[] = {0x0005, 0x00E2, 0x00E3, 0x00E5, 0x00E6, 0x00E7, 0x00E8};
    for (quint16 id : v2ids) {
        check(QStringLiteral("coverage: 0x%1 (HDC2.0) 有合法帧").arg(id, 4, 16, QChar('0')), v2ok_ids.contains(id));
        check(QStringLiteral("coverage: 0x%1 (HDC2.0) 有异常帧").arg(id, 4, 16, QChar('0')), v2bad_ids.contains(id));
    }

    auto golden = [&](const QString& gpath, const QStringList& lines, const QString& actual_path) {
        const QString text = lines.join(QLatin1Char('\n')) + QLatin1Char('\n');
        if (write_golden) {
            QFile gf(gpath);
            if (!gf.open(QIODevice::WriteOnly | QIODevice::Truncate)) { check(QStringLiteral("写 ") + gpath, false); return; }
            gf.write(text.toUtf8());
            std::printf("golden written: %s (%lld lines)\n", gpath.toUtf8().constData(), (long long)lines.size());
            return;
        }
        QFile gf(gpath);
        const bool opened = gf.open(QIODevice::ReadOnly);
        check(QStringLiteral("%1 可读").arg(gpath.section(QLatin1Char('/'), -1)), opened);
        if (opened) {
            const QStringList want = QString::fromUtf8(gf.readAll()).split(QLatin1Char('\n'));
            const QStringList got = text.split(QLatin1Char('\n'));
            int diff = 0;
            for (int i = 0; i < qMax(want.size(), got.size()); ++i) {
                const QString a = i < want.size() ? want[i] : QStringLiteral("<EOF>");
                const QString b = i < got.size() ? got[i] : QStringLiteral("<EOF>");
                if (a != b && diff++ < 10)
                    std::printf("  golden 差异 行%d:\n    want: %s\n    got:  %s\n", i + 1,
                                a.toUtf8().constData(), b.toUtf8().constData());
            }
            check(QStringLiteral("字段树与 %1 逐行一致(%2 行)").arg(gpath.section(QLatin1Char('/'), -1)).arg(lines.size()),
                  diff == 0);
        }
        QFile af(actual_path);
        if (af.open(QIODevice::WriteOnly | QIODevice::Truncate)) af.write(text.toUtf8());
    };
    golden(QString::fromLocal8Bit(argv[2]), actual, QStringLiteral("build/actual.txt"));
    golden(QString::fromLocal8Bit(argv[3]), actual_en, QStringLiteral("build/actual_en.txt"));
    std::printf(g_fails ? "RESULT: %d FAIL (%d checks)\n" : "RESULT: ALL PASS (%d checks)\n",
                g_fails ? g_fails : g_checks, g_checks);
    return g_fails ? 1 : 0;
}
