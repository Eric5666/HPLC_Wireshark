// 名字词表金标探针:解析仓内回归抓包,导出归一化名字全集与 golden 比对。
// 门禁:总数低于阈值、无数字索引残留、与 golden 逐行一致(新增字段名
// diff 一目了然,动态名漏入立刻失败)。
// 用法: name_vocab_probe <repo_root> [--record]
// 局限:只覆盖仓内抓包实际出现的帧型/消息;未出现字段名不在金标内,
//       靠 name-index-probe 的归一化用例与词表上限兜底。
#include <QCoreApplication>
#include <QFile>
#include <QRegularExpression>
#include <cstdio>
#include "gw_2022_parser.h"
#include "gw_2026_parser.h"
#include "nw_2021_parser.h"
#include "nw_2026_parser.h"
#include "serialreader.h"
#include "name_index.h"
#include "i18n.h"

struct Capture { const char* protocol; const char* path; };
static const Capture kCaptures[] = {
    {"NW_2026", "unit_test/frames/frame-probe/nw_frame_20261022_full.bin"},
    {"NW_2026", "unit_test/frames/frame-probe/nw_frame_20261021.bin"},
    {"GW_2026", "unit_test/ci/roundtrip/roundtrip_test.bin"},
    {"GW_2022", "unit_test/ci/roundtrip/roundtrip_test.bin"},
    {"NW_2026", "unit_test/ci/roundtrip/roundtrip_test.bin"},
};

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    if (argc < 2) { std::fprintf(stderr, "usage: %s <repo_root> [--record]\n", argv[0]); return 2; }
    const QString root = QString::fromUtf8(argv[1]);
    const bool record = argc > 2 && QString::fromUtf8(argv[2]) == "--record";
    trl::set_enabled(false);

    GW_2022_Parser gw22; GW_2026_Parser gw26;
    NW_2021_Parser nw21; NW_2026_Parser nw26;
    int total_frames = 0;
    for (const Capture& cap : kCaptures) {
        IProtocolParser* parser = nullptr;
        const QString proto = QString::fromUtf8(cap.protocol);
        if (proto == "GW_2022") parser = &gw22;
        else if (proto == "GW_2026") parser = &gw26;
        else if (proto == "NW_2021") parser = &nw21;
        else parser = &nw26;
        MsduState state;
        int idx = 0;
        ReaderWorker reader;
        QObject::connect(&reader, &ReaderWorker::frame_ready, &reader,
            [&](BplcFrame frame, quint64) {
                ++idx;
                if (!frame.error_reason.isEmpty() || !frame.accepted) return;
                DisplayContext ctx;
                ctx.row_index = idx;
                ctx.now_ms = frame.meta.local_rx_ms > 0
                    ? frame.meta.local_rx_ms : 1700000000000LL;
                parser->set_display_context(ctx);
                auto r = parser->parse(frame, state, ParseFilter{});
                PacketEntry e;
                e.accepted = r.accept; e.meta = r.meta; e.mpdu = r.mpdu;
                e.msdu = r.msdu; e.beacon = r.beacon; e.index = idx;
                e.name_set = name_index::set_id_for_entry(e);
            }, Qt::DirectConnection);
        ReaderConfig cfg;
        cfg.mode = ReaderMode::FilePlayback;
        cfg.file_path = root + QLatin1Char('/') + QString::fromUtf8(cap.path);
        reader.start_reading(cfg);
        std::printf("%s %s frames=%d\n", cap.protocol, cap.path, idx);
        total_frames += idx;
    }

    QStringList names = name_index::all_names();
    names.sort();
    std::printf("vocab=%d sets=%d frames=%d\n", int(names.size()),
                name_index::set_count(), total_frames);
    int fails = 0;
    if (names.size() >= 4096) { std::printf("FAIL vocab over cap\n"); ++fails; }
    for (const QString& n : names) {
        if (n.contains(QRegularExpression("\\[\\d"))) {
            std::printf("FAIL numeric index in vocab: %s\n", qPrintable(n));
            ++fails;
        }
    }
    const QString golden_path =
        root + "/unit_test/filter/name-vocab-probe/vocab_golden.txt";
    const QString content = names.join(QLatin1Char('\n')) + QLatin1Char('\n');
    if (record) {
        QFile f(golden_path);
        if (!f.open(QIODevice::WriteOnly) || f.write(content.toUtf8()) < 0)
            return 1;
        std::printf("recorded %s\n", qPrintable(golden_path));
    } else {
        QFile f(golden_path);
        if (!f.open(QIODevice::ReadOnly)) {
            std::printf("FAIL golden missing (run --record)\n");
            ++fails;
        } else {
            const QString ref = QString::fromUtf8(f.readAll());
            if (ref != content) {
                const QStringList ref_lines = ref.split(QLatin1Char('\n'));
                for (const QString& n : names)
                    if (!ref_lines.contains(n))
                        std::printf("FAIL vocab added: %s\n", qPrintable(n));
                for (const QString& n : ref_lines)
                    if (!n.isEmpty() && !names.contains(n))
                        std::printf("FAIL vocab removed: %s\n", qPrintable(n));
                ++fails;
            }
        }
    }
    std::printf("RESULT: %s (%d failures)\n", fails ? "FAIL" : "ALL PASS", fails);
    return fails ? 1 : 0;
}
