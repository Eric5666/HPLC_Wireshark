// 名字集合搜索探针:f:/msg: 前缀、普通词取或、中文反查、归一化、
// 新集合补算、热区与盘块一致、词表门禁(无数字索引/总数阈值)。
#include "packet_filter.h"
#include "i18n.h"
#include "packetentry_serialize.h"
#include <QCoreApplication>
#include <cstdio>
#include <QRegularExpression>
#include <QElapsedTimer>
#include <QFile>

static int g_fail = 0, g_total = 0;
#define CHECK(cond, ...) do { ++g_total; \
    if (cond) { printf("PASS: "); printf(__VA_ARGS__); printf("\n"); } \
    else { printf("FAIL: "); printf(__VA_ARGS__); printf("\n"); ++g_fail; } } while (0)

static MsduFieldNode node(const QString& name) {
    MsduFieldNode n; n.name = name; return n;
}
static PacketEntry mk(quint8 ft, quint16 src, const QStringList& names,
                      const QString& summary) {
    PacketEntry e;
    e.accepted = true;
    e.index = 1;
    e.mpdu.frame_type = ft;
    e.mpdu.src_tei = src;
    e.mpdu.dst_tei = 0xFFF;
    e.msdu.present = true;
    e.msdu.summary = summary;
    for (const QString& n : names) e.beacon.tree.append(node(n));
    e.search_text = make_search_text(e);
    e.name_set = name_index::set_id_for_entry(e);
    return e;
}
static bool match(const QString& expr, const PacketEntry& e) {
    const auto pf = packet_filter::prepare_filter(
        expr, QHash<quint32, QHash<quint64, quint16>>());
    QVector<quint16> o1, o2;
    packet_filter::entry_orig_teis(e, o1, o2);
    return packet_filter::prepared_match(
        pf, e.mpdu.frame_type, e.mpdu.src_tei, e.mpdu.dst_tei,
        e.msdu.msdu_src_tei, e.msdu.msdu_dst_tei, o1, o2,
        e.search_text, e.name_set);
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    // 中文反查注册(模拟解析器 register_en)
    trl::register_en("万年历条目(可选)", "Perpetual Calendar Item (optional)");

    PacketEntry beacon = mk(0, 1,
        {"Perpetual Calendar Item (optional) [8B]", "Neighbor[3] [12b]",
         "Aggregate MAC Frame[1]"}, "Beacon");
    PacketEntry sof = mk(1, 5, {"MMe: Association Request", "Seq [16b]"},
                         "Association Request");

    CHECK(match("f:calendar", beacon), "f: en hit");
    CHECK(!match("f:calendar", sof), "f: en miss");
    CHECK(match("f:万年历", beacon), "f: zh hits en node");
    CHECK(!match("万年历", beacon), "plain zh default off");
    CHECK(match("f+:万年历", beacon), "f+: zh substr-or-name hit");
    CHECK(!match("calendar", beacon), "plain en default off");
    CHECK(match("msg:association", sof), "msg: hit");
    CHECK(match("f:neighbor", beacon), "indexed name normalized hit");
    CHECK(match("f:aggregate mac frame", beacon), "aggregate index normalized");
    CHECK(!match("f:[3]", beacon), "bracket index not searchable");
    CHECK(match("f:calendar & beacon", beacon), "f: & frame type");
    CHECK(!match("f:calendar & sof", beacon), "f: & frame type miss");
    CHECK(match("f:calendar | f:seq", sof), "f: | f:");
    CHECK(match("f:seq & sta-5", sof), "f: & sta-");
    CHECK(!match("f:seq & sta-6", sof), "f: & sta- miss");
    CHECK(match("beacon", beacon), "plain substring still works");
    CHECK(!match("f:nonexistentfield", beacon), "f: unknown miss");

    // 过滤进行中新集合:先 prepare,再造新帧(新 set_id),补算命中
    {
        const auto pf = packet_filter::prepare_filter(
            "f:brandnewfield", QHash<quint32, QHash<quint64, quint16>>());
        PacketEntry fresh = mk(1, 9, {"BrandNewField [4b]"}, "SOF");
        QVector<quint16> o1, o2;
        const bool hit = packet_filter::prepared_match(
            pf, 1, 9, 0xFFF, -1, -1, o1, o2, fresh.search_text,
            fresh.name_set);
        CHECK(hit, "new set during filter");
    }

    // 热区与盘块一致:encode -> BlockReader 索引 name_set 过滤
    {
        QVector<PacketEntry> entries{beacon, sof};
        const QByteArray blob = pser::encode_block(entries);
        pser::BlockReader reader;
        CHECK(reader.open_data(blob), "block v23 open");
        CHECK(reader.count() == 2, "block count");
        const auto pf = packet_filter::prepare_filter(
            "f:万年历", QHash<quint32, QHash<quint64, quint16>>());
        QVector<quint16> o1, o2;
        const bool disk0 = packet_filter::prepared_match(
            pf, reader.frame_type(0), reader.src_tei(0), reader.dst_tei(0),
            reader.msdu_src_tei(0), reader.msdu_dst_tei(0),
            reader.orig_src_teis(0), reader.orig_dst_teis(0),
            reader.search_text(0), reader.name_set(0));
        const bool disk1 = packet_filter::prepared_match(
            pf, reader.frame_type(1), reader.src_tei(1), reader.dst_tei(1),
            reader.msdu_src_tei(1), reader.msdu_dst_tei(1),
            reader.orig_src_teis(1), reader.orig_dst_teis(1),
            reader.search_text(1), reader.name_set(1));
        CHECK(disk0 && !disk1, "disk filter consistent with hot");
        PacketEntry out;
        CHECK(reader.entry_at(0, out) && out.name_set != name_index::kUnindexed,
              "entry_at fills name_set");
    }

    // v22 旧块:索引 name_set 未索引,entry_at 解码补算后 f: 命中
    {
        const char* candidates[] = {
            "unit_test/storage/golden/v22_n57.bin",
            "../../storage/golden/v22_n57.bin",
            "../../../unit_test/storage/golden/v22_n57.bin"};
        QByteArray blob;
        for (const char* p : candidates) {
            QFile f(QString::fromUtf8(p));
            if (f.open(QIODevice::ReadOnly)) { blob = f.readAll(); break; }
        }
        CHECK(!blob.isEmpty(), "v22 golden present");
        pser::BlockReader reader;
        CHECK(reader.open_data(blob), "v22 block opens");
        CHECK(reader.count() == 57, "v22 count 57 (%d)", reader.count());
        bool all_unindexed = true;
        for (int i = 0; i < reader.count(); ++i)
            if (reader.name_set(i) != name_index::kUnindexed)
                all_unindexed = false;
        CHECK(all_unindexed, "v22 index name_set unindexed");
        // 索引层 f: 未索引不命中(不误报),解码补算后命中 ItemHead
        const auto pf = packet_filter::prepare_filter(
            "f:itemhead", QHash<quint32, QHash<quint64, quint16>>());
        QVector<quint16> o1, o2;
        CHECK(!packet_filter::prepared_match(
                  pf, reader.frame_type(0), reader.src_tei(0),
                  reader.dst_tei(0), reader.msdu_src_tei(0),
                  reader.msdu_dst_tei(0), reader.orig_src_teis(0),
                  reader.orig_dst_teis(0), reader.search_text(0),
                  reader.name_set(0)),
              "v22 index f: unindexed no false hit");
        PacketEntry out;
        CHECK(reader.entry_at(0, out), "v22 entry_at decodes");
        CHECK(out.name_set != name_index::kUnindexed,
              "v22 entry_at recomputes name_set");
        CHECK(match("f:itemhead", out), "v22 decoded f: hit");
        CHECK(match("f:tei", out), "v22 decoded child f: hit");
        QVector<PacketEntry> back;
        CHECK(pser::decode_block(blob, back) && back.size() == 57
                  && back[0].name_set != name_index::kUnindexed,
              "v22 decode_block recomputes name_set");
    }

    // 词表门禁:无数字索引残留、总数低于阈值
    {
        bool clean = true;
        for (const QString& n : name_index::all_names()) {
            if (n.contains(QRegularExpression("\\[\\d"))) clean = false;
        }
        CHECK(clean, "vocab no numeric index");
        CHECK(name_index::name_count() < 4096, "vocab under cap (%d)",
              name_index::name_count());
        printf("vocab=%d sets=%d\n", name_index::name_count(),
               name_index::set_count());
    }

    // 性能:十万帧集合查表(目标毫秒级)
    {
        const auto pf = packet_filter::prepare_filter(
            "f:calendar", QHash<quint32, QHash<quint64, quint16>>());
        QVector<quint16> o1, o2;
        QElapsedTimer t; t.start();
        int hits = 0;
        for (int i = 0; i < 100000; ++i) {
            const PacketEntry& e = (i & 1) ? sof : beacon;
            if (packet_filter::prepared_match(pf, e.mpdu.frame_type, 1, 0xFFF,
                    -1, -1, o1, o2, e.search_text, e.name_set)) ++hits;
        }
        printf("bench 100k f: %lld ms hits=%d\n", t.elapsed(), hits);
        CHECK(hits == 50000, "bench hits");
        // 百万帧:逐帧 set_id 查表 + haystack 指针(不复制条目)
        QVector<quint16> sets;
        sets.reserve(1000000);
        for (int i = 0; i < 1000000; ++i)
            sets.append((i & 1) ? sof.name_set : beacon.name_set);
        printf("bench 1M name_set storage: %lld KB\n",
               qint64(sets.size()) * 2 / 1024);
        t.restart();
        hits = 0;
        for (int i = 0; i < 1000000; ++i) {
            const PacketEntry& e = (i & 1) ? sof : beacon;
            if (packet_filter::prepared_match(pf, e.mpdu.frame_type, 1, 0xFFF,
                    -1, -1, o1, o2, e.search_text, sets[i])) ++hits;
        }
        printf("bench 1M f: %lld ms hits=%d\n", t.elapsed(), hits);
        CHECK(hits == 500000, "bench 1M hits");
        // 纯 hit[set_id] 查表(过滤内层下限,不含 DNF/TEI/haystack 参数)
        const QVector<char> hit = name_index::hit_table(
            name_index::match_name_ids("calendar"));
        t.restart();
        hits = 0;
        for (quint16 s : sets)
            if (s < hit.size() && hit[s]) ++hits;
        printf("bench 1M hit-table only: %lld ms hits=%d\n",
               t.elapsed(), hits);
        CHECK(hits == 500000, "bench 1M hit-table hits");
    }
    printf("RESULT: %d/%d pass\n", g_total - g_fail, g_total);
    return g_fail ? 1 : 0;
}
