/// @file zip_stream_probe.cpp
/// @brief ZIP 流式导出/导入 + CSV 字段树列探针
/// @details 覆盖:zip 写读往返(大块流式)、条目名嗅探、zip-slip 条目拒绝、
///          解压量上限、ReaderWorker 经工厂透明导入 .zip 回放、
///          CSV 树格转义后按 RFC4180 解析回读一致、字段树文本含 MPDU 头、
///          换页插件帧导出重剖(成功出树/失败降级占位/无回调旧行为/
///          MsduState 顺序推进/不可用熔断/帧重建/CSV 端到端)。
#include <QApplication>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QElapsedTimer>

#include "exportservice.h"
#include "tree_redissect.h"
#include "playbackwriter.h"
#include "serialreader.h"
#include "zip_stream.h"
#include "miniz.h"
#include "miniz_zip.h"

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, name)                                              \
    do {                                                               \
        if (cond) { ++g_pass; }                                        \
        else { ++g_fail; qWarning("FAIL: %s", name); }                 \
    } while (0)

// RFC4180 单行解析(支持引号内换行/逗号/双引号)
static QStringList parse_csv_record(const QString& s) {
    QStringList cells;
    QString cur;
    bool in_q = false;
    for (int i = 0; i < s.size(); ++i) {
        const QChar c = s[i];
        if (in_q) {
            if (c == QLatin1Char('"')) {
                if (i + 1 < s.size() && s[i + 1] == QLatin1Char('"')) {
                    cur += c;
                    ++i;
                } else {
                    in_q = false;
                }
            } else {
                cur += c;
            }
        } else if (c == QLatin1Char('"') && cur.isEmpty()) {
            in_q = true;
        } else if (c == QLatin1Char(',')) {
            cells << cur;
            cur.clear();
        } else if (c == QLatin1Char('\n')) {
            break;
        } else {
            cur += c;
        }
    }
    cells << cur;
    return cells;
}

// ---- 导出重剖假解析器:行为可切换,记录调用与探针模式 ----
// MsduState 用 buffer 长度计帧:字段树值带 state=N,断言顺序推进
struct FakeParserState {
    int calls = 0;
    bool probe_mode = false;
    enum Mode { Tree, RejectNormal, Unavailable, NoTree } mode = Tree;
};
class FakeParser : public IProtocolParser {
public:
    explicit FakeParser(std::shared_ptr<FakeParserState> st)
        : m_st(std::move(st)) {}
    ProtocolVariant variant() const override {
        return ProtocolVariant::GW_2022;
    }
    void set_probe_mode(bool probe) override { m_st->probe_mode = probe; }
    ParseResult parse(const BplcFrame& in, MsduState& msdu,
                      const ParseFilter&) override {
        ++m_st->calls;
        msdu.buffer.append(char(1));  // 状态随调用推进
        ParseResult r;
        r.meta = in.meta;
        r.raw_wire = in.raw_wire;
        r.payload_for_log = in.data.mid(10);
        if (m_st->mode == FakeParserState::Unavailable) {
            r.accept = false;
            r.reject_reason = QStringLiteral("plugin unavailable");
            return r;
        }
        if (m_st->mode == FakeParserState::RejectNormal) {
            r.accept = false;
            r.reject_reason = QStringLiteral("fake reject");
            return r;
        }
        r.accept = true;
        if (m_st->mode == FakeParserState::NoTree) {
            // 只填 msdu.tree 不填 dissect_fields:不渲染,应降级占位
            r.msdu.present = true;
            MsduFieldNode node;
            node.name = QStringLiteral("FakeMsduTreeOnly");
            r.msdu.tree.append(node);
            return r;
        }
        DissectField root(QStringLiteral("FakeRedissected"),
                          QStringLiteral("state=%1 len=%2")
                              .arg(msdu.buffer.size())
                              .arg(in.data.size()));
        root.children.append(DissectField(QStringLiteral("FakeChild"),
                                          QStringLiteral("v")));
        r.dissect_fields.append(root);
        return r;
    }
private:
    std::shared_ptr<FakeParserState> m_st;
};

// 插件位帧条目:raw_wire 为完整信封帧,raw_bytes 为纯 MPDU
static PacketEntry make_plugin_entry(int index, bool with_tree) {
    PacketEntry e;
    e.index = index;
    e.accepted = true;
    e.protocol = quint8(kProtocolGw2022 | kProtocolPluginBit);
    e.epoch_ms = 1700000000000LL + index;
    e.meta.timestamp = quint32(1000 + index);
    e.meta.frame_time = QDateTime::fromMSecsSinceEpoch(e.epoch_ms);
    e.meta.epoch_ms = e.epoch_ms;
    e.raw_bytes = QByteArray(16, char(0x3C));  // 含哨兵字节,验转义还原
    QByteArray data;
    const quint16 dlen = quint16(e.raw_bytes.size() + 4);
    data.append(char(dlen & 0xFF)).append(char(dlen >> 8));
    data.append(char(e.meta.timestamp & 0xFF))
        .append(char((e.meta.timestamp >> 8) & 0xFF))
        .append(char((e.meta.timestamp >> 16) & 0xFF))
        .append(char((e.meta.timestamp >> 24) & 0xFF));
    data.append(4, char(0));  // phr/option/channel/isRF
    data.append(e.raw_bytes);
    e.raw_wire = QByteArray(1, char(0x3C))
               + playback::escape_frame_data(data)
               + QByteArray(1, char(0x3E));
    if (with_tree)
        e.dissect_fields.append(
            DissectField(QStringLiteral("HotTree"), QStringLiteral("h")));
    return e;
}

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    QTemporaryDir tmp;
    if (!tmp.isValid()) return 2;
    const QString dir = tmp.path();

    // 1) ZIP 流式写读往返:3MB 伪随机+重复混合,分块推入
    QByteArray payload;
    quint32 seed = 12345;
    for (int i = 0; i < 3 * 1024 * 1024; ++i) {
        seed = seed * 1103515245 + 12345;
        payload.append(char((i % 4096 < 4000) ? (seed >> 16) & 0x3F : (seed >> 16)));
    }
    const QString zip_path = dir + QStringLiteral("/cap.bin.zip");
    {
        ZipEntryWriterDevice w(zip_path, QStringLiteral("cap.bin"));
        CHECK(w.open(QIODevice::WriteOnly), "zip writer open");
        bool ok = true;
        for (int off = 0; off < payload.size(); off += 65536)
            ok &= w.write(payload.mid(off, 65536)) == qMin(65536, int(payload.size()) - off);
        CHECK(ok, "zip writer streaming write");
        CHECK(w.finish(), "zip writer finish");
    }
    CHECK(zipstream::is_zip_file(zip_path), "is_zip_file");
    CHECK(zip_inner_entry_name(QStringLiteral("x.bin.zip"), QStringLiteral(".bin")) == QStringLiteral("x.bin"), "inner name no double bin");
    CHECK(zip_inner_entry_name(QStringLiteral("x.txt.zip"), QStringLiteral(".txt")) == QStringLiteral("x.txt"), "inner name no double txt");
    CHECK(zip_inner_entry_name(QStringLiteral("x.CSV.zip"), QStringLiteral(".csv")) == QStringLiteral("x.CSV"), "inner name no double csv case");
    CHECK(zip_inner_entry_name(QStringLiteral("x.zip"), QStringLiteral(".bin")) == QStringLiteral("x.bin"), "inner name appends bin");
    CHECK(zipstream::first_supported_entry_name(zip_path) == QStringLiteral("cap.bin"),
          "entry name sniff");
    {
        QString err;
        QIODevice* dev = zipstream::open_maybe_zip(zip_path, 64 * 1024 * 1024, &err);
        CHECK(dev != nullptr, "open_maybe_zip zip");
        QByteArray back;
        while (dev) {
            const QByteArray chunk = dev->read(100000);
            if (chunk.isEmpty()) break;
            back += chunk;
        }
        CHECK(back == payload, "zip round-trip bytes identical");
        auto* zr = qobject_cast<ZipEntryReaderDevice*>(dev);
        CHECK(zr && zr->stream_ok(), "zip stream ok (CRC)");
        delete dev;
    }
    // 非 zip 文件直通
    {
        const QString plain = dir + QStringLiteral("/plain.bin");
        QFile f(plain);
        CHECK(f.open(QIODevice::WriteOnly), "plain write open");
        f.write(payload.left(1000));
        f.close();
        QString err;
        QIODevice* dev = zipstream::open_maybe_zip(plain, 1024, &err);
        CHECK(dev && dev->readAll() == payload.left(1000), "plain file passthrough");
        delete dev;
    }
    // 2) 解压量上限
    {
        QString err;
        QIODevice* dev = zipstream::open_maybe_zip(zip_path, 1024 * 1024, &err);
        CHECK(dev == nullptr && !err.isEmpty(), "uncompressed cap rejects");
        delete dev;
    }
    // 3) zip-slip 条目拒绝(miniz 直写穿越名条目)
    {
        const QString evil = dir + QStringLiteral("/evil.zip");
        mz_zip_archive zip;
        std::memset(&zip, 0, sizeof(zip));
        const QByteArray name = "../evil.bin";
        const QByteArray body = "x";
        bool ok = mz_zip_writer_init_file(&zip, evil.toUtf8().constData(), 0) != 0;
        ok &= mz_zip_writer_add_mem(&zip, name.constData(), body.constData(),
                                    size_t(body.size()), MZ_DEFAULT_COMPRESSION) != 0;
        ok &= mz_zip_writer_finalize_archive(&zip) != 0;
        mz_zip_writer_end(&zip);
        CHECK(ok, "craft slip zip");
        QString err;
        QIODevice* dev = zipstream::open_maybe_zip(evil, 1024 * 1024, &err);
        CHECK(dev == nullptr && err.contains(QStringLiteral("unsafe")),
              "zip-slip entry rejected");
        delete dev;
    }
    // 4) ReaderWorker 经工厂透明导入 .zip 回放(两帧 0x3C 封装)
    {
        QByteArray bin;
        for (int k = 0; k < 2; ++k) {
            QByteArray data;
            data.append(char(20)).append(char(0));          // dlen
            data.append(4, char(0));                        // ts
            data.append(4, char(0));                        // phr/option/ch/isRF
            data.append(16, char(0x11 + k));                // MPDU 占位
            bin.append(char(0x3C)).append(data).append(char(0x3E));
        }
        const QString rp = dir + QStringLiteral("/replay.zip");
        ZipEntryWriterDevice w(rp, QStringLiteral("replay.bin"));
        w.open(QIODevice::WriteOnly);
        w.write(bin);
        CHECK(w.finish(), "replay zip write");
        ReaderWorker reader;
        reader.set_file_device_factory(
            [](const QString& path, QString* err) {
                return zipstream::open_maybe_zip(path, 64 * 1024 * 1024, err);
            });
        int frames = 0;
        QObject::connect(&reader, &ReaderWorker::frame_ready, &reader,
                         [&frames](BplcFrame, quint64) { ++frames; });
        ReaderConfig cfg;
        cfg.mode = ReaderMode::FilePlayback;
        cfg.file_path = rp;
        reader.start_reading(cfg);
        CHECK(frames == 2, "zip replay frames via factory");
    }
    // 5) CSV 字段树列:转义往返 + 树文本含帧头节点
    {
        PacketEntry e;
        e.accepted = false;
        e.reason = QStringLiteral("bad, \"quoted\"\nreason");
        e.raw_bytes = QByteArray(32, char(0xAB));
        const QString tree = field_tree_text(e);
        CHECK(tree.contains(QStringLiteral("Dropped Frame")), "tree text root");
        CHECK(tree.contains(QStringLiteral("Frame (raw) [32B]")), "tree text raw node");
        const QString row = QStringLiteral("1,") + csv_escape_cell(tree)
                          + QStringLiteral(",end\n");
        const QStringList cells = parse_csv_record(row);
        CHECK(cells.size() == 3 && cells[1] == tree && cells[2] == QStringLiteral("end"),
              "csv tree cell parse-back identical");
    }

    // 6) CRC 篡改:局部头偏移14 / 中央目录偏移16 分别改坏,读端必须报错
    for (int which = 0; which < 2; ++which) {
        QFile src(zip_path);
        src.open(QIODevice::ReadOnly);
        QByteArray bytes = src.readAll();
        src.close();
        int at = -1;
        if (which == 0) {
            at = 14;  // 本地文件头 CRC32
        } else {
            const int cd = bytes.indexOf(QByteArray("PK\x01\x02", 4));
            at = cd >= 0 ? cd + 16 : -1;  // 中央目录 CRC32
        }
        CHECK(at >= 0 && at < bytes.size(), "locate crc field");
        bytes[at] = char(bytes[at] ^ 0xFF);
        const QString bad = dir + QStringLiteral("/badcrc%1.zip").arg(which);
        QFile bf(bad);
        bf.open(QIODevice::WriteOnly);
        bf.write(bytes);
        bf.close();
        QString err;
        QIODevice* dev = zipstream::open_maybe_zip(bad, 64 * 1024 * 1024, &err);
        // 本地头 CRC 篡改在 open 即拒;中央目录篡改读到 EOF 才发现
        if (!dev) {
            CHECK(err.contains(QStringLiteral("CRC")),
                  which == 0 ? "local crc tamper detected" : "central crc tamper detected");
            continue;
        }
        QByteArray back;
        while (dev) {
            const QByteArray chunk = dev->read(100000);
            if (chunk.isEmpty()) break;
            back += chunk;
        }
        auto* zr = qobject_cast<ZipEntryReaderDevice*>(dev);
        CHECK(zr && !zr->stream_ok() && zr->stream_error().contains(QStringLiteral("CRC")),
              which == 0 ? "local crc tamper detected" : "central crc tamper detected");
        delete dev;
    }
    // 7) 条目选择:csv 在前 bin 在后选 bin;只有 csv 时拒绝
    {
        const QString mixed = dir + QStringLiteral("/mixed.zip");
        mz_zip_archive zip;
        std::memset(&zip, 0, sizeof(zip));
        bool ok = mz_zip_writer_init_file(&zip, mixed.toUtf8().constData(), 0) != 0;
        ok &= mz_zip_writer_add_mem(&zip, "a.csv", "x,y", 3, MZ_DEFAULT_COMPRESSION) != 0;
        ok &= mz_zip_writer_add_mem(&zip, "b.bin", "zz", 2, MZ_DEFAULT_COMPRESSION) != 0;
        ok &= mz_zip_writer_finalize_archive(&zip) != 0;
        mz_zip_writer_end(&zip);
        CHECK(ok, "craft mixed zip");
        CHECK(zipstream::first_supported_entry_name(mixed) == QStringLiteral("b.bin"),
              "entry selection skips csv");
        const QString csvonly = dir + QStringLiteral("/csvonly.zip");
        std::memset(&zip, 0, sizeof(zip));
        ok = mz_zip_writer_init_file(&zip, csvonly.toUtf8().constData(), 0) != 0;
        ok &= mz_zip_writer_add_mem(&zip, "a.csv", "x,y", 3, MZ_DEFAULT_COMPRESSION) != 0;
        ok &= mz_zip_writer_finalize_archive(&zip) != 0;
        mz_zip_writer_end(&zip);
        QString err;
        QIODevice* dev = zipstream::open_maybe_zip(csvonly, 1024 * 1024, &err);
        CHECK(dev == nullptr && err.contains(QStringLiteral("no supported entry")),
              "csv-only zip rejected");
        delete dev;
    }
    // 8) 导出 zip 不带空 zip64 extra(本地头 extra 段无 0x0001)
    {
        QFile f(zip_path);
        f.open(QIODevice::ReadOnly);
        const QByteArray head = f.read(4096);
        const int name_len = quint8(head[26]) | (quint8(head[27]) << 8);
        const int extra_len = quint8(head[28]) | (quint8(head[29]) << 8);
        bool has_zip64 = false;
        for (int off = 30 + name_len; off + 4 <= 30 + name_len + extra_len;) {
            const int id = quint8(head[off]) | (quint8(head[off + 1]) << 8);
            const int len = quint8(head[off + 2]) | (quint8(head[off + 3]) << 8);
            if (id == 0x0001) has_zip64 = true;
            off += 4 + len;
        }
        CHECK(!has_zip64, "no empty zip64 extra");
    }
    // 9) CSV 公式注入转义
    CHECK(csv_escape_cell(QStringLiteral("=1+1")) == QStringLiteral("'=1+1"),
          "csv formula equals escaped");
    CHECK(csv_escape_cell(QStringLiteral(" @SUM(A1)")) == QStringLiteral("' @SUM(A1)"),
          "csv formula at escaped");
    CHECK(csv_escape_cell(QStringLiteral("-abc")) == QStringLiteral("'-abc"),
          "csv formula minus escaped");
    CHECK(csv_escape_cell(QStringLiteral("STA-1")) == QStringLiteral("STA-1"),
          "csv normal cell untouched");
    // 单独的 - 与纯数字不加前缀(拒收帧帧型列、负数)
    CHECK(csv_escape_cell(QStringLiteral("-")) == QStringLiteral("-"),
          "csv lone minus untouched");
    CHECK(csv_escape_cell(QStringLiteral("-5")) == QStringLiteral("-5"),
          "csv negative int untouched");
    CHECK(csv_escape_cell(QStringLiteral("+3.14")) == QStringLiteral("+3.14"),
          "csv signed decimal untouched");
    CHECK(csv_escape_cell(QStringLiteral("-1.5e3")) == QStringLiteral("-1.5e3"),
          "csv signed exponent untouched");
    CHECK(csv_escape_cell(QStringLiteral("-1+1")) == QStringLiteral("'-1+1"),
          "csv minus expression still escaped");
    // 10) 换页插件帧导出重剖
    {
        const QString placeholder =
            QStringLiteral("插件字段树需重新解剖");
        const PacketEntry paged = make_plugin_entry(1, false);
        // 无回调:旧行为占位文案
        CHECK(field_tree_text(paged).contains(placeholder),
              "redissect: no callback keeps placeholder");
        // 帧重建:raw_wire 还原 data 逐字节(信封 10B + MPDU 16B)
        {
            const BplcFrame f = frame_for_redissect(paged);
            CHECK(f.data.size() == 26 && f.data.mid(10) == paged.raw_bytes,
                  "redissect: frame data restored from raw_wire");
            CHECK(f.raw_wire == paged.raw_wire && f.arrival_us == 0,
                  "redissect: raw_wire kept, arrival_us zero");
            PacketEntry no_wire = paged;
            no_wire.raw_wire.clear();
            const BplcFrame g = frame_for_redissect(no_wire);
            CHECK(g.data == f.data,
                  "redissect: envelope rebuild equals raw_wire data");
            PacketEntry raw = paged;
            raw.raw_wire.clear();
            raw.meta.from_raw = true;
            raw.meta.is_rf = true;
            const BplcFrame h = frame_for_redissect(raw);
            CHECK(h.data.size() == 17 && quint8(h.data[0]) == 1
                      && h.data.mid(1) == raw.raw_bytes,
                  "redissect: from_raw rebuild isRF+MPDU");
        }
        // 成功:出重剖树、无占位、探针模式已开
        {
            auto st = std::make_shared<FakeParserState>();
            auto fn = make_tree_redissect_fn(
                std::make_unique<FakeParser>(st));
            const QString tree = field_tree_text(paged, fn);
            CHECK(tree.contains(QStringLiteral("FakeRedissected"))
                      && tree.contains(QStringLiteral("FakeChild"))
                      && !tree.contains(placeholder),
                  "redissect: paged frame tree rebuilt");
            CHECK(st->probe_mode, "redissect: probe mode set");
            CHECK(st->calls == 1, "redissect: parser called once");
        }
        // MsduState 顺序推进:热区帧(树在内存)与拒收帧也经回调推进,
        // 结果只在树为空时采用
        {
            auto st = std::make_shared<FakeParserState>();
            auto fn = make_tree_redissect_fn(
                std::make_unique<FakeParser>(st));
            const QString hot =
                field_tree_text(make_plugin_entry(1, true), fn);
            CHECK(hot.contains(QStringLiteral("HotTree"))
                      && !hot.contains(QStringLiteral("FakeRedissected")),
                  "redissect: hot tree kept, result discarded");
            PacketEntry rejected = make_plugin_entry(2, false);
            rejected.accepted = false;
            rejected.reason = QStringLiteral("fake reject");
            field_tree_text(rejected, fn);
            const QString tree =
                field_tree_text(make_plugin_entry(3, false), fn);
            CHECK(st->calls == 3
                      && tree.contains(QStringLiteral("state=3")),
                  "redissect: msdu state advances in export order");
        }
        // 失败降级:正常拒收不熔断,只填 msdu.tree 不渲染
        {
            auto st = std::make_shared<FakeParserState>();
            st->mode = FakeParserState::RejectNormal;
            auto fn = make_tree_redissect_fn(
                std::make_unique<FakeParser>(st));
            CHECK(field_tree_text(paged, fn).contains(placeholder),
                  "redissect: normal reject keeps placeholder");
            st->mode = FakeParserState::Tree;
            CHECK(field_tree_text(paged, fn)
                      .contains(QStringLiteral("FakeRedissected")),
                  "redissect: normal reject does not latch");
            st->mode = FakeParserState::NoTree;
            const QString tree = field_tree_text(paged, fn);
            CHECK(tree.contains(placeholder)
                      && !tree.contains(QStringLiteral("FakeMsduTreeOnly")),
                  "redissect: msdu.tree only keeps placeholder");
        }
        // 插件不可用:占位 + 熔断(余帧不再调解析器)
        {
            auto st = std::make_shared<FakeParserState>();
            st->mode = FakeParserState::Unavailable;
            auto fn = make_tree_redissect_fn(
                std::make_unique<FakeParser>(st));
            CHECK(field_tree_text(paged, fn).contains(placeholder),
                  "redissect: unavailable keeps placeholder");
            field_tree_text(make_plugin_entry(2, false), fn);
            CHECK(st->calls == 1, "redissect: unavailable latches");
        }
        // 选择工厂:内置选择/归属条目不在册/归属不符均不建会话;
        // 注册外置条目后按归属建会话可用
        {
            ProtocolSelection builtin;
            builtin.protocol_id = QStringLiteral("GW_2022");
            CHECK(!make_tree_redissect_fn(builtin),
                  "redissect: builtin selection no session");
            ProtocolSelection ext;
            ext.protocol_id = QStringLiteral("TREE_EXPORT_FAKE");
            ext.owner_plugin_id = QStringLiteral("tree-export-probe");
            CHECK(!make_tree_redissect_fn(ext),
                  "redissect: unregistered external no session");
            auto st = std::make_shared<FakeParserState>();
            CHECK(register_external_parser_provider(
                      ext.protocol_id, QStringLiteral("fake"),
                      QStringLiteral("fake"),
                      [st] { return std::make_unique<FakeParser>(st); },
                      200, ext.owner_plugin_id),
                  "redissect: register fake external");
            ProtocolSelection wrong_owner = ext;
            wrong_owner.owner_plugin_id = QStringLiteral("someone-else");
            CHECK(!make_tree_redissect_fn(wrong_owner),
                  "redissect: owner mismatch no session");
            auto fn = make_tree_redissect_fn(ext);
            CHECK(fn && field_tree_text(paged, fn)
                            .contains(QStringLiteral("FakeRedissected")),
                  "redissect: external selection session works");
            CHECK(unregister_parser_for_owner(ext.protocol_id,
                                              ext.owner_plugin_id),
                  "redissect: unregister fake external");
        }
        // CSV 端到端:带会话出重剖树,无会话占位(ASCII 标记断言,
        // 占位文案本身已在 field_tree_text 层断言)
        {
            PacketListModel::ExportSnapshot snap;
            snap.hot = {make_plugin_entry(1, false),
                        make_plugin_entry(2, true)};
            snap.total = 2;
            auto st = std::make_shared<FakeParserState>();
            auto fn = make_tree_redissect_fn(
                std::make_unique<FakeParser>(st));
            const QString csv_path = dir + QStringLiteral("/tree.csv");
            const ExportFileResult r = export_snapshot_to_file(
                snap, csv_path, ExportFileFormat::Csv, false, true, fn);
            QFile f(csv_path);
            CHECK(r.io_ok && r.frames == 2
                      && f.open(QIODevice::ReadOnly),
                  "redissect: csv export ok");
            const QByteArray csv = f.readAll();
            CHECK(csv.contains("FakeRedissected")
                      && csv.contains("HotTree")
                      && csv.contains("state=1"),
                  "redissect: csv contains redissected tree");
            const QString csv2_path = dir + QStringLiteral("/tree2.csv");
            const ExportFileResult r2 = export_snapshot_to_file(
                snap, csv2_path, ExportFileFormat::Csv, false, true);
            QFile f2(csv2_path);
            CHECK(r2.io_ok && f2.open(QIODevice::ReadOnly)
                      && !f2.readAll().contains("FakeRedissected"),
                  "redissect: csv without session no redissected tree");
        }
    }
    // 11) 可选基准:ZIP_PROBE_BENCH=1 时 100k 帧字段树文本渲染耗时
    if (qEnvironmentVariableIsSet("ZIP_PROBE_BENCH")) {
        PacketEntry e;
        e.accepted = false;
        e.reason = QStringLiteral("bench");
        e.raw_bytes = QByteArray(64, char(0x5A));
        QElapsedTimer t;
        t.start();
        qint64 chars = 0;
        for (int i = 0; i < 100000; ++i) chars += field_tree_text(e).size();
        qInfo("bench field_tree_text 100k dropped frames: %lld ms, %lld chars",
              qint64(t.elapsed()), chars);
        PacketEntry a;
        a.accepted = true;
        a.raw_bytes = QByteArray(64, char(0x5A));
        t.restart();
        chars = 0;
        for (int i = 0; i < 100000; ++i) chars += field_tree_text(a).size();
        qInfo("bench field_tree_text 100k accepted frames: %lld ms, %lld chars",
              qint64(t.elapsed()), chars);
    }
    qInfo("zip-stream-probe: %d pass, %d fail", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
