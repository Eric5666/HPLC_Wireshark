/// @file roundtrip.cpp
/// @brief 实际 ReaderWorker、Delta 计算及批量/流式导出器的回归验证。
#include <QCoreApplication>
#include <QBuffer>
#include <QDebug>
#include <QTemporaryDir>
#include <algorithm>
#include "serialreader.h"
#include "playbackwriter.h"
#include "packetentry_serialize.h"

class ReaderWorkerTestAccess {
public:
    static QVector<BplcFrame> serial_frames(const QByteArray& input, int* retained = nullptr,
                                             bool* in_frame = nullptr) {
        ReaderWorker worker;
        worker.m_cfg.mode = ReaderMode::SerialPort;
        QVector<BplcFrame> frames;
        QObject::connect(&worker, &ReaderWorker::frame_ready,
                         [&](const BplcFrame& frame) { frames.append(frame); });
        worker.m_in_buf = input;
        worker.try_extract_frame();
        if (retained) *retained = worker.m_in_buf.size();
        if (in_frame) *in_frame = worker.m_get3c;
        return frames;
    }

    static QVector<BplcFrame> raw_hex_line(const QByteArray& line) {
        ReaderWorker worker;
        worker.m_cfg.mode = ReaderMode::RawHex;
        QVector<BplcFrame> frames;
        QObject::connect(&worker, &ReaderWorker::frame_ready,
                         [&](const BplcFrame& frame) { frames.append(frame); });
        worker.process_raw_hex_line(line);
        return frames;
    }

    static bool short_hex_preserves_time(const QByteArray& line) {
        ReaderWorker worker;
        worker.m_cfg.mode = ReaderMode::RawHex;
        worker.m_hex_seg_first = false;
        worker.m_hex_seg_base_ts = 123456;
        worker.m_hex_seg_base_us = 987654321;
        int emitted = 0;
        QObject::connect(&worker, &ReaderWorker::frame_ready, [&](const BplcFrame&) { ++emitted; });
        worker.process_raw_hex_line(line);
        return emitted == 0 && !worker.m_hex_seg_first
            && worker.m_hex_seg_base_ts == 123456 && worker.m_hex_seg_base_us == 987654321;
    }

    static QVector<BplcFrame> file_frames(const QByteArray& input) {
        QTemporaryDir dir;
        QFile file(dir.filePath("file-input"));
        if (!file.open(QIODevice::WriteOnly) || file.write(input) != input.size()) return {};
        file.close();
        ReaderWorker worker;
        ReaderConfig cfg;
        cfg.mode = ReaderMode::FilePlayback;
        cfg.file_path = file.fileName();
        QVector<BplcFrame> frames;
        QObject::connect(&worker, &ReaderWorker::frame_ready,
                         [&](const BplcFrame& frame) { frames.append(frame); });
        worker.start_reading(cfg);
        return frames;
    }

    static bool repeated_file_replay_releases(const QString& path, int runs) {
        ReaderWorker worker;
        ReaderConfig cfg;
        cfg.mode = ReaderMode::FilePlayback;
        cfg.file_path = path;
        for (int i = 0; i < runs; ++i) worker.start_reading(cfg);
        return worker.m_file == nullptr && worker.findChildren<QFile*>().isEmpty();
    }

    static QVector<PacketEntry> serial(const QByteArray& input, quint32 previous_ntb,
                                      qint64 previous_time, qint64 local_gap_ms,
                                      bool first = false) {
        ReaderWorker worker;
        worker.m_cfg.mode = ReaderMode::SerialPort;
        worker.m_last_ntb = previous_ntb;
        worker.m_last_ft_us = previous_time * 1000;  // previous_time 为 epoch ms,时间链已改微秒累加
        worker.m_last_local_ms = first ? 0 : QDateTime::currentMSecsSinceEpoch() - local_gap_ms;
        worker.m_pending_seg_start = first;
        quint32 last_ntb = previous_ntb;
        bool have_last_ntb = !first;
        QVector<PacketEntry> entries;
        QObject::connect(&worker, &ReaderWorker::frame_ready, [&](const BplcFrame& frame) {
            PacketEntry e;
            e.meta = frame.meta;
            e.meta.timestamp = playback::raw_wire_ntb(frame.raw_wire);
            e.delta_us = playback::next_delta_us(e.meta, last_ntb, have_last_ntb);
            e.raw_wire = frame.raw_wire;
            e.raw_bytes = frame.data.mid(10);
            e.epoch_ms = frame.meta.frame_time.toMSecsSinceEpoch();
            entries.append(e);
        });
        worker.m_in_buf = input;
        worker.try_extract_frame();
        return entries;
    }
};

namespace {
int failures = 0;

void check(bool ok, const QString& name) {
    qInfo().noquote() << (ok ? "PASS" : "FAIL") << name;
    if (!ok) ++failures;
}

QVector<PacketEntry> read(const QByteArray& input, ReaderMode mode) {
    QTemporaryDir dir;
    QFile file(dir.filePath("input"));
    if (!file.open(QIODevice::WriteOnly) || file.write(input) != input.size()) {
        check(false, "create replay input");
        return {};
    }
    file.close();
    ReaderConfig cfg;
    cfg.mode = mode;
    cfg.file_path = file.fileName();
    quint32 last_ntb = 0;
    bool have_last_ntb = false;
    QVector<PacketEntry> entries;
    ReaderWorker worker;
    QObject::connect(&worker, &ReaderWorker::error_occurred,
                     [](const QString& error) { check(false, error); });
    QObject::connect(&worker, &ReaderWorker::frame_ready, [&](const BplcFrame& frame) {
        PacketEntry e;
        e.meta = frame.meta;
        e.meta.timestamp = playback::raw_wire_ntb(frame.raw_wire);
        e.delta_us = playback::next_delta_us(e.meta, last_ntb, have_last_ntb);
        e.raw_wire = frame.raw_wire;
        e.raw_bytes = frame.data.mid(10);
        e.epoch_ms = frame.meta.frame_time.toMSecsSinceEpoch();
        entries.append(e);
    });
    worker.start_reading(cfg);
    check(std::all_of(entries.cbegin(), entries.cend(), [](const PacketEntry& e) {
        return !e.meta.seg_start;
    }), "file replay never sets serial seg_start");
    return entries;
}

QByteArray wire(quint32 ntb, int padding = 0) {
    QByteArray data = QByteArray::fromHex("14000000000000000200");
    const quint16 dlen = quint16(20 + padding);
    data[0] = char(dlen & 0xFF);
    data[1] = char(dlen >> 8);
    for (int i = 0; i < 4; ++i) data[2 + i] = char(ntb >> (8 * i));
    data += QByteArray::fromHex("02d5a1cd10013000012b0000009f0e21");
    data += QByteArray(padding, char(0xAA));
    return QByteArray(1, char(0x3C)) + playback::escape_frame_data(data) + char(0x3E);
}

QByteArray time_line(qint64 ms) {
    return "TIME: " + QDateTime::fromMSecsSinceEpoch(ms)
                             .toString("yyyy-MM-dd HH:mm:ss.zzz").toUtf8() + '\n';
}

QByteArray streamed(const QVector<PacketEntry>& entries, bool hex) {
    QByteArray bytes;
    QBuffer out(&bytes);
    out.open(QIODevice::WriteOnly);
    if (hex) {
        playback::RawHexWriter writer(&out);
        for (const auto& e : entries) writer.add(e);
    } else {
        playback::PlaybackBinWriter writer(&out);
        for (const auto& e : entries) writer.add(e);
    }
    return bytes;
}

void bin_roundtrip(const QByteArray& input, const QVector<PacketEntry>& entries) {
    check(playback::build_playback_bin(entries) == input, "bin playback -> bin equals source");
    check(streamed(entries, false) == input, "streaming bin export equals source");
    const QByteArray hex = playback::build_raw_hex_text(entries);
    check(streamed(entries, true) == hex, "streaming and batch hex exports agree");
    const auto reread = read(hex, ReaderMode::RawHex);
    check(reread.size() == entries.size(), "hex replay preserves frame count");
    check(playback::build_playback_bin(reread) == input, "bin -> hex -> bin equals source bytes");
    check(streamed(reread, false) == input, "bin -> hex -> streaming bin equals source bytes");
}

void regressions() {
    const qint64 base = QDateTime(QDate(2026, 9, 7), QTime(18, 43, 0, 123)).toMSecsSinceEpoch();
    const qint64 later = base + 600000;
    const QByteArray first = wire(1000);
    const QByteArray second = wire(26000);
    const QByteArray tag = playback::bcd_time_tag(base);
    const QByteArray tag2 = playback::bcd_time_tag(later);

    for (int split = 0; split <= 8; ++split) {
        qInfo() << "BCD bytes before read boundary:" << split;
        QByteArray input = tag;
        const int target = 8 + 1024 * 1024 - split;
        quint32 ntb = 1000;
        QByteArray last;
        while (input.size() + wire(ntb).size() <= target) {
            last = wire(ntb);
            input += last;
            ntb += 25000;
        }
        // 延长最后一帧,精确对齐标注,文件不混入会被读取器丢弃的噪声。
        const int padding = target - input.size();
        input.chop(last.size());
        last = wire(ntb - 25000, padding);
        input += last + tag2 + wire(ntb);
        const auto entries = read(input, ReaderMode::FilePlayback);
        check(!entries.isEmpty() && entries.last().meta.replay_time_tag
                  && entries.last().epoch_ms == later, "boundary BCD resets segment time");
        bin_roundtrip(input, entries);
    }

    {
        const QByteArray input = time_line(base) + playback::hex_line_of(first)
                                 + time_line(later)
                                 + playback::hex_line_of(second)
                                 + playback::hex_line_of(wire(51000));
        const auto entries = read(input, ReaderMode::RawHex);
        check(entries.size() == 3 && entries[0].epoch_ms == base
                  && entries[1].epoch_ms == later && entries[1].meta.replay_time_tag
                  && entries[2].epoch_ms == later + 1 && !entries[2].meta.replay_time_tag,
              "intermediate TIME header resets next frame and following time base");
        check(entries.size() == 3 && entries[0].delta_us == 0
                  && entries[1].delta_us == 0 && entries[2].delta_us == 1000,
              "intermediate TIME resets Delta and following frame advances normally");
        const QByteArray bin = tag + first + tag2 + second + wire(51000);
        check(streamed(entries, false) == bin, "hex -> bin retains annotation time and position");
        const auto bin_entries = read(bin, ReaderMode::FilePlayback);
        check(bin_entries.size() == 3 && bin_entries[1].epoch_ms == later
                  && bin_entries[1].meta.replay_time_tag && bin_entries[2].epoch_ms == later + 1
                  && !bin_entries[2].meta.replay_time_tag,
              "intermediate bin BCD resets next frame and following time base");
        check(bin_entries.size() == 3 && bin_entries[0].delta_us == 0
                  && bin_entries[1].delta_us == 0 && bin_entries[2].delta_us == 1000,
              "intermediate bin BCD resets Delta and following frame advances normally");
        bin_roundtrip(bin, bin_entries);
        QVector<PacketEntry> stored;
        check(pser::decode_block(pser::encode_block(entries), stored)
                  && stored.size() == 3 && stored[1].meta.replay_time_tag && !stored[1].meta.seg_start
                  && stored[1].epoch_ms == later && streamed(stored, false) == bin,
              "segment and export survive disk-block round-trip");
    }

    {
        // 相同 NTB 表示同一设备时钟刻度:不应因 dn==0 回退到快速回放时的本地时刻。
        const QByteArray hex = time_line(base) + playback::hex_line_of(first)
                               + playback::hex_line_of(first);
        const auto hex_entries = read(hex, ReaderMode::RawHex);
        check(hex_entries.size() == 2 && hex_entries[0].epoch_ms == base
                  && hex_entries[1].epoch_ms == base
                  && hex_entries[1].delta_us == 0,
              "RawHex duplicate NTB keeps the previous replay time");

        const QByteArray bin = tag + first + first;
        const auto bin_entries = read(bin, ReaderMode::FilePlayback);
        check(bin_entries.size() == 2 && bin_entries[0].epoch_ms == base
                  && bin_entries[1].epoch_ms == base
                  && bin_entries[1].delta_us == 0,
              "bin duplicate NTB keeps the previous replay time");
    }

    {
        // 无 raw_wire 的旧缓存也必须导出为新格式:时间标签在帧外,
        // 验证 bin 重读与 TIME + NTB 的 RawHex 导出一致。
        PacketEntry a;
        a.raw_bytes = first.mid(10);
        a.epoch_ms = base;
        a.meta.timestamp = 1000;
        a.meta.phr_mcs = 0x02;
        a.meta.option = 0xd5;
        a.meta.channel = 1;
        a.meta.is_rf = true;
        PacketEntry b = a;
        b.raw_bytes = second.mid(10);
        b.epoch_ms = base + 40;
        b.meta.timestamp = 26000;
        const QVector<PacketEntry> fallback_entries{a, b};
        const QByteArray fallback_bin = playback::build_playback_bin(fallback_entries);
        const auto fallback_bin_read = read(fallback_bin, ReaderMode::FilePlayback);
        const auto fallback_hex_read = read(playback::build_raw_hex_text(fallback_entries),
                                          ReaderMode::RawHex);
        check(fallback_bin_read.size() == 2 && fallback_hex_read.size() == 2
                  && fallback_bin_read[0].epoch_ms == base
                  && fallback_bin_read[1].epoch_ms == base + 40
                  && fallback_hex_read[0].epoch_ms == base
                  && fallback_hex_read[1].epoch_ms == base + 40,
              "bin and RawHex exports preserve fallback local timestamps");
        check(fallback_bin_read.size() == 2 && fallback_hex_read.size() == 2
                  && fallback_bin_read[0].meta.timestamp == 1000
                  && fallback_bin_read[1].meta.timestamp == 26000
                  && fallback_hex_read[0].meta.timestamp == 1000
                  && fallback_hex_read[1].meta.timestamp == 26000,
              "bin and RawHex exports preserve NTB fields");
        check(fallback_bin.startsWith(playback::bcd_time_tag(base)
                                          + playback::frame_to_playback(a)),
              "bin fallback export places the time tag outside the frame");
    }

    {
        // 回退帧(无 raw_wire)后紧跟的 raw_wire 帧必须自带段标注:回退帧 ts
        // 与 raw_wire 帧 NTB 来源不同,不能跨来源做 NTB 差。此处故意让差值
        // 落在 60s 窗口内(1000→26000),缺标注时会静默得到 base+5000+1。
        PacketEntry r;
        r.raw_wire = first;
        r.raw_bytes = first.mid(10);
        r.epoch_ms = base;
        r.meta.timestamp = 1000;
        PacketEntry f;
        f.raw_bytes = first.mid(10);
        f.epoch_ms = base + 5000;
        f.meta.timestamp = 1000;
        f.meta.phr_mcs = 0x02;
        f.meta.option = 0xd5;
        f.meta.channel = 1;
        f.meta.is_rf = true;
        PacketEntry r2;
        r2.raw_wire = second;
        r2.raw_bytes = second.mid(10);
        r2.epoch_ms = base + 9000;
        r2.meta.timestamp = 26000;
        const QVector<PacketEntry> mixed{r, f, r2};
        const QByteArray expected = playback::bcd_time_tag(base) + first
            + playback::bcd_time_tag(base + 5000) + playback::frame_to_playback(f)
            + playback::bcd_time_tag(base + 9000) + second;
        const QByteArray mixed_bin = playback::build_playback_bin(mixed);
        check(mixed_bin == expected && streamed(mixed, false) == expected,
              "raw_wire frame after fallback frame gets its own BCD tag");
        const auto mixed_read = read(mixed_bin, ReaderMode::FilePlayback);
        check(mixed_read.size() == 3 && mixed_read[0].epoch_ms == base
                  && mixed_read[1].epoch_ms == base + 5000
                  && mixed_read[2].epoch_ms == base + 9000,
              "fallback/raw_wire mix keeps each frame's own time");

        // 空帧(无 raw_bytes)不得留下悬空 BCD 标注
        PacketEntry empty;
        empty.epoch_ms = base;
        check(playback::build_playback_bin({empty}).isEmpty()
                  && streamed({empty}, false).isEmpty(),
              "empty fallback entry writes no dangling BCD tag");
    }

    {
        // 新格式帧的前 8B 可以偶然满足 BCD 日期范围;帧内字节不得被误判为
        // 帧外时间标签,也不得污染时间链。
        QByteArray false_bcd_mpdu(272, char(0));
        false_bcd_mpdu[0] = char(0x02);
        false_bcd_mpdu[1] = char(0xd5);
        QByteArray false_bcd(1, char(0x3c));
        QByteArray false_bcd_data;
        false_bcd_data.append(char(0x14)).append(char(0x01)); // dlen=0x0114
        false_bcd_data.append(char(0x19)).append(char(0x14))
            .append(char(0x32)).append(char(0x09));           // NTB bytes
        false_bcd_data.append(char(0x05)).append(char(0x00)); // phr/option
        false_bcd_data.append(false_bcd_mpdu);
        false_bcd.append(playback::escape_frame_data(false_bcd_data)).append(char(0x3e));
        const qint64 before = QDateTime::currentMSecsSinceEpoch();
        const auto false_bcd_entries = read(false_bcd, ReaderMode::FilePlayback);
        const qint64 after = QDateTime::currentMSecsSinceEpoch();
        check(false_bcd_entries.size() == 1
                  && !false_bcd_entries[0].meta.replay_time_tag
                  && false_bcd_entries[0].epoch_ms >= before
                  && false_bcd_entries[0].epoch_ms <= after,
              "frame bytes shaped like BCD are not treated as a time tag");
        const auto realtime_false_bcd = ReaderWorkerTestAccess::serial_frames(false_bcd);
        check(realtime_false_bcd.size() == 1 && !realtime_false_bcd[0].meta.replay_time_tag,
              "real-time frame bytes shaped like BCD are not treated as a time tag");

        // 帧体开头带 8B 合法 BCD(按旧布局拼出)也必须原样保留:时间只取帧外
        // 标签,帧体不剥离。防止以后有人把帧内 BCD 剥离逻辑加回读取端。
        QByteArray first_data;
        playback::unescape_frame_data(first.mid(1, first.size() - 2), first_data);
        const QByteArray inline_bcd_data = playback::bcd_time_tag(later) + first_data;
        const QByteArray inline_bcd_frame = QByteArray(1, char(0x3c))
            + playback::escape_frame_data(inline_bcd_data) + char(0x3e);
        const auto inline_bcd_entries = read(tag + inline_bcd_frame, ReaderMode::FilePlayback);
        check(inline_bcd_entries.size() == 1 && inline_bcd_entries[0].epoch_ms == base
                  && inline_bcd_entries[0].raw_wire == inline_bcd_frame,
              "BCD at the start of the frame body is kept and not used as time");
    }

    for (ReaderMode mode : {ReaderMode::FilePlayback, ReaderMode::RawHex}) {
        const bool hex = mode == ReaderMode::RawHex;
        const QByteArray gap = wire(1000 + 61u * 25000000u);
        const QByteArray input = hex ? time_line(base) + playback::hex_line_of(first)
                                                        + playback::hex_line_of(gap)
                                    : tag + first + gap;
        const qint64 before = QDateTime::currentMSecsSinceEpoch();
        const auto entries = read(input, mode);
        const qint64 after = QDateTime::currentMSecsSinceEpoch();
        check(entries.size() == 2 && !entries[1].meta.replay_time_tag
                  && entries[1].epoch_ms >= before && entries[1].epoch_ms <= after,
              "missing intermediate annotation uses local time without seg_start");
        check(streamed(entries, hex) == input, "fallback does not invent export annotation");
        const QByteArray bin = tag + first + gap;
        bin_roundtrip(bin, entries);
        if (entries.size() != 2) continue;
        auto extra = entries;
        extra[1].meta.seg_start = true;
        check(streamed(extra, hex) != input, "adding seg_start at fallback changes exported file");
    }

    const auto invalid = read(time_line(base) + playback::hex_line_of(first)
                                 + "TIME: 2026-02-31 18:43:00.123\n"
                                 + playback::hex_line_of(second), ReaderMode::RawHex);
    check(invalid.size() == 2 && invalid.last().epoch_ms == base + 1
              && !invalid.last().meta.replay_time_tag, "invalid TIME date does not reset segment");
    const auto no_header = read(playback::hex_line_of(first), ReaderMode::RawHex);
    check(no_header.size() == 1 && !no_header[0].meta.replay_time_tag
              && no_header[0].delta_us == 0,
          "headerless hex does not invent an existing annotation");
}

void delta_regressions() {
    const qint64 base = QDateTime(QDate(2026, 9, 7), QTime(18, 43, 0, 123)).toMSecsSinceEpoch();
    for (bool header : {false, true}) {
        for (quint32 first_ntb : {0u, 25000000u, 0xffffffffu}) {
            const QByteArray input = (header ? time_line(base) : QByteArray())
                + playback::hex_line_of(wire(first_ntb))
                + playback::hex_line_of(wire(first_ntb + 25000));
            const auto entries = read(input, ReaderMode::RawHex);
            check(entries.size() == 2 && entries[0].meta.timestamp == first_ntb
                      && entries[0].delta_us == 0 && entries[1].delta_us == 1000,
                  QString("first Delta is zero and next is 1ms: TIME=%1 NTB=%2")
                      .arg(header).arg(first_ntb));
            if (entries.size() != 2) continue;
            check(entries[0].meta.replay_time_tag == header
                      && !entries[1].meta.replay_time_tag,
                  "Delta initialization does not invent replay annotations");
            auto different_delta = entries;
            different_delta[0].delta_us = 1000000;
            different_delta[1].delta_us = 500000;
            const QByteArray bin = streamed(entries, false);
            const QByteArray hex = streamed(entries, true);
            check(streamed(different_delta, false) == bin
                      && playback::build_playback_bin(different_delta) == bin
                      && streamed(different_delta, true) == hex
                      && playback::build_raw_hex_text(different_delta) == hex,
                  "changing Delta leaves batch/streaming bin and hex bytes unchanged");
            QVector<PacketEntry> stored;
            check(pser::decode_block(pser::encode_block(entries), stored)
                      && stored.size() == 2 && stored[0].delta_us == 0
                      && stored[1].delta_us == 1000 && streamed(stored, false) == bin
                      && streamed(stored, true) == hex,
                  "correct Delta and unchanged exports survive disk cache");
        }
    }

    for (bool clear : {false, true}) {
        quint32 last_ntb = 1000;
        bool have_last_ntb = true;
        PhysicalMeta meta;
        meta.timestamp = 26000;
        check(playback::next_delta_us(meta, last_ntb, have_last_ntb) == 1000,
              "Delta has a previous frame before capture reset");
        have_last_ntb = false;
        if (clear) last_ntb = 0;
        meta.timestamp = 25000000;
        const qint64 first = playback::next_delta_us(meta, last_ntb, have_last_ntb);
        meta.timestamp += 25000;
        check(first == 0 && playback::next_delta_us(meta, last_ntb, have_last_ntb) == 1000,
              clear ? "clear resets Delta history" : "new capture resets Delta history");
    }

    struct Case {
        const char* name;
        quint32 previous;
        quint32 current;
        qint64 expected;
    };
    const Case cases[] = {
        {"normal", 1000, 26000, 1000},
        {"zero", 1000, 1000, 0},
        {"backward", 1000, 999, 0},
        {"exactly 60s", 1000, 1000u + 60u * 25000000u, 60000000},
        {"beyond 60s", 1000, 1001u + 60u * 25000000u, 0},
        {"signed limit", 1000, 1000u + 0x80000000u, 0},
        {"short u32 wrap", 0xfffff000u, 0xfffff000u + 25000u, 1000},
    };
    for (const auto& c : cases) {
        quint32 last_ntb = c.previous;
        bool have_last_ntb = true;
        PhysicalMeta meta;
        meta.timestamp = c.current;
        check(playback::next_delta_us(meta, last_ntb, have_last_ntb) == c.expected
                  && last_ntb == c.current && have_last_ntb,
              QString("Delta keeps existing NTB rules: %1").arg(c.name));
    }
}

void serial_regressions() {
    const qint64 base = QDateTime(QDate(2026, 9, 7), QTime(18, 43, 0, 123)).toMSecsSinceEpoch();
    struct Case {
        const char* name;
        quint32 previous_ntb;
        quint32 ticks;
        qint64 local_gap_ms;
        bool reset;
    };
    const Case cases[] = {
        {"normal", 1000, 25000, 1, false},
        {"below 60s", 1000, 59u * 25000000u, 59000, false},
        {"exactly 60s", 1000, 60u * 25000000u, 60000, false},
        {"one tick beyond 60s", 1000, 60u * 25000000u + 1, 60000, true},
        {"61s matching local gap", 1000, 61u * 25000000u, 61000, true},
        {"zero NTB delta", 1000, 0, 1, false},
        {"backward NTB", 100000, quint32(-25000), 1, true},
        {"signed delta limit", 1000, 0x80000000u, 85899, true},
        {"short u32 wrap", 0xfffff000u, 25000, 1, false},
        {"local/NTB mismatch", 1000, 25000000, 4000, true},
        {"long local gap", 1000, 25000, 171801, true},
    };
    for (const auto& c : cases) {
        qInfo() << "Serial timeline:" << c.name;
        const quint32 ntb = c.previous_ntb + c.ticks;
        const QByteArray first = wire(c.previous_ntb);
        const QByteArray current = wire(ntb);
        const QByteArray next = wire(ntb + 25000);
        const qint64 before = QDateTime::currentMSecsSinceEpoch();
        auto entries = ReaderWorkerTestAccess::serial(current + next, c.previous_ntb,
                                                      base, c.local_gap_ms);
        const qint64 after = QDateTime::currentMSecsSinceEpoch();
        check(entries.size() == 2, "serial input preserves frame count");
        if (entries.size() != 2) continue;
        check(entries[0].meta.seg_start == c.reset && !entries[0].meta.replay_time_tag
                  && !entries[1].meta.seg_start && !entries[1].meta.replay_time_tag,
              "serial reset marks only the new segment first frame");
        check(c.reset ? entries[0].epoch_ms >= before && entries[0].epoch_ms <= after
                      : entries[0].epoch_ms == base + playback::ntb_to_us(c.ticks) / 1000,
              "serial time uses local reset or valid NTB advance");
        check(entries[1].epoch_ms == entries[0].epoch_ms + 1,
              "following serial frame advances from new time base");
        check(entries[0].delta_us == (c.reset ? 0 : playback::ntb_to_us(c.ticks))
                  && entries[1].delta_us == 1000,
              "serial segment resets Delta without changing following interval");
        PacketEntry previous;
        previous.raw_wire = first;
        previous.raw_bytes = QByteArray::fromHex("02d5");
        previous.epoch_ms = base;
        previous.meta.seg_start = true;
        entries.prepend(previous);
        const QByteArray expected_bin = playback::bcd_time_tag(base) + first
            + (c.reset ? playback::bcd_time_tag(entries[1].epoch_ms) : QByteArray()) + current + next;
        const QByteArray expected_hex = time_line(base) + playback::hex_line_of(first)
            + (c.reset ? time_line(entries[1].epoch_ms) : QByteArray())
            + playback::hex_line_of(current) + playback::hex_line_of(next);
        check(streamed(entries, false) == expected_bin
                  && playback::build_playback_bin(entries) == expected_bin,
              "serial bin export writes BCD exactly at new time base");
        check(streamed(entries, true) == expected_hex
                  && playback::build_raw_hex_text(entries) == expected_hex,
              "serial hex export writes TIME exactly at new time base");
        QVector<PacketEntry> stored;
        check(pser::decode_block(pser::encode_block(entries), stored)
                  && streamed(stored, false) == expected_bin && streamed(stored, true) == expected_hex,
              "serial segment timestamp survives disk cache");
        bin_roundtrip(expected_bin, read(expected_bin, ReaderMode::FilePlayback));
    }
    const auto first = ReaderWorkerTestAccess::serial(wire(1000), 0, 0, 0, true);
    check(first.size() == 1 && first[0].meta.seg_start && !first[0].meta.replay_time_tag
              && first[0].delta_us == 0,
          "serial start/resume first frame remains a new segment");
}

void malformed_frame_regressions() {
    const QByteArray valid = wire(1000);
    // 用户 2026-11 裁决,方案 A:非法/悬空 0x3D 当普通数据,不再 DROP
    // (原因与"禁止改回严格"见 docs/unescape_lenient_rationale.md)
    QByteArray invalid_escape = valid;
    invalid_escape[1] = char(0x3D);  // 0x3D 后接 0x00,不是合法补码
    const auto invalid = ReaderWorkerTestAccess::serial_frames(invalid_escape);
    check(invalid.size() == 1 && invalid[0].accepted,
          "serial framing tolerates an invalid 0x3D escape (方案 A)");

    QByteArray dangling_escape = valid;
    dangling_escape[dangling_escape.size() - 2] = char(0x3D);  // 0x3E 前悬空
    const auto dangling = ReaderWorkerTestAccess::serial_frames(dangling_escape);
    check(dangling.size() == 1 && dangling[0].accepted,
          "serial framing tolerates a dangling 0x3D escape (方案 A)");

    const auto replay_invalid = ReaderWorkerTestAccess::file_frames(invalid_escape);
    const auto replay_dangling = ReaderWorkerTestAccess::file_frames(dangling_escape);
    check(replay_invalid.size() == 1 && replay_invalid[0].accepted
              && replay_dangling.size() == 1 && replay_dangling[0].accepted,
          "file replay tolerates invalid and dangling 0x3D escapes (方案 A)");

    const QByteArray short_wire = QByteArray::fromHex("3c3dc33dc33dc33dc33e");
    check(ReaderWorkerTestAccess::raw_hex_line(playback::hex_line_of(short_wire)).isEmpty(),
          "RawHex checks decoded length before reading timestamp bytes");
    check(!ReaderWorkerTestAccess::raw_hex_line(playback::hex_line_of(invalid_escape)).isEmpty()
              && !ReaderWorkerTestAccess::raw_hex_line(playback::hex_line_of(dangling_escape)).isEmpty(),
          "RawHex tolerates invalid and dangling 0x3D escapes (方案 A)");

    // 护栏 1(G1):合法转义不变 —— 3D C1/C2/C3 仍还原为 3E/3D/3C,宽松计数为 0。
    {
        const QByteArray esc = QByteArray::fromHex("3dc13dc23dc3");
        QByteArray out;
        int n = -1;
        check(playback::unescape_frame_data(esc, out, &n)
                  && n == 0 && out == QByteArray::fromHex("3e3d3c"),
              "G1 合法转义 3D C1/C2/C3 仍还原为 3E/3D/3C(n==0)");
    }
    // 护栏 2(G2):0x3E 定界仍严格 —— 帧体内未转义 0x3E 仍在该处终止帧。
    // 用 ≥26B 帧体:若把 0x3E 也放宽,整体会被当一帧接受;严格时应在首个 0x3E 切帧
    // → 前缀过短被 DROP、后续字节保留待重同步。
    {
        QByteArray body(30, char(0x41));
        body[3] = char(0x3E);                        // 帧体第 4 字节 = 未转义 0x3E
        const QByteArray framed = QByteArray(1, char(0x3C)) + body;
        int retained = -1;
        const auto g2 = ReaderWorkerTestAccess::serial_frames(framed, &retained);
        check(g2.size() == 1 && !g2[0].accepted,
              "G2 0x3E 定界仍严格(帧体内 0x3E 仍终止帧 ⇒ 前缀过短被 DROP)");
    }

    // 所有短解码长度都在时间链更新前拒绝,不是只保护 [2..5] 的访问。
    for (int n = 0; n < 26; ++n) {
        const QByteArray body(n, char(0x3C));  // 同时覆盖转义前长、解码后短的输入
        const QByteArray encoded = QByteArray(1, char(0x3C))
            + playback::escape_frame_data(body) + QByteArray(1, char(0x3E));
        const auto serial = ReaderWorkerTestAccess::serial_frames(encoded);
        const auto replay = ReaderWorkerTestAccess::file_frames(encoded);
        const bool serial_rejected = std::none_of(serial.cbegin(), serial.cend(),
            [](const BplcFrame& f) { return f.accepted; });
        const bool replay_rejected = std::none_of(replay.cbegin(), replay.cend(),
            [](const BplcFrame& f) { return f.accepted; });
        check(serial_rejected && replay_rejected
                  && ReaderWorkerTestAccess::short_hex_preserves_time(playback::hex_line_of(encoded)),
              QStringLiteral("decoded length %1 rejected by all readers without changing RawHex time").arg(n));
    }
    const QByteArray minimum_body(26, char(0x55));
    const QByteArray minimum = QByteArray(1, char(0x3C))
        + playback::escape_frame_data(minimum_body) + QByteArray(1, char(0x3E));
    const auto min_serial = ReaderWorkerTestAccess::serial_frames(minimum);
    const auto min_replay = ReaderWorkerTestAccess::file_frames(minimum);
    const auto min_hex = ReaderWorkerTestAccess::raw_hex_line(playback::hex_line_of(minimum));
    check(min_serial.size() == 1 && min_serial[0].accepted
              && min_replay.size() == 1 && min_replay[0].accepted
              && min_hex.size() == 1 && min_hex[0].accepted,
          "26-byte decoded minimum remains accepted by all readers");

    QByteArray at_limit(4 * 1024 + 1, char(0x55));
    at_limit[0] = char(0x3C);
    int retained = -1;
    bool in_frame = false;
    const auto within_limit = ReaderWorkerTestAccess::serial_frames(at_limit, &retained, &in_frame);
    check(within_limit.isEmpty() && retained == 4 * 1024 && in_frame,
          "an incomplete frame body of exactly 4KB remains buffered");

    QByteArray unterminated(4 * 1024 + 2, char(0x55));
    unterminated[0] = char(0x3C);
    retained = -1;
    in_frame = true;
    const auto oversized = ReaderWorkerTestAccess::serial_frames(unterminated, &retained, &in_frame);
    check(oversized.size() == 1 && !oversized[0].accepted && retained == 0 && !in_frame,
          "frame body exceeding 4KB is dropped and input buffering is bounded");
}

void repeated_file_regression() {
    QTemporaryDir dir;
    QFile file(dir.filePath("repeated-input"));
    const QByteArray input = playback::bcd_time_tag(QDateTime::currentMSecsSinceEpoch()) + wire(1000);
    if (!file.open(QIODevice::WriteOnly) || file.write(input) != input.size()) {
        check(false, "create repeated replay input");
        return;
    }
    file.close();
    check(ReaderWorkerTestAccess::repeated_file_replay_releases(file.fileName(), 20),
          "repeated file replays release each closed QFile");
}

void fixtures(const QString& bin_path, const QString& hex_path) {
    QFile bin(bin_path), hex(hex_path);
    if (!bin.open(QIODevice::ReadOnly) || !hex.open(QIODevice::ReadOnly)) {
        check(false, "open fixture files");
        return;
    }
    const QByteArray src_bin = bin.readAll();
    QByteArray src_hex = hex.readAll();
    bin_roundtrip(src_bin, read(src_bin, ReaderMode::FilePlayback));
    const auto entries = read(src_hex, ReaderMode::RawHex);
    const auto reread = read(streamed(entries, false), ReaderMode::FilePlayback);
    src_hex.replace("\r\n", "\n");
    check(streamed(reread, true) == src_hex, "canonical fixture hex -> bin -> hex");
}
}  // namespace

int main(int argc, char* argv[]) {
    QCoreApplication app(argc, argv);
    regressions();
    delta_regressions();
    serial_regressions();
    malformed_frame_regressions();
    repeated_file_regression();
    if (argc == 3) fixtures(app.arguments()[1], app.arguments()[2]);
    else if (argc != 1) { qWarning() << "usage: roundtrip [bin txt]"; return 2; }
    qInfo() << "RESULT:" << (failures == 0 ? "PASS" : "FAIL") << "failures:" << failures;
    return failures == 0 ? 0 : 1;
}
