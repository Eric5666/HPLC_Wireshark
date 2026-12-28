/// @file main.cpp
/// @brief 流水线状态机 + 信道时间轴数据层/控件探针
/// @details 覆盖:帧长单位换算(载波 10us/无线 100us,12-bit 上限 4095)、
///          ACK 不重复计数、重叠区间并集占用率、断段不连、像素聚合、
///          点击定位、时基档位(最细 1ms/格)/双光标测量/吸附/框选落档/
///          像素列回退/墙钟锚点、流水状态机、控件信号/回看跟随、
///          100 万帧聚合耗时、
///          捕获状态格式化(帧率 K/M、完整度、未知占位)。
#include "channeltimeline.h"
#include "i18n.h"
#include "pipelinewidget.h"
#include "stattiles.h"
#include "iprotocolparser.h"

#include <QApplication>
#include <QDateTime>
#include <QElapsedTimer>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QWheelEvent>
#include <cmath>
#include <cstdio>

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond, msg)                                              \
    do {                                                              \
        ++g_checks;                                                   \
        if (!(cond)) {                                                \
            ++g_failures;                                             \
            std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, msg);  \
        }                                                             \
    } while (0)

#define CHECK_NEAR(a, b, eps, msg) \
    CHECK(std::abs((a) - (b)) <= (eps), msg)

using channel_timeline::Frame;
using channel_timeline::FrameType;
using channel_timeline::Medium;
using channel_timeline::Model;

static Frame make_frame(qint64 idx, qint64 start, qint64 dur, Medium medium,
                        FrameType type = FrameType::Sof, bool ack = false,
                        bool error = false) {
    Frame f;
    f.frame_index = idx;
    f.start_us = start;
    f.duration_us = dur;
    f.medium = medium;
    f.frame_type = type;
    f.is_ack = ack;
    f.is_error = error;
    f.src = 1;
    f.dst = 2;
    f.nid = 0x1234;
    return f;
}

static void test_frame_len() {
    using channel_timeline::duration_us_from_frame_len;
    CHECK(duration_us_from_frame_len(0, Medium::Carrier) == 0, "len0 carrier");
    CHECK(duration_us_from_frame_len(1, Medium::Carrier) == 10, "len1 carrier 10us");
    CHECK(duration_us_from_frame_len(1, Medium::Wireless) == 100, "len1 wireless 100us");
    CHECK(duration_us_from_frame_len(4095, Medium::Carrier) == 40950, "len4095 carrier");
    CHECK(duration_us_from_frame_len(4095, Medium::Wireless) == 409500, "len4095 wireless");
    CHECK(duration_us_from_frame_len(8191, Medium::Carrier) == 40950, "len clamp 4095");
    CHECK(channel_timeline::kFrameLenMax == 4095, "12bit max");
}

static void test_occupancy_ack_overlap() {
    Model m;
    // 载波:[0,100) 与 [50,150) 重叠,并集 150;ACK [0,1000) 不计数
    m.append_frame(make_frame(0, 0, 100, Medium::Carrier));
    m.append_frame(make_frame(1, 50, 100, Medium::Carrier));
    m.append_frame(make_frame(2, 0, 1000, Medium::Carrier, FrameType::Ack, true));
    // 无线:[0,200)
    m.append_frame(make_frame(3, 0, 200, Medium::Wireless));
    CHECK_NEAR(m.occupancy(Medium::Carrier, 1000, 1000), 0.15, 1e-9,
               "union occupancy carrier ack excluded");
    CHECK_NEAR(m.occupancy(Medium::Wireless, 1000, 1000), 0.20, 1e-9,
               "occupancy wireless");
    // 窗口裁剪:[100,200) 内载波并集为 [100,150)=50
    CHECK_NEAR(m.occupancy(Medium::Carrier, 100, 200), 0.5, 1e-9,
               "occupancy window clip");
    CHECK_NEAR(m.occupancy(Medium::Carrier, 0, 1000), 0.0, 1e-9,
               "occupancy zero window");
}

static void test_segment_break() {
    Model m;
    m.append_frame(make_frame(0, 0, 100, Medium::Carrier));   // 段0 [0,100)
    m.segment_break();
    m.append_frame(make_frame(1, 0, 100, Medium::Carrier));   // 段1 全局 [100,200)
    CHECK(m.latest_end_us() == 200, "segment base continues axis");
    CHECK(m.breaks().size() == 1 && m.breaks()[0] == 100, "break recorded");
    // 两段各占 100,并集不跨段合并错误:总占用 200/200=1
    CHECK_NEAR(m.occupancy(Medium::Carrier, 200, 200), 1.0, 1e-9,
               "segment occupancy sum");
    // 重叠跨段不连:段0 [0,300),断段后段1 [0,100) 全局 [300,400);
    // 若误连成并集仍是 400;改用间隙验证:段0 [0,100),段1 起点接 100,
    // 聚合断段列标记存在
    auto cols = m.aggregate(Medium::Carrier, 0, 200, 2);
    CHECK(cols.size() == 2 && cols[1].segment_break, "aggregate break column");
    m.clear();
    CHECK(m.empty() && m.latest_end_us() == 0, "clear resets");
}

static void test_aggregate() {
    Model m;
    // [0,1000) 切 10 列,每列 100us
    m.append_frame(make_frame(10, 0, 250, Medium::Carrier, FrameType::Beacon));
    m.append_frame(make_frame(11, 100, 100, Medium::Carrier, FrameType::Sof,
                              false, true));  // 与上一帧在列1重叠,错误
    m.append_frame(make_frame(12, 500, 10, Medium::Carrier, FrameType::Ack, true));
    m.append_frame(make_frame(13, 500, 100, Medium::Wireless));
    auto cols = m.aggregate(Medium::Carrier, 0, 1000, 10);
    CHECK(cols.size() == 10, "aggregate column count");
    CHECK_NEAR(cols[0].occupancy, 1.0, 1e-9, "col0 full");
    CHECK(cols[0].dominant == FrameType::Beacon, "col0 dominant beacon");
    CHECK(cols[0].frame_count == 1 && cols[0].first_index == 10 &&
              cols[0].last_index == 10,
          "col0 count/index");
    CHECK(cols[1].overlap > 1.9, "col1 overlap deepened");
    CHECK(cols[1].has_error, "col1 error flag");
    CHECK_NEAR(cols[2].occupancy, 0.5, 1e-9, "col2 half");
    CHECK(cols[5].has_ack && cols[5].frame_count == 0 &&
              cols[5].occupancy == 0.0,
          "ack marker not counted");
    CHECK(cols[9].occupancy == 0.0 && cols[9].first_index == -1, "empty col");
    auto wcols = m.aggregate(Medium::Wireless, 0, 1000, 10);
    CHECK_NEAR(wcols[5].occupancy, 1.0, 1e-9, "wireless lane separate");
    CHECK(m.aggregate(Medium::Carrier, 0, 1000, 0).empty(), "zero columns");
}

static void test_hit_test() {
    Model m;
    m.append_frame(make_frame(0, 0, 1000, Medium::Carrier));
    m.append_frame(make_frame(1, 400, 100, Medium::Carrier));  // 嵌套短帧
    m.append_frame(make_frame(2, 400, 100, Medium::Carrier, FrameType::Ack, true));
    m.append_frame(make_frame(3, 0, 1000, Medium::Wireless));
    CHECK(m.hit_test(Medium::Carrier, 450).value_or(-1) == 1,
          "hit nested shortest non-ack");
    CHECK(m.hit_test(Medium::Carrier, 100).value_or(-1) == 0, "hit outer");
    CHECK(m.hit_test(Medium::Wireless, 450).value_or(-1) == 3, "hit lane");
    CHECK(!m.hit_test(Medium::Carrier, 1000).has_value(), "hit end exclusive");
    CHECK(!m.hit_test(Medium::Carrier, 5000).has_value(), "hit none");
}

static void test_tick_step() {
    using channel_timeline::tick_step_us;
    CHECK(tick_step_us(800) == 100, "tick us");
    CHECK(tick_step_us(10'000'000) == 2'000'000, "tick s span");
    CHECK(tick_step_us(50'000) == 10'000, "tick ms span");
    CHECK(tick_step_us(0) == 1, "tick zero");
}

static void test_pipeline_machine() {
    using namespace pipeline;
    Machine mach;
    CHECK(mach.state() == State::Idle, "pipeline idle init");
    Sample s;
    s.latest_frame = 42;
    s.fps = 100.0;
    s.queue_depth = 10;
    s.dropped_total = 0;
    s.running = true;
    mach.set_sample(s);
    CHECK(mach.state() == State::Running, "pipeline running");
    CHECK(speed_nodes_per_sec(0.0) == 0.0, "speed zero fps");
    CHECK(speed_nodes_per_sec(10.0) < speed_nodes_per_sec(100.0) &&
              speed_nodes_per_sec(100.0) < speed_nodes_per_sec(1000.0),
          "speed log monotonic");
    CHECK(speed_nodes_per_sec(1e9) <= 3.2, "speed capped");
    const double phase0 = mach.phase();
    mach.advance(0.5);
    CHECK(mach.phase() != phase0, "phase advances running");
    // 暂停停住
    s.paused = true;
    mach.set_sample(s);
    CHECK(mach.state() == State::Paused, "pipeline paused");
    const double phase1 = mach.phase();
    mach.advance(1.0);
    CHECK(mach.phase() == phase1, "phase frozen paused");
    CHECK(mach.speed() == 0.0, "speed zero paused");
    // 空闲
    s.running = false;
    s.paused = false;
    mach.set_sample(s);
    CHECK(mach.state() == State::Idle, "pipeline idle");
    // 丢帧闪红与衰减
    s.running = true;
    s.dropped_total = 3;
    mach.set_sample(s);
    CHECK(mach.drop_flash() == 1.0, "drop flash triggered");
    mach.advance(2.0);
    CHECK(mach.drop_flash() == 0.0, "drop flash decayed");
    s.dropped_total = 3;  // 不增长不闪
    mach.set_sample(s);
    CHECK(mach.drop_flash() == 0.0, "no flash without new drops");
    CHECK(queue_fraction(0) == 0.0, "queue fraction zero");
    CHECK(queue_fraction(kQueueFullDepth) == 1.0, "queue fraction full");
    CHECK(queue_fraction(kQueueFullDepth * 4) == 1.0, "queue fraction clamp");
    CHECK(queue_fraction(10) > 0.0 && queue_fraction(10) < 1.0,
          "queue fraction mid");
}

static void test_widgets() {
    PipelineWidget pw;
    pw.resize(560, 34);
    pw.show();
    pw.set_sample(7, 50.0, 3, 0, true, false);
    CHECK(pw.state() == pipeline::State::Running, "widget running");
    pw.set_sample(7, 0.0, 0, 1, true, true);
    CHECK(pw.state() == pipeline::State::Paused, "widget paused");
    pw.grab();  // 绘制路径冒烟(offscreen)
    CHECK(true, "pipeline paint smoke");

    ChannelTimeline tl;
    tl.set_force_painter(true);
    CHECK(tl.renderer_name() == QStringLiteral("qpainter"), "force painter");
    tl.resize(900, 140);
    tl.show();
    QApplication::processEvents();
    qint64 clicked = -1;
    qint64 hovered = -1;
    QObject::connect(&tl, &ChannelTimeline::frame_clicked,
                     [&clicked](qint64 i) { clicked = i; });
    QObject::connect(&tl, &ChannelTimeline::frame_hovered,
                     [&hovered](qint64 i) { hovered = i; });
    tl.set_view(0, 1'000'000);  // 1s 窗回看
    CHECK(!tl.live_follow(), "set_view pauses follow");
    tl.append_frame(make_frame(5, 100'000, 200'000, Medium::Carrier));
    tl.append_frame(make_frame(6, 100'000, 200'000, Medium::Wireless));
    QApplication::processEvents();
    tl.grab();
    CHECK(true, "timeline paint smoke");

    // 点击定位:画布内坐标经事件过滤器(子画布为唯一 QWidget 子控件区)
    QWidget* canvas = nullptr;
    for (QObject* child : tl.children()) {
        auto* w = qobject_cast<QWidget*>(child);
        if (w && w->height() > 50) canvas = w;
    }
    CHECK(canvas != nullptr, "canvas found");
    if (canvas) {
        // 载波泳道中部:x 对应约 200ms 处(帧 [100ms,300ms) 内)
        const int plot_w = canvas->width() - 44 - 8;
        const int x = 44 + int(plot_w * 0.2);
        const int y = 18 + (canvas->height() - 24) / 4;
        QMouseEvent press(QEvent::MouseButtonPress, QPointF(x, y),
                          QPointF(x, y), Qt::LeftButton, Qt::LeftButton,
                          Qt::NoModifier);
        QApplication::sendEvent(canvas, &press);
        CHECK(clicked == -1, "press alone does not jump");
        QMouseEvent release(QEvent::MouseButtonRelease, QPointF(x, y),
                            QPointF(x, y), Qt::LeftButton, Qt::NoButton,
                            Qt::NoModifier);
        QApplication::sendEvent(canvas, &release);
        CHECK(clicked == 5, "click release emits frame_clicked");
        QMouseEvent move(QEvent::MouseMove, QPointF(x, y), QPointF(x, y),
                         Qt::NoButton, Qt::NoButton, Qt::NoModifier);
        QApplication::sendEvent(canvas, &move);
        // 悬浮停留 150ms 后发信号:等事件循环推进
        QElapsedTimer wait;
        wait.start();
        while (hovered < 0 && wait.elapsed() < 2000) {
            QApplication::processEvents();
        }
        CHECK(hovered == 5, "hover emits after dwell");
        // 滚轮回看暂停跟随,回到实时恢复
        tl.go_live();
        CHECK(tl.live_follow(), "go_live resumes");
        QWheelEvent wheel(QPointF(x, y), QPointF(x, y), QPoint(0, 0),
                          QPoint(0, 120), Qt::NoButton, Qt::NoModifier,
                          Qt::NoScrollPhase, false);
        QApplication::sendEvent(canvas, &wheel);
        CHECK(!tl.live_follow(), "wheel pauses follow");
        const qint64 span_before = tl.view_span_us();
        QWheelEvent ctrl_wheel(QPointF(x, y), QPointF(x, y), QPoint(0, 0),
                               QPoint(0, 120), Qt::NoButton,
                               Qt::ControlModifier, Qt::NoScrollPhase, false);
        QApplication::sendEvent(canvas, &ctrl_wheel);
        CHECK(tl.view_span_us() < span_before, "ctrl wheel zooms in");
        // 波形区普通滚轮以鼠标为中心缩放:鼠标所指时刻横向位置不变
        const double mouse_frac =
            double(x - 44) / double(plot_w);
        const qint64 mouse_t_before = tl.view_begin_us() +
            qint64(mouse_frac * double(tl.view_span_us()));
        const qint64 span_wave = tl.view_span_us();
        QWheelEvent wave_wheel(QPointF(x, y), QPointF(x, y),
                               QPoint(0, 0), QPoint(0, 120),
                               Qt::NoButton, Qt::NoModifier,
                               Qt::NoScrollPhase, false);
        QApplication::sendEvent(canvas, &wave_wheel);
        CHECK(tl.view_span_us() < span_wave,
              "waveform wheel zooms in");
        const qint64 mouse_t_after = tl.view_begin_us() +
            qint64(mouse_frac * double(tl.view_span_us()));
        CHECK(std::llabs(mouse_t_after - mouse_t_before) <=
                  tl.view_span_us() / 100 + 2,
              "waveform wheel keeps mouse time anchored");
        CHECK(!tl.live_follow(), "waveform wheel zoom stays paused");
        // 标题时基处滚轮缩放不改变状态:停留仍停留,中心不变
        QWidget* header = tl.findChild<QWidget*>(
            QStringLiteral("channelTimelineHeader"));
        CHECK(header != nullptr, "header label found");
        if (header) {
            const qint64 center_before =
                tl.view_begin_us() + tl.view_span_us() / 2;
            const qint64 span_head = tl.view_span_us();
            QWheelEvent head_wheel(QPointF(10, 5), QPointF(10, 5),
                                   QPoint(0, 0), QPoint(0, -120),
                                   Qt::NoButton, Qt::NoModifier,
                                   Qt::NoScrollPhase, false);
            QApplication::sendEvent(header, &head_wheel);
            CHECK(tl.view_span_us() > span_head,
                  "header wheel zooms out");
            CHECK(!tl.live_follow(),
                  "header wheel keeps paused state");
            CHECK(std::llabs(tl.view_begin_us() +
                             tl.view_span_us() / 2 - center_before) <=
                      tl.view_span_us() / 100 + 2,
                  "header wheel zooms around window center");
            // 追踪中标题滚轮缩放仍追踪,右缘贴最新帧
            tl.go_live();
            const qint64 span_live = tl.view_span_us();
            QWheelEvent head_live(QPointF(10, 5), QPointF(10, 5),
                                  QPoint(0, 0), QPoint(0, 120),
                                  Qt::NoButton, Qt::NoModifier,
                                  Qt::NoScrollPhase, false);
            QApplication::sendEvent(header, &head_live);
            CHECK(tl.view_span_us() < span_live,
                  "header wheel zooms while live");
            CHECK(tl.live_follow(),
                  "header wheel keeps live tracking");
            CHECK(tl.view_end_us() >=
                      tl.model().latest_end_us() -
                          tl.view_span_us() / 10,
                  "header live zoom right edge at latest frame");
        }
    }
    tl.clear();
    CHECK(tl.model().empty() && tl.live_follow(), "clear resets live");

    // 默认绘制层:有 GL 平台走 ImPlot,offscreen 自动回退 QPainter
    ChannelTimeline tl2;
    tl2.resize(900, 140);
    tl2.append_frame(make_frame(1, 0, 500'000, Medium::Carrier));
    tl2.show();
    QApplication::processEvents();
    const bool offscreen =
        QGuiApplication::platformName() == QStringLiteral("offscreen");
    CHECK(tl2.renderer_name() ==
              (offscreen ? QStringLiteral("qpainter")
                         : QStringLiteral("implot")),
          "default renderer selection");
    const QPixmap shot = tl2.grab();
    CHECK(!shot.isNull() && shot.width() > 0, "default renderer grab");
    std::printf("renderer: %s platform: %s\n",
                qPrintable(tl2.renderer_name()),
                qPrintable(QGuiApplication::platformName()));
}


static void test_timebase_steps() {
    using namespace channel_timeline;
    const auto& steps = timebase_steps_us();
    CHECK(steps.front() == 1'000, "finest timebase 1ms per div");
    CHECK(steps.back() == 5'000'000'000LL, "coarsest timebase 5000s per div");
    CHECK(kDivisions == 10, "ten divisions");
    bool seq = true;
    for (std::size_t i = 1; i < steps.size(); ++i) {
        const double ratio = double(steps[i]) / double(steps[i - 1]);
        if (ratio < 1.99 || ratio > 2.51) seq = false;  // 1/2/5 步进
    }
    CHECK(seq, "timebase 1-2-5 sequence");
    CHECK(timebase_index_for_div(1) == 0, "below finest clamps to 1ms");
    CHECK(timebase_index_for_div(1'000) == 0, "1ms exact");
    CHECK(timebase_index_for_div(1'001) == 1, "above 1ms next step 2ms");
    CHECK(timebase_index_for_div(9'999'000'000LL) == int(steps.size()) - 1,
          "above coarsest clamps");
    // 框选落档:框宽 30ms -> 总窗不小于框宽的最近档 50ms(5ms/格)
    CHECK(steps[std::size_t(timebase_index_for_span(30'000))] == 5'000,
          "box 30ms lands 5ms/div");
    // 框宽 51ms -> 10ms/格(总窗 100ms)
    CHECK(steps[std::size_t(timebase_index_for_span(51'000))] == 10'000,
          "box 51ms lands 10ms/div");
    CHECK(steps[std::size_t(timebase_index_for_span(10'000'000))] ==
              1'000'000,
          "span 10s lands 1s/div");
    // 超 83 分钟抓包适配全部有档可落(2 小时 -> 1000s/格)
    CHECK(steps[std::size_t(timebase_index_for_span(7'200'000'000LL))] ==
              1'000'000'000LL,
          "span 2h lands 1000s/div");
}

static void test_measure_snap_column_epoch() {
    Model m;
    m.append_frame(make_frame(0, 0, 100, Medium::Carrier));
    m.append_frame(make_frame(1, 200, 100, Medium::Carrier));
    m.append_frame(make_frame(2, 0, 400, Medium::Wireless));
    m.append_frame(make_frame(3, 100, 50, Medium::Carrier,
                              FrameType::Ack, true));
    const auto meas = m.measure(0, 400);
    CHECK(meas.dt_us == 400, "measure dt");
    CHECK(meas.frame_count == 3, "measure frames non-ack start in range");
    CHECK_NEAR(meas.carrier_occupancy, 0.5, 1e-9, "measure carrier occ");
    CHECK_NEAR(meas.wireless_occupancy, 1.0, 1e-9, "measure wireless occ");
    CHECK(m.measure(400, 0).dt_us == 400, "measure reversed cursors");
    CHECK(m.measure(100, 100).frame_count == 0, "measure zero dt");
    // 吸附:靠近帧边吸附,远离不吸附,ACK 边不吸附
    CHECK(m.snap_time(205, 20) == 200, "snap to frame start");
    CHECK(m.snap_time(96, 20) == 100, "snap to frame end");
    CHECK(m.snap_time(160, 20) == 160, "no snap far from edges");
    CHECK(m.snap_time(148, 5) == 148, "ack edge not snapped");
    // 像素列回退:间隙处精确未命中,列内有帧起始则命中
    CHECK(!m.hit_test(Medium::Carrier, 150).has_value(), "gap exact miss");
    CHECK(m.hit_test_column(Medium::Carrier, 120, 220).value_or(-1) == 1,
          "column fallback hits started frame");
    CHECK(m.hit_test_column(Medium::Carrier, 20, 60).value_or(-1) == 0,
          "column fallback overlap frame");
    CHECK(!m.hit_test_column(Medium::Wireless, 500, 600).has_value(),
          "column fallback empty");
    // 墙钟锚点:段内时刻映射绝对时刻;无锚点为空(显相对时刻)
    Model w;
    Frame wf = make_frame(0, 1'000, 100, Medium::Carrier);
    wf.epoch_ms = 1'700'000'000'000LL;
    w.append_frame(wf);
    CHECK(w.epoch_us_at(1'000).value_or(0) == 1'700'000'000'000'000LL,
          "epoch anchor at frame");
    CHECK(w.epoch_us_at(3'000).value_or(0) ==
              1'700'000'000'000'000LL + 2'000,
          "epoch offset within segment");
    CHECK(!m.epoch_us_at(0).has_value(), "no epoch anchor relative");
    // span_of 供选中标记
    auto sp = m.span_of(1);
    CHECK(sp && sp->global_start == 200 && sp->global_end == 300,
          "span_of global interval");
    CHECK(!m.span_of(99).has_value(), "span_of missing");
    // 历史全程可翻看:超二百万帧落盘不截断,首帧可达,窗查询只载可见窗
    Model big;
    const int over = 2'000'010;
    for (int i = 0; i < over; ++i)
        big.append_frame(make_frame(i, qint64(i) * 10, 5, Medium::Carrier));
    CHECK(big.size() == std::size_t(over), "history not truncated");
    auto first = big.span_of(0);
    CHECK(first && first->global_start == 0, "first frame reachable");
    CHECK(big.hit_test(Medium::Carrier, 2).value_or(-1) == 0,
          "first frame window hit");
    const auto head_cols = big.aggregate(Medium::Carrier, 0, 1'000, 10);
    CHECK(head_cols[0].first_index == 0, "head window aggregate first");
    auto last = big.span_of(over - 1);
    CHECK(last && last->global_start == qint64(over - 1) * 10,
          "model index at tail");
    big.clear();
    CHECK(big.empty() && !big.span_of(0).has_value(), "clear drops history");
}

static void test_scope_widget() {
    ChannelTimeline tl;
    tl.set_force_painter(true);
    tl.resize(1000, 180);
    tl.show();
    QApplication::processEvents();
    qint64 clicked = -1;
    QObject::connect(&tl, &ChannelTimeline::frame_clicked,
                     [&clicked](qint64 i) { clicked = i; });
    for (int i = 0; i < 20; ++i)
        tl.append_frame(make_frame(i, i * 10'000, 4'000, Medium::Carrier));
    // 时基钳制:连放大到最细 1ms/格不再细;设更细值也钳住
    tl.set_view(0, 1'000'000);
    for (int i = 0; i < 30; ++i) tl.step_timebase(1);
    CHECK(tl.timebase_div_us() == 1'000, "zoom in clamps 1ms/div");
    CHECK(tl.view_span_us() == 10'000, "finest span 10ms");
    tl.set_timebase_div_us(1);
    CHECK(tl.timebase_div_us() == 1'000, "set below finest clamps");
    for (int i = 0; i < 40; ++i) tl.step_timebase(-1);
    CHECK(tl.timebase_div_us() == 5'000'000'000LL, "zoom out clamps 5000s/div");
    // 适配全部:历史 0..194ms -> 20ms/格(总窗 200ms)
    tl.fit_all();
    CHECK(tl.timebase_div_us() == 20'000, "fit all lands 20ms/div");
    CHECK(tl.view_begin_us() == 0, "fit all starts at first frame");
    // 右界钳制:平移不能拖到最新帧后大片空白
    tl.set_view(10'000'000, 200'000);
    CHECK(tl.view_end_us() <= 194'000 + 20'000 + 1, "pan right clamped");
    // 测量光标
    tl.set_cursors(0, 100'000);
    CHECK(tl.measure_mode() && tl.has_cursors(), "cursors set measure on");
    CHECK(tl.cursor_b_us() - tl.cursor_a_us() == 100'000, "cursor dt");
    tl.clear_cursors();
    CHECK(!tl.has_cursors(), "cursors cleared");

    QWidget* canvas = nullptr;
    for (QObject* child : tl.children()) {
        auto* w = qobject_cast<QWidget*>(child);
        if (w && w->height() > 50) canvas = w;
    }
    CHECK(canvas != nullptr, "scope canvas found");
    if (!canvas) return;
    const int plot_w = canvas->width() - 44 - 8;
    const int y = 18 + (canvas->height() - 24) / 4;
    auto send_mouse = [&](QEvent::Type type, int x,
                          Qt::KeyboardModifiers mods = Qt::NoModifier) {
        const bool press = type == QEvent::MouseButtonPress;
        const bool release = type == QEvent::MouseButtonRelease;
        QMouseEvent ev(type, QPointF(x, y), QPointF(x, y),
                       (press || release) ? Qt::LeftButton : Qt::NoButton,
                       type == QEvent::MouseButtonRelease
                           ? Qt::NoButton
                           : Qt::LeftButton,
                       mods);
        QApplication::sendEvent(canvas, &ev);
    };
    // 拖动平移不误跳帧:按下、移动 60px、释放
    tl.set_view(0, 200'000);
    clicked = -1;
    const int x0 = 44 + plot_w / 5;
    send_mouse(QEvent::MouseButtonPress, x0);
    send_mouse(QEvent::MouseMove, x0 + 60);
    send_mouse(QEvent::MouseButtonRelease, x0 + 60);
    CHECK(clicked == -1, "drag pan does not jump");
    // Shift 框选放大:框宽约 1/5 窗(40ms)-> 落 5ms/格
    tl.set_view(0, 200'000);
    send_mouse(QEvent::MouseButtonPress, 44, Qt::ShiftModifier);
    send_mouse(QEvent::MouseMove, 44 + plot_w / 5, Qt::ShiftModifier);
    send_mouse(QEvent::MouseButtonRelease, 44 + plot_w / 5,
               Qt::ShiftModifier);
    CHECK(tl.timebase_div_us() == 5'000, "box select lands 5ms/div");
    // 键盘:加减号缩放、方向平移、Esc 清光标
    QKeyEvent plus(QEvent::KeyPress, Qt::Key_Plus, Qt::NoModifier);
    QApplication::sendEvent(canvas, &plus);
    CHECK(tl.timebase_div_us() == 2'000, "plus zooms in one step");
    QKeyEvent minus(QEvent::KeyPress, Qt::Key_Minus, Qt::NoModifier);
    QApplication::sendEvent(canvas, &minus);
    CHECK(tl.timebase_div_us() == 5'000, "minus zooms out one step");
    const qint64 begin_before = tl.view_begin_us();
    QKeyEvent right(QEvent::KeyPress, Qt::Key_Right, Qt::NoModifier);
    QApplication::sendEvent(canvas, &right);
    CHECK(tl.view_begin_us() >= begin_before, "right arrow pans");
    tl.set_cursors(0, 50'000);
    QKeyEvent esc(QEvent::KeyPress, Qt::Key_Escape, Qt::NoModifier);
    QApplication::sendEvent(canvas, &esc);
    CHECK(!tl.has_cursors(), "esc clears cursors");
    // 选中标记
    tl.set_selected_frame(3);
    CHECK(tl.selected_frame() == 3, "selected frame marker set");
    tl.grab();
    CHECK(true, "scope paint smoke");
}

static void test_perf_million() {
    Model m;
    const int n = 1'000'000;
    for (int i = 0; i < n; ++i) {
        // 每 100us 一帧载波(时长 50us),共 100 秒
        m.append_frame(make_frame(i, qint64(i) * 100, 50, Medium::Carrier));
    }
    QElapsedTimer timer;
    timer.start();
    auto cols = m.aggregate(Medium::Carrier, 0, qint64(n) * 100, 1200);
    const qint64 agg_ms = timer.elapsed();
    std::printf("perf: aggregate 1M frames into 1200 cols: %lld ms\n",
                (long long)agg_ms);
    CHECK(cols.size() == 1200, "perf columns");
    CHECK_NEAR(cols[600].occupancy, 0.5, 0.01, "perf occupancy sane");
    CHECK(agg_ms < 1000, "perf aggregate under 1s");
    timer.restart();
    const double occ = m.occupancy(Medium::Carrier, 10'000'000);
    const qint64 occ_ms = timer.elapsed();
    std::printf("perf: occupancy 10s window over 1M frames: %lld ms (%.3f)\n",
                (long long)occ_ms, occ);
    CHECK_NEAR(occ, 0.5, 0.01, "perf occupancy value");
    CHECK(occ_ms < 1000, "perf occupancy under 1s");
}

static void test_stat_tiles() {
    using namespace stat_tiles;
    CHECK(format_fps(0.0) == QStringLiteral("0"), "fps zero");
    CHECK(format_fps(999.0) == QStringLiteral("999"), "fps plain");
    CHECK(format_fps(15200.0) == QStringLiteral("15.2K"), "fps K");
    CHECK(format_fps(1500000.0) == QStringLiteral("1.5M"), "fps M");
    CHECK(completeness_percent(0, 0) < 0.0, "completeness unknown");
    CHECK_NEAR(completeness_percent(998, 2), 99.8, 0.001, "completeness 99.8");
    CHECK(format_completeness(998, 2) == QStringLiteral("99.8%"), "completeness text");
    CHECK(format_completeness(0, 0) == QStringLiteral("—"), "completeness dash");
    CHECK(format_value(-1) == QStringLiteral("—"), "value dash");
    Sample s;
    s.has_frame = true; s.is_rf = true; s.mcs = 5; s.option = 1;
    s.channel = 12; s.fps = 15200.0; s.captured = 998; s.dropped = 2;
    // 标题栏后缀 + 托盘悬浮明细(主界面无方块条,只此两处展示)
    CHECK(format_title_suffix(s)
              == QStringLiteral("CH 12 · MCS 5 · Opt 1 · 15.2K fps · 99.8%"),
          "title suffix rf");
    Sample plc; plc.has_frame = true; plc.is_rf = false;
    plc.band = 3; plc.channel = 3; plc.fps = 1200.0;
    plc.captured = 100; plc.dropped = 0;
    CHECK(format_title_suffix(plc)
              == QStringLiteral("PLC Band 3 · 1.2K fps · 100.0%"),
          "title suffix plc");
    CHECK(format_title_suffix(Sample{}).isEmpty(), "title suffix empty");
    const QString tip = format_tray_tooltip(QStringLiteral("BPLC STA Monitor"), s);
    CHECK(tip.startsWith(QStringLiteral("BPLC STA Monitor\n"))
              && tip.contains(QStringLiteral("CH 12"))
              && tip.contains(QStringLiteral("15.2K"))
              && tip.contains(QStringLiteral("99.8%")),
          "tray tooltip lines");
    CHECK(format_tray_tooltip(QStringLiteral("BPLC STA Monitor"), Sample{})
              == QStringLiteral("BPLC STA Monitor"),
          "tray tooltip empty");
}


static void test_feeder_relative_time() {
    using channel_timeline::Feeder;
    // 快回放:400 帧在一秒内到达,但帧间隔各 100ms,轴须展开到约 40 秒,
    // 落点只认 Delta/NTB,不认到达速率(喂数器根本不收墙钟)
    Feeder fd;
    qint64 last = 0;
    for (int i = 0; i < 400; ++i) {
        Feeder::Input in;
        in.is_ntb = true;
        in.good = true;
        in.timestamp = quint32(i) * 2'500'000u;  // 100ms = 2500000 tick
        in.delta_us = i == 0 ? 0 : 100'000;
        const auto pl = fd.place(in);
        if (i == 0) CHECK(pl.start_us == 0 && !pl.break_before, "feeder first at zero");
        last = pl.start_us;
    }
    CHECK(last == 399LL * 100'000, "fast playback not compressed");
    // 大间隔不因墙钟差断段:NTB 间隔 10 秒照常落点
    {
        Feeder::Input in; in.is_ntb = true; in.good = true;
        in.timestamp = 399u * 2'500'000u + 250'000'000u;  // +10s
        in.delta_us = 10'000'000;
        const auto pl = fd.place(in);
        CHECK(!pl.break_before && pl.start_us == last + 10'000'000,
              "10s gap placed by delta no break");
    }
    // 坏帧 Delta 自锚点起算,下一好帧不重复计
    {
        Feeder f2;
        auto ntb = [](quint32 ts, bool good, qint64 delta) {
            Feeder::Input in; in.is_ntb = true; in.good = good;
            in.timestamp = ts; in.delta_us = delta; return in;
        };
        CHECK(f2.place(ntb(0, true, 0)).start_us == 0, "anchor zero");
        CHECK(f2.place(ntb(25'000, false, 1'000)).start_us == 1'000,
              "bad frame from anchor");
        CHECK(f2.place(ntb(50'000, true, 2'000)).start_us == 2'000,
              "good after bad not double counted");
    }
    // 非 NTB 帧累加 Delta,零 Delta 不臆造间隔;段首断段回零
    {
        Feeder f3;
        Feeder::Input a; a.delta_us = 0;
        Feeder::Input b; b.delta_us = 5'000;
        Feeder::Input c; c.delta_us = 0;
        CHECK(f3.place(a).start_us == 0, "non-ntb first zero");
        CHECK(f3.place(b).start_us == 5'000, "non-ntb delta accumulates");
        CHECK(f3.place(c).start_us == 5'000, "zero delta no invented gap");
        Feeder::Input d; d.seg_start = true; d.delta_us = 9'000;
        const auto pl = f3.place(d);
        CHECK(pl.break_before && pl.start_us == 0, "seg start breaks to zero");
    }
    // 示波器落点与表格 Time 列同源同值:Time 列为 epoch_ms 毫秒显示,
    // 段锚点换算落点取毫秒须等于该帧 epoch_ms(含坏帧与新段首帧);
    // 亚毫秒间隔逐帧截断会漂移,故时间链微秒累加后取毫秒
    {
        Model m;
        const qint64 base_ms = 1'700'000'000'123LL;
        // 间隔 400us:逐帧截断毫秒会全丢,微秒累加第三帧进 1ms
        const qint64 starts[4] = {0, 400, 800, 1'200};
        for (int i = 0; i < 4; ++i) {
            Frame f = make_frame(i, starts[i], 100, Medium::Carrier,
                                 FrameType::Sof, false, i == 2);
            f.epoch_ms = (base_ms * 1000 + starts[i]) / 1000;
            m.append_frame(f);
            CHECK(m.epoch_us_at(starts[i]).value_or(0) / 1000 == f.epoch_ms,
                  "scope start equals Time column ms");
            CHECK(m.frame_start_epoch_ms(i).value_or(0) == f.epoch_ms,
                  "frame start epoch equals Time column");
        }
        CHECK(m.frame_start_epoch_ms(3).value_or(0) == base_ms + 1,
              "sub-ms deltas accumulate into Time ms");
        // 新段首帧:段基址接上一段末尾,换算仍等于新段首帧 Time 值
        m.segment_break();
        Frame nf = make_frame(4, 0, 100, Medium::Carrier);
        nf.epoch_ms = base_ms + 60'000;
        m.append_frame(nf);
        const auto sp = m.span_of(4);
        CHECK(sp && m.epoch_us_at(sp->global_start).value_or(0) / 1000 ==
                        nf.epoch_ms,
              "new segment first frame equals Time column");
        CHECK(m.frame_start_epoch_ms(4).value_or(0) == nf.epoch_ms,
              "new segment frame epoch");
    }
    // 持续滚动推进:不跳格、按流逝推进、目标跳远分步追赶、不倒退
    using channel_timeline::advance_view_begin;
    CHECK(advance_view_begin(0, 1'000'000, 33'000) == 200'000,
          "scroll catch-up step not jump");
    CHECK(advance_view_begin(900'000, 1'000'000, 33'000) == 933'000,
          "scroll advances by elapsed");
    CHECK(advance_view_begin(1'000'000, 900'000, 33'000) == 1'000'000,
          "scroll never backward");
    CHECK(advance_view_begin(0, 10'000, 33'000) == 10'000,
          "scroll lands on target");
    // NTB 倒退/超 60 秒跳变断段
    {
        Feeder f4;
        Feeder::Input a; a.is_ntb = true; a.good = true; a.timestamp = 1'000'000;
        f4.place(a);
        Feeder::Input b; b.is_ntb = true; b.good = true; b.timestamp = 500'000;
        const auto pl = f4.place(b);
        CHECK(pl.break_before && pl.start_us == 0, "ntb backward breaks");
    }
}


static bool wait_until(auto pred, int timeout_ms = 10000) {
    QElapsedTimer t; t.start();
    while (!pred() && t.elapsed() < timeout_ms)
        QApplication::processEvents(QEventLoop::AllEvents, 20);
    return pred();
}


// 实时串口无数据回归:信标/协调等只有帧控制头、无 frame_len 字段,
// 解析器不填帧长(duration=0),旧聚合占用为零且绘制只画占用列,
// 空闲网络以信标为主时整段空白。零占用帧须有刻度且不计占用。
static void test_live_zero_duration() {
    Model m;
    m.append_frame(make_frame(1, 0, 0, Medium::Carrier, FrameType::Beacon));
    m.append_frame(make_frame(2, 500'000, 0, Medium::Carrier, FrameType::Coord));
    m.append_frame(make_frame(3, 1'000'000, 0, Medium::Wireless, FrameType::Beacon));
    auto cols = m.aggregate(Medium::Carrier, 0, 1'000'000, 10);
    CHECK(cols[0].frame_count == 1 && cols[0].occupancy == 0.0 &&
              cols[0].dominant == FrameType::Beacon,
          "zero-duration beacon counted dominant no occupancy");
    CHECK(cols[5].frame_count == 1 &&
              cols[5].dominant == FrameType::Coord,
          "zero-duration coord dominant");
    CHECK(m.occupancy(Medium::Carrier, 1'000'000) == 0.0,
          "zero-duration frames not occupancy");
    // 实时等价喂数:墙钟锚点为当前时刻,信标逐帧到达,跟随视图内
    // 刻度像素可见(信标紫),不是空白
    ChannelTimeline tl;
    tl.set_force_painter(true);
    tl.resize(1000, 180);
    tl.show();
    QApplication::processEvents();
    const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
    for (int i = 0; i < 20; ++i) {
        Frame f = make_frame(i + 1, qint64(i) * 500'000, 0,
                             Medium::Carrier, FrameType::Beacon);
        f.epoch_ms = now_ms + i * 500;
        tl.append_frame(f);
    }
    CHECK(tl.live_follow(), "live follow on append");
    tl.grab();
    CHECK(wait_until([&] { return tl.aggregate_ready(); }),
          "live beacon aggregate ready");
    const QImage img = tl.grab().toImage();
    int purple = 0;
    for (int y = 0; y < img.height(); ++y)
        for (int x = 0; x < img.width(); ++x) {
            const QColor c = img.pixelColor(x, y);
            if (std::abs(c.red() - 0x8B) < 12 &&
                std::abs(c.green() - 0x5C) < 12 &&
                std::abs(c.blue() - 0xF6) < 12)
                ++purple;
        }
    CHECK(purple > 0, "live beacon ticks visible pixels");
}

static void test_async_worker() {
    // 聚合/统计移工作线程:主线程只画缓存列,结果异步就绪
    ChannelTimeline tl;
    tl.set_force_painter(true);
    tl.resize(1000, 180);
    tl.show();
    QApplication::processEvents();
    for (int i = 0; i < 200000; ++i)
        tl.append_frame(make_frame(i, qint64(i) * 100, 50, Medium::Carrier));
    tl.set_view(0, 20'000'000);  // 全窗 20s,20 万帧
    tl.grab();                   // 触发聚合请求(不在绘制里同步算)
    CHECK(wait_until([&] { return tl.aggregate_ready(); }),
          "async aggregate ready");
    CHECK(tl.aggregate_begin_us() == 0, "async aggregate begin");
    // 快速改总窗:过期结果丢弃,最终缓存与新总窗一致
    tl.set_view(0, 10'000'000);
    tl.grab();
    tl.set_view(0, 5'000'000);
    tl.grab();
    CHECK(wait_until([&] { return tl.aggregate_ready(); }),
          "stale aggregate discarded final ready");
    // 清空在飞安全:大聚合在飞时清空再灌小帧,结果不串代
    tl.set_view(0, 20'000'000);
    tl.grab();
    tl.clear();
    for (int i = 0; i < 10; ++i)
        tl.append_frame(make_frame(i, i * 1000, 500, Medium::Carrier));
    tl.set_view(0, 10'000);
    tl.grab();
    CHECK(wait_until([&] { return tl.aggregate_ready(); }),
          "clear during flight then ready");
    CHECK(tl.model().size() == 10, "clear during flight size");
    // 持续滚动主线程不被聚合堵:滚动推进只画缓存,聚合在飞不阻塞事件
    const quint64 done_before = tl.aggregate_completed();
    tl.append_frame(make_frame(10, 10'000, 500, Medium::Carrier));
    tl.grab();
    CHECK(wait_until([&] { return tl.aggregate_completed() > done_before; },
                     5000),
          "worker completes while scrolling");
}

// Delta 口径:上一帧接收同步时刻至本帧接收同步时刻,坏帧同样更新锚点
static void test_delta_sync_anchor() {
    DisplayTimeAnchor a;
    auto feed = [&](quint32 ntb, bool bad, bool seg) {
        ParseResult r; r.accept = !bad;
        r.meta.timestamp = ntb; r.meta.seg_start = seg;
        r.meta.epoch_ms = seg ? 1700000000000LL : 0;
        if (bad) { r.mpdu.fch_crc_checked = true; r.mpdu.fch_crc_ok = false; }
        DisplayContext ctx; ctx.now_ms = 1700000000000LL;
        a.apply(r, ctx);
        return r;
    };
    CHECK(feed(1000000, false, true).display_delta_us == 0, "seg head delta zero");
    // +25ms 同步差
    CHECK(feed(1625000, false, false).display_delta_us == 25000, "delta sync diff");
    // 坏帧:+10ms,Delta 仍为相邻同步差且更新锚点
    auto bad = feed(1875000, true, false);
    CHECK(bad.display_delta_us == 10000, "bad frame delta sync diff");
    // 坏帧后好帧:+5ms,不得跨坏帧变成 15ms
    auto nxt = feed(2000000, false, false);
    CHECK(nxt.display_delta_us == 5000, "after bad delta not spanning");
    // Time 列与 Delta 累加同源:段首 +25+10+5=40ms
    CHECK(nxt.meta.epoch_ms == 1700000000040LL, "time col equals delta sum");
    // 新段首 Delta 归零
    CHECK(feed(5000000, false, true).display_delta_us == 0, "new seg head delta zero");
}

// 示波器鼠标光标:常态手指,拖平移抓手/框选十字/测量线横向调整优先
static void test_scope_cursor() {
    ChannelTimeline tl;
    tl.set_force_painter(true);
    tl.resize(1000, 180);
    tl.show();
    QApplication::processEvents();
    QWidget* canvas = tl.findChild<QWidget*>(
        QStringLiteral("channelTimelineCanvas"));
    CHECK(canvas != nullptr, "scope canvas found");
    if (!canvas) return;
    auto shape = [&] { return canvas->cursor().shape(); };
    auto send = [&](QEvent::Type type, int x, Qt::MouseButtons buttons,
                    Qt::KeyboardModifiers mods = Qt::NoModifier) {
        QMouseEvent ev(type, QPointF(x, canvas->height() / 2),
                       type == QEvent::MouseMove ? Qt::NoButton
                                                 : Qt::LeftButton,
                       buttons, mods);
        QApplication::sendEvent(canvas, &ev);
    };
    const int cx = canvas->width() / 2;
    CHECK(shape() == Qt::PointingHandCursor, "scope cursor pointing hand");
    send(QEvent::MouseButtonPress, cx, Qt::LeftButton);
    send(QEvent::MouseMove, cx + 30, Qt::LeftButton);
    CHECK(shape() == Qt::ClosedHandCursor, "scope drag pan closed hand");
    send(QEvent::MouseButtonRelease, cx + 30, Qt::NoButton);
    CHECK(shape() == Qt::PointingHandCursor, "scope release back pointing");
    send(QEvent::MouseButtonPress, cx, Qt::LeftButton, Qt::ShiftModifier);
    CHECK(shape() == Qt::CrossCursor, "scope box select cross");
    send(QEvent::MouseButtonRelease, cx + 40, Qt::NoButton,
         Qt::ShiftModifier);
    CHECK(shape() == Qt::PointingHandCursor, "scope box release pointing");
    // 测量线 A 在总窗五分之一处:悬停/拖动横向调整,离开回手指
    tl.set_view(0, 10'000'000);
    tl.set_cursors(2'000'000, 8'000'000);
    const int plot_w = canvas->width() - 44 - 8;
    const int ax = 44 + plot_w / 5;
    send(QEvent::MouseMove, ax, Qt::NoButton);
    CHECK(shape() == Qt::SizeHorCursor, "scope hover measure size hor");
    send(QEvent::MouseMove, cx, Qt::NoButton);
    CHECK(shape() == Qt::PointingHandCursor, "scope hover away pointing");
    send(QEvent::MouseButtonPress, ax, Qt::LeftButton);
    CHECK(shape() == Qt::SizeHorCursor, "scope press measure size hor");
    send(QEvent::MouseMove, ax + 30, Qt::LeftButton);
    CHECK(shape() == Qt::SizeHorCursor, "scope drag measure size hor");
    send(QEvent::MouseButtonRelease, cx, Qt::NoButton);
    CHECK(shape() == Qt::PointingHandCursor, "scope measure release pointing");
}

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    test_frame_len();
    test_occupancy_ack_overlap();
    test_segment_break();
    test_aggregate();
    test_hit_test();
    test_tick_step();
    test_pipeline_machine();
    test_widgets();
    test_timebase_steps();
    test_measure_snap_column_epoch();
    test_scope_widget();
    test_stat_tiles();
    test_feeder_relative_time();
    test_perf_million();
    test_live_zero_duration();
    test_async_worker();
    test_delta_sync_anchor();
    test_scope_cursor();
    std::printf("pipeline_timeline_probe: %s (%d checks, %d failures)\n",
                g_failures == 0 ? "OK" : "FAIL", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
