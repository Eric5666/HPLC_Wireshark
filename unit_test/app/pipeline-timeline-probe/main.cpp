/// @file main.cpp
/// @brief 流水线状态机 + 信道时间轴数据层/控件探针
/// @details 覆盖:帧长单位换算(载波 10us/无线 100us,12-bit 上限 4095)、
///          标记型确认(is_ack:无线/无时序 ACK)不计数、载波有时序确认按实心帧计入、重叠区间并集占用率、断段不连、像素聚合、
///          点击定位、时基档位(最细 10us/格,放大细化/缩小粗化逐档对称,
///          长时历史粗化上限动态放宽首帧入窗)/标签精度/双光标测量/吸附/框选落档/
///          像素列回退/墙钟锚点、流水状态机、控件信号/回看跟随、
///          100 万帧聚合耗时、
///          捕获状态格式化(帧率 K/M、完整度、未知占位)。
#include "channeltimeline.h"
#include "frame_palette.h"
#include "i18n.h"
#include "pipelinewidget.h"
#include "stattiles.h"
#include "iprotocolparser.h"

#include <QTimer>
#include <QEventLoop>
#include <QApplication>
#include <QMenu>
#include <QKeyEvent>
#include <limits>
#include <QPointer>
#include <QDateTime>
#include <QElapsedTimer>
#include <QKeyEvent>
#include <QLabel>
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
    // 载波:[0,100) 与 [50,150) 重叠,并集 150;[0,1000) 构造为标记型确认(is_ack)不计占用
    // (载波有物理层时序的确认不带标记标志,按实心帧计入,见下方载波确认用例)
    m.append_frame(make_frame(0, 0, 100, Medium::Carrier));
    m.append_frame(make_frame(1, 50, 100, Medium::Carrier));
    m.append_frame(make_frame(2, 0, 1000, Medium::Carrier, FrameType::Ack, true));
    // 无线:[0,200)
    m.append_frame(make_frame(3, 0, 200, Medium::Wireless));
    CHECK_NEAR(m.occupancy(Medium::Carrier, 1000, 1000), 0.15, 1e-9,
               "union occupancy carrier marker ack excluded");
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
    {
        // 列占用率按并集:同列两帧 [0,50) 完全重叠 → 占用 0.5(不是 1.0),overlap 仍为总长倍数 1.0
        Model mu;
        mu.append_frame(make_frame(0, 0, 50, Medium::Carrier));
        mu.append_frame(make_frame(1, 0, 50, Medium::Carrier));
        const auto cu = mu.aggregate(Medium::Carrier, 0, 100, 1);
        CHECK(cu.size() == 1 && std::abs(cu[0].occupancy - 0.5) < 1e-9 &&
                  std::abs(cu[0].overlap - 1.0) < 1e-9,
              "column occupancy is union (same as header occupancy)");
        // 按断段分组:段0 [0,100);断段后段1 首帧前导 50 早于断段界,全局 [50,150);
        // 不同断段不合并,列占用 = 头部 occupancy() = 200/300
        Model ms;
        ms.append_frame(make_frame(0, 0, 100, Medium::Carrier));
        ms.segment_break();
        Frame lf = make_frame(1, 0, 100, Medium::Carrier);
        lf.lead_us = 50;
        ms.append_frame(lf);
        const auto cs = ms.aggregate(Medium::Carrier, 0, 300, 1);
        const double hdr = ms.occupancy(Medium::Carrier, 300, 300);
        CHECK(cs.size() == 1 && std::abs(hdr - 200.0 / 300.0) < 1e-9 &&
                  std::abs(cs[0].occupancy - hdr) < 1e-9,
              "column occupancy grouped by segment like header occupancy");
    }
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
    // 标记型确认仅在无其他命中时返回:落在他帧预留尾内也不抢命中
    Model r;
    Frame sof = make_frame(0, 1000, 2000, Medium::Carrier);
    sof.lead_us = 0;
    sof.air_us = 500;   // 实心 [1000,1500),预留尾 [1500,3000)
    r.append_frame(sof);
    r.append_frame(make_frame(1, 2000, 100, Medium::Carrier, FrameType::Ack, true));
    CHECK(r.hit_test(Medium::Carrier, 2050).value_or(-1) == 0,
          "hit: marker ack only when nothing else hits (reserve tail wins)");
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
    CHECK(steps.front() == 10, "finest timebase 10us per div");
    CHECK(steps.back() == 5'000'000'000'000LL,
          "absolute coarsest step 5000000s per div");
    CHECK(steps.size() == 36, "timebase step count");
    CHECK(channel_timeline::kMinTimebaseUs == 10, "min timebase 10us");
    CHECK(channel_timeline::kMaxTimebaseUs == 5'000'000'000LL,
          "nominal max timebase 5000s");
    CHECK(kDivisions == 10, "ten divisions");
    bool seq = true;
    for (std::size_t i = 1; i < steps.size(); ++i) {
        const double ratio = double(steps[i]) / double(steps[i - 1]);
        if (ratio < 1.99 || ratio > 2.51) seq = false;  // 1/2/5 步进
    }
    CHECK(seq, "timebase 1-2-5 sequence");
    CHECK(timebase_index_for_div(1) == 0, "below finest clamps to 10us");
    CHECK(timebase_index_for_div(10) == 0, "10us exact");
    CHECK(timebase_index_for_div(11) == 1, "above 10us next step 20us");
    CHECK(timebase_index_for_div(500) == 5, "500us step");
    CHECK(timebase_index_for_div(501) == 6, "above 500us next step 1ms");
    CHECK(timebase_index_for_div(1'000) == 6, "1ms exact");
    CHECK(steps[std::size_t(timebase_index_for_div(9'999'000'000LL))] ==
              10'000'000'000LL,
          "above 5000s next step 10000s for long history");
    CHECK(timebase_index_for_div(9'999'000'000'000LL) ==
              int(steps.size()) - 1,
          "above absolute coarsest clamps");
    // 微秒框选落档:框宽 100us -> 10us/格(总窗 100us);101us -> 20us/格
    CHECK(steps[std::size_t(timebase_index_for_span(100))] == 10,
          "box 100us lands 10us/div");
    CHECK(steps[std::size_t(timebase_index_for_span(101))] == 20,
          "box 101us lands 20us/div");
    // 粗化上限:短历史常规 5000s/格;全程 95000s 动态放宽到 10000s/格
    CHECK(steps[std::size_t(
              timebase_max_index_for_history(0, 194'000))] ==
              5'000'000'000LL,
          "short history zoom-out cap 5000s/div");
    CHECK(steps[std::size_t(timebase_max_index_for_history(
              0, 95'000'000'000LL))] == 10'000'000'000LL,
          "long history zoom-out cap widened 10000s/div");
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
    // 吸附:靠近帧边吸附,远离不吸附,标记型确认(is_ack)边不吸附(载波有时序确认边照常吸附)
    CHECK(m.snap_time(205, 20) == 200, "snap to frame start");
    CHECK(m.snap_time(96, 20) == 100, "snap to frame end");
    CHECK(m.snap_time(160, 20) == 160, "no snap far from edges");
    CHECK(m.snap_time(148, 5) == 148, "marker ack edge not snapped");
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
    // 时基钳制:连放大逐档细化到最细 10us/格不再细;设更细值也钳住;
    // 短历史连缩小逐档粗化到常规最粗 5000s/格钳住
    tl.set_view(0, 1'000'000);
    for (int i = 0; i < 40; ++i) tl.step_timebase(1);
    CHECK(tl.timebase_div_us() == 10, "zoom in clamps 10us/div");
    CHECK(tl.view_span_us() == 100, "finest span 100us");
    tl.set_timebase_div_us(1);
    CHECK(tl.timebase_div_us() == 10, "set below finest clamps");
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
    s.has_frame = true; s.mcs = 5; s.option = 1;
    s.rf_channel = 12; s.fps = 15200.0; s.captured = 998; s.dropped = 2;
    // 标题栏后缀 + 托盘悬浮明细(主界面无方块条,只此两处展示)
    CHECK(format_title_suffix(s)
              == QStringLiteral("CH 12 · MCS 5 · Opt 1 · 15.2K fps · 99.8%"),
          "title suffix rf");
    Sample plc; plc.has_frame = true;
    plc.band = 3; plc.fps = 1200.0;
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
    // 物理参数锁存:异媒介帧不清值,新有效值才覆盖,清空重置写新值
    Sample lat;
    latch_physical(lat, false, MpduFrameType::Beacon, 3, -1, -1);
    CHECK(lat.band == 3 && lat.mcs == -1, "latch plc band");
    latch_physical(lat, true, MpduFrameType::Beacon, 12, 5, 1);
    CHECK(lat.band == 3 && lat.rf_channel == 12 && lat.mcs == 5
              && lat.option == 1, "latch rf keeps band");
    latch_physical(lat, false, MpduFrameType::Beacon, 3, -1, -1);
    CHECK(lat.mcs == 5 && lat.option == 1 && lat.rf_channel == 12,
          "latch plc keeps rf params");
    latch_physical(lat, true, MpduFrameType::Ack, -1, 0, 0);
    CHECK(lat.rf_channel == 12 && lat.mcs == 5, "latch placeholder no clear");
    // 无线 ACK/COORD 无 MCS 字段,mpdu.mcs 默认 0 不得覆盖信标锁存的 5;
    // Option 采集头占位 0 不得覆盖已锁存值
    CHECK(lat.option == 1, "latch ack option zero no overwrite");
    latch_physical(lat, true, MpduFrameType::Coord, 12, 0, 0);
    CHECK(lat.mcs == 5 && lat.option == 1, "latch coord mcs zero keeps 5");
    latch_physical(lat, true, MpduFrameType::Sof, 12, 0, 1);
    CHECK(lat.mcs == 0, "latch sof mcs zero is valid value");
    latch_physical(lat, true, MpduFrameType::Beacon, 12, 5, 1);
    CHECK(lat.mcs == 5, "latch beacon mcs latest valid");
    // 只收到无线帧但参数全未知:标题不反标载波媒介
    Sample bare; bare.has_frame = true; bare.fps = 100.0;
    bare.captured = 10;
    CHECK(format_title_suffix(bare)
              == QStringLiteral("100 fps · 100.0%"),
          "title no params no medium label");
    lat.fps = 1200.0; lat.captured = 100;
    CHECK(format_title_suffix(lat).startsWith(
              QStringLiteral("PLC Band 3 · CH 12 · MCS 5 · Opt 1")),
          "title latched both media");
    latch_physical(lat, true, MpduFrameType::Sof, 9, 7, 2);  // 换硬件:新参数覆盖
    CHECK(lat.rf_channel == 9 && lat.mcs == 7 && lat.option == 2
              && lat.band == 3, "latch new params overwrite");
    lat = Sample{};  // 清空重置
    CHECK(!lat.has_frame && lat.band == -1 && lat.mcs == -1,
          "clear resets latch");
    latch_physical(lat, false, MpduFrameType::Beacon, 5, -1, -1);
    CHECK(lat.band == 5 && lat.mcs == -1, "latch writes new after clear");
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
    // 刻度像素可见(信标蓝,与表格行同色),不是空白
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
    const QColor beacon = frame_palette::frame_type(MpduFrameType::Beacon);
    int beacon_px = 0;
    for (int y = 0; y < img.height(); ++y)
        for (int x = 0; x < img.width(); ++x) {
            const QColor c = img.pixelColor(x, y);
            if (std::abs(c.red() - beacon.red()) < 12 &&
                std::abs(c.green() - beacon.green()) < 12 &&
                std::abs(c.blue() - beacon.blue()) < 12)
                ++beacon_px;
        }
    CHECK(beacon_px > 0, "live beacon ticks visible pixels");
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

// 时基细化/粗化:放大逐档细化到 10us/格、缩小逐档粗化回秒级两方向
// 对称不跳档;标签精度随档位(微秒/毫秒/秒);10us 档落点/聚合/命中/
// 悬浮/吸附/测量/平移不因毫秒截断失效;长时历史缩小到顶首帧入窗
static void test_timebase_fine_coarse() {
    using namespace channel_timeline;
    // 时基/总窗读数各量级
    CHECK(format_timebase_span(10) == QStringLiteral("10us"), "span 10us");
    CHECK(format_timebase_span(500) == QStringLiteral("500us"), "span 500us");
    CHECK(format_timebase_span(100) == QStringLiteral("100us"),
          "span finest total 100us");
    CHECK(format_timebase_span(1'000) == QStringLiteral("1ms"), "span 1ms");
    CHECK(format_timebase_span(500'000) == QStringLiteral("500ms"),
          "span 500ms");
    CHECK(format_timebase_span(1'000'000) == QStringLiteral("1s"), "span 1s");
    CHECK(format_timebase_span(5'000'000'000LL) == QStringLiteral("5000s"),
          "span 5000s");
    // 测量时间差精度到微秒
    CHECK(format_measure_dt(37) == QStringLiteral("37us"), "dt 37us");
    CHECK(format_measure_dt(1'500) == QStringLiteral("1.500ms"),
          "dt ms three decimals");
    CHECK(format_measure_dt(123'456) == QStringLiteral("123.456ms"),
          "dt ms us digit");
    CHECK(format_measure_dt(1'500'000) == QStringLiteral("1.500000s"),
          "dt s six decimals");
    CHECK(format_measure_dt(-250) == QStringLiteral("-250us"), "dt negative");
    // 相对轴标签随档位:微秒档到微秒、毫秒档、秒档
    Model rel;
    CHECK(format_axis_time(rel, 30, 10) == QStringLiteral("30us"),
          "axis rel us");
    CHECK(format_axis_time(rel, 1'230, 100) == QStringLiteral("1.230ms"),
          "axis rel us div ms value");
    CHECK(format_axis_time(rel, 1'234'567, 500) ==
              QStringLiteral("1.234567s"),
          "axis rel us div s value");
    CHECK(format_axis_time(rel, 123'400, 1'000) == QStringLiteral("123.4ms"),
          "axis rel ms div");
    CHECK(format_axis_time(rel, 12'300'000, 1'000'000) ==
              QStringLiteral("12.3s"),
          "axis rel s div");
    CHECK(format_axis_time(rel, 50'000'000'000LL, 5'000'000'000LL) ==
              QStringLiteral("50000s"),
          "axis rel coarse div");
    // 绝对轴标签随档位收放:微秒档六位小数、毫秒档三位、秒档无小数
    Model abs;
    Frame af = make_frame(0, 0, 100, Medium::Carrier);
    af.epoch_ms = 1'700'000'000'123LL;
    abs.append_frame(af);
    const QString us_label = format_axis_time(abs, 456, 10);
    CHECK(us_label.size() == 15 &&
              us_label.endsWith(QStringLiteral(".123456")),
          "axis abs us div microsecond digits");
    const QString ms_label = format_axis_time(abs, 456, 1'000);
    CHECK(ms_label.size() == 12 &&
              ms_label.endsWith(QStringLiteral(".123")),
          "axis abs ms div millisecond digits");
    const QString s_label = format_axis_time(abs, 456, 1'000'000);
    CHECK(s_label.size() == 8 && ms_label.startsWith(s_label),
          "axis abs s div second digits");
    // 标签密度:微秒档长标签窄格隔格标注不重叠
    CHECK(axis_label_every(130.0, 113) == 1, "label every wide div");
    CHECK(axis_label_every(85.0, 113) == 2, "label every us label skips");
    CHECK(axis_label_every(30.0, 113) == 5, "label every narrow div");
    CHECK(axis_label_every(20.0, 113) == 10, "label every narrowest div");

    // 10us 档模型层:聚合分列/命中/吸附/测量按微秒落点
    Model m;
    m.append_frame(make_frame(0, 0, 30, Medium::Carrier));
    m.append_frame(make_frame(1, 40, 20, Medium::Carrier));
    m.append_frame(make_frame(2, 70, 20, Medium::Wireless));
    const auto cols = m.aggregate(Medium::Carrier, 0, 100, 100);
    CHECK(cols.size() == 100 && cols[15].occupancy == 1.0,
          "10us div aggregate occupied column");
    CHECK(cols[35].occupancy == 0.0 && cols[35].frame_count == 0,
          "10us div aggregate gap column");
    CHECK(cols[40].frame_count == 1 && cols[40].first_index == 1,
          "10us div aggregate frame start column");
    CHECK(m.hit_test(Medium::Carrier, 45).value_or(-1) == 1,
          "10us div hit test");
    CHECK(!m.hit_test(Medium::Carrier, 35).has_value(), "10us div hit gap");
    CHECK(m.snap_time(39, 1) == 40, "10us div snap to start edge");
    CHECK(m.snap_time(31, 1) == 30, "10us div snap to end edge");
    const auto meas = m.measure(0, 60);
    CHECK(meas.dt_us == 60 && meas.frame_count == 2,
          "10us div measure dt and frames");
    CHECK_NEAR(meas.carrier_occupancy, 50.0 / 60.0, 1e-9,
               "10us div measure occupancy");

    // 控件逐档放大细化 1s -> 10us,再逐档缩小粗化回 1s,对称不跳档
    ChannelTimeline tl;
    tl.set_force_painter(true);
    tl.resize(1000, 180);
    tl.show();
    QApplication::processEvents();
    tl.append_frame(make_frame(0, 0, 30, Medium::Carrier));
    tl.append_frame(make_frame(1, 40, 20, Medium::Carrier));
    tl.append_frame(make_frame(2, 70, 20, Medium::Wireless));
    tl.append_frame(make_frame(3, 10'000, 30, Medium::Carrier));
    const qint64 finer[] = {500'000, 200'000, 100'000, 50'000, 20'000,
                            10'000, 5'000, 2'000, 1'000, 500, 200, 100,
                            50, 20, 10};
    tl.set_timebase_div_us(1'000'000);
    for (qint64 expect : finer) {
        tl.step_timebase(1);
        CHECK(tl.timebase_div_us() == expect, "zoom in step by step finer");
    }
    tl.step_timebase(1);
    CHECK(tl.timebase_div_us() == 10, "zoom in stops at 10us/div");
    for (int i = int(sizeof(finer) / sizeof(finer[0])) - 2; i >= 0; --i) {
        tl.step_timebase(-1);
        CHECK(tl.timebase_div_us() == finer[i],
              "zoom out step by step coarser");
    }
    tl.step_timebase(-1);
    CHECK(tl.timebase_div_us() == 1'000'000, "zoom out back to 1s/div");

    QWidget* canvas = tl.findChild<QWidget*>(
        QStringLiteral("channelTimelineCanvas"));
    CHECK(canvas != nullptr, "fine canvas found");
    if (!canvas) return;
    const int plot_w = canvas->width() - 44 - 8;
    const int y = 18 + (canvas->height() - 24) / 4;
    auto send_mouse = [&](QEvent::Type type, int x) {
        const bool press = type == QEvent::MouseButtonPress;
        const bool release = type == QEvent::MouseButtonRelease;
        QMouseEvent ev(type, QPointF(x, y), QPointF(x, y),
                       (press || release) ? Qt::LeftButton : Qt::NoButton,
                       release ? Qt::NoButton : Qt::LeftButton,
                       Qt::NoModifier);
        QApplication::sendEvent(canvas, &ev);
    };
    auto send_wheel = [&](int delta) {
        QWheelEvent ev(QPointF(canvas->width() / 2, y),
                       QPointF(canvas->width() / 2, y), QPoint(0, 0),
                       QPoint(0, delta), Qt::NoButton, Qt::NoModifier,
                       Qt::NoScrollPhase, false);
        QApplication::sendEvent(canvas, &ev);
    };
    // 滚轮放大到下限停:10us/格再放大不动,缩小一档 20us,再放大回 10us
    tl.set_view(0, 100);
    CHECK(tl.timebase_div_us() == 10 && tl.view_span_us() == 100 &&
              tl.view_begin_us() == 0,
          "set view finest span");
    send_wheel(120);
    CHECK(tl.timebase_div_us() == 10, "wheel zoom in stops at 10us/div");
    send_wheel(-120);
    CHECK(tl.timebase_div_us() == 20, "wheel zoom out one step 20us/div");
    send_wheel(120);
    CHECK(tl.timebase_div_us() == 10, "wheel zoom in back to 10us/div");
    tl.set_view(0, 100);
    tl.grab();
    CHECK(wait_until([&] { return tl.aggregate_ready(); }),
          "10us div aggregate ready");
    auto* header = tl.findChild<QLabel*>(
        QStringLiteral("channelTimelineHeader"));
    CHECK(header && wait_until([&] {
              return header->text().contains(QStringLiteral("10us"));
          }),
          "header shows 10us/div");
    // 10us 档点击命中与悬浮停留
    qint64 clicked = -1, hovered = -1;
    QObject::connect(&tl, &ChannelTimeline::frame_clicked,
                     [&clicked](qint64 i) { clicked = i; });
    QObject::connect(&tl, &ChannelTimeline::frame_hovered,
                     [&hovered](qint64 i) { hovered = i; });
    const int x45 = 44 + int(plot_w * 0.45);
    send_mouse(QEvent::MouseButtonPress, x45);
    send_mouse(QEvent::MouseButtonRelease, x45);
    CHECK(clicked == 1, "10us div click hits frame");
    send_mouse(QEvent::MouseMove, x45);
    CHECK(wait_until([&] { return hovered == 1; }, 3000),
          "10us div hover hits frame");
    // 10us 档测量光标拖动吸附:拖到 39us 处吸附帧边 40us
    tl.set_cursors(40, 90);
    const int xa = 44 + int(plot_w * 0.40);
    const int x39 = 44 + int(plot_w * 0.395);
    send_mouse(QEvent::MouseButtonPress, xa);
    send_mouse(QEvent::MouseMove, x39);
    send_mouse(QEvent::MouseButtonRelease, x39);
    CHECK(tl.cursor_a_us() == 40, "10us div cursor snaps to frame edge");
    tl.set_cursors(40, 77);
    CHECK(tl.cursor_b_us() - tl.cursor_a_us() == 37, "10us div cursor dt");
    // 10us 档拖动平移:逐像素分数累积,10px 约 1us 不被截断吞掉
    tl.clear_cursors();
    tl.set_view(5'000, 100);
    CHECK(tl.view_begin_us() == 5'000, "pan start begin");
    send_mouse(QEvent::MouseButtonPress, 600);
    for (int x = 601; x <= 610; ++x) send_mouse(QEvent::MouseMove, x);
    send_mouse(QEvent::MouseButtonRelease, 610);
    CHECK(tl.view_begin_us() == 4'999, "10us div fractional pan accumulates");

    // 长时历史(95000s,超常规总窗 50000s):缩小到顶动态放宽,
    // 首帧入窗;适配全部同档首帧入窗;再缩小停住
    ChannelTimeline big;
    big.set_force_painter(true);
    big.resize(1000, 180);
    big.show();
    QApplication::processEvents();
    big.append_frame(make_frame(0, 0, 1'000, Medium::Carrier));
    big.append_frame(
        make_frame(1, 95'000'000'000LL, 1'000, Medium::Carrier));
    big.set_view(94'000'000'000LL, 10'000'000);  // 尾部 1s/格
    for (int i = 0; i < 40; ++i) big.step_timebase(-1);
    CHECK(big.timebase_div_us() == 10'000'000'000LL,
          "long history zoom out cap widened");
    CHECK(big.view_begin_us() <= 0 && big.view_end_us() > 0,
          "zoom out max first frame in window");
    big.step_timebase(-1);
    CHECK(big.timebase_div_us() == 10'000'000'000LL,
          "zoom out stops at widened cap");
    big.fit_all();
    CHECK(big.timebase_div_us() == 10'000'000'000LL &&
              big.view_begin_us() == 0 &&
              big.view_end_us() >= big.model().latest_end_us(),
          "fit all long history first frame in window");

    // 波形高度编码:高按总帧长字节比例,满刻度 520*4+16=2096 字节;
    // 宽按帧长占用耗时(上文落点已验);聚合列高按列内最大帧长,
    // 无帧长刻度帧高按其总长
    CHECK(kFullScaleFrameBytes == 520 * 4 + 16 &&
              kFullScaleFrameBytes == 2096,
          "height full scale 2096 bytes");
    CHECK_NEAR(frame_height_frac(0), 0.0, 1e-12, "height frac zero");
    CHECK_NEAR(frame_height_frac(524), 0.25, 1e-12, "height frac quarter");
    CHECK_NEAR(frame_height_frac(1048), 0.5, 1e-12, "height frac half");
    CHECK_NEAR(frame_height_frac(2096), 1.0, 1e-12, "height frac full");
    CHECK_NEAR(frame_height_frac(3000), 1.0, 1e-12,
               "height frac over full clamped");
    {
        Model hm;
        Frame a = make_frame(0, 0, 100, Medium::Carrier);
        a.total_len_bytes = 524;
        Frame b = make_frame(1, 50, 100, Medium::Carrier);
        b.total_len_bytes = 2096;  // 与 a 在 50..100 列重叠
        Frame tick = make_frame(2, 300, 0, Medium::Carrier,
                                FrameType::Beacon);
        tick.total_len_bytes = 1048;  // 无帧长刻度帧
        Frame ack = make_frame(3, 400, 50, Medium::Carrier,
                               FrameType::Ack, true);
        ack.total_len_bytes = 2096;  // 标记型确认(is_ack)只置标记不抬列高;载波有时序确认实心参与列高
        hm.append_frame(a);
        hm.append_frame(b);
        hm.append_frame(tick);
        hm.append_frame(ack);
        const auto hcols = hm.aggregate(Medium::Carrier, 0, 500, 50);
        CHECK(hcols[2].max_total_len_bytes == 524,
              "column height quarter frame only");
        CHECK(hcols[7].max_total_len_bytes == 2096,
              "column height max of overlapping frames");
        CHECK(hcols[30].max_total_len_bytes == 1048 &&
                  hcols[30].occupancy == 0.0,
              "tick frame height by its total length");
        CHECK(hcols[40].max_total_len_bytes == 0 && hcols[40].has_ack,
              "marker ack does not raise column height");
    }
    // 控件像素高比例:满刻度帧高约四分之一帧的四倍
    {
        ChannelTimeline ht;
        ht.set_force_painter(true);
        ht.resize(1000, 220);
        ht.show();
        QApplication::processEvents();
        Frame full = make_frame(0, 0, 20, Medium::Carrier);
        full.total_len_bytes = 2096;
        Frame quarter = make_frame(1, 40, 20, Medium::Carrier);
        quarter.total_len_bytes = 524;
        ht.append_frame(full);
        ht.append_frame(quarter);
        ht.append_frame(make_frame(2, 10'000, 30, Medium::Carrier));
        ht.set_view(0, 100);
        ht.grab();
        CHECK(wait_until([&] { return ht.aggregate_ready(); }),
              "height widget aggregate ready");
        const QImage img = ht.grab().toImage();
        QWidget* hcanvas = ht.findChild<QWidget*>(
            QStringLiteral("channelTimelineCanvas"));
        const int hpw = hcanvas->width() - 44 - 8;
        const QColor sof = frame_palette::frame_type(MpduFrameType::Sof);
        auto blue_height = [&](int x) {  // SOF 色像素高(与表格行同色)
            int n = 0;
            for (int y = 0; y < img.height(); ++y) {
                const QColor c = img.pixelColor(x, y);
                if (std::abs(c.red() - sof.red()) < 12 &&
                    std::abs(c.green() - sof.green()) < 12 &&
                    std::abs(c.blue() - sof.blue()) < 12)
                    ++n;
            }
            return n;
        };
        const int full_h = blue_height(44 + int(hpw * 0.10));
        const int quarter_h = blue_height(44 + int(hpw * 0.50));
        CHECK(full_h > quarter_h * 3 && quarter_h > 4,
              "widget rect height proportional to total length");
    }
}


/// 载波物理层时序(phy_timing.h)落入模型:矩形起点 = 落点 − 前导,实心段计占用,
/// 预留尾只浅画不计占用;前导让出不破坏单调落盘与窗查询
static void test_phy_lead_air_reserve() {
    Model m;
    // SOF:落点 1000,前导 500,实心 800(前导+FC+载荷),总宽 2000(含预留尾 1200)
    Frame sof = make_frame(0, 1000, 2000, Medium::Carrier);
    sof.lead_us = 500;
    sof.air_us = 800;
    m.append_frame(sof);
    // 无线帧落点 1100 早于下一载波帧的矩形起点:仍单调落盘(排序键=落点)
    m.append_frame(make_frame(1, 1100, 300, Medium::Wireless));
    // SACK(载波,有时序):落点 1600,前导 500 → 矩形 [1100,1700) 全实心
    Frame ack = make_frame(2, 1600, 600, Medium::Carrier, FrameType::Ack);
    ack.lead_us = 500;
    ack.air_us = 600;
    m.append_frame(ack);
    const auto sp = m.span_of(0);
    CHECK(sp && sp->global_start == 500 && sp->global_end == 2500,
          "phy: rect starts at anchor - lead, ends after reserve");
    const Frame* f = m.find_frame(0);
    CHECK(f && f->start_us == 1000 && f->lead_us == 500 && f->air_us == 800 &&
              f->duration_us == 2000,
          "phy: record round-trips anchor/lead/air");
    // 占用只计实心:SOF [500,1300) ∪ SACK [1100,1700) = [500,1700) = 1200
    CHECK_NEAR(m.occupancy(Medium::Carrier, 2500, 2500), 1200.0 / 2500.0, 1e-9,
               "phy: occupancy counts solid only");
    // 聚合 [0,2500) 25 列 × 100us:列 5 实心,列 20 只有预留尾
    auto cols = m.aggregate(Medium::Carrier, 0, 2500, 25);
    CHECK(cols.size() == 25 && cols[5].occupancy > 0.99 && cols[5].frame_count == 1,
          "phy: solid column at rect start");
    CHECK(cols[20].occupancy == 0.0 && cols[20].reserve > 0.99 &&
              cols[20].reserve_type == FrameType::Sof &&
              cols[20].frame_count == 0,
          "phy: reserve-only column light, not occupancy");
    CHECK(cols[4].occupancy == 0.0 && cols[4].reserve == 0.0, "phy: empty before lead");
    // 窗口只落在前导段(落点之后):仍能查到该帧
    CHECK(m.hit_test(Medium::Carrier, 600).value_or(-1) == 0,
          "phy: hit inside preamble before anchor");
    auto lead_cols = m.aggregate(Medium::Carrier, 500, 900, 4);
    CHECK(!lead_cols.empty() && lead_cols[0].occupancy > 0.99,
          "phy: window ending before anchor still sees preamble");
    // SACK 作实心帧计数(不再只是标记)
    CHECK(m.measure(0, 2500).frame_count == 3, "phy: carrier SACK counted as frame");
    // 吸附吸实心止边(1300),不吸预留尾止边(2500)
    CHECK(m.snap_time(1310, 50) == 1300 && m.snap_time(2490, 50) == 2490,
          "phy: snap to solid end, not reserve tail");
    // 命中:实心段优先于他帧预留尾(SACK [1100,1700) 落在 SOF 预留尾 [1300,2500) 内)
    CHECK(m.hit_test(Medium::Carrier, 1500).value_or(-1) == 2, "phy: hit prefers solid over reserve tail");

    // 前导不同、起点序与落点序相反:A 落点 1000 无前导 [1000,1100),B 落点 1050
    // 前导 532 [518,1118);并集 = 600(旧算法按遍历序合并只得 118)
    Model u;
    Frame a = make_frame(0, 1000, 100, Medium::Carrier);
    a.lead_us = 0;
    a.air_us = 100;
    u.append_frame(a);
    Frame b = make_frame(1, 1050, 600, Medium::Carrier);
    b.lead_us = 532;
    b.air_us = 600;
    u.append_frame(b);
    CHECK_NEAR(u.occupancy(Medium::Carrier, 1200, 1200), 600.0 / 1200.0, 1e-9,
               "phy: union with mixed preambles sorts by start");
    CHECK_NEAR(u.measure(0, 1200).carrier_occupancy, 600.0 / 1200.0, 1e-9,
               "phy: measure union with mixed preambles");
}

/// CCO 时隙规划落轴:同网络同起始 NTB 去重、段基址换算、窗查询、控件网络多选与取色
static void test_slot_periods() {
    BeaconSlotPlan plan;
    plan.present = true;
    plan.period_start_ntb = 1000;
    plan.period_us = 100000;
    plan.cco_slots = 3;
    plan.beacon_slot_us = 10000;
    plan.csma = {{1, 30000}, {2, 20000}, {3, 20000}};
    Model m;
    m.append_frame(make_frame(0, 0, 100, Medium::Carrier, FrameType::Beacon));
    m.append_slot_period(0x11, -500, plan);
    m.append_slot_period(0x11, -480, plan);   // 同周期(另一相线中央信标)不重复
    CHECK(m.slot_networks().size() == 1, "slot: one network");
    int n = 0;
    m.for_each_slot_period(0, 200000, [&](const channel_timeline::SlotPeriod& sp) {
        ++n;
        CHECK(sp.global_start == -500 && sp.global_end == 99500 && slot_plan::slot_segments(sp.plan).size() == 6,
              "slot: period placed, 3 beacon + 3 CSMA fill the period");
    });
    CHECK(n == 1, "slot: dedupe same period start");
    m.segment_break();
    BeaconSlotPlan p2 = plan; p2.period_start_ntb = 2000;
    m.append_slot_period(0x22, 0, p2);
    CHECK(m.slot_networks().size() == 2, "slot: second network");
    n = 0;
    m.for_each_slot_period(150, 151, [&](const channel_timeline::SlotPeriod&) { ++n; });
    CHECK(n == 2, "slot: second period starts at segment base (100), both cover t=150");
    n = 0;
    m.for_each_slot_period(200000, 300000, [&](const channel_timeline::SlotPeriod&) { ++n; });
    CHECK(n == 0, "slot: no period outside window");
    m.clear();
    CHECK(m.slot_networks().empty(), "slot: clear drops plans");

    ChannelTimeline tl;
    tl.append_frame(make_frame(0, 0, 100, Medium::Carrier, FrameType::Beacon));
    tl.append_slot_period(0x11, 0, plan);
    CHECK(tl.slot_networks_shown().size() == 1 && tl.slot_networks_shown()[0] == 0x11,
          "slot widget: first network shown by default");
    tl.append_slot_period(0x22, 10, p2);
    CHECK(tl.slot_networks_shown().size() == 1, "slot widget: later networks not auto-shown");
    tl.set_slot_networks({0x11, 0x22});
    CHECK(tl.slot_networks_shown().size() == 2 &&
              tl.slot_network_color(0x11) != tl.slot_network_color(0x22),
          "slot widget: multi-select, distinct colors");

    // 非中央信标按逐个类型分 PCO/DISC 区域;悬浮提示带网络、CCO MAC 与划分参数
    BeaconSlotPlan p3 = plan;
    p3.period_start_ntb = 3000;
    p3.noncco_slots = 3;
    p3.pco_slots = 2;
    p3.noncco_types = {1, 1, 0};
    p3.csma = {{1, 10000}};
    const auto segs = slot_plan::slot_segments(p3);
    CHECK(segs.size() >= 7 && segs[3].kind == slot_plan::SlotKind::PcoBeacon && segs[3].region_start &&
              segs[4].kind == slot_plan::SlotKind::PcoBeacon && !segs[4].region_start &&
              segs[5].kind == slot_plan::SlotKind::DiscBeacon && segs[5].region_start,
          "slot: PCO and DISC slots split into separate regions");
    ChannelTimeline tl3;
    tl3.append_slot_period(0x33, 0, p3, 0x112233445566ULL);
    const QString tip = tl3.slot_tooltip_at(45000, 0);   // 第 5 个时隙:代理信标
    CHECK(tip.contains(QStringLiteral("0x33")) && tip.contains(QStringLiteral("66:55:44:33:22:11")) &&
              tip.contains(QStringLiteral("PCO")) && tip.contains(QStringLiteral("100 ms")),
          "slot tooltip: NID, CCO MAC, segment, period");
    CHECK(tl3.slot_tooltip_at(500000, 0).isEmpty(), "slot tooltip: empty outside periods");
    {
        // 悬停区段缓存:同周期内移动复用一条;空闲到期整体释放;clear() 立即释放
        tl3.set_slot_seg_cache_idle_ms(40);
        (void)tl3.slot_tooltip_at(45000, 0);
        (void)tl3.slot_tooltip_at(46000, 0);
        const std::size_t cached = tl3.slot_seg_cache_size();
        QEventLoop loop;
        QTimer::singleShot(150, &loop, &QEventLoop::quit);
        loop.exec();
        CHECK(cached == 1 && tl3.slot_seg_cache_size() == 0,
              "slot tooltip segment cache: reused within period, released after idle timeout");
        (void)tl3.slot_tooltip_at(45000, 0);
        tl3.clear();
        CHECK(tl3.slot_seg_cache_size() == 0, "slot tooltip segment cache: released on clear()");
    }

    // 菜单:勾选回调里不删动作(弹出前才重建);全选只改勾选态
    QMenu* menu = tl.findChild<QMenu*>(QStringLiteral("channelTimelineSlotMenu"));
    if (menu) QMetaObject::invokeMethod(menu, "aboutToShow");
    QPointer<QAction> act22;
    if (menu) for (QAction* a : menu->actions()) if (a->isCheckable() && a->data().toUInt() == 0x22) act22 = a;
    tl.set_slot_networks({0x11});
    if (act22) act22->trigger();
    CHECK(act22 && !act22.isNull() && act22->isChecked() && tl.slot_networks_shown().size() == 2,
          "slot menu: toggling keeps its own action alive");
    // 清空后新一轮首个网络照样默认勾选,与旧选择无关
    tl.clear();
    tl.append_slot_period(0x44, 0, plan);
    CHECK(std::find(tl.slot_networks_shown().begin(), tl.slot_networks_shown().end(), 0x44u) !=
              tl.slot_networks_shown().end(),
          "slot widget: first network after clear shown by default");

    // 南网区段顺序:信标 → CSMA → TDMA → 绑定;绑定 CSMA 也均衡分片
    BeaconSlotPlan nw = plan;
    nw.period_start_ntb = 9000;
    nw.tdma_slot_us = 1000;
    nw.pco_slots = 0;
    nw.noncco_slots = 0;
    nw.csma_split_us = 10000;
    nw.csma = {{1, 20000}};
    nw.bind = {{1, 20000}, {2, 20000}};
    nw.tdma_after_csma = true;
    const auto ns = slot_plan::slot_segments(nw);
    std::vector<slot_plan::SlotKind> order;
    for (const auto& sg : ns) if (sg.region_start) order.push_back(sg.kind);
    CHECK(order.size() >= 4 && order[0] == slot_plan::SlotKind::CcoBeacon &&
              order[1] == slot_plan::SlotKind::Csma && order[2] == slot_plan::SlotKind::Tdma &&
              order[3] == slot_plan::SlotKind::BindCsma,
          "slot: NW order beacon, CSMA, TDMA, binding");
    int bind_pieces = 0;
    for (const auto& sg : ns) if (sg.kind == slot_plan::SlotKind::BindCsma) ++bind_pieces;
    CHECK(bind_pieces == 4, "slot: binding CSMA split evenly like CSMA");
    // 异常长度/极小分片:片数超上限不分片;极端字段钳到 quint32 上限不回绕
    BeaconSlotPlan wild = nw;
    wild.csma_split_us = 10000;
    wild.bind = {{1, 0xFFFFFF00u}, {2, 0xFFFFFF00u}};
    CHECK(slot_plan::balance_csma(wild.bind, wild.csma_split_us).size() == 2,
          "slot: abnormal binding length not split (bounded pieces)");
    CHECK(slot_plan::to_us(0xFFFFFFFFull, 1000) == 0xFFFFFFFFu &&
              slot_plan::to_us(1500, 1000) == 1500000u,
          "slot: field x unit clamps instead of wrapping");

    // 抽样访问有界;驻留周期数有上限
    Model big;
    BeaconSlotPlan bp = plan;
    bp.period_us = 1000;
    for (int i = 0; i < int(channel_timeline::kMaxSlotPeriods) + 100; ++i) {
        bp.period_start_ntb = quint32(i);
        big.append_slot_period(0x55, qint64(i) * 1000, bp);
    }
    CHECK(big.slot_period_count() <= channel_timeline::kMaxSlotPeriods &&
              big.slot_periods(0x55).size() == big.slot_period_count(),
          "slot: resident periods bounded");
    int visits = 0;
    const std::size_t total = big.for_each_slot_period_sampled(
        0x55, big.slot_periods(0x55).front().global_start,
        big.slot_periods(0x55).back().global_end, 10,
        [&](const channel_timeline::SlotPeriod&) { ++visits; }).total;
    CHECK(total > 1000 && visits <= 10, "slot: sampled visits bounded");
    // 先过滤后抽样:别的网络周期再多,已选网络的周期照样被访问
    BeaconSlotPlan lone = bp;
    lone.period_start_ntb = 0xABCDu;
    big.append_slot_period(0x56, 20000000, lone);
    int lone_visits = 0;
    big.for_each_slot_period_sampled(0x56, big.slot_periods(0x55).front().global_start,
                                     big.slot_periods(0x55).back().global_end, 10,
                                     [&](const channel_timeline::SlotPeriod&) { ++lone_visits; });
    CHECK(lone_visits == 1, "slot: sampling per network keeps the selected network");

    // 全量去重:隔 100 个周期后同网络同起始 NTB 再来,不新增
    Model dd;
    BeaconSlotPlan dp = plan;
    dp.period_us = 1000;
    dp.period_start_ntb = 7;
    dd.append_slot_period(0x66, 0, dp);
    for (int i = 0; i < 100; ++i) {
        BeaconSlotPlan o2 = dp;
        o2.period_start_ntb = quint32(1000 + i);
        dd.append_slot_period(0x77, qint64(i + 1) * 1000, o2);
    }
    dd.append_slot_period(0x66, 200000, dp);
    CHECK(dd.slot_period_count() == 101, "slot: dedupe is not limited to recent periods");
    // 跨断段同 NTB 不去重(NTB 重置后可重复)
    dd.segment_break();
    dd.append_slot_period(0x66, 0, dp);
    CHECK(dd.slot_period_count() == 102, "slot: dedupe key includes segment");

    // 悬浮提示列出该时刻所有已选网络;截短条目标注
    ChannelTimeline tl4;
    BeaconSlotPlan pa = plan, pb = plan;
    pa.complete = true;
    pb.period_start_ntb = 4242;
    pb.complete = false;
    tl4.append_slot_period(0x81, 0, pa, 0x0102030405ULL);
    tl4.append_slot_period(0x82, 0, pb);
    tl4.set_slot_networks({0x81, 0x82});
    const QString tip2 = tl4.slot_tooltip_at(1000, 1);
    CHECK(tip2.contains(QStringLiteral("0x81")) && tip2.contains(QStringLiteral("0x82")) &&
              tip2.indexOf(QStringLiteral("0x82")) < tip2.indexOf(QStringLiteral("0x81")),
          "slot tooltip: all selected networks, hovered row first");
    CHECK(tip2.contains(trl::L("时隙分配条目截短,只画信标区")), "slot tooltip: truncated entry flagged");

    // 抽样不受异常长周期污染:别的网络或本网络的超长周期都不把抽样起点拉出窗外
    {
        Model mx;
        BeaconSlotPlan nb = plan;
        nb.period_us = 1000;
        BeaconSlotPlan huge = plan;
        huge.period_us = 0xFFFFFFF0u;
        huge.period_start_ntb = 1;
        mx.append_slot_period(0x91, 0, huge);              // 别的网络:超长周期
        mx.append_slot_period(0x92, 0, huge);              // 本网络:先一个超长周期
        for (int i = 0; i < 5000; ++i) {
            nb.period_start_ntb = quint32(100 + i);
            mx.append_slot_period(0x92, qint64(i + 1) * 1000, nb);
        }
        const qint64 wb = 2500000, we = 2600000;          // 窗在序列中段
        int hit = 0, outside = 0;
        mx.for_each_slot_period_sampled(0x92, wb, we, 10, [&](const channel_timeline::SlotPeriod& sp) {
            if (sp.global_end <= wb || sp.global_start >= we) ++outside;
            else if (sp.plan.period_us == 1000) ++hit;
        });
        CHECK(hit >= 5 && outside == 0,
              "slot: abnormal long period does not empty the sampled window");
        int tip_hits = 0;
        mx.for_each_slot_period(wb + 10, wb + 11, [&](const channel_timeline::SlotPeriod& sp) {
            if (sp.nid == 0x92 && sp.plan.period_us == 1000) ++tip_hits;
        });
        CHECK(tip_hits == 1, "slot: point query finds the normal period despite a long one");
    }
    // 完整条目升级核对断段号:空断段同起点同 NTB,不能把另一断段的截短条目升级
    {
        Model mu;
        BeaconSlotPlan tr = plan, full = plan;
        tr.complete = false;
        full.complete = true;
        mu.append_slot_period(0xA1, 0, tr);
        mu.segment_break();                                 // 空段:段基址不变,同起点
        mu.append_slot_period(0xA1, 0, tr);
        mu.append_slot_period(0xA1, 0, full);               // 只该升级第 1 段那条
        const auto& v = mu.slot_periods(0xA1);
        CHECK(v.size() == 2 && v[0].segment == 0 && !v[0].plan.complete &&
                  v[1].segment == 1 && v[1].plan.complete,
              "slot: complete upgrade matches segment");
    }
    // 同相合并 64 位相加后钳位,不回绕
    {
        const QVector<SlotLine> same = {{1, 0xFFFFFFF0u}, {1, 0x100u}};
        const auto v = slot_plan::balance_csma(same, 0);
        CHECK(v.size() == 1 && v[0].len_us == 0xFFFFFFFFu, "slot: same-phase merge saturates");
    }
    // 粗粒度区段:短时隙/分片并段,区段数不随时隙/分片个数增长,仍覆盖整周期
    {
        BeaconSlotPlan dense = plan;
        dense.period_us = 2000000;
        dense.cco_slots = 15;
        dense.noncco_slots = 250;
        dense.pco_slots = 200;
        dense.noncco_types.clear();
        for (int i = 0; i < 250; ++i) dense.noncco_types.push_back(i < 200 ? 1 : 0);
        dense.beacon_slot_us = 100;
        dense.tdma_slot_us = 50;
        dense.csma_split_us = 500;
        dense.csma = {{1, 400000}, {2, 400000}, {3, 400000}};
        const auto fine = slot_plan::slot_segments(dense);
        const auto coarse = slot_plan::slot_segments(dense, 1000);
        quint64 csma_fine = 0, csma_coarse = 0;
        for (const auto& g : fine) if (g.kind == slot_plan::SlotKind::Csma) csma_fine += g.end_us - g.begin_us;
        for (const auto& g : coarse) if (g.kind == slot_plan::SlotKind::Csma) csma_coarse += g.end_us - g.begin_us;
        CHECK(fine.size() > 1000 && coarse.size() <= 10 && !coarse.empty() &&
                  coarse.back().end_us == dense.period_us && csma_fine == csma_coarse,
              "slot: coarse segments bounded and cover the same period");
    }
    // 修剪按全局最旧丢弃(多网络交错),驻留数有界
    {
        Model mt;
        BeaconSlotPlan tp = plan;
        tp.period_us = 1000;
        const int total = int(channel_timeline::kMaxSlotPeriods) + 30;
        for (int i = 0; i < total; ++i) {
            tp.period_start_ntb = quint32(i);
            mt.append_slot_period(quint32(0xB0 + i % 7), qint64(i) * 1000, tp);
        }
        qint64 oldest = std::numeric_limits<qint64>::max();
        std::size_t sum = 0;
        for (quint32 nid = 0xB0; nid < 0xB7; ++nid) {
            const auto& v = mt.slot_periods(nid);
            sum += v.size();
            if (!v.empty()) oldest = std::min(oldest, v.front().global_start);
        }
        const qint64 dropped = qint64(channel_timeline::kMaxSlotPeriods / 8);
        CHECK(sum == mt.slot_period_count() && sum == std::size_t(total) - std::size_t(dropped) &&
                  oldest == dropped * 1000,
              "slot: trim drops globally oldest across networks");
    }
    // 实时滚动不重切:抽样点锚定绝对下标,窗口平移后共同区间内抽中的周期不变
    {
        Model ms;
        BeaconSlotPlan sp1 = plan;
        sp1.period_us = 1000;
        for (int i = 0; i < 4000; ++i) {
            sp1.period_start_ntb = quint32(i);
            ms.append_slot_period(0xC1, qint64(i) * 1000, sp1);
        }
        std::vector<qint64> a, b;
        ms.for_each_slot_period_sampled(0xC1, 1000000, 2000000, 37,
            [&](const channel_timeline::SlotPeriod& p) { if (p.global_start >= 1100000 && p.global_start < 1900000) a.push_back(p.global_start); });
        ms.for_each_slot_period_sampled(0xC1, 1003300, 2003300, 37,
            [&](const channel_timeline::SlotPeriod& p) { if (p.global_start >= 1100000 && p.global_start < 1900000) b.push_back(p.global_start); });
        CHECK(!a.empty() && a == b, "slot: sampled periods stable while window scrolls");
    }
    // 聚合列网格对齐绝对时间:视图平移不足一列时网格与列内容不变,平移整列时列整体平移
    {
        Model mg;
        mg.append_frame(make_frame(0, 1234, 300, Medium::Carrier));
        mg.append_frame(make_frame(1, 5678, 40, Medium::Carrier));
        const auto g0 = channel_timeline::ColumnGrid::aligned(1000, 10000, 100);
        const auto g1 = channel_timeline::ColumnGrid::aligned(1063, 10000, 100);
        const auto g2 = channel_timeline::ColumnGrid::aligned(1100, 10000, 100);
        const auto c0 = mg.aggregate(Medium::Carrier, g0);
        const auto c1 = mg.aggregate(Medium::Carrier, g1);
        const auto c2 = mg.aggregate(Medium::Carrier, g2);
        bool same = g0.first == g1.first && c0.size() == c1.size() && c0.size() == 101;
        for (std::size_t i = 0; same && i < c0.size(); ++i)
            same = c0[i].occupancy == c1[i].occupancy && c0[i].frame_count == c1[i].frame_count;
        bool shifted = g2.first == g0.first + 1;
        for (std::size_t i = 0; shifted && i + 1 < c0.size(); ++i)
            shifted = c0[i + 1].occupancy == c2[i].occupancy && c0[i + 1].frame_count == c2[i].frame_count;
        CHECK(same, "aggregate grid: sub-column scroll keeps columns");
        CHECK(shifted, "aggregate grid: whole-column scroll shifts columns");
    }
    // 粗缩放标记严格按像素封顶:类型交替 × 多网络、异常长 CSMA × 多网络、周期伸出窗外
    {
        const double px_per_us = 1800.0 / 1000000.0;   // 1 s 窗、1800 px
        ChannelTimeline ta;
        std::vector<quint32> nets;
        BeaconSlotPlan alt = plan;
        alt.complete = true;
        alt.cco_slots = 15;
        alt.noncco_slots = 255;
        alt.pco_slots = 128;
        alt.noncco_types.clear();
        for (int i = 0; i < 255; ++i) alt.noncco_types.push_back(quint8(i % 2));
        alt.beacon_slot_us = 15;
        alt.period_us = 4250;                           // ≈ 7.65 px
        alt.csma = {{1, 100}};
        for (quint32 k = 0; k < 600; ++k) {
            alt.period_start_ntb = 50000 + k;
            ta.append_slot_period(0x1000 + k, qint64(k) * 1500, alt);
            nets.push_back(0x1000 + k);
        }
        ta.set_slot_networks(nets);
        const std::size_t na = ta.slot_mark_count(0, 1000000, px_per_us);
        CHECK(na > 0 && na <= 1800, "slot marks capped: alternating types x 600 networks");

        ChannelTimeline tc;
        BeaconSlotPlan lng = plan;
        lng.complete = true;
        lng.period_us = 0xFFFFFFF0u;                    // 异常长,伸出窗外
        lng.csma_split_us = 2000;                       // 不小于 3px 门限(≈1667 µs)
        lng.csma = {{1, 2000u * 1365}, {2, 2000u * 1365}, {3, 2000u * 1365}};
        lng.cco_slots = 1;
        lng.beacon_slot_us = 10;
        nets.clear();
        for (quint32 k = 0; k < 100; ++k) {
            lng.period_start_ntb = 90000 + k;
            tc.append_slot_period(0x2000 + k, -qint64(k) * 7, lng);
            nets.push_back(0x2000 + k);
        }
        tc.set_slot_networks(nets);
        const std::size_t nc = tc.slot_mark_count(0, 1000000, px_per_us);
        const std::size_t nc2 = tc.slot_mark_count(5000000, 6000000, px_per_us);
        CHECK(nc > 0 && nc <= 1800 && nc2 > 0 && nc2 <= 1800,
              "slot marks capped: long CSMA x 100 networks, wide periods");
        // 窗口生成:窗左整区跳过、右缘即停,短时隙并段不因类型交替断开
        std::size_t ob = 1000, gb = 100000;
        slot_plan::SegmentWindow sw;
        sw.begin_us = 300;
        sw.end_us = 2000;
        sw.min_len_us = 100;
        sw.out_budget = &ob;
        sw.gen_budget = &gb;
        const auto ws = slot_plan::slot_segments_window(alt, sw);
        bool inside = !ws.empty();
        for (const auto& g : ws) inside = inside && g.end_us > 300 && g.begin_us < 2000;
        CHECK(inside && ws.size() <= 2000 / 100 + 2, "slot window segments clipped and merged");
    }
    // 稀疏周期不误抽样:首个窗内周期很短、其余稀疏,窗内 10 个周期全部访问且不判抽样
    {
        Model mp;
        BeaconSlotPlan shortp = plan, sparse = plan;
        shortp.period_us = 100;
        sparse.period_us = 1000;
        shortp.period_start_ntb = 1;
        mp.append_slot_period(0xD1, 0, shortp);
        for (int i = 1; i < 10; ++i) {
            sparse.period_start_ntb = quint32(1 + i);
            mp.append_slot_period(0xD1, qint64(i) * 100000, sparse);
        }
        int seen = 0;
        const auto smp = mp.for_each_slot_period_sampled(0xD1, 0, 1000000, 20,
            [&](const channel_timeline::SlotPeriod&) { ++seen; });
        CHECK(seen == 10 && smp.step == 1 && smp.total == 10,
              "slot: sparse periods not dropped by sampling");
    }
    // 抽样预算为 1:窗内有周期时不让窗外前驱占掉,且步长大于窗内个数时仍至少访问 1 个
    {
        Model mb;
        BeaconSlotPlan q = plan;
        for (int i = 0; i < 6; ++i) {
            q.period_start_ntb = quint32(500 + i);
            mb.append_slot_period(0xE1, qint64(i) * 100000 - 50000, q);
        }
        int in_win = 0, seen = 0;
        mb.for_each_slot_period_sampled(0xE1, 0, 300000, 1,
            [&](const channel_timeline::SlotPeriod& sp) { ++seen; in_win += sp.global_start >= 0 ? 1 : 0; });
        CHECK(seen == 1 && in_win == 1, "slot: budget 1 visits one in-window period");
        int seen3 = 0;
        mb.for_each_slot_period_sampled(0xE1, 100000, 360000, 1,
            [&](const channel_timeline::SlotPeriod&) { ++seen3; });
        CHECK(seen3 == 1, "slot: budget 1 never zero-visit");
    }
    // 粗缩放多网络:每个已选网络窗内都有起点线(靠前网络不因预算整网空白)
    {
        const double px_per_us = 40.0 / 1000000.0;   // 1 s 窗、40 px → 标记上限 40,起点 20
        ChannelTimeline tm;
        std::vector<quint32> nets;
        BeaconSlotPlan q = plan;
        q.complete = true;
        for (quint32 k = 0; k < 10; ++k) {
            for (int i = 0; i < 12; ++i) {
                q.period_start_ntb = 7000 + k * 100 + quint32(i);
                tm.append_slot_period(0x3000 + k, qint64(i) * 100000 - 60000 + qint64(k) * 2000, q);
            }
            nets.push_back(0x3000 + k);
        }
        tm.set_slot_networks(nets);
        const std::size_t nm = tm.slot_mark_count(0, 1000000, px_per_us);
        CHECK(nm > 0 && nm <= 40, "slot marks: 10 networks capped at 40 px");
        bool every = true;
        for (quint32 k = 0; k < 10; ++k) {
            ChannelTimeline one;
            BeaconSlotPlan q1 = plan;
            q1.complete = true;
            for (int i = 0; i < 12; ++i) {
                q1.period_start_ntb = 7000 + quint32(i);
                one.append_slot_period(0x3000 + k, qint64(i) * 100000 - 60000 + qint64(k) * 2000, q1);
            }
            one.set_slot_networks({0x3000 + k});
            every = every && one.slot_mark_count(0, 1000000, px_per_us) > 0;
        }
        int vis_first = 0;
        tm.model().for_each_slot_period_sampled(0x3000, 0, 1000000, 2,
            [&](const channel_timeline::SlotPeriod& sp) { vis_first += sp.global_start >= 0 ? 1 : 0; });
        CHECK(every && vis_first >= 1, "slot marks: first network keeps in-window start");
    }
    // 均衡排列相线排序:国网片数同按相位(不按条目),南网按时隙长度(不按片数)
    {
        // 国网:条目顺序 C、A,各 2 片 → A 先
        const QVector<SlotLine> gw = {{3, 250}, {1, 250}};
        const auto g = slot_plan::balance_csma(gw, 100, false);
        CHECK(!g.empty() && g.front().line == 1, "slot balance GW: equal pieces ordered by phase");
        // 南网:A 250(2 片)、B 210(2 片)、C 320(3 片) → 按长度 B、A、C:B 在位置 0
        const QVector<SlotLine> nw = {{1, 250}, {2, 210}, {3, 320}};
        const auto w = slot_plan::balance_csma(nw, 100, true);
        CHECK(!w.empty() && w.front().line == 2, "slot balance NW: ordered by slot length");
        // 南网规范示例 表228:A220 B80 C320,分片 100 → BACAC
        const auto ex = slot_plan::balance_csma({{1, 220}, {2, 80}, {3, 320}}, 100, true);
        QString seq;
        for (const auto& l : ex) seq += QChar('A' + l.line - 1);
        CHECK(seq == QStringLiteral("BACAC"), "slot balance NW: spec example BACAC");
    }
    // 南网发现信标省略非中央信标信息:CSMA 紧接 24B 头;同周期更详的规划替换
    {
        QByteArray it(24 + 4, '\0');
        it[0] = char(5);                    // 非中央时隙总数 5(信息字段省略)
        it[1] = char(1);                    // 中央 1
        it[2] = char(1);                    // CSMA 相线 1 条
        it[4] = char(100);                  // 信标时隙 100×100 µs
        it[16] = char(0x10); it[17] = char(0x27);   // 周期 10000×100 µs = 1 s
        it[24] = char(0x88); it[25] = char(0x13);   // CSMA 5000×100 µs
        it[27] = char(1);                   // 相线 A
        const BeaconSlotPlan d = slot_plan::parse_tsa_nw(it, true);
        CHECK(d.complete && d.csma.size() == 1 && d.csma[0].len_us == 500000 &&
                  d.noncco_types.isEmpty(),
              "slot NW discovery: omitted non-CCO info parsed at offset 24");
        const BeaconSlotPlan bad = slot_plan::parse_tsa_nw(it, false);
        CHECK(!bad.complete, "slot NW non-discovery: same bytes read as truncated");
        // 国网 HDC1.0 发现信标同样省略(4-2 表51 前正文):CSMA 紧接 20B 头
        QByteArray g(20 + 4, '\0');
        g[0] = char(3);                         // 非中央 3(省略)
        g[1] = char(0x01 | (1 << 4));           // 中央 1,CSMA 相线 1
        g[4] = char(10);                        // 信标时隙 10 ms
        g[14] = char(0xE8); g[15] = char(0x03); // 周期 1000 ms
        g[20] = char(0xC8);                     // CSMA 200 ms
        g[23] = char(2);                        // 相线 B
        const BeaconSlotPlan gd = slot_plan::parse_tsa_gw2022(g, true);
        CHECK(gd.complete && gd.csma.size() == 1 && gd.csma[0].len_us == 200000 &&
                  gd.csma[0].line == 2 && gd.noncco_types.isEmpty(),
              "slot GW HDC1.0 discovery: omitted non-CCO info parsed at offset 20");
        // 截短的发现信标条目(长度不等于省略形态):按完整形态解析、complete=false,
        // 不把非中央信息读成 CSMA;绘制与悬停同一 drawable_plan(只剩信标区)
        QByteArray tr = it;
        tr.append(char(0x11)).append(char(0x10));   // 24+4+2:既非省略形态也装不下完整形态
        const BeaconSlotPlan dt = slot_plan::parse_tsa_nw(tr, true);
        CHECK(!dt.complete && dt.noncco_types.size() == 3 &&
                  slot_plan::drawable_plan(dt).csma.isEmpty(),
              "slot NW discovery truncated: full form, incomplete, not misread as CSMA");
        // 精确长度规则边界:省略形态 +1 字节填充 → 按完整形态;非中央总数 0 → 0 字节;
        // 恰好完整形态 → 完整;非发现信标即使长度恰为省略形态也按完整形态
        CHECK(slot_plan::noncco_info_bytes(24 + 4 + 1, 24, 5, 4, true) == 10 &&
                  slot_plan::noncco_info_bytes(24 + 4, 24, 0, 4, true) == 0 &&
                  slot_plan::noncco_info_bytes(24 + 10 + 4, 24, 5, 4, true) == 10 &&
                  slot_plan::noncco_info_bytes(24 + 4, 24, 5, 4, false) == 10 &&
                  slot_plan::noncco_info_bytes(24 + 4, 24, 5, 4, true) == 0,
              "slot noncco_info_bytes exact-length rule boundaries");
        // 国网 HDC1.0 绑定 CSMA 字段 5(>3):解析与长度同一封顶 3 条,条目完整
        QByteArray gb3(20 + 4 * 3, '\0');
        gb3[1] = char(0x01);
        gb3[4] = char(10);
        gb3[6] = char(5);                           // 绑定 CSMA 相线数字段 5
        gb3[14] = char(0xE8); gb3[15] = char(0x03);
        for (int k = 0; k < 3; ++k) { gb3[20 + 4 * k] = char(50); gb3[23 + 4 * k] = char(k + 1); }
        const BeaconSlotPlan b3 = slot_plan::parse_tsa_gw2022(gb3);
        CHECK(b3.complete && b3.bind.size() == 3, "slot GW HDC1.0 bind field > 3 capped, plan complete");
        Model md;
        md.append_slot_period(0xF1, 0, d);
        BeaconSlotPlan full = d;
        full.noncco_types = {1, 1, 0, 0, 0};
        md.append_slot_period(0xF1, 0, full);
        const auto& v = md.slot_periods(0xF1);
        CHECK(v.size() == 1 && v[0].plan.complete && v[0].plan.csma.size() == 1 &&
                  v[0].plan.noncco_types.size() == 5,
              "slot: discovery plan upgraded by typed plan in same period");
    }
    // 菜单键盘多选:回车切换高亮网络项,不关菜单
    {
        ChannelTimeline tk;
        tk.append_frame(make_frame(0, 0, 100, Medium::Carrier, FrameType::Beacon));
        tk.append_slot_period(0x11, 0, plan);
        tk.append_slot_period(0x22, 10, p2);
        QMenu* km = tk.findChild<QMenu*>(QStringLiteral("channelTimelineSlotMenu"));
        if (km) QMetaObject::invokeMethod(km, "aboutToShow");
        QAction* k22 = nullptr;
        if (km) for (QAction* a : km->actions()) if (a->isCheckable() && a->data().toUInt() == 0x22) k22 = a;
        bool consumed = false;
        if (km && k22) {
            km->setActiveAction(k22);
            QKeyEvent ev(QEvent::KeyPress, Qt::Key_Return, Qt::NoModifier);
            // 直接调过滤器(QObject::eventFilter 公有虚函数):返回 true 即吃掉回车、菜单不关
            consumed = static_cast<QObject&>(tk).eventFilter(km, &ev) && k22->isChecked();
        }
        CHECK(k22 && consumed && tk.slot_networks_shown().size() == 2,
              "slot menu: Enter toggles highlighted network without closing");
    }
}

/// 复核遗留修复:负起点细缩放、时间均匀抽样、起点预算按画出扣、悬停非中央计数
static void test_review_residuals() {
    {   // 段首帧前导让出后矩形起点为负:细缩放/平移也能到达,不只 fit_all
        ChannelTimeline tl;
        Frame f = make_frame(0, 100, 1000, Medium::Carrier);
        f.lead_us = 500;   // 全局起点 -400
        tl.append_frame(f);
        tl.set_view(-1000, 100);
        CHECK(tl.view_begin_us() == -400, "view: fine zoom reaches negative first-frame start");
        tl.step_timebase(-1, -400);   // 以负起点为中心缩小再放大:左界仍可停在负区
        tl.step_timebase(1, -400);
        CHECK(tl.view_begin_us() < 0 && tl.view_begin_us() >= -400,
              "view: wheel zoom around negative start keeps negative left edge");
    }
    {   // 密短周期接长周期:抽样按时间均匀,长周期段照样有起点
        Model mh;
        BeaconSlotPlan p;
        p.present = true;
        p.cco_slots = 1;
        p.beacon_slot_us = 10;
        p.period_us = 100;
        for (int i = 0; i < 2000; ++i) {
            p.period_start_ntb = quint32(i);
            mh.append_slot_period(0xF1, qint64(i) * 100, p);
        }
        p.period_us = 40000;
        for (int i = 0; i < 20; ++i) {
            p.period_start_ntb = quint32(10000 + i);
            mh.append_slot_period(0xF1, 200000 + qint64(i) * 40000, p);
        }
        int right = 0, seen = 0;
        mh.for_each_slot_period_sampled(0xF1, 0, 1000000, 20,
            [&](const channel_timeline::SlotPeriod& sp) { ++seen; right += sp.global_start >= 200000 ? 1 : 0; });
        CHECK(seen <= 20 && right >= 5, "slot: heterogeneous periods sampled uniformly in time");
    }
    {   // 起点预算按画出扣:窗外前驱没画出的名额顺延给后面的网络,每个窗内有周期的网络都在场
        const double px_per_us = 40.0 / 1000000.0;   // 1 s 窗、40 px → 起点预算 20
        ChannelTimeline tm;
        BeaconSlotPlan q;
        q.present = true;
        q.cco_slots = 1;
        q.beacon_slot_us = 1000;
        q.complete = true;
        std::vector<quint32> nets;
        for (quint32 k = 0; k < 30; ++k) {
            q.period_start_ntb = 9000 + k;
            if (k < 10) {   // 前 10 个网络:只有跨过窗起点的前驱(起点在窗外,不画)
                q.period_us = 100000;
                tm.append_slot_period(0x4000 + k, -50000, q);
            } else {        // 后 20 个网络:窗内各一个周期,起点分属不同像素列
                q.period_us = 10000;
                tm.append_slot_period(0x4000 + k, 100000 + qint64(k - 10) * 30000, q);
            }
            nets.push_back(0x4000 + k);
        }
        tm.set_slot_networks(nets);
        CHECK(tm.slot_start_network_count(0, 1000000, px_per_us) == 20 &&
                  tm.slot_mark_count(0, 1000000, px_per_us) <= 40,
              "slot marks: undrawn start quota passes to later networks");
    }
    {   // 悬停信标行:省略形态只给非中央总数;截短标明已解/声明
        BeaconSlotPlan p;
        p.present = true;
        p.period_us = 100000;
        p.cco_slots = 2;
        p.beacon_slot_us = 10000;
        p.noncco_slots = 3;
        p.complete = true;
        ChannelTimeline a;
        a.append_slot_period(0x51, 0, p);
        const QString ta = a.slot_tooltip_at(1000, 0);
        CHECK((ta.contains(QStringLiteral("类型省略")) || ta.contains(QStringLiteral("types omitted"))) &&
                  !ta.contains(QStringLiteral("代理 0")) && !ta.contains(QStringLiteral("proxy 0")),
              "slot tooltip: omitted non-central types not shown as 0/0");
        p.noncco_types = {1};
        ChannelTimeline b;
        b.append_slot_period(0x52, 0, p);
        const QString tb = b.slot_tooltip_at(1000, 0);
        CHECK(tb.contains(QStringLiteral("已解 1 / 声明 3")) || tb.contains(QStringLiteral("decoded 1 of 3")),
              "slot tooltip: truncated non-central counts marked partial");
        p.noncco_types.clear();
        p.complete = false;   // 截短且一个都没解出:不是省略,标已解 0 / 声明 3
        ChannelTimeline c;
        c.append_slot_period(0x53, 0, p);
        const QString tc = c.slot_tooltip_at(1000, 0);
        CHECK(!tc.contains(QStringLiteral("类型省略")) && !tc.contains(QStringLiteral("types omitted")) &&
                  (tc.contains(QStringLiteral("已解 0 / 声明 3")) || tc.contains(QStringLiteral("decoded 0 of 3"))),
              "slot tooltip: truncated with no types decoded not shown as omitted");
    }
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
    test_timebase_fine_coarse();
    test_phy_lead_air_reserve();
    test_slot_periods();
    test_review_residuals();
    std::printf("pipeline_timeline_probe: %s (%d checks, %d failures)\n",
                g_failures == 0 ? "OK" : "FAIL", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
