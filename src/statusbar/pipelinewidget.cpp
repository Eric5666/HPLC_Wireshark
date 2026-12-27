/// @file pipelinewidget.cpp
/// @brief 底部状态栏流水线动画控件实现(状态机见 pipelinewidget.h)
#include "pipelinewidget.h"

#include "i18n.h"
#include "toolbaricons.h"

#include <QFontMetrics>
#include <QPaintEvent>
#include <QPainter>
#include <QTimer>

namespace {

// 双语注册(文件级一次性;中文原文为键,英文为值)
const bool kRegistered = [] {
    trl::register_en("收帧", "Receive");
    trl::register_en("解析", "Parse");
    trl::register_en("分发", "Dispatch");
    trl::register_en("入表", "Table");
    trl::register_en("帧 #%1", "Frame #%1");
    trl::register_en("%1 帧/秒", "%1 fps");
    trl::register_en("队列 %1", "Queue %1");
    trl::register_en("丢帧 %1", "Dropped %1");
    return true;
}();

// 四节点图标:收帧/解析/分发/入表(复用工具栏彩色图标集)
const ToolbarIcon kNodeIcons[pipeline::kNodeCount] = {
    ToolbarIcon::Start, ToolbarIcon::Update,
    ToolbarIcon::Topology, ToolbarIcon::AutoFit,
};
const char* const kNodeLabels[pipeline::kNodeCount] = {
    "收帧", "解析", "分发", "入表",
};

constexpr int kIconSize = 18;
constexpr int kNodeStep = 64;    // 节点中心间距(px)
constexpr int kLeftPad = 10;
constexpr int kTextGap = 14;     // 节点链与右侧文本间距
constexpr int kQueueBarW = 56;   // 队列细条宽
constexpr int kQueueBarH = 4;

}  // namespace

PipelineWidget::PipelineWidget(QWidget* parent) : QWidget(parent) {
    (void)kRegistered;
    setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    m_timer = new QTimer(this);
    m_timer->setInterval(33);  // 约 30 fps
    connect(m_timer, &QTimer::timeout, this, [this] {
        m_machine.advance(0.033);
        update();
        // 闪红衰减完且已停流时停表,避免空转重绘
        if (m_machine.state() != pipeline::State::Running &&
            m_machine.drop_flash() <= 0.0)
            m_timer->stop();
    });
}

void PipelineWidget::set_sample(qint64 latest_frame, double fps,
                                int queue_depth, qint64 dropped_total,
                                bool running, bool paused) {
    pipeline::Sample s;
    s.latest_frame = latest_frame;
    s.fps = fps;
    s.queue_depth = queue_depth;
    s.dropped_total = dropped_total;
    s.running = running;
    s.paused = paused;
    m_machine.set_sample(s);
    sync_timer();
    update();
}

void PipelineWidget::sync_timer() {
    const bool want = isVisible() &&
                      (m_machine.state() == pipeline::State::Running ||
                       m_machine.drop_flash() > 0.0);
    if (want && !m_timer->isActive()) m_timer->start();
    if (!want && m_timer->isActive()) m_timer->stop();
}

void PipelineWidget::showEvent(QShowEvent* event) {
    QWidget::showEvent(event);
    sync_timer();
}

void PipelineWidget::hideEvent(QHideEvent* event) {
    QWidget::hideEvent(event);
    m_timer->stop();
}

QSize PipelineWidget::sizeHint() const { return QSize(560, 36); }
QSize PipelineWidget::minimumSizeHint() const { return QSize(420, 34); }

void PipelineWidget::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);
    const pipeline::Sample& s = m_machine.sample();
    const bool active = m_machine.state() == pipeline::State::Running;
    const QColor text = palette().color(QPalette::WindowText);
    const QColor dim = palette().color(QPalette::Disabled, QPalette::WindowText);
    // 节点图标加标签按实际字体高度整块垂直居中:旧写法图标中心固定
    // 上移 4px、标签按固定偏移画,标签底边正好压在状态栏底边上被切
    QFont label_font = font();
    label_font.setPointSizeF(std::max(7.5, label_font.pointSizeF() - 1.5));
    const int label_h = QFontMetrics(label_font).height();
    constexpr int kLabelGap = 2;  // 图标与标签间距
    const int content_h = kIconSize + kLabelGap + label_h;
    const int top = std::max(0, (height() - content_h) / 2);
    const int cy = top + kIconSize / 2;
    const int label_y = top + kIconSize + kLabelGap;

    // 节点中心 x
    int cx[pipeline::kNodeCount];
    for (int i = 0; i < pipeline::kNodeCount; ++i)
        cx[i] = kLeftPad + kIconSize / 2 + i * kNodeStep;

    // 连线
    QColor line = dim;
    line.setAlpha(active ? 160 : 90);
    p.setPen(QPen(line, 2));
    for (int i = 0; i + 1 < pipeline::kNodeCount; ++i)
        p.drawLine(cx[i] + kIconSize / 2 + 2, cy,
                   cx[i + 1] - kIconSize / 2 - 2, cy);

    // 令牌粒子:主令牌 + 两颗拖尾,沿节点链循环;停流时不画
    if (active && m_machine.speed() > 0.0) {
        const double phase = m_machine.phase();
        for (int t = 2; t >= 0; --t) {
            double pos = phase - 0.22 * t;
            pos = std::fmod(pos, double(pipeline::kNodeCount));
            if (pos < 0.0) pos += double(pipeline::kNodeCount);
            const int seg = int(pos) % pipeline::kNodeCount;
            const double frac = pos - int(pos);
            const int next = (seg + 1) % pipeline::kNodeCount;
            // 末节点回首节点不画跨越粒子(链是单向流水,回绕即消失重现)
            if (seg == pipeline::kNodeCount - 1) continue;
            const double x = cx[seg] + (cx[next] - cx[seg]) * frac;
            QColor dot(0x0E, 0xA5, 0xE9);
            dot.setAlpha(t == 0 ? 255 : (t == 1 ? 150 : 80));
            p.setPen(Qt::NoPen);
            p.setBrush(dot);
            const double r = t == 0 ? 4.0 : 3.0;
            p.drawEllipse(QPointF(x, cy), r, r);
        }
    }

    // 节点图标 + 标签;入表节点闪红底;空闲/暂停图标转灰
    p.setFont(label_font);
    for (int i = 0; i < pipeline::kNodeCount; ++i) {
        const QRect icon_rect(cx[i] - kIconSize / 2, cy - kIconSize / 2,
                              kIconSize, kIconSize);
        if (i == pipeline::kNodeCount - 1 && m_machine.drop_flash() > 0.0) {
            QColor red(0xEF, 0x44, 0x44);
            red.setAlpha(int(200 * m_machine.drop_flash()));
            p.setPen(Qt::NoPen);
            p.setBrush(red);
            p.drawRoundedRect(icon_rect.adjusted(-3, -3, 3, 3), 7, 7);
        }
        // 按设备像素比渲染并缓存,高 DPI 不糊、不逐帧重绘字形
        const qreal dpr = devicePixelRatioF();
        const int px = qMax(1, qRound(kIconSize * dpr));
        const int cache_key = i * 100000 + px * 2 + (active ? 1 : 0);
        auto it = m_icon_cache.constFind(cache_key);
        if (it == m_icon_cache.constEnd()) {
            QPixmap pm = toolbar_icons::render(
                kNodeIcons[i], px,
                active ? QIcon::Normal : QIcon::Disabled);
            pm.setDevicePixelRatio(dpr);
            it = m_icon_cache.insert(cache_key, pm);
        }
        p.drawPixmap(icon_rect, it.value());
        p.setPen(active ? text : dim);
        p.drawText(QRect(cx[i] - kNodeStep / 2, label_y, kNodeStep, label_h),
                   Qt::AlignCenter, trl::L(kNodeLabels[i]));
    }

    // 右侧文本:最新帧序号 / 帧率 / 队列细条 + 深度 / 丢帧(>0 才显)
    int x = cx[pipeline::kNodeCount - 1] + kIconSize / 2 + kTextGap;
    p.setFont(font());
    p.setPen(active ? text : dim);
    const auto draw_text = [&](const QString& t) {
        const int w = p.fontMetrics().horizontalAdvance(t);
        p.drawText(QRect(x, 0, w + 2, height()), Qt::AlignVCenter, t);
        x += w + 12;
    };
    if (s.latest_frame >= 0)
        draw_text(trl::L("帧 #%1").arg(s.latest_frame));
    draw_text(trl::L("%1 帧/秒").arg(s.fps, 0, 'f', s.fps < 10.0 ? 1 : 0));
    draw_text(trl::L("队列 %1").arg(s.queue_depth));
    // 队列深度细条(紧跟队列数值之后,垂直居中)
    const QRect bar(x - 8, height() / 2 - kQueueBarH / 2,
                    kQueueBarW, kQueueBarH);
    p.setPen(Qt::NoPen);
    QColor track = dim;
    track.setAlpha(70);
    p.setBrush(track);
    p.drawRoundedRect(bar, 2, 2);
    const double frac = pipeline::queue_fraction(s.queue_depth);
    if (frac > 0.0) {
        QColor fill = frac > 0.85 ? QColor(0xEF, 0x44, 0x44)
                       : frac > 0.6 ? QColor(0xF5, 0x9E, 0x0B)
                                    : QColor(0x22, 0xC5, 0x5E);
        if (!active) fill = dim;
        p.setBrush(fill);
        p.drawRoundedRect(QRect(bar.x(), bar.y(),
                                int(bar.width() * frac), bar.height()), 2, 2);
    }
    x = bar.right() + 12;
    if (s.dropped_total > 0) {
        p.setPen(QColor(0xEF, 0x44, 0x44));
        draw_text(trl::L("丢帧 %1").arg(s.dropped_total));
    }
}
