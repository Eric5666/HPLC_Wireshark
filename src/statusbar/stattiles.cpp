/// @file stattiles.cpp
/// @brief 主界面方块状态条实现(口径见 stattiles.h)
#include "stattiles.h"

#include "i18n.h"

#include <QPaintEvent>
#include <QPainter>

namespace {

// 双语注册(文件级一次性;中文原文为键,英文为值)
const bool kRegistered = [] {
    trl::register_en("监听信道", "Listening Channel");
    trl::register_en("捕获帧/s", "Captured Frames/s");
    trl::register_en("采集完整度", "Capture Completeness");
    trl::register_en("采集完整度 = 已捕获帧 / (已捕获帧 + 累计丢帧)",
                     "Completeness = Captured / (Captured + Dropped)");
    return true;
}();

constexpr int kTileCount = 4;
constexpr int kGap = 8;
constexpr int kHeight = 54;
// 四格强调色:蓝/青/绿/琥珀(与工具栏彩色图标同一扁平色系,深浅主题共用)
const QColor kAccents[kTileCount] = {
    QColor(0x3b, 0x82, 0xf6), QColor(0x14, 0xb8, 0xa6),
    QColor(0x22, 0xc5, 0x5e), QColor(0xf5, 0x9e, 0x0b),
};

}  // namespace

namespace stat_tiles {

QString format_title_suffix(const Sample& s) {
    if (!s.has_frame) return QString();
    QString head;
    if (s.is_rf) {
        head = QStringLiteral("CH %1 · MCS %2 · Opt %3")
                   .arg(format_value(s.channel), format_value(s.mcs),
                        format_value(s.option));
    } else {
        head = QStringLiteral("PLC Band %1").arg(format_value(s.band));
    }
    return QStringLiteral("%1 · %2 fps · %3")
        .arg(head, format_fps(s.fps),
             format_completeness(s.captured, s.dropped));
}

QString format_tray_tooltip(const QString& app_name, const Sample& s) {
    if (!s.has_frame) return app_name;
    const QString channel = QStringLiteral("%1 %2")
        .arg(s.is_rf ? QStringLiteral("CH") : QStringLiteral("PLC"),
             format_value(s.channel));
    return QStringLiteral("%1\nBand / MCS / Option: %2 / %3 / %4\n%5: %6\n%7: %8\n%9: %10")
        .arg(app_name, format_value(s.band), format_value(s.mcs),
             format_value(s.option), trl::L("监听信道"), channel,
             trl::L("捕获帧/s"), format_fps(s.fps),
             trl::L("采集完整度"),
             format_completeness(s.captured, s.dropped));
}

}  // namespace stat_tiles

StatTilesWidget::StatTilesWidget(QWidget* parent) : QWidget(parent) {
    (void)kRegistered;
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    setFixedHeight(kHeight);
    setToolTip(trl::L("采集完整度 = 已捕获帧 / (已捕获帧 + 累计丢帧)"));
}

void StatTilesWidget::set_sample(const stat_tiles::Sample& s) {
    m_sample = s;
    update();
}

QSize StatTilesWidget::sizeHint() const { return QSize(640, kHeight); }
QSize StatTilesWidget::minimumSizeHint() const { return QSize(420, kHeight); }

void StatTilesWidget::paintEvent(QPaintEvent*) {
    using namespace stat_tiles;
    const Sample& s = m_sample;

    // 四格文案:值在上(大字),标签在下(小字)
    QString values[kTileCount];
    values[0] = QStringLiteral("%1 / %2 / %3")
                    .arg(format_value(s.has_frame ? s.band : -1),
                         format_value(s.has_frame ? s.mcs : -1),
                         format_value(s.has_frame ? s.option : -1));
    values[1] = !s.has_frame
        ? QStringLiteral("—")
        : QStringLiteral("%1 %2")
              .arg(s.is_rf ? QStringLiteral("CH") : QStringLiteral("PLC"),
                   format_value(s.channel));
    values[2] = format_fps(s.fps);
    values[3] = format_completeness(s.captured, s.dropped);
    const QString labels[kTileCount] = {
        QStringLiteral("Band / MCS / Option"),
        trl::L("监听信道"),
        trl::L("捕获帧/s"),
        trl::L("采集完整度"),
    };

    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);
    const QColor text = palette().color(QPalette::WindowText);
    const QColor dim = palette().color(QPalette::Disabled, QPalette::WindowText);
    QColor bg = palette().color(QPalette::Base);
    bg.setAlpha(160);
    QColor border = dim;
    border.setAlpha(90);

    const int tile_w = (width() - kGap * (kTileCount - 1)) / kTileCount;
    QFont value_font = font();
    value_font.setPointSizeF(value_font.pointSizeF() + 5.0);
    value_font.setBold(true);
    QFont label_font = font();
    label_font.setPointSizeF(qMax(8.0, label_font.pointSizeF() - 1.0));

    for (int i = 0; i < kTileCount; ++i) {
        const QRect r(i * (tile_w + kGap), 0, tile_w, height());
        p.setPen(QPen(border, 1));
        p.setBrush(bg);
        p.drawRoundedRect(r.adjusted(0, 0, -1, -1), 12, 12);
        // 左侧强调边(方块状态色;停采时转灰,不误示实时)
        QColor accent = s.running ? kAccents[i] : dim;
        // 完整度低于 99% 转红,提醒丢帧
        if (i == 3 && s.running) {
            const double v = completeness_percent(s.captured, s.dropped);
            if (v >= 0.0 && v < 99.0) accent = QColor(0xef, 0x44, 0x44);
        }
        p.setPen(Qt::NoPen);
        p.setBrush(accent);
        p.drawRoundedRect(QRect(r.left(), r.top() + 10, 4, r.height() - 20), 2, 2);

        const QRect inner = r.adjusted(14, 4, -6, -4);
        p.setFont(value_font);
        p.setPen(s.running ? text : dim);
        p.drawText(QRect(inner.left(), inner.top(), inner.width(), 26),
                   Qt::AlignLeft | Qt::AlignVCenter, values[i]);
        p.setFont(label_font);
        p.setPen(dim);
        p.drawText(QRect(inner.left(), inner.top() + 28, inner.width(), 18),
                   Qt::AlignLeft | Qt::AlignVCenter, labels[i]);
    }
}
