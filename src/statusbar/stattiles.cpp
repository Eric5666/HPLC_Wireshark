/// @file stattiles.cpp
/// @brief 捕获状态标题/托盘格式化实现(口径见 stattiles.h)
#include "stattiles.h"

#include "i18n.h"

namespace {

// 双语注册(文件级一次性;中文原文为键,英文为值)
const bool kRegistered = [] {
    trl::register_en("监听信道", "Listening Channel");
    trl::register_en("捕获帧/s", "Captured Frames/s");
    trl::register_en("采集完整度", "Capture Completeness");
    return true;
}();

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
