/// @file main.cpp
/// @brief 工具栏彩色多色字体图标 + 串口拔插差集/防抖探针
/// @details 图标:子集字体加载、每枚举渲染非空且至少两色、禁用转灰降透明、
///          On 态与 Off 不同、多倍图齐全。串口:假快照喂差集与防抖状态机
///          (基线不报/单次变化不报/连续两次一致才报/抖动回退清待确认/
///          描述变化不算拔插/同报增删)。计数钉在 probe_suite.sh。
#include <QApplication>
#include <QImage>
#include <QSet>
#include <QFrame>
#include <QSplitter>
#include <QWidget>
#include <cstdio>

#include "serialwatch.h"
#include "theme.h"
#include "toolbaricons.h"

namespace {
int g_checks = 0;
int g_failures = 0;

void check(bool ok, const char* what) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::printf("FAIL %s\n", what);
    }
}

/// @brief 不透明像素数与量化后 distinct 颜色数(抗锯齿中间色按高 4 位量化)
void image_stats(const QImage& img, int* opaque, int* colors, qint64* alpha_sum) {
    QSet<QRgb> seen;
    *opaque = 0;
    *alpha_sum = 0;
    for (int y = 0; y < img.height(); ++y) {
        for (int x = 0; x < img.width(); ++x) {
            const QRgb px = img.pixel(x, y);
            *alpha_sum += qAlpha(px);
            if (qAlpha(px) < 200) continue;
            ++*opaque;
            seen.insert(qRgb(qRed(px) >> 4, qGreen(px) >> 4, qBlue(px) >> 4));
        }
    }
    *colors = int(seen.size());
}

bool is_gray(const QImage& img) {
    for (int y = 0; y < img.height(); ++y)
        for (int x = 0; x < img.width(); ++x) {
            const QRgb px = img.pixel(x, y);
            if (qAlpha(px) == 0) continue;
            if (qRed(px) != qGreen(px) || qGreen(px) != qBlue(px)) return false;
        }
    return true;
}

SerialPortEntry port(const char* name, const char* desc = "") {
    return {QString::fromLatin1(name), QString::fromUtf8(desc)};
}
}  // namespace

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);

    // ---- 图标字体 ----
    check(toolbar_icons::font_loaded(), "icon font loaded");
    check(toolbar_icons::font_family() == QStringLiteral("Material Icons"),
          "icon font family is Material Icons");

    const ToolbarIcon all[] = {
        ToolbarIcon::Start, ToolbarIcon::Stop, ToolbarIcon::Pause,
        ToolbarIcon::Clear, ToolbarIcon::Export, ToolbarIcon::Settings,
        ToolbarIcon::Topology, ToolbarIcon::AutoFit, ToolbarIcon::Apply,
        ToolbarIcon::Goto, ToolbarIcon::Update, ToolbarIcon::StarLayout,
    };
    for (const ToolbarIcon which : all) {
        const QImage normal = toolbar_icons::render(which, 64).toImage();
        int opaque = 0, colors = 0;
        qint64 alpha_sum = 0;
        image_stats(normal, &opaque, &colors, &alpha_sum);
        check(opaque > 64 * 64 / 20, "icon renders non-empty");
        check(colors >= 2, "icon renders at least two colors");
        const QImage disabled =
            toolbar_icons::render(which, 64, QIcon::Disabled).toImage();
        int d_opaque = 0, d_colors = 0;
        qint64 d_alpha_sum = 0;
        image_stats(disabled, &d_opaque, &d_colors, &d_alpha_sum);
        check(is_gray(disabled) && d_alpha_sum < alpha_sum,
              "disabled icon is gray and fainter");
    }
    // On(选中)态与 Off 不同(琥珀描边底)
    check(toolbar_icons::render(ToolbarIcon::Pause, 48, QIcon::Normal, QIcon::On)
                  .toImage()
              != toolbar_icons::render(ToolbarIcon::Pause, 48).toImage(),
          "pause On state differs from Off");
    // QIcon 多倍图齐全且可取
    const QIcon start = toolbar_icons::icon(ToolbarIcon::Start);
    check(!start.pixmap(QSize(16, 16)).isNull(), "icon has 16px pixmap");
    check(!start.pixmap(QSize(32, 32)).isNull(), "icon has 32px pixmap");
    check(!start.pixmap(QSize(64, 64), QIcon::Disabled).isNull(),
          "icon has 64px disabled pixmap");

    // ---- 串口快照纯逻辑 ----
    using namespace serial_watch;
    const SerialSnapshot norm = normalized(
        {port("COM3", "USB Serial"), port("COM1"), port("COM3"), port("")});
    check(norm.size() == 2 && norm[0].name == QStringLiteral("COM1")
              && norm[1].description == QStringLiteral("USB Serial"),
          "normalized sorts, dedupes, drops empty names");
    check(same_ports({port("COM3", "A")}, {port("COM3", "B")}),
          "same_ports ignores description change");
    check(!same_ports({port("COM3")}, {port("COM3"), port("COM4")}),
          "same_ports detects added port");

    SerialSnapshot added, removed;
    diff({port("COM1", "Built-in"), port("COM3", "USB Serial")},
         {port("COM1", "Built-in"), port("COM4", "CH340")},
         &added, &removed);
    check(added.size() == 1 && added[0].name == QStringLiteral("COM4")
              && added[0].description == QStringLiteral("CH340"),
          "diff added carries new description");
    check(removed.size() == 1 && removed[0].name == QStringLiteral("COM3")
              && removed[0].description == QStringLiteral("USB Serial"),
          "diff removed carries old description");

    // ---- 防抖状态机(假快照) ----
    SerialDebouncer deb;
    check(!deb.feed({port("COM1")}).confirmed, "baseline snapshot not reported");
    check(!deb.feed({port("COM1"), port("COM3", "USB Serial")}).confirmed,
          "single differing snapshot not reported");
    const auto r1 = deb.feed({port("COM1"), port("COM3", "USB Serial")});
    check(r1.confirmed && r1.added.size() == 1
              && r1.added[0].name == QStringLiteral("COM3") && r1.removed.isEmpty(),
          "two consistent snapshots confirm plug-in");
    check(!deb.feed({port("COM1")}).confirmed,
          "single removal snapshot not reported");
    check(!deb.feed({port("COM1"), port("COM3", "USB Serial")}).confirmed,
          "flap back to confirmed set clears pending");
    check(!deb.feed({port("COM1")}).confirmed,
          "removal after flap needs two consistent snapshots (1st)");
    const auto r2 = deb.feed({port("COM1")});
    check(r2.confirmed && r2.removed.size() == 1
              && r2.removed[0].description == QStringLiteral("USB Serial"),
          "two consistent snapshots confirm unplug with old description");
    check(!deb.feed({port("COM1", "Renamed")}).confirmed,
          "description-only change not reported");
    check(!deb.feed({port("COM5", "FTDI")}).confirmed,
          "swap needs two consistent snapshots (1st)");
    const auto r3 = deb.feed({port("COM5", "FTDI")});
    check(r3.confirmed && r3.added.size() == 1 && r3.removed.size() == 1
              && r3.added[0].name == QStringLiteral("COM5")
              && r3.removed[0].name == QStringLiteral("COM1"),
          "simultaneous add and remove confirmed together");
    deb.reset({port("COM9")});
    check(!deb.feed({port("COM9")}).confirmed, "reset baseline not reported");

    // ---- 分割间隙:样式 margin 沿轴分量叠加把手分配尺寸,把手宽 2px
    //      加两侧 margin 3px,块间总间隙须 8px(曾误写 10px margin +
    //      把手 8px,实际间隙 28px,字节视图左侧间隔过宽) ----
    for (const char* name : {"dark", "light"}) {
        theme::apply(QString::fromLatin1(name));
        for (const Qt::Orientation ori : {Qt::Horizontal, Qt::Vertical}) {
            QSplitter sp(ori);
            sp.setHandleWidth(2);
            for (int i = 0; i < 2; ++i) {
                auto* card = new QFrame(&sp);
                card->setProperty("cardPane", true);
                sp.addWidget(card);
            }
            sp.resize(800, 400);
            sp.show();
            app.processEvents();
            const int gap = ori == Qt::Horizontal
                ? sp.widget(1)->x() - (sp.widget(0)->x() + sp.widget(0)->width())
                : sp.widget(1)->y() - (sp.widget(0)->y() + sp.widget(0)->height());
            const int hot = ori == Qt::Horizontal ? sp.handle(1)->width()
                                                  : sp.handle(1)->height();
            std::printf("splitter %s %s gap=%d hot=%d\n", name,
                        ori == Qt::Horizontal ? "h" : "v", gap, hot);
            check(gap == 8 && hot >= 8, "splitter card gap is 8px, handle hot zone usable");
        }
    }

    std::printf("toolbar_serial_probe: %s (%d checks, %d failures)\n",
                g_failures == 0 ? "OK" : "FAIL", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
