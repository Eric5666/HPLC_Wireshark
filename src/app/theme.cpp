/// @file theme.cpp
/// @brief 界面主题实现:主题 = 基础风格(Fusion)+ 配套 QPalette + (深色) QSS
/// @details 控件底色统一由 QPalette 提供,不再在各处/各控件零散写死:
///          - 深色:QDarkStyleSheet 资源(darkstyle.qrc -> ":/qdarkstyle/dark/darkstyle.qss")
///            配暗色调色板,漏网控件(视口/滚动条/未覆盖子类)回落暗色而非白底;
///          - 浅色:浅色调色板(不再用 QSS 把 QTableView 等写死成 white);
///          - auto:跟随 Windows 深浅色(Qt6.5+ QStyleHints::colorScheme)。
///          QDarkStyleSheet 上游文件保持原样(MIT,LICENSE.rst),修正以追加覆盖段实现。
#include "theme.h"
#include "appconfig.h"

#include <QApplication>
#include <QStyleFactory>
#include <QStyleHints>
#include <QGuiApplication>
#include <QFile>
#include <QPalette>
#include <QColor>

namespace {

/// @brief 深色 QSS 本地追加修正(置于上游样式之后):
///        下拉弹层选项加内边距与最小行高,outline 清除焦点虚线残留
const char kDarkExtraQss[] =
    "\n/* local fixes (BPLC monitor) */\n"
    "QComboBox QAbstractItemView {\n"
    "  outline: 0;\n"
    "  padding: 2px;\n"
    "}\n"
    "QComboBox QAbstractItemView::item {\n"
    "  min-height: 1.4em;\n"
    "  padding: 3px 6px;\n"
    "}\n";

/// @brief 现代圆角边框覆盖层(深浅共用一套半径,仅配色不同):
///        控件 8px、容器 12px、菜单/页签 10px、滚动条把手全圆。
///        浅色此前无全局 QSS,本层只定边框/圆角与按钮面色,底色仍归调色板;
///        深色叠在 QDarkStyleSheet 之后,只抬半径与边框,不动其图标/指示器。
///        主窗口外框是系统原生边框,不在此列。
///        圆角只做外框视觉,不裁切内容:Qt 的 border-radius 只圆控件自身
///        背景与边框,子视口仍是方角,无内边距时表头/选中高亮/滚动条的
///        方角会越过圆角边框。故滚动区域与页签面板加 4px 内边距把内容
///        收进圆角内(半径 10~12 时 4px 已使内容方角落在弧内),分组框
///        四边留白;菜单/下拉弹层内边距与条目圆角同心,本就不裁切。
QString modern_rounded_qss(bool dark) {
    QString qss = QStringLiteral(R"QSS(
/* modern rounded borders */
QPushButton, QToolButton {
  background-color: @BTN@;
  border: 1px solid @BORDER@;
  border-radius: 8px;
  padding: 4px 12px;
}
QToolButton { padding: 3px 8px; }
QPushButton:hover, QToolButton:hover {
  background-color: @BTN_HOVER@;
  border-color: @ACCENT@;
}
QPushButton:pressed, QToolButton:pressed { background-color: @BTN_PRESS@; }
QPushButton:checked, QToolButton:checked {
  background-color: @CHECKED@;
  border-color: @ACCENT@;
}
QPushButton:disabled, QToolButton:disabled {
  background-color: transparent;
  border-color: @BORDER@;
}
QPushButton:focus, QToolButton:focus { border-color: @ACCENT@; outline: 0; }
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QDateTimeEdit {
  background-color: @INPUT@;
  border: 1px solid @BORDER@;
  border-radius: 8px;
  padding: 3px 8px;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus,
QDoubleSpinBox:focus, QDateTimeEdit:focus {
  border-color: @ACCENT@;
}
QComboBox::drop-down {
  border: none;
  border-top-right-radius: 8px;
  border-bottom-right-radius: 8px;
  width: 20px;
}
QComboBox QAbstractItemView {
  border: 1px solid @BORDER@;
  border-radius: 10px;
  outline: 0;
  padding: 4px;
}
QComboBox QAbstractItemView::item {
  border-radius: 6px;
  min-height: 1.4em;
  padding: 3px 6px;
}
QAbstractScrollArea {
  background-color: @INPUT@;
  alternate-background-color: @ALT@;
  border: 1px solid @BORDER@;
  border-radius: 10px;
  padding: 4px;
}
/* 表头同属滚动区域子类,但它已在表格内边距之内,再加内边距会压扁表头行高 */
QHeaderView { padding: 0; }
QGroupBox {
  border: 1px solid @BORDER@;
  border-radius: 12px;
  margin-top: 10px;
  padding: 6px 8px 8px 8px;
}
QGroupBox::title {
  subcontrol-origin: margin;
  left: 10px;
  padding: 0 4px;
}
QTabWidget::pane {
  border: 1px solid @BORDER@;
  border-radius: 12px;
  top: -1px;
  padding: 4px;
}
QTabBar::tab {
  background-color: @BTN@;
  border: 1px solid @BORDER@;
  border-top-left-radius: 8px;
  border-top-right-radius: 8px;
  padding: 4px 12px;
  margin-right: 2px;
}
QTabBar::tab:selected { background-color: @CHECKED@; border-color: @ACCENT@; }
QTabBar::tab:hover { background-color: @BTN_HOVER@; }
QMenu {
  background-color: @MENU@;
  border: 1px solid @BORDER@;
  border-radius: 10px;
  padding: 4px;
}
QMenu::item { border-radius: 6px; padding: 4px 24px 4px 12px; }
QMenu::separator { height: 1px; background-color: @BORDER@; margin: 4px 8px; }
QMenuBar::item { border-radius: 6px; padding: 3px 8px; }
QToolTip {
  border: 1px solid @BORDER@;
  border-radius: 8px;
  padding: 4px 8px;
}
/* 停靠标题栏只圆上两角:下沿与内容相接,四角全圆会在接缝处留缺口 */
QDockWidget::title {
  border: 1px solid @BORDER@;
  border-top-left-radius: 8px;
  border-top-right-radius: 8px;
  padding: 3px 8px;
}
QProgressBar {
  border: 1px solid @BORDER@;
  border-radius: 6px;
  text-align: center;
}
QProgressBar::chunk { background-color: @ACCENT@; border-radius: 5px; }
QScrollBar:vertical { background: transparent; width: 12px; margin: 2px; }
QScrollBar:horizontal { background: transparent; height: 12px; margin: 2px; }
QScrollBar::handle:vertical, QScrollBar::handle:horizontal {
  background-color: @HANDLE@;
  border-radius: 5px;
  min-height: 24px;
  min-width: 24px;
}
QScrollBar::handle:vertical:hover, QScrollBar::handle:horizontal:hover {
  background-color: @ACCENT@;
}
QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
/* 面板标题/说明标签:只给起面板标题或说明框作用的标签统一圆角标题样式
   (setProperty panelTitle/panelNote),表单普通字段名标签保持纯文字 */
QLabel[panelTitle="true"] {
  background-color: @BTN@;
  border: 1px solid @BORDER@;
  border-radius: 8px;
  padding: 4px 10px;
  font-weight: bold;
}
QLabel[panelNote="true"] {
  background-color: @INPUT@;
  border: 1px solid @BORDER@;
  border-radius: 8px;
  padding: 5px 10px;
}
/* 插件图片区等自绘/图片画布外框 */
QLabel[canvasFrame="true"] {
  background-color: @INPUT@;
  border: 1px solid @BORDER@;
  border-radius: 10px;
  padding: 4px;
}
/* 列表条目选中态圆角只给 QListView(市场卡片):表格/树逐格圆角
   会把整行选中切成一节一节,且逐格圆角绘制拖慢表格重绘 */
QListView::item { border-radius: 6px; }
/* 表头上两角与表格圆角同心(下沿与内容相接不圆) */
QHeaderView::section:first { border-top-left-radius: 8px; }
QHeaderView::section:last { border-top-right-radius: 8px; }
/* 复选/单选指示器小圆角(深色指示器图由 QDarkStyleSheet 提供,只抬半径) */
QCheckBox::indicator { border-radius: 4px; }
QRadioButton::indicator { border-radius: 7px; }
/* 分割条把手圆角细条:把手区即块间间隙。实测坑:样式 margin 沿分割
   轴分量叠加进把手分配尺寸,且 :horizontal/:vertical 伪状态与分割
   方向对应关系不可靠(左右分割匹配 :vertical,上下分割也只认
   :vertical),分方向写 margin 必有一向撑宽(曾实际间隙 28px,字节
   视图左侧间隔过宽)。故统一 margin 3px,把手宽设 2px,两方向块间
   总间隙都是 8px 与其它块间隙一致,细条居中,把手几何宽 10px
   拖动热区可用 */
QSplitter::handle { background-color: @BORDER@; border-radius: 3px; margin: 3px; }
/* 方块圆角布局:各大面板装进圆角方块容器,块间留间隙露窗口底色,
   块底色与窗口底色拉开一档层次;块内内边距由布局给(8px),
   内容不贴圆角不被裁切。半径与容器档一致 12px */
QMainWindow, QDialog { background-color: @WINDOW@; }
QFrame[cardPane="true"] {
  background-color: @CARD@;
  border: 1px solid @BORDER@;
  border-radius: 12px;
}
/* 块内标题:已在圆角块内,只加粗不另套框,避免框中框 */
QLabel[cardTitle="true"] { background: transparent; font-weight: bold; padding: 2px 4px; }
/* 三条横带本身是原生横带不圆,只去状态栏条目方框边 */
QStatusBar::item { border: none; }
QToolBar { border: none; spacing: 2px; }
)QSS");
    const auto sub = [&qss](const char* token, const char* value) {
        qss.replace(QLatin1String(token), QLatin1String(value));
    };
    if (dark) {
        sub("@BORDER@", "#455364");    sub("@BTN@", "#37414F");
        sub("@BTN_HOVER@", "#424F61"); sub("@BTN_PRESS@", "#2E3844");
        sub("@CHECKED@", "#346792");   sub("@INPUT@", "#1E2A36");
        sub("@MENU@", "#26313F");      sub("@ACCENT@", "#1A72BB");
        sub("@HANDLE@", "#455364");   sub("@ALT@", "#1E2A36");
        sub("@WINDOW@", "#19232D");   sub("@CARD@", "#212E3B");
    } else {
        sub("@BORDER@", "#D6DAE0");    sub("@BTN@", "#FFFFFF");
        sub("@BTN_HOVER@", "#EEF3F9"); sub("@BTN_PRESS@", "#E1EBF5");
        sub("@CHECKED@", "#D9E9F8");   sub("@INPUT@", "#FFFFFF");
        sub("@MENU@", "#FFFFFF");      sub("@ACCENT@", "#3D6F9F");
        sub("@HANDLE@", "#C3CAD3");   sub("@ALT@", "#F7F8FA");
        sub("@WINDOW@", "#ECEEF1");   sub("@CARD@", "#FFFFFF");
    }
    return qss;
}

/// @brief 浅色调色板(对应旧浅色 QSS 观感,但作用于所有控件的统一底色)
QPalette light_palette() {
    const QColor window(0xf0, 0xf0, 0xf0);
    const QColor text(0x20, 0x20, 0x20);
    QPalette p;
    p.setColor(QPalette::Window,          window);
    p.setColor(QPalette::WindowText,      text);
    p.setColor(QPalette::Base,            Qt::white);
    p.setColor(QPalette::AlternateBase,   QColor(0xf7, 0xf7, 0xf7));
    p.setColor(QPalette::ToolTipBase,     Qt::white);
    p.setColor(QPalette::ToolTipText,     text);
    p.setColor(QPalette::Text,            text);
    p.setColor(QPalette::Button,          window);
    p.setColor(QPalette::ButtonText,      text);
    p.setColor(QPalette::BrightText,      Qt::red);
    p.setColor(QPalette::Highlight,       QColor(0x3d, 0x6f, 0x9f));
    p.setColor(QPalette::HighlightedText, Qt::white);
    p.setColor(QPalette::Link,            QColor(0x3d, 0x6f, 0x9f));
    p.setColor(QPalette::PlaceholderText, QColor(0x80, 0x80, 0x80));
    p.setColor(QPalette::Disabled, QPalette::WindowText, QColor(0x90, 0x90, 0x90));
    p.setColor(QPalette::Disabled, QPalette::Text,       QColor(0x90, 0x90, 0x90));
    p.setColor(QPalette::Disabled, QPalette::ButtonText, QColor(0x90, 0x90, 0x90));
    return p;
}

/// @brief 暗色调色板(与 QDarkStyleSheet qss 同色系 #19232D,兜底其未覆盖的控件)
QPalette dark_palette() {
    const QColor window(0x19, 0x23, 0x2D);   // #19232D 同 qss QWidget 背景
    const QColor button(0x37, 0x41, 0x4F);   // #37414F 同 qss 按钮面
    const QColor borderish(0x45, 0x53, 0x64); // #455364
    const QColor text(0xDF, 0xE1, 0xE2);     // #DFE1E2 同 qss 前景
    const QColor disabled(0x78, 0x8D, 0x9C); // #788D9C
    const QColor highlight(0x34, 0x67, 0x92);// #346792
    QPalette p;
    p.setColor(QPalette::Window,          window);
    p.setColor(QPalette::WindowText,      text);
    p.setColor(QPalette::Base,            window);
    p.setColor(QPalette::AlternateBase,   window);
    p.setColor(QPalette::ToolTipBase,     window);
    p.setColor(QPalette::ToolTipText,     text);
    p.setColor(QPalette::Text,            text);
    p.setColor(QPalette::Button,          button);
    p.setColor(QPalette::ButtonText,      text);
    p.setColor(QPalette::BrightText,      Qt::red);
    p.setColor(QPalette::Highlight,       highlight);
    p.setColor(QPalette::HighlightedText, text);
    p.setColor(QPalette::Link,            QColor(0x1A, 0x72, 0xBB));
    p.setColor(QPalette::PlaceholderText, disabled);
    p.setColor(QPalette::Mid,             borderish);
    p.setColor(QPalette::Disabled, QPalette::WindowText, disabled);
    p.setColor(QPalette::Disabled, QPalette::Text,       disabled);
    p.setColor(QPalette::Disabled, QPalette::ButtonText, disabled);
    p.setColor(QPalette::Disabled, QPalette::Highlight,  disabled);
    return p;
}

/// @brief 读深色 QSS(资源)并追加本地修正,失败返回空
QString dark_qss() {
    QFile f(QStringLiteral(":/qdarkstyle/dark/darkstyle.qss"));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text))
        return {};
    return QString::fromUtf8(f.readAll()) + QLatin1String(kDarkExtraQss);
}

}  // namespace

namespace theme {

/// @brief 当前系统深浅色(dark/light);QStyleHints 不可用时回落 light
QString resolve_auto() {
    if (QGuiApplication::styleHints() &&
        QGuiApplication::styleHints()->colorScheme() == Qt::ColorScheme::Dark)
        return QStringLiteral("dark");
    return QStringLiteral("light");
}

void apply(const QString& name) {
    const QString n = (name == QLatin1String("auto")) ? resolve_auto() : name;

    QApplication* app = qApp;
    // 统一 Fusion 基础风格(深/浅均按 Fusion 设计,保证两态一致)
    app->setStyle(QStyleFactory::create(QStringLiteral("Fusion")));

    if (n == QLatin1String("light")) {
        // 浅色:调色板统一底色 + 现代圆角覆盖层(不写死控件底色)
        app->setPalette(light_palette());
        app->setStyleSheet(modern_rounded_qss(false));
        return;
    }
    // 深色:QDarkStyleSheet + 暗色调色板(兜底 qss 未覆盖的控件底色)
    app->setPalette(dark_palette());
    const QString qss = dark_qss();
    if (qss.isEmpty()) {
        app->setStyleSheet(modern_rounded_qss(true));  // 资源缺失:palette+圆角兜底
        return;
    }
    app->setStyleSheet(qss + modern_rounded_qss(true));
}

}  // namespace theme
