/// @file mainwindow.cpp
/// @brief 主窗口实现
#include "mainwindow.h"

#include <QDebug>

#include "packetlistmodel.h"
#include "hexview.h"
#include "protocoltree.h"
#include "commconfigdialog.h"
#include "QSimpleUpdater.h"
#include "appconfig.h"
#include "updatemirror.h"
#include "exportservice.h"
#include "zip_stream.h"
#include "capturecontroller.h"
#include "mcp_launcher.h"
#include "frame_wrap_launcher.h"
#include "toolbaricons.h"
#include "pipelinewidget.h"
#include "stattiles.h"
#include "phy_timing.h"
#include "channeltimeline.h"
#include "roundedpopup.h"
#include "serialportwatcher.h"
#include "i18n.h"
#include "topo_window.h"
#include "plugin_panels.h"
#include "plugin_manager.h"
#include "market_dialog.h"
#include "plugin_market.h"
#include "QsLog.h"

#include <QCoreApplication>
#include <QDockWidget>
#include <QTabWidget>
#include <QToolBar>
#include <QToolButton>
#include <QAction>
#include <QLineEdit>
#include <QLabel>
#include <QTableView>
#include <QHeaderView>
#include <QDialog>
#include <QStandardItemModel>
#include <QScrollBar>
#include <QSplitter>
#include <QFrame>
#include <QStatusBar>
#include <QMenu>
#include <QMenuBar>
#include <QSettings>
#include <QFileDialog>
#include <QMutexLocker>
#include <QElapsedTimer>
#include <QFutureWatcher>
#include <QtConcurrent>
#include <QDateTime>
#include <QKeySequence>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QCheckBox>
#include <QPushButton>
#include <QApplication>
#include <QGuiApplication>
#include <QScreen>
#include <QClipboard>
#include <QPainter>
#include <QPainterPath>
#include <QCursor>
#include <QRegularExpression>
#include <QString>
#include <QMessageBox>
#include <QPushButton>
#include <QUrl>
#include <QFileInfo>
#include <QMimeData>
#include <QDragEnterEvent>
#include <QDropEvent>

#include <QIcon>
#include <QSystemTrayIcon>

namespace {
// 当前版本与仓库信息(介绍页见 kIntroPageUrl;更新检查地址见 config.ini [general] update_url)
// 版本号取自工程文件 VERSION(编译宏 APP_VERSION_STRING),勿硬编码。
const QString kAppVersion = QStringLiteral(APP_VERSION_STRING);
const QString kModuleName = QStringLiteral("BPLC STA Monitor");
const QString kAuthorName = QStringLiteral("aron566");
const QString kAuthorEmail = QStringLiteral("aron566@163.com");
const QString kIntroPageUrl = QStringLiteral("https://aron566.github.io/HPLC_Wireshark/");
}  // namespace

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent),
      m_toolbar(nullptr), m_btn_start(nullptr), m_btn_stop(nullptr),
      m_btn_pause(nullptr), m_btn_clear(nullptr), m_btn_export(nullptr),
      m_btn_settings(nullptr), m_btn_topo(nullptr), m_edt_filter(nullptr), m_btn_apply_filter(nullptr),
      m_edt_goto(nullptr), m_btn_goto(nullptr),
      m_splitter_main(nullptr), m_table_packets(nullptr),
      m_splitter_bottom(nullptr), m_tree_protocol(nullptr),
      m_hex_view(nullptr), m_lbl_hex_title(nullptr),
      m_split_hex(nullptr), m_raw_view(nullptr),
      m_status_left(nullptr), m_status_mid(nullptr), m_status_right(nullptr),
      m_capture(nullptr), m_model(nullptr),
      m_flush_timer(nullptr), m_status_timer(nullptr),
      m_paused(false),
      m_follow_bottom(true) {
    qRegisterMetaType<ParseResult>("ParseResult");
    qRegisterMetaType<BplcFrame>("BplcFrame");
    qRegisterMetaType<ReaderConfig>("ReaderConfig");
    qRegisterMetaType<ParseFilter>("ParseFilter");
    qRegisterMetaType<PacketEntry>("PacketEntry");
    qRegisterMetaType<TopoFrameInput>("TopoFrameInput");
    qRegisterMetaType<TopoState>("TopoState");
    qRegisterMetaType<TopoStateMap>("TopoStateMap");

    build_ui();
    wire_signals();

    // 采集控制:Reader + 解析 dispatcher(背压额度、协议切换重建)
    m_capture = new CaptureController(this);

    // TopoController owns domain processing, persistence and worker lifecycle.
    m_topo_controller = new TopoController(this);
    connect(m_topo_controller, &TopoController::live_state_changed,
            this, [this](quint32 nid, const TopoState& state) {
        if (m_topo_window) m_topo_window->update_live_state(nid, state);
    }, Qt::QueuedConnection);
    connect(m_topo_controller, &TopoController::live_states_reset,
            this, [this](const TopoStateMap& states) {
        if (m_topo_window) m_topo_window->set_live_states(states);
    }, Qt::QueuedConnection);
    connect(m_topo_controller, &TopoController::history_ready,
            this, &MainWindow::on_topo_history_ready, Qt::QueuedConnection);
    connect(m_topo_controller, &TopoController::history_failed,
            this, &MainWindow::on_topo_history_failed, Qt::QueuedConnection);
    connect(m_topo_controller, &TopoController::worker_error, this, [this](const QString& message) {
        qWarning().noquote() << message;
        if (m_status_left) m_status_left->setToolTip(message);
    }, Qt::QueuedConnection);

    // 解析结果已由 CaptureController 排队投递到 GUI 线程(重建 dispatcher 无需重连)
    connect(m_capture, &CaptureController::parsed,
            this,      &MainWindow::on_parsed);
    setup_plugin_ui();       // 插件引擎 + 功能面板 dock + 插件菜单
    // 条目构建(GUI 侧):每帧提交拓扑输入 + 喂插件
    m_entry_builder.set_topo_controller(m_topo_controller);
    m_entry_builder.set_plugin_engine(m_plugin_engine);
    // 拓扑帧动画:EntryBuilder 转发 anim_events 到拓扑窗口(未打开/历史/隐藏时窗口侧自弃)
    m_entry_builder.set_anim_event_sink(
        [this](const QVector<TopoFrameAnimEvent>& events) {
            if (!m_topo_window) return;
            for (const TopoFrameAnimEvent& ev : events)
                m_topo_window->notify_frame_event(ev);
        });
    connect_plugin_feed();   // 插件引擎 → 主界面(跳帧/弹表格)
    connect(m_capture, &CaptureController::status_message,
            this,      &MainWindow::on_status_message);
    connect(m_capture, &CaptureController::error_occurred,
            this,      &MainWindow::on_error);
    connect(m_capture, &CaptureController::serial_resource_error,
            this,      &MainWindow::on_serial_resource_error);
    // 常驻托盘 + 串口拔插监视(轮询枚举差集,启动快照不通知,防抖确认才报)
    setup_tray();
    m_serial_watcher = new SerialPortWatcher(this);
    connect(m_serial_watcher, &SerialPortWatcher::ports_changed,
            this, &MainWindow::on_serial_ports_changed);
    m_serial_watcher->start();
    connect(m_capture, &CaptureController::progress_percent,
            this,      [this](int p) {
                m_status_left->setText(trl::L("回放进度: %1%").arg(p));
            });

    // 导出服务:格式选择 + 后台流式导出,进度/结果写状态栏
    m_export = new ExportService(this);
    connect(m_export, &ExportService::status_changed,
            this, [this](const QString& text) { m_status_left->setText(text); });

    m_flush_timer = new QTimer(this);
    connect(m_flush_timer, &QTimer::timeout, this, &MainWindow::on_flush_buffer);
    m_flush_timer->start(100);

    m_status_timer = new QTimer(this);
    connect(m_status_timer, &QTimer::timeout, this, &MainWindow::refresh_status_bar);
    m_status_timer->start(500);

    m_splitter_main->setStretchFactor(0, 6);
    m_splitter_main->setStretchFactor(1, 4);
    m_splitter_bottom->setStretchFactor(0, 5);
    m_splitter_bottom->setStretchFactor(1, 4);

    QPalette pal = m_table_packets->palette();
    pal.setColor(QPalette::Highlight, QColor(0x3d, 0x6f, 0x9f));
    pal.setColor(QPalette::HighlightedText, Qt::white);
    m_table_packets->setPalette(pal);
    // 注意:浅色/深色主题由 src/app/theme.cpp 全局应用(设置→外观 即时切换);
    // 不再在此设实例样式表,避免实例级 QSS 覆盖全局主题。

    setWindowTitle(QStringLiteral("BPLC STA Monitor v%1 — Wireshark style").arg(kAppVersion));
    setWindowIcon(QIcon(QStringLiteral(":/icons/app.png")));
    resize(1280, 800);
    m_status_left->setText(trl::L("Ready — Ctrl+E 开始捕获,Ctrl+L 清空"));

    // 恢复上次保存的显示过滤器(config.ini [general] filter)
    const QString saved_filter = appcfg::filter();
    if (!saved_filter.isEmpty() && m_edt_filter && m_model) {
        m_edt_filter->setText(saved_filter);
        m_model->set_display_filter(saved_filter);
    }

    // 启动时按配置自动检查更新(静默:无新版本不弹窗,有新版本显示"立即更新"按钮)
    if (appcfg::auto_check()) {
        QTimer::singleShot(0, this, [this]() { check_for_updates(true); });
    }

    // 支持拖放文件导入(按扩展名自动判定 .bin 回放 / .txt/.hex 裸 hex)
    setAcceptDrops(true);

    // 恢复停靠布局(示波器/插件 dock 位置与浮动状态);无存档时
    // 保持默认停靠。浮动单项配置与此并存,restoreState 优先
    const QByteArray dock_state =
        appcfg::settings().value(QStringLiteral("app/dock_state")).toByteArray();
    if (!dock_state.isEmpty()) restoreState(dock_state);
}

void MainWindow::closeEvent(QCloseEvent* event) {
    // 保存停靠布局供下次启动恢复
    appcfg::settings().setValue(QStringLiteral("app/dock_state"), saveState());
    QMainWindow::closeEvent(event);
}

MainWindow::~MainWindow() = default;

void MainWindow::build_ui() {
    m_toolbar = addToolBar(QStringLiteral("Main"));
    m_toolbar->setMovable(false);
    m_toolbar->setIconSize(QSize(16, 16));
    // 彩色多色字体图标 + 文字并排(固定配色,主题切换不重刷;禁用转灰)
    m_toolbar->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    auto set_btn_icon = [](QToolButton* btn, ToolbarIcon which) {
        btn->setIcon(toolbar_icons::icon(which));
        btn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    };

    m_btn_start = new QToolButton(m_toolbar); m_btn_start->setText(trl::L("开始"));       set_btn_icon(m_btn_start, ToolbarIcon::Start);    m_toolbar->addWidget(m_btn_start);
    m_btn_stop  = new QToolButton(m_toolbar); m_btn_stop->setText(trl::L("停止"));        set_btn_icon(m_btn_stop, ToolbarIcon::Stop);      m_toolbar->addWidget(m_btn_stop);
    m_btn_pause = new QToolButton(m_toolbar); m_btn_pause->setText(trl::L("暂停"));
    m_btn_pause->setCheckable(true);
    set_btn_icon(m_btn_pause, ToolbarIcon::Pause);
    // 暂停选中态:琥珀边框加淡底(深浅主题通用;图标 On 态另有琥珀描边底)
    m_btn_pause->setStyleSheet(QStringLiteral(
        "QToolButton:checked { border: 1px solid #f59e0b; border-radius: 8px;"
        " background-color: rgba(245, 158, 11, 0.18); }"));
    m_toolbar->addWidget(m_btn_pause);
    m_btn_clear = new QToolButton(m_toolbar);
    m_btn_clear->setObjectName(QStringLiteral("ClearButton"));
    m_btn_clear->setText(trl::L("清空"));
    set_btn_icon(m_btn_clear, ToolbarIcon::Clear);
    m_toolbar->addWidget(m_btn_clear);
    m_toolbar->addSeparator();
    m_btn_export = new QToolButton(m_toolbar);  m_btn_export->setText(trl::L("导出"));     set_btn_icon(m_btn_export, ToolbarIcon::Export);  m_toolbar->addWidget(m_btn_export);
    m_btn_settings = new QToolButton(m_toolbar);m_btn_settings->setText(trl::L("设置"));    set_btn_icon(m_btn_settings, ToolbarIcon::Settings); m_toolbar->addWidget(m_btn_settings);
    m_btn_topo = new QToolButton(m_toolbar);    m_btn_topo->setText(trl::L("拓扑"));        set_btn_icon(m_btn_topo, ToolbarIcon::Topology);  m_toolbar->addWidget(m_btn_topo);
    // 自动调整列宽:按内容自适应各列宽度
    auto* btn_autofit = new QToolButton(m_toolbar);
    btn_autofit->setText(trl::L("自动列宽"));
    set_btn_icon(btn_autofit, ToolbarIcon::AutoFit);
    btn_autofit->setToolTip(trl::L("按内容自动调整列表各列宽度"));
    connect(btn_autofit, &QToolButton::clicked, this, [this] {
        // 性能护栏:resizeColumnsToContents() → QTableView::sizeHintForColumn()
        // 会按 resizeContentsPrecision(默认 1000) 逐行回调 data(),而本模型
        // 的 data() 会 locate() 解码整条 PacketEntry(盘块 + 字段树,约 30 µs)。
        // 实测 14 列 × 1000 行 ≈ 460 ms 主线程阻塞,界面明显卡顿。
        // 列宽只需"当前看到的内容放得下",采样可见行数的 2 倍即可(约 70 行,
        // 实测 14 列 × 70 行 ≈ 20~90 ms)。上下限兜住:表不可见时 Qt 会把
        // bottom 退回 rowCount-1(全表扫描),固定上限 200 行保证最坏也快。
        // precision 只是上限,行数不足时 Qt 遍历到 actualBottom 即停,无越界。
        const int row_h = qMax(1, m_table_packets->verticalHeader()->defaultSectionSize());
        const int visible_rows = qMax(1, m_table_packets->viewport()->height() / row_h);
        m_table_packets->horizontalHeader()
            ->setResizeContentsPrecision(qBound(20, visible_rows * 2, 200));
        m_table_packets->resizeColumnsToContents();
    });
    m_toolbar->addWidget(btn_autofit);
    m_toolbar->addSeparator();
    m_toolbar->addWidget(new QLabel(trl::L("  显示过滤器:"), m_toolbar));
    m_edt_filter = new QLineEdit(m_toolbar);
    m_edt_filter->setPlaceholderText(trl::L("Beacon | sta-3 | f:万年历 | msg:Assoc | f+:calendar ..."));
    m_edt_filter->setToolTip(trl::L("普通词搜摘要等列;f:/msg: 按字段/消息名搜(中英均可),f+: 子串或名字。名字已归一化,搜 [0] 或位宽不命中名字。"));
    m_edt_filter->setMinimumWidth(180);
    m_toolbar->addWidget(m_edt_filter);
    m_btn_apply_filter = new QToolButton(m_toolbar);
    m_btn_apply_filter->setText(trl::L("应用"));
    set_btn_icon(m_btn_apply_filter, ToolbarIcon::Apply);
    m_toolbar->addWidget(m_btn_apply_filter);
    // 跳转帧序号:输入序号回车/点击跳转,直接定位到该帧(应用按钮右侧)
    m_toolbar->addWidget(new QLabel(trl::L("  跳转帧:"), m_toolbar));
    m_edt_goto = new QLineEdit(m_toolbar);
    m_edt_goto->setPlaceholderText(trl::L("帧序号"));
    m_edt_goto->setMinimumWidth(70);
    m_toolbar->addWidget(m_edt_goto);
    m_btn_goto = new QToolButton(m_toolbar);
    m_btn_goto->setText(trl::L("跳转"));
    set_btn_icon(m_btn_goto, ToolbarIcon::Goto);
    m_toolbar->addWidget(m_btn_goto);

    // 方块圆角布局:各大面板装进圆角方块容器,块内 8px 内边距,
    // 分割把手区 8px 即块间间隙,间隙露窗口底色与块底色分层
    auto make_card = [](QWidget* parent) -> QFrame* {
        auto* card = new QFrame(parent);
        card->setProperty("cardPane", true);
        auto* lay = new QVBoxLayout(card);
        lay->setContentsMargins(8, 8, 8, 8);
        lay->setSpacing(6);
        return card;
    };

    m_splitter_main = new QSplitter(Qt::Vertical, this);
    m_splitter_main->setHandleWidth(2);  // +样式两侧 margin 3px,块间总间隙 8px(见 theme.cpp)

    m_model = new PacketListModel(this);
    // L2:条目总数达到上限后新帧被丢弃 —— 状态栏明确提示,不静默
    connect(m_model, &PacketListModel::entry_limit_reached, this, [this](qint64 limit) {
        const QString msg = trl::L("包列表已达上限 %1 条,新帧不再加入(请清空或另存后重新捕获)").arg(limit);
        if (m_status_left) { m_status_left->setText(msg); m_status_left->setToolTip(msg); }
    });
    m_table_packets = new QTableView(m_splitter_main);
    m_table_packets->setModel(m_model);
    m_table_packets->setAlternatingRowColors(true);
    m_table_packets->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table_packets->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_table_packets->setSortingEnabled(true);
    m_table_packets->setShowGrid(false);
    m_table_packets->verticalHeader()->setVisible(false);
    m_table_packets->horizontalHeader()->setStretchLastSection(true);
    m_table_packets->setEditTriggers(QAbstractItemView::NoEditTriggers);

    QHeaderView* hh = m_table_packets->horizontalHeader();
    hh->resizeSection(PacketListModel::COL_INDEX,    60);
    hh->resizeSection(PacketListModel::COL_TIME,     120);
    hh->resizeSection(PacketListModel::COL_DELTA,    80);
    hh->resizeSection(PacketListModel::COL_ORIG_SRC, 70);
    hh->resizeSection(PacketListModel::COL_SOURCE,   100);
    hh->resizeSection(PacketListModel::COL_DEST,     100);
    hh->resizeSection(PacketListModel::COL_ORIG_DST, 70);
    hh->resizeSection(PacketListModel::COL_DIR,      44);
    hh->resizeSection(PacketListModel::COL_PROTOCOL, 70);
    hh->resizeSection(PacketListModel::COL_FRAME_TYPE, 90);
    hh->resizeSection(PacketListModel::COL_MSDU_TYPE, 140);
    hh->resizeSection(PacketListModel::COL_MSDU_SEQ, 90);
    hh->resizeSection(PacketListModel::COL_LENGTH,   60);

    auto* table_card = make_card(m_splitter_main);
    table_card->layout()->addWidget(m_table_packets);
    m_splitter_main->addWidget(table_card);

    m_splitter_bottom = new QSplitter(Qt::Horizontal, m_splitter_main);
    m_splitter_bottom->setHandleWidth(2);  // +样式两侧 margin 3px,块间总间隙 8px(见 theme.cpp)

    m_tree_protocol = new ProtocolTree(m_splitter_bottom);
    m_tree_protocol->setMinimumWidth(220);
    auto* tree_card = make_card(m_splitter_bottom);
    tree_card->layout()->addWidget(m_tree_protocol);

    // 字节视图整块:说明行在圆角块内顶部,下方两个文本区
    auto* hex_pane   = make_card(m_splitter_bottom);
    auto* hex_layout = static_cast<QVBoxLayout*>(hex_pane->layout());
    m_lbl_hex_title = new QLabel(trl::L("字节视图(十六进制,左偏移 + 中间 hex + 右侧 ASCII + RAW DATA):"),
                                 hex_pane);
    m_lbl_hex_title->setProperty("cardTitle", true);  // 块内标题,只加粗不另套框

    // 原始报文列:常显(无 checkbox/复制按钮),复制经右键菜单(0x 前缀可选)
    auto* hex_toolbar = new QWidget(hex_pane);
    auto* tl = new QHBoxLayout(hex_toolbar);
    tl->setContentsMargins(0, 0, 0, 0);
    tl->addStretch(1);

    m_split_hex = new QSplitter(Qt::Horizontal, hex_pane);
    m_split_hex->setHandleWidth(2);  // +样式两侧 margin 3px,块间总间隙 8px(见 theme.cpp)
    m_hex_view  = new HexView(hex_pane);
    m_raw_view  = new QPlainTextEdit(m_split_hex);
    m_raw_view->setObjectName(QStringLiteral("RawDataView"));
    m_raw_view->setReadOnly(true);
    m_raw_view->setLineWrapMode(QPlainTextEdit::NoWrap);
    QFont mono(QStringLiteral("Consolas"));
    mono.setStyleHint(QFont::Monospace);
    m_raw_view->setFont(mono);
    m_split_hex->addWidget(m_hex_view);
    m_split_hex->addWidget(m_raw_view);
    m_split_hex->setSizes({640, 480});

    hex_layout->addWidget(m_lbl_hex_title);
    hex_layout->addWidget(hex_toolbar);
    hex_layout->addWidget(m_split_hex, 1);

    // 右键复制:加 0x 前缀 / 纯 hex 两种方式
    m_raw_view->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_raw_view, &QWidget::customContextMenuRequested, this, [this](const QPoint& pos) {
        QMenu menu(m_raw_view);
        QAction* a0 = menu.addAction(trl::L("复制(含 0x 前缀)"));
        QAction* a1 = menu.addAction(trl::L("复制(纯 hex)"));
        QAction* a = menu.exec(m_raw_view->mapToGlobal(pos));
        if (!a || m_raw_bytes.isEmpty()) return;
        QString out;
        if (a == a0) {
            // 含 0x 前缀的 hex:基于 toHex 生成 "xx xx" 后统一加前缀,
            // 不做逐字节 char/unsigned 转换、也无循环内字符串分配
            QByteArray hex = m_raw_bytes.toHex(' ');   // "3c 1c 02"
            hex.replace(' ', " 0x");                    // "3c 0x1c 0x02"
            out = QStringLiteral("0x") + QString::fromLatin1(hex);
        } else if (a == a1) {
            out = QString::fromLatin1(m_raw_bytes.toHex(' '));
        }
        QApplication::clipboard()->setText(out);
    });

    m_splitter_bottom->addWidget(tree_card);
    m_splitter_bottom->addWidget(hex_pane);
    m_splitter_main->addWidget(m_splitter_bottom);

    // 信道示波器做成容器(dock):默认停靠顶部(工具栏下方、帧列表上方),
    // 可拖标题栏/双击独立展开为浮动窗口放大看,也可停靠四边;显隐与
    // 独立展开状态存配置,下次启动恢复。关闭按钮不给,显隐只走分析菜单,
    // 避免与菜单勾选不一致(同插件 dock 口径)。
    m_timeline = new ChannelTimeline(this);
    // 时基档位存配置:启动恢复,变化即存(控件侧落档 10us..5000s/格,长时捕获粗化上限按全程放宽)
    m_timeline->set_timebase_div_us(appcfg::channel_timeline_timebase_us());
    connect(m_timeline, &ChannelTimeline::timebase_changed, this,
            [](qint64 div_us) {
                appcfg::set_channel_timeline_timebase_us(div_us);
            });
    m_timeline_dock = new QDockWidget(trl::L("信道示波器"), this);
    m_timeline_dock->setObjectName(QStringLiteral("ChannelTimelineDock"));
    // 示波器内容装进圆角方块,四周留间隙与中央区块对齐;浮动时块随窗走
    auto* timeline_wrap = new QWidget(m_timeline_dock);
    auto* timeline_wrap_lay = new QVBoxLayout(timeline_wrap);
    timeline_wrap_lay->setContentsMargins(8, 4, 8, 4);
    timeline_wrap_lay->setSpacing(0);
    auto* timeline_card = make_card(timeline_wrap);
    timeline_card->layout()->addWidget(m_timeline);
    timeline_wrap_lay->addWidget(timeline_card);
    m_timeline_dock->setWidget(timeline_wrap);
    m_timeline_dock->setAllowedAreas(Qt::AllDockWidgetAreas);
    m_timeline_dock->setFeatures(QDockWidget::DockWidgetMovable |
                                 QDockWidget::DockWidgetFloatable);
    // 中央区四周留间隙露窗口底色,块与窗口边、与停靠区之间分层
    auto* central = new QWidget(this);
    auto* central_lay = new QVBoxLayout(central);
    central_lay->setContentsMargins(8, 4, 8, 8);
    central_lay->setSpacing(0);
    central_lay->addWidget(m_splitter_main);
    setCentralWidget(central);
    addDockWidget(Qt::TopDockWidgetArea, m_timeline_dock);
    m_timeline_dock->setVisible(appcfg::channel_timeline());
    if (appcfg::channel_timeline_floating()) {
        m_timeline_dock->setFloating(true);
        m_timeline_dock->resize(1100, 340);  // 独立展开默认放大显示
    }
    connect(m_timeline_dock, &QDockWidget::topLevelChanged, this,
            [this](bool floating) {
                appcfg::set_channel_timeline_floating(floating);
                if (m_act_timeline_float) {
                    const QSignalBlocker block(m_act_timeline_float);
                    m_act_timeline_float->setChecked(floating);
                }
                // 独立展开时若还是停靠条的矮高度,放大到可读尺寸
                if (floating && m_timeline_dock->height() < 260)
                    m_timeline_dock->resize(qMax(m_timeline_dock->width(), 1000), 340);
            });

    m_status_left = new QLabel(QStringLiteral("Ready"), this);
    // 三段文字统一垂直居中:只写水平对齐时垂直默认靠顶,
    // 右侧计数会比左侧状态与中间流水线文字高出一截
    m_status_left->setAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    m_status_mid = new QLabel(this);   // 状态栏中间:选中两行时间差(不干涉左侧串口状态)
    m_status_mid->setAlignment(Qt::AlignCenter);
    m_status_right = new QLabel(this);
    m_status_right->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    m_pipeline = new PipelineWidget(this);
    statusBar()->setMinimumHeight(38);  // 容纳流水线图标加标签两行,不裁底
    m_status_mid->setVisible(false);  // 平时流水线占中间,选中两行时时间差让位显示
    statusBar()->addWidget(m_status_left, 1);
    statusBar()->addWidget(m_pipeline, 1);
    statusBar()->addWidget(m_status_mid, 1);
    statusBar()->addPermanentWidget(m_status_right, 2);

    auto* menu_capture = menuBar()->addMenu(trl::L("捕获(&C)"));
    auto* act_start = menu_capture->addAction(trl::L("开始"));
    act_start->setShortcut(QKeySequence("Ctrl+E"));
    connect(act_start, &QAction::triggered, this, &MainWindow::on_start);
    auto* act_stop = menu_capture->addAction(trl::L("停止"));
    act_stop->setShortcut(QKeySequence("Ctrl+."));
    connect(act_stop, &QAction::triggered, this, &MainWindow::on_stop);
    auto* act_pause = menu_capture->addAction(trl::L("暂停"));
    act_pause->setShortcut(QKeySequence("Ctrl+P"));
    act_pause->setCheckable(true);
    connect(act_pause, &QAction::toggled, this, &MainWindow::on_pause);
    menu_capture->addSeparator();
    auto* act_clear = menu_capture->addAction(trl::L("清空"));
    act_clear->setShortcut(QKeySequence("Ctrl+L"));
    connect(act_clear, &QAction::triggered, this, &MainWindow::on_clear);
    menu_capture->addSeparator();
    auto* act_export = menu_capture->addAction(trl::L("导出..."));
    connect(act_export, &QAction::triggered, this, &MainWindow::on_export);

    auto* menu_analyze = menuBar()->addMenu(trl::L("分析(&A)"));
    auto* act_filt = menu_analyze->addAction(trl::L("应用显示过滤器"));
    act_filt->setShortcut(QKeySequence("Ctrl+F"));
    connect(act_filt, &QAction::triggered, this, &MainWindow::on_apply_filter);
    m_act_timeline = menu_analyze->addAction(trl::L("信道时间轴"));
    m_act_timeline->setCheckable(true);
    m_act_timeline->setChecked(m_timeline_dock && m_timeline_dock->isVisible());
    connect(m_act_timeline, &QAction::toggled, this, [this](bool on) {
        if (m_timeline_dock) m_timeline_dock->setVisible(on);
        appcfg::set_channel_timeline(on);
    });
    m_act_timeline_float = menu_analyze->addAction(trl::L("信道示波器独立展开"));
    m_act_timeline_float->setCheckable(true);
    m_act_timeline_float->setChecked(m_timeline_dock && m_timeline_dock->isFloating());
    connect(m_act_timeline_float, &QAction::toggled, this, [this](bool on) {
        if (!m_timeline_dock) return;
        if (on && !m_timeline_dock->isVisible()) {
            m_timeline_dock->setVisible(true);
            if (m_act_timeline) m_act_timeline->setChecked(true);
            appcfg::set_channel_timeline(true);
        }
        m_timeline_dock->setFloating(on);
    });

    // ---- 工具菜单:报文封装;MCP 相关项单独一个 MCP 菜单 ----
    auto* menu_tools = menuBar()->addMenu(trl::L("工具(&T)"));
    frame_wrap::add_to_menu(menu_tools, this);
    m_mcp_launcher = new McpLauncher(this);
    m_mcp_launcher->setup_menu(menuBar(), this);

    // ---- 帮助菜单:检查更新 / 关于 ----
    auto* menu_help = menuBar()->addMenu(trl::L("帮助(&H)"));
    auto* act_check = menu_help->addAction(trl::L("检查更新(&U)..."));
    connect(act_check, &QAction::triggered, this, [this]() {
        check_for_updates(false);   // 手动检查:无新版本也弹窗告知
    });
    // 检查更新结束(无论结果)在状态栏留痕;失败(网络/清单)时以保守文案提示。
    // 注意:不用 Qt::UniqueConnection + lambda(Qt6 断言要求成员函数指针)。
    connect(QSimpleUpdater::getInstance(), &QSimpleUpdater::checkingFinished,
            this, &MainWindow::on_check_finished);
    // 下载失败(目前仅安装包重命名失败一路):状态栏留痕 + 日志,供用户重试。
    connect(QSimpleUpdater::getInstance(), &QSimpleUpdater::downloadFailed,
            this, &MainWindow::on_download_failed);
    auto* act_about = menu_help->addAction(trl::L("关于(&A)"));
    connect(act_about, &QAction::triggered, this, [this]() {
        // 关于:作者/作者邮箱/版本;版本号是超链接,点击后在系统默认浏览器打开介绍页。
        // QMessageBox 的文本标签默认 openExternalLinks(true),RichText 里的 <a href>
        // 点击即走 QDesktopServices 打开浏览器,无需另接 linkActivated。
        const QString version_link =
            QStringLiteral("<a href=\"%1\">%2</a>").arg(kIntroPageUrl, kAppVersion);
        QMessageBox box(this);
        box.setIcon(QMessageBox::Information);
        box.setWindowTitle(trl::L("关于 BPLC STA Monitor"));
        box.setTextFormat(Qt::RichText);
        box.setText(
            QStringLiteral("<h3>%1 %2</h3>"
                           "<p>%3</p>"
                           "<table>"
                           "<tr><td><b>%4</b></td><td>%5</td></tr>"
                           "<tr><td><b>%6</b></td><td>%9</td></tr>"
                           "<tr><td><b>%7</b></td><td>%8</td></tr>"
                           "</table>")
                .arg(kModuleName, kAppVersion,
                     trl::L("BPLC/HRF 协议 STA 报文监控上位机(串口捕获 + 离线回放)。"),
                     trl::L("作者"), kAuthorName,
                     trl::L("版本"), trl::L("作者邮箱"), kAuthorEmail,
                     version_link));
        box.addButton(QMessageBox::Close);
        box.exec();
    });

    // 发现新版本时在菜单栏右上角显示的"立即更新"按钮(默认隐藏;VSCode 风格蓝底)
    m_btn_update = new QToolButton(this);
    m_btn_update->setText(trl::L("立即更新"));
    m_btn_update->setIcon(toolbar_icons::icon(ToolbarIcon::Update));
    m_btn_update->setIconSize(QSize(16, 16));
    m_btn_update->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    m_btn_update->setCursor(Qt::PointingHandCursor);
    m_btn_update->setToolTip(trl::L("发现新版本,点击下载安装"));
    m_btn_update->setStyleSheet(QStringLiteral(
        "QToolButton { color: #ffffff; background-color: #0e639c;"
        " border: none; border-radius: 8px; padding: 3px 10px; font-weight: bold; }"
        "QToolButton:hover { background-color: #1177bb; }"));
    m_btn_update->setVisible(false);
    menuBar()->setCornerWidget(m_btn_update, Qt::TopRightCorner);
    connect(m_btn_update, &QToolButton::clicked, this, [this]() {
        // 不用浏览器直接打开下载链接:重新检查一次更新,
        // 由更新器弹窗,确认后走内置下载器(安装包大小上限等保护照常生效)
        check_for_updates(false);
    });
}

void MainWindow::wire_signals() {
    connect(m_btn_start,       &QToolButton::clicked, this, &MainWindow::on_start);
    connect(m_btn_stop,        &QToolButton::clicked, this, &MainWindow::on_stop);
    connect(m_btn_pause,       &QToolButton::toggled, this, &MainWindow::on_pause);
    connect(m_btn_clear,       &QToolButton::clicked, this, &MainWindow::on_clear);
    connect(m_btn_export,      &QToolButton::clicked, this, &MainWindow::on_export);
    connect(m_btn_settings,    &QToolButton::clicked, this, &MainWindow::on_settings);
    connect(m_btn_topo,        &QToolButton::clicked, this, &MainWindow::open_topo_window);
    connect(m_btn_apply_filter, &QToolButton::clicked, this, &MainWindow::on_apply_filter);
    connect(m_edt_filter,      &QLineEdit::returnPressed, this, &MainWindow::on_apply_filter);
    connect(m_btn_goto,        &QToolButton::clicked, this, &MainWindow::on_goto);
    connect(m_edt_goto,        &QLineEdit::returnPressed, this, &MainWindow::on_goto);

    connect(m_table_packets, &QTableView::doubleClicked, this,
            [this](const QModelIndex& idx) {
                if (!m_model) return;
                m_model->activate_row(idx.row());  // 照常展示报文详情
                // 双击 → 强制历史追溯(冻结在该帧);即使是最新帧也不跟随实时
                PacketEntry e;
                if (m_model->entry_at(idx.row(), e)) {
                    enter_topo_history(e.index, e.epoch_ms);
                    // 插件 TOPO 联动:双击强制历史冻结(即使是最新帧)
                    if (m_plugin_engine)
                        m_plugin_engine->notify_frame_selected(e.index, true);
                }
            });
    connect(m_table_packets->selectionModel(), &QItemSelectionModel::currentRowChanged,
            this, [this](const QModelIndex& cur, const QModelIndex&) {
                if (cur.isValid() && m_model) m_model->activate_row(cur.row());
            });
    // 选中两行 → 计算跨行时间差显示在状态栏中间(NTB 优先,与本地差>3s 降级本地时间)
    connect(m_table_packets->selectionModel(), &QItemSelectionModel::selectionChanged,
            this, [this](const QItemSelection&, const QItemSelection&) {
                update_selection_delta();
            });

    connect(m_model, &PacketListModel::packet_activated, this, &MainWindow::on_row_activated);
    if (m_timeline) {
        connect(m_timeline, &ChannelTimeline::frame_clicked,
                this, &MainWindow::jump_packet_to_frame);
        connect(m_timeline, &ChannelTimeline::frame_hovered,
                this, &MainWindow::on_timeline_hovered);
    }
    connect(m_tree_protocol, &ProtocolTree::ranges_selected,
            this,           &MainWindow::on_ranges_selected);

    // 滚轮/拖拽滚动离开底部 → 暂停自动跟随;手动滚回底部 → 恢复跟随最新帧
    connect(m_table_packets->verticalScrollBar(), &QScrollBar::valueChanged,
            this, [this](int value) {
                m_follow_bottom =
                    (value >= m_table_packets->verticalScrollBar()->maximum());
                // 滚动预取:按视口首/尾可见行预加载其所在盘块及相邻块,保证丝滑
                if (m_model && m_model->rowCount() > 0) {
                    const int top = m_table_packets->rowAt(0);
                    const int bottom =
                        m_table_packets->rowAt(m_table_packets->viewport()->height() - 1);
                    if (top >= 0) m_model->ensure_loaded(top);
                    if (bottom >= 0 && bottom != top) m_model->ensure_loaded(bottom);
                }
            });
}

void MainWindow::on_start() {
    ReaderConfig init = CaptureController::load_config();
    const QString old_proto = appcfg::protocol();
    CommConfigDialog dlg(this, init);
    watch_dialog_ports(dlg);
    if (m_plugin_engine)
        connect(&dlg, &CommConfigDialog::theme_changed,
                m_plugin_engine, &LocalPluginEngine::notify_theme_changed);
    if (dlg.exec() != QDialog::Accepted) return;

    ReaderConfig cfg = dlg.config();
    CaptureController::save_config(cfg);

    // 协议下拉框变更确定后:提示「重启后生效,若点击开始则立即生效」;
    // 点「开始」→ 停止 + 清空 + 重建 dispatcher(用新协议立即生效)。
    if (appcfg::protocol() != old_proto && confirm_protocol_rebuild())
        rebuild_dispatcher();

    m_entry_builder.restart_delta_chain();
    m_tl_feeder.request_break();  // 新采集:信道时间轴起新段(旧帧保留回看)
    if (m_timeline) m_timeline->go_live();  // 实时串口回到跟随,新段数据不落在旧视图外
    m_capture->start(cfg);
    m_status_left->setText(QString("Running: %1")
        .arg(cfg.mode == ReaderMode::SerialPort
                ? QString("%1 @ %2,%3,%4,%5,%6")
                    .arg(cfg.serial_name)
                    .arg(cfg.baud_rate)
                    .arg(int(cfg.data_bits))
                    .arg(int(cfg.stop_bits))
                    .arg(int(cfg.parity))
                : cfg.file_path));
}

void MainWindow::on_stop() {
    m_capture->stop();
    m_status_left->setText(QStringLiteral("Stopped"));
}

void MainWindow::on_pause() {
    m_paused = m_btn_pause->isChecked();
    m_btn_pause->setText(m_paused ? trl::L("继续") : trl::L("暂停"));
    if (m_paused) m_status_left->setText(QStringLiteral("Paused"));
}

void MainWindow::on_clear() {
    m_model->clear_all();
    m_entry_builder.reset();
    {
        QMutexLocker lock(&m_pending_mutex);
        m_pending.clear();
    }
    if (FrameStatistics* stats = m_capture->statistics()) stats->reset();
    // 拓扑状态随报文清空(此前漏清会导致旧拓扑残留);回放日志/快照/回放水位同步清零
    if (m_topo_controller) m_topo_controller->clear();
    ++m_topo_request_id;
    m_topo_hist_active = false;
    if (m_topo_window) m_topo_window->show_live();
    m_tree_protocol->clear();
    if (m_timeline) m_timeline->clear();
    reset_timeline_segment();
    if (m_tl_hover_popup) m_tl_hover_popup->hide();
    m_tl_hover_index = -1;
    m_pipe_last_total = 0;
    m_pipe_fps = 0.0;
    m_stat_sample = stat_tiles::Sample{};
    update_stat_title();
    m_hex_view->clear();
    // RAW DATA 与 hex/协议树同属选中帧详情,清空时一并清显示与右键复制缓存
    if (m_raw_view) m_raw_view->clear();
    m_raw_bytes.clear();
    m_status_left->setText(QStringLiteral("Cleared"));
}

void MainWindow::on_export() {
    // 格式选择 + 后台流式导出见 ExportService;导出期间 on_flush_buffer 暂停 append
    m_export->export_model(this, m_model);
}

void MainWindow::on_settings() {
    ReaderConfig init = CaptureController::load_config();
    const QString old_proto = appcfg::protocol();
    CommConfigDialog dlg(this, init);
    watch_dialog_ports(dlg);
    if (m_plugin_engine)
        connect(&dlg, &CommConfigDialog::theme_changed,
                m_plugin_engine, &LocalPluginEngine::notify_theme_changed);
    if (dlg.exec() != QDialog::Accepted) return;
    CaptureController::save_config(dlg.config());
    if (appcfg::protocol() != old_proto && confirm_protocol_rebuild())
        rebuild_dispatcher();
    m_status_left->setText(trl::L("配置已保存(Ctrl+E 开始捕获)"));
}

/// @brief 协议下拉框变更后的提示;返回 true=立即生效(点「开始」),false=重启后生效
bool MainWindow::confirm_protocol_rebuild() {
    QMessageBox box(this);
    box.setIcon(QMessageBox::Information);
    box.setWindowTitle(trl::L("协议已更改"));
    box.setText(trl::L("协议已更改,重启后生效。若点击「开始」则立即生效。"));
    QPushButton* btn_apply = box.addButton(trl::L("开始"), QMessageBox::AcceptRole);
    box.addButton(trl::L("重启后生效"), QMessageBox::RejectRole);
    box.exec();
    return box.clickedButton() == btn_apply;
}

/// @brief 停止旧解析线程并重建 dispatcher(拖放导入/协议切换共用):
///        丢弃积压帧、重置 MSDU 重组与统计,按 config.ini 协议实例化新解析器
void MainWindow::reset_dispatcher() {
    m_tl_feeder.request_break();  // 协议切换/导入:信道时间轴起新段(清空路径已清轴则无操作)
    m_capture->reset_dispatcher();   // 丢弃积压帧 + 按 config.ini 新协议重建解析器
    if (m_plugin_engine) m_plugin_engine->reset_all();  // 新采集/回放:插件状态清零
}

/// @brief 协议切换立即生效:停止当前采集/回放 → 清空 → 用新协议重建解析器
void MainWindow::rebuild_dispatcher() {
    m_capture->stop();
    on_clear();                       // 清空列表/协议树/hex/统计(旧 dispatcher 仍在)
    reset_dispatcher();
    m_status_left->setText(trl::L("协议已立即生效(Ctrl+E 开始捕获)"));
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event) {
    if (event->mimeData()->hasUrls()) {
        const QList<QUrl> urls = event->mimeData()->urls();
        if (urls.size() == 1 && urls.first().isLocalFile()) {
            const QString ext = QFileInfo(urls.first().toLocalFile()).suffix().toLower();
            if (ext == QStringLiteral("bin") || ext == QStringLiteral("txt")
                || ext == QStringLiteral("hex") || ext == QStringLiteral("zip")) {
                event->acceptProposedAction();
                return;
            }
        }
    }
    event->ignore();
}

void MainWindow::dropEvent(QDropEvent* event) {
    const QList<QUrl> urls = event->mimeData()->urls();
    if (urls.isEmpty() || !urls.first().isLocalFile()) {
        event->ignore();
        return;
    }
    start_file_import(urls.first().toLocalFile());
    event->acceptProposedAction();
}

void MainWindow::start_file_import(const QString& path) {
    // 仅允许在停止状态导入;采集/回放运行中拒绝(避免打断正在进行的捕获)
    if (m_capture->is_running()) {
        QMessageBox::warning(this, trl::L("导入"),
                             trl::L("正在捕获/回放中,请先点击停止后再拖入文件"));
        return;
    }
    QString ext = QFileInfo(path).suffix().toLower();
    // ZIP 压缩包:按内层条目扩展名判模式(解压在读取层透明进行)
    if (ext == QStringLiteral("zip") || zipstream::is_zip_file(path)) {
        const QString inner = zipstream::first_supported_entry_name(path);
        ext = QFileInfo(inner).suffix().toLower();
    }
    ReaderConfig cfg = CaptureController::load_config();
    if (ext == QStringLiteral("bin")) {
        cfg.mode = ReaderMode::FilePlayback;
    } else if (ext == QStringLiteral("txt") || ext == QStringLiteral("hex")) {
        cfg.mode = ReaderMode::RawHex;
    } else {
        QMessageBox::warning(this, trl::L("导入"),
                             trl::L("不支持的文件类型(支持 .bin / .txt / .hex / .zip): %1").arg(path));
        return;
    }
    cfg.file_path = path;
    CaptureController::save_config(cfg);

    m_capture->stop();     // 停止旧采集/回放(abort 打断同步回放循环)
    on_clear();            // 清空列表/协议树/hex/统计
    reset_dispatcher();    // 重建解析器:丢弃旧回放积压帧 + 重置 MSDU 重组/统计
    m_capture->start(cfg);
    m_status_left->setText(QStringLiteral("Running: %1").arg(path));
}

void MainWindow::on_apply_filter() {
    const QString expr = m_edt_filter->text().trimmed();
    m_model->set_display_filter(expr);
    appcfg::set_filter(expr);              // 记忆到 config.ini,下次启动恢复
}

void MainWindow::on_goto() {
    if (!m_edt_goto) return;
    bool ok = false;
    const qint64 idx = m_edt_goto->text().trimmed().toLongLong(&ok);
    if (!ok || idx < 1) {
        m_status_left->setText(trl::L("跳转帧序号无效"));
        return;
    }
    jump_packet_to_frame(idx);
}

void MainWindow::enqueue_entry(PacketEntry&& e) {
    QMutexLocker lock(&m_pending_mutex);
    m_pending.append(std::move(e));
    m_pending_count.fetch_add(1, std::memory_order_relaxed);
}

void MainWindow::on_parsed(const PreparedEntryPtr& p) {
    if (m_paused || !p) return;
    // 条目已在解析线程预构建:这里只补序号/时间/Delta 并分发拓扑/插件
    enqueue_entry(m_entry_builder.build(*p, QDateTime::currentMSecsSinceEpoch()));
    // 高速灌帧(错协议解析跳过重活、极快)时,parsed 事件会把 100ms 的
    // flush timer 挤出事件队列,导致 pending 堆积到数万帧、一次性 flush 卡顿。
    // 达到阈值即同步 flush,把巨批摊平为小批,与国网正常解析的节奏一致。
    if (m_pending_count.load(std::memory_order_relaxed) >= 1000)
        on_flush_buffer();
}

void MainWindow::on_flush_buffer() {
    if (m_export->is_exporting()) return;   // 导出期间暂停 append 进模型,保证快照一致且线程安全
    QElapsedTimer flush_t;
    flush_t.start();
    QList<PacketEntry> snapshot;
    {
        QMutexLocker lock(&m_pending_mutex);
        if (m_pending.isEmpty()) return;
        snapshot.swap(m_pending);
        m_pending_count.store(0, std::memory_order_relaxed);
    }
    QVector<PacketEntry> entries;
    entries.reserve(snapshot.size());
    for (auto& e : snapshot) entries.append(std::move(e));
    QElapsedTimer append_t;
    append_t.start();
    const int batch_size = entries.size();
    feed_timeline(entries);
    m_model->append_packets(std::move(entries));
    const qint64 append_us = append_t.nsecsElapsed() / 1000;

    QElapsedTimer scroll_t;
    scroll_t.start();
    if (m_table_packets->model()->rowCount() > 0 && !m_paused && m_follow_bottom) {
        m_table_packets->scrollToBottom();
    }
    const qint64 scroll_us = scroll_t.nsecsElapsed() / 1000;
    // flush 耗时统计(主线程,每 10 批打一条,定位 UI 插入/滚动瓶颈)
    static qint64 flush_n = 0;
    static qint64 append_us_total = 0;
    static qint64 scroll_us_total = 0;
    ++flush_n;
    append_us_total += append_us;
    scroll_us_total += scroll_us;
    if (flush_n % 10 == 0) {
        QLOG_DEBUG() << "flush" << flush_n << "batches: append total"
                     << append_us_total / 1000 << "ms, scroll total"
                     << scroll_us_total / 1000 << "ms, batch"
                     << batch_size << "frames";
    }
}

namespace {
// 原始帧 hex 文本:每行 "偏移:  xx xx …"(16 字节/行,无 ASCII 列)
QString raw_frame_text(const QByteArray& w) {
    if (w.isEmpty()) return QString();
    QString s;
    for (int i = 0; i < w.size(); ++i) {
        if (i % 16 == 0)
            s += QStringLiteral("%1  ").arg(i, 4, 16, QChar('0'));
        s += QStringLiteral("%1 ")
                 .arg(quint8(w[i]), 2, 16, QChar('0'));
        if ((i % 16) == 15 || i == w.size() - 1)
            s += QLatin1Char('\n');
    }
    return s;
}
}  // namespace

void MainWindow::on_row_activated(const PacketEntry& e) {
    m_tree_protocol->show_packet(e);
    // 列表选中帧在示波器上同步标记(示波器点击跳帧后亦经此跟随)
    if (m_timeline) m_timeline->set_selected_frame(e.index);
    m_hex_view->set_data(e.raw_bytes);
    m_hex_view->highlight_range(-1, 0);
    // 原始串口帧(0x3C...0x3E)展示,便于复制调试(无 ASCII,带偏移索引)
    if (m_raw_view) {
        m_raw_bytes = e.raw_wire;
        m_raw_view->setPlainText(raw_frame_text(e.raw_wire));
    }
    // TOPO 历史回放调试:路由状态冻结,只更新到当前点击的帧
    update_topo_history(e.index, e.epoch_ms);
    // 插件 TOPO 联动:单击选中帧,插件按是否为最新帧决定 live/历史
    if (m_plugin_engine)
        m_plugin_engine->notify_frame_selected(e.index, false);
}

/// @brief 双击帧 → 强制进入历史追溯(冻结在该帧,不跟随实时)
/// @details 与 update_topo_history(单击启发式)不同:双击任何帧都进历史模式,
///          即使是最新帧也不 live 跟随;回到实时用"回到实时"按钮或单击最新帧。
void MainWindow::enter_topo_history(qint64 frame_index, qint64 frame_ms) {
    m_topo_hist_frame = frame_index;
    m_topo_hist_ms = frame_ms;
    m_topo_hist_active = true;  // 强制历史模式,不再 live
    if (!m_topo_window || !m_topo_window->isVisible())
        return;  // TOPO 窗口未打开:只记模式,打开时再重放同步
    replay_topo_history();
}

/// @brief 帧点击 → TOPO 回放/实时切换(点到最新帧 = 回到实时)
void MainWindow::update_topo_history(qint64 frame_index, qint64 frame_ms) {
    m_topo_hist_frame = frame_index;
    m_topo_hist_ms = frame_ms;
    m_topo_hist_active = (m_model && frame_index < m_model->total_count());
    if (!m_topo_window || !m_topo_window->isVisible())
        return;  // TOPO 窗口未打开:只记模式,打开时再重放同步
    if (!m_topo_hist_active) {
        on_topo_request_live();  // 最新帧直接回实时,不可等待一个会被历史态守卫丢弃的异步快照
        return;
    }
    replay_topo_history();
}

/// @brief 按 m_topo_hist_frame 重放拓扑日志,生成冻结快照并显示
/// @details 拓扑事件日志 + 信道观测日志 + 逐帧重启采样日志按帧序合并重放(见 replay_topo_logs):
///          增量回放只应用差量区间,目标帧更小时全量重建;普通数据帧触发的重启
///          只在采样日志里,此前只重放事件日志时会在历史模式里消失;单跳帧的信道观测
///          只在信道日志里,此前同样会消失。
void MainWindow::replay_topo_history() {
    if (!m_topo_window) return;
    const quint64 request_id = ++m_topo_request_id;
    if (m_topo_controller) m_topo_controller->request_history(request_id, m_topo_hist_frame, m_topo_hist_ms, m_topo_hist_active);
}

void MainWindow::on_topo_history_ready(quint64 request_id, qint64 target_frame, qint64 target_ms,
                                       bool active, const TopoStateMap& states) {
    if (request_id != m_topo_request_id || !m_topo_window) return;
    if (target_frame != m_topo_hist_frame || target_ms != m_topo_hist_ms) return;
    if (!active) {
        on_topo_request_live();
        return;
    }
    if (!m_topo_hist_active) return;
    m_topo_window->show_history(states, active, target_frame, target_ms);
}

void MainWindow::on_topo_history_failed(quint64 request_id, qint64 target_frame, qint64 target_ms,
                                        bool active, const QString& message) {
    if (request_id != m_topo_request_id || !m_topo_window) return;
    if (target_frame != m_topo_hist_frame || target_ms != m_topo_hist_ms) return;
    if (!active || !m_topo_hist_active) return;
    on_topo_request_live();
    if (m_status_left) {
        m_status_left->setToolTip(message);
        m_status_left->setText(trl::L("历史拓扑回放失败: ") + message);
    }
}

void MainWindow::on_topo_request_live() {
    ++m_topo_request_id;
    m_topo_hist_active = false;
    if (m_topo_window)
        m_topo_window->show_live();
    if (m_topo_controller)
        m_topo_controller->request_live_snapshot();
}

/// @brief TOPO 路由变更表双击某行 → 进入历史追溯并冻结在该行对应的帧
/// @details 同时主帧列表联动定位到该帧(选中+居中),方便查看上下报文,无需手动翻找
void MainWindow::on_topo_request_history(qint64 frame_index, qint64 frame_ms) {
    enter_topo_history(frame_index, frame_ms);
    jump_packet_to_frame(frame_index);
}

/// @brief 主帧列表定位到指定帧序号
/// @details 表格为插入序(无排序),可见行 = 帧序号 - 1(序号 1-based);
///          若有显示过滤会隐藏目标帧,先同步清除过滤(清空是同步的)再定位;
///          定位后选中该行并滚动居中,同时激活详情面板
void MainWindow::jump_packet_to_frame(qint64 frame_index) {
    if (!m_model || !m_table_packets || frame_index < 1)
        return;
    if (frame_index > m_model->total_count())
        return;
    // 有过滤时目标帧可能不可见:先清除(同步),保证能看到上下报文
    // 上下文;清除须明示,不悄悄改用户过滤(状态栏告知原过滤已清)
    if (m_edt_filter && !m_edt_filter->text().trimmed().isEmpty()) {
        const QString cleared = m_edt_filter->text().trimmed();
        m_edt_filter->clear();
        m_model->set_display_filter(QString());
        if (m_status_left)
            m_status_left->setText(
                trl::L("已清除显示过滤以定位帧 #%1(原过滤: %2)")
                    .arg(frame_index).arg(cleared));
    }
    const int row = int(frame_index - 1);
    if (row < 0 || row >= m_model->rowCount())
        return;
    const QModelIndex idx = m_model->index(row, 0);
    if (!idx.isValid())
        return;
    m_table_packets->selectionModel()->select(
        idx, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    m_table_packets->setCurrentIndex(idx);
    m_table_packets->scrollTo(idx, QAbstractItemView::PositionAtCenter);
    m_model->activate_row(row);
}

void MainWindow::on_ranges_selected(const QList<QPair<int, int>>& ranges,
                                    const QByteArray& copy_bytes) {
    m_hex_view->highlight_ranges(ranges);
    m_hex_view->set_copy_bytes(copy_bytes);
}

void MainWindow::check_for_updates(bool silent) {
    m_check_silent = silent;
    // 先经加速解析(区域识别 + 镜像探活)选出实际清单地址,再正式检查;
    // 每次检查重建解析器,避免上一次未完成的探活链与本次重叠。
    if (m_mirror_resolver) {
        m_mirror_resolver->disconnect(this);
        m_mirror_resolver->deleteLater();
    }
    m_mirror_resolver = new UpdateMirrorResolver(this);
    connect(m_mirror_resolver, &UpdateMirrorResolver::resolved,
            this, &MainWindow::on_mirror_resolved);
    m_mirror_resolver->resolve(appcfg::update_url());   // 更新地址来自 config.ini
}

void MainWindow::on_mirror_resolved(const QString& effectiveUrl, const QString& prefix) {
    m_last_check_url = effectiveUrl;
    auto* su = QSimpleUpdater::getInstance();
    su->setModuleVersion(effectiveUrl, kAppVersion);
    su->setModuleName(effectiveUrl, kModuleName);
    su->setNotifyOnUpdate(effectiveUrl, true);      // 有新版本 → 弹窗 + 显示"立即更新"按钮
    su->setNotifyOnFinish(effectiveUrl, !m_check_silent);   // 静默(启动):无新版本不弹窗
    su->setDownloadPrefix(effectiveUrl, prefix);   // 安装包下载地址同步走命中的代理前缀
    if (!m_check_silent)
        m_status_left->setText(trl::L("正在检查更新…"));
    su->checkForUpdates(effectiveUrl);
}

void MainWindow::on_check_finished(const QString& url) {
    const QString key = m_last_check_url.isEmpty() ? appcfg::update_url() : m_last_check_url;
    if (url != key) return;
    bool avail = QSimpleUpdater::getInstance()->getUpdateAvailable(url);
    if (m_btn_update)
        m_btn_update->setVisible(avail);   // 有新版本 → 显示"立即更新"按钮
    m_status_left->setText(
        avail ? trl::L("发现新版本,请点击右上角\"立即更新\"下载")
              : trl::L("检查更新完成:暂无可更新版本(若网络不可达请检查连接)"));
}

void MainWindow::on_download_failed(const QString& url, const QString& error) {
    const QString key = m_last_check_url.isEmpty() ? appcfg::update_url() : m_last_check_url;
    if (url != key) return;
    // Downloader 侧已弹过错误对话框;这里在状态栏留持久痕迹并记日志,避免
    // 对话框关掉后无从查证。更新仍可用,"立即更新"按钮保持可见,用户可重试。
    qWarning().noquote() << "Update download failed:" << error;
    m_status_left->setText(trl::L("更新下载失败: ") + error);
}

void MainWindow::on_status_message(const QString& s) {
    m_status_left->setText(trl::L("[状态] ") + s);
}

void MainWindow::on_error(const QString& e) {
    m_status_left->setText(trl::L("[错误] ") + e);
}

/// @brief 捕获状态同步到窗口标题栏与托盘悬浮提示
/// @details 标题后缀即任务栏按钮文字,任务栏悬浮缩略图标题同源;
///          托盘图标悬浮出多行明细。500ms 刷新周期调用,
///          文案未变不重复设置,避免任务栏闪烁。无帧(启动/清空后)
///          恢复原标题与托盘名。
void MainWindow::update_stat_title() {
    const QString base =
        QStringLiteral("BPLC STA Monitor v%1 — Wireshark style").arg(kAppVersion);
    const stat_tiles::Sample& sample = m_stat_sample;
    // 停止采集后不把零帧率停在标题上:恢复原标题
    const bool running = m_capture && m_capture->is_running();
    const QString suffix = running
        ? stat_tiles::format_title_suffix(sample) : QString();
    const QString title = suffix.isEmpty()
        ? base
        : QStringLiteral("%1 | %2").arg(base, suffix);
    if (windowTitle() != title) setWindowTitle(title);
    if (m_tray) {
        const QString tip = stat_tiles::format_tray_tooltip(
            QStringLiteral("BPLC STA Monitor"), sample);
        if (m_tray->toolTip() != tip) m_tray->setToolTip(tip);
    }
}

/// @brief 常驻托盘图标:系统通知载体(拔插/采集中断开),双击/菜单回主窗口
/// @details 托盘不可用(GNOME 无扩展等)时对象照常创建但不显示,
///          notify_user 回退状态栏;关闭主窗口行为不变(不最小化到托盘)。
void MainWindow::setup_tray() {
    m_tray = new QSystemTrayIcon(QIcon(QStringLiteral(":/icons/app.png")), this);
    m_tray->setToolTip(QStringLiteral("BPLC STA Monitor"));
    auto* menu = new QMenu(this);
    auto* act_show = menu->addAction(trl::L("显示主窗口"));
    connect(act_show, &QAction::triggered, this, [this]() {
        showNormal();
        raise();
        activateWindow();
    });
    auto* act_quit = menu->addAction(trl::L("退出"));
    connect(act_quit, &QAction::triggered, qApp, &QApplication::quit);
    m_tray->setContextMenu(menu);
    connect(m_tray, &QSystemTrayIcon::activated, this,
            [this](QSystemTrayIcon::ActivationReason reason) {
        if (reason == QSystemTrayIcon::DoubleClick
            || reason == QSystemTrayIcon::Trigger) {
            showNormal();
            raise();
            activateWindow();
        }
    });
    if (QSystemTrayIcon::isSystemTrayAvailable())
        m_tray->show();
}

/// @brief 系统通知:托盘 showMessage(Win 横幅/Linux 通知中心),
///        不支持时回退状态栏;状态栏始终留痕,通知消失后仍可查。
void MainWindow::notify_user(const QString& title, const QString& body, bool warning) {
    if (m_status_left) {
        m_status_left->setText(body);
        m_status_left->setToolTip(body);
    }
    if (m_tray && QSystemTrayIcon::isSystemTrayAvailable()
        && QSystemTrayIcon::supportsMessages()) {
        m_tray->showMessage(title, body,
                            warning ? QSystemTrayIcon::Warning
                                    : QSystemTrayIcon::Information,
                            6000);
    }
}

namespace {
/// @brief 拔插文案条目:口名 + 设备描述(描述为空只写口名)
QString serial_port_label(const SerialPortEntry& e) {
    return e.description.isEmpty()
        ? e.name
        : QStringLiteral("%1 (%2)").arg(e.name, e.description);
}
}  // namespace

/// @brief 串口拔插防抖确认 → 系统通知(开关关时不报;文案带口名+描述)
void MainWindow::on_serial_ports_changed(const SerialSnapshot& added,
                                         const SerialSnapshot& removed) {
    // 正在采集的口出现在移除列表即按断开处理:Windows 拔出可能只报
    // 权限错误或不报错,资源错误信号不一定来;停采集并通知(去重)
    if (m_capture && m_capture->is_running()) {
        for (const SerialPortEntry& e : removed) {
            if (e.name == m_capture->serial_name()) {
                on_serial_resource_error(e.name, QString(), 0);
                break;
            }
        }
    }
    if (!appcfg::serial_notify()) return;
    QStringList lines;
    for (const SerialPortEntry& e : added)
        lines.append(trl::L("串口已插入: %1").arg(serial_port_label(e)));
    for (const SerialPortEntry& e : removed)
        lines.append(trl::L("串口已拔出: %1").arg(serial_port_label(e)));
    if (lines.isEmpty()) return;
    const QString title = (!added.isEmpty() && !removed.isEmpty())
        ? trl::L("串口变化")
        : (!added.isEmpty() ? trl::L("串口已插入") : trl::L("串口已拔出"));
    notify_user(title, lines.join(QStringLiteral("\n")));
}

/// @brief 采集中串口资源错误(拔出/设备消失):停采集 + 通知 + 状态栏明示
/// @details 不受拔插通知开关控制:这是采集失败,必须让用户知道已停。
///          不自动重连(插回后由用户重新开始)。
void MainWindow::on_serial_resource_error(const QString& port_name,
                                         const QString& message,
                                         quint64 /*session*/) {
    if (m_capture) m_capture->stop();
    // 同一次拔出可能先经移除列表、再经资源错误两路到达,只通知一次
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (port_name == m_last_disconnect_port
        && now - m_last_disconnect_ms < 5000)
        return;
    m_last_disconnect_port = port_name;
    m_last_disconnect_ms = now;
    const QString body = message.isEmpty()
        ? trl::L("串口 %1 已断开,采集已停止").arg(port_name)
        : trl::L("串口 %1 已断开,采集已停止: %2").arg(port_name, message);
    notify_user(trl::L("串口已断开"), body, true);
}

/// @brief 通讯设置对话框开着时,串口列表随拔插自动刷新
void MainWindow::watch_dialog_ports(CommConfigDialog& dlg) {
    if (!m_serial_watcher) return;
    connect(m_serial_watcher, &SerialPortWatcher::snapshot_changed,
            &dlg, &CommConfigDialog::refresh_ports);
}

void MainWindow::refresh_status_bar() {
    auto* stats = m_capture->statistics();
    if (!stats) return;
    auto snap = stats->snapshot();
    using Key = FrameStatistics::Key;
    auto v = [&](Key k) { return snap.value(int(k), 0); };
    int total = 0;
    for (auto it = snap.begin(); it != snap.end(); ++it) total += it.value();
    m_status_right->setText(QString(
        "Total: %1  |  BEACON: %2  SOF: %3  ACK: %4  COORD: %5  |  Drop: %6  |  MSDU: %7")
        .arg(total)
        .arg(v(Key::KEY_BEACON_HPLC) + v(Key::KEY_BEACON_HRF))
        .arg(v(Key::KEY_SOF_HPLC)    + v(Key::KEY_SOF_HRF))
        .arg(v(Key::KEY_ACK_HPLC)    + v(Key::KEY_ACK_HRF))
        .arg(v(Key::KEY_COORD_HPLC)  + v(Key::KEY_COORD_HRF))
        .arg(v(Key::KEY_DROPPED))
        .arg(v(Key::KEY_MSDU_COMPLETE)));

    // 流水线采样:最新帧号取模型总数,帧率由总数差分平滑,队列为待入表深度
    if (m_pipeline) {
        const qint64 total_frames = m_model ? m_model->total_count() : 0;
        const qint64 now_ms = QDateTime::currentMSecsSinceEpoch();
        if (m_pipe_last_ms > 0 && now_ms > m_pipe_last_ms) {
            double inst = double(total_frames - m_pipe_last_total) * 1000.0
                          / double(now_ms - m_pipe_last_ms);
            if (inst < 0.0) inst = 0.0;  // 清空后总数回落,不产生负帧率
            m_pipe_fps = m_pipe_fps * 0.6 + inst * 0.4;
        }
        m_pipe_last_total = total_frames;
        m_pipe_last_ms = now_ms;
        m_pipeline->set_sample(
            total_frames > 0 ? total_frames : -1, m_pipe_fps,
            m_pending_count.load(std::memory_order_relaxed),
            v(Key::KEY_DROPPED),
            m_capture && m_capture->is_running(), m_paused);
    }
    m_stat_sample.fps = m_pipe_fps;
    m_stat_sample.captured = m_model ? m_model->total_count() : 0;
    m_stat_sample.dropped = v(Key::KEY_DROPPED);
    update_stat_title();
}

/// @brief 信道时间轴段状态归零(清空时调用;下一帧从新段相对零点计)
void MainWindow::reset_timeline_segment() { m_tl_feeder.reset(); }

/// @brief 一批帧喂信道时间轴:按帧间实际间隔的相对时间落点
/// @details 段首帧为相对零点,后续帧位置由条目 Delta/NTB 锚点展开
///          (见 channel_timeline::Feeder),接收墙钟与回放到达速率不
///          参与:回放快放不压缩轴,实时捕获同样自首帧相对增长。
///          载波帧按物理层时序(phy_timing.h)给前导/实心/预留尾,无线帧宽为
///          frame_len 换算的信道占用耗时;高为总帧长字节数比例(满刻度 2096
///          字节)。载波有时序 ACK 按实心帧计占用,无线 ACK 只作标记不计占用。
///          在 on_flush_buffer 批量调用,导出暂停期间随
///          pending 延后,与帧列表保持同步。
void MainWindow::feed_timeline(const QVector<PacketEntry>& entries) {
    if (!m_timeline) return;
    using namespace channel_timeline;
    for (const PacketEntry& e : entries) {
        bool pb_crc_bad = false;
        for (bool ok : e.mpdu.pb_crc_oks) pb_crc_bad = pb_crc_bad || !ok;
        for (const SofStationPb& st : e.mpdu.sof_stations)
            for (bool ok : st.pb_crc_oks) pb_crc_bad = pb_crc_bad || !ok;
        const bool good = e.accepted
            && !(e.mpdu.fch_crc_checked && !e.mpdu.fch_crc_ok)
            && !pb_crc_bad;
        Feeder::Input in;
        in.delta_us = e.delta_us;
        in.is_ntb = e.meta.frame_ts_is_ntb;
        in.timestamp = e.meta.timestamp;
        in.seg_start = e.meta.seg_start;
        in.good = good;
        const Feeder::Placement pl = m_tl_feeder.place(in);
        if (pl.break_before && !m_timeline->model().empty())
            m_timeline->segment_break();

        Frame fr;
        fr.frame_index = e.index;
        fr.start_us = pl.start_us;
        fr.medium = e.meta.is_rf ? Medium::Wireless : Medium::Carrier;
        fr.duration_us = duration_us_from_frame_len(e.mpdu.frame_len, fr.medium);
        // 载波物理层时序(phy_timing.h):落点按 FC 起点,矩形起点让出前导;
        // 实心段 = 前导+FC+载荷,SOF 帧长剩余为浅色预留尾(不计占用)。
        // 无线/未知标准沿用帧长口径(整段实心)
        const phy_timing::Timing pt =
            phy_timing::compute(e.protocol, e.mpdu, e.meta);
        if (pt.valid) {
            fr.lead_us = std::llround(pt.pre_us);
            fr.air_us = std::llround(pt.air_us());
            fr.duration_us = std::max<qint64>(
                fr.air_us, std::llround(pt.pre_us + pt.reserve_end_us()));
        }
        fr.total_len_bytes = quint32(e.raw_bytes.size());  // 总帧长定矩形高
        switch (static_cast<MpduFrameType>(e.mpdu.frame_type)) {
            case MpduFrameType::Beacon: fr.frame_type = FrameType::Beacon; break;
            case MpduFrameType::Sof:    fr.frame_type = FrameType::Sof;    break;
            case MpduFrameType::Ack:    fr.frame_type = FrameType::Ack;    break;
            case MpduFrameType::Coord:  fr.frame_type = FrameType::Coord;  break;
            case MpduFrameType::Search: fr.frame_type = FrameType::Search; break;
            case MpduFrameType::Switch: fr.frame_type = FrameType::Switch; break;
            default:                    fr.frame_type = FrameType::Other;  break;
        }
        // 载波 SACK 有实际宽度(前导+FC)且不在 SOF 实心段内,按实心帧计占用;
        // 无线 SACK 已含在 SOF 帧长里,仍只作标记
        fr.is_ack = fr.frame_type == FrameType::Ack && !pt.valid;
        fr.is_error = !e.accepted
                      || (e.mpdu.fch_crc_checked && !e.mpdu.fch_crc_ok)
                      || pb_crc_bad;
        fr.src = e.mpdu.src_tei;
        fr.dst = e.mpdu.dst_tei;
        fr.nid = e.mpdu.net_id;
        fr.epoch_ms = e.epoch_ms;  // 墙钟仅作段起始时刻标注,不决定落点
        m_timeline->append_frame(fr);
        // CCO 时隙规划:信标周期起点 = 本信标落点(FC 起点 ≈ BTS)+(起始 NTB − BTS)
        // 错误/拒收信标(帧控制或物理块 CRC 错)不建周期:规划字段不可信
        if (fr.frame_type == FrameType::Beacon && e.beacon.slot_plan.present && !fr.is_error) {
            const qint64 dn = qint64(qint32(e.beacon.slot_plan.period_start_ntb -
                                            e.mpdu.beacon_timestamp));
            const quint64 mac = e.beacon.slot_plan.cco_mac
                                    ? e.beacon.slot_plan.cco_mac
                                    : e.mpdu.beacon_cco_mac;  // 国网载荷头 CCO MAC
            m_timeline->append_slot_period(e.mpdu.net_id,
                                           pl.start_us + qint64(std::llround(double(dn) * 0.04)),  // NTB 25 MHz → µs 四舍五入
                                           e.beacon.slot_plan, mac);
        }
        // 标题/托盘物理参数锁存:检测到即固定,异媒介帧不清值,
        // 只有捕获到新有效参数才覆盖,清空重置(见 on_clear)
        stat_tiles::latch_physical(
            m_stat_sample, e.meta.is_rf,
            static_cast<MpduFrameType>(e.mpdu.frame_type),
            e.meta.channel, e.mpdu.mcs, e.meta.option);

    }
}

/// @brief 示波器悬浮停留:出该帧字段树浮窗(摘要头 + 复用 ProtocolTree
///        构建的字段树,限高可滚;同帧缓存不重建,控件侧 150ms 防抖)
void MainWindow::on_timeline_hovered(qint64 frame_index) {
    if (!m_tl_hover_popup) {
        m_tl_hover_popup = new RoundedPopup(this);
        auto* layout = new QVBoxLayout(m_tl_hover_popup);
        layout->setContentsMargins(8, 8, 8, 8);
        layout->setSpacing(4);
        m_tl_hover_head = new QLabel(m_tl_hover_popup);
        m_tl_hover_tree = new ProtocolTree(m_tl_hover_popup);
        m_tl_hover_tree->setMinimumSize(460, 200);
        m_tl_hover_tree->setMaximumSize(560, 380);  // 限高,树内滚动
        layout->addWidget(m_tl_hover_head);
        layout->addWidget(m_tl_hover_tree);
        m_tl_hover_hide = new QTimer(this);
        m_tl_hover_hide->setSingleShot(true);
        connect(m_tl_hover_hide, &QTimer::timeout,
                m_tl_hover_popup, &QWidget::hide);
        // 鼠标移入浮窗可滚动看树,不自动隐藏;移出后短延时隐藏
        m_tl_hover_popup->installEventFilter(this);
    }
    if (frame_index != m_tl_hover_index) {
        m_tl_hover_index = frame_index;
        // 摘要头加字段树:建树是 GUI 对象只能主线程;冷盘块的解压解码
        // 移工作线程,回来时帧已变或已清空(会话号变)则丢弃不乱序上屏
        auto show_entry = [this](const PacketEntry& e) {
            QStringList lines;
            lines << trl::L("帧 #%1 %2 %3")
                         .arg(e.index)
                         .arg(e.mpdu.frame_type_name(),
                              trl::L(e.meta.is_rf ? "无线" : "载波"));
            // 起始时间与表格 Time 列同源同格式,悬浮帧与列表行对得上
            lines << trl::L("时间 %1").arg(
                e.meta.frame_time.isValid()
                    ? e.meta.frame_time.toString(QStringLiteral("HH:mm:ss.zzz"))
                    : QStringLiteral("%1 s").arg(e.epoch_ms / 1000.0, 0, 'f', 6));
            lines << trl::L("源 %1 目的 %2 网络 %3")
                         .arg(e.mpdu.src_tei)
                         .arg(e.mpdu.dst_tei)
                         .arg(QString::number(e.mpdu.net_id, 16));
            const QString summary = e.msdu.present ? e.msdu.summary
                                                   : e.beacon.summary;
            if (!summary.isEmpty()) lines << summary;
            if (!e.accepted && !e.reason.isEmpty()) lines << e.reason;
            // 时序可信度:估算/多站点/帧长不符/非精确帧与精确帧同色绘制、同等计占用,只在此标注
            if (const char* note = phy_timing::note_text(phy_timing::note_of(
                    phy_timing::compute(e.protocol, e.mpdu, e.meta), e.protocol, e.mpdu.version)))
                lines << trl::L(note);
            m_tl_hover_head->setText(lines.join(QLatin1Char('\n')));
            m_tl_hover_tree->show_packet(e);
            m_tl_hover_popup->adjustSize();
        };
        const auto plan = m_model ? m_model->plan_entry_fetch(frame_index)
                                  : PacketListModel::EntryFetchPlan{};
        if (plan.ready) {
            show_entry(plan.entry);
        } else if (plan.valid && !plan.block_path.isEmpty()) {
            m_tl_hover_head->setText(trl::L("帧 #%1").arg(frame_index));
            m_tl_hover_tree->clear();
            auto* watcher = new QFutureWatcher<PacketEntry>(this);
            connect(watcher, &QFutureWatcher<PacketEntry>::finished, this,
                    [this, watcher, plan, show_entry] {
                        const PacketEntry e = watcher->result();
                        watcher->deleteLater();
                        if (m_tl_hover_index != plan.frame_index || !m_model ||
                            m_model->session_id() != plan.session ||
                            e.index != plan.frame_index)
                            return;  // 过期:悬浮已移走或已清空
                        show_entry(e);
                    });
            watcher->setFuture(QtConcurrent::run([plan] {
                PacketEntry e;
                PacketListModel::fetch_entry_from_block(plan, e);
                return e;
            }));
        } else {
            m_tl_hover_head->setText(trl::L("帧 #%1").arg(frame_index));
            m_tl_hover_tree->clear();
        }
    }
    m_tl_hover_popup->adjustSize();
    // 浮窗定位:光标右下,超出屏幕则翻到左/上
    QPoint pos = QCursor::pos() + QPoint(14, 18);
    const QRect screen =
        QGuiApplication::screenAt(QCursor::pos())
            ? QGuiApplication::screenAt(QCursor::pos())->availableGeometry()
            : QRect(pos, m_tl_hover_popup->size());
    if (pos.x() + m_tl_hover_popup->width() > screen.right())
        pos.setX(QCursor::pos().x() - m_tl_hover_popup->width() - 14);
    if (pos.y() + m_tl_hover_popup->height() > screen.bottom())
        pos.setY(QCursor::pos().y() - m_tl_hover_popup->height() - 18);
    m_tl_hover_popup->move(pos);
    m_tl_hover_popup->show();
    m_tl_hover_hide->start(6000);
}

bool MainWindow::eventFilter(QObject* watched, QEvent* event) {
    if (watched == m_tl_hover_popup) {
        if (event->type() == QEvent::Enter) {
            m_tl_hover_hide->stop();
            return true;
        }
        if (event->type() == QEvent::Leave) {
            m_tl_hover_hide->start(600);
            return true;
        }
    }
    return QMainWindow::eventFilter(watched, event);
}

void MainWindow::update_selection_delta() {
    if (!m_status_mid || !m_model || !m_table_packets) return;
    // 状态栏中间互斥:选中两行显示时间差,否则恢复流水线动画
    auto show_delta = [this](bool on) {
        m_status_mid->setVisible(on);
        if (m_pipeline) m_pipeline->setVisible(!on);
        if (!on) m_status_mid->clear();
    };
    const QModelIndexList rows = m_table_packets->selectionModel()->selectedRows();
    if (rows.size() != 2) { show_delta(false); return; }
    int r0 = rows[0].row(), r1 = rows[1].row();
    if (r0 > r1) { const int t = r0; r0 = r1; r1 = t; }
    PacketEntry a, b;
    if (!m_model->entry_at(r0, a) || !m_model->entry_at(r1, b)) { show_delta(false); return; }

    // NTB 差(µs):帧内 NTB 为 40ns/tick → tick×40/1000 µs(qint32 差,回绕安全)
    const qint64 ntb_delta_us =
        (qint64)(qint32)(b.meta.timestamp - a.meta.timestamp) * 40 / 1000;
    const qint64 ntb_delta_ms = ntb_delta_us / 1000;
    const qint64 local_delta_ms = b.epoch_ms - a.epoch_ms;   // 本地接收时间差(ms)

    // 优先 NTB;NTB 差与本地时间差偏差 ≥3s 时 NTB 不可信(回绕/跳变)→ 降级本地时间
    const bool use_ntb = qAbs(local_delta_ms - ntb_delta_ms) < 3000;
    const qint64 us = use_ntb ? ntb_delta_us : local_delta_ms * 1000;

    // 格式化:µs / ms / s 自适应
    QString v;
    const bool neg = us < 0;
    const qint64 au = neg ? -us : us;
    if (au < 1000)          v = QStringLiteral("%1 µs").arg(au);
    else if (au < 1000000)  v = QStringLiteral("%1 ms").arg(au / 1000.0, 0, 'f', 3);
    else                    v = QStringLiteral("%1 s").arg(au / 1000000.0, 0, 'f', 6);
    if (neg) v.prepend(QLatin1Char('-'));
    const QString src = use_ntb ? QStringLiteral("NTB") : trl::L("本地时间");
    m_status_mid->setText(QStringLiteral("ΔT: %1 (%2)").arg(v, src));
    show_delta(true);
}

void MainWindow::open_topo_window() {
    if (!m_topo_window) {
        m_topo_window = new TopoWindow(this);
        if (m_topo_controller) m_topo_controller->request_live_snapshot();
        connect(m_topo_window, &TopoWindow::request_live,
                this, &MainWindow::on_topo_request_live);
        connect(m_topo_window, &TopoWindow::request_history,
                this, &MainWindow::on_topo_request_history);
    }
    // 按当前模式同步:历史回放中打开 → 重放冻结快照;否则实时
    if (m_topo_hist_active)
        replay_topo_history();
    else
        m_topo_window->show_live();
    m_topo_window->show();
    m_topo_window->raise();
    m_topo_window->activateWindow();
}
namespace {
// 中→英注册(文件级,仅新增条目;菜单/状态等通用条目见 src/common/i18n.cpp 内置词典)
struct I18nRegMainWindow {
    I18nRegMainWindow() {
        trl::register_en("工具(&T)", "Tools(&T)");
        trl::register_en("导出", "Export");
        trl::register_en("设置", "Settings");
        trl::register_en("应用", "Apply");
        trl::register_en("继续", "Resume");
        trl::register_en("作者邮箱", "Author email");
        trl::register_en("[错误] ", "[Error] ");
        trl::register_en("历史拓扑回放失败: ", "Failed to replay topology history: ");
        trl::register_en("  显示过滤器:", "  Display Filter:");
        trl::register_en("字节视图(十六进制,左偏移 + 中间 hex + 右侧 ASCII + RAW DATA):",
                         "Byte view (hex, left offset + middle hex + right ASCII + RAW DATA):");
        trl::register_en("复制(含 0x 前缀)", "Copy (with 0x prefix)");
        trl::register_en("复制(纯 hex)", "Copy (plain hex)");
        trl::register_en("回放进度: %1%", "Replay progress: %1%");
        trl::register_en("包列表已达上限 %1 条,新帧不再加入(请清空或另存后重新捕获)",
                         "Packet list reached its limit of %1 entries; new frames are no longer added (clear or save, then capture again)");
        trl::register_en("立即更新", "Update Now");
        trl::register_en("发现新版本,点击下载安装", "New version available, click to download");
        trl::register_en("发现新版本,请点击右上角\"立即更新\"下载",
                         "New version found, click [Update Now] at top-right to download");
        trl::register_en("更新下载失败: ", "Update download failed: ");
        trl::register_en("协议已更改", "Protocol changed");
        trl::register_en("协议已更改,重启后生效。若点击「开始」则立即生效。",
                         "Protocol changed. Takes effect after restart, or click [Start] to apply immediately.");
        trl::register_en("重启后生效", "Apply after restart");
        trl::register_en("协议已立即生效(Ctrl+E 开始捕获)", "Protocol applied immediately (Ctrl+E to start capture)");
        trl::register_en("本地时间", "Local time");
        trl::register_en("拓扑", "Topology");
        trl::register_en("自动列宽", "Auto fit");
        trl::register_en("按内容自动调整列表各列宽度", "Auto-resize all columns to fit their content");
        trl::register_en("  跳转帧:", "  Goto Frame:");
        trl::register_en("跳转", "Goto");
        trl::register_en("跳转帧序号无效", "Invalid frame index");
        trl::register_en("帧序号", "Frame index");
        trl::register_en("Ready — Ctrl+E 开始捕获,Ctrl+L 清空", "Ready — Ctrl+E to start capture, Ctrl+L to clear");
        trl::register_en("暂停", "Pause");
        trl::register_en("清空", "Clear");
        trl::register_en("捕获(&C)", "Capture(&C)");
        trl::register_en("导出...", "Export...");
        trl::register_en("分析(&A)", "Analyze(&A)");
        trl::register_en("应用显示过滤器", "Apply Display Filter");
        trl::register_en("普通词搜摘要等列;f:/msg: 按字段/消息名搜(中英均可),f+: 子串或名字。名字已归一化,搜 [0] 或位宽不命中名字。",
                         "Plain terms search summary columns; f:/msg: search field/message names (zh or en), f+: substring or name. Names are normalized; [0] or bit widths do not match names.");
        trl::register_en("Beacon | sta-3 | f:万年历 | msg:Assoc | f+:calendar ...",
                         "Beacon | sta-3 | f:calendar | msg:Assoc | f+:calendar ...");
        trl::register_en("帮助(&H)", "Help(&H)");
        trl::register_en("检查更新(&U)...", "Check for Updates(&U)...");
        trl::register_en("关于(&A)", "About(&A)");
        trl::register_en("关于 BPLC STA Monitor", "About BPLC STA Monitor");
        trl::register_en("BPLC/HRF 协议 STA 报文监控上位机(串口捕获 + 离线回放)。", "BPLC/HRF Protocol STA Packet Monitor (Serial Capture + Offline Replay).");
        trl::register_en("配置已保存(Ctrl+E 开始捕获)", "Settings saved (Ctrl+E to start capture)");
        trl::register_en("导入", "Import");
        trl::register_en("正在捕获/回放中,请先点击停止后再拖入文件", "Capture/replay in progress, please stop it before dropping files");
        trl::register_en("不支持的文件类型(支持 .bin / .txt / .hex / .zip): %1", "Unsupported file type (supports .bin / .txt / .hex / .zip): %1");
        trl::register_en("正在检查更新…", "Checking for updates…");
        trl::register_en("检查更新完成:暂无可更新版本(若网络不可达请检查连接)", "Update check complete: no new version available (check your connection if the network is unreachable)");
        trl::register_en("[状态] ", "[Status] ");
        trl::register_en("显示主窗口", "Show Main Window");
        trl::register_en("退出", "Quit");
        trl::register_en("串口已插入: %1", "Serial port plugged in: %1");
        trl::register_en("串口已拔出: %1", "Serial port unplugged: %1");
        trl::register_en("串口已插入", "Serial port plugged in");
        trl::register_en("串口已拔出", "Serial port unplugged");
        trl::register_en("串口变化", "Serial ports changed");
        trl::register_en("串口已断开", "Serial port disconnected");
        trl::register_en("串口 %1 已断开,采集已停止",
                         "Serial port %1 disconnected, capture stopped");
        trl::register_en("串口 %1 已断开,采集已停止: %2",
                         "Serial port %1 disconnected, capture stopped: %2");
        trl::register_en("已清除显示过滤以定位帧 #%1(原过滤: %2)",
                         "Display filter cleared to locate frame #%1 (was: %2)");
        trl::register_en("信道时间轴", "Channel Timeline");
        trl::register_en("信道示波器", "Channel Oscilloscope");
        trl::register_en("信道示波器独立展开", "Float Channel Oscilloscope");
        trl::register_en("帧 #%1 %2 %3", "Frame #%1 %2 %3");
        trl::register_en("时间 %1", "Time %1");
        trl::register_en("源 %1 目的 %2 网络 %3",
                         "Source %1 Destination %2 Network %3");
        trl::register_en("时序:载荷按帧长估算(无符号数字段)",
                         "Timing: payload estimated from frame length (no symbol count field)");
        trl::register_en("时序:多站点帧,只画前导+帧控制,其余为预留",
                         "Timing: multi-station frame, only preamble + frame control drawn, rest reserved");
        trl::register_en("时序:帧长与预期尾段不符",
                         "Timing: frame length does not match expected tail");
        trl::register_en("时序:标准版本号为保留值,按协议族估画",
                         "Timing: reserved standard version, drawn by protocol family");
        trl::register_en("时序:前导符号数帧内未携带,按 13 个计",
                         "Timing: preamble symbol count not carried, assumed 13");
    }
};
const I18nRegMainWindow g_i18n_reg_mainwindow;
}  // namespace

// =====================================================================
// 插件系统:主界面调用插件,展示各插件功能界面
// =====================================================================
void MainWindow::setup_plugin_ui() {
    register_plugin_panel_i18n();  // 先注册翻译,再 trl::L("插件"...)
    m_plugin_engine = new LocalPluginEngine(this);
    connect(m_plugin_engine, &LocalPluginEngine::plugin_loaded,
            this, &MainWindow::on_plugin_loaded, Qt::QueuedConnection);

    // 插件功能面板 dock(每个插件一个 tab,右置)
    m_plugin_dock = new QDockWidget(trl::L("插件"), this);
    m_plugin_dock->setObjectName(QStringLiteral("PluginDock"));
    m_plugin_tabs = new QTabWidget(m_plugin_dock);
    // 插件面板同口径装进圆角方块,四周留间隙
    auto* plugin_wrap = new QWidget(m_plugin_dock);
    auto* plugin_wrap_lay = new QVBoxLayout(plugin_wrap);
    plugin_wrap_lay->setContentsMargins(4, 4, 8, 8);
    plugin_wrap_lay->setSpacing(0);
    auto* plugin_card = new QFrame(plugin_wrap);
    plugin_card->setProperty("cardPane", true);
    auto* plugin_card_lay = new QVBoxLayout(plugin_card);
    plugin_card_lay->setContentsMargins(8, 8, 8, 8);
    plugin_card_lay->setSpacing(6);
    plugin_card_lay->addWidget(m_plugin_tabs);
    plugin_wrap_lay->addWidget(plugin_card);
    m_plugin_dock->setWidget(plugin_wrap);
    m_plugin_dock->setVisible(false);
    addDockWidget(Qt::RightDockWidgetArea, m_plugin_dock);
    // 去掉关闭按钮:面板显隐只由菜单「显示插件面板」控制,避免 dock 自带
    // 关闭按钮与菜单勾选状态不一致。
    m_plugin_dock->setFeatures(QDockWidget::DockWidgetMovable |
                               QDockWidget::DockWidgetFloatable);

    // 插件菜单
    auto* menu_plugin = menuBar()->addMenu(trl::L("插件(&G)"));
    auto* act_dir = menu_plugin->addAction(trl::L("插件目录(&D)..."));
    connect(act_dir, &QAction::triggered, this, &MainWindow::on_choose_plugin_dir);
    auto* act_market = menu_plugin->addAction(trl::L("插件市场(&M)..."));
    connect(act_market, &QAction::triggered, this,
            &MainWindow::on_open_plugin_market);
    m_act_show_plugin = menu_plugin->addAction(trl::L("显示插件面板"));
    m_act_show_plugin->setCheckable(true);
    m_act_show_plugin->setChecked(false);
    // 单向绑定:菜单勾选 → dock 显隐。不反向连 visibilityChanged——主窗口
    // 最小化时 QDockWidget 会收到 HideToParent(触发 visibilityChanged(false)),
    // 若反向 setChecked 会再触发 toggled→setVisible(false) 把面板真正关掉,
    // 恢复窗口后面板就不见了。断开反向后,最小化只是暂时不可见,恢复时
    // 依自身 visible 属性自动重显。
    connect(m_act_show_plugin, &QAction::toggled,
            m_plugin_dock, &QDockWidget::setVisible);
}

void MainWindow::connect_plugin_feed() {
    if (!m_plugin_engine) return;
    // 插件帧流:不再直连 SerialReader::frame_ready(原始帧,早于解析);
    // 改由 EntryBuilder::build 在协议解析完成后喂"解析好的帧"(带帧序号/时间戳/topoEvent)
    // 插件请求的主界面跳帧:host.jumpToFrame(idx) → 定位帧列表对应行
    connect(m_plugin_engine, &LocalPluginEngine::host_jump_to_frame,
            this, &MainWindow::jump_packet_to_frame,
            Qt::QueuedConnection);
    // 插件请求弹表格窗口:host.showTable(title, columns, rows)
    connect(m_plugin_engine, &LocalPluginEngine::host_show_table,
            this, &MainWindow::show_plugin_table,
            Qt::QueuedConnection);
}

void MainWindow::show_plugin_table(const QString& title,
                                   const QStringList& columns,
                                   const QList<QStringList>& rows) {
    auto* dlg = new QDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setWindowTitle(title);
    dlg->resize(480, 360);
    auto* lay = new QVBoxLayout(dlg);
    auto* model = new QStandardItemModel(dlg);
    model->setHorizontalHeaderLabels(columns);
    for (const QStringList& row : rows) {
        QList<QStandardItem*> items;
        for (const QString& cell : row)
            items << new QStandardItem(cell);
        model->appendRow(items);
    }
    auto* view = new QTableView(dlg);
    view->setModel(model);
    view->setSelectionBehavior(QAbstractItemView::SelectRows);
    view->setEditTriggers(QAbstractItemView::NoEditTriggers);
    view->horizontalHeader()->setStretchLastSection(true);
    view->verticalHeader()->setVisible(false);
    lay->addWidget(view);
    dlg->show();
}

void MainWindow::load_plugins(const QString& dir) {
    load_plugin_dirs(QStringList() << dir);
}

void MainWindow::load_plugin_dirs(const QStringList& dirs) {
    if (!m_plugin_engine) return;
    m_plugin_search_dirs = dirs;
    // 清旧面板(重载目录时)
    while (m_plugin_tabs->count() > 0) {
        QWidget* w = m_plugin_tabs->widget(0);
        m_plugin_tabs->removeTab(0);
        w->deleteLater();
    }
    m_plugin_panels.clear();
    // 先卸载工作线程旧后端(排队),再按序加载各目录(排队,顺序保证)
    m_plugin_engine->unload_all();
    for (const QString& dir : dirs) {
        if (!dir.isEmpty()) m_plugin_engine->load(dir);
    }
}

void MainWindow::on_open_plugin_market() {
    PluginMarketDialog dlg(this);
    // 更新/卸载删除旧目录前,先释放两套加载路径的文件占用:
    // 进程内引擎同步卸载 + PluginManager 停掉全部 host 子进程
    // (旧版只卸进程内那份,host 仍映射 DLL → Windows 删不掉旧版目录)
    dlg.set_unload_cb([this]() {
        if (m_plugin_engine) m_plugin_engine->unload_all_sync();
        PluginManager::instance().stop_all();
    });
    // 卸载后安装/删除失败:立即恢复加载(不必等关闭对话框)
    auto reload_all = [this]() {
        load_plugin_dirs(m_plugin_search_dirs);
        PluginManager::instance().load_all(QStringList()
            << QCoreApplication::applicationDirPath() + QStringLiteral("/plugins")
            << PluginMarket::default_install_dir());
    };
    dlg.set_reload_cb(reload_all);
    dlg.exec();
    // 市场内安装/卸载后重新加载全部插件(两套路径),使变更即时生效
    reload_all();
}

void MainWindow::on_plugin_loaded(const PluginLoadedInfo& info) {
    if (!info.ok) {
        m_status_left->setText(
            QStringLiteral("%1 %2: %3").arg(trl::L("插件加载失败"),
                                           info.plugin_id, info.error));
        return;
    }
    if (m_plugin_panels.contains(info.plugin_id)) return;
    PluginPanel* panel = create_plugin_panel(m_plugin_engine, info, m_plugin_tabs);
    m_plugin_tabs->addTab(panel, info.display_name);
    m_plugin_panels.insert(info.plugin_id, panel);
    if (!m_plugin_dock->isVisible()) {
        m_plugin_dock->setVisible(true);
        // 同步菜单勾选状态(反向绑定已移除,插件加载自动显示面板时手动同步)
        if (m_act_show_plugin)
            m_act_show_plugin->setChecked(true);
    }
    m_status_left->setText(
        QStringLiteral("%1: %2").arg(trl::L("插件"), info.display_name));
}

void MainWindow::on_choose_plugin_dir() {
    const QString dir = QFileDialog::getExistingDirectory(
        this, trl::L("插件目录(&D)..."), QCoreApplication::applicationDirPath());
    if (dir.isEmpty()) return;
    // 开发目录 + 市场安装目录一起加载
    load_plugin_dirs(QStringList() << dir
                                   << PluginMarket::default_install_dir());
}

QString MainWindow::plugin_id_of(const QWidget* panel) const {
    for (auto it = m_plugin_panels.cbegin(); it != m_plugin_panels.cend(); ++it) {
        if (it.value() == panel) return it.key();
    }
    return QString();
}
