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
#include "tree_redissect.h"  // CSV 字段树列:换页插件帧导出重剖会话
#include "zip_stream.h"
#include "capturecontroller.h"
#include "mcp_launcher.h"
#include "frame_wrap_launcher.h"
#include "i18n.h"
#include "topo_window.h"
#include "plugin_panels.h"
#include "plugin_manager.h"
#include "plugin_ipc.h"   // A-2:provides_windows 能力位
#include "protocolfactory.h"  // decode_protocol_selection:选中协议 id 判定
#include "plugin_status_action.h"  // 非 ready 时停采集判定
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
#include <QStatusBar>
#include <QMenu>
#include <QMenuBar>
#include <QSettings>
#include <QFileDialog>
#include <QMutexLocker>
#include <QElapsedTimer>
#include <QDateTime>
#include <QKeySequence>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QCheckBox>
#include <QPushButton>
#include <QApplication>
#include <QClipboard>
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
    apply_external_parser_ui();  // A-2:启动时按生效解析器定宿主视图显隐(插件
                                 // 尚未加载时分发器无解析器,不隐藏;插件 ready
                                 // 后经 on_plugin_status_changed 重建再判定)
    // 条目构建(GUI 侧):每帧提交拓扑输入 + 喂插件
    m_entry_builder.set_topo_controller(m_topo_controller);
    m_entry_builder.set_plugin_engine(m_plugin_engine);
    connect_plugin_feed();   // 插件引擎 → 主界面(跳帧/弹表格)
    connect(m_capture, &CaptureController::status_message,
            this,      &MainWindow::on_status_message);
    connect(m_capture, &CaptureController::error_occurred,
            this,      &MainWindow::on_error);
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
}

MainWindow::~MainWindow() = default;

void MainWindow::build_ui() {
    m_toolbar = addToolBar(QStringLiteral("Main"));
    m_toolbar->setMovable(false);
    m_toolbar->setIconSize(QSize(16, 16));

    m_btn_start = new QToolButton(m_toolbar); m_btn_start->setText(trl::L("开始"));       m_toolbar->addWidget(m_btn_start);
    m_btn_stop  = new QToolButton(m_toolbar); m_btn_stop->setText(trl::L("停止"));        m_toolbar->addWidget(m_btn_stop);
    m_btn_pause = new QToolButton(m_toolbar); m_btn_pause->setText(trl::L("暂停"));
    m_btn_pause->setCheckable(true);                                                                   m_toolbar->addWidget(m_btn_pause);
    m_btn_clear = new QToolButton(m_toolbar);
    m_btn_clear->setObjectName(QStringLiteral("ClearButton"));
    m_btn_clear->setText(trl::L("清空"));
    m_toolbar->addWidget(m_btn_clear);
    m_toolbar->addSeparator();
    m_btn_export = new QToolButton(m_toolbar);  m_btn_export->setText(trl::L("导出"));     m_toolbar->addWidget(m_btn_export);
    m_btn_settings = new QToolButton(m_toolbar);m_btn_settings->setText(trl::L("设置"));    m_toolbar->addWidget(m_btn_settings);
    m_btn_topo = new QToolButton(m_toolbar);    m_btn_topo->setText(trl::L("拓扑"));        m_toolbar->addWidget(m_btn_topo);
    // 自动调整列宽:按内容自适应各列宽度
    auto* btn_autofit = new QToolButton(m_toolbar);
    btn_autofit->setText(trl::L("自动列宽"));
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
    m_toolbar->addWidget(m_btn_apply_filter);
    // 跳转帧序号:输入序号回车/点击跳转,直接定位到该帧(应用按钮右侧)
    m_toolbar->addWidget(new QLabel(trl::L("  跳转帧:"), m_toolbar));
    m_edt_goto = new QLineEdit(m_toolbar);
    m_edt_goto->setPlaceholderText(trl::L("帧序号"));
    m_edt_goto->setMinimumWidth(70);
    m_toolbar->addWidget(m_edt_goto);
    m_btn_goto = new QToolButton(m_toolbar);
    m_btn_goto->setText(trl::L("跳转"));
    m_toolbar->addWidget(m_btn_goto);

    m_splitter_main = new QSplitter(Qt::Vertical, this);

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

    m_splitter_main->addWidget(m_table_packets);

    m_splitter_bottom = new QSplitter(Qt::Horizontal, m_splitter_main);

    m_tree_protocol = new ProtocolTree(m_splitter_bottom);
    m_tree_protocol->setMinimumWidth(220);

    auto* hex_pane   = new QWidget(m_splitter_bottom);
    auto* hex_layout = new QVBoxLayout(hex_pane);
    hex_layout->setContentsMargins(0, 0, 0, 0);
    m_lbl_hex_title = new QLabel(trl::L("字节视图(十六进制,左偏移 + 中间 hex + 右侧 ASCII + RAW DATA):"),
                                 hex_pane);

    // 原始报文列:常显(无 checkbox/复制按钮),复制经右键菜单(0x 前缀可选)
    auto* hex_toolbar = new QWidget(hex_pane);
    auto* tl = new QHBoxLayout(hex_toolbar);
    tl->setContentsMargins(0, 0, 0, 0);
    tl->addStretch(1);

    m_split_hex = new QSplitter(Qt::Horizontal, hex_pane);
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

    m_splitter_bottom->addWidget(m_tree_protocol);
    m_splitter_bottom->addWidget(hex_pane);
    m_splitter_main->addWidget(m_splitter_bottom);

    setCentralWidget(m_splitter_main);

    m_status_left = new QLabel(QStringLiteral("Ready"), this);
    m_status_mid = new QLabel(this);   // 状态栏中间:选中两行时间差(不干涉左侧串口状态)
    m_status_mid->setAlignment(Qt::AlignCenter);
    m_status_right = new QLabel(this);
    m_status_right->setAlignment(Qt::AlignRight);
    statusBar()->addWidget(m_status_left, 1);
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
    m_btn_update->setText(QStringLiteral("● ") + trl::L("立即更新"));
    m_btn_update->setCursor(Qt::PointingHandCursor);
    m_btn_update->setToolTip(trl::L("发现新版本,点击下载安装"));
    m_btn_update->setStyleSheet(QStringLiteral(
        "QToolButton { color: #ffffff; background-color: #0e639c;"
        " border: none; border-radius: 3px; padding: 3px 10px; font-weight: bold; }"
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

/// @brief 开始采集前守卫:选中外置协议但插件不可用时拒绝开始
/// @details 覆盖两条路径:分发器构建时已标记 unavailable(条目注销/
///          未就绪),以及分发器仍握着崩溃前代理(插件已死但未重建)。
///          不顶替同 id 内置或其他协议,状态栏点名提示,等用户在
///          下拉框重新选择(用户 2026-12-19 定)。
bool MainWindow::external_selection_unavailable() {
    const ProtocolSelection sel =
        decode_protocol_selection(appcfg::protocol());
    if (sel.owner_plugin_id.isEmpty()) return false;
    auto available = [&] {
        return m_capture->external_unavailable_protocol_id().isEmpty() &&
               PluginManager::instance().is_plugin_protocol(sel.protocol_id);
    };
    if (available()) return false;
    // 分发器的 unavailable 标记可能已过期(插件此后 ready),也可能握着
    // 已死代理而新运行时已就绪:开始前先重建再判定,不拿旧标记误拒,
    // 也不带着不解析的分发器开始。采集中不重建(本守卫只在开始前调)。
    if (!m_capture->is_running()) reset_dispatcher();
    if (available()) return false;
    m_status_left->setText(
        trl::L("所选外置解析器插件 %1 不可用,未开始采集,请重新选择协议")
            .arg(PluginManager::instance().plugin_display_name(
                sel.protocol_id)));
    return true;
}

void MainWindow::on_start() {
    ReaderConfig init = CaptureController::load_config();
    const QString old_proto = appcfg::protocol();
    CommConfigDialog dlg(this, init);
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

    if (external_selection_unavailable()) return;
    m_entry_builder.restart_delta_chain();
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
    m_hex_view->clear();
    // RAW DATA 与 hex/协议树同属选中帧详情,清空时一并清显示与右键复制缓存
    if (m_raw_view) m_raw_view->clear();
    m_raw_bytes.clear();
    m_status_left->setText(QStringLiteral("Cleared"));
}

void MainWindow::on_export() {
    // 格式选择 + 后台流式导出见 ExportService;导出期间 on_flush_buffer 暂停 append。
    // CSV 字段树列注入重剖工厂:按导出时当前协议选择建会话(仅外置选择
    // 才建,探针模式失败不禁用插件/不停采集);帧不记归属,选择已变更
    // 时可能用错解析器,限制见 tree_redissect.h。
    m_export->export_model(this, m_model, [] {
        return make_tree_redissect_fn(
            decode_protocol_selection(appcfg::protocol()));
    });
}

void MainWindow::on_settings() {
    ReaderConfig init = CaptureController::load_config();
    const QString old_proto = appcfg::protocol();
    CommConfigDialog dlg(this, init);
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
    m_capture->reset_dispatcher();   // 丢弃积压帧 + 按 config.ini 新协议重建解析器
    if (m_plugin_engine) m_plugin_engine->reset_all();  // 新采集/回放:插件状态清零
    PluginManager::instance().reset_dissectors();  // A-9:host 插件清跨帧状态
    apply_external_parser_ui();      // A-2:按新分发器的生效解析器定宿主视图显隐
}

/// @brief A-2 外置解析器激活 UX:宿主五视图显隐 + 通知插件开/关窗
/// @details 判定依据是生效的解析器,不是保存的选择串:分发器当前解析器
///          是外置代理,且该插件声明了 provides_windows,两者同时成立才
///          隐藏 tableview/goto/过滤/字段树/字节视图(字段树与字节视图
///          同在 m_splitter_bottom,整块隐藏);窗口由插件进程外提供。
///          外置插件未运行/已注销(分发器已回退内置)、不声明
///          provides_windows、切回内置时恢复显示。TOPO 是独立窗口,
///          不在隐藏范围内。窗口显示在选择协议并应用时确定,不等首帧:
///          本函数挂在 reset_dispatcher() 末尾(协议切换、插件 ready
///          到达、注销回退、拖放导入共用漏斗),启动时另调一次。插件
///          通知只在状态翻转时发(成为生效发 true,离开生效给原插件发
///          false 让其自己关窗,宿主不杀插件进程);视图显隐不依赖通知
///          是否发出成功。
void MainWindow::apply_external_parser_ui() {
    const QString pid = m_capture ? m_capture->external_protocol_id() : QString();
    const QString owner = m_capture ? m_capture->external_owner_id() : QString();
    const bool external = !pid.isEmpty() &&
        (PluginManager::instance().plugin_capabilities(pid) &
         plugin_ipc::kCapabilityProvidesWindows);
    // 显隐对称:同一判定结果直接 setVisible,不另写恢复路径
    const bool show = !external;
    if (m_table_packets) m_table_packets->setVisible(show);
    if (m_splitter_bottom) m_splitter_bottom->setVisible(show);
    if (m_edt_goto) m_edt_goto->setVisible(show);
    if (m_btn_goto) m_btn_goto->setVisible(show);
    if (m_edt_filter) m_edt_filter->setVisible(show);
    if (m_btn_apply_filter) m_btn_apply_filter->setVisible(show);
    // 状态未翻转(同一插件仍生效,或仍未生效):不重复通知
    if (external == m_external_ui_active &&
        (!external ||
         (pid == m_external_protocol_id && owner == m_external_owner_id)))
        return;
    if (m_external_ui_active)
        PluginManager::instance().notify_parser_activated(
            m_external_protocol_id, m_external_owner_id, false);
    m_external_ui_active = external;
    m_external_protocol_id = external ? pid : QString();
    m_external_owner_id = external ? owner : QString();
    if (external)
        PluginManager::instance().notify_parser_activated(pid, owner, true);
}

/// @brief 插件状态变化:只对当前生效/选中的外置解析器动作
/// @details 无关插件任何状态变化都不动分发器。只有当前生效的解析器
///          进入非 ready(崩溃/超时/协议错误/主动禁用/重载/断连)且
///          采集中才停采集并点名提示,不重建出无解析线程的分发器
///          假装 Running、不自动切内置;只是选中未生效的插件(采集
///          仍走内置)与空闲情形只提示不可用,绝不停无关采集。
///          判定纯函数见 plugin_status_action.h。ready 到达后空闲
///          重建切换。状态串唯一来源 plugin_ipc::kStatus*。
void MainWindow::on_plugin_status_changed(const QString& plugin_id, const QString& status) {
    const ProtocolSelection sel =
        decode_protocol_selection(appcfg::protocol());
    const bool selected = !sel.owner_plugin_id.isEmpty() &&
                          sel.protocol_id == plugin_id;
    if (status == QLatin1String(plugin_ipc::kStatusReady)) {
        if (selected && !m_capture->is_running())
            reset_dispatcher();
        return;
    }
    const auto action = plugin_status::decide(
        plugin_id, m_capture->external_protocol_id(), selected,
        m_capture->is_running());
    if (action == plugin_status::Action::Ignore)
        return;  // 无关插件:不重建、不停采集、不清状态
    const bool was_running =
        action == plugin_status::Action::StopCapture;
    if (was_running) m_capture->stop();
    // 视图恢复只认生效插件失效;选中未生效插件不碰宿主视图状态
    const bool active_died = !m_capture->external_protocol_id().isEmpty() &&
        plugin_id == m_capture->external_protocol_id();
    if (active_died && m_external_ui_active) {
        if (m_table_packets) m_table_packets->setVisible(true);
        if (m_splitter_bottom) m_splitter_bottom->setVisible(true);
        if (m_edt_goto) m_edt_goto->setVisible(true);
        if (m_btn_goto) m_btn_goto->setVisible(true);
        if (m_edt_filter) m_edt_filter->setVisible(true);
        if (m_btn_apply_filter) m_btn_apply_filter->setVisible(true);
        m_external_ui_active = false;
        m_external_protocol_id.clear();
        m_external_owner_id.clear();
    }
    const QString name =
        PluginManager::instance().plugin_display_name(plugin_id);
    if (!was_running) {
        m_status_left->setText(
            trl::L("外置解析器插件 %1 不可用,请重新选择协议").arg(name));
    } else if (plugin_ipc::status_is_timeout(status)) {
        m_status_left->setText(
            trl::L("外置解析器插件 %1 已超时,采集已停止,请重新选择协议").arg(name));
    } else {
        m_status_left->setText(
            trl::L("外置解析器插件 %1 已停用,采集已停止,请重新选择协议").arg(name));
    }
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
    if (external_selection_unavailable()) return;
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
    // 有过滤时目标帧可能不可见:先清除(同步),保证能看到上下报文上下文
    if (m_edt_filter && !m_edt_filter->text().trimmed().isEmpty()) {
        m_edt_filter->clear();
        m_model->set_display_filter(QString());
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
}

void MainWindow::update_selection_delta() {
    if (!m_status_mid || !m_model || !m_table_packets) return;
    const QModelIndexList rows = m_table_packets->selectionModel()->selectedRows();
    if (rows.size() != 2) { m_status_mid->clear(); return; }
    int r0 = rows[0].row(), r1 = rows[1].row();
    if (r0 > r1) { const int t = r0; r0 = r1; r1 = t; }
    PacketEntry a, b;
    if (!m_model->entry_at(r0, a) || !m_model->entry_at(r1, b)) { m_status_mid->clear(); return; }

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
        trl::register_en("外置解析器插件 %1 已停用,采集已停止,请重新选择协议",
                         "External parser plugin %1 was disabled; capture stopped, please re-select a protocol");
        trl::register_en("外置解析器插件 %1 不可用,请重新选择协议",
                         "External parser plugin %1 is unavailable, please re-select a protocol");
        trl::register_en("外置解析器插件 %1 已超时,采集已停止,请重新选择协议",
                         "External parser plugin %1 timed out; capture stopped, please re-select a protocol");
        trl::register_en("所选外置解析器插件 %1 不可用,未开始采集,请重新选择协议",
                         "Selected external parser plugin %1 is unavailable; capture not started, please re-select a protocol");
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
    // 监听解析器插件状态变化(PluginManager 的 host 宿主):无关插件不动,
    // 生效插件崩溃/超时停采集,注册到达仅空闲时切换(见
    // on_plugin_status_changed)。信号排队到 GUI 线程执行。
    connect(&PluginManager::instance(), &PluginManager::plugin_status_changed,
            this, &MainWindow::on_plugin_status_changed, Qt::QueuedConnection);

    // 插件间通讯总线(主进程中转,arch c52ed850 移植):按插件名投递,
    // 同名插件的全部实例(进程内引擎份 + host 子进程份)都会收到;
    // 目标不存在则静默丢弃。
    connect(m_plugin_engine, &LocalPluginEngine::bus_message, this,
            [this](const QString& from, const QString& to,
                   const QString& topic, const QByteArray& payload) {
                PluginManager::instance().send_plugin_message(to, from, topic,
                                                              payload);
                if (m_plugin_engine)
                    m_plugin_engine->send_plugin_message(to, from, topic,
                                                         payload);
            });
    connect(&PluginManager::instance(),
            &PluginManager::plugin_message_received, this,
            [this](const QString& from, const QString& to,
                   const QString& topic, const QByteArray& payload) {
                // host 目标已由 manager 内部直投;此处补投进程内实例
                if (m_plugin_engine)
                    m_plugin_engine->send_plugin_message(to, from, topic,
                                                         payload);
            });

    // 插件功能面板 dock(每个插件一个 tab,右置)
    m_plugin_dock = new QDockWidget(trl::L("插件"), this);
    m_plugin_dock->setObjectName(QStringLiteral("PluginDock"));
    m_plugin_tabs = new QTabWidget(m_plugin_dock);
    m_plugin_dock->setWidget(m_plugin_tabs);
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
