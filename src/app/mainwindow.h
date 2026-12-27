/// @file mainwindow.h
/// @brief 主窗口
#ifndef BPLC_MAINWINDOW_H
#define BPLC_MAINWINDOW_H

#include <QMainWindow>
#include <QTimer>
#include <QByteArray>
#include <QHash>
#include <QList>
#include <QMutex>
#include <QVector>
#include <atomic>
#include "serialreader.h"
#include "framedispatcher.h"
#include "entrybuilder.h"
#include "local_plugin_engine.h"

class QDockWidget;
class QTabWidget;
#include "iprotocolparser.h"
#include "commconfigdialog.h"
#include "serialwatch.h"
#include "topo_state.h"
#include "topo_controller.h"
#include "stattiles.h"

class QComboBox;
class UpdateMirrorResolver;
class QToolBar;
class QToolButton;
class QLineEdit;
class QLabel;
class QTableView;
class QTreeWidget;
class QPlainTextEdit;
class QSplitter;
class QStatusBar;
class QCheckBox;
class QSystemTrayIcon;
class SerialPortWatcher;
class QPushButton;
class QDragEnterEvent;
class QDropEvent;

class McpLauncher;
class PipelineWidget;
class ChannelTimeline;
class PacketListModel;
class ExportService;
class CaptureController;
class HexView;
class ProtocolTree;
class TopoWindow;
struct PacketEntry;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

    /// @brief 加载插件目录:主界面调用插件并展示各插件功能界面
    void load_plugins(const QString& dir);
    /// @brief 加载多个插件目录(市场安装目录 + 开发/命令行目录,按序叠加)
    void load_plugin_dirs(const QStringList& dirs);
    /// @brief 拖放文件导入(按扩展名判定回放/裸hex)
    void start_file_import(const QString& path);

    // ---- 测试接口(自动化截图测试 unit_test/app/plugin-autotest 驱动用) ----
    /// @brief 采集控制(Reader 结束信号/背压额度)
    CaptureController* capture() const { return m_capture; }
    /// @brief 内置插件引擎
    LocalPluginEngine* plugin_engine() const { return m_plugin_engine; }
    /// @brief 插件功能面板 tab 容器
    QTabWidget* plugin_tabs() const { return m_plugin_tabs; }
    /// @brief 帧列表模型
    PacketListModel* packet_model() const { return m_model; }
    /// @brief 面板 → 插件 id(未找到返回空)
    QString plugin_id_of(const QWidget* panel) const;

public slots:
    void jump_packet_to_frame(qint64 frame_index); ///< TOPO 双击/插件/goto → 主帧列表定位到该帧(选中+居中,清过滤)

private slots:
    void on_start();
    void on_stop();
    void on_pause();
    void on_clear();
    void on_export();
    void on_settings();
    void on_apply_filter();
    void on_goto();   ///< 跳转到指定序号帧(goto 输入框)
    void on_parsed(const PreparedEntryPtr& p);
    void on_status_message(const QString& s);
    void on_error(const QString& e);
    void on_row_activated(const PacketEntry& e);
    void on_topo_request_live();       ///< Topo 窗口"回到实时"按钮
    void update_topo_history(qint64 frame_index, qint64 frame_ms); ///< 帧点击 → TOPO 回放/实时切换
    void enter_topo_history(qint64 frame_index, qint64 frame_ms);  ///< 帧双击 → 强制历史追溯(冻结,不跟随实时)
    void on_topo_request_history(qint64 frame_index, qint64 frame_ms); ///< TOPO 路由表双击 → 追溯到该帧
    void show_plugin_table(const QString& title, const QStringList& columns,
                           const QList<QStringList>& rows); ///< 插件 host.showTable → 弹独立表格窗口
    void replay_topo_history();        ///< 请求拓扑工作线程生成冻结快照
    void on_topo_history_ready(quint64 request_id, qint64 target_frame, qint64 target_ms,
                               bool active, const TopoStateMap& states);
    void on_topo_history_failed(quint64 request_id, qint64 target_frame, qint64 target_ms,
                                bool active, const QString& message);
    void on_ranges_selected(const QList<QPair<int, int>>& ranges, const QByteArray& copy_bytes);
    void on_flush_buffer();
    void refresh_status_bar();
    void on_check_finished(const QString& url);   // 检查更新结束(QSimpleUpdater)
    void on_download_failed(const QString& url, const QString& error);  // 更新下载失败(QSimpleUpdater::downloadFailed,重命名/网络错误/超限三路)
    void on_mirror_resolved(const QString& effectiveUrl, const QString& prefix); // 更新加速解析完成 → 正式发起检查
    void on_plugin_loaded(const PluginLoadedInfo& info);  // 插件就绪 → 建功能面板
    void on_serial_ports_changed(const SerialSnapshot& added,
                                 const SerialSnapshot& removed);  ///< 串口拔插确认 → 系统通知
    void on_serial_resource_error(const QString& port_name,
                                  const QString& message, quint64 session);
    ///< 采集中串口断开 → 停采集+通知(会话号已在 Reader 层过滤旧会话)
    void on_choose_plugin_dir();                  // 插件菜单:选择插件目录
    void on_open_plugin_market();                 // 插件菜单:插件市场

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dropEvent(QDropEvent* event) override;
    void closeEvent(QCloseEvent* event) override;

private:
    void build_ui();
    void wire_signals();
    void enqueue_entry(PacketEntry&& e);
    void check_for_updates(bool silent);   // 检查更新(silent=true:启动静默检查)
    void rebuild_dispatcher();             // 协议切换立即生效:停止+清空+重建解析器
    void reset_dispatcher();               // 停止旧解析+重建 dispatcher(拖放导入/协议切换共用)
    bool confirm_protocol_rebuild();       // 协议变更提示,返回是否立即生效
    void update_selection_delta();  // 选中两行算时间差(NTB 优先,与本地差>3s 时降级本地时间)
    void feed_timeline(const QVector<PacketEntry>& entries);  // 一批帧喂信道时间轴(段内 NTB 展开/断段判定)
    void on_timeline_hovered(qint64 frame_index);  // 示波器悬浮 → 字段树浮窗(缓存最近一帧)
    void reset_timeline_segment();  // 清空/新采集:时间轴断段状态归零(下一帧起新段)
    void open_topo_window();        // 打开/聚焦拓扑独立窗口(多 NID 下拉切换)
    void setup_plugin_ui();         // 插件 dock/菜单/引擎(主界面调用插件展示功能界面)
    void connect_plugin_feed();     // 插件引擎 → 主界面(跳帧/弹表格)
    void setup_tray();              // 常驻托盘图标(系统通知载体;不支持时回退状态栏)
    void update_stat_title();       // 捕获状态同步窗口标题后缀+托盘悬浮提示(无帧恢复原标题)
    void notify_user(const QString& title, const QString& body, bool warning = false);
    void watch_dialog_ports(CommConfigDialog& dlg);  // 对话框开着时串口列表自动刷新

signals:

private:
    QToolBar*      m_toolbar;
    QToolButton*   m_btn_start;
    QToolButton*   m_btn_stop;
    QToolButton*   m_btn_pause;
    QToolButton*   m_btn_clear;
    QToolButton*   m_btn_export;
    QToolButton*   m_btn_settings;
    QToolButton*   m_btn_topo;
    QToolButton*   m_btn_update;   ///< 发现新版本时显示的"立即更新"按钮(菜单栏右上角,默认隐藏)
    UpdateMirrorResolver* m_mirror_resolver = nullptr; ///< 更新下载加速解析器(每次检查重建,防并发链重叠)
    QString        m_last_check_url;   ///< 本次检查实际使用的清单地址(可能带代理前缀)
    bool           m_check_silent = true; ///< 本次检查是否静默(启动自动检查)
    QLineEdit*     m_edt_filter;
    QToolButton*   m_btn_apply_filter;
    QLineEdit*     m_edt_goto;   ///< 跳转帧序号输入框(应用按钮右侧)
    QToolButton*   m_btn_goto;   ///< 跳转按钮

    QSplitter*     m_splitter_main;
    QTableView*    m_table_packets;
    QSplitter*     m_splitter_bottom;
    ProtocolTree*  m_tree_protocol;
    HexView*       m_hex_view;
    QLabel*        m_lbl_hex_title;
    QSplitter*     m_split_hex;       ///< HexView | 原始报文 水平分离
    QPlainTextEdit* m_raw_view;       ///< 原始串口帧(0x3C...0x3E)只读文本(常显)
    QByteArray     m_raw_bytes;       ///< 当前帧原始字节(右键复制用)

    QLabel*        m_status_left;
    QLabel*        m_status_mid;    ///< 状态栏中间:选中两行时间差(选中时让位显示,平时隐藏)
    PipelineWidget* m_pipeline = nullptr;  ///< 状态栏中间:收帧流水线动画(时间差显示时隐藏)
    QLabel*        m_status_right;
    ChannelTimeline* m_timeline = nullptr;  ///< 信道示波器绘制控件(装在容器 dock 内)
    QDockWidget*   m_timeline_dock = nullptr;  ///< 示波器容器:顶部停靠,可拖出独立展开
    QAction*       m_act_timeline = nullptr;  ///< 分析菜单「信道时间轴」勾选项
    QAction*       m_act_timeline_float = nullptr;  ///< 分析菜单「独立展开」勾选项
    QWidget*       m_tl_hover_popup = nullptr;  ///< 示波器悬浮字段树浮窗(摘要头+字段树)
    QLabel*        m_tl_hover_head = nullptr;   ///< 浮窗摘要头
    ProtocolTree*  m_tl_hover_tree = nullptr;   ///< 浮窗字段树(复用协议树构建,限高可滚)
    QTimer*        m_tl_hover_hide = nullptr;   ///< 浮窗自动隐藏
    qint64         m_tl_hover_index = -1;       ///< 浮窗缓存的帧序号(同帧不重建树)

    CaptureController* m_capture;   ///< 采集控制(Reader + 解析 dispatcher)
    PacketListModel* m_model;
    ExportService*   m_export = nullptr;   ///< 导出服务(导出中 on_flush_buffer 暂停 append 进模型)
    LocalPluginEngine* m_plugin_engine = nullptr; ///< 主界面内置插件引擎(进程内后端)
    QDockWidget*  m_plugin_dock = nullptr;        ///< 插件功能面板 dock
    QAction*      m_act_show_plugin = nullptr;    ///< 菜单「显示插件面板」勾选项
    QTabWidget*   m_plugin_tabs = nullptr;        ///< 每个插件一个 tab
    QMap<QString, QWidget*> m_plugin_panels;      ///< pid → 功能面板
    QStringList   m_plugin_search_dirs;           ///< 插件搜索目录(市场安装目录+命令行目录)
    TopoWindow*    m_topo_window = nullptr;       ///< 拓扑独立窗口(懒创建)
    McpLauncher*   m_mcp_launcher = nullptr;      ///< MCP 小工具启动器(MCP 菜单)
    SerialPortWatcher* m_serial_watcher = nullptr;  ///< 串口拔插轮询监视
    QSystemTrayIcon* m_tray = nullptr;              ///< 常驻托盘图标(拔插/断开通知)
    TopoController* m_topo_controller = nullptr;
    quint64        m_topo_request_id = 0;
    bool   m_topo_hist_active = false;            ///< TOPO 历史回放(冻结)模式
    qint64 m_topo_hist_frame = 0;                 ///< 回放到的帧序号
    qint64 m_topo_hist_ms = 0;                    ///< 回放帧时刻(epoch ms)

    QTimer*          m_flush_timer;
    QTimer*          m_status_timer;
    QList<PacketEntry> m_pending;
    QMutex           m_pending_mutex;
    bool             m_paused;
    bool             m_follow_bottom;  ///< 是否自动滚动到最新帧(用户滚离底部则暂停)

    EntryBuilder     m_entry_builder;  ///< 条目构建(序号/Delta 链,GUI 侧补齐预构建条目)
    std::atomic<int> m_pending_count{0};  ///< pending 帧数(原子,阈值触发同步 flush 用)

    // 流水线采样:帧率由模型总数差分平滑(refresh_status_bar 周期喂入)
    qint64 m_pipe_last_total = 0;   ///< 上次采样的模型总帧数
    qint64 m_pipe_last_ms = 0;      ///< 上次采样时刻(epoch ms,0=未采样)
    double m_pipe_fps = 0.0;
    QString m_last_disconnect_port;  ///< 断开通知去重:口名
    qint64 m_last_disconnect_ms = 0;  ///< 断开通知去重:时刻        ///< 平滑后每秒帧数
    // 捕获状态采样:最近一帧物理元信息(feed_timeline 批量更新)+帧率/完整度
    // (refresh 周期补齐),只供标题后缀与托盘悬浮,主界面不设方块条
    stat_tiles::Sample m_stat_sample;

    // 信道时间轴段内时间展开:NTB 40ns/tick 累积,断段后从新段起点计
    bool    m_tl_have_prev = false;   ///< 已有上一帧可算段内增量
    bool    m_tl_need_break = false;  ///< 下一帧起新段(新采集/协议切换后)
    quint32 m_tl_prev_ntb = 0;        ///< 上一 NTB 帧 tick(非 NTB 帧不更新)
    quint32 m_tl_anchor_ntb = 0;      ///< NTB 锚点 tick(段内位置由此展开)
    qint64  m_tl_anchor_cursor_us = 0;  ///< 锚点帧的段内位置(微秒)
    bool    m_tl_have_anchor = false;   ///< 已有 NTB 锚点
    qint64  m_tl_prev_epoch_ms = 0;   ///< 上一帧本地时刻(epoch ms)
    qint64  m_tl_cursor_us = 0;       ///< 当前段内游标(下一帧起始,微秒)
};

#endif  // BPLC_MAINWINDOW_H
