/// @file plugin_manager.cpp
/// @brief PluginManager 实现
#include "plugin_manager.h"
#include "plugin_graphics_view.h"

#include <QBuffer>
#include <QCoreApplication>
#include <QDebug>
#include <QDateTime>
#include <QDeadlineTimer>
#include <QDir>
#include <QElapsedTimer>
#include <QFileInfo>
#include <QImage>
#include <QLocalServer>
#include <QLocalSocket>
#include <QMutexLocker>
#include <QProcess>
#include <QReadLocker>
#include <QThread>
#include <QTimer>
#include <QWriteLocker>

#include <memory>

#include "plugin_ipc.h"
#include "plugin_feed.h"
#include "plugin_proto_convert.h"

namespace pbmsg = ::bplc::plugin::ipc;
#include "plugin_parser_proxy.h"
#include "protocolfactory.h"
#include "appconfig.h"   // 心跳间隔/空闲间隔/超时走 config.ini [plugin] 段

namespace {
constexpr int kHandshakeTimeoutMs = 10000;
constexpr int kParseTimeoutMs = 5000;
/// @brief A-1 feed 背压上限:某订阅者 socket 待写字节超过此值时丢弃该帧
///        (best-effort 语义允许丢帧;不断开、不禁用,下帧照常发)
constexpr qint64 kFeedMaxBytesToWrite = 256 * 1024;
/// @brief 总线投递背压上限:接收方 socket 待写字节超过此值时丢弃该条
///        (与 feed 同值同语义:不断开、不禁用,后续消息照常投递)
constexpr qint64 kBusMaxBytesToWrite = 256 * 1024;
/// @brief 解析器插件与总线/feed 共用同一 socket:吵闹流量不得把
///        ParseRequest 压到超时,故解析器插件的 best-effort 积压
///        上限降到 64 KiB(普通插件仍 256 KiB 待写)。上限管积压
///        不管单条:队列为空时单条合法大消息(总线 payload 上限
///        1 MiB)照常放行,积压未排空前后续 best-effort 一律丢。
constexpr qint64 kParserBestEffortMaxBytes = 64 * 1024;
constexpr qint64 kBestEffortQueueMaxBytes = 1024 * 1024;
constexpr qint64 kMaxDiscardFrameBytes = 64 * 1024 * 1024;
qint64 best_effort_write_cap(const PluginRuntime* rt) {
    return (rt->capabilities & plugin_ipc::kCapabilityHasParser)
               ? kParserBestEffortMaxBytes
               : kBusMaxBytesToWrite;
}
bool reserve_queued(PluginRuntime* rt, qint64 bytes) {
    const qint64 cap = (rt->capabilities & plugin_ipc::kCapabilityHasParser)
                           ? kParserBestEffortMaxBytes
                           : kBestEffortQueueMaxBytes;
    qint64 cur = rt->queued_best_effort_bytes.load();
    for (;;) {
        // 单条放行:cur==0 时不论单条多大都预留,否则解析器插件
        // 永远收不到 >64 KiB 的合法总线消息(near-cap 探针)。
        if (cur != 0 && cur + bytes > cap) return false;
        if (rt->queued_best_effort_bytes.compare_exchange_weak(cur, cur + bytes))
            return true;
    }
}
constexpr int kGraphicsTimeoutMs = 5000;     ///< 异步图形请求超时
constexpr int kDisableKillTimeoutMs = 2000;  ///< disable 后 host 未退出的兜底 kill 等待
constexpr int kAsyncSweepIntervalMs = 50;    ///< 超时扫描粒度
/// 记一次插件活动(解析/图形请求/握手完成):心跳空闲退避的时钟。
/// Pong 回包不记(否则每次 Ping 都会复位空闲,退避永不生效)。
/// 单调时钟(ms),用于异步请求截止时刻与心跳计时
qint64 steady_ms() {
    static QElapsedTimer t = [] { QElapsedTimer e; e.start(); return e; }();
    return t.elapsed();
}
void touch_activity(PluginRuntime* rt) {
    rt->last_activity_ms = steady_ms();
}
/// 当前线程是否 GUI(主)线程
bool on_gui_thread() {
    const QCoreApplication* app = QCoreApplication::instance();
    return app && QThread::currentThread() == app->thread();
}
} // namespace

PluginManager& PluginManager::instance() {
    static PluginManager inst;
    return inst;
}

PluginManager::PluginManager(QObject* parent) : QObject(parent) {
    // 心跳参数启动时读一次,之后不再每轮 tick 重读 QSettings。
    // (运行中改 config.ini 需重启生效)
    m_hb_interval_ms = appcfg::plugin_heartbeat_interval_ms();
    m_hb_idle_ms = appcfg::plugin_heartbeat_idle_ms();
    m_hb_timeout_ms = appcfg::plugin_heartbeat_timeout_ms();
    m_hb_timer.setInterval(m_hb_interval_ms);
    connect(&m_hb_timer, &QTimer::timeout, this, &PluginManager::check_heartbeats);
    m_hb_timer.start();
    m_async_timer.setInterval(kAsyncSweepIntervalMs);
    connect(&m_async_timer, &QTimer::timeout, this, &PluginManager::sweep_async_timeouts);
}

PluginManager::~PluginManager() {
    stop_all();
    stop_ipc_thread();
    // 退役运行时本体在此统一释放:管理器是进程级单例,析构时已无
    // 请求线程存活,迟到指针不可能再被解引用
    for (auto* rt : m_retired) delete rt;
    m_retired.clear();
}

void PluginManager::ensure_ipc_thread() {
    if (m_ipc_thread) return;
    m_ipc_thread = new QThread;          // 无父对象:生命周期由 stop_ipc_thread 管理
    m_ipc_thread->setObjectName(QStringLiteral("PluginIpc"));
    m_ipc_ctx = new QObject;             // 无父对象,才能 moveToThread
    m_ipc_ctx->setObjectName(QStringLiteral("PluginIpcContext"));
    m_ipc_ctx->moveToThread(m_ipc_thread);
    m_ipc_thread->start();
    // 应用退出前(QCoreApplication 仍存活)收尾:停插件、关 socket、停线程。
    // 单例析构发生在静态析构期,届时再做同样的事只是兜底。
    QCoreApplication* app = QCoreApplication::instance();
    if (app && !m_quit_hooked) {
        m_quit_hooked = true;
        connect(app, &QCoreApplication::aboutToQuit, this, [this]() {
            stop_all();
            stop_ipc_thread();
        });
    }
}

void PluginManager::stop_ipc_thread() {
    if (!m_ipc_thread) return;
    // 正常路径下 stop_all 已在 IPC 线程上释放了全部 server/socket;
    // 此处 ctx 已无子对象。线程停稳后再从本线程删 ctx(此时它的线程
    // 不再处理事件,删除安全,其残留的排队调用一并丢弃)。
    m_ipc_thread->quit();
    if (!m_ipc_thread->wait(5000)) {
        // 有界首等:超时只告警不放弃(强杀/析构仍在跑的 QThread 都更糟),随后继续等到退出
        qWarning() << "PluginManager IPC: thread still running after 5000 ms, waiting for it to finish";
        m_ipc_thread->wait();
    }
    delete m_ipc_ctx;
    m_ipc_ctx = nullptr;
    delete m_ipc_thread;
    m_ipc_thread = nullptr;
}

void PluginManager::run_on_ipc_blocking(const std::function<void()>& fn) {
    if (!m_ipc_thread || !m_ipc_thread->isRunning()) return;
    if (QThread::currentThread() == m_ipc_thread) { fn(); return; }
    // BlockingQueued 无死锁风险:IPC 线程上的代码从不阻塞等待其他线程
    QMetaObject::invokeMethod(m_ipc_ctx, fn, Qt::BlockingQueuedConnection);
}

void PluginManager::stop_all() {
    QList<PluginRuntime*> runtimes;
    {
        QWriteLocker wl(&m_plugins_lock);
        if (m_plugins.isEmpty()) return;
        runtimes = m_plugins.values();
        m_plugins.clear();
    }
    // 第一遍:先置禁用+退役并注销协议,断绝新请求进入(parse 入口都先
    // 查 disabled/ready/retired),并唤醒等待响应中的请求线程(它们只碰
    // rt 的 waiting/responses,从不碰 socket),使其立即以失败返回。
    for (auto* rt : runtimes) {
        rt->disabled = true;
        rt->ready = false;
        rt->retired.store(true);
        wake_waiters(rt);
        fail_async(rt);   // 在途异步图形请求以失败结束(排队回调;上下文已销毁则丢弃)
        // 停机清理:强制摘除覆盖层条目(忽略引用计数/归属,内置层本就不受影响)
        unregister_parser(rt->manifest.protocol_id);
    }
    // 第二遍(IPC 线程,同步):发 Shutdown、断开并释放 socket/server。
    // 先断开 socket 的信号,免得 disconnected 再排队 disable_plugin。
    // 在途的排队写请求执行前复查 retired/socket,不会写到已释放的 socket。
    run_on_ipc_blocking([this, runtimes]() {
        for (auto* rt : runtimes) {
            if (rt->socket) {
                QObject::disconnect(rt->socket, nullptr, m_ipc_ctx, nullptr);
                QByteArray p;
                send_message(rt, static_cast<quint8>(plugin_ipc::MsgType::Shutdown), p);
                rt->socket->flush();
                rt->socket->disconnectFromServer();
            }
            rt->connected = false;
            delete rt->server;      // socket 是 server 的子对象,一并销毁
            rt->server = nullptr;
            rt->socket = nullptr;
            rt->rx_buf.clear();
        }
    });
    // 第三遍(GUI 线程):关停 host 进程。运行时本体(含 mutex)不在此
    // delete:可能仍有请求线程刚取到 rt 指针,本体转入 m_retired,留待
    // 管理器析构(进程退出、无请求线程存活时)释放(防 UAF)。
    for (auto* rt : runtimes) {
        if (rt->process) {
            rt->process->disconnect(this);   // 主动停机,不再走崩溃回调
            rt->process->terminate();
            if (!rt->process->waitForFinished(2000)) {
                rt->process->kill();
                rt->process->waitForFinished(1000);
            }
            // 同步 delete 在此安全:上面已 disconnect(this),本函数也不会从 QProcess
            // 自己的信号里调进来(调用方:析构 / aboutToQuit / 市场删除前),且退出
            // 路径上可能已无事件循环执行 deleteLater。
            delete rt->process;
            rt->process = nullptr;
        }
        m_retired.append(rt);
    }
}

PluginRuntime* PluginManager::find_runtime(const QString& protocol_id) const {
    QReadLocker rl(&m_plugins_lock);
    return m_plugins.value(protocol_id, nullptr);
}

void PluginManager::wake_waiters(PluginRuntime* rt) {
    QMutexLocker lock(&rt->ipc_mutex);
    rt->resp_cv.wakeAll();
}

/// @brief 扫描插件根目录,返回去重后的有效清单
/// @details 去重两个维度:
///   1) 目录 canonicalFilePath —— 符号链接/相对路径/大小写(Windows)指向同一
///      插件目录时只取一次。不去重会让同一插件被 start_plugin 两次,
///      m_plugins.insert 覆盖旧 Runtime,而旧 Runtime 的 QProcess/QLocalServer
///      无人释放(泄漏 + 两个 host 抢同一 socket)。
///   2) protocol_id —— 两个不同目录声明同一协议 id 时先到先得,避免解析器重复注册。
QList<PluginManifest> PluginManager::scan_manifests(const QString& plugins_dir) {
    QList<PluginManifest> out;
    const QDir d(plugins_dir);
    if (!d.exists()) return out;
    QSet<QString> seen_dirs;
    QSet<QString> seen_pids;
    const QStringList subs =
        d.entryList(QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);
    for (const QString& sub : subs) {
        const QString pdir = d.absoluteFilePath(sub);
        QString canon = QFileInfo(pdir).canonicalFilePath();
        if (canon.isEmpty()) canon = QDir::cleanPath(pdir);  // 不可解析时退回清理后的绝对路径
#ifdef Q_OS_WIN
        canon = canon.toLower();
#endif
        if (seen_dirs.contains(canon)) continue;
        seen_dirs.insert(canon);
        const PluginManifest m = read_plugin_manifest(pdir);
        if (!m.valid) continue;  // 无效清单跳过(可日志)
        if (m.runtime != QStringLiteral("native")
            && m.runtime != QStringLiteral("js")
            && m.runtime != QStringLiteral("lua")) continue;  // Phase2: native/js/lua
        if (seen_pids.contains(m.protocol_id)) continue;
        seen_pids.insert(m.protocol_id);
        out.append(m);
    }
    return out;
}

QList<PluginManifest> PluginManager::scan_manifests_all(
    const QStringList& plugins_dirs) {
    QList<PluginManifest> out;
    QSet<QString> seen_dirs;   // canonical 根目录去重
    QSet<QString> seen_pids;   // 协议 id 去重:后面的目录优先
    for (const QString& dir : plugins_dirs) {
        if (dir.isEmpty()) continue;
        QString canon = QFileInfo(dir).canonicalFilePath();
        if (canon.isEmpty()) canon = QDir::cleanPath(dir);
#ifdef Q_OS_WIN
        canon = canon.toLower();
#endif
        if (seen_dirs.contains(canon)) continue;
        seen_dirs.insert(canon);
        for (const PluginManifest& m : scan_manifests(dir)) {
            if (seen_pids.contains(m.protocol_id)) {
                // 同一协议已在前面的目录出现:后面的为准,替换旧清单
                for (int i = 0; i < out.size(); ++i) {
                    if (out[i].protocol_id == m.protocol_id) {
                        out[i] = m;
                        break;
                    }
                }
                continue;
            }
            seen_pids.insert(m.protocol_id);
            out.append(m);
        }
    }
    return out;
}

void PluginManager::load_all(const QString& plugins_dir) {
    load_all(QStringList() << plugins_dir);
}

void PluginManager::load_all(const QStringList& plugins_dirs) {
    m_plugins_dirs = plugins_dirs;  // 记下根目录:restart_all 要按它重扫
    const QList<PluginManifest> manifests = scan_manifests_all(plugins_dirs);
    for (const PluginManifest& m : manifests) {
        if (!m.enabled) {
            // 市场层已禁用(meta.json enabled=false):不只是"不重新拉起",
            // 已在跑的必须真正停掉——旧实现只 continue,用户关掉开关后
            // 运行中的实例仍在解析帧,直到下次重启进程。
            if (find_runtime(m.protocol_id))
                disable_plugin(m.protocol_id,
                               QStringLiteral("disabled in meta.json"));
            QWriteLocker wl(&m_plugins_lock);
            m_known_manifests.remove(m.protocol_id);  // 不登记,restart_all 不再复活它
            continue;
        }
        if (find_runtime(m.protocol_id)) continue;    // 已在运行
        start_plugin(m);
    }
}

QStringList PluginManager::plugin_protocol_ids() const {
    QReadLocker rl(&m_plugins_lock);
    return m_plugins.keys();
}

bool PluginManager::is_plugin_protocol(const QString& protocol_id) const {
    const PluginRuntime* rt = find_runtime(protocol_id);
    return rt && rt->ready && !rt->disabled;
}

quint32 PluginManager::plugin_capabilities(const QString& protocol_id) const {
    const PluginRuntime* rt = find_runtime(protocol_id);
    return rt ? rt->capabilities : 0;
}

bool PluginManager::plugin_needs_restart(const QString& protocol_id) const {
    const PluginRuntime* rt = find_runtime(protocol_id);
    if (rt) return rt->disabled.load();
    QReadLocker rl(&m_plugins_lock);
    return m_known_manifests.contains(protocol_id);
}

bool PluginManager::plugin_not_loaded(const QString& protocol_id) const {
    // 集合仅 GUI 线程读写(见头文件);此处不加锁,调用方限 GUI 线程。
    return m_not_loaded.contains(protocol_id);
}

QString PluginManager::plugin_display_name(const QString& protocol_id) const {
    if (const PluginRuntime* rt = find_runtime(protocol_id))
        return rt->manifest.display_name;
    QReadLocker rl(&m_plugins_lock);
    auto it = m_known_manifests.find(protocol_id);
    return it != m_known_manifests.end() ? it->display_name : protocol_id;
}

namespace {
/// @brief disable 原因是否属“未加载”类(崩溃/断连/心跳超时/握手失败)
/// @details 协议错误(ipc protocol error / frame length invalid)与用户
///          主动禁用(meta.json / restart requested)不在此列:前者在插件
///          列表仍显示“插件需要重启”,后者显示“已禁用”。
bool is_not_loaded_reason(const QString& reason) {
    return reason == QLatin1String(plugin_ipc::kReasonHostDisconnected) ||
           reason == QLatin1String(plugin_ipc::kReasonHostExited) ||
           reason == QLatin1String(plugin_ipc::kReasonHostError) ||
           reason == QLatin1String(plugin_ipc::kReasonHeartbeatTimeout) ||
           // 握手失败原因带细节后缀("handshake failed: wire_version ...")
           reason.startsWith(QLatin1String(plugin_ipc::kReasonHandshakeFailed));
}
}  // namespace

static QString host_binary_path() {
    // bplc-plugin-host 与主程序同目录
    return QCoreApplication::applicationDirPath()
         + QStringLiteral("/bplc-plugin-host");
}

bool PluginManager::start_plugin(const PluginManifest& m) {
    // 最后一道防线:市场层已禁用(meta.json enabled=false)的插件不启动,
    // 也不登记进 m_known_manifests(否则随后的 restart_all 会复活它)。
    // 注意:只 gate 清单/市场层的 enabled,绝不 gate 运行时内部的
    // PluginRuntime::disabled(崩溃/断连置位,重启应复活,见 R1)。
    if (!m.enabled) return false;
    // 最小版本声明把关(api_version/min_wire_version/min_app_version):
    // 宿主 >= 声明即加载、无上限;不足不启动 host,登记未加载并经状态
    // 信号报出双方版本,不静默。登记 known 清单供 restart_all 在宿主
    // 升级后重试。
    {
        QString rej = plugin_ipc::api_version_rejection(m.api_version);
        if (rej.isEmpty())
            rej = plugin_manifest_min_rejection(
                m, QCoreApplication::applicationVersion(),
                plugin_ipc::kWireFormatVersion);
        if (!rej.isEmpty()) {
            qWarning() << "PluginManager: not loading" << m.name << "-" << rej;
            m_not_loaded.insert(m.protocol_id);
            {
                QWriteLocker wl(&m_plugins_lock);
                m_known_manifests.insert(m.protocol_id, m);
            }
            emit plugin_status_changed(
                m.protocol_id,
                QString::fromLatin1(plugin_ipc::kStatusDisabledPrefix) + rej);
            return false;
        }
    }
    m_not_loaded.remove(m.protocol_id);  // 重新加载中:不再属未加载
    ensure_ipc_thread();
    auto* rt = new PluginRuntime;
    rt->manifest = m;
    const QString sock_name = plugin_ipc::socket_name(m.name, ++m_socket_seq);
    const QString pid = m.protocol_id;

    // server 在 IPC 线程创建(父对象 = 住在 IPC 线程的 ctx)并监听;
    // newConnection 及其后 socket 的全部信号都在 IPC 线程处理
    bool listening = false;
    run_on_ipc_blocking([this, rt, sock_name, &listening]() {
        QLocalServer::removeServer(sock_name);
        rt->server = new QLocalServer(m_ipc_ctx);
        if (!rt->server->listen(sock_name)) {
            delete rt->server;
            rt->server = nullptr;
            return;
        }
        connect(rt->server, &QLocalServer::newConnection,
                m_ipc_ctx, [this, rt]() { on_new_connection(rt); });
        listening = true;
    });
    if (!listening) {
        delete rt;
        return false;
    }
    auto release_server = [this, rt]() {
        run_on_ipc_blocking([rt]() { delete rt->server; rt->server = nullptr; rt->socket = nullptr; });
    };

    // QProcess 留在 GUI 线程(本对象所属线程)
    rt->process = new QProcess(this);
    connect(rt->process,
            QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, pid](int code, QProcess::ExitStatus) {
                on_process_finished(pid, code);
            });
    connect(rt->process, &QProcess::errorOccurred,
            this, [this, pid]() { on_process_error(pid); });

    rt->process->start(host_binary_path(),
        {QStringLiteral("--socket"), sock_name,
         QStringLiteral("--plugin"), m.dir_path});
    if (!rt->process->waitForStarted(5000)) {
        release_server();
        // 此处同步 delete 安全:已从 waitForStarted 返回、不在 QProcess 信号发射中
        // (启动失败的 errorOccurred 回调里 find_runtime 找不到尚未登记的 rt,不会走 shutdown_runtime)
        delete rt->process;
        delete rt;
        return false;
    }
    {
        QWriteLocker wl(&m_plugins_lock);
        m_plugins.insert(pid, rt);
        m_known_manifests.insert(pid, m);   // 供 restart_plugin 重建
    }
    return true;
}

// ---- 以下三个在 IPC 线程运行 ----

void PluginManager::on_new_connection(PluginRuntime* rt) {
    if (rt->retired.load() || !rt->server) return;
    QLocalSocket* s = rt->server->nextPendingConnection();
    if (!s) return;
    if (rt->socket) {            // 一个插件只接受一条连接
        s->disconnectFromServer();
        s->deleteLater();
        return;
    }
    rt->socket = s;              // 父对象 = server(同在 IPC 线程)
    connect(s, &QLocalSocket::readyRead,
            m_ipc_ctx, [this, rt]() { on_host_ready_read(rt); });
    connect(s, &QLocalSocket::disconnected,
            m_ipc_ctx, [this, rt]() { on_host_disconnected(rt); });
    rt->connected = true;
    if (s->bytesAvailable() > 0) on_host_ready_read(rt);
}

void PluginManager::on_host_disconnected(PluginRuntime* rt) {
    rt->connected = false;
    wake_waiters(rt);   // 等待中的请求立即失败返回(wait_response 查 connected)
    fail_async(rt);     // 在途异步图形请求排队失败回调
    if (rt->retired.load()) return;
    // 状态/信号/协议注册表归 GUI 线程:排队过去停用
    const QString pid = rt->manifest.protocol_id;
    // 执行时复查 rt 仍是该 id 的当前运行时(stop_all + 重新加载后同 id 是新对象)
    QMetaObject::invokeMethod(this, [this, rt, pid]() {
        if (find_runtime(pid) != rt) return;
        disable_plugin(pid, QString::fromLatin1(plugin_ipc::kReasonHostDisconnected));
    }, Qt::QueuedConnection);
}

void PluginManager::on_host_ready_read(PluginRuntime* rt) {
    if (rt->retired.load() || !rt->socket) return;
    // 唯一收包点(IPC 线程):请求的响应按 seq 投递给等待方;Pong 只更新
    // 原子时间戳;其余消息排队到 GUI 线程的 handle_message。
    rt->rx_buf.append(rt->socket->readAll());
    QList<QByteArray> to_gui;
    // 流失步停用原因:帧长非法与 Envelope 解码失败分开记,状态文案可区分
    const char* bad_frame_reason = nullptr;
    for (;;) {
        // 超帧上限帧(如大 RenderResponse):流式丢弃整帧、不断开不禁用,
        // 后续帧照常解析;声明长度离谱(>64MiB)才按流失步处理。
        if (rt->rx_discard_remaining > 0) {
            const qint64 take = qMin<qint64>(rt->rx_discard_remaining, rt->rx_buf.size());
            rt->rx_buf.remove(0, int(take));
            rt->rx_discard_remaining -= take;
            if (rt->rx_discard_remaining > 0) break;
            continue;
        }
        if (rt->rx_buf.size() >= 4) {
            const auto* hp = reinterpret_cast<const uchar*>(rt->rx_buf.constData());
            const qint64 flen = (qint64(hp[0]) << 24) | (qint64(hp[1]) << 16) |
                                (qint64(hp[2]) << 8) | qint64(hp[3]);
            if (flen > plugin_ipc::kMaxIpcFrame) {
                if (flen > kMaxDiscardFrameBytes) {
                    bad_frame_reason = plugin_ipc::kReasonFrameLengthInvalid;
                    break;
                }
                // 先窥类型:ParseResponse 超限静默丢弃会让请求等满
                // 5 s 超时且误报超时;立即置协议错误标志唤醒等待方
                // (parse_via_plugin 据此按 protocol-error 停用)。
                // 头部未到齐先等(发送方正在发大帧,头部随即到达);
                // 缓冲已够大仍识别不了则按未知类型丢弃,不卡死。
                const int peeked =
                    plugin_ipc::peek_envelope_type(rt->rx_buf.mid(4));
                if (peeked == -2 && rt->rx_buf.size() < 64) break;
                if (peeked == int(plugin_ipc::MsgType::ParseResponse)) {
                    rt->oversize_parse_response.store(true);
                    QMutexLocker lock(&rt->ipc_mutex);
                    rt->resp_cv.wakeAll();
                }
                rt->rx_buf.remove(0, 4);
                rt->rx_discard_remaining = flen;
                m_oversize_frame_dropped.fetch_add(1);
                qWarning() << "PluginManager IPC: dropping oversize frame"
                           << flen << "bytes from" << rt->manifest.protocol_id;
                continue;
            }
        }
        QByteArray frame;
        const auto took = plugin_ipc::try_take_frame(rt->rx_buf, frame);
        if (took == plugin_ipc::FrameTake::NeedMore) break;
        if (took == plugin_ipc::FrameTake::Bad) {
            bad_frame_reason = plugin_ipc::kReasonFrameLengthInvalid;
            break;
        }
        quint8 t = 0;
        QByteArray payload;
        QString decode_error;
        if (!plugin_ipc::decode_frame(frame, &t, &payload, &decode_error)) {
            bad_frame_reason = plugin_ipc::kReasonEnvelopeInvalid;
            qWarning() << "PluginManager IPC: invalid protobuf envelope:" << decode_error;
            break;
        }
        QByteArray legacy_frame(1, char(t));
        legacy_frame.append(payload);
        const auto mt = static_cast<plugin_ipc::MsgType>(t);
        if (mt == plugin_ipc::MsgType::ParseResponse ||
            mt == plugin_ipc::MsgType::RenderResponse ||
            mt == plugin_ipc::MsgType::EventAck) {
            // seq 在 proto message 首字段:按类型解析取 seq。解析失败 =
            // 协议错误:ParseResponse 的 seq 不可知,置标志唤醒等待方
            // 按 corrupt 停用;图形响应同理直接排队停用。
            quint64 rseq = 0;
            bool parsed = false;
            pbmsg::RenderResponse render_resp;
            pbmsg::EventAck event_ack;
            if (mt == plugin_ipc::MsgType::ParseResponse) {
                pbmsg::ParseResponse resp;
                parsed = plugin_ipc::parse_message(payload, &resp);
                rseq = resp.seq();
            } else if (mt == plugin_ipc::MsgType::RenderResponse) {
                parsed = plugin_ipc::parse_message(payload, &render_resp);
                rseq = render_resp.seq();
            } else {
                parsed = plugin_ipc::parse_message(payload, &event_ack);
                rseq = event_ack.seq();
            }
            if (!parsed) {
                if (mt == plugin_ipc::MsgType::ParseResponse) {
                    rt->corrupt_parse_response.store(true);
                    QMutexLocker lock(&rt->ipc_mutex);
                    rt->resp_cv.wakeAll();
                } else {
                    const QString pid = rt->manifest.protocol_id;
                    QMetaObject::invokeMethod(this, [this, rt, pid]() {
                        if (find_runtime(pid) != rt) return;
                        disable_plugin(pid, QString::fromLatin1(plugin_ipc::kReasonCorruptResponse));
                    }, Qt::QueuedConnection);
                }
                continue;
            }
            QMutexLocker lock(&rt->ipc_mutex);
            if (rt->waiting.contains(rseq)) {   // 同步等待方(worker 解析)
                rt->responses.insert(rseq, legacy_frame);
                rt->resp_cv.wakeAll();
                continue;
            }
            // 异步图形请求:取出登记项(之后超时扫描不会再看到它,回调恰好一次),
            // 在 IPC 线程解码后排队交给 GUI 线程。未登记(已超时丢弃/发后不管)
            // 的迟到响应直接丢弃。
            auto it = rt->async_reqs.find(rseq);
            if (it == rt->async_reqs.end()) continue;
            PluginAsyncRequest req = std::move(it.value());
            rt->async_reqs.erase(it);
            lock.unlock();
            PluginAsyncResult res;
            bool corrupt = false;
            if (mt == plugin_ipc::MsgType::RenderResponse &&
                req.kind == PluginAsyncRequest::Render) {
                if (render_resp.ok()) {
                    QImage img;
                    const QByteArray png(render_resp.image_png().data(),
                                         int(render_resp.image_png().size()));
                    res.ok = img.loadFromData(png, "PNG");
                    corrupt = !res.ok;  // 声称 ok 但 PNG 解不出 = 协议错误
                    if (res.ok) res.image = img;
                }
            } else if (mt == plugin_ipc::MsgType::EventAck &&
                       req.kind == PluginAsyncRequest::Event) {
                res.ok = true;
                res.needs_redraw = event_ack.needs_redraw();
            }   // 类型与登记不符:按失败回调
            deliver_async(std::move(req), res);
            if (corrupt) {
                const QString pid = rt->manifest.protocol_id;
                QMetaObject::invokeMethod(this, [this, rt, pid]() {
                    if (find_runtime(pid) != rt) return;
                    disable_plugin(pid, QString::fromLatin1(plugin_ipc::kReasonCorruptResponse));
                }, Qt::QueuedConnection);
            }
            continue;
        }
        if (mt == plugin_ipc::MsgType::Pong) {
            pbmsg::Pong pong;
            // seq 校验:0 或大于最近发出的 Ping seq = 伪造/错位,不清
            // 未应答起点(否则假 Pong 能掩盖卡死),计数告警。
            if (!plugin_ipc::parse_message(payload, &pong) ||
                pong.seq() == 0 || pong.seq() > rt->last_ping_seq.load()) {
                m_pong_mismatch.fetch_add(1);
                qWarning() << "PluginManager IPC: Pong seq mismatch from"
                           << rt->manifest.protocol_id;
                continue;
            }
            rt->last_pong_ms = steady_ms();
            // 收到 Pong = 之前所有在飞 Ping 都已被应答(IPC 是 FIFO 单连接),
            // 清掉"首枚未应答 Ping"起点,下一枚 Ping 重新起算。
            rt->first_unanswered_ping_ms = 0;
            continue;
        }
        if (mt == plugin_ipc::MsgType::PluginMessage) {
            // 总线防灌在收包点(IPC 线程)做,入 GUI 队列之前:旧行为
            // 无限制排进 GUI 队列、到 GUI 线程 route 才限流,出错或
            // 恶意 host 可让 GUI 队列与内存无界上涨。限流键与 route
            // 时代一致 = 发送方清单名(from 线上自报不信,route 时覆写)。
            // 载荷损坏同样在此丢弃,不进 GUI。放行的帧照常排队,
            // route 不再重复计数。
            pbmsg::PluginMessage bus_msg;
            if (!plugin_ipc::parse_message(payload, &bus_msg)) {
                qWarning() << "PluginManager: dropping malformed PluginMessage from"
                           << rt->manifest.protocol_id;
                continue;
            }
            const QString topic = QString::fromStdString(bus_msg.topic());
            const QByteArray mp(bus_msg.payload().data(),
                                int(bus_msg.payload().size()));
            bool warn = false;
            const auto verdict =
                m_bus_limiter.check(rt->manifest.name, mp.size(), &warn);
            if (verdict != plugin_ipc::PluginMessageVerdict::kAllow) {
                m_bus_ingress_dropped.fetch_add(1);
                if (warn)
                    qWarning() << "PluginManager: dropping bus message from"
                               << rt->manifest.name << "topic" << topic
                               << "payload" << mp.size() << "bytes:"
                               << (verdict == plugin_ipc::PluginMessageVerdict::kOversized
                                       ? "oversized (cap 512 KiB)"
                                       : "rate limited (100/s per sender)");
                continue;
            }
        }
        to_gui.append(legacy_frame);
    }
    if (!to_gui.isEmpty()) {
        const QString pid = rt->manifest.protocol_id;
        QMetaObject::invokeMethod(this, [this, rt, pid, to_gui]() {
            if (find_runtime(pid) != rt) return;   // 已退役/被同 id 新运行时替换
            for (const QByteArray& fr : to_gui) handle_message(pid, fr);
        }, Qt::QueuedConnection);
    }
    if (bad_frame_reason) {
        // 帧长非法或 Envelope 解码失败:流已失步,无法恢复。先排队停用
        // (原因优先于随后的 "host disconnected"),再断开连接。
        rt->rx_buf.clear();
        const QString pid = rt->manifest.protocol_id;
        const QString reason = QString::fromLatin1(bad_frame_reason);
        QMetaObject::invokeMethod(this, [this, rt, pid, reason]() {
            if (find_runtime(pid) != rt) return;
            disable_plugin(pid, reason);
        }, Qt::QueuedConnection);
        rt->socket->abort();
    }
}

void PluginManager::handle_message(const QString& plugin_id,
                                  const QByteArray& frame) {
    // GUI 线程:可安全注册协议、发信号、触碰视图
    PluginRuntime* rt = find_runtime(plugin_id);
    if (!rt || rt->retired.load()) return;
    if (frame.isEmpty()) return;
    const auto t = static_cast<plugin_ipc::MsgType>(quint8(frame.at(0)));
    const QByteArray payload = frame.mid(1);
    switch (t) {
    case plugin_ipc::MsgType::Hello: {
        pbmsg::Hello hello;
        if (!plugin_ipc::parse_message(payload, &hello)) {
            disable_plugin(plugin_id, QString::fromLatin1(plugin_ipc::kReasonHandshakeFailed));
            break;
        }
        // api_version/min_host_wire 是插件要求的最低宿主版本;能力位
        // 未声明按 0 对待(仍可 ready,但不注册外置解析器)。只信线上
        // 的值,不信清单。
        const int api_ver = int(hello.api_version());
        const QString proto = QString::fromStdString(hello.protocol_id());
        const int wire_ver = int(hello.wire_version());
        const int min_host_wire = int(hello.min_host_wire());
        const quint32 caps = hello.capabilities();
        if (rt->ready.load()) {
            // 重复 Hello:已就绪运行时再握手一律忽略,不重写能力位/
            // 注册 id(旧行为可去掉 has_parser 让 Ext 条目成孤儿:
            // registration_id 被覆写为空后按空归属注销被拒;worker
            // 线程读 registration_id 也与 GUI 重写竞态)。回 HelloAck
            // 带现有注册 id,状态原样保留。
            qWarning() << "PluginManager: ignoring duplicate Hello from"
                       << plugin_id;
            pbmsg::HelloAck ack;
            ack.set_ok(true);
            ack.set_registration_id(rt->registration_id.toStdString());
            ack.set_host_wire_version(uint32_t(plugin_ipc::kWireFormatVersion));
            ack.set_host_api_version(uint32_t(plugin_ipc::kApiVersion));
            post_message(rt, static_cast<quint8>(plugin_ipc::MsgType::HelloAck),
                         plugin_ipc::serialize_message(ack));
            break;
        }
        // 最小支持口径:插件声明的最低要求 <= 宿主版本即接受,无上限;
        // 拒绝文案写明双方版本。
        QString reason;
        if (proto != rt->manifest.protocol_id)
            reason = QStringLiteral("protocol_id mismatch: plugin=%1 manifest=%2")
                         .arg(proto, rt->manifest.protocol_id);
        else
            reason = plugin_ipc::hello_version_rejection(
                api_ver, wire_ver, min_host_wire);
        const bool ok = reason.isEmpty();
        // 注册唯一 id:manager 在握手时赋予 = 插件的注册名(manifest.name,非
        // 线上 name 字段——id 须由 manager 自有清单定,不能由对端自报)。
        // 空 = 未注册外置解析器(无 has_parser 能力位,或注册失败)。
        QString reg_id;
        if (ok && !rt->disabled.load()) {
            rt->last_pong_ms = steady_ms();
            rt->first_unanswered_ping_ms = 0;
            touch_activity(rt);   // 刚握手算活动:新插件前 idle_ms 内仍按活动间隔 Ping
            // 写序:capabilities/registration_id 先写,ready 最后置真
            // (feed/解析路径以 ready 原子为门读这两项,见 broadcast
            // 注释;旧序 ready 在前与注释相反)。
            rt->capabilities = caps;
            // 注册到协议注册表(协议 id → 代理;显示名取自 plugin.json,供界面协议列表)
            // 门控:has_parser 能力位才注册;未声明能力的老插件/面板插件不再进
            // 下拉框(仍保持 ready,可作面板/二次分析)。归属 = 注册唯一 id(写
            // 覆盖层);同归属重复握手不再重复登记(防引用计数膨胀)。外置路径:
            // 与内置同名共存为 Ext 条目,永不影子内置;同 id 已被另一插件登记时
            // 注册失败(先到先得),本插件仍保持 ready,只是协议不进下拉框。
            const QString pid = rt->manifest.protocol_id;
            if (caps & plugin_ipc::kCapabilityHasParser) {
                reg_id = rt->manifest.name;
                if (protocol_owner_plugin_id(pid) != reg_id) {
                    if (!register_external_parser_provider(
                            pid, rt->manifest.display_name,
                            rt->manifest.display_name_en,
                            [pid]() { return make_plugin_parser(pid); },
                            200, reg_id)) {
                        qWarning() << "PluginManager: plugin" << plugin_id
                                   << "failed to register external protocol" << pid
                                   << "(id already held by another plugin)";
                        reg_id.clear();
                    }
                }
            }
            rt->registration_id = reg_id;
            rt->ready = true;
            m_not_loaded.remove(plugin_id);  // 已重新加载:插件列表徽标随之清除
            emit plugin_status_changed(plugin_id, QString::fromLatin1(plugin_ipc::kStatusReady));
        }
        // HelloAck 须在注册之后组装(带注册 id);仍在同一次 handle_message 内
        // 发出,排队到 IPC 线程写出,之后的请求同样排队,FIFO 保证 HelloAck 先发。
        pbmsg::HelloAck ack;
        ack.set_ok(ok);
        ack.set_reason(reason.toStdString());
        ack.set_registration_id(reg_id.toStdString());
        ack.set_host_wire_version(uint32_t(plugin_ipc::kWireFormatVersion));
        ack.set_host_api_version(uint32_t(plugin_ipc::kApiVersion));
        if (ok) {
            post_message(rt, static_cast<quint8>(plugin_ipc::MsgType::HelloAck),
                         plugin_ipc::serialize_message(ack));
        } else {
            // 拒绝:ack 须赶在停用关停之前真正写出(post_message 排队会在
            // rt 退役后被丢弃),故同步经 IPC 线程发出;状态原因带细节
            // (双方版本),插件列表可见。
            const QByteArray ack_payload = plugin_ipc::serialize_message(ack);
            run_on_ipc_blocking([this, rt, ack_payload]() {
                if (rt->socket) {
                    send_message(rt, static_cast<quint8>(plugin_ipc::MsgType::HelloAck),
                                 ack_payload);
                    rt->socket->flush();
                    // 等字节真正进内核:紧接着的停用关停会 disconnect 并
                    // 销毁 socket,不等则 ack 可能随未写缓冲一起被丢
                    rt->socket->waitForBytesWritten(1000);
                }
            });
            disable_plugin(plugin_id,
                           QString::fromLatin1(plugin_ipc::kReasonHandshakeFailed) +
                               QStringLiteral(": ") + reason);
        }
        break;
    }
    case plugin_ipc::MsgType::PluginMessage: {
        // 插件间通讯:host 插件发出,主进程总线按目标名中转。from 不信
        // 线上自报,按本运行时清单名覆写(防插件冒充他人;诚实 host 本
        // 就填自己的清单名,行为不变)。载荷损坏丢弃 + 告警(收包点已
        // 解析过一次,此处再解析取字段)。
        pbmsg::PluginMessage bus_msg;
        if (!plugin_ipc::parse_message(payload, &bus_msg)) {
            qWarning() << "PluginManager: dropping malformed PluginMessage from"
                       << plugin_id;
            break;
        }
        route_plugin_message(rt->manifest.name,
                             QString::fromStdString(bus_msg.to()),
                             QString::fromStdString(bus_msg.topic()),
                             QByteArray(bus_msg.payload().data(),
                                        int(bus_msg.payload().size())));
        break;
    }
    case plugin_ipc::MsgType::RequestRedraw: {
        // 插件主动请求重绘:通知所有注册的视图(GUI 对象,只能在 GUI 线程)
        for (PluginGraphicsView* v : m_graphics_views.value(plugin_id))
            v->on_plugin_request_redraw();
        break;
    }
    default:
        // 未知类型(新插件的新消息):忽略并计数,不停用插件
        m_unknown_message.fetch_add(1);
        qWarning() << "PluginManager: ignoring unknown message type"
                   << int(t) << "from" << plugin_id;
        break;
    }
}

void PluginManager::send_message(PluginRuntime* rt, quint8 type,
                                const QByteArray& payload) {
    Q_ASSERT(!m_ipc_thread || QThread::currentThread() == m_ipc_thread);
    if (!rt->socket) return;
    const QByteArray frame = plugin_ipc::encode_frame(type, payload);
    if (frame.isEmpty()) {
        qWarning() << "PluginManager IPC: failed to encode protobuf frame" << type;
        return;
    }
    rt->socket->write(frame);
    rt->socket->flush();
}

void PluginManager::post_message(PluginRuntime* rt, quint8 type,
                                 const QByteArray& payload) {
    if (!m_ipc_ctx) return;
    if (QThread::currentThread() == m_ipc_thread) {
        if (!rt->retired.load()) send_message(rt, type, payload);
        return;
    }
    // payload 按值捕获只是 QByteArray 隐式共享(引用计数),不复制
    // 字节;全程 const 引用传递、无 detach 路径,多接收方共用一份。
    // socket 属 IPC 线程:排队过去写出;执行时 rt 可能已退役
    // (socket 已释放),复查后再写。rt 本体在管理器析构前不会释放。
    QMetaObject::invokeMethod(m_ipc_ctx, [this, rt, type, payload]() {
        if (!rt->retired.load()) send_message(rt, type, payload);
    }, Qt::QueuedConnection);
}

void PluginManager::post_feed_message(PluginRuntime* rt, const QByteArray& payload) {
    if (!m_ipc_ctx) return;
    // 背压检查必须在 IPC 线程做(socket 归属);排队 lambda 内复查 retired/socket。
    if (!reserve_queued(rt, payload.size() + 64)) {
        m_feed_dropped.fetch_add(1);
        return;  // 排队有界
    }
    auto send_checked = [this, rt, payload]() {
        rt->queued_best_effort_bytes.fetch_sub(payload.size() + 64);
        if (rt->retired.load() || !rt->socket) return;
        if (rt->socket->bytesToWrite() > best_effort_write_cap(rt)) {
            m_feed_dropped.fetch_add(1);
            return;
        }
        send_message(rt, static_cast<quint8>(plugin_ipc::MsgType::MsduInfoFeed), payload);
    };
    if (QThread::currentThread() == m_ipc_thread) {
        send_checked();
        return;
    }
    QMetaObject::invokeMethod(m_ipc_ctx, send_checked, Qt::QueuedConnection);
}

void PluginManager::post_bus_message(PluginRuntime* rt, const QByteArray& payload) {
    if (!m_ipc_ctx) return;
    // 与 feed 同款背压:接收方不读数据时 socket 待写字节只涨不落,
    // 超上限丢弃该条并计数(告警每秒至多一次),不断开、不禁用。
    if (!reserve_queued(rt, payload.size() + 64)) {
        m_bus_delivery_dropped.fetch_add(1);
        return;
    }
    auto send_checked = [this, rt, payload]() {
        rt->queued_best_effort_bytes.fetch_sub(payload.size() + 64);
        if (rt->retired.load() || !rt->socket) return;
        if (rt->socket->bytesToWrite() > best_effort_write_cap(rt)) {
            m_bus_delivery_dropped.fetch_add(1);
            const qint64 now = steady_ms();
            qint64 last = m_bus_delivery_warn_ms.load();
            if (now - last >= 1000 &&
                m_bus_delivery_warn_ms.compare_exchange_strong(last, now))
                qWarning() << "PluginManager: bus delivery to"
                           << rt->manifest.name << "dropped, receiver write"
                           << "buffer over" << best_effort_write_cap(rt) << "bytes";
            return;
        }
        send_message(rt, static_cast<quint8>(plugin_ipc::MsgType::PluginMessage),
                     payload);
    };
    if (QThread::currentThread() == m_ipc_thread) {
        send_checked();
        return;
    }
    QMetaObject::invokeMethod(m_ipc_ctx, send_checked, Qt::QueuedConnection);
}

void PluginManager::broadcast_msdu_feed(const ParseResult& r, const BplcFrame& frame) {
    QList<PluginRuntime*> runtimes;
    {
        QReadLocker rl(&m_plugins_lock);
        if (m_plugins.isEmpty()) return;
        runtimes = m_plugins.values();
    }
    // 先看有没有订阅者:无订阅者时不编码,避免每帧白白序列化。
    // capabilities 只在握手时写一次、写后才置 ready;ready(原子)为真时读它是安全的。
    auto subscribed = [](const PluginRuntime* rt) {
        return rt->ready.load() && !rt->disabled.load() && !rt->retired.load() &&
               rt->connected.load() &&
               (rt->capabilities & plugin_ipc::kCapabilitySubscribeMsduInfo);
    };
    bool any = false;
    for (const PluginRuntime* rt : runtimes) {
        if (subscribed(rt)) { any = true; break; }
    }
    if (!any) return;
    const QByteArray payload = plugin_feed::encode_msdu_feed(r, frame);
    if (payload.isEmpty()) return;  // 编码失败(不应发生):丢弃该帧
    for (PluginRuntime* rt : runtimes) {
        if (!subscribed(rt)) continue;
        // feed 不算活动:不调 touch_activity(见头文件注释)
        post_feed_message(rt, payload);
    }
}

bool PluginManager::notify_parser_activated(const QString& protocol_id,
                                            const QString& registration_id,
                                            bool active) {
    PluginRuntime* rt = find_runtime(protocol_id);
    if (!rt) return false;  // 无此运行时(内置协议/插件未加载)
    // 注册 id 须与握手时赋予的一致:同协议 id 被另一插件接管时,旧归属的
    // 激活/关闭信号绝不能发到新插件头上。registration_id 只在握手时写
    // 一次(GUI 线程),与 capabilities 同款读法。
    if (rt->registration_id != registration_id) return false;
    if (!rt->ready.load() || rt->disabled.load() || rt->retired.load() ||
        !rt->connected.load())
        return false;  // 未就绪:不发,ready 到达后由调用方状态翻转补发
    pbmsg::ParserActivated msg;
    msg.set_active(active);
    // 排队到 IPC 线程写出,不阻塞调用方(与 A-1 feed 同款);激活不算
    // 解析活动,不调 touch_activity。
    post_message(rt, static_cast<quint8>(plugin_ipc::MsgType::ParserActivated),
                 plugin_ipc::serialize_message(msg));
    return true;
}

void PluginManager::reset_dissectors() {
    QList<PluginRuntime*> runtimes;
    {
        QReadLocker rl(&m_plugins_lock);
        runtimes = m_plugins.values();
    }
    for (PluginRuntime* rt : runtimes) {
        if (!rt->ready.load() || rt->disabled.load() || rt->retired.load() ||
            !rt->connected.load())
            continue;  // 未就绪:不发(插件尚无跨帧状态可清)
        // 排队到 IPC 线程写出,不阻塞调用方;重置不算活动,不调
        // touch_activity(与 A-1 feed / A-2 激活同款)。
        post_message(rt, static_cast<quint8>(plugin_ipc::MsgType::ResetDissector),
                     QByteArray());
    }
}

void PluginManager::route_plugin_message(const QString& from,
                                         const QString& to,
                                         const QString& topic,
                                         const QByteArray& payload) {
    // host 来源已在 IPC 线程收包点过限流(入 GUI 队列之前),此处
    // 不再重复计数;进程内来源的限流在 send_plugin_message 入口。
    emit plugin_message_received(from, to, topic, payload);
    // host→host 直投:目标是另一个 host 插件时在本层转发(无需绕 UI 层;
    // 进程内同名实例由 MainWindow 经信号补投,按名广播语义)。自寻址
    // 不直投(信号仍发,进程内同名实例照常收到)。
    if (!to.isEmpty() && to != from)
        deliver_plugin_message(to, from, topic, payload);
}

bool PluginManager::send_plugin_message(const QString& to_name,
                                        const QString& from_name,
                                        const QString& topic,
                                        const QByteArray& payload) {
    // 防灌入口(进程内来源经 MainWindow 接线到此):与 host 收包点
    // 同限额,按 from_name 计;超限返回 false 静默丢弃(告警节流)。
    bool warn = false;
    const auto verdict =
        m_bus_limiter.check(from_name, payload.size(), &warn);
    if (verdict != plugin_ipc::PluginMessageVerdict::kAllow) {
        if (warn)
            qWarning() << "PluginManager: dropping bus message from"
                       << from_name << "topic" << topic << "payload"
                       << payload.size() << "bytes:"
                       << (verdict == plugin_ipc::PluginMessageVerdict::kOversized
                               ? "oversized (cap 512 KiB)"
                               : "rate limited (100/s per sender)");
        return false;
    }
    return deliver_plugin_message(to_name, from_name, topic, payload);
}

bool PluginManager::deliver_plugin_message(const QString& to_name,
                                           const QString& from_name,
                                           const QString& topic,
                                           const QByteArray& payload) {
    QList<PluginRuntime*> runtimes;
    {
        QReadLocker rl(&m_plugins_lock);
        runtimes = m_plugins.values();
    }
    for (PluginRuntime* rt : runtimes) {
        if (rt->manifest.name != to_name) continue;
        if (!rt->ready.load() || rt->disabled.load() || rt->retired.load() ||
            !rt->connected.load())
            return false;  // 目标未就绪:静默丢弃(arch 语义)
        // 整帧装帧核算:payload 在上限内但加头部超帧上限时本地拒绝,
        // 不让 encode 失败在发送端被当连接故障。route 来源本就装在
        // 一帧里进来,from 覆写为清单名后仍可能变长,故统一在此查。
        if (!plugin_ipc::plugin_message_fits_frame(from_name, to_name,
                                                   topic, payload.size())) {
            m_bus_framefit_dropped.fetch_add(1);
            qWarning() << "PluginManager: bus message from" << from_name
                       << "to" << to_name << "topic" << topic << "payload"
                       << payload.size()
                       << "bytes does not fit IPC frame, dropped";
            return false;
        }
        pbmsg::PluginMessage bus_msg;
        bus_msg.set_from(from_name.toStdString());
        bus_msg.set_to(to_name.toStdString());
        bus_msg.set_topic(topic.toStdString());
        bus_msg.set_payload(payload.constData(), size_t(payload.size()));
        const QByteArray body = plugin_ipc::serialize_message(bus_msg);
        // 排队到 IPC 线程写出,不阻塞调用方;总线不算活动,不调
        // touch_activity。post_bus_message 带背压:接收方不读时丢弃
        // 而非让写缓冲无界上涨。
        post_bus_message(rt, body);
        return true;
    }
    return false;  // 目标不存在:静默丢弃
}

quint64 PluginManager::begin_request(PluginRuntime* rt) {
    const quint64 seq = ++rt->seq;
    QMutexLocker lock(&rt->ipc_mutex);
    rt->waiting.insert(seq);
    return seq;
}

bool PluginManager::wait_response(PluginRuntime* rt, quint64 seq,
                                  int timeout_ms, QByteArray* frame) {
    // 任何请求线程(worker / GUI)统一用条件变量等 IPC 线程投递响应;
    // 停用、退役或断线时被 wake_waiters 立即唤醒。GUI 不再跑嵌套事件循环。
    Q_ASSERT(QThread::currentThread() != m_ipc_thread);
    // GUI 线程绝不应阻塞等插件 IPC(图形请求已全部异步化)。仍被调用说明
    // 有新的 GUI 调用方误用了同步路径:告警(debug 下断言)以便尽早发现。
    if (on_gui_thread()) {
        qWarning("PluginManager: wait_response called on the GUI thread "
                 "(blocking plugin IPC on GUI is not allowed; use the async API)");
        Q_ASSERT_X(false, "PluginManager::wait_response",
                   "blocking plugin IPC on the GUI thread");
    }
    QDeadlineTimer deadline(timeout_ms);
    QMutexLocker lock(&rt->ipc_mutex);
    while (!rt->responses.contains(seq) && !rt->retired.load() &&
           !rt->disabled.load() && rt->connected.load() &&
           !rt->oversize_parse_response.load() &&
           !rt->corrupt_parse_response.load()) {
        if (deadline.hasExpired()) break;
        rt->resp_cv.wait(&rt->ipc_mutex, deadline);
    }
    const bool got = rt->responses.contains(seq);
    if (got) *frame = rt->responses.take(seq);
    rt->waiting.remove(seq);
    return got;
}

bool PluginManager::parse_via_plugin(const QString& protocol_id,
                                   const BplcFrame& frame, MsduState& msdu,
                                   const ParseFilter& filter,
                                   ParseResult* result,
                                   const DisplayContext& display, bool probe) {
    PluginRuntime* rt = find_runtime(protocol_id);
    if (!rt) return false;
    // 退役/禁用/未就绪:不再发请求(socket 只由 IPC 线程触碰,这里不读 rt->socket)
    if (!rt->ready || rt->disabled || rt->retired.load()) return false;
    touch_activity(rt);   // 解析请求 = 插件在干活,心跳按活动间隔走
    rt->corrupt_parse_response.store(false);
    const quint64 seq = begin_request(rt);

    pbmsg::ParseRequest req;
    req.set_seq(seq);
    plugin_proto::to_proto(frame, req.mutable_frame());
    plugin_proto::to_proto(msdu, req.mutable_msdu_state());
    plugin_proto::to_proto(filter, req.mutable_filter());
    plugin_proto::to_proto(display, req.mutable_display_context());
    post_message(rt, static_cast<quint8>(plugin_ipc::MsgType::ParseRequest),
                 plugin_ipc::serialize_message(req));

    // 阻塞等待响应(worker 线程调用,不阻塞 UI);响应由 IPC 线程收包后按 seq 投递
    QByteArray fr;
    const bool got = wait_response(rt, seq, kParseTimeoutMs, &fr);
    ParseResult r;
    MsduState new_msdu;
    bool corrupt = false;
    if (got) {
        // ParseResponse{seq, ok, result, msdu_state}:ok 只表示 host
        // 正常应答,正常拒帧 accept=false 也走完整 result(原因干净);
        // 异常/未就绪 ok=false 同样带 result+msdu_state。accept 以
        // result 内为准,不再用 ok 覆盖。
        pbmsg::ParseResponse resp;
        corrupt = fr.isEmpty() ||
                  !plugin_ipc::parse_message(fr.mid(1), &resp) ||
                  !plugin_proto::from_proto(resp.result(), &r);
        if (!corrupt) {
            plugin_proto::from_proto(resp.msdu_state(), &new_msdu);
            // 插件位由 manager 显式置位(防插件冒充内置协议着色),
            // 不藏在解码里。
            r.protocol = static_cast<ProtocolVariant>(
                quint8(r.protocol) | kProtocolPluginBit);
        }
        // 载荷来自插件进程:proto 解析失败或字段树深度/节点预算超限
        // = 协议错误,不接受半棵树,按下方同一路径停用插件
    }
    if (!got && (rt->oversize_parse_response.load() ||
                 rt->corrupt_parse_response.load()))
        corrupt = true;  // 超限/损坏 ParseResponse:协议错误,不是超时
    if (!got || corrupt) {
        r = ParseResult();
        r.accept = false;
        r.reject_reason = corrupt ? QStringLiteral("plugin ipc protocol error (corrupt ParseResponse)")
                                  : QStringLiteral("plugin parse timeout/crash");
        if (rt->retired.load()) return false;   // stop_all 主动停机,不算超时
        if (rt->disabled.load() || !rt->connected.load()) return false;  // 已停用/断线:状态已另行上报
        // 探针模式(导出重剖):失败只降级本次重剖,不禁用/注销/发状态——
        // 否则导出一次超时就会经 MainWindow 停掉正在进行的采集。插件若
        // 真失效,采集路径下一次解析会走下方正常禁用+停采集判定。
        if (probe) return false;
        // 超时很可能意味着 host 挂了;响应损坏说明插件不守协议:都禁用插件
        // 注意:不能在 worker 线程直接调 disable_plugin(涉及信号),标记即可;
        // 注册表注销是纯互斥操作,可在工作线程内同步完成(见下);排队的 GUI
        // 部分再收尾:发状态、退役运行时并异步杀进程(见 shutdown_runtime)。
        // 状态字符串保持原样(ipc-decode-probe
        // 断言了 "timeout-disabled" / "protocol-error-disabled"),不要改成
        // disable_plugin 的 "disabled: ..." 形式。
        if (rt->disabled.exchange(true)) return false;
        rt->ready = false;
        wake_waiters(rt);   // 同插件其他等待者立即返回
        fail_async(rt);     // 同插件在途异步图形请求排队失败回调
        // A3(移植 parser 分支):超时/损坏后在工作线程内同步注销注册表条目。
        // 注册表操作全程持 registry_mutex,工作线程调安全;不能等排队的 GUI
        // lambda:超时与 GUI 事件泵之间的窗口里条目仍在,代理继续拒帧、按归属
        // 取解析器仍拿到已死代理。GUI lambda 只保留状态/退役收尾,不再注销
        // (重复注销无害,但单点更清晰;GUI disable_plugin 路径的注销照旧)。
        // 归属 = 注册唯一 id(未注册时为空,注销为无操作)。
        unregister_parser_for_owner(rt->manifest.protocol_id, rt->registration_id);
        const QString reason = r.reject_reason;
        QMetaObject::invokeMethod(this, [this, rt, protocol_id, reason, corrupt]() {
            if (rt->retired.load()) return;
            rt->disable_reason = reason;
            if (!corrupt)  // 解析超时:插件列表属未加载(协议错误不在此列)
                m_not_loaded.insert(protocol_id);
            emit plugin_status_changed(protocol_id, QString::fromLatin1(
                corrupt ? plugin_ipc::kStatusProtocolErrorDisabled
                        : plugin_ipc::kStatusTimeoutDisabled));
            shutdown_runtime(rt);
        }, Qt::QueuedConnection);
        return false;
    }
    *result = r;
    msdu = new_msdu;
    return true;
}

void PluginManager::on_process_finished(const QString& plugin_id, int code) {
    Q_UNUSED(code);
    PluginRuntime* rt = find_runtime(plugin_id);
    if (!rt) return;
    if (!rt->disabled) {
        // 非预期退出(未主动禁用):视为崩溃
        disable_plugin(plugin_id, QString::fromLatin1(plugin_ipc::kReasonHostExited));
    }
}

void PluginManager::on_process_error(const QString& plugin_id) {
    disable_plugin(plugin_id, QString::fromLatin1(plugin_ipc::kReasonHostError));
}

void PluginManager::disable_plugin(const QString& plugin_id,
                                  const QString& reason) {
    // 调用方:GUI 线程。幂等条件是 retired(不是 disabled):解析超时路径的
    // worker 线程会先原子置 disabled 再排队到 GUI,排队部分也要能走到收尾。
    PluginRuntime* rt = find_runtime(plugin_id);
    if (!rt || rt->retired.load()) return;
    rt->disabled = true;
    rt->disable_reason = reason;
    rt->ready = false;
    wake_waiters(rt);   // 等待中的请求立即失败返回,不必等满超时
    fail_async(rt);     // 在途异步图形请求排队失败回调(不在本调用内重入回调)
    // 按归属注销:只摘本插件的覆盖条目(引用计数 -1),不动他人/内置;
    // 归属 = 注册唯一 id(未注册时为空,注销为无操作)
    unregister_parser_for_owner(rt->manifest.protocol_id, rt->registration_id);
    if (is_not_loaded_reason(reason))
        m_not_loaded.insert(plugin_id);
    emit plugin_status_changed(plugin_id, QString::fromLatin1(plugin_ipc::kStatusDisabledPrefix) + reason);
    shutdown_runtime(rt);
}

void PluginManager::shutdown_runtime(PluginRuntime* rt) {
    // 调用方:GUI 线程。先退役(防迟到的排队回调/请求线程再碰到它),再清 IPC,
    // 最后异步杀进程——terminate 不阻塞 GUI,2 s 兜底 kill。
    const QString pid = rt->manifest.protocol_id;
    rt->retired.store(true);
    {
        QWriteLocker wl(&m_plugins_lock);
        if (m_plugins.value(pid) == rt) m_plugins.remove(pid);
    }
    m_retired.append(rt);
    // IPC 线程:发 Shutdown、断开并释放 socket/server(同 stop_all 第二遍)。
    run_on_ipc_blocking([this, rt]() {
        if (rt->socket) {
            QObject::disconnect(rt->socket, nullptr, m_ipc_ctx, nullptr);
            QByteArray p;
            send_message(rt, static_cast<quint8>(plugin_ipc::MsgType::Shutdown), p);
            rt->socket->flush();
            rt->socket->disconnectFromServer();
        }
        rt->connected = false;
        delete rt->server;      // socket 是 server 的子对象,一并销毁
        rt->server = nullptr;
        rt->socket = nullptr;
        rt->rx_buf.clear();
    });
    // GUI 线程:关停 host 进程。已退出的释放对象;还在跑的先断开旧的
    // finished/error 回调(免得重入 disable),terminate 后挂 2 s 定时器兜底 kill。
    QProcess* proc = rt->process;
    if (!proc) return;
    proc->disconnect(this);
    if (proc->state() == QProcess::NotRunning) {
        // 不能 delete:本函数常经 on_process_finished/on_process_error → disable_plugin
        // 从该 QProcess 自己的 finished/errorOccurred 信号里调进来,信号返回后
        // QProcessPrivate 还会继续 emit(errorOccurred(Crashed) 之后还有
        // readChannelFinished/finished)⇒ 同步 delete 即释放后使用。延迟到事件循环释放。
        rt->process = nullptr;
        proc->deleteLater();
        return;
    }
    // 正常退出时收尸:释放 QProcess 对象
    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [rt](int, QProcess::ExitStatus) {
                if (rt->process) {
                    rt->process->deleteLater();
                    rt->process = nullptr;
                }
            });
    // 先给 host 一段宽限自己读完 Shutdown(及握手拒绝的 HelloAck)后
    // 退出:Shutdown 与 terminate 同时发等于没发,拒绝原因 ack 也常在
    // host 读到前就被 terminate 杀掉。宽限后仍在跑才 terminate,
    // 再由下面的定时器兜底 kill。
    QTimer::singleShot(300, this, [rt]() {
        QProcess* p = rt->process;
        if (p && p->state() != QProcess::NotRunning) p->terminate();
    });
    // 定时器挂在管理器上:管理器销毁时自动失效,不会对已析构对象操作
    QTimer::singleShot(kDisableKillTimeoutMs, this, [rt]() {
        QProcess* p = rt->process;
        if (!p) return;
        if (p->state() != QProcess::NotRunning) p->kill();
        // kill 后 finished 信号会触发上面的收尸;已退出则直接释放
        if (p->state() == QProcess::NotRunning) {
            p->deleteLater();
            rt->process = nullptr;
        }
    });
}

bool PluginManager::restart_plugin(const QString& protocol_id) {
    // 调用方:GUI 线程(起 QProcess + 动 m_plugins)。先停旧运行时(若有),
    // 再用登记的清单走 start_plugin 重建全新运行时。
    PluginManifest m;
    bool found = false;
    {
        PluginRuntime* rt = find_runtime(protocol_id);
        if (rt) {
            m = rt->manifest;
            found = true;
        } else {
            QReadLocker rl(&m_plugins_lock);
            const auto it = m_known_manifests.find(protocol_id);
            if (it != m_known_manifests.end()) {
                m = it.value();
                found = true;
            }
        }
    }
    if (!found && !m_plugins_dirs.isEmpty()) {
        // 未登记:restart_all 会把 meta.json 禁用的插件摘出登记(徽标语义:
        // 不算"需重启")。用户之后在市场改回启用再单独重启时,按磁盘重扫找回
        // 清单,否则 restart_plugin 永远返回 false、插件无法恢复。
        for (const PluginManifest& sm : scan_manifests_all(m_plugins_dirs)) {
            if (sm.protocol_id == protocol_id) {
                m = sm;
                found = true;
                break;
            }
        }
    }
    if (!found) return false;
    if (!QDir(m.dir_path).exists()) {
        // 卸载后目录已不存在:先停掉还在跑的旧运行时(与改动前一致),
        // 再摘除登记,下次 restart_all 不再尝试它
        if (find_runtime(protocol_id))
            disable_plugin(protocol_id, QString::fromLatin1(plugin_ipc::kReasonRestartRequested));
        QWriteLocker wl(&m_plugins_lock);
        m_known_manifests.remove(protocol_id);
        return false;
    }
    // 启用状态以磁盘最新 meta.json 为准:用户可能在插件启动后于市场
    // 对话框改动开关,运行中清单/登记的清单都可能已过期,故重读。
    // 重读失败(清单已损坏)时沿用旧清单,交给 start_plugin/host 去失败。
    const PluginManifest fresh = read_plugin_manifest(m.dir_path);
    if (fresh.valid) m = fresh;
    if (!m.enabled) {
        // 市场层已禁用:运行中的先停掉,然后返回 true 表示"跳过",
        // 不是失败(调用方 restart_all 另行计数 skipped_disabled)。
        if (find_runtime(protocol_id))
            disable_plugin(protocol_id, QString::fromLatin1(plugin_ipc::kReasonDisabledInMeta));
        QWriteLocker wl(&m_plugins_lock);
        if (m_known_manifests.contains(protocol_id))
            m_known_manifests[protocol_id] = m;  // 登记保持与磁盘一致
        return true;
    }
    if (find_runtime(protocol_id))
        disable_plugin(protocol_id, QString::fromLatin1(plugin_ipc::kReasonRestartRequested));
    return start_plugin(m);
}

PluginRestartAllResult PluginManager::restart_all() {
    // 以磁盘为准重扫:只遍历 m_known_manifests 会漏掉"装好但从未启动过"或
    // "刚拷进目录还没 load_all" 的插件,一键重载对它们完全无效。
    QList<PluginManifest> manifests;
    if (!m_plugins_dirs.isEmpty())
        manifests = scan_manifests_all(m_plugins_dirs);
    if (manifests.isEmpty()) {
        // 没有记录根目录(或目录已空):退回登记清单,保持旧行为
        QReadLocker rl(&m_plugins_lock);
        for (auto it = m_known_manifests.cbegin(); it != m_known_manifests.cend(); ++it)
            manifests.append(it.value());
    }
    PluginRestartAllResult res;
    for (const PluginManifest& scanned : manifests) {
        PluginManifest m = scanned;
        // 启用状态以磁盘最新 meta.json 为准(启动后用户可能在市场对话框改开关)
        const PluginManifest fresh = read_plugin_manifest(m.dir_path);
        if (fresh.valid) m = fresh;
        if (!m.enabled) {
            if (find_runtime(m.protocol_id))
                disable_plugin(m.protocol_id,
                               QStringLiteral("disabled in meta.json"));
            QWriteLocker wl(&m_plugins_lock);
            m_known_manifests.remove(m.protocol_id);
            ++res.skipped_disabled;
            continue;
        }
        ++res.attempted;
        // 先停旧运行时再重建。旧 host 的退出是异步的(terminate + 2s 兜底 kill),
        // 新 host 用递增序号的 socket 名,重启窗口内新旧不会撞名。
        if (find_runtime(m.protocol_id))
            disable_plugin(m.protocol_id, QStringLiteral("restart requested"));
        if (start_plugin(m)) ++res.ok;
    }
    return res;
}

void PluginManager::check_heartbeats() {
    const qint64 now = steady_ms();
    // 心跳参数已在构造时读一次(m_hb_*),此处不再每轮重读 QSettings。
    const int interval_ms = m_hb_interval_ms;
    const int idle_ms = m_hb_idle_ms;
    const int timeout_ms = m_hb_timeout_ms;
    // 定时器按最小间隔走,保证配置改小后 Ping 节奏能跟上
    const int tick_ms = qBound(200, qMin(interval_ms, idle_ms), 60000);
    if (m_hb_timer.interval() != tick_ms) m_hb_timer.setInterval(tick_ms);
    QMap<QString, PluginRuntime*> snapshot;
    {
        QReadLocker rl(&m_plugins_lock);
        snapshot = m_plugins;
    }
    for (auto it = snapshot.cbegin(); it != snapshot.cend(); ++it) {
        PluginRuntime* rt = it.value();
        if (!rt->ready || rt->disabled || !rt->connected.load()) continue;
        // 空闲 = 自上次活动起超过空闲间隔未解析/无图形请求。刚握手的插件
        // 在握手时记过一次活动,故新插件前 idle_ms 内仍按活动间隔 Ping,
        // 卡死的 host 仍能快速发现;真正空闲的插件才退避到 idle_ms。
        const qint64 last_act = rt->last_activity_ms.load();
        const bool idle = (last_act > 0) && (now - last_act > idle_ms);
        const int cadence_ms = idle ? idle_ms : interval_ms;
        // 只在到节奏时发 Ping:空闲插件两次 Ping 之间不发、不吵 host
        if (now - rt->last_ping_ms.load() >= cadence_ms) {
            // 发 Ping:排队到 IPC 线程写 socket(GUI 线程不碰 socket)
            pbmsg::Ping ping;
            ping.set_seq(++rt->seq);
            rt->last_ping_seq.store(ping.seq());
            post_message(rt, static_cast<quint8>(plugin_ipc::MsgType::Ping),
                         plugin_ipc::serialize_message(ping));
            rt->last_ping_ms = now;
            ++rt->ping_count;
            // 记下"首枚未应答 Ping"的发出时刻:超时从它起算。
            // 已有未应答 Ping 时不覆盖——否则每发一枚就重置起点,卡死的 host
            // 永远等不到超时(旧实现用 last_pong 做起点,同样有这个毛病)。
            qint64 expected = 0;
            rt->first_unanswered_ping_ms.compare_exchange_strong(expected, now);
        }
        // 超时从第一枚未应答 Ping 起算;没有在飞 Ping 时不可能超时。
        const qint64 pending_since = rt->first_unanswered_ping_ms.load();
        if (pending_since > 0 && now - pending_since > timeout_ms) {
            disable_plugin(it.key(), QString::fromLatin1(plugin_ipc::kReasonHeartbeatTimeout));
        }
    }
}

int PluginManager::heartbeat_interval_ms() const {
    return appcfg::plugin_heartbeat_interval_ms();
}

int PluginManager::heartbeat_idle_interval_ms() const {
    return appcfg::plugin_heartbeat_idle_ms();
}

int PluginManager::heartbeat_timeout_ms() const {
    return appcfg::plugin_heartbeat_timeout_ms();
}

quint64 PluginManager::ping_count(const QString& protocol_id) const {
    const PluginRuntime* rt = find_runtime(protocol_id);
    return rt ? rt->ping_count.load() : 0;
}

// ---- 图形(Phase3):GUI 线程异步请求 ----

bool PluginManager::has_graphics(const QString& protocol_id) const {
    const PluginRuntime* rt = find_runtime(protocol_id);
    return rt && rt->manifest.graphics;
}

quint64 PluginManager::start_async(PluginRuntime* rt, PluginAsyncRequest::Kind kind,
                                   QObject* context,
                                   std::function<void(const PluginAsyncResult&)> cb,
                                   const std::function<QByteArray(quint64)>& make_payload,
                                   quint8 msg_type) {
    if (!rt->ready || rt->disabled || rt->retired.load() || !rt->connected.load())
        return 0;
    if (!rt->manifest.graphics) return 0;
    touch_activity(rt);   // 图形请求 = 插件在干活,心跳按活动间隔走
    const quint64 seq = ++rt->seq;
    const bool cb_registered = bool(cb);
    if (cb) {
        PluginAsyncRequest req;
        req.kind = kind;
        req.ctx = context;
        req.cb = std::move(cb);
        req.deadline_ms = steady_ms() + kGraphicsTimeoutMs;
        QMutexLocker lock(&rt->ipc_mutex);
        // 在锁内复查:断线/停用方先置标志再取锁 fail_async,二者必有其一看到对方,
        // 登记项不会成为孤儿(兜底还有超时扫描)
        if (!rt->connected.load() || rt->disabled.load() || rt->retired.load())
            return 0;
        rt->async_reqs.insert(seq, std::move(req));
    }
    post_message(rt, msg_type, make_payload(seq));
    if (cb_registered && !m_async_timer.isActive()) m_async_timer.start();   // 超时扫描
    return seq;
}

quint64 PluginManager::request_render_async(const QString& protocol_id, int w, int h,
                                            QObject* context, RenderCallback cb) {
    Q_ASSERT_X(!QCoreApplication::instance() || QThread::currentThread() == thread(),
               "PluginManager::request_render_async", "must be called on the GUI thread");
    if (!context || !cb) return 0;
    PluginRuntime* rt = find_runtime(protocol_id);
    if (!rt) return 0;
    auto seq_holder = std::make_shared<quint64>(0);
    const quint64 seq = start_async(
        rt, PluginAsyncRequest::Render, context,
        [cb = std::move(cb), seq_holder](const PluginAsyncResult& r) {
            cb(*seq_holder, r.ok, r.image);
        },
        [w, h](quint64 s) {
            pbmsg::RenderRequest req;
            req.set_seq(s);
            req.set_width(w);
            req.set_height(h);
            return plugin_ipc::serialize_message(req);
        },
        static_cast<quint8>(plugin_ipc::MsgType::RenderRequest));
    *seq_holder = seq;   // 回调总是排队执行,此时 seq 已写入
    return seq;
}

quint64 PluginManager::send_graphics_event_async(const QString& protocol_id,
                                                 const GraphicsEvent& e,
                                                 QObject* context, EventCallback cb) {
    Q_ASSERT_X(!QCoreApplication::instance() || QThread::currentThread() == thread(),
               "PluginManager::send_graphics_event_async", "must be called on the GUI thread");
    if (cb && !context) return 0;
    PluginRuntime* rt = find_runtime(protocol_id);
    if (!rt) return 0;
    auto seq_holder = std::make_shared<quint64>(0);
    std::function<void(const PluginAsyncResult&)> inner;
    if (cb) {
        inner = [cb = std::move(cb), seq_holder](const PluginAsyncResult& r) {
            cb(*seq_holder, r.ok, r.needs_redraw);
        };
    }
    const quint64 seq = start_async(
        rt, PluginAsyncRequest::Event, context, std::move(inner),
        [e](quint64 s) {
            pbmsg::GraphicsEventMsg msg;
            msg.set_seq(s);
            plugin_proto::to_proto(e, msg.mutable_event());
            return plugin_ipc::serialize_message(msg);
        },
        static_cast<quint8>(plugin_ipc::MsgType::GraphicsEventMsg));
    *seq_holder = seq;
    return seq;
}

void PluginManager::deliver_async(PluginAsyncRequest req, const PluginAsyncResult& res) {
    // 任意线程 → 排队到本对象(GUI 线程)。上下文只在 GUI 线程解引用:
    // 已销毁则不回调。管理器析构时未执行的排队调用随之丢弃。
    QMetaObject::invokeMethod(this, [req = std::move(req), res]() {
        if (req.ctx.isNull() || !req.cb) return;
        req.cb(res);
    }, Qt::QueuedConnection);
}

void PluginManager::fail_async(PluginRuntime* rt) {
    QHash<quint64, PluginAsyncRequest> taken;
    {
        QMutexLocker lock(&rt->ipc_mutex);
        taken.swap(rt->async_reqs);
    }
    for (auto it = taken.begin(); it != taken.end(); ++it)
        deliver_async(std::move(it.value()), PluginAsyncResult{});
}

int PluginManager::pending_async_requests() const {
    QList<PluginRuntime*> rts;
    {
        QReadLocker rl(&m_plugins_lock);
        rts = m_plugins.values();
    }
    int n = 0;
    for (PluginRuntime* rt : rts) {
        QMutexLocker lock(&rt->ipc_mutex);
        n += rt->async_reqs.size();
    }
    return n;
}

void PluginManager::sweep_async_timeouts() {
    // GUI 线程:过期登记项从表中摘除(迟到响应随后在 IPC 线程被丢弃),
    // 以失败排队回调。只持锁做摘除,不在锁内回调。
    const qint64 now = steady_ms();
    QList<PluginRuntime*> rts;
    {
        QReadLocker rl(&m_plugins_lock);
        rts = m_plugins.values();
    }
    int remaining = 0;
    for (PluginRuntime* rt : rts) {
        QList<PluginAsyncRequest> expired;
        {
            QMutexLocker lock(&rt->ipc_mutex);
            for (auto it = rt->async_reqs.begin(); it != rt->async_reqs.end();) {
                if (it.value().deadline_ms <= now) {
                    expired.append(std::move(it.value()));
                    it = rt->async_reqs.erase(it);
                } else {
                    ++it;
                }
            }
            remaining += rt->async_reqs.size();
        }
        for (PluginAsyncRequest& r : expired) deliver_async(std::move(r), PluginAsyncResult{});
    }
    if (remaining == 0) m_async_timer.stop();
}

void PluginManager::register_graphics_view(const QString& protocol_id,
                                           PluginGraphicsView* view) {
    m_graphics_views[protocol_id].append(view);
    connect(view, &QObject::destroyed, this,
            [this, protocol_id, view]() { unregister_graphics_view(protocol_id, view); });
}

void PluginManager::unregister_graphics_view(const QString& protocol_id,
                                             PluginGraphicsView* view) {
    m_graphics_views[protocol_id].removeAll(view);
}
