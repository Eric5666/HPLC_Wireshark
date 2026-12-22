/// @file framedispatcher.cpp
/// @brief 帧分发器实现
#include "framedispatcher.h"
#include "protocolfactory.h"
#include "appconfig.h"
#include "parse_anomaly.h"
#include "plugin_manager.h"
#include "plugin_parser_proxy.h"
#include "QsLog.h"

#include <QElapsedTimer>
#include <QDebug>

namespace {
/// @brief 协议变体 → 短名(异常日志 key 前缀,与各 parser 硬编码一致)
QString proto_name(ProtocolVariant v) {
    switch (v) {
        case ProtocolVariant::GW_2022: return QStringLiteral("gw_2022");
        case ProtocolVariant::NW_2021: return QStringLiteral("nw_2021");
        case ProtocolVariant::GW_2026: return QStringLiteral("gw_2026");
        case ProtocolVariant::NW_2026: return QStringLiteral("nw_2026");
    }
    return QStringLiteral("unknown");
}
} // namespace

DispatcherWorker::DispatcherWorker(std::unique_ptr<IProtocolParser> parser,
                                   QObject* parent)
    : QObject(parent), m_parser(std::move(parser)) {}

void DispatcherWorker::on_replay_finished() {
    // 经队列投递到 worker 线程,晚于全部 frame_ready → 此刻积压帧已解析完,汇总计数完整
    pa::summarize();
}

void DispatcherWorker::on_frame(const BplcFrame& frame, quint64 credit_gen) {
    if (m_stopped.load()) {          // 已停止:立即返回,快速清空积压帧
        if (m_credit) m_credit->release(credit_gen);
        return;
    }
    QElapsedTimer t; t.start();
    ParseResult r;
    if (!frame.error_reason.isEmpty() || !frame.accepted) {
        // reader 已判定的成帧垃圾(DROP):不进解析器,直接合成拒收结果。
        // mpdu/msdu 值初始化全零,保证行着色走灰(DROP)而不触发红 clause;
        // msdu 重组状态不被垃圾污染(重组链只见真帧)。
        r.protocol = m_parser->variant();
        r.meta = frame.meta;
        r.raw_wire = frame.raw_wire;
        r.arrival_us = frame.arrival_us;
        r.accept = false;
        r.reject_reason = frame.error_reason;
        r.mpdu = MpduInfo();
        r.msdu = MsduInfo();
        r.beacon = MsduInfo();
    } else {
        // 显示时间上下文:行序号(分发器帧计数,即该帧将填入的行号) + 本地时间
        // (reader 成帧时采样,经此透传;未带时现取。解析线程现取会含队列积压
        // 延迟,回退行与后续链时间整体偏晚,故以收帧时刻为准)
        DisplayContext ctx;
        ctx.row_index = m_frame_count.load() + 1;
        ctx.now_ms = frame.meta.local_rx_ms > 0
            ? frame.meta.local_rx_ms
            : QDateTime::currentMSecsSinceEpoch();
        m_parser->set_display_context(ctx);
        // 解析时不过滤(仅显示过滤):传默认空过滤,内置解析器不再读取过滤字段
        r = m_parser->parse(frame, m_msdu, ParseFilter{});
    }
    // 帧级拒绝留痕(限流):协议 + 帧序号 + 原因,便于现场排查帧被丢弃的根因
    if (!r.accept && !r.reject_reason.isEmpty())
        pa::warn(proto_name(r.protocol) + QStringLiteral(":frame_rejected"),
                 QStringLiteral("idx=%1 reason=%2")
                     .arg(m_frame_count.load() + 1).arg(r.reject_reason));
    r.meta.seg_start = frame.meta.seg_start;
    r.meta.replay_time_tag = frame.meta.replay_time_tag;
    // A-1 MsduInfo feed:解析结果广播给订阅的二次分析插件。挂点须在
    // prepare_entry 之前(prepare_entry 会移走 r.msdu);只发接受帧的完整
    // MSDU(r.accept && r.msdu.present)。外置解析器生效时同样照发:广播
    // 的是外置 ParseResult 里带的 MsduInfo(用户 2026-12-22 定版),
    // 否则选外置解析器看帧时其他订阅者一条都收不到;来源由
    // FrameMeta.protocol 的插件位(0x80)标明。广播给全部订阅者,
    // 解析器插件自己订阅了也会收到自己帧的广播,不特判来源。
    // broadcast 本身是 best-effort、排队到 IPC 线程写出,不阻塞解析线程。
    if (r.accept && r.msdu.present)
        PluginManager::instance().broadcast_msdu_feed(r, frame);
    // 条目在解析线程预构建(字段移动 + 搜索文本 + 插件模板),GUI 线程只补序号/时间
    PreparedEntryPtr prepared = prepare_entry(std::move(r));
    prepared->credit_gen = credit_gen;   // 额度代号透传到 GUI 归还处
    emit parsed(prepared);
    // 不再忙等限速:Reader 侧的在途额度(FrameCredit,GUI 处理完解析结果才归还)
    // 把 Reader → 解析 → GUI 的积压限制在固定帧数内,错协议快解析也不会淹没 GUI。
    // 累计统计:每 5 万帧打一条进度,定位回灌卡顿在哪个环节
    const quint64 n = m_frame_count.fetch_add(1) + 1;
    m_parse_us.fetch_add(quint64(t.nsecsElapsed() / 1000));
    if (n % 50000 == 0) {
        QLOG_INFO() << "parse progress:" << n << "frames, cumulative parse"
                    << (m_parse_us.load() / 1000) << "ms";
    }
}

FrameDispatcher::FrameDispatcher(QObject* parent)
    : QObject(parent), m_thread(nullptr), m_worker(nullptr) {
    // 按 config.ini 协议选择实例化解析器:选择以 (协议 id + 归属) 编码
    // (内置 "gw_2026",外置 "nw_2026@<归属插件 id>")。
    const ProtocolSelection sel = decode_protocol_selection(appcfg::protocol());
    std::unique_ptr<IProtocolParser> parser;
    if (!sel.owner_plugin_id.isEmpty()) {
        // 选中外置协议:只认归属条目本身。条目已注销(按归属查找会回退
        // 同 id 内置)或条目在但插件未就绪(create_parser 返回空)时,
        // 一律不顶替——不拿同 id 内置、更不拿国网 2026 冒充所选协议
        // (旧行为选 NW_2026 (Ext) 失效时会静默落到 GW_2026)。标记
        // unavailable 并拒绝起 worker,MainWindow 拒绝开始采集、状态栏
        // 提示,由用户重新选择(用户 2026-12-19 定)。插件 ready 到达
        // 后空闲重建,本路径自然取到代理。
        ProtocolProviderPtr p =
            find_protocol_for_owner(sel.protocol_id, sel.owner_plugin_id);
        if (p && p->owner_plugin_id() == sel.owner_plugin_id)
            parser = p->create_parser();
        if (!parser) {
            m_external_unavailable_protocol_id = sel.protocol_id;
            QLOG_WARN() << "FrameDispatcher: selected external parser"
                           << sel.protocol_id << "unavailable (owner"
                           << sel.owner_plugin_id
                           << "), worker not started; no substitute parser";
            return;  // m_thread/m_worker 保持 nullptr,各路径均已判空
        }
    } else {
        parser = make_parser_by_id(sel.protocol_id);
        if (!parser)  // 未知内置协议 id 回退国网 2026(配置损坏兜底,与外置无关)
            parser = make_parser_by_id(QStringLiteral("GW_2026"));
        if (!parser) {  // 国网 2026 亦缺失(注册表损坏):不建 worker/线程,防 on_frame 空指针解引用
            QLOG_FATAL() << "FrameDispatcher: no parser available (registry broken), worker not started";
            return;
        }
    }
    // A-2:记录生效解析器是否为外置代理(协议 id + 归属),供 MainWindow
    // 判定宿主视图显隐。依据是实际建出的解析器,不是保存的选择串。
    // 归属取注册表条目的 owner(与下拉框选择同源),不用选择串里的归属,
    // 免得配置串过期/手改时对不上实际条目。
    if (auto* proxy = dynamic_cast<PluginParserProxy*>(parser.get())) {
        m_external_protocol_id = proxy->protocol_id();
        if (ProtocolProviderPtr p =
                find_protocol_for_owner(sel.protocol_id, sel.owner_plugin_id))
            m_external_owner_id = p->owner_plugin_id();
        if (m_external_owner_id.isEmpty())
            m_external_owner_id = sel.owner_plugin_id;
    }
    m_thread = new QThread(this);
    m_worker = new DispatcherWorker(std::move(parser));
    m_worker->moveToThread(m_thread);
    // worker 不挂 QThread::finished→deleteLater:shutdown() 会提前 quit 线程,
    // 那样 worker 会在解析线程里先被删掉,随后 ~FrameDispatcher 再调 request_stop()
    // 即释放后使用(ASan heap-use-after-free,表现为退出/重建时偶发崩溃)。
    // 改由析构在线程 wait() 结束后直接 delete,生命周期与本对象一致。
    connect(m_worker, &DispatcherWorker::parsed,
            this,     &FrameDispatcher::on_parsed,
            Qt::QueuedConnection);
    m_thread->start();
}

FrameDispatcher::~FrameDispatcher() {
    bool thread_stuck = false;
    if (m_thread) {
        // 不用 terminate():线程可能正持有 pa::mutex/分配器锁,强杀后退出时死锁或堆损坏。
        // 置停止标志后积压帧直接跳过,quit 在当前这一帧解析完即返回(内置解析器 µs 级,
        // 插件解析受 IPC 超时约束);但解析线程真卡住(如插件死循环/宿主无响应)时
        // quit 永远等不到,故等待必须有界(N1):两次各 5000 ms,超时即放弃。
        if (m_worker) m_worker->request_stop();
        m_thread->quit();
        if (!m_thread->wait(5000)) {
            qWarning() << "FrameDispatcher: thread still running after 5000 ms, waiting for it to finish";
            if (!m_thread->wait(5000)) {
                // 第二次仍超时:解析线程真卡住,放弃等待继续析构。此时不能删 worker
                // (on_frame 还在它身上跑,删了即释放后使用),也不能让 QObject 析构
                // 删运行中的 QThread(实测 abort:"QThread: Destroyed while thread
                // is still running");两者都脱钩随进程退出回收,避免退出永久挂起。
                qWarning() << "FrameDispatcher: parse thread still stuck after 10000 ms, abandoning wait";
                thread_stuck = true;
            }
        }
    }
    if (thread_stuck) {
        if (m_thread) m_thread->setParent(nullptr);  // 免得 QObject 析构再删运行中的线程
        return;  // worker 与线程对象都泄漏(仅卡住的退出路径,随进程退出回收)
    }
    // 线程已退出(或从未创建):在 GUI 线程直接销毁 worker,未处理的投递事件随之移除
    delete m_worker;
    m_worker = nullptr;
}

void FrameDispatcher::connect_source(QObject* source) {
    if (!m_worker) return;  // 构造时无可用解析器(见构造):不接信号,帧自然不流入
    connect(source, SIGNAL(frame_ready(BplcFrame,quint64)),
            m_worker, SLOT(on_frame(BplcFrame,quint64)),
            Qt::QueuedConnection);
    // 回放/采集结束信号同样排队投递:worker 按 FIFO 先解析完积压帧再汇总,
    // 避免回放线程早于解析线程汇总导致计数不全
    connect(source, SIGNAL(finished()),
            m_worker, SLOT(on_replay_finished()),
            Qt::QueuedConnection);
}

void FrameDispatcher::set_flow_credit(std::shared_ptr<FrameCredit> credit) {
    m_credit = std::move(credit);
    if (!m_credit) return;
    if (!m_worker) {                 // 无解析线程:没有消费者归还额度,不能限流
        m_credit->set_enabled(false);
        m_credit = nullptr;
        return;
    }
    // worker 已在解析线程:排队过去设置,避免跨线程写 shared_ptr
    DispatcherWorker* w = m_worker;
    std::shared_ptr<FrameCredit> c = m_credit;
    QMetaObject::invokeMethod(w, [w, c]() { w->set_flow_credit(c); }, Qt::QueuedConnection);
    m_credit->reset();
    m_credit->set_enabled(true);
}

void FrameDispatcher::disconnect_source(QObject* source) {
    if (source && m_worker)
        disconnect(source, nullptr, m_worker, nullptr);
}

void FrameDispatcher::shutdown() {
    // 立即断开 worker→本对象的所有信号连接(含 parsed),并退出解析线程:
    // request_stop 置停止标志让 on_frame 直接返回(不清算积压帧),
    // 再 quit,线程快速退出、不再向 GUI 投递 parsed 事件。
    if (m_worker) {
        m_worker->request_stop();
        disconnect(m_worker, nullptr, this, nullptr);
    }
    if (m_thread) m_thread->quit();
    // 在途帧随旧解析线程丢弃,额度不会再归还:清零并暂停限流,直到新 dispatcher 接入
    if (m_credit) {
        m_credit->set_enabled(false);
        m_credit->reset();
        m_credit = nullptr;
    }
}

void FrameDispatcher::on_parsed(const PreparedEntryPtr& p) {
    // GUI 已接手这一帧:按帧所属代号归还背压额度(旧会话迟到的结果自动作废)
    if (m_credit) m_credit->release(p->credit_gen);
    const PacketEntry& e = p->entry;
    m_total.fetch_add(1);
    if (!e.accepted) m_dropped.fetch_add(1);

    FrameStatistics::Key key = FrameStatistics::KEY_OTHER;
    if (e.accepted) {
        bool rf = e.meta.is_rf;
        switch (static_cast<MpduFrameType>(e.mpdu.frame_type)) {
            case MpduFrameType::Beacon: key = rf ? FrameStatistics::KEY_BEACON_HRF : FrameStatistics::KEY_BEACON_HPLC; break;
            case MpduFrameType::Sof:    key = rf ? FrameStatistics::KEY_SOF_HRF    : FrameStatistics::KEY_SOF_HPLC;    break;
            case MpduFrameType::Ack:    key = rf ? FrameStatistics::KEY_ACK_HRF    : FrameStatistics::KEY_ACK_HPLC;    break;
            case MpduFrameType::Coord:  key = rf ? FrameStatistics::KEY_COORD_HRF  : FrameStatistics::KEY_COORD_HPLC;  break;
            default: break;
        }
        m_stats.increment(key);
        // PB 截断帧(已收块数 < 声明块数)的 msdu_body 只是已收前缀,不算重组完成
        const bool pb_truncated = e.mpdu.pb_num > 0
                               && e.mpdu.pb_crc_oks.size() < int(e.mpdu.pb_num);
        if (!e.msdu_body.isEmpty() && !pb_truncated)
            m_stats.increment(FrameStatistics::KEY_MSDU_COMPLETE);
    } else {
        m_stats.increment(FrameStatistics::KEY_DROPPED);
    }

    emit parsed(p);
    emit stats_updated();
}
