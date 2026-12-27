/// @file packetlistmodel.h
/// @brief Wireshark 风格 PacketList 的 QAbstractTableModel(磁盘换页版)
/// @note 线程约束:本模型所有访问必须发生在 GUI 线程
///       (append 来自主窗口 flush 定时器,rowCount/data 来自视图重绘)。
///       严禁在模型内加互斥锁——beginInsertRows/endInsertRows 会同步触发
///       视图回调 rowCount()/data(),若持锁将导致同一线程重入死锁(界面卡死)。
/// @note 内存策略:驻留内存条目(热区 m_hot)最多 kBlockSize 条;超出后每满
///       kBlockSize 条 flush 成一块落盘临时文件(不丢弃)。滚动/访问旧条目时
///       按块从盘打开 BlockReader 进 LRU 缓存(m_block_cache):打开只解析
///       头/字符串池/轻量索引,条目按需逐条解码(v3 块格式),以控制常驻
///       内存、支持任意深度回溯。过滤只扫索引不解码条目;导出按需流式
///       遍历全部条目。
#ifndef BPLC_PACKETLISTMODEL_H
#define BPLC_PACKETLISTMODEL_H

#include "bplcframe.h"
#include "packet_filter.h"   // PacketPreparedFilter(过滤引擎,与 MCP 工具共用)
#include "packetentry_serialize.h"   // pser::BlockReader(盘块随机访问)
#include <QAbstractTableModel>
#include <QVector>
#include <QHash>
#include <QSharedPointer>
#include <QStringList>
#include <QTemporaryDir>
#include <functional>
#include <memory>

struct PacketBlockSink;   ///< 后台落盘完成回调的接收端(定义见 packetlistmodel.cpp)


class PacketListModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum Column {
        COL_INDEX,
        COL_TIME,
        COL_DELTA,
        COL_ORIG_SRC,     ///< 原始发起 TEI(MSDU 头 SourceTEI)
        COL_SOURCE,
        COL_DEST,
        COL_ORIG_DST,     ///< 原始终点 TEI(MSDU 头 DestinationTEI)
        COL_DIR,          ///< 报文方向:↑=上行(终点=CCO) ↓=下行(发起=CCO) *=其它
        COL_PROTOCOL,
        COL_FRAME_TYPE,   ///< 帧类型列(BEACON/SOF/ACK/COORD),位于 Protocol 之后
        COL_MSDU_TYPE,    ///< MSDU 类型列(SOF 重组完成时显示 MMe/APP 类型)
        COL_MSDU_SEQ,     ///< MSDU 序号列(MSDU_BASE 的 MSDUIndex)
        COL_LENGTH,
        COL_INFO,
        COL_COUNT
    };

    /// @brief 驻留内存的条目上限(超出后 flush 落盘)
    static constexpr int kBlockSize = 1000;
    /// @brief 盘块 LRU 缓存上限(滚动预取窗口,可调;块数 × kBlockSize = 预取内存)
    static constexpr int kMaxCacheBlocks = 4;
    /// @brief 异步过滤期间暂存 append 的条目上限(M5)
    /// @details 超限:作废本次过滤(换代),暂存 + 本批走正常 append(不丢帧),
    ///          再对全量数据重新过滤
    static constexpr int kMaxDeferred = 20000;
    /// @brief 模型条目总数上限(L2)
    /// @details 全局行号以 int 存于 m_visible / locate(int),预留一个块余量;
    ///          达到上限后新条目被丢弃并发 entry_limit_reached(不静默变空)
    static constexpr qint64 kMaxEntries = qint64(2147483647) - kBlockSize;

    /// @brief 一个盘块的内存副本(落盘未完成或失败时代替文件;只读共享)
    using BlockMem = QSharedPointer<const QVector<PacketEntry>>;

    explicit PacketListModel(QObject* parent = nullptr);
    ~PacketListModel() override;

    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    int columnCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& idx, int role = Qt::DisplayRole) const override;
    QVariant headerData(int section, Qt::Orientation orient, int role = Qt::DisplayRole) const override;
    QVariant data_color(const PacketEntry& e) const;

    /// @brief 总条目数(含已落盘历史)
    qint64 total_count() const { return m_total; }

    /// @brief 因达到条目上限而丢弃的条目数(本会话,clear_all 清零)
    qint64 dropped_count() const { return m_dropped; }
    /// @brief 当前条目上限(默认 kMaxEntries)
    qint64 entry_limit() const { return m_entry_limit; }
    /// @brief 调小条目上限(测试/受限环境用);取值截到 [0, kMaxEntries]
    void set_entry_limit(qint64 n) { m_entry_limit = qBound<qint64>(0, n, kMaxEntries); }
    /// @brief 因 m_deferred 超限而作废并重启过滤的次数(本会话)
    int filter_restart_count() const { return m_filter_restarts; }

    /// @brief 是否正在异步过滤(测试等待用)
    bool filtering() const { return m_filtering; }

    /// @brief 尚未完成落盘(由内存副本提供)的盘块数(测试等待用)
    int pending_block_count() const { return m_pending_blocks.size(); }

    /// @brief 滚动预取:按可见行定位全局行号,预加载其所在盘块及前后相邻块
    void ensure_loaded(int visible_row);

    /// @brief 按全局顺序流式遍历全部条目(导出用;不一次性载入内存)
    void for_each_entry(const std::function<void(const PacketEntry&)>& fn);

    /// @brief 导出快照:热区拷贝 + 已落盘块文件路径(升序),供工作线程流式导出
    /// @note 在 GUI 线程调用;快照独立于模型(热区深拷贝、盘块路径为快照值),
    ///       之后模型继续 append/滚动均不影响该快照,可安全传给工作线程。
    struct ExportSnapshot {
        QVector<PacketEntry> hot;         ///< 热区条目拷贝(≤ kBlockSize)
        QStringList          block_paths; ///< 盘块文件路径(升序,对应块 0..N-1)
        /// 与 block_paths 一一对应:落盘未完成/失败的块带内存副本(非空时优先于文件)
        QVector<BlockMem>    block_mem;
        qint64               total = 0;   ///< 快照时的总条目数(= 块数 × kBlockSize + 热区)
        /// TEI→MAC 映射表快照(CSV 导出 Source/Dest 列显示 MAC 用;深拷贝)
        QHash<quint32, QHash<quint16, quint64>> tei_mac;
    };
    ExportSnapshot make_export_snapshot() const;

    /// @brief 按可见行号取条目拷贝(供 UI 跨行时间差计算等;内部触发盘块按需加载)
    /// @return 行号越界返回 false,否则拷贝到 out 并返回 true
    bool entry_at(int visible_row, PacketEntry& out) const;

    /// @brief 按全局帧序号取条目拷贝(信道时间轴悬浮/点击用,不受过滤影响)
    /// @return 序号越界或与条目序号不符返回 false
    bool entry_by_index(qint64 frame_index, PacketEntry& out) const;

    /// @brief 悬浮取帧计划:热区/待落盘内存副本直接给条目拷贝;
    ///        已落盘块只给路径与块内偏移,解压解码移工作线程
    struct EntryFetchPlan {
        bool ready = false;        ///< true 时 entry 已可用
        bool valid = false;        ///< 序号是否在范围内
        PacketEntry entry;         ///< ready 时的条目拷贝
        QString block_path;        ///< 未 ready 时的盘块路径
        int offset = 0;            ///< 块内偏移
        int session = 0;           ///< 会话号,清空后过期结果丢弃
        qint64 frame_index = -1;
    };
    EntryFetchPlan plan_entry_fetch(qint64 frame_index) const;
    /// @brief 工作线程执行:打开盘块解压并解码一条(只读文件,无模型状态)
    static bool fetch_entry_from_block(const EntryFetchPlan& plan,
                                       PacketEntry& out);
    int session_id() const { return m_session; }

public slots:
    void append_packets(QVector<PacketEntry> entries);  // 按值:move 语义,避免 PacketEntry 深拷贝
    void append_packet(const PacketEntry& entry);
    void clear_all();
    void activate_row(int visible_row);
    void set_display_filter(const QString& expr);
    bool passes_filter(const PacketEntry& e) const;

signals:
    void packet_activated(const PacketEntry& entry);
    /// @brief 条目总数达到上限,其后条目被丢弃(每会话首次发一次;dropped_count() 给累计数)
    void entry_limit_reached(qint64 limit);

private:
    /// @brief 按 m_filter 重建可见集(空=同步全可见;非空=换代 + 异步过滤)
    void start_filter();
    /// @brief 全局行号 g → 条目引用(盘块或热区)
    /// @warning 盘块路径的引用来自 BlockReader 单槽缓存(见 entry_ref):
    ///          下一次 locate/data 调用即可能失效,只能瞬时消费(立即读
    ///          字段、emit 同步信号或深拷贝),严禁跨调用持有。
    const PacketEntry& locate(int g) const;
    /// @brief 加载盘块进缓存(若未在);返回是否成功
    bool load_block(int idx) const;
    /// @brief 把 m_hot 前 kBlockSize 条 flush 成一块落盘
    void flush_hot_block();
    QString block_path(int idx) const;
    void touch_lru(int idx) const;
    /// @brief 后台落盘完成(GUI 线程,经 PacketBlockSink 排队调用)
    /// @param session 写入时的会话号;与当前不符(期间 clear 过)则删除文件
    void on_block_written(int session, int idx, bool ok);
    /// @brief 更新 TEI→MAC 映射表(按 NID 分表;取自 MSDU 头 MACAddrFlag 扩展字段)
    /// @return 本条目是否新增或改写了映射
    bool update_tei_mac(const PacketEntry& e);
    /// @brief 学习一对 TEI↔MAC(正反两表同步;TEI 易主时清旧 MAC 的反向条目)
    bool learn_tei_mac(quint32 nid, quint16 tei, quint64 mac);
    /// @brief 通知当前视图重新绘制依赖 TEI→MAC 的列;不加载/扫描历史条目
    void notify_mac_mapping_changed();
    /// @brief 查 TEI 对应 MAC(48-bit;无记录返回 0)
    quint64 lookup_mac(quint32 nid, quint16 tei) const;
    /// @brief 反查 MAC 对应 TEI(48-bit;无记录返回 0)
    quint16 lookup_tei_by_mac(quint32 nid, quint64 mac) const;

    QVector<PacketEntry>  m_hot;         ///< 驻留热区(最近未 flush 条目,≤kBlockSize)
    int                    m_block_count; ///< 已落盘满块数量
    qint64                 m_total;       ///< 总条目数
    QVector<int>           m_visible;     ///< 过滤器命中的全局行号(升序)
    QString                m_filter;
    PacketPreparedFilter   m_prepared;   ///< m_filter 的预处理形式(匹配零分配)
    bool                   m_filtering = false; ///< 过滤进行中(异步;期间 append 暂存到 m_deferred)
    int                    m_filter_gen = 0; ///< 过滤代计数,丢弃过期异步结果
    QVector<PacketEntry>   m_deferred;    ///< 过滤期间暂存的 append 条目(≤ kMaxDeferred)
    int                    m_filter_restarts = 0; ///< m_deferred 超限导致的过滤重启次数
    qint64                 m_entry_limit = kMaxEntries; ///< 条目总数上限
    qint64                 m_dropped = 0;  ///< 达到上限后丢弃的条目数
    QHash<quint32, QHash<quint16, quint64>> m_tei_mac; ///< TEI→MAC 映射表(NID → TEI → MAC48)
    QHash<quint32, QHash<quint64, quint16>> m_mac_tei; ///< MAC→TEI 反向索引(NID → MAC48 → TEI;与 m_tei_mac 同步维护,供 lookup_tei_by_mac O(1) 反查)
    QTemporaryDir          m_paging_dir;  ///< 盘块临时目录(进程结束自动清理)
    int                    m_session = 0; ///< 会话号(每次 clear_all 递增;进盘块文件名,旧会话迟到的写不会撞名)
    /// 落盘未完成或失败的块:块号 → 内存副本。完成回调成功后移除,之后才从文件读
    QHash<int, BlockMem>   m_pending_blocks;
    std::shared_ptr<PacketBlockSink> m_sink; ///< 后台写任务持有,模型析构时置空

    mutable QHash<int, pser::BlockReader> m_block_cache; ///< 已打开盘块 LRU
    mutable QList<int>     m_lru;          ///< 盘块最近使用顺序(前=最旧)
};

#endif  // BPLC_PACKETLISTMODEL_H
