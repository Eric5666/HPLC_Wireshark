/// @file capture_store.h
/// @brief 抓包文件解析与共享缓存(MCP 工具的数据层)
/// @details 解析链与主程序一致:ReaderWorker 文件回放切帧 → DROP 帧绕过
///          解析器合成拒收行 → 四协议解析器之一逐帧解析 → 条目构建
///          (序号/时间/Delta/搜索文本,复刻 EntryBuilder 口径)。
///          同一路径+协议+文件 mtime+大小的解析结果跨句柄共享
///          (refcount),文件变更后不命中旧缓存。
///          落盘模式(spill_to_disk,默认开):解析流式进行,内存只留
///          紧凑帧索引(约 100 B/帧 + 搜索文本/摘要),重数据(字段树/
///          原始字节/拓扑事件)每 256 帧一块投递独立写线程(有界
///          队列背压),写线程经 pser::encode_block 压缩后追加写入
///          临时溢出文件,与解析并行;写错误传播到 open 结果,解析
///          结束 join 写线程。块偏移表驻内存;工具按索引
///          扫描或按块随机读(32 块 LRU 解码缓存)。溢出文件生命周期
///          绑定共享抓包对象,最后一个句柄释放时删除。
///          关落盘时为旧全内存路径(条目全驻内存)。
///          拓扑回放结果在解析期增量算出并缓存在抓包对象上,
///          get_topology/analyze_capture 不再逐帧重放。
#ifndef BPLC_MCP_CAPTURE_STORE_H
#define BPLC_MCP_CAPTURE_STORE_H

#include "bplcframe.h"
#include "protocol/common/protocolvariant.h"
#include "topo_state.h"
#include <QHash>
#include <QMutex>
#include <QPair>
#include <QString>
#include <QVector>
#include <atomic>
#include <functional>
#include <memory>

/// @brief 全局共享解析内存预算:并发解析与驻留抓包共用一份总额,
///        解析中按估算增量原子预留,超额拒绝;抓包释放时归还。
///        落盘模式下估算只计帧索引+搜索文本,关落盘时计全部条目。
///        limit<=0 表示不限(仍记账,便于观测)。
struct CaptureMemoryBudget {
    std::atomic<qint64> reserved_bytes{0};  ///< 已预留估算字节(解析中+驻留)
    qint64 limit_bytes = 0;                 ///< 总额上限;<=0 不限
    /// @brief 原子预留 delta 字节;超额返回 false 且不预留
    bool try_reserve(qint64 delta);
    /// @brief 归还预留
    void release(qint64 delta);
};

/// 路由剩余跳数未知哨兵(bplcframe.h MsduInfo::route_hops_left:0xFF=未知/无此字段)
constexpr quint8 kRouteHopsUnknown = 0xFF;

/// @brief 紧凑帧索引条目(落盘模式下唯一常驻的逐帧数据)
/// @details 字段选取以覆盖工具的索引扫描为准:摘要/过滤/统计/冲突/
///          重传/广播周期/异常 severity 判定/路径指纹分组均可只读
///          索引完成,不解压溢出块;只有字段树与异常详情(首个
///          severity 节点名/值,仅返回页内行)走块读。summary 为帧行摘要口径(拒收行=
///          拒收原因,其余=MSDU/信标摘要或帧型名);msdu_summary_present
///          标记 summary 是否即 MSDU 摘要(重传键须用 MSDU 摘要原文,
///          为假时 MSDU 摘要为空串)。
struct FrameIndex {
    qint64 epoch_ms = 0;
    qint64 delta_us = 0;
    quint32 net_id = 0;
    qint32 length = 0;              ///< raw_bytes 字节数(帧行 length)
    qint32 msdu_src_tei = -1;
    qint32 msdu_dst_tei = -1;
    qint32 msdu_send_type = -1;
    quint16 src_tei = 0;
    quint16 dst_tei = 0;
    quint16 msdu_seq = 0;
    quint8 frame_type = 0;
    quint8 protocol = 0;            ///< PacketEntry::protocol 原值
    quint8 ack_rx_res = 0;
    quint8 route_hops_left = kRouteHopsUnknown;
    quint8 max_severity = 0;        ///< MSDU+信标字段树最高 severity(解析期算定)
    bool accepted = false;
    bool red = false;               ///< frame_crc_red 判据(解析期算定)
    bool is_rf = false;
    bool msdu_present = false;
    bool bc_flag = false;
    bool re_send_flag = false;
    bool msdu_summary_present = false;
    /// @brief MSDU body 指纹哈希(SHA1 前 8 字节,解析期算定;0=无完整
    ///        MSDU 不可追踪)。路径分组键=本哈希+原始源/目的 TEI+序号,
    ///        与旧版逐帧读 body 算 SHA1 的分组口径一致(截断碰撞概率
    ///        可忽略,且同组还须 TEI/序号全合)。
    quint64 msdu_fingerprint_hash = 0;
    QString summary;                ///< 帧行摘要(拒收行=原因)
    QString search_text;            ///< 显示过滤子串匹配文本
    quint16 name_set = 0xFFFF;     ///< 名字集合编号(name_index.h;0xFFFF=未索引)
};

/// @brief 一份已解析抓包(共享只读;落盘模式下重数据在溢出文件)
struct ParsedCapture {
    ~ParsedCapture();  ///< 归还全局预算预留;删溢出文件;大抓包释放后归还堆内存给系统
    ParsedCapture() = default;
    ParsedCapture(const ParsedCapture&) = delete;
    ParsedCapture& operator=(const ParsedCapture&) = delete;

    QString path;                    ///< 规范化绝对路径
    qint64 file_size = 0;            ///< 解析前文件大小(字节,缓存键)
    qint64 file_mtime_ms = 0;        ///< 解析前文件 mtime(epoch ms,缓存键)
    ProtocolVariant protocol = ProtocolVariant::GW_2026;
    QString protocol_name;           ///< GW_2022/GW_2026/NW_2021/NW_2026
    QVector<FrameIndex> index;       ///< 紧凑帧索引(序号=index 下标+1,与主界面行号一致)
    /// @brief 聚合/多站点帧的 Orig TEI 列(仅非空帧入表,键=0 起下标):
    ///        显示过滤 sta- 谓词在帧级 TEI 缺席时比对这两列
    QHash<int, QPair<QVector<quint16>, QVector<quint16>>> orig_teis;
    /// @brief MAC→TEI 反向索引(NID → MAC48 → TEI),全文件学习后供过滤 MAC 模式展开
    QHash<quint32, QHash<quint64, quint16>> mac_tei;
    qint64 estimated_memory_bytes = 0;  ///< 驻内存估算(落盘=索引估算,关落盘=全条目估算;预算同口径)
    qint64 spill_bytes = 0;             ///< 溢出文件字节数(关落盘/无帧为 0)
    bool spilled = false;               ///< 是否落盘存储(配置 spill_to_disk 且有帧落块)
    std::shared_ptr<CaptureMemoryBudget> memory_budget;  ///< 全局预算(可空)
    qint64 budget_reserved_bytes = 0;   ///< 本抓包在全局预算中的预留(析构归还)
    qint64 first_epoch_ms = 0;       ///< 首帧时刻(epoch ms;0=无帧)
    qint64 last_epoch_ms = 0;        ///< 末帧时刻(epoch ms)

    int frame_count() const { return int(index.size()); }

    /// @brief 按 0 起下标取完整条目(落盘走块 LRU 随机读,关落盘直读内存)
    /// @return 下标越界或溢出文件读/解码失败返回 false
    bool entry_at(int zero_based, PacketEntry& out) const;

    /// @brief 顺序遍历全部完整条目(落盘逐块解码,不进 LRU 以免冲掉
    ///        随机读缓存;回调返回 false 提前停止)
    /// @return 全部遍历完成返回 true;块读/解码失败返回 false
    bool for_each_entry(
        const std::function<bool(const PacketEntry&)>& fn) const;

    /// @brief 拓扑回放结果(NID → TopoState):解析期增量算出并缓存,
    ///        未缓存时(理论上不发生)首用时逐帧回放一次;mutex 保护,
    ///        返回共享只读快照,调用方无需再加锁
    std::shared_ptr<const QHash<quint32, TopoState>> topology_states() const;

private:
    friend std::shared_ptr<const ParsedCapture> parse_capture_file(
        const QString&, ProtocolVariant, const QString&, qint64,
        const struct CaptureLimits&, QString&);

    /// @brief 溢出文件一块的定位(每块 256 帧,末块可少)
    struct SpillBlock {
        qint64 offset = 0;      ///< 块在溢出文件中的字节偏移
        qint64 length = 0;      ///< 块编码字节数(pser::encode_block 产物)
        int frame_count = 0;    ///< 块内帧数
    };
    static constexpr int kSpillBlockFrames = 256;   ///< 落盘块帧数
    static constexpr int kBlockCacheBlocks = 32;    ///< 解码块 LRU 容量(块)

    QVector<PacketEntry> entries;   ///< 全内存条目(仅关落盘时填充)
    QVector<SpillBlock> blocks;     ///< 溢出块偏移表(仅落盘时填充)
    QString spill_path;             ///< 溢出文件路径(仅落盘;析构删除)
    int spill_fd = -1;              ///< POSIX 溢出文件描述符(pread 随机读)
    void* spill_handle = nullptr;   ///< Windows 溢出文件 HANDLE(delete-on-close)

    /// @brief 读并解码一块(不经 LRU);失败返回空
    std::shared_ptr<const QVector<PacketEntry>> load_block(int block_no) const;
    /// @brief 经 LRU 取一块(命中刷新次序,超容淘汰最旧);失败返回空
    std::shared_ptr<const QVector<PacketEntry>> cached_block(int block_no) const;

    mutable QMutex block_cache_mutex;   ///< 只护 LRU 表,块读在锁外并发进行
    mutable QHash<int, std::shared_ptr<const QVector<PacketEntry>>> block_cache;
    mutable QVector<int> block_cache_lru;  ///< 块号次序:首=最旧,尾=最新

    mutable QMutex topology_mutex;
    mutable std::shared_ptr<const QHash<quint32, TopoState>> topology_cache;
};

/// @brief 协议名 → 变体;未知返回 false
bool protocol_variant_of(const QString& name, ProtocolVariant& out);

/// @brief 帧行摘要口径(唯一实现,索引 summary 与工具行共用):
///        拒收行出原因,其余出 MSDU/信标摘要,皆空出帧型名
QString frame_summary_of(const PacketEntry& e);

/// @brief 单抓包解析容量上限(任一 <=0 表示该项不限)
struct CaptureLimits {
    int max_frames = 0;               ///< 帧数上限
    qint64 max_memory_bytes = 0;      ///< 单抓包驻内存估算预算(字节;落盘时只计索引)
    std::shared_ptr<CaptureMemoryBudget> global_budget;  ///< 全局共享预算(可空)
    bool spill_to_disk = true;        ///< 重数据落盘(关=旧全内存路径)
    QString spill_dir;                ///< 溢出目录(已解析的绝对路径;落盘时须非空)
    qint64 max_spill_bytes = 0;       ///< 单抓包溢出文件配额(字节);<=0 不限,超限打开报错
    qint64 max_uncompressed_bytes = 0;///< ZIP 条目解压量上限(字节);<=0 不限,防 zip bomb
};

/// @brief 解析一个抓包文件(同步;调用方负责放工作线程)
/// @param now_ms 无帧内绝对时间时的回退时刻(固定传入保证可复现)
/// @param limits 帧数/内存/溢出配额上限:超限即中止解析并报错,不返回部分结果
/// @return 成功返回共享对象;失败返回空并填 error
std::shared_ptr<const ParsedCapture> parse_capture_file(
    const QString& canonical_path, ProtocolVariant protocol,
    const QString& protocol_name, qint64 now_ms,
    const CaptureLimits& limits, QString& error);

/// @brief 解析溢出目录:配置 spill_dir 非空取其绝对路径,否则
///        QStandardPaths::CacheLocation/hplc-mcp-spill,缓存位置不可用
///        时退到配置目录旁 hplc-mcp-spill,再退系统临时目录同名子目录
QString resolve_spill_dir(const QString& configured_dir,
                          const QString& config_path);

/// @brief 确保溢出目录存在(新建时权限 0700)并清理陈旧溢出文件
///        (文件名带属主进程 pid:进程已不存在的删除;无法判定属主且
///        修改时间超过 24 小时的删除;本进程与存活进程的文件不动)
/// @return 目录可用返回 true;创建失败返回 false 并填 error
bool prepare_spill_dir(const QString& dir, QString& error);

/// @brief 解析结果共享缓存:同路径+协议只解析一份,句柄以 shared_ptr 引用
/// @details 弱引用缓存:最后一个句柄释放后索引内存与溢出文件随之
///          回收删除,下次打开重解析。
class CaptureCache {
public:
    /// @brief 取已缓存的解析结果(路径+协议+mtime+大小全合才命中,无则空)
    std::shared_ptr<const ParsedCapture> find(const QString& canonical_path,
                                              ProtocolVariant protocol,
                                              qint64 file_mtime_ms,
                                              qint64 file_size);
    /// @brief 放入缓存(同键已有存活条目时保留先到者并返回它)
    std::shared_ptr<const ParsedCapture> insert(
        std::shared_ptr<const ParsedCapture> capture);

private:
    QMutex m_mutex;
    QHash<QString, std::weak_ptr<const ParsedCapture>> m_cache;  ///< 键=路径+协议+mtime+大小
};

#endif  // BPLC_MCP_CAPTURE_STORE_H
