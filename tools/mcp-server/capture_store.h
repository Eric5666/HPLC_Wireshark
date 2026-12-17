/// @file capture_store.h
/// @brief 抓包文件解析与共享缓存(MCP 工具的数据层)
/// @details 解析链与主程序一致:ReaderWorker 文件回放切帧 → DROP 帧绕过
///          解析器合成拒收行 → 四协议解析器之一逐帧解析 → 条目构建
///          (序号/时间/Delta/搜索文本,复刻 EntryBuilder 口径)。
///          同一路径+协议+文件 mtime+大小的解析结果跨句柄共享
///          (refcount),文件变更后不命中旧缓存;条目驻内存。
#ifndef BPLC_MCP_CAPTURE_STORE_H
#define BPLC_MCP_CAPTURE_STORE_H

#include "bplcframe.h"
#include "protocol/common/protocolvariant.h"
#include <QHash>
#include <QMutex>
#include <QString>
#include <QVector>
#include <atomic>
#include <memory>

/// @brief 全局共享解析内存预算:并发解析与驻留抓包共用一份总额,
///        解析中按估算增量原子预留,超额拒绝;抓包释放时归还。
///        limit<=0 表示不限(仍记账,便于观测)。
struct CaptureMemoryBudget {
    std::atomic<qint64> reserved_bytes{0};  ///< 已预留估算字节(解析中+驻留)
    qint64 limit_bytes = 0;                 ///< 总额上限;<=0 不限
    /// @brief 原子预留 delta 字节;超额返回 false 且不预留
    bool try_reserve(qint64 delta);
    /// @brief 归还预留
    void release(qint64 delta);
};

/// @brief 一份已解析抓包(共享只读;条目驻内存,v1 不落盘)
struct ParsedCapture {
    ~ParsedCapture();  ///< 归还全局预算预留;大抓包释放后归还堆内存给系统
    QString path;                    ///< 规范化绝对路径
    qint64 file_size = 0;            ///< 解析前文件大小(字节,缓存键)
    qint64 file_mtime_ms = 0;        ///< 解析前文件 mtime(epoch ms,缓存键)
    ProtocolVariant protocol = ProtocolVariant::GW_2026;
    QString protocol_name;           ///< GW_2022/GW_2026/NW_2021/NW_2026
    QVector<PacketEntry> entries;    ///< 全部帧条目(index 从 1 起,与主界面行号一致)
    /// @brief MAC→TEI 反向索引(NID → MAC48 → TEI),全文件学习后供过滤 MAC 模式展开
    QHash<quint32, QHash<quint64, quint16>> mac_tei;
    qint64 estimated_memory_bytes = 0;  ///< 条目驻内存估算(字节,预算判定同口径)
    std::shared_ptr<CaptureMemoryBudget> memory_budget;  ///< 全局预算(可空)
    qint64 budget_reserved_bytes = 0;   ///< 本抓包在全局预算中的预留(析构归还)
    qint64 first_epoch_ms = 0;       ///< 首帧时刻(epoch ms;0=无帧)
    qint64 last_epoch_ms = 0;        ///< 末帧时刻(epoch ms)
};

/// @brief 协议名 → 变体;未知返回 false
bool protocol_variant_of(const QString& name, ProtocolVariant& out);

/// @brief 单抓包解析容量上限(任一 <=0 表示该项不限)
struct CaptureLimits {
    int max_frames = 0;               ///< 帧数上限
    qint64 max_memory_bytes = 0;      ///< 单抓包解析后驻内存估算预算(字节)
    std::shared_ptr<CaptureMemoryBudget> global_budget;  ///< 全局共享预算(可空)
};

/// @brief 解析一个抓包文件(同步;调用方负责放工作线程)
/// @param now_ms 无帧内绝对时间时的回退时刻(固定传入保证可复现)
/// @param limits 帧数/内存预算上限:超限即中止解析并报错,不返回部分结果
/// @return 成功返回共享对象;失败返回空并填 error
std::shared_ptr<const ParsedCapture> parse_capture_file(
    const QString& canonical_path, ProtocolVariant protocol,
    const QString& protocol_name, qint64 now_ms,
    const CaptureLimits& limits, QString& error);

/// @brief 解析结果共享缓存:同路径+协议只解析一份,句柄以 shared_ptr 引用
/// @details 弱引用缓存:最后一个句柄释放后条目内存随之回收,下次打开重解析。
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
