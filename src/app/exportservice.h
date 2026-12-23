/// @file exportservice.h
/// @brief 帧列表导出服务:选择导出格式/路径 + 工作线程流式写文件
/// @details 三种格式:回放 bin / 裸 hex 文本 / CSV 表格。导出在工作线程按
///          PacketListModel 快照流式写出,不阻塞界面;导出期间 is_exporting()
///          为真,调用方须暂停向模型 append(保证快照一致且线程安全)。
#ifndef BPLC_EXPORTSERVICE_H
#define BPLC_EXPORTSERVICE_H

#include <QObject>
#include <QString>
#include <QVector>
#include <functional>

#include "bplcframe.h"        // PacketEntry / DissectField
#include "packetlistmodel.h"  // ExportSnapshot

class QWidget;

/// @brief 插件字段树重剖回调(CSV 字段树列用)
/// @details dissect_fields 不进换页盘块:插件位帧换页后字段树为空,导出时
///          经本回调把该帧重新送解析器解剖出字段树再渲染。契约:
///          - 渲染器对**每个**插件位帧按导出顺序调用本回调(包括字段树
///            已在内存、以及插件拒收的帧),使回调内的 MsduState 与原
///            采集顺序同序推进(SOF 跨帧重组不因跳过热区帧而错位);
///            结果只在该帧 dissect_fields 为空时被采用;
///          - 返回 true 且 *out 非空 = 取得可用字段树;其余情形(插件
///            不可用/拒收/超时/无树)返回 false,渲染器保留降级占位
///            文案,不静默丢;
///          - 回调在导出工作线程顺序调用,实现无需线程安全,但一个
///            会话(解析器+MsduState)只供一次导出,不得跨导出复用。
///          字段树双轨口径:界面协议树与 CSV 字段树列渲染的都是
///          dissect_fields(坐标相对 raw_bytes);msdu.tree 是内置解析
///          的 MSDU 字段树,插件帧只填 msdu.tree 不渲染(见
///          plugin_wire.proto DissectField 注释)。
using FieldTreeRedissectFn =
    std::function<bool(const PacketEntry& e, QVector<DissectField>* out)>;

/// @brief 重剖会话工厂:每次导出新建一个会话回调(空 = 本次不重剖)
/// @details 在 GUI 线程、用户确认导出后调用(可读当前协议选择并建
///          解析器);返回的回调随后只在导出工作线程使用。
using FieldTreeRedissectFactory = std::function<FieldTreeRedissectFn()>;

/// @brief CSV 单元格转义(含逗号/引号/换行时双引号包裹,内部引号翻倍)
QString csv_escape_cell(const QString& s);
/// @brief 完整字段树缩进文本(与界面协议树同构建器,含 MPDU 头;超长截断标注)
/// @param redissect 可选重剖回调:插件位帧先经它推进状态/取树(见
///                  FieldTreeRedissectFn 契约);为空时行为与旧版一致,
///                  换页插件帧只出占位文案
QString field_tree_text(const PacketEntry& e,
                        const FieldTreeRedissectFn& redissect = {});
/// @brief ZIP 内层条目名:外层名已带目标后缀(x.bin.zip)不重复追加
QString zip_inner_entry_name(const QString& zip_path, const QString& ext);

/// @brief 导出格式
enum class ExportFileFormat { Bin, Text, Csv };

/// @brief 同步导出结果:实际处理的帧数与写文件是否成功
struct ExportFileResult {
    qint64 frames = 0;     ///< 交给 writer 的帧数(与快照总数比对,不符即有块丢失)
    bool   io_ok = false;  ///< 文件打开与写入均无错误
};

/// @brief 同步导出快照到文件(导出工作线程与探针共用;不弹对话框)
/// @param csv_tree  CSV 附完整字段树列(仅 Csv 格式有效)
/// @param redissect 可选重剖回调(仅 csv_tree 时被调用)
ExportFileResult export_snapshot_to_file(
    const PacketListModel::ExportSnapshot& snap, const QString& path,
    ExportFileFormat fmt, bool compress_zip, bool csv_tree,
    const FieldTreeRedissectFn& redissect = {});

class ExportService : public QObject {
    Q_OBJECT
public:
    explicit ExportService(QObject* parent = nullptr);

    /// @brief 导出中(工作线程尚未结束)
    bool is_exporting() const { return m_exporting; }

    /// @brief 弹出保存对话框并启动后台导出
    /// @param dialog_parent 保存对话框父窗口
    /// @param model         数据来源(取导出快照;导出期间不得 append)
    /// @param redissect_factory 可选重剖会话工厂(CSV 字段树列重剖换页
    ///                          插件帧;为空 = 占位文案旧行为)
    void export_model(QWidget* dialog_parent, PacketListModel* model,
                      const FieldTreeRedissectFactory& redissect_factory = {});

signals:
    /// @brief 导出进度/结果文案(状态栏左侧显示)
    void status_changed(const QString& text);

private:
    bool m_exporting = false;   ///< 导出中(调用方暂停 append 进模型)
};

#endif  // BPLC_EXPORTSERVICE_H
