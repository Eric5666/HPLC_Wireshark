/// @file exportservice.cpp
/// @brief 帧列表导出服务实现(回放 bin / 裸 hex 文本 / CSV 表格)
#include "exportservice.h"

#include "packetlistmodel.h"
#include "packetentry_serialize.h"
#include "playbackwriter.h"
#include "fieldtools.h"
#include "i18n.h"
#include "pb_crc_text.h"  // PB CRC 文案唯一实现(与列表 Info 列共用)
#include "protocol_tree_builder.h"
#include "zip_stream.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QPushButton>
#include <QTreeWidget>
#include <QVBoxLayout>
#include <QFileDialog>
#include <QFutureWatcher>
#include <QStringConverter>
#include <QTextStream>
#include <QWidget>
#include <QtConcurrent>

namespace {
/// @brief 按全局顺序把快照的全部条目交给 fn:盘块(未就绪块用内存副本)+ 热区
/// @return 实际交出的条目数(读不到的块不计,调用方与 snap.total 比对)
template <typename Fn>
qint64 for_each_snapshot_entry(const PacketListModel::ExportSnapshot& snap, Fn&& fn) {
    qint64 n = 0;
    for (int b = 0; b < snap.block_paths.size(); ++b) {
        const PacketListModel::BlockMem mem = snap.block_mem.value(b);
        if (mem) {
            for (const PacketEntry& e : *mem) { fn(e); ++n; }
            continue;
        }
        QVector<PacketEntry> block;   // 独立文件句柄,线程安全
        if (!pser::read_block_file(snap.block_paths[b], block)) continue;
        for (const PacketEntry& e : block) { fn(e); ++n; }
    }
    for (const PacketEntry& e : snap.hot) { fn(e); ++n; }
    return n;
}

/// 导出格式
enum class ExportFormat { Bin, Text, Csv };

// TEI→MAC 映射表(与 PacketListModel 内部一致)
using TeiMacMap = QHash<quint32, QHash<quint16, quint64>>;

static quint64 csv_lookup_mac(const TeiMacMap& macs, quint32 nid, quint16 tei) {
    const auto it = macs.constFind(nid);
    if (it == macs.constEnd()) return 0;
    const auto jt = it->constFind(tei);
    return (jt == it->constEnd()) ? 0 : jt.value();
}

}  // namespace

/// CSV 单元格转义(含逗号/引号/换行时双引号包裹,内部引号翻倍);
/// 公式注入防护:首个非空白字符为 = + - @ 时前置单引号,Excel 按文本显示;
/// 例外:单独的 - 与纯数字(如 -5、+3.14、1e5)Excel 只按数值/文本读,不加前缀,
/// 否则拒收帧帧型列的 - 会显示成 '-,负数也会变文本
QString csv_escape_cell(const QString& s) {
    QString v = s;
    int i = 0;
    while (i < v.size() && (v[i] == QLatin1Char(' ') || v[i] == QLatin1Char('\t')))
        ++i;
    const QString body = v.mid(i).trimmed();
    bool pure_number = false;
    if (!body.isEmpty()) {
        int j = (body[0] == QLatin1Char('+') || body[0] == QLatin1Char('-')) ? 1 : 0;
        bool digit = false, dot = false, ok = true;
        for (; j < body.size(); ++j) {
            const QChar c = body[j];
            if (c.isDigit()) { digit = true; continue; }
            if (c == QLatin1Char('.') && !dot) { dot = true; continue; }
            if ((c == QLatin1Char('e') || c == QLatin1Char('E')) && digit) {
                ++j;
                if (j < body.size()
                    && (body[j] == QLatin1Char('+') || body[j] == QLatin1Char('-')))
                    ++j;
                bool exp_digit = false;
                for (; j < body.size() && body[j].isDigit(); ++j) exp_digit = true;
                ok = exp_digit && j == body.size();
                break;
            }
            ok = false;
            break;
        }
        pure_number = ok && j == body.size() && digit;
    }
    if (i < v.size() && body != QStringLiteral("-") && !pure_number
        && (v[i] == QLatin1Char('=') || v[i] == QLatin1Char('+')
            || v[i] == QLatin1Char('-') || v[i] == QLatin1Char('@')))
        v.prepend(QLatin1Char('\''));
    if (!v.contains(',') && !v.contains('"') && !v.contains('\n') && !v.contains('\r'))
        return v;
    QString t = v;
    t.replace('"', QStringLiteral("\"\""));
    return QLatin1Char('"') + t + QLatin1Char('"');
}

namespace {
/// 复现 PacketListModel::data() 的列渲染,生成一行 CSV 单元格(与表格列一致)
static QStringList csv_row(const PacketEntry& e, const TeiMacMap& macs) {
    QStringList c;
    c << QString::number(e.index);
    // Time
    c << (e.meta.frame_time.isValid()
              ? e.meta.frame_time.toString(QStringLiteral("HH:mm:ss.zzz"))
              : QStringLiteral("%1 s").arg(e.epoch_ms / 1000.0, 0, 'f', 6));
    // Delta
    c << QStringLiteral("%1 s").arg(e.delta_us / 1e6, 0, 'f', 6);
    // Orig Src
    {
        QString s;
        if (e.accepted && e.msdu.present && !e.msdu.simple_head && e.msdu.msdu_src_tei > 0) {
            const int tei = e.msdu.msdu_src_tei;
            s = (tei == kTeiCco) ? QStringLiteral("CCO") : QStringLiteral("STA-%1").arg(tei);
            quint64 mac = e.msdu.msdu_src_mac;
            if (!mac) mac = csv_lookup_mac(macs, e.mpdu.net_id, quint16(tei));
            if (mac) s += QStringLiteral(" [%1]").arg(mac_str(mac));
        }
        c << s;
    }
    // Source
    {
        QString s;
        if (!e.accepted) {
            s = QStringLiteral("DROP");
        } else {
            const quint16 tei = e.mpdu.src_tei;
            if (e.mpdu.frame_type == quint8(MpduFrameType::Coord) && tei == 0) {
                s = QStringLiteral("CCO");
                const quint64 mac = csv_lookup_mac(macs, e.mpdu.net_id, 1);
                if (mac) s += QStringLiteral(" [%1]").arg(mac_str(mac));
            } else if (tei != 0) {
                s = (tei == kTeiCco) ? QStringLiteral("CCO") : QStringLiteral("STA-%1").arg(tei);
                const quint64 mac = csv_lookup_mac(macs, e.mpdu.net_id, tei);
                if (mac) s += QStringLiteral(" [%1]").arg(mac_str(mac));
            } else if (e.msdu.sta_mac) {
                s = QStringLiteral("STA-X [%1]").arg(mac_str(e.msdu.sta_mac));
            } else {
                s = e.meta.is_rf ? QStringLiteral("RF") : QStringLiteral("PLC");
            }
        }
        c << s;
    }
    // Destination
    {
        QString s;
        if (!e.accepted) {
            // 拒收帧:错误原因只写 Info 列,与帧列表一致
        } else if (e.mpdu.dst_tei == kTeiBroadcast) {
            s = QStringLiteral("BROADCAST");
        } else {
            const quint16 tei = e.mpdu.dst_tei;
            if (tei != 0) {
                s = (tei == kTeiCco) ? QStringLiteral("CCO") : QStringLiteral("STA-%1").arg(tei);
                const quint64 mac = csv_lookup_mac(macs, e.mpdu.net_id, tei);
                if (mac) s += QStringLiteral(" [%1]").arg(mac_str(mac));
            } else {
                s = QStringLiteral("*");
            }
        }
        c << s;
    }
    // Orig Dst
    {
        QString s;
        if (e.accepted && e.msdu.present && !e.msdu.simple_head && e.msdu.msdu_dst_tei > 0) {
            const int tei = e.msdu.msdu_dst_tei;
            s = (tei == kTeiBroadcast) ? QStringLiteral("BCAST")
              : (tei == kTeiCco) ? QStringLiteral("CCO") : QStringLiteral("STA-%1").arg(tei);
            if (tei == kTeiBroadcast) {
                if (e.msdu.msdu_dst_mac) s += QStringLiteral(" [%1]").arg(mac_str(e.msdu.msdu_dst_mac));
            } else {
                quint64 mac = e.msdu.msdu_dst_mac;
                if (!mac) mac = csv_lookup_mac(macs, e.mpdu.net_id, quint16(tei));
                if (mac) s += QStringLiteral(" [%1]").arg(mac_str(mac));
            }
        }
        c << s;
    }
    // Dir
    c << dir_display(e);
    // Protocol
    c << (!e.accepted ? QStringLiteral("ERR")
                      : e.meta.is_rf ? QStringLiteral("RF") : QStringLiteral("HPLC"));
    // Frame Type
    c << (!e.accepted ? QStringLiteral("-") : e.mpdu.frame_type_name());
    // MSDU Type
    c << ((e.accepted && e.msdu.present) ? e.msdu.summary : QString());
    // MSDU Seq
    c << ((e.accepted && e.msdu.present) ? QString::number(e.msdu.msdu_seq) : QString());
    // Length
    c << QString::number(e.raw_bytes.size());
    // Info
    {
        QString s;
        if (!e.accepted) {
            s = e.reason;
        } else {
            const QString nid = QString::number(e.mpdu.net_id, 16).toUpper().rightJustified(6, QChar('0'));
            if (e.mpdu.frame_type == quint8(MpduFrameType::Beacon))
                s = QStringLiteral("NetID=0x%1 ts=%2").arg(nid).arg(e.meta.timestamp);
            else if (e.mpdu.frame_type == quint8(MpduFrameType::Sof))
            {
                // SOF 分类与 packetlistmodel Info 列同口径:分类由解析器填
                // MpduInfo::sof_kind,多站/训练只按分类显示文案(同 switch
                // 同文案),不再套默认 TMI/MCS 摘要。
                using SofKind = MpduInfo::SofKind;
                QString kind;   // 多站类文案;空=非多站类
                switch (e.mpdu.sof_kind) {
                    case SofKind::GwOfdmaDownlink: kind = trl::L("OFDMA下行"); break;
                    case SofKind::GwTdaDownlink:   kind = trl::L("TDA下行"); break;
                    case SofKind::NwDlOfdma:       kind = trl::L("DL-OFDMA"); break;
                    case SofKind::NwDlOfdmaSack:   kind = trl::L("DL-OFDMA SACK"); break;
                    case SofKind::NwUlOfdmaData:   kind = trl::L("UL-OFDMA 数据帧"); break;
                    case SofKind::NwUlOfdmaDataNeedsTrigger:
                        kind = trl::L("UL-OFDMA 数据帧（需触发）"); break;
                    case SofKind::NwUlOfdmaTrigger: kind = trl::L("UL-OFDMA trigger"); break;
                    case SofKind::NwUlOfdmaSack:    kind = trl::L("UL-OFDMA SACK"); break;
                    default: break;
                }
                if (!kind.isEmpty()) {
                    const QString crc_str = pbcrc::multi_station_crc_text(e.mpdu, pbcrc::pb_seq_mask(e));
                    s = QStringLiteral("NetID=0x%1 src=%2 dst=%3 %4")
                            .arg(nid).arg(e.mpdu.src_tei).arg(e.mpdu.dst_tei)
                            .arg(kind)
                        + (crc_str.isEmpty() ? QString() : QStringLiteral(" ") + crc_str);
                } else if (e.mpdu.sof_kind == SofKind::TrainingMimo
                           || e.mpdu.sof_kind == SofKind::TrainingBitloading) {
                    int fail_cnt = 0;
                    for (bool ok : e.mpdu.pb_crc_oks) if (!ok) ++fail_cnt;
                    const QString crc_str = fail_cnt > 0
                        ? trl::L("CRC FAIL(%1/%2)").arg(fail_cnt).arg(e.mpdu.pb_crc_oks.size())
                        : (e.mpdu.pb_crc_oks.isEmpty() ? QString()
                           : pbcrc::pb_crc_state_text(e.mpdu, pbcrc::pb_seq_mask(e)));
                    s = QStringLiteral("NetID=0x%1 src=%2 dst=%3 %4 PBNum=%5")
                            .arg(nid).arg(e.mpdu.src_tei).arg(e.mpdu.dst_tei)
                            .arg(e.mpdu.sof_kind == SofKind::TrainingBitloading
                                     ? trl::L("训练帧(Bitloading)")
                                     : trl::L("训练帧(MIMO)"))
                            .arg(e.mpdu.pb_num)
                        + (crc_str.isEmpty() ? QString() : QStringLiteral(" ") + crc_str);
                } else {
                    // 无线帧无 TMI(南网无线表131 只有 MCS/PBLen),与 packetlistmodel SOF 摘要同口径
                    s = QStringLiteral("NetID=0x%1 src=%2 dst=%3 %4=%5 PBNum=%6%7")
                            .arg(nid).arg(e.mpdu.src_tei).arg(e.mpdu.dst_tei)
                            .arg(e.meta.is_rf ? QStringLiteral("MCS") : QStringLiteral("TMI"))
                            .arg(e.meta.is_rf ? e.mpdu.mcs : e.mpdu.tmi)
                            .arg(e.mpdu.pb_num)
                            .arg(e.msdu_body.isEmpty() ? QString()
                                                       : QStringLiteral(" MSDU[%1B]").arg(e.msdu_body.size()));
                }
            }
            else
                s = QStringLiteral("NetID=0x%1 src=%2 dst=%3")
                        .arg(nid).arg(e.mpdu.src_tei).arg(e.mpdu.dst_tei);
        }
        c << s;
    }
    return c;
}

/// @brief 导出结果:实际处理的帧数与写文件是否成功
struct ExportResult {
    qint64 frames = 0;     ///< 交给 writer 的帧数(与快照总数比对,不符即有块丢失)
    bool   io_ok = false;  ///< 文件打开与写入均无错误
};

/// @brief 完整字段树 → 缩进文本(CSV 可选列;与界面协议树同构建器,含 MPDU 头)
/// @details 离屏 QTreeWidgetItem 在导出工作线程构建(不挂控件);构建器按协议
///          缓存复用。插件帧渲染 dissect_fields;拒收帧同界面口径。
///          线程说明:QTreeWidgetItem 非 QWidget,构建器只 setText/setForeground/
///          setFont,不碰控件与事件循环;Qt 未明文保证其线程安全,故每导出
///          线程独占一个 renderer、条目不跨线程共享。100k 帧基准见探针
///          ZIP_PROBE_BENCH=1 输出(本机 100k 合成帧:拒收 0.3s、接受 2.7s,
///          真实满树更慢,勾选此列大抓包导出以分钟计属预期);后续可抽
///          无 QTreeWidgetItem 的文本渲染。
class TreeTextRenderer {
public:
    QString render(const PacketEntry& e) {
        QTreeWidgetItem root;
        if (!e.accepted) {
            root.setText(0, QStringLiteral("Dropped Frame"));
            root.setText(1, e.reason);
            tree_add_item(&root, "Reason", e.reason);
            if (!e.raw_bytes.isEmpty())
                tree_add_item(&root,
                              QStringLiteral("Frame (raw) [%1B]").arg(e.raw_bytes.size()),
                              QString::fromLatin1(e.raw_bytes.toHex(' ').toUpper()),
                              0, int(e.raw_bytes.size()));
        } else {
            root.setText(0, QStringLiteral("Frame"));
            root.setText(1, QStringLiteral("%1 frame (%2 B)")
                                .arg(e.meta.is_rf ? "HRF" : "HPLC")
                                .arg(e.raw_bytes.size()));
            auto* phys = tree_add_item(&root, "Physical", "");
            tree_add_item(phys, "Media", e.meta.is_rf ? "HRF (Wireless)" : "HPLC (PLC)");
            tree_add_item(phys, "Timestamp",
                          QString::number(e.meta.timestamp) + " (NTB tick, 40ns)");
            tree_add_item(phys, "Channel/Band", QString::number(e.meta.channel));
            if (e.meta.is_rf) {
                tree_add_item(phys, "PHR MCS", QString::number(e.meta.phr_mcs));
                tree_add_item(phys, "Option", QString::number(e.meta.option));
            }
            tree_add_item(phys, "FrameTime",
                          e.meta.frame_time.toString("yyyy-MM-dd HH:mm:ss.zzz"));
            if (!e.dissect_fields.isEmpty()) {
                render_dissect(&root, e.dissect_fields);
            } else if (e.protocol & kProtocolPluginBit) {
                tree_add_item(&root, "Protocol",
                              trl::L("(插件字段树需重新解剖：该帧已换页，点击本行重新获取)"));
            } else if (IProtocolTreeBuilder* b = builder_for(e.protocol)) {
                b->build(&root, e);
            }
        }
        QString out;
        append_item(&root, 0, out);
        // Excel 单格上限 32767 字符:留余量截断并标注,不静默丢
        constexpr int kMaxCell = 30000;
        if (out.size() > kMaxCell)
            out = out.left(kMaxCell) + QStringLiteral("\n... [truncated]");
        return out;
    }

private:
    std::map<quint8, std::unique_ptr<IProtocolTreeBuilder>> m_builders;
    IProtocolTreeBuilder* builder_for(quint8 protocol) {
        auto it = m_builders.find(protocol);
        if (it == m_builders.end()) {
            ProtocolVariant v = ProtocolVariant::GW_2022;
            if (protocol == kProtocolNw2021) v = ProtocolVariant::NW_2021;
            else if (protocol == kProtocolGw2026) v = ProtocolVariant::GW_2026;
            else if (protocol == kProtocolNw2026) v = ProtocolVariant::NW_2026;
            it = m_builders.emplace(protocol, make_tree_builder(v)).first;
        }
        return it->second.get();
    }
    static void render_dissect(QTreeWidgetItem* parent,
                               const QVector<DissectField>& fields) {
        for (const DissectField& f : fields) {
            auto* it = new QTreeWidgetItem(parent);
            it->setText(0, f.name);
            it->setText(1, f.value);
            if (!f.children.isEmpty()) render_dissect(it, f.children);
        }
    }
    static void append_item(const QTreeWidgetItem* it, int depth, QString& out) {
        if (!out.isEmpty()) out += QLatin1Char('\n');
        out += QString(depth * 2, QLatin1Char(' '));
        out += it->text(0);
        if (!it->text(1).isEmpty()) {
            out += QStringLiteral(": ");
            out += it->text(1);
        }
        for (int i = 0; i < it->childCount(); ++i)
            append_item(it->child(i), depth + 1, out);
    }
};

}  // namespace

QString field_tree_text(const PacketEntry& e) {
    thread_local TreeTextRenderer renderer;  // 构建器缓存按线程,导出/探针共用
    return renderer.render(e);
}

QString zip_inner_entry_name(const QString& zip_path, const QString& ext) {
    const QString base = QFileInfo(zip_path).completeBaseName();
    return base.endsWith(ext, Qt::CaseInsensitive) ? base : base + ext;
}

namespace {
struct ExportOptions {
    ExportFormat fmt = ExportFormat::Bin;
    bool compress_zip = false;   ///< 打包为 .zip(内层同名条目)
    bool csv_tree = false;       ///< CSV 附完整字段树列
};

/// @brief 工作线程导出:遍历快照盘块 + 热区,流式写文件(不阻塞 GUI)
ExportResult run_export(const PacketListModel::ExportSnapshot& snap,
                        const QString& path, const ExportOptions& opt) {
    ExportResult r;
    const ExportFormat fmt = opt.fmt;
    // 压缩导出:推式写 ZIP 条目设备(内部线程压缩);否则直写文件
    std::unique_ptr<QIODevice> dev;
    ZipEntryWriterDevice* zip_dev = nullptr;
    if (opt.compress_zip) {
        const QString entry = zip_inner_entry_name(
            path, fmt == ExportFormat::Text ? QStringLiteral(".txt")
                  : fmt == ExportFormat::Csv ? QStringLiteral(".csv")
                                             : QStringLiteral(".bin"));
        auto* z = new ZipEntryWriterDevice(path, entry);
        zip_dev = z;
        dev.reset(z);
    } else {
        dev.reset(new QFile(path));
    }
    QIODevice& out = *dev;
    if (!out.open(QIODevice::WriteOnly)) return r;
    if (fmt == ExportFormat::Text) {
        playback::RawHexWriter w(&out);
        r.frames = for_each_snapshot_entry(snap, [&w](const PacketEntry& e) { w.add(e); });
    } else if (fmt == ExportFormat::Bin) {
        playback::PlaybackBinWriter w(&out);
        r.frames = for_each_snapshot_entry(snap, [&w](const PacketEntry& e) { w.add(e); });
    } else {   // ExportFormat::Csv
        QTextStream ts(&out);
        // 本地编码存储(Windows 中文系统=GBK/ANSI 代码页),Excel 直接打开不乱码
        ts.setEncoding(QStringConverter::System);
        ts << QStringLiteral("#,Time,Delta,Orig Src,Source,Destination,Orig Dst,Dir,"
                             "Protocol,Frame Type,MSDU Type,MSDU Seq,Length,Info");
        if (opt.csv_tree) ts << QStringLiteral(",Field Tree");
        ts << '\n';
        TreeTextRenderer tree_renderer;
        const auto emit_row = [&](const PacketEntry& e) {
            QStringList cells = csv_row(e, snap.tei_mac);
            if (opt.csv_tree) cells << tree_renderer.render(e);
            for (int i = 0; i < cells.size(); ++i) {
                if (i) ts << ',';
                ts << csv_escape_cell(cells[i]);
            }
            ts << '\n';
        };
        r.frames = for_each_snapshot_entry(snap, emit_row);
        ts.flush();
    }
    if (zip_dev) {
        r.io_ok = zip_dev->finish();
    } else {
        out.close();
        r.io_ok = static_cast<QFile&>(out).error() == QFile::NoError;
    }
    return r;
}
}  // namespace

ExportService::ExportService(QObject* parent) : QObject(parent) {}

void ExportService::export_model(QWidget* dialog_parent, PacketListModel* model) {
    if (!model) return;
    if (model->total_count() == 0) {
        emit status_changed(trl::L("无可导出的帧"));
        return;
    }
    // 三种导出格式:①回放 bin ②裸 hex 文本 ③CSV 表格(仅导出,不支持导入);
    // 可选 ZIP 压缩打包(减小传递体积,导入端透明解压),CSV 可选附完整字段树列。
    QDialog dlg(dialog_parent);
    dlg.setWindowTitle(trl::L("导出为文件"));
    auto* form = new QFormLayout(&dlg);
    auto* cmb_fmt = new QComboBox(&dlg);
    cmb_fmt->addItem(trl::L("回放文件 (*.bin)"), int(ExportFormat::Bin));
    cmb_fmt->addItem(trl::L("裸 hex 文本 (*.txt)"), int(ExportFormat::Text));
    cmb_fmt->addItem(trl::L("CSV 表格 (*.csv)"), int(ExportFormat::Csv));
    form->addRow(trl::L("导出格式"), cmb_fmt);
    auto* chk_zip = new QCheckBox(trl::L("压缩为 ZIP 文件"), &dlg);
    form->addRow(QString(), chk_zip);
    auto* chk_tree = new QCheckBox(trl::L("附完整字段树列"), &dlg);
    chk_tree->setEnabled(false);
    form->addRow(QString(), chk_tree);
    auto* edt_path = new QLineEdit(&dlg);
    auto* btn_browse = new QPushButton(trl::L("浏览..."), &dlg);
    auto* path_row = new QHBoxLayout;
    path_row->addWidget(edt_path);
    path_row->addWidget(btn_browse);
    form->addRow(trl::L("文件路径"), path_row);
    auto* buttons = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    form->addRow(buttons);
    const auto ext_of = [&]() {
        const auto fmt = ExportFormat(cmb_fmt->currentData().toInt());
        QString ext = fmt == ExportFormat::Text ? QStringLiteral(".txt")
                    : fmt == ExportFormat::Csv  ? QStringLiteral(".csv")
                                                : QStringLiteral(".bin");
        if (chk_zip->isChecked()) ext += QStringLiteral(".zip");
        return ext;
    };
    const auto refresh_path = [&]() {
        QString base = edt_path->text();
        for (const QString& e : {QStringLiteral(".bin.zip"), QStringLiteral(".txt.zip"),
                                 QStringLiteral(".csv.zip"), QStringLiteral(".zip"),
                                 QStringLiteral(".bin"), QStringLiteral(".txt"),
                                 QStringLiteral(".csv")}) {
            if (base.endsWith(e, Qt::CaseInsensitive)) {
                base.chop(e.size());
                break;
            }
        }
        if (base.isEmpty())
            base = QStringLiteral("BPLC_")
                 + QDateTime::currentDateTime().toString("yyyyMMdd_HHmmss");
        edt_path->setText(base + ext_of());
        chk_tree->setEnabled(
            ExportFormat(cmb_fmt->currentData().toInt()) == ExportFormat::Csv);
    };
    QObject::connect(cmb_fmt, &QComboBox::currentIndexChanged, &dlg,
                     [&refresh_path](int) { refresh_path(); });
    QObject::connect(chk_zip, &QCheckBox::toggled, &dlg,
                     [&refresh_path](bool) { refresh_path(); });
    QObject::connect(btn_browse, &QPushButton::clicked, &dlg, [&]() {
        const QString filter =
            chk_zip->isChecked()
                ? trl::L("ZIP 压缩文件 (*.zip)")
                : (cmb_fmt->currentIndex() == 1 ? trl::L("裸 hex 文本 (*.txt)")
                   : cmb_fmt->currentIndex() == 2 ? trl::L("CSV 表格 (*.csv)")
                                                  : trl::L("回放文件 (*.bin)"));
        const QString picked = QFileDialog::getSaveFileName(
            &dlg, trl::L("导出为文件"), edt_path->text(), filter);
        if (!picked.isEmpty()) {
            edt_path->setText(picked);
            refresh_path();
        }
    });
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    refresh_path();
    if (dlg.exec() != QDialog::Accepted) return;
    ExportOptions opt;
    opt.fmt = ExportFormat(cmb_fmt->currentData().toInt());
    opt.compress_zip = chk_zip->isChecked();
    opt.csv_tree = chk_tree->isChecked() && opt.fmt == ExportFormat::Csv;
    QString f = edt_path->text().trimmed();
    if (f.isEmpty()) return;
    if (!f.endsWith(ext_of(), Qt::CaseInsensitive)) f += ext_of();
    // 导出快照 + 工作线程流式导出(不阻塞界面)
    const PacketListModel::ExportSnapshot snap = model->make_export_snapshot();
    const qint64 total = model->total_count();
    m_exporting = true;   // 暂停 flush 进模型,保证快照一致 + 线程安全
    emit status_changed(trl::L("正在导出 %1 帧...").arg(total));

    auto* watcher = new QFutureWatcher<ExportResult>(this);
    connect(watcher, &QFutureWatcher<ExportResult>::finished, this,
            [this, watcher, f, total]() {
        m_exporting = false;
        const ExportResult res = watcher->result();
        watcher->deleteLater();
        QFile out(f);
        if (!res.io_ok) {
            emit status_changed(trl::L("导出失败:写入文件出错 → %1").arg(f));
        } else if (res.frames != total) {
            // 有盘块读不到:如实报告,不再声称导出了全部帧
            emit status_changed(trl::L("导出不完整:仅写出 %1 / %2 帧 → %3")
                                       .arg(res.frames).arg(total).arg(f));
        } else if (!out.exists() || out.size() == 0) {
            emit status_changed(trl::L("没有可写入的帧数据"));
        } else {
            emit status_changed(trl::L("已导出 %1 帧 → %2").arg(total).arg(f));
        }
    });
    watcher->setFuture(QtConcurrent::run([snap, f, opt]() {
        return run_export(snap, f, opt);
    }));
}

namespace {
// 中→英注册(文件级,导出相关条目)
struct I18nRegExportService {
    I18nRegExportService() {
        trl::register_en("导出为文件", "Export to file");
        trl::register_en("裸 hex 文本 (*.txt)", "Raw hex text (*.txt)");
        trl::register_en("回放文件 (*.bin)", "Replay files (*.bin)");
        trl::register_en("CSV 表格 (*.csv)", "CSV table (*.csv)");
        trl::register_en("导出格式", "Export format");
        trl::register_en("压缩为 ZIP 文件", "Compress as ZIP file");
        trl::register_en("附完整字段树列", "Include full field tree column");
        trl::register_en("文件路径", "File path");
        trl::register_en("浏览...", "Browse...");
        trl::register_en("ZIP 压缩文件 (*.zip)", "ZIP archive (*.zip)");
        trl::register_en("正在导出 %1 帧...", "Exporting %1 frames...");
        trl::register_en("无可导出的帧", "No frames to export");
        trl::register_en("没有可写入的帧数据", "No frame data to write");
        trl::register_en("已导出 %1 帧 → %2", "Exported %1 frames → %2");
        trl::register_en("导出失败:写入文件出错 → %1", "Export failed: error writing file → %1");
        trl::register_en("导出不完整:仅写出 %1 / %2 帧 → %3", "Export incomplete: only %1 / %2 frames written → %3");
    }
};
const I18nRegExportService g_i18n_reg_export_service;
}  // namespace
