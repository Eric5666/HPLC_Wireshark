/// @file channeltimeline.h
/// @brief 顶部信道时间轴控件:载波/无线双泳道(载波按物理层时序画实心段 + 预留尾)
/// @details 数据层(channel_timeline 命名空间,纯逻辑可探针)与绘制层分离:
///          Model 保存帧区间(段内时间 + 断段),提供占用率(实心段按
///          起点排序求并集,预留尾与无线 ACK 标记不计)、像素列聚合
///          (每列占用比例/预留/错误/主导帧型/首末序号)、点击定位
///          (实心优先)与 CCO 时隙周期(按网络存放,抽样有界)。
///          载波 ACK 有物理层时序时按实心帧计占用与帧数,无线 ACK 只作
///          小标记不计。绘制层优先 Dear ImGui + ImPlot
///          (3rdparty,MIT)宿主于 QOpenGLWidget,GL 不可用时回退 QPainter
///          像素聚合绘制;两层共用同一聚合结果。
///          帧长换算:frame_len 为 12-bit 字段(上限 4095),载波每单位
///          10 微秒、无线每单位 100 微秒(见 bplcframe.h frame_len 注释)。
///          载波帧有物理层时序(phy_timing.h)时:排序键为落点(FC 起点),
///          矩形起点让出前导 lead_us,实心段 air_us 计占用,其后至
///          duration_us 为浅色预留尾(SOF 帧长剩余,不计占用)。
#ifndef BPLC_CHANNELTIMELINE_H
#define BPLC_CHANNELTIMELINE_H

#include <QColor>
#include <QDateTime>
#include <QElapsedTimer>
#include <QRectF>
#include <QString>
#include <QTemporaryFile>
#include <QWidget>
#include <QtGlobal>
#include <algorithm>
#include <array>
#include <cmath>
#include <optional>
#include <queue>
#include <limits>
#include <map>
#include <tuple>
#include <unordered_map>
#include <vector>

#include "beacon_slot_plan.h"

class QLabel;
class QMenu;
class QToolButton;
class QPushButton;
class QWheelEvent;
class QThread;
class QTimer;

namespace channel_timeline {

/// @brief 媒介(泳道)
enum class Medium {
    Carrier,   ///< 载波(PLC)
    Wireless,  ///< 无线(HRF)
};

/// @brief 帧型(定界符类型;颜色区分。载波 ACK 有时序时实心计占用,无线 ACK 只作小标记)
enum class FrameType {
    Beacon,
    Sof,
    Ack,
    Coord,
    Search,
    Switch,
    Other,
};
inline constexpr int kFrameTypeCount = 7;

/// @brief frame_len 字段位宽上限(12-bit)
inline constexpr quint16 kFrameLenMax = 4095;

/// @brief 示波器横轴大格数(固定,时基档位全程一致)
inline constexpr int kDivisions = 10;
/// @brief 时基最细档:每格 10 微秒(放大最多到 10us 一格,总窗 100us;
///        落点为微秒累加,此档下帧边/光标仍可分辨)
inline constexpr qint64 kMinTimebaseUs = 10;
/// @brief 时基常规最粗档:每格 5000 秒(总窗 50000 秒,约 14 小时)。
///        全程历史更长时粗化上限按全程时长动态放宽(见
///        timebase_max_index_for_history),缩小到顶/适配全部保证
///        首帧入窗;档位表绝对上限为每格 5000000 秒(总窗约 1.6 年)
inline constexpr qint64 kMaxTimebaseUs = 5'000'000'000LL;
/// @brief 默认时基:每格 1 秒(总窗 10 秒,与旧默认窗一致)
inline constexpr qint64 kDefaultTimebaseUs = 1'000'000;

/// @brief 时基档位表(微秒/格):1/2/5 步进,10us 起至 5000000s。
///        放大逐档细化、缩小逐档粗化,两方向同一张表对称步进不跳档;
///        5000s 以上各档只在全程历史需要时经动态上限/适配全部到达
inline const std::array<qint64, 36>& timebase_steps_us() {
    static const std::array<qint64, 36> steps = {
        10, 20, 50, 100, 200, 500,
        1'000, 2'000, 5'000, 10'000, 20'000, 50'000, 100'000,
        200'000, 500'000,
        1'000'000, 2'000'000, 5'000'000, 10'000'000, 20'000'000,
        50'000'000, 100'000'000, 200'000'000, 500'000'000,
        1'000'000'000LL, 2'000'000'000LL, 5'000'000'000LL,
        10'000'000'000LL, 20'000'000'000LL, 50'000'000'000LL,
        100'000'000'000LL, 200'000'000'000LL, 500'000'000'000LL,
        1'000'000'000'000LL, 2'000'000'000'000LL,
        5'000'000'000'000LL};
    return steps;
}
/// @brief 每格时长 → 档位序号(钳到档位表两端,取不小于入参的最近档)
inline int timebase_index_for_div(qint64 div_us) {
    const auto& steps = timebase_steps_us();
    for (int i = 0; i < int(steps.size()); ++i)
        if (div_us <= steps[std::size_t(i)]) return i;
    return int(steps.size()) - 1;
}
/// @brief 总窗时长 → 档位序号(取总窗不小于入参的最近档,框选/适配全部用)
inline int timebase_index_for_span(qint64 span_us) {
    return timebase_index_for_div((span_us + kDivisions - 1) / kDivisions);
}
/// @brief 缩小粗化上限档位序号:常规到 5000s/格;全程历史超过其总窗
///        (50000s)时按全程时长动态放宽到能装下首帧至最新帧的最近档,
///        缩小到顶与适配全部落同一档,首帧必入窗
inline int timebase_max_index_for_history(qint64 first_us,
                                          qint64 latest_us) {
    const int nominal = timebase_index_for_div(kMaxTimebaseUs);
    if (latest_us <= first_us) return nominal;
    return std::max(nominal,
                    timebase_index_for_span(latest_us - first_us));
}

/// @brief 帧长字段值 → 占用时长(微秒):载波 ×10,无线 ×100,超限钳到 4095
inline qint64 duration_us_from_frame_len(quint16 frame_len, Medium medium) {
    const qint64 v = std::min<quint16>(frame_len, kFrameLenMax);
    return v * (medium == Medium::Wireless ? 100 : 10);
}

/// @brief 波形高度满刻度总帧长(字节):最大 PB 520 字节乘 4 块加
///        16 字节帧控制头,即 2096 字节满高
inline constexpr quint32 kFullScaleFrameBytes = 520 * 4 + 16;
/// @brief 总帧长字节数 → 波形高度比例 [0,1](满刻度 2096 字节,超限钳满)
inline double frame_height_frac(quint32 total_len_bytes) {
    return double(std::min(total_len_bytes, kFullScaleFrameBytes)) /
           double(kFullScaleFrameBytes);
}

/// @brief 喂入控件的一帧(start_us 为段内时间,断段后从新段起点计)
struct Frame {
    qint64 frame_index = -1;              ///< 帧序号(列表行号)
    qint64 start_us = 0;                  ///< 段内起始时间(微秒)
    qint64 duration_us = 0;               ///< 矩形总宽(微秒):无物理层时序时为帧长换算(见 duration_us_from_frame_len);
                                          ///< 有时序时为 前导+FC+载荷+SOF 帧长剩余预留
    qint64 lead_us = 0;                   ///< 落点(FC 起点)之前画出的前导时长;矩形起点 = 落点 − lead_us
    qint64 air_us = -1;                   ///< 实心段(实际占空:前导+FC+载荷)时长;-1=整段实心(旧口径)。
                                          ///< 实心段之后到 duration_us 为浅色预留尾(SOF 帧长剩余,不计占用)
    quint32 total_len_bytes = 0;          ///< 总帧长(字节),矩形高按满刻度 2096 比例
    Medium medium = Medium::Carrier;      ///< 媒介(泳道)
    FrameType frame_type = FrameType::Other;
    /// 标记型确认(无线 ACK / 无时序 ACK):只画小标记,不计占用/帧数;载波有时序 ACK 为 false
    bool is_ack = false;
    bool is_error = false;                ///< 错误帧:红边/红顶
    quint16 src = 0;                      ///< 源 TEI
    quint16 dst = 0;                      ///< 目的 TEI
    quint32 nid = 0;                      ///< 网络标识
    qint64 epoch_ms = 0;                  ///< 帧起始时刻(epoch ms;与表格 Time 列同源同值;0=未知)
};

/// @brief 相对时间喂数器:段首帧为相对零点,后续帧按帧间实际间隔落点
/// @details 口径:帧位置只由帧自身时间信息决定——NTB 帧按上一个好帧
///          锚点展开(与条目 Delta 同源:好帧 Delta 即与上一好帧的间隔,
///          坏帧 Delta 亦自锚点起算,故锚点展开等价于 Delta 累加且坏帧
///          不重复计);非 NTB 帧累加条目 Delta。接收墙钟与回放到达速率
///          不参与落点与断段:回放一秒放四百帧,轴仍按帧间隔展开,
///          不压缩到一秒。断段只认段首标记与 NTB 跳变(倒退或超 60 秒,
///          与显示时间锚点同门),新段从相对零点起、全局轴接上一段末尾
///          并留断段界,不跨段连接。墙钟只作段起始时刻标注(Frame.epoch_ms)。
class Feeder {
public:
    struct Input {
        qint64 delta_us = 0;     ///< 条目 Delta(微秒;与上一好帧的实际间隔)
        bool is_ntb = false;     ///< timestamp 是否为 NTB tick
        quint32 timestamp = 0;   ///< NTB tick(40ns)
        bool seg_start = false;  ///< reader 段首标记
        bool good = false;       ///< 好帧(可作锚点:接受且 FCH/PB 无失败)
    };
    struct Placement {
        qint64 start_us = 0;     ///< 段内相对起始(微秒)
        bool break_before = false;  ///< 本帧前断段(调用方先 segment_break)
    };

    /// @brief 下一帧起新段(新采集/协议切换;旧帧保留回看)
    void request_break() { m_need_break = true; }
    void reset() { *this = Feeder(); }

    Placement place(const Input& in) {
        Placement out;
        bool brk = m_need_break || in.seg_start || !m_have_prev;
        qint64 pos = 0;
        if (!brk && in.is_ntb && m_have_anchor) {
            const qint64 dn = qint64(qint32(in.timestamp - m_anchor_ntb));
            if (dn < 0 || dn > kMaxNtbGapTicks) {
                brk = true;  // NTB 跳变不可信:断段,不连轴
            } else {
                // tick 差一次换算四舍五入,不逐帧截断累加
                pos = m_anchor_cursor_us + (dn * 40 + 500) / 1000;
            }
        }
        if (brk) {
            out.break_before = m_have_prev;
            m_cursor_us = 0;
            m_have_anchor = false;
            m_need_break = false;
            pos = 0;
        } else if (!(in.is_ntb && m_have_anchor)) {
            // 非 NTB 帧累加条目 Delta;NTB 无锚点时 Delta 为零(锚点链
            // 与显示 Delta 同源),落点停在游标,不用墙钟差臆造间隔
            pos = m_cursor_us + std::max<qint64>(in.delta_us, 0);
        }
        m_cursor_us = std::max(m_cursor_us, pos);
        if (in.is_ntb && in.good) {
            m_anchor_ntb = in.timestamp;
            m_anchor_cursor_us = pos;
            m_have_anchor = true;
        }
        m_have_prev = true;
        out.start_us = pos;
        return out;
    }

private:
    static constexpr qint64 kMaxNtbGapTicks = 25'000'000LL * 60;  // 60 秒
    bool m_have_prev = false;
    bool m_need_break = false;
    bool m_have_anchor = false;
    quint32 m_anchor_ntb = 0;
    qint64 m_anchor_cursor_us = 0;
    qint64 m_cursor_us = 0;
};

/// @brief 持续滚动一步:视图左缘向目标平滑推进,不跳格
/// @details 实时捕获目标右缘随绝对时间推进,每步至少推进真实流逝
///          时间(1 倍速);回放批次使目标跳远时按剩余距离五分之一
///          追赶,约五步到位,帧位置仍按帧间间隔不被回放速率压缩。
///          目标在后方时不倒退(看历史由暂停跟随处理)。
/// @brief 绝对时间对齐的像素列网格:第 j 列覆盖 [j·col_w, (j+1)·col_w)(col_w = 总窗/列数)
/// @details 实时滚动时列边界固定在绝对时刻上,视图推进只平移列、不重切
///          (按视图起点重切会让列高/主导色逐帧跳动);列号与起点同一公式算,口径一致
struct ColumnGrid {
    qint64 first = 0;      ///< 首列绝对列号 k
    double col_w = 0.0;    ///< 列宽(µs,可非整数)
    int count = 0;         ///< 列数
    static ColumnGrid aligned(qint64 view_begin, qint64 span, int columns, int extra = 1) {
        ColumnGrid g;
        if (span <= 0 || columns <= 0) return g;
        g.col_w = double(span) / double(columns);
        g.first = index_of(view_begin, g.col_w);
        g.count = columns + extra;
        return g;
    }
    static qint64 index_of(qint64 t, double col_w) {
        return qint64(std::floor(double(t) / col_w));
    }
    double start_of(qint64 j) const { return double(j) * col_w; }
    qint64 begin_us() const { return qint64(std::floor(start_of(first))); }
    qint64 end_us() const { return qint64(std::ceil(start_of(first + count))); }
    bool valid() const { return count > 0 && col_w > 0.0; }
};

inline qint64 advance_view_begin(qint64 current, qint64 target,
                                 qint64 elapsed_us) {
    const qint64 lag = target - current;
    if (lag <= 0) return current;
    const qint64 step = std::max<qint64>(elapsed_us, lag / 5);
    return current + std::min(lag, step);
}

/// @brief 帧在全局轴上的区间(选中标记/悬浮高亮用)
struct FrameSpan {
    qint64 frame_index = -1;
    qint64 global_start = 0;
    qint64 global_end = 0;
    Medium medium = Medium::Carrier;
    bool is_ack = false;
};

/// @brief 双光标测量结果(口径:帧数计矩形起点(前导起点)落在 [A,B) 内的帧,
///        载波 SACK 有实际宽度计入、无线 ACK 标记不计;占用率为该媒介实心段
///        与 [A,B) 求交后的并集 / 时间差(预留尾不计),
///        两媒介分别给出,不做跨媒介合计以免掩盖单信道拥塞)
struct Measure {
    qint64 dt_us = 0;
    qint64 frame_count = 0;
    double carrier_occupancy = 0.0;
    double wireless_occupancy = 0.0;
};

/// @brief 像素列聚合结果(绘制与探针共用)
struct Column {
    double occupancy = 0.0;      ///< 实心占用比例 [0,1](列内实心段并集/列宽,重叠不重复计;与头部
                                 ///< occupancy() 同口径。预留尾与标记型确认不计;载波确认计入)
    double overlap = 0.0;        ///< 重叠倍数(区间总长/列宽,>1 表示重叠加深)
    bool has_error = false;      ///< 列内有错误帧
    bool has_ack = false;        ///< 列内有标记型确认(无线 ACK)
    bool segment_break = false;  ///< 列内含断段界
    FrameType dominant = FrameType::Other;  ///< 主导帧型(按占用时长)
    qint64 first_index = -1;     ///< 列内首帧序号(不含无线 ACK 标记)
    qint64 last_index = -1;      ///< 列内末帧序号(不含无线 ACK 标记)
    /// 列内帧数(按矩形起点,跨列帧只在起始列计一次;载波确认计入,无线 ACK 标记不计)
    int frame_count = 0;
    quint32 max_total_len_bytes = 0;  ///< 列内最大总帧长(字节),列高按满刻度比例
    double reserve = 0.0;        ///< 预留尾覆盖比例 [0,1](SOF 帧长剩余段,不计占用,浅色画)
    quint32 reserve_max_len_bytes = 0;  ///< 列内预留尾所属帧的最大总帧长(字节)
    FrameType reserve_type = FrameType::Other;  ///< 预留尾主导帧型(按覆盖时长)
};

/// @brief 工作线程聚合结果(双泳道像素列;主线程只画缓存列)
struct AggregateResult {
    quint64 generation = 0;  ///< 清空代次,过期结果丢弃
    quint64 seq = 0;
    qint64 begin_us = 0;
    qint64 span_us = 0;
    int columns = 0;
    ColumnGrid grid;         ///< 绝对对齐网格(多一列补右缘)
    std::size_t model_size = 0;
    std::vector<Column> carrier;
    std::vector<Column> wireless;
};

/// @brief 工作线程头部统计结果(占用率与测量;主线程只更新标签)
struct HeaderStats {
    quint64 generation = 0;
    quint64 seq = 0;
    double carrier_1s = 0.0;
    double wireless_1s = 0.0;
    double carrier_10s = 0.0;
    double wireless_10s = 0.0;
    bool has_measure = false;
    qint64 cursor_a = 0;
    qint64 cursor_b = 0;
    Measure measure;
};

/// @brief CCO 信标周期时隙规划落在全局轴上(示波器纵线;按网络标识区分)
struct SlotPeriod {
    quint32 nid = 0;                 ///< 网络标识
    int segment = 0;                 ///< 所在断段(去重键之一)
    quint32 period_start_ntb = 0;    ///< 信标周期起始 NTB(去重键)
    qint64 global_start = 0;         ///< 周期起点(全局轴微秒)
    qint64 global_end = 0;           ///< 周期终点
    quint64 cco_mac = 0;             ///< CCO MAC(0=未知)
    BeaconSlotPlan plan;             ///< 时隙划分参数(区段按需由 slot_plan::slot_segments 生成)
};

/// @brief 时隙周期驻留上限:超出丢最旧 1/8(南网 15 s 周期约 270 小时、国网 2.1 s 约 38 小时)
inline constexpr std::size_t kMaxSlotPeriods = 65536;

/// @brief 时间轴数据模型:帧区间落盘存储 + 占用率/聚合/定位查询
/// @details 历史从首帧起全程可翻看,不截断最旧。存储选定长记录
///          追加落盘(临时文件,结构体加 sizeof 定长)加内存稀疏索引
///          (每 4096 帧一锚点),不用 sqlite:本模型是只追加、按时间
///          窗顺序扫描的访问形态,定长记录顺序读比行存储加索引
///          开销小且无驱动依赖;抓包条目落盘块存的是完整条目,
///          派生示波器落点需顺序重放喂数状态,不适合随机窗查询,
///          故示波器自存紧凑段记录。查询二分稀疏索引定位后只顺序
///          载可见窗加预取块,内存有界;乱序迟到帧(真实喂数单调,
///          仅探针构造)进内存小表合并查询。清空截断文件。
class Model {
public:
    /// @brief 稀疏索引间隔(帧):内存锚点数 = 总帧数 / 此值
    static constexpr qint64 kSparseEvery = 4096;
    /// @brief 窗查询顺序载入块(帧):可见窗加预取的内存上界量级
    static constexpr qint64 kLoadChunk = 8192;

    /// @brief 追加一帧(单调到达落盘;乱序迟到进内存小表)
    void append_frame(const Frame& f) {
        Stored s;
        s.frame = f;
        s.segment = m_segment;
        // 排序键 = 落点(单调到达);矩形起点向前让出前导 lead_us
        // 段首帧的前导可早于段起点(全局轴上为段基址之前):保留不钳制,轴从前导起点画
        s.key = m_segment_base + f.start_us;
        const qint64 lead = std::max<qint64>(f.lead_us, 0);
        s.global_start = s.key - lead;
        s.global_end = s.global_start + std::max<qint64>(f.duration_us, 0);
        s.solid_end = f.air_us >= 0
            ? std::min(s.global_end, s.global_start + f.air_us)
            : s.global_end;
        if (m_count == 0 || s.key >= m_last_start) {
            if (m_count % kSparseEvery == 0)
                m_sparse.push_back({s.key, m_count});
            m_write_buf.push_back(to_record(s));
            if (qint64(m_write_buf.size()) >= kLoadChunk) flush_buf();
            ++m_count;
            m_last_start = s.key;
            if (m_count == 1) m_first_index = f.frame_index;
        } else {
            const auto it = std::upper_bound(
                m_late.begin(), m_late.end(), s.key,
                [](qint64 v, const Stored& e) { return v < e.key; });
            m_late.insert(it, s);
        }
        ensure_segment_info();
        SegmentInfo& seg = m_segments[std::size_t(m_segment)];
        if (!seg.has_epoch && f.epoch_ms > 0) {
            seg.epoch_at_base_us = f.epoch_ms * 1000 - f.start_us;
            seg.has_epoch = true;
        }
        m_max_duration = std::max(m_max_duration, s.global_end - s.key);
        m_max_lead = std::max(m_max_lead, lead);
        m_latest_end = std::max(m_latest_end, s.global_end);
        m_segment_end = std::max(m_segment_end, s.global_end);
        if (!m_has_frames) {
            m_first_start = s.global_start;
            m_has_frames = true;
        } else {
            m_first_start = std::min(m_first_start, s.global_start);
        }
    }

    /// @brief 记录一个信标周期的时隙规划(start_us 为段内时间,同 Frame.start_us 口径)
    /// @details 同断段、同网络、同起始 NTB 的周期只记一次(各相线中央信标与代理信标
    ///          重复携带);跨断段 NTB 可重复,不去重。按网络分开存放,各网络内按起点排序。
    void append_slot_period(quint32 nid, qint64 start_us,
                            const BeaconSlotPlan& plan, quint64 cco_mac = 0) {
        if (!plan.present || plan.period_us == 0) return;
        if (cco_mac != 0) m_nid_mac[nid] = cco_mac;
        std::vector<SlotPeriod>& list = m_slots[nid];
        const SlotKey key{m_segment, nid, plan.period_start_ntb};
        const auto known = m_slot_keys.find(key);
        if (known != m_slot_keys.end()) {
            auto it = std::lower_bound(
                list.begin(), list.end(), known->second,
                [](const SlotPeriod& e, qint64 v) { return e.global_start < v; });
            for (; it != list.end() && it->global_start == known->second; ++it) {
                // 同起点可能落在不同断段(空段不推进轴):断段号也须一致,否则升错段
                if (it->segment != m_segment ||
                    it->period_start_ntb != plan.period_start_ntb) continue;
                // 同周期多份规划取更详者(截短 → 完整;发现信标省略类型 → 中央/代理带类型)
                if (slot_plan::plan_detail(plan) > slot_plan::plan_detail(it->plan)) {
                    it->plan = plan;
                    if (cco_mac != 0) it->cco_mac = cco_mac;
                }
                break;
            }
            return;
        }
        SlotPeriod sp;
        sp.nid = nid;
        sp.segment = m_segment;
        sp.period_start_ntb = plan.period_start_ntb;
        sp.global_start = m_segment_base + start_us;
        sp.global_end = sp.global_start + qint64(plan.period_us);
        sp.cco_mac = cco_mac;
        sp.plan = plan;
        qint64& maxp = m_max_slot_period[nid];   // 按网络:别的网络的异常长周期不影响本网络查找
        maxp = std::max(maxp, sp.global_end - sp.global_start);
        const auto pos = std::upper_bound(
            list.begin(), list.end(), sp.global_start,
            [](qint64 v, const SlotPeriod& e) { return v < e.global_start; });
        m_slot_keys.emplace(key, sp.global_start);
        list.insert(pos, std::move(sp));
        ++m_slot_total;
        if (m_slot_total > kMaxSlotPeriods) trim_slot_periods();
        if (std::find(m_slot_nids.begin(), m_slot_nids.end(), nid) ==
            m_slot_nids.end())
            m_slot_nids.push_back(nid);
    }
    /// @brief 网络的 CCO MAC(该网络任一信标带出过;0=未知)
    quint64 slot_network_mac(quint32 nid) const {
        const auto it = m_nid_mac.find(nid);
        return it == m_nid_mac.end() ? 0 : it->second;
    }
    /// @brief 出现过时隙规划的网络(按首次出现顺序)
    const std::vector<quint32>& slot_networks() const { return m_slot_nids; }
    /// @brief 起点在 begin 之前、仍与 begin 相交的周期最多回看几个(周期正常首尾相接,
    ///        只有紧邻前一个跨过 begin;异常长周期也只回看有界个数)
    static constexpr std::size_t kSlotLookBack = 64;
    /// @brief 遍历与 [begin,end) 相交的信标周期(全部网络)
    template <typename Fn>
    void for_each_slot_period(qint64 begin, qint64 end, Fn&& fn) const {
        for (const auto& kv : m_slots) {
            const auto& list = kv.second;
            const auto mid = slot_lower(list, begin);
            for_each_slot_before(kv.first, list, mid, begin, fn);
            for (auto it = mid; it != list.end() && it->global_start < end; ++it) fn(*it);
        }
    }
    /// @brief 抽样结果:窗内(含跨过窗起点的前驱)周期数与抽样步长(1 = 逐个访问;
    ///        >1 = 已抽样,值为窗内周期数 / 实际访问数的近似平均间隔)
    struct SlotSample { std::size_t total = 0; std::size_t step = 1; };
    /// @brief 某网络与 [begin,end) 相交的周期,回调总数严格不超过 max_visits(含回看)
    /// @details 先按网络过滤再抽样,已选网络不被别的网络挤掉。抽样只在起点落窗内的周期
    ///          上做,跨过 begin 的前驱有界回看(取离窗最近的若干个,也计入预算)。
    ///          装不下时按绝对时间分桶(桶宽 2 的幂微秒),每桶取第一个周期:时间上均匀,
    ///          桶边界锚定绝对时间,实时滚动时抽中的周期不变
    template <typename Fn>
    SlotSample for_each_slot_period_sampled(quint32 nid, qint64 begin, qint64 end,
                                            std::size_t max_visits, Fn&& fn) const {
        SlotSample r;
        const auto found = m_slots.find(nid);
        if (found == m_slots.end() || end <= begin) return r;
        const auto& list = found->second;
        const std::size_t cap = max_visits == 0 ? std::numeric_limits<std::size_t>::max()
                                                : max_visits;
        const auto mid = slot_lower(list, begin);
        const auto hi = std::lower_bound(
            mid, list.end(), end,
            [](const SlotPeriod& e, qint64 v) { return e.global_start < v; });
        const std::size_t n = std::size_t(hi - mid);
        // 回看前驱:离窗最近者优先,最多占一半预算;窗内有周期时预算只有 1 个则不回看
        // (前驱起点在窗外,占掉唯一预算会让本网络窗内一条起点线都没有)
        std::size_t used = 0;
        {
            const std::size_t back_cap = n > 0 ? cap / 2 : std::max<std::size_t>(1, cap / 2);
            const SlotPeriod* near[kSlotLookBack];
            std::size_t nb = 0;
            const auto mp = m_max_slot_period.find(nid);
            const qint64 reach = mp == m_max_slot_period.end() ? 0 : mp->second;
            SlotIt it = mid;
            for (std::size_t k = 0; it != list.begin() && k < kSlotLookBack && nb < back_cap; ++k) {
                --it;
                if (it->global_start < begin - reach) break;
                if (it->global_end > begin) near[nb++] = &*it;
            }
            for (std::size_t i = nb; i-- > 0;) { fn(*near[i]); ++used; }
            r.total += nb;
        }
        r.total += n;
        if (n == 0) return r;
        const std::size_t budget = cap > used ? cap - used : 0;
        if (budget == 0) return r;
        if (n <= budget) {   // 装得下:逐个访问
            for (auto it = mid; it != hi; ++it) fn(*it);
            return r;
        }
        // 按绝对时间分桶抽样:桶宽取 2 的幂微秒(窗内最多 budget 个桶),每桶取起点落在
        // 桶内(且在窗内)的第一个周期。密短周期与长周期混排时,长周期段照样每桶一条,
        // 不会因按下标均匀抽样而整段空白;桶边界锚定绝对时间,实时滚动时共同区间内
        // 抽中的周期不变(只有窗左缘那个残桶随窗起点变化)
        const qint64 span = end - begin;
        qint64 bucket = 1;
        while (bucket < span &&
               (budget <= 1 || bucket * qint64(budget - 1) < span)) bucket <<= 1;
        const auto floor_div = [](qint64 a, qint64 b) {
            return a >= 0 ? a / b : -((-a + b - 1) / b);
        };
        std::size_t visits = 0;
        SlotIt lo_it = mid;
        for (qint64 k = floor_div(begin, bucket); visits < budget; ++k) {
            const qint64 b0 = std::max(k * bucket, begin);
            if (b0 >= end) break;
            const qint64 b1 = std::min(k * bucket + bucket, end);
            lo_it = std::lower_bound(lo_it, hi, b0,
                [](const SlotPeriod& e, qint64 v) { return e.global_start < v; });
            if (lo_it == hi) break;
            if (lo_it->global_start < b1) { fn(*lo_it); ++visits; ++lo_it; }
        }
        r.step = visits > 0 ? std::max<std::size_t>(2, (n + visits - 1) / visits) : 2;
        return r;
    }
    /// @brief 驻留的时隙周期总数(全部网络)
    std::size_t slot_period_count() const { return m_slot_total; }
    /// @brief 某网络驻留的时隙周期(按起点排序;无则空)
    const std::vector<SlotPeriod>& slot_periods(quint32 nid) const {
        static const std::vector<SlotPeriod> kEmpty;
        const auto it = m_slots.find(nid);
        return it == m_slots.end() ? kEmpty : it->second;
    }

    /// @brief 断段:其后帧的 start_us 按新段起点计,全局轴接在上一段末尾
    void segment_break() {
        ++m_segment;
        m_segment_base = m_segment_end;
        m_breaks.push_back(m_segment_base);
        ensure_segment_info();
    }

    void clear() {
        m_write_buf.clear();
        m_late.clear();
        m_sparse.clear();
        m_count = 0;
        m_last_start = 0;
        m_first_index = -1;
        if (m_file.isOpen()) { m_file.resize(0); m_file.seek(0); }
        m_breaks.clear();
        m_segments.clear();
        m_segment = 0;
        m_segment_base = 0;
        m_segment_end = 0;
        m_first_start = 0;
        m_latest_end = 0;
        m_max_duration = 0;
        m_max_lead = 0;
        m_slots.clear();
        m_slot_nids.clear();
        m_nid_mac.clear();
        m_slot_keys.clear();
        m_slot_total = 0;
        m_max_slot_period.clear();
        m_has_frames = false;
    }

    bool empty() const { return m_count == 0 && m_late.empty(); }
    std::size_t size() const { return std::size_t(m_count) + m_late.size(); }
    qint64 first_start_us() const { return m_first_start; }
    qint64 latest_end_us() const { return m_latest_end; }
    const std::vector<qint64>& breaks() const { return m_breaks; }

    /// @brief 最近 window_us 内某媒介占用率 [0,1]
    /// @details 帧实心段(预留尾不计;无线 ACK 标记不计)与窗口求交后按
    ///          (断段, 起点)排序做并集(重叠不重复计,断段不连),总占用 / 窗口长。
    ///          now_us<=0 时取最新帧末尾。
    double occupancy(Medium medium, qint64 window_us,
                     qint64 now_us = 0) const {
        if (window_us <= 0 || empty()) return 0.0;
        const qint64 end = now_us > 0 ? now_us : m_latest_end;
        const qint64 begin = end - window_us;
        // 起点 = 落点 − 前导,前导不同的帧起点序可与落点序相反:先收集再按
        // (断段, 起点) 排序后合并,不假设遍历序单调
        struct Iv { int seg; qint64 b; qint64 e; };
        std::vector<Iv> ivs;
        for_each_overlapping(begin, end, [&](const Stored& s) {
            if (s.frame.medium != medium || s.frame.is_ack) return;
            // 只计实心段(实际占空);预留尾不计
            const qint64 b = std::max(s.global_start, begin);
            const qint64 e = std::min(s.solid_end, end);
            if (e > b) ivs.push_back({s.segment, b, e});
        });
        std::sort(ivs.begin(), ivs.end(), [](const Iv& x, const Iv& y) {
            return x.seg != y.seg ? x.seg < y.seg : x.b < y.b;
        });
        qint64 covered = 0;
        for (std::size_t i = 0; i < ivs.size();) {
            qint64 cb = ivs[i].b, ce = ivs[i].e;
            const int seg = ivs[i].seg;
            std::size_t j = i + 1;
            for (; j < ivs.size() && ivs[j].seg == seg && ivs[j].b <= ce; ++j)
                ce = std::max(ce, ivs[j].e);
            covered += ce - cb;
            i = j;
        }
        return std::min(1.0, double(covered) / double(window_us));
    }

    /// @brief 像素列聚合:[view_begin, view_end) 切 columns 列逐列统计
    /// @details 跨列帧的占用按列切分计入各列;帧数/首末序号只在起始列计;
    ///          标记型确认(无线 ACK)只置 has_ack;载波有时序确认按实心帧全套统计。
    ///          主导帧型按列内占用时长取最大。
    std::vector<Column> aggregate(Medium medium, qint64 view_begin,
                                  qint64 view_end, int columns) const {
        return aggregate_impl(medium, view_begin, view_end, columns, nullptr);
    }
    /// @brief 按绝对对齐网格聚合(列号 = ⌊t/col_w⌋ − first,实时滚动不重切)
    std::vector<Column> aggregate(Medium medium, const ColumnGrid& grid) const {
        if (!grid.valid()) return {};
        return aggregate_impl(medium, grid.begin_us(), grid.end_us(), grid.count, &grid);
    }
    std::vector<Column> aggregate_impl(Medium medium, qint64 view_begin,
                                       qint64 view_end, int columns,
                                       const ColumnGrid* grid) const {
        std::vector<Column> out;
        if (columns <= 0 || view_end <= view_begin) return out;
        out.assign(std::size_t(columns), Column{});
        std::vector<std::array<double, kFrameTypeCount>> type_us;
        type_us.resize(std::size_t(columns));
        for (auto& a : type_us) a.fill(0.0);
        // 零占用帧型计数:信标/协调等无 frame_len(duration=0),占用为零
        // 但帧存在,主导帧型按帧数定,绘制层画刻度不画占用矩形
        std::vector<std::array<int, kFrameTypeCount>> type_count;
        type_count.resize(std::size_t(columns));
        for (auto& a : type_count) a.fill(0);
        std::vector<std::array<double, kFrameTypeCount>> reserve_us;
        reserve_us.resize(std::size_t(columns));
        for (auto& a : reserve_us) a.fill(0.0);
        const double col_w = grid ? grid->col_w
                                  : double(view_end - view_begin) / columns;
        const auto col_of = [&](qint64 t) {
            const qint64 c = grid ? ColumnGrid::index_of(t, col_w) - grid->first
                                  : qint64(double(t - view_begin) / col_w);
            return int(std::clamp<qint64>(c, 0, columns - 1));
        };
        const auto col_start = [&](int c) {
            return grid ? grid->start_of(grid->first + c)
                        : double(view_begin) + c * col_w;
        };
        // 实心段区间:列占用率按并集算(overlap 仍为总长倍数,只用于重叠加深)。
        // 与头部 occupancy() 同口径按断段分组:新断段首帧起点 = 落点 − 前导,可早于断段界,
        // 与上一断段尾部在全局轴上交叠,不同断段不互相合并
        struct SolidIv { int seg; qint64 b; qint64 e; };
        std::vector<SolidIv> solid_ivs;
        for_each_overlapping(view_begin, view_end, [&](const Stored& s) {
            if (s.frame.medium != medium) return;
            if (s.frame.is_ack) {
                if (s.global_start >= view_begin && s.global_start < view_end)
                    out[std::size_t(col_of(s.global_start))].has_ack = true;
                return;
            }
            // 预留尾(实心段之后):浅色,不计占用/主导帧型
            {
                const qint64 rb = std::max(s.solid_end, view_begin);
                const qint64 re = std::min(s.global_end, view_end);
                if (re > rb) {
                    const int c0 = col_of(rb);
                    const int c1 = col_of(re - 1);
                    for (int c = c0; c <= c1; ++c) {
                        const double cb = col_start(c);
                        const double ce = cb + col_w;
                        const double part =
                            std::min(double(re), ce) - std::max(double(rb), cb);
                        if (part <= 0.0) continue;
                        Column& col = out[std::size_t(c)];
                        col.reserve += part / col_w;
                        col.reserve_max_len_bytes = std::max(
                            col.reserve_max_len_bytes, s.frame.total_len_bytes);
                        reserve_us[std::size_t(c)]
                                  [std::size_t(s.frame.frame_type)] += part;
                        if (s.frame.is_error) col.has_error = true;  // 预留尾同样标错误
                    }
                }
            }
            const qint64 b = std::max(s.global_start, view_begin);
            const qint64 e = std::min(s.solid_end, view_end);
            if (e > b) {
                solid_ivs.push_back({s.segment, b, e});
                const int c0 = col_of(b);
                const int c1 = col_of(e - 1);
                for (int c = c0; c <= c1; ++c) {
                    const double cb = col_start(c);
                    const double ce = cb + col_w;
                    const double part =
                        std::min(double(e), ce) - std::max(double(b), cb);
                    if (part <= 0.0) continue;
                    Column& col = out[std::size_t(c)];
                    col.max_total_len_bytes = std::max(
                        col.max_total_len_bytes, s.frame.total_len_bytes);
                    col.overlap += part / col_w;
                    type_us[std::size_t(c)]
                           [std::size_t(s.frame.frame_type)] += part;
                    if (s.frame.is_error) col.has_error = true;
                }
            }
            if (s.global_start >= view_begin && s.global_start < view_end) {
                Column& col = out[std::size_t(col_of(s.global_start))];
                // 无帧长刻度帧(duration=0)高同样按其总长:起始列记最大帧长
                col.max_total_len_bytes = std::max(
                    col.max_total_len_bytes, s.frame.total_len_bytes);
                ++col.frame_count;
                ++type_count[std::size_t(col_of(s.global_start))]
                            [std::size_t(s.frame.frame_type)];
                if (col.first_index < 0 ||
                    s.frame.frame_index < col.first_index)
                    col.first_index = s.frame.frame_index;
                col.last_index =
                    std::max(col.last_index, s.frame.frame_index);
                if (s.frame.is_error) col.has_error = true;
            }
        });
        for (qint64 br : m_breaks) {
            if (br > view_begin && br < view_end)
                out[std::size_t(col_of(br))].segment_break = true;
        }
        // 并集后按列切分:重叠帧不重复计占用
        std::sort(solid_ivs.begin(), solid_ivs.end(), [](const SolidIv& x, const SolidIv& y) {
            return x.seg != y.seg ? x.seg < y.seg : x.b < y.b;
        });
        std::vector<double> union_us(std::size_t(columns), 0.0);
        for (std::size_t i = 0; i < solid_ivs.size();) {
            const int seg = solid_ivs[i].seg;
            const qint64 ub = solid_ivs[i].b;
            qint64 ue = solid_ivs[i].e;
            std::size_t j = i + 1;
            for (; j < solid_ivs.size() && solid_ivs[j].seg == seg && solid_ivs[j].b <= ue; ++j)
                ue = std::max(ue, solid_ivs[j].e);
            i = j;
            const int c0 = col_of(ub);
            const int c1 = col_of(ue - 1);
            for (int c = c0; c <= c1; ++c) {
                const double cb = col_start(c);
                const double part = std::min(double(ue), cb + col_w) - std::max(double(ub), cb);
                if (part > 0.0) union_us[std::size_t(c)] += part;
            }
        }
        for (int c = 0; c < columns; ++c) {
            Column& col = out[std::size_t(c)];
            col.occupancy = std::min(1.0, union_us[std::size_t(c)] / col_w);
            col.reserve = std::min(1.0, col.reserve);
            double best_r = 0.0;
            for (int t = 0; t < kFrameTypeCount; ++t) {
                if (reserve_us[std::size_t(c)][std::size_t(t)] > best_r) {
                    best_r = reserve_us[std::size_t(c)][std::size_t(t)];
                    col.reserve_type = FrameType(t);
                }
            }
            double best = 0.0;
            for (int t = 0; t < kFrameTypeCount; ++t) {
                if (type_us[std::size_t(c)][std::size_t(t)] > best) {
                    best = type_us[std::size_t(c)][std::size_t(t)];
                    col.dominant = FrameType(t);
                }
            }
            if (best == 0.0) {  // 全零占用列:主导帧型按帧数(刻度着色)
                int best_count = 0;
                for (int t = 0; t < kFrameTypeCount; ++t) {
                    if (type_count[std::size_t(c)][std::size_t(t)] >
                        best_count) {
                        best_count =
                            type_count[std::size_t(c)][std::size_t(t)];
                        col.dominant = FrameType(t);
                    }
                }
            }
        }
        return out;
    }

    /// @brief 点击定位:某媒介在 time_us 处命中的帧序号
    /// @details 标记型确认(无线 ACK / 无时序 ACK)仅在无其他命中时返回;其余帧
    ///          (载波确认与其他帧同级)中实心段命中优先于预留尾,再次矩形最短者
    ///          (嵌套重叠时取最具体一帧);无命中返回空。
    std::optional<qint64> hit_test(Medium medium, qint64 time_us) const {
        std::optional<qint64> best;
        qint64 best_dur = 0;
        bool best_ack = true;
        bool best_solid = false;
        for_each_overlapping(time_us, time_us + 1, [&](const Stored& s) {
            if (s.frame.medium != medium) return;
            if (time_us < s.global_start || time_us >= s.global_end) return;
            // 命中与计数同口径:矩形自起点(前导起点)起算;实心段命中优先于预留尾
            const bool solid = time_us < s.solid_end;
            const qint64 dur = s.global_end - s.global_start;
            // 优先级:非标记帧 > 标记型确认;同类中实心 > 预留尾;再取矩形最短
            const bool better =
                !best || (best_ack && !s.frame.is_ack) ||
                (best_ack == s.frame.is_ack &&
                 ((solid && !best_solid) || (solid == best_solid && dur < best_dur)));
            if (better) {
                best = s.frame.frame_index;
                best_dur = dur;
                best_ack = s.frame.is_ack;
                best_solid = solid;
            }
        });
        return best;
    }

    /// @brief 按帧序号查帧(悬浮摘要用;序号索引 O(1),重绘不扫表)
    const Frame* find_frame(qint64 frame_index) const {
        const Stored* s = stored_of(frame_index);
        return s ? &s->frame : nullptr;
    }

    /// @brief 按帧序号查全局区间(选中标记/悬浮高亮用;序号索引 O(1))
    std::optional<FrameSpan> span_of(qint64 frame_index) const {
        const Stored* s = stored_of(frame_index);
        if (!s) return std::nullopt;
        FrameSpan out;
        out.frame_index = frame_index;
        out.global_start = s->global_start;
        out.global_end = s->global_end;
        out.medium = s->frame.medium;
        out.is_ack = s->frame.is_ack;
        return out;
    }

    /// @brief 全局时刻 → 墙钟微秒(该段有墙钟锚点时;否则空,轴显相对时刻)
    std::optional<qint64> epoch_us_at(qint64 global_us) const {
        const SegmentInfo* seg = nullptr;
        for (const SegmentInfo& si : m_segments) {
            if (si.global_base <= global_us) seg = &si;
            else break;
        }
        if (!seg || !seg->has_epoch) return std::nullopt;
        return seg->epoch_at_base_us + (global_us - seg->global_base);
    }

    /// @brief 某帧起始时刻(epoch ms,与表格 Time 列同一数值;无此帧为空)
    std::optional<qint64> frame_start_epoch_ms(qint64 frame_index) const {
        const Stored* s = stored_of(frame_index);
        if (!s || s->frame.epoch_ms <= 0) return std::nullopt;
        return s->frame.epoch_ms;
    }

    /// @brief 绝对时刻(epoch us)换算全局轴位置(取最后一段锚点;无锚点为空)
    std::optional<qint64> global_us_at_epoch(qint64 epoch_us) const {
        for (auto it = m_segments.rbegin(); it != m_segments.rend(); ++it) {
            if (it->has_epoch)
                return it->global_base + (epoch_us - it->epoch_at_base_us);
        }
        return std::nullopt;
    }

    /// @brief 双光标测量:[min,max) 内帧数与分媒介占用率(口径见 Measure)
    Measure measure(qint64 a_us, qint64 b_us) const {
        Measure out;
        const qint64 lo = std::min(a_us, b_us);
        const qint64 hi = std::max(a_us, b_us);
        out.dt_us = hi - lo;
        if (out.dt_us <= 0) return out;
        for_each_overlapping(lo, hi, [&](const Stored& s) {
            if (!s.frame.is_ack && s.global_start >= lo &&
                s.global_start < hi)
                ++out.frame_count;
        });
        out.carrier_occupancy = occupancy(Medium::Carrier, out.dt_us, hi);
        out.wireless_occupancy = occupancy(Medium::Wireless, out.dt_us, hi);
        return out;
    }

    /// @brief 光标吸附:容差内最近的帧占用边(实心段起/止);无则原值
    /// @details 载波确认边可吸;标记型确认(无线 ACK)不吸,预留尾止边不吸
    qint64 snap_time(qint64 t_us, qint64 tolerance_us) const {
        if (tolerance_us <= 0) return t_us;
        qint64 best = t_us;
        qint64 best_dist = tolerance_us + 1;
        // 搜索窗左界多放 1us:止边恰在 t-tolerance 处的帧其区间与
        // [t-tolerance, ...) 不相交,按相交遍历会漏掉该边
        for_each_overlapping(t_us - tolerance_us - 1,
                             t_us + tolerance_us + 1,
                             [&](const Stored& s) {
            if (s.frame.is_ack) return;
            // 吸实心段起/止边(占用边);预留尾不计占用,不吸
            for (qint64 edge : {s.global_start, s.solid_end}) {
                const qint64 d = edge >= t_us ? edge - t_us : t_us - edge;
                if (d < best_dist) { best_dist = d; best = edge; }
            }
        });
        return best;
    }

    /// @brief 像素列回退命中:列区间内无精确命中时按列取帧
    /// @details 优先矩形起点落在列内的帧(最早一帧),其次与列相交的帧
    ///          (矩形最短者,载波确认同级),最后标记型确认(无线 ACK)。远缩放一像素多帧、
    ///          鼠标落在帧间隙时悬浮不落空。
    std::optional<qint64> hit_test_column(Medium medium, qint64 col_begin,
                                          qint64 col_end) const {
        if (col_end <= col_begin) col_end = col_begin + 1;
        std::optional<qint64> started, overlapped, ack;
        qint64 started_at = 0, overlapped_dur = 0;
        for_each_overlapping(col_begin, col_end, [&](const Stored& s) {
            if (s.frame.medium != medium) return;
            if (s.frame.is_ack) {
                if (!ack) ack = s.frame.frame_index;
                return;
            }
            if (s.global_start >= col_begin && s.global_start < col_end) {
                if (!started || s.global_start < started_at) {
                    started = s.frame.frame_index;
                    started_at = s.global_start;
                }
            } else if (s.global_end > col_begin &&
                       s.global_start < col_end) {
                const qint64 dur = s.global_end - s.global_start;
                if (!overlapped || dur < overlapped_dur) {
                    overlapped = s.frame.frame_index;
                    overlapped_dur = dur;
                }
            }
        });
        if (started) return started;
        if (overlapped) return overlapped;
        return ack;
    }

private:
    struct Stored {
        Frame frame;
        int segment = 0;
        qint64 key = 0;           ///< 排序键:落点(FC 起点;单调到达)
        qint64 global_start = 0;  ///< 矩形起点 = key − lead_us
        qint64 global_end = 0;    ///< 矩形止点(含预留尾)
        qint64 solid_end = 0;     ///< 实心段止点(之后为预留尾)
    };

    /// @brief 稀疏索引定位后顺序载窗遍历与 [begin,end) 相交的帧
    template <typename Fn>
    void for_each_overlapping(qint64 begin, qint64 end, Fn&& fn) const {
        if (end <= begin) return;
        const qint64 lo = begin - m_max_duration;
        if (m_count > 0) {
            flush_buf();
            qint64 rec = 0;
            // 稀疏锚点二分:取起始不大于 lo 的最后锚点
            std::size_t a = 0, b = m_sparse.size();
            while (a < b) {
                const std::size_t mid = (a + b) / 2;
                if (m_sparse[mid].first <= lo) a = mid + 1; else b = mid;
            }
            // 矩形起点可早于排序键 lead_us:落点越过 end 再多扫 m_max_lead
            const qint64 stop = end + m_max_lead;
            if (a > 0) rec = m_sparse[a - 1].second;
            std::vector<Record> chunk;
            chunk.resize(std::size_t(kLoadChunk));
            bool done = false;
            while (!done && rec < m_count) {
                const qint64 n = std::min(kLoadChunk, m_count - rec);
                if (!read_records(rec, chunk.data(), n)) break;
                for (qint64 i = 0; i < n; ++i) {
                    const Stored s = from_record(chunk[std::size_t(i)]);
                    if (s.key >= stop) { done = true; break; }
                    if (s.key >= lo && s.global_start < end &&
                        (s.global_end > begin ||
                         (s.global_end == s.global_start &&
                          s.global_start >= begin)))
                        fn(s);
                }
                rec += n;
            }
        }
        for (const Stored& s : m_late) {
            if (s.key >= end + m_max_lead) break;
            if (s.key >= lo && s.global_start < end &&
                        (s.global_end > begin ||
                         (s.global_end == s.global_start &&
                          s.global_start >= begin)))
                        fn(s);
        }
    }

    struct SegmentInfo {
        qint64 global_base = 0;
        qint64 epoch_at_base_us = 0;
        bool has_epoch = false;
    };
    void ensure_segment_info() {
        while (int(m_segments.size()) <= m_segment) {
            SegmentInfo si;
            si.global_base = m_segments.empty() ? 0 : m_segment_base;
            m_segments.push_back(si);
        }
    }

    /// @brief 按帧序号查:序号连续时直达记录号,校验不符则顺序扫
    const Stored* stored_of(qint64 frame_index) const {
        for (const Stored& s : m_late)
            if (s.frame.frame_index == frame_index) {
                m_lookup = s;
                return &m_lookup;
            }
        if (m_count == 0) return nullptr;
        flush_buf();
        const qint64 guess = frame_index - m_first_index;
        Record r;
        if (guess >= 0 && guess < m_count &&
            read_records(guess, &r, 1) && r.frame_index == frame_index) {
            m_lookup = from_record(r);
            return &m_lookup;
        }
        std::vector<Record> chunk;
        chunk.resize(std::size_t(kLoadChunk));
        for (qint64 rec = 0; rec < m_count; rec += kLoadChunk) {
            const qint64 n = std::min(kLoadChunk, m_count - rec);
            if (!read_records(rec, chunk.data(), n)) break;
            for (qint64 i = 0; i < n; ++i)
                if (chunk[std::size_t(i)].frame_index == frame_index) {
                    m_lookup = from_record(chunk[std::size_t(i)]);
                    return &m_lookup;
                }
        }
        return nullptr;
    }

    /// @brief 落盘定长记录(结构体加 sizeof;临时文件进程内自用)
    struct Record {
        qint64 key = 0;
        qint64 global_start = 0;
        qint64 global_end = 0;
        qint64 solid_end = 0;
        qint64 epoch_ms = 0;
        qint64 frame_index = -1;
        quint32 nid = 0;
        quint16 src = 0;
        quint16 dst = 0;
        qint32 segment = 0;
        quint8 medium = 0;
        quint8 frame_type = 0;
        quint8 is_ack = 0;
        quint8 is_error = 0;
        quint32 total_len_bytes = 0;
    };
    static_assert(sizeof(Record) == 72, "timeline record layout");

    static Record to_record(const Stored& s) {
        Record r;
        r.key = s.key;
        r.global_start = s.global_start;
        r.global_end = s.global_end;
        r.solid_end = s.solid_end;
        r.epoch_ms = s.frame.epoch_ms;
        r.frame_index = s.frame.frame_index;
        r.nid = s.frame.nid;
        r.src = s.frame.src;
        r.dst = s.frame.dst;
        r.segment = s.segment;
        r.medium = quint8(s.frame.medium);
        r.frame_type = quint8(s.frame.frame_type);
        r.is_ack = s.frame.is_ack ? 1 : 0;
        r.is_error = s.frame.is_error ? 1 : 0;
        r.total_len_bytes = s.frame.total_len_bytes;
        return r;
    }
    Stored from_record(const Record& r) const {
        Stored s;
        s.segment = r.segment;
        s.key = r.key;
        s.global_start = r.global_start;
        s.global_end = r.global_end;
        s.solid_end = r.solid_end;
        Frame& f = s.frame;
        f.frame_index = r.frame_index;
        const qint64 base = (r.segment >= 0 &&
                             r.segment < int(m_segments.size()))
                                ? m_segments[std::size_t(r.segment)].global_base
                                : 0;
        f.start_us = r.key - base;
        f.lead_us = r.key - r.global_start;
        f.duration_us = r.global_end - r.global_start;
        f.air_us = r.solid_end - r.global_start;
        f.medium = Medium(r.medium);
        f.frame_type = FrameType(r.frame_type);
        f.is_ack = r.is_ack != 0;
        f.is_error = r.is_error != 0;
        f.src = r.src;
        f.dst = r.dst;
        f.nid = r.nid;
        f.epoch_ms = r.epoch_ms;
        f.total_len_bytes = r.total_len_bytes;
        return s;
    }
    void ensure_file() const {
        if (!m_file.isOpen()) {
            m_file.setAutoRemove(true);
            (void)m_file.open();
        }
    }
    void flush_buf() const {
        if (m_write_buf.empty()) return;
        ensure_file();
        m_file.seek(m_file.size());
        m_file.write(reinterpret_cast<const char*>(m_write_buf.data()),
                     qint64(m_write_buf.size() * sizeof(Record)));
        m_file.flush();
        m_write_buf.clear();
    }
    bool read_records(qint64 rec, Record* out, qint64 n) const {
        ensure_file();
        if (!m_file.seek(rec * qint64(sizeof(Record)))) return false;
        const qint64 bytes = n * qint64(sizeof(Record));
        return m_file.read(reinterpret_cast<char*>(out), bytes) == bytes;
    }

    mutable QTemporaryFile m_file;               ///< 定长记录落盘(自动清理)
    mutable std::vector<Record> m_write_buf;     ///< 写缓冲(满块落盘)
    std::vector<std::pair<qint64, qint64>> m_sparse;  ///< 稀疏索引(起始,记录号)
    std::vector<Stored> m_late;                  ///< 乱序迟到帧(真实喂数为空)
    mutable Stored m_lookup;                     ///< stored_of 返回槽
    qint64 m_count = 0;                          ///< 落盘记录数
    qint64 m_last_start = 0;
    qint64 m_first_index = -1;
    std::vector<qint64> m_breaks;
    std::vector<SegmentInfo> m_segments;
    int m_segment = 0;
    qint64 m_segment_base = 0;
    qint64 m_segment_end = 0;
    qint64 m_first_start = 0;
    qint64 m_latest_end = 0;
    qint64 m_max_duration = 0;                   ///< 最大(矩形止点 − 落点)
    qint64 m_max_lead = 0;                       ///< 最大前导让出(矩形起点早于落点)
    /// 去重键:断段 + 网络 + 起始 NTB(跨断段 NTB 可重复)
    using SlotKey = std::tuple<int, quint32, quint32>;
    std::unordered_map<quint32, std::vector<SlotPeriod>> m_slots;  ///< 网络 → 周期(按起点排序,内存)
    std::vector<quint32> m_slot_nids;            ///< 出现过时隙规划的网络
    std::unordered_map<quint32, quint64> m_nid_mac;  ///< 网络 → CCO MAC
    std::map<SlotKey, qint64> m_slot_keys;       ///< 去重键 → 周期起点
    std::size_t m_slot_total = 0;                ///< 驻留周期总数
    std::unordered_map<quint32, qint64> m_max_slot_period;  ///< 网络 → 最长周期(只增不减)
    using SlotIt = std::vector<SlotPeriod>::const_iterator;
    static SlotIt slot_lower(const std::vector<SlotPeriod>& list, qint64 t) {
        return std::lower_bound(list.begin(), list.end(), t,
                                [](const SlotPeriod& e, qint64 v) { return e.global_start < v; });
    }
    /// @brief 回看 mid 之前起点、终点越过 begin 的周期(本网络最长周期为界,至多
    ///        kSlotLookBack 个),按起点升序回调;返回回调个数
    template <typename Fn>
    std::size_t for_each_slot_before(quint32 nid, const std::vector<SlotPeriod>& list,
                                     SlotIt mid, qint64 begin, Fn& fn) const {
        const auto mp = m_max_slot_period.find(nid);
        const qint64 reach = mp == m_max_slot_period.end() ? 0 : mp->second;
        SlotIt first = mid;
        for (std::size_t k = 0; first != list.begin() && k < kSlotLookBack; ++k) {
            if (std::prev(first)->global_start < begin - reach) break;
            --first;
        }
        std::size_t n = 0;
        for (SlotIt it = first; it != mid; ++it)
            if (it->global_end > begin) { fn(*it); ++n; }
        return n;
    }
    /// @brief 超上限:丢全局最旧的 1/8(各网络已排序,小顶堆按网络归并,
    ///        O(丢弃数 × log 网络数)),去重索引同步删
    void trim_slot_periods() {
        std::size_t drop = kMaxSlotPeriods / 8;
        std::unordered_map<quint32, std::size_t> cut;   // 网络 → 前缀删几个
        using Head = std::pair<qint64, quint32>;        // (起点, 网络)
        std::priority_queue<Head, std::vector<Head>, std::greater<Head>> heap;
        for (const auto& kv : m_slots)
            if (!kv.second.empty()) heap.push({kv.second.front().global_start, kv.first});
        while (drop > 0 && m_slot_total > 0 && !heap.empty()) {
            const quint32 nid = heap.top().second;
            heap.pop();
            const std::size_t c = ++cut[nid];
            --drop;
            --m_slot_total;
            const auto& list = m_slots[nid];
            if (c < list.size()) heap.push({list[c].global_start, nid});
        }
        for (const auto& kc : cut) {
            auto& list = m_slots[kc.first];
            for (std::size_t i = 0; i < kc.second; ++i)
                m_slot_keys.erase(SlotKey{list[i].segment, list[i].nid, list[i].period_start_ntb});
            list.erase(list.begin(), list.begin() + std::ptrdiff_t(kc.second));
        }
    }
    bool m_has_frames = false;
};

/// @brief 时基/总窗时长格式化(档位值恒为 1/2/5 步进,读数不跳变;
///        微秒档显 us、毫秒档显 ms、秒档显 s)
inline QString format_timebase_span(qint64 us) {
    if (us < 1000) return QStringLiteral("%1us").arg(us);
    if (us < 1'000'000) {
        const double ms = us / 1000.0;
        return QStringLiteral("%1ms").arg(
            ms, 0, 'f', us % 1000 == 0 ? 0 : 1);
    }
    const double sec = us / 1'000'000.0;
    return QStringLiteral("%1s").arg(sec, 0, 'f',
                                     us % 1'000'000 == 0 ? 0 : 1);
}

/// @brief 时间差格式化(测量读数:us/ms/s 自适应,精度到微秒位——
///        微秒量级显整数 us,毫秒量级三位小数,秒量级六位小数至 10s)
inline QString format_measure_dt(qint64 us) {
    const qint64 a = us < 0 ? -us : us;
    QString v;
    if (a < 1000) v = QStringLiteral("%1us").arg(a);
    else if (a < 1'000'000)
        v = QStringLiteral("%1ms").arg(a / 1000.0, 0, 'f', 3);
    else
        v = QStringLiteral("%1s").arg(
            a / 1'000'000.0, 0, 'f',
            a < 10'000'000 ? 6 : a < 100'000'000 ? 3 : 1);
    return us < 0 ? QStringLiteral("-") + v : v;
}

/// @brief 轴时刻格式化,精度随档位细化/收粗两方向对称:
///        微秒档(每格小于 1ms)到微秒位、毫秒档到毫秒位、秒档到秒位。
///        有段墙钟锚点时显绝对时刻,与表格 Time 列同源(帧起始落点经
///        段锚点换算即该帧 Time 值,亚毫秒位由段内相对偏移给出);
///        落点仍按帧间实际间隔相对增长,回放速率不参与。
///        无锚点退相对时刻,单位与小数位同样随档位走
inline QString format_axis_time(const Model& model, qint64 t_us,
                                qint64 div_us) {
    if (const auto epoch = model.epoch_us_at(t_us)) {
        const QDateTime dt =
            QDateTime::fromMSecsSinceEpoch(*epoch / 1000);
        if (div_us < 1'000) {
            // 微秒位:毫秒后补三位微秒(段内偏移的亚毫秒部分)
            const qint64 us_part = ((*epoch % 1000) + 1000) % 1000;
            return dt.toString(QStringLiteral("HH:mm:ss.zzz")) +
                   QStringLiteral("%1").arg(us_part, 3, 10,
                                            QLatin1Char('0'));
        }
        if (div_us < 1'000'000)
            return dt.toString(QStringLiteral("HH:mm:ss.zzz"));
        return dt.toString(QStringLiteral("HH:mm:ss"));
    }
    if (div_us < 1'000) {
        // 相对微秒档:量级决定单位,小数位恒到微秒
        if (t_us < 1'000) return QStringLiteral("%1us").arg(t_us);
        if (t_us < 1'000'000)
            return QStringLiteral("%1ms").arg(t_us / 1000.0, 0, 'f', 3);
        return QStringLiteral("%1s").arg(t_us / 1'000'000.0, 0, 'f', 6);
    }
    if (div_us < 1'000'000)
        return QStringLiteral("%1ms").arg(t_us / 1000.0, 0, 'f',
                                          div_us < 100'000 ? 1 : 0);
    return QStringLiteral("%1s").arg(t_us / 1'000'000.0, 0, 'f',
                                     div_us < 10'000'000 ? 1 : 0);
}

/// @brief 轴标签密度:每 label_every 格标一个,使相邻标签像素距不小于
///        标签宽加间隙(微秒档绝对标签变长,自动隔格标注不重叠);
///        取 1/2/5/10 中满足的最小者
inline int axis_label_every(double px_per_div, int label_px) {
    for (int every : {1, 2, 5, 10}) {
        if (px_per_div * every >= label_px + 8) return every;
    }
    return 10;
}

/// @brief 自适应时间刻度步长(微秒):1/2/5×10^n,使刻度数约 target 个
inline qint64 tick_step_us(qint64 span_us, int target_ticks = 8) {
    if (span_us <= 0 || target_ticks <= 0) return 1;
    const double raw = double(span_us) / target_ticks;
    const double mag = std::pow(10.0, std::floor(std::log10(raw)));
    for (double m : {1.0, 2.0, 5.0, 10.0}) {
        if (mag * m >= raw) return std::max<qint64>(1, qint64(mag * m));
    }
    return std::max<qint64>(1, qint64(mag * 10.0));
}

}  // namespace channel_timeline

/// @brief 信道示波器控件(独立控件,由 MainWindow 放入顶部容器)
/// @details 双泳道载波/无线;载波帧按物理层时序画:矩形起点让出前导,实心段
///          为物理占空(前导 + FC + 载荷),其后为浅色预留尾(SOF 帧长剩余);
///          无线帧实心宽为帧长换算的信道占用耗时;
///          纵向高为该帧总帧长字节数比例(满刻度 2096 字节,即最大
///          PB 520 乘 4 加 16 字节帧控制头),聚合列高按列内最大帧长,
///          无帧长刻度帧高按其总长,两绘制层同口径;颜色分帧型,错误红边,
///          重叠加深,载波确认按实心计占用,无线确认只作小标记不重复计数。
///          横轴固定 10 大格,时基按
///          1/2/5 档位步进,最细 10us/格、常规最粗 5000s/格(全程
///          历史更长时粗化上限动态放宽至首帧入窗);大格内 5 小格
///          细分。头部显示时基、总窗与最近 1s/10s 分媒介占用率。
///          交互:标题时基处滚轮缩放窗口,不改变实时追踪/停留状态
///          (追踪时右缘仍贴最新帧,停留时以窗中心缩放);波形绘制
///          区域滚轮以鼠标位置为中心逐档缩放并停留(触控板像素滚动
///          累积成档,不跳档),拖动平移(右界钳在最新帧后一格内),
///          Shift+拖动框选放大(落到不小于框宽的最近档),双击复位
///          默认时基并回到实时,方向键平移、加减号缩放。测量模式下
///          双光标 A/B 可拖动,靠近帧实心段起止边吸附,头部读数给
///          A/B 时刻、时间差、区间帧数与分媒介占用率;Esc 或右键
///          清除光标。悬浮十字线加时刻读数,悬浮帧描边高亮,远缩放
///          按像素列回退命中;悬浮停留 150ms 发 frame_hovered 供
///          MainWindow 出字段树浮窗。点击在释放且位移小时才发
///          frame_clicked,拖动平移不误跳。列表选中帧经
///          set_selected_frame 同步标记。时间轴有墙钟锚点时显绝对
///          时刻,否则显相对时刻。绘制优先 ImPlot(OpenGL),不可用时
///          回退 QPainter,两层行为一致;刷新节流。
class ChannelTimeline : public QWidget {
    Q_OBJECT
public:
    explicit ChannelTimeline(QWidget* parent = nullptr);
    ~ChannelTimeline() override;

    /// @brief 追加一帧(实时跟随时视图随之右移;刷新节流合并)
    void append_frame(const channel_timeline::Frame& frame);
    /// @brief CCO 时隙规划:start_us 为周期起点段内时间(与 Frame.start_us 同口径)
    void append_slot_period(quint32 nid, qint64 start_us,
                            const BeaconSlotPlan& plan, quint64 cco_mac = 0);
    /// @brief 悬浮时隙标注的提示文本(网络/CCO MAC/区段/划分参数;不在标注带内为空)
    QString slot_tooltip_at(qint64 time_us, int row) const;
    /// @brief 选中显示时隙分割线的网络(多选;空=不画)
    void set_slot_networks(const std::vector<quint32>& nids);
    const std::vector<quint32>& slot_networks_shown() const { return m_slot_shown; }
    /// @brief 网络时隙线颜色(按首次出现顺序取色板)
    QColor slot_network_color(quint32 nid) const;
    /// @brief 清空全部帧与断段,回到实时(时基与测量开关保留,光标清除)
    void clear();
    /// @brief 断段:其后帧 start_us 按新段起点计
    void segment_break();

    /// @brief 是否实时跟随
    bool live_follow() const { return m_live; }
    /// @brief 回到实时跟随(等同点击回到实时按钮)
    void go_live();
    /// @brief 当前视图窗口 [begin,end)(微秒,全局轴)
    qint64 view_begin_us() const { return m_view_begin; }
    qint64 view_end_us() const { return m_view_begin + m_view_span; }
    qint64 view_span_us() const { return m_view_span; }
    /// @brief 设置视图窗口并暂停跟随(总窗向上落到最近时基档)
    void set_view(qint64 begin_us, qint64 span_us);
    /// @brief 当前时基(微秒/格,恒在档位表内,最细 10us)
    qint64 timebase_div_us() const {
        return channel_timeline::timebase_steps_us()
            [std::size_t(m_div_index)];
    }
    /// @brief 设置时基(向上落档并钳到档位表;center_us 为缩放中心,-1 取窗中心)
    void set_timebase_div_us(qint64 div_us, qint64 center_us = -1);
    /// @brief 逐档缩放:steps>0 放大逐档细化至 10us/格钳住,<0 缩小
    ///        逐档粗化,上限常规 5000s/格、全程更长时动态放宽至首帧入窗
    void step_timebase(int steps, qint64 center_us = -1);
    /// @brief 适配全部:时基落到能装下全部历史的最近档并定位到首帧
    void fit_all();
    /// @brief 测量模式开关(开时无光标则在窗内三分之一/三分之二处置 A/B)
    void set_measure_mode(bool on);
    bool measure_mode() const { return m_measure_mode; }
    /// @brief 置双光标时刻(全局轴微秒;同时打开测量模式)
    void set_cursors(qint64 a_us, qint64 b_us);
    /// @brief 清除双光标(测量模式开关不变)
    void clear_cursors();
    bool has_cursors() const { return m_cursor_a.has_value(); }
    qint64 cursor_a_us() const { return m_cursor_a.value_or(-1); }
    qint64 cursor_b_us() const { return m_cursor_b.value_or(-1); }
    /// @brief 列表选中帧同步标记(-1 清除)
    void set_selected_frame(qint64 frame_index);
    qint64 selected_frame() const { return m_selected_frame; }
    const channel_timeline::Model& model() const { return m_model; }
    /// @brief 工作线程聚合缓存是否已就绪且与当前视图总窗/列数一致(探针用)
    bool aggregate_ready() const {
        return m_agg_cache_valid && m_agg_span == m_view_span &&
               m_agg_columns == m_agg_desired_columns &&
               m_agg_model_size == m_model.size();
    }
    qint64 aggregate_begin_us() const { return m_agg_begin; }
    /// @brief 可见窗 [begin,end) 内时隙标记数(探针用;与两绘制层同一收集函数)
    std::size_t slot_mark_count(qint64 begin, qint64 end, double px_per_us) const;
    /// @brief 可见窗内画出周期起点线的网络数(探针用:每个已选网络都应在场)
    std::size_t slot_start_network_count(qint64 begin, qint64 end, double px_per_us) const;
    /// @brief 悬停区段缓存条目数(探针用)
    std::size_t slot_seg_cache_size() const { return m_slot_seg_cache.size(); }
    /// @brief 悬停区段缓存空闲过期时间(毫秒;探针缩短用,默认 kSlotSegCacheIdleMs)
    void set_slot_seg_cache_idle_ms(int ms);
    quint64 aggregate_completed() const { return m_agg_completed; }
    /// @brief 实际绘制层:"implot" 或 "qpainter"(GL 初始化失败自动回退)
    QString renderer_name() const;
    /// @brief 强制 QPainter 绘制(探针/无 GL 环境用;须在显示前调用)
    void set_force_painter(bool force);
    void apply_force_painter(bool force);  // 排队切换的实际执行

    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;

signals:
    /// @brief 悬浮停留 150ms 后发出,MainWindow 据此出字段树浮窗
    void frame_hovered(qint64 frame_index);
    /// @brief 点击(释放且位移小)命中帧时发出
    void frame_clicked(qint64 frame_index);
    /// @brief 时基档位变化(MainWindow 存配置,重启恢复)
    void timebase_changed(qint64 div_us);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    void schedule_refresh();
    void refresh_header();
    void build_header_label();
    // 计算移工作线程:聚合/占用率/测量在副本模型上算,主线程只画缓存;
    // 请求合并(在飞期间只记脏),过期结果按代次/总窗/列数丢弃防乱序
    void flush_worker_frames();
    void ensure_aggregate(int columns);
    void request_aggregate();
    void on_aggregate_result(channel_timeline::AggregateResult result);
    void request_header_stats();
    void on_header_stats(channel_timeline::HeaderStats stats);
    const std::vector<channel_timeline::Column>& cached_columns(
        channel_timeline::Medium medium) const {
        return medium == channel_timeline::Medium::Carrier
                   ? m_agg_carrier : m_agg_wireless;
    }
    double aggregate_offset_px(qint64 begin, qint64 span,
                               double width_px) const {
        if (!m_agg_cache_valid || span <= 0) return 0.0;
        // 首列绝对起点相对视图起点的偏移(≤0,不足一列;实时滚动按小数像素平移)
        const double start = m_agg_grid.valid() ? m_agg_grid.start_of(m_agg_grid.first)
                                                : double(m_agg_begin);
        return (start - double(begin)) / double(span) * width_px;
    }
    /// @brief 头部起始时刻标注(首段墙钟;无锚点为空串,轴恒相对)
    QString start_annotation() const;
    void set_live(bool live);
    /// @brief 画布鼠标光标:常态手指;拖测量线/悬停测量线横向调整、
    ///        框选十字、拖动平移抓手,特殊状态优先于手指
    void update_canvas_cursor(int x = -1);
    // explicit_set:配置恢复/显式设档可越过动态粗化上限(钳到档位表);
    // 滚轮/键盘逐档缩小只到动态上限,放大方向不受影响
    void apply_div_index(int index, qint64 center_us,
                         bool explicit_set = false);
    /// @brief 当前缩小粗化上限档位序号(按全程历史动态放宽)
    int max_div_index() const;
    /// @brief 滚轮缩放步数(触控板像素累积成档,余数留存;0=未满一档)
    /// @param accum 该输入区自己的累加器(单位:档),标题与画布各一
    int wheel_zoom_steps(QWheelEvent* event, double& accum);
    void clamp_view();
    void pan_by(qint64 delta_us);
    QWidget* canvas() const { return m_canvas; }
    // 画布坐标 → 时间/泳道(画布内坐标;泳道区由绘制层布局常量决定)
    qint64 x_to_time(int x, int canvas_width) const;
    int time_to_x(qint64 t, int canvas_width) const;
    std::optional<channel_timeline::Medium> y_to_medium(
        int y, int canvas_height) const;
    qint64 plot_width_px() const;

    channel_timeline::Model m_model;
    QWidget* m_canvas = nullptr;
    QLabel* m_occupancy_label = nullptr;
    QLabel* m_measure_label = nullptr;
    QPushButton* m_measure_button = nullptr;
    QPushButton* m_fit_button = nullptr;
    QToolButton* m_slot_button = nullptr;       ///< 时隙分割线网络多选
    QMenu* m_slot_menu = nullptr;
    std::vector<quint32> m_slot_shown;          ///< 选中显示的网络
    std::size_t m_slot_menu_count = 0;          ///< 菜单已列网络数
    bool m_slot_auto_pending = true;            ///< 本轮(启动/清空后)首个网络待默认勾选
    bool m_slot_menu_dirty = false;             ///< 网络列表变了,菜单弹出前重建
    bool m_slot_tip_shown = false;              ///< 时隙提示正在显示
    void rebuild_slot_menu();
    void sync_slot_menu_checks();
    QPushButton* m_live_button = nullptr;
    QTimer* m_refresh_timer = nullptr;
    QTimer* m_scroll_timer = nullptr;  // 持续滚动推进(约 30fps)
    QElapsedTimer m_scroll_clock;
    QTimer* m_hover_timer = nullptr;
    QTimer* m_gl_watchdog = nullptr;  // GL 上下文创建失败兜底回退
    qint64 m_view_begin = 0;
    int m_div_index = channel_timeline::timebase_index_for_div(
        channel_timeline::kDefaultTimebaseUs);
    qint64 m_view_span = channel_timeline::kDefaultTimebaseUs *
                         channel_timeline::kDivisions;
    bool m_live = true;
    bool m_force_painter = false;
    // 拖动平移/框选/光标拖动状态
    bool m_dragging = false;
    bool m_box_selecting = false;
    int m_drag_last_x = 0;
    int m_press_x = 0;
    int m_press_y = 0;
    int m_box_x0 = 0;
    int m_box_x1 = 0;
    enum class DragCursor { None, A, B };
    DragCursor m_drag_cursor = DragCursor::None;
    // 悬浮十字线与高亮
    qint64 m_hover_frame = -1;
    int m_hover_x = -1;
    int m_slot_row_px = 12;   ///< 时隙标注行高(像素;当前绘制层画标注时写入,悬停判行用同一值)
    /// @brief 悬停区段缓存:鼠标在同一周期内移动不再每次完整展开区段。键 = 去重键
    ///        (网络/断段/周期起始 NTB)+ 规划详细度 + 完整标志(同周期换成更详规划即失效);
    ///        最多 kSlotSegCacheMax 条(LRU),空闲 kSlotSegCacheIdleMs 无悬停即整体释放
    struct SlotSegCacheEntry {
        quint32 nid = 0;
        int segment = 0;
        quint32 period_start_ntb = 0;
        int detail = 0;
        bool complete = false;
        std::vector<slot_plan::SlotSegment> segs;
    };
    static constexpr std::size_t kSlotSegCacheMax = 8;
    static constexpr int kSlotSegCacheIdleMs = 3000;
    mutable std::vector<SlotSegCacheEntry> m_slot_seg_cache;  ///< 前端最新(LRU)
    QTimer* m_slot_seg_cache_timer = nullptr;                 ///< 单次:空闲到期释放缓存
    const std::vector<slot_plan::SlotSegment>& cached_slot_segments(
        const channel_timeline::SlotPeriod& sp) const;
    void release_slot_seg_cache();   ///< 清空缓存并归还容量(空闲到期/clear())
    qint64 m_hover_time = 0;
    qint64 m_selected_frame = -1;
    // 测量双光标
    bool m_measure_mode = false;
    std::optional<qint64> m_cursor_a;
    std::optional<qint64> m_cursor_b;
    // 触控板像素滚动累积(缩放成档/平移成比例,不跳档)
    double m_zoom_accum = 0.0;
    // 标题时基处滚轮缩放累加(单位:档),与画布分开不互相串余数
    double m_header_zoom_accum = 0.0;
    // 拖动平移分数微秒累积:10us/格时一像素约 0.1us,逐事件截断会
    // 永不平移,累积满 1us 才落整微秒
    double m_pan_accum_us = 0.0;
    // 工作线程(副本模型)与聚合缓存
    QThread* m_worker_thread = nullptr;
    QObject* m_worker = nullptr;
    quint64 m_generation = 1;
    std::vector<channel_timeline::Frame> m_pending_worker;
    std::vector<channel_timeline::Column> m_agg_carrier;
    std::vector<channel_timeline::Column> m_agg_wireless;
    bool m_agg_cache_valid = false;
    qint64 m_agg_begin = 0;
    channel_timeline::ColumnGrid m_agg_grid;   ///< 缓存列的绝对网格
    qint64 m_agg_span = 0;
    int m_agg_columns = 0;
    int m_agg_desired_columns = 0;
    std::size_t m_agg_model_size = 0;
    bool m_agg_in_flight = false;
    bool m_agg_dirty = false;
    quint64 m_agg_seq = 0;
    quint64 m_agg_completed = 0;
    channel_timeline::HeaderStats m_header_stats;
    bool m_stats_in_flight = false;
    bool m_stats_dirty = false;
    quint64 m_stats_seq = 0;
    QRectF m_gl_plot;            // ImPlot 实际绘图区(px,GL 画布回填)
    bool m_gl_plot_valid = false;

    friend class ChannelTimelinePainterCanvas;
    friend class ChannelTimelineGlCanvas;
};

#endif  // BPLC_CHANNELTIMELINE_H
