/// @file topo_anim.h
/// @brief 拓扑图帧动画的纯逻辑:ACK 失败归一、采样合并、星形布局、弧线轨迹
/// @details 只依赖 QtCore/QtGui 几何类型,不碰 QWidget/解析器/盘块,供
///          unit_test 探针直接断言。帧事件由 topo_input 转换处归一后经
///          TopoWindow::notify_frame_event 旁路送入,不进拓扑状态机。
#ifndef BPLC_TOPO_ANIM_H
#define BPLC_TOPO_ANIM_H

#include <QHash>
#include <QPointF>
#include <QRectF>
#include <QString>
#include <QVector>
#include <QtGlobal>
#include <algorithm>
#include <cmath>

/// @brief 拓扑图布局风格(界面可选,写入配置)
enum class TopoLayoutStyle {
    Hierarchy,  ///< 层次布局:CCO 顶层,STA 按层级向下展开
    Star,       ///< 星形布局:CCO 居中,STA 按层级成环环绕
};

/// @brief 帧动画类别(信标等不产生动画,归一处直接不生成事件)
enum class TopoFrameAnimKind {
    Data,       ///< 单播数据帧:蜜蜂源→目的
    Ack,        ///< 选择确认(含南网 SACK):蜜蜂接收方→原发送方(反向飞回)
    Broadcast,  ///< 广播帧:发送方喇叭 + 声波脉冲,不飞蜜蜂
};

/// @brief ACK 接收结果归一(只认 ACK 自身证据,无证据不打叉)
enum class TopoAckOutcome {
    Unknown,   ///< 无可用证据(如南网 SACK 无逐块状态、保留取值):不打叉
    AllOk,     ///< ACK 证据表明全部 PB 接收成功
    PbFailed,  ///< ACK 证据表明至少一块 PB 没收对:接收节点打红叉
};

/// @brief 一帧归一后的动画事件(旁路接口参数,枚举不用裸数字)
struct TopoFrameAnimEvent {
    TopoFrameAnimKind kind = TopoFrameAnimKind::Data;
    quint32 nid = 0;                 ///< 所属网络(与当前显示 NID 不符时不播)
    quint16 src_tei = 0;             ///< 发送方(Data/Broadcast 为源;Ack 为确认方即接收节点)
    quint16 dst_tei = 0;             ///< 接收方(Broadcast 无单一目的,填广播 TEI)
    TopoAckOutcome ack_outcome = TopoAckOutcome::Unknown;  ///< 仅 Ack 有效
    quint8 failed_pb_mask = 0;       ///< 没收对的 PB 位图(bit i = 第 i 块;0=不知哪几块)
    int pb_index_base = 1;           ///< PB 编号起点:国网 PB1 起,南网 PB0 起
    bool is_relay = false;           ///< 本跳发送方为中继(转发)者:蜜蜂自中继
                                     ///< 节点出发,带 R 徽标/紫色拖尾/节点光环,
                                     ///< 与直发帧区分(判据同 Dir 列 R)
    quint16 orig_src_tei = 0;        ///< 原始发起 TEI(中继帧;0=不知/直发)
    bool is_nw = false;              ///< 南网帧(南网 ACK 配对只认南网数据帧)
    bool is_rf = false;              ///< 媒介:无线 true / 载波 false(同链路判据)
    quint16 channel = 0;             ///< 无线信道索引 / 载波频段号(同链路判据)
    bool ack_sender_unknown = false; ///< 南网选择确认帧内无发送方 TEI:
                                     ///< src_tei=0 待配对,dst_tei 为原数据发送方,
                                     ///< 由 NwAckPairer 按同链路数据帧后帧长预留窗内 内的数据帧
                                     ///< 推断发送方(=该数据帧的目的方)
    qint64 frame_duration_us = 0;    ///< 帧长占用时长(配对窗=帧长预留窗内)
    bool frame_time_valid = false;   ///< 帧时刻可用(配对计时;无时刻不配对)
    bool frame_time_is_ntb = false;  ///< 帧时刻为 NTB tick(25MHz)而非 epoch
    quint32 frame_ntb = 0;           ///< NTB tick 原值(frame_time_is_ntb 时)
    qint64 frame_epoch_us = 0;       ///< epoch 微秒(非 NTB 时;ms 精度)
    bool playback_played = false;    ///< 去程蜜蜂已实际播放(视图侧回填;
                                     ///< 未播放不登记配对,确认不单独飞)
    qint64 playback_arrival_ms = 0;  ///< 去程蜜蜂到达墙钟时刻(回程起飞下限)
    quint64 playback_id = 0;         ///< 去程动画条目号(回程依赖它,被挤掉则取消)
};

/// @brief ACK 字段所属协议族(各族 RxRes/RxStatus/RxPBNum 语义不同,归一判据)
enum class TopoAckFamily {
    Gw2022,  ///< 国网 2022:载波有 RxRes+RxStatus+RxPBNum(块数原值);无线只有 RxRes
    Gw2026,  ///< 国网 2026:无 RxRes(恒 0),RxPBNum 为块数-1,RxStatus 为通过位图
    Nw,      ///< 南网:RxRes+RxStatus,RxPBNum 不可靠不作块数判据
};

/// @brief ACK 原始字段(解析器已填的 MpduInfo 子集,归一输入)
struct TopoAckFields {
    TopoAckFamily family = TopoAckFamily::Gw2022;
    bool is_rf = false;
    quint8 rx_res = 0;     ///< 接收结果:0=全成功 1=有块失败,其余保留
    quint8 rx_status = 0;  ///< PB 通过位图(bit i 置位=该块 CRC 通过)
    quint8 rx_pb_num = 0;  ///< 接收 PB 数原始值(语义随协议族,见 TopoAckFamily)
};

namespace topo_anim {

/// @brief 由通过位图推没收对的块:块数已知时数块内零位;块数未知时只认
///        最高置位以下的零位(其上零位可能只是块数不足,不作证据)
inline quint8 failed_mask_from_status(quint8 status, int pb_count) {
    quint8 mask = 0;
    if (pb_count > 0) {
        const int n = qMin(pb_count, 4);
        for (int i = 0; i < n; ++i)
            if (!(status & (1u << i))) mask |= quint8(1u << i);
        return mask;
    }
    int highest = -1;
    for (int i = 0; i < 4; ++i)
        if (status & (1u << i)) highest = i;
    for (int i = 0; i < highest; ++i)
        if (!(status & (1u << i))) mask |= quint8(1u << i);
    return mask;
}

/// @brief ACK 失败归一:只认 ACK 证据(RxRes / RxStatus 位图)打叉
/// @param failed_mask 输出没收对的 PB 位图(不知哪几块时为 0)
/// @param pb_index_base 输出 PB 编号起点(国网 1,南网 0)
inline TopoAckOutcome derive_ack_outcome(const TopoAckFields& f,
                                         quint8& failed_mask, int& pb_index_base) {
    failed_mask = 0;
    pb_index_base = (f.family == TopoAckFamily::Nw) ? 0 : 1;
    // 无线选择确认无 RxStatus 域:国网 2022 无线与南网无线
    // (SPLC 第4部分 表46:字节1低半字节接收结果,高半字节为短网络
    // 标识高位+保留,无接收状态/接收块数)位图不可用,只认 RxRes,
    // 保留位非零不得误判没收对
    const bool status_usable = !(f.is_rf
        && (f.family == TopoAckFamily::Gw2022
            || f.family == TopoAckFamily::Nw));
    int pb_count = 0;  // 0=块数未知
    if (f.family == TopoAckFamily::Gw2026)
        pb_count = int(f.rx_pb_num) + 1;              // 2bit:0-3 = 1-4 块
    else if (f.family == TopoAckFamily::Gw2022 && !f.is_rf
             && f.rx_pb_num >= 1 && f.rx_pb_num <= 4)
        pb_count = int(f.rx_pb_num);                  // 3bit 块数原值
    if (status_usable)
        failed_mask = failed_mask_from_status(f.rx_status, pb_count);
    if (f.family == TopoAckFamily::Gw2026) {
        // 无 RxRes:位图即全部证据,块内有零位即没收对
        return failed_mask ? TopoAckOutcome::PbFailed : TopoAckOutcome::AllOk;
    }
    enum class AckRxRes : quint8 { AllOk = 0, PbFailed = 1 };
    const auto rx_res = static_cast<AckRxRes>(f.rx_res);
    if (rx_res == AckRxRes::PbFailed || failed_mask)
        return TopoAckOutcome::PbFailed;
    if (rx_res == AckRxRes::AllOk)
        return TopoAckOutcome::AllOk;
    return TopoAckOutcome::Unknown;  // RxRes 保留取值且位图无失败证据
}

/// @brief 星形布局坐标:径向树,子节点围绕父节点排布
/// @param parents 各节点父节点下标(-1=根;与返回坐标同序)
/// @details 根居中并独占整圆;每个父节点把自己的扇区按子树叶子数
///          分给各子节点,子节点落在父扇区内、比父节点外一环,
///          因此同一父节点的子节点成簇环绕在父节点外侧,不同分支
///          互不串扰。环半径按同环最小角距外扩,保证相邻节点
///          中心距不小于 node_pitch;环间径向步距不小于 ring_step 的 0.65 倍。
/// @return 各节点中心坐标(世界坐标);画布尺寸由调用方按坐标外包算
inline QVector<QPointF> star_tree_positions(const QVector<int>& parents,
                                            qreal ring_step, qreal node_pitch) {
    const int n = parents.size();
    QVector<QPointF> out(n, QPointF(0, 0));
    if (n == 0) return out;
    QVector<QVector<int>> children(n);
    QVector<int> roots;
    for (int i = 0; i < n; ++i) {
        const int par = parents[i];
        if (par >= 0 && par < n && par != i) children[par].append(i);
        else roots.append(i);
    }
    if (roots.isEmpty()) roots.append(0);  // 纯环路兜底:任取一点为根
    // 子树叶子权重(后序):叶子=1,内部节点=子权重和
    QVector<int> weight(n, 1), depth(n, -1);
    QVector<int> order;
    QVector<int> stack = roots;
    for (int r : roots) depth[r] = 0;
    while (!stack.isEmpty()) {
        const int v = stack.takeLast();
        order.append(v);
        for (int c : children[v]) {
            if (depth[c] >= 0) continue;  // 环路/重复边只走一次
            depth[c] = depth[v] + 1;
            stack.append(c);
        }
    }
    for (int i = order.size() - 1; i >= 0; --i) {
        const int v = order[i];
        int sum = 0;
        for (int c : children[v])
            if (depth[c] == depth[v] + 1) sum += weight[c];
        if (sum > 0) weight[v] = sum;
    }
    // 扇区分配:根分整圆,子节点在父扇区内按权重切分,取扇区中角
    constexpr qreal kPi = 3.14159265358979323846;
    QVector<qreal> angle(n, 0.0);
    struct Wedge { int v; qreal begin; qreal span; };
    QVector<Wedge> wedges;
    int root_weight = 0;
    for (int r : roots) root_weight += weight[r];
    qreal cursor = -kPi / 2.0;
    for (int r : roots) {
        const qreal span = 2.0 * kPi * weight[r] / qMax(1, root_weight);
        wedges.append({r, cursor, span});
        cursor += span;
    }
    int max_depth = 0;
    while (!wedges.isEmpty()) {
        const Wedge w = wedges.takeLast();
        angle[w.v] = w.begin + w.span / 2.0;
        max_depth = qMax(max_depth, depth[w.v]);
        qreal child_cursor = w.begin;
        for (int c : children[w.v]) {
            if (depth[c] != depth[w.v] + 1) continue;
            const qreal span = w.span * weight[c] / qMax(1, weight[w.v]);
            wedges.append({c, child_cursor, span});
            child_cursor += span;
        }
    }
    // 环半径:同环最小角距决定外扩,逐环单调且步距不小于 ring_step
    QVector<qreal> radius(max_depth + 1, 0.0);
    for (int d = 1; d <= max_depth; ++d) {
        QVector<qreal> angs;
        for (int i = 0; i < n; ++i)
            if (depth[i] == d) angs.append(angle[i]);
        std::sort(angs.begin(), angs.end());
        qreal need = d * ring_step;
        if (angs.size() > 1) {
            qreal min_gap = 2.0 * kPi;
            for (int i = 0; i < angs.size(); ++i) {
                const qreal next = (i + 1 < angs.size())
                    ? angs[i + 1] : angs[0] + 2.0 * kPi;
                min_gap = qMin(min_gap, next - angs[i]);
            }
            // 不按最小角距外扩:扇区切分下相邻分支角距可任意小,
            // 按它算半径会把画布撑到数倍、fit 后节点缩成一团(缩放漂移)。
            // 只按同环节点数估周长,局部相交交给矩形碰撞分离推开。
            (void)min_gap;
            // 留 15% 余量:调用方纵向压扁(椭圆化)后纵向间距缩水,
            // 只按弧距算半径会使上下邻居纵向间距跌破分离要求
            need = qMax(need, node_pitch * angs.size() / (2.0 * kPi) * 1.15);
        }
        radius[d] = qMax(need, radius[d - 1] + ring_step * 0.65);
    }
    for (int i = 0; i < n; ++i) {
        if (depth[i] <= 0) { out[i] = QPointF(0, 0); continue; }
        out[i] = QPointF(radius[depth[i]] * std::cos(angle[i]),
                         radius[depth[i]] * std::sin(angle[i]));
    }
    return out;
}

/// @brief 节点矩形去重叠:迭代把相交的节点框沿最小穿透轴推开
/// @param centers 各节点中心坐标(原地修改)
/// @param min_dx 中心横向最小距(节点框宽 + 间隙)
/// @param min_dy 中心纵向最小距(节点框高 + 间隙)
/// @param fixed_index 不动的节点下标(如星形根节点);-1=全部可动
/// @details 星形径向树的环半径只保证同环弧距,跨环/父子/压扁后仍可能
///          矩形相交,故布局后必须过这一遍才保证节点框不重叠。网格
///          分桶只查相邻格,单遍 O(n·邻居);确定性顺序(下标升序),
///          同输入同输出。重合点按下标奇偶定方向推开。
/// @return true=已完全分离(任意两框不相交);false=迭代上限内未收敛
inline bool separate_node_overlaps(QVector<QPointF>& centers,
                                   qreal min_dx, qreal min_dy,
                                   int fixed_index = -1) {
    const int n = centers.size();
    if (n < 2 || min_dx <= 0.0 || min_dy <= 0.0) return true;
    constexpr qreal kEps = 1e-6;
    constexpr int kMaxPasses = 400;
    // 扩张中心:固定节点或全体质心;纯推挤在密环上收敛极慢
    // (百子节点环推满 400 遍仍剩数十对重叠),周期性整体扩张
    // 保形放大间距,保证有界遍数内收敛
    QPointF expand_center(0, 0);
    if (fixed_index >= 0 && fixed_index < n) {
        expand_center = centers[fixed_index];
    } else {
        for (const QPointF& c : centers) expand_center += c;
        expand_center /= n;
    }
    for (int pass = 0; pass < kMaxPasses; ++pass) {
        if (pass > 0 && pass % 40 == 0) {
            for (int i = 0; i < n; ++i) {
                if (i == fixed_index) continue;
                centers[i] = expand_center
                    + (centers[i] - expand_center) * 1.06;
            }
        }
        // 网格分桶:格宽 = 最小距,相交对必在同格或相邻格
        QHash<qint64, QVector<int>> grid;
        auto cell_key = [](qint64 cx, qint64 cy) {
            return (cx << 32) ^ (cy & 0xffffffffLL);
        };
        for (int i = 0; i < n; ++i) {
            const qint64 cx = qint64(std::floor(centers[i].x() / min_dx));
            const qint64 cy = qint64(std::floor(centers[i].y() / min_dy));
            grid[cell_key(cx, cy)].append(i);
        }
        bool any_overlap = false;
        for (int i = 0; i < n; ++i) {
            const qint64 cx = qint64(std::floor(centers[i].x() / min_dx));
            const qint64 cy = qint64(std::floor(centers[i].y() / min_dy));
            QVector<int> neigh;
            for (qint64 gx = cx - 1; gx <= cx + 1; ++gx)
                for (qint64 gy = cy - 1; gy <= cy + 1; ++gy)
                    for (int j : grid.value(cell_key(gx, gy)))
                        if (j > i) neigh.append(j);
            std::sort(neigh.begin(), neigh.end());
            for (int j : neigh) {
                const qreal dx = centers[j].x() - centers[i].x();
                const qreal dy = centers[j].y() - centers[i].y();
                const qreal pen_x = min_dx - std::abs(dx);
                const qreal pen_y = min_dy - std::abs(dy);
                if (pen_x <= kEps || pen_y <= kEps) continue;
                any_overlap = true;
                // 沿穿透较小的轴推开,恰好分离(+eps 防浮点回粘)
                const bool along_x = pen_x < pen_y;
                const qreal pen = (along_x ? pen_x : pen_y) + kEps;
                qreal sign;
                if (along_x)
                    sign = (dx != 0.0) ? (dx > 0.0 ? 1.0 : -1.0)
                                       : ((j % 2) ? 1.0 : -1.0);
                else
                    sign = (dy != 0.0) ? (dy > 0.0 ? 1.0 : -1.0)
                                       : ((j % 2) ? 1.0 : -1.0);
                const QPointF push = along_x ? QPointF(sign * pen, 0.0)
                                             : QPointF(0.0, sign * pen);
                if (i == fixed_index) {
                    centers[j] += push;
                } else if (j == fixed_index) {
                    centers[i] -= push;
                } else {
                    centers[i] -= push / 2.0;
                    centers[j] += push / 2.0;
                }
            }
        }
        if (!any_overlap) return true;
    }
    // 兜底网格排布(保证零重叠):迭代预算耗尽仍相交的节点移出,
    // 逐个放回距原位置最近的空闲格点(格距=分离距,格点彼此
    // 不相交;已放置有限、格点无限,搜索必终止)
    QVector<bool> involved(n, false);
    for (int i = 0; i < n; ++i)
        for (int j = i + 1; j < n; ++j)
            if (std::abs(centers[j].x() - centers[i].x()) < min_dx - kEps
                && std::abs(centers[j].y() - centers[i].y()) < min_dy - kEps)
                involved[i] = involved[j] = true;
    QVector<QPointF> placed;
    for (int i = 0; i < n; ++i)
        if (!involved[i] || i == fixed_index) placed.append(centers[i]);
    auto free_at = [&](const QPointF& c) {
        for (const QPointF& q : placed)
            if (std::abs(q.x() - c.x()) < min_dx - kEps
                && std::abs(q.y() - c.y()) < min_dy - kEps)
                return false;
        return true;
    };
    for (int i = 0; i < n; ++i) {
        if (!involved[i] || i == fixed_index) continue;
        const qint64 gx0 = qint64(std::llround(centers[i].x() / min_dx));
        const qint64 gy0 = qint64(std::llround(centers[i].y() / min_dy));
        bool done = false;
        for (qint64 ring = 0; !done; ++ring)
            for (qint64 gx = gx0 - ring; gx <= gx0 + ring && !done; ++gx)
                for (qint64 gy = gy0 - ring; gy <= gy0 + ring; ++gy) {
                    if (qMax(qAbs(gx - gx0), qAbs(gy - gy0)) != ring)
                        continue;
                    const QPointF cand(gx * min_dx, gy * min_dy);
                    if (free_at(cand)) {
                        centers[i] = cand;
                        placed.append(cand);
                        done = true;
                        break;
                    }
                }
    }
    return true;
}

/// @brief 蜜蜂弧线位置:二次贝塞尔,控制点为中点沿法向偏移(偏移量随弦长)
/// @param t 进度 0..1(0=源,1=目的)
inline QPointF arc_point(const QPointF& from, const QPointF& to, qreal t,
                         qreal bulge_ratio = 0.18) {
    const QPointF mid = (from + to) / 2.0;
    const QPointF chord = to - from;
    const qreal len = std::hypot(chord.x(), chord.y());
    QPointF ctrl = mid;
    if (len > 0.0) {
        // 法向取弦的左侧;反向飞行时弦反向,弧线自动镜像到另一侧,
        // 去程/回程不重叠。偏移封顶,长距离不飞出画布太远。
        const QPointF normal(-chord.y() / len, chord.x() / len);
        ctrl = mid + normal * qMin(len * bulge_ratio, 160.0);
    }
    const qreal u = 1.0 - t;
    return u * u * from + 2.0 * u * t * ctrl + t * t * to;
}


/// @brief 南网 ACK 配对器:帧内不知发送方,按同链路数据帧后(帧长预留窗内 内)推断
/// @details 南网选择确认帧只有目的 TEI(=原数据发送方),无发送方 TEI。
///          判据:同一通讯链路(NID+媒介+信道/频段相同,站点对反向)且
///          ACK 在数据帧帧长预留窗内发出,则 ACK 发送方推断为该数据帧的
///          目的方,蜜蜂自该节点飞回:接收成功绿蜂、没收对红蜂(颜色由
///          ack_outcome 决定,绘制侧处理)。超时未回 ACK 的数据帧待配对
///          记录过期清除,不产生回程蜜蜂(去程蜜蜂飞到目的即消失)。
///          无帧时刻或时刻来源不一致(NTB 与 epoch 混杂)不配对,不臆测。
///          纯逻辑,时刻随事件注入,探针可 deterministic 断言。
class NwAckPairer {
public:
    /// @brief 配对窗下限 10ms;帧长本身是信道预留窗(SPLC 第4部分
    ///        SOF 帧长定义:含帧载荷传输、应答帧间隔、选择确认
    ///        传输与竞争间隔),ACK 起始落在帧长窗内,不得再叠加
    ///        回应间隔重复计算。窗取 max(10ms, 帧长+2.3ms),
    ///        2.3ms 为回应帧间隔上限(SPLC 第4部分,载波
    ///        400-2300us/无线 800-2300us),容 NTB 锚点误差;
    ///        长帧(载波约 41ms/无线约 409ms)不再误判超时。
    static constexpr qint64 kWindowUs = 10000;
    static constexpr qint64 kRifsMaxUs = 2300;
    static qint64 window_us(const TopoFrameAnimEvent& d) {
        return qMax(kWindowUs, d.frame_duration_us + kRifsMaxUs);
    }
    static constexpr int kMaxPending = 256;     ///< 待配对上限,超限丢最旧

    /// @brief 登记一帧南网单播数据(去程),等其 ACK;顺带清过期记录
    /// @details 只登记去程蜜蜂已实际播放的帧:被合并的帧算已播放
    ///          (并入的那只蜂即其去程);被同屏上限丢弃或目的不在
    ///          图上的帧不登记,其 ACK 不单独飞回。
    void observe_data(const TopoFrameAnimEvent& ev) {
        prune_expired(ev);
        if (!ev.is_nw || ev.kind != TopoFrameAnimKind::Data
            || !ev.frame_time_valid || !ev.playback_played)
            return;
        m_pending.append(ev);
        while (m_pending.size() > kMaxPending) m_pending.removeFirst();
    }

    /// @brief 为发送方未知的南网 ACK 找配对数据帧并回填发送方
    /// @return true=配对成功(src_tei 已回填);false=超时/无同链路数据帧,
    ///         调用方应丢弃该 ACK 动画(不飞回程蜜蜂)
    bool resolve_ack(TopoFrameAnimEvent& ack) {
        prune_expired(ack);
        if (!ack.ack_sender_unknown || !ack.frame_time_valid) return false;
        int best = -1;
        qint64 best_dt = 0;
        for (int i = 0; i < m_pending.size(); ++i) {
            const TopoFrameAnimEvent& d = m_pending[i];
            // 同一通讯链路:同 NID、同媒介、同信道/频段,站点对反向
            // (ACK 目的 = 数据源,推断 ACK 源 = 数据目的)
            if (d.nid != ack.nid || d.is_rf != ack.is_rf
                || d.channel != ack.channel || d.src_tei != ack.dst_tei)
                continue;
            const qint64 dt = delta_us(d, ack);
            if (dt < 0 || dt > window_us(d)) continue;
            if (best < 0 || dt < best_dt) { best = i; best_dt = dt; }
        }
        if (best < 0) return false;
        ack.src_tei = m_pending[best].dst_tei;
        ack.ack_sender_unknown = false;
        // 回程衔接去程:起飞不早于去程蜜蜂到达时刻
        ack.playback_played = true;
        ack.playback_arrival_ms = m_pending[best].playback_arrival_ms;
        ack.playback_id = m_pending[best].playback_id;
        // 一帧数据只配一帧 ACK;同一多站帧拆出的同站点对同时刻
        // 记录一并清掉,免得下一帧 ACK 误配到旧拆分记录
        const TopoFrameAnimEvent paired = m_pending[best];
        for (int i = m_pending.size() - 1; i >= 0; --i) {
            const TopoFrameAnimEvent& d = m_pending[i];
            if (d.src_tei == paired.src_tei && d.dst_tei == paired.dst_tei
                && d.nid == paired.nid && delta_us(d, paired) == 0)
                m_pending.remove(i);
        }
        return true;
    }

    /// @brief 按参考事件帧时刻清掉已超配对窗(帧长预留窗内)的记录
    void prune_expired(const TopoFrameAnimEvent& ref) {
        if (!ref.frame_time_valid) return;
        for (int i = m_pending.size() - 1; i >= 0; --i) {
            const qint64 dt = delta_us(m_pending[i], ref);
            if (dt > window_us(m_pending[i]))
                m_pending.remove(i);
        }
    }

    void clear() { m_pending.clear(); }
    int pending_count() const { return m_pending.size(); }

    /// @brief 两事件帧时刻差(微秒,后-前);来源不一致返回 -1(不可比)
    static qint64 delta_us(const TopoFrameAnimEvent& from,
                           const TopoFrameAnimEvent& to) {
        if (!from.frame_time_valid || !to.frame_time_valid
            || from.frame_time_is_ntb != to.frame_time_is_ntb)
            return -1;
        if (from.frame_time_is_ntb) {
            // NTB 25MHz tick(40ns),qint32 差回绕安全
            const qint64 ticks = qint64(qint32(to.frame_ntb - from.frame_ntb));
            return ticks * 40 / 1000;
        }
        return to.frame_epoch_us - from.frame_epoch_us;
    }

private:
    QVector<TopoFrameAnimEvent> m_pending;  ///< 待配对的南网数据帧(去程)
};

/// @brief 采样合并器:同方向短窗合并、同屏上限、ACK 失败优先不丢
/// @details 纯逻辑,时间由调用方注入(ms 单调),探针可 deterministic 断言。
///          动画时长由调用方按类别给;过期项在 offer/prune 时清掉。
///          回程蜜蜂可排队:offer_at 给最早起飞时刻(去程到达时刻),
///          起飞前条目在册但不可见,确认帧只比数据帧晚几毫秒到达时
///          回程等去程到达再飞,因果顺序不丢。等待有上限,去程被
///          加速/跳过时回程不无限等待。回程条目依赖去程条目号:
///          去程被失败帧挤掉(未播完)时,排队中的回程一并取消,
///          不单独飞。
class AnimSampler {
public:
    struct Active {
        TopoFrameAnimEvent event;
        qint64 start_ms = 0;      ///< 起飞时刻(可为未来=排队中)
        qint64 duration_ms = 0;
        int merged_count = 1;     ///< 合并进来的同方向帧数(含首帧)
        quint64 id = 0;           ///< 条目号(回程依赖引用)
        quint64 waits_for_id = 0; ///< 依赖的去程条目号(0=不依赖)
        qint64 arrival_ms() const { return start_ms + duration_ms; }
        bool visible_at(qint64 now_ms) const {
            return now_ms >= start_ms && now_ms < arrival_ms();
        }
    };
    enum class OfferResult {
        Accepted,        ///< 新起一条动画
        Merged,          ///< 并入已有同方向动画(不新起)
        DroppedFull,     ///< 同屏已满且非失败帧,丢弃
        EvictedOldest,   ///< 失败帧挤掉最旧的非失败动画后入场
    };
    struct OfferOutcome {
        OfferResult result = OfferResult::DroppedFull;
        quint64 id = 0;           ///< 实际播放的条目号(合并时为并入条目;丢弃为 0)
        qint64 arrival_ms = 0;    ///< 该条目到达时刻(回程起飞下限)
        QVector<quint64> cancelled_ids;  ///< 本次挤掉去程连带取消的排队回程号
        bool played() const { return result != OfferResult::DroppedFull; }
    };

    static constexpr int kMaxActive = 24;        ///< 同屏动画上限(约,含排队)
    static constexpr int kHardMaxActive = 48;    ///< 全是失败帧时的硬上限
    static constexpr qint64 kMergeWindowMs = 150;  ///< 同方向合并窗
    static constexpr qint64 kMaxWaitMs = 1200;   ///< 回程排队等待上限

    OfferOutcome offer_at(const TopoFrameAnimEvent& ev, qint64 earliest_ms,
                          qint64 now_ms, qint64 duration_ms,
                          quint64 waits_for_id = 0) {
        prune(now_ms);
        const bool failure = is_failure(ev);
        // 同方向合并:窗内同 (类别,源,目的) 并入;排队中(未起飞)的
        // 同方向回程也并入。失败帧并入时升级该条( outcome/位图以
        // 失败为准),保证红叉证据不被普通帧吞掉。合并到的那只蜂
        // 即本帧去程,回程衔接它的到达时刻。
        for (Active& a : m_active) {
            if (a.event.kind == ev.kind && a.event.src_tei == ev.src_tei
                && a.event.dst_tei == ev.dst_tei
                && a.event.is_relay == ev.is_relay
                && (a.start_ms > now_ms
                    || now_ms - a.start_ms <= kMergeWindowMs)) {
                ++a.merged_count;
                if (failure && !is_failure(a.event)) {
                    a.event.ack_outcome = ev.ack_outcome;
                    a.event.failed_pb_mask = ev.failed_pb_mask;
                    a.event.pb_index_base = ev.pb_index_base;
                }
                return {OfferResult::Merged, a.id, a.arrival_ms()};
            }
        }
        const qint64 start = qBound(now_ms, earliest_ms,
                                    now_ms + kMaxWaitMs);
        if (m_active.size() < kMaxActive) {
            Active a{ev, start, duration_ms, 1, ++m_next_id, waits_for_id};
            m_active.append(a);
            return {OfferResult::Accepted, a.id, a.arrival_ms()};
        }
        if (!failure)
            return {OfferResult::DroppedFull, 0, 0};
        // 失败优先:挤掉最旧的非失败动画(不挤自己依赖的去程);
        // 全是失败时在硬上限内直接入场
        for (int i = 0; i < m_active.size(); ++i) {
            if (!is_failure(m_active[i].event)
                && m_active[i].id != waits_for_id) {
                const quint64 evicted_id = m_active[i].id;
                m_active.remove(i);
                // 去程未播完被挤掉:排队等它的回程取消,不单独飞;
                // 取消号回报调用方,连带取消其未来起点的红叉徽标
                QVector<quint64> cancelled;
                for (int j = m_active.size() - 1; j >= 0; --j)
                    if (m_active[j].waits_for_id == evicted_id
                        && m_active[j].start_ms > now_ms) {
                        cancelled.append(m_active[j].id);
                        m_active.remove(j);
                    }
                Active a{ev, start, duration_ms, 1, ++m_next_id,
                         waits_for_id};
                m_active.append(a);
                return {OfferResult::EvictedOldest, a.id, a.arrival_ms(),
                        cancelled};
            }
        }
        if (m_active.size() < kHardMaxActive) {
            Active a{ev, start, duration_ms, 1, ++m_next_id, waits_for_id};
            m_active.append(a);
            return {OfferResult::Accepted, a.id, a.arrival_ms()};
        }
        return {OfferResult::DroppedFull, 0, 0};
    }

    OfferResult offer(const TopoFrameAnimEvent& ev, qint64 now_ms,
                      qint64 duration_ms) {
        return offer_at(ev, now_ms, now_ms, duration_ms).result;
    }

    /// @brief 清掉已播完的动画(排队未起飞的不清)
    void prune(qint64 now_ms) {
        for (int i = m_active.size() - 1; i >= 0; --i)
            if (now_ms >= m_active[i].arrival_ms())
                m_active.remove(i);
    }

    void clear() { m_active.clear(); }
    bool empty() const { return m_active.isEmpty(); }
    const QVector<Active>& active() const { return m_active; }

    static bool is_failure(const TopoFrameAnimEvent& ev) {
        return ev.kind == TopoFrameAnimKind::Ack
            && ev.ack_outcome == TopoAckOutcome::PbFailed;
    }

private:
    QVector<Active> m_active;
    quint64 m_next_id = 0;
};

/// @brief 已播放去程登记表:回程蜜蜂的门控与衔接依据
/// @details 只登记去程蜜蜂已实际播放的数据帧(新起或合并都算,
///          合并帧登记并入条目的到达时刻)。确认帧按反向站点对+
///          同 NID/媒介/信道取走一条登记,回程起飞不早于其到达
///          时刻;取不到(去程被丢弃/不在图上/已过期)确认不单独
///          飞。国网确认发送方已知也走此门控,与南网同口径。
class PlayedBeeRegistry {
public:
    static constexpr int kMaxEntries = 256;
    static constexpr qint64 kExpireMs = 5000;  ///< 登记过期(墙钟)

    void record_data(const TopoFrameAnimEvent& ev,
                     const AnimSampler::OfferOutcome& outcome,
                     qint64 now_ms) {
        prune(now_ms);
        if (!outcome.played()
            || ev.kind != TopoFrameAnimKind::Data)
            return;
        m_entries.append({ev, outcome.id, outcome.arrival_ms, now_ms});
        while (m_entries.size() > kMaxEntries) m_entries.removeFirst();
    }

    /// @brief 为确认帧取走一条反向已播放去程登记
    /// @return true=有已播放去程,arrival_ms/id 为其到达时刻与条目号
    bool take_return(const TopoFrameAnimEvent& ack, qint64 now_ms,
                     qint64& arrival_ms, quint64& id) {
        prune(now_ms);
        for (int i = m_entries.size() - 1; i >= 0; --i) {
            const Entry& e = m_entries[i];
            if (e.event.src_tei == ack.dst_tei
                && e.event.dst_tei == ack.src_tei
                && e.event.nid == ack.nid
                && e.event.is_nw == ack.is_nw
                && e.event.is_rf == ack.is_rf
                && e.event.channel == ack.channel) {
                arrival_ms = e.arrival_ms;
                id = e.id;
                m_entries.remove(i);
                return true;
            }
        }
        return false;
    }

    void clear() { m_entries.clear(); }
    int size() const { return m_entries.size(); }

private:
    struct Entry {
        TopoFrameAnimEvent event;
        quint64 id = 0;
        qint64 arrival_ms = 0;
        qint64 recorded_ms = 0;
    };
    void prune(qint64 now_ms) {
        for (int i = m_entries.size() - 1; i >= 0; --i)
            if (now_ms - m_entries[i].recorded_ms > kExpireMs)
                m_entries.remove(i);
    }
    QVector<Entry> m_entries;
};

/// @brief 合并计数徽标文本:合并帧数大于一才显示
inline QString merged_badge_text(int merged_count) {
    if (merged_count <= 1) return QString();
    return QStringLiteral("\u00d7%1").arg(merged_count);
}

/// @brief 连线是否与可见世界相交(线段包围盒判定)
/// @details 两端都在视口外但横穿屏幕的长连线包围盒仍与可见区相交,
///          不得按端点剔除;包围盒不交则线段必不交,剔除安全。
inline bool segment_visible(const QPointF& a, const QPointF& b,
                            const QRectF& visible_world) {
    // 外扩半像素:水平/垂直线包围盒一维为零,intersects 恒假
    const QRectF bbox = QRectF(
        QPointF(qMin(a.x(), b.x()), qMin(a.y(), b.y())),
        QPointF(qMax(a.x(), b.x()), qMax(a.y(), b.y())))
        .adjusted(-0.5, -0.5, 0.5, 0.5);
    return bbox.intersects(visible_world);
}

/// @brief 静态层缓存签名混合:外观签名必须混入布局签名与布局应用代次
/// @details 父节点变化只变布局签名、异步星形回填只变应用代次,任一
///          未混入都会让缓存键不变、连线节点停旧位置而蜜蜂飞新坐标。
inline quint64 static_cache_sig(quint64 paint_sig, quint64 layout_sig,
                                quint64 layout_applied_gen) {
    quint64 h = paint_sig;
    for (quint64 v : {layout_sig, layout_applied_gen})
        for (int i = 0; i < 8; ++i) {
            h ^= (v >> (8 * i)) & 0xFF;
            h *= 1099511628211ULL;
        }
    return h;
}

/// @brief 异步布局门:在飞不另起,算完按最新签名补算一次
/// @details 入网期每 200ms 签名变就作废在飞结果,千节点一次约
///          294ms 永远落不了地。改:在飞期间的新请求只记脏,当前
///          结果先应用(节点先上图),完成后再按最新状态补算一次。
class AsyncLayoutGate {
public:
    /// @return true=可起新任务;false=已在飞,只记脏等补算
    bool request() {
        if (m_inflight) { m_dirty = true; return false; }
        m_inflight = true;
        return true;
    }
    /// @brief 当前任务完成(结果已应用)
    /// @return true=期间有新请求,须立即补算一次
    bool finish() {
        m_inflight = false;
        const bool again = m_dirty;
        m_dirty = false;
        return again;
    }
    /// @brief 作废在飞任务(切布局/清空):结果回来按代次丢弃
    void invalidate() { m_inflight = false; m_dirty = false; }
    bool inflight() const { return m_inflight; }
    bool dirty() const { return m_dirty; }
private:
    bool m_inflight = false;
    bool m_dirty = false;
};

/// @brief ACK 失败红叉徽标队列(同节点多枚按时刻排队,不互相覆盖)
/// @details 回程排队时红叉起点在未来;若直接改写同节点当前红叉的
///          起始时刻,当前红叉会先消失再出现。故同节点可并存多枚,
///          绘制取已到时且未过期中最晚一枚,新位图到时即呈现不被旧枚遮住。
///          排队回程被取消时按回程条目号连带取消其未来红叉。
class FailBadgeQueue {
public:
    struct Badge {
        quint16 tei = 0;
        quint8 failed_pb_mask = 0;
        int pb_index_base = 1;
        qint64 start_ms = 0;
        quint64 bee_id = 0;  ///< 关联回程条目号(0=无关联,证据直显)
    };
    static constexpr qint64 kShowMs = 1500;

    void add(quint16 tei, quint8 mask, int base, qint64 start_ms,
             quint64 bee_id, qint64 now_ms) {
        prune(now_ms);
        if (start_ms <= now_ms) {
            // 已到时:刷新同节点当前枚(延长停留/更新位图),不排队
            for (Badge& b : m_badges)
                if (b.tei == tei && b.start_ms <= now_ms) {
                    b.failed_pb_mask = mask;
                    b.pb_index_base = base;
                    b.start_ms = start_ms;
                    b.bee_id = bee_id;
                    return;
                }
        }
        m_badges.append({tei, mask, base, start_ms, bee_id});
    }
    /// @brief 回程取消连带取消其未来红叉(已到时的不撤,证据已呈现)
    void cancel_bee(quint64 bee_id, qint64 now_ms) {
        if (!bee_id) return;
        for (int i = m_badges.size() - 1; i >= 0; --i)
            if (m_badges[i].bee_id == bee_id
                && m_badges[i].start_ms > now_ms)
                m_badges.remove(i);
    }
    void prune(qint64 now_ms) {
        for (int i = m_badges.size() - 1; i >= 0; --i)
            if (now_ms - m_badges[i].start_ms >= kShowMs)
                m_badges.remove(i);
    }
    /// @brief 当前应绘制的徽标:每节点已到时未过期中最晚一枚
    QVector<Badge> visible(qint64 now_ms) const {
        QVector<Badge> out;
        for (const Badge& b : m_badges) {
            if (b.start_ms > now_ms
                || now_ms - b.start_ms >= kShowMs)
                continue;
            bool seen = false;
            for (Badge& o : out)
                if (o.tei == b.tei) {
                    seen = true;
                    if (b.start_ms > o.start_ms) o = b;
                }
            if (!seen) out.append(b);
        }
        return out;
    }
    void clear() { m_badges.clear(); }
    bool empty() const { return m_badges.isEmpty(); }
    int size() const { return m_badges.size(); }
private:
    QVector<Badge> m_badges;
};

/// @brief 视图变换:世界坐标乘缩放加平移等于控件坐标
/// @details 静态层与动画层共用同一变换:节点、连线、蜜蜂、喇叭、
///          红叉与徽标都在世界坐标绘制,播放中放大缩小或平移时
///          动画元素随节点同比例移动与缩放,不跳位不变形。
struct ViewTransform {
    qreal scale = 1.0;
    QPointF offset;
    QPointF to_screen(const QPointF& world) const {
        return offset + world * scale;
    }
    QPointF to_world(const QPointF& screen) const {
        return (screen - offset) / scale;
    }
    /// @brief 世界尺寸换算到控件像素(与节点同比例缩放)
    qreal screen_size(qreal world_size) const {
        return world_size * scale;
    }
};

/// @brief 无极缩放因子:按滚轮增量连续比例缩放,无档位跳变
/// @details 标准一格 angleDelta 为 120,因子 1.15 与原逐格手感
///          一致;增量减半因子取平方根,连续小步乘积等于一大步。
///          触控板像素增量同口径连续换算。增量为零因子为一。
inline qreal zoom_factor(qreal angle_delta, qreal pixel_delta) {
    constexpr qreal kNotchFactor = 1.15;  // 标准一格的缩放倍率
    if (angle_delta != 0.0)
        return std::pow(kNotchFactor, angle_delta / 120.0);
    if (pixel_delta != 0.0)
        return std::pow(kNotchFactor, pixel_delta / 40.0);
    return 1.0;
}

/// @brief 以控件坐标锚点无极缩放:锚点下世界坐标缩放前后不变
/// @details 缩放夹到上下限时仍按夹后倍率重算平移,锚点不漂移;
///          动画元素与节点同变换,播放中缩放随鼠标中心跟随。
inline ViewTransform zoom_at(const ViewTransform& view,
                             const QPointF& anchor_screen, qreal factor,
                             qreal min_scale, qreal max_scale) {
    const QPointF world = view.to_world(anchor_screen);
    ViewTransform out;
    out.scale = qBound(min_scale, view.scale * factor, max_scale);
    out.offset = anchor_screen - world * out.scale;
    return out;
}

/// @brief 动画元素世界几何:尺寸与偏移都以节点框为基准
/// @details 蜜蜂身长与喇叭本体宽为节点宽一半,徽标半径与各偏移
///          均为节点宽高的固定比例,绘制时经 ViewTransform 缩放,
///          放大缩小与节点保持同一比例。
struct AnimGeom {
    static constexpr qreal kNodeW = 140.0;
    static constexpr qreal kNodeH = 118.0;  // 图标 64 加标签 54
    static constexpr qreal kBeeSize = kNodeW * 0.5;
    static constexpr qreal kHornSize = kNodeW * 0.5;
    static constexpr qreal kBadgeR = kNodeW * 0.11;
    static constexpr qreal kFailR = 15.0;
    /// @brief 喇叭中心相对发送节点中心的偏移
    static QPointF horn_offset() {
        return QPointF(kNodeW * 0.32, -kNodeH * 0.34);
    }
    /// @brief 广播中继徽标中心相对发送节点中心的偏移
    static QPointF horn_relay_offset() {
        return QPointF(-kNodeW * 0.36, -kNodeH * 0.38);
    }
    /// @brief 广播合并徽标中心相对发送节点中心的偏移
    static QPointF horn_merged_offset() {
        return QPointF(kNodeW * 0.40, -kNodeH * 0.44);
    }
    /// @brief 蜜蜂中继徽标中心相对蜜蜂位置的偏移
    static QPointF bee_relay_offset() {
        return QPointF(kNodeW * 0.20, -kNodeW * 0.20);
    }
    /// @brief 蜜蜂合并徽标中心相对蜜蜂位置的偏移
    static QPointF bee_merged_offset() {
        return QPointF(-kNodeW * 0.22, -kNodeW * 0.22);
    }
    /// @brief 红叉中心相对接收节点中心的偏移
    static QPointF fail_offset() {
        return QPointF(kNodeW * 0.36, -kNodeH * 0.38);
    }
};

/// @brief 静态层重建防抖的视图键跟踪:键变才重启防抖计时
/// @details 播放中动画每帧重绘,若每帧都重启 150ms 防抖,缩放或
///          平移后静态层永远停在拉伸贴图,直到动画停下才重建,
///          节点与动画元素清晰度不一致。只在视图键变化的那一帧
///          重启,连续缩放逐帧变键仍逐帧重启,停稳后按时重建。
class ViewChangeTracker {
public:
    /// @return true=视图键与上次不同,应重启防抖;false=同键重绘
    bool note(quint64 key) {
        const bool changed = !m_seen || key != m_key;
        m_seen = true;
        m_key = key;
        return changed;
    }
private:
    bool m_seen = false;
    quint64 m_key = 0;
};

}  // namespace topo_anim

#endif  // BPLC_TOPO_ANIM_H
