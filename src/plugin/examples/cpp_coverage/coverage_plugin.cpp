/// @file coverage_plugin.cpp
/// @brief C++ 信号覆盖插件:以 STA 为中心,用圆圈展示其邻居表覆盖范围
/// @details native 插件,同时实现 IProtocolParserPlugin(收帧建模)与
///          IGraphicsPlugin(绘制)。字节接口:parse 收 ParseRequest
///          字节,模型来自其中 frame.topo_event(proto TopoEvent):
///          发现列表的 discover_src_tei + neighbor_teis 构成邻居表,
///          comm_rates(上下行成功率)代理信号质量,节点颜色随成功率变化。
///          点击任意节点可将其设为覆盖中心。
#include <QObject>
#include <QMutex>
#include <QMutexLocker>
#include <QPainter>
#include <QFont>
#include <QFontDatabase>
#include <QPen>
#include <QBrush>
#include <QSet>
#include <QMap>
#include <QVector>
#include <QThreadPool>
#include <QRunnable>
#include <QPointer>
#include <QtMath>
#include <algorithm>
#include <atomic>
#include <cmath>

#include <QBuffer>
#include <QImage>

#include "igraphicsplugin.h"
#include "iprotocolparserplugin.h"
#include "plugin_wire.pb.h"

namespace pbmsg = ::bplc::plugin::ipc;
constexpr quint16 kTeiCco = 1;  // CCO 的 TEI 固定为 1

namespace {

/// @brief MAC 按帧内字节序格式化(低字节先输出,不反转)
QString format_mac(quint64 v) {
    QStringList parts;
    for (int i = 0; i < 6; ++i)
        parts << QString::asprintf("%02X", unsigned((v >> (8 * i)) & 0xFF));
    return parts.join(':');
}

struct CoverageNode {
    quint16 tei = 0;
    quint64 mac = 0;
    QSet<quint16> neighbors;  ///< 有向:该节点发现列表声称能听到的邻居
    int up_rate = -1;         ///< 上行成功率 %;-1=未知
    int down_rate = -1;       ///< 下行成功率 %;-1=未知
    int avg_rate() const {    ///< 平均成功率;-1=未知
        if (up_rate < 0 && down_rate < 0) return -1;
        if (up_rate < 0) return down_rate;
        if (down_rate < 0) return up_rate;
        return (up_rate + down_rate) / 2;
    }
};

/// @brief MDS 布局还原结果:相对单位坐标 + 每节点覆盖圈半径
/// @details 由发现列表 + 链路质量(成功率/发现帧计数)估算成对距离,
///          经典 MDS + 加权 stress 迭代还原全网二维布局(参考 hplc-coverage.html)。
struct CoverageLayout {
    QMap<quint16, QPointF> pos;     ///< 节点坐标(未缩放的相对单位)
    QMap<quint16, double> radius;   ///< 节点覆盖圈半径(最远邻居距离)
};

/// @brief 覆盖模型:parse 线程写,render/事件读(同 worker 线程,仍加锁)
/// @details MDS 布局计算在后台线程异步执行(GUI 线程永不阻塞):
///          on_topo_event 每次递增 layout_gen 并派发任务(若无任务在跑);
///          工作线程持快照(深拷贝)计算,完成后把结果放进 m_pending_layout;
///          render() 在 GUI 线程回收,用 generation 校验丢弃过期结果,
///          仅最新代写入 m_layout_cache。
///          竞争安全要点:
///          - 快照在 model mutex 内深拷贝,工作线程只读快照不碰共享状态
///          - layout_gen 用 QAtomicInt,无锁递增/读取
///          - m_layout_cache 仅 GUI 线程写(render 内),m_pending_layout 由
///            工作线程写/render 读(均持 mutex),render 内先消费再清 computing
///          - m_layout_computing 在 mutex 内读写,防重复派发
struct CoverageModel {
    QMutex mutex;
    QMap<quint16, CoverageNode> nodes;
    QMap<quint16, quint16> parent_of;  ///< child -> 父/代理 TEI(来自 routes)
    QMap<QPair<quint16, quint16>, int> discover_cnt;  ///< (src,邻居)->发现帧计数
    quint16 center_tei = 0;
    mutable CoverageLayout m_layout_cache;  ///< 布局缓存(数据变化时重算)
    mutable bool m_layout_dirty = true;     ///< 布局脏标记(需异步重算)
    QAtomicInt layout_gen{0};               ///< 布局代次,每次节点集合变化+1
    bool m_layout_computing = false;        ///< 是否有 MDS 任务在跑(mutex 内读写)
    /// @brief 工作线程算完的待回收结果(mutex 内读写)
    /// @details 工作线程只写(持 mutex),render() 只读(持 mutex);
    ///          gen 用于丢弃过期结果(新任务已派发,旧结果到达时丢弃)。
    struct PendingLayout {
        int gen = -1;
        CoverageLayout layout;
        bool has = false;
    };
    PendingLayout m_pending_layout;

    /// @brief 布局计算快照:持锁拷贝,锁外做 O(n³) MDS 计算,不阻塞 parse 线程
    struct LayoutSnapshot {
        QMap<quint16, CoverageNode> nodes;
        QMap<quint16, quint16> parent_of;
        QMap<QPair<quint16, quint16>, int> discover_cnt;
    };
    LayoutSnapshot snapshot_for_layout() const {
        LayoutSnapshot s;
        s.nodes = nodes;
        s.parent_of = parent_of;
        s.discover_cnt = discover_cnt;
        return s;
    }

    static int link_rate_from(const LayoutSnapshot& s, quint16 x, quint16 y) {
        int r = -1;
        if (s.parent_of.value(y, 0) == x)
            r = s.nodes.value(y).down_rate;
        else if (s.parent_of.value(x, 0) == y || y == 1)
            r = s.nodes.value(x).up_rate;
        else if (x == 1)
            r = s.nodes.value(y).down_rate;
        if (r < 0) r = s.nodes.value(y).avg_rate();
        return r;
    }

    static double est_distance_from(const LayoutSnapshot& s, quint16 x, quint16 y) {
        const int rate = link_rate_from(s, x, y);
        const int cnt = s.discover_cnt.value(qMakePair(x, y), 0);
        const double D0 = 10.0, K = 2.3;
        if (rate >= 0)
            return D0 * std::exp(K * (1.0 - rate / 100.0));
        if (cnt > 0) {
            const double f = double(qMin(cnt, 8)) / 8.0;
            return D0 * std::exp(K * (1.0 - 0.6 * f));
        }
        return 120.0;
    }

    void on_topo_event(const pbmsg::TopoEvent& ev) {
        // 纯数据帧(kind=Other,无任何拓扑信息)不改变模型,直接跳过:
        // 否则回放时每个数据帧都标记脏并触发一次 O(n³) MDS 重算 + 快照深拷贝,
        // 持续抢 CPU 造成卡顿(尤其回放开头的帧洪峰)。
        if (ev.kind() == pbmsg::TOPO_EVENT_KIND_OTHER && ev.nodes().empty() &&
            ev.routes().empty() && ev.up_routes().empty() &&
            ev.neighbor_teis().empty() && ev.leaves().empty() &&
            ev.comm_rates().empty() && ev.discover_src_tei() == 0)
            return;
        QMutexLocker lk(&mutex);
        for (const pbmsg::TeiMacPair& p : ev.nodes()) {
            CoverageNode& n = nodes[quint16(p.tei())];
            n.tei = quint16(p.tei());
            if (p.mac()) n.mac = p.mac();
        }
        if (ev.kind() == pbmsg::TOPO_EVENT_KIND_DISCOVER_LIST &&
            ev.discover_src_tei()) {
            const quint16 src_tei = quint16(ev.discover_src_tei());
            CoverageNode& src = nodes[src_tei];
            src.tei = src_tei;
            // 邻居表累积(并集):多次发现帧共同决定覆盖全集,
            // 邻居在圈中的角度位置按发现帧计数排序(越常被发现越靠上)
            for (uint32_t tv : ev.neighbor_teis()) {
                const quint16 t = quint16(tv);
                if (t != 0)
                    src.neighbors.insert(t);  // TEI 0 保留值,不进邻居表
            }
            for (uint32_t tv : ev.neighbor_teis()) {
                const quint16 t = quint16(tv);
                if (t == 0) continue;  // TEI 0 是保留值(位图 bit0 噪声),不作为节点
                nodes[t].tei = t;
                if (t != src_tei)
                    discover_cnt[qMakePair(src_tei, t)]++;
            }
        }
        for (const pbmsg::CommRateInfo& cr : ev.comm_rates()) {
            CoverageNode& n = nodes[quint16(cr.tei())];
            n.tei = quint16(cr.tei());
            n.up_rate = int(cr.up());
            n.down_rate = int(cr.down());
        }
        for (const pbmsg::TeiValuePair& rp : ev.routes()) {
            if (rp.tei() && rp.value()) {
                parent_of[quint16(rp.tei())] = quint16(rp.value());
                nodes[quint16(rp.tei())].tei = quint16(rp.tei());
            }
        }
        QSet<quint16> gone;
        for (uint64_t mac : ev.leaves()) {
            for (auto it = nodes.begin(); it != nodes.end();) {
                if (it->mac && it->mac == mac) {
                    gone.insert(it.key());
                    it = nodes.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (quint16 t : gone) {
            parent_of.remove(t);
            for (auto it = parent_of.begin(); it != parent_of.end();) {
                if (it.value() == t)
                    it = parent_of.erase(it);
                else
                    ++it;
            }
            for (auto it = discover_cnt.begin(); it != discover_cnt.end();) {
                if (it.key().first == t || it.key().second == t)
                    it = discover_cnt.erase(it);
                else
                    ++it;
            }
        }
        nodes.remove(0);  // TEI 0 是保留值,任何来源(节点列表/邻居位图/成功率)都不作为节点
        if (!nodes.contains(center_tei))
            center_tei = nodes.contains(1) ? quint16(1)
                         : nodes.isEmpty() ? quint16(0) : nodes.firstKey();

        // 数据变化 → 标记脏并异步重算 MDS(后台线程,不阻塞 GUI/parse)
        // 注意:此处不对"节点集合是否变化"做过滤,每次事件都递增代次;
        // 若有任务在跑则只标记,等当前任务完成后再由 render 补派发。
        m_layout_dirty = true;
        const int gen = layout_gen.fetchAndAddOrdered(1) + 1;
        // (m_layout_computing 在 mutex 内读写,防重复派发)
        if (!m_layout_computing && m_dispatch_cb) {
            m_layout_computing = true;
            LayoutSnapshot snap = snapshot_for_layout();  // 深拷贝,锁外安全
            auto cb = m_dispatch_cb;
            lk.unlock();  // 解锁后派发,回调内不再碰 model 锁
            cb(std::move(snap), gen);
        }
    }

    /// @brief 异步 MDS 派发回调,由插件在构造时设置
    /// @details 在 on_topo_event 内(已解锁后)调用;实现负责把快照扔进线程池,
    ///          算完后把结果写回 m_pending_layout(需持 mutex)。
    std::function<void(LayoutSnapshot, int)> m_dispatch_cb;

    /// @brief 中心节点的展示邻居:严格取该节点发现列表声称能听到的邻居(有向,
    ///        TEI1 能听到 TEI2 不代表 TEI2 能听到 TEI1);按发现帧个数降序(越常
    ///        被发现越靠上),TEI tie-break
    QVector<quint16> display_neighbors() const {
        QVector<quint16> v;
        auto it = nodes.find(center_tei);
        if (it != nodes.end())
            v = QVector<quint16>(it->neighbors.begin(), it->neighbors.end());
        const quint16 c = center_tei;
        std::sort(v.begin(), v.end(), [&](quint16 a, quint16 b) {
            const int ca = discover_cnt.value(qMakePair(c, a), 0);
            const int cb = discover_cnt.value(qMakePair(c, b), 0);
            return ca != cb ? ca > cb : a < b;
        });
        return v;
    }

    /// @brief 双向:sel 的发现列表里有 y,且 y 的发现列表里也有 sel
    bool is_bidirectional(quint16 sel, quint16 y) const {
        auto it = nodes.find(y);
        if (it == nodes.end()) return false;
        return it->neighbors.contains(sel);
    }

    /// @brief 单向节点:能听到 sel 但 sel 没听到它的节点(网页右侧 inbound 说明)
    QVector<quint16> inbound_neighbors(quint16 sel) const {
        QVector<quint16> only;
        auto sit = nodes.find(sel);
        if (sit == nodes.end()) return only;
        for (auto it = nodes.constBegin(); it != nodes.constEnd(); ++it) {
            const quint16 i = it.key();
            if (i == sel) continue;
            if (it->neighbors.contains(sel) && !sit->neighbors.contains(i))
                only.append(i);
        }
        std::sort(only.begin(), only.end());
        return only;
    }

    /// @brief 中心 X→邻居 Y 的传输质量(0-100;-1=未知):决定 Y 在 X 圈中的距离
    /// @details X 是 Y 的父节点(或 X 为 CCO)时用 Y 的下行成功率;
    ///          Y 是 X 的父节点(含 Y=CCO)时用 X 的上行成功率;
    ///          未知则回退 Y 自身平均成功率。
    int link_rate(quint16 x, quint16 y) const {
        int r = -1;
        if (parent_of.value(y, 0) == x)
            r = nodes.value(y).down_rate;       // X→Y 下行
        else if (parent_of.value(x, 0) == y || y == 1)
            r = nodes.value(x).up_rate;         // X→Y 经上级,用 X 上行
        else if (x == 1)
            r = nodes.value(y).down_rate;       // CCO 覆盖 Y:用 Y 下行
        if (r < 0) r = nodes.value(y).avg_rate();
        return r;
    }

    /// @brief 节点自身覆盖圈的质量:该节点的上行成功率(回退自身平均);-1=未知
    int circle_rate(quint16 t) const {
        int r = nodes.value(t).up_rate;
        if (r < 0) r = nodes.value(t).avg_rate();
        return r;
    }

    /// @brief 节点对距离估计(相对单位):质量越好越近
    /// @details 成功率(rate)优先,指数映射放大区分度(100%→近,0%→远);
    ///          未知回退发现帧计数(越多越近);再未知取中间距离。
    ///          参考 hplc-coverage.html 用 RSSI/报文数估距离的思想,
    ///          此处以成功率/发现帧计数作为信号质量的代理。
    double est_distance(quint16 x, quint16 y) const {
        const int rate = link_rate(x, y);
        const int cnt = discover_cnt.value(qMakePair(x, y), 0);
        const double D0 = 10.0, K = 2.3;
        if (rate >= 0)
            return D0 * std::exp(K * (1.0 - rate / 100.0));  // 100%→10, 0%→~100
        if (cnt > 0) {
            const double f = double(qMin(cnt, 8)) / 8.0;  // 发现帧越多越近
            return D0 * std::exp(K * (1.0 - 0.6 * f));
        }
        // 未知:比单帧目击(cnt=1 → 约83.8)更远,取 120
        return 120.0;
    }

    /// @brief MDS 布局还原(参考 hplc-coverage.html layoutNet):
    ///        发现列表估算成对距离 → 最短路补全 → 经典 MDS 初值 → 加权 stress 迭代。
    static CoverageLayout compute_layout_from(const LayoutSnapshot& s) {
        CoverageLayout out;
        QVector<quint16> ids;
        for (auto it = s.nodes.begin(); it != s.nodes.end(); ++it)
            ids.append(it.key());
        const int n = ids.size();
        if (n == 0) return out;

        // 1. 收集成对距离(双向 log 平均)
        QMap<QPair<int, int>, double> logsum;
        QMap<QPair<int, int>, int> pcnt;
        for (int i = 0; i < n; ++i) {
            auto nit = s.nodes.find(ids[i]);
            if (nit == s.nodes.end()) continue;
            for (quint16 b : nit->neighbors) {
                const int j = ids.indexOf(b);
                if (j < 0 || i == j) continue;
                const auto key = qMakePair(qMin(i, j), qMax(i, j));
                logsum[key] += std::log(qMax(1.0, est_distance_from(s, ids[i], b)));
                pcnt[key]++;
            }
        }
        if (logsum.isEmpty() || n <= 6) {
            // 无邻居信息,或节点太少:MDS 在少节点时 double-centering 特征向量退化,
            // 所有节点挤在一起重叠(网页版 n≥16 模拟数据才不退化,真实抓包常只有 3~5 节点)。
            // 退化为环形布局,保证节点分散不重叠。
            const double pi = 3.14159265358979323846;
            for (int i = 0; i < n; ++i) {
                const double ang = 2.0 * pi * double(i) / double(n);
                out.pos[ids[i]] = QPointF(std::cos(ang) * 40.0, std::sin(ang) * 40.0);
            }
            // 覆盖圈半径:到最远邻居的距离(环形坐标下),与 MDS 分支一致
            for (int i = 0; i < n; ++i) {
                double r = 0.0;
                auto nit = s.nodes.find(ids[i]);
                if (nit != s.nodes.end()) {
                    for (quint16 b : nit->neighbors) {
                        auto pit = out.pos.find(b);
                        if (pit == out.pos.end()) continue;
                        const double d = std::hypot(out.pos[ids[i]].x() - pit->x(),
                                                    out.pos[ids[i]].y() - pit->y());
                        if (d > r) r = d;
                    }
                }
                out.radius[ids[i]] = r > 0 ? r * 1.04 + 3.0 : 0.0;
            }
            return out;
        }

        // 2. Floyd-Warshall 最短路补全距离矩阵
        const double INF = 1e9;
        QVector<QVector<double>> D(n, QVector<double>(n, INF));
        for (int i = 0; i < n; ++i) D[i][i] = 0.0;
        for (auto it = logsum.begin(); it != logsum.end(); ++it) {
            const double t = std::exp(it.value() / pcnt[it.key()]);
            D[it.key().first][it.key().second] = t;
            D[it.key().second][it.key().first] = t;
        }
        for (int k = 0; k < n; ++k)
            for (int i = 0; i < n; ++i) {
                const double dik = D[i][k];
                if (dik >= INF) continue;
                for (int j = 0; j < n; ++j) {
                    const double v = dik + D[k][j];
                    if (v < D[i][j]) D[i][j] = v;
                }
            }
        double mx = 1.0;
        for (int i = 0; i < n; ++i)
            for (int j = 0; j < n; ++j)
                if (D[i][j] < INF && D[i][j] > mx) mx = D[i][j];
        for (int i = 0; i < n; ++i)
            for (int j = 0; j < n; ++j)
                if (D[i][j] >= INF) D[i][j] = mx * 1.3;

        // 3. double centering → B 矩阵
        QVector<double> rm(n, 0.0);
        double tm = 0.0;
        for (int i = 0; i < n; ++i) {
            double s = 0.0;
            for (int j = 0; j < n; ++j) s += D[i][j] * D[i][j];
            rm[i] = s / n;
            tm += s / n;
        }
        tm /= n;
        QVector<QVector<double>> B(n, QVector<double>(n));
        for (int i = 0; i < n; ++i)
            for (int j = 0; j < n; ++j)
                B[i][j] = -0.5 * (D[i][j] * D[i][j] - rm[i] - rm[j] + tm);

        // 4. 幂迭代求前两个特征向量
        auto eig = [&](QVector<QVector<double>>& M) {
            QVector<double> v(n);
            for (int i = 0; i < n; ++i) v[i] = std::sin(i * 1.7 + 1.0) + 0.1;
            for (int it = 0; it < 500; ++it) {
                QVector<double> w(n, 0.0);
                for (int i = 0; i < n; ++i) {
                    double s = 0.0;
                    for (int j = 0; j < n; ++j) s += M[i][j] * v[j];
                    w[i] = s;
                }
                double nm = 0.0;
                for (int i = 0; i < n; ++i) nm += w[i] * w[i];
                nm = std::sqrt(nm);
                if (nm < 1e-12) break;
                for (int i = 0; i < n; ++i) v[i] = w[i] / nm;
            }
            double lam = 0.0;
            for (int i = 0; i < n; ++i)
                for (int j = 0; j < n; ++j) lam += v[i] * M[i][j] * v[j];
            return qMakePair(v, lam);
        };
        auto e1 = eig(B);
        for (int i = 0; i < n; ++i)
            for (int j = 0; j < n; ++j)
                B[i][j] -= e1.second * e1.first[i] * e1.first[j];
        auto e2 = eig(B);
        const double s1 = std::sqrt(std::max(e1.second, 0.0));
        const double s2 = std::sqrt(std::max(e2.second, 0.0));
        QVector<double> X(n), Y(n);
        for (int i = 0; i < n; ++i) {
            X[i] = e1.first[i] * s1;
            Y[i] = e2.first[i] * s2;
        }

        // 5. 加权 stress 迭代
        QVector<QPair<int, int>> known;
        QVector<double> kt, kw;
        for (auto it = logsum.begin(); it != logsum.end(); ++it) {
            known.append(it.key());
            kt.append(std::exp(it.value() / pcnt[it.key()]));
            kw.append(1.0 / (kt.last() * kt.last()));
        }
        for (int it = 0; it < 260; ++it) {
            QVector<double> dx(n, 0.0), dy(n, 0.0), ws(n, 0.0);
            for (int k = 0; k < known.size(); ++k) {
                const int i = known[k].first, j = known[k].second;
                const double ex = X[i] - X[j], ey = Y[i] - Y[j];
                const double d = std::max(std::hypot(ex, ey), 1e-6);
                const double f = kw[k] * (kt[k] - d) / d;
                dx[i] += f * ex; dy[i] += f * ey;
                dx[j] -= f * ex; dy[j] -= f * ey;
                ws[i] += kw[k]; ws[j] += kw[k];
            }
            for (int i = 0; i < n; ++i)
                if (ws[i] > 0) {
                    X[i] += 0.6 * dx[i] / ws[i];
                    Y[i] += 0.6 * dy[i] / ws[i];
                }
        }

        // 6. 最小间距分离:MDS 会把大量节点挤到重叠/极近的位置,放大仍看不清;
        //    在布局空间按尺度迭代推开,保证节点间有最小间隙(放大后间隙随之放大)。
        //    用空间哈希网格只查相邻桶,复杂度 O(n),稀疏大网络下也不卡。
        //    完全重叠的节点按 key 伪随机方向散开(黄金角),避免挤成一条线。
        {
            double extent = 1.0;
            for (int i = 0; i < n; ++i)
                extent = qMax(extent, std::hypot(X[i], Y[i]));
            const double min_gap = extent * 0.03;  // 布局尺度 3% 作为最小间距
            const double cell = min_gap;           // 网格单元=最小间距(查 3×3 邻域即覆盖)
            const double inv = 1.0 / cell;
            for (int iter = 0; iter < 15; ++iter) {
                bool moved = false;
                QHash<qint64, QVector<int>> grid;
                grid.reserve(n);
                for (int i = 0; i < n; ++i) {
                    const int cx = int(std::floor(X[i] * inv));
                    const int cy = int(std::floor(Y[i] * inv));
                    grid[(qint64(cx) << 32) | quint32(cy)].append(i);
                }
                for (auto it = grid.constBegin(); it != grid.constEnd(); ++it) {
                    const int cx = int(it.key() >> 32);
                    const int cy = int(it.key() & 0xffffffff);
                    for (int ox = -1; ox <= 1; ++ox)
                        for (int oy = -1; oy <= 1; ++oy) {
                            const qint64 nk = (qint64(cx + ox) << 32) |
                                              quint32(cy + oy);
                            const auto nit = grid.constFind(nk);
                            if (nit == grid.constEnd()) continue;
                            for (int a : it.value())
                                for (int b : *nit) {
                                    if (a >= b) continue;  // 每对只处理一次
                                    const double dx = X[b] - X[a];
                                    const double dy = Y[b] - Y[a];
                                    const double d = std::hypot(dx, dy);
                                    if (d >= min_gap) continue;
                                    double ux, uy;
                                    if (d > 1e-6) {
                                        ux = dx / d; uy = dy / d;
                                    } else {
                                        // 黄金角 ≈ 137.508°(rad):相邻 TEI 的散开
                                        // 方向均匀错开,不会挤成少数几条线。
                                        const double ang =
                                            ids[b] * 2.39996322972865332;
                                        ux = std::cos(ang); uy = std::sin(ang);
                                    }
                                    const double push = (min_gap - d) * 0.5;
                                    X[a] -= ux * push; Y[a] -= uy * push;
                                    X[b] += ux * push; Y[b] += uy * push;
                                    moved = true;
                                }
                        }
                }
                if (!moved) break;
            }
        }

        // 7. 输出坐标 + 圈半径(最远邻居距离)
        for (int i = 0; i < n; ++i)
            out.pos[ids[i]] = QPointF(X[i], Y[i]);
        for (int i = 0; i < n; ++i) {
            double r = 0.0;
            auto nit = s.nodes.find(ids[i]);
            if (nit != s.nodes.end()) {
                for (quint16 b : nit->neighbors) {
                    auto pit = out.pos.find(b);
                    if (pit == out.pos.end()) continue;
                    const double d = std::hypot(out.pos[ids[i]].x() - pit->x(),
                                                out.pos[ids[i]].y() - pit->y());
                    if (d > r) r = d;
                }
            }
            out.radius[ids[i]] = r > 0 ? r * 1.04 + 3.0 : 0.0;
        }
        return out;
    }

};

/// @brief 取中西文都可靠的字体(容器 fontconfig 对 "Sans" 的 CJK 回退不稳定)
QFont cov_font(int pixel_size, bool bold = false) {
    static const QString family = [] {
        const QStringList cands = {
            QStringLiteral("Noto Sans CJK SC"),
            QStringLiteral("WenQuanYi Micro Hei"),
            QStringLiteral("Microsoft YaHei"),
            QStringLiteral("Sans"),
        };
        const QStringList avail =
            QFontDatabase::families(QFontDatabase::Any);
        for (const QString& c : cands)
            if (avail.contains(c, Qt::CaseInsensitive)) return c;
        return QStringLiteral("Sans");
    }();
    QFont f(family);
    f.setPixelSize(pixel_size);
    f.setBold(bold);
    return f;
}

/// @brief 成功率配色:优/中/差/未知(仅面板表格/图例用)
QColor rate_color(int rate) {
    if (rate < 0) return QColor(0x8a, 0x8f, 0x98);
    if (rate >= 90) return QColor(0x43, 0xd1, 0x7c);
    if (rate >= 70) return QColor(0xe8, 0xc5, 0x47);
    return QColor(0xe5, 0x53, 0x4b);
}

/// @brief 颜色线性插值(HTML mixc):near→far 距离渐变
QColor mix_color(const QColor& a, const QColor& b, double t) {
    t = qBound(0.0, t, 1.0);
    return QColor(int(a.red() + (b.red() - a.red()) * t),
                  int(a.green() + (b.green() - a.green()) * t),
                  int(a.blue() + (b.blue() - a.blue()) * t));
}

/// @brief 帧解析器:只建模,不做协议解析(字节接口)
class CoverageParser : public bplc_plugin::IParserInstance {
public:
    explicit CoverageParser(CoverageModel* m) : m_model(m) {}
    bool parse(const uint8_t* request, size_t request_len,
               std::string* response, std::string* error) override {
        pbmsg::ParseRequest req;
        if (!req.ParseFromArray(request, int(request_len))) {
            *error = "ParseRequest is not valid protobuf";
            return false;
        }
        if (m_model) m_model->on_topo_event(req.frame().topo_event());
        pbmsg::ParseResponse resp;
        resp.set_seq(req.seq());
        resp.set_ok(true);
        *resp.mutable_msdu_state() = req.msdu_state();
        pbmsg::ParseResult* r = resp.mutable_result();
        *r->mutable_meta() = req.frame().meta();
        r->set_raw_wire(req.frame().raw_wire());
        r->set_arrival_us(req.frame().arrival_us());
        r->set_accept(true);
        r->mutable_msdu()->set_present(false);
        r->mutable_msdu()->set_summary("COVERAGE");
        if (!resp.SerializeToString(response)) {
            *error = "ParseResponse serialize failed";
            return false;
        }
        return true;
    }

private:
    CoverageModel* m_model = nullptr;
};

/// @brief 覆盖插件:解析 + 图形
class CoveragePlugin : public QObject,
                       public bplc_plugin::IPlugin,
                       public bplc_plugin::IProtocolParserPlugin,
                       public bplc_plugin::IGraphicsPlugin {
    Q_OBJECT
public:
    void* query_interface(bplc_plugin::InterfaceKind kind) override {
        if (kind == bplc_plugin::InterfaceKind::Parser)
            return static_cast<bplc_plugin::IProtocolParserPlugin*>(this);
        if (kind == bplc_plugin::InterfaceKind::Graphics)
            return static_cast<bplc_plugin::IGraphicsPlugin*>(this);
        return nullptr;
    }
    // ---- IPlugin ----
    std::string id() const override { return "cpp-coverage"; }
    std::string display_name() const override { return "C++ 信号覆盖"; }
    std::string version() const override { return "1.0.0"; }
    std::string description() const override {
        return "以 STA 为中心,用圆圈展示其邻居表覆盖范围,节点颜色表示通信成功率";
    }
    std::string author() const override { return "BPLC Team"; }
    bool initialize() override {
        // 设置异步 MDS 派发回调
        // 竞争安全:回调在 parse 线程内(已解锁后)调用,只做 QThreadPool::start
        // (线程安全);工作线程持有快照深拷贝,不碰共享状态;结果写回时持
        // model mutex;插件销毁时 m_mds_alive 置 false,工作线程丢弃结果。
        m_model.m_dispatch_cb =
            [this](CoverageModel::LayoutSnapshot snap, int gen) {
                QPointer<CoveragePlugin> self(this);
                // 用 QRunnable 而非 QtConcurrent::run,避免 <QtConcurrent> 依赖
                struct MdsTask : public QRunnable {
                    CoverageModel::LayoutSnapshot snap;
                    int gen;
                    QPointer<CoveragePlugin> plugin;
                    void run() override {
                        // 纯计算,不碰任何共享状态(快照是深拷贝)
                        CoverageLayout layout =
                            CoverageModel::compute_layout_from(snap);
                        auto* p = plugin.data();
                        if (!p) return;  // 插件已销毁
                        if (!p->m_mds_alive.load(std::memory_order_acquire))
                            return;  // 正在关闭,丢弃
                        QMutexLocker lk(&p->m_model.mutex);
                        // 只保留最新代的结果,旧代直接丢弃(已被新任务取代)
                        auto& pend = p->m_model.m_pending_layout;
                        if (gen >= pend.gen) {
                            pend.gen = gen;
                            pend.layout = std::move(layout);
                            pend.has = true;
                        }
                        // 不请求重绘:redraw 回调由宿主假设在 GUI 线程调用,
                        // 从工作线程触发会跨线程调 QWidget,偶发卡死。
                        // render() 下次被宿主调用时自然回收结果即可。
                    }
                };
                auto* task = new MdsTask();
                task->snap = std::move(snap);
                task->gen = gen;
                task->plugin = self;
                task->setAutoDelete(true);
                QThreadPool::globalInstance()->start(task);
            };
        return true;
    }
    void shutdown() override {
        // 先标记,工作线程看到后丢弃结果,不再写 model
        m_mds_alive.store(false, std::memory_order_release);
        // 等待已派发任务完成,避免析构后工作线程写悬空 model
        // (QThreadPool::waitForDone 在插件卸载时可接受短暂阻塞)
        QThreadPool::globalInstance()->waitForDone(3000);
    }

    // ---- IProtocolParserPlugin ----
    std::string protocol_id() const override { return "COVERAGE"; }
    bplc_plugin::IParserInstance* create_parser() override {
        return new CoverageParser(&m_model);
    }

    // ---- IGraphicsPlugin ----
    bool has_graphics() const override { return true; }
    void preferred_size(int* w, int* h) const override {
        *w = 760;
        *h = 600;
    }
    void set_dark(bool dark) override { m_dark = dark; }
    void set_redraw_callback(std::function<void()> cb) override {
        m_redraw_cb = std::move(cb);
    }

    bool render_png(int w, int h, std::string* png,
                    std::string* error) override {
        QImage img(w, h, QImage::Format_ARGB32);
        img.fill(Qt::white);
        QPainter p(&img);
        p.setRenderHint(QPainter::Antialiasing);
        paint(&p, w, h);
        p.end();
        QBuffer buf;
        if (!buf.open(QIODevice::WriteOnly) || !img.save(&buf, "PNG")) {
            *error = "PNG encode failed";
            return false;
        }
        png->assign(buf.data().constData(), size_t(buf.data().size()));
        return true;
    }

    void paint(QPainter* p, int w, int h) {
        QMutexLocker lk(&m_model.mutex);
        p->setRenderHint(QPainter::Antialiasing, true);
        p->setRenderHint(QPainter::TextAntialiasing, true);
        p->fillRect(0, 0, w, h, c_bg());
        QFont f = cov_font(13, true);
        p->setFont(f);

        const quint16 center = m_model.center_tei;
        const QVector<quint16> nbrs =
            center ? m_model.display_neighbors() : QVector<quint16>();
        const QVector<quint16> inbound =
            center ? m_model.inbound_neighbors(center) : QVector<quint16>();

        // 布局划分:右侧面板 + 底部说明 + 左侧画布
        // 面板宽度随总宽自适应,窄窗口时保证左侧画布至少 ~118px 可画
        const int panel_w = qMin(300, qMax(150, int(w * 0.34)));
        const int map_w = w - panel_w;
        const int header_h = 52;
        const int footer_h = 32;

        // 标题(顶部横跨)
        p->setPen(c_text());
        p->drawText(14, 26,
                    QStringLiteral("信号覆盖 Coverage · 共 %1 个节点 Nodes")
                        .arg(m_model.nodes.size()));
        f.setPixelSize(10);
        f.setBold(false);
        p->setFont(f);
        p->setPen(c_dim());
        int both = 0;
        for (quint16 t : nbrs)
            if (m_model.is_bidirectional(center, t)) ++both;
        // 全网统计(还原网页 stats):平均邻居数 + 全网链路双向/单向
        int total_nbr = 0, total_links = 0, bidir_links = 0;
        QSet<QPair<quint16, quint16>> seen;
        for (auto it = m_model.nodes.constBegin();
             it != m_model.nodes.constEnd(); ++it) {
            total_nbr += it->neighbors.size();
            for (quint16 nb : it->neighbors) {
                const auto key = qMakePair(qMin(it.key(), nb), qMax(it.key(), nb));
                if (seen.contains(key)) continue;
                seen.insert(key);
                ++total_links;
                if (m_model.is_bidirectional(it.key(), nb)) ++bidir_links;
            }
        }
        const double avg_nbr =
            m_model.nodes.isEmpty() ? 0.0
                                    : double(total_nbr) / m_model.nodes.size();
        p->drawText(14, 44,
                    QStringLiteral("选中 TEI %1 · 邻居 %2 · 双向 %3 · 单向 %4 · "
                                   "全网 %5 节点 · 链路 %6(%7 双向) · 平均邻居 %8")
                        .arg(center)
                        .arg(nbrs.size())
                        .arg(both)
                        .arg(inbound.size())
                        .arg(m_model.nodes.size())
                        .arg(total_links)
                        .arg(bidir_links)
                        .arg(QString::number(avg_nbr, 'f', 1)));

        // 一键适应视图按钮(右上角):复位缩放/平移,找回整张图
        m_fit_rect = QRectF(w - 128, 8, 118, 26);
        p->setPen(c_border());
        p->setBrush(c_hover_bg());
        p->drawRoundedRect(m_fit_rect, 4, 4);
        p->setPen(c_accent());
        {
            QFont bf = cov_font(10, true);
            p->setFont(bf);
            p->drawText(m_fit_rect, Qt::AlignCenter,
                        QStringLiteral("适应视图 Fit"));
        }
        p->setFont(f);
        p->setPen(c_dim());

        if (!center) {
            p->setPen(c_dim());
            f.setPixelSize(12);
            p->setFont(f);
            p->drawText(QRect(0, 0, w, h), Qt::AlignCenter,
                        QStringLiteral("等待发现列表…\nWaiting for discover list…"));
            return;
        }

        // 异步 MDS 结果回收(GUI 线程,持 model 锁,永不阻塞):
        // 工作线程算完把结果放进 m_pending_layout,这里取出来。
        // 竞争处理:
        // - gen == 当前代:采用,更新缓存,清脏标记
        // - gen != 当前代(过期):丢弃;若仍有新变化等待(dirty),补派发一次
        // - m_layout_computing 在消费后清零,保证单任务在飞
        CoverageLayout layout;
        {
            auto& pend = m_model.m_pending_layout;
            const int cur_gen = m_model.layout_gen.loadAcquire();
            if (pend.has) {
                if (pend.gen == cur_gen) {
                    m_model.m_layout_cache = std::move(pend.layout);
                    m_model.m_layout_dirty = false;
                }
                pend.has = false;
                pend.gen = -1;
                pend.layout = CoverageLayout();
                // 仅在真正消费到结果时才清零:任务还在跑时保持 true,
                // 否则 render 会重复派发(多个任务并发重算同一布局,抢 CPU)。
                m_model.m_layout_computing = false;
            }
            layout = m_model.m_layout_cache;  // 深拷贝,锁外安全使用
        }
        // 若消费后仍有脏数据(worker 跑的时候又有节点变化),补派发
        // 注意:此处仍在 render 的 lk 作用域内,需先解锁再派发
        bool need_redispatch = false;
        CoverageModel::LayoutSnapshot redispatch_snap;
        int redispatch_gen = -1;
        if (m_model.m_layout_dirty && !m_model.m_layout_computing) {
            m_model.m_layout_computing = true;
            redispatch_snap = m_model.snapshot_for_layout();
            redispatch_gen = m_model.layout_gen.loadAcquire();
            need_redispatch = true;
        }
        if (need_redispatch) {
            auto cb = m_model.m_dispatch_cb;
            lk.unlock();
            if (cb) cb(std::move(redispatch_snap), redispatch_gen);
            lk.relock();
        }
        if (layout.pos.isEmpty() || !layout.pos.contains(center)) {
            p->setPen(c_dim());
            f.setPixelSize(12);
            p->setFont(f);
            p->drawText(QRect(0, 0, w, h), Qt::AlignCenter,
                        QStringLiteral("等待发现列表…\nWaiting for discover list…"));
            return;
        }

        // fit:布局包围盒适配画布,叠加用户缩放/平移
        double minx = 1e18, miny = 1e18, maxx = -1e18, maxy = -1e18;
        for (auto it = layout.pos.constBegin(); it != layout.pos.constEnd(); ++it) {
            const double r = layout.radius.value(it.key(), 0.0);
            minx = qMin(minx, it->x() - r);
            miny = qMin(miny, it->y() - r);
            maxx = qMax(maxx, it->x() + r);
            maxy = qMax(maxy, it->y() + r);
        }
        double bw = maxx - minx;
        double bh = maxy - miny;
        // 单节点(或极小包围盒):不用 1x1 盒去 fit(会铺满画布),给合理默认尺寸
        if (layout.pos.size() <= 1 || bw < 20.0 || bh < 20.0) {
            bw = qMax(bw, 200.0);
            bh = qMax(bh, 200.0);
        }
        const int map_h = h - header_h - footer_h;
        const double pad = 40.0;
        const double fit_k =
            qMin((map_w - 2 * pad) / bw, (map_h - 2 * pad) / bh) * m_zoom;
        const double lcx = (minx + maxx) / 2.0;
        const double lcy = (miny + maxy) / 2.0;
        const double map_cx = map_w / 2.0;
        const double map_cy = header_h + map_h / 2.0;

        m_node_pos.clear();
        for (auto it = layout.pos.constBegin(); it != layout.pos.constEnd(); ++it) {
            m_node_pos[it.key()] =
                QPointF((it->x() - lcx) * fit_k + map_cx + m_pan_x,
                        (it->y() - lcy) * fit_k + map_cy + m_pan_y);
        }
        auto scr_r = [&](quint16 t) {
            return layout.radius.value(t, 0.0) * fit_k;
        };

        // 0. 背景网格(对齐 HTML drawMap)
        {
            // step 自适应:保证屏距 ≥28px。
            // 注:不用 `while (step*fit_k<28.0) step*=2.0` —— 该浮点 while 会触发
            // MinGW 13.1.0 编译器的优化 bug,产物 DLL 加载失败(exit 127)。
            // 改用带次数上限的 for,语义相同(step 最多翻 16 次到 3.2M)。
            double step = 50.0;
            for (int k = 0; k < 16 && step * fit_k < 28.0; ++k)
                step *= 2.0;
            p->setPen(QPen(c_grid(), 1));
            const double off_x = map_cx + m_pan_x;
            const double off_y = map_cy + m_pan_y;
            const double xs = qFloor((-off_x / fit_k) / step) * step;
            const double xe = (map_w - off_x) / fit_k;
            for (double wx = xs; wx <= xe; wx += step) {
                const double sx = wx * fit_k + off_x;
                p->drawLine(QPointF(sx, header_h), QPointF(sx, h - footer_h));
            }
            const double ys = qFloor((-off_y / fit_k) / step) * step;
            const double ye = (h - footer_h - off_y) / fit_k;
            for (double wy = ys; wy <= ye; wy += step) {
                const double sy = wy * fit_k + off_y;
                if (sy < header_h) continue;
                p->drawLine(QPointF(0, sy), QPointF(map_w, sy));
            }
        }

        // 1. 全网父子连线(箭头,子→父)
        p->setBrush(Qt::NoBrush);
        const QColor faint = c_dim();
        for (auto it = m_model.parent_of.constBegin();
             it != m_model.parent_of.constEnd(); ++it) {
            const quint16 ch = it.key(), pa = it.value();
            if (ch == pa) continue;
            if (!m_node_pos.contains(ch) || !m_node_pos.contains(pa)) continue;
            draw_arrow(p, m_node_pos[ch], m_node_pos[pa],
                       6.0 * m_zoom, 8.0 * m_zoom, faint, 1.5, 9.0);
        }

        // 1b. 选中中心父子连线高亮(颜色=中心→邻居传输质量,盖在 faint 上)
        for (quint16 t : nbrs) {
            const quint16 pa = m_model.parent_of.value(t, 0);
            const bool t_is_child = (pa == center);
            const bool t_is_parent = (m_model.parent_of.value(center, 0) == t);
            if (!t_is_child && !t_is_parent) continue;
            if (!m_node_pos.contains(t)) continue;
            const int r = m_model.link_rate(center, t);
            QColor c = rate_color(r);
            c.setAlpha(255);
            if (t_is_child)
                draw_arrow(p, m_node_pos[t], m_node_pos[center],
                           10.0 * m_zoom, 13.0 * m_zoom, c, 3.0, 16.0);
            else
                draw_arrow(p, m_node_pos[center], m_node_pos[t],
                           13.0 * m_zoom, 10.0 * m_zoom, c, 3.0, 16.0);
        }

        // 2. 各节点覆盖圈(HTML 风格:ink 蓝填充+描边,单向略强调)
        const QSet<quint16> inb_set(inbound.begin(), inbound.end());
        for (auto it = layout.pos.constBegin(); it != layout.pos.constEnd(); ++it) {
            const quint16 t = it.key();
            if (t == center) continue;
            const double r = scr_r(t);
            if (r <= 0) continue;
            const bool h = inb_set.contains(t);
            QColor fill = c_ink();
            fill.setAlpha(h ? 12 : 7);
            QColor stroke = c_ink();
            stroke.setAlpha(h ? 150 : 55);
            p->setBrush(fill);
            p->setPen(QPen(stroke, h ? 1.3 : 1.0));
            p->drawEllipse(m_node_pos[t], r, r);
        }

        // 3. 中心节点覆盖圈(accent 橙,实线)
        {
            const double r = scr_r(center);
            QColor fill = c_accent();
            fill.setAlpha(25);
            p->setBrush(fill);
            p->setPen(QPen(c_accent(), 2.0));
            if (r > 0) p->drawEllipse(m_node_pos[center], r, r);
        }

        // 4. 节点(HTML 风格:选中橙 / 邻居 near→far 渐变 / 单向空心 / 默认 ink / CCO 方块)
        f.setPixelSize(10);
        p->setFont(f);
        const double dRef = 120.0;  // 距离归一化参考(未知距离=120)
        for (auto it = layout.pos.constBegin(); it != layout.pos.constEnd(); ++it) {
            const quint16 t = it.key();
            if (t == center) continue;
            const bool is_nbr = nbrs.contains(t);
            const bool is_inb = inb_set.contains(t);
            QColor fill, stroke = c_ink();
            double rad = 6.0;
            int label_rate = -2;
            if (is_nbr) {
                const double tt =
                    qBound(0.0, m_model.est_distance(center, t) / dRef, 1.0);
                fill = mix_color(c_near(), c_far(), tt);
                stroke = c_ink();
                rad = 7.5;
                label_rate = m_model.link_rate(center, t);
            } else if (is_inb) {
                fill = c_bg();       // 空心:背景色填充 + accent 描边
                stroke = c_accent();
                rad = 6.0;
            } else {
                fill = c_ink();
                fill.setAlpha(150);
                label_rate = m_model.nodes[t].avg_rate();
            }
            draw_node(p, t, rad * m_zoom, fill, stroke, t == m_hover_tei,
                      (t == 1), false, label_rate);
        }
        draw_node(p, center, 8.5 * m_zoom, c_accent(), c_ink(), true,
                  (center == 1), true, -2);

        // 图例(画布左上角,横排,对齐 HTML legend)
        const struct { QColor c; bool hollow; bool square; const char* zh; const char* en; } legend[] = {
            { c_accent(), false, false, "选中", "selected" },
            { c_near(),  false, false, "邻居", "neighbor" },
            { c_accent(), true,  false, "单向", "one-way" },
            { c_ink(),   false, true,  "CCO", "CCO" },
        };
        f.setPixelSize(9);
        p->setFont(f);
        const QFontMetrics lfm(f);
        QStringList ltexts;
        for (const auto& e : legend)
            ltexts << QString::fromUtf8(e.zh) + QStringLiteral(" ") +
                          QString::fromUtf8(e.en);
        {
            int lx = 14, ly = header_h + 14;
            for (int i = 0; i < 4; ++i) {
                if (legend[i].square) {
                    p->setPen(Qt::NoPen);
                    p->setBrush(legend[i].c);
                    p->drawRect(QRectF(lx + 1, ly - 7, 6, 6));
                } else if (legend[i].hollow) {
                    p->setPen(QPen(legend[i].c, 1.2));
                    p->setBrush(Qt::NoBrush);
                    p->drawEllipse(QPoint(lx + 4, ly - 3), 4, 4);
                } else {
                    p->setPen(Qt::NoPen);
                    p->setBrush(legend[i].c);
                    p->drawEllipse(QPoint(lx + 4, ly - 3), 4, 4);
                }
                p->setPen(c_dim());
                p->drawText(lx + 12, ly, ltexts[i]);
                lx += 12 + lfm.horizontalAdvance(ltexts[i]) + 14;
            }
        }

        // 悬停信息框(仅画布区域)
        if (m_hover_tei && m_model.nodes.contains(m_hover_tei))
            draw_hover_box(p, map_w, h);

        // 右侧面板:选中节点信息 + 邻居表格 + 单向说明
        draw_side_panel(p, panel_w, map_w, header_h, h - footer_h,
                        center, nbrs, inbound, layout);

        // 底部说明
        draw_footer(p, w, h, footer_h);
    }

    bool handle_event(const uint8_t* event, size_t event_len) override {
        pbmsg::GraphicsEvent pe;
        if (!pe.ParseFromArray(event, int(event_len))) return false;
        struct Ev {
            int type, x, y, button, delta_y;
        } e{int(pe.type()), pe.x(), pe.y(), pe.button(), pe.delta_y()};
        QMutexLocker lk(&m_model.mutex);
        if (e.type == pbmsg::GRAPHICS_EVENT_WHEEL) {
            // 下拉框展开时:滚轮滚动节点列表而非缩放画布
            if (m_dropdown_open) {
                m_dropdown_scroll += (e.delta_y > 0 ? -3 : 3);
                return true;
            }
            // 滚轮缩放(以鼠标位置为中心,对齐 js-topo)
            const double f = e.delta_y > 0 ? 1.15 : (1.0 / 1.15);
            const double nz = qBound(0.3, m_zoom * f, 4.0);
            const double k = nz / m_zoom;
            m_pan_x = e.x - (e.x - m_pan_x) * k;
            m_pan_y = e.y - (e.y - m_pan_y) * k;
            m_zoom = nz;
            return true;
        }
        if (e.type == pbmsg::GRAPHICS_EVENT_MOUSE_MOVE) {
            if (m_dragging) {
                m_pan_x = m_drag_pan_x + (e.x - m_drag_start.x());
                m_pan_y = m_drag_pan_y + (e.y - m_drag_start.y());
                return true;
            }
            const quint16 hit = hit_test(QPointF(e.x, e.y));
            if (hit != m_hover_tei) {
                m_hover_tei = hit;
                m_hover_pos = QPointF(e.x, e.y);
                return true;
            }
            if (hit) { m_hover_pos = QPointF(e.x, e.y); return true; }
            return false;
        }
        if (e.type == pbmsg::GRAPHICS_EVENT_MOUSE_PRESS && e.button == 1) {
            // 适应视图按钮:复位缩放/平移
            if (m_fit_rect.contains(QPointF(e.x, e.y))) {
                m_zoom = 1.0;
                m_pan_x = 0.0;
                m_pan_y = 0.0;
                return true;
            }
            // 0. 下拉框本体:点击切换展开/收起
            if (m_dropdown_rect.contains(QPointF(e.x, e.y))) {
                m_dropdown_open = !m_dropdown_open;
                return true;
            }
            // 0b. 下拉列表项:点击切换选中并收起
            if (m_dropdown_open) {
                for (const auto& item : m_dropdown_items) {
                    if (item.second.contains(QPointF(e.x, e.y))) {
                        if (item.first != m_model.center_tei)
                            m_model.center_tei = item.first;
                        m_dropdown_open = false;
                        return true;
                    }
                }
            }
            // 1. 先命中右侧面板的邻居表格行(点击切换选中)
            for (const auto& row : m_table_rows) {
                if (row.second.contains(QPointF(e.x, e.y))) {
                    if (row.first != m_model.center_tei) {
                        m_model.center_tei = row.first;
                        return true;
                    }
                    return false;
                }
            }
            // 再命中画布节点
            const quint16 hit = hit_test(QPointF(e.x, e.y));
            if (hit && hit != m_model.center_tei) {
                m_model.center_tei = hit;
                return true;
            }
            if (!hit) {
                // 空白处按下:开始拖拽平移
                m_dragging = true;
                m_drag_start = QPointF(e.x, e.y);
                m_drag_pan_x = m_pan_x;
                m_drag_pan_y = m_pan_y;
            }
            return false;
        }
        if (e.type == pbmsg::GRAPHICS_EVENT_MOUSE_RELEASE) {
            if (m_dragging) {
                m_dragging = false;
                return true;
            }
        }
        return false;
    }

private:
    // 异步 MDS 线程安全成员(GUI 线程与工作线程共享,见 CoverageModel 注释)
    std::atomic<bool> m_mds_alive{true};  ///< false=正在关闭,工作线程丢弃结果
    std::function<void()> m_redraw_cb;    ///< 宿主重绘回调(GUI 线程调用)

    // 主题颜色(跟随主界面深/浅)
    // 主题颜色:严格对齐主界面 theme.cpp 的 dark/light palette
    // (深 #19232D/#DFE1E2/#455364/#346792;浅 #f0f0f0/#202020/#3d6f9f)
    QColor c_bg() const { return m_dark ? QColor(0x19,0x23,0x2d) : QColor(0xf0,0xf0,0xf0); }
    QColor c_text() const { return m_dark ? QColor(0xdf,0xe1,0xe2) : QColor(0x20,0x20,0x20); }
    QColor c_dim() const { return m_dark ? QColor(0x78,0x8d,0x9c) : QColor(0x60,0x60,0x60); }
    QColor c_border() const { return m_dark ? QColor(0x45,0x53,0x64) : QColor(0xc0,0xc0,0xc0); }
    QColor c_border2() const { return m_dark ? QColor(0x37,0x41,0x4f) : QColor(0xd8,0xd8,0xd8); }
    QColor c_hover_bg() const { return m_dark ? QColor(0x22,0x30,0x3c) : QColor(0xff,0xff,0xff); }
    // 节点/圈配色严格对齐 hplc-coverage.html 的 CSS 变量(深浅两套)
    QColor c_accent() const { return m_dark ? QColor(0xff,0x8f,0x52) : QColor(0xd2,0x49,0x0c); }  // --accent 橙(选中)
    QColor c_ink() const { return m_dark ? QColor(0x78,0xb6,0xec) : QColor(0x1d,0x4e,0x7a); }     // --ink 蓝(圈/默认节点)
    QColor c_near() const { return m_dark ? QColor(0x3f,0xcd,0xbb) : QColor(0x0a,0x7c,0x73); }    // --near 绿(近)
    QColor c_far() const { return m_dark ? QColor(0x3a,0x4c,0x59) : QColor(0xbf,0xcb,0xd4); }     // --far 灰(远)
    QColor c_grid() const { return m_dark ? QColor(0x1b,0x2a,0x34) : QColor(0xdf,0xe5,0xe9); }    // --grid 网格线
    QColor c_panel() const { return m_dark ? QColor(0x15,0x21,0x2b) : QColor(0xf8,0xfa,0xfb); }
    QColor c_footer_bg() const { return m_dark ? QColor(0x11,0x1c,0x25) : QColor(0xe8,0xea,0xeb); }
    QColor c_good() const { return m_dark ? QColor(0x3f,0xcd,0xbb) : QColor(0x0a,0x7c,0x73); }
    QColor c_warn() const { return m_dark ? QColor(0xe3,0xa6,0x50) : QColor(0xa3,0x5f,0x0a); }

    void draw_node(QPainter* p, quint16 tei, double radius, const QColor& fill,
                   const QColor& stroke, bool highlight, bool cco = false,
                   bool is_center = false, int label_rate = -2) {
        const QPointF pos = m_node_pos.value(tei);
        if (highlight) {
            p->setPen(QPen(c_text(), 1.2));
            p->setBrush(Qt::NoBrush);
            p->drawEllipse(pos, radius + 3, radius + 3);
        }
        p->setPen(QPen(stroke, 1.3));
        p->setBrush(fill);
        if (cco)   // CCO 用方块(对齐 HTML rect)
            p->drawRect(QRectF(pos.x() - radius, pos.y() - radius,
                               2 * radius, 2 * radius));
        else
            p->drawEllipse(pos, radius, radius);
        // TEI 编号画在点上方
        p->setPen(c_text());
        QFont f = cov_font(10, true);
        p->setFont(f);
        p->drawText(QRectF(pos.x() - 20, pos.y() - radius - 20, 40, 16),
                    Qt::AlignCenter, QString::number(tei));
        if (!is_center) {
            // label_rate=-2:用节点自身平均;调用方可传入链路质量
            const int rate = (label_rate <= -2)
                                 ? m_model.nodes[tei].avg_rate()
                                 : label_rate;
            f.setBold(false);
            p->setFont(f);
            p->drawText(QRectF(pos.x() - 20, pos.y() + radius + 4, 40, 16),
                        Qt::AlignCenter,
                        rate >= 0 ? QStringLiteral("%1%").arg(rate)
                                  : QStringLiteral("?"));
        }
    }

    /// @brief 画子→父方向箭头:线段起止避开两端圆点,箭尖指向父节点边缘
    static void draw_arrow(QPainter* p, const QPointF& from, const QPointF& to,
                           double from_r, double to_r, const QColor& color,
                           double width, double head_len = 7.0) {
        const QPointF d = to - from;
        const double len = std::hypot(d.x(), d.y());
        if (len < from_r + to_r + head_len + 4.0) return;  // 太近不画
        const QPointF u(d.x() / len, d.y() / len);
        const QPointF n(-u.y(), u.x());
        const QPointF a = from + u * (from_r + 2.0);
        const QPointF tip = to - u * (to_r + 1.5);
        const QPointF bc = tip - u * head_len;  // 箭头底边中心
        const double hw = head_len * 0.5;       // 半宽:宽箭头更醒目
        p->setPen(QPen(color, width));
        p->drawLine(a, bc + u);
        QPolygonF poly;
        poly << tip << (bc + n * hw) << (bc - n * hw);
        const QBrush old_brush = p->brush();
        p->setPen(Qt::NoPen);
        p->setBrush(color);
        p->drawPolygon(poly);
        p->setBrush(old_brush);
    }

    void draw_hover_box(QPainter* p, int w, int h) {
        const CoverageNode& nd = m_model.nodes[m_hover_tei];
        QStringList lines;
        lines << QStringLiteral("TEI %1%2").arg(nd.tei)
                      .arg(nd.tei == kTeiCco ? QStringLiteral(" (CCO)") : QString());
        lines << QStringLiteral("MAC %1").arg(
            nd.mac ? format_mac(nd.mac) : QStringLiteral("-"));
        lines << QStringLiteral("邻居 Neighbors: %1").arg(nd.neighbors.size());
        lines << QStringLiteral("上行 Up: %1  下行 Down: %2")
                     .arg(nd.up_rate >= 0 ? QStringLiteral("%1%").arg(nd.up_rate)
                                          : QStringLiteral("?"))
                     .arg(nd.down_rate >= 0
                              ? QStringLiteral("%1%").arg(nd.down_rate)
                              : QStringLiteral("?"));
        QFont f = cov_font(10);
        p->setFont(f);
        const QFontMetrics fm(f);
        int bw = 0;
        for (const QString& s : lines)
            bw = qMax(bw, fm.horizontalAdvance(s));
        bw += 20;
        const int bh = lines.size() * 18 + 14;
        qreal bx = m_hover_pos.x() + 16, by = m_hover_pos.y() + 16;
        if (bx + bw > w) bx = m_hover_pos.x() - bw - 12;
        if (by + bh > h) by = m_hover_pos.y() - bh - 12;
        p->setPen(c_border());
        p->setBrush(c_hover_bg());
        p->drawRoundedRect(QRectF(bx, by, bw, bh), 6, 6);
        p->setPen(c_text());
        for (int i = 0; i < lines.size(); ++i)
            p->drawText(QPointF(bx + 10, by + 20 + i * 18), lines[i]);
    }

    /// @brief 右侧面板:选中节点信息 + 邻居表格 + 单向节点说明(还原网页 aside)
    void draw_side_panel(QPainter* p, int panel_w, int px, int py, int pb,
                         quint16 center, const QVector<quint16>& nbrs,
                         const QVector<quint16>& inbound,
                         const CoverageLayout& layout) {
        // 面板背景 + 左边分隔线
        p->fillRect(px, py, panel_w, pb - py, c_panel());
        p->setPen(c_border());
        p->drawLine(px, py, px, pb);

        QFont f = cov_font(11);
        p->setFont(f);
        int y = py + 14;

        // 「查看节点」下拉框(对齐 HTML 的 select)
        m_dropdown_rect = QRectF(px + 12, y, panel_w - 24, 22);
        p->setPen(c_border());
        p->setBrush(c_hover_bg());
        p->drawRoundedRect(m_dropdown_rect, 4, 4);
        p->setPen(c_text());
        p->drawText(QRectF(px + 18, y, panel_w - 60, 22),
                    Qt::AlignVCenter | Qt::AlignLeft,
                    QStringLiteral("查看节点 View: TEI %1").arg(center));
        p->setPen(c_dim());
        p->drawText(QRectF(px + panel_w - 34, y, 22, 22), Qt::AlignCenter,
                    m_dropdown_open ? QStringLiteral("▲") : QStringLiteral("▼"));
        y += 40;  // 下拉框高 22,留足间距避免与下方"选中节点"标题重叠

        // 展开的节点列表(覆盖在面板上部)
        if (m_dropdown_open) {
            m_dropdown_items.clear();
            QVector<quint16> all;
            for (auto it = m_model.nodes.constBegin();
                 it != m_model.nodes.constEnd(); ++it)
                all.append(it.key());
            std::sort(all.begin(), all.end());
            const int row_h = 18;
            // 节点过多(>100)时列表溢出面板:最多显示 16 行,滚轮滚动查看其余。
            const int max_visible = 16;
            const int total = all.size();
            m_dropdown_scroll =
                qBound(0, m_dropdown_scroll, qMax(0, total - max_visible));
            const int end = qMin(total, m_dropdown_scroll + max_visible);
            for (int idx = m_dropdown_scroll; idx < end; ++idx) {
                const quint16 t = all[idx];
                const QRectF row(px + 12, y, panel_w - 24, row_h);
                m_dropdown_items.append(qMakePair(t, row));
                if (t == center)
                    p->fillRect(row, c_accent());
                p->setPen(c_text());
                p->drawText(row.adjusted(6, 0, -4, 0), Qt::AlignVCenter,
                            QStringLiteral("TEI %1%2")
                                .arg(t)
                                .arg(t == 1 ? QStringLiteral(" (CCO)")
                                            : QString()));
                y += row_h;
            }
            // 有更多项时画滚动指示(右上角)
            if (total > max_visible) {
                p->setPen(c_dim());
                const QString hint = QStringLiteral("… %1-%2 / %3 (滚轮 Scroll)")
                                         .arg(m_dropdown_scroll + 1)
                                         .arg(end)
                                         .arg(total);
                p->drawText(QRectF(px + 12, y, panel_w - 24, 16),
                            Qt::AlignVCenter | Qt::AlignRight, hint);
                y += 16;
            }
            // 列表后留足间距:下方「选中节点」标题是 14px 粗体(CJK 字体 ascent ≈ 13px),
            // 原 y += 6 会让标题顶部回落到列表最后一项之上,与 TEI1(CCO) 标题重叠。
            y += 22;
        }

        // 选中节点信息
        const CoverageNode& nd = m_model.nodes[center];
        p->setPen(c_text());
        f.setBold(true);
        f.setPixelSize(14);
        p->setFont(f);
        p->drawText(px + 14, y,
                    QStringLiteral("TEI %1%2")
                        .arg(center)
                        .arg(center == 1 ? QStringLiteral(" (CCO)")
                                         : QStringLiteral(" (STA)")));
        y += 20;

        f.setBold(false);
        f.setPixelSize(10);
        p->setFont(f);
        p->setPen(c_dim());
        p->drawText(px + 14, y,
                    QStringLiteral("MAC %1").arg(nd.mac ? format_mac(nd.mac)
                                                        : QStringLiteral("-")));
        y += 18;

        // kv:邻居数 / 圈半径 / 双向
        const double radius = layout.radius.value(center, 0.0);
        int both = 0;
        for (quint16 t : nbrs)
            if (m_model.is_bidirectional(center, t)) ++both;
        p->setPen(c_text());
        p->drawText(px + 14, y,
                    QStringLiteral("邻居 %1 · 圈半径 %2 · 双向 %3/%4")
                        .arg(nbrs.size())
                        .arg(int(radius))
                        .arg(both)
                        .arg(nbrs.size()));
        y += 24;

        // 表格标题
        p->setPen(c_dim());
        f.setBold(true);
        f.setPixelSize(9);
        p->setFont(f);
        p->drawText(px + 12, y, QStringLiteral("邻居列表 Neighbors"));
        y += 4;
        p->drawLine(px + 10, y, px + panel_w - 10, y);
        y += 12;

        // 表头
        const int cx1 = px + 10;    // TEI
        const int cx2 = px + 64;    // 帧数
        const int cx3 = px + 104;   // 成功率
        const int cx4 = px + 152;   // 距离
        const int cx5 = px + 192;   // 关系
        p->drawText(cx1, y, QStringLiteral("TEI"));
        p->drawText(cx2, y, QStringLiteral("帧"));
        p->drawText(cx3, y, QStringLiteral("成功率"));
        p->drawText(cx4, y, QStringLiteral("距离"));
        p->drawText(cx5, y, QStringLiteral("关系"));
        y += 4;
        p->drawLine(px + 10, y, px + panel_w - 10, y);
        y += 11;

        // 表格行(按估算距离由近及远)
        QVector<quint16> sorted = nbrs;
        std::sort(sorted.begin(), sorted.end(), [&](quint16 a, quint16 b) {
            return m_model.est_distance(center, a) <
                   m_model.est_distance(center, b);
        });
        f.setBold(false);
        f.setPixelSize(9);
        p->setFont(f);
        m_table_rows.clear();
        const int row_h = 15;
        for (quint16 t : sorted) {
            const int cnt = m_model.discover_cnt.value(qMakePair(center, t), 0);
            const int rate = m_model.link_rate(center, t);
            const double d = m_model.est_distance(center, t);
            const bool mutual = m_model.is_bidirectional(center, t);
            p->setPen(c_text());
            p->drawText(cx1, y, QStringLiteral("#%1").arg(t));
            p->setPen(c_dim());
            p->drawText(cx2, y, QString::number(cnt));
            p->setPen(rate >= 0 ? rate_color(rate) : c_dim());
            p->drawText(cx3, y,
                        rate >= 0 ? QStringLiteral("%1%").arg(rate)
                                  : QStringLiteral("?"));
            p->drawText(cx4, y, QStringLiteral("%1m").arg(int(d)));
            p->setPen(mutual ? c_good() : c_warn());
            p->drawText(cx5, y, mutual ? QStringLiteral("↔ 双向")
                                       : QStringLiteral("→ 单向"));
            m_table_rows.append(
                qMakePair(t, QRectF(px + 8, y - 11, panel_w - 16, row_h)));
            y += row_h;
        }
        if (sorted.isEmpty()) {
            p->setPen(c_dim());
            p->drawText(px + 12, y, QStringLiteral("该节点没有发现任何邻居"));
            y += 16;
        }

        // 单向节点说明
        y += 8;
        p->setPen(c_dim());
        f.setPixelSize(9);
        p->setFont(f);
        const QString inb_text =
            inbound.isEmpty()
                ? QStringLiteral("所有听到我的节点也都在我的发现列表里")
                : QStringLiteral("听到我但我没听到的节点(单向):%1")
                      .arg([&]() {
                          QStringList s;
                          for (quint16 t : inbound)
                              s << QStringLiteral("#%1").arg(t);
                          return s.join(QStringLiteral("、"));
                      }());
        p->drawText(QRectF(px + 12, y, panel_w - 24, pb - y - 8),
                    Qt::TextWordWrap, inb_text);
    }

    /// @brief 底部说明条(还原网页底部 note)
    void draw_footer(QPainter* p, int w, int h, int footer_h) {
        const int fy = h - footer_h;
        p->fillRect(0, fy, w, footer_h, c_footer_bg());
        p->setPen(c_border());
        p->drawLine(0, fy, w, fy);
        p->setPen(c_dim());
        QFont f = cov_font(9);
        p->setFont(f);
        p->drawText(QRect(0, fy + 2, w, footer_h - 4), Qt::AlignCenter,
                    QStringLiteral("MDS 布局还原 · 圈内为该节点能听到的邻居 · "
                                   "实线=双向 / 虚线=单向 · 点击节点或右侧表格切换选中 · "
                                   "滚轮缩放 / 拖拽平移"));
    }

    quint16 hit_test(const QPointF& pt) const {
        const double r = 18.0 * m_zoom;
        for (auto it = m_node_pos.constBegin();
             it != m_node_pos.constEnd(); ++it) {
            const double dx = pt.x() - it->x();
            const double dy = pt.y() - it->y();
            if (dx * dx + dy * dy <= r * r) return it.key();
        }
        return 0;
    }

    CoverageModel m_model;
    QMap<quint16, QPointF> m_node_pos;  ///< 本次 render 的节点屏幕坐标(命中测试用)
    QVector<QPair<quint16, QRectF>> m_table_rows;  ///< 右侧邻居表格行矩形(点击切换选中)
    bool m_dropdown_open = false;                  ///< 「查看节点」下拉框是否展开
    QRectF m_dropdown_rect;                        ///< 下拉框本体矩形(点击切换展开)
    QRectF m_fit_rect;                             ///< 「适应视图」按钮矩形(点击复位缩放/平移)
    QVector<QPair<quint16, QRectF>> m_dropdown_items;  ///< 下拉列表项矩形
    int m_dropdown_scroll = 0;  ///< 下拉列表滚动偏移(行,>100 节点时滚轮滚动)
    quint16 m_hover_tei = 0;
    QPointF m_hover_pos;

    // 视图变换(缩放/平移):对齐 js-topo 的交互能力
    double m_zoom = 1.0;      ///< 用户缩放因子(滚轮)
    double m_pan_x = 0.0;     ///< 平移偏移(拖拽)
    double m_pan_y = 0.0;
    QPointF m_drag_start;     ///< 拖拽起点(屏幕坐标)
    double m_drag_pan_x = 0.0, m_drag_pan_y = 0.0;  ///< 拖拽开始时的平移
    bool m_dragging = false;
    bool m_dark = true;       ///< 界面主题(深色?跟随主界面)
};

}  // namespace

BPLC_PLUGIN_EXPORT bplc_plugin::IPlugin* bplc_create_plugin() {
    return new CoveragePlugin();
}
BPLC_PLUGIN_EXPORT void bplc_destroy_plugin(bplc_plugin::IPlugin* p) {
    delete p;
}

#include "coverage_plugin.moc"
