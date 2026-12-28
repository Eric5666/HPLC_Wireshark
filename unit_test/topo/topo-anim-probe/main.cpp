/// @file main.cpp
/// @brief 拓扑帧动画纯逻辑探针:ACK 归一/采样合并/星形布局/弧线/帧分类
/// @details 计数钉在 unit_test/ci/probe_suite.sh(p_topo_anim_probe)。
#include <QCoreApplication>
#include <QLineF>
#include <cmath>
#include <cstdio>
#include <chrono>

#include "topo_anim.h"
#include "topo_input.h"

namespace {
int g_checks = 0;
int g_failures = 0;

void check(bool ok, const char* what) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::printf("FAIL %s\n", what);
    }
}

TopoAckOutcome derive(TopoAckFamily fam, bool rf, quint8 res, quint8 status,
                      quint8 pb_num, quint8* mask, int* base) {
    TopoAckFields f;
    f.family = fam; f.is_rf = rf; f.rx_res = res;
    f.rx_status = status; f.rx_pb_num = pb_num;
    return topo_anim::derive_ack_outcome(f, *mask, *base);
}

void test_ack_derive() {
    quint8 mask = 0xFF; int base = -1;
    // 国网 2026:RxPBNum=块数-1,位图块内零位即失败,PB1 起编号
    check(derive(TopoAckFamily::Gw2026, false, 0, 0x1, 0, &mask, &base)
              == TopoAckOutcome::AllOk && mask == 0 && base == 1,
          "gw2026 1pb ok");
    check(derive(TopoAckFamily::Gw2026, false, 0, 0x5, 3, &mask, &base)
              == TopoAckOutcome::PbFailed && mask == 0xA,
          "gw2026 4pb mask PB2,PB4");
    check(derive(TopoAckFamily::Gw2026, true, 0, 0x0, 1, &mask, &base)
              == TopoAckOutcome::PbFailed && mask == 0x3,
          "gw2026 rf 2pb all failed");
    check(derive(TopoAckFamily::Gw2026, false, 0, 0x3, 1, &mask, &base)
              == TopoAckOutcome::AllOk,
          "gw2026 2pb ok ignores high zero bits");
    // 国网 2022 载波:RxRes + 位图 + 块数原值
    check(derive(TopoAckFamily::Gw2022, false, 0, 0x7, 3, &mask, &base)
              == TopoAckOutcome::AllOk && mask == 0,
          "gw2022 plc ok");
    check(derive(TopoAckFamily::Gw2022, false, 1, 0x5, 3, &mask, &base)
              == TopoAckOutcome::PbFailed && mask == 0x2,
          "gw2022 plc fail mask PB2");
    check(derive(TopoAckFamily::Gw2022, false, 1, 0x0, 0, &mask, &base)
              == TopoAckOutcome::PbFailed && mask == 0,
          "gw2022 plc fail unknown count no mask");
    check(derive(TopoAckFamily::Gw2022, false, 2, 0xF, 4, &mask, &base)
              == TopoAckOutcome::Unknown,
          "gw2022 plc reserved rxres unknown");
    // 国网 2022 无线:无位图域(填 0),只认 RxRes,不误打叉
    check(derive(TopoAckFamily::Gw2022, true, 0, 0x0, 0, &mask, &base)
              == TopoAckOutcome::AllOk && mask == 0,
          "gw2022 rf ok no bitmap");
    check(derive(TopoAckFamily::Gw2022, true, 1, 0x0, 0, &mask, &base)
              == TopoAckOutcome::PbFailed && mask == 0,
          "gw2022 rf fail no mask");
    // 南网:PB0 起编号;块数不可靠,只认最高置位以下的零位
    check(derive(TopoAckFamily::Nw, false, 0, 0x3, 9, &mask, &base)
              == TopoAckOutcome::AllOk && base == 0,
          "nw ok pb0 base");
    check(derive(TopoAckFamily::Nw, false, 1, 0x5, 9, &mask, &base)
              == TopoAckOutcome::PbFailed && mask == 0x2,
          "nw fail mask PB1");
    check(derive(TopoAckFamily::Nw, false, 1, 0x1, 9, &mask, &base)
              == TopoAckOutcome::PbFailed && mask == 0,
          "nw fail above-highest zeros not evidence");
    check(derive(TopoAckFamily::Nw, false, 7, 0xF, 9, &mask, &base)
              == TopoAckOutcome::Unknown,
          "nw reserved rxres unknown");
    // 南网无线(SPLC 第4部分 表46):无接收状态域,保留位非零不误判
    check(derive(TopoAckFamily::Nw, true, 0, 0xE, 0xF, &mask, &base)
              == TopoAckOutcome::AllOk && mask == 0,
          "nw rf reserved bits not failure");
    check(derive(TopoAckFamily::Nw, true, 1, 0xF, 0xF, &mask, &base)
              == TopoAckOutcome::PbFailed && mask == 0,
          "nw rf fail no mask");
    check(derive(TopoAckFamily::Nw, true, 7, 0xE, 0xF, &mask, &base)
              == TopoAckOutcome::Unknown,
          "nw rf reserved rxres unknown");
}

TopoFrameAnimEvent ev(TopoFrameAnimKind kind, quint16 src, quint16 dst,
                      TopoAckOutcome outcome = TopoAckOutcome::Unknown) {
    TopoFrameAnimEvent e;
    e.kind = kind; e.src_tei = src; e.dst_tei = dst; e.ack_outcome = outcome;
    return e;
}

void test_sampler() {
    using Sampler = topo_anim::AnimSampler;
    Sampler s;
    check(s.offer(ev(TopoFrameAnimKind::Data, 1, 2), 0, 600)
              == Sampler::OfferResult::Accepted, "sampler accept");
    check(s.offer(ev(TopoFrameAnimKind::Data, 1, 2), 100, 600)
              == Sampler::OfferResult::Merged
              && s.active().size() == 1
              && s.active()[0].merged_count == 2,
          "sampler same-direction merge");
    check(s.offer(ev(TopoFrameAnimKind::Data, 2, 1), 100, 600)
              == Sampler::OfferResult::Accepted,
          "sampler reverse direction separate");
    check(s.offer(ev(TopoFrameAnimKind::Data, 1, 2), 200, 600)
              == Sampler::OfferResult::Accepted,
          "sampler merge window expired");
    s.prune(1000);
    check(s.empty(), "sampler prune expired");

    // 失败帧并入同方向普通帧时升级,不被吞
    Sampler s2;
    s2.offer(ev(TopoFrameAnimKind::Ack, 5, 1, TopoAckOutcome::AllOk), 0, 600);
    TopoFrameAnimEvent fail = ev(TopoFrameAnimKind::Ack, 5, 1,
                                 TopoAckOutcome::PbFailed);
    fail.failed_pb_mask = 0x2;
    check(s2.offer(fail, 50, 600) == Sampler::OfferResult::Merged
              && Sampler::is_failure(s2.active()[0].event)
              && s2.active()[0].event.failed_pb_mask == 0x2,
          "sampler failure upgrades merged");

    // 同屏上限:普通帧丢弃,失败帧挤掉最旧普通帧
    Sampler s3;
    for (int i = 0; i < Sampler::kMaxActive; ++i)
        s3.offer(ev(TopoFrameAnimKind::Data, 1, quint16(10 + i)), 0, 60000);
    check(s3.offer(ev(TopoFrameAnimKind::Data, 1, 99), 10, 600)
              == Sampler::OfferResult::DroppedFull,
          "sampler full drops data");
    check(s3.offer(ev(TopoFrameAnimKind::Ack, 7, 1,
                      TopoAckOutcome::PbFailed), 10, 600)
              == Sampler::OfferResult::EvictedOldest
              && s3.active().size() == Sampler::kMaxActive,
          "sampler failure evicts oldest");
    bool has_fail = false, has_oldest = false;
    for (const auto& a : s3.active()) {
        if (Sampler::is_failure(a.event)) has_fail = true;
        if (a.event.dst_tei == 10) has_oldest = true;
    }
    check(has_fail && !has_oldest, "sampler eviction kept failure");

    // 中继与直发同方向不互相合并吞掉:中继帧单独成条
    Sampler s4;
    s4.offer(ev(TopoFrameAnimKind::Data, 3, 5), 0, 600);
    TopoFrameAnimEvent relay_ev = ev(TopoFrameAnimKind::Data, 3, 5);
    relay_ev.is_relay = true;
    check(s4.offer(relay_ev, 50, 600) == Sampler::OfferResult::Accepted
              && s4.active().size() == 2,
          "sampler relay not merged into direct");
    check(s4.offer(relay_ev, 80, 600) == Sampler::OfferResult::Merged
              && s4.active().size() == 2,
          "sampler relay merges with relay");
}

void test_star_and_arc() {
    // 星形径向树:0=根,1/2 为根的子节点,3/4/5 环绕 1,6/7 环绕 2
    const QVector<QPointF> pos = topo_anim::star_tree_positions(
        {-1, 0, 0, 1, 1, 1, 2, 2}, 195.0, 160.0);
    check(pos.size() == 8 && pos[0] == QPointF(0, 0), "star center");
    bool nearer_own_parent = true;
    for (int i = 3; i <= 5; ++i)
        if (QLineF(pos[i], pos[1]).length() >= QLineF(pos[i], pos[2]).length())
            nearer_own_parent = false;
    for (int i = 6; i <= 7; ++i)
        if (QLineF(pos[i], pos[2]).length() >= QLineF(pos[i], pos[1]).length())
            nearer_own_parent = false;
    check(nearer_own_parent, "star children around own parent");
    // 同父子节点与父节点同方向成簇(夹角小于直角),不串到对面分支
    bool clustered = true;
    for (int i = 3; i <= 7; ++i) {
        const int par = (i <= 5) ? 1 : 2;
        const qreal dot = pos[i].x() * pos[par].x() + pos[i].y() * pos[par].y();
        if (dot <= 0) clustered = false;
    }
    check(clustered, "star siblings clustered with parent");
    bool spaced = true;
    for (int i = 0; i < pos.size(); ++i)
        for (int j = i + 1; j < pos.size(); ++j)
            if (QLineF(pos[i], pos[j]).length() < 150.0) spaced = false;
    check(spaced, "star positions spaced");
    // 根的子节点过多时环半径外扩保弧距
    QVector<int> many(1, -1);
    for (int i = 0; i < 40; ++i) many.append(0);
    const QVector<QPointF> crowded =
        topo_anim::star_tree_positions(many, 195.0, 160.0);
    check(std::hypot(crowded[1].x(), crowded[1].y()) > 900.0,
          "star crowded ring expands");

    // 节点框不可重叠:与主窗口同口径(框 140x118 + 间隙 12,纵向压扁 0.8)
    auto no_overlap = [](const QVector<QPointF>& pts) {
        for (int i = 0; i < pts.size(); ++i)
            for (int j = i + 1; j < pts.size(); ++j)
                if (std::abs(pts[j].x() - pts[i].x()) < 152.0 - 1e-6
                    && std::abs(pts[j].y() - pts[i].y()) < 130.0 - 1e-6)
                    return false;
        return true;
    };
    auto star_pipeline = [](const QVector<int>& parents) {
        QVector<QPointF> pts =
            topo_anim::star_tree_positions(parents, 170.0, 156.0);
        for (QPointF& c : pts) c.setY(c.y() * 0.8);
        topo_anim::separate_node_overlaps(pts, 152.0, 130.0, 0);
        return pts;
    };
    // 十六节点三层(根 + 五子 + 十孙),旧口径下孙辈与父辈框相交
    const QVector<QPointF> sixteen = star_pipeline(
        {-1, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5});
    check(no_overlap(sixteen), "star sixteen nodes no overlap");
    check(sixteen[0] == QPointF(0, 0), "star separation keeps root fixed");
    // 根下六十个子节点密集环绕
    QVector<int> dense(1, -1);
    for (int i = 0; i < 60; ++i) dense.append(0);
    check(no_overlap(star_pipeline(dense)), "star dense children no overlap");
    // 根加百子节点(复核报告用例):必须零重叠
    QVector<int> hundred(1, -1);
    for (int i = 0; i < 100; ++i) hundred.append(0);
    check(no_overlap(star_pipeline(hundred)),
          "star root plus 100 children no overlap");
    // 千节点三层:零重叠并报耗时
    QVector<int> thousand(1, -1);
    for (int i = 0; i < 40; ++i) thousand.append(0);
    for (int i = 0; i < 959; ++i) thousand.append(1 + (i % 40));
    const auto t0 = std::chrono::steady_clock::now();
    const QVector<QPointF> thousand_pts = star_pipeline(thousand);
    const double ms = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - t0).count();
    std::printf("star 1000-node layout: %.1f ms\n", ms);
    check(no_overlap(thousand_pts), "star 1000 nodes no overlap");
    // 全部重合的退化输入也能分开
    QVector<QPointF> coincident(10, QPointF(0, 0));
    check(topo_anim::separate_node_overlaps(coincident, 152.0, 130.0, 0)
              && no_overlap(coincident),
          "separate coincident points");
    // 已分离的布局原样不动
    QVector<QPointF> grid_pts;
    for (int i = 0; i < 9; ++i)
        grid_pts.append(QPointF((i % 3) * 200.0, (i / 3) * 200.0));
    const QVector<QPointF> grid_before = grid_pts;
    check(topo_anim::separate_node_overlaps(grid_pts, 152.0, 130.0)
              && grid_pts == grid_before,
          "separate leaves spaced layout unchanged");

    const QPointF a(0, 0), b(400, 0);
    check(topo_anim::arc_point(a, b, 0.0) == a, "arc start");
    check(topo_anim::arc_point(a, b, 1.0) == b, "arc end");
    const QPointF mid = topo_anim::arc_point(a, b, 0.5);
    check(std::abs(mid.x() - 200.0) < 0.01 && mid.y() > 10.0,
          "arc bulges sideways");
    const QPointF mid_rev = topo_anim::arc_point(b, a, 0.5);
    check(mid_rev.y() < -10.0, "arc reverse mirrors");
    check(topo_anim::arc_point(a, a, 0.5) == a, "arc degenerate");
}


// 南网 ACK 配对:同链路 10ms 内推断发送方,超时/异链路不配
TopoFrameAnimEvent nw_data(quint16 src, quint16 dst, qint64 epoch_us) {
    TopoFrameAnimEvent e = ev(TopoFrameAnimKind::Data, src, dst);
    e.is_nw = true; e.nid = 0x123; e.is_rf = false; e.channel = 1;
    e.frame_time_valid = true; e.frame_epoch_us = epoch_us;
    e.playback_played = true; e.playback_arrival_ms = 600; e.playback_id = 7;
    return e;
}
TopoFrameAnimEvent nw_ack(quint16 dst, qint64 epoch_us,
                          TopoAckOutcome outcome) {
    TopoFrameAnimEvent e = ev(TopoFrameAnimKind::Ack, 0, dst, outcome);
    e.is_nw = true; e.nid = 0x123; e.is_rf = false; e.channel = 1;
    e.ack_sender_unknown = true;
    e.frame_time_valid = true; e.frame_epoch_us = epoch_us;
    return e;
}

void test_nw_ack_pairer() {
    using Pairer = topo_anim::NwAckPairer;
    // 10ms 内同链路:发送方推断为数据目的方,结果原样保留(绿/红蜂依据)
    Pairer p1;
    p1.observe_data(nw_data(1, 5, 1000000));
    TopoFrameAnimEvent ok = nw_ack(1, 1008000, TopoAckOutcome::AllOk);
    check(p1.resolve_ack(ok) && ok.src_tei == 5 && ok.dst_tei == 1
              && !ok.ack_sender_unknown
              && ok.ack_outcome == TopoAckOutcome::AllOk
              && p1.pending_count() == 0,
          "nw ack paired ok within 10ms");
    // 一帧数据只配一帧 ACK:第二帧 ACK 无配对不飞回
    TopoFrameAnimEvent again = nw_ack(1, 1009000, TopoAckOutcome::AllOk);
    check(!p1.resolve_ack(again), "nw ack consumed once");
    // 恰 10ms 边界配对;超 10ms 超时不配且待配对记录过期清除
    Pairer p2;
    p2.observe_data(nw_data(1, 5, 0));
    TopoFrameAnimEvent edge = nw_ack(1, 10000, TopoAckOutcome::PbFailed);
    check(p2.resolve_ack(edge) && edge.src_tei == 5
              && edge.ack_outcome == TopoAckOutcome::PbFailed,
          "nw ack paired at 10ms edge failed");
    Pairer p3;
    p3.observe_data(nw_data(1, 5, 0));
    TopoFrameAnimEvent late = nw_ack(1, 10001, TopoAckOutcome::AllOk);
    check(!p3.resolve_ack(late) && p3.pending_count() == 0,
          "nw ack timeout no return bee");
    // 异链路不配:信道/频段不同、媒介不同、NID 不同、站点对不对
    Pairer p4;
    p4.observe_data(nw_data(1, 5, 0));
    TopoFrameAnimEvent other_ch = nw_ack(1, 5000, TopoAckOutcome::AllOk);
    other_ch.channel = 2;
    check(!p4.resolve_ack(other_ch), "nw ack other channel no pair");
    TopoFrameAnimEvent other_rf = nw_ack(1, 5000, TopoAckOutcome::AllOk);
    other_rf.is_rf = true;
    check(!p4.resolve_ack(other_rf), "nw ack other medium no pair");
    TopoFrameAnimEvent other_nid = nw_ack(1, 5000, TopoAckOutcome::AllOk);
    other_nid.nid = 0x124;
    check(!p4.resolve_ack(other_nid), "nw ack other nid no pair");
    TopoFrameAnimEvent other_dst = nw_ack(2, 5000, TopoAckOutcome::AllOk);
    check(!p4.resolve_ack(other_dst) && p4.pending_count() == 1,
          "nw ack other station pair no pair");
    // ACK 早于数据(时刻倒流)不配;无时刻不臆测
    Pairer p5;
    p5.observe_data(nw_data(1, 5, 20000));
    TopoFrameAnimEvent early = nw_ack(1, 15000, TopoAckOutcome::AllOk);
    check(!p5.resolve_ack(early), "nw ack before data no pair");
    TopoFrameAnimEvent no_time = nw_ack(1, 25000, TopoAckOutcome::AllOk);
    no_time.frame_time_valid = false;
    check(!p5.resolve_ack(no_time), "nw ack no frame time no pair");
    // 同链路多帧在途取最近一帧配对
    Pairer p6;
    p6.observe_data(nw_data(1, 5, 0));
    p6.observe_data(nw_data(1, 6, 6000));
    TopoFrameAnimEvent nearest = nw_ack(1, 9000, TopoAckOutcome::AllOk);
    check(p6.resolve_ack(nearest) && nearest.src_tei == 6
              && p6.pending_count() == 1,
          "nw ack pairs nearest data");
    // NTB 时刻(40ns tick)含 u32 回绕:5ms 差配对
    Pairer p7;
    TopoFrameAnimEvent nd = nw_data(1, 5, 0);
    nd.frame_time_is_ntb = true; nd.frame_ntb = 0xFFFFFFF0u;
    p7.observe_data(nd);
    TopoFrameAnimEvent na = nw_ack(1, 0, TopoAckOutcome::AllOk);
    na.frame_time_is_ntb = true;
    na.frame_ntb = nd.frame_ntb + 125000u;  // 125000 tick = 5ms
    check(p7.resolve_ack(na) && na.src_tei == 5,
          "nw ack ntb wrap paired");
    // 长帧:帧长预留窗 30ms,ACK 在 25ms 处(窗内)配对;
    // 超帧长+2.3ms 不配(不叠加 10ms 重复计算)
    Pairer p9;
    TopoFrameAnimEvent long_data = nw_data(1, 5, 0);
    long_data.frame_duration_us = 30000;
    p9.observe_data(long_data);
    TopoFrameAnimEvent in_win = nw_ack(1, 25000, TopoAckOutcome::AllOk);
    check(p9.resolve_ack(in_win) && in_win.src_tei == 5,
          "nw ack long frame within reservation window");
    Pairer p10;
    p10.observe_data(long_data);
    TopoFrameAnimEvent past_win = nw_ack(1, 40000, TopoAckOutcome::AllOk);
    check(!p10.resolve_ack(past_win),
          "nw ack past reservation window no pair");
    // 国网数据不登记(配对只认南网)
    Pairer p8;
    TopoFrameAnimEvent gw = nw_data(1, 5, 0);
    gw.is_nw = false;
    p8.observe_data(gw);
    check(p8.pending_count() == 0, "nw pairer ignores gw data");
}


void test_playback_sequencing() {
    using Sampler = topo_anim::AnimSampler;
    using Registry = topo_anim::PlayedBeeRegistry;
    // 回程排队:去程 0 起飞 600 到达,确认 5ms 到达也等到 600 起飞,
    // 起飞前不可见,到达后可见
    Sampler s;
    const auto data_out = s.offer_at(ev(TopoFrameAnimKind::Data, 1, 5),
                                     0, 0, 600);
    Registry reg;
    reg.record_data(ev(TopoFrameAnimKind::Data, 1, 5), data_out, 0);
    qint64 arrival = 0; quint64 waits = 0;
    check(data_out.played() && data_out.arrival_ms == 600
              && reg.take_return(ev(TopoFrameAnimKind::Ack, 5, 1), 5,
                                 arrival, waits)
              && arrival == 600 && waits == data_out.id,
          "playback ack waits for outbound arrival");
    const auto ack_out = s.offer_at(
        ev(TopoFrameAnimKind::Ack, 5, 1, TopoAckOutcome::AllOk),
        arrival, 5, 600, waits);
    check(ack_out.played() && s.active().size() == 2
              && !s.active()[1].visible_at(599)
              && s.active()[1].visible_at(600)
              && s.active()[0].visible_at(599),
          "playback return queued invisible until arrival");
    // 登记取走一次即消费:第二帧确认无已播放去程,不单独飞
    check(!reg.take_return(ev(TopoFrameAnimKind::Ack, 5, 1), 6,
                           arrival, waits),
          "playback registry consumed once");
    // 等待上限:去程到达时刻异常远时回程不无限等待
    Sampler s2;
    s2.offer_at(ev(TopoFrameAnimKind::Ack, 5, 1), 999999, 0, 600);
    check(s2.active()[0].start_ms == Sampler::kMaxWaitMs,
          "playback wait capped");
    // 合并去程算已播放:第二帧并入同一只蜂,回程衔接那只蜂到达时刻,
    // 合并计数徽标文本大于一才显
    Sampler s3; Registry reg3;
    const auto first = s3.offer_at(ev(TopoFrameAnimKind::Data, 1, 5),
                                   0, 0, 600);
    reg3.record_data(ev(TopoFrameAnimKind::Data, 1, 5), first, 0);
    const auto merged = s3.offer_at(ev(TopoFrameAnimKind::Data, 1, 5),
                                    100, 100, 600);
    reg3.record_data(ev(TopoFrameAnimKind::Data, 1, 5), merged, 100);
    check(merged.result == Sampler::OfferResult::Merged
              && merged.id == first.id && merged.arrival_ms == 600
              && s3.active()[0].merged_count == 2
              && topo_anim::merged_badge_text(1).isEmpty()
              && topo_anim::merged_badge_text(2)
                     == QStringLiteral("\u00d72"),
          "playback merged outbound counts as played with badge");
    qint64 a1 = 0, a2 = 0; quint64 w1 = 0, w2 = 0;
    check(reg3.take_return(ev(TopoFrameAnimKind::Ack, 5, 1), 110, a1, w1)
              && reg3.take_return(ev(TopoFrameAnimKind::Ack, 5, 1), 120,
                                  a2, w2)
              && a1 == 600 && a2 == 600 && w1 == first.id,
          "playback merged frames each return behind same bee");
    // 同屏满员被丢弃的去程不登记:其确认取不到登记,不单独飞
    Sampler s4; Registry reg4;
    for (int i = 0; i < Sampler::kMaxActive; ++i)
        s4.offer(ev(TopoFrameAnimKind::Data, 1, quint16(10 + i)), 0, 60000);
    const auto dropped = s4.offer_at(ev(TopoFrameAnimKind::Data, 1, 99),
                                     10, 10, 600);
    reg4.record_data(ev(TopoFrameAnimKind::Data, 1, 99), dropped, 10);
    check(!dropped.played() && reg4.size() == 0
              && !reg4.take_return(ev(TopoFrameAnimKind::Ack, 99, 1), 15,
                                   arrival, waits),
          "playback dropped outbound ack does not fly alone");
    // 去程被失败帧挤掉:排队等它的回程一并取消
    Sampler s5;
    const auto victim = s5.offer_at(ev(TopoFrameAnimKind::Data, 1, 5),
                                    0, 0, 60000);
    s5.offer_at(ev(TopoFrameAnimKind::Ack, 5, 1, TopoAckOutcome::AllOk),
                60000, 5, 600, victim.id);
    for (int i = 0; i < Sampler::kMaxActive - 2; ++i)
        s5.offer(ev(TopoFrameAnimKind::Data, 1, quint16(20 + i)), 10, 60000);
    check(s5.offer(ev(TopoFrameAnimKind::Ack, 7, 1,
                      TopoAckOutcome::PbFailed), 20, 600)
              == Sampler::OfferResult::EvictedOldest,
          "playback failure evicts outbound");
    bool return_left = false;
    for (const auto& a : s5.active())
        if (a.waits_for_id == victim.id) return_left = true;
    check(!return_left, "playback queued return cancelled with outbound");
    // 南网配对只登记已播放去程,回填到达时刻供回程排队
    topo_anim::NwAckPairer pairer;
    TopoFrameAnimEvent unplayed = nw_data(1, 5, 0);
    unplayed.playback_played = false;
    pairer.observe_data(unplayed);
    TopoFrameAnimEvent ack1 = nw_ack(1, 5000, TopoAckOutcome::AllOk);
    check(pairer.pending_count() == 0 && !pairer.resolve_ack(ack1),
          "nw pairer ignores unplayed outbound");
    pairer.observe_data(nw_data(1, 5, 0));
    TopoFrameAnimEvent ack2 = nw_ack(1, 5000, TopoAckOutcome::AllOk);
    check(pairer.resolve_ack(ack2) && ack2.playback_arrival_ms == 600
              && ack2.playback_id == 7,
          "nw pairer returns outbound arrival for queueing");
}

PacketEntry frame(MpduFrameType type, quint16 src, quint16 dst) {
    PacketEntry e;
    e.mpdu.frame_type = quint8(type);
    e.mpdu.src_tei = src;
    e.mpdu.dst_tei = dst;
    e.mpdu.net_id = 0x123;
    return e;
}

void test_classify() {
    // 信标算广播:喇叭挂帧内源(中心信标 CCO),国网南网同口径
    for (quint8 proto : {kProtocolGw2022, kProtocolGw2026,
                         kProtocolNw2021, kProtocolNw2026}) {
        PacketEntry bcn = frame(MpduFrameType::Beacon, 1, 0xFFF);
        bcn.protocol = proto;
        const auto bcn_ev = make_topo_frame_input(bcn).anim_events;
        check(bcn_ev.size() == 1
                  && bcn_ev[0].kind == TopoFrameAnimKind::Broadcast
                  && bcn_ev[0].src_tei == 1
                  && bcn_ev[0].dst_tei == 0xFFF && !bcn_ev[0].is_relay,
              "classify beacon broadcast horn");
    }
    // 代理信标喇叭挂代理站(帧内源),不回落 CCO
    {
        const auto proxy_ev = make_topo_frame_input(
            frame(MpduFrameType::Beacon, 3, 0xFFF)).anim_events;
        check(proxy_ev.size() == 1
                  && proxy_ev[0].kind == TopoFrameAnimKind::Broadcast
                  && proxy_ev[0].src_tei == 3,
              "classify proxy beacon horn at proxy");
    }
    // 网间协调算广播:帧内无源 TEI,喇叭挂该网络 CCO,国网南网同口径
    for (quint8 proto : {kProtocolGw2022, kProtocolGw2026,
                         kProtocolNw2021, kProtocolNw2026}) {
        PacketEntry coord = frame(MpduFrameType::Coord, 0, 0);
        coord.protocol = proto;
        const auto coord_ev = make_topo_frame_input(coord).anim_events;
        check(coord_ev.size() == 1
                  && coord_ev[0].kind == TopoFrameAnimKind::Broadcast
                  && coord_ev[0].src_tei == 1
                  && coord_ev[0].dst_tei == 0xFFF
                  && !coord_ev[0].is_relay,
              "classify coord broadcast horn at cco");
    }
    // 搜索/切换帧仍不飞
    check(make_topo_frame_input(frame(MpduFrameType::Search, 1, 0xFFF))
                  .anim_events.isEmpty()
              && make_topo_frame_input(
                     frame(MpduFrameType::Switch, 1, 0xFFF))
                     .anim_events.isEmpty(),
          "classify search switch none");
    // 单播数据
    const auto data = make_topo_frame_input(frame(MpduFrameType::Sof, 1, 5));
    check(data.anim_events.size() == 1
              && data.anim_events[0].kind == TopoFrameAnimKind::Data
              && data.anim_events[0].src_tei == 1
              && data.anim_events[0].dst_tei == 5
              && data.anim_events[0].nid == 0x123,
          "classify data");
    // 广播:bc_flag 与广播 TEI 任一
    PacketEntry bc = frame(MpduFrameType::Sof, 1, 0xFFF);
    check(make_topo_frame_input(bc).anim_events.size() == 1
              && make_topo_frame_input(bc).anim_events[0].kind
                     == TopoFrameAnimKind::Broadcast,
          "classify broadcast tei");
    PacketEntry bc2 = frame(MpduFrameType::Sof, 3, 5);
    bc2.mpdu.bc_flag = true;
    check(make_topo_frame_input(bc2).anim_events[0].kind
              == TopoFrameAnimKind::Broadcast, "classify broadcast flag");
    // ACK 反向 + 失败归一(国网 2026 位图)
    PacketEntry ack = frame(MpduFrameType::Ack, 5, 1);
    ack.protocol = kProtocolGw2026;
    ack.mpdu.ack_rx_pb_num = 2;    // 3 块
    ack.mpdu.ack_rx_status = 0x5;  // PB2 没收对
    const auto ack_ev = make_topo_frame_input(ack).anim_events;
    check(ack_ev.size() == 1
              && ack_ev[0].kind == TopoFrameAnimKind::Ack
              && ack_ev[0].src_tei == 5 && ack_ev[0].dst_tei == 1
              && ack_ev[0].ack_outcome == TopoAckOutcome::PbFailed
              && ack_ev[0].failed_pb_mask == 0x2,
          "classify ack failure");
    // 南网 UL-SACK(SPLC 第4部分 表26 类型3):源为发送方,目的广播,
    // 逐站表给各站,飞回不打叉
    PacketEntry sack = frame(MpduFrameType::Sof, 1, 0xFFF);
    sack.protocol = kProtocolNw2026;
    sack.mpdu.sof_kind = MpduInfo::SofKind::NwUlOfdmaSack;
    SofStationPb st; st.tei = 7; sack.mpdu.sof_stations.append(st);
    st.tei = 8; sack.mpdu.sof_stations.append(st);
    const auto sack_ev = make_topo_frame_input(sack).anim_events;
    check(sack_ev.size() == 2
              && sack_ev[0].kind == TopoFrameAnimKind::Ack
              && sack_ev[0].src_tei == 1 && sack_ev[0].dst_tei == 7
              && sack_ev[1].dst_tei == 8
              && sack_ev[0].ack_outcome == TopoAckOutcome::Unknown,
          "classify ul sack broadcast dst per station");
    // 南网 DL 多站数据(表26 类型0):目的广播不是广播喇叭,逐站数据蜂
    PacketEntry multi = frame(MpduFrameType::Sof, 1, 0xFFF);
    multi.protocol = kProtocolNw2026;
    multi.mpdu.sof_kind = MpduInfo::SofKind::NwDlOfdma;
    st.tei = 7; multi.mpdu.sof_stations.append(st);
    st.tei = 8; multi.mpdu.sof_stations.append(st);
    const auto multi_ev = make_topo_frame_input(multi).anim_events;
    check(multi_ev.size() == 2
              && multi_ev[0].kind == TopoFrameAnimKind::Data
              && multi_ev[0].dst_tei == 7
              && multi_ev[1].dst_tei == 8, "classify dl multi not broadcast");
    // 南网 UL 数据(表26 类型1):源广播,逐站为发送方
    PacketEntry ul = frame(MpduFrameType::Sof, 0xFFF, 1);
    ul.protocol = kProtocolNw2026;
    ul.mpdu.sof_kind = MpduInfo::SofKind::NwUlOfdmaData;
    st.tei = 7; ul.mpdu.sof_stations.append(st);
    st.tei = 8; ul.mpdu.sof_stations.append(st);
    const auto ul_ev = make_topo_frame_input(ul).anim_events;
    check(ul_ev.size() == 2 && ul_ev[0].src_tei == 7
              && ul_ev[1].src_tei == 8 && ul_ev[0].dst_tei == 1,
          "classify ul data broadcast src per station");
    // 南网 DL-SACK(表26 类型1):源广播,逐站飞回目的
    PacketEntry dlsack = frame(MpduFrameType::Sof, 0xFFF, 1);
    dlsack.protocol = kProtocolNw2026;
    dlsack.mpdu.sof_kind = MpduInfo::SofKind::NwDlOfdmaSack;
    st.tei = 7; dlsack.mpdu.sof_stations.append(st);
    const auto dlsack_ev = make_topo_frame_input(dlsack).anim_events;
    check(dlsack_ev.size() == 1
              && dlsack_ev[0].kind == TopoFrameAnimKind::Ack
              && dlsack_ev[0].src_tei == 7 && dlsack_ev[0].dst_tei == 1,
          "classify dl sack broadcast src");
    // trigger 调度控制帧不飞
    PacketEntry trig = frame(MpduFrameType::Sof, 1, 0xFFF);
    trig.protocol = kProtocolNw2026;
    trig.mpdu.sof_kind = MpduInfo::SofKind::NwUlOfdmaTrigger;
    check(make_topo_frame_input(trig).anim_events.isEmpty(),
          "classify trigger none");
    // Bitloading 扩展帧(SPLC 第4部分 表33/34 扩展类型3):源目的都填
    // 也不是选择确认,不画绿蜂;保留扩展类型同口径
    for (quint8 ext : {quint8(1), quint8(2), quint8(3), quint8(4),
                       quint8(15)}) {
        PacketEntry bl = frame(MpduFrameType::Ack, 5, 1);
        bl.protocol = kProtocolNw2026;
        bl.mpdu.ack_ext_type = ext;
        check(make_topo_frame_input(bl).anim_events.isEmpty(),
              "classify ack ext type nonzero none");
    }
    // 中继发的帧也要动画:原始源 != 本跳发送方 => 蜜蜂自中继出发带标记
    PacketEntry relay = frame(MpduFrameType::Sof, 3, 5);
    relay.accepted = true;
    relay.msdu.present = true;
    relay.msdu.msdu_src_tei = 1;   // 原始源 CCO,本跳由 STA-3 中继转发
    relay.msdu.msdu_dst_tei = 5;
    const auto relay_ev = make_topo_frame_input(relay).anim_events;
    check(relay_ev.size() == 1
              && relay_ev[0].kind == TopoFrameAnimKind::Data
              && relay_ev[0].src_tei == 3 && relay_ev[0].dst_tei == 5
              && relay_ev[0].is_relay && relay_ev[0].orig_src_tei == 1,
          "classify relay data");
    // 直发不标中继
    PacketEntry direct = frame(MpduFrameType::Sof, 3, 5);
    direct.accepted = true;
    direct.msdu.present = true;
    direct.msdu.msdu_src_tei = 3;
    direct.msdu.msdu_dst_tei = 5;
    const auto direct_ev = make_topo_frame_input(direct).anim_events;
    check(direct_ev.size() == 1 && !direct_ev[0].is_relay,
          "classify direct not relay");
    // 中继广播:喇叭 + 中继标记
    PacketEntry relay_bc = frame(MpduFrameType::Sof, 3, 0xFFF);
    relay_bc.accepted = true;
    relay_bc.msdu.present = true;
    relay_bc.msdu.msdu_src_tei = 1;
    relay_bc.msdu.msdu_dst_tei = 0xFFF;
    const auto relay_bc_ev = make_topo_frame_input(relay_bc).anim_events;
    check(relay_bc_ev.size() == 1
              && relay_bc_ev[0].kind == TopoFrameAnimKind::Broadcast
              && relay_bc_ev[0].is_relay && relay_bc_ev[0].src_tei == 3,
          "classify relay broadcast");
    // 合并帧中继:各段原始源 != 本跳发送方
    PacketEntry merged = frame(MpduFrameType::Sof, 3, 5);
    merged.accepted = true;
    merged.msdu.orig_srcs.append({quint16(7), quint64(0)});
    const auto merged_ev = make_topo_frame_input(merged).anim_events;
    check(merged_ev.size() == 1 && merged_ev[0].is_relay,
          "classify merged relay");
    // 南网 CCO 直发关联确认不算中继(主体 MAC 不同也不标)
    PacketEntry cco_cnf = frame(MpduFrameType::Sof, 1, 5);
    cco_cnf.accepted = true;
    cco_cnf.msdu.present = true;
    cco_cnf.msdu.msdu_src_tei = 1;
    cco_cnf.msdu.mme_type = 0x0031;
    cco_cnf.msdu.sta_mac = 0x112233445566ULL;
    cco_cnf.msdu.msdu_src_mac = 0x665544332211ULL;
    const auto cco_ev = make_topo_frame_input(cco_cnf).anim_events;
    check(cco_ev.size() == 1 && !cco_ev[0].is_relay,
          "classify cco initiated not relay");
    // 南网选择确认:帧内无发送方,出待配对事件(目的=原数据发送方)
    PacketEntry nw_ack_f = frame(MpduFrameType::Ack, 0, 1);
    nw_ack_f.protocol = kProtocolNw2021;
    nw_ack_f.mpdu.ack_rx_res = 0;
    nw_ack_f.mpdu.ack_rx_status = 0x3;
    nw_ack_f.epoch_ms = 1000;
    const auto nw_ack_ev = make_topo_frame_input(nw_ack_f).anim_events;
    check(nw_ack_ev.size() == 1
              && nw_ack_ev[0].kind == TopoFrameAnimKind::Ack
              && nw_ack_ev[0].ack_sender_unknown
              && nw_ack_ev[0].src_tei == 0 && nw_ack_ev[0].dst_tei == 1
              && nw_ack_ev[0].is_nw
              && nw_ack_ev[0].ack_outcome == TopoAckOutcome::AllOk
              && nw_ack_ev[0].frame_time_valid
              && nw_ack_ev[0].frame_epoch_us == 1000000,
          "classify nw ack sender unknown");
    PacketEntry nw_ack_fail = frame(MpduFrameType::Ack, 0, 1);
    nw_ack_fail.protocol = kProtocolNw2026;
    nw_ack_fail.mpdu.ack_rx_res = 1;
    nw_ack_fail.mpdu.ack_rx_status = 0x1;
    const auto nw_fail_ev = make_topo_frame_input(nw_ack_fail).anim_events;
    check(nw_fail_ev.size() == 1 && nw_fail_ev[0].ack_sender_unknown
              && nw_fail_ev[0].ack_outcome == TopoAckOutcome::PbFailed,
          "classify nw ack failed sender unknown");
    // 南网搜索/同步类扩展帧目的未填,不出待配对事件;国网 ACK 无源不飞
    PacketEntry nw_ext = frame(MpduFrameType::Ack, 0, 0);
    nw_ext.protocol = kProtocolNw2021;
    check(make_topo_frame_input(nw_ext).anim_events.isEmpty(),
          "classify nw ack ext no dst none");
    PacketEntry gw_ack_nosrc = frame(MpduFrameType::Ack, 0, 1);
    gw_ack_nosrc.protocol = kProtocolGw2022;
    check(make_topo_frame_input(gw_ack_nosrc).anim_events.isEmpty(),
          "classify gw ack no src none");
    // 无效目的不飞
    check(make_topo_frame_input(frame(MpduFrameType::Sof, 1, 0))
              .anim_events.isEmpty(), "classify invalid dst none");
}

}  // namespace

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    test_ack_derive();
    test_sampler();
    test_star_and_arc();
    test_nw_ack_pairer();
    test_playback_sequencing();
    test_classify();
    {
        // 千节点星形布局(工作线程计算的纯逻辑部分):零重叠且确定性
        QVector<int> parents;
        parents.append(-1);
        for (int i = 1; i < 1000; ++i) parents.append((i - 1) / 8);
        auto run = [&parents] {
            QVector<QPointF> c = topo_anim::star_tree_positions(
                parents, 170.0, 156.0);
            for (QPointF& pt : c) pt.setY(pt.y() * 0.8);
            topo_anim::separate_node_overlaps(c, 152.0, 130.0, 0);
            return c;
        };
        const QVector<QPointF> a = run();
        const QVector<QPointF> b = run();
        bool overlap = false;
        for (int i = 0; i < a.size() && !overlap; ++i)
            for (int j = i + 1; j < a.size(); ++j)
                if (std::abs(a[j].x() - a[i].x()) < 152.0 - 1e-6
                    && std::abs(a[j].y() - a[i].y()) < 130.0 - 1e-6) {
                    overlap = true;
                    break;
                }
        check(!overlap, "star 1000 zero overlap");
        check(a == b, "star 1000 deterministic");
    }

    {
        // 静态缓存签名:换代理(布局签名变)/星形回填(应用代次变)必变键
        const quint64 base = topo_anim::static_cache_sig(111, 222, 3);
        check(topo_anim::static_cache_sig(111, 223, 3) != base,
              "cache sig changes with layout sig (proxy change)");
        check(topo_anim::static_cache_sig(111, 222, 4) != base,
              "cache sig changes with applied gen (star refill)");
        // 异步布局门:在飞不另起,完成补算一次,补算后无脏不再补
        topo_anim::AsyncLayoutGate gate;
        bool seq = gate.request() && !gate.request() && !gate.request()
            && gate.finish() && gate.request() && !gate.finish();
        check(seq, "async layout gate coalesces while inflight");
        // 连线剔除:两端视口外横穿保留,包围盒不交剔除
        const QRectF view(0, 0, 100, 100);
        check(topo_anim::segment_visible(QPointF(-50, 50), QPointF(150, 50), view)
              && !topo_anim::segment_visible(QPointF(-50, -50), QPointF(-10, -10), view),
              "segment bbox cull keeps crossing line");
        // 动画跟随缩放平移:同一世界点两档缩放下相对节点中心的位置
        // 与尺寸同比例,平移时节点与动画元素同移,逆变换可回世界坐标
        using Geom = topo_anim::AnimGeom;
        const QPointF node_c(300, 200);
        const QPointF bee_w = topo_anim::arc_point(
            node_c, QPointF(700, 500), 0.5);
        const topo_anim::ViewTransform small{0.5, QPointF(10, 20)};
        const topo_anim::ViewTransform big{2.0, QPointF(-30, 40)};
        const QPointF rel_small = small.to_screen(bee_w)
            - small.to_screen(node_c);
        const QPointF rel_big = big.to_screen(bee_w)
            - big.to_screen(node_c);
        check(rel_big == rel_small * 4.0,
              "zoom bee position scales with node");
        check(small.screen_size(Geom::kBeeSize)
                  == small.screen_size(Geom::kNodeW) / 2.0
              && big.screen_size(Geom::kBeeSize)
                     == big.screen_size(Geom::kNodeW) / 2.0
              && big.screen_size(Geom::kHornSize)
                     == small.screen_size(Geom::kHornSize) * 4.0,
              "zoom bee horn size half node width");
        check(big.screen_size(Geom::kBadgeR)
                  == small.screen_size(Geom::kBadgeR) * 4.0
              && big.screen_size(Geom::kFailR)
                     == small.screen_size(Geom::kFailR) * 4.0,
              "zoom badge fail radius scales");
        const QPointF horn_small = small.to_screen(
            node_c + Geom::horn_offset()) - small.to_screen(node_c);
        const QPointF horn_big = big.to_screen(
            node_c + Geom::horn_offset()) - big.to_screen(node_c);
        const QPointF fail_small = small.to_screen(
            node_c + Geom::fail_offset()) - small.to_screen(node_c);
        const QPointF fail_big = big.to_screen(
            node_c + Geom::fail_offset()) - big.to_screen(node_c);
        check(horn_big == horn_small * 4.0
              && fail_big == fail_small * 4.0,
              "zoom horn fail offset scales with node");
        const topo_anim::ViewTransform panned{2.0, QPointF(70, -10)};
        check(panned.to_screen(bee_w) - big.to_screen(bee_w)
                  == QPointF(100, -50)
              && panned.to_screen(node_c) - big.to_screen(node_c)
                     == QPointF(100, -50),
              "pan bee and node shift together");
        check(big.to_world(big.to_screen(bee_w)) == bee_w,
              "view transform inverse roundtrip");
        // 防抖只认视图键变化:播放逐帧同键重绘不续期,缩放变键才重启
        topo_anim::ViewChangeTracker tracker;
        bool debounce = tracker.note(100) && !tracker.note(100)
            && !tracker.note(100) && tracker.note(101)
            && !tracker.note(101) && tracker.note(100);
        check(debounce, "static debounce restarts only on view change");
        // 无极缩放:因子随增量连续,小步乘积等于大步,无档位跳变
        const qreal f120 = topo_anim::zoom_factor(120, 0);
        const qreal f60 = topo_anim::zoom_factor(60, 0);
        const qreal f1 = topo_anim::zoom_factor(1, 0);
        check(std::abs(f120 - 1.15) < 1e-12
              && std::abs(f60 * f60 - f120) < 1e-12
              && std::abs(std::pow(f1, 120) - f120) < 1e-9
              && topo_anim::zoom_factor(0, 0) == 1.0
              && std::abs(topo_anim::zoom_factor(-120, 0)
                          - 1.0 / 1.15) < 1e-12,
              "stepless zoom factor continuous");
        check(topo_anim::zoom_factor(2, 0) > f1
              && topo_anim::zoom_factor(1, 0)
                     < topo_anim::zoom_factor(1.5, 0)
              && std::abs(topo_anim::zoom_factor(0, 40) - 1.15) < 1e-12,
              "stepless zoom monotonic pixel delta");
        // 连续缩放中心锚定:任意锚点多步小缩放后锚点下世界坐标不变,
        // 与一步大缩放等价;夹到上下限时锚点仍不漂移
        topo_anim::ViewTransform zview{0.8, QPointF(120, -40)};
        const QPointF anchor(450, 310);
        const QPointF world0 = zview.to_world(anchor);
        topo_anim::ViewTransform stepped = zview;
        for (int i = 0; i < 37; ++i)
            stepped = topo_anim::zoom_at(
                stepped, anchor, topo_anim::zoom_factor(7, 0),
                0.05, 8.0);
        const topo_anim::ViewTransform once = topo_anim::zoom_at(
            zview, anchor, topo_anim::zoom_factor(37 * 7, 0), 0.05, 8.0);
        check(QLineF(stepped.to_world(anchor), world0).length() < 1e-9
              && std::abs(stepped.scale - once.scale) < 1e-12
              && QLineF(stepped.offset, once.offset).length() < 1e-9,
              "stepless zoom anchor fixed stepped equals once");
        const topo_anim::ViewTransform clamped = topo_anim::zoom_at(
            zview, anchor, topo_anim::zoom_factor(100000, 0), 0.05, 8.0);
        const topo_anim::ViewTransform clamped_lo = topo_anim::zoom_at(
            zview, anchor, topo_anim::zoom_factor(-100000, 0), 0.05, 8.0);
        check(clamped.scale == 8.0 && clamped_lo.scale == 0.05
              && QLineF(clamped.to_world(anchor), world0).length() < 1e-9
              && QLineF(clamped_lo.to_world(anchor), world0).length()
                     < 1e-9,
              "stepless zoom clamp keeps anchor");
        // 红叉队列:未来枚不覆盖当前枚,当前过期后未来枚接上
        topo_anim::FailBadgeQueue badges;
        badges.add(7, 0x1, 1, 1000, 0, 1000);
        badges.add(7, 0x2, 1, 1800, 42, 1100);
        auto vis = badges.visible(1200);
        check(vis.size() == 1 && vis[0].start_ms == 1000
              && vis[0].failed_pb_mask == 0x1,
              "future badge does not overwrite current");
        vis = badges.visible(1900);
        check(vis.size() == 1 && vis[0].start_ms == 1800
              && vis[0].failed_pb_mask == 0x2,
              "newest due badge shows, not hidden by older");
        vis = badges.visible(2600);
        check(vis.size() == 1 && vis[0].start_ms == 1800,
              "queued badge shows after current expires");
        // 回程取消连带取消未来红叉,已到时红叉不撤
        topo_anim::FailBadgeQueue badges2;
        badges2.add(7, 0x1, 1, 1000, 0, 1000);
        badges2.add(7, 0x2, 1, 1800, 42, 1100);
        badges2.cancel_bee(42, 1200);
        check(badges2.size() == 1
              && badges2.visible(2600).isEmpty(),
              "cancelled return cancels future badge only");
        // 采样器挤掉去程回报被取消的排队回程号
        topo_anim::AnimSampler sampler;
        TopoFrameAnimEvent data;
        data.kind = TopoFrameAnimKind::Data;
        data.src_tei = 1; data.dst_tei = 2;
        const auto out_data = sampler.offer_at(data, 0, 0, 900);
        TopoFrameAnimEvent ret;
        ret.kind = TopoFrameAnimKind::Ack;
        ret.src_tei = 2; ret.dst_tei = 1;
        ret.ack_outcome = TopoAckOutcome::PbFailed;
        const auto out_ret = sampler.offer_at(ret, 900, 5, 900, out_data.id);
        for (int i = 0; i < 22; ++i) {
            TopoFrameAnimEvent filler;
            filler.kind = TopoFrameAnimKind::Data;
            filler.src_tei = quint16(100 + i);
            filler.dst_tei = quint16(200 + i);
            sampler.offer_at(filler, 10, 10, 900);
        }
        TopoFrameAnimEvent fail;
        fail.kind = TopoFrameAnimKind::Ack;
        fail.src_tei = 9; fail.dst_tei = 8;
        fail.ack_outcome = TopoAckOutcome::PbFailed;
        const auto out_fail = sampler.offer_at(fail, 20, 20, 900);
        check(out_fail.cancelled_ids.contains(out_ret.id),
              "evicting outbound reports cancelled queued return");
    }
    std::printf("topo_anim_probe: %s (%d checks, %d failures)\n",
                g_failures == 0 ? "OK" : "FAIL", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
