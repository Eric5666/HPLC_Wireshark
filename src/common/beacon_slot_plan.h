/// @file beacon_slot_plan.h
/// @brief CCO 中央信标时隙分配条目 → 结构化信标周期规划 + 时隙分割边界
/// @details 纯逻辑,只依赖 QtCore。解析器在时隙分配条目处调用 parse_tsa_*()
///          填 MsduInfo::slot_plan;示波器用 slot_segments() 得到周期内各区段。
///          分割顺序:
///          - 国网(《双模通信互联互通技术规范 第4-2部分:数据链路层通信协议》HDC1.0
///            §5.2.3.3–5.2.3.5、HDC2.0 §6.2.2.1–6.2.4):信标时隙 → TDMA 时隙 → CSMA
///            时隙 → 绑定 CSMA 时隙;
///          - 南网(《计量自动化系统双模通信技术规范 第2部分:无线通信接入协议》§8.2.1
///            图63,《通感一体化低压电力线宽带载波通信(SPLC)规约 第4部分:数据链路层
///            通信协议》§5.2.5–5.2.7 同):信标时隙 → CSMA 时隙 → TDMA 时隙 → 绑定 CSMA。
///          信标时隙内:中央(按相线逐个"信标时隙长度")→ 非中央(按逐个信标类型分代理/
///          发现);TDMA 个数 = 中央 + 代理信标时隙数;CSMA 与绑定 CSMA 都按"CSMA 时隙
///          分片长度"均衡分片交错排列(同一算法),相邻同相合并。均衡排列前的相线排序
///          两网不同:国网按片数升序、片数相同按相位顺序;南网按"CSMA 时隙长度"升序、
///          长度相同按条目原始顺序(见 balance_csma)。
///          单位:国网 HDC1.0/2.0 时长 1 ms、分片 10 ms;南网时长 100 µs、分片 10 ms。
#ifndef BPLC_BEACON_SLOT_PLAN_H
#define BPLC_BEACON_SLOT_PLAN_H

#include <QByteArray>
#include <QVector>
#include <QtGlobal>
#include <algorithm>
#include <vector>

/// @brief 一个相线时隙(CSMA / 绑定 CSMA)
struct SlotLine {
    quint8  line = 0;      ///< 相线(0=未知 1=A 2=B 3=C)
    quint32 len_us = 0;    ///< 该相线总长(µs)
};

/// @brief CCO 时隙分配条目的结构化结果(时长统一 µs)
struct BeaconSlotPlan {
    bool    present = false;      ///< 本信标携带并解析出时隙分配条目
    quint32 period_start_ntb = 0; ///< 信标周期起始 NTB(25 MHz tick)
    quint32 period_us = 0;        ///< 信标周期长度
    quint32 beacon_slot_us = 0;   ///< 每个信标时隙长度
    quint16 cco_slots = 0;        ///< 中央信标时隙数
    quint16 noncco_slots = 0;     ///< 非中央信标时隙数(代理 + 发现)
    quint16 pco_slots = 0;        ///< 代理信标时隙数
    quint32 tdma_slot_us = 0;     ///< 每个 TDMA 时隙长度(0=无)
    quint32 csma_split_us = 0;    ///< CSMA 分片长度(0=不分片)
    QVector<SlotLine> csma;       ///< CSMA 各相线总长
    QVector<SlotLine> bind;       ///< 绑定 CSMA 各相线总长
    QVector<quint8> noncco_types; ///< 非中央信标时隙逐个信标类型(0=发现 1=代理)
    quint64 cco_mac = 0;          ///< CCO MAC(南网取路由参数条目;国网由调用方取载荷头;0=未知)
    bool    tdma_after_csma = false; ///< 南网:TDMA 排在 CSMA 之后(国网在前);同时作南网规则标志(CSMA 均衡排序)
    bool    complete = false;     ///< 条目长度装得下声明的非中央/CSMA/绑定信息(南网实网有截短条目)
};

namespace slot_plan {

/// @brief 字段值 × 单位换成 µs,超出 quint32 钳到上限(极端字段不回绕)
inline quint32 to_us(quint64 raw, quint64 unit_us) {
    const quint64 v = raw * unit_us;
    return v > 0xFFFFFFFFull ? 0xFFFFFFFFu : quint32(v);
}

/// @brief CSMA / 绑定 CSMA 均衡分片总片数上限:超出不分片(按相线总长直排),防异常长度刷爆
inline constexpr int kMaxCsmaPieces = 4096;
/// @brief 南网 CSMA/绑定 CSMA 条目封顶(时隙规划、C++ 字段树、Lua 三处同一封顶)
inline constexpr int kNwMaxSlotLines = 8;
/// @brief 南网声明的 CSMA/绑定 CSMA 条数超出封顶(异常条目:规划 complete=false,字段树/Lua 挂警告)
inline constexpr bool nw_slot_lines_over(int csma, int bind) {
    return csma > kNwMaxSlotLines || bind > kNwMaxSlotLines;
}

/// @brief LSB 位序取位(越界返回 0)
inline quint64 bits(const QByteArray& d, int byte, int bit, int len) {
    if (byte < 0 || bit < 0 || len <= 0 || len > 64) return 0;
    if (qint64(byte) + (qint64(bit) + len - 1) / 8 >= d.size()) return 0;
    const int total = byte * 8 + bit;
    quint64 v = 0;
    for (int i = 0; i < len; ++i) {
        const int b = total + i;
        if ((quint8(d[b / 8]) >> (b % 8)) & 1) v |= (1ULL << i);
    }
    return v;
}

/// @brief "非中央信标信息"字段实占字节数:发现信标省略该字段(总数仍填总数)
/// @details 国网 HDC1.0(《双模通信互联互通技术规范 第4-2部分:数据链路层通信协议》HDC1.0
///          表51 前正文)、南网 BPLC(第2部分 表146 注)/SPLC(第4部分 表63 注):"在发现信标
///          中,为节省报文空间,省略了该字段"。国网 HDC2.0 表27 写"发现信标中该字段可填0",
///          填 0 时自然为 0 字节;仍有设备省略而总数非 0 时同样处理。判定:发现信标、总数非 0
///          且条目长度恰为省略形态(固定头 + CSMA/绑定信息)→ 省略(0 字节);其余一律按完整
///          形态(装不下则 complete=false,只画信标区),截短条目不会被误当省略形态把非中央
///          信息读成 CSMA。示波器规划、C++ 字段树与 Lua 同一判定。
///          局限:只认精确长度。省略形态后若带填充字节、或截短条目恰好截在"固定头 + CSMA/绑定"
///          长度上,均无法与真省略区分(前者按完整形态解析、complete=false 只画信标区;后者按
///          省略形态解析,CSMA 取自非中央信息字节)。实网 GW 56 / NW 4371 个省略条目均为精确长度
/// @param item_size 条目内容字节数  @param head 固定头字节数  @param noncco 非中央时隙总数
/// @param lines_bytes CSMA + 绑定 CSMA 信息字节数
inline int noncco_info_bytes(int item_size, int head, int noncco, int lines_bytes, bool discovery) {
    const int full = 2 * (noncco < 0 ? 0 : noncco);
    return (discovery && full > 0 && item_size == head + lines_bytes) ? 0 : full;
}

/// @brief 国网 HDC1.0 时隙分配条目(《双模通信互联互通技术规范 第4-2部分:数据链路层
///        通信协议》HDC1.0 表50–53):头 20B,CSMA/绑定 4B/条(24b 长度 ms + 2b 相线)
/// @param discovery 本信标为发现信标(省略非中央信标信息,见 noncco_info_bytes)
inline BeaconSlotPlan parse_tsa_gw2022(const QByteArray& it, bool discovery = false) {
    BeaconSlotPlan p;
    if (it.size() < 20) return p;
    p.noncco_slots = quint16(bits(it, 0, 0, 8));
    p.cco_slots = quint16(bits(it, 1, 0, 4));
    const int csma = int(bits(it, 1, 4, 2));
    p.pco_slots = quint16(bits(it, 3, 0, 8));
    p.beacon_slot_us = to_us(bits(it, 4, 0, 8), 1000);
    p.csma_split_us = to_us(bits(it, 5, 0, 8), 10000);
    const int bind = int(bits(it, 6, 0, 8));
    p.tdma_slot_us = to_us(bits(it, 8, 0, 8), 1000);
    p.period_start_ntb = quint32(bits(it, 10, 0, 32));
    p.period_us = to_us(bits(it, 14, 0, 32), 1000);
    const int bind_n = std::min(bind, 3);   // 绑定 CSMA 最多 3 相,解析与长度判定同一封顶
    const int nb = noncco_info_bytes(int(it.size()), 20, p.noncco_slots, 4 * (csma + bind_n), discovery);
    if (nb > 0)
        for (int i = 0, q = 20; i < p.noncco_slots && q + 2 <= it.size(); ++i, q += 2)
            p.noncco_types.append(quint8(bits(it, q + 1, 4, 1)));
    int o = 20 + nb;
    for (int i = 0; i < csma && o + 4 <= it.size(); ++i, o += 4)
        p.csma.append({quint8(bits(it, o + 3, 0, 2)), to_us(bits(it, o, 0, 24), 1000)});
    for (int i = 0; i < bind_n && o + 4 <= it.size(); ++i, o += 4)
        p.bind.append({quint8(bits(it, o + 3, 0, 2)), to_us(bits(it, o, 0, 24), 1000)});
    p.complete = it.size() >= 20 + nb + 4 * (csma + bind_n);
    p.present = p.period_us > 0;
    return p;
}

/// @brief 国网 HDC2.0 时隙分配条目(《双模通信互联互通技术规范 第4-2部分:数据链路层
///        通信协议》HDC2.0 表27–30):头 17B,无 TDMA,CSMA/绑定 3B/条(16b 长度 ms + 2b 相线)
/// @param discovery 本信标为发现信标(省略非中央信标信息,见 noncco_info_bytes)
inline BeaconSlotPlan parse_tsa_gw2026(const QByteArray& it, bool discovery = false) {
    BeaconSlotPlan p;
    if (it.size() < 17) return p;
    p.noncco_slots = quint16(bits(it, 0, 0, 8));
    p.cco_slots = quint16(bits(it, 1, 0, 4));
    const int csma = int(bits(it, 1, 4, 2));
    const int bind = int(bits(it, 1, 6, 2));
    p.pco_slots = quint16(bits(it, 3, 0, 8));
    p.beacon_slot_us = to_us(bits(it, 4, 0, 8), 1000);
    p.csma_split_us = to_us(bits(it, 5, 0, 8), 10000);
    p.period_start_ntb = quint32(bits(it, 7, 0, 32));
    p.period_us = to_us(bits(it, 11, 0, 32), 1000);
    const int nb = noncco_info_bytes(int(it.size()), 17, p.noncco_slots, 3 * (csma + bind), discovery);
    if (nb > 0)
        for (int i = 0, q = 17; i < p.noncco_slots && q + 2 <= it.size(); ++i, q += 2)
            p.noncco_types.append(quint8(bits(it, q + 1, 4, 1)));
    int o = 17 + nb;
    for (int i = 0; i < csma && o + 3 <= it.size(); ++i, o += 3)
        p.csma.append({quint8(bits(it, o + 2, 0, 2)), to_us(bits(it, o, 0, 16), 1000)});
    for (int i = 0; i < bind && o + 3 <= it.size(); ++i, o += 3)
        p.bind.append({quint8(bits(it, o + 2, 0, 2)), to_us(bits(it, o, 0, 16), 1000)});
    p.complete = it.size() >= 17 + nb + 3 * (csma + bind);
    p.present = p.period_us > 0;
    return p;
}

/// @brief 南网时隙分配条目(BPLC:《计量自动化系统双模通信技术规范 第2部分:无线通信接入
///        协议》表145–148;SPLC:《通感一体化低压电力线宽带载波通信(SPLC)规约 第4部分:
///        数据链路层通信协议》表62–65):头 24B,时长 100 µs,CSMA/绑定 4B/条(24b 长度 + 8b 相线)
/// @param discovery 本信标为发现信标(省略非中央信标信息,见 noncco_info_bytes;逐个类型
///        未知,只画"Beacon")
inline BeaconSlotPlan parse_tsa_nw(const QByteArray& it, bool discovery = false) {
    BeaconSlotPlan p;
    if (it.size() < 24) return p;
    p.noncco_slots = quint16(bits(it, 0, 0, 8));
    p.cco_slots = quint16(bits(it, 1, 0, 8));
    const int csma = int(bits(it, 2, 0, 8));
    p.pco_slots = quint16(bits(it, 3, 0, 8));
    p.beacon_slot_us = to_us(bits(it, 4, 0, 16), 100);
    p.csma_split_us = to_us(bits(it, 6, 0, 8), 10000);
    const int bind = int(bits(it, 7, 0, 8));
    p.tdma_slot_us = to_us(bits(it, 9, 0, 16), 100);
    p.period_start_ntb = quint32(bits(it, 12, 0, 32));
    p.period_us = to_us(bits(it, 16, 0, 32), 100);
    const int lines_bytes = 4 * (std::min(csma, kNwMaxSlotLines) + std::min(bind, kNwMaxSlotLines));
    // 省略判定按声明条数(不封顶):省略形态的条目长度 = 头 + 声明的全部 CSMA/绑定,
    // 声明超封顶时用封顶值会错判(声明 >8 本身另按异常条目处理)
    const int noncco_bytes = noncco_info_bytes(int(it.size()), 24, p.noncco_slots, 4 * (csma + bind), discovery);
    if (noncco_bytes > 0)
        for (int i = 0, q = 24; i < p.noncco_slots && q + 2 <= it.size(); ++i, q += 2)
            p.noncco_types.append(quint8(bits(it, q + 1, 4, 1)));
    int o = 24 + noncco_bytes;
    for (int i = 0; i < std::min(csma, kNwMaxSlotLines) && o + 4 <= it.size(); ++i, o += 4)
        p.csma.append({quint8(bits(it, o + 3, 0, 8)), to_us(bits(it, o, 0, 24), 100)});
    // CSMA 声明超出封顶时,其后字节仍是 CSMA 条目:不再往下读绑定(否则偏移错位)
    if (csma <= kNwMaxSlotLines)
        for (int i = 0; i < std::min(bind, kNwMaxSlotLines) && o + 4 <= it.size(); ++i, o += 4)
            p.bind.append({quint8(bits(it, o + 3, 0, 8)), to_us(bits(it, o, 0, 24), 100)});
    // 声明超出封顶视同异常条目:complete=false,只画信标区(字段树/Lua 同挂警告)
    p.complete = !nw_slot_lines_over(csma, bind) &&
                 it.size() >= 24 + noncco_bytes + lines_bytes;
    p.tdma_after_csma = true;
    p.present = p.period_us > 0;
    return p;
}

/// @brief 规划信息完整度(同周期多份规划取最详者):条目完整 > 逐个非中央类型已知
inline int plan_detail(const BeaconSlotPlan& p) {
    return (p.complete ? 2 : 0) + (p.noncco_types.size() >= qsizetype(p.noncco_slots) ? 1 : 0);
}

/// @brief 写入时隙分配结果,保留条目先后无关的 CCO MAC(路由参数条目可能排在前面)
inline void assign_tsa(BeaconSlotPlan& dst, const BeaconSlotPlan& src) {
    const quint64 mac = dst.cco_mac;
    dst = src;
    if (dst.cco_mac == 0) dst.cco_mac = mac;
}

/// @brief 实际绘制用的规划:截短条目(装不下声明的 CSMA/TDMA 信息)只保留信标区,
///        完整条目到了再补全。示波器绘制与悬停提示共用,两者区段一致
inline BeaconSlotPlan drawable_plan(const BeaconSlotPlan& p) {
    BeaconSlotPlan d = p;
    if (!d.complete) {
        d.csma.clear();
        d.bind.clear();
        d.tdma_slot_us = 0;
    }
    return d;
}

/// @brief 时隙区段类型
enum class SlotKind : quint8 {
    CcoBeacon,    ///< 中央信标时隙
    NonCcoBeacon, ///< 非中央信标时隙(类型未知)
    PcoBeacon,    ///< 代理信标时隙
    DiscBeacon,   ///< 发现信标时隙
    Tdma,         ///< TDMA 时隙
    Csma,         ///< CSMA 时隙(某相线)
    BindCsma,     ///< 绑定 CSMA 时隙(某相线)
    Idle,         ///< 规划之后到周期结束的剩余
};

/// @brief 周期内一个区段(相对周期起点)
struct SlotSegment {
    quint32  begin_us = 0;
    quint32  end_us = 0;
    SlotKind kind = SlotKind::Idle;
    quint8   line = 0;      ///< CSMA/绑定的相线;信标时隙为相线序号(中央)
    bool     region_start = false;  ///< 新区域首段(画主线);同区域内后续段画细线
    bool     merged = false;        ///< 窗口生成:多个短时隙并成的段(可跨类型,不标注)
};

/// @brief CSMA / 绑定 CSMA 各相线按分片长度均衡分片交错排列,相邻同相合并(《双模通信
///        互联互通技术规范 第4-2部分:数据链路层通信协议》HDC1.0 §5.2.3.4/§5.2.3.5;
///        《计量自动化系统双模通信技术规范 第2部分:无线通信接入协议》§8.2.5/§8.2.7)
/// @note 南网规范示例表(BPLC 第2部分 表228 CSMA 时隙排列表、SPLC 第4部分 表165)的排列与
///       正文算法描述不完全一致;这里以正文算法为准(各相线按分片长度切片后轮转交错)
/// @param nw_order 排序规则:false=国网(HDC1.0 §5.2.3.4、HDC2.0 §6.2.3 正文"N1≤N2≤N3,
///        任意两相或三相分片相同,按相位顺序排列"——片数升序、片数相同按相线 A/B/C);
///        true=南网(BPLC 第2部分 §8.2.5 a)、SPLC 第4部分 §5.2.5 a)"按 CSMA 时隙长度从小
///        到大排序,相等按信标帧中原始顺序"——长度升序、相等按条目顺序)
/// @return 依次排列的 (相线, 时长 µs)
inline std::vector<SlotLine> balance_csma(const QVector<SlotLine>& lines, quint32 split_us,
                                          bool nw_order = false) {
    std::vector<SlotLine> out;
    struct Ph { SlotLine l; int n; int order; };
    std::vector<Ph> ph;
    for (int i = 0; i < lines.size(); ++i) {
        if (lines[i].len_us == 0) continue;
        quint64 n = 1;
        if (split_us > 0 && lines[i].len_us > split_us) n = lines[i].len_us / split_us;
        ph.push_back({lines[i], int(std::min<quint64>(n, quint64(kMaxCsmaPieces) + 1)), i});
    }
    if (ph.empty()) return out;
    {   // 片数超上限(异常长度/极小分片):不分片,按相线总长直排
        qint64 total = 0;
        for (const Ph& p : ph) total += p.n;
        if (total > kMaxCsmaPieces) {
            for (const Ph& p : ph) out.push_back(p.l);
            return out;
        }
    }
    if (nw_order)
        std::stable_sort(ph.begin(), ph.end(),
                         [](const Ph& a, const Ph& b) { return a.l.len_us < b.l.len_us; });
    else
        std::stable_sort(ph.begin(), ph.end(), [](const Ph& a, const Ph& b) {
            return a.n != b.n ? a.n < b.n : a.l.line < b.l.line;   // 片数同按相位;同相位按条目
        });
    int m = 0;
    for (const Ph& p : ph) m += p.n;
    std::vector<int> slot(std::size_t(m), -1);   // 每个位置放哪个相(ph 下标)
    for (std::size_t k = 0; k < ph.size(); ++k) {
        const bool last = (k + 1 == ph.size());
        for (int j = 0; j < ph[k].n; ++j) {
            int pos = 0;
            if (!last) {
                pos = int(k) + int(qint64(j) * m / ph[k].n);
                pos %= m;
            }
            while (slot[std::size_t(pos)] >= 0) pos = (pos + 1) % m;
            slot[std::size_t(pos)] = int(k);
        }
    }
    std::vector<int> used(ph.size(), 0);
    for (int pos = 0; pos < m; ++pos) {
        const int k = slot[std::size_t(pos)];
        const Ph& p = ph[std::size_t(k)];
        // 前 n-1 片各为分片长度,最后一片取余量
        const quint32 piece = (used[std::size_t(k)] + 1 < p.n)
            ? split_us
            : p.l.len_us - quint32(p.n - 1) * (p.n > 1 ? split_us : 0u);
        ++used[std::size_t(k)];
        // 同相相邻片合并:64 位相加后钳到 quint32 上限,不回绕
        if (!out.empty() && out.back().line == p.l.line)
            out.back().len_us = quint32(std::min<quint64>(
                0xFFFFFFFFull, quint64(out.back().len_us) + piece));
        else out.push_back({p.l.line, piece});
    }
    return out;
}

/// @brief 周期内区段划分(相对周期起点,超出周期长度的部分截掉)
/// @param coarse_below_us 粗粒度门限(0=逐时隙):单个信标/TDMA 时隙短于它时同区连续
///        时隙并成一段,CSMA 分片短于它时不分片(每相一段)。示波器粗缩放按像素给出,
///        区段数随可见像素封顶,不随时隙/分片个数增长
inline std::vector<SlotSegment> slot_segments(const BeaconSlotPlan& p,
                                              quint32 coarse_below_us = 0) {
    std::vector<SlotSegment> out;
    if (!p.present || p.period_us == 0) return out;
    quint32 t = 0;
    const auto push = [&](quint32 len, SlotKind kind, quint8 line, bool region) {
        if (len == 0 || t >= p.period_us) return;
        SlotSegment s;
        s.begin_us = t;
        s.end_us = quint32(std::min<quint64>(p.period_us, quint64(t) + len));   // 不回绕
        s.kind = kind;
        s.line = line;
        s.region_start = region;
        out.push_back(s);
        t = s.end_us;
    };
    const auto times = [](int n, quint32 len) {
        return quint32(std::min<quint64>(0xFFFFFFFFull, quint64(n < 0 ? 0 : n) * len));
    };
    const bool coarse_beacon = p.beacon_slot_us < coarse_below_us;
    if (coarse_beacon)
        push(times(p.cco_slots, p.beacon_slot_us), SlotKind::CcoBeacon, 0, true);
    else
        for (int i = 0; i < p.cco_slots; ++i)
            push(p.beacon_slot_us, SlotKind::CcoBeacon, quint8(i + 1), i == 0);
    SlotKind prev_kind = SlotKind::CcoBeacon;
    int run = 0;   // 粗粒度:同类型连续时隙个数
    for (int i = 0; i < p.noncco_slots; ++i) {
        // 按逐个时隙的信标类型分开:代理(PCO)/发现(DISC),类型变化处另起区域
        const SlotKind k = i < p.noncco_types.size()
            ? (p.noncco_types[i] ? SlotKind::PcoBeacon : SlotKind::DiscBeacon)
            : SlotKind::NonCcoBeacon;
        if (coarse_beacon) {
            if (run > 0 && k != prev_kind) { push(times(run, p.beacon_slot_us), prev_kind, 0, true); run = 0; }
            ++run;
        } else {
            push(p.beacon_slot_us, k, 0, i == 0 || k != prev_kind);
        }
        prev_kind = k;
    }
    if (coarse_beacon && run > 0) push(times(run, p.beacon_slot_us), prev_kind, 0, true);
    const int tdma_n = p.tdma_slot_us > 0 ? p.cco_slots + p.pco_slots : 0;
    const auto push_tdma = [&] {
        if (p.tdma_slot_us < coarse_below_us) {
            push(times(tdma_n, p.tdma_slot_us), SlotKind::Tdma, 0, true);
            return;
        }
        for (int i = 0; i < tdma_n; ++i)
            push(p.tdma_slot_us, SlotKind::Tdma, 0, i == 0);
    };
    const quint32 split = p.csma_split_us < coarse_below_us ? 0u : p.csma_split_us;
    const auto push_lines = [&](const QVector<SlotLine>& lines, SlotKind kind) {
        bool first = true;
        for (const SlotLine& l : balance_csma(lines, split, p.tdma_after_csma)) {
            push(l.len_us, kind, l.line, first);
            first = false;
        }
    };
    if (!p.tdma_after_csma) push_tdma();
    push_lines(p.csma, SlotKind::Csma);
    if (p.tdma_after_csma) push_tdma();
    push_lines(p.bind, SlotKind::BindCsma);
    if (t < p.period_us) push(p.period_us - t, SlotKind::Idle, 0, true);
    return out;
}

/// @brief 窗口内区段生成的预算与范围(示波器粗缩放用,严格按像素封顶)
struct SegmentWindow {
    quint32 begin_us = 0;           ///< 窗口(相对周期起点)
    quint32 end_us = 0xFFFFFFFFu;
    quint32 min_len_us = 0;         ///< 短于它的相邻时隙并段(不论类型)
    std::size_t* out_budget = nullptr;  ///< 剩余可输出区段数(共享,逐段扣减;到 0 停)
    std::size_t* gen_budget = nullptr;  ///< 剩余可展开的 CSMA 分片数(共享;不足则该区不分片)
};

/// @brief 只生成与窗口相交的区段:窗口左侧整区跳过不展开,越过右缘即停;
///        相邻短时隙(短于 min_len_us)并段,不因类型交替断开;输出与 CSMA 分片展开
///        都扣共享预算,单周期、多网络合计都不超过调用方给的像素预算
inline std::vector<SlotSegment> slot_segments_window(const BeaconSlotPlan& p,
                                                     const SegmentWindow& w) {
    std::vector<SlotSegment> out;
    if (!p.present || p.period_us == 0 || w.end_us <= w.begin_us) return out;
    const quint32 win_end = std::min(w.end_us, p.period_us);
    quint64 t = 0;
    bool stop = false;
    bool pending = false;
    SlotSegment cur;
    const auto budget_left = [&]() -> bool {
        return !w.out_budget || *w.out_budget > 0;
    };
    const auto flush = [&] {
        if (!pending) return;
        out.push_back(cur);
        pending = false;
        if (w.out_budget && *w.out_budget > 0) --*w.out_budget;
        if (!budget_left()) stop = true;
    };
    const auto put_piece = [&](quint64 len, SlotKind kind, quint8 line, bool region) {
        if (stop || len == 0) return;
        const quint64 b = t;
        const quint64 e = std::min<quint64>(p.period_us, t + len);
        t = e;
        if (e <= w.begin_us) return;                    // 窗口左侧:只推进
        if (b >= win_end) { stop = true; return; }      // 越过右缘:停
        const bool short_piece = (e - b) < w.min_len_us;
        if (pending && cur.end_us == quint32(b) &&
            (short_piece || (cur.end_us - cur.begin_us) < w.min_len_us)) {
            if (cur.kind != kind || cur.line != line) cur.merged = true;
            cur.region_start = cur.region_start || region;
            cur.end_us = quint32(e);
            return;
        }
        flush();
        if (stop) return;
        cur = SlotSegment{};
        cur.begin_us = quint32(b);
        cur.end_us = quint32(e);
        cur.kind = kind;
        cur.line = line;
        cur.region_start = region;
        pending = true;
    };
    const auto times = [](int n, quint32 len) { return quint64(n < 0 ? 0 : n) * len; };
    // 整区在窗口左侧:直接推进,不逐时隙展开
    const auto skip_if_left = [&](quint64 total) {
        if (t + total <= w.begin_us) { t = std::min<quint64>(p.period_us, t + total); return true; }
        return false;
    };
    if (!skip_if_left(times(p.cco_slots, p.beacon_slot_us)))
        for (int i = 0; i < p.cco_slots && !stop; ++i)
            put_piece(p.beacon_slot_us, SlotKind::CcoBeacon, quint8(i + 1), i == 0);
    if (!stop && !skip_if_left(times(p.noncco_slots, p.beacon_slot_us))) {
        SlotKind prev = SlotKind::CcoBeacon;
        for (int i = 0; i < p.noncco_slots && !stop; ++i) {
            const SlotKind k = i < p.noncco_types.size()
                ? (p.noncco_types[i] ? SlotKind::PcoBeacon : SlotKind::DiscBeacon)
                : SlotKind::NonCcoBeacon;
            put_piece(p.beacon_slot_us, k, 0, i == 0 || k != prev);
            prev = k;
        }
    }
    const int tdma_n = p.tdma_slot_us > 0 ? p.cco_slots + p.pco_slots : 0;
    const auto do_tdma = [&] {
        if (stop || skip_if_left(times(tdma_n, p.tdma_slot_us))) return;
        for (int i = 0; i < tdma_n && !stop; ++i) put_piece(p.tdma_slot_us, SlotKind::Tdma, 0, i == 0);
    };
    const auto do_lines = [&](const QVector<SlotLine>& lines, SlotKind kind) {
        if (stop) return;
        quint64 total = 0, pieces = 0;
        for (const SlotLine& l : lines) {
            total += l.len_us;
            if (l.len_us) pieces += (p.csma_split_us > 0 && l.len_us > p.csma_split_us)
                                        ? l.len_us / p.csma_split_us : 1;
        }
        if (skip_if_left(total)) return;
        // 分片短于并段门限、或展开预算不够:该区不分片(每相一段)
        quint32 split = p.csma_split_us < w.min_len_us ? 0u : p.csma_split_us;
        if (split && w.gen_budget) {
            if (pieces > *w.gen_budget) split = 0;
            else *w.gen_budget -= std::size_t(pieces);
        }
        bool first = true;
        for (const SlotLine& l : balance_csma(lines, split, p.tdma_after_csma)) {
            if (stop) break;
            put_piece(l.len_us, kind, l.line, first);
            first = false;
        }
    };
    if (!p.tdma_after_csma) do_tdma();
    do_lines(p.csma, SlotKind::Csma);
    if (p.tdma_after_csma) do_tdma();
    do_lines(p.bind, SlotKind::BindCsma);
    if (!stop && t < p.period_us) put_piece(p.period_us - t, SlotKind::Idle, 0, true);
    if (!stop) flush();
    else if (pending && budget_left()) flush();
    return out;
}

/// @brief 区段短名(示波器标注;节点名恒英文)
inline const char* kind_label(SlotKind k) {
    switch (k) {
        case SlotKind::CcoBeacon:    return "CCO";
        case SlotKind::NonCcoBeacon: return "Beacon";
        case SlotKind::PcoBeacon:    return "PCO";
        case SlotKind::DiscBeacon:   return "DISC";
        case SlotKind::Tdma:         return "TDMA";
        case SlotKind::Csma:         return "CSMA";
        case SlotKind::BindCsma:     return "Bind";
        case SlotKind::Idle:         return "";
    }
    return "";
}

}  // namespace slot_plan

#endif  // BPLC_BEACON_SLOT_PLAN_H
