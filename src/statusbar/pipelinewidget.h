/// @file pipelinewidget.h
/// @brief 底部状态栏流水线动画控件:收帧 → 解析 → 分发 → 入表
/// @details 四节点复用 toolbar_icons 彩色图标,令牌粒子沿连线流动,
///          流速按帧率对数缩放;右侧显示最新帧序号、每秒帧数与队列深度
///          细条;丢帧计数增长时入表节点闪红;空闲/暂停时停住变灰。
///          状态机为纯逻辑(pipeline 命名空间,无 QObject),可探针直测;
///          控件只做采样接入、定时推进与绘制。
#ifndef BPLC_PIPELINEWIDGET_H
#define BPLC_PIPELINEWIDGET_H

#include <QWidget>
#include <QtGlobal>
#include <algorithm>
#include <cmath>

class QTimer;

namespace pipeline {

/// @brief 流水线运行状态(由采样 running/paused 派生)
enum class State {
    Idle,     ///< 未运行:粒子停住,节点变灰
    Running,  ///< 运行中:粒子按帧率流动
    Paused,   ///< 已暂停:粒子停住,节点变灰
};

/// @brief 一次采样(MainWindow 周期喂入;字段口径见 PipelineWidget::set_sample)
struct Sample {
    qint64 latest_frame = -1;   ///< 最新帧序号(-1 = 尚无帧)
    double fps = 0.0;           ///< 每秒帧数(平滑后)
    int queue_depth = 0;        ///< 待处理队列深度(帧数)
    qint64 dropped_total = 0;   ///< 累计丢帧数(单调不减)
    bool running = false;       ///< 采集/回放是否在跑
    bool paused = false;        ///< 是否暂停(仅 running 时有意义)
};

/// @brief 节点个数:收帧/解析/分发/入表
inline constexpr int kNodeCount = 4;
/// @brief 队列细条满格深度(帧;超过按满格显示,数值仍照实显示)
inline constexpr int kQueueFullDepth = 512;

/// @brief 由采样派生状态:未运行为 Idle,运行且暂停为 Paused,其余 Running
inline State state_of(const Sample& s) {
    if (!s.running) return State::Idle;
    return s.paused ? State::Paused : State::Running;
}

/// @brief 粒子流速(节点/秒):帧率对数缩放,低帧率可见、高帧率不糊
/// @details fps<=0 时为 0(运行但无帧不流动);fps=1 约 0.74,10 约 1.33,
///          100 约 2.10,1000 约 2.87,上限 3.2 节点/秒。
inline double speed_nodes_per_sec(double fps) {
    if (!(fps > 0.0)) return 0.0;
    const double v = 0.5 + 0.8 * std::log10(1.0 + fps);
    return std::min(v, 3.2);
}

/// @brief 队列深度细条填充比例 [0,1](对数刻度,小深度也可见)
inline double queue_fraction(int depth) {
    if (depth <= 0) return 0.0;
    const double v = std::log10(1.0 + double(depth)) /
                     std::log10(1.0 + double(kQueueFullDepth));
    return std::min(v, 1.0);
}

/// @brief 流水线动画状态机(纯逻辑:采样 + 时间推进,无定时器/无绘制)
/// @details phase 为令牌在四节点链上的位置(节点单位,[0,kNodeCount) 循环);
///          drop_flash 为入表节点闪红强度 [0,1],丢帧增长时置 1 后指数衰减。
class Machine {
public:
    /// @brief 喂入一次采样:更新状态/流速,丢帧增长触发闪红
    void set_sample(const Sample& s) {
        m_sample = s;
        m_state = state_of(s);
        if (s.dropped_total > m_last_dropped) m_drop_flash = 1.0;
        m_last_dropped = s.dropped_total;
    }

    /// @brief 推进 dt 秒:仅 Running 时粒子前进;闪红始终衰减
    void advance(double dt_sec) {
        if (dt_sec <= 0.0) return;
        if (m_state == State::Running) {
            m_phase += speed_nodes_per_sec(m_sample.fps) * dt_sec;
            m_phase = std::fmod(m_phase, double(kNodeCount));
            if (m_phase < 0.0) m_phase += double(kNodeCount);
        }
        // 闪红衰减:约 0.45 秒衰减到 5% 以下
        m_drop_flash *= std::exp(-dt_sec / 0.15);
        if (m_drop_flash < 0.01) m_drop_flash = 0.0;
    }

    State state() const { return m_state; }
    const Sample& sample() const { return m_sample; }
    double phase() const { return m_phase; }
    double drop_flash() const { return m_drop_flash; }
    /// @brief 当前流速(节点/秒;非 Running 为 0)
    double speed() const {
        return m_state == State::Running
                   ? speed_nodes_per_sec(m_sample.fps)
                   : 0.0;
    }

private:
    Sample m_sample;
    State m_state = State::Idle;
    double m_phase = 0.0;
    double m_drop_flash = 0.0;
    qint64 m_last_dropped = 0;
};

}  // namespace pipeline

/// @brief 状态栏流水线动画控件(独立控件,由 MainWindow 放入状态栏)
/// @details 内部定时器约 30 fps,仅运行中且可见时跑;空闲/暂停/隐藏即停表,
///          不耗 CPU。文本中英双语(trl::L),节点图标复用 toolbar_icons。
class PipelineWidget : public QWidget {
    Q_OBJECT
public:
    explicit PipelineWidget(QWidget* parent = nullptr);

    /// @brief 喂入一次采样并按需启停动画定时器
    /// @param latest_frame 最新帧序号(-1 = 尚无帧)
    /// @param fps 每秒帧数(平滑后)
    /// @param queue_depth 待处理队列深度(帧数)
    /// @param dropped_total 累计丢帧数(单调不减,增长时入表节点闪红)
    /// @param running 采集/回放是否在跑
    /// @param paused 是否暂停
    void set_sample(qint64 latest_frame, double fps, int queue_depth,
                    qint64 dropped_total, bool running, bool paused);

    pipeline::State state() const { return m_machine.state(); }
    QSize sizeHint() const override;
    QSize minimumSizeHint() const override;

protected:
    void paintEvent(QPaintEvent* event) override;
    void showEvent(QShowEvent* event) override;
    void hideEvent(QHideEvent* event) override;

private:
    void sync_timer();

    pipeline::Machine m_machine;
    QHash<int, QPixmap> m_icon_cache;  ///< 节点图标缓存(键含像素比尺寸与激活态)
    QTimer* m_timer = nullptr;
};

#endif  // BPLC_PIPELINEWIDGET_H
