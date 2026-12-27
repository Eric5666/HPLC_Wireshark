/// @file serialreader.h
/// @brief ReaderWorker + SerialReader:后台切帧的两种封装
/// @details ReaderConfig 是用户配置;ReaderMode 区分串口/文件/裸 hex。
///          ReaderWorker 在独立 QThread 跑,SerialReader 仅做线程包装。
#ifndef BPLC_SERIALREADER_H
#define BPLC_SERIALREADER_H

#include <QObject>
#include <QThread>
#include <QSerialPort>
#include <QFile>
#include <QTimer>
#include <QString>
#include <QMetaType>
#include <atomic>
#include <functional>
#include <memory>

#include "bplcframe.h"
#include "frame_credit.h"

enum class ReaderMode {
    SerialPort,
    FilePlayback,
    RawHex
};

struct ReaderConfig {
    ReaderMode mode;
    QString    serial_name;
    qint32     baud_rate;
    QSerialPort::DataBits data_bits;
    QSerialPort::StopBits stop_bits;
    QSerialPort::Parity   parity;
    QString    file_path;

    ReaderConfig()
        : mode(ReaderMode::SerialPort),
          baud_rate(460800),
          data_bits(QSerialPort::Data8),
          stop_bits(QSerialPort::OneStop),
          parity(QSerialPort::NoParity) {}
};
Q_DECLARE_METATYPE(ReaderConfig)

class ReaderWorker : public QObject {
    Q_OBJECT
public:
    explicit ReaderWorker(QObject* parent = nullptr);
    ~ReaderWorker() override;

    /// @brief 立即请求中止当前会话(原子量,线程安全);
    ///        供 GUI 线程在 stop() 时直接调用,无需等待事件循环。
    void abort();
    /// @brief 分配新会话号并设为当前会话(任意线程;SerialReader::start 在 GUI 线程调用)
    /// @details 会话号取代旧的布尔中止标志:start 之后紧跟 stop 时,worker 稍后处理
    ///          start 也不会把 stop 抹掉(旧实现 start_reading 里 m_abort=false)。
    quint64 begin_session();
    /// @brief 是否正在采集/回放(线程安全;串口打开、文件/裸hex 回放期间为真)
    bool is_active() const { return m_active.load(); }
    quint64 current_session() const { return m_current_session.load(); }
    /// @brief 设置帧流背压额度(线程启动前调用;空=不限流)
    void set_flow_credit(std::shared_ptr<FrameCredit> credit) { m_credit = std::move(credit); }
    /// @brief 文件设备工厂:按路径打开只读设备(ZIP 透明解压由注入方实现,
    ///        本文件不链接压缩库,直链本文件的探针不受影响)。空=普通 QFile。
    ///        工厂返回已 open 的设备或 nullptr 并填 err。
    using FileDeviceFactory =
        std::function<QIODevice*(const QString& path, QString* err)>;
    void set_file_device_factory(FileDeviceFactory f) { m_file_factory = std::move(f); }

public slots:
    /// @brief 直接启动(测试/同线程调用):自动分配新会话
    void start_reading(const ReaderConfig& cfg);
    /// @brief 以指定会话号启动(SerialReader 排队调用);会话已被 stop/新 start 取代则立即返回
    void start_session(const ReaderConfig& cfg, quint64 session);
    void stop_reading();

signals:
    /// @param credit_gen 该帧背压额度所属代号(FrameCredit;0=未占额度),消费者归还时原样交回
    void frame_ready(BplcFrame frame, quint64 credit_gen);
    void status_message(QString msg);
    void error_occurred(QString err);
    /// @brief 采集中串口资源错误(拔出/设备消失):worker 已自停,
    ///        界面据此停采集并系统通知+状态栏明示(每会话至多一次)
    void serial_resource_error(QString port_name, QString message,
                               quint64 session);
    void finished();
    void progress_percent(int percent);   ///< 文件回放进度(0-100)

private slots:
    void on_serial_ready_read();
    void on_serial_error(QSerialPort::SerialPortError error);

private:
    friend class ReaderWorkerTestAccess;
    void try_extract_frame();
    /// @brief 打开回放/hex 输入:工厂注入(ZIP 解压)或普通 QFile;失败填 err
    QIODevice* open_input_file(const QString& path, QString* err);
    /// @brief 发出一帧:先取背压额度(在途满则等待,中止则丢弃并返回 false)
    bool emit_frame(const BplcFrame& frame);
    void emit_drop_frame(const QByteArray& wire, const QString& reason,
                         qint64 arrival_us, const QByteArray& data = QByteArray());
    /// @brief 超长帧 DROP:限速(1 秒最多 1 条),被抑制的仍计入 m_frame_count,
    ///        抑制数汇总进下一条实际发出的原因文本;wire 用 m_drop_wire 复用
    void emit_overlong_drop(const QString& reason);
    /// @brief 把被限速抑制的超长帧计数补发成一条 DROP 行
    /// @details stop_reading() 与回放 EOF 调用:否则这些帧只计入 m_frame_count,
    ///          用户永远看不到"另有 N 帧超长被抑制"。wire 用 m_suppressed_wire
    ///          (最后一个被抑制帧的副本),不依赖此刻的 m_in_buf;计数为 0 时不发行,
    ///          发出后抑制计数与限速时刻清零。
    void flush_suppressed_overlong_drop();
    /// @brief 把 0x3C + m_in_buf 前 4 KiB + 0x3E 写入 dst(复用 dst 容量)
    void fill_overlong_wire(QByteArray& dst) const;
    void process_raw_hex_line(const QByteArray& line);
    /// @brief 解析裸 hex 文本头行时间(TIME: / ISO 文本),失败返回 -1
    qint64 parse_time_header(const QByteArray& line);
    /// @brief 8B BCD 时间标注 → epoch ms(文件头/段间;非法返回 -1)
    qint64 bcd_ms_of(const QByteArray& bcd8);
    /// @brief 文件回放:缓冲开头若为完整 8B BCD 段标注则消费并重置时间轴
    bool try_consume_bcd_tag();
    /// @brief 缓冲内最后一个合法 8B BCD 标注的偏移;无则 -1(O(n),无 0x3C 时整段丢弃用)
    int last_bcd_tag_offset(const QByteArray& buf);

    QSerialPort* m_serial;
    QIODevice*   m_file;   ///< 回放/hex 输入设备(QFile 或 ZIP 解压流)
    QByteArray   m_in_buf;
    bool         m_get3c;
    qint64       m_frame_rx_us;   ///< 当前帧起始 0x3C 的单调 µs 接收时刻(实时)
    qint64       m_playback_base_ms;  ///< 回放 bin 当前段 8B BCD 标注(首帧/断段本地时刻;-1=无)
    bool         m_first_frame;   ///< 回放首帧标志(首帧用标注时间)
    quint32      m_last_ntb;      ///< 上一帧帧内 NTB(回放时间轴 tick 差)
    qint64       m_last_ft_us;    ///< 上一帧 frame_time(epoch us;毫秒余数保留不逐帧截断)
    bool         m_running;
    bool         m_resource_error_reported = false;  ///< 本会话资源错误已上报(防重复通知)
    /// @brief 本次运行是否已被取消(stop() 或新的 start() 改了当前会话号)
    bool aborted() const { return m_current_session.load() != m_run_session; }
    std::atomic<quint64> m_session_gen{0};     ///< 会话号生成器
    std::atomic<quint64> m_current_session{0}; ///< 当前有效会话(0=已停止;GUI 线程直接改)
    quint64      m_run_session = 0;            ///< 本 worker 正在运行的会话号(worker 线程)
    std::shared_ptr<FrameCredit> m_credit; ///< 帧流背压额度(SerialReader 持有同一份)
    std::atomic<bool> m_active;  ///< 正在采集/回放(串口/文件/裸hex 均置位;供 is_running 查询)
    qint64       m_raw_base_ms;   ///< 裸 hex 文本首帧时间(epoch ms;-1=未给出,回退本地)
    bool         m_hex_seg_first; ///< 裸 hex 当前段首帧标志(段首用 TIME 头时间)
    quint32      m_hex_seg_base_ts;  ///< 裸 hex 段首帧 ts4(NTB tick,累计差分基准)
    qint64       m_hex_seg_base_us;  ///< 裸 hex 段首帧时刻(epoch µs,累计差分基准)
    qint64       m_last_local_ms; ///< 实时串口上一帧本地接收时刻(断段判断)
    bool         m_pending_seg_start; ///< 实时串口新采集段首帧待标 seg_start(停止→恢复/首帧)
    qint64       m_file_size;     ///< 回放文件总大小(字节,算进度用)
    int          m_last_progress; ///< 上次上报的进度百分比(节流,避免重复刷)
    qint64       m_frame_count;   ///< 本次回放已切出的帧数(日志统计用)
    QByteArray   m_drop_wire;     ///< 超长 DROP 的 raw_wire 复用缓冲(0x3C+4KB+0x3E)
    QByteArray   m_suppressed_wire; ///< 最后一个被抑制超长帧的 wire(stop/EOF 汇总行用,与 m_in_buf 解耦)
    qint64       m_last_overlong_drop_us;  ///< 上次发出的超长 DROP 的单调时刻(µs)
    int          m_overlong_drop_suppressed;  ///< 上次发出后被限速抑制的超长帧数
    ReaderConfig m_cfg;
    FileDeviceFactory m_file_factory;  ///< 文件设备工厂(空=QFile)
};

class SerialReader : public QObject {
    Q_OBJECT
public:
    explicit SerialReader(QObject* parent = nullptr);
    ~SerialReader() override;

    bool start(const ReaderConfig& cfg);
    void stop();
    bool is_running() const;   ///< 是否正在采集/回放(转发 worker 状态)
    /// @brief 文件设备工厂转发 worker(启动前调用;ZIP 透明解压注入点)
    void set_file_device_factory(ReaderWorker::FileDeviceFactory f);
    /// @brief 帧流背压额度:消费者(FrameDispatcher)处理完一帧后 release
    std::shared_ptr<FrameCredit> flow_credit() const { return m_credit; }

signals:
    void request_start(ReaderConfig cfg, quint64 session);
    void request_stop();
    /// @param credit_gen 该帧背压额度所属代号(FrameCredit;0=未占额度),消费者归还时原样交回
    void frame_ready(BplcFrame frame, quint64 credit_gen);
    void status_message(QString msg);
    void error_occurred(QString err);
    /// @brief 采集中串口资源错误(转发 worker,见 ReaderWorker 同名信号)
    void serial_resource_error(QString port_name, QString message,
                               quint64 session);
    void progress_percent(int percent);
    void finished();   ///< 采集/回放结束(worker 完成)

private slots:
    void on_frame(BplcFrame f, quint64 credit_gen);
    void on_status(QString s);
    void on_error(QString e);
    void on_progress(int p);
    void on_serial_resource_error(QString port_name, QString message,
                                  quint64 session);

private:
    QThread*      m_thread;
    ReaderWorker* m_worker;
    std::shared_ptr<FrameCredit> m_credit;
};

#endif  // BPLC_SERIALREADER_H
