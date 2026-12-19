/// @file zip_stream.h
/// @brief ZIP 单条目流式读写(miniz 第三方库,public domain/Unlicense,仓内 3rdparty/miniz)
/// @details 导出:ZipEntryWriterDevice 是只写 QIODevice,内部线程用
///          mz_zip_writer_add_read_buf_callback 从有界管道拉数据,调用方推式写,
///          全程不把整份导出载入内存。导入:ZipEntryReaderDevice 是只读顺序
///          QIODevice,mz_zip_reader_extract_iter_read 流式解压单个条目;
///          条目名做 zip-slip 校验(虽不落盘解压,仍拒绝绝对路径/盘符/.. 穿越),
///          解压总量有硬上限(条目声明大小与实际流出双重把关,防 zip bomb)。
///          两端都经 miniz 自定义 IO 回调走 QFile,中文路径不经窄字符 fopen。
#ifndef BPLC_ZIP_STREAM_H
#define BPLC_ZIP_STREAM_H

#include <QIODevice>
#include <QString>

namespace zipstream {

/// 解压总量默认上限(2 GiB):回放/hex 正常文件远小于此,超限视为异常压缩包
constexpr qint64 kDefaultMaxUncompressed = qint64(2) * 1024 * 1024 * 1024;

/// @brief 文件头是否为 ZIP(PK\x03\x04 本地头 / PK\x05\x06 空包 / PK\x07\x08 分卷)
bool is_zip_file(const QString& path);

/// @brief ZIP 内首个受支持条目的名字(.bin/.txt/.hex,大小写不敏感;.csv 不选);
///        非 ZIP 或无受支持条目返回空串。供导入按内层扩展名判模式。
QString first_supported_entry_name(const QString& path);

/// @brief 打开文件:是 ZIP 则返回流式解压其受支持条目的设备,否则返回普通 QFile。
/// @param max_uncompressed 解压总量上限(字节,<=0 不限);仅 ZIP 路径生效
/// @param[out] err 失败原因(英文诊断);成功时清空
/// @return 已 open(ReadOnly)的设备,调用方拥有;失败 nullptr
QIODevice* open_maybe_zip(const QString& path, qint64 max_uncompressed, QString* err);

}  // namespace zipstream

/// @brief ZIP 单条目流式写设备(只写,顺序)
/// @details open() 后 write() 推数据;必须调用 finish() 收尾(写中央目录并
///          等待内部线程结束),finish 返回 false 即导出失败。close() 未
///          finish 时按放弃处理(文件不完整)。
class ZipEntryWriterDevice : public QIODevice {
    Q_OBJECT
public:
    ZipEntryWriterDevice(const QString& path, const QString& entry_name,
                         QObject* parent = nullptr);
    ~ZipEntryWriterDevice() override;

    bool open(OpenMode mode) override;
    void close() override;
    bool isSequential() const override { return true; }

    /// @brief 收尾:关管道、等压缩线程写完中央目录;返回整体是否成功
    bool finish();

protected:
    qint64 readData(char*, qint64) override { return -1; }
    qint64 writeData(const char* data, qint64 len) override;

private:
    struct Impl;
    Impl* m_impl;
};

/// @brief ZIP 单条目流式读设备(只读,顺序)
/// @details 构造时不打开;open() 校验条目名/加密/声明大小后开始流式解压。
///          读到 EOF 后用 stream_ok() 判 CRC/截断/超限是否出错。
class ZipEntryReaderDevice : public QIODevice {
    Q_OBJECT
public:
    ZipEntryReaderDevice(const QString& path, qint64 max_uncompressed,
                         QObject* parent = nullptr);
    ~ZipEntryReaderDevice() override;

    bool open(OpenMode mode) override;
    void close() override;
    bool isSequential() const override { return true; }
    bool atEnd() const override;

    /// @brief 选中的条目名(open 成功后有效)
    QString entry_name() const;
    /// @brief 流是否完整无误(EOF 后查:CRC 失败/截断/超限均为 false)
    bool stream_ok() const;
    /// @brief 失败原因(英文诊断,空=无)
    QString stream_error() const;

protected:
    qint64 readData(char* data, qint64 maxlen) override;
    qint64 writeData(const char*, qint64) override { return -1; }

private:
    struct Impl;
    Impl* m_impl;
};

#endif  // BPLC_ZIP_STREAM_H
