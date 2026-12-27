/// @file zip_stream.cpp
/// @brief ZIP 单条目流式读写实现(miniz;许可见 3rdparty/miniz/miniz.h 末尾 Unlicense)
#include "zip_stream.h"

#include <QFile>
#include <QFileInfo>
#include <QMutex>
#include <QThread>
#include <QWaitCondition>

#include <cstring>
#include <memory>

#include "miniz.h"
#include "miniz_zip.h"

namespace {

/// @brief ZIP 记录签名(小端 u32,格式类型判断用枚举,不用裸字节比较)
enum class ZipSignature : quint32 {
    LocalFileHeader   = 0x04034B50,  ///< PK\x03\x04 本地文件头
    EndOfCentralDir   = 0x06054B50,  ///< PK\x05\x06 中央目录结束(空包)
    SpannedMarker     = 0x08074B50,  ///< PK\x07\x08 分卷标记
};
/// @brief 读 4 字节小端签名(调用方保证 size>=4)
ZipSignature zip_signature_of(const QByteArray& b) {
    return static_cast<ZipSignature>(quint32(quint8(b[0]))
        | (quint32(quint8(b[1])) << 8)
        | (quint32(quint8(b[2])) << 16)
        | (quint32(quint8(b[3])) << 24));
}

// ── 有界管道:导出线程推、压缩线程拉 ─────────────────────────────
struct Pipe {
    QMutex mutex;
    QWaitCondition not_empty;
    QWaitCondition not_full;
    QByteArray buf;
    int head = 0;  // 已拉走前缀偏移,避免每次 pull 都 memmove 整缓冲
    bool closed = false;   // 推端结束(EOF)
    bool aborted = false;  // 任一端出错,双向唤醒退出
    static constexpr int kCap = 256 * 1024;

    // 推端:返回实际写入(<len 即已中止)
    qint64 push(const char* data, qint64 len) {
        QMutexLocker lock(&mutex);
        qint64 done = 0;
        while (done < len) {
            if (aborted) return done;
            if (buf.size() - head >= kCap) {
                not_full.wait(&mutex);
                continue;
            }
            const int chunk = int(qMin<qint64>(len - done, kCap - (buf.size() - head)));
            buf.append(data + done, chunk);
            done += chunk;
            not_empty.wakeOne();
        }
        return done;
    }
    // 拉端(miniz read 回调):返回读到的字节数,0=EOF/中止
    size_t pull(void* dst, size_t n) {
        QMutexLocker lock(&mutex);
        while (buf.size() - head <= 0 && !closed && !aborted)
            not_empty.wait(&mutex);
        if (aborted || buf.size() - head <= 0) return 0;
        const int chunk = int(qMin<qint64>(qint64(n), buf.size() - head));
        std::memcpy(dst, buf.constData() + head, size_t(chunk));
        head += chunk;
        if (head == buf.size()) { buf.clear(); head = 0; }
        else if (head >= kCap) { buf.remove(0, head); head = 0; }  // 偶尔压实
        not_full.wakeOne();
        return size_t(chunk);
    }
    void close_push() {
        QMutexLocker lock(&mutex);
        closed = true;
        not_empty.wakeAll();
    }
    void abort() {
        QMutexLocker lock(&mutex);
        aborted = true;
        not_empty.wakeAll();
        not_full.wakeAll();
    }
};

// miniz IO 回调:走 QFile(随机偏移读写),避开窄字符 fopen 的中文路径问题
size_t zip_read_cb(void* opaque, mz_uint64 ofs, void* buf, size_t n) {
    auto* f = static_cast<QFile*>(opaque);
    if (!f->seek(qint64(ofs))) return 0;
    const qint64 got = f->read(static_cast<char*>(buf), qint64(n));
    return got < 0 ? 0 : size_t(got);
}
size_t zip_write_cb(void* opaque, mz_uint64 ofs, const void* buf, size_t n) {
    auto* f = static_cast<QFile*>(opaque);
    if (!f->seek(qint64(ofs))) return 0;
    const qint64 put = f->write(static_cast<const char*>(buf), qint64(n));
    return put < 0 ? 0 : size_t(put);
}
size_t pipe_read_cb(void* opaque, mz_uint64, void* buf, size_t n) {
    return static_cast<Pipe*>(opaque)->pull(buf, n);
}

/// zip-slip 校验:拒绝绝对路径、盘符、反斜杠与 .. 穿越(本实现不落盘解压,
/// 仍按纵深防御拒绝,条目名也可能被后续代码用作路径)
bool entry_name_safe(const QString& name) {
    if (name.isEmpty() || name.startsWith(QLatin1Char('/'))
        || name.contains(QLatin1Char('\\')) || name.contains(QLatin1Char(':')))
        return false;
    const QStringList parts = name.split(QLatin1Char('/'));
    for (const QString& p : parts)
        if (p == QStringLiteral("..")) return false;
    return true;
}

bool supported_entry(const QString& name) {
    const QString lower = name.toLower();
    return lower.endsWith(QStringLiteral(".bin"))
        || lower.endsWith(QStringLiteral(".txt"))
        || lower.endsWith(QStringLiteral(".hex"));  // .csv 仅导出不支持导入,不选
}

/// 打开 ZIP 读端并选条目:首个受支持扩展名(.bin/.txt/.hex)的非目录条目;
/// 无受支持条目即失败(不回退选 .csv 等不可导入条目)。
/// 成功时 zip 已 init,调用方负责 mz_zip_reader_end。
bool open_reader(QFile& file, mz_zip_archive& zip, mz_uint& index,
                 mz_zip_archive_file_stat& stat, QString& err) {
    std::memset(&zip, 0, sizeof(zip));
    zip.m_pRead = &zip_read_cb;
    zip.m_pIO_opaque = &file;
    if (!mz_zip_reader_init(&zip, mz_uint64(file.size()), 0)) {
        err = QStringLiteral("not a valid ZIP archive (miniz error %1)")
                  .arg(int(mz_zip_get_last_error(&zip)));
        return false;
    }
    const mz_uint total = mz_zip_reader_get_num_files(&zip);
    for (mz_uint i = 0; i < total; ++i) {
        mz_zip_archive_file_stat st;
        if (!mz_zip_reader_file_stat(&zip, i, &st)) continue;
        if (st.m_is_directory) continue;
        if (supported_entry(QString::fromUtf8(st.m_filename))) {
            index = i;
            stat = st;
            return true;
        }
    }
    err = QStringLiteral("ZIP archive contains no supported entry (.bin/.txt/.hex)");
    mz_zip_reader_end(&zip);
    return false;
}

}  // namespace

// ── ZipEntryWriterDevice ─────────────────────────────────────────
struct ZipEntryWriterDevice::Impl {
    QString path;
    QString entry;
    QFile file;
    Pipe pipe;
    QThread* thread = nullptr;
    bool ok = false;
    bool finished = false;
};

ZipEntryWriterDevice::ZipEntryWriterDevice(const QString& path,
                                           const QString& entry_name,
                                           QObject* parent)
    : QIODevice(parent), m_impl(new Impl) {
    m_impl->path = path;
    m_impl->entry = entry_name;
}

ZipEntryWriterDevice::~ZipEntryWriterDevice() {
    if (m_impl->thread) {           // 未 finish 的放弃路径:中止管道并回收线程
        m_impl->pipe.abort();
        m_impl->thread->wait();
        delete m_impl->thread;
    }
    delete m_impl;
}

bool ZipEntryWriterDevice::open(OpenMode mode) {
    if (!(mode & WriteOnly)) {
        setErrorString(QStringLiteral("ZIP writer is write-only"));
        return false;
    }
    m_impl->file.setFileName(m_impl->path);
    if (!m_impl->file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        setErrorString(m_impl->file.errorString());
        return false;
    }
    Impl* im = m_impl;
    m_impl->thread = QThread::create([im]() {
        mz_zip_archive zip;
        std::memset(&zip, 0, sizeof(zip));
        zip.m_pWrite = &zip_write_cb;
        zip.m_pIO_opaque = &im->file;
        bool ok = mz_zip_writer_init(&zip, 0) != 0;
        if (ok) {
            const QByteArray name = im->entry.toUtf8();
            ok = mz_zip_writer_add_read_buf_callback(
                     &zip, name.constData(), &pipe_read_cb, &im->pipe,
                     // max_size 须 <4GiB:传 ~0 会让每条目带空 zip64 extra
                     // (extract version 仍 20,严格工具可能报错);导入上限
                     // 2GiB,导出条目实际远小于此上限
                     mz_uint64(0xFFFFFFFEu), nullptr, nullptr, 0,
                     MZ_DEFAULT_COMPRESSION, nullptr, 0, nullptr, 0) != 0;
        }
        if (ok) ok = mz_zip_writer_finalize_archive(&zip) != 0;
        mz_zip_writer_end(&zip);
        im->ok = ok;
        if (!ok) im->pipe.abort();  // 唤醒可能堵在 push 的导出线程
    });
    m_impl->thread->start();
    return QIODevice::open(mode);
}

qint64 ZipEntryWriterDevice::writeData(const char* data, qint64 len) {
    const qint64 done = m_impl->pipe.push(data, len);
    return done == len ? len : -1;
}

bool ZipEntryWriterDevice::finish() {
    if (m_impl->finished) return m_impl->ok;
    m_impl->finished = true;
    m_impl->pipe.close_push();
    if (m_impl->thread) {
        m_impl->thread->wait();
        delete m_impl->thread;
        m_impl->thread = nullptr;
    }
    m_impl->file.close();
    const bool ok = m_impl->ok && m_impl->file.error() == QFile::NoError;
    if (!ok) setErrorString(QStringLiteral("ZIP compression failed"));
    QIODevice::close();
    return ok;
}

void ZipEntryWriterDevice::close() {
    if (!m_impl->finished && m_impl->thread) {
        m_impl->pipe.abort();       // 放弃:不写中央目录,文件作废
        m_impl->thread->wait();
        delete m_impl->thread;
        m_impl->thread = nullptr;
        m_impl->file.close();
        m_impl->finished = true;
    }
    QIODevice::close();
}

// ── ZipEntryReaderDevice ─────────────────────────────────────────
struct ZipEntryReaderDevice::Impl {
    QString path;
    qint64 cap = 0;
    QFile file;
    mz_zip_archive zip;
    mz_zip_reader_extract_iter_state* iter = nullptr;
    QString entry;
    qint64 produced = 0;
    bool eof = false;
    QString error;
    Impl() { std::memset(&zip, 0, sizeof(zip)); }
};

ZipEntryReaderDevice::ZipEntryReaderDevice(const QString& path,
                                           qint64 max_uncompressed,
                                           QObject* parent)
    : QIODevice(parent), m_impl(new Impl) {
    m_impl->path = path;
    m_impl->cap = max_uncompressed;
}

ZipEntryReaderDevice::~ZipEntryReaderDevice() {
    close();
    delete m_impl;
}

bool ZipEntryReaderDevice::open(OpenMode mode) {
    if (!(mode & ReadOnly)) {
        setErrorString(QStringLiteral("ZIP reader is read-only"));
        return false;
    }
    m_impl->file.setFileName(m_impl->path);
    if (!m_impl->file.open(QIODevice::ReadOnly)) {
        setErrorString(m_impl->file.errorString());
        return false;
    }
    mz_uint index = 0;
    mz_zip_archive_file_stat stat;
    QString err;
    if (!open_reader(m_impl->file, m_impl->zip, index, stat, err)) {
        setErrorString(err);
        m_impl->error = err;
        m_impl->file.close();
        return false;
    }
    m_impl->entry = QString::fromUtf8(stat.m_filename);
    auto fail = [this](const QString& e) {
        setErrorString(e);
        m_impl->error = e;
        mz_zip_reader_end(&m_impl->zip);
        m_impl->file.close();
        return false;
    };
    if (!entry_name_safe(m_impl->entry))
        return fail(QStringLiteral("unsafe ZIP entry name: %1").arg(m_impl->entry));
    if (stat.m_is_encrypted)
        return fail(QStringLiteral("encrypted ZIP entry is not supported"));
    if (m_impl->cap > 0 && qint64(stat.m_uncomp_size) > m_impl->cap)
        return fail(QStringLiteral("ZIP entry too large when decompressed: %1 bytes (limit %2)")
                        .arg(qint64(stat.m_uncomp_size)).arg(m_impl->cap));
    // 压缩比守卫:声明解压量远超包体且绝对量不小,按 zip bomb 拒绝
    if (stat.m_comp_size > 0 && stat.m_uncomp_size > 16 * 1024 * 1024
        && stat.m_uncomp_size / stat.m_comp_size > 1000)
        return fail(QStringLiteral("ZIP entry compression ratio too high (possible zip bomb)"));
    // 本地头 CRC 与中央目录不一致即损坏(miniz 只校验中央目录 CRC,
    // 本地头被篡改/传输损坏不会被 iter_free 发现);本地 CRC 为 0 是
    // data-descriptor 流式写法的合法形态,不判
    if (m_impl->file.seek(qint64(stat.m_local_header_ofs))) {
        const QByteArray lh = m_impl->file.read(18);
        if (lh.size() == 18
            && zip_signature_of(lh) == ZipSignature::LocalFileHeader) {
            const quint32 local_crc = quint32(quint8(lh[14]))
                | (quint32(quint8(lh[15])) << 8)
                | (quint32(quint8(lh[16])) << 16)
                | (quint32(quint8(lh[17])) << 24);
            if (local_crc != 0 && local_crc != stat.m_crc32)
                return fail(QStringLiteral("ZIP local header CRC does not match central directory (archive corrupted)"));
        }
    }
    m_impl->iter = mz_zip_reader_extract_iter_new(&m_impl->zip, index, 0);
    if (!m_impl->iter)
        return fail(QStringLiteral("cannot start ZIP entry decompression"));
    return QIODevice::open(mode);
}

qint64 ZipEntryReaderDevice::readData(char* data, qint64 maxlen) {
    if (m_impl->eof) return 0;
    if (!m_impl->error.isEmpty()) return -1;
    // 实际流出量再把一道关(条目声明大小可伪造)
    qint64 want = maxlen;
    if (m_impl->cap > 0)
        want = qMin(want, m_impl->cap + 1 - m_impl->produced);
    if (want <= 0) {
        m_impl->error = QStringLiteral("ZIP entry exceeds decompressed size limit %1")
                            .arg(m_impl->cap);
        setErrorString(m_impl->error);
        return -1;
    }
    const size_t got = mz_zip_reader_extract_iter_read(m_impl->iter, data, size_t(want));
    if (got == 0) {
        m_impl->eof = true;
        // miniz 的 CRC/长度校验只在 iter_free 里做,read 到尾不报错:
        // 必须在此立即 free 并查返回值,否则损坏包静默导入错误数据
        const mz_bool crc_ok = mz_zip_reader_extract_iter_free(m_impl->iter);
        m_impl->iter = nullptr;
        const mz_zip_error e = mz_zip_get_last_error(&m_impl->zip);
        if (!crc_ok || e != MZ_ZIP_NO_ERROR) {
            m_impl->error = QStringLiteral("ZIP decompression failed (miniz error %1, CRC mismatch or truncation; archive corrupted)")
                                .arg(int(e));
            setErrorString(m_impl->error);
            return -1;
        }
        return 0;
    }
    m_impl->produced += qint64(got);
    if (m_impl->cap > 0 && m_impl->produced > m_impl->cap) {
        m_impl->error = QStringLiteral("ZIP entry exceeds decompressed size limit %1")
                            .arg(m_impl->cap);
        setErrorString(m_impl->error);
        return -1;
    }
    return qint64(got);
}

bool ZipEntryReaderDevice::atEnd() const {
    return m_impl->eof || QIODevice::atEnd();
}

void ZipEntryReaderDevice::close() {
    if (m_impl->iter) {  // 未读到 EOF 的放弃路径:free 不查 CRC(未读完)
        mz_zip_reader_extract_iter_free(m_impl->iter);
        m_impl->iter = nullptr;
    }
    if (m_impl->zip.m_pState) mz_zip_reader_end(&m_impl->zip);
    if (m_impl->file.isOpen()) m_impl->file.close();
    QIODevice::close();
}

QString ZipEntryReaderDevice::entry_name() const { return m_impl->entry; }
bool ZipEntryReaderDevice::stream_ok() const { return m_impl->error.isEmpty(); }
QString ZipEntryReaderDevice::stream_error() const { return m_impl->error; }

// ── zipstream 工具 ───────────────────────────────────────────────
namespace zipstream {

bool is_zip_file(const QString& path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return false;
    const QByteArray head = f.read(4);
    if (head.size() != 4) return false;
    const ZipSignature sig = zip_signature_of(head);
    return sig == ZipSignature::LocalFileHeader
        || sig == ZipSignature::EndOfCentralDir
        || sig == ZipSignature::SpannedMarker;
}

QString first_supported_entry_name(const QString& path) {
    if (!is_zip_file(path)) return QString();
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return QString();
    mz_zip_archive zip;
    mz_uint index = 0;
    mz_zip_archive_file_stat stat;
    QString err;
    if (!open_reader(file, zip, index, stat, err)) return QString();
    const QString name = QString::fromUtf8(stat.m_filename);
    mz_zip_reader_end(&zip);
    return supported_entry(name) ? name : QString();
}

QIODevice* open_maybe_zip(const QString& path, qint64 max_uncompressed, QString* err) {
    if (err) err->clear();
    if (is_zip_file(path)) {
        auto* dev = new ZipEntryReaderDevice(path, max_uncompressed);
        if (!dev->open(QIODevice::ReadOnly)) {
            if (err) *err = dev->errorString();
            delete dev;
            return nullptr;
        }
        return dev;
    }
    auto* file = new QFile(path);
    if (!file->open(QIODevice::ReadOnly)) {
        if (err) *err = file->errorString();
        delete file;
        return nullptr;
    }
    return file;
}

}  // namespace zipstream
