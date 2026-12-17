/// @file frame_wrap_launcher.cpp
/// @brief 报文封装工具 frame_wrap 启动器实现
#include "frame_wrap_launcher.h"

#include "i18n.h"

#include <QAction>
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QMenu>
#include <QMessageBox>
#include <QProcess>
#include <QStandardPaths>
#include <QStringList>

namespace {

struct I18nRegFrameWrapLauncher {
    I18nRegFrameWrapLauncher() {
        trl::register_en("报文封装工具(frame_wrap)...",
                         "Frame Wrap Tool (frame_wrap)...");
        trl::register_en("报文封装工具", "Frame Wrap Tool");
        trl::register_en("未找到报文封装工具脚本,已试以下路径:\n%1\n请确认安装包完整(脚本应随包在 tools/frame_wrap 目录)。",
            "Frame wrap script not found. Tried:\n%1\nPlease check the installation is complete (the script ships in the tools/frame_wrap directory).");
        trl::register_en("未找到可用的 Python 3(已试:%1)。\n报文封装工具依赖 Python 3 标准库 tkinter,请安装 Python 3 后重试(Linux 可装 python3-tk)。",
            "No usable Python 3 found (tried: %1).\nThe frame wrap tool needs Python 3 with tkinter; install Python 3 and retry (on Linux: python3-tk).");
        trl::register_en("报文封装工具启动失败:%1\n请确认 Python 3 与 tkinter 可用(Linux 可装 python3-tk)。",
            "Failed to start the frame wrap tool: %1\nPlease make sure Python 3 and tkinter are available (on Linux: python3-tk).");
    }
};
const I18nRegFrameWrapLauncher g_i18n_reg_frame_wrap_launcher;

/// @brief 脚本候选路径(按布局顺序):
///        1. exe 同目录下 tools/frame_wrap —— Windows 安装目录;
///           开发构建 exe 在仓库根时亦命中
///        2. exe 上两级 tools/frame_wrap —— Linux 压缩包/AppImage
///           (exe 在 usr/bin,工具在包根 tools/)
///        3. exe 上一级 tools/frame_wrap —— 开发构建目录(如 build_linux)
///        4. exe 同目录 —— 手工拷贝兜底
QStringList script_candidates() {
    const QString app_dir = QCoreApplication::applicationDirPath();
    const QString rel = QStringLiteral("tools/frame_wrap/frame_wrap_gui.py");
    QStringList out;
    for (const QString& base : {app_dir,
                                app_dir + QStringLiteral("/../.."),
                                app_dir + QStringLiteral("/..")}) {
        out << QDir::cleanPath(base + QLatin1Char('/') + rel);
    }
    out << QDir::cleanPath(
        app_dir + QStringLiteral("/frame_wrap_gui.py"));
    out.removeDuplicates();
    return out;
}

/// @brief Python 解释器候选:Windows 优先无控制台的 pythonw/pyw
QStringList python_candidates() {
#ifdef Q_OS_WIN
    return {QStringLiteral("pythonw"), QStringLiteral("pyw"),
            QStringLiteral("python"), QStringLiteral("py")};
#else
    return {QStringLiteral("python3"), QStringLiteral("python")};
#endif
}

/// @brief 解释器存在且 tkinter 可导入(无控制台启动时缺 tkinter 会静默退出,
///        故启动前短暂同步自检,超时按不可用处理)
bool python_usable(const QString& exe) {
    QProcess probe;
    probe.start(exe, {QStringLiteral("-c"),
                      QStringLiteral("import tkinter")});
    if (!probe.waitForStarted(3000)) return false;
    if (!probe.waitForFinished(5000)) {
        probe.kill();
        probe.waitForFinished(1000);
        return false;
    }
    return probe.exitStatus() == QProcess::NormalExit
        && probe.exitCode() == 0;
}

}  // namespace

namespace frame_wrap {

void add_to_menu(QMenu* menu, QWidget* window) {
    menu->addSeparator();
    QAction* act = menu->addAction(trl::L("报文封装工具(frame_wrap)..."));
    QObject::connect(act, &QAction::triggered, menu,
                     [window]() { launch(window); });
}

void launch(QWidget* window) {
    const QStringList candidates = script_candidates();
    QString script;
    for (const QString& path : candidates) {
        if (QFileInfo::exists(path)) {
            script = path;
            break;
        }
    }
    if (script.isEmpty()) {
        QMessageBox::warning(
            window, trl::L("报文封装工具"),
            trl::L("未找到报文封装工具脚本,已试以下路径:\n%1\n请确认安装包完整(脚本应随包在 tools/frame_wrap 目录)。")
                .arg(candidates.join(QLatin1Char('\n'))));
        return;
    }

    QString python;
    QStringList tried;
    for (const QString& name : python_candidates()) {
        const QString exe = QStandardPaths::findExecutable(name);
        tried << name;
        if (!exe.isEmpty() && python_usable(exe)) {
            python = exe;
            break;
        }
    }
    if (python.isEmpty()) {
        QMessageBox::warning(
            window, trl::L("报文封装工具"),
            trl::L("未找到可用的 Python 3(已试:%1)。\n报文封装工具依赖 Python 3 标准库 tkinter,请安装 Python 3 后重试(Linux 可装 python3-tk)。")
                .arg(tried.join(QStringLiteral(", "))));
        return;
    }

    // 分离启动:工具窗口独立存活,不随主程序退出而关闭
    const QString work_dir = QFileInfo(script).absolutePath();
    if (!QProcess::startDetached(python, {script}, work_dir)) {
        QMessageBox::warning(
            window, trl::L("报文封装工具"),
            trl::L("报文封装工具启动失败:%1\n请确认 Python 3 与 tkinter 可用(Linux 可装 python3-tk)。")
                .arg(script));
    }
}

}  // namespace frame_wrap
