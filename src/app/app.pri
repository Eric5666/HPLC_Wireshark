# app.pri - 应用层:主窗口 + 配置对话框 + 帧分发器
#
# 模块内文件:
#   - mainwindow.h/.cpp            QMainWindow + 三栏组装
#   - commconfigdialog.h/.cpp     通讯口设置对话框
#   - framedispatcher.h/.cpp      解析线程 + 统计 + 跨模块编排
#   - entrybuilder.h/.cpp         帧条目构建(解析线程预构建 + GUI 补序号/时间)
#   - exportservice.h/.cpp        导出(回放 bin / 裸 hex / CSV,工作线程流式写)
#   - tree_redissect.h/.cpp       CSV 字段树列重剖会话(换页插件帧重新解剖)
#   - capturecontroller.h/.cpp    采集控制(SerialReader + FrameDispatcher 生命周期与连线)
#
# 依赖:common, protocol, io, ui(全模块)

HEADERS += \
    $$PWD/mainwindow.h \
    $$PWD/plugin_status_action.h \
    $$PWD/commconfigdialog.h \
    $$PWD/framedispatcher.h \
    $$PWD/entrybuilder.h \
    $$PWD/exportservice.h \
    $$PWD/tree_redissect.h \
    $$PWD/capturecontroller.h \
    $$PWD/appconfig.h \
    $$PWD/updatemirror.h \
    $$PWD/mcp_launcher.h \
    $$PWD/frame_wrap_launcher.h \
    $$PWD/net_size_cap.h \
    $$PWD/theme.h

SOURCES += \
    $$PWD/mainwindow.cpp \
    $$PWD/commconfigdialog.cpp \
    $$PWD/framedispatcher.cpp \
    $$PWD/entrybuilder.cpp \
    $$PWD/exportservice.cpp \
    $$PWD/tree_redissect.cpp \
    $$PWD/capturecontroller.cpp \
    $$PWD/updatemirror.cpp \
    $$PWD/mcp_launcher.cpp \
    $$PWD/frame_wrap_launcher.cpp \
    $$PWD/theme.cpp

# QDarkStyleSheet 深色主题资源(MIT,见 qdarkstyle/LICENSE.rst)
RESOURCES += $$PWD/qdarkstyle/darkstyle.qrc

INCLUDEPATH += $$PWD
