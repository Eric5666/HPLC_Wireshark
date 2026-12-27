# app.pri - 应用层:主窗口 + 配置对话框 + 帧分发器
#
# 模块内文件:
#   - mainwindow.h/.cpp            QMainWindow + 三栏组装
#   - commconfigdialog.h/.cpp     通讯口设置对话框
#   - framedispatcher.h/.cpp      解析线程 + 统计 + 跨模块编排
#   - entrybuilder.h/.cpp         帧条目构建(解析线程预构建 + GUI 补序号/时间)
#   - exportservice.h/.cpp        导出(回放 bin / 裸 hex / CSV,工作线程流式写)
#   - capturecontroller.h/.cpp    采集控制(SerialReader + FrameDispatcher 生命周期与连线)
#   - toolbaricons.h/.cpp         工具栏彩色多色字体图标(子集字体见 iconfont/)
#   - serialwatch.h               串口拔插差集/防抖纯逻辑(可探针)
#   - serialportwatcher.h/.cpp    串口拔插轮询监视(枚举差集 + 防抖通知)
#   - channeltimeline.h/.cpp      顶部信道时间轴(双泳道占用窗,ImPlot/QPainter 双绘制层)
#
# 依赖:common, protocol, io, ui(全模块)

HEADERS += \
    $$PWD/mainwindow.h \
    $$PWD/commconfigdialog.h \
    $$PWD/framedispatcher.h \
    $$PWD/entrybuilder.h \
    $$PWD/exportservice.h \
    $$PWD/capturecontroller.h \
    $$PWD/appconfig.h \
    $$PWD/updatemirror.h \
    $$PWD/mcp_launcher.h \
    $$PWD/frame_wrap_launcher.h \
    $$PWD/net_size_cap.h \
    $$PWD/theme.h \
    $$PWD/toolbaricons.h \
    $$PWD/serialwatch.h \
    $$PWD/serialportwatcher.h \
    $$PWD/channeltimeline.h \
    $$PWD/roundedpopup.h

SOURCES += \
    $$PWD/mainwindow.cpp \
    $$PWD/commconfigdialog.cpp \
    $$PWD/framedispatcher.cpp \
    $$PWD/entrybuilder.cpp \
    $$PWD/exportservice.cpp \
    $$PWD/capturecontroller.cpp \
    $$PWD/updatemirror.cpp \
    $$PWD/mcp_launcher.cpp \
    $$PWD/frame_wrap_launcher.cpp \
    $$PWD/theme.cpp \
    $$PWD/toolbaricons.cpp \
    $$PWD/serialportwatcher.cpp \
    $$PWD/channeltimeline.cpp

# QDarkStyleSheet 深色主题资源(MIT,见 qdarkstyle/LICENSE.rst)
RESOURCES += $$PWD/qdarkstyle/darkstyle.qrc
# 工具栏图标字体子集(Material Icons 1.017,Apache-2.0,见 iconfont/)
RESOURCES += $$PWD/toolbaricons.qrc

INCLUDEPATH += $$PWD

# 信道时间轴绘制层:Dear ImGui + ImPlot(3rdparty,MIT;含 Qt OpenGL 模块)
include($$PWD/../../3rdparty/implot/implot.pri)
