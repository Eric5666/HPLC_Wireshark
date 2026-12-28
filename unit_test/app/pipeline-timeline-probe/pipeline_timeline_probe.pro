# 流水线状态机 + 信道时间轴数据层/控件探针(ImPlot 绘制层一并编译链接)
QT += core gui widgets
CONFIG += c++17 console
CONFIG -= app_bundle
TARGET = pipeline_timeline_probe
TEMPLATE = app

REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src/app $$REPO/src/statusbar $$REPO/src/common $$REPO/src/protocol $$REPO/src/io
HEADERS += $$REPO/src/app/channeltimeline.h \
           $$REPO/src/app/toolbaricons.h \
           $$REPO/src/statusbar/pipelinewidget.h \
           $$REPO/src/statusbar/stattiles.h \
           $$REPO/src/common/i18n.h
SOURCES += main.cpp \
           $$REPO/src/app/channeltimeline.cpp \
           $$REPO/src/app/toolbaricons.cpp \
           $$REPO/src/statusbar/pipelinewidget.cpp \
           $$REPO/src/statusbar/stattiles.cpp \
           $$REPO/src/common/i18n.cpp
RESOURCES += $$REPO/src/app/toolbaricons.qrc

# ImPlot + Dear ImGui 绘制层(与主工程同一 pri)
include($$REPO/3rdparty/implot/implot.pri)
