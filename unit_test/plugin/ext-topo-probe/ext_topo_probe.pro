# 字段契约 P2:Ext 解析器 → TOPO 端到端探针(见 ext_topo_probe.cpp 头注释)。
# 建议以 ASan 构建运行: qmake CONFIG+=sanitizer CONFIG+=sanitize_address
QT       += core gui widgets network serialport sql
CONFIG   += c++17 console
CONFIG   -= app_bundle
TARGET    = ext_topo_probe
TEMPLATE  = app

REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src $$REPO/src/app $$REPO/src/common $$REPO/src/io $$REPO/src/plugin $$REPO/src/protocol $$REPO/src/protocol/common $$REPO/src/topo $$REPO/3rdparty/qslog
include($$REPO/3rdparty/qslog/QsLog.pri)
include($$REPO/src/plugin/plugin.pri)

SOURCES += ext_topo_probe.cpp \
           $$REPO/src/protocol/protocolfactory.cpp \
           $$REPO/src/topo/topo_state.cpp \
           $$REPO/src/topo/topo_input.cpp \
           $$REPO/src/topo/topo_worker.cpp \
           $$REPO/src/common/i18n.cpp
HEADERS += $$REPO/src/protocol/protocolfactory.h \
           $$REPO/src/topo/topo_state.h \
           $$REPO/src/topo/topo_input.h \
           $$REPO/src/topo/topo_worker.h \
           $$REPO/src/io/playbackwriter.h
