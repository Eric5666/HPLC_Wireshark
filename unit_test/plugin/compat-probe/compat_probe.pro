# 统一 protobuf 阶段4:兼容探针(最小支持口径/未知能力位/降级标注)
QT += core gui qml widgets network
CONFIG += console c++17
CONFIG -= app_bundle
TARGET = compat_probe
TEMPLATE = app
REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src $$REPO/src/app $$REPO/src/plugin $$REPO/src/common \
               $$REPO/src/plugin/common $$REPO/src/plugin/host \
               $$REPO/src/plugin/plugin_api $$REPO/src/plugin/ipc \
               $$REPO/src/protocol $$REPO/src/protocol/common $$REPO/src/topo
include($$REPO/src/plugin/plugin.pri)
include($$REPO/src/plugin/lua_bundle.pri)
include($$REPO/3rdparty/qslog/QsLog.pri)
SOURCES += compat_probe.cpp \
    $$REPO/src/protocol/protocolfactory.cpp \
    $$REPO/src/plugin/host/js_backend.cpp \
    $$REPO/src/plugin/host/lua_backend.cpp \
    $$REPO/src/plugin/host/native_backend.cpp \
    $$REPO/src/plugin/host/plugin_backend.cpp \
    $$REPO/src/plugin/host/script_painter.cpp \
    $$REPO/src/plugin/host/script_proto_bridge.cpp \
    $$REPO/src/topo/topo_state.cpp \
    $$REPO/src/common/i18n.cpp
HEADERS += $$REPO/src/protocol/protocolfactory.h \
    $$REPO/src/plugin/host/plugin_backend.h \
    $$REPO/src/plugin/host/js_backend.h \
    $$REPO/src/plugin/host/lua_backend.h \
    $$REPO/src/plugin/host/script_proto_bridge.h \
    $$REPO/src/plugin/host/script_painter.h \
    $$REPO/src/topo/topo_state.h
RESOURCES += $$REPO/src/plugin/host/plugin_icons.qrc
