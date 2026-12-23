# Lua 插件沙箱回归探针(受限标准库 / 路径限制 / 拒字节码)+ 自带 Lua 示例插件仍可加载
QT += core gui qml
QT -= widgets
CONFIG += console c++17
CONFIG -= app_bundle
TARGET = lua_sandbox_probe
TEMPLATE = app

REPO = $$PWD/../../..
DEFINES += BPLC_REPO_DIR=\\\"$$REPO\\\"
INCLUDEPATH += $$REPO/src/plugin $$REPO/src/common $$REPO/src/protocol \
               $$REPO/src/plugin/plugin_api $$REPO/src/plugin/common $$REPO/src/plugin/host $$REPO/src/plugin/ipc
# A-1: js/lua_backend.cpp 现含 plugin_ipc.h(须找 plugin_wire.pb.h 与 protobuf 头)。
include($$REPO/3rdparty/protobuf/protobuf.pri)

SOURCES += lua_sandbox_probe.cpp \
    $$REPO/src/plugin/host/lua_backend.cpp \
    $$REPO/src/plugin/host/js_backend.cpp \
    $$REPO/src/plugin/host/script_proto_bridge.cpp \
    $$REPO/src/plugin/host/native_backend.cpp \
    $$REPO/src/plugin/ipc/plugin_proto_convert.cpp \
    $$REPO/src/plugin/ipc/plugin_wire.pb.cc \
    $$REPO/src/plugin/host/plugin_backend.cpp \
    $$REPO/src/plugin/host/script_painter.cpp

HEADERS += $$REPO/src/plugin/host/plugin_backend.h \
    $$REPO/src/plugin/host/lua_backend.h \
    $$REPO/src/plugin/host/js_backend.h \
    $$REPO/src/plugin/host/script_proto_bridge.h \
    $$REPO/src/plugin/host/native_backend.h \
    $$REPO/src/plugin/host/script_painter.h

# Lua 5.4.9(内嵌,缺失时自动获取/构建)
include($$REPO/src/plugin/lua_bundle.pri)
