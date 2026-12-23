# js/lua 统一阶段:脚本 proto 桥探针(见 script_proto_probe.cpp 头注释)。
QT       += core gui qml widgets network
CONFIG   += c++17 console
CONFIG   -= app_bundle
TARGET    = script_proto_probe
TEMPLATE  = app

REPO = $$PWD/../../..
include($$REPO/3rdparty/protobuf/protobuf.pri)
include($$REPO/src/plugin/lua_bundle.pri)
include($$REPO/3rdparty/qslog/QsLog.pri)
INCLUDEPATH += $$REPO/src $$REPO/src/common $$REPO/src/plugin \
               $$REPO/src/plugin/common $$REPO/src/plugin/host $$REPO/src/plugin/plugin_api \
               $$REPO/src/plugin/ipc $$REPO/src/protocol \
               $$REPO/src/protocol/common $$REPO/src/topo

SOURCES += script_proto_probe.cpp \
           $$REPO/src/plugin/host/js_backend.cpp \
           $$REPO/src/plugin/host/script_proto_bridge.cpp \
           $$REPO/src/plugin/host/lua_backend.cpp \
           $$REPO/src/plugin/host/native_backend.cpp \
           $$REPO/src/plugin/host/plugin_backend.cpp \
           $$REPO/src/plugin/host/script_painter.cpp \
           $$REPO/src/plugin/ipc/plugin_wire.pb.cc \
           $$REPO/src/plugin/ipc/plugin_feed.cpp \
           $$REPO/src/plugin/ipc/plugin_proto_convert.cpp \
           $$REPO/src/topo/topo_state.cpp \
           $$REPO/src/common/i18n.cpp
HEADERS += $$REPO/src/plugin/host/plugin_backend.h \
           $$REPO/src/plugin/host/js_backend.h \
           $$REPO/src/plugin/host/lua_backend.h \
           $$REPO/src/plugin/host/script_proto_bridge.h \
           $$REPO/src/plugin/host/script_painter.h \
           $$REPO/src/topo/topo_state.h
RESOURCES += $$REPO/src/plugin/host/plugin_icons.qrc
