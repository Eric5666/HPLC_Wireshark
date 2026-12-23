QT += core gui qml
QT -= widgets
CONFIG += c++17 console
CONFIG -= app_bundle
TARGET = topo_event_shot
TEMPLATE = app

INCLUDEPATH += $$PWD/.. $$PWD/../../common $$PWD/../../protocol $$PWD/../plugin_api $$PWD/../common $$PWD/../host $$PWD/../ipc
# A-1: js/lua_backend.cpp 现含 plugin_ipc.h(须找 plugin_wire.pb.h 与
# protobuf 头):与同目录 backend_direct_test.pro 同做法。
include(../../../3rdparty/protobuf/protobuf.pri)

SOURCES += topo_event_shot.cpp \
    ../host/js_backend.cpp \
    ../host/script_proto_bridge.cpp \
    ../host/lua_backend.cpp \
    ../host/native_backend.cpp \
    ../ipc/plugin_proto_convert.cpp \
    ../ipc/plugin_wire.pb.cc \
    ../host/plugin_backend.cpp \
    ../host/script_painter.cpp

HEADERS += ../host/plugin_backend.h \
    ../host/js_backend.h \
    ../host/script_proto_bridge.h \
    ../host/lua_backend.h \
    ../host/native_backend.h \
    ../host/script_painter.h

# Lua 5.4.9 (bundled)
LUA_SRC = $$PWD/../../../3rdparty/lua-5.4.9/src
INCLUDEPATH += $$LUA_SRC
LIBS += $$LUA_SRC/liblua.a

# 节点图标(与主程序 TopoWindow 同源),供 ScriptPainter::draw_icon
RESOURCES += ../host/plugin_icons.qrc
