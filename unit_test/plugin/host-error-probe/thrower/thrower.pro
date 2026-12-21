# thrower.pro: A-10 探针用 native 插件(动态库,供 bplc-plugin-host 加载)
QT       -= core gui
CONFIG   += c++17
CONFIG   -= app_bundle qt

TARGET = thrower
TEMPLATE = lib

REPO = $$PWD/../../../..

include($$REPO/3rdparty/protobuf/protobuf.pri)

INCLUDEPATH += $$REPO/src/plugin/plugin_api $$REPO/src/plugin/ipc
DEPENDPATH  += $$REPO/src/plugin/plugin_api $$REPO/src/plugin/ipc

HEADERS += \
    $$REPO/src/plugin/plugin_api/iplugin.h \
    $$REPO/src/plugin/plugin_api/iprotocolparserplugin.h \
    $$REPO/src/plugin/plugin_api/ipluginbus.h \
    $$REPO/src/plugin/ipc/plugin_wire.pb.h

SOURCES += thrower.cpp $$REPO/src/plugin/ipc/plugin_wire.pb.cc
