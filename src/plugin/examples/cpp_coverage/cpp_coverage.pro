# cpp_coverage.pro: C++ 信号覆盖插件(动态库,工厂符号加载)
# 字节接口:plugin_api 纯标准库头 + plugin_wire.proto 生成代码;
# 插件内部用 Qt 绘图,render 回 PNG 字节。
QT       += core gui
CONFIG   += c++17
CONFIG   -= app_bundle

TARGET = cpp_coverage
TEMPLATE = lib

include(../../../../3rdparty/protobuf/protobuf.pri)

INCLUDEPATH += ../../plugin_api ../../ipc
DEPENDPATH  += ../../plugin_api ../../ipc

HEADERS += \
    ../../plugin_api/iplugin.h \
    ../../plugin_api/iprotocolparserplugin.h \
    ../../plugin_api/igraphicsplugin.h \
    ../../ipc/plugin_wire.pb.h

SOURCES += coverage_plugin.cpp ../../ipc/plugin_wire.pb.cc

QMAKE_POST_LINK += $$QMAKE_COPY $$PWD/plugin.json $$OUT_PWD $$escape_expand(\\n\\t)
