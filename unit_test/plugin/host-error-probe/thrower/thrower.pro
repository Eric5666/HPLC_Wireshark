# thrower.pro: A-10 探针用 native 插件(动态库,供 bplc-plugin-host 加载)
# 结构同 src/plugin/examples/echo_parser/echo_parser.pro。
QT       += core
QT       -= gui
CONFIG   += c++17 plugin
CONFIG   -= app_bundle

TARGET = thrower
TEMPLATE = lib

DEFINES += QT_DEPRECATED_WARNINGS QT_PLUGIN

REPO = $$PWD/../../../..

# 插件 API
INCLUDEPATH += $$REPO/src/plugin/plugin_api
DEPENDPATH  += $$REPO/src/plugin/plugin_api

# 主程序公共结构头文件
INCLUDEPATH += $$REPO/src/common $$REPO/src/protocol $$REPO/src/protocol/common
DEPENDPATH  += $$REPO/src/common $$REPO/src/protocol $$REPO/src/protocol/common

HEADERS += \
    $$REPO/src/plugin/plugin_api/iplugin.h \
    $$REPO/src/plugin/plugin_api/iprotocolparserplugin.h \
    $$REPO/src/plugin/plugin_api/ipluginbus.h

SOURCES += thrower.cpp
