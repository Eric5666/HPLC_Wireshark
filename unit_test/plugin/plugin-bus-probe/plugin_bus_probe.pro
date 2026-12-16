# 插件间通讯总线回归探针(见 plugin_bus_probe.cpp 头注释)。
# 建议以 ASan 构建运行: qmake CONFIG+=sanitizer CONFIG+=sanitize_address
QT += core gui widgets network
CONFIG += console c++17
CONFIG -= app_bundle
TARGET = plugin_bus_probe
TEMPLATE = app
REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src $$REPO/src/app $$REPO/src/plugin $$REPO/src/common $$REPO/src/protocol $$REPO/src/protocol/common
include($$REPO/src/plugin/plugin.pri)
SOURCES += plugin_bus_probe.cpp \
    $$REPO/src/protocol/protocolfactory.cpp
HEADERS += $$REPO/src/protocol/protocolfactory.h
