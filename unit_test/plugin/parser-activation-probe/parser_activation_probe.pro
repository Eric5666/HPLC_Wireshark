# A-2 外置解析器激活通知回归探针(见 parser_activation_probe.cpp 头注释)。
# 建议以 ASan 构建运行: qmake CONFIG+=sanitizer CONFIG+=sanitize_address
QT += core gui widgets network
CONFIG += console c++17
CONFIG -= app_bundle
TARGET = parser_activation_probe
TEMPLATE = app
REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src $$REPO/src/app $$REPO/src/plugin $$REPO/src/common $$REPO/src/protocol $$REPO/src/protocol/common
include($$REPO/src/plugin/plugin.pri)
SOURCES += parser_activation_probe.cpp \
    $$REPO/src/protocol/protocolfactory.cpp
HEADERS += $$REPO/src/protocol/protocolfactory.h
