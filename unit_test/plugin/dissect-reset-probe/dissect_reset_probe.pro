# A-9 解剖重置广播回归探针(见 dissect_reset_probe.cpp 头注释)。
# 建议以 ASan 构建运行: qmake CONFIG+=sanitizer CONFIG+=sanitize_address
QT += core gui widgets network
CONFIG += console c++17
CONFIG -= app_bundle
TARGET = dissect_reset_probe
TEMPLATE = app
REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src $$REPO/src/app $$REPO/src/plugin $$REPO/src/common $$REPO/src/protocol $$REPO/src/protocol/common
include($$REPO/src/plugin/plugin.pri)
SOURCES += dissect_reset_probe.cpp \
    $$REPO/src/protocol/protocolfactory.cpp
HEADERS += $$REPO/src/protocol/protocolfactory.h
