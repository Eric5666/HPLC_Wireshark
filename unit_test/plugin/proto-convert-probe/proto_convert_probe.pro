# 统一 protobuf 阶段0 探针:结构体↔proto 逐字段往返等值(见 proto_convert_probe.cpp)。
QT       += core gui widgets network serialport
CONFIG   += c++17 console
CONFIG   -= app_bundle
TARGET    = proto_convert_probe
TEMPLATE  = app

REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src $$REPO/src/app $$REPO/src/common $$REPO/src/plugin $$REPO/src/protocol $$REPO/src/protocol/common $$REPO/3rdparty/qslog
include($$REPO/3rdparty/qslog/QsLog.pri)
include($$REPO/src/plugin/plugin.pri)

SOURCES += proto_convert_probe.cpp
SOURCES += $$REPO/src/protocol/protocolfactory.cpp
HEADERS += $$REPO/src/protocol/protocolfactory.h
