# 统一 protobuf 阶段1:wire 11 最小支持校验/未知字段与未知类型容忍/全链往返
QT += core gui widgets network
CONFIG += console c++17
CONFIG -= app_bundle
TARGET = proto_wire_probe
TEMPLATE = app
REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src $$REPO/src/app $$REPO/src/plugin $$REPO/src/common $$REPO/src/protocol $$REPO/src/protocol/common
include($$REPO/src/plugin/plugin.pri)
SOURCES += proto_wire_probe.cpp \
    $$REPO/src/protocol/protocolfactory.cpp
HEADERS += $$REPO/src/protocol/protocolfactory.h
