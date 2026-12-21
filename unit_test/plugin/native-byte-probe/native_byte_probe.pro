# 统一 protobuf 阶段2:native 字节接口/abi 指纹退役/旧库拒绝
QT += core gui network
CONFIG += console c++17
CONFIG -= app_bundle
TARGET = native_byte_probe
TEMPLATE = app
REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src $$REPO/src/app $$REPO/src/plugin $$REPO/src/common \
    $$REPO/src/protocol $$REPO/src/protocol/common \
    $$REPO/src/plugin/plugin_api $$REPO/src/plugin/common \
    $$REPO/src/plugin/host $$REPO/src/plugin/ipc
include($$REPO/3rdparty/protobuf/protobuf.pri)
SOURCES += native_byte_probe.cpp \
    $$REPO/src/plugin/host/native_backend.cpp \
    $$REPO/src/plugin/ipc/plugin_proto_convert.cpp \
    $$REPO/src/plugin/ipc/plugin_wire.pb.cc
HEADERS += $$REPO/src/plugin/host/native_backend.h \
    $$REPO/src/plugin/host/plugin_backend.h \
    $$REPO/src/plugin/common/plugin_manifest.h \
    $$REPO/src/plugin/common/graphics_event.h
