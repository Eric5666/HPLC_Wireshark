QT -= core gui
CONFIG += c++17
CONFIG -= app_bundle qt
TARGET = byte_fixture
TEMPLATE = lib
REPO = $$PWD/../../../..
include($$REPO/3rdparty/protobuf/protobuf.pri)
INCLUDEPATH += $$REPO/src/plugin/plugin_api $$REPO/src/plugin/ipc
HEADERS += $$REPO/src/plugin/ipc/plugin_wire.pb.h
SOURCES += fixture.cpp $$REPO/src/plugin/ipc/plugin_wire.pb.cc
