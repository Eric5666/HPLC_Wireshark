# ZIP 流式导出/导入 + CSV 字段树列(含换页插件帧导出重剖)探针
QT       += core gui widgets concurrent serialport
CONFIG   += c++17 console
CONFIG   -= app_bundle
TARGET    = zip_stream_probe
TEMPLATE  = app

REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src $$REPO/src/app $$REPO/src/ui $$REPO/src/io \
               $$REPO/src/common $$REPO/src/protocol $$REPO/3rdparty/qslog \
               $$REPO/3rdparty/miniz $$REPO/src/plugin/manager

include($$REPO/3rdparty/qslog/QsLog.pri)
include($$REPO/src/common/common.pri)
include($$REPO/src/protocol/protocol.pri)
include($$REPO/src/io/io.pri)

SOURCES += zip_stream_probe.cpp \
           $$REPO/src/app/exportservice.cpp \
           $$REPO/src/app/tree_redissect.cpp \
           $$REPO/src/ui/packetlistmodel.cpp

HEADERS += $$REPO/src/app/exportservice.h \
           $$REPO/src/app/tree_redissect.h \
           $$REPO/src/ui/packetlistmodel.h
