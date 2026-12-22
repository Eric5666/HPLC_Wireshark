# nw2026-version-fallback-probe:NW_2026 会话 BPLC(版本=1)帧的 SPLC 条目/MMe 版本回退
QT += core gui widgets
CONFIG += c++17 console
CONFIG -= app_bundle
TARGET = nw2026_version_fallback_probe
TEMPLATE = app
R = $$PWD/../../../src
INCLUDEPATH += $$R $$R/common $$R/protocol $$R/protocol/common $$R/protocol/nw_protocol/nw_2026 $$R/protocol/nw_protocol/nw_2021 $$PWD/../../../3rdparty/qslog
SOURCES += main.cpp \
           $$R/protocol/nw_protocol/nw_2026/nw_2026_parser.cpp \
           $$R/protocol/nw_protocol/nw_2026/nw_2026_msdu_parser.cpp \
           $$R/protocol/nw_protocol/nw_2026/nw_2026_beacon_parser.cpp \
           $$R/protocol/nw_protocol/nw_2026/nw_2026_tree.cpp \
           $$R/protocol/nw_protocol/nw_2021/nw_2021_parser.cpp \
           $$R/protocol/nw_protocol/nw_2021/nw_2021_beacon_parser.cpp \
           $$R/protocol/nw_protocol/nw_2021/nw_2021_msdu_parser.cpp \
           $$R/protocol/protocol_tree_builder.cpp \
           $$R/common/i18n.cpp \
           $$PWD/../../../tools/mcp-server/builtin_parser_stub.cpp
# builtin_parser_stub:本探针无协议注册表,不链接 protocolfactory;
# NW_2026 委托经 make_builtin_parser_by_id 取不到时回退直接构造内置 NW_2021
QSLOG = $$PWD/../../../3rdparty/qslog
SOURCES += $$QSLOG/QsLog.cpp $$QSLOG/QsLogDest.cpp $$QSLOG/QsLogDestFile.cpp $$QSLOG/QsLogDestConsole.cpp $$QSLOG/QsLogDestFunctor.cpp
HEADERS += $$QSLOG/QsLog.h $$QSLOG/QsLogDest.h $$QSLOG/QsLogDestFunctor.h $$QSLOG/QsLogDestConsole.h $$QSLOG/QsLogDestFile.h
