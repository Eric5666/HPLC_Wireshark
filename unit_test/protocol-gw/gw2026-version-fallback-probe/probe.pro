# gw2026-version-fallback-probe:GW_2026 会话 HDC 1.0 帧的 2.0 条目/MMe 版本回退
QT += core gui widgets
CONFIG += c++17 console
CONFIG -= app_bundle
TARGET = gw2026_version_fallback_probe
TEMPLATE = app
R = $$PWD/../../../src
G26 = $$R/protocol/gw_protocol/gw_2026
G22 = $$R/protocol/gw_protocol/gw_2022
INCLUDEPATH += $$R $$R/common $$R/protocol $$R/protocol/common \
               $$G26 $$G26/beacon $$G26/sof $$G26/ack $$G26/coord \
               $$G22 $$G22/beacon $$G22/sof $$G22/ack $$G22/coord \
               $$PWD/../../../3rdparty/qslog
SOURCES += main.cpp \
           $$G26/gw_2026_parser.cpp $$G26/gw_2026_msdu_parser.cpp $$G26/gw_2026_tree.cpp \
           $$G26/beacon/gw_2026_beacon_parser.cpp $$G26/sof/gw_2026_sof_parser.cpp \
           $$G26/ack/gw_2026_ack_parser.cpp $$G26/coord/gw_2026_coord_parser.cpp \
           $$G22/gw_2022_parser.cpp $$G22/gw_2022_msdu_parser.cpp $$G22/gw_2022_tree.cpp \
           $$G22/beacon/gw_2022_beacon_parser.cpp $$G22/sof/gw_2022_sof_parser.cpp \
           $$G22/ack/gw_2022_ack_parser.cpp $$G22/coord/gw_2022_coord_parser.cpp \
           $$R/protocol/protocol_tree_builder.cpp \
           $$R/common/i18n.cpp
QSLOG = $$PWD/../../../3rdparty/qslog
SOURCES += $$QSLOG/QsLog.cpp $$QSLOG/QsLogDest.cpp $$QSLOG/QsLogDestFile.cpp $$QSLOG/QsLogDestConsole.cpp $$QSLOG/QsLogDestFunctor.cpp
HEADERS += $$QSLOG/QsLog.h $$QSLOG/QsLogDest.h $$QSLOG/QsLogDestFunctor.h $$QSLOG/QsLogDestConsole.h $$QSLOG/QsLogDestFile.h
