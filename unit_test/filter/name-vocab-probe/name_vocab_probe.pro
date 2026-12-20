
QT += core network serialport
QT -= gui
CONFIG += console c++17
CONFIG -= app_bundle
TARGET = name_vocab_probe

ROOT = $$PWD/../../..

INCLUDEPATH += $$PWD \
    $$ROOT/src \
    $$ROOT/src/common \
    $$ROOT/src/io \
    $$ROOT/src/protocol \
    $$ROOT/src/topo \
    $$ROOT/src/protocol/common \
    $$ROOT/src/protocol/nw_protocol/nw_2021 \
    $$ROOT/src/protocol/nw_protocol/nw_2026 \
    $$ROOT/src/protocol/gw_protocol/gw_2022 \
    $$ROOT/src/protocol/gw_protocol/gw_2022/beacon \
    $$ROOT/src/protocol/gw_protocol/gw_2022/sof \
    $$ROOT/src/protocol/gw_protocol/gw_2022/ack \
    $$ROOT/src/protocol/gw_protocol/gw_2022/coord \
    $$ROOT/src/protocol/gw_protocol/gw_2026 \
    $$ROOT/src/protocol/gw_protocol/gw_2026/beacon \
    $$ROOT/src/protocol/gw_protocol/gw_2026/sof \
    $$ROOT/src/protocol/gw_protocol/gw_2026/ack \
    $$ROOT/src/protocol/gw_protocol/gw_2026/coord \
    $$ROOT/3rdparty/qslog
SOURCES += main.cpp
SOURCES += \
    $$ROOT/src/common/i18n.cpp \
    $$ROOT/src/io/serialreader.cpp \
    $$ROOT/src/topo/topo_state.cpp \
    $$ROOT/src/topo/topo_input.cpp
HEADERS += \
    $$ROOT/src/io/serialreader.h

# 南网 NW_2021 / NW_2026 解析器
SOURCES += \
    $$ROOT/src/protocol/nw_protocol/nw_2021/nw_2021_parser.cpp \
    $$ROOT/src/protocol/nw_protocol/nw_2021/nw_2021_msdu_parser.cpp \
    $$ROOT/src/protocol/nw_protocol/nw_2021/nw_2021_beacon_parser.cpp \
    $$ROOT/src/protocol/nw_protocol/nw_2026/nw_2026_parser.cpp \
    $$ROOT/src/protocol/nw_protocol/nw_2026/nw_2026_msdu_parser.cpp \
    $$ROOT/src/protocol/nw_protocol/nw_2026/nw_2026_beacon_parser.cpp \
    $$ROOT/tools/mcp-server/builtin_parser_stub.cpp
# builtin_parser_stub:本探针无协议注册表,不链接 protocolfactory(Widgets 链);
# NW_2026 委托经 make_builtin_parser_by_id 取不到时回退直接构造内置 NW_2021

# 国网 GW_2022 / GW_2026 解析器
SOURCES += \
    $$ROOT/src/protocol/gw_protocol/gw_2022/gw_2022_parser.cpp \
    $$ROOT/src/protocol/gw_protocol/gw_2022/gw_2022_msdu_parser.cpp \
    $$ROOT/src/protocol/gw_protocol/gw_2022/beacon/gw_2022_beacon_parser.cpp \
    $$ROOT/src/protocol/gw_protocol/gw_2022/sof/gw_2022_sof_parser.cpp \
    $$ROOT/src/protocol/gw_protocol/gw_2022/ack/gw_2022_ack_parser.cpp \
    $$ROOT/src/protocol/gw_protocol/gw_2022/coord/gw_2022_coord_parser.cpp \
    $$ROOT/src/protocol/gw_protocol/gw_2026/gw_2026_parser.cpp \
    $$ROOT/src/protocol/gw_protocol/gw_2026/gw_2026_msdu_parser.cpp \
    $$ROOT/src/protocol/gw_protocol/gw_2026/beacon/gw_2026_beacon_parser.cpp \
    $$ROOT/src/protocol/gw_protocol/gw_2026/sof/gw_2026_sof_parser.cpp \
    $$ROOT/src/protocol/gw_protocol/gw_2026/ack/gw_2026_ack_parser.cpp \
    $$ROOT/src/protocol/gw_protocol/gw_2026/coord/gw_2026_coord_parser.cpp

# QsLog(解析器/reader 日志;目的地在 main 里只挂 stderr,绝不写 stdout)
SOURCES += \
    $$ROOT/3rdparty/qslog/QsLog.cpp \
    $$ROOT/3rdparty/qslog/QsLogDest.cpp \
    $$ROOT/3rdparty/qslog/QsLogDestConsole.cpp \
    $$ROOT/3rdparty/qslog/QsLogDestFile.cpp \
    $$ROOT/3rdparty/qslog/QsLogDestFunctor.cpp
HEADERS += \
    $$ROOT/3rdparty/qslog/QsLog.h \
    $$ROOT/3rdparty/qslog/QsLogDest.h \
    $$ROOT/3rdparty/qslog/QsLogDestFunctor.h \
    $$ROOT/3rdparty/qslog/QsLogDestConsole.h \
    $$ROOT/3rdparty/qslog/QsLogDestFile.h
