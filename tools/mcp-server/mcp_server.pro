# mcp_server.pro - HPLC_Wireshark MCP 服务器独立小工具(无界面)
#
# 独立控制台进程:复用四协议解析器 + 文件回放切帧 + 显示过滤引擎,
# 以 MCP Streamable HTTP 对外提供只读抓包分析工具。
# 刻意不链接 Gui/Widgets:解析链只依赖 Core/Network/SerialPort
# (SerialPort 仅因 ReaderWorker 头文件引用 QSerialPort 类型)。
# 源文件清单按 unit_test/frames/nextgen-probe/probe.pro 的四协议清单
# 手工列举,不走 provider 注册表/protocolfactory(那条链带 Widgets)。

QT += core network serialport
QT -= gui
CONFIG += console c++17
CONFIG -= app_bundle
TARGET = hplc_mcp_server

ROOT = $$PWD/../..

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
    $$ROOT/3rdparty/qslog \
    $$ROOT/3rdparty/miniz

SOURCES += \
    main.cpp \
    server_config.cpp \
    capture_store.cpp \
    mcp_server.cpp \
    admin_page.cpp \
    builtin_parser_stub.cpp

HEADERS += \
    server_config.h \
    capture_store.h \
    mcp_server.h \
    admin_page.h

# 公共层:i18n(解析器文案注册)+ 文件回放切帧 + 拓扑回放(纯 QtCore)
SOURCES += \
    $$ROOT/src/common/i18n.cpp \
    $$ROOT/src/io/serialreader.cpp \
    $$ROOT/src/io/zip_stream.cpp \
    $$ROOT/3rdparty/miniz/miniz.c \
    $$ROOT/3rdparty/miniz/miniz_tdef.c \
    $$ROOT/3rdparty/miniz/miniz_tinfl.c \
    $$ROOT/3rdparty/miniz/miniz_zip.c \
    $$ROOT/src/topo/topo_state.cpp \
    $$ROOT/src/topo/topo_input.cpp
HEADERS += \
    $$ROOT/src/io/serialreader.h \
    $$ROOT/src/io/zip_stream.h

# 南网 NW_2021 / NW_2026 解析器
SOURCES += \
    $$ROOT/src/protocol/nw_protocol/nw_2021/nw_2021_parser.cpp \
    $$ROOT/src/protocol/nw_protocol/nw_2021/nw_2021_msdu_parser.cpp \
    $$ROOT/src/protocol/nw_protocol/nw_2021/nw_2021_beacon_parser.cpp \
    $$ROOT/src/protocol/nw_protocol/nw_2026/nw_2026_parser.cpp \
    $$ROOT/src/protocol/nw_protocol/nw_2026/nw_2026_msdu_parser.cpp \
    $$ROOT/src/protocol/nw_protocol/nw_2026/nw_2026_beacon_parser.cpp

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
