# echo_parser.pro: 示例插件(动态库,供 bplc-plugin-host 加载)
# 字节接口:只依赖 plugin_api 纯标准库头 + 发布 plugin_wire.proto
# 生成代码(仓内示例直接编 ../ipc/plugin_wire.pb.cc;第三方用
# SDK 随包的 .proto 自行生成)。
QT       -= core gui
CONFIG   += c++17
CONFIG   -= app_bundle qt

TARGET = echo_parser
TEMPLATE = lib

include(../../../../3rdparty/protobuf/protobuf.pri)

INCLUDEPATH += ../../plugin_api ../../ipc
DEPENDPATH  += ../../plugin_api ../../ipc

HEADERS += \
    ../../plugin_api/iplugin.h \
    ../../plugin_api/iprotocolparserplugin.h \
    ../../ipc/plugin_wire.pb.h

SOURCES += echo_parser.cpp ../../ipc/plugin_wire.pb.cc

QMAKE_POST_LINK += $$QMAKE_COPY $$PWD/plugin.json $$OUT_PWD $$escape_expand(\\n\\t)
