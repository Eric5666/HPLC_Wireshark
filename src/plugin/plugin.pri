# plugin.pri: 插件系统(主程序侧:IPC 序列化 + PluginManager + 代理)
# bplc-plugin-host 与示例插件各有独立 .pro,不在此

QT += core network

include(../../3rdparty/protobuf/protobuf.pri)

INCLUDEPATH += $$PWD/plugin_api $$PWD/common $$PWD/ipc $$PWD/manager
DEPENDPATH  += $$PWD/plugin_api $$PWD/common $$PWD/ipc $$PWD/manager

HEADERS += \
    $$PWD/plugin_api $$PWD/common/iplugin.h \
    $$PWD/plugin_api $$PWD/common/iprotocolparserplugin.h \
    $$PWD/plugin_api $$PWD/common/imsdufeedplugin.h \
    $$PWD/plugin_api $$PWD/common/iparseractivatedplugin.h \
    $$PWD/plugin_api $$PWD/common/idissectresetplugin.h \
    $$PWD/plugin_api $$PWD/common/ipluginbus.h \
    $$PWD/plugin_api $$PWD/common/igraphicsplugin.h \
    $$PWD/plugin_api $$PWD/common/plugin_manifest.h \
    $$PWD/ipc/plugin_ipc.h \
    $$PWD/ipc/plugin_wire.pb.h \
    $$PWD/ipc/plugin_feed.h \
    $$PWD/ipc/plugin_proto_convert.h \
    $$PWD/manager/plugin_manager.h \
    $$PWD/manager/plugin_parser_proxy.h \
    $$PWD/manager/plugin_graphics_view.h

SOURCES += \
    $$PWD/ipc/plugin_wire.pb.cc \
    $$PWD/ipc/plugin_feed.cpp \
    $$PWD/ipc/plugin_proto_convert.cpp \
    $$PWD/manager/plugin_manager.cpp \
    $$PWD/manager/plugin_parser_proxy.cpp \
    $$PWD/manager/plugin_graphics_view.cpp
