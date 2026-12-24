# 插件市场 GitHub topic 社区发现 + 三级回落(远端 → 缓存 → 内置)回归探针
QT += core network
QT -= gui
CONFIG += console c++17
CONFIG -= app_bundle
TARGET = market_discovery_probe
TEMPLATE = app

REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src/plugin/market $$REPO/src/plugin/plugin_api $$REPO/src/plugin/common \
               $$REPO/src/app $$REPO/src/common $$REPO/3rdparty/miniz

SOURCES += market_discovery_probe.cpp \
    $$REPO/src/plugin/market/market_discovery.cpp \
    $$REPO/src/plugin/market/plugin_market.cpp \
    $$REPO/src/app/updatemirror.cpp \
    $$REPO/src/common/i18n.cpp \
    $$REPO/3rdparty/miniz/miniz.c \
    $$REPO/3rdparty/miniz/miniz_tdef.c \
    $$REPO/3rdparty/miniz/miniz_tinfl.c \
    $$REPO/3rdparty/miniz/miniz_zip.c

HEADERS += $$REPO/src/plugin/market/market_discovery.h \
    $$REPO/src/plugin/market/plugin_market.h \
    $$REPO/src/app/updatemirror.h $$REPO/src/app/appconfig.h

# 内置官方 feed 副本(embedded_feed() 与回落用例)
RESOURCES += $$REPO/src/plugin/market/market_embedded.qrc
