# manifest 最小版本声明探针(min_app_version/min_wire_version/api_version
# 最低要求口径:满足接受/不足拒绝文案含双方版本/旧清单无字段接受/
# 市场 feed 预检与包内清单复检拒装)
QT += core network
QT -= gui
CONFIG += console c++17
CONFIG -= app_bundle
TARGET = manifest_version_probe
TEMPLATE = app

REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src/plugin/market $$REPO/src/plugin/plugin_api $$REPO/src/plugin/common \
               $$REPO/src/app $$REPO/src/common $$REPO/3rdparty/miniz

SOURCES += manifest_version_probe.cpp \
    $$REPO/src/plugin/market/plugin_market.cpp \
    $$REPO/src/app/updatemirror.cpp \
    $$REPO/src/common/i18n.cpp \
    $$REPO/3rdparty/miniz/miniz.c \
    $$REPO/3rdparty/miniz/miniz_tdef.c \
    $$REPO/3rdparty/miniz/miniz_tinfl.c \
    $$REPO/3rdparty/miniz/miniz_zip.c

HEADERS += $$REPO/src/plugin/market/plugin_market.h \
    $$REPO/src/plugin/common/plugin_manifest.h \
    $$REPO/src/plugin/common/plugin_versions.h \
    $$REPO/src/app/updatemirror.h $$REPO/src/app/appconfig.h
