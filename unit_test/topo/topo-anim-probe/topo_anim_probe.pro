# 拓扑帧动画纯逻辑探针(ACK 归一/采样合并/星形布局/弧线/帧分类)
QT += core gui
CONFIG += c++17 console
CONFIG -= app_bundle
TARGET = topo_anim_probe
TEMPLATE = app

REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src/topo $$REPO/src/common
HEADERS += $$REPO/src/topo/topo_anim.h \
           $$REPO/src/topo/topo_input.h
SOURCES += main.cpp \
           $$REPO/src/topo/topo_input.cpp
