# 工具栏彩色字体图标 + 串口拔插差集/防抖探针
QT += core gui widgets
CONFIG += c++17 console
CONFIG -= app_bundle
TARGET = toolbar_serial_probe
TEMPLATE = app

REPO = $$PWD/../../..
INCLUDEPATH += $$REPO/src/app
HEADERS += $$REPO/src/app/theme.h \
           $$REPO/src/app/toolbaricons.h \
           $$REPO/src/app/serialwatch.h
SOURCES += main.cpp \
           $$REPO/src/app/theme.cpp \
           $$REPO/src/app/toolbaricons.cpp
RESOURCES += $$REPO/src/app/toolbaricons.qrc
