QT       += core
CONFIG   += c++17 console
CONFIG   -= app_bundle
TARGET    = golden
TEMPLATE  = app
INCLUDEPATH += $$PWD/../../../src/common
SOURCES += main.cpp
SOURCES += ../../../src/common/i18n.cpp
