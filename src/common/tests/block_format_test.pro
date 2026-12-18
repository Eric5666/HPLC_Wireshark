QT       += core
CONFIG   += c++17 console
CONFIG   -= app_bundle
TARGET    = block_format_test
TEMPLATE  = app

INCLUDEPATH += $$PWD/..

SOURCES += \
    block_format_test.cpp \
    ../i18n.cpp \
    ../name_index.cpp
