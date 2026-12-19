# 插件市场模块:远端 feed / 下载安装 / 离线安装 / 启停 / 卸载 + VS Code 式对话框
QT += network

INCLUDEPATH += $$PWD
INCLUDEPATH += $$PWD/../../../3rdparty/miniz

# miniz 源文件统一在 src/io/io.pri 链接(导出/导入 ZIP 与市场共用),此处只留头文件路径
SOURCES += \
    $$PWD/plugin_market.cpp \
    $$PWD/market_dialog.cpp

HEADERS += \
    $$PWD/plugin_market.h \
    $$PWD/market_dialog.h
