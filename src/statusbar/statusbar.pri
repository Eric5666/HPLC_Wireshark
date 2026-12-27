# statusbar.pri - 状态栏模块(底部流水线动画控件)
#
# 模块内文件:
#   - pipelinewidget.h/.cpp  收帧→解析→分发→入表流水线动画(纯状态机 + 控件)
#   - stattiles.h/.cpp       主界面方块状态条(Band/MCS/Option/监听信道/捕获帧率/采集完整度)
#
# 依赖:common(i18n),app(toolbaricons 彩色图标;INCLUDEPATH 由 app.pri 提供,
#       本 pri 在主工程 .pro 中排在 app.pri 之后 include)

HEADERS += \
    $$PWD/pipelinewidget.h \
    $$PWD/stattiles.h

SOURCES += \
    $$PWD/pipelinewidget.cpp \
    $$PWD/stattiles.cpp

INCLUDEPATH += $$PWD
