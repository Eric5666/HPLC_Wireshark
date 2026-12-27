# implot.pri - ImPlot 0.16(MIT,见 LICENSE 与 README.vendor.md)
# 依赖 Dear ImGui(3rdparty/imgui)与 Qt OpenGL 模块;信道时间轴控件绘制层使用。

QT += opengl openglwidgets

# 信道画布直接调 glViewport/glClear:Windows/MinGW 需显式链 opengl32
win32: LIBS += -lopengl32

include($$PWD/../imgui/imgui.pri)

INCLUDEPATH += $$PWD

HEADERS += \
    $$PWD/implot.h \
    $$PWD/implot_internal.h

SOURCES += \
    $$PWD/implot.cpp \
    $$PWD/implot_items.cpp
