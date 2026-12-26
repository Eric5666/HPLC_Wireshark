# imgui.pri - Dear ImGui 1.91.5(MIT,见 LICENSE.txt 与 README.vendor.md)
# 仅信道时间轴控件的 ImPlot 绘制层使用;OpenGL3 后端 + Qt QOpenGLWidget 宿主。

INCLUDEPATH += $$PWD

HEADERS += \
    $$PWD/imgui.h \
    $$PWD/imconfig.h \
    $$PWD/imgui_internal.h \
    $$PWD/imstb_rectpack.h \
    $$PWD/imstb_textedit.h \
    $$PWD/imstb_truetype.h \
    $$PWD/backends/imgui_impl_opengl3.h \
    $$PWD/backends/imgui_impl_opengl3_loader.h

SOURCES += \
    $$PWD/imgui.cpp \
    $$PWD/imgui_draw.cpp \
    $$PWD/imgui_widgets.cpp \
    $$PWD/imgui_tables.cpp \
    $$PWD/backends/imgui_impl_opengl3.cpp
