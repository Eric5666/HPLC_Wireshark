# io.pri - 数据源:串口/文件回放/裸 hex 导入
#
# 模块内文件:
#   - serialreader.h/.cpp        ReaderWorker + SerialReader(线程化包装)
#   - rawframeimporter.h/.cpp   裸 hex 文件一次性预读(备用)
#   - zip_stream.h/.cpp          ZIP 单条目流式读写(导出压缩/导入解压)
#
# 依赖:common(bplcframe.h), QtSerialPort
# 第三方:miniz 3.1.2(public domain/Unlicense,3rdparty/miniz)——ZIP 读写
#   与 deflate/inflate;插件市场与导出/导入共用同一份源文件,只在此链接一次。

QT += serialport

HEADERS += \
    $$PWD/serialreader.h \
    $$PWD/frame_credit.h \
    $$PWD/rawframeimporter.h \
    $$PWD/zip_stream.h

SOURCES += \
    $$PWD/serialreader.cpp \
    $$PWD/rawframeimporter.cpp \
    $$PWD/zip_stream.cpp \
    $$PWD/../../3rdparty/miniz/miniz.c \
    $$PWD/../../3rdparty/miniz/miniz_tdef.c \
    $$PWD/../../3rdparty/miniz/miniz_tinfl.c \
    $$PWD/../../3rdparty/miniz/miniz_zip.c

INCLUDEPATH += $$PWD
INCLUDEPATH += $$PWD/../../3rdparty/miniz
