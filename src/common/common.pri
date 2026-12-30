# common.pri - 公共数据结构 + 中/英显示翻译
#
# 模块内文件:
#   - bplcframe.h    帧/元信息/条目定义
#   - phy_timing.h   载波物理层帧时序(前导/FC/载荷/SOF 帧长预留;示波器宽度用)
#   - beacon_slot_plan.h CCO 时隙分配条目结构化 + 周期内区段划分(示波器时隙分割线)
#   - i18n.h/.cpp    运行时中文/英文显示翻译(L()/register_en)
#   - mac_format.h   48-bit MAC u64 格式化唯一实现(四处旧拷贝委托于此)
#   - pb_crc_text.h  PB CRC 状态文案唯一实现(列表 Info 列与 CSV 导出共用)
#   - info_text.h    Info 列文案唯一实现(列表 Info 列与 CSV 导出共用)
#   - frame_palette.h 帧类型配色唯一实现(帧列表行色与信道示波器共用;需 QtGui)
#
# 依赖:QtCore(QByteArray/QString/QDateTime)

HEADERS += \
    $$PWD/bplcframe.h \
    $$PWD/phy_timing.h \
    $$PWD/beacon_slot_plan.h \
    $$PWD/mac_format.h \
    $$PWD/frame_palette.h \
    $$PWD/pb_crc_text.h \
    $$PWD/info_text.h \
    $$PWD/packet_filter.h \
    $$PWD/name_index.h \
    $$PWD/i18n.h

SOURCES += $$PWD/i18n.cpp

INCLUDEPATH += $$PWD
