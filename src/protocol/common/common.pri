# common.pri - 协议公共工具(位域/CRC/BCD/字段树/协议变体)
#
# 模块内文件(协议无关,国网/南网共用,永远不变):
#   - protocolvariant.h  协议变体枚举(GW_2022 / NW_2021)
#   - fieldtools.h       位域取值/设置 + hex/MAC 格式化
#   - crc.h              CRC32 / CRC24
#   - bcd.h              BCD 编解码
#   - fieldspec.h        字段树构建工具(FieldSpec/add_fields/group/annotate_unit)
#   - pb_assembler.h     多物理块(PB)组装(逐块 CRC24/块体提取/聚合级联拆分,header-only)
#   - nw_app_bid.h/.cpp  南网应用层业务标识(表9)/传输方向(表8)释义,nw_2021 与 nw_2026 共用
#   - meter_frame.h      电表规约帧识别/校验(DL/T 645、DL/T 698.45、Modbus RTU、DLMS/COSEM HDLC 与 wrapper),header-only,gw_2022 与 gw_2026 共用
#   - meter_frame_tree.h 转发帧字段树模板(按各解析器节点助手实例化),header-only
#   - nw_meter_frame.h   南网应用层内嵌电表帧:meter_frame 适配(节点助手 + 期望规约选择),nw_2021 与 nw_2026 共用
#   - nw_app_sdu.h       南网应用层业务报文域:帧长/扩展域/透传业务数据单元,nw_2021 与 nw_2026 共用
#   - app_field_size.h   应用层字段树节点名的比特位/字节数标注规则,国网/南网应用层与内嵌电表帧共用

HEADERS += \
    $$PWD/protocolvariant.h \
    $$PWD/fieldtools.h \
    $$PWD/crc.h \
    $$PWD/bcd.h \
    $$PWD/fieldspec.h \
    $$PWD/pb_assembler.h \
    $$PWD/nw_app_bid.h \
    $$PWD/msdu_crc_state.h \
    $$PWD/rfdl_learn.h \
    $$PWD/meter_frame.h \
    $$PWD/meter_frame_tree.h \
    $$PWD/nw_meter_frame.h \
    $$PWD/nw_app_sdu.h \
    $$PWD/app_field_size.h

INCLUDEPATH += $$PWD
