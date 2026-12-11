#!/usr/bin/env python3
"""生成 gw2026-app-payload-probe 的测试向量 vectors.txt(C++ 探针与 Lua 探针共用)。

每行: 标签|PacketID(hex)|端口(hex)|MSDU 原始源 TEI|原始目的 TEI|crc(ok/bad)|应用层载荷 hex(APP_BASE 4B 之后)
载荷按 HDC2.0-4.3 表3-40 逐字节构造;非法帧(bad:/sec:/crc:)验证回退原文 hex。
用法: python3 gen_vectors.py > vectors.txt
"""


def head(hlen, hi=0, ver=1):
    """byte0 bit0-5 协议版本号, byte0 bit6-7 + byte1 bit0-3 报文头长度, byte1 bit4-7 = hi"""
    return [ver | ((hlen & 3) << 6), ((hlen >> 2) & 0x0F) | (hi << 4)]


def le(v, n):
    return [(v >> (8 * i)) & 0xFF for i in range(n)]


def proto_len(proto, dlen):
    """byte2 bit0-3 规约类型 + byte2 bit4-7/byte3 12bit 长度"""
    return [proto | ((dlen & 0xF) << 4), (dlen >> 4) & 0xFF]


MAC_A = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
MAC_B = [0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6]
F645 = [0x68, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x68, 0x11, 0x04, 0x33, 0x33, 0x34, 0x33, 0xB4, 0x16]
V = []


def add(tag, pid, port, src, dst, body, crc="ok"):
    V.append((tag, pid, port, src, dst, crc, bytes(body).hex()))


# ---- 0x0001/0x0002/0x0003 抄表(表3/表4,hlen=8) ----
mr_down = head(8, 0) + proto_len(2, len(F645)) + le(0x1234, 2) + [10, 0x00] + F645
mr_up = head(8, 0) + proto_len(2, len(F645)) + le(0x1234, 2) + [0x00, 0x01] + F645
add("ok:0x0001 下行 表3", 0x0001, 0x11, 1, 5, mr_down)
add("ok:0x0001 上行 表4", 0x0001, 0x11, 5, 1, mr_up)
add("bad:0x0001 数据长度大于剩余", 0x0001, 0x11, 1, 5, head(8, 0) + proto_len(2, 20) + le(1, 2) + [10, 0] + F645)
add("bad:0x0001 下行重试标志非0", 0x0001, 0x11, 1, 5, head(8, 0x3) + mr_down[2:])
add("ok:0x0002 下行 表3", 0x0002, 0x11, 1, 5, mr_down)
add("bad:0x0002 协议版本号2", 0x0002, 0x11, 1, 5, head(8, 0, ver=2) + mr_down[2:])
add("ok:0x0003 下行 表3 并发", 0x0003, 0x11, 1, 5, head(8, 0xB) + proto_len(3, 4) + le(7, 2) + [20, 5] + [0xAA, 0xBB, 0xCC, 0xDD])
add("ok:0x0003 上行 表4 并发", 0x0003, 0x11, 5, 1, head(8, 0) + proto_len(3, 4) + le(7, 2) + le(0x0003, 2) + [0xAA, 0xBB, 0xCC, 0xDD])
add("bad:0x0003 无法判定方向", 0x0003, 0x11, 5, 6, head(8, 0) + proto_len(3, 4) + le(7, 2) + le(0x0003, 2) + [0xAA, 0xBB, 0xCC, 0xDD])
add("bad:0x0003 上行应答状态非0", 0x0003, 0x11, 5, 1, head(8, 0x2) + proto_len(3, 0) + le(7, 2) + le(0, 2))

# ---- 0x0004 校时(表9,hlen=4) ----
ts_data = [0x68, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x68, 0x08, 0x06, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x00, 0x16]
add("ok:0x0004 下行 表9", 0x0004, 0x11, 1, 0xFFF, head(4, 0) + proto_len(0, len(ts_data)) + ts_data)
add("bad:0x0004 报文头长度6", 0x0004, 0x11, 1, 0xFFF, head(6, 0) + proto_len(0, len(ts_data)) + ts_data)
add("crc:0x0004 MSDU CRC32 错", 0x0004, 0x11, 1, 0xFFF, head(4, 0) + proto_len(0, len(ts_data)) + ts_data, crc="bad")
add("sec:0x2004 完整性保护", 0x2004, 0x11, 1, 0xFFF, head(4, 0) + proto_len(0, len(ts_data)) + ts_data)

# ---- 0x0006 通信测试(表15,hlen=4) ----
add("ok:0x0006 下行 表15", 0x0006, 0x11, 1, 5, head(4, 0) + proto_len(2, len(F645)) + F645)
add("bad:0x0006 上行未定义", 0x0006, 0x11, 5, 1, head(4, 0) + proto_len(2, len(F645)) + F645)

# ---- 0x0008 事件上报(表10-14,hlen=12) ----
def ev(dir_, start, func, data, seq=0x0102, mac=MAC_A, hlen=12):
    hi = dir_ | (start << 1) | ((func & 3) << 2)
    b = head(hlen, hi)
    b += [((func >> 2) & 0xF) | ((len(data) & 0xF) << 4), (len(data) >> 4) & 0xFF]
    return b + le(seq, 2) + mac + data

add("ok:0x0008 上行 模块触发 停电位图 表12", 0x0008, 0x11, 5, 1, ev(1, 1, 2, [1] + le(0x10, 2) + [0x05, 0x80]))
add("ok:0x0008 上行 采集器触发 停电地址 表13", 0x0008, 0x11, 5, 1,
    ev(1, 1, 3, [3] + le(2, 2) + MAC_A + [0] + MAC_B + [1]))
add("ok:0x0008 上行 模块触发 温度越限 表14", 0x0008, 0x11, 5, 1, ev(1, 1, 2, [5] + MAC_B + [0x56, 0x02]))
add("ok:0x0008 上行 电表触发 事件状态字", 0x0008, 0x11, 5, 1, ev(1, 1, 1, F645))
add("ok:0x0008 下行 CCO 应答确认", 0x0008, 0x11, 1, 5, ev(0, 0, 1, []))
add("bad:0x0008 地址方式个数与长度不符", 0x0008, 0x11, 5, 1, ev(1, 1, 3, [3] + le(3, 2) + MAC_A + [0] + MAC_B + [1]))
add("bad:0x0008 功能码0", 0x0008, 0x11, 5, 1, ev(1, 1, 0, []))
add("bad:0x0008 温度 BCD 非法", 0x0008, 0x11, 5, 1, ev(1, 1, 2, [5] + MAC_B + [0x5A, 0x02]))

# ---- 0x0011/0x0012/0x0013 从节点注册(表5-8) ----
add("ok:0x0011 下行 表6", 0x0011, 0x11, 1, 5, head(20, 0x1) + [0, 0] + le(9, 4) + MAC_A + MAC_B)
reg_up = head(36, 0) + [2, 1] + MAC_A + MAC_B + le(9, 4) + [0] * 4 + MAC_B + MAC_A
reg_up += [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 2, 0x31] + [0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 3, 0x02]
add("ok:0x0011 上行 表7+图11", 0x0011, 0x11, 5, 1, reg_up)
add("bad:0x0011 上行电表数量与长度不符", 0x0011, 0x11, 5, 1, reg_up[:2] + [3] + reg_up[3:])
add("bad:0x0011 报文头长度8", 0x0011, 0x11, 1, 5, head(8, 0) + [0] * 6)
add("ok:0x0012 下行 表5", 0x0012, 0x11, 1, 0xFFF, head(8, 0x2) + [0, 0] + le(3, 4))
add("bad:0x0012 注册参数0", 0x0012, 0x11, 1, 0xFFF, head(8, 0x0) + [0, 0] + le(3, 4))
add("ok:0x0013 下行 表8", 0x0013, 0x11, 1, 0xFFF, head(8, 0) + [0, 0] + le(4, 4))
add("bad:0x0013 载荷多2字节", 0x0013, 0x11, 1, 0xFFF, head(8, 0) + [0, 0] + le(4, 4) + [0, 0])

# ---- 0x0030-0x0036 升级(表17-26,端口 0x12) ----
add("ok:0x0030 下行 表17", 0x0030, 0x12, 1, 0xFFF, head(20, 0) + [0, 0] + le(0x5A5A0001, 4) + le(30, 2) + le(200, 2) + le(51200, 4) + le(0xDEADBEEF, 4))
add("ok:0x0030 上行 表23", 0x0030, 0x12, 5, 1, head(8, 0) + [0, 0] + le(0x5A5A0001, 4))
add("bad:0x0030 升级块大小512", 0x0030, 0x12, 1, 0xFFF, head(20, 0) + [0, 0] + le(0x5A5A0001, 4) + le(30, 2) + le(512, 2) + le(51200, 4) + le(0, 4))
add("ok:0x0031 下行 表18", 0x0031, 0x12, 1, 0xFFF, head(8, 0) + [0, 0] + le(0, 4))
add("bad:0x0031 端口0x11", 0x0031, 0x11, 1, 0xFFF, head(8, 0) + [0, 0] + le(0, 4))
add("ok:0x0032 下行 表19", 0x0032, 0x12, 1, 5, head(12, 0) + le(8, 2) + le(0x5A5A0001, 4) + le(3, 4) + list(range(1, 9)))
add("bad:0x0032 数据块大小与剩余不符", 0x0032, 0x12, 1, 5, head(12, 0) + le(9, 2) + le(0x5A5A0001, 4) + le(3, 4) + list(range(1, 9)))
add("ok:0x0033 本地广播 表19", 0x0033, 0x12, 5, 0xFFF, head(12, 0) + le(4, 2) + le(0x5A5A0001, 4) + le(4, 4) + [9, 8, 7, 6])
add("ok:0x0034 下行 表20", 0x0034, 0x12, 1, 5, head(12, 0) + le(0xFFFF, 2) + le(0, 4) + le(0x5A5A0001, 4))
add("ok:0x0034 上行 表24", 0x0034, 0x12, 5, 1, head(12, 1) + le(10, 2) + le(0, 4) + le(0x5A5A0001, 4) + [0xFF, 0x02])
add("bad:0x0034 上行位图多1字节", 0x0034, 0x12, 5, 1, head(12, 1) + le(10, 2) + le(0, 4) + le(0x5A5A0001, 4) + [0xFF, 0x02, 0x00])
add("ok:0x0035 下行 表21", 0x0035, 0x12, 1, 0xFFF, head(12, 0) + le(10, 2) + le(0x5A5A0001, 4) + le(0, 4))
add("bad:0x0035 报文头长度8", 0x0035, 0x12, 1, 0xFFF, head(8, 0) + le(10, 2) + le(0x5A5A0001, 4) + le(0, 4))
add("ok:0x0036 下行 表22", 0x0036, 0x12, 1, 5, head(4, 0) + [0, 3, 0x00, 0x03, 0x04])
info_up = head(8, 0) + [0, 4] + le(0x5A5A0001, 4) + [0x00, 2, 0x41, 0x42] + [0x03, 4] + le(0x12345678, 4) + [0x04, 4] + le(51200, 4) + [0x05, 1, 1]
add("ok:0x0036 上行 表25/26", 0x0036, 0x12, 5, 1, info_up)
add("bad:0x0036 元素0x03长度2", 0x0036, 0x12, 5, 1, head(8, 0) + [0, 1] + le(0x5A5A0001, 4) + [0x03, 2, 0x11, 0x22])

# ---- 0x0040/0x0041 抄控器(表39/40) ----
f3762 = [0x68, 0x0F, 0x00, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x00, 0x45, 0x16]
add("ok:0x0040 表39", 0x0040, 0x11, 5, 1, [0] + le(len(f3762), 2) + f3762)
add("bad:0x0040 报文长度不符", 0x0040, 0x11, 5, 1, [0] + le(len(f3762) + 1, 2) + f3762)
add("ok:0x0041 表40", 0x0041, 0x11, 5, 1, [0, 0x01] + le(9600, 4) + [0] * 4 + le(len(F645), 2) + F645)
add("bad:0x0041 不足12字节", 0x0041, 0x11, 5, 1, [0, 0x01] + le(9600, 4) + [0] * 2)

# ---- 0x00A1 台区户变关系识别(表28-35,hlen=12) ----
def area(dir_, start, phase, feature, ctype, data, seq=0x0021, mac=MAC_A):
    return head(12, dir_ | (start << 1) | (phase << 2)) + le(seq, 2) + mac + [feature, ctype] + data

add("ok:0x00A1 下行 采集启动 表30", 0x00A1, 0x11, 1, 0xFFF, area(0, 1, 0, 1, 1, le(0x01020304, 4) + [5, 10, 7, 0]))
add("ok:0x00A1 下行 信息收集(空)", 0x00A1, 0x11, 1, 5, area(0, 1, 0, 1, 2, []))
volt = le(0x123, 2) + [7, 4] + le(0x11223344, 4) + [0, 2, 1, 0] + [0x05, 0x22, 0x10, 0x22, 0x99, 0x21]
add("ok:0x00A1 上行 电压告知 表31/32", 0x00A1, 0x11, 5, 1, area(1, 1, 1, 1, 3, volt))
freq = le(0x123, 2) + [8, 1] + le(0x55, 4) + [0, 1, 0, 0] + [0x98, 0x49]
add("ok:0x00A1 上行 频率告知 表33", 0x00A1, 0x11, 5, 1, area(1, 1, 2, 2, 3, freq))
period = le(0x123 | (3 << 12), 2) + [9, 2] + le(0x100, 4) + [0, 1, 0, 0] + le(5, 2) + le(0x200, 4) + [0, 1, 0, 0] + le(0xFFFB, 2)
add("ok:0x00A1 上行 周期双沿告知 表31/34", 0x00A1, 0x11, 5, 1, area(1, 1, 0, 3, 3, period))
add("ok:0x00A1 下行 结果查询(空)", 0x00A1, 0x11, 1, 5, area(0, 1, 0, 1, 4, []))
add("ok:0x00A1 上行 判别结果 表35", 0x00A1, 0x11, 5, 1, area(1, 0, 0, 1, 5, le(0x123, 2) + [1, 2] + MAC_B))
add("bad:0x00A1 判别结果9字节", 0x00A1, 0x11, 5, 1, area(1, 0, 0, 1, 5, le(0x123, 2) + [1, 2] + MAC_B[:5]))
add("bad:0x00A1 电压 BCD 非法", 0x00A1, 0x11, 5, 1, area(1, 1, 1, 1, 3, volt[:-1] + [0x2F]))
add("bad:0x00A1 周期序列长度不符", 0x00A1, 0x11, 5, 1, area(1, 1, 0, 3, 3, period + [0]))

# ---- 0x00A2 查询ID信息(表37/38) ----
chip = [0x01, 0x02, 0x9C, 0x01, 0xC1, 0xFB, 0x03, 0x12, 0x34, 0x56, 0x78, 0x01, 0x02, 0x03, 0x04, 0x05] + list(range(0xE0, 0xE8))
add("ok:0x00A2 下行 表37", 0x00A2, 0x11, 1, 5, head(4, 0x1 << 1) + le(0x33, 2))
add("ok:0x00A2 上行 芯片ID 表38/附录A", 0x00A2, 0x11, 5, 1, head(5, 1 | (1 << 1)) + le(0x33, 2) + [24] + chip + [3])
add("ok:0x00A2 上行 模块ID", 0x00A2, 0x11, 5, 1, head(5, 1 | (2 << 1)) + le(0x33, 2) + [11] + list(range(11)) + [7])
add("bad:0x00A2 芯片ID长度11", 0x00A2, 0x11, 5, 1, head(5, 1 | (1 << 1)) + le(0x33, 2) + [11] + list(range(11)) + [7])

# ---- 0x00A3 精准校时(表36,hlen=8) ----
def pts(dlen, data):
    return head(8, dlen & 0xF) + [(dlen >> 4) & 0xFF, 0x42] + le(0x0A0B0C0D, 4) + data

add("ok:0x00A3 下行 表36", 0x00A3, 0x11, 1, 0xFFF, pts(len(ts_data), ts_data))
add("bad:0x00A3 转发数据长度不符", 0x00A3, 0x11, 1, 0xFFF, pts(len(ts_data) - 1, ts_data))

print("# gw2026-app-payload-probe 测试向量(gen_vectors.py 生成,勿手改)")
print("# 标签|PacketID|端口|原始源TEI|原始目的TEI|crc|应用层载荷hex")
for t in V:
    print("%s|%04x|%02x|%d|%d|%s|%s" % t)
