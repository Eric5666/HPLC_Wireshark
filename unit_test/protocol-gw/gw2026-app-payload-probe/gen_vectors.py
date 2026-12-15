#!/usr/bin/env python3
"""生成 gw2026-app-payload-probe 的测试向量 vectors.txt(C++ 探针与 Lua 探针共用)。

每行: 标签|PacketID(hex)|端口(hex)|MSDU 原始源 TEI|原始目的 TEI|crc(ok/bad)|应用层载荷 hex(APP_BASE 4B 之后)
载荷按 HDC2.0-4.3 表3-40、表60(0x00E6 下行)逐字节构造;转发数据按 DL/T 645 / DL/T 698.45 帧构造(CS / CRC-16/PPP 现算)。
标签前缀:ok: 合法(无标红);bad: 非法但实际 ≥ 报文头长度(局部 hex + 标红);
short: 实际 < 报文头长度(整体回退);sec: 安全机制非明文(整体回退);crc: MSDU CRC32 错(门控);
iaok:/iabad: 0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8(C++ 原内联标注口径:异常「(异常,…)」内联在值后、
截断补「(消息截断)」、未按格式解析补 Payload,均不标红)的合法/异常帧,Lua 与 C++ 逐节点一致。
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


def f645(addr, ctrl, data, cs_delta=0, l_delta=0, end=0x16):
    """DL/T 645 帧:68 A0-A5 68 C L DATA CS 16;CS = 第一个 68 至 CS 前字节和 mod 256"""
    b = [0x68] + addr + [0x68, ctrl, (len(data) + l_delta) & 0xFF] + data
    return b + [(sum(b) + cs_delta) & 0xFF, end]


def fcs16(bs):
    """DL/T 698.45 HCS/FCS:CRC-16/PPP(反射多项式 0x8408,初值 0xFFFF,取反)"""
    fcs = 0xFFFF
    for x in bs:
        fcs ^= x
        for _ in range(8):
            fcs = (fcs >> 1) ^ 0x8408 if fcs & 1 else fcs >> 1
    return (~fcs) & 0xFFFF


def f698(ctrl, sa, apdu, ca=0x00, logic=0, atype=0, hcs_delta=0, fcs_delta=0):
    """DL/T 698.45 帧:68 L(2) C AF SA CA HCS(2) APDU FCS(2) 16;L = 68 与 16 之外的字节数"""
    af = ((len(sa) - 1) & 0x0F) | ((logic & 3) << 4) | ((atype & 3) << 6)
    ln = 2 + 1 + 1 + len(sa) + 1 + 2 + len(apdu) + 2
    head = le(ln, 2) + [ctrl, af] + sa + [ca]
    hcs = (fcs16(head) + hcs_delta) & 0xFFFF
    body = head + le(hcs, 2) + apdu
    fcs = (fcs16(body) + fcs_delta) & 0xFFFF
    return [0x68] + body + le(fcs, 2) + [0x16]


ADDR = [0x11, 0x11, 0x11, 0x11, 0x11, 0x11]
F645 = f645(ADDR, 0x11, [0x33, 0x33, 0x34, 0x33])                  # 645-2007 读数据 DI 00 01 00 00(+33H)
F645_B = f645([0x12, 0x34, 0x56, 0x78, 0x90, 0x00], 0x11, [0x33, 0x34, 0x34, 0x35])
F645_97 = f645(ADDR, 0x01, [0x43, 0xC3])                            # 645-1997 读数据 DI 9010(+33H)
F698 = f698(0x43, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06], [0x05, 0x01, 0x00, 0x40, 0x01, 0x02, 0x00, 0x00])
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
add("ok:0x0003 下行 表3 并发 透明传输", 0x0003, 0x11, 1, 5, head(8, 0xB) + proto_len(0, 4) + le(7, 2) + [20, 5] + [0xAA, 0xBB, 0xCC, 0xDD])
add("ok:0x0003 上行 表4 并发 698 正确", 0x0003, 0x11, 5, 1, head(8, 0) + proto_len(3, len(F698)) + le(7, 2) + le(0x0003, 2) + F698)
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
# 图11 规约类型按表3 名称显示:1 = 保留、0 = 透明传输(模块类型无取值表,原值)
reg_up2 = head(36, 0) + [2, 2] + MAC_A + MAC_B + le(9, 4) + [0] * 4 + MAC_B + MAC_A
reg_up2 += [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 1, 0x05] + [0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0, 0x00]
add("ok:0x0011 上行 图11 规约类型保留/透明传输", 0x0011, 0x11, 5, 1, reg_up2)
add("short:0x0011 报文头长度8 实际不足20", 0x0011, 0x11, 1, 5, head(8, 0) + [0] * 6)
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
# 元素 0x01 版本信息 2 字节 BCD(HDC2.0 表22:硬件版本号、软件版本号各 1 字节);Ron 2026-12-15 裁定不拆字节,
# 两字节按传输顺序合成一个 hex 显示「0x1234 - 硬件 & 软件版本号」;长度 ≠ 2 ⇒ 长度标红 + hex
add("ok:0x0036 上行 版本信息 BCD 0x1234(合成单个 hex)", 0x0036, 0x12, 5, 1, head(8, 0) + [0, 1] + le(0x5A5A0001, 4) + [0x01, 2, 0x12, 0x34])
add("bad:0x0036 上行 版本信息 非法 BCD(0x1A)", 0x0036, 0x12, 5, 1, head(8, 0) + [0, 1] + le(0x5A5A0001, 4) + [0x01, 2, 0x1A, 0x34])
add("bad:0x0036 上行 版本信息长度3", 0x0036, 0x12, 5, 1, head(8, 0) + [0, 1] + le(0x5A5A0001, 4) + [0x01, 3, 0x12, 0x34, 0x56])

# ---- 0x0040/0x0041 抄控器(表39/40) ----
f3762 = [0x68, 0x0F, 0x00, 0x41, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x01, 0x00, 0x45, 0x16]
add("ok:0x0040 表39", 0x0040, 0x11, 5, 1, [0] + le(len(f3762), 2) + f3762)
add("bad:0x0040 报文长度不符", 0x0040, 0x11, 5, 1, [0] + le(len(f3762) + 1, 2) + f3762)
add("ok:0x0041 表40", 0x0041, 0x11, 5, 1, [0, 0x01] + le(9600, 4) + [0] * 4 + le(len(F645), 2) + F645)
add("short:0x0041 不足12字节", 0x0041, 0x11, 5, 1, [0, 0x01] + le(9600, 4) + [0] * 2)

# ---- 0x00A1 台区户变关系识别(表28-35,hlen=12) ----
def area(dir_, start, phase, feature, ctype, data, seq=0x0021, mac=MAC_A):
    return head(12, dir_ | (start << 1) | (phase << 2)) + le(seq, 2) + mac + [feature, ctype] + data

add("ok:0x00A1 下行 采集启动 表30", 0x00A1, 0x11, 1, 0xFFF, area(0, 1, 0, 1, 1, le(0x01020304, 4) + [5, 10, 7, 0]))
add("ok:0x00A1 下行 信息收集(空)", 0x00A1, 0x11, 1, 5, area(0, 1, 0, 1, 2, []))
# 告知总数量(Ron 2026-12-14 裁定):采集相位 0 ⇒ = 该序列三条出线报告数量之和;1/2/3 ⇒ = 该出线报告数量
# (其余出线固定仍发、为脏数据,标「非有效相线」不标红);双沿采集序列1、序列2 各自比对。
# volt:采集相位 1,第一出线 2 个有效 + 第二出线 1 个脏数据 ⇒ 告知总数量 2
volt = le(0x123, 2) + [7, 2] + le(0x11223344, 4) + [0, 2, 1, 0] + [0x05, 0x22, 0x10, 0x22, 0x99, 0x21]
add("ok:0x00A1 上行 电压告知 表31/32", 0x00A1, 0x11, 5, 1, area(1, 1, 1, 1, 3, volt))
# freq:采集相位 2,仅第二出线 1 个
freq = le(0x123, 2) + [8, 1] + le(0x55, 4) + [0, 0, 1, 0] + [0x98, 0x49]
add("ok:0x00A1 上行 频率告知 表33", 0x00A1, 0x11, 5, 1, area(1, 1, 2, 2, 3, freq))
# period:采集相位 0 双沿,序列1/序列2 各 1 个 ⇒ 告知总数量 1(两序列各自比对,不相加)
period = le(0x123 | (3 << 12), 2) + [9, 1] + le(0x100, 4) + [0, 1, 0, 0] + le(5, 2) + le(0x200, 4) + [0, 1, 0, 0] + le(0xFFFB, 2)
add("ok:0x00A1 上行 周期双沿告知 表31/34", 0x00A1, 0x11, 5, 1, area(1, 1, 0, 3, 3, period))
add("ok:0x00A1 下行 结果查询(空)", 0x00A1, 0x11, 1, 5, area(0, 1, 0, 1, 4, []))
add("ok:0x00A1 上行 判别结果 表35", 0x00A1, 0x11, 5, 1, area(1, 0, 0, 1, 5, le(0x123, 2) + [1, 2] + MAC_B))
add("bad:0x00A1 判别结果9字节", 0x00A1, 0x11, 5, 1, area(1, 0, 0, 1, 5, le(0x123, 2) + [1, 2] + MAC_B[:5]))
add("bad:0x00A1 电压 BCD 非法", 0x00A1, 0x11, 5, 1, area(1, 1, 1, 1, 3, volt[:12] + [0x2F] + volt[13:]))
add("ok:0x00A1 采集相位1 非有效相线 BCD 非法不标红", 0x00A1, 0x11, 5, 1, area(1, 1, 1, 1, 3, volt[:-1] + [0x2F]))
add("bad:0x00A1 周期序列长度不符", 0x00A1, 0x11, 5, 1, area(1, 1, 0, 3, 3, period + [0]))
# 告知总数量校验(Ron 2026-12-14 裁定,正反向量)
volt3 = le(0x123, 2) + [7, 3] + le(0x11223344, 4) + [0, 1, 1, 1] + [0x05, 0x22, 0x10, 0x22, 0x99, 0x21]
add("ok:0x00A1 上行 采集相位0 告知总数量=三出线之和(1+1+1)", 0x00A1, 0x11, 5, 1, area(1, 1, 0, 1, 3, volt3))
add("bad:0x00A1 上行 采集相位0 告知总数量5≠三出线之和3", 0x00A1, 0x11, 5, 1, area(1, 1, 0, 1, 3, volt3[:3] + [5] + volt3[4:]))
add("ok:0x00A1 上行 采集相位3 告知总数量=第三出线数量1", 0x00A1, 0x11, 5, 1, area(1, 1, 3, 1, 3, volt3[:3] + [1] + volt3[4:]))
add("bad:0x00A1 上行 采集相位3 告知总数量3≠第三出线数量1", 0x00A1, 0x11, 5, 1, area(1, 1, 3, 1, 3, volt3))
add("bad:0x00A1 上行 采集相位1 告知总数量3≠第一出线数量2", 0x00A1, 0x11, 5, 1, area(1, 1, 1, 1, 3, volt[:3] + [3] + volt[4:]))
add("bad:0x00A1 上行 采集相位0 双沿告知总数量2≠各序列出线之和1", 0x00A1, 0x11, 5, 1, area(1, 1, 0, 3, 3, period[:3] + [2] + period[4:]))
period2 = (le(0x123 | (3 << 12), 2) + [9, 1] + le(0x100, 4) + [0, 1, 0, 0] + le(5, 2) +
           le(0x200, 4) + [0, 2, 0, 0] + le(0xFFFB, 2) + le(3, 2))
add("bad:0x00A1 上行 采集相位0 双沿序列1符合 序列2(2)≠告知总数量1", 0x00A1, 0x11, 5, 1, area(1, 1, 0, 3, 3, period2))
add("ok:0x00A1 上行 采集相位2 双沿各序列第二出线1", 0x00A1, 0x11, 5, 1, area(1, 1, 2, 3, 3,
    le(0x123 | (3 << 12), 2) + [9, 1] + le(0x100, 4) + [0, 1, 1, 0] + le(5, 2) + le(7, 2) +
    le(0x200, 4) + [0, 0, 1, 1] + le(0xFFFB, 2) + le(9, 2)))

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

# ---- 用户 2026-12-11 新规则补充:长度声明/报文头/方向/转发数据 645·698 ----
add("bad:0x0006 转发数据长度小于剩余(尾部多余)", 0x0006, 0x11, 1, 5, head(4, 0) + proto_len(2, len(F645)) + F645 + [0xEE, 0xEF])
add("short:0x0008 实际不足报文头12", 0x0008, 0x11, 5, 1, ev(1, 1, 2, [])[:9])
add("bad:0x0011 报文头长度10 实际够长", 0x0011, 0x11, 1, 5, head(10, 0) + [0, 0] + le(9, 4) + MAC_A + MAC_B)
add("bad:0x0001 版本号3+长度大于剩余", 0x0001, 0x11, 1, 5, head(8, 0, ver=3) + proto_len(2, 30) + le(1, 2) + [10, 0] + F645)
add("ok:0x0001 下行 645-1997 帧", 0x0001, 0x11, 1, 5, head(8, 0) + proto_len(2, len(F645_97)) + le(2, 2) + [10, 0] + F645_97)
add("ok:0x0001 下行 645 前导FE×4", 0x0001, 0x11, 1, 5, head(8, 0) + proto_len(2, 4 + len(F645)) + le(3, 2) + [10, 0] + [0xFE] * 4 + F645)
add("ok:0x0002 上行 698 前导FE×7", 0x0002, 0x11, 5, 1, head(8, 0) + proto_len(3, 7 + len(F698)) + le(4, 2) + [0, 0x01] + [0xFE] * 7 + F698)
add("ok:0x0003 下行 并发 645 两帧", 0x0003, 0x11, 1, 5, head(8, 0x3) + proto_len(2, len(F645) + 2 + len(F645_B)) + le(5, 2) + [20, 5] + F645 + [0xFE, 0xFE] + F645_B)
add("bad:0x0001 645 CS 错", 0x0001, 0x11, 1, 5, head(8, 0) + proto_len(2, len(F645)) + le(6, 2) + [10, 0] + f645(ADDR, 0x11, [0x33, 0x33, 0x34, 0x33], cs_delta=1))
add("bad:0x0001 645 L 大于实际", 0x0001, 0x11, 1, 5, head(8, 0) + proto_len(2, len(F645)) + le(7, 2) + [10, 0] + f645(ADDR, 0x11, [0x33, 0x33, 0x34, 0x33], l_delta=5))
add("bad:0x0006 645 结束符错", 0x0006, 0x11, 1, 5, head(4, 0) + proto_len(2, len(F645)) + f645(ADDR, 0x11, [0x33, 0x33, 0x34, 0x33], end=0x17))
add("bad:0x0003 上行 698 HCS 错", 0x0003, 0x11, 5, 1, head(8, 0) + proto_len(3, len(F698)) + le(8, 2) + le(0, 2) + f698(0x43, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06], [0x05, 0x01, 0x00, 0x40, 0x01, 0x02, 0x00, 0x00], hcs_delta=1))
add("bad:0x0003 上行 698 FCS 错", 0x0003, 0x11, 5, 1, head(8, 0) + proto_len(3, len(F698)) + le(9, 2) + le(0, 2) + f698(0x43, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06], [0x05, 0x01, 0x00, 0x40, 0x01, 0x02, 0x00, 0x00], fcs_delta=1))
add("bad:0x0006 声明645 实际698", 0x0006, 0x11, 1, 5, head(4, 0) + proto_len(2, len(F698)) + F698)
add("bad:0x0001 声明698 实际645 带FE", 0x0001, 0x11, 1, 5, head(8, 0) + proto_len(3, 2 + len(F645)) + le(10, 2) + [10, 0] + [0xFE, 0xFE] + F645)
add("bad:0x0006 声明645 无法识别", 0x0006, 0x11, 1, 5, head(4, 0) + proto_len(2, 6) + [0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
add("bad:0x0006 645 帧后多出字节", 0x0006, 0x11, 1, 5, head(4, 0) + proto_len(2, len(F645) + 3) + F645 + [0x01, 0x02, 0x03])
add("ok:0x0006 透明传输(645 帧自动识别)", 0x0006, 0x11, 1, 5, head(4, 0) + proto_len(0, len(F645)) + F645)
add("ok:0x0041 透传 645 帧(协议类型仅透明传输)", 0x0041, 0x11, 5, 1, [0, 0x01] + le(2400, 4) + [0] * 4 + le(len(F645_97), 2) + F645_97)

# ---- 0x00E6 告警温度门限配置下行(表60,hlen=2,定长 4B;数据 BCD XXX.X ℃ 小端在前) ----
# 上行(方向位=1)为表16 确认报文,不在本探针范围(见 gw2026-app-fieldtrees-probe r6 / Lua A13/A15)
E6 = head(2, 0) + [0x00, 0x01]                                     # 81 00 00 01 = 实抓第 16461 帧载荷,10.0 ℃
add("ok:0x00E6 下行 表60 10.0℃(实抓帧载荷)", 0x00E6, 0x11, 1, 0xFFF, E6)
add("ok:0x00E6 下行 表60 85.0℃", 0x00E6, 0x11, 1, 0xFFF, head(2, 0) + [0x50, 0x08])
add("bad:0x00E6 门限值 BCD 非法", 0x00E6, 0x11, 1, 0xFFF, head(2, 0) + [0x5A, 0x02])
add("bad:0x00E6 载荷多 2 字节", 0x00E6, 0x11, 1, 0xFFF, E6 + [0xAA, 0xBB])
add("bad:0x00E6 载荷少 1 字节", 0x00E6, 0x11, 1, 0xFFF, E6[:3])
add("bad:0x00E6 载荷 2 字节无数据", 0x00E6, 0x11, 1, 0xFFF, E6[:2])
add("bad:0x00E6 报文头长度3", 0x00E6, 0x11, 1, 0xFFF, head(3, 0) + [0x00, 0x01])
add("bad:0x00E6 协议版本号2", 0x00E6, 0x11, 1, 0xFFF, head(2, 0, ver=2) + [0x00, 0x01])
add("short:0x00E6 载荷 1 字节", 0x00E6, 0x11, 1, 0xFFF, E6[:1])


# ---- 0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8:C++ 原内联标注口径(不标红),Lua 逐节点对齐 ----
# iaok: 合法帧(无标红、无「异常」内联、无截断、无回退、不补 Payload);iabad: 异常帧(「异常」内联 / 截断 /
# CRC16 FAIL / 未按格式解析补 Payload 至少其一)。
def crc16_modbus(bs):
    crc = 0xFFFF
    for x in bs:
        crc ^= x
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


TIME = [0x26, 0x12, 0x11, 0x18, 0x26, 0x00]   # BCD 冻结时刻 26-12-11 18:26:00


def rd_up(hi, seq, resp, crc_delta=0, rl_delta=0):
    """0x00E7 读取上行(表51)/0x00E8 上行(表55):hlen14 + 序号2 + 时标6 + CRC16(2) + 长度(2) + 响应"""
    tail = le(len(resp) + rl_delta, 2) + resp
    return head(14, hi) + le(seq, 2) + TIME + le((crc16_modbus(tail) + crc_delta) & 0xFFFF, 2) + tail


DI = [0x00, 0x01, 0x00, 0x00]
# 0x0005 单向业务报文(表57 下行;上行表16 确认)
add("iaok:0x0005 下行 表57 645 帧", 0x0005, 0x11, 1, 5, head(6, 0) + proto_len(2, len(F645)) + le(1, 2) + F645)
add("iaok:0x0005 上行 表16 确认", 0x0005, 0x11, 5, 1, head(4, 0x3) + le(0x0102, 2))
add("iabad:0x0005 转发数据长度大于实际", 0x0005, 0x11, 1, 5, head(6, 0) + proto_len(2, 30) + le(1, 2) + F645)
add("iabad:0x0005 报文头长度8", 0x0005, 0x11, 1, 5, head(8, 0) + proto_len(2, len(F645)) + le(1, 2) + F645)
add("iabad:0x0005 转发数据长度小于剩余", 0x0005, 0x11, 1, 5, head(6, 0) + proto_len(2, 4) + le(1, 2) + F645)
add("iabad:0x0005 下行不足6字节", 0x0005, 0x11, 1, 5, head(6, 0) + [0x02, 0x00])
add("iabad:0x0005 上行确认不足4字节", 0x0005, 0x11, 5, 1, head(4, 0x3) + [0x01])
add("iabad:0x0005 上行确认报文头长度2", 0x0005, 0x11, 5, 1, head(2, 0x3) + le(0x0102, 2))
# 0x00E2 分钟采集任务配置(表41/42 下行 hlen16;表43 上行 hlen15)
e2_items = DI + [8] + [0x00, 0x00, 0x01, 0x02] + [4]
add("iaok:0x00E2 下行 表41/42", 0x00E2, 0x11, 1, 5,
    head(16, 0) + le(0x01020304, 4) + MAC_A + [3, 1 | (2 << 1) | (1 << 4), 15, 2] + e2_items)
add("iaok:0x00E2 上行 表43", 0x00E2, 0x11, 5, 1, head(15, 0) + le(5, 4) + MAC_B + [3, 0x01, 15])
add("iabad:0x00E2 报文头长度10", 0x00E2, 0x11, 1, 5, head(10, 0) + [0] * 8)
add("iabad:0x00E2 下行数据项个数3 只有1项", 0x00E2, 0x11, 1, 5,
    head(16, 0) + le(0x01020304, 4) + MAC_A + [3, 1 | (2 << 1), 15, 3] + DI + [8])
add("iabad:0x00E2 下行数据项个数17", 0x00E2, 0x11, 1, 5,
    head(16, 0) + le(0x01020304, 4) + MAC_A + [3, 1 | (2 << 1), 15, 17] + (DI + [8]) * 16)
add("iabad:0x00E2 上行不足15字节", 0x00E2, 0x11, 5, 1, head(15, 0) + le(5, 4) + MAC_B[:3])
# 0x00E3 分钟采集任务数据读取(表44 下行 hlen20;表45 上行 hlen23)
add("iaok:0x00E3 下行 表44", 0x00E3, 0x11, 1, 5, head(20, 0) + le(7, 4) + [2 | (1 << 3)] + MAC_A + [3] + TIME)
add("iaok:0x00E3 上行 表45", 0x00E3, 0x11, 5, 1,
    head(23, 1) + le(7, 4) + [2 | (1 << 3)] + MAC_A + [3] + TIME + [1] + le(4, 2) + [1, 2, 3, 4])
add("iabad:0x00E3 上行数据长度大于实际", 0x00E3, 0x11, 5, 1,
    head(23, 1) + le(7, 4) + [2] + MAC_A + [3] + TIME + [1] + le(10, 2) + [1, 2, 3, 4])
add("iabad:0x00E3 上行数据长度小于剩余", 0x00E3, 0x11, 5, 1,
    head(23, 1) + le(7, 4) + [2] + MAC_A + [3] + TIME + [1] + le(2, 2) + [1, 2, 3, 4])
add("iabad:0x00E3 下行不足20字节", 0x00E3, 0x11, 1, 5, head(20, 0) + le(7, 4) + [2] + MAC_A[:5])
add("iabad:0x00E3 下行报文头长度23", 0x00E3, 0x11, 1, 5, head(23, 0) + le(7, 4) + [2] + MAC_A + [3] + TIME)
# 0x00E5 多用户应用聚合帧(表58/59,hlen4)
add("iaok:0x00E5 表58/59 两帧", 0x00E5, 0x11, 1, 5,
    head(4, 0) + [0, 2] + MAC_A + le(3, 2) + [1, 2, 3] + MAC_B + le(2, 2) + [9, 8])
add("iabad:0x00E5 聚合帧数量3 只有2帧", 0x00E5, 0x11, 1, 5,
    head(4, 0) + [0, 3] + MAC_A + le(3, 2) + [1, 2, 3] + MAC_B + le(2, 2) + [9, 8])
add("iabad:0x00E5 长度L大于实际", 0x00E5, 0x11, 1, 5, head(4, 0) + [0, 1] + MAC_A + le(9, 2) + [1, 2, 3])
add("iabad:0x00E5 不足4字节(补 Payload)", 0x00E5, 0x11, 1, 5, head(4, 0) + [0])
# 0x00E7 采集任务数据汇聚读取/设置(表46/47 设置下行 hlen6;表48 设置上行 hlen15;表49/50 读取下行 hlen4;
# 表51/52 读取上行 hlen14)
add("iaok:0x00E7 设置下行 表46/47", 0x00E7, 0x11, 1, 5,
    head(6, 0) + le(9, 4) + MAC_A + [2, 1 | (1 << 6), 4, 1] + DI + [8])
add("iaok:0x00E7 设置上行 表48", 0x00E7, 0x11, 5, 1, head(15, 0) + le(9, 4) + MAC_A + [2, 0x01, 4])
add("iaok:0x00E7 读取下行 表49/50", 0x00E7, 0x11, 1, 5, head(4, 0) + le(0x11, 2) + TIME + [1] + MAC_A + [2, 1, 2])
add("iaok:0x00E7 读取上行 表51/52", 0x00E7, 0x11, 5, 1, rd_up(1, 0x11, [0x00] + MAC_A + [1] + [2, 0] + [3, 0xA1, 0xA2, 0xA3]))
add("iaok:0x00E7 读取上行 压缩 LZMA", 0x00E7, 0x11, 5, 1, rd_up(1 | (2 << 1), 0x14, [0x5D, 0x00, 0x00, 0x80]))
add("iabad:0x00E7 报文头长度9", 0x00E7, 0x11, 1, 5, head(9, 0) + [0] * 10)
add("iabad:0x00E7 读取上行 CRC16 错", 0x00E7, 0x11, 5, 1,
    rd_up(1, 0x12, [0x00] + MAC_A + [1] + [2, 0] + [3, 0xA1, 0xA2, 0xA3], crc_delta=1))
add("iabad:0x00E7 读取上行 响应长度不符", 0x00E7, 0x11, 5, 1,
    rd_up(1, 0x13, [0x00] + MAC_A + [1] + [2, 0] + [3, 0xA1, 0xA2, 0xA3], rl_delta=2))
add("iabad:0x00E7 读取下行 任务个数3 只有1个", 0x00E7, 0x11, 1, 5, head(4, 0) + le(0x15, 2) + TIME + [1] + MAC_A + [3, 1])
add("iabad:0x00E7 设置下行 数据项个数2 只有1项", 0x00E7, 0x11, 1, 5,
    head(6, 0) + le(9, 4) + MAC_A + [2, 1, 4, 2] + DI + [8])
# 0x00E8 数据项抄读汇聚(表53/54 下行 hlen4;表55/56 上行 hlen14)
add("iaok:0x00E8 下行 表53/54", 0x00E8, 0x11, 1, 5, head(4, 0) + le(3, 2) + TIME + [1] + MAC_A + [2, 0x01, 0x02])
add("iaok:0x00E8 上行 表55/56", 0x00E8, 0x11, 5, 1, rd_up(1, 3, [0x00] + MAC_B + [2] + [2, 0xAA, 0xBB] + [1, 0xCC]))
add("iaok:0x00E8 上行 压缩 LZ4", 0x00E8, 0x11, 5, 1, rd_up(1 | (1 << 1), 4, [0x5A, 0xA5, 0x00, 0x11]))
add("iabad:0x00E8 上行 数据项长度越界", 0x00E8, 0x11, 5, 1, rd_up(1, 5, [0x00] + MAC_B + [1] + [9, 0xAA]))
add("iabad:0x00E8 下行 报文头长度6", 0x00E8, 0x11, 1, 5, head(6, 0) + le(3, 2) + TIME + [1] + MAC_A + [1, 0x01])
add("iabad:0x00E8 下行 数据项个数3 只有2个", 0x00E8, 0x11, 1, 5, head(4, 0) + le(6, 2) + TIME + [1] + MAC_A + [3, 0x01, 0x02])
add("iabad:0x00E8 上行 不足14字节", 0x00E8, 0x11, 5, 1, head(14, 1) + le(7, 2) + TIME[:4])


# ---- 公共模块 meter_frame(用户 2026-12-13):声明 645/698 而实际为 Modbus RTU / DLMS HDLC / DLMS wrapper ----
# 识别顺序:645/698 → DLMS HDLC(起止 7E + HCS/FCS 至少一个正确)→ wrapper(版本 1 + 长度恰好)→ Modbus(CRC 必须正确)
def mf_crc16_modbus(bs):
    crc = 0xFFFF
    for x in bs:
        crc ^= x
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def mf_fcs16(bs):
    fcs = 0xFFFF
    for x in bs:
        fcs ^= x
        for _ in range(8):
            fcs = (fcs >> 1) ^ 0x8408 if fcs & 1 else fcs >> 1
    return (~fcs) & 0xFFFF


def mb(pdu, crc_delta=0):
    """Modbus RTU:地址+功能码+数据,末尾 CRC-16/MODBUS 低字节在前"""
    c = mf_crc16_modbus(pdu) ^ crc_delta
    return list(pdu) + [c & 0xFF, c >> 8]


def hdlc(dest, src, ctrl, info=None, ftype=0xA, seg=0, l_delta=0, hcs_delta=0, fcs_delta=0):
    """DLMS HDLC:7E 帧格式(2B 大端:type4 S1 len11) 目的 源 控制 [HCS 信息] FCS 7E;HCS/FCS = CRC-16/X.25 低字节在前"""
    hdr_len = 2 + len(dest) + len(src) + 1
    flen = hdr_len + 2 + ((2 + len(info)) if info is not None else 0)
    fmt = (ftype << 12) | (seg << 11) | ((flen + l_delta) & 0x7FF)
    body = [fmt >> 8, fmt & 0xFF] + list(dest) + list(src) + [ctrl]
    if info is not None:
        h = mf_fcs16(body) ^ hcs_delta
        body += [h & 0xFF, h >> 8] + list(info)
    f = mf_fcs16(body) ^ fcs_delta
    return [0x7E] + body + [f & 0xFF, f >> 8] + [0x7E]


def wrapper(src, dst, apdu, l_delta=0):
    n = len(apdu) + l_delta
    return [0x00, 0x01, src >> 8, src & 0xFF, dst >> 8, dst & 0xFF, n >> 8, n & 0xFF] + list(apdu)


LLC_REQ = [0xE6, 0xE6, 0x00]
GET_CLOCK = [0xC0, 0x01, 0xC1, 0x00, 0x08, 0x00, 0x00, 0x01, 0x00, 0x00, 0xFF, 0x02, 0x00]   # Get-Request Normal 时钟 8/0-0:1.0.0*255/2
MB03_REQ = mb([0x01, 0x03, 0x00, 0x6B, 0x00, 0x03])
MB03_RSP = mb([0x01, 0x03, 0x06, 0x02, 0x2B, 0x00, 0x00, 0x00, 0x64])
MB06 = mb([0x11, 0x06, 0x00, 0x01, 0x00, 0x03])
MB10_REQ = mb([0x11, 0x10, 0x00, 0x01, 0x00, 0x02, 0x04, 0x00, 0x0A, 0x01, 0x02])
MB10_RSP = mb([0x11, 0x10, 0x00, 0x01, 0x00, 0x02])
MB_EXC = mb([0x0A, 0x81, 0x02])
MB05_ON = mb([0x11, 0x05, 0x00, 0xAC, 0xFF, 0x00])
MB05_BAD = mb([0x11, 0x05, 0x00, 0xAC, 0x12, 0x34])
MB17_REQ = mb([0x11, 0x17, 0x00, 0x03, 0x00, 0x06, 0x00, 0x0E, 0x00, 0x03, 0x06, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF])
MB17_RSP = mb([0x11, 0x17, 0x0C, 0x00, 0xFE, 0x0A, 0xCD, 0x00, 0x01, 0x00, 0x03, 0x00, 0x0D, 0x00, 0xFF])
MB03_BC = mb([0x01, 0x03, 0x04, 0x02, 0x2B, 0x00, 0x00, 0x00, 0x64])             # 字节数 4,实际 6
MB_ADDR = mb([0xF8, 0x03, 0x00, 0x6B, 0x00, 0x03])                               # 地址 248
MB03_BADCRC = mb([0x01, 0x03, 0x00, 0x6B, 0x00, 0x03], crc_delta=0x0101)
H_SNRM = hdlc([0x03], [0x21], 0x93)
H_UA = hdlc([0x21], [0x03], 0x73, [0x81, 0x80, 0x12, 0x05, 0x01, 0x80, 0x06, 0x01, 0x80, 0x07, 0x04, 0x00, 0x00, 0x00,
                                    0x01, 0x08, 0x04, 0x00, 0x00, 0x00, 0x07])
H_GET = hdlc([0x03], [0x21], 0x32, LLC_REQ + GET_CLOCK)
H_GET4 = hdlc([0x00, 0x02, 0x00, 0x23], [0x21], 0x54, LLC_REQ + GET_CLOCK)
H_GLO = hdlc([0x03], [0x21], 0x10, LLC_REQ + [0xC8, 0x10, 0x30, 0x00, 0x00, 0x00, 0x01, 0xAA, 0xBB, 0xCC, 0xDD])
H_BADHCS = hdlc([0x03], [0x21], 0x32, LLC_REQ + GET_CLOCK, hcs_delta=1)
H_BADFCS = hdlc([0x03], [0x21], 0x32, LLC_REQ + GET_CLOCK, fcs_delta=1)
H_BADLEN = hdlc([0x03], [0x21], 0x32, LLC_REQ + GET_CLOCK, l_delta=2)
H_BADTYPE = hdlc([0x03], [0x21], 0x32, LLC_REQ + GET_CLOCK, ftype=0xB)
W_GETRSP = wrapper(0x0001, 0x0010, [0xC4, 0x01, 0xC1, 0x00, 0x09, 0x06, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36])
W_GETREQ = wrapper(0x0010, 0x0001, GET_CLOCK)


def mf_fwd(tag, proto, data, pid=0x0006):
    add(tag, pid, 0x11, 1, 5, head(4, 0) + proto_len(proto, len(data)) + data)


mf_fwd("bad:0x0006 声明645 实际 Modbus 03 请求", 2, MB03_REQ)
mf_fwd("bad:0x0006 声明645 实际 Modbus 03 响应", 2, MB03_RSP)
mf_fwd("bad:0x0006 声明645 实际 Modbus 06 写单个寄存器", 2, MB06)
mf_fwd("bad:0x0006 声明645 实际 Modbus 10 请求", 2, MB10_REQ)
mf_fwd("bad:0x0006 声明698 实际 Modbus 10 响应", 3, MB10_RSP)
mf_fwd("bad:0x0006 声明645 实际 Modbus 异常响应", 2, MB_EXC)
mf_fwd("bad:0x0006 声明645 实际 Modbus 05 ON", 2, MB05_ON)
mf_fwd("bad:0x0006 声明645 实际 Modbus 05 输出值非法", 2, MB05_BAD)
mf_fwd("bad:0x0006 声明645 实际 Modbus 17 请求", 2, MB17_REQ)
mf_fwd("bad:0x0006 声明645 实际 Modbus 17 响应", 2, MB17_RSP)
mf_fwd("bad:0x0006 声明645 实际 Modbus 请求+响应两帧", 2, MB03_REQ + MB03_RSP)
mf_fwd("bad:0x0006 声明645 Modbus 字节数不符(长度不自洽,不识别)", 2, MB03_BC)
mf_fwd("bad:0x0006 声明645 实际 Modbus 从站地址248", 2, MB_ADDR)
mf_fwd("bad:0x0006 声明645 Modbus CRC 错(不识别)", 2, MB03_BADCRC)
mf_fwd("bad:0x0006 声明645 实际 DLMS HDLC SNRM", 2, H_SNRM)
mf_fwd("bad:0x0006 声明698 实际 DLMS HDLC UA", 3, H_UA)
mf_fwd("bad:0x0006 声明698 实际 DLMS HDLC I帧 Get-Request", 3, H_GET)
mf_fwd("bad:0x0006 声明698 实际 DLMS HDLC 4字节目的地址", 3, H_GET4)
mf_fwd("bad:0x0006 声明698 实际 DLMS HDLC 加密 APDU", 3, H_GLO)
mf_fwd("bad:0x0006 声明698 DLMS HDLC HCS 错", 3, H_BADHCS)
mf_fwd("bad:0x0006 声明698 DLMS HDLC FCS 错", 3, H_BADFCS)
mf_fwd("bad:0x0006 声明698 DLMS HDLC 帧长度不符", 3, H_BADLEN)
mf_fwd("bad:0x0006 声明698 DLMS HDLC 帧类型非A(不识别)", 3, H_BADTYPE)
mf_fwd("bad:0x0006 声明698 实际 DLMS Wrapper Get-Response", 3, W_GETRSP)
mf_fwd("bad:0x0006 声明645 实际 DLMS Wrapper Get-Request", 2, W_GETREQ)


# ---- 透明传输/保留规约类型/0x0041 报文内容自动识别(用户 2026-12-13 20:02 裁定):
# 645/698(完整校验)→ DLMS HDLC → DLMS wrapper → Modbus;识别出挂「识别为 X」+ 完整字段(不标红),
# 帧后不识别字节为「帧后多余字节」(不标红);识别不出只保留原 hex、不标红。
mf_fwd("ok:0x0006 透明传输 自动识别 645", 0, F645)
mf_fwd("ok:0x0006 透明传输 自动识别 698 带FE", 0, [0xFE, 0xFE] + F698)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 03 请求", 0, MB03_REQ)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 请求+响应两帧", 0, MB03_REQ + MB03_RSP)
mf_fwd("ok:0x0006 透明传输 自动识别 DLMS HDLC Get-Request", 0, H_GET)
mf_fwd("ok:0x0006 透明传输 自动识别 DLMS Wrapper", 0, W_GETRSP)
mf_fwd("ok:0x0006 透明传输 两帧 645 + 帧后多余字节", 0, F645 + F645_B + [0x01, 0x02, 0x03])
mf_fwd("ok:0x0006 透明传输 无法识别(只出 hex 不标红)", 0, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
mf_fwd("ok:0x0006 透明传输 645 CS 错(完整校验不过,不识别)", 0, f645(ADDR, 0x11, [0x33, 0x33, 0x34, 0x33], cs_delta=1))
mf_fwd("ok:0x0006 透明传输 Modbus 字节数不符(长度不自洽,不识别)", 0, MB03_BC)
mf_fwd("ok:0x0006 保留规约类型 自动识别 Modbus 06", 1, MB06)
add("ok:0x0041 透传 自动识别 698", 0x0041, 0x11, 5, 1, [0, 0x01] + le(9600, 4) + [0] * 4 + le(len(F698), 2) + F698)
add("ok:0x0041 透传 自动识别 Modbus 10 请求", 0x0041, 0x11, 5, 1, [0, 0x01] + le(9600, 4) + [0] * 4 + le(len(MB10_REQ), 2) + MB10_REQ)
add("ok:0x0041 透传 无法识别(只出 hex 不标红)", 0x0041, 0x11, 5, 1, [0, 0x01] + le(9600, 4) + [0] * 4 + le(4, 2) + [0xAA, 0xBB, 0xCC, 0xDD])


# ---- DL/T 698.45—2017 L/C/AF 位定义 + 645 控制码 C 解码(公共模块 meter_frame,2026-12-13 规约修正)----
def f698x(ctrl, sa, apdu, af, lflags=0, ldelta=0, hcs_delta=0, fcs_delta=0):
    """f698 的可控版:af 直接给出;L = (长度 + ldelta) | lflags(bit14 单位 / bit15 保留);HCS/FCS 按改后的字节现算"""
    ln = 2 + 1 + 1 + len(sa) + 1 + 2 + len(apdu) + 2
    head = le(((ln + ldelta) & 0x3FFF) | lflags, 2) + [ctrl, af] + sa + [ca698]
    hcs = (fcs16(head) + hcs_delta) & 0xFFFF
    body = head + le(hcs, 2) + apdu
    fcs = (fcs16(body) + fcs_delta) & 0xFFFF
    return [0x68] + body + le(fcs, 2) + [0x16]


ca698 = 0x10
SA6 = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06]
APDU698 = [0x05, 0x01, 0x00, 0x40, 0x01, 0x02, 0x00, 0x00]
# AF = 0xF5:地址长度 6、逻辑地址 1、扩展逻辑地址标志 1(SA 首字节 0x02 为扩展逻辑地址)、地址类型 3 广播
mf_fwd("ok:0x0006 698 控制域 0xE9 + AF 扩展逻辑地址 广播地址", 3,
       f698x(0xE9, [0x02, 0x11, 0x22, 0x33, 0x44, 0x55], APDU698, 0xF5))
mf_fwd("ok:0x0006 698 控制域 0x81 服务器上报 链路管理 + AF 组地址", 3, f698x(0x81, SA6, APDU698, 0x85))
mf_fwd("bad:0x0006 698 长度域 bit15 保留位为 1", 3, f698x(0x43, SA6, APDU698, 0x05, lflags=0x8000))
mf_fwd("bad:0x0006 698 L 大于实际 HCS 正确(长度域 L 与实际不符)", 3, f698x(0x43, SA6, APDU698, 0x05, ldelta=5))
_f = f698x(0x43, SA6, APDU698, 0x05, ldelta=-3)
assert _f[1 + ((_f[1] | (_f[2] << 8)) & 0x3FFF)] != 0x16
mf_fwd("bad:0x0006 698 L 所指非 16 HCS 正确(长度域 L 与实际不符)", 3, _f)
mf_fwd("bad:0x0006 698 长度单位千字节 L 超出实际 HCS 正确", 3, f698x(0x43, SA6, APDU698, 0x05, lflags=0x4000))
mf_fwd("bad:0x0006 698 L 与 HCS 均错(实际帧结构无法识别)", 3, f698x(0x43, SA6, APDU698, 0x05, ldelta=5, hcs_delta=1))
mf_fwd("bad:0x0006 698 L 错 HCS 正确 带FE×2", 3, [0xFE, 0xFE] + f698x(0x43, SA6, APDU698, 0x05, ldelta=7))
mf_fwd("ok:0x0006 透明传输 698 L 错 HCS 正确(自动识别严格,不识别)", 0, f698x(0x43, SA6, APDU698, 0x05, ldelta=5))
mf_fwd("ok:0x0006 645 控制码 0xB1 读数据应答 有后续帧", 2, f645(ADDR, 0xB1, [0x33, 0x33, 0x34, 0x33, 0x45, 0x67]))
mf_fwd("ok:0x0006 645 控制码 0xD4 写数据 从站异常应答", 2, f645(ADDR, 0xD4, [0x35]))
mf_fwd("ok:0x0006 645 控制码 0x1F 功能码保留", 2, f645(ADDR, 0x1F, []))
mf_fwd("ok:0x0006 保留规约类型 645 控制码 0x04 自动识别(版本未知,注明 1997 含义)", 1, f645(ADDR, 0x04, [0x43, 0xC3, 0x55]))



# ---- 复核意见(aron566 PR#35 review1,2026-12-14)补充向量 ----
# 1:0 长节点(转发数据/数据内容 0 字节、聚合 DATA L=0、0 字节载荷补 Payload):单块 golden 记无范围「-」;
#    多物理块(块体逻辑视图)由 Lua 探针另行构造帧验证不中止解剖
add("iaok:0x0005 下行 转发数据长度0", 0x0005, 0x11, 1, 5, head(6, 0) + proto_len(2, 0) + le(1, 2))
add("iaok:0x00E5 聚合帧 长度L=0", 0x00E5, 0x11, 1, 5, head(4, 0) + [0, 1] + MAC_A + le(0, 2))
add("iaok:0x00E3 上行 数据长度0", 0x00E3, 0x11, 5, 1, head(23, 1) + le(7, 4) + [2 | (1 << 3)] + MAC_A + [3] + TIME + [1] + le(0, 2))
add("iabad:0x0005 载荷0字节(截断 + 0 字节 Payload)", 0x0005, 0x11, 1, 5, [])
# 2:0x00E6 安全机制非明文 ⇒ 两个方向整体回退;端口号须为 HDC2.0-4.3 表2 的 0x11
add("sec:0x20E6 下行 完整性保护", 0x20E6, 0x11, 1, 0xFFF, E6)
add("sec:0x10E6 上行确认 机密性保护", 0x10E6, 0x11, 5, 1, head(4, 0x3) + le(0x0102, 2))
add("bad:0x00E6 下行 端口0x12", 0x00E6, 0x12, 1, 0xFFF, E6)
# 3:双沿采集恰好截断在序列1 末尾 ⇒ 起始采集NTB2(0 字节)标红
add("bad:0x00A1 双沿序列1恰好结束于载荷末尾(缺NTB2与序列2)", 0x00A1, 0x11, 5, 1, area(1, 1, 0, 3, 3, period[:14]))
# 四:端口号不符在整体回退时不丢;仅下行报文方向无法判定标红;0x00A2 头长不在取值表保留已知字段;
#     多余字节归属个数/长度字段;厂商编号不可打印字节出 hex
add("short:0x0011 端口0x12 + 实际不足报文头20", 0x0011, 0x12, 1, 5, head(8, 0) + [0] * 6)
add("sec:0x2004 完整性保护 + 端口0x12", 0x2004, 0x12, 1, 0xFFF, head(4, 0) + proto_len(0, len(ts_data)) + ts_data)
add("bad:0x0004 方向无法判定(源/目的均非CCO)", 0x0004, 0x11, 5, 6, head(4, 0) + proto_len(0, len(ts_data)) + ts_data)
add("bad:0x00A2 上行报文头长度6(方向位/ID类型/序号照出)", 0x00A2, 0x11, 5, 1, head(6, 1 | (1 << 1)) + le(0x33, 2) + [24] + chip + [3])
add("bad:0x00A2 上行多余字节(ID长度N标红)", 0x00A2, 0x11, 5, 1, head(5, 1 | (2 << 1)) + le(0x33, 2) + [11] + list(range(11)) + [7, 0xEE])
add("bad:0x0036 上行多余字节(元素个数标红)", 0x0036, 0x12, 5, 1, info_up + [0xEE])
add("ok:0x0036 上行 厂商编号含不可打印字节(出 hex)", 0x0036, 0x12, 5, 1, head(8, 0) + [0, 1] + le(0x5A5A0001, 4) + [0x00, 2, 0x00, 0x1F])
# 四:Modbus 短帧长度不自洽不识别(用户 2026-12-14 裁定前为帧长不符标红);DLMS APDU 截断标红;wrapper 数据长度 0 识别 + 结构核对结果节点
mf_fwd("ok:0x0006 透明传输 Modbus 03 仅 4 字节(长度不自洽,不识别)", 0, mb([0x01, 0x03]))
mf_fwd("ok:0x0006 透明传输 Modbus 10 仅 6 字节(长度不自洽,不识别)", 0, mb([0x11, 0x10, 0x00, 0x01]))
mf_fwd("bad:0x0006 透明传输 wrapper APDU 仅标签 C0(截断)", 0, wrapper(0x0010, 0x0001, [0xC0]))
mf_fwd("bad:0x0006 透明传输 wrapper APDU 缺调用标识(截断)", 0, wrapper(0x0010, 0x0001, [0xC0, 0x01]))
mf_fwd("ok:0x0006 透明传输 wrapper 数据长度0", 0, wrapper(0x0010, 0x0001, []))

# ---- 用户 2026-12-14 裁定(复核第 7 项):HDLC 自动识别须帧格式类型 0xA;Modbus 须公共功能码白名单(含异常
# 0x80|fc)+ 按功能码结构推得的帧长与实际自洽(请求/响应任一)+ CRC。不满足 ⇒ 不识别(透明传输只出 hex、不标红)。
# 正向:白名单内各功能码请求/响应按结构长度识别
MB01_RSP = mb([0x01, 0x01, 0x02, 0xCD, 0x01])
MB07_REQ = mb([0x11, 0x07])
MB07_RSP = mb([0x11, 0x07, 0x6D])
MB08_DIAG = mb([0x11, 0x08, 0x00, 0x0A, 0x00, 0x00])
MB08_ECHO = mb([0x11, 0x08, 0x00, 0x00, 0xA5, 0x37, 0x01, 0x02, 0x03])
MB0B_RSP = mb([0x11, 0x0B, 0xFF, 0xFF, 0x01, 0x08])
MB0C_RSP = mb([0x11, 0x0C, 0x08, 0x00, 0x00, 0x01, 0x08, 0x01, 0x21, 0x20, 0x00])
MB11_RSP = mb([0x11, 0x11, 0x03, 0x42, 0xFF, 0x01])
MB14_REQ = mb([0x11, 0x14, 0x07, 0x06, 0x00, 0x04, 0x00, 0x01, 0x00, 0x02])
MB16_REQ = mb([0x11, 0x16, 0x00, 0x04, 0x00, 0xF2, 0x00, 0x25])
MB18_REQ = mb([0x11, 0x18, 0x04, 0xDE])
MB18_RSP = mb([0x11, 0x18, 0x00, 0x06, 0x00, 0x02, 0x01, 0xB8, 0x12, 0x84])
MB2B_REQ = mb([0x11, 0x2B, 0x0E, 0x01, 0x00])
MB2B_RSP = mb([0x11, 0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x02, 0x00, 0x03, 0x41, 0x42, 0x43, 0x01, 0x02, 0x50, 0x31])
MB_EXC83 = mb([0x11, 0x83, 0x02])
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 01 响应", 0, MB01_RSP)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 07 请求(4字节)", 0, MB07_REQ)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 07 响应", 0, MB07_RSP)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 08 诊断", 0, MB08_DIAG)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 08 回送任意数据", 0, MB08_ECHO)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 0B 响应", 0, MB0B_RSP)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 0C 响应", 0, MB0C_RSP)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 11 响应", 0, MB11_RSP)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 14 请求", 0, MB14_REQ)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 16 屏蔽写", 0, MB16_REQ)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 18 请求", 0, MB18_REQ)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 18 响应", 0, MB18_RSP)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 2B/0E 请求", 0, MB2B_REQ)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 2B/0E 响应(2对象)", 0, MB2B_RSP)
mf_fwd("ok:0x0006 透明传输 自动识别 Modbus 异常响应 0x83", 0, MB_EXC83)
# 反向:CRC 正确但功能码不在白名单 / 长度不自洽 ⇒ 不识别(只出 hex,不标红)
mf_fwd("ok:0x0006 透明传输 Modbus 功能码0x41非公共(不识别)", 0, mb([0x11, 0x41, 0x00, 0x01, 0x00, 0x02]))
mf_fwd("ok:0x0006 透明传输 Modbus 异常0xC1非公共(不识别)", 0, mb([0x11, 0xC1, 0x01]))
mf_fwd("ok:0x0006 透明传输 Modbus 06 帧长10(不识别)", 0, mb([0x11, 0x06, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00]))
mf_fwd("ok:0x0006 透明传输 Modbus 10 请求字节数不符(不识别)", 0,
       mb([0x11, 0x10, 0x00, 0x01, 0x00, 0x02, 0x06, 0x00, 0x0A, 0x01, 0x02]))
mf_fwd("ok:0x0006 透明传输 Modbus 异常响应帧长6(不识别)", 0, mb([0x11, 0x83, 0x02, 0x00]))
mf_fwd("ok:0x0006 透明传输 Modbus 2B/0D 无长度结构(不识别)", 0, mb([0x11, 0x2B, 0x0D, 0x01, 0x02, 0x03]))
mf_fwd("ok:0x0006 透明传输 Modbus 2B/0E 对象越界(不识别)", 0,
       mb([0x11, 0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x09, 0x41]))
mf_fwd("bad:0x0006 声明645 Modbus 功能码0x41非公共(不识别)", 2, mb([0x11, 0x41, 0x00, 0x01, 0x00, 0x02]))
mf_fwd("ok:0x0006 透明传输 DLMS HDLC 帧类型0xB(不识别)", 0, H_BADTYPE)
mf_fwd("ok:0x0006 透明传输 DLMS HDLC 帧类型0x0(不识别)", 0,
       hdlc([0x03], [0x21], 0x32, LLC_REQ + GET_CLOCK, ftype=0x0))

# ---- 用户 2026-12-14 裁定:0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8 与 0x00E6 同口径——端口号须为
# HDC2.0-4.3 表2 规定的 0x11(不符 PortNum 标红,其余照常);安全机制非明文 ⇒ 整体回退原文
IA_OK = {
    0x0005: (1, 5, head(6, 0) + proto_len(2, len(F645)) + le(1, 2) + F645),
    0x00E2: (5, 1, head(15, 0) + le(5, 4) + MAC_B + [3, 0x01, 15]),
    0x00E3: (1, 5, head(20, 0) + le(7, 4) + [2 | (1 << 3)] + MAC_A + [3] + TIME),
    0x00E5: (1, 5, head(4, 0) + [0, 2] + MAC_A + le(3, 2) + [1, 2, 3] + MAC_B + le(2, 2) + [9, 8]),
    0x00E7: (1, 5, head(4, 0) + le(0x11, 2) + TIME + [1] + MAC_A + [2, 1, 2]),
    0x00E8: (5, 1, rd_up(1, 3, [0x00] + MAC_B + [2] + [2, 0xAA, 0xBB] + [1, 0xCC])),
}
SEC_NAME = {1: "机密性保护", 2: "完整性保护", 3: "全面保护"}
for i, (bid, (s, d, body)) in enumerate(sorted(IA_OK.items())):
    sec = (i % 3) + 1
    add("sec:0x%04X %s" % ((sec << 12) | bid, SEC_NAME[sec]), (sec << 12) | bid, 0x11, s, d, body)
    add("bad:0x%04X 端口0x12" % bid, bid, 0x12, s, d, body)
add("sec:0x1005 上行确认 机密性保护 + 端口0x12", 0x1005, 0x12, 5, 1, head(4, 0x3) + le(0x0102, 2))
add("sec:0x30E8 载荷 1 字节 全面保护", 0x30E8, 0x11, 5, 1, [0x41])

print("# gw2026-app-payload-probe 测试向量(gen_vectors.py 生成,勿手改)")
print("# 标签|PacketID|端口|原始源TEI|原始目的TEI|crc|应用层载荷hex")
for t in V:
    print("%s|%04x|%02x|%d|%d|%s|%s" % t)
