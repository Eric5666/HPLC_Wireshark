-- 应用层校验冒烟(645/698 内嵌帧 + 表2 帧长): 用例手工维护(载荷与 2026 同源),内嵌电表帧断言按公共模块 hplc_meter_frame.lua 输出.
-- 依赖 stub_nw2021.lua(NW_2021_LANG=en)+ packet-nw_2021.lua + 同目录 hplc_meter_frame.lua / hplc_nw_app.lua(run.lua 预放); 断言用英文标签.
local function band_(a, b) return a % (b * 2) >= b and (a % (b * 2)) - b or a % b end
local function bxor_(a, b)
    local r, p = 0, 1
    for _ = 1, 32 do
        local ab, bb = a % 2, b % 2
        if ab ~= bb then r = r + p end
        a, b = math.floor(a / 2), math.floor(b / 2)
        p = p * 2
    end
    return r
end
local crc24_table, crc32_table = {}, {}
for v = 0, 255 do
    local c24 = v
    for _ = 1, 8 do
        if c24 % 2 == 1 then c24 = bxor_(math.floor(c24 / 2), 0xC60001) else c24 = math.floor(c24 / 2) end
    end
    crc24_table[v] = c24
    local c32 = v
    for _ = 1, 8 do
        if c32 % 2 == 1 then c32 = bxor_(math.floor(c32 / 2), 0xEDB88320) else c32 = math.floor(c32 / 2) end
    end
    crc32_table[v] = c32
end
local function crc24(bytes, start, count)
    local crc = 0
    for i = 0, count - 1 do
        local idx = bxor_(crc, bytes[start + i] or 0) % 256
        crc = bxor_(math.floor(crc / 256), crc24_table[idx]) % 0x1000000
    end
    return crc
end
local function crc32(bytes, start, count)
    local crc = 0xFFFFFFFF
    for i = 0, count - 1 do
        local idx = bxor_(crc, bytes[start + i] or 0) % 256
        crc = bxor_(math.floor(crc / 256), crc32_table[idx]) % 4294967296
    end
    return bxor_(crc, 0xFFFFFFFF)
end
local function le_put(bytes, off, v, nbytes)
    for i = 0, nbytes - 1 do
        bytes[off + i] = v % 256
        v = math.floor(v / 256)
    end
end
local function hex_bytes(hexstr)
    local t = {}
    for i = 1, #hexstr, 2 do t[#t + 1] = tonumber(hexstr:sub(i, i + 1), 16) end
    return t
end
local function build_app(appbytes, stdver)
    -- 载波 SOF 单站点 + 单 PB(136B, TMI=16) + 标准 MAC 长帧头(32B) + MSDU(18B: VLAN=0 走 APP)
    local pbsize = 136
    local n = #appbytes
    local msdu_len = 18 + n
    assert(32 + msdu_len + 4 <= pbsize - 8, "frame too big for PB")
    local f = {}
    f[0] = 0x01                       -- 帧类型域 dt=1 (SOF)
    f[4] = 0x04
    f[6] = 0x20
    f[7] = 0x21                       -- PB 个数=1(低4b) + TMI=2(高4b -> 136B 块); 位序 LSB 起
    f[8] = 0x64
    f[12] = 0x11
    if stdver ~= nil then f[12] = stdver * 16 + (f[12] % 16) end                      -- 标准版本号=1(BPLC,不触发 nw_2026 委托;控制域按双模第2部分 表274)+ TMI_EXT=1
    le_put(f, 13, crc24(f, 0, 13), 3)
    local b = 20
    f[b] = 0x02                       -- version=1, 长头 32B
    le_put(f, b + 2, msdu_len, 2)
    f[b + 4] = 0x01
    local ms = b + 32
    f[ms + 0], f[ms + 1], f[ms + 2], f[ms + 3], f[ms + 4], f[ms + 5] = 0x02, 0, 0, 0, 0, 0x01
    f[ms + 6], f[ms + 7], f[ms + 8], f[ms + 9], f[ms + 10], f[ms + 11] = 0x02, 0, 0, 0, 0, 0x02
    f[ms + 12], f[ms + 13], f[ms + 14], f[ms + 15] = 0, 0, 0, 0   -- VLAN=0(走 APP)
    f[ms + 16], f[ms + 17] = 0x01, 0x00                          -- MSDU 类型 0x0001 应用层报文
    for i = 1, n do f[ms + 18 + i - 1] = appbytes[i] end
    local icv = crc32(f, b + 32, msdu_len)
    le_put(f, b + 32 + msdu_len, icv, 4)
    le_put(f, 16 + pbsize - 3, crc24(f, 16, pbsize - 3), 3)
    return f
end
local function to_tvb(bytes)
    local n = 0
    for k in pairs(bytes) do if k + 1 > n then n = k + 1 end end
    local chars = {}
    for i = 0, n - 1 do chars[i + 1] = string.char(bytes[i] or 0) end
    return new_tvb(table.concat(chars))
end
local fnw = created_protos[1]
local function run_app(apphex, stdver, trunc_bytes)
    set_encap(47)
    local appbytes = hex_bytes(apphex)
    if trunc_bytes then while #appbytes > trunc_bytes do appbytes[#appbytes] = nil end end
    local tvb = to_tvb(build_app(appbytes, stdver))
    local pinfo = { cols = { protocol = "", info = "", src = "", dst = "" } }
    local root = make_tree("root")
    fnw.dissector(tvb, pinfo, root)
    return root, pinfo
end

local CASES = {
  { name = [[A1 645 全帧 CS OK]], hex = [[1101010001000001010020000000000000001122334455660500100068123456789012681104333334336816]], expect = {[[MeterFrame [16B]: DL/T 645]], [[Detected as DL/T 645]], [[Command Frame from Master]], [[Check Result [16B]: Check Passed]], [[Application Payload (APP Data) [32B]: 00 00 00 00 00 00 11 22]], [[Service Data Unit [32B]]}, notexpect = {[[Frame Has]]}, info = {[[BID=0x00]]} },
  { name = [[A2 645 CS FAIL]], hex = [[1101010001000001010020000000000000001122334455660500100068123456789012681104333334336916]], expect = {[[MeterFrame [16B]: DL/T 645]], [[EXPERT:CS Calculated 0x68, Frame Has 0x69]]}, notexpect = {[[Detected as]]}, info = {[[Meter Frame FAIL]]} },
  { name = [[A3 645 帧截断]], hex = [[110101000100000101001E0000000000000011223344556605000E006812345678901268112833333433]], expect = {[[MeterFrame [14B]: DL/T 645]], [[EXPERT:Data Length Field Is 40, but 2 Bytes Remain]]}, notexpect = {[[Checksum CS]]}, info = {[[Meter Frame FAIL]]} },
  { name = [[A4 645 FE 前导×2]], hex = [[11010100010000010100220000000000000011223344556605001200FEFE68123456789012681104333334336816]], expect = {[[Preamble FE×2 [2B]: fe fe]], [[Detected as DL/T 645]]}, notexpect = {}, info = {} },
  { name = [[A5 645 上行(表13)]], hex = [[110101000180000101002000123456789012000000000000000010006812345678901268910433333434E916]], expect = {[[Detected as DL/T 645]], [[Response Frame from Slave]]}, notexpect = {}, info = {[[↑]]} },
  { name = [[B1 698 HCS/FCS OK]], hex = [[110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005B4F0501000010020000D51D16]], expect = {[[Detected as DL/T 698.45]], [[Header Check HCS [16b]: 0x4f5b]], [[Frame Check FCS [16b]: 0x1dd5]], [[1 - Wildcard Address]]}, notexpect = {[[EXPERT:]]}, info = {} },
  { name = [[B2 698 HCS FAIL]], hex = [[110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005C4F0501000010020000D51D16]], expect = {[[MeterFrame [25B]: DL/T 698.45]], [[EXPERT:HCS Calculated 0x4f5b, Frame Has 0x4f5c]]}, notexpect = {[[Detected as]]}, info = {[[Meter Frame FAIL]]} },
  { name = [[B3 698 FCS FAIL]], hex = [[110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005B4F0501000010020000D61D16]], expect = {[[MeterFrame [25B]: DL/T 698.45]], [[EXPERT:FCS Calculated 0x1dd5, Frame Has 0x1dd6]]}, notexpect = {[[HCS Calculated]]}, info = {[[Meter Frame FAIL]]} },
  { name = [[B4 698 帧截断]], hex = [[110101000100000101002500000000000000112233445566050015006817004345AAAAAAAAAAAA005B4F05010000100200]], expect = {[[MeterFrame [21B]: DL/T 698.45]], [[EXPERT:Length Field L Does Not Match: L Gives a 25-Byte Frame, 21 Bytes Remain]]}, notexpect = {[[Frame Check FCS]]}, info = {[[Meter Frame FAIL]]} },
  { name = [[B5 698 bit15 置位]], hex = [[110101000100000101002900000000000000112233445566050019006817804345AAAAAAAAAAAA005B4F0501000010020000D51D16]], expect = {[[EXPERT:Reserved Bit Must Be 0]]}, notexpect = {}, info = {[[Meter Frame FAIL]]} },
  { name = [[C1 帧长非法]], hex = [[1101010001000001010020000000000000001122334455660500100068123456789012681104]], expect = {[[Packet length (Table 2) exceeds actual payload]], [=[Packet Length [16b]]=]}, notexpect = {}, info = {[[PacketLen FAIL]]} },
  { name = [[C2 转发长度非法]], hex = [[1101010001000001010020000000000000001122334455660500420068123456789012681104333334336816]], expect = {[[Declared length exceeds actual data]]}, notexpect = {}, info = {[[Len FAIL]]} },
  { name = [[D1 并发抄读 2 条]], hex = [[110101000100020101003700000000000000112233445566000A0500250002100068123456789012681104333334336816100068123456789012681104333334336916]], expect = {[[Message List Object (SPLC Part 5 Table 23) [37B]], [[Message Count]], [[Message Length [12b]: 16]], [[EXPERT:CS Calculated 0x68, Frame Has 0x69]]}, notexpect = {}, info = {[[BID=0x02]], [[Meter Frame FAIL]]} },
  { name = [[E1 命令帧嗅探 645]], hex = [[11010100020005010100100068123456789012681104333334336816]], expect = {[[Detected as DL/T 645]]}, notexpect = {}, info = {} },
  { name = [[E2 命令帧嗅探 698]], hex = [[1101010002000501010019006817004345AAAAAAAAAAAA005B4F0501000010020000D51D16]], expect = {[[Detected as DL/T 698.45]]}, notexpect = {}, info = {} },
  { name = [[F1 透传至模块 BizCode]], hex = [[1301010001000101010020000000000000001122334455660000100068123456789012681104333334336816]], expect = {[[DL/T 645 passthrough]], [[Detected as DL/T 645]]}, notexpect = {}, info = {[[BID=0x01]]} },
  { name = [[F2 抄控器-CCO 表90]], hex = [[1101010004000001010014000007100068123456789012681104333334336816]], expect = {[[Detected as DL/T 645]], [[Message Length [16b]]}, notexpect = {}, info = {} },
  { name = [[F3 串口转发 表91]], hex = [[1101010004000101010025000000802500000300000019006817004345AAAAAAAAAAAA005B4F0501000010020000D51D16]], expect = {[[Detected as DL/T 698.45]], [[9600]]}, notexpect = {}, info = {} },
  { name = [[G1 698 地址第3字节为 68H 识别为 698]], hex = [[110101000100000101002900000000000000112233445566050019006817004345AAAA68AAAAAA00A4120501000010020000D51D16]], expect = {[[Detected as DL/T 698.45]], [[Header Check HCS [16b]: 0x12a4]], [[Frame Check FCS [16b]: 0x1dd5]]}, notexpect = {[[DL/T 645]], [[EXPERT:]]}, info = {} },
  { name = [[G2 698 L bit14 千字节换算后超出载荷]], hex = [[110101000100000101002600000000000000112233445566050016006801404345AAAAAAAAAAAA00129A0501000010020000]], expect = {[[MeterFrame [22B]: DL/T 698.45]], [[Length Field L [16b]: 1 KB]], [[EXPERT:Length Field L Does Not Match: L Gives a 1026-Byte Frame, 22 Bytes Remain]]}, notexpect = {}, info = {[[Meter Frame FAIL]]} },
  { name = [[H1 命令帧 68H 坏帧不嗅探不标红]], hex = [[11010100020005010100100068123456789012681104333334336916]], expect = {}, notexpect = {[[MeterFrame]], [[EXPERT:]]}, info = {} },
  { name = [[H2 透传至模块 BizCode=0x01 坏帧不标红]], hex = [[1301010001000101010020000000000000001122334455660001100068123456789012681104333334336916]], expect = {[[Precise Time Sync]]}, notexpect = {[[MeterFrame]], [[EXPERT:]]}, info = {} },
  { name = [[H3 抄控器协议端口非 0x11 不按透传]], hex = [[1301010004000001010014000007100068123456789012681104333334336916]], expect = {}, notexpect = {[[Protocol Type]], [[Service Data Unit]]}, info = {} },
  { name = [[H4 转发长度小于可用 余字节不解析]], hex = [[110101000100000101002200000000000000112233445566050010006812345678901268110433333433681668AA]], expect = {[[Detected as DL/T 645]], [[Extra Bytes [2B]: 68 AA]]}, notexpect = {[[EXPERT:]]}, info = {} },
  { name = [[H5 转发长度为 0 其后有字节标非法]], hex = [[1101010001000001010020000000000000001122334455660500000068123456789012681104333334336916]], expect = {[[Extra Bytes]], [[Illegal: declared length 0, 16 B follow]]}, notexpect = {[[MeterFrame]]}, info = {[[Len FAIL]]} },
  { name = [[H6 并发抄读列表长度 0]], hex = [[110101000100020101001200000000000000112233445566000A05000000]], expect = {[[Message List Object (SPLC Part 5 Table 23) [0B]]}, notexpect = {[[EXPERT:]]}, info = {} },
  { name = [[H7 报文长度为 0 标非法]], hex = [[110101000100020101001500000000000000112233445566000A05000300010000]], expect = {[[Illegal: message length is 0]]}, notexpect = {}, info = {[[MsgLen FAIL]]} },
  { name = [[H8 透传扩展域长度字节为 0 标非法]], hex = [[110101000110000101002100000000000000112233445566050010006812345678901268110433333433681600]], expect = {[[Detected as DL/T 645]], [[Illegal: extension length byte 0 does not match remaining 0 B]]}, notexpect = {}, info = {[[ExtDomain FAIL]]} },
  { name = [[H9 扩展域定位]], hex = [[110101000110000101002300000000000000112233445566050010006812345678901268110433333433681602AABB]], expect = {[[Detected as DL/T 645]], [[Extended Domain [3B]: 02 AA BB]]}, notexpect = {[[Extra Bytes]], [[EXPERT:]]}, info = {} },
  { name = [[H10 业务数据单元头不足]], hex = [[1101010001000001010008000000000000001122]], expect = {[[header needs 16 B]], [[Forward Data Length [16b]]}, notexpect = {}, info = {[[Len FAIL]]} },
  { name = [[H11 帧长为 0 而有载荷标非法]], hex = [[1101010001000001010000000000000000001122334455660500100068123456789012681104333334336816]], expect = {[[Illegal: packet length 0, 32 B payload follow]]}, notexpect = {[[MeterFrame]], [[Service Data Unit]]}, info = {[[PacketLen FAIL]]} },
  { name = [[H12 抄控器报文长度 0 其后有字节标非法]], hex = [[1101010004000001010014000007000068123456789012681104333334336816]], expect = {[[Illegal: declared length 0, 16 B follow]]}, notexpect = {[[MeterFrame]]}, info = {[[Len FAIL]]} },
  { name = [[H13 并发抄读列表长度 0 其后有字节标非法]], hex = [[110101000100020101002500000000000000112233445566000A0500000001100068123456789012681104333334336816]], expect = {[[Illegal: declared length 0]]}, notexpect = {[[MeterFrame]]}, info = {[[Len FAIL]]} },
  { name = [[H14 强制入口非 68H 起始标红]], hex = [[11010100010000010100180000000000000011223344556605000800AABBCCDD11223344]], expect = {[[MeterFrame [8B]: Not Recognized]], [[Not a Meter Frame]]}, notexpect = {}, info = {[[Meter Frame FAIL]]} },
  { name = [[H15 强制入口 68H 但非 645 且 698 不自洽标红]], hex = [[110101000100000101001800000000000000112233445566050008006801020304050607]], expect = {[[MeterFrame [8B]: Not Recognized]]}, notexpect = {}, info = {[[Meter Frame FAIL]]} },
  { name = [[H16 首帧合法其后垃圾标红]], hex = [[1101010001000001010022000000000000001122334455660500120068123456789012681104333334336816AABB]], expect = {[[Detected as DL/T 645]], [[EXPERT:]]}, notexpect = {}, info = {[[Meter Frame FAIL]]} },
  { name = [[H17 第二帧损坏标红]], hex = [[110101000100000101003000000000000000112233445566050020006812345678901268110433333433681668123456789012681104333334336916]], expect = {[[Detected as DL/T 645]], [[EXPERT:CS Calculated 0x68, Frame Has 0x69]]}, notexpect = {}, info = {[[Meter Frame FAIL]]} },
  { name = [[H18 两帧均合法不标红]], hex = [[110101000100000101003000000000000000112233445566050020006812345678901268110433333433681668123456789012681104333334336816]], expect = {[[Detected as DL/T 645]]}, notexpect = {[[EXPERT:]]}, info = {} },
  { name = [[H19 透传长扩展域按声明长度精确定位]], hex = [[110101000110000101002700000000000000112233445566050010006812345678901268110433333433681606112233024455]], expect = {[[06 11 22 33 02 44 55]]}, notexpect = {[[EXPERT:]], [[Extra Bytes]]}, info = {} },
  { name = [[H20 非透传扩展域候选不唯一不切分不标红]], hex = [[110101000210050101000900112206112233024455]], expect = {[[Position ambiguous (2 candidates)]]}, notexpect = {[[MeterFrame]]}, info = {} },
  { name = [[H21 非透传扩展域未定位标红]], hex = [[11010100021005010100040011223344]], expect = {[[no matching length byte at tail]]}, notexpect = {}, info = {[[ExtDomain FAIL]]} },
  { name = [[H22 报文头固定值不符只告警不标红]], hex = [[1102010151000002010020000000000000001122334455660500100068123456789012681104333334336816]], expect = {[[WARN:Mismatch: application packet ID is fixed at 0x0101]], [[WARN:Mismatch: application version is fixed at 1]], [[WARN:Mismatch: reserved bits should be 0]]}, notexpect = {[[EXPERT:]]}, info = {} },
  { name = [[H23 表9 未定义组合只告警]], hex = [[1301010001000001010020000000000000001122334455660500100068123456789012681104333334336916]], expect = {[[WARN:Mismatch: port / frame type / business ID combination not defined in SPLC Part 5 Table 9]]}, notexpect = {[[EXPERT:]], [[MeterFrame]]}, info = {} },
  { name = [[H24 报文条数大于实际标红]], hex = [[110101000100020101002500000000000000112233445566000A0500130002100068123456789012681104333334336816]], expect = {[[Illegal: message count 2 > actual 1]]}, notexpect = {}, info = {[[MsgCount FAIL]]} },
  { name = [[H25 列表内条目之外剩余字节标红]], hex = [[110101000100020101002700000000000000112233445566000A0500150001100068123456789012681104333334336816AABB]], expect = {[[2 B remain after the declared messages]]}, notexpect = {}, info = {[[ListRemainder FAIL]]} },
  { name = [[H26 条目长度高 4 位非 0 只告警]], hex = [[110101000100020101002500000000000000112233445566000A0500130001101068123456789012681104333334336816]], expect = {[[WARN:Mismatch: upper 4 reserved bits should be 0 (0x1)]]}, notexpect = {[[EXPERT:]]}, info = {} },
  { name = [[H27 应用层报文不足 12 B 标红]], hex = [[1101010001000001]], expect = {[[header needs 12 B]], [[Application Payload (APP Data) [8B]]}, notexpect = {}, info = {[[APP Header Short]]} },
  { name = [[H28 转发长度截断电表帧 字段值不读边界外字节]], hex = [[11010100010000010100200000000000000011223344556605000C0068123456789012681104333334336816]], expect = {[[Data Field (+33H) [2B]: 33 33]], [[Extra Bytes]]}, notexpect = {[[Data Field (+33H) [2B]: 33 33 34]], [[Data Field (+33H) [4B]: ]]}, info = {} },
  { name = [[P1 停上电位图]], hex = [[130101000380010101000400010500C0]], expect = {[[Power On/Off Event [4B]], [[TEI=11 (bitmap byte 0)]], [[TEI=12 (bitmap byte 0)]]}, notexpect = {[[EXPERT:]]}, info = {} },
  { name = [[P2 停上电地址]], hex = [[130101000380010101001100030200010203040506000A0B0C0D0E0F01]], expect = {[[06:05:04:03:02:01]], [[0f:0e:0d:0c:0b:0a]], [[Meter[0] [7B]]}, notexpect = {[[EXPERT:]]}, info = {} },
  { name = [[P3 停上电电表个数大于实际标红]], hex = [[130101000380010101000A0003030001020304050600]], expect = {[[Illegal: meter count 3 > actual 1]]}, notexpect = {}, info = {[[MeterCount FAIL]]} },
  { name = [[P4 停上电体限定在帧长内]], hex = [[130101000380010101000A00030100010203040506000A0B0C0D0E0F01]], expect = {[[06:05:04:03:02:01]]}, notexpect = {[[0f:0e:0d:0c:0b:0a]], [[EXPERT:]]}, info = {} },
  { name = [[I1 表22配置字各位域及保留位告警]], hex = [[110101000100020101001200000000000000112233445566F50A05000000]], expect = {[[Config Word [8b]], [[0xF5]], [[No-Reply Retry Flag [D4] [1b]: 1 - Retry]], [[Denial Retry Flag [D5] [1b]: 1 - Retry]], [[Maximum Retry Count [D6-D7] [2b]: 3]], [[RSV0 [D0-D3] [4b]: 0x0005]], [[WARN:Mismatch: reserved bits should be 0]]}, notexpect = {[[EXPERT:]]}, info = {} },
  { name = [[I2 表24应答状态及保留位]], hex = [[1101010001800201010011001122334455660000000000000000000000]], expect = {[[Response State [8b]], [[0x00]], [[Response State Code [D7-D4] [4b]: 0 - Normal Response]], [[RSV0 [D0-D3] [4b]: 0x0000]]}, notexpect = {[[EXPERT:]], [[WARN:]]}, info = {} },
  { name = [[I3 控制域 D11~D8 保留非 0 只告警(双模第2部分 表274)]], hex = [[110101000103020101001200000000000000112233445566F00A05000000]], expect = {[[Ctrl Reserved [8b]], [[WARN:Mismatch: reserved bits should be 0]], [[0xF0]], [[No-Reply Retry Flag [D4] [1b]: 1 - Retry]]}, notexpect = {[[EXPERT:]], [[Task Priority]], [[Ctrl Reserved [4b]]}, info = {} },
  { name = [[I4 表24应答状态低位保留非 0 告警]], hex = [[1101010001800201010011001122334455660000000000001100000000]], expect = {[[Response State Code [D7-D4] [4b]: 1]], [[RSV0 [D0-D3] [4b]: 0x0001]], [[WARN:Mismatch: reserved bits should be 0]]}, notexpect = {[[EXPERT:]]}, info = {} },
  { name = [[I5 表24非零状态码且 RSV0 为 0 仍告警]], hex = [[1101010001800201010011001122334455660000000000001000000000]], expect = {[[Response State Code [D7-D4] [4b]: 1]], [[Nonzero response status; the spec only identifies 0 as a normal response]], [[RSV0 [D0-D3] [4b]: 0x0000]]}, notexpect = {[[WARN:Mismatch: reserved bits should be 0]]}, info = {} },
  { name = [[I6 未知版本按双模第2部分表274的 BPLC 控制域布局]], hex = [[110101000103020101001200000000000000112233445566F00A05000000]], stdver = 3, expect = {[[Ctrl Reserved [8b]]}, notexpect = {[[Task Priority [4b]], [[Ctrl Reserved [4b]]}, info = {} },
  { name = [[I7 截断配置字头不展开位域]], hex = [[110101000100020101001200000000000000112233445566F50A05000000]], trunc_bytes = 29, expect = {[[header needs 18 B]]}, notexpect = {[[Config Word [8b]], [[No-Reply Retry Flag]]}, info = {} },
  { name = [[I8 截断应答状态头不展开位域]], hex = [[1101010001800201010011001122334455660000000000000000000000]], trunc_bytes = 28, expect = {[[header needs 17 B]]}, notexpect = {[[Response State [8b]], [[Response State Code]]}, info = {} },
}

local pass, fail = 0, 0
local function check(cond, label)
    if cond then
        pass = pass + 1
    else
        fail = fail + 1
        print("FAIL  " .. label)
    end
end
for _, c in ipairs(CASES) do
    local ok, root, pinfo = pcall(run_app, c.hex, c.stdver, c.trunc_bytes)
    if not ok then
        fail = fail + 1
        print("EXC   " .. c.name .. ": " .. tostring(root))
    else
        local blob = tree_blob(root)
        local info = tostring(pinfo.cols.info)
        for _, s in ipairs(c.expect) do
            check(blob:find(s, 1, true) ~= nil, c.name .. " 应含[" .. s .. "]")
        end
        for _, s in ipairs(c.notexpect) do
            check(blob:find(s, 1, true) == nil, c.name .. " 不应含[" .. s .. "]")
        end
        for _, s in ipairs(c.info) do
            check(info:find(s, 1, true) ~= nil, c.name .. " info 应含[" .. s .. "] info=" .. info)
        end
        check(root ~= nil, c.name .. " 解析完成")
    end
end

-- ── X 组:应用层跨两个物理块(136B ×2,块体 128B),字节型字段的值与高亮不得夹带块间 PB 头/块尾 ──
-- 块间字节(块1 保留+CRC24、块2 PB 头)填 0xEE 以外的可辨值;逻辑载荷不含 0xEE,
-- 断言:各字节型字段(含分段)所覆盖的原帧字节拼起来 == 逻辑字节,且不含任何块间位置。
local function build_app_2pb(appbytes)
    local pbsize, body = 136, 128
    local n = #appbytes
    local msdu_len = 18 + n
    assert(32 + msdu_len + 4 <= 2 * body, "frame too big for 2 PB")
    local f = {}
    for i = 0, 16 + 2 * pbsize - 1 do f[i] = 0 end
    f[0] = 0x01
    f[4] = 0x04
    f[6] = 0x20
    f[7] = 0x22                       -- PB 个数=2(低4b) + TMI=2(高4b -> 136B 块)
    f[8] = 0x64
    f[12] = 0x11
    if stdver ~= nil then f[12] = stdver * 16 + (f[12] % 16) end                      -- 标准版本号=1(BPLC)+ TMI_EXT=1
    le_put(f, 13, crc24(f, 0, 13), 3)
    local lg = {}                                   -- 逻辑块体(两块拼接)
    for i = 0, 2 * body - 1 do lg[i] = 0 end
    lg[0] = 0x02
    le_put(lg, 2, msdu_len, 2)
    lg[4] = 0x01
    local ms = 32
    lg[ms + 0], lg[ms + 5] = 0x02, 0x01
    lg[ms + 6], lg[ms + 11] = 0x02, 0x02
    lg[ms + 16] = 0x01
    for i = 1, n do lg[ms + 18 + i - 1] = appbytes[i] end
    le_put(lg, 32 + msdu_len, crc32(lg, 32, msdu_len), 4)
    for k = 0, 1 do
        local pb = 16 + k * pbsize
        f[pb], f[pb + 1], f[pb + 2], f[pb + 3] = 0xC0 + k, 0xC1, 0xC2, 0xC3    -- PB 头(可辨值)
        for i = 0, body - 1 do f[pb + 4 + i] = lg[k * body + i] end
        f[pb + 4 + body] = 0xC4
        le_put(f, pb + pbsize - 3, crc24(f, pb, pbsize - 3), 3)
    end
    return f, lg
end
local function inter_pos(off)                       -- 原帧偏移是否落在块间(块尾保留+CRC / 下一块 PB 头)
    local r = (off - 16) % 136
    return r < 4 or r >= 132
end
local function covered(items)
    local s, bad = {}, false
    for _, it in ipairs(items) do
        local r = it.range
        for i = 0, r.length - 1 do
            if inter_pos(r.off0 + i) then bad = true end
            s[#s + 1] = string.format("%02X", string.byte(r.data, r.off0 + i + 1))
        end
    end
    return table.concat(s), bad
end
local function run_2pb(apphex)
    set_encap(47)
    local fb = build_app_2pb(hex_bytes(apphex))
    local root = make_tree("root")
    fnw.dissector(to_tvb(fb), { cols = { protocol = "", info = "", src = "", dst = "" } }, root)
    return root
end
local function items_named(root, name)
    local out = {}
    for _, it in ipairs(find_items(root, name)) do if it.range then out[#out + 1] = it end end
    return out
end
-- X1 数据透传至模块(业务代码 0x01,非强制入口)报文内容 70B 跨块,内容非电表帧(A5 序列)⇒ 报文内容原样展示
local x1_msg = string.rep("A5", 70)
local x1_du = "000000000000112233445566" .. "0001" .. string.format("%02X%02X", #x1_msg / 2, 0) .. x1_msg
local x1 = "13010100010001010100" .. string.format("%02X%02X", #x1_du / 2, 0) .. x1_du
do
    local root = run_2pb(x1)
    local md = items_named(root, "Message Content")
    local hex, bad = covered(md)
    check(#md >= 2, "X1 报文内容跨块按块分段(" .. #md .. " 段)")
    check(hex == x1_msg, "X1 报文内容各段字节拼接 == 逻辑字节")
    check(not bad, "X1 报文内容不覆盖块间 PB 头/块尾")
    local ap = items_named(root, "Application Payload (APP Data)")
    local ahex, abad = covered(ap)
    check(#ap >= 2 and not abad, "X1 应用层载荷分段按块边界对齐(不覆盖块间字节)")
    check(ahex == x1:sub(25), "X1 应用层载荷各段字节拼接 == 逻辑字节")
end
-- X2 透传至设备,转发长度只含 645 帧,其后 60B 多余字节跨块
local x2_tail = string.rep("5A", 60)
local x2_645 = "68123456789012681104333334336816"
local x2_len = 16 + #x2_645 / 2 + 60
local x2 = "11010100010000010100" .. string.format("%02X%02X", x2_len % 256, math.floor(x2_len / 256))
    .. "000000000000112233445566" .. "0500" .. string.format("%02X%02X", #x2_645 / 2, 0) .. x2_645 .. x2_tail
do
    local root = run_2pb(x2)
    local tb = items_named(root, "Extra Bytes")
    local hex, bad = covered(tb)
    check(#tb >= 1 and hex == x2_tail, "X2 多余字节各段字节拼接 == 逻辑字节")
    check(not bad, "X2 多余字节不覆盖块间 PB 头/块尾")
end
-- X3 透传至设备(强制入口)70B 非电表帧跨块 ⇒ MeterFrame「无法识别」;电表帧节点(含分组)高亮不得覆盖块间字节
local x3_msg = string.rep("A5", 70)
local x3_du = "000000000000112233445566" .. "0500" .. string.format("%02X%02X", #x3_msg / 2, 0) .. x3_msg
local x3 = "11010100010000010100" .. string.format("%02X%02X", #x3_du / 2, 0) .. x3_du
do
    local root = run_2pb(x3)
    local mf, bad, segs = 0, false, 0
    local function walk(nd)
        local ab = nd.field and nd.field.abbrev or ""
        if ab:find("%.app%.mf") and nd.range then
            mf = mf + 1
            local r = nd.range
            for i = 0, r.length - 1 do if inter_pos(r.off0 + i) then bad = true end end
            for _, l in ipairs(nd.labels) do if l:find("Continued Across PB", 1, true) then segs = segs + 1 end end
        end
        for _, ch in ipairs(nd.children) do walk(ch) end
    end
    walk(root)
    check(mf > 0, "X3 有电表帧节点")
    check(not bad, "X3 电表帧节点高亮不覆盖块间 PB 头/块尾")
    check(segs > 0, "X3 跨块节点拆出续段")
end
-- SNID 列仅 4bit(双模通信技术规范第2部分,无短网络标识高位):低位 3,
-- ACK 载波字节4/ACK 无线字节1高半字节/信标字节12/COORD 字节12/SOF 载波字节5
-- 保留位置 1 亦不得合并,列恒为 SNID=0x3
do
    local function run_fch(dt_byte, b1, b4, b5, b12lo, encap)
        local f = {}
        f[0] = dt_byte
        f[1] = b1
        f[2] = 7
        f[4] = b4
        f[5] = b5
        f[12] = 0x10 + b12lo   -- 标准版本号 1
        le_put(f, 13, crc24(f, 0, 13), 3)
        set_encap(encap)
        local pinfo = { cols = { protocol = "", info = "", src = "", dst = "" } }
        local root = make_tree("root")
        fnw.dissector(to_tvb(f), pinfo, root)
        return tostring(pinfo.cols.info)
    end
    check(run_fch(0x32, 0x00, 0x01, 0, 0, 47):find("SNID=0x3", 1, true) ~= nil,
          "ACK 载波 SNID 不合并字节4 保留位")
    check(run_fch(0x32, 0xF0, 0x01, 0, 0, 48):find("SNID=0x3", 1, true) ~= nil,
          "ACK 无线 SNID 不合并保留位(表132)")
    check(run_fch(0x30, 0x00, 0x00, 0, 0x02, 47):find("SNID=0x3", 1, true) ~= nil,
          "信标载波 SNID 不合并字节12 保留位")
    check(run_fch(0x33, 0x00, 0x00, 0, 0x01, 47):find("SNID=0x3", 1, true) ~= nil,
          "COORD SNID 不合并字节12 保留位")
    check(run_fch(0x31, 0x00, 0x00, 0x01, 0, 47):find("SNID=0x3", 1, true) ~= nil,
          "SOF 载波 SNID 不合并字节5 保留位")
    set_encap(47)
end
-- 时隙分配条目异常分支(插件冒烟钩子直调):截短警告、声明 CSMA/绑定超过 8 条警告
do
    local sa = HPLC_SMOKE_HOOKS and HPLC_SMOKE_HOOKS.slot_alloc
    local function slot_item(len, csma, bind)
        local b = {}
        for i = 0, len - 1 do b[i] = 0 end
        b[2] = csma; b[7] = bind
        b[16] = 0x10; b[17] = 0x27                -- 信标周期 10000 × 100 µs
        for i = 24, len - 4, 4 do b[i] = 100; b[i + 3] = 1 end
        local root = make_tree("slot")
        sa(to_tvb(b), root, 0, len, false)
        return tree_blob(root)
    end
    local t1 = sa and slot_item(24 + 4, 2, 0) or ""
    check(t1:find("WARN:时隙分配条目截短", 1, true) ~= nil or t1:find("WARN:Slot allocation entry truncated", 1, true) ~= nil,
          "时隙分配:声明 CSMA 2 条只带 1 条 → 截短警告")
    local t2 = sa and slot_item(24 + 40, 9, 1) or ""
    check((t2:find("WARN:声明的 CSMA/绑定 CSMA 条数超过 8", 1, true) ~= nil or
           t2:find("WARN:Declared CSMA/bound CSMA count exceeds 8", 1, true) ~= nil) and
          t2:find("WARN:时隙分配条目截短", 1, true) == nil,
          "时隙分配:声明 CSMA 9 条 → 超过 8 条警告、不读绑定、不报截短")
end
print(string.format("APP SMOKE RESULT: %d passed, %d failed", pass, fail))
smoke_ok = (fail == 0)
