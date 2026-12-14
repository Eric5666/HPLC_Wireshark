-- 应用层校验冒烟(645/698 内嵌帧 + 表2 帧长): 由 .temp/gen_app_smoke_2021.py 生成(用例载荷与 2026 同源),勿手改(G 组用例为手工追加).
-- 依赖 stub_nw2021.lua(NW_2021_LANG=en)+ packet-nw_2021.lua; 断言用英文标签.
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
local function build_app(appbytes)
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
    f[12] = 0x01                      -- 标准版本号=0(BPLC 旧布局, 不触发 nw_2026 委托) + TMI_EXT=1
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
local function run_app(apphex)
    set_encap(47)
    local tvb = to_tvb(build_app(hex_bytes(apphex)))
    local pinfo = { cols = { protocol = "", info = "", src = "", dst = "" } }
    local root = make_tree("root")
    fnw.dissector(tvb, pinfo, root)
    return root, pinfo
end

local CASES = {
  { name = [[A1 645 全帧 CS OK]], hex = [[1101010001000001010020000000000000001122334455660500100068123456789012681104333334336816]], expect = {[[DL/T 645-2007 Frame]], [[0x68 OK]], [[Master Command Frame]]}, notexpect = {[[645 checksum mismatch]]}, info = {[[BID=0x00]]} },
  { name = [[A2 645 CS FAIL]], hex = [[1101010001000001010020000000000000001122334455660500100068123456789012681104333334336916]], expect = {[[645 checksum mismatch]], [[FAIL(computed]]}, notexpect = {}, info = {[[645 CS FAIL]]} },
  { name = [[A3 645 帧截断]], hex = [[110101000100000101001E0000000000000011223344556605000E006812345678901268112833333433]], expect = {[[645 DATA length illegal]], [[truncated]]}, notexpect = {[[645 CS]]}, info = {[[645 Len]]} },
  { name = [[A4 645 FE 前导×2]], hex = [[11010100010000010100220000000000000011223344556605001200FEFE68123456789012681104333334336816]], expect = {[[Preamble FE x2]], [[DL/T 645-2007 Frame]]}, notexpect = {}, info = {} },
  { name = [[A5 645 上行(表13)]], hex = [[110101000180000101002000123456789012000000000000000010006812345678901268910433333434E916]], expect = {[[DL/T 645-2007 Frame]], [[Slave]]}, notexpect = {}, info = {[[↑]]} },
  { name = [[B1 698 HCS/FCS OK]], hex = [[110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005B4F0501000010020000D51D16]], expect = {[[0x4F5B OK]], [[0x1DD5 OK]], [[0x45 - Wildcard Address]]}, notexpect = {[[698 HCS mismatch]], [[698 FCS mismatch]]}, info = {} },
  { name = [[B2 698 HCS FAIL]], hex = [[110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005C4F0501000010020000D51D16]], expect = {[[698 HCS mismatch]]}, notexpect = {}, info = {[[698 HCS FAIL]]} },
  { name = [[B3 698 FCS FAIL]], hex = [[110101000100000101002900000000000000112233445566050019006817004345AAAAAAAAAAAA005B4F0501000010020000D61D16]], expect = {[[698 FCS mismatch]]}, notexpect = {}, info = {[[698 FCS FAIL]]} },
  { name = [[B4 698 帧截断]], hex = [[110101000100000101002500000000000000112233445566050015006817004345AAAAAAAAAAAA005B4F05010000100200]], expect = {[[698 frame length illegal]], [[truncated]]}, notexpect = {[[698 FCS]]}, info = {[[698 L]]} },
  { name = [[B5 698 bit15 置位]], hex = [[110101000100000101002900000000000000112233445566050019006817804345AAAAAAAAAAAA005B4F0501000010020000D51D16]], expect = {[[reserved bit15 set]]}, notexpect = {}, info = {[[698 L]]} },
  { name = [[C1 帧长非法]], hex = [[1101010001000001010020000000000000001122334455660500100068123456789012681104]], expect = {[[Packet length (Table 2) exceeds actual payload]], [[Packet Length (bytes)]]}, notexpect = {}, info = {[[PacketLen FAIL]]} },
  { name = [[C2 转发长度非法]], hex = [[1101010001000001010020000000000000001122334455660500420068123456789012681104333334336816]], expect = {[[Declared length exceeds actual data]]}, notexpect = {}, info = {[[Len FAIL]]} },
  { name = [[D1 并发抄读 2 条]], hex = [[110101000100020101003700000000000000112233445566000A0500250002100068123456789012681104333334336816100068123456789012681104333334336916]], expect = {[[Message List Object (Table 23)]], [[Message Count]], [[645 checksum mismatch]]}, notexpect = {}, info = {[[BID=0x02]]} },
  { name = [[E1 命令帧嗅探 645]], hex = [[11010100020005010100100068123456789012681104333334336816]], expect = {[[DL/T 645-2007 Frame]]}, notexpect = {}, info = {} },
  { name = [[E2 命令帧嗅探 698]], hex = [[1101010002000501010019006817004345AAAAAAAAAAAA005B4F0501000010020000D51D16]], expect = {[[DL/T 698.45-2017 Frame]]}, notexpect = {}, info = {} },
  { name = [[F1 透传至模块 BizCode]], hex = [[1301010001000101010020000000000000001122334455660000100068123456789012681104333334336816]], expect = {[[DL/T 645 passthrough]], [[DL/T 645-2007 Frame]]}, notexpect = {}, info = {[[BID=0x01]]} },
  { name = [[F2 抄控器-CCO 表90]], hex = [[1101010004000001010014000007100068123456789012681104333334336816]], expect = {[[DL/T 645-2007 Frame]]}, notexpect = {}, info = {} },
  { name = [[F3 串口转发 表91]], hex = [[1101010004000101010025000000802500000300000019006817004345AAAAAAAAAAAA005B4F0501000010020000D51D16]], expect = {[[DL/T 698.45-2017 Frame]], [[9600]]}, notexpect = {}, info = {} },
  { name = [[G1 698 地址第3字节为 68H 不误判为 645]], hex = [[110101000100000101002900000000000000112233445566050019006817004345AAAA68AAAAAA00A4120501000010020000D51D16]], expect = {[[DL/T 698.45-2017 Frame]], [[0x12A4 OK]], [[0x1DD5 OK]]}, notexpect = {[[DL/T 645-2007 Frame]], [[FAIL]]}, info = {} },
  { name = [[G2 698 L bit14 千字节单位不判截断]], hex = [[110101000100000101002600000000000000112233445566050016006801404345AAAAAAAAAAAA00129A0501000010020000]], expect = {[[DL/T 698.45-2017 Frame]], [[KB unit]], [[0x9A12 OK]]}, notexpect = {[[698 frame length illegal]], [[698 FCS]], [[FAIL]]}, info = {} },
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
    local ok, root, pinfo = pcall(run_app, c.hex)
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
print(string.format("APP SMOKE RESULT: %d passed, %d failed", pass, fail))
smoke_ok = (fail == 0)
