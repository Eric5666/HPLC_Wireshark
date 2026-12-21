-- NW_2026 版本回退冒烟(用户需求 2026-12-21,与 C++ unit_test/protocol-nw/nw2026-version-fallback-probe 同口径):
-- FCH 标准版本号=1(BPLC)的帧中,BPLC 保留、SPLC 定义的信标条目(0x0F/0x10)与 MMe(0x0080-0x0085)
-- 照常按 SPLC 解析,并挂 expert PI_WARN「BPLC Version: … Defined in SPLC, Decoded as SPLC」;
-- SPLC(版本=2)帧、两版都保留的值、BPLC 已定义的值不挂。
--   lua5.4 test/lua-smoke/run.lua nw_2026 version_fallback_nw2026.lua
-- 依赖 stub.lua(NW_2026_LANG=en,断言用英文文案)。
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
    hexstr = hexstr:gsub("%s+", "")
    for i = 1, #hexstr, 2 do t[#t + 1] = tonumber(hexstr:sub(i, i + 1), 16) end
    return t
end
local function to_tvb(bytes, n)
    local chars = {}
    for i = 0, n - 1 do chars[i + 1] = string.char(bytes[i] or 0) end
    return new_tvb(table.concat(chars))
end

local PB = 136
-- 载波信标:TMI=2(FCH byte10 bit4-7)→ 136B;固定头 6B(表51),条目数在载荷 byte6
-- 长度字段:0x02 时隙分配 / 0x10 代理角色 2B(len_raw = 头 1 + 长度 2 + 内容),其余 1B
local function beacon(stdver, entries)
    local f = {}
    f[0] = 0x00; f[9] = 0x01; f[10] = 0x20; f[12] = stdver * 16
    le_put(f, 13, crc24(f, 0, 13), 3)
    local p = 16 + 6
    f[p] = #entries
    p = p + 1
    for _, e in ipairs(entries) do
        local lb = (e[1] == 0x02 or e[1] == 0x10) and 2 or 1
        f[p] = e[1]
        le_put(f, p + 1, 1 + lb + #e[2], lb)
        for i, b in ipairs(e[2]) do f[p + lb + i] = b end
        p = p + 1 + lb + #e[2]
    end
    local gb = PB - 3
    le_put(f, 16 + gb - 5, crc32(f, 16, gb - 5), 4)   -- BPCS(覆盖固定头+管理区,即 gb 前 gb-5 字节)
    le_put(f, 16 + PB - 3, crc24(f, 16, PB - 3), 3)
    return to_tvb(f, 16 + PB)
end
-- version=1 SOF 单块 136B:载波 BPLC 表20(PBNum=1/TMI=2),无线表45/表131(载荷 PB 大小 3);
-- PB 头 4B + 长头 MAC 帧(32B)+ MSDU 头 18B(VLAN 0x8100 + 0x88E1)+ MMe(版本 1)+ ICV
local function sof_v1(is_rf, mmtype, body)
    local f = {}
    f[0] = 0x01; f[1] = 0x01; f[3] = 0x05
    if is_rf then f[6] = 0x30 else f[7] = 0x21 end
    f[12] = 0x10
    le_put(f, 13, crc24(f, 0, 13), 3)
    local b = 20
    local mme = { 0x01, mmtype % 256, math.floor(mmtype / 256), 0, 0, 0 }
    for _, x in ipairs(body) do mme[#mme + 1] = x end
    local msdu_len = 18 + #mme
    f[b] = 0x02
    le_put(f, b + 2, msdu_len, 2)
    f[b + 4] = 0x01; f[b + 5] = 0x50
    local ms = b + 32
    f[ms + 13] = 0x81                                 -- VLAN 0x8100(byte12-15 LE)
    f[ms + 16], f[ms + 17] = 0xE1, 0x88               -- MSDU 类型 0x88E1
    for i, x in ipairs(mme) do f[ms + 18 + i - 1] = x end
    le_put(f, b + 32 + msdu_len, crc32(f, b + 32, msdu_len), 4)
    le_put(f, 16 + PB - 3, crc24(f, 16, PB - 3), 3)
    return to_tvb(f, 16 + PB)
end

local fnw = created_protos[1]
local function run(tvb, encap)
    set_encap(encap)
    local pinfo = { cols = { protocol = "", info = "", src = "", dst = "" } }
    local root = make_tree("root")
    fnw.dissector(tvb, pinfo, root)
    return tree_blob(root)
end
local function count(blob, s)
    local n, i = 0, 1
    while true do
        local a, e = blob:find(s, i, true)
        if not a then return n end
        n = n + 1
        i = e + 1
    end
end

local pass, fail = 0, 0
local function check(ok, name)
    if ok then pass = pass + 1 else fail = fail + 1 end
    print(string.format("  %s %s", ok and "PASS" or "FAIL", name))
end
local W_ITEM = "WARN:BPLC Version: Item Defined in SPLC, Decoded as SPLC"
local W_MME = "WARN:BPLC Version: Message Defined in SPLC, Decoded as SPLC"

local items = {
    { 0x0F, hex_bytes("01 04030201") },   -- 信标机制切换(SPLC 表71)
    { 0x10, hex_bytes("236145") },        -- 代理角色(SPLC 表72):TEI 0x123 / 0x456
    { 0x20, hex_bytes("aabb") },          -- 两版均保留
    { 0x07, hex_bytes("01 e8030000") },   -- 频段变更(BPLC 已定义)
}
do
    local blob = run(beacon(1, items), 47)
    check(count(blob, W_ITEM) == 2, "V1 BPLC 信标: 0x0F/0x10 各一条 SPLC 回退警告(共 2)")
    check(blob:find("BPCS check failed", 1, true) == nil, "V1 BPLC 信标: BPCS 通过(条目已逐个解析)")
    check(blob:find("Target Mechanism ID", 1, true) ~= nil, "V1 BPLC 信标: 0x0F 按 SPLC 表71 解析出切换目标机制")
end
do
    local blob = run(beacon(2, items), 47)
    check(blob:find("BPCS check failed", 1, true) == nil and count(blob, W_ITEM) == 0,
          "V2 SPLC 信标同条目: 正常解析且无回退警告")
end
local tei_req = hex_bytes("09 112233445566 01 aabbccddeeff")   -- 0x0083 站点TEI列表请求(SPLC 表160)
do
    local blob = run(sof_v1(false, 0x0083, tei_req), 47)
    check(count(blob, W_MME) == 1, "M1 载波 BPLC SOF 0x0083: 一条 SPLC 回退警告")
end
do
    local blob = run(sof_v1(true, 0x0083, tei_req), 48)
    check(count(blob, W_MME) == 1, "M2 无线 BPLC SOF 0x0083: 一条 SPLC 回退警告")
end
do
    local blob = run(sof_v1(false, 0x0030, hex_bytes(string.rep("00", 62))), 47)
    check(count(blob, W_MME) == 0, "M3 BPLC 已定义 0x0030: 无回退警告")
end
do
    local blob = run(sof_v1(false, 0x0099, hex_bytes("00000000")), 47)
    check(count(blob, W_MME) == 0, "M4 两版均保留 0x0099: 无回退警告")
end
print(string.format("VERSION FALLBACK SMOKE RESULT: %d passed, %d failed", pass, fail))
smoke_ok = (fail == 0)
