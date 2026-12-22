-- NW 版本回退冒烟公共帧构造(version_fallback_nw2026.lua / version_fallback_nw2021.lua 共用)。
-- 依赖 stub(new_tvb);返回 { beacon = fn(stdver, entries), sof_v1 = fn(is_rf, mmtype, body, stdver, b12lo),
-- hex_bytes = fn }。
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
-- 载波信标:TMI=2(FCH byte10 bit4-7)→ 136B;固定头 6B(SPLC-4 表51),条目数在载荷 byte6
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
-- SOF 单块 136B:载波 BPLC 表20(PBNum=1/TMI=2),无线 SPLC-4 表45 / BPLC-2 表131(载荷 PB 大小 3);
-- PB 头 4B + 长头 MAC 帧(32B)+ MSDU 头 18B(VLAN 0x8100 + 0x88E1)+ MMe(版本 1)+ ICV。
-- stdver 缺省 1(BPLC);b12lo = FCH byte12 低半字节(无线 SPLC-4 表45 bit0=SNID 高位 / BPLC-2 表131 保留)
local function sof_v1(is_rf, mmtype, body, stdver, b12lo)
    local f = {}
    f[0] = 0x01; f[1] = 0x01; f[3] = 0x05
    if is_rf then f[6] = 0x30 else f[7] = 0x21 end
    f[12] = (stdver or 1) * 16 + (b12lo or 0)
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


return { beacon = beacon, sof_v1 = sof_v1, hex_bytes = hex_bytes }
