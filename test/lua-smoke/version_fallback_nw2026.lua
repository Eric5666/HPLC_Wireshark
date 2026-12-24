-- NW_2026 版本回退冒烟(用户需求 2026-12-21,与 C++ unit_test/protocol-nw/nw2026-version-fallback-probe 同口径):
-- FCH 标准版本号=1(BPLC)的帧中,BPLC 保留、SPLC 定义的信标条目(0x0F/0x10)与 MMe(0x0080-0x0085)
-- 照常按 SPLC 解析;SPLC 向下兼容 BPLC,不挂任何回退警告(用户 2026-12-22)。
--   lua5.4 test/lua-smoke/run.lua nw_2026 version_fallback_nw2026.lua
-- 依赖 stub.lua(NW_2026_LANG=en,断言用英文文案)。
local here = arg[0]:match("^(.*)[/\\]") or "."
local FR = dofile(here .. "/version_fallback_frames.lua")
local beacon, sof_v1, hex_bytes = FR.beacon, FR.sof_v1, FR.hex_bytes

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
local W_ANY = "Defined in SPLC"

local items = {
    { 0x0F, hex_bytes("01 04030201") },   -- 信标机制切换(SPLC-4 表71)
    { 0x10, hex_bytes("236145") },        -- 代理角色(SPLC-4 表72):TEI 0x123 / 0x456
    { 0x20, hex_bytes("aabb") },          -- 两版均保留
    { 0x07, hex_bytes("01 e8030000") },   -- 频段变更(BPLC 已定义)
}
do
    local blob = run(beacon(1, items), 47)
    check(count(blob, W_ANY) == 0, "V1 BPLC 信标: 0x0F/0x10 按 SPLC 解析,无回退警告")
    check(blob:find("BPCS check failed", 1, true) == nil, "V1 BPLC 信标: BPCS 通过(条目已逐个解析)")
    check(blob:find("Target Mechanism ID", 1, true) ~= nil, "V1 BPLC 信标: 0x0F 按 SPLC-4 表71 解析出切换目标机制")
end
do
    local blob = run(beacon(2, items), 47)
    check(blob:find("BPCS check failed", 1, true) == nil and count(blob, W_ANY) == 0,
          "V2 SPLC 信标同条目: 正常解析且无回退警告")
end
local tei_req = hex_bytes("09 112233445566 01 aabbccddeeff")   -- 0x0083 站点TEI列表请求(SPLC-4 表160)
do
    local blob = run(sof_v1(false, 0x0083, tei_req), 47)
    check(count(blob, W_ANY) == 0 and blob:find("Request Sequence", 1, true) ~= nil,
          "M1 载波 BPLC SOF 0x0083: 按 SPLC 解析,无回退警告")
end
do
    local blob = run(sof_v1(true, 0x0083, tei_req), 48)
    check(count(blob, W_ANY) == 0 and blob:find("Request Sequence", 1, true) ~= nil,
          "M2 无线 BPLC SOF 0x0083: 留 nw_2026 按 SPLC 解析,无回退警告")
end
do
    local blob = run(sof_v1(false, 0x0030, hex_bytes(string.rep("00", 62))), 47)
    check(count(blob, W_ANY) == 0, "M3 BPLC 已定义 0x0030: 无回退警告")
end
do
    local blob = run(sof_v1(false, 0x0099, hex_bytes("00000000")), 47)
    check(count(blob, W_ANY) == 0, "M4 两版均保留 0x0099: 无回退警告")
end
-- 复核意见 2:无线 SOF byte12 低半字节按版本区分(SPLC-4 表45 bit0=SNID 高位 / BPLC-2 表131 整段保留)
do
    local blob = run(sof_v1(true, 0x0083, tei_req, 1, 0x1), 48)
    check(blob:find("RSV2 [4b] (byte12 bit0-3)", 1, true) ~= nil and blob:find("SNID High (RF", 1, true) == nil,
          "R1 无线 BPLC SOF: byte12 bit0-3 渲染为 BPLC-2 表131 保留,不出 SNID 高位")
end
do
    local blob = run(sof_v1(true, 0x0083, tei_req, 2, 0x1), 48)
    check(blob:find("SNID High (RF", 1, true) ~= nil and blob:find("RSV2 [4b] (byte12 bit0-3)", 1, true) == nil,
          "R2 无线 SPLC SOF: byte12 bit0 渲染为 SPLC-4 表45 SNID 高位")
end

-- 站点能力 RF 跳数 + 精简条目坐标:cap 内容 byte11=0xA5(高 4b 跳数 10),
-- lite 内容 byte10=0x17(跳数 7/频段 1),CSMA 开始 byte11-14,长度 byte15-16=500。
-- 节点 range 字节值钉住坐标(与 MAC 字节 0x11..0x66 均不同,错位 2B 必红)。
do
    set_encap(47)
    local pinfo = { cols = { protocol = "", info = "", src = "", dst = "" } }
    local root = make_tree("root")
    fnw.dissector(beacon(2, {
        { 0x01, hex_bytes("01024001 112233445566 34a5 64000000 00000000") },
        { 0x0E, hex_bytes("02300421 112233445566 17 04030201 f401") },
    }), pinfo, root)
    local hops = find_items(root, "RF Link Hop")
    check(#hops == 2 and hops[1].range:uint() == 0xA5 and hops[2].range:uint() == 0x17,
          "B1 站点能力/精简条目 RF Link Hop 节点坐标 byte11/byte10")
    local ntb = find_items(root, "CSMA Slot Start (NTB)")
    check(#ntb == 1 and ntb[1].range:le_uint() == 0x01020304,
          "B2 精简条目 CSMA 开始 NTB 坐标 byte11-14")
    local slen = find_items(root, "CSMA Slot Length")
    check(#slen == 1 and slen[1].range:le_uint() == 500,
          "B3 精简条目 CSMA 长度坐标 byte15-16")
end
print(string.format("VERSION FALLBACK SMOKE RESULT: %d passed, %d failed", pass, fail))
smoke_ok = (fail == 0)
