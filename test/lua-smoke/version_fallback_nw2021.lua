-- NW_2021 入口分派冒烟(复核意见 5,与 C++ NW_2026_Parser 同构):SOF 非聚合帧承载 SPLC-4 表77
-- 扩展 MMe(0x0080-0x0085)仅当 FCH 标准版本号 == 1(BPLC)才委托 nw_2026;版本 0 / 3-15 为保留值,
-- 不按「BPLC 保留、SPLC 定义」重解释,留 nw_2021 本地解析。
--   lua5.4 test/lua-smoke/run.lua nw_2021 version_fallback_nw2021.lua
-- stub_nw2021 的 Dissector.get 恒返回 nil:命中委托即出「packet-nw_2026.lua 未加载」expert,据此判分派。
local here = arg[0]:match("^(.*)[/\\]") or "."
local FR = dofile(here .. "/version_fallback_frames.lua")
local sof_v1, hex_bytes = FR.sof_v1, FR.hex_bytes

local fnw = created_protos[1]
local function run(tvb, encap)
    set_encap(encap)
    local pinfo = { cols = { protocol = "", info = "", src = "", dst = "" } }
    local root = make_tree("root")
    fnw.dissector(tvb, pinfo, root)
    return tree_blob(root)
end
local pass, fail = 0, 0
local function check(ok, name)
    if ok then pass = pass + 1 else fail = fail + 1 end
    print(string.format("  %s %s", ok and "PASS" or "FAIL", name))
end
local ROUTED = "packet-nw_2026.lua not loaded"
local tei_req = hex_bytes("09 112233445566 01 aabbccddeeff")   -- 0x0083 站点TEI列表请求(SPLC-4 表160)
for _, c in ipairs({
    { 1, false, 47, true,  "V1 载波 SOF 0x0083 → 委托 nw_2026" },
    { 1, true,  48, true,  "V1 无线 SOF 0x0083 → 委托 nw_2026" },
    { 0, false, 47, false, "V0 载波 SOF 0x0083(版本保留)→ 不委托" },
    { 0, true,  48, false, "V0 无线 SOF 0x0083(版本保留)→ 不委托" },
    { 3, false, 47, false, "V3 载波 SOF 0x0083(版本保留)→ 不委托" },
}) do
    local blob = run(sof_v1(c[2], 0x0083, tei_req, c[1]), c[3])
    check((blob:find(ROUTED, 1, true) ~= nil) == c[4], c[5])
end
do
    local blob = run(sof_v1(false, 0x0030, hex_bytes(string.rep("00", 62)), 1), 47)
    check(blob:find(ROUTED, 1, true) == nil, "V1 载波 SOF 0x0030(BPLC 已定义)→ 不委托")
end
print(string.format("VERSION FALLBACK NW2021 ROUTING RESULT: %d passed, %d failed", pass, fail))
smoke_ok = (fail == 0)
