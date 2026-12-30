-- 原生 Lua 5.4 冒烟入口(CI 用;与 harness.js 等价,无需 node/wasmoon)
--   lua5.4 test/lua-smoke/run.lua nw_2026 app_smoke.lua
--   lua5.4 test/lua-smoke/run.lua nw_2021 app_smoke_nw2021.lua
-- 顺序:桩 → 公共模块(预放 HPLC_METER_FRAME / HPLC_NW_APP)→ 插件 → 字段登记检查 → 用例;
-- 用例脚本置 smoke_ok。
local here = arg[0]:match("^(.*)[/\\]") or "."
local proto, case = arg[1], arg[2]
assert(proto and case, "用法: run.lua <nw_2026|nw_2021> <case.lua>")
local plugins = here .. "/../../wireshark_support_plugins/"
local stub = (proto == "nw_2021") and "stub_nw2021.lua" or "stub.lua"
dofile(here .. "/" .. stub)
HPLC_SMOKE_HOOKS = {}   -- 插件登记内部函数供用例直调(真实 Wireshark 无此表)
HPLC_METER_FRAME = dofile(plugins .. "hplc_meter_frame.lua")
HPLC_NW_APP = dofile(plugins .. "hplc_nw_app.lua")
dofile(plugins .. "packet-" .. proto .. ".lua")
-- 每个 ProtoField 都须登记进某个 Proto 的 fields(未登记的字段在真实 Wireshark 里入树会抛错)
local registered = {}
for _, p in ipairs(created_protos) do
    for _, fld in pairs(p.fields or {}) do registered[fld] = true end
end
local unreg = {}
for _, fld in ipairs(created_fields) do
    if not registered[fld] then unreg[#unreg + 1] = fld.abbrev end
end
if #unreg > 0 then
    print("UNREGISTERED FIELDS: " .. table.concat(unreg, ", "))
    print("SMOKE: FAILED")
    os.exit(1)
end
print(string.format("FIELDS: all %d registered", #created_fields))
dofile(here .. "/" .. case)
if not smoke_ok then
    print("SMOKE: FAILED")
    os.exit(1)
end
print("SMOKE: ALL PASS")
