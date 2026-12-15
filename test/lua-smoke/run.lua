-- 原生 Lua 5.4 冒烟入口(CI 用;与 harness.js 等价,无需 node/wasmoon)
--   lua5.4 test/lua-smoke/run.lua nw_2026 app_smoke.lua
--   lua5.4 test/lua-smoke/run.lua nw_2021 app_smoke_nw2021.lua
-- 顺序:桩 → 公共帧模块(预放 HPLC_METER_FRAME)→ 插件 → 用例;用例脚本置 smoke_ok。
local here = arg[0]:match("^(.*)[/\\]") or "."
local proto, case = arg[1], arg[2]
assert(proto and case, "用法: run.lua <nw_2026|nw_2021> <case.lua>")
local plugins = here .. "/../../wireshark_support_plugins/"
local stub = (proto == "nw_2021") and "stub_nw2021.lua" or "stub.lua"
dofile(here .. "/" .. stub)
HPLC_METER_FRAME = dofile(plugins .. "hplc_meter_frame.lua")
dofile(plugins .. "packet-" .. proto .. ".lua")
dofile(here .. "/" .. case)
if not smoke_ok then
    print("SMOKE: FAILED")
    os.exit(1)
end
print("SMOKE: ALL PASS")
