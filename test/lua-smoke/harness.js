// wasmoon(真实 Lua 5.4) 运行 harness:由 node -e "require('./harness.js')()" 调用
//   node -e "require('./harness.js')()"                     → app_smoke.lua(应用层 645/698 校验用例)
//   node -e "require('./harness.js')('xxx.lua')"            → 指定脚本
// CI 用原生 Lua 5.4 入口 run.lua(无需 node/wasmoon),本 harness 供无 Lua 环境时使用
// (直接 node harness.js 会触发 wasmoon 在 Node24 下的 environ_get 断言, -e 入口可稳定绕过)
const fs = require("fs");
const path = require("path");
const { LuaFactory } = require("wasmoon");

module.exports = async function (extraLua) {
  const factory = new LuaFactory();
  const engine = await factory.createEngine();
  // packet-nw_2026.lua 查找顺序: 本目录 → 交付包 wireshark_support_plugins/
  const candidates = [
    path.join(__dirname, "packet-nw_2026.lua"),
    path.join(__dirname, "..", "..", "wireshark_support_plugins", "packet-nw_2026.lua"),
  ];
  const luaPath = candidates.find((p) => fs.existsSync(p));
  if (!luaPath) {
    console.error("packet-nw_2026.lua not found (本目录或 ../../wireshark_support_plugins/)");
    return false;
  }
  let ok = false;
  let failedFile = null;
  const files = [
    path.join(__dirname, "stub.lua"),
    luaPath,
    path.join(__dirname, extraLua || "app_smoke.lua"),
  ];
  await engine.doString("HPLC_SMOKE_HOOKS = {}");  // 插件登记内部函数供用例直调(同 run.lua)
  // 公共帧模块 hplc_meter_frame.lua:doString 无文件路径,插件按目录 dofile 找不到,
  // 预先放进 _G.HPLC_METER_FRAME(插件优先取该缓存)
  const mfPath = path.join(path.dirname(luaPath), "hplc_meter_frame.lua");
  if (fs.existsSync(mfPath)) {
    await engine.doString("HPLC_METER_FRAME = (function()\n" + fs.readFileSync(mfPath, "utf8") + "\nend)()");
  }
  const appPath = path.join(path.dirname(luaPath), "hplc_nw_app.lua");
  if (fs.existsSync(appPath)) {
    await engine.doString("HPLC_NW_APP = (function()\n" + fs.readFileSync(appPath, "utf8") + "\nend)()");
  }
  for (const f of files) {
    const src = fs.readFileSync(f, "utf8");
    try {
      await engine.doString(src);
    } catch (e) {
      failedFile = f;
      console.error("RUNTIME ERROR in " + f + ": " + (e && e.message ? e.message : e));
      break;
    }
  }
  if (!failedFile) {
    try { ok = await engine.global.get("smoke_ok"); } catch (_) { ok = false; }
  }
  try { engine.global.close(); } catch (_) { /* ignore */ }
  console.log(ok ? "SMOKE: ALL PASS" : "SMOKE: FAILED");
  return ok;
};
