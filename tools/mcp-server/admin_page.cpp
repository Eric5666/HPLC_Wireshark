/// @file admin_page.cpp
/// @brief 管理网页:登录者列表/剔除/改密码/黑白名单,中英双语
/// @details 单文件内联 CSS/JS,无外部资源;数据走 /admin/api/* JSON,
///          变更请求带 X-Admin-Request 头(CSRF 防护,配合 SameSite cookie)。
#include "admin_page.h"

namespace {
const char* kPage = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>HPLC MCP Admin</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:#f4f6f8;color:#1c2733}
header{background:#14406b;color:#fff;padding:12px 20px;display:flex;align-items:center;gap:16px}
header h1{font-size:17px;margin:0;font-weight:600}
header .spacer{flex:1}
button{background:#1a6fc4;color:#fff;border:0;border-radius:4px;padding:6px 14px;cursor:pointer;font-size:13px}
button:hover{background:#155a9e}
button.danger{background:#b3382e}
button.ghost{background:transparent;border:1px solid #9db8d2;color:#dcebf7}
main{max-width:1080px;margin:18px auto;padding:0 16px 40px}
.card{background:#fff;border:1px solid #d8e0e8;border-radius:6px;padding:16px 18px;margin-bottom:16px}
.card h2{font-size:15px;margin:0 0 12px}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border-bottom:1px solid #e4eaef;padding:6px 8px;text-align:left;vertical-align:top}
th{color:#5a6b7a;font-weight:600}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;word-break:break-all}
input[type=password],textarea{border:1px solid #b9c7d4;border-radius:4px;padding:6px 8px;font-size:13px}
textarea{width:100%;box-sizing:border-box;min-height:74px;font-family:ui-monospace,Consolas,monospace}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:8px 0}
label{font-size:13px}
.note{color:#5a6b7a;font-size:12px}
.warn{color:#b3382e;font-size:13px}
.ok{color:#1e7d32;font-size:13px}
#login-card{max-width:380px;margin:60px auto}
.hidden{display:none}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:820px){.grid{grid-template-columns:1fr}}
</style>
</head>
<body>
<header>
  <h1 id="t-title">HPLC MCP Admin</h1>
  <span class="note" id="t-server" style="color:#bcd4ea"></span>
  <span class="spacer"></span>
  <button class="ghost" id="btn-lang">中文</button>
  <button class="ghost hidden" id="btn-logout"></button>
</header>
<main>
  <div class="card hidden" id="login-card">
    <h2 id="t-login-title"></h2>
    <div class="row"><input type="password" id="login-password" autocomplete="current-password"></div>
    <div class="row"><button id="btn-login"></button><span class="warn" id="login-error"></span></div>
  </div>
  <div id="panel" class="hidden">
    <div class="card">
      <h2 id="t-sessions"></h2>
      <div class="note" id="persist-note"></div>
      <table><thead><tr id="session-head"></tr></thead><tbody id="session-body"></tbody></table>
    </div>
    <div class="grid">
      <div class="card">
        <h2 id="t-blacklist"></h2>
        <div class="note" id="t-list-hint"></div>
        <textarea id="blacklist"></textarea>
        <div class="row"><button id="btn-blacklist"></button><span id="blacklist-msg"></span></div>
      </div>
      <div class="card">
        <h2 id="t-whitelist"></h2>
        <div class="row"><label><input type="checkbox" id="whitelist-enabled"> <span id="t-whitelist-on"></span></label></div>
        <textarea id="whitelist"></textarea>
        <div class="row"><button id="btn-whitelist"></button><span id="whitelist-msg"></span></div>
      </div>
      <div class="card">
        <h2 id="t-conn-password"></h2>
        <div class="note" id="t-conn-password-hint"></div>
        <div class="row"><input type="password" id="old-conn-password" autocomplete="current-password"></div>
        <div class="row"><input type="password" id="new-conn-password" autocomplete="new-password">
        <button id="btn-conn-password"></button><span id="conn-password-msg"></span></div>
      </div>
      <div class="card">
        <h2 id="t-admin-password"></h2>
        <div class="note" id="t-admin-password-hint"></div>
        <div class="row"><input type="password" id="old-admin-password" autocomplete="current-password"></div>
        <div class="row"><input type="password" id="new-admin-password" autocomplete="new-password">
        <button id="btn-admin-password"></button><span id="admin-password-msg"></span></div>
      </div>
    </div>
  </div>
</main>
<script>
// HTTP 状态码(RFC 9110;与 mcp_server.h HttpStatus 同值,判断用具名常量)
const HTTP_OK = 200, HTTP_TOO_MANY_REQUESTS = 429;
"use strict";
const I18N = {
  en: {title:"HPLC MCP Server Admin", loginTitle:"Admin login", login:"Log in",
    password:"Admin password", logout:"Log out", sessions:"Logged-in users / sessions",
    user:"Username", ip:"IP address", connected:"Connected", lastActive:"Last activity",
    status:"Status", capture:"Open capture", handle:"Handle", action:"Action", kick:"Kick",
    active:"active", idle:"idle", notLoggedIn:"not logged in", none:"(none)",
    blacklist:"Blacklist", whitelist:"Whitelist", whitelistOn:"Whitelist enabled",
    listHint:"One entry per line: username or IP address. Saving the blacklist disconnects matching sessions immediately.",
    save:"Save", connPassword:"Connection password",
    connPasswordHint:"Existing MCP sessions are disconnected and must log in again with the new password.",
    adminPassword:"Admin password",
    adminPasswordHint:"Other admin sessions are signed out; this session stays.",
    oldPassword:"Current password", newPassword:"New password", change:"Change",
    persisted:"Changes are written back to the config file.",
    notPersisted:"Warning: no config file known; changes are in-memory only and lost on restart.",
    saved:"Saved", failed:"Failed", loginFailed:"Login failed",
    loginLocked:"Too many attempts; try again later",
    confirmKick:"Kick this session?" },
  zh: {title:"HPLC MCP 服务器管理", loginTitle:"管理员登录", login:"登录",
    password:"管理密码", logout:"退出登录", sessions:"登录者 / 会话",
    user:"用户名", ip:"IP 地址", connected:"连接时间", lastActive:"最近活动",
    status:"状态", capture:"已打开抓包", handle:"句柄", action:"操作", kick:"剔除",
    active:"活跃", idle:"空闲", notLoggedIn:"未登录", none:"(无)",
    blacklist:"黑名单", whitelist:"白名单", whitelistOn:"启用白名单",
    listHint:"每行一条:用户名或 IP 地址。保存黑名单会立即断开命中的会话。",
    save:"保存", connPassword:"连接密码",
    connPasswordHint:"现存 MCP 会话将全部断开,须以新密码重新登录。",
    adminPassword:"管理密码",
    adminPasswordHint:"其他管理会话将失效,当前会话保留。",
    oldPassword:"当前密码", newPassword:"新密码", change:"修改",
    persisted:"改动会回写配置文件。",
    notPersisted:"注意:未指定配置文件,改动仅在内存中,重启后丢失。",
    saved:"已保存", failed:"失败", loginFailed:"登录失败",
    loginLocked:"尝试次数过多,稍后再试",
    confirmKick:"剔除该会话?" }
};
let lang = "__DEFAULT_LANG__";
let state = null;
const $ = id => document.getElementById(id);
const t = k => I18N[lang][k] || k;

async function api(method, path, body) {
  const opt = {method, headers: {"X-Admin-Request": "1"}};
  if (body !== undefined) {
    opt.headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  const resp = await fetch(path, opt);
  let data = {};
  try { data = await resp.json(); } catch (e) {}
  return {status: resp.status, data};
}
function fmtTime(ms) {
  if (!ms) return "-";
  return new Date(ms).toLocaleString();
}
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g,
    c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
function applyLang() {
  document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
  document.title = t("title");
  $("t-title").textContent = t("title");
  $("btn-lang").textContent = lang === "zh" ? "EN" : "中文";
  $("btn-logout").textContent = t("logout");
  $("t-login-title").textContent = t("loginTitle");
  $("login-password").placeholder = t("password");
  $("btn-login").textContent = t("login");
  $("t-sessions").textContent = t("sessions");
  $("t-blacklist").textContent = t("blacklist");
  $("t-whitelist").textContent = t("whitelist");
  $("t-whitelist-on").textContent = t("whitelistOn");
  $("t-list-hint").textContent = t("listHint");
  $("btn-blacklist").textContent = t("save");
  $("btn-whitelist").textContent = t("save");
  $("t-conn-password").textContent = t("connPassword");
  $("t-conn-password-hint").textContent = t("connPasswordHint");
  $("old-conn-password").placeholder = t("oldPassword");
  $("new-conn-password").placeholder = t("newPassword");
  $("btn-conn-password").textContent = t("change");
  $("t-admin-password").textContent = t("adminPassword");
  $("t-admin-password-hint").textContent = t("adminPasswordHint");
  $("old-admin-password").placeholder = t("oldPassword");
  $("new-admin-password").placeholder = t("newPassword");
  $("btn-admin-password").textContent = t("change");
  render();
}
function render() {
  if (!state) return;
  $("t-server").textContent = state.listen || "";
  $("persist-note").textContent = state.persisted ? t("persisted") : t("notPersisted");
  $("persist-note").className = state.persisted ? "note" : "warn";
  $("session-head").innerHTML =
    [t("user"), t("ip"), t("connected"), t("lastActive"), t("status"),
     t("capture"), t("handle"), t("action")]
     .map(h => "<th>" + esc(h) + "</th>").join("");
  const rows = (state.sessions || []).map(s => {
    const status = !s.logged_in ? t("notLoggedIn")
      : (s.status === "idle" ? t("idle") : t("active"));
    const capture = s.capture_path
      ? esc(s.capture_path) + " (" + esc(s.capture_protocol) + ")" : t("none");
    return "<tr><td>" + esc(s.username || "-") + "</td><td class='mono'>"
      + esc(s.ip) + "</td><td>" + fmtTime(s.created_ms) + "</td><td>"
      + fmtTime(s.last_active_ms) + "</td><td>" + esc(status)
      + "</td><td class='mono'>" + capture + "</td><td class='mono'>"
      + esc((s.handle || "").slice(0, 8)) + "</td>"
      + "<td><button class='danger' data-kick='" + esc(s.handle) + "'>"
      + esc(t("kick")) + "</button></td></tr>";
  }).join("");
  $("session-body").innerHTML = rows;
  document.querySelectorAll("[data-kick]").forEach(btn => {
    btn.onclick = async () => {
      if (!confirm(t("confirmKick"))) return;
      await api("POST", "/admin/api/kick", {handle: btn.dataset.kick});
      refresh();
    };
  });
  if (document.activeElement !== $("blacklist"))
    $("blacklist").value = (state.blacklist || []).join("\n");
  if (document.activeElement !== $("whitelist"))
    $("whitelist").value = (state.whitelist || []).join("\n");
  $("whitelist-enabled").checked = !!state.whitelist_enabled;
}
async function refresh() {
  const r = await api("GET", "/admin/api/state");
  if (r.status === HTTP_OK) {
    state = r.data;
    $("login-card").classList.add("hidden");
    $("panel").classList.remove("hidden");
    $("btn-logout").classList.remove("hidden");
    render();
  } else {
    state = null;
    $("panel").classList.add("hidden");
    $("btn-logout").classList.add("hidden");
    $("login-card").classList.remove("hidden");
  }
}
function lines(id) {
  return $(id).value.split("\n").map(s => s.trim()).filter(s => s.length);
}
async function saveList(path, body, msgId) {
  const r = await api("POST", path, body);
  const el = $(msgId);
  el.textContent = r.status === HTTP_OK ? t("saved")
    : t("failed") + ": " + (r.data.error || r.status);
  el.className = r.status === HTTP_OK ? "ok" : "warn";
  refresh();
  return r;
}
$("btn-lang").onclick = () => { lang = lang === "zh" ? "en" : "zh"; applyLang(); };
$("btn-login").onclick = async () => {
  const r = await api("POST", "/admin/api/login",
                      {password: $("login-password").value});
  if (r.status === HTTP_OK) { $("login-error").textContent = ""; refresh(); }
  else if (r.status === HTTP_TOO_MANY_REQUESTS) $("login-error").textContent = t("loginLocked");
  else $("login-error").textContent = t("loginFailed");
};
$("login-password").addEventListener("keydown", e => {
  if (e.key === "Enter") $("btn-login").click();
});
$("btn-logout").onclick = async () => {
  await api("POST", "/admin/api/logout", {});
  refresh();
};
$("btn-blacklist").onclick = () =>
  saveList("/admin/api/blacklist", {entries: lines("blacklist")}, "blacklist-msg");
$("btn-whitelist").onclick = () =>
  saveList("/admin/api/whitelist",
           {enabled: $("whitelist-enabled").checked, entries: lines("whitelist")},
           "whitelist-msg");
$("btn-conn-password").onclick = async () => {
  const r = await saveList("/admin/api/password",
      {old_password: $("old-conn-password").value,
       new_password: $("new-conn-password").value}, "conn-password-msg");
  if (r.status === HTTP_OK) {
    $("old-conn-password").value = "";
    $("new-conn-password").value = "";
  }
};
$("btn-admin-password").onclick = async () => {
  const r = await saveList("/admin/api/admin-password",
      {old_password: $("old-admin-password").value,
       new_password: $("new-admin-password").value}, "admin-password-msg");
  if (r.status === HTTP_OK) {
    $("old-admin-password").value = "";
    $("new-admin-password").value = "";
  }
};
applyLang();
refresh();
setInterval(() => { if (state) refresh(); }, 5000);
</script>
</body>
</html>
)HTML";
}  // namespace

QByteArray admin_page_html(const QString& default_language) {
    QByteArray page(kPage);
    page.replace("__DEFAULT_LANG__",
                 default_language == QLatin1String("zh") ? "zh" : "en");
    return page;
}
