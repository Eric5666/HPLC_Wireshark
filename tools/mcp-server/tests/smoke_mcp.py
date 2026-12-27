#!/usr/bin/env python3
"""Smoke test for hplc_mcp_server (milestones 1+2).

Starts the server on loopback with a test password and an allowed
directory containing a sample NW capture, then drives it over MCP
Streamable HTTP: initialize, tools/list, login gate, wrong password,
login, open_capture, capture_summary, query_frames, get_frame_tree,
second-session isolation, path whitelist, logout, protocol errors,
blacklist/whitelist enforcement, plain-external bind refusal,
Host/Origin validation, password-change old-password checks and
session invalidation, legacy-hash upgrade, ticket retry after a
wrong attempt, username sanitization, capture/session caps.

Usage: smoke_mcp.py [path-to-hplc_mcp_server] [repo-root]
Defaults: ../../../../mcp-build/hplc_mcp_server is NOT assumed; pass the
binary path explicitly or set HPLCMCP_BIN. Repo root defaults to the
repository containing this script.
"""
import hashlib
from http import HTTPStatus  # HTTP 状态码判断用枚举,禁止裸数字
import json
import os
import re
import socket
import subprocess
import threading
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

PASSWORD = "smoke-test-password"
ADMIN_PASSWORD = "smoke-admin-pass"
FAILURES = []
CHECKS = 0


def check(name, cond, detail=""):
    global CHECKS
    CHECKS += 1
    if cond:
        print(f"PASS {name}")
    else:
        FAILURES.append(name)
        print(f"FAIL {name} {detail}")


class Client:
    def __init__(self, port, extra_headers=None):
        self.url = f"http://127.0.0.1:{port}/mcp"
        self.session = None
        self.next_id = 0
        self.extra_headers = extra_headers or {}

    def raw(self, method, body=None, session="keep"):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json, text/event-stream")
        sid = self.session if session == "keep" else session
        if sid:
            req.add_header("Mcp-Session-Id", sid)
        for k, v in self.extra_headers.items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                payload = resp.read()
                return resp.status, resp.headers, payload
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def rpc(self, method, params=None):
        self.next_id += 1
        body = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            body["params"] = params
        status, headers, payload = self.raw("POST", body)
        doc = json.loads(payload) if payload else {}
        return status, headers, doc

    def notify(self, method):
        body = {"jsonrpc": "2.0", "method": method}
        return self.raw("POST", body)

    def initialize(self):
        status, headers, doc = self.rpc("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "smoke", "version": "1.0"},
        })
        self.session = headers.get("Mcp-Session-Id")
        return status, doc

    def call(self, name, arguments=None):
        status, _, doc = self.rpc("tools/call", {
            "name": name, "arguments": arguments or {}})
        result = doc.get("result", {})
        return status, result, result.get("structuredContent", {})


class Admin:
    """Minimal admin-page API client with manual cookie handling."""

    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}"
        self.cookie = None

    def raw(self, method, path, body=None, header=True, cookie="keep",
            extra_headers=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if body is not None:
            req.add_header("Content-Type", "application/json")
        if header:
            req.add_header("X-Admin-Request", "1")
        for k, v in (extra_headers or {}).items():
            req.add_header(k, v)
        c = self.cookie if cookie == "keep" else cookie
        if c:
            req.add_header("Cookie", c)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read()

    def login(self, password):
        status, headers, payload = self.raw(
            "POST", "/admin/api/login", {"password": password}, cookie=None)
        set_cookie = headers.get("Set-Cookie", "")
        if status == HTTPStatus.OK and "hplc_admin=" in set_cookie:
            self.cookie = set_cookie.split(";")[0]
        return status, set_cookie

    def api(self, method, path, body=None):
        status, _, payload = self.raw(method, path, body)
        return status, (json.loads(payload) if payload else {})


def start_server(binary, config, env=None):
    fd, cfg_path = tempfile.mkstemp(suffix=".json", prefix="mcp-smoke-")
    with os.fdopen(fd, "w") as f:
        json.dump(config, f)
    # Ticket env must not leak in from the caller's environment;
    # only an explicit env argument may set it (ticket test).
    child_env = {k: v for k, v in os.environ.items()
                 if k not in ("HPLC_MCP_ADMIN_TICKET",
                              "HPLC_MCP_ADMIN_TICKET_FILE")}
    child_env.update(env or {})
    proc = subprocess.Popen(
        [binary, "--config", cfg_path], env=child_env,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    port = config["port"]
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early: {proc.stderr.read()}")
        try:
            c = Client(port)
            status, _ = c.initialize()
            if status == HTTPStatus.FORBIDDEN:
                # Up, but the probe Host is not in allowed_hosts
                return proc, cfg_path
            if status == HTTPStatus.OK:
                # Drop the probe session so session counts/caps in
                # the tests below see only sessions they created.
                c.raw("DELETE")
                return proc, cfg_path
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("server did not come up")


def raw_http_status(port, request_bytes):
    """Send raw bytes, return HTTP status code from the response line."""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(request_bytes)
        data = b""
        while b"\r\n" not in data:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    line = data.split(b"\r\n", 1)[0].decode("latin1")
    return int(line.split()[1]) if len(line.split()) > 1 else 0


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("HPLCMCP_BIN", "")
    repo = sys.argv[2] if len(sys.argv) > 2 else os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", ".."))
    if not binary or not os.path.isfile(binary):
        print("usage: smoke_mcp.py <hplc_mcp_server> [repo-root]")
        return 2
    sample_dir = os.path.join(repo, "unit_test", "frames", "frame-probe")
    sample = os.path.join(sample_dir, "nw_frame_20261022_full.bin")
    assert os.path.isfile(sample), sample
    # Multi-frame capture: envelope frames concatenate into a valid
    # playback file (5 NW frames from the probe fixtures).
    capture_dir = tempfile.mkdtemp(prefix="mcp-smoke-captures-")
    multi = os.path.join(capture_dir, "multi_nw.bin")
    with open(multi, "wb") as out:
        for name in ["nw_frame_20261021.bin", "nw_frame_20261022.bin",
                     "nw_frame_20261022_full.bin", "nw_frame_20261022b.bin",
                     "nw_frame_20261022c.bin"]:
            with open(os.path.join(sample_dir, name), "rb") as f:
                out.write(f.read())

    # Periodic same-content capture: 70 copies of the full NW frame
    # 0.064 s apart (one segment under the 5 s duration cap), then a
    # ~46 s jump and 5 more. Same MSDU fingerprint throughout: path
    # must split at the >30 s gap and cap returned hops at 64
    # (first/last 32, 6 omitted, complete_evidence false).
    # Slow periodic: 10 copies 3.5 s apart; no gap exceeds 30 s, so
    # only the 5 s segment-duration cap splits it (2 hops/segment).
    periodic = os.path.join(capture_dir, "periodic_nw.bin")
    with open(sample, "rb") as f:
        frame = bytearray(f.read())
    base_ntb = int.from_bytes(frame[3:7], "little")
    with open(periodic, "wb") as out:
        for sec in [i * 0.064 for i in range(70)] + [50 + i * 0.064
                                                    for i in range(5)]:
            ntb = (base_ntb + int(sec * 25000000)) & 0xFFFFFFFF
            assert not any(b in (0x3C, 0x3D, 0x3E)
                           for b in ntb.to_bytes(4, "little"))
            frame[3:7] = ntb.to_bytes(4, "little")
            out.write(frame)
    slow_periodic = os.path.join(capture_dir, "slow_periodic_nw.bin")
    with open(slow_periodic, "wb") as out:
        for sec in [i * 3.5 for i in range(10)]:
            ntb = (base_ntb + int(sec * 25000000)) & 0xFFFFFFFF
            assert not any(b in (0x3C, 0x3D, 0x3E)
                           for b in ntb.to_bytes(4, "little"))
            frame[3:7] = ntb.to_bytes(4, "little")
            out.write(frame)

    # Big capture: 600 copies (crosses two 256-frame spill blocks),
    # NTB stepped forward, skipping values whose bytes would collide
    # with the envelope sentinel bytes.
    spill_big = os.path.join(capture_dir, "spill_big_nw.bin")
    with open(spill_big, "wb") as out:
        ntb = base_ntb
        for _ in range(600):
            while any(b in (0x3C, 0x3D, 0x3E)
                      for b in ntb.to_bytes(4, "little")):
                ntb = (ntb + 1) & 0xFFFFFFFF
            frame[3:7] = ntb.to_bytes(4, "little")
            out.write(frame)
            ntb = (ntb + 1600000) & 0xFFFFFFFF  # 0.064 s at 25 MHz

    # ZIP capture: same multi-frame file packaged as .bin.zip; open_capture
    # must transparently decompress the inner entry (python zipfile interop).
    multi_zip = os.path.join(capture_dir, "multi_nw.bin.zip")
    with zipfile.ZipFile(multi_zip, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(multi, "multi_nw.bin")

    base_config = {
        "listen_address": "127.0.0.1",
        "port": 19477,
        "password": PASSWORD,
        "allowed_dirs": [sample_dir, capture_dir],
        "language": "en",
        "docs_dir": os.path.join(repo, "docs", "protocol_doc"),
        "admin_password": ADMIN_PASSWORD,
    }
    proc, cfg_path = start_server(binary, base_config)
    try:
        alice = Client(19477)
        status, doc = alice.initialize()
        check("initialize 200 + session id",
              status == HTTPStatus.OK and bool(alice.session), f"status={status}")
        check("initialize protocolVersion negotiated",
              doc.get("result", {}).get("protocolVersion") == "2025-06-18")
        status, _, _ = alice.notify("notifications/initialized")
        check("notifications/initialized 202", status == HTTPStatus.ACCEPTED, f"status={status}")

        status, _, doc = alice.rpc("tools/list")
        names = [t["name"] for t in doc.get("result", {}).get("tools", [])]
        check("tools/list has 11 tools",
              names == ["login", "logout", "open_capture", "capture_summary",
                        "query_frames", "get_frame_tree",
                        "get_context_frames", "get_topology",
                        "list_anomalies", "search_protocol_docs",
                        "analyze_capture"], str(names))

        # DNS-rebinding guard on loopback: foreign Host/Origin -> 403,
        # ordinary loopback request still accepted
        evil_host = Client(19477, {"Host": "evil.example:19477"})
        status, _ = evil_host.initialize()
        check("evil Host 403", status == HTTPStatus.FORBIDDEN and not evil_host.session,
              f"status={status}")
        evil_origin = Client(
            19477, {"Origin": "http://evil.example:19477"})
        status, _ = evil_origin.initialize()
        check("evil Origin 403",
              status == HTTPStatus.FORBIDDEN and not evil_origin.session,
              f"status={status}")
        normal = Client(19477, {"Origin": "http://127.0.0.1:19477"})
        status, _ = normal.initialize()
        check("normal Host/Origin ok",
              status == HTTPStatus.OK and bool(normal.session), f"status={status}")
        normal.raw("DELETE")

        _, result, _ = alice.call("capture_summary")
        check("tool before login rejected", result.get("isError") is True)

        # Username sanitization (before password check / rate limit)
        _, result, _ = alice.call("login", {"username": "alice\nmallory",
                                            "password": PASSWORD})
        check("username with newline rejected",
              result.get("isError") is True)
        _, result, _ = alice.call("login", {"username": "x" * 65,
                                            "password": PASSWORD})
        check("username too long rejected", result.get("isError") is True)

        _, result, _ = alice.call("login", {"username": "alice",
                                            "password": "wrong"})
        check("login wrong password rejected", result.get("isError") is True)

        _, result, out = alice.call("login", {"username": "alice",
                                              "password": PASSWORD})
        check("login ok", result.get("isError") is False
              and out.get("username") == "alice", str(out))

        # magpie unified entry: header auto-login, no login tool call
        mag = Client(19477, {"Authorization": f"Bearer {PASSWORD}",
                             "X-Hplc-User": "magpie-claude"})
        status, doc = mag.initialize()
        check("header auto-login initialize",
              status == HTTPStatus.OK and bool(mag.session)
              and "magpie-claude" in doc.get("result", {}).get(
                  "instructions", ""), f"status={status}")
        _, result, out = mag.call("open_capture", {
            "path": multi, "protocol": "NW_2026"})
        check("header auto-login open without login call",
              result.get("isError") is False
              and out.get("frame_count") == 5, str(out))
        _, result, out = mag.call("analyze_capture", {})
        check("header auto-login analyze without login call",
              result.get("isError") is False
              and "statistics" in out, str(out)[:200])
        mag2 = Client(19477, {"X-Hplc-Password": PASSWORD})
        status, doc = mag2.initialize()
        _, result, out = mag2.call("capture_summary")
        check("X-Hplc-Password auto-login default user",
              status == HTTPStatus.OK and "magpie" in doc.get("result", {}).get(
                  "instructions", ""), f"status={status}")
        bad = Client(19477, {"Authorization": "Bearer wrong",
                             "X-Hplc-User": "magpie-bad"})
        status, _ = bad.initialize()
        check("header wrong password 401 no session",
              status == HTTPStatus.UNAUTHORIZED and not bad.session, f"status={status}")
        # Verified-password cache: repeat header login still works and
        # a wrong password is still rejected after the cache is warm
        mag3 = Client(19477, {"X-Hplc-Password": PASSWORD,
                              "X-Hplc-User": "magpie-again"})
        status, _ = mag3.initialize()
        check("header auto-login repeat (cached verify)",
              status == HTTPStatus.OK and bool(mag3.session), f"status={status}")
        bad2 = Client(19477, {"X-Hplc-Password": "wrong-again"})
        status, _ = bad2.initialize()
        check("header wrong password after cache warm 401",
              status == HTTPStatus.UNAUTHORIZED and not bad2.session, f"status={status}")

        _, result, out = alice.call("open_capture", {
            "path": multi, "protocol": "NW_2026"})
        frame_count = out.get("frame_count", 0)
        check("open_capture frames==5", result.get("isError") is False
              and frame_count == 5, str(out))
        check("open_capture counts add up",
              out.get("accepted", -1) + out.get("rejected", -1) == frame_count)

        _, result, out = alice.call("open_capture", {
            "path": multi_zip, "protocol": "NW_2026"})
        check("open_capture zip frames==5", result.get("isError") is False
              and out.get("frame_count") == 5, str(out))
        _, result, out = alice.call("open_capture", {
            "path": multi, "protocol": "NW_2026"})

        _, result, summary = alice.call("capture_summary")
        check("capture_summary consistent",
              summary.get("frame_count") == frame_count, str(summary))

        _, result, page = alice.call("query_frames",
                                     {"filter": "", "offset": 0, "limit": 5})
        rows = page.get("rows", [])
        check("query_frames all + paging",
              page.get("total_matched") == frame_count
              and len(rows) == min(5, frame_count)
              and rows[0]["index"] == 1, str(page)[:300])

        _, result, sof = alice.call("query_frames", {"filter": "sof"})
        sof_rows = sof.get("rows", [])
        check("query_frames filter sof",
              all(r["frame_type"] == "SOF" for r in sof_rows),
              str(sof)[:300])

        # 名字集合搜索:中文名命中英文节点,与英文名查询等价
        _, result, zh = alice.call(
            "query_frames", {"filter": "f:万年历", "limit": 1000})
        _, result, en = alice.call(
            "query_frames", {"filter": "f:calendar", "limit": 1000})
        zh_idx = [r["index"] for r in zh.get("rows", [])]
        en_idx = [r["index"] for r in en.get("rows", [])]
        check("query_frames f:万年历 == f:calendar",
              zh_idx == en_idx, f"zh={zh_idx} en={en_idx}")
        # 样本无万年历条目(两边同为空);非空等价用邻居节点验
        _, result, zh2 = alice.call(
            "query_frames", {"filter": "f:邻居", "limit": 1000})
        _, result, en2 = alice.call(
            "query_frames", {"filter": "f:neighbor", "limit": 1000})
        zh2_idx = [r["index"] for r in zh2.get("rows", [])]
        en2_idx = [r["index"] for r in en2.get("rows", [])]
        check("query_frames f:邻居 == f:neighbor nonempty",
              zh2_idx == en2_idx and len(zh2_idx) > 0,
              f"zh={zh2_idx} en={en2_idx}")
        _, result, plain = alice.call(
            "query_frames", {"filter": "万年历", "limit": 1000})
        check("query_frames plain 万年历 default off",
              plain.get("total_matched", -1) == 0, str(plain)[:200])

        first_index = rows[0]["index"]
        _, result, tree = alice.call("get_frame_tree", {"index": first_index})
        check("get_frame_tree structure",
              result.get("isError") is False
              and tree.get("index") == first_index
              and "mpdu" in tree and "msdu" in tree and "beacon" in tree
              and "note" in tree, str(tree)[:300])

        _, result, _ = alice.call("get_frame_tree",
                                  {"index": frame_count + 100})
        check("get_frame_tree out of range rejected",
              result.get("isError") is True)

        _, result, ctx = alice.call("get_context_frames",
                                    {"index": 3, "before": 2, "after": 10})
        check("get_context_frames clamped",
              result.get("isError") is False
              and ctx.get("first_index") == 1
              and ctx.get("last_index") == frame_count
              and len(ctx.get("rows", [])) == frame_count, str(ctx)[:300])
        _, result, _ = alice.call("get_context_frames", {"index": 999})
        check("get_context_frames out of range rejected",
              result.get("isError") is True)

        _, result, topo = alice.call("get_topology")
        check("get_topology structure",
              result.get("isError") is False
              and isinstance(topo.get("networks"), list)
              and topo.get("frame_count") == frame_count, str(topo)[:300])

        _, result, anom = alice.call("list_anomalies", {"limit": 5})
        check("list_anomalies paged",
              result.get("isError") is False
              and isinstance(anom.get("total"), int)
              and len(anom.get("rows", [])) <= 5
              and all("kind" in r and "detail" in r
                      for r in anom.get("rows", [])), str(anom)[:300])

        _, result, docs = alice.call("search_protocol_docs",
                                     {"query": "TEI", "limit": 5})
        check("search_protocol_docs hits",
              result.get("isError") is False
              and len(docs.get("hits", [])) >= 1
              and all(h.get("doc", "").endswith(".md") and h.get("line", 0) >= 1
                      for h in docs.get("hits", [])), str(docs)[:300])
        _, result, _ = alice.call("search_protocol_docs", {"query": "x"})
        check("search_protocol_docs short query rejected",
              result.get("isError") is True)

        _, result, ana = alice.call("analyze_capture", {})
        stats = ana.get("statistics", {})
        conf = ana.get("conflicts", {})
        path = ana.get("path", {})
        check("analyze_capture all sections",
              result.get("isError") is False
              and stats.get("frames") == frame_count
              and 0.0 <= stats.get("success_rate", -1) <= 1.0
              and "broadcast" in stats and "ack" in stats
              and isinstance(stats.get("time_buckets"), list)
              and stats.get("time_buckets_total")
              == len(stats.get("time_buckets", []))
              and stats.get("time_buckets_truncated") is False
              and conf.get("inferred") is True
              and isinstance(conf.get("suspect_buckets"), list)
              and "matching_rule" in path, str(ana)[:400])
        _, result, ana2 = alice.call(
            "analyze_capture", {"sections": ["statistics"]})
        check("analyze_capture sections subset",
              result.get("isError") is False
              and "statistics" in ana2 and "conflicts" not in ana2
              and "path" not in ana2, str(ana2)[:200])
        _, result, _ = alice.call(
            "analyze_capture", {"sections": ["bogus"]})
        check("analyze_capture bad section rejected",
              result.get("isError") is True)
        _, result, ana3 = alice.call(
            "analyze_capture", {"sections": ["path"], "index": 1})
        check("analyze_capture path by index",
              result.get("isError") is True
              or "trace" in ana3.get("path", {}), str(ana3)[:300])
        _, result, _ = alice.call(
            "analyze_capture",
            {"sections": ["path"], "src_tei": "not-a-number"})
        check("analyze_capture non-numeric src_tei rejected",
              result.get("isError") is True)

        _, result, _ = alice.call("open_capture", {
            "path": "/etc/hostname", "protocol": "NW_2026"})
        check("open_capture outside allowed dirs rejected",
              result.get("isError") is True)

        # Second session: isolation (own handle, no capture until it opens)
        bob = Client(19477)
        bob.initialize()
        bob.notify("notifications/initialized")
        _, result, out = bob.call("login", {"username": "bob",
                                            "password": PASSWORD})
        check("second user login ok", out.get("username") == "bob")
        _, result, _ = bob.call("capture_summary")
        check("second handle isolated (no capture yet)",
              result.get("isError") is True)
        _, result, out = bob.call("open_capture", {
            "path": multi, "protocol": "NW_2026"})
        check("second handle opens same capture (shared cache)",
              out.get("frame_count") == frame_count)
        _, result, page = bob.call("query_frames", {"limit": 1})
        check("second handle queries independently",
              page.get("total_matched") == frame_count)

        # Alice unaffected by bob
        _, result, out = alice.call("open_capture", {
            "path": multi_zip, "protocol": "NW_2026"})
        check("open_capture zip frames==5", result.get("isError") is False
              and out.get("frame_count") == 5, str(out))
        _, result, out = alice.call("open_capture", {
            "path": multi, "protocol": "NW_2026"})

        _, result, summary = alice.call("capture_summary")
        check("first handle unaffected", summary.get("frame_count") == frame_count)

        # ---- Admin page / API ----
        adm = Admin(19477)
        status, _, page = adm.raw("GET", "/admin", cookie=None)
        check("admin page served",
              status == HTTPStatus.OK and b"HPLC MCP" in page, f"status={status}")
        status, _ = adm.api("GET", "/admin/api/state")
        check("admin state requires login", status == HTTPStatus.UNAUTHORIZED, f"status={status}")
        status, _ = adm.login("wrong-admin")
        check("admin login wrong password rejected", status == HTTPStatus.UNAUTHORIZED)
        status, set_cookie = adm.login(ADMIN_PASSWORD)
        check("admin login ok + hardened cookie",
              status == HTTPStatus.OK and "HttpOnly" in set_cookie
              and "SameSite=Strict" in set_cookie, set_cookie)
        status, _, _ = adm.raw("POST", "/admin/api/kick",
                               {"handle": "x"}, header=False)
        check("admin mutation without CSRF header rejected", status == HTTPStatus.FORBIDDEN)
        status, state = adm.api("GET", "/admin/api/state")
        users = sorted(s2.get("username") for s2 in state.get("sessions", [])
                       if s2.get("logged_in"))
        check("admin lists sessions with user/ip/capture",
              status == HTTPStatus.OK and users == ["alice", "bob", "magpie",
                                          "magpie-again", "magpie-claude"]
              and all(s2.get("ip") and "capture_path" in s2
                      for s2 in state.get("sessions", [])),
              str(state)[:300])
        check("admin state carries no password hashes",
              "password" not in json.dumps(state))

        # Kick a third session; its next MCP call gets a session error
        carol = Client(19477)
        carol.initialize()
        carol.call("login", {"username": "carol", "password": PASSWORD})
        _, state = adm.api("GET", "/admin/api/state")
        carol_handle = [s2["handle"] for s2 in state["sessions"]
                        if s2.get("username") == "carol"][0]
        status, out = adm.api("POST", "/admin/api/kick",
                              {"handle": carol_handle})
        check("admin kick session", status == HTTPStatus.OK and out.get("kicked") == 1)
        status, _, _ = carol.rpc("ping")
        check("kicked session next call rejected", status == HTTPStatus.NOT_FOUND)

        # Blacklist bob: existing session disconnected, persisted to config
        status, out = adm.api("POST", "/admin/api/blacklist",
                              {"entries": ["bob"]})
        check("admin blacklist add kicks matching",
              status == HTTPStatus.OK and out.get("kicked") >= 1
              and out.get("persisted") is True, str(out))
        status, _, _ = bob.rpc("ping")
        check("blacklisted session disconnected", status == HTTPStatus.NOT_FOUND)
        with open(cfg_path) as f:
            saved = json.load(f)
        check("config persisted without plaintext secrets",
              saved.get("blacklist") == ["bob"]
              and "password" not in saved and "admin_password" not in saved
              and "admin_ticket" not in saved
              and saved.get("password_hash", "").startswith(
                  "pbkdf2-sha256$"), str(saved)[:200])
        adm.api("POST", "/admin/api/blacklist", {"entries": []})

        # Connection password change: wrong old_password rejected;
        # correct old_password disconnects all existing MCP sessions
        status, _ = adm.api("POST", "/admin/api/password",
                            {"old_password": "wrong-old-pass",
                             "new_password": "new-conn-pass"})
        check("change connection password wrong old 403", status == HTTPStatus.FORBIDDEN,
              f"status={status}")
        status, out = adm.api("POST", "/admin/api/password",
                              {"old_password": PASSWORD,
                               "new_password": "new-conn-pass"})
        check("admin change connection password",
              status == HTTPStatus.OK and out.get("sessions_disconnected", 0) >= 1,
              str(out))
        status, _, _ = alice.rpc("ping")
        check("existing MCP session disconnected by password change",
              status == HTTPStatus.NOT_FOUND, f"status={status}")
        dave = Client(19477)
        dave.initialize()
        _, result, _ = dave.call("login", {"username": "dave",
                                           "password": PASSWORD})
        check("old connection password rejected", result.get("isError") is True)
        _, result, out = dave.call("login", {"username": "dave",
                                             "password": "new-conn-pass"})
        check("new connection password works",
              result.get("isError") is False and out.get("username") == "dave")
        # Alice re-logs in with the new password for the checks below
        alice = Client(19477)
        alice.initialize()
        alice.notify("notifications/initialized")
        alice.call("login", {"username": "alice",
                             "password": "new-conn-pass"})

        # Admin password change: wrong old rejected; correct old
        # invalidates other admin cookies, current one retained
        adm_other = Admin(19477)
        adm_other.login(ADMIN_PASSWORD)
        status, _ = adm.api("POST", "/admin/api/admin-password",
                            {"old_password": "wrong-old-pass",
                             "new_password": "new-admin-pass"})
        check("change admin password wrong old 403", status == HTTPStatus.FORBIDDEN,
              f"status={status}")
        status, out = adm.api("POST", "/admin/api/admin-password",
                              {"old_password": ADMIN_PASSWORD,
                               "new_password": "new-admin-pass"})
        check("admin change admin password",
              status == HTTPStatus.OK
              and out.get("admin_sessions_invalidated", 0) >= 1, str(out))
        status_other, _ = adm_other.api("GET", "/admin/api/state")
        status_self, _ = adm.api("GET", "/admin/api/state")
        check("other admin cookie invalidated, current retained",
              status_other == HTTPStatus.UNAUTHORIZED and status_self == HTTPStatus.OK,
              f"other={status_other} self={status_self}")
        adm2 = Admin(19477)
        status, _ = adm2.login(ADMIN_PASSWORD)
        check("old admin password rejected", status == HTTPStatus.UNAUTHORIZED)
        status, _ = adm2.login("new-admin-pass")
        check("new admin password works", status == HTTPStatus.OK)
        status, out = adm2.api("POST", "/admin/api/whitelist",
                               {"enabled": True, "entries": ["alice", "dave"]})
        check("admin whitelist enable", status == HTTPStatus.OK, str(out))
        adm2.api("POST", "/admin/api/whitelist",
                 {"enabled": False, "entries": []})
        status, _ = adm2.api("POST", "/admin/api/logout", {})
        check("admin logout", status == HTTPStatus.OK)
        status, _ = adm2.api("GET", "/admin/api/state")
        check("admin state after logout rejected", status == HTTPStatus.UNAUTHORIZED)

        # Protocol-level errors
        status, _, _ = alice.raw("GET")
        check("GET /mcp 405", status == HTTPStatus.METHOD_NOT_ALLOWED, f"status={status}")
        ghost = Client(19477)
        status, _, _ = ghost.raw("POST", {"jsonrpc": "2.0", "id": 1,
                                          "method": "ping"},
                                 session="no-such-session")
        check("unknown session 404", status == HTTPStatus.NOT_FOUND, f"status={status}")
        status, _, doc = alice.rpc("no/such-method")
        check("unknown method JSON-RPC error", "error" in doc)

        # Malformed request-boundary headers -> 400 (smuggling guards)
        body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        base = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:19477\r\n"
        check("invalid Content-Length 400", raw_http_status(
            19477, base + b"Content-Length: invalid\r\n\r\n" + body) == HTTPStatus.BAD_REQUEST)
        check("duplicate Content-Length 400", raw_http_status(
            19477, base + b"Content-Length: %d\r\nContent-Length: %d\r\n\r\n"
            % (len(body), len(body)) + body) == HTTPStatus.BAD_REQUEST)
        check("Transfer-Encoding + Content-Length 400", raw_http_status(
            19477, base + b"Transfer-Encoding: chunked\r\n"
            b"Content-Length: %d\r\n\r\n" % len(body) + body) == HTTPStatus.BAD_REQUEST)
        check("unknown Transfer-Encoding 400", raw_http_status(
            19477, base + b"Transfer-Encoding: gzip\r\n\r\n" + body) == HTTPStatus.BAD_REQUEST)
        check("negative Content-Length 400", raw_http_status(
            19477, base + b"Content-Length: -1\r\n\r\n") == HTTPStatus.BAD_REQUEST)

        # Chunked strictness: extension ok, bad CRLF/size rejected,
        # trailer consumed exactly so keep-alive next request parses
        init_body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": {"name": "smoke", "version": "1"}}}
        ).encode()
        half = len(init_body) // 2
        chunked_req = (
            base + b"Transfer-Encoding: chunked\r\n\r\n"
            + b"%x;foo=bar\r\n" % half + init_body[:half] + b"\r\n"
            + b"%x\r\n" % (len(init_body) - half) + init_body[half:]
            + b"\r\n0\r\nX-Trailer: done\r\n\r\n"
            + b"GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:19477\r\n\r\n")
        with socket.create_connection(("127.0.0.1", 19477),
                                      timeout=10) as s:
            s.sendall(chunked_req)
            data = b""
            s.settimeout(5)
            try:
                while data.count(b"HTTP/1.1 ") < 2:
                    part = s.recv(4096)
                    if not part:
                        break
                    data += part
            except socket.timeout:
                pass
        # second status line may glue onto first body (no trailing CRLF)
        statuses = re.findall(rb"HTTP/1\.1 (\d{3})", data)
        check("chunk extension + trailer + keep-alive next request",
              statuses[:2] == [b"200", b"405"], f"statuses={statuses}")
        check("bad CRLF after chunk data 400", raw_http_status(
            19477, base + b"Transfer-Encoding: chunked\r\n\r\n"
            b"4\r\ntestXX0\r\n\r\n") == HTTPStatus.BAD_REQUEST)
        check("invalid chunk size 400", raw_http_status(
            19477, base + b"Transfer-Encoding: chunked\r\n\r\n"
            b"zz\r\ntest\r\n0\r\n\r\n") == HTTPStatus.BAD_REQUEST)
        check("malformed trailer 400", raw_http_status(
            19477, base + b"Transfer-Encoding: chunked\r\n\r\n"
            b"0\r\nnot-a-header\r\n\r\n") == HTTPStatus.BAD_REQUEST)

        # Admin write Origin/Host validation (CSRF defense in depth)
        adm3 = Admin(19477)
        status, _, _ = adm3.raw(
            "POST", "/admin/api/login", {"password": "new-admin-pass"},
            cookie=None,
            extra_headers={"Origin": "http://evil.example:19477"})
        check("admin cross-origin write rejected", status == HTTPStatus.FORBIDDEN,
              f"status={status}")
        status, _, _ = adm3.raw(
            "POST", "/admin/api/login", {"password": "new-admin-pass"},
            cookie=None,
            extra_headers={"Origin": "http://127.0.0.1:19477"})
        check("admin same-origin write accepted", status == HTTPStatus.OK,
              f"status={status}")

        _, result, out = alice.call("logout")
        check("logout ok", out.get("logged_out") is True)
        _, result, _ = alice.call("capture_summary")
        check("tool after logout rejected", result.get("isError") is True)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Blacklist / whitelist enforcement on a second instance
    cfg2 = dict(base_config, port=19478, blacklist=["mallory"],
                whitelist_enabled=True, whitelist=["alice"])
    proc, cfg_path = start_server(binary, cfg2)
    try:
        for user, expect_ok in [("mallory", False), ("bob", False),
                                ("alice", True)]:
            c = Client(19478)
            c.initialize()
            _, result, _ = c.call("login", {"username": user,
                                            "password": PASSWORD})
            check(f"black/whitelist login {user} ok={expect_ok}",
                  (result.get("isError") is False) == expect_ok)
        c = Client(19478, {"Authorization": f"Bearer {PASSWORD}",
                           "X-Hplc-User": "mallory"})
        status, _ = c.initialize()
        check("blacklisted header login 401",
              status == HTTPStatus.UNAUTHORIZED and not c.session, f"status={status}")
        c = Client(19478, {"Authorization": f"Bearer {PASSWORD}",
                           "X-Hplc-User": "alice"})
        status, _ = c.initialize()
        check("whitelisted header login ok",
              status == HTTPStatus.OK and bool(c.session), f"status={status}")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # One-time admin ticket via HPLC_MCP_ADMIN_TICKET_FILE
    # (main-program launch path; server deletes the file after reading)
    cfg3 = dict(base_config, port=19480, login_max_failures=2)
    ticket_fd, ticket_path = tempfile.mkstemp(prefix="mcp-smoke-ticket-")
    with os.fdopen(ticket_fd, "w") as f:
        f.write("ticket-abc-123")
    os.chmod(ticket_path, 0o600)
    proc, cfg_path = start_server(
        binary, cfg3, env={"HPLC_MCP_ADMIN_TICKET_FILE": ticket_path})
    try:
        adm = Admin(19480)
        # urllib follows redirects; use a no-redirect opener via raw handler
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(NoRedirect)

        def ticket_get(ticket):
            try:
                resp = opener.open(
                    f"http://127.0.0.1:19480/admin?ticket={ticket}",
                    timeout=10)
                return resp.status, resp.headers
            except urllib.error.HTTPError as e:
                return e.code, e.headers

        # A wrong attempt must not burn the real ticket; the browser is
        # redirected to the plain login page instead of a JSON error
        status, headers = ticket_get("wrong-ticket")
        check("wrong ticket redirects to login without invalidating real ticket",
              status == HTTPStatus.FOUND and headers.get("Location") == "/admin"
              and "hplc_admin=" not in headers.get("Set-Cookie", ""),
              f"status={status} location={headers.get('Location')}")
        status, headers = ticket_get("ticket-abc-123")
        set_cookie = headers.get("Set-Cookie", "")
        check("admin ticket exchange redirects with cookie",
              status == HTTPStatus.FOUND and "hplc_admin=" in set_cookie,
              f"status={status} cookie={set_cookie}")
        adm.cookie = set_cookie.split(";")[0]
        status, _ = adm.api("GET", "/admin/api/state")
        check("ticket cookie grants admin state", status == HTTPStatus.OK)
        status, headers = ticket_get("ticket-abc-123")
        check("admin ticket is single-use",
              status == HTTPStatus.FOUND and headers.get("Location") == "/admin"
              and "hplc_admin=" not in headers.get("Set-Cookie", ""),
              f"status={status} location={headers.get('Location')}")
        # Second failure reaches the lockout threshold; while locked even
        # the ticket path redirects to the login page, no 429 JSON
        ticket_get("wrong-again")
        status, headers = ticket_get("ticket-abc-123")
        check("locked ticket attempt redirects to login",
              status == HTTPStatus.FOUND and headers.get("Location") == "/admin"
              and "hplc_admin=" not in headers.get("Set-Cookie", ""),
              f"status={status} location={headers.get('Location')}")
        # The login API is fetch-called: while locked it must answer
        # 429 JSON, not a 302 fetch would follow to a 200 login page
        status, _, payload = adm.raw(
            "POST", "/admin/api/login", {"password": ADMIN_PASSWORD},
            cookie=None)
        check("locked admin login returns 429 JSON",
              status == HTTPStatus.TOO_MANY_REQUESTS and b"too many login attempts" in payload,
              f"status={status} payload={payload!r}")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Admin disabled when no admin password configured
    cfg4 = {k: v for k, v in base_config.items() if k != "admin_password"}
    cfg4["port"] = 19481
    proc, cfg_path = start_server(binary, cfg4)
    try:
        adm = Admin(19481)
        status, _, _ = adm.raw("GET", "/admin", cookie=None)
        check("admin disabled without admin password", status == HTTPStatus.SERVICE_UNAVAILABLE,
              f"status={status}")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # SIGTERM during a large open_capture parse: clean exit, no crash/hang
    big = os.path.join(capture_dir, "big_nw.bin")
    with open(multi, "rb") as f:
        chunk = f.read()
    with open(big, "wb") as f:
        for _ in range(20000):   # 100k frames: parse takes a while
            f.write(chunk)
    cfg5 = dict(base_config, port=19482)
    proc, cfg_path = start_server(binary, cfg5)
    try:
        c = Client(19482)
        c.initialize()
        c.call("login", {"username": "sig", "password": PASSWORD})
        def open_big():
            try:
                c.call("open_capture",
                       {"path": big, "protocol": "NW_2026"})
            except Exception:
                pass   # server exits mid-request: disconnect expected
        opener = threading.Thread(target=open_big, daemon=True)
        opener.start()
        time.sleep(0.3)
        proc.terminate()
        rc = proc.wait(timeout=60)
        check("SIGTERM during parse exits cleanly", rc == 0, f"rc={rc}")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        os.unlink(cfg_path)

    # No docs shipped: search_protocol_docs needs user-provided docs_dir
    cfg6 = {k: v for k, v in base_config.items() if k != "docs_dir"}
    cfg6["port"] = 19483
    proc, cfg_path = start_server(binary, cfg6)
    try:
        c = Client(19483)
        c.initialize()
        c.call("login", {"username": "nodoc", "password": PASSWORD})
        _, result, docs = c.call("search_protocol_docs", {"query": "TEI"})
        check("search_protocol_docs unconfigured docs_dir empty+note",
              result.get("isError") is False
              and docs.get("hits") == []
              and "docs_dir" in docs.get("note", "")
              and "no protocol documents are bundled" in docs.get("note", ""),
              json.dumps(result)[:300])
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    cfg7 = dict(base_config, port=19484,
                docs_dir="/nonexistent/protocol-docs-xyz")
    proc, cfg_path = start_server(binary, cfg7)
    try:
        c = Client(19484)
        c.initialize()
        c.call("login", {"username": "baddoc", "password": PASSWORD})
        _, result, docs = c.call("search_protocol_docs", {"query": "TEI"})
        check("search_protocol_docs missing docs_dir empty+note",
              result.get("isError") is False
              and docs.get("hits") == []
              and "does not exist" in docs.get("note", ""),
              json.dumps(result)[:300])
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Legacy unsalted SHA-256 hash: login works and the stored hash
    # is upgraded in place to the salted PBKDF2 format. The same
    # instance carries a tiny max_capture_bytes cap.
    legacy_hash = hashlib.sha256(PASSWORD.encode()).hexdigest()
    cfg8 = {k: v for k, v in base_config.items()
            if k not in ("password", "admin_password")}
    cfg8.update(port=19485, password_hash=legacy_hash,
                admin_password_hash=hashlib.sha256(
                    ADMIN_PASSWORD.encode()).hexdigest(),
                max_capture_bytes=1)
    proc, cfg_path = start_server(binary, cfg8)
    try:
        c = Client(19485)
        c.initialize()
        _, result, out = c.call("login", {"username": "legacy",
                                          "password": PASSWORD})
        check("legacy hash login works",
              result.get("isError") is False
              and out.get("username") == "legacy", str(out))
        with open(cfg_path) as f:
            saved = json.load(f)
        check("legacy hash upgraded to pbkdf2 in config",
              saved.get("password_hash", "").startswith("pbkdf2-sha256$")
              and saved.get("password_hash") != legacy_hash,
              str(saved.get("password_hash", ""))[:40])
        _, result, out = c.call("open_capture", {
            "path": multi, "protocol": "NW_2026"})
        check("max_capture_bytes small cap rejects open_capture",
              result.get("isError") is True
              and "max_capture_bytes" in json.dumps(out), str(out)[:200])
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Session cap counts authenticated sessions only: max_sessions=2
    # admits two header logins, third header login 503, but an
    # unauthenticated initialize still succeeds (separate sub-cap)
    cfg9 = dict(base_config, port=19486, max_sessions=2)
    proc, cfg_path = start_server(binary, cfg9)
    try:
        statuses = []
        for _ in range(3):
            c = Client(19486, {"X-Hplc-Password": PASSWORD})
            status, _ = c.initialize()
            statuses.append(status)
        check("max_sessions cap third header login 503",
              statuses == [200, 200, 503], f"statuses={statuses}")
        c = Client(19486)
        status, _ = c.initialize()
        check("unauthenticated initialize not blocked by auth cap",
              status == HTTPStatus.OK and bool(c.session), f"status={status}")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Unauthenticated sessions: per-IP cap, short idle timeout, and
    # they do not consume the authenticated cap
    cfg10 = dict(base_config, port=19487, max_sessions=1,
                 max_unauth_sessions_per_ip=2,
                 unauth_session_idle_timeout_sec=2)
    proc, cfg_path = start_server(binary, cfg10)
    try:
        a = Client(19487)
        status_a, _ = a.initialize()
        b = Client(19487)
        status_b, _ = b.initialize()
        c = Client(19487)
        status_c, _ = c.initialize()
        check("unauth per-IP cap third initialize 503",
              [status_a, status_b, status_c] == [200, 200, 503],
              f"statuses={[status_a, status_b, status_c]}")
        _, result, _ = a.call("login", {"username": "a",
                                        "password": PASSWORD})
        check("unauth login within auth cap",
              result.get("isError") is False)
        d = Client(19487)
        status_d, _ = d.initialize()
        check("login frees unauth slot for new initialize",
              status_d == HTTPStatus.OK and bool(d.session), f"status={status_d}")
        _, result, out = b.call("login", {"username": "b",
                                          "password": PASSWORD})
        check("second login blocked by authenticated cap",
              result.get("isError") is True
              and "too many sessions" in json.dumps(out), str(out)[:200])
        time.sleep(3.5)
        status, _, _ = b.rpc("ping")
        check("unauth session swept after short idle timeout",
              status == HTTPStatus.NOT_FOUND, f"status={status}")
        status, _, _ = a.rpc("ping")
        check("authenticated session survives unauth timeout",
              status == HTTPStatus.OK, f"status={status}")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # allowed_hosts: Host must match the list in every listen mode
    cfg11 = dict(base_config, port=19488, allowed_hosts=["127.0.0.1"])
    proc, cfg_path = start_server(binary, cfg11)
    try:
        c = Client(19488)
        status, _ = c.initialize()
        check("allowed_hosts matching Host ok",
              status == HTTPStatus.OK and bool(c.session), f"status={status}")
        c = Client(19488, {"Host": "localhost:19488"})
        status, _ = c.initialize()
        check("allowed_hosts loopback Host not in list 403",
              status == HTTPStatus.FORBIDDEN and not c.session, f"status={status}")
        body = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
        check("allowed_hosts missing Host HTTP/1.0 403", raw_http_status(
            19488, b"POST /mcp HTTP/1.0\r\nContent-Length: %d\r\n\r\n"
            % len(body) + body) == HTTPStatus.FORBIDDEN)
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Plain external with allowed_hosts (recommended pairing)
    cfg12 = dict(base_config, port=19489, listen_address="0.0.0.0",
                 allow_plain_external=True,
                 allowed_hosts=["allowed.example"])
    proc, cfg_path = start_server(binary, cfg12)
    try:
        c = Client(19489, {"Host": "allowed.example:19489"})
        status, _ = c.initialize()
        check("allowed_hosts external matching Host ok",
              status == HTTPStatus.OK and bool(c.session), f"status={status}")
        c = Client(19489, {"Host": "other.example:19489"})
        status, _ = c.initialize()
        check("allowed_hosts external foreign Host 403",
              status == HTTPStatus.FORBIDDEN and not c.session, f"status={status}")
        c = Client(19489)
        status, _ = c.initialize()
        check("allowed_hosts external IP Host not in list 403",
              status == HTTPStatus.FORBIDDEN and not c.session, f"status={status}")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Frame-count cap: multi has 5 frames, cap 2 rejects the open
    cfg13 = dict(base_config, port=19490, max_capture_frames=2)
    proc, cfg_path = start_server(binary, cfg13)
    try:
        c = Client(19490)
        c.initialize()
        c.call("login", {"username": "cap", "password": PASSWORD})
        _, result, out = c.call("open_capture", {
            "path": multi, "protocol": "NW_2026"})
        check("max_capture_frames cap rejects open_capture",
              result.get("isError") is True
              and "max_capture_frames" in json.dumps(out),
              str(out)[:200])
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Memory budget: a 1 KiB estimate budget rejects any real capture
    cfg14 = dict(base_config, port=19491, max_capture_memory_bytes=1024)
    proc, cfg_path = start_server(binary, cfg14)
    try:
        c = Client(19491)
        c.initialize()
        c.call("login", {"username": "cap", "password": PASSWORD})
        _, result, out = c.call("open_capture", {
            "path": multi, "protocol": "NW_2026"})
        check("max_capture_memory_bytes budget rejects open_capture",
              result.get("isError") is True
              and "max_capture_memory_bytes" in json.dumps(out),
              str(out)[:200])
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Periodic same-fingerprint path: gap split + per-trace hop cap
    cfg15 = dict(base_config, port=19492)
    proc, cfg_path = start_server(binary, cfg15)
    try:
        c = Client(19492)
        c.initialize()
        c.call("login", {"username": "path", "password": PASSWORD})
        _, result, out = c.call("open_capture", {
            "path": periodic, "protocol": "NW_2026"})
        check("periodic capture opens 75 frames",
              result.get("isError") is False
              and out.get("frame_count") == 75
              and out.get("estimated_memory_bytes", 0) > 0,
              str(out)[:200])
        _, result, ana = c.call("analyze_capture", {
            "sections": ["path"], "index": 1})
        trace = ana.get("path", {}).get("trace", {})
        hops = trace.get("hops", [])
        check("path hop cap 64 first/last 32 omitted 6 incomplete",
              result.get("isError") is False
              and trace.get("hops_total") == 70
              and len(hops) == 64
              and trace.get("hops_truncated") is True
              and trace.get("hops_omitted") == 6
              and trace.get("complete_evidence") is False
              and hops[0].get("index") == 1
              and hops[31].get("index") == 32
              and hops[32].get("index") == 39
              and hops[-1].get("index") == 70,
              str(trace)[:200])
        _, result, ana = c.call("analyze_capture", {
            "sections": ["path"], "index": 75})
        trace = ana.get("path", {}).get("trace", {})
        check("path gap over 30s splits periodic trace",
              result.get("isError") is False
              and trace.get("hops_total") == 5
              and len(trace.get("hops", [])) == 5
              and trace.get("hops_truncated") is False
              and trace.get("hops_omitted") == 0
              and trace.get("complete_evidence") is True,
              str(trace)[:200])
        _, result, ana = c.call("analyze_capture", {"sections": ["path"]})
        traces = ana.get("path", {}).get("traces", [])
        check("path default traces bounded per trace",
              result.get("isError") is False
              and ana.get("path", {}).get("multi_hop_traces_total") == 2
              and all(len(t.get("hops", [])) <= 64 for t in traces),
              str(ana.get("path", {}))[:200])
        # Slow periodic (3.5 s apart): duration cap splits into
        # 2-hop segments despite no >30 s gap.
        _, result, out = c.call("open_capture", {
            "path": slow_periodic, "protocol": "NW_2026"})
        _, result, ana = c.call("analyze_capture", {
            "sections": ["path"], "index": 1})
        trace = ana.get("path", {}).get("trace", {})
        check("path 5s duration cap splits slow periodic trace",
              result.get("isError") is False
              and trace.get("hops_total") == 2
              and abs(trace.get("end_to_end_ms", 0) - 3500) < 100,
              str(trace)[:200])
        _, result, ana = c.call("analyze_capture", {"sections": ["path"]})
        check("path slow periodic segments counted",
              result.get("isError") is False
              and ana.get("path", {}).get("multi_hop_traces_total") == 5,
              str(ana.get("path", {}))[:200])
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Shared memory budget: tiny global total rejects even though the
    # per-capture budget is the default 1 GiB.
    cfg16 = dict(base_config, port=19493,
                 max_total_capture_memory_bytes=1024)
    proc, cfg_path = start_server(binary, cfg16)
    try:
        c = Client(19493)
        c.initialize()
        c.call("login", {"username": "cap", "password": PASSWORD})
        _, result, out = c.call("open_capture", {
            "path": multi, "protocol": "NW_2026"})
        check("max_total_capture_memory_bytes budget rejects open",
              result.get("isError") is True
              and "max_total_capture_memory_bytes" in json.dumps(out),
              str(out)[:200])
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Spill-to-disk vs all-memory: identical tool output. The spill
    # server gets an explicit spill_dir with a planted stale file
    # (dead owner pid) that startup cleanup must remove.
    # Frames carry no absolute time, so epoch_ms anchors at parse
    # time and legitimately differs between the two parses; zero
    # timestamp fields before comparing, everything else must be
    # byte-identical between spill and all-memory modes.
    def normalize_epochs(obj):
        if isinstance(obj, dict):
            return {k: (0 if k.endswith("epoch_ms")
                        or k == "last_seen_ms"
                        else normalize_epochs(v))
                    for k, v in obj.items()}
        if isinstance(obj, list):
            return [normalize_epochs(v) for v in obj]
        return obj

    spill_dir = tempfile.mkdtemp(prefix="mcp-smoke-spill-")
    stale = os.path.join(spill_dir, "spill-2147483646-dead.spill")
    with open(stale, "wb") as f:
        f.write(b"stale")
    cfg17 = dict(base_config, port=19494, spill_to_disk=True,
                 spill_dir=spill_dir)
    proc, cfg_path = start_server(binary, cfg17)
    spill_trees = []
    spill_open = {}
    spill_rest = {}
    try:
        check("stale spill file cleaned at startup",
              not os.path.exists(stale))
        c = Client(19494)
        c.initialize()
        c.call("login", {"username": "spill", "password": PASSWORD})
        _, result, spill_open = c.call("open_capture", {
            "path": spill_big, "protocol": "NW_2026"})
        spill_files = [os.path.join(spill_dir, n)
                       for n in os.listdir(spill_dir)]
        check("spill file exists while capture open, size matches",
              result.get("isError") is False
              and spill_open.get("frame_count") == 600
              and spill_open.get("spill_bytes", 0) > 0
              and len(spill_files) == 1
              and os.path.getsize(spill_files[0])
              == spill_open.get("spill_bytes")
              and (os.name == "nt"
                   or oct(os.stat(spill_files[0]).st_mode)[-3:] == "600"),
              str(spill_open)[:200])
        for i in range(1, 601):
            _, _, tree = c.call("get_frame_tree", {"index": i})
            spill_trees.append(json.dumps(
                normalize_epochs(tree), sort_keys=True).encode())
        _, _, spill_rest["summary"] = c.call("capture_summary")
        _, _, spill_rest["query"] = c.call(
            "query_frames", {"filter": "sof", "limit": 1000})
        _, _, spill_rest["topology"] = c.call("get_topology")
        _, _, spill_rest["anomalies"] = c.call(
            "list_anomalies", {"limit": 1000})
        _, _, spill_rest["analyze"] = c.call("analyze_capture")
        c.call("logout")
        deadline = time.time() + 5
        while time.time() < deadline and os.listdir(spill_dir):
            time.sleep(0.1)
        check("spill file removed after logout releases capture",
              os.listdir(spill_dir) == [],
              str(os.listdir(spill_dir)))
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    cfg18 = dict(base_config, port=19495, spill_to_disk=False)
    proc, cfg_path = start_server(binary, cfg18)
    try:
        c = Client(19495)
        c.initialize()
        c.call("login", {"username": "mem", "password": PASSWORD})
        _, result, mem_open = c.call("open_capture", {
            "path": spill_big, "protocol": "NW_2026"})
        mem_trees = []
        for i in range(1, 601):
            _, _, tree = c.call("get_frame_tree", {"index": i})
            mem_trees.append(json.dumps(
                normalize_epochs(tree), sort_keys=True).encode())
        check("spill vs no-spill get_frame_tree identical all 600 frames",
              result.get("isError") is False
              and mem_open.get("spill_bytes") == 0
              and spill_trees == mem_trees)
        mem_rest = {}
        _, _, mem_rest["summary"] = c.call("capture_summary")
        _, _, mem_rest["query"] = c.call(
            "query_frames", {"filter": "sof", "limit": 1000})
        _, _, mem_rest["topology"] = c.call("get_topology")
        _, _, mem_rest["anomalies"] = c.call(
            "list_anomalies", {"limit": 1000})
        _, _, mem_rest["analyze"] = c.call("analyze_capture")
        # estimated_memory_bytes/spill_bytes legitimately differ by mode
        for rest in (spill_rest, mem_rest):
            rest["summary"].pop("estimated_memory_bytes", None)
            rest["summary"].pop("spill_bytes", None)
        check("spill vs no-spill summary/query/topology/anomalies/"
              "analyze identical",
              normalize_epochs(spill_rest) == normalize_epochs(mem_rest))
        check("spill index estimate far below all-memory estimate",
              0 < spill_open.get("estimated_memory_bytes", 0)
              < mem_open.get("estimated_memory_bytes", 0) // 4,
              f"spill={spill_open.get('estimated_memory_bytes')} "
              f"mem={mem_open.get('estimated_memory_bytes')}")
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Spill quota: tiny max_spill_bytes rejects the open; the server
    # creates a missing spill_dir with owner-only permissions.
    quota_spill_dir = os.path.join(capture_dir, "quota-spill")
    cfg19 = dict(base_config, port=19496, spill_to_disk=True,
                 spill_dir=quota_spill_dir, max_spill_bytes=1024)
    proc, cfg_path = start_server(binary, cfg19)
    try:
        check("spill_dir created owner-only",
              os.path.isdir(quota_spill_dir)
              and (os.name == "nt"
                   or oct(os.stat(quota_spill_dir).st_mode)[-3:] == "700"))
        c = Client(19496)
        c.initialize()
        c.call("login", {"username": "quota", "password": PASSWORD})
        _, result, out = c.call("open_capture", {
            "path": multi, "protocol": "NW_2026"})
        check("max_spill_bytes quota rejects open_capture",
              result.get("isError") is True
              and "max_spill_bytes" in json.dumps(out)
              and os.listdir(quota_spill_dir) == [],
              str(out)[:200])
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        os.unlink(cfg_path)

    # Plain HTTP on external address must refuse to start
    proc = subprocess.run(
        [binary, "--listen", "0.0.0.0", "--port", "19479",
         "--password", PASSWORD, "--allow-dir", sample_dir],
        capture_output=True, text=True, timeout=15)
    check("plain external bind refused", proc.returncode != 0,
          proc.stderr[:200])

    print(f"SMOKE RESULT: {CHECKS - len(FAILURES)}/{CHECKS} passed")
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
