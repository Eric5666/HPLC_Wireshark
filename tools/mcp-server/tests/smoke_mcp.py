#!/usr/bin/env python3
"""Smoke test for hplc_mcp_server (milestones 1+2).

Starts the server on loopback with a test password and an allowed
directory containing a sample NW capture, then drives it over MCP
Streamable HTTP: initialize, tools/list, login gate, wrong password,
login, open_capture, capture_summary, query_frames, get_frame_tree,
second-session isolation, path whitelist, logout, protocol errors,
blacklist/whitelist enforcement, plain-external bind refusal.

Usage: smoke_mcp.py [path-to-hplc_mcp_server] [repo-root]
Defaults: ../../../../mcp-build/hplc_mcp_server is NOT assumed; pass the
binary path explicitly or set HPLCMCP_BIN. Repo root defaults to the
repository containing this script.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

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
    def __init__(self, port):
        self.url = f"http://127.0.0.1:{port}/mcp"
        self.session = None
        self.next_id = 0

    def raw(self, method, body=None, session="keep"):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json, text/event-stream")
        sid = self.session if session == "keep" else session
        if sid:
            req.add_header("Mcp-Session-Id", sid)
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


def start_server(binary, config):
    fd, cfg_path = tempfile.mkstemp(suffix=".json", prefix="mcp-smoke-")
    with os.fdopen(fd, "w") as f:
        json.dump(config, f)
    proc = subprocess.Popen(
        [binary, "--config", cfg_path],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    port = config["port"]
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early: {proc.stderr.read()}")
        try:
            c = Client(port)
            status, _ = c.initialize()
            if status == 200:
                return proc, cfg_path
        except Exception:
            time.sleep(0.2)
    raise RuntimeError("server did not come up")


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
              status == 200 and bool(alice.session), f"status={status}")
        check("initialize protocolVersion negotiated",
              doc.get("result", {}).get("protocolVersion") == "2025-06-18")
        status, _, _ = alice.notify("notifications/initialized")
        check("notifications/initialized 202", status == 202, f"status={status}")

        status, _, doc = alice.rpc("tools/list")
        names = [t["name"] for t in doc.get("result", {}).get("tools", [])]
        check("tools/list has 10 tools",
              names == ["login", "logout", "open_capture", "capture_summary",
                        "query_frames", "get_frame_tree",
                        "get_context_frames", "get_topology",
                        "list_anomalies", "search_protocol_docs"], str(names))

        _, result, _ = alice.call("capture_summary")
        check("tool before login rejected", result.get("isError") is True)

        _, result, _ = alice.call("login", {"username": "alice",
                                            "password": "wrong"})
        check("login wrong password rejected", result.get("isError") is True)

        _, result, out = alice.call("login", {"username": "alice",
                                              "password": PASSWORD})
        check("login ok", result.get("isError") is False
              and out.get("username") == "alice", str(out))

        _, result, out = alice.call("open_capture", {
            "path": multi, "protocol": "NW_2026"})
        frame_count = out.get("frame_count", 0)
        check("open_capture frames==5", result.get("isError") is False
              and frame_count == 5, str(out))
        check("open_capture counts add up",
              out.get("accepted", -1) + out.get("rejected", -1) == frame_count)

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
        _, result, summary = alice.call("capture_summary")
        check("first handle unaffected", summary.get("frame_count") == frame_count)

        # Protocol-level errors
        status, _, _ = alice.raw("GET")
        check("GET /mcp 405", status == 405, f"status={status}")
        ghost = Client(19477)
        status, _, _ = ghost.raw("POST", {"jsonrpc": "2.0", "id": 1,
                                          "method": "ping"},
                                 session="no-such-session")
        check("unknown session 404", status == 404, f"status={status}")
        status, _, doc = alice.rpc("no/such-method")
        check("unknown method JSON-RPC error", "error" in doc)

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
