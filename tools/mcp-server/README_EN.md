# HPLC_Wireshark MCP Server

Standalone tool exposing HPLC_Wireshark capture analysis as an MCP server
for agents. It ships with the main program (same directory) and can be
launched from its Tools menu, or run standalone. The admin web page is
served by the tool itself (`/admin`); the main program opens that page.

## Shape and security rules

- Transport: MCP Streamable HTTP (official), endpoint `POST /mcp`.
  `initialize` issues `Mcp-Session-Id`; later requests must carry it.
  `DELETE /mcp` ends the session; `GET /mcp` returns 405 in v1
  (no server-initiated stream).
- Login: two ways. (1) Call the `login` tool (username + shared
  connection password) after connecting. (2) Header auto-login (magpie
  unified entry, see below): `initialize` carries
  `X-Hplc-Password: <connection password>` (direct clients may
  also use `Authorization: Bearer <connection password>`) plus
  `X-Hplc-User: <username>` (default `magpie`); the session starts
  logged in, no `login` call needed. Both paths share the same checks:
  rate limiting, black/whitelist, constant-time hash compare; a wrong
  header password returns 401 and counts toward the rate limit. Header
  passwords are accepted only over TLS or from a loopback peer, never
  in plain text to external peers. Each session is an isolated handle:
  opened captures do not interfere across users, and concurrent calls
  are independent. The same file+protocol parse result is shared via
  cache.
- Black/whitelist: blacklist empty by default, whitelist off by default;
  entries are usernames or IPs (exact match), checked at login.
- External exposure: non-loopback listening requires TLS (PEM cert+key,
  RSA or EC key), i.e. both the admin page and MCP must run over HTTPS;
  plain HTTP is loopback-only unless `--insecure-allow-plain-external`
  (trusted-LAN debugging only).
- Host/Origin validation (DNS-rebinding defense): `/mcp` and `/admin*`
  are always checked, violations get 403. A loopback listener accepts
  only loopback Host/Origin with the listen port; a non-loopback
  listener requires Origin to match Host (same host and port). Admin
  write requests additionally check Referer the same way, on top of the
  custom request header and SameSite=Strict cookie (CSRF defense).
  Optional `allowed_hosts` (hostnames/IPs, optional `:port`): when
  non-empty, the Host header must match the list in every listen mode
  (a missing Host is rejected too), on top of the loopback rule.
  Strongly recommended together with plain external listening
  (`allow_plain_external`) to narrow reachable Host names to your own
  domain/IP.
- Parse concurrency: at most 4 uncached `open_capture` parses run at once;
  excess calls fail with an error asking to retry. On SIGTERM/SIGINT
  (on Windows also console CTRL_BREAK/CTRL_C/CTRL_CLOSE; the main
  program's Stop sends CTRL_BREAK) the process stops listening, drops
  connections, then waits for in-flight parses to finish before
  exiting.
- File scope: `open_capture` only reads files under `allowed_dirs`.
- Spill-to-disk storage (on by default): with `spill_to_disk` true,
  parsing streams and memory keeps only a compact frame index
  (about 100 B per frame plus search text/summary); heavy data
  (field trees, raw bytes) is handed in blocks of 256 frames to a
  dedicated writer thread (bounded queue with backpressure) that
  compresses and writes the temporary spill file in parallel with
  parsing; a write error fails the open. The index pre-stores each
  frame's maximum severity and MSDU fingerprint hash, so analysis
  and anomaly scans read only the index without decompressing
  blocks; tools scan the index or read
  blocks on demand (32-block LRU decode cache). All eleven tools
  return the same output as the all-memory mode (`open_capture` /
  `capture_summary` additionally report `spill_bytes`, and
  `estimated_memory_bytes` is the index estimate). `spill_dir`
  selects the spill directory (empty = `hplc-mcp-spill` under the
  system cache location; created owner-only 0700, files 0600;
  stale spill files whose owner process is gone are cleaned at
  startup; a spill file lives as long as the shared capture and
  is deleted when the last handle releases it, delete-on-close on
  Windows). `max_spill_bytes` caps one capture's spill file
  (default 8 GiB, <= 0 unlimited; exceeding it fails the open).
  Setting `spill_to_disk` false restores the old all-memory path
  (entries fully resident, measured about 16 KB per frame).
- Capacity caps (configurable): `max_capture_bytes` per-capture file
  size limit (default 512 MiB, larger files are refused; lower it
  when spill is off, since large files then live fully in RAM),
  `max_capture_frames` per-capture frame limit (default 2000000),
  `max_capture_memory_bytes` per-capture resident-memory estimate
  budget (default 1 GiB; counts only the frame index plus search
  text when spilling, all entries when not; parsing aborts with
  an error when the estimate crosses it, no partial result),
  `max_total_capture_memory_bytes` shared parsed-memory budget
  (default 2 GiB, same caliber, total estimate across the 4
  concurrent parses and resident captures; reserved atomically
  during parsing, released when a capture is dropped; any of
  these set <= 0 disables that cap),
  `max_connections` simultaneous connections (default 128),
  `max_sessions` authenticated MCP sessions (default 256; login /
  header-login `initialize` returns 503 when full). Unauthenticated
  sessions do not consume that cap; they have a per-IP cap
  `max_unauth_sessions_per_ip` (default 16) and a short idle timeout
  `unauth_session_idle_timeout_sec` (default 60 s).
- Password storage: salted PBKDF2-HMAC-SHA256; legacy unsalted SHA-256
  hashes still log in and are upgraded in place on success. Slow-hash
  verification runs on worker threads, never blocking the event loop;
  successful verifications are cached in-process, so repeat checks of
  the same password (header auto-login `initialize`) cost one SHA-256
  plus a constant-time compare.
- Login rate limit: repeated failures from one IP lock it out
  (default 5 failures / 60 s).
- All tools are read-only; frame references use 1-based index, matching
  the GUI row numbers.

## magpie unified entry

Distribute this service to every agent through magpie's Library/router:

1. In magpie Library (Library -> MCP) add a URL server named
   `hplc-wireshark`, URL `http://127.0.0.1:9477/mcp` (adjust to the
   actual listen address).
2. Add headers to the entry: `X-Hplc-Password: <connection
   password>` and `X-Hplc-User: <agent name>`. Use a distinct username
   per agent (claude, codex, copilot) so the admin page, audit log and
   black/whitelist can tell them apart. Use `X-Hplc-Password` in the
   Library entry, not `Authorization: Bearer`: distributed through
   magpie, Authorization breaks the Codex handshake (send failure),
   while `X-Hplc-Password` passes on Claude, Codex and Copilot;
   `Authorization: Bearer` is for direct clients only.
3. Tick the agents that should get it; optionally turn on the MCP
   router so each agent sees a single magpie entry (tool names get a
   server prefix, some agents use on-demand tool lookup). After
   restarting the agents they connect already logged in and can call
   tools directly, no password prompt to paste.

Notes: the connection password lives in magpie's config; update the
Library headers when you change it. With the router on, anyone holding
the magpie gateway key can call every Library server; keep the key
private. Non-loopback deployments need TLS; header passwords in plain
text to external peers are refused.

## Tools

| Tool | Description |
|---|---|
| `login(username, password)` | Log in, binding the user to this handle |
| `logout()` | Log out and release this handle's capture |
| `open_capture(path, protocol)` | Open and parse a capture; protocol is required: `GW_2022`/`GW_2026`/`NW_2021`/`NW_2026` (files carry no protocol id). Returns frame count, time range, distributions |
| `capture_summary()` | Summary of this handle's capture: totals, accepted/rejected, red frames, distributions |
| `query_frames(filter, offset, limit)` | Display-filter query (same syntax as the GUI: `\|` or, `&` and, frame-type keywords, `sta-<tei>`, MAC pattern, substring), paged frame rows |
| `get_frame_tree(index)` | MSDU/beacon field trees (name/value/severity/rel_start/rel_len/children) plus MPDU scalars; FCH/MPDU bit-field tree not included yet |
| `get_context_frames(index, before, after)` | Rows around a center frame (same row shape as query), clamped to file bounds |
| `get_topology()` | Topology of this handle's capture: per-NID nodes (TEI/MAC/parent/role/online), pending joiners, anomaly aggregates |
| `list_anomalies(offset, limit)` | Anomalous frames: red / rejected with reason / severity>=2 nodes, paged with total |
| `analyze_capture(sections, bucket_seconds, limit, index, src_tei, dst_tei)` | One-shot analysis; sections selects statistics/conflicts/path (default all). statistics: success rates (overall/per type/per station/ACK rx), broadcast and beacon count with period mean/median/jitter/missing-period estimate, nodes per topology level, neighbor-count distribution, time buckets. conflicts: inferred suspect windows per time bucket from bad-frame rate, ACK failure rate and retransmission estimate, with evidence frame indices (inference, not direct collision measurement; retransmission = SOF re-send flag or same src TEI + MSDU seq + summary repeated within 10 s). path: matches the same MSDU across hops by fingerprint (body hash + orig src/dst TEI + seq) for per-hop times and end-to-end duration; query by frame index or orig TEI pair, default recent multi-hop traces; identical periodic payloads share a fingerprint, so traces split on >30 s gaps, >5 s segment duration, a source TEI reappearing, or route_hops_left rising; at most 64 hops returned per trace (first/last 32, hops_omitted counts the middle, complete_evidence=false when truncated); read hop TEIs and route_hops_left with timestamps |
| `search_protocol_docs(query, limit)` | Search your own protocol documents (md under configured `docs_dir`; none shipped, returns empty hits plus a note when unset/missing, no error); returns doc path, line, excerpt |

## Admin web page

Same port, `/admin`, separate admin password (`admin_password_hash`;
disabled with a log line when unset). Functions: session list (username,
IP, connect/last-activity time, status, open capture, handle), kick,
change connection password, change admin password,
blacklist (saving disconnects matching sessions), whitelist toggle and
entries (enabling disconnects non-listed sessions). Defaults: whitelist
off, blacklist empty. Password changes require the old password:
changing the connection password disconnects all existing MCP sessions
(they must log in again with the new password); changing the admin
password invalidates other admin cookies, keeping the current one.
Changes are written back to the config file
atomically (in-memory only with a page warning when no config path is
known); hashes are never returned. The main program passes a one-time
ticket via the `HPLC_MCP_ADMIN_TICKET_FILE` environment variable
(0600 ticket file, deleted after reading; single use, 5 minutes; a
wrong attempt does not invalidate the real ticket but counts toward
the rate limit) so the page opens already logged in. The page is
bilingual (zh/en toggle, default from config `language`).

## Main-program launching and packaging

Main program Tools menu: start/stop the MCP server, open the admin page,
copy the agent setup prompt. After a successful start a standardized
prompt (endpoint/login/usage rules) pops up; paste it to your agent and
it adds and connects to the service by itself. The menu entry reopens it
anytime. First run generates the config (`mcp_server.json` in the
writable config dir): both the connection and admin passwords default to
`admin` on first run (stated in the dialog; change them on the admin
page — after a change the new password applies, and deleting the hash
resets back to the default `admin`), embedded directly in the setup
prompt, hashes only in the file; loopback 9477 and the Documents
directory allowed by default. An
externally started server is not taken over (admin page only); quitting
the main program stops a server it started. The Windows installer and
the Linux tarball/AppImage ship `hplc_mcp_server` next to the main
program. No protocol documents are shipped (neither md extracts nor
pdf originals); `search_protocol_docs` works only when you point
`docs_dir` in the config at your own document directory (md),
empty by default; when unset the tool returns empty hits plus a
note instead of an error.

## Build

```bash
mkdir build-mcp && cd build-mcp
qmake ../tools/mcp-server/mcp_server.pro CONFIG+=release
make -j4
```

Links only Qt Core/Network/SerialPort, no Gui/Widgets (SerialPort only
because the ReaderWorker header references its types).

## Run

```bash
# Hash a password for the config file
./hplc_mcp_server --hash-password 'your-password'
# Start from config
./hplc_mcp_server --config config.json
# Or direct CLI start (local debugging)
./hplc_mcp_server --listen 127.0.0.1 --port 9477 \
    --password 'your-password' --allow-dir /path/to/captures
```

See `config.example.json` for fields. The plain `password` field is for
local debugging only; use `password_hash` in real deployments.

## Known limits

- Parse results sit in a shared weak-ref cache: with spill on,
  memory grows only with the frame index (about 100 B per frame
  plus text) and heavy data lives in the spill file (see
  spill-to-disk above), bounded by the `max_spill_bytes` quota;
  with spill off everything is resident (about 16 KB per frame)
  and the file-size, frame-count and memory-estimate caps are
  the OOM guard. The plugin `dissect_fields` tree is neither kept
  resident nor spilled (this tool runs only the built-in parsers,
  where it is always empty and no tool consumes it; it is dropped
  at parse time).
- No server-initiated stream (GET 405); batch requests unsupported
  (removed in MCP 2025-06-18).
- Black/whitelist matching is exact (no CIDR); TLS keys are RSA or EC;
  admin sessions idle out after 30 minutes.
- Parser message language is process-global (config `language`: en/zh),
  fixed at startup.
