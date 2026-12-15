# HPLC_Wireshark MCP Server

Standalone tool exposing HPLC_Wireshark capture analysis as an MCP server
for agents. It can be launched by the main program (later phase) or run
standalone. The admin web page is phase 2; configuration is a JSON file
for now.

## Shape and security rules

- Transport: MCP Streamable HTTP (official), endpoint `POST /mcp`.
  `initialize` issues `Mcp-Session-Id`; later requests must carry it.
  `DELETE /mcp` ends the session; `GET /mcp` returns 405 in v1
  (no server-initiated stream).
- Login: call the `login` tool (username + shared connection password)
  before any other tool. Each session is an isolated handle: opened
  captures do not interfere across users, and concurrent calls are
  independent. The same file+protocol parse result is shared via cache.
- Black/whitelist: blacklist empty by default, whitelist off by default;
  entries are usernames or IPs (exact match), checked at login.
- External exposure: non-loopback listening requires TLS (PEM cert+key);
  plain HTTP is loopback-only unless `--insecure-allow-plain-external`.
- File scope: `open_capture` only reads files under `allowed_dirs`.
- Login rate limit: repeated failures from one IP lock it out
  (default 5 failures / 60 s).
- All tools are read-only; frame references use 1-based index, matching
  the GUI row numbers.

## Tools (milestone 1)

| Tool | Description |
|---|---|
| `login(username, password)` | Log in, binding the user to this handle |
| `logout()` | Log out and release this handle's capture |
| `open_capture(path, protocol)` | Open and parse a capture; protocol is required: `GW_2022`/`GW_2026`/`NW_2021`/`NW_2026` (files carry no protocol id). Returns frame count, time range, distributions |
| `capture_summary()` | Summary of this handle's capture: totals, accepted/rejected, red frames, distributions |
| `query_frames(filter, offset, limit)` | Display-filter query (same syntax as the GUI: `\|` or, `&` and, frame-type keywords, `sta-<tei>`, MAC pattern, substring), paged frame rows |
| `get_frame_tree(index)` | MSDU/beacon field trees (name/value/severity/rel_start/rel_len/children) plus MPDU scalars; FCH/MPDU bit-field tree not included in v1 |

Later phases: context frames, topology query, anomaly list, protocol
document search, admin web page (session management, kick, password
change, black/whitelist editing), main-program launching and packaging.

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

## Known limits (milestone 1)

- Parse results live in memory (shared weak-ref cache); memory grows
  with frame count. No disk paging yet.
- No server-initiated stream (GET 405); batch requests unsupported
  (removed in MCP 2025-06-18).
- Password/black/whitelist changes need a config edit and restart;
  online management (kick etc.) comes with the admin web page.
- Parser message language is process-global (config `language`: en/zh),
  fixed at startup.
