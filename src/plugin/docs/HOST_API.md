# Plugin Host-Control API Contract (v1)

This document is the single source of truth for how scripts control the
host (main window) and how the host notifies scripts about frame selection.
Any new `host.*` API must be agreed here before implementation.

## 1. Design conventions

- **Namespace**: script-to-host calls live on the `host` object
  (`host.jumpToFrame(42)`). Host-to-script callbacks are top-level
  functions the script may define (`on_frame_selected(...)`); if the
  script does not define one, the host silently ignores it.
- **Naming**: `host.*` methods are camelCase (`jumpToFrame`);
  `frame.*` fields are camelCase too. Callback names follow the
  `on_<event>` pattern.
- **Threading**: script code runs on a worker thread. All `host.*`
  calls are fire-and-forget: they are queued to the GUI thread, the
  script never blocks, and **no return value is delivered** back to the
  script. Any data the script needs from the host must come from the
  frame object or a host-to-script callback.
- **Errors**: invalid arguments are ignored silently (no exception in
  the script). Host logs the misuse; the script keeps running.
- **Versioning**: `plugin.json` carries `api_version`, the **minimum**
  host api the plugin requires (minimum-supported-version rule, same
  as the wire contract in `PROTOBUF_IPC.md`): a host with api >= the
  declared value loads the plugin, with no upper bound, and host
  evolution must keep old plugins working. Host-Control v1 is
  `api_version: 1`; new `host.*` methods and callbacks are additive
  only (new names, trailing optional arguments), never renames or
  semantic changes. A plugin requiring a newer host is rejected with
  a message naming both versions.

## 2. Script → host (`host.*`)

### `host.jumpToFrame(frameIndex: number): void` — implemented

Request the main window to jump to a decoded frame.

- `frameIndex` is the 1-based decoded frame number (the same value as
  `frame.index` delivered to `parse(frame)`).
- Effect: the frame is selected in the packet list, the list is centered
  on it, and the detail pane shows it. If a display filter is active, it
  is cleared first so the target frame is reachable.
- Invalid index (`< 1`, or beyond the decoded frame count): silently
  ignored, no error is thrown to the script.
- Implemented in-process via
  `IPluginBackend::HostJumpCallback` → `PluginWorker` →
  `LocalPluginEngine` → `MainWindow::jump_packet_to_frame`.
  The standalone `bplc-plugin-host` process has no back-channel to the
  main window yet: in that mode the call is accepted and logged but does
  not move the UI (limitation, see §5).

```js
// topo.js: double-click a frame record in the bottom log
on_dblclick(recordFrame) { host.jumpToFrame(recordFrame); }
```

```lua
-- diag.lua: same contract, same name
host.jumpToFrame(42)
```

### `host.getSetting(key: string, defaultValue?: any): any` — implemented

Read this plugin's own setting, declared in `plugin.json` `"settings"`
and edited by the user in the Marketplace dialog's *Settings* tab.

- Values are persisted as `<plugin-dir>/settings.json` (`{key: value}`).
- If the key is absent (or `settings.json` does not exist), `defaultValue`
  is returned (or `undefined`/`nil` when omitted).
- Types are preserved: boolean / number / string come back as the same
  type in JS and Lua.
- The file is read on every call; edits in the dialog take effect on the
  next `parse` without reloading the plugin.

```js
const maxNodes = host.getSetting("max_nodes", 200);   // number
const showLabels = host.getSetting("show_labels", true); // boolean
```

```lua
local fmt = host.getSetting("format", "pdf")  -- string
```

### `host.getEnv(name: string): string` — implemented

Read a host-provided common environment variable. Unknown names return
`""`. The full list is shown in the Marketplace dialog's *Environment*
tab; current variables:

| Name | Meaning |
|---|---|
| `BPLC_APP_VERSION` | Host app version, e.g. `1.3.0` |
| `BPLC_API_VERSION` | Plugin API version, currently `1` |
| `BPLC_PLUGIN_DIR` | Absolute path of this plugin's directory |
| `BPLC_DATA_DIR` | Host app-data root (`QStandardPaths::AppDataLocation`) |
| `BPLC_LANG` | UI language: `zh` or `en` (follows the app's language setting) |
| `BPLC_THEME` | UI theme: `dark` or `light` |

```js
const lang = host.getEnv("BPLC_LANG");  // "zh" | "en"
```

```lua
local dir = host.getEnv("BPLC_PLUGIN_DIR")
```

### `host.showTable(title, columns, rows): void` — implemented (JS only)

Ask the main window to pop up a table dialog. `columns` is a string
array, `rows` an array of string arrays. Lua has no equivalent yet.

### `host.sendPluginMessage(toName, topic, text): void` — implemented

Send a plugin-bus message to the plugin named `toName` (main-process
relay, see `PluginMessage` in `PROTOBUF_IPC.md`). `text` is UTF-8 on
the JS side; Lua strings are raw bytes. Limits: 512 KiB per message,
100 messages/second/sender; excess is dropped and counted. Unknown
target names are silently dropped.

## 3. Host → script (`on_*`)

### `on_frame_selected(frameIndex: number, forceHistory: boolean): void` — implemented

Notified when the user selects a frame in the main window's packet list.

- `frameIndex`: 1-based decoded frame number that was selected.
- `forceHistory`:
  - `true` — the frame was double-clicked; the plugin should freeze on
    the historical snapshot up to that frame, even if it is the latest
    decoded frame.
  - `false` — single click; selecting the latest frame returns the
    plugin to live mode, selecting an older frame freezes history.
- The host only calls this when the selection resolves to a valid
  decoded frame.

### `on_msdu_info(msdu): void` — implemented (subscribers only)

MsduInfo feed (A-1): called once per accepted frame with
`msdu.present == true`, only for plugins declaring
`"subscribe_msdu_info": true`. Best-effort, no reply; return quickly.
Undefined = silently ignored. The same broadcast reaches subscribers
whether a built-in or an external (Ext) parser produced the result;
`msdu.meta.protocol` bit `0x80` marks external origin.

Shape: the script proto bridge shape — every `MsduInfo` field from
the published `plugin_wire.proto`, camelCase (`msduSrcTei`,
`msduSrcMac` as a number, `teiMacPairs`, `topoExtraEvents`, ...),
plus `msdu.meta` with every `FrameMeta` field (`epochMs`,
`ntbTimestamp`, `arrivalUs`, `netId`, `channel`, `isRf`, `protocol`,
`accepted`, `sofKind`). `tree`/`msduBody` are always empty arrays
(the feed never carries the field tree or raw MSDU body). New proto
fields appear automatically.

Legacy feed names are kept as aliases on the same object, so old
scripts work unchanged. Where a legacy name collides with a bridge
name, the legacy representation wins:

| field | bridge shape | legacy alias (same object) |
|---|---|---|
| source/dest TEI, send type | `msduSrcTei`/`msduDstTei`/`msduSendType` (number) | `srcTei`/`dstTei`/`sendType` (number) |
| source/dest MAC | `msduSrcMac`/`msduDstMac` (number, 0 = unknown) | `srcMac`/`dstMac` (`"aa:bb:.."` string, `null`/`nil` = unknown) |
| station MAC | — (legacy wins) | `staMac` (string or `null`/`nil`) |
| learning pairs | `teiMacPairs`/`origSrcs`/`origDsts`: `{tei, mac}` | same keys, but `mac` is the string form (`null`/`nil` = 0) |
| topo event | `topoEvent`/`topoExtraEvents[]`: full `TopoEvent` fields | `kind` is the readable string (`"assocCnf"`); `ccoMac`/`senderMac` string-or-null; `nodes[].mac` string-or-null; `routes[]` also carries `child`/`parent`, `upRoutes[]` also `sta`/`nextHop` (bridge `tei`/`value` kept); `leaves` is a string array |
| no topo event | — (legacy wins) | `topoEvent` is `null`/`nil` when `kind` is OTHER — including `simple_head` channel-observation payloads riding in `topo_event`, which scripts therefore cannot see (process-out/native subscribers get them on the wire) |

### Other callbacks — implemented

- `on_parser_activated(active: boolean)`: this plugin's external
  parser became (`true`) / stopped being (`false`) the active parser.
  Only sent to `provides_windows` plugins; decided at selection time,
  not first frame. Open/close your own windows accordingly.
- `on_dissect_reset()`: new capture/replay/protocol switch/import;
  clear cross-frame state.
- `on_plugin_message(from, topic, text)`: plugin-bus message
  addressed to this plugin (`from` is the sender's manifest name,
  host-verified). JS `text` is UTF-8 decoded; Lua receives raw bytes.

## 4. Decoded frame object delivered to `parse(frame)` (v1 fields)

| field | type | meaning |
|---|---|---|
| `data` | bytes | unescaped payload |
| `rawWire` | bytes | original on-wire bytes |
| `arrivalUs` | number | capture timestamp (µs) |
| `index` | number | 1-based decoded frame number (0 = raw, undecodable) |
| `epochMs` | number | decoded frame time (epoch ms) |
| `topoEvent` | object\|null | topology event carried by this frame (null = none); display subset in legacy shape (`kind` readable string, MACs as `"aa:bb:.."` strings, `routes` as `{child,parent}`) — not the full feed `topoEvent` of §3 |
| `accepted` | boolean | whether the host accepted the frame |
| `rejectReason` | string | drop reason (`accepted=false`), empty otherwise |
| `msduPresent` | boolean | frame carries a complete (reassembled) MSDU |
| `msduSummary` | string | MSDU summary, e.g. `"MMeDiscoverNodeList"`, empty if none |
| `meta` | object | full `PhysicalMeta` from the published `plugin_wire.proto`, camelCase keys (`timestamp`, `channel`, `isRf`, `epochMs`, ...) |
| `mpdu` | object | full `MpduInfo` proto fields, camelCase (legacy `ok` plus `frameType`, `srcTei`, ..., `sofKind`, `sofStations`) |
| `msduState` | object | cross-frame reassembly state (`buffer` byte array, `receivedCount`, `expectedLen`, `complete`, `reasmProto`) |
| `filter` | object | `ParseFilter` proto fields (`allowSof`, `nidMask`, `teiList`, ...) |
| `displayContext` | object | `{rowIndex, nowMs}` host display-time context |

Script object shapes are driven by the published `.proto` descriptor
(snake_case field names become camelCase; `bytes` are number arrays;
enums are numbers, except `topoEvent.kind` which also accepts the
readable string). New proto fields appear automatically; unknown keys
in returned objects are ignored.

`parse(frame)` may additionally return:

- `msduState`: updated reassembly state, carried to the next frame
  (script parsers can now do cross-frame reassembly).
- `msdu`: `MsduInfo` proto fields (camelCase; legacy feed aliases
  `srcTei`/`dstTei`/`srcMac`/`dstMac`/`sendType` also accepted),
  including `teiMacPairs` learning pairs and `topoExtraEvents`.
  Unset scalar fields keep host sentinel defaults.
- `topoEvent`: one topology event (same shape as `frame.topoEvent`,
  `kind` string or number, MACs as `"aa:bb:.."` strings or numbers,
  `routes` as `{child,parent}` or `{tei,value}`); equivalent to
  `msdu.topoEvent`. This drives the host TOPO view and online counts
  exactly like a built-in parser event.
- `fields[]` nodes may carry `severity` (0 none, 1 hint, 2 warning,
  3 error). Field-tree nesting is capped at 64 levels in both JS and
  Lua; deeper trees are rejected with an error, the backend stays
  usable.
- `mpdu` may carry any `MpduInfo` proto field, not just the legacy
  four.

Graphics `on_event(type, x, y, button, modifiers, delta, width,
height)` gained trailing `width`/`height` arguments (resize size);
older scripts ignoring them are unaffected.

`mpdu` values are pass-through scalars from the host's own decoder:
plugins must not re-parse raw bytes for these fields. Full MSDU field
trees are intentionally *not* pushed per frame; on-demand detail fetch
is reserved (see §5).

## 5. Reserved (not yet implemented — do not ship against these)

- `host.getFrameDetail(frameIndex): void` → planned on-demand delivery
  of the full MSDU field tree for one frame (avoids pushing ~4.6 KB/frame
  unconditionally).
- `host.backToLive(): void` → planned; today TOPO's "Back to Live"
  button only resets plugin-side state.
- Out-of-process host control (`bplc-plugin-host` → main window) is
  pending; currently only the in-process `LocalPluginEngine` path moves
  the UI.

## 6. History

- v1 (2026-10-01): single decoded-frame entry, `index`/`epochMs`/
  `topoEvent`, `host.jumpToFrame`, `on_frame_selected`.
- v1 (2026-10-02): scalar pass-through added (`accepted`,
  `rejectReason`, host-decoded `mpdu`, `msduPresent`/`msduSummary`);
  JS side no longer re-parses MPDU bytes. Contract published in this file.
- v1 (2026-12-23): js/lua proto unification — full proto-shaped
  `meta`/`mpdu`/`msduState`/`filter`/`displayContext` in, `msduState`
  return, `msdu`/`topoEvent` return channel to TOPO, `severity`,
  64-level field-tree cap in JS. All additive; old scripts unchanged.
- v1 (2026-12-23): `on_msdu_info` moved to the script proto bridge
  shape with legacy feed aliases (§3); versioning restated as
  minimum-supported-version; `host.showTable`/`sendPluginMessage`,
  `BPLC_THEME` and the remaining `on_*` callbacks documented.
