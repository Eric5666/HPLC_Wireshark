# Plugin Marketplace

VS Code-style extension marketplace for BPLC STA Monitor.
Source: `src/plugin/market/` (`plugin_market.*` backend, `market_discovery.*`
official feed + community discovery with cache/fallback, `market_dialog.*` UI).

## Layout

```
+---------------------------------------------------------------+
| [search............]  [filter: All/Installed/Not installed]    |
+------------------------------+------------------------------+
| INSTALLED                    |  (icon) Display Name         |
|  card: name, author,          |  Author / version / category |
|  version, badge              |  [Install|Update] [Uninstall]|
| MARKETPLACE                  |  [x] Enabled                 |
|  card ...                    |  full description            |
|                              |  available versions          |
+------------------------------+------------------------------+
| status line                                               |
+---------------------------------------------------------------+
| [Install from file...] [Refresh]                  [Close] |
+---------------------------------------------------------------+
```

Entry point: **Plugins → Plugin marketplace** menu in the main window.

## Market feed

`market.json` (see `BPLC_Plugin_Market` repo):

```json
{
  "version": 1,
  "plugins": [{
    "name": "js-topo",
    "display_name": "...", "display_name_en": "...",
    "description": "...",  "description_en": "...",
    "category": "diagnosis | report | graphics | protocol",
    "author": "bplc",
    "readme_url": "https://raw.githubusercontent.com/.../readme/js-topo.md",
    "versions": [{
      "version": "1.1.0",
      "url": "https://.../js-topo-1.1.0.zip",
      "sha256": "<hex>",
      "size": 2400,
      "min_app_version": "1.3.0",
      "min_api_version": 1,
      "min_wire_version": 11,
      "updated_at": "2026-10-02",
      "platforms": ["linux-x86_64"]
    }]
  }]
}
```

- `readme_url`: README markdown rendered in the dialog's *README* tab
  (markdown via `QTextDocument`). For installed plugins the dialog prefers
  `<plugin-dir>/README.md` shipped inside the package, then falls back to
  this URL, then to the plain description.
- `updated_at`: per-version update date (ISO), shown as 更新时间/Updated.
- `platforms`: optional list of platform IDs this version supports
  (`linux-x86_64`, `linux-arm64`, `windows-x86_64`, `windows-arm64`,
  `macos-arm64`, `macos-x86_64`). The ID is `<os>-<arch>` of the host
  **build** (`plugin_host_platform()` in `common/plugin_manifest.h`):
  arch is `x86_64` or `arm64` (other architectures fall back to
  `QSysInfo::buildCpuArchitecture()`), so an x64 build running under
  emulation on Windows on ARM still reports `windows-x86_64`. The same
  key selects the per-platform `abi` entry below.
  Absent or empty = all platforms (script plugins). The client only
  offers/installs the newest version compatible with the running
  platform, shows the platform list in the detail panel, and hides
  market entries that have no compatible version at all. The plugin
  count reflects the filtered list.
  Native plugins ship one binary per platform inside the zip and use a
  platform-neutral manifest `entry` (bare library name); the native
  backend resolves it to `lib<entry>.so` (Unix) or `<entry>.dll`
  (Windows). An explicit filename entry (`*.so`/`*.dll`) still works
  as before.
- The dialog records the feed URL as the plugin's *source* (来源/Source)
  in `meta.json` at install time (`"file"` for install-from-file; the raw
  `market.json` URL for community plugins, shown as 未审核：owner/repo).

Default feed URL: `https://raw.githubusercontent.com/aron566/BPLC_Plugin_Market/main/market.json`.
Override for dev/test: env var `BPLC_MARKET_FEED_URL` (supports `file://`).

Market feed requests use the same `app/mirror_mode` and `app/mirror_list` strategy as application updates. In `auto` mode, China egress selects the first mirror that returns a valid feed (`plugins` JSON key); other regions use the origin URL, and failures fall back to the origin. The selected prefix also rewrites feed-provided README and package URLs for that feed. Non-HTTP(S) feeds (for example local `file://` test feeds) bypass mirror resolution.

**Mirror rule — 社区来源不走镜像，只走官方地址；镜像只用于官方 feed/聚合文件.**
Mirrors are used only for files of the official market repository: the
official `market.json` and the aggregated community catalog
(`dist/community.json`, see below). Community sources — a repository's raw
`market.json`, and the README / package URLs inside it — are always
requested from their own (origin) address, never through a mirror, because
a mirror could rewrite a feed and its `sha256` together. (Same approach as
magpie: third-party repositories are never mirrored.)

## Community plugins (GitHub topic discovery)

Besides the official feed, the marketplace discovers **community plugins**
from public GitHub repositories tagged with a topic (default
`bplc-plugin`). Source: `src/plugin/market/market_discovery.*`
(`MarketLoader`).

### Publishing a plugin (author guide)

1. Put your plugin packages (zip, see *Package format*) somewhere reachable
   over HTTP(S) — e.g. GitHub Releases of your repository.
2. Add a `market.json` at the **root of the default branch** of the
   repository. It uses exactly the same schema as the official feed
   (*Market feed* above), e.g.:

   ```json
   {
     "version": 1,
     "plugins": [{
       "name": "my-plugin",
       "display_name": "我的插件", "display_name_en": "My Plugin",
       "description": "...", "description_en": "...",
       "category": "diagnosis",
       "readme_url": "https://raw.githubusercontent.com/<owner>/<repo>/main/README.md",
       "versions": [{
         "version": "1.0.0",
         "url": "https://github.com/<owner>/<repo>/releases/download/v1.0.0/my-plugin-1.0.0.zip",
         "sha256": "<64 hex chars, sha256 of the zip>",
         "min_app_version": "1.3.0"
       }]
     }]
   }
   ```

3. Add the topic **`bplc-plugin`** to the repository (*About → Topics* on
   GitHub). The repository must be public, not archived and not a fork
   (forks are not listed); the official repositories
   (`aron566/BPLC_Plugin_Market`, `aron566/HPLC_Wireshark`) are never listed
   as community entries, so official plugins are shown once, from the
   official feed.

Rules applied to community entries:

- Every version **must** carry a valid `sha256` and an `https` package
  URL (plain `http` is refused for community entries; the official feed is
  unchanged); other versions are dropped, and a plugin with no remaining version
  is not listed. The downloaded zip is verified against `sha256` exactly as
  for official plugins (*Install flow*).
- `name` must satisfy `plugin_name_is_safe`. If the name is already used
  by the official feed, the community entry is hidden (official wins). If
  two community repositories use the same name, **both are listed side by
  side**, each keyed by its repository (`market_discovery::entry_key`:
  `owner/repo#name`, distinct from the plugin name) and shown with an
  `未审核：owner/repo` badge, ordered by stars; only a repeated name inside
  the same repository is dropped. Dropped entries are logged
  (`[market] topic: drop ...`).
- `author` is always the repository owner; an `author` written in the
  community `market.json` is ignored, so it cannot impersonate someone
  else. `display_name` / `description` are the package's own words: the
  detail panel says they have not been reviewed. `readme_url` must be
  `https`.
- The plugin's source (来源/Source, stored in `meta.json` as `source`) is
  the raw `market.json` URL, and the repository is stored as
  `origin_repo` (`owner/repo`).
- **Identity is the source.** Updates are offered only from the entry with
  the same name *and* the same source: an official install
  (no `origin_repo`, including offline installs) only follows the official
  feed, a community install only follows the repository it came from
  (`PluginMarket::feed_entry_for` / `update_for`). A same-named entry from
  another repository is never offered as an update.
- **Installing a same-named plugin from another source replaces the
  installed one.** The install directory is keyed by plugin name
  (`plugins/<name>/`), so explicitly installing a same-named entry from a
  different source (another repository, or official vs community) asks
  first — "将替换已安装的 X（来源 …） / This Will Replace the Installed X
  (Source …)" — and then replaces it; `meta.json` then records the new
  source. Same name + same source is a normal update
  (`PluginMarket::replace_target` / `same_source`).
- Feeds cannot mark themselves official: the origin is decided by where
  the entry was found.
- Minimum versions apply to community entries exactly as to official ones:
  `min_app_version` / `min_api_version` / `min_wire_version` in a community
  `market.json` are kept, the entry is still listed, and installing is
  refused before download when the host is older (message shows both
  versions); the package's own `plugin.json` is re-checked before deploy
  (see [Install flow](#install-flow)).

### How it appears

Community entries are listed in the MARKETPLACE group with an orange
**未审核：owner/repo / Unreviewed: owner/repo** badge; the detail panel shows
"社区插件（未审核） / Community Plugin (Unreviewed)" with a link to the
source repository (opened only after a confirmation). Installing (or
updating) one asks for confirmation that the plugin has not been reviewed;
native plugins (versions with `abi` / `platforms`) get a stronger warning,
since they run with the app's privileges outside the script sandbox.

### Where community entries come from

Same design as magpie's plugin catalog: an aggregated catalog first, live
GitHub search only as a fallback.

1. **Aggregated catalog** —
   `https://raw.githubusercontent.com/aron566/BPLC_Plugin_Market/dist/community.json`.
   A workflow in the official market repository runs every 30 minutes,
   does the topic search, reads every tagged repository's `market.json`
   with the same rules as the client and writes (script, workflow and
   installation steps: `tools/market-aggregate/`, to be installed in
   `aron566/BPLC_Plugin_Market`):

   ```json
   {
     "version": 1,
     "generated": "2026-12-24T02:00:00Z",
     "topic": "bplc-plugin",
     "plugins": [{
       "repo": "owner/name", "owner": "owner", "default_branch": "main",
       "stars": 3, "pushed": "2026-12-20T08:00:00Z",
       "source": "https://raw.githubusercontent.com/owner/name/main/market.json",
       "entries": [ /* the repository's market.json "plugins" */ ]
     }]
   }
   ```

   It lives in the official repository, so it may be fetched through the
   official feed's mirror prefix (mirror rule above). The client rejects the
   whole catalog when `version` ≠ 1, `topic` differs, `generated` is missing,
   older than 48 h or more than 1 h in the future, or `plugins` is empty.
   Each entry is then re-validated exactly like live discovery: `repo` must
   be a valid `owner/name` whose owner matches `owner`, `default_branch`
   must be valid, `source` must equal the raw URL derived from `repo`,
   official and duplicate repositories are skipped, and `entries` go
   through the same filter (`sha256`, `https`, safe name, owner as author,
   `min_*` kept). Repositories are ordered by stars.
2. **Live GitHub search** — only when no catalog is usable (unless the
   topic cache is still fresh, see below):
   `https://api.github.com/search/repositories?q=topic:<topic>&sort=stars&order=desc&per_page=100`
   (anonymous; GitHub allows ~10 searches per minute per IP). Forks,
   archived/disabled and official repositories are skipped. At most 50
   repositories are used; `market.json` is fetched from
   `https://raw.githubusercontent.com/<owner>/<repo>/<default_branch>/market.json`
   (origin only, never mirrored), at most 4 at a time, 1 MiB per file.
   Owner, repository and branch names are validated before the URL is built.
3. **Disk cache** (`market-cache/topic.json`, any age), then the results of
   the current session, then no community entries.

Rate limiting (HTTP 429, or 403 with `x-ratelimit-remaining: 0`) keeps the
previous results. The status line says where the community entries came
from: 聚合目录 / Aggregated Catalog, GitHub 实时搜索 / Live GitHub Search,
缓存 / Cache (or rate limited), or 加载失败 / Load Failed.

Env `BPLC_MARKET_CATALOG=<url>` puts another catalog URL in front of the
official one (tried first, not mirrored; on failure the official catalog is
tried next); `BPLC_MARKET_CATALOG=off` skips the catalog and forces live
search. Authors do not need to do anything for the catalog: tagging the
repository with the topic is enough (it appears within ~30 minutes, or
immediately through live search when the catalog is unavailable).

### Three-tier fallback and cache

| Data | 1. Remote | 2. Disk cache | 3. Last resort |
|---|---|---|---|
| Official feed | fetched on every dialog open / Refresh | `market-cache/official.json` | copy compiled into the app (`:/market/market.json`, `market_embedded.qrc`) |
| Community entries | aggregated catalog on every open / Refresh; live search when the catalog is unusable and the cache is older than 6 h (or on **Refresh**) | `market-cache/topic.json` (any age when remote fails) | results of the current session, else none |

The cache lives in `BPLC_DATA_DIR/market-cache/` (`QStandardPaths::AppDataLocation`)
and is written atomically (temporary file + rename, `QSaveFile`); a catalog
or live result both refresh `topic.json`. When the catalog is unusable,
opening the dialog uses fresh topic results from the cache without calling
the search API; the **Refresh** button forces a live search. The status line
shows when the official list came from the offline cache or the built-in
copy, and where community results came from.

Keep `src/plugin/market/embedded/market.json` in sync with
`BPLC_Plugin_Market/market.json` when the official feed changes (the
source commit is noted in `market_embedded.qrc`). When the official list
comes from the disk cache, its source is always the requested official
feed URL, never the `source` stored in the cache file.

### Configuration

| Knob | Default | Effect |
|---|---|---|
| env `BPLC_MARKET_TOPIC` | (unset) | Topic to search. Set to an empty value to **disable** community discovery. Takes precedence over the config file. |
| config `[plugin] market_topic` | `bplc-plugin` | Same, persistent; empty = disabled (offline / intranet sites). |
| env `BPLC_MARKET_CACHE_DIR` | `BPLC_DATA_DIR/market-cache` | Cache directory override (tests). |
| env `BPLC_MARKET_CATALOG` | (unset) | Extra community catalog URL tried before the official `dist/community.json`; `off` = skip catalogs, live search only. |
| env `BPLC_MARKET_FEED_URL` | official URL | Official feed override (unchanged). |

An invalid topic (allowed: `[a-z0-9][a-z0-9-]{0,49}`) disables discovery.

## Plugin settings

`plugin.json` may declare a `"settings"` array; the dialog generates a
*Settings* tab form from it and persists values to
`<plugin-dir>/settings.json`. Scripts read them via
`host.getSetting(key, default)` (see `HOST_API.md`).

```json
"settings": [
  {"key": "max_nodes", "type": "integer", "default": 200,
   "minimum": 10, "maximum": 2000,
   "title": "最大节点数", "title_en": "Max nodes",
   "description": "...", "description_en": "..."},
  {"key": "show_labels", "type": "boolean", "default": true,
   "title": "显示节点标签", "title_en": "Show node labels"},
  {"key": "layout", "type": "string", "enum": ["auto", "circular", "grid"],
   "default": "auto", "title": "布局方式", "title_en": "Layout"}
]
```

- `type`: `boolean` | `integer` | `number` | `string`;
  `type: string` + `"enum"` renders a drop-down.
- Unknown types or entries without `key` are skipped by the manifest
  parser.

## Common environment variables

The host exposes a fixed set of environment variables to every script
plugin via `host.getEnv(name)` (see `HOST_API.md` §2); the dialog's
*Environment* tab lists them with live values. Defined in
`common/plugin_env.h`: `BPLC_APP_VERSION`, `BPLC_API_VERSION`,
`BPLC_PLUGIN_DIR`, `BPLC_DATA_DIR`, `BPLC_LANG`.

## Package format

A plugin package is a zip containing at minimum:

```
plugin.json   # manifest, see common/plugin_manifest.h
<entry>       # entry script named by manifest "entry"
```

## Install flow

1. Market install: the feed version entry **must** carry `sha256` (64 hex
   chars); entries without a valid `sha256` are refused before download.
   Download zip → verify **sha256** against the feed value
   (mismatch = rejected) → unzip to temp dir → validate `plugin.json`
   (manifest + entry file must exist) → check minimum-version declarations
   (feed `min_app_version`/`min_api_version`/`min_wire_version` before
   download, then the package's own `plugin.json` `min_app_version`/
   `api_version`/`min_wire_version` re-checked before deploy; host >=
   declared installs with no upper bound, otherwise refused with both
   versions in the message) → check `platforms` against the running platform
   → copy to the install dir.
2. Offline install (`Install from file...`): same chain minus sha256
   (no feed to compare against) — manifest validity and entry-file
   existence are still enforced.
3. Zip-slip guard (`PluginMarket::safe_extract_path`): entries with absolute
   paths, drive letters (`C:/x`, `C:x`), UNC paths, backslashes or any `..`
   component are rejected, and the whole package is refused before anything
   is written. Limits: at most 4096 entries, 64 MB per entry, 256 MB total.

Install dir: `<applicationDirPath>/plugins/<name>/` (next to the executable).
Under AppImage the mount is read-only, so the install dir moves to the user
data dir (`~/.local/share/ZbMonitor/BPLC_STA_Monitor/plugins/<name>/`,
`$XDG_DATA_HOME` respected) and stays writable.
On Linux, if the dir is not writable, installation requests elevation via
pkexec(1).
Each installed plugin gets `meta.json`: `{ "enabled": bool, "installed_at" }`.
Re-installing the same name replaces it (= update). `uninstall(name)`
deletes the dir. The plugin `name` (manifest and feed) must match
`[A-Za-z0-9][A-Za-z0-9._-]{0,63}` (`plugin_name_is_safe`, enforced by
`read_plugin_manifest`); install / uninstall / enable all resolve the
directory through `PluginMarket::plugin_dir_path()`, which also requires a
direct child of the install root and refuses entries (incl. symlinks)
whose real path leaves it.

## Enable / disable

`meta.json` `enabled=false` plugins are silently skipped by
`PluginWorker::start_load` (no error panel). Toggling in the dialog takes
effect after plugins are reloaded (dialog close triggers a reload of all
plugin dirs).

## Native (C++) plugin ABI (display only)

Native plugins use the byte interface: they export
`bplc_create_plugin`/`bplc_destroy_plugin` (see `plugin_api/iplugin.h`,
pure standard library) and exchange only `plugin_wire.proto` protobuf
bytes with the host — no C++ structs, no Qt types cross the boundary.
The old struct-interface/QPluginLoader plugins are incompatible and are
rejected at load with a clear error.

The manifest `abi` field (string, or per-platform object) is kept as a
display/selection hint (`qt<major>-<compiler>-<arch>`, computed by
`plugin_host_abi()` in `common/plugin_manifest.h`): it is shown in the
market and may guide per-platform package selection, but it is **not** a
load/install gate — a missing or differing `abi` no longer filters the
plugin out. Platform filtering (`platforms`) still applies: a native
binary only runs on its own OS/arch. Script plugins (js/lua) need no
`abi` field.

## Verification chain (current)

- sha256 of the downloaded package vs the feed (market installs);
  a feed entry without `sha256` is not installable.
- Manifest + entry-file validation for every install.
- Minimum-version compatibility check before market installs (feed
  `min_app_version`/`min_api_version`/`min_wire_version` pre-check plus
  in-package `plugin.json` re-check; offline installs get the re-check).
- `platforms` compatibility check before market installs.

**Not yet implemented:** Ed25519 official-signature verification of
packages (per the plugin-system interface draft). The feed and the
transport are not trusted; the local checks above are the trust anchor
for now. Signature verification is the next step before shipping
non-test plugins.

## Script sandbox (Lua)

Lua plugins run with a restricted standard library
(`open_sandboxed_libs` in `host/lua_backend.cpp`, used by both the
in-process backend and `bplc-plugin-host`):

- available: base, `string`, `table`, `math`, `utf8`, `coroutine`,
  `package`/`require`, and `os.clock/date/difftime/time`;
- removed: `io`, `debug`, `os.execute/exit/getenv/remove/rename/tmpname/setlocale`,
  `package.loadlib`, C module loading (`package.cpath` is empty, C searchers
  removed) — use `host.getEnv(name)` for environment values;
- `require`, `dofile` and `loadfile` only load files inside the plugin
  directory (relative paths are resolved against it);
- `load`/`loadfile`/`dofile`/`require` and the entry script accept **text
  chunks only** (precompiled bytecode is rejected).

## Script time limits (Lua and JS)

Every call into a script plugin (loading the entry script, `get_info`,
`parse`, `render`, `on_event`, `on_frame_selected`, text functions) has a
budget:

- **Lua**: 200 million VM instructions per call (an instruction-count hook).
  On overrun the call fails with the Lua error
  `instruction budget exceeded (...)`; catching it with `pcall`/`xpcall` or
  running the loop in a coroutine does not help, the error is raised again
  at the next instruction until it leaves the entry point. The next call
  starts with a fresh budget. Override for tests with
  `BPLC_LUA_INSTR_BUDGET=<instructions>`.
- **JS**: 3 s wall clock per call. A watchdog calls
  `QJSEngine::setInterrupted(true)`; the call fails with
  `<entry>: script exceeded 3000 ms time limit, interrupted` and the engine
  is reset for the next call. Override with `BPLC_JS_CALL_TIMEOUT_MS=<ms>`.

A plugin whose `parse()` hits the limit gets that frame rejected with the
error as the reason; the plugin keeps running.

This is defence in depth, not a security boundary: there is no memory
limit, and JS/native plugins are not sandboxed (native plugins are fully
trusted code).

## API notes

- `PluginMarket` lives on the GUI thread; downloads are async via
  `QNetworkAccessManager` (`install_progress`/`install_finished`). The
  feed itself is loaded by `MarketLoader` (`market_discovery.h`), which
  emits `loaded` once per load.
- Static helpers (`parse_feed`, `verify_sha256`, `unzip_to_dir`,
  `compare_version`, `app_version_ok`) are unit-testable without a GUI.
- The main window loads plugin dirs in order: CLI `--plugins-dir`
  (or `<app>/plugins`) first, then the market install dir. Same plugin
  name in both: the later load wins (worker map keyed by manifest name).
