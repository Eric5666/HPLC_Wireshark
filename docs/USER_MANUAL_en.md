# BPLC STA Monitor User Manual

Applies to: `v2.6.0`  
Platform: Windows

## 1. Overview

BPLC STA Monitor is a Windows desktop application for monitoring BPLC/HRF (HPLC) STA frames. It can:

- Capture `0x3C ... 0x3E` frames from a live debug serial port.
- Replay raw `.bin` files or raw hex text files.
- List BEACON, SOF, ACK, COORD, SEARCH, and SWITCH frames.
- Decode FCH, MPDU, PB, MSDU, MMe, and APP fields.
- Link decoded protocol fields to highlighted bytes in the hexadecimal view.
- Export captured data to replayable `.bin` files or raw hex text.
- Count frame types, dropped frames, and reassembled MSDUs.
- Decode both the State Grid GW_2022 and Southern Grid NW_2021 protocols, switchable at runtime.
- A standalone TOPO topology window: per-NID CCO/STA topology, route-change log, and TEI-to-MAC mapping.
- Drag-and-drop import of `.bin` or raw hex files.
- Export CSV tables (locale-aware encoding, opens directly in Excel).
- Generates a minidump crash dump (`*.dmp`) on crash, with optional Sentry upload.
- MCP service for AI agents: a standalone read-only capture-parsing tool, see Chapter 13.

### 1.1 Southern Grid NW_2026 (SPLC) Frame Parsing Strategy

For Southern Grid dual-mode frames (BPLC 2021 / SPLC 2026), the parser applies the following strategy by frame type:

1. **SOF frames**: dispatched by the FCH standard version number (Table 16, high nibble of byte 12) — `1` = BPLC, parsed by the legacy parser (NW_2021); `2` = SPLC, parsed by the new parser (NW_2026). (PB/TMI layouts differ greatly between generations, so version dispatch is required.)
2. **BEACON / ACK / COORD frames**: no version check — always parsed by the new protocol (SPLC). SPLC is a "reserved-bit enablement" extension of BPLC (beacon Table 119→18, ACK Table 7→30, COORD Table 15→41 are all reserved-bit enablements with no field conflicts), so the new parser is backward-compatible with legacy frames.
3. **Automatic fallback**: if a non-SOF frame fails to parse under the new protocol (incomplete structure / insufficient payload), the parser automatically falls back to the legacy protocol (BPLC/NW_2021).
4. **State Grid difference**: State Grid frames whose version is not 1.0 are parsed with the GW_2026 (HDC 2.0) layout as an attempt.

## 2. Installation and Startup

### 2.1 Installer

The installer is under `dist/` and has a name similar to:

```text
BPLC_STA_Monitor_Setup_v1.3.0.exe
```

Installer behavior:

- Per-user installation; administrator rights are not required.
- Default installation directory:

```text
%LOCALAPPDATA%\Programs\BPLC_STA_Monitor
```

- Desktop and Start Menu shortcuts are created.
- An upgrade closes the running application and replaces the old program files.
- An existing `config.ini` is preserved during an upgrade. An uninstall removes the installation directory, so back up configuration files and captured data first.

### 2.2 Portable Run

If the `release/` or installation directory contains the required Qt runtime DLLs, run:

```text
BPLC_STA_Monitor.exe
```

### 2.3 Linux (tar.gz / AppImage)

Two x86_64 Linux packages are published; use either one:

- Tarball `BPLC_STA_Monitor_v<version>_linux_x86_64.tar.gz`, run in place after extracting:

```bash
tar -xzf BPLC_STA_Monitor_v<version>_linux_x86_64.tar.gz
cd usr/bin
./run.sh
```

  Always start through `run.sh` (it sets the library path and the Qt plugin path); do not run `BPLC_STA_Monitor` directly. The configuration file, logs (`logs/`), crash database (`crashpad_db/`) and plugins installed from the market (`plugins/`) all live under `usr/bin/`.

- AppImage `BPLC_STA_Monitor_v<version>_linux_x86_64.AppImage`, a single file:

```bash
chmod +x BPLC_STA_Monitor_v<version>_linux_x86_64.AppImage
./BPLC_STA_Monitor_v<version>_linux_x86_64.AppImage
```

  Where FUSE is unavailable (containers, some minimal systems), add `--appimage-extract-and-run`. The image mount is read-only, so the configuration file moves to the user config directory `~/.config/ZbMonitor/BPLC_STA_Monitor/config.ini`, and logs (`logs/`), the crash database (`crashpad_db/`) and market plugins (`plugins/`) move to the user data directory `~/.local/share/ZbMonitor/BPLC_STA_Monitor/`. These honor `XDG_CONFIG_HOME` and `XDG_DATA_HOME` respectively.

Requirements and notes:

- Built on Ubuntu 24.04 (glibc 2.39); a distribution with glibc 2.39 or newer is required. Older systems fail at startup with `GLIBC_2.xx not found`.
- System libraries (glibc, OpenGL, core X11/xcb, fontconfig/freetype, dbus/glib) are not bundled and come from the system; common desktop distributions already ship them.
- Exception: `libgpg-error.so.0` stays bundled, so minimal systems can start directly.
- The built-in updater downloads the tarball. AppImage users should download the new AppImage from the release page and replace the old file.
- The MCP tool ships in both packages: `usr/bin/hplc_mcp_server` in the tarball, inside the image for AppImage, launched from the main program's MCP menu either way (see Chapter 13).

## 3. Quick Start

### 3.1 Live Serial Capture

1. Connect the STA debug serial port.
2. Click `Start` or press `Ctrl+E`.
3. Select `Live Serial Port`.
4. Select the COM port and baud rate. The current capture path operates as 8 data bits, 1 stop bit, no parity.
5. Click `Start Capture`.
6. New frames are appended to the frame list in arrival order.
7. Click `Stop` to end capture.

### 3.2 Replay a `.bin` File

1. Click `Start`.
2. Select `File Replay (.bin)`.
3. Select the `.bin` file.
4. Click `Start Capture`.
5. The application automatically detects 8-byte BCD time tags at the file beginning or at segment boundaries and restores the capture timeline where possible.

### 3.3 Replay Raw Hex Text

1. Click `Start`.
2. Select `Raw Hex Text`.
3. Select a `.txt` or `.hex` file.
4. Click `Start Capture`.
5. A `TIME: yyyy-MM-dd HH:mm:ss.zzz` line establishes the time base for that segment.

### 3.4 Inspect a Frame

1. Select a row in the frame list.
2. The protocol field tree appears at the lower left.
3. Click a field such as `Net ID`, `PB CRC24`, or `MSDU CRC32`.
4. The hexadecimal view at the lower right highlights the bytes covered by that field.
5. The `RAW DATA` pane shows the complete original `0x3C ... 0x3E` frame.

## 4. Main Window

### 4.1 Toolbar

| Button | Function |
|--------|----------|
| Start | Opens the data-source dialog and starts serial capture, file replay, or raw hex import |
| Stop | Stops the current capture |
| Pause | Stops adding new parsed frames to the list; click again to resume |
| Clear | Clears the frame list, statistics, protocol tree, and byte view |
| Export | Exports all frames as `.bin` or raw hex text |
| Settings | Opens the communication, language, and theme settings dialog |
| Topology | Opens the TOPO topology window (per-NID topology, route-change log) |
| Display filter | Applies a filter expression to the frame list |

Toolbar buttons show colorful multi-color font icons beside their labels (Start/Stop/Pause/Clear/Export/Settings/Topology/Auto fit/Apply/Goto, and the Update Now button when a new version is available); Pause shows an amber border and tint while active, disabled icons turn gray, and icon colors stay the same in dark and light themes.

Serial port plug/unplug events raise a system notification through the system tray (with port name and device description; falls back to the status bar when the tray is unavailable). Turn it off with "System notification on serial port plug/unplug" in the settings dialog (`app/serial_notify` in `config.ini`). The port list refreshes automatically while the settings dialog is open. If the port is unplugged during capture, capture stops with a notification and a status-bar message; there is no auto-reconnect — click Start again after re-plugging.

### 4.2 Frame List

| Column | Meaning |
|--------|---------|
| `#` | One-based frame index; resets after `Clear` |
| `Time` | Frame time. File replay prefers BCD/time-tag values; live capture uses local receive time |
| `Delta` | Interval from the previous frame receive sync moment to this frame receive sync moment, in seconds; error frames count too, segment head is zero |
| `Orig Src` | Original MSDU source TEI, displayed as `CCO` or `STA-N` |
| `Source` | MPDU source TEI; may show `PLC`, `HRF`, or `DROP` |
| `Destination` | MPDU destination TEI; broadcast is shown as `BROADCAST` |
| `Orig Dst` | Original MSDU destination TEI, displayed as `CCO`, `STA-N`, or `BCAST` |
| `Dir` | `UP`, `DOWN`, broadcast, or unknown direction |
| `Protocol` | `HPLC`, `HRF`, or `ERR` for rejected frames |
| `Frame Type` | `BEACON`, `SOF`, `ACK`, `COORD`, `SEARCH`, `SWITCH`, and so on |
| `MSDU Type` | Reassembled MSDU/MMe/APP summary |
| `MSDU Seq` | MSDU sequence number |
| `Length` | Stored raw byte length |
| `Info` | NetID, TEI, TMI, PBNum, MSDU size, or rejection reason |

Row colors are grouped by message category to separate management messages from application data:

- Management messages (MMe): warm hues (yellow, orange, brown, etc., by message type)
- Application data (APP): cool hues (cyan, blue, violet, etc., by BID)
- COORD coordination frames: violet
- DROP/error frames: gray
- Red is reserved for abnormal frames only: ACK verification failure and APP negative acknowledgment (NACK)

The list follows the newest frame by default. Scrolling upward suspends automatic following; scrolling back to the bottom resumes it.

Selecting two rows (hold Ctrl or Shift) shows the time difference between the two frames in the center of the status bar (frame-internal NTB difference preferred, falling back to local time when the deviation is too large).

### 4.2.1 Channel Timeline

Capture status takes no main-window space: Band / Option (physical parameters latch once detected and stay fixed; they update only when new parameters are captured, and reset on clear), MCS (chosen per frame; the latest valid value is shown and frames without an MCS field do not overwrite it), Listening Channel (CH index on wireless, PLC band number on carrier, latched per medium), Captured Frames/s (e.g. 15.2K), and Capture Completeness (e.g. 99.8%, captured divided by captured plus dropped) appear in the window title suffix (the taskbar button and its hover thumbnail share that title), and hovering the tray icon shows the values in detail; the plain title returns when no frame has been captured or after clearing.

Above the frame list sits the channel oscilloscope: carrier and wireless swimlanes where carrier frames follow physical-layer timing: the rectangle starts at the capture timestamp (frame-control start) minus the preamble, the solid part is the real airtime (preamble + frame control + payload; HDC1.0 and NW BPLC use the in-frame symbol count, HDC2.0 and NW SPLC data frames without a symbol-count field are estimated from the frame length; multi-station frames (GW OFDMA/TDA downlink, NW OFDMA and trigger) draw only preamble + frame control and the rest of the frame length as reservation), and the rest of a SOF frame length (inter-frame space and the response reservation) is drawn as a lighter same-color reservation tail that does not count as occupancy (under the solid part when they share a column, with the red top mark on error frames); wireless frames still draw a solid rectangle converted from the frame length. Rectangle height is proportional to the frame's total length in bytes (full scale 2096 bytes: four maximum 520-byte physical blocks plus the 16-byte frame control header); aggregated column height follows the largest frame in the column. Rectangles are colored by frame type (beacon/SOF/ACK/coord/search/switch). Error frames get a red edge, overlapping occupancy deepens, carrier ACK, beacon and coord frames draw their real width (preamble + frame control, plus payload for beacons) as solid occupancy, while wireless ACKs are small markers that do not double-count occupancy and wireless frames with no frame-length field (beacon, coord, and the like) draw a same-color tick whose height follows their total length, without fabricating occupancy width or counting toward occupancy rates. The header Slots button selects networks (multi-select) whose CCO beacon slot plan is drawn as vertical lines: the beacon period start/end and the start of the central (CCO), proxy (PCO), discovery (DISC), TDMA, CSMA and binding CSMA regions are solid lines, individual beacon slots and CSMA phase pieces are fine lines, each network has its own color and region labels (CSMA labeled with its phase), slot regions follow the GW order beacon, TDMA, CSMA, binding CSMA and the NW order beacon, CSMA, TDMA, binding CSMA, with CSMA and binding CSMA both split evenly by the split length; at coarse zoom only sampled period starts are drawn, sampled per selected network so other networks never crowd out a selected one; checking a network keeps the menu open for multi-select; hovering the top label band shows, for every selected network at that time (the hovered row first), the NID, CCO MAC, the segment under the mouse and the slot parameters (beacon period, start NTB, beacon slot length and counts, TDMA slot, CSMA split, per-phase CSMA/binding CSMA lengths); the period start is placed from the beacon timestamp and the beacon period start NTB, and the plan is stored with the frame so it survives save and reopen; error beacons create no period, and a truncated slot allocation entry draws only the beacon region until a complete entry for the same period arrives; and the first network seen is selected by default. The topology creates the network and its CCO node as soon as any frame from the CCO arrives, selectable in the network dropdown. The serial-port dropdown left-aligns the port name. The horizontal axis has a fixed 10 major divisions; the timebase steps in 1/2/5 increments: zooming in refines step by step (1 s/div down through 1 ms/div to a finest 10 us/div) and zooming out coarsens step by step back to seconds, symmetric in both directions with no skipped steps; the nominal coarsest step is 5000 s/div, and for longer histories the zoom-out limit widens dynamically with the total duration so that zooming fully out and Fit All always bring the first frame into view; each major division is subdivided into 5 minor ticks. The header shows the current timebase, total span, and per-medium occupancy over the last 1 s and 10 s; the timebase is stored in the configuration and restored on next launch. Frames are placed relatively by their actual inter-frame interval (Delta) from each segment's first frame, with block width as described above (physical-layer timing on carrier, frame length on wireless); playback speed never decides placement, so fast playback does not compress the axis. Axis labels, the hover readout, and the measure A/B readout show absolute time from the same source as the frame list Time column, with precision following the timebase step: microsecond steps show microseconds, millisecond steps milliseconds, and second steps seconds; label density adapts to label width so labels never overlap; a wireless frame's start position on the oscilloscope converts to exactly that frame's Time value, while a carrier rectangle starts one preamble earlier than its Time value (Time marks the frame-control start), and the header also annotates the segment start time. While following live traffic the axis scrolls continuously and smoothly, new frames are drawn as they arrive, and the right edge advances with absolute time; dragging to view history or entering measure mode pauses following, and Back to Live resumes scrolling. The full history from the first frame stays browsable (compact records on disk with a sparse index, only the visible window loaded, bounded memory); dragging, zooming, and Fit All can all reach the first frame, and clearing or starting a new capture drops the stored history. The wheel over the header timebase zooms the window without changing live tracking or paused state (while tracking the right edge stays at the latest frame and keeps scrolling; while paused it zooms around the window center), the wheel over the waveform area zooms step by step around the mouse position (trackpad pixel scrolling accumulates into steps), and dragging pans (the right edge is clamped to one division past the latest frame), Shift+drag box-zooms to the nearest step not smaller than the box, double-click resets to the default timebase and returns to live, arrow keys pan, plus/minus zoom, Fit All fits the whole history, and Back to Live resumes following. In measure mode (the Measure button or the M key) cursors A and B can be dragged and snap to frame occupancy edges (solid-part start/end; the reservation tail does not snap); the readout shows the A/B times, the time difference (to microsecond precision), the frame count in the interval (frames starting inside it; carrier ACKs count at their real width, wireless ACK markers do not), and per-medium occupancy (union of solid parts divided by the time difference); Esc or right-click clears the cursors. The mouse pointer over the oscilloscope is a pointing hand; dragging to pan shows a closed hand, box selection a crosshair, and hovering or dragging a measure cursor a horizontal-resize pointer. Hovering shows a crosshair with a time readout and outlines the frame (pixel-column hit testing at far zoom); dwelling shows that frame's field-tree popup (height-limited and scrollable), whose summary header notes timing confidence (payload estimated from frame length, multi-station frame with only preamble and frame control drawn, frame length not matching the expected tail, reserved standard version, or preamble symbol count not carried and assumed 13 each add one line; such frames are drawn in the same color as exact ones and count toward occupancy equally, with no other mark on the plot). Pixel-column aggregation, occupancy and measure statistics, and cold-block decompression for hover run on a worker thread while the main thread only draws and handles interaction, so Fit All over a large history and continuous scrolling do not stall the interface; stale computation results are discarded automatically. Clicking a block jumps to that frame on release, dragging to pan never mis-jumps, and the frame selected in the list is marked on the oscilloscope. Clearing, starting a new capture, or switching protocol breaks the segment (marked on the axis; occupancy never connects across segments). The oscilloscope lives in a dockable container: docked at the top by default, drag its title bar or double-click to float it as an independent enlarged window (or toggle Analyze > Float Channel Oscilloscope), and drag it back to re-dock on any side. Toggle Analyze > Channel Timeline to collapse or expand it; visibility, floating state, and timebase are stored as `app/channel_timeline`, `app/channel_timeline_floating`, and `app/channel_timeline_timebase_us` in `config.ini` and restored on next launch.

### 4.3 Protocol Tree

The protocol tree contains:

- Physical: media, NTB timestamp, channel/band, PHR MCS, option, and frame time.
- MPDU Base: frame type, network type, NetID, version, and FCH CRC24.
- BEACON: timestamp, source TEI, TMI, symbol count, line, beacon management items, and CRC.
- SOF: source/destination TEI, Link ID, frame length, PB count, flags, TMI, and TMI_EXT.
- SOF PB: per-block Header, Body, Padding, and CRC24.
- MSDU: reassembled common header, MMe/APP fields, and MSDU CRC32.
- ACK: regular ACK, Search, Sync, and channel-switch variants.
- COORD: duration, next timeslot shift, neighboring NetID, and RF channel.

`[Nb]` after a field name indicates a bit width in bits.

### 4.4 Hex and Raw Views

The hexadecimal view format is:

```text
offset  byte0 ... byte7  byte8 ... byte15  ASCII
```

- Group nodes that do not directly map to bytes do not produce a highlight.
- When one MSDU spans multiple PB blocks, only fields that map to a continuous byte range in the current frame can be highlighted.
- Right-click the hex view to copy the highlighted bytes as plain hex or `0x`-prefixed hex.
- Right-click the raw view to copy the complete frame as plain hex or `0x`-prefixed hex.

### 4.5 Status Bar

The left side shows current status, source, replay progress, or errors. The right side shows:

- `Total`
- `BEACON`
- `SOF`
- `ACK`
- `COORD`
- `Drop`
- `MSDU`

`MSDU` counts reassembled MSDUs. `Total` is the sum of statistics categories and is not necessarily equal to the number of rows in the frame list.

The center of the status bar is a receive-pipeline animation: Receive, Parse, Dispatch, and Table nodes with token particles whose speed follows the frame rate, plus the latest frame index, frames per second, pending queue depth, and dropped count on the right. The Table node flashes red when the dropped count grows; the animation stops and grays out when idle or paused. Selecting two rows replaces it with the time difference between the frames; clearing the selection restores the pipeline.

### 4.6 TOPO Topology Window

Click the toolbar `Topology` button to open a standalone window that visualizes the network structure:

- Switch networks via the NID drop-down; the CCO and each STA are drawn as a tree topology. Each drop-down item shows the NID, the CCO's MAC address, and when the network was first seen (timestamp of the first frame carrying that NID), making it easy to tell old and new networks apart when they share the same CCO MAC.
- Node icons distinguish four states: CCO router, STA online, STA joining, STA offline. The CCO is single-mode or dual-mode just like a STA, with the same detection: sending an RF frame or an RF link marks it dual-mode (module-type evidence is carried only by a STA association request); with no evidence it reads No RF seen rather than asserting single-mode; the CCO icon does not distinguish single/dual mode and its third label line reads dual-mode or No RF seen, while a dual-mode STA uses the dual-mode meter icon.
- Three-line node label: node title (CCO/STA-N), MAC address, and access method (carrier PLC / wireless RF).
- Mouse-drag to pan and the mouse wheel to zoom.
- Hover over a node to see its TEI, MAC, parent TEI, status, uplink/downlink success rate, and access method.
- The right-hand `Route Changes` table records topology events in chronological order. The first column `Seq` matches the frame number in the main frame list. Event types: association request / association confirm / association indication (Southern Grid) / association gather indication / discovery node list / proxy change / batch proxy change / offline indication / delayed offline indication (Southern Grid) / CCO reboot warning / STA reboot warning. Columns: time, type, NID, description; keyword filtering supported. Scrolling matches the main window: it follows the newest row only while at the bottom and keeps position when scrolling up.
- CCO reboot detection: when a discovery node list is sent by the CCO itself (source TEI = 1) and its MSDU header restart count changes, a "CCO reboot warning" is recorded (warning only; the topology is not cleared).
- STA reboot detection: when an association request is sent by the STA itself and its MSDU header restart count changes, a "STA reboot warning" is recorded.
- When a device powers back on and sends an association request again, the old node state for the same MAC is removed first, avoiding duplicate "online" and "joining" states for one device.
- The right-hand `TEI-to-MAC` table lists the TEI and MAC mapping of each node.
- Topology data refreshes with incoming frames (throttled to ~200 ms to avoid lag during high-rate replay).
- Frame animation: in live mode data frames fly as a bee along an arc toward the destination node; relay (proxy) forwarded frames play too, with the bee departing the relay node with a purple trail and an R badge (same relay criteria as the R in the list Dir column); broadcast or management frames get a megaphone marker (relay broadcasts also carry the R badge), and beacon and inter-network coordination frames count as broadcasts with the same megaphone marker (same for GW and NW; coordination frames carry no sender TEI, so the megaphone sits on that network's CCO node), and failed ACKs get a red cross; NW selective ACKs carry no sender TEI, so the sender is inferred by pairing with a data frame on the same link (same NID, medium and channel/band, reversed station pair) within its frame-length reservation window (at least 10 ms for short frames) — a green bee flies back on success, a red bee plus red cross on PB failure, and on timeout no return bee appears and the outbound bee simply disappears at the destination; the return bee departs only after the outbound bee reaches the destination, and if the outbound bee was not actually played (sampled out or destination off-graph) the ACK does not fly back alone; at high frame rates same-kind events are sampled and merged instead of playing every frame, with a count badge beside the bee or megaphone when more than one frame is merged. The topology wheel zooms steplessly, scaling continuously with the scroll delta around the mouse position; zooming or panning while animation plays moves and scales the bee, megaphone, red cross and badges together with the nodes. Nothing plays during history replay, pause, or while the window is hidden.
- Star layout: with many nodes, children are arranged in a star around their parent to reduce edge crossings; drag to pan and wheel to zoom as usual. For large topologies (hundreds to a thousand nodes) layout runs on a background thread and the static layer is cached, so animation, panning and zooming stay smooth; when zoomed far out the three-line node labels hide automatically, leaving icons and edges, and return when zooming in.

### 4.7 TOPO History Replay Debugging

- Single-click any historical frame in the main frame list: TOPO enters history-replay mode, freezing the topology graph, route-change table, and TEI-to-MAC table as a snapshot of that moment. The header shows "History replay @ #frame". Single-click the newest frame or press the "Back to live" button to resume live following.
- Double-click any frame in the main frame list (including the newest): force-enters history tracing and freezes at that frame, no longer following live traffic.
- Double-click any row in the TOPO `Route Changes` table: TOPO freezes at the frame that row corresponds to, and the main frame list selects and scrolls that frame into the center, so you can inspect the surrounding frames.
- In history-replay mode the route-change table keeps all rows (including those after the target frame) and only highlights the frozen position; the highlight is cleared when returning to live.

## 5. Frame Operations

### 5.1 Pause

Pause only stops adding new parsed frames to the list. The capture or replay source continues running, and frames arriving while paused are not stored for later. They will not appear after resuming.

### 5.2 Clear

Clear removes:

- Current frame list
- Pending frame queue
- Frame statistics
- Protocol tree
- Hex and raw views
- Frame counter

Clear does not stop serial capture.

### 5.3 Stop

Stop closes the serial port or ends the current source task. File replay completes as quickly as possible and then returns to idle.

## 6. Display Filter

### 6.1 Syntax

- `&` means AND.
- `|` means OR.
- `&` has higher precedence than `|`.
- Parentheses are not supported.

Example:

```text
a & b | c
```

is equivalent to:

```text
(a AND b) OR c
```

Click `Apply` or press Enter to apply the filter. The filter affects existing and newly arriving frames and is saved in `config.ini` for the next launch.

### 6.2 Matchable Values

| Content | Syntax | Example |
|---------|--------|---------|
| Frame type, exact | `beacon`, `sof`, `ack`, `coord`, `search`, `switch` | `sof` |
| NetID | Hexadecimal, `0x` optional | `cda1d5`, `0xcda1d5` |
| Source/destination | `cco`, `sta-N`, `broadcast` | `sta-2` |
| Media | `hplc`, `hrf` | `hplc` |
| MSDU/MMe/APP summary | Summary text | `assoc`, `event` |
| Frame index | Decimal substring | `42` |
| Dropped frame | `drop`, `err`, or rejection reason | `drop` |
| Field name | `f:` prefix, field-tree node names only, Chinese or English | `f:calendar` |
| Message name | `msg:` prefix, message names only, Chinese or English | `msg:Assoc` |
| Substring or name | `f+:` prefix, plain substring search or a field/message name hit | `f+:calendar` |

Examples:

```text
beacon & cda1d5
```

Shows BEACON frames for NetID `cda1d5`.

```text
sof & sta-2 | ack
```

Shows SOF frames whose source or destination contains STA-2, or all ACK frames.

```text
coord & 0xcda1d5
```

Shows COORD frames for the selected network.

```text
hplc & beacon
```

Shows HPLC BEACON frames only.

Plain terms search summary and other columns only; they do not match field or message names by default. `f:` searches field-tree node names only and `msg:` searches message names only; both accept Chinese or English, and a Chinese term can match the English node name. `f+:` means a plain substring hit or a field/message name hit, so `f+:calendar` can match summary columns as well as fields or messages whose names contain that word. Names are normalized, so index or bit-width variants do not count as name hits.

## 7. Export

Click `Export` and choose:

- Replay file `*.bin`
- Raw hex text `*.txt`
- CSV table `*.csv` (locale-aware encoding, opens directly in Excel; optionally include a full field tree column with indented tree text per frame, shown multi-line in the cell and truncated with a marker when too long)

Tick "Compress as ZIP file" to package any format as `.zip` (e.g. `*.bin.zip`) for smaller transfer size; drop or select the ZIP on import and the program transparently decompresses the inner entry for replay. The MCP tool's open_capture accepts ZIP captures too.

Export includes all frames in the current session, regardless of the active display filter. The default file name is:

```text
BPLC_yyyyMMdd_HHmmss.bin
```

### 7.1 Replay `.bin`

The file preserves each original `0x3C ... 0x3E` frame. An 8-byte BCD time tag is written before the first frame and before each new time segment so replay can reconstruct the timeline.

### 7.2 Raw Hex Text

Each line contains a complete original frame:

```text
0x3C 0x.. ... 0x3E
```

A time line may precede a segment:

```text
TIME: 2026-09-07 18:43:00.123
```

The resulting file can be imported again with the `Raw Hex Text` source.

## 8. Configuration File

Configuration path:

```text
<application directory>\config.ini
```

The file is created on first launch. Deleting it causes defaults to be regenerated on the next launch. When run as an AppImage the file lives at `~/.config/ZbMonitor/BPLC_STA_Monitor/config.ini` (honors `XDG_CONFIG_HOME`).

Main settings:

```ini
[general]
lang=auto
update_url=https://raw.githubusercontent.com/aron566/HPLC_Wireshark/main/update.json
mirror_mode=auto
mirror_list=
filter=
theme=auto
protocol=gw_2022

[reader]
mode=0
com=COM3
baud=460800
file_path=
time_tag=false

[crash]
backend=auto
dsn=
db_path=
```

| Setting | Values |
|---------|--------|
| `lang` | `auto`, `zh`, `en` |
| `protocol` | `gw_2022` State Grid, `nw_2021` Southern Grid |
| `theme` | `auto`, `dark`, `light` |
| `filter` | Frame-list display filter |
| `update_url` | `update.json` manifest URL |
| `mirror_mode` | Update download acceleration: `auto` (default, route by egress IP region), `native` (always direct to GitHub), `proxy` (always via mirror) |
| `mirror_list` | Mirror prefixes (comma-separated, probed in order, first working one wins); empty = built-in: `https://ghfast.top/`, `https://gh-proxy.com/`, `https://ghproxy.net/` |
| `mode` | `0` serial, `1` `.bin` replay, `2` raw hex |
| `com` | Serial port name |
| `baud` | Baud rate |
| `file_path` | Replay/import file path |
| `time_tag` | Reserved; not read by the program. BCD time tags are detected automatically |
| `backend` | Crash backend: `auto` (default, prefers sentry), `sentry`, `crashpad` |
| `dsn` | Sentry DSN; when set, crashes auto-upload; empty = local only |
| `db_path` | Crash dump directory; empty = `crashpad_db` next to the exe |

Language and theme changes made in the `Start` dialog are normally saved immediately. Some window-framework text is fully updated after restarting the application.

### 8.1 Crash Dumps

The program generates a minidump crash dump (`*.dmp`) on crash to help diagnose issues:

- By default the crashpad backend writes dumps to `crashpad_db\pending\` next to the executable (change with `[crash] db_path`); when run as an AppImage the dumps land under the user data directory at `~/.local/share/ZbMonitor/BPLC_STA_Monitor/crashpad_db/pending/` (honors `XDG_DATA_HOME`).
- Set a Sentry DSN in `[crash] dsn` (or the `SENTRY_DSN` environment variable) to auto-upload crashes to a Sentry server; leave it empty to store locally only, with no network traffic.
- `backend` accepts `auto` (default, prefers sentry), `sentry`, or `crashpad`; if the selected backend fails to install, it falls back automatically and the program still starts normally, just without crash capture.
- Run with `--self-crash-test` to trigger a deterministic crash and verify capture works (produces one dump).
- Symbolize a dump with `scripts/symbolize.sh <dump> --symdir <symbols-dir>` to locate the crashing function and source line.

## 9. Checking for Updates

Use:

```text
Help -> Check for Updates
```

The application reads the manifest at `general/update_url`, compares versions, and prompts for download when a newer version is available.

Manifest format:

```json
{
  "updates": {
    "windows": {
      "latest-version": "1.3.0",
      "download-url": "https://example.com/BPLC_STA_Monitor_Setup_v1.3.0.exe",
      "changelog": "Release notes",
      "mandatory-update": false
    }
  }
}
```

The built-in downloader downloads and opens the installer directly; it does not verify a SHA-256 (a `sha256` key in an older manifest is ignored). To check integrity yourself, download `SHA256SUMS.txt` from the GitHub Release page next to the installer and run `sha256sum -c SHA256SUMS.txt --ignore-missing` (on Windows, compare against `certutil -hashfile <installer> SHA256`).

The changelog string may contain `<br/>`.

### 9.1 Update Download Acceleration (automatic mirror for China networks)

Before each update check, the application identifies the region of the current network egress IP (`general/mirror_mode=auto`, the default):

- For a China egress, the mirrors in `general/mirror_list` are probed in order with the real manifest URL — a mirror only counts as usable if it returns a valid manifest; the first working mirror is then used for both the manifest and the installer download. Non-China egresses connect to GitHub directly.
- If region detection fails, all mirrors are down, or a mirror stops working, the check automatically falls back to a direct GitHub connection, so acceleration can never make update checks worse than before. Look for the `[update-mirror]` prefix in the log to see which route was taken.
- Set `mirror_mode=native` to always connect directly, or `mirror_mode=proxy` to always use a mirror (e.g. to test mirror availability). If a built-in mirror dies, edit `mirror_list` with any working prefixes (each ending with `/`, comma-separated) — no application update needed.

## 10. Input File Formats

### 10.1 Frame Boundary

Serial and `.bin` input use:

```text
0x3C <data> 0x3E
```

The reserved bytes `0x3C`, `0x3E`, and `0x3D` inside data are escaped:

| Original | Escaped |
|----------|---------|
| `0x3C` | `0x3D 0xC3` |
| `0x3E` | `0x3D 0xC1` |
| `0x3D` | `0x3D 0xC2` |

Unescape with `original = 0xFF - escaped_byte` after `0x3D`.

### 10.2 Frame Data

After unescaping:

```text
[dlen 2B LE][ts 4B LE][phr_mcs 1B][option 1B][channel 1B][isRF 1B][MPDU...]
```

| Field | Meaning |
|-------|---------|
| `dlen` | `MPDU length + 4`; not validated by the reader |
| `ts` | NTB tick, little-endian 32-bit, 40 ns/tick, wraps in about 171.8 seconds |
| `phr_mcs` | HRF physical MCS/modulation information |
| `option` | Physical-layer option |
| `channel` | HRF channel or PLC band |
| `isRF` | `0` for PLC, non-zero for HRF |
| `MPDU` | FCH and subsequent PB/payload data |

### 10.3 `.bin` Time Tag

An independent 8-byte BCD time tag may appear at the file beginning or before a segment:

| Byte | Content |
|------|---------|
| 0 | Year minus 2000 |
| 1 | Month |
| 2 | Day |
| 3 | Hour |
| 4 | Minute |
| 5 | Second |
| 6 | Hundreds of milliseconds |
| 7 | Lower two digits of milliseconds |

### 10.4 Raw Hex Text

- A standalone time line must parse as `yyyy-MM-dd HH:mm:ss[.zzz]`; the `TIME:` prefix is recommended.
- A frame line must contain one complete raw frame with `0x3C` and `0x3E`.
- Both `0x01 0xd5` and `01 d5` byte styles are accepted.
- Each frame line must contain the complete `0x3C/0x3E` sentinels.

## 11. Troubleshooting

### 11.1 Serial Port Cannot Be Opened

- Make sure another program is not using the COM port.
- Confirm the STA debug port is connected.
- The default baud rate is `460800`.
- The current serial implementation uses 8-N-1.

### 11.2 No Frames Appear During File Replay

- `.bin` input must use the `0x3C ... 0x3E` frame format.
- Every raw hex row must contain the complete sentinels.
- Confirm the file is not empty or rewritten by a conversion tool.

### 11.3 Frames Are Marked DROP

Common causes:

- FCH CRC24 failure
- Invalid PB configuration
- Frame too short
- Link, NetID, TEI, or frame-type rejection by a parser filter

Check the `Info` column for the rejection reason.

A frame whose PB blocks are not fully received (frame shorter than the declared PB) is not dropped: FCH/SOF fields are shown, received MAC fields are parsed as far as possible, `Info` is marked "truncated", and the row is red. Truncated frames do not feed topology learning.

### 11.4 Delta Looks Wrong

- Live capture starts a new segment after a long silence or an NTB wrap around 171.8 seconds.
- File replay depends on BCD/TIME tags to restore absolute time.
- Input without time tags falls back to local time.

### 11.5 A Protocol Field Cannot Be Highlighted

- The selected node is a grouping node and does not map directly to bytes.
- The MSDU spans multiple PB blocks and the field crosses a PB boundary.
- The frame was rejected or its payload is incomplete.

## 12. Keyboard Shortcuts

| Shortcut | Function |
|----------|----------|
| `Ctrl+E` | Start |
| `Ctrl+.` | Stop |
| `Ctrl+P` | Toggle the Pause menu action |
| `Ctrl+L` | Clear |
| `Ctrl+F` | Apply the display filter |
| `Enter` | Apply the filter from the filter input box |

The Pause menu item and toolbar button are not fully synchronized in the current version. Prefer the toolbar `Pause/Resume` button when reliable pausing is required.

## 13. MCP Service (AI Agent Access)

The bundled standalone tool `hplc_mcp_server` (next to the main program; inside
the image for AppImage) exposes capture parsing as an MCP server for AI agents.
All tools are read-only, and conclusions trace back to specific frame indices
and fields.

### 13.1 Starting and Connecting

1. Start the MCP server from the main program's MCP menu. It listens on
   loopback `127.0.0.1:9477` by default, endpoint `POST /mcp`
   (MCP Streamable HTTP).
2. On start, a ready-made agent configuration prompt pops up; copy and paste
   it to your agent and it adds and connects by itself. The MCP menu entry
   reopens it anytime.
3. The first-run connection and admin passwords are defaults, shown in the
   dialog; change them promptly on the admin page. Only password hashes are
   stored (`mcp_server.json`, next to the program for tarball/installer,
   in the user config directory `~/.config/ZbMonitor/BPLC_STA_Monitor/`
   for AppImage). The default allowed capture directory is Documents.
4. It can also run standalone: `hplc_mcp_server --config <file>`, or directly
   (`--listen/--port/--password/--allow-dir`; plaintext password is for local
   debugging only). If an instance is already running externally, the main
   program only opens the admin page and does not take over; exiting the main
   program stops the process it launched.

### 13.2 Login and Tools

An agent logs in first (the `login` tool, or header auto-login, see 13.5);
only then do other tools work. Each session is an isolated handle with its
own open capture, and multiple users can call concurrently. Eleven tools:

| Tool | Description |
|---|---|
| `login` / `logout` | Log in and bind the handle / log out and release the capture |
| `open_capture` | Open and parse a capture (path + protocol required: GW_2022/GW_2026/NW_2021/NW_2026; capture files carry no protocol id) |
| `capture_summary` | Totals, accepted/rejected, red frames, frame-type/protocol distribution |
| `query_frames` | Display-filter query (same syntax as the UI), paged |
| `get_frame_tree` | Single-frame MSDU/beacon field tree + MPDU scalars (FCH/MPDU bit-field tree not yet included) |
| `get_context_frames` | Context rows around a center frame |
| `get_topology` | Nodes per NID (TEI/MAC/parent/role/online), pending joins, anomaly summary |
| `list_anomalies` | Anomalous frames: red / rejected with reason / severity>=2 nodes |
| `analyze_capture` | One-stop analysis: success rates (overall/by type/by station/ACK receive), broadcast and beacon counts and periods, inferred conflict-suspect windows (inference, not measurement, with evidence frame indices), nodes per level and neighbor counts, source-to-destination hop timing |
| `search_protocol_docs` | Search user-supplied protocol documents (see 13.4) |

Frame references are 1-based indices, matching the main window row numbers.

### 13.3 Admin Page and Security

The tool serves its own admin page on the same port at `/admin`, with a
separate admin password: session list (username/IP/connect and activity
time/status/current capture), kick, change connection password (new logins
only), change admin password, blacklist (saving disconnects matching
sessions), whitelist toggle and list (enabling disconnects unlisted
sessions); whitelist off and blacklist empty by default. Launching from the
main program opens the admin page without login (one-time ticket).

Security: `open_capture` only reads files under the configured allowed
directories; non-loopback listening forces TLS (HTTPS for both MCP and the
admin page), plaintext is loopback-only; login failures are rate-limited;
all tools are read-only.

### 13.4 Protocol Documents

Protocol documents are not bundled (neither extracts nor originals).
`search_protocol_docs` only has content when you supply your own document
directory (md files) via the `docs_dir` config setting; unconfigured or
missing, it returns empty hits plus a note, not an error.

### 13.5 magpie Unified Entry (Auto-Login)

If you manage several agents with magpie, add this service to magpie's
Library for unified distribution; agents connect already logged in, with
no password prompt to paste per agent:

1. In magpie Library (Library -> MCP) add a URL server named
   `hplc-wireshark`, URL `http://127.0.0.1:9477/mcp` (adjust to the
   actual listen address).
2. Add headers: `X-Hplc-Password: <connection password>` and
   `X-Hplc-User: <agent name>` (distinct username per agent for the
   admin page and audit log). Use `X-Hplc-Password` in the Library
   entry, not `Authorization: Bearer`: distributed through magpie,
   Authorization breaks the Codex handshake (send failure), while
   `X-Hplc-Password` passes on Claude, Codex and Copilot;
   `Authorization: Bearer` is for direct clients only.
3. Tick the agents that should get it; optionally turn on the MCP
   router (one magpie entry per agent). Restart the agents and call
   tools directly.

Header login shares the `login` tool's checks (rate limiting,
black/whitelist); a wrong password returns 401. Header passwords are
accepted only over TLS or from loopback, never plain text externally.
After changing the connection password, update the magpie Library
headers too. With the router on, anyone holding the magpie gateway key
can call every Library server; keep the key private.

## 14. Current Limitations

- The NW_2021 (Southern Grid) parser is implemented against the draft standard and has not yet been regression-tested with real field sample frames.
- Detailed protocol trees focus on BEACON, SOF, ACK, and COORD. SEARCH and SWITCH can appear in the list but do not have equally complete payload decoders.
- Filter expressions do not support parentheses.
- Export always writes all frames, not only the filtered view.
- New frames arriving while paused are not buffered.
- The toolbar `Settings` button is not connected in the current source version.
- Serial data-bit, stop-bit, and parity selections are not written into the effective capture configuration; the application operates as 8-N-1.

## 15. Build and Packaging

Environment:

| Component | Version |
|-----------|---------|
| Qt | 6.11.3 mingw_64 |
| MinGW | 13.1.0 |
| Build | qmake + mingw32-make |

Build:

```bash
export PATH="/c/Qt/Tools/mingw1310_64/bin:/c/Qt/6.11.3/mingw_64/bin:$PATH"
qmake BPLC_STA_Monitor.pro
mingw32-make -j4
```

Output:

```text
release/BPLC_STA_Monitor.exe
```

Package:

```bash
bash scripts/package.sh 1.3.0
```

Output:

```text
dist/BPLC_STA_Monitor_Setup_v1.3.0.exe
```
