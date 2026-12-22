# Wireshark Dissector Plugin

> This directory is maintained alongside the **BPLC_STA_QtMonitor** project. It contains the
> Wireshark dissectors and companion capture-conversion tools for both the State Grid (SGCC)
> and China Southern Power Grid (CSG) dual-mode protocols (the SGCC one was copied from
> `monitor/HPLC_HRF_Wireshark`).

Two independent dissectors, can be loaded at the same time without conflict:

- **packet-gw_2022.lua** — State Grid *Dual-Mode Communication Interoperability Technical
  Specification Part 4-2: Data Link Layer Communication Protocol*
- **packet-nw_2021.lua** — CSG dual-mode 2021 draft (link layer differs substantially from
  SGCC: 4-bit SNID instead of 24-bit NID, 4-byte PB header in SOF blocks, 32B/12B MAC
  header + MSDU header with MAC48b+VLAN, 6-byte MMe management message header)

Filter field names carry a `gw_2022.` / `nw_2021.` prefix respectively, so display/filter/
coloring never clash; captures are told apart by pcap linktype (see
[Capture file format requirements](#capture-file-format-requirements)).

## Files

The installer's `wireshark_support_plugins/` directory ships **only the 12 files marked ✅**
below (10 rows; the capture-tool row and the manual row hold 2 files each), plus one PDF of this
manual in each language — 14 files in total, which the packaging scripts assert.
Files marked ❌ exist **in the source repository only** and are not distributed: they are
development regression samples and intermediate artifacts that ordinary users never need,
and shipping them only clutters the installed directory.

| File | Description | Shipped |
|---|---|---|
| `packet-gw_2022.lua` | **SGCC GW_2022 Lua dissector (HDC 1.0; entry with version dispatch)** | ✅ |
| `packet-gw_2026.lua` | **SGCC GW_2026 / HDC 2.0 Lua dissector (entered via gw_2022 version delegation)** | ✅ |
| `packet-nw_2021.lua` | **CSG NW_2021 Lua dissector (BPLC; entry with version dispatch)** | ✅ |
| `packet-nw_2026.lua` | **CSG NW_2026 / SPLC 2026 Lua dissector (entered via nw_2021 version delegation; also entered by carrier SOF frames with version≠2 but PB-header aggregation flag=1 — aggregated BPLC frames, Table 20 layout + cascade MAC frame splitting)** | ✅ |
| `hplc_meter_frame.lua` | **Shared frame recognition module** (forwarded-frame detection, checks and field trees: DL/T 645 / DL/T 698.45 plus Modbus RTU and DLMS/COSEM HDLC / wrapper; transparent/reserved protocol types and 0x0041 message content are auto-detected ("Detected as X" plus full fields, otherwise hex only); loaded by `packet-gw_2022.lua` / `packet-gw_2026.lua` / `packet-nw_2021.lua` / `packet-nw_2026.lua` from the same directory, so keep it next to them; if it is missing the plugins still load and forwarded data is shown as hex with an error node) | ✅ |
| `hplc_nw_app.lua` | **Shared NW application-layer module** (packet length, extended domain, transparent service data units and embedded meter frame checks; loaded by `packet-nw_2021.lua` / `packet-nw_2026.lua` from the same directory, so keep it next to them; if it is missing the plugins still load and the application payload is shown as raw data with an error node) | ✅ |
| `bin2pcap.py` | BIN replay file → pcap (auto protocol detect, `--gw`/`--nw` to force) | ✅ |
| `serial2pcap.py` | **Live serial capture → pcap** (`--gw`/`--nw` to force protocol) | ✅ |
| `BPLC_Serial_Capture.bat` + `bplc_serial_extcap.py` | **Native serial capture inside Wireshark (extcap)** | ✅ |
| `README.md` / `README_EN.md` | This manual (zh/en); also attached as PDF in the installer | ✅ |
| `test_2026/` | New-protocol test frame generators and pcaps (GW: gen_gw2026_test_pcap.py; NW: gen_2026_test_pcap.py) | ❌ repo only |
| `gen_test_pcap.py` / `gen_assoc_req_test.py` | SGCC test frame generators | ❌ repo only |
| `gen_nw_test_pcap.py` | CSG test frame generator (full FCCS/PB CRC24/BPCS/ICV values) | ❌ repo only |
| `DESIGN.md` | Implementation notes | ❌ repo only |

> When you need those regression samples, take them from the source repository (the equivalents
> under `samples/` and `wireshark_support_plugins/`), or regenerate them on the fly with the
> shipped `gen_*.py` / `bin2pcap.py`.

## Quick start

### Offline replay (bin file)

```
python bin2pcap.py BPLC_xxx.bin        # auto protocol detection (structure vote, ties fall back to SGCC)
python bin2pcap.py --nw BPLC_xxx.bin   # force CSG NW_2021
python bin2pcap.py --gw BPLC_xxx.bin   # force SGCC GW_2022
```

Generates a `.pcap` with the same name; open it in Wireshark.

### Live serial capture

```
python serial2pcap.py COM8 460800 capture.pcap    # auto protocol detection (--gw/--nw to force)
```

Writes pcap while capturing; can be opened live in Wireshark.

### Serial capture directly in Wireshark (extcap, recommended)

Copy `BPLC_Serial_Capture.bat` and `bplc_serial_extcap.py` to `%APPDATA%\Wireshark\extcap\`
(requires python + pyserial on PATH), restart Wireshark — two interfaces appear in the
capture list:

- **NW_2021/NW_2026_Capture** (BPLC+SPLC) → dissected by `packet-nw_2021.lua` (USER5;
  aggregated BPLC frames are dispatched to `packet-nw_2026.lua` by version)
- **GW_2022/GW_2026_Capture** (HDC1.0+2.0) → dissected by `packet-gw_2022.lua` (USER4)

Configure **COM port** (auto-enumerated, incl. com0com virtual pairs) and **baud rate**
(default 460800), then Start. Each record carries a 4-byte media header
`[phr_mcs][option][channel][isRF]`, so the dissector picks PLC or RF **per frame** —
mixed-media captures are fully supported. Timestamps match serial2pcap (first frame =
local time, then NTB-delta × 40 ns).

### Multi-block frames and byte highlighting

When the MSDU spans several physical blocks (block-tail CRC24 + next PB header sit inside
the MAC frame):

- The hex pane **always shows the complete original frame** (single tab, PB headers and
  block-tail PBCS never removed)
- Clicking "PB N" highlights the whole block (header + CRC included)
- MAC-frame / APP-payload fields highlight their data bytes; **fields crossing a block
  boundary are split into one tree item per block**, each highlighting only that block's
  data segment (inter-block PB header/CRC excluded)
- Field values and ICV/PB CRC checks are computed byte-exactly over the reassembled
  block-body stream

### Dissection（IMPORTANT: load BOTH scripts per protocol）

Wireshark GUI: copy all 6 Lua files (`packet-gw_2022.lua` / `packet-gw_2026.lua` /
`packet-nw_2021.lua` / `packet-nw_2026.lua` / shared modules `hplc_meter_frame.lua` / `hplc_nw_app.lua`) to
`%APPDATA%\Wireshark\plugins\`, then restart to auto-load (both shared modules must sit in the
same directory as the plugins).
Command line (**both old+new scripts of a protocol must be loaded together** —
2.0/SPLC frames are delegated by the entry dissector via the FCH version field;
loading only the old script shows a fallback warning and best-effort 1.0 parsing
on 2.0 frames):

```
tshark -r capture.pcap -X lua_script:packet-gw_2022.lua -X lua_script:packet-gw_2026.lua -V
tshark -r capture.pcap -X lua_script:packet-nw_2021.lua -X lua_script:packet-nw_2026.lua -V
```

Version dispatch (FCH standard version, byte12 high nibble): SGCC 0=HDC 1.0 inline /
1 and reserved → delegate `gw_2026`; CSG SOF dispatched by standard version (1=BPLC
inline / 2=SPLC → delegate `nw_2026`); **aggregation exception: carrier SOF frames with
version≠2 but PB-header aggregation flag=1 (Table 47 byte2 bit0) are also delegated to
`nw_2026`** (nw_2021 has no cascade splitting; parsed as Table 20 layout + cascade MAC
frame splitting, verified with 5 cascaded APP messages). See "Version-adaptive delegation" below (Chinese section).

**SGCC version fallback (only when GW_2026 is selected, off by default)**: in HDC 1.0 (version 0)
frames, beacon items (0x06/0x07/0x08/0xC1/0xC2) and MMe (0x0011-0x0015) that are reserved in
HDC 1.0 but defined in HDC 2.0 can be decoded as HDC 2.0 with a warning. Lua has no notion of the
selected protocol (both scripts installed may still mean GW_2022), so enable the preference
"Protocols → GW_2026 → GW_2026 selected" (`gw_2026.hdc1_fallback`, CLI `-o gw_2026.hdc1_fallback:TRUE`);
when off there is no fallback. Frames whose beacon BPCS / MSDU ICV fails are never re-decoded.
**CSG**: standard version 1 (BPLC) SOF frames carrying SPLC extended MMe (0x0080-0x0085, PLC and RF)
are delegated to `nw_2026` and decoded as SPLC (backward compatible, no warning); versions 0 / 3-15
are reserved and do not fall back.

## English display

Field language **automatically follows the Wireshark UI language**
(Edit → Preferences → Appearance → Language), no extra setup:

- UI set to English → field names / value_string / tree nodes all English
- UI set to Chinese (or follows system Chinese) → all Chinese

How it works: Wireshark 4.x stores the UI language in `%APPDATA%\Wireshark\language`
(content `language: en`); the dissector reads it at load time to choose field names.

> Env vars override (take priority over the UI language): SGCC `HPLC_RF_LANG=en` / `=zh`,
> CSG `NW_2021_LANG=en` / `=zh` (2021 plugin), `NW_2026_LANG=en` / `=zh` (2026 plugin).

## Updating the installed plugins (avoiding dissector divergence)

Once installed, the plugins are **copied** into `%APPDATA%\Wireshark\plugins\`, so a change on
the repository side does not propagate automatically. The symptom is "the protocol bug was
clearly fixed in the code, but Wireshark still shows the old behaviour" — the root cause is a
**silent divergence between the deployed copy and the repository source**.

Sync from the repository (recommended, one command):

```bash
bash scripts/sync_wireshark_plugins.sh --install
```

The script compares file contents and only copies what actually differs; **restart Wireshark**
afterwards so the new plugins get loaded.

Check for divergence without modifying anything (returns non-zero if any file differs):

```bash
bash scripts/sync_wireshark_plugins.sh --check
```

> The installer package does not have this problem: `scripts/package_ci.sh` re-copies from this
> `wireshark_support_plugins/` directory into `release/` on every build, and then verifies the
> result byte-for-byte (a mismatch fails CI). Only the copy you placed into `%APPDATA%`
> by hand needs manual syncing.

## Capture file format requirements

- Encapsulation = **USER DLT**; frame content = raw_wire byte stream as-is
  (0x3C frame stream, without the BIN replay file header)
- The two protocols use distinct USER channels (chosen automatically by
  `bin2pcap.py` / `serial2pcap.py`):

| Protocol | PLC (carrier) | RF (wireless) | Dissector |
|---|---|---|---|
| SGCC GW_2022 | USER0 = linktype 147 / encap 45 | USER1 = linktype 148 / encap 46 | `packet-gw_2022.lua` |
| CSG NW_2021 | USER2 = linktype 149 / encap 47 | USER3 = linktype 150 / encap 48 | `packet-nw_2021.lua` |
| SGCC GW_2022 **mixed** (serial capture) | USER4 = linktype 151 / encap 49, record = 4B media header `[phr_mcs][option][channel][isRF]` + MPDU | same | `packet-gw_2022.lua` |
| CSG NW_2021 **mixed** (serial capture) | USER5 = linktype 152 / encap 50, same layout | same | `packet-nw_2021.lua` |

With the mixed format the dissector **reads isRF from the media header per frame** and picks
the PLC or RF branch (protocol column shows HPLC/RF per frame), so PLC and RF frames can be
freely interleaved in one capture; the extcap serial capture uses this format. Legacy
pure-MPDU files (linktype 147-150) keep working unchanged.

## Coverage

### SGCC GW_2022 (packet-gw_2022.lua)

| Layer | Status |
|---|---|
| MPDU frame control 16B (Table 13) | ✅ complete |
| DT demux (beacon/SOF/SACK/coordination) | ✅ variable region complete |
| Beacon payload + beacon mgmt info entries (Table 38/44-57) | ✅ complete |
| Physical block header (Table 37) | ✅ complete |
| Standard/single-hop MAC frame header (Table 4/11) | ✅ complete |
| Management message body (21 MMTYPE, Table 60-122) | ✅ complete |
| Wireless discovery list (Table 123-137, TLV) | ✅ complete |
| Source/Destination columns | ✅ complete |
| Bilingual (Chinese/English) display | ✅ complete |
| ICV / FCCS / BPCS CRC check | ✅ complete (raw value + calculated + pass flag) |

### CSG NW_2021 (packet-nw_2021.lua)

| Layer | Status |
|---|---|
| MPDU frame control 16B (frame type / ConInd / SNID + per-frame variable region) | ✅ complete |
| ACK extended frame types (normal/search/sync/channel-switch) | ✅ complete (10-12 CSG extensions deferred, same as Qt monitor) |
| Beacon payload (6B fixed head + 6 mgmt item types + BPCS + reserved byte) | ✅ complete |
| SOF physical blocks (4B PB header + body + reserved + CRC24, multi-block MAC reassembly) | ✅ complete |
| MAC header (long 32B / short 12B / single-hop 4B) + MSDU header (MAC48b + VLAN + type) | ✅ complete |
| MMe management message body (17 MMType) | ✅ complete (0x0083/0x0084 deferred, same as Qt monitor; 0x00A0-0x00A2 IoT access implemented) |
| APP application packet (channel control info + business header + BID description) | ✅ complete |
| Source/Destination columns (with TEI↔MAC learning) | ✅ complete |
| Bilingual (Chinese/English) display | ✅ complete |
| FCCS / PB CRC24 / BPCS / MSDU ICV check | ✅ complete (raw value + calculated + pass flag) |

### SGCC GW_2026 / HDC 2.0 (packet-gw_2026.lua, entered via gw_2022 version delegation)

| Layer | Status |
|---|---|
| MPDU frame control 16B (Table 4: NID 16bit + standard version) | ✅ complete |
| SOF variant field (Table 7: frame-type dispatch data/channel-probe/OFDMA/TDA) + PB size (Table 8) | ✅ complete |
| SACK (Table 14, 68-bit bitstream) | ✅ complete |
| Beacon (Table 5 + new entries 0x06/0x07/0x08/0xC1/0xC2) | ✅ complete |
| Standard/single-hop MAC header (Table 2 new fields / Table 3 aggregate flag) | ✅ complete |
| Single-hop message types 0/1/2/128/129 (Table 3) | ✅ complete |
| RF discovery list (Tables 91-103: attr/route/neighbor non-bitmap+bitmap/BRUSNR32) | ✅ complete |
| Carrier discovery list (Tables 62/63-68/76/77, combos 10/11 with BRU) | ✅ complete |
| Channel evaluation update (Tables 106-108: BRU SNR/SAT config/select/bitload) | ✅ complete |
| MMe body (Table 43: 0x0011-0x0014 Bitloading/grouping) | ✅ complete |
| SNR/RSSI quantization (wireless Tables 97-101, carrier Tables 70-74) | ✅ complete |
| Bilingual + FCCS/PB/MSDU CRC/ICV verification | ✅ complete |

### CSG NW_2026 / SPLC 2026 (packet-nw_2026.lua, entered via nw_2021 version delegation)

| Layer | Status |
|---|---|
| MPDU frame control 16B (Table 16: ConInd/SNID 4b+per-frame-type high bit merged to 5bit/version) | ✅ complete |
| SPLC SOF (Tables 23-26: single-site/multi-site DL-OFDMA eFC 16B→PB base 32/training) | ✅ complete |
| RF SOF (Table 131: frame length/payload PB size/MCS/retransmit) | ✅ complete |
| PB lookup tables (BPLC TMI / SPLC TMI index / RF PBLen; PB block 4B header+body+reserved+CRC24) | ✅ complete |
| Beacon (Table 51 additions: PLC capability/network version) | ✅ complete |
| MAC header (long 32B/short 12B/single-hop 4B, Table 6 dispatch) + RF discovery list (Tables 214-227) | ✅ complete |
| MMe incl. IoT access 0x00A0-0x00A2 (Tables 39/40/42/243/244/246) | ✅ complete |
| Source/Destination columns (with TEI↔MAC learning) + bilingual + all CRC verification | ✅ complete |

## Key implementation notes (byte order)

**All multi-byte fields in this protocol are little-endian.** Based on the authoritative
BPLC monitor code: `BitDefine.getdata` → `byte_data << (8*(byte_num-start_byte))` and
`main.py` → `b_nid = data[2] | data[3]<<8 | data[4]<<16`.

- **Bit order**: within a byte bit0 = LSB, continuous across bytes. `read_bits(tvb, start_bit, nbits)` reads by absolute bit offset.
- **12-bit fields** (TEI etc.) cross byte boundaries; use `read_bits` + explicit value add.
- **Whole-byte multi-byte fields** (NID/BTS/MSDU sequence number) little-endian, `tvb(off,len):le_uint()`.
- **Timestamp (BTS/NTB)**: NTB (25 MHz, 40 ns/tick, ~171.8 s wrap). Seconds = NTB/25,000,000.
- **Beacon physical block size**: looked up from FCH byte 9 high 4 bits (TMI) (0/1→520, 2-6→136, 7-10→520, 11/12→264, 13/14→72).
- **Beacon entry length**: the length field includes the header + the length field itself; content length = len_raw-2 (normal) / len_raw-3 (0xC0).

## FAQ

**1. Startup reports `"hplc_rf.xxx" is not a valid protocol field`** —
`%APPDATA%\Wireshark\colorfilters` still uses the old field names; replace `hplc_rf.*`
with `gw_2022.*` (and add `nw_2021.*` rules as needed).

**2. Old plugin steals the DLT / Lua out-of-bounds error on beacons** — remove/rename
`%APPDATA%\Wireshark\plugins\packet-hplc_rf.lua` (superseded by `packet-gw_2022.lua`).

**3. extcap "cannot open serial port" (PermissionError)** — the port is held by another
program, or you picked the wrong end of a com0com virtual pair (e.g. COM90/COM91):
capture from the **other** end of the pair.

**4. COM90/COM91 missing from the dropdown** — pyserial cannot enumerate com0com ports;
the script also reads the SERIALCOMM registry, ports appear once the pair exists.

**5. "Error from extcap pipe" popup on stop** — old builds wrote info lines to stderr
(Wireshark treats any extcap stderr as an error popup); now logged to
`%APPDATA%\Wireshark\extcap\bplc_extcap_debug.log`.

**6. Port cannot be reopened after stop** — old builds left an orphaned python child
holding the port; a parent-process watchdog now releases it within 0.5 s.

**7. Multi-block frames: ICV failed / stray bytes inside the APP payload** — fixed by the
block-body logical view (see Multi-block frames above).

**8. Changes via `-X lua_script:` seem to have no effect**
The installed copy under `%APPDATA%\Wireshark\plugins\` and the dev file passed to
`-X lua_script:` register the **same Proto name and conflict** (`-X` load aborts; the
installed copy wins — easily misread as "my change did nothing"). Before debugging with
`-X`, `cp` the latest script into the plugins folder, or use `--persconf` with a separate
config directory.

## Compatibility

The script does not depend on the bit/bit32 library and does not use the native `&` operator
(pure arithmetic `band`), compatible with standard Wireshark and custom builds
(WiresharkRenesas etc.).

## Next steps (optional)

(None — ICV/FCCS/BPCS CRC check is implemented.)
