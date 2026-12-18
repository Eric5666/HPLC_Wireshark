# -*- coding: utf-8 -*-
"""NW_2021 应用层校验真机 tshark 端到端校验(CI:wireshark-lua-linux)。

与 app_tshark_check.py(2026)同构, 差异仅外层载波帧布局(南网 2021 表16):
  FCH byte7 = TMI(高4b) + PB个数(低4b) → 0x21(1 块, TMI=2 → 136B);
  FCH byte12 高 4b = 标准版本号 → 0x01(BPLC 旧布局; ==2 会让 packet-nw_2021 整帧委托 nw_2026)。
用例: test/lua-smoke/app_smoke_nw2021.lua 的 CASES(与无头冒烟同源)。

用法:
  python3 app_tshark_check_nw2021.py [--tshark /usr/bin/tshark] --lua2021 packet-nw_2021.lua
"""
import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from app_tshark_common import DEFAULT_TSHARK, run_all  # noqa: E402


# 应用层字段名恒英文(中文界面亦然);中文只留在值/含义。
# A1 前两项断言中文确实生效:协议描述(随界面语言)与 BID 释义值(双语值)均为中文,
# 英文环境下不可能出现,防 LANG 未生效时英文标签断言误通过。
ZH_CHECKS = {
    "A1": ["南网NW_2021 双模通信数据链路层协议", "数据透传至设备", "Source Address",
           "Forward Data Length", "Application Payload (APP Data)"],
    "B1": ["Detected as DL/T 698.45", "Header Check HCS", "Frame Check FCS"],
    "D1": ["Message List Object (SPLC Part 5 Table 23)", "Message Count", "Message Length [12b]"],
    "F2": ["Protocol Type", "Message Length [16b]"],
    "F3": ["UART Baud Rate", "Start Flag"],
    "H4": ["Extra Bytes"],
    "H9": ["Extended Domain"],
    "H10": ["Forward Data Length [16b]"],
}


def crc24_calc(body: bytes) -> int:
    """CRC24(poly=0xC60001, init=0, LSB 先行)。"""
    crc = 0
    for b in body:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xC60001 if crc & 1 else crc >> 1
    return crc & 0xFFFFFF


def crc32_le(body: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in body:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xEDB88320 if crc & 1 else crc >> 1
    return crc ^ 0xFFFFFFFF


def build_frame(app_bytes: bytes) -> bytes:
    pbsize = 136
    msdu_len = 18 + len(app_bytes)
    assert 32 + msdu_len + 4 <= pbsize - 8
    f = bytearray(16 + pbsize)
    f[0] = 0x01            # dt=1 SOF
    f[4] = 0x04
    f[6] = 0x20
    f[7] = 0x21            # TMI=2(高4b) + PB个数=1(低4b)
    f[8] = 0x64            # 帧长(12b)
    f[12] = 0x11           # 标准版本号=1 BPLC(高4b) + TMI_EXT=1(低4b)
    f[13:16] = crc24_calc(bytes(f[0:13])).to_bytes(3, "little")
    b = 20
    f[b] = 0x02            # MAC 版本=1, 长帧头
    f[b + 2 : b + 4] = msdu_len.to_bytes(2, "little")
    f[b + 4] = 0x01
    ms = b + 32
    f[ms + 0 : ms + 6] = bytes.fromhex("020000000001")
    f[ms + 6 : ms + 12] = bytes.fromhex("020000000002")
    f[ms + 12 : ms + 16] = bytes(4)          # VLAN=0 → APP
    f[ms + 16 : ms + 18] = bytes([0x01, 0x00])
    f[ms + 18 : ms + 18 + len(app_bytes)] = app_bytes
    icv = crc32_le(bytes(f[b + 32 : b + 32 + msdu_len]))
    f[b + 32 + msdu_len : b + 32 + msdu_len + 4] = icv.to_bytes(4, "little")
    f[16 + pbsize - 3 : 16 + pbsize] = crc24_calc(bytes(f[16 : 16 + pbsize - 3])).to_bytes(3, "little")
    return bytes(f)


def _fch21(f):
    """两块帧的 FCH:PB 个数与 TMI"""
    f[4] = 0x04
    f[7] = 0x22            # PB 个数=2 + TMI=2(136B 块)
    f[12] = 0x01


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tshark", default=DEFAULT_TSHARK)
    ap.add_argument("--lua2021", required=True)
    a = ap.parse_args()
    return run_all(a.tshark, [a.lua2021], build_frame, "app_smoke_nw2021.lua", "NW_2021_LANG", ZH_CHECKS, "APP TSHARK(2021)",
                   xblock=("nw_2021", _fch21, False))


if __name__ == "__main__":
    sys.exit(main())
