# -*- coding: utf-8 -*-
"""NW_2026 应用层校验真机 tshark 端到端校验(CI:wireshark-lua-linux)。

用例: test/lua-smoke/app_smoke.lua 的 CASES(与无头冒烟同源,口径见 app_tshark_common.py)。
构造: 与 app_smoke.lua build_app 同构的载波 SOF 单站点 + 单 PB(136B) +
      标准 MAC 长帧头(32B) + MSDU(18B, VLAN=0 → APP), ICV/PBCS/FCCS 全部重算。
断言: -V 文本期望/禁止子串、Error 级专家信息、Info 列;另跑中文界面回退。
插件按绝对路径加载,公共模块 hplc_meter_frame.lua / hplc_nw_app.lua 从插件同目录加载。

用法:
  python3 app_tshark_check.py [--tshark /usr/bin/tshark] \
      --lua2021 packet-nw_2021.lua --lua2026 packet-nw_2026.lua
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
    "A1": ["南网NW_2026 双模通信数据链路层协议(SPLC)", "数据透传至设备", "Source Address",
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
    """CRC24(poly=0xC60001, init=0, LSB 先行; 覆盖给定范围的 count 字节)。"""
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
    f[0] = 0x01
    f[4] = 0x04
    f[6] = 0x20
    f[8] = 0x64
    f[12] = 0x20
    f[13:16] = crc24_calc(bytes(f[0:13])).to_bytes(3, "little")
    b = 20
    f[b] = 0x02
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


def _fch26(f):
    """两块帧的 FCH:PB 个数与 TMI"""
    f[4] = 0x08            # 物理块个数=2
    f[12] = 0x20


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tshark", default=DEFAULT_TSHARK)
    ap.add_argument("--lua2021", required=True)
    ap.add_argument("--lua2026", required=True)
    a = ap.parse_args()
    return run_all(a.tshark, [a.lua2021, a.lua2026], build_frame, "app_smoke.lua", "NW_2026_LANG", ZH_CHECKS, "APP TSHARK",
                   xblock=("nw_2026", _fch26, True))


if __name__ == "__main__":
    sys.exit(main())
