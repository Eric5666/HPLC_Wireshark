#!/usr/bin/env python3
"""Craft a GW_2026 aggregate MAC frame (P6/§6.4.6) for the p6 probe.

Reuses gw2026-learn-probe's gw2026_craft.py helpers (data_sof/msdu_base/assoc_cnf_body).
Frame: single-PB DATA SOF whose MSDU body = 2 sub-MAC-frames:
  sub1: MSDU_BASE short head + MMe(0x0001 AssocCnf, sta TEI 27) + CRC32,
        AggregateMacFlag (4,5,1) = 1 (follows another MAC frame)
  sub2: same shape, sta TEI 28, AggregateMacFlag = 0 (last)
Output: gw2026_p6_agg.bin ([u32 len][isRF 1B][MPDU] records)
"""
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "gw2026-learn-probe"))
from gw2026_craft import data_sof, msdu_base, assoc_cnf_body, set_bits, CCO_MAC  # noqa: E402


def agg_frame():
    # 子帧1: 管理消息 0x0001 关联确认(sta TEI 27),聚合标识=1
    sub1 = bytearray(msdu_base(1, 27, CCO_MAC, 0xAABBCCDDEE0B, 0,
                                b"\x01\x00\x00\x00"
                                + assoc_cnf_body(27, 0xAABBCCDDEE0B),
                                long_head=False))
    set_bits(sub1, 4, 5, 1, 1)   # 表2 (4,5,1) AggregateMacFlag = 1
    # 子帧2: 关联确认(sta TEI 28),聚合标识=0(末帧)
    sub2 = msdu_base(1, 28, CCO_MAC, 0xAABBCCDDEE0C, 0,
                     b"\x01\x00\x00\x00"
                     + assoc_cnf_body(28, 0xAABBCCDDEE0C),
                     long_head=False)
    msdu = bytes(sub1) + sub2
    assert len(msdu) <= 132, len(msdu)   # PB136 - 4B CRC24 余量
    return data_sof(msdu, 27)


def main():
    out = os.path.join(os.path.dirname(__file__), "gw2026_p6_agg.bin")
    mpdu = agg_frame()
    rec = struct.pack("<I", 1 + len(mpdu)) + b"\x00" + mpdu
    with open(out, "wb") as f:
        f.write(rec)
    print("gw2026_p6_agg.bin: %d bytes (mpdu %d)" % (len(rec), len(mpdu)))


if __name__ == "__main__":
    main()
