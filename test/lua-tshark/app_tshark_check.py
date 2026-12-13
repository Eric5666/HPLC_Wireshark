# -*- coding: utf-8 -*-
"""应用层校验(645/698 内嵌帧 + 表2 帧长)真机 tshark 端到端校验。

输入: .temp/app_cases.json(由 gen_app_smoke.py 生成:name/hex/expect/notexpect/info)
构造: 与 .temp/lua-check/app_smoke.lua build_app 同构的载波 SOF 单站点 + 单 PB(136B) +
      标准 MAC 长帧头(32B) + MSDU(18B, VLAN=0 → APP), ICV/PBCS/FCCS 全部重算。
断言: -V 文本期望/禁止子串 + Info 列; 另跑一次不设 NW_2026_LANG 的中文界面回退。

用法:
  python app_tshark_check.py --tshark "C:\\Program Files\\Wireshark\\tshark.exe" \
      --lua2021 packet-nw_2021.lua --lua2026 packet-nw_2026.lua
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CASES_JSON = os.path.join(HERE, "app_cases.json")

# 选 8 个代表用例跑真机(全量 18 个已在 wasmoon 冒烟覆盖)
PICK = ["A1", "A2", "A3", "B1", "B3", "C1", "D1", "F1"]

ZH_CHECKS = {"A1": ["DL/T 645-2007 帧", "主站命令帧"], "B1": ["DL/T 698.45-2017 帧"]}


def crc24_lsb(data: bytes) -> int:
    crc = 0
    for b in data[: len(data) - 3] if False else data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xC60001 if crc & 1 else crc >> 1
    return crc & 0xFFFFFF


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


def write_pcap(path, payload, linktype=149):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))
        f.write(struct.pack("<IIII", 1700000000, 0, len(payload), len(payload)))
        f.write(payload)


def run_tshark(tshark, lua1, lua2, pcap, extra, env):
    cmd = [tshark, "-r", pcap, "-X", "lua_script:" + lua1, "-X", "lua_script:" + lua2] + extra
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       env=env, timeout=90)
    return r.stdout + r.stderr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tshark", default=r"C:\Program Files\Wireshark\tshark.exe")
    ap.add_argument("--lua2021", required=True)
    ap.add_argument("--lua2026", required=True)
    ap.add_argument("--cases", default=CASES_JSON)
    a = ap.parse_args()
    if not os.path.isfile(a.tshark):
        print("tshark not found:", a.tshark)
        return 2
    cases = {c["name"][:2]: c for c in json.load(open(a.cases, encoding="utf-8"))}
    tmp = tempfile.mkdtemp(prefix="nw2026-app-")
    env = dict(os.environ, NW_2026_LANG="en")
    total = bad = 0

    def check(ok, label):
        nonlocal total, bad
        total += 1
        if not ok:
            bad += 1
        print(("PASS" if ok else "FAIL") + "  " + label)

    for tag in PICK:
        c = cases[tag]
        pcap = os.path.join(tmp, f"app_{tag}.pcap")
        write_pcap(pcap, build_frame(bytes.fromhex(c["hex"])))
        v = run_tshark(a.tshark, a.lua2021, a.lua2026, pcap, ["-V"], env)
        inf = run_tshark(a.tshark, a.lua2021, a.lua2026, pcap, ["-T", "fields", "-e", "_ws.col.Info"], env)
        for s in c["expect"]:
            check(s in v, f"[{tag} {c['name']}] 应含 {s!r}")
        for s in c["notexpect"]:
            check(s not in v, f"[{tag} {c['name']}] 不应含 {s!r}")
        for s in c["info"]:
            check(s in inf, f"[{tag} {c['name']}] Info 应含 {s!r} (info={inf.strip()[:120]})")

    # 中文界面回退:不设 NW_2026_LANG
    zh_env = dict(os.environ)
    zh_env.pop("NW_2026_LANG", None)
    for tag, needles in ZH_CHECKS.items():
        pcap = os.path.join(tmp, f"app_{tag}.pcap")
        vzh = run_tshark(a.tshark, a.lua2021, a.lua2026, pcap, ["-V"], zh_env)
        for s in needles:
            check(s in vzh, f"[zh {tag}] 应含 {s!r}")

    print(f"APP TSHARK RESULT: {total - bad}/{total} passed")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
