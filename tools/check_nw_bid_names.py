#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""南网应用层业务标识(BID)英文名跨侧一致性检查。

C++ 单一释义表在 src/protocol/common/nw_app_bid.h 的 register_en 注册表,
nw_2021/nw_2026 msdu parser 另有同名重复注册;Lua 两插件在
business_id_name() 里逐项写 T(中文, 英文)。三处靠人工同步曾漂移
(如 Reboot Node 对 Node Restart),本脚本把中文名 -> 英文名映射抽出来
逐项比对。覆盖范围:nw_app_bid.h 为规范全集,两份 Lua 与之全量比对
(缺项、多项、同中文名英文不一致即失败);两 parser 只校验其已存在的
重复注册与规范一致,不要求重复注册全部 BID(运行时用共享表)。

用法: python3 tools/check_nw_bid_names.py
退出码: 0 一致;1 不一致(逐项打印)。
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CPP_FILES = [
    "src/protocol/common/nw_app_bid.h",
    "src/protocol/nw_protocol/nw_2021/nw_2021_msdu_parser.cpp",
    "src/protocol/nw_protocol/nw_2026/nw_2026_msdu_parser.cpp",
]
LUA_FILES = [
    "wireshark_support_plugins/packet-nw_2021.lua",
    "wireshark_support_plugins/packet-nw_2026.lua",
]
# nw_app_bid.h 注册表即 BID 名全集;msdu parser 里还有非 BID 注册,只比对 BID 键。
BID_HEADER = CPP_FILES[0]


def cpp_map(path):
    text = (ROOT / path).read_text(encoding="utf-8")
    out = {}
    for zh, en in re.findall(r'register_en\("([^"]+)",\s*"([^"]+)"\)', text):
        out.setdefault(zh, set()).add(en)
    return out


def lua_bid_map(path):
    text = (ROOT / path).read_text(encoding="utf-8")
    m = re.search(r"local function business_id_name\(.*?\nend\n", text, re.S)
    if not m:
        raise SystemExit(f"{path}: business_id_name() not found")
    out = {}
    for zh, en in re.findall(r'"([^"]*[一-鿿][^"]*)",\s*"([^"]+)"', m.group(0)):
        out.setdefault(zh, set()).add(en)
    return out


def main():
    canonical = cpp_map(BID_HEADER)
    problems = []
    for zh, ens in sorted(canonical.items()):
        if len(ens) != 1:
            problems.append(f"{BID_HEADER}: {zh!r} registered with multiple English names {sorted(ens)}")
    canon = {zh: next(iter(ens)) for zh, ens in canonical.items() if len(ens) == 1}

    for path in CPP_FILES[1:]:
        for zh, ens in sorted(cpp_map(path).items()):
            if zh in canon and ens != {canon[zh]}:
                problems.append(f"{path}: {zh!r} = {sorted(ens)}, canonical {canon[zh]!r}")

    for path in LUA_FILES:
        lua = lua_bid_map(path)
        for zh in sorted(set(canon) - set(lua)):
            problems.append(f"{path}: missing BID name {zh!r} ({canon[zh]!r})")
        for zh in sorted(set(lua) - set(canon)):
            problems.append(f"{path}: extra BID name {zh!r} = {sorted(lua[zh])}, not in C++ table")
        for zh in sorted(set(canon) & set(lua)):
            if lua[zh] != {canon[zh]}:
                problems.append(f"{path}: {zh!r} = {sorted(lua[zh])}, C++ canonical {canon[zh]!r}")

    if problems:
        print("NW BID name cross-side check: FAIL")
        for p in problems:
            print(" ", p)
        return 1
    print(f"NW BID name cross-side check: PASS ({len(canon)} canonical names, Lua x{len(LUA_FILES)} full compare, parser duplicate registrations consistent)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
