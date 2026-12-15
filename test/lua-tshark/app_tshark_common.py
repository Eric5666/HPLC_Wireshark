# -*- coding: utf-8 -*-
"""南网应用层真机 tshark 校验公共部分(app_tshark_check.py / app_tshark_check_nw2021.py 共用)。

用例与无头冒烟同源:直接解析 test/lua-smoke/app_smoke*.lua 的 CASES 表
({ name, hex, expect, notexpect, info }),不另存副本。冒烟 tree_blob 里专家信息记作
"EXPERT:文本",真机 -V 输出为 "[Expert Info (Error/Malformed): 文本]",按下列口径换算:
  expect    "EXPERT:x"  ⇒ -V 含 Error 级专家信息且含 x(x 为空只要求有 Error 级专家信息)
  expect    "WARN:x"    ⇒ -V 含 Warning 级专家信息且含 x
  notexpect "EXPERT:"   ⇒ -V 不含 Error 级专家信息(Warning 级不算)
其余子串按原样在 -V 文本中查找;info 在 Info 列中查找。
"""
import os
import re
import struct
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SMOKE_DIR = os.path.join(HERE, "..", "lua-smoke")
DEFAULT_TSHARK = "/usr/bin/tshark" if os.path.isfile("/usr/bin/tshark") else r"C:\Program Files\Wireshark\tshark.exe"
ERR_RE = re.compile(r"\[Expert Info \(Error/[^)]*\): ([^\]]*)\]")
WARN_RE = re.compile(r"\[Expert Info \(Warning/[^)]*\): ([^\]]*)\]")


def _strs(block):
    return re.findall(r"\[\[(.*?)\]\]", block)


def load_cases(smoke_file):
    s = open(os.path.join(SMOKE_DIR, smoke_file), encoding="utf-8").read()
    body = s[s.index("local CASES = {"):]
    body = body[: body.index("\n}\n")]
    cases = []
    for line in body.splitlines():
        m = re.match(r"\s*\{ name = \[\[(.*?)\]\], hex = \[\[([0-9A-Fa-f]*)\]\], expect = \{(.*?)\}, "
                     r"notexpect = \{(.*?)\}, info = \{(.*?)\} \},?\s*$", line)
        if m:
            cases.append({"name": m.group(1), "hex": m.group(2), "expect": _strs(m.group(3)),
                          "notexpect": _strs(m.group(4)), "info": _strs(m.group(5))})
    return cases


def write_pcap(path, payload, linktype=149):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))
        f.write(struct.pack("<IIII", 1700000000, 0, len(payload), len(payload)))
        f.write(payload)


def run_tshark(tshark, luas, pcap, extra, env):
    cmd = [tshark, "-r", pcap]
    for l in luas:
        cmd += ["-X", "lua_script:" + os.path.abspath(l)]
    r = subprocess.run(cmd + extra, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       env=env, timeout=90)
    return r.stdout + r.stderr


def run_all(tshark, luas, build_frame, smoke_file, lang_var, zh_checks, label):
    if not os.path.isfile(tshark):
        print("tshark not found:", tshark)
        return 2
    cases = load_cases(smoke_file)
    tmp = tempfile.mkdtemp(prefix="nw-app-tshark-")
    env = dict(os.environ, **{lang_var: "en"})
    total = bad = 0

    def check(ok, msg):
        nonlocal total, bad
        total += 1
        if not ok:
            bad += 1
        print(("PASS" if ok else "FAIL") + "  " + msg)

    pcaps = {}
    for c in cases:
        tag = c["name"].split()[0]
        pcap = os.path.join(tmp, f"app_{tag}.pcap")
        write_pcap(pcap, build_frame(bytes.fromhex(c["hex"])))
        pcaps[tag] = pcap
        v = run_tshark(tshark, luas, pcap, ["-V"], env)
        inf = run_tshark(tshark, luas, pcap, ["-T", "fields", "-e", "_ws.col.Info"], env)
        errs = ERR_RE.findall(v)
        warns = WARN_RE.findall(v)
        check("Lua: Error" not in v and "Lua Error" not in v, f"[{c['name']}] 无 Lua 运行错误")
        for s in c["expect"]:
            if s.startswith("EXPERT:"):
                x = s[len("EXPERT:"):]
                check(any(x in e for e in errs), f"[{c['name']}] 应有 Error 级专家信息含 {x!r}")
            elif s.startswith("WARN:"):
                x = s[len("WARN:"):]
                check(any(x in w for w in warns), f"[{c['name']}] 应有 Warning 级专家信息含 {x!r}")
            else:
                check(s in v, f"[{c['name']}] 应含 {s!r}")
        for s in c["notexpect"]:
            if s == "EXPERT:":
                check(not errs, f"[{c['name']}] 不应有 Error 级专家信息 (实际 {errs[:2]})")
            else:
                check(s not in v, f"[{c['name']}] 不应含 {s!r}")
        for s in c["info"]:
            check(s in inf, f"[{c['name']}] Info 应含 {s!r} (info={inf.strip()[:120]})")

    # 中文界面回退:不设语言变量(CI 与中文系统一致按 LANG 判定;此处显式 LANG=zh_CN.UTF-8)
    zh_env = dict(os.environ, LANG="zh_CN.UTF-8")
    zh_env.pop(lang_var, None)
    for tag, needles in zh_checks.items():
        vzh = run_tshark(tshark, luas, pcaps[tag], ["-V"], zh_env)
        for s in needles:
            check(s in vzh, f"[zh {tag}] 应含 {s!r}")

    print(f"{label} RESULT: {total - bad}/{total} passed")
    return 0 if bad == 0 else 1
