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
    # Lua 长字符串两种写法都要认:[[..]] 与 [=[..]=](内容含 [16b] 这类右括号结尾时
    # 只能用后者,如 C1 的 "Packet Length [16b]");只认前者会把该断言静默丢掉、计数少一。
    return [m.group(2) for m in re.finditer(r"\[(=*)\[(.*?)\]\1\]", block)]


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


def run_all(tshark, luas, build_frame, smoke_file, lang_var, zh_checks, label, xblock=None):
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

    if xblock:   # (proto, fch, raw_check):跨物理块端到端
        run_xblock(tshark, luas, xblock[0], xblock[1], env, check, xblock[2])

    print(f"{label} RESULT: {total - bad}/{total} passed")
    return 0 if bad == 0 else 1


# ── 跨物理块端到端(真实 tshark):两块 136B 载波 SOF,块间填可辨值(PB 头 C0..C3、块尾保留 C4),
#    用 PDML 读各字段的原帧位置,断言分段不落在块间、字节拼接 == 逻辑字节 ──
PBSIZE, PBBODY = 136, 128


def _crc24(b):
    crc = 0
    for x in b:
        crc ^= x
        for _ in range(8):
            crc = (crc >> 1) ^ 0xC60001 if crc & 1 else crc >> 1
    return crc & 0xFFFFFF


def _crc32(b):
    crc = 0xFFFFFFFF
    for x in b:
        crc ^= x
        for _ in range(8):
            crc = (crc >> 1) ^ 0xEDB88320 if crc & 1 else crc >> 1
    return crc ^ 0xFFFFFFFF


def build_frame_2pb(app, fch, bad_icv=False):
    """fch(f):按协议版本写 FCH 中的 PB 个数=2 / TMI(136B 块);其余与单块构造同构。"""
    msdu_len = 18 + len(app)
    assert 32 + msdu_len + 4 <= 2 * PBBODY
    f = bytearray(16 + 2 * PBSIZE)
    f[0], f[6], f[8] = 0x01, 0x20, 0x64
    fch(f)
    f[13:16] = _crc24(bytes(f[0:13])).to_bytes(3, "little")
    lg = bytearray(2 * PBBODY)
    lg[0] = 0x02
    lg[2:4] = msdu_len.to_bytes(2, "little")
    lg[4] = 0x01
    lg[32:38] = bytes.fromhex("020000000001")
    lg[38:44] = bytes.fromhex("020000000002")
    lg[48] = 0x01
    lg[50:50 + len(app)] = app
    icv = _crc32(bytes(lg[32:32 + msdu_len])) ^ (0xFFFFFFFF if bad_icv else 0)
    lg[32 + msdu_len:36 + msdu_len] = icv.to_bytes(4, "little")
    for k in range(2):
        pb = 16 + k * PBSIZE
        f[pb:pb + 4] = bytes([0xC0 + k, 0xC1, 0xC2, 0xC3])
        f[pb + 4:pb + 4 + PBBODY] = lg[k * PBBODY:(k + 1) * PBBODY]
        f[pb + 4 + PBBODY] = 0xC4
        f[pb + PBSIZE - 3:pb + PBSIZE] = _crc24(bytes(f[pb:pb + PBSIZE - 3])).to_bytes(3, "little")
    return bytes(f)


def _inter(pos):
    r = (pos - 16) % PBSIZE
    return r < 4 or r >= 4 + PBBODY


X_MSG = "A5" * 70
X1 = ("13010100010001010100" + "%02X00" % (16 + 70) + "000000000000112233445566" + "0001" + "4600" + X_MSG)
X_TAIL = "5A" * 60
X_645 = "68123456789012681104333334336816"
X2 = ("11010100010000010100" + "%02X00" % (16 + 16 + 60) + "000000000000112233445566" + "0500" + "1000" + X_645 + X_TAIL)
X3 = ("11010100010000010100" + "%02X00" % (16 + 70) + "000000000000112233445566" + "0500" + "4600" + X_MSG)
X5_EXT = "0A" + "EE" * 10
X5 = ("11010100011000010100" + "%02X00" % (16 + 44 + 11) + "000000000000112233445566" + "0500" + "2C00"
      + "A5" * 44 + X5_EXT)


def run_xblock(tshark, luas, proto, fch, env, check, raw_check):
    import xml.etree.ElementTree as ET
    tmp = tempfile.mkdtemp(prefix="nw-app-xblock-")

    def fields(tag, app_hex, bad_icv=False):
        pcap = os.path.join(tmp, f"x_{tag}.pcap")
        write_pcap(pcap, build_frame_2pb(bytes.fromhex(app_hex), fch, bad_icv))
        out = run_tshark(tshark, luas, pcap, ["-T", "pdml"], env)
        check("Lua Error" not in out and "Lua: Error" not in out, f"[{tag}] 无 Lua 运行错误")
        root = ET.fromstring(out[out.index("<?xml"):] if "<?xml" in out else out[out.index("<pdml"):])
        return [(e.get("name"), int(e.get("pos")), int(e.get("size")), e.get("value") or "", e.get("showname") or "")
                for e in root.iter("field") if e.get("pos") and e.get("size") and e.get("name")]

    def segs(fl, name):
        return [x for x in fl if x[0] == name and x[2] > 0]

    def clean(sg):
        return all(not _inter(p + i) for _, p, n, _, _ in sg for i in range(n))

    def cat(sg):
        return "".join(v for _, _, _, v, _ in sg).upper()

    fl = fields("X1", X1)
    md = segs(fl, proto + ".app.msg_data")
    check(len(md) >= 2 and clean(md) and cat(md) == X_MSG, f"[X1] 报文内容按块分段、不含块间字节({len(md)} 段)")
    ap = segs(fl, proto + ".app.payload")
    check(len(ap) >= 2 and clean(ap) and cat(ap) == X1[24:], "[X1] 应用层载荷按块分段、拼接 == 逻辑字节")
    fl = fields("X2", X2)
    tb = segs(fl, proto + ".app.trailing")
    check(len(tb) >= 1 and clean(tb) and cat(tb) == X_TAIL, "[X2] 多余字节不含块间字节、拼接 == 逻辑字节")
    fl = fields("X3", X3)
    mf = [x for x in fl if x[0].startswith(proto + ".app.mf") and x[2] > 0]
    check(len(mf) > 0 and clean(mf), "[X3] 电表帧节点高亮不含块间字节")
    check(any("Continued Across PB" in x[4] for x in mf), "[X3] 电表帧跨块节点拆出续段")
    fl = fields("X5", X5)
    ex = segs(fl, proto + ".app.ext")
    check(len(ex) >= 2 and clean(ex), f"[X5] 业务扩展域跨块按块分段、不含块间字节({len(ex)} 段)")
    if raw_check:
        fl = fields("X4", X1, bad_icv=True)
        rw = segs(fl, proto + ".mac.raw")
        check(len(rw) >= 2 and clean(rw), f"[X4] ICV 失败 MSDU 原文按块分段、不含块间字节({len(rw)} 段)")
