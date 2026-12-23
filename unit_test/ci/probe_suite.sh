#!/usr/bin/env bash
# unit_test 探针 CI 驱动:按目录逐个 构建 → 运行 → 断言,全部跑完再汇总(一个失败不挡后面的)。
#
# 用法(在仓库任意位置):
#   QT_ROOT=<Qt 前缀或 symlink farm> bash unit_test/ci/probe_suite.sh <探针目录>...
#   探针目录相对 unit_test/,如 protocol-gw/gw-rsv-harness;未登记的目录直接判失败。
#
# 环境变量:
#   QT_ROOT       必需。含 bin/ include/ lib/ libexec/ 的 Qt 前缀(CI 用 $RUNNER_TEMP/qt-root symlink farm)
#   JOBS          make 并行数(默认 nproc)
#   PLUGIN_HOST   plugin/plugin-ipc-thread-probe 与 app/plugin-autotest 用的 bplc-plugin-host
#                 (不给则在 $WORK/plugin-host 现场构建)
#   WORK          运行/构建临时目录(默认 ${RUNNER_TEMP:-/tmp}/probe-suite),须在本地盘:
#                 部分探针在运行目录建删子目录,FUSE 盘上 removeRecursively 偶发失败
#
# 退出码:0 全部通过;1 有失败(末尾列出失败项)。每项输出存 $WORK/logs/<名字>.log。
# 镜像:.github/workflows/protocol-regression.yml 各 probe job;本地 /workspace/work/build_hplc.sh 同样调用。
set -u
cd "$(dirname "$0")/../.."
REPO="$PWD"
UT="$REPO/unit_test"
: "${QT_ROOT:?QT_ROOT 未设置(Qt 前缀或 symlink farm)}"
export QT_ROOT
export JOBS="${JOBS:-$(nproc 2>/dev/null || echo 2)}"
export QT_QPA_PLATFORM="${QT_QPA_PLATFORM:-offscreen}"
export LD_LIBRARY_PATH="$QT_ROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PATH="$QT_ROOT/bin:$PATH"
WORK="${WORK:-${RUNNER_TEMP:-/tmp}/probe-suite}"
LOGD="$WORK/logs"
mkdir -p "$LOGD"
RT="$UT/ci/roundtrip/roundtrip_test.bin"   # 入库的 GW 抓包(2457 帧),各抓包型探针共用
FP="$UT/frames/frame-probe"                # 入库的构造帧 / 单帧

gh() { [ -n "${GITHUB_ACTIONS:-}" ] && echo "$@"; return 0; }
# np <path>:转成原生程序可打开的路径(Windows 上 MSYS 的 /d/... 原生 exe 不认;Linux 上原样返回)
np() { command -v cygpath >/dev/null 2>&1 && cygpath -m "$1" || printf '%s' "$1"; }
OUT=""   # 最近一次 run 的输出文件

# build <dir> [script]:在探针目录执行其构建脚本
build() { (cd "$UT/$1" && bash "${2:-build.sh}"); }
# run <tag> <timeout_s> <cmd...>:运行并把 stdout+stderr 存到 $LOGD/<tag>.out;非 0 退出即失败
run() {
    local tag="$1" to="$2"; shift 2
    OUT="$LOGD/$tag.out"
    timeout "$to" "$@" > "$OUT" 2>&1 < /dev/null
    local rc=$?
    if [ $rc -ne 0 ]; then echo "  FAIL: $tag 退出码 $rc"; tail -n 30 "$OUT" | sed 's/^/    | /'; return 1; fi
    echo "  ok: $tag 退出码 0"
}
# has <固定串>...:最近一次输出须包含每个串
has() {
    local s ok=0
    for s in "$@"; do
        if grep -qF -- "$s" "$OUT"; then echo "  ok: 含 '$s'"; else echo "  FAIL: 缺 '$s'"; ok=1; fi
    done
    return $ok
}
# lacks <固定串>:最近一次输出不得包含
lacks() { if grep -qF -- "$1" "$OUT"; then echo "  FAIL: 不应出现 '$1'"; grep -F -- "$1" "$OUT" | head -3 | sed 's/^/    | /'; return 1; fi; echo "  ok: 无 '$1'"; }
# count <固定串> <N>:最近一次输出中含该串的行数须为 N
count() { local n; n=$(grep -cF -- "$1" "$OUT"); if [ "$n" = "$2" ]; then echo "  ok: '$1' ×$n"; else echo "  FAIL: '$1' 期望 $2 行,实际 $n"; return 1; fi; }
# same_as_original <dir-mg> <dir>:_mg 变体的 harness.pro 编译原版 main.cpp(本目录 main.cpp 从不编译);
# 守住"两份 main.cpp 一致、.pro 指向原版",防止有人只改 _mg 副本以为改了断言
same_as_original() {
    local ok=0
    if cmp -s "$UT/$1/main.cpp" "$UT/$2/main.cpp"; then echo "  ok: $1/main.cpp 与 $2/main.cpp 一致"; else echo "  FAIL: $1/main.cpp 与 $2/main.cpp 不一致(_mg 只编译原版,改断言须改原版并同步)"; ok=1; fi
    if grep -qF "unit_test/$2/main.cpp" "$UT/$1/harness.pro"; then echo "  ok: $1/harness.pro 编译 $2/main.cpp"; else echo "  FAIL: $1/harness.pro 未指向 $2/main.cpp"; ok=1; fi
    return $ok
}
# rundir <name>:本地盘上的干净运行目录
rundir() { local d="$WORK/run/$1"; rm -rf "$d"; mkdir -p "$d"; echo "$d"; }

plugin_host() {
    if [ -n "${PLUGIN_HOST:-}" ] && [ -x "$PLUGIN_HOST" ]; then echo "$PLUGIN_HOST"; return 0; fi
    local d="$WORK/plugin-host"
    if [ ! -x "$d/bplc-plugin-host" ]; then
        mkdir -p "$d"
        (cd "$d" && qmake "$REPO/src/plugin/host/bplc-plugin-host.pro" CONFIG+=release CONFIG-=debug && make -j"$JOBS") >&2 || return 1
    fi
    echo "$d/bplc-plugin-host"
}

# ======================= 各探针:构建 + 运行 + 断言 =======================
# 函数名 = p_ + 目录名(/ 与 - 换成 _)

# ---- frames ----
p_frames_frame_probe() {   # NW_2021 单帧解析 + 构造帧输入目录
    build frames/frame-probe || return 1
    local B="$UT/frames/frame-probe/build/probe/nw_frame_probe" f=0
    run fp-1021 30 "$B" "$FP/nw_frame_20261021.bin" && has "accept=1" "msdu: present=1" || f=1
    run fp-1022 30 "$B" "$FP/nw_frame_20261022.bin" && has "accept=1" || f=1
    run fp-1022full 30 "$B" "$FP/nw_frame_20261022_full.bin" && has "accept=1" "msdu: present=1" "BID=0x02" || f=1
    run fp-1022b 30 "$B" "$FP/nw_frame_20261022b.bin" && has "accept=1" "msdu: present=1" "BID=0x02" || f=1
    run fp-1022c 30 "$B" "$FP/nw_frame_20261022c.bin" && has "accept=1" || f=1
    run fp-tail-crc 30 "$B" "$FP/nw_log_tail_pb_crc_fail.bin" && has "accept=1" "msdu: present=1" "BID=0x03" || f=1
    run fp-tail-esc 30 "$B" "$FP/nw_log_tail_wire_escaped.bin" && has "accept=1" "msdu: present=1" "BID=0x03" || f=1
    return $f
}
nextgen_checks() {   # <tag> <bin>:四个解析器批量跑入库抓包,统计须与入库样本一致
    local t="$1" B="$2" f=0
    run "$t-nw2021" 120 "$B" nw2021 "$RT" && has "== nw2021: total=2457 accepted=2429 msdu=0 sof=319" || f=1
    run "$t-nw2026" 120 "$B" nw2026 "$RT" && has "== nw2026: total=2457 accepted=2429 msdu=0 sof=319" || f=1
    run "$t-gw2022" 120 "$B" gw2022 "$RT" && has "== gw2022: total=2457 accepted=2457 msdu=347 sof=347 pb_crc_ok=347 beacon=871" || f=1
    run "$t-gw2026" 120 "$B" gw2026 "$RT" && has "== gw2026: total=2457 accepted=2457 msdu=347 sof=347 pb_crc_ok=347 beacon=871" || f=1
    run "$t-single" 30 "$B" nw2021 "$FP/nw_frame_20261022.bin" && has "== nw2021: total=1 accepted=1" || f=1
    return $f
}
p_frames_nextgen_probe() { build frames/nextgen-probe && nextgen_checks nextgen "$UT/frames/nextgen-probe/build/probe/nextgen_probe"; }
p_frames_nextgen_probe_verify() {   # 与 nextgen-probe 同源(main.cpp/.pro 相同),照样构建运行
    local f=0
    if cmp -s "$UT/frames/nextgen-probe-verify/main.cpp" "$UT/frames/nextgen-probe/main.cpp"; then echo "  ok: main.cpp 与 nextgen-probe 一致"; else echo "  note: main.cpp 与 nextgen-probe 已分叉"; fi
    build frames/nextgen-probe-verify || return 1
    nextgen_checks nextgen-verify "$UT/frames/nextgen-probe-verify/build/probe/nextgen_probe" || f=1
    return $f
}

# ---- protocol-gw ----
p_protocol_gw_gw_beacon_harness() { build protocol-gw/gw-beacon-harness && run gw-beacon 60 "$UT/protocol-gw/gw-beacon-harness/build/harness/gw_beacon_harness" && has "RESULT: PASS"; }
p_protocol_gw_gw_beacon_harness_mg() {
    same_as_original protocol-gw/gw-beacon-harness-mg protocol-gw/gw-beacon-harness || return 1
    build protocol-gw/gw-beacon-harness-mg && run gw-beacon-mg 60 "$UT/protocol-gw/gw-beacon-harness-mg/build/harness/gw_beacon_harness" && has "RESULT: PASS"
}
p_protocol_gw_gw_mcs_harness() { build protocol-gw/gw-mcs-harness && run gw-mcs 60 "$UT/protocol-gw/gw-mcs-harness/build/harness/gw_mcs_harness" && has "RESULT: ALL PASS (0 failures)"; }
p_protocol_gw_gw2026_learn_probe() {   # GW_2026 TEI↔MAC 学习(CRC32 学习门): 关联确认/Gather/发现/OFDMA/TDA
    build protocol-gw/gw2026-learn-probe || return 1
    local d; d=$(rundir gw2026-learn)
    local B="$UT/protocol-gw/gw2026-learn-probe/build/gw2026_learn_probe"
    [ -x "$B" ] || B="$B.exe"
    run gw2026-learn 120 "$B" \
        "$(np "$UT/protocol-gw/gw2026-learn-probe/gw2026_learn.bin")" "$(np "$d/learn_report.txt")" \
        && has "total=15 accepted=15 msdu_pairs=18" "ofdma=1 tda=1 stations=4 gather=1 assoc_cnf=5 discover=5"
}
p_protocol_gw_gw2026_multi_crc_probe() {   # Windows(qmake shadow build)产物在 build/<name>/release/ 下,Linux 在 build/<name>/
    build protocol-gw/gw2026-multi-crc-probe || return 1
    local B="$UT/protocol-gw/gw2026-multi-crc-probe/build/gw2026_multi_crc_probe/gw2026_multi_crc_probe"
    [ -x "$B" ] || B="$B.exe"
    [ -x "$B" ] || B="$UT/protocol-gw/gw2026-multi-crc-probe/build/gw2026_multi_crc_probe/release/gw2026_multi_crc_probe"
    [ -x "$B" ] || B="$B.exe"
    run gw-multi-crc 60 "$B" && has "RESULT: ALL PASS"
}
p_protocol_gw_gw_rsv_harness() { build protocol-gw/gw-rsv-harness && run gw-rsv 60 "$UT/protocol-gw/gw-rsv-harness/build/harness/gw_rsv_harness" && has "=> PASS"; }
p_protocol_gw_gw2026_topo_merge_probe() {   # 多站点 GW 帧 topo 事件合并(首事件 + extras + pairs 全并);其 .bin 也是 orig-src-probe 的输入
    build protocol-gw/gw2026-topo-merge-probe || return 1
    local d; d=$(rundir gw-topo-merge)
    local B="$UT/protocol-gw/gw2026-topo-merge-probe/build/gw2026_topo_merge_probe"
    [ -x "$B" ] || B="$B.exe"
    run gw-topo-merge 60 "$B" \
        "$(np "$UT/protocol-gw/gw2026-topo-merge-probe/gw2026_topo_merge.bin")" "$(np "$d/topo_merge_out.txt")" \
        && has "AGG frames=3 PASS=3 FAIL=0" && lacks "=> FAIL"
}
p_protocol_gw_gw2026_tree_probe() {
    build protocol-gw/gw2026-tree-probe || return 1
    # Windows(qmake shadow build)产物在 build/probe/release/ 下,Linux 在 build/probe/
    local B="$UT/protocol-gw/gw2026-tree-probe/build/probe/gw2026_tree_probe"
    [ -x "$B" ] || B="$B.exe"
    [ -x "$B" ] || B="$UT/protocol-gw/gw2026-tree-probe/build/probe/release/gw2026_tree_probe"
    [ -x "$B" ] || B="$B.exe"
    local f=0
    run gw2026-tree-ofdma 60 "$B" "$(np "$FP/gw2026_ofdma_sim.bin")" && has "mpdu bytes: 440" "accept=1 reject_reason=" "PB CRC24 [24b] = OK" || f=1
    run gw2026-tree-tda 60 "$B" "$(np "$FP/gw2026_tda_sim.bin")" && has "mpdu bytes: 304" "accept=1 reject_reason=" "PB CRC24 [24b] = OK" || f=1
    return $f
}
p_protocol_gw_gw2026_p6_agg_probe() {   # V6 §6.4.6 聚合 MAC 帧拆分(逐子帧独立解析/学习/挂树)
    build protocol-gw/gw2026-p6-agg-probe || return 1
    local B="$UT/protocol-gw/gw2026-p6-agg-probe/build/gw2026_p6_agg_probe"
    [ -x "$B" ] || B="$B.exe"
    run gw2026-p6-agg 120 "$B" "$(np "$UT/protocol-gw/gw2026-p6-agg-probe/gw2026_p6_agg.bin")" \
        && has "RESULT: ALL PASS"
}
p_protocol_gw_gw2026_app_fieldtrees_probe() {   # GW_2026 应用层字段树(7 新业务 ID)+ PacketID 安全机制掩码
    build protocol-gw/gw2026-app-fieldtrees-probe || return 1
    local B="$UT/protocol-gw/gw2026-app-fieldtrees-probe/build/gw2026_app_fieldtrees_probe"
    [ -x "$B" ] || B="$B.exe"
    run gw2026-app-fieldtrees 120 "$B" && has "RESULT: ALL PASS"
}
p_protocol_gw_gw2026_version_fallback_probe() {   # GW_2026 会话 HDC 1.0 帧:1.0 保留、2.0 定义的信标条目/MMe 按 2.0 解析 + 警告色(中英 golden);BPCS FAIL 不回退;0xC1 TEI 不越条目
    local D="$UT/protocol-gw/gw2026-version-fallback-probe"
    build protocol-gw/gw2026-version-fallback-probe && run gw2026-version-fallback 30 \
        "$D/build/probe/gw2026_version_fallback_probe" "$D/golden.txt" "$D/golden_en.txt" \
        && has "RESULT: ALL PASS (60 checks)" && lacks " FAIL"
}
p_protocol_gw_gw2026_app_payload_probe() {   # HDC2.0-4.3 §5.2-§5.12 按规约解析 + 非法字段标红/局部 hex + 645/698 转发帧校验(与 Lua 共用 golden)
    build protocol-gw/gw2026-app-payload-probe || return 1
    local D="$UT/protocol-gw/gw2026-app-payload-probe"
    local B="$D/build/gw2026_app_payload_probe"
    [ -x "$B" ] || B="$B.exe"
    (cd "$D" && run gw2026-app-payload 120 "$B" vectors.txt golden.txt golden_en.txt) \
        && OUT="$LOGD/gw2026-app-payload.out" && has "RESULT: ALL PASS (1217 checks)"
}
p_protocol_gw_gw2022_app_payload_probe() {   # GW_2022 HDC1.0-4.3 §5.2-§5.13 按规约解析 + 非法字段标红/局部 hex + 645(含 645—1997)/698 转发帧校验 + 仅 HDC2.0 有的 ID 按 2.0 解析并标记(与 Lua 共用 golden)
    build protocol-gw/gw2022-app-payload-probe || return 1
    local D="$UT/protocol-gw/gw2022-app-payload-probe"
    local B="$D/build/gw2022_app_payload_probe"
    [ -x "$B" ] || B="$B.exe"
    (cd "$D" && run gw2022-app-payload 120 "$B" vectors.txt golden.txt golden_en.txt) \
        && OUT="$LOGD/gw2022-app-payload.out" && has "RESULT: ALL PASS (1356 checks)"
}

# ---- protocol-nw ----
p_protocol_nw_coord_probe() {   # NW_2021 COORD/版本分布统计(入库抓包)
    build protocol-nw/coord-probe && run coord 120 "$UT/protocol-nw/coord-probe/build/probe_coord/probe_coord" "$RT" \
        && has "total=2457 accepted=2429" "COORD total=1069 rf=0" "coord_joint:"
}
p_protocol_nw_frame_probe_variant() {   # 同 frame-probe + 绕过 pb_num 门控直喂 MSDU
    build protocol-nw/frame-probe-variant || return 1
    local B="$UT/protocol-nw/frame-probe-variant/build/probe/nw_frame_probe_variant" f=0
    run fpv-1021 30 "$B" "$FP/nw_frame_20261021.bin" && has "accept=1" "msdu: present=1" || f=1
    run fpv-1022full 30 "$B" "$FP/nw_frame_20261022_full.bin" && has "accept=1" "msdu: present=1" "BID=0x02" || f=1
    run fpv-tail-crc 30 "$B" "$FP/nw_log_tail_pb_crc_fail.bin" && has "accept=1" "msdu: present=1" "BID=0x03" || f=1
    run fpv-1022c 30 "$B" "$FP/nw_frame_20261022c.bin" && has "accept=1" || f=1
    return $f
}
p_protocol_nw_frame_probe_variant3() {
    build protocol-nw/frame-probe-variant3 || return 1
    local B="$UT/protocol-nw/frame-probe-variant3/build/probe/nw_msdu_probe" f=0 x
    for x in 20261021 20261022 20261022_full 20261022b 20261022c; do
        run "fpv3-$x" 30 "$B" "$FP/nw_frame_$x.bin" && has "present=1" "MAC Header [4B]" || f=1
    done
    return $f
}
p_protocol_nw_learn_probe() {   # NW_2026 TEI↔MAC 学习:级联 / DL-OFDMA / Gather / TEI 列表
    build protocol-nw/learn-probe || return 1
    local C="$UT/protocol-nw/learn-probe/crafted"
    run learn 60 "$UT/protocol-nw/learn-probe/build/learn_probe" files \
        "$C/craft_cascade.bin" "$C/craft_dl_ofdma.bin" "$C/craft_gather.bin" "$C/craft_teilist.bin" "$C/craft_ul_data.bin" || return 1
    has "scanned 5 frames" \
        "FRAME idx=1 accept=1 ftype=1 ver=2 beacon=0 b_pairs=0 msdu_pairs=4" \
        "PAIR idx=1 cat=msdu tei=3 mac=02:00:00:00:00:03" \
        "PAIR idx=2 cat=src tei=1 mac=02:00:00:00:00:01" "PAIR idx=2 cat=dst tei=2 mac=02:00:00:00:00:02" \
        "mme=0x003a" "PAIR idx=3 cat=msdu tei=2 mac=02:00:00:00:00:02" "PAIR idx=3 cat=msdu tei=3 mac=02:00:00:00:00:03" \
        "mme=0x0084" "PAIR idx=4 cat=msdu tei=2 mac=02:00:00:00:00:02" "PAIR idx=4 cat=msdu tei=3 mac=02:00:00:00:00:03" \
        && count "FRAME idx=" 4 && lacks "FRAME idx=5"
}
p_protocol_nw_main_nw_mme_probe() {   # 7 个 MME 系列程序(抓包驱动;入库样本无 MME 帧,验证构建 + 全流程跑通 + 计数)
    build protocol-nw/main-nw-mme-probe || return 1
    local D="$UT/protocol-nw/main-nw-mme-probe/build" f=0 b
    for b in probe/main_nw_mme_probe probe_cnf/probe_cnf probe_cnf_sf/probe_cnf probe_ind_sf/probe_cnf probe_req_sf/probe_cnf; do
        run "mme-${b%%/*}" 120 "$D/$b" "$RT" && has "total 2457, accepted 2429" || f=1
    done
    run mme-sof 120 "$D/probe_sof/main_nw_mme_sof_probe" "$RT" && has "total 2457, accepted 2429" "--- PLC SOF tree" || f=1
    run mme-audit 120 "$D/probe_audit/probe_audit" "$RT" && has "class ft0/PLC" "class ft1/PLC" "class ft2/PLC" "class ft3/PLC" || f=1
    return $f
}
p_protocol_nw_main_nw_probe() {
    build protocol-nw/main-nw-probe && run main-nw 120 "$UT/protocol-nw/main-nw-probe/build/probe/main_nw_probe" "$RT" \
        && has "total 2457, accepted 2429, rf accepted 0" "--- PLC SOF tree" "PB Size | 520"
}
p_protocol_nw_mg_probe() {   # 合成 MMe 0x9999 / 不支持版本 255 → 保留类型照常出树、CRC32 OK
    build protocol-nw/mg-probe && run mg 30 "$UT/protocol-nw/mg-probe/build/mg_probe/mg_probe" \
        && has "MMe 0x9999" "255" "tree.size=9" "node: MSDU CRC32 = 0x" " OK"
}
p_protocol_nw_nw_mcs_harness() { build protocol-nw/nw-mcs-harness && run nw-mcs 60 "$UT/protocol-nw/nw-mcs-harness/build/harness/nw_mcs_harness" && has "RESULT: ALL PASS (0 failures)"; }
p_protocol_nw_nw_mcs_harness_mg() {
    same_as_original protocol-nw/nw-mcs-harness-mg protocol-nw/nw-mcs-harness || return 1
    build protocol-nw/nw-mcs-harness-mg && run nw-mcs-mg 60 "$UT/protocol-nw/nw-mcs-harness-mg/build/harness/nw_mcs_harness" && has "RESULT: ALL PASS (0 failures)"
}
p_protocol_nw_nw_rf_harness() { build protocol-nw/nw-rf-harness && run nw-rf 60 "$UT/protocol-nw/nw-rf-harness/build/harness/nw_rf_harness" && has "SYNTH RESULT: PASS"; }
p_protocol_nw_nw_rf_harness_mg() {
    same_as_original protocol-nw/nw-rf-harness-mg protocol-nw/nw-rf-harness || return 1
    build protocol-nw/nw-rf-harness-mg && run nw-rf-mg 60 "$UT/protocol-nw/nw-rf-harness-mg/build/harness/nw_rf_harness" && has "SYNTH RESULT: PASS"
}
p_protocol_nw_nw2026_frame_test() {
    build protocol-nw/nw2026-frame-test && run nw2026-frame 30 "$UT/protocol-nw/nw2026-frame-test/build/probe/frame_test" \
        "$UT/topo/topo-route-verify/user_frame_container.bin" 0 && has "frame 1 accept=1 fch_ok=1" "msdu_present=1"
}
p_protocol_nw_nw2026_delegate_probe() {   # NW_2026 委托走注册表(no-shadow):内置委托与裸 NW_2021 一致、外置注册不影响委托
    build protocol-nw/nw2026-delegate-probe && run nw2026-delegate 60 "$UT/protocol-nw/nw2026-delegate-probe/build/nw2026_delegate_probe/nw2026_delegate_probe" \
        "$UT/topo/topo-route-verify/user_frame_container.bin" && has "RESULT: ALL PASS (0 failures)"
}
p_protocol_nw_nw2021_frametype_probe() {   # NW_2021 枚举独立头(A5):不依赖 QtWidgets 也能编过
    build protocol-nw/nw2021-frametype-probe && run nw2021-frametype 60 "$UT/protocol-nw/nw2021-frametype-probe/build/nw2021_frametype_probe/nw2021_frametype_probe" && has "RESULT: ALL PASS (0 failures)"
}
p_protocol_nw_nw2026_version_fallback_probe() {   # NW_2026 会话 BPLC(v1)帧:BPLC 保留、SPLC 定义的信标条目/MMe 按 SPLC 解析(SPLC 向下兼容,无警告;中英 golden);仅版本 1 回退;无线 BPLC SOF 无 SNID 高位
    local D="$UT/protocol-nw/nw2026-version-fallback-probe"
    build protocol-nw/nw2026-version-fallback-probe && run nw2026-version-fallback 30 \
        "$D/build/probe/nw2026_version_fallback_probe" "$D/golden.txt" "$D/golden_en.txt" \
        && has "RESULT: ALL PASS (40 checks)" && lacks " FAIL"
}
p_protocol_nw_nw2026_ul_probe() {
    build protocol-nw/nw2026-ul-probe && run nw2026-ul 30 "$UT/protocol-nw/nw2026-ul-probe/build/probe/nw2026_ul_probe" \
        "$FP/nw2026_trigger.bin" "$FP/nw2026_ul_ofdma_data.bin" "$FP/nw2026_dl_sack.bin" \
        && has "[trigger type2] len=32 accept=1" "[ul_data type1] len=296 accept=1" "[dl_sack type1] len=32 accept=1"
}
p_protocol_nw_trunc_stats_probe() {   # 3 个 .pro 共用 TARGET,各自 build/<name>/
    build protocol-nw/trunc-stats-probe || return 1
    local f=0 b
    for b in probe probe_merged probe_sf; do
        run "trunc-$b" 120 "$UT/protocol-nw/trunc-stats-probe/build/$b/trunc_stats_probe" "$RT" && has "total 2457 accepted 2429" || f=1
    done
    return $f
}
# ---- topology ----
p_topo_topo_asof_mac_fallback_probe() {   # as-of TEI→MAC 回退唯一性与 NID 隔离
    build topo/topo-asof-mac-fallback-probe || return 1
    local d; d=$(rundir topo-asof-mac-fallback)
    cp "$UT/topo/topo-asof-mac-fallback-probe/build/asof_mac_fallback_probe" "$d/" || return 1
    (cd "$d" && run topo-asof-mac-fallback 60 ./asof_mac_fallback_probe) \
        && OUT="$LOGD/topo-asof-mac-fallback.out" \
        && has "ALL PASS" && lacks "FAIL:"
}
# ---- storage ----
p_storage_golden() {   # 盘块序列化:无损往返 + 与入库 v<block_version> golden 内容一致
    build storage/golden || return 1
    local d; d=$(rundir golden)
    (cd "$d" && run golden 60 "$UT/storage/golden/build/golden/golden" --check "$UT/storage/golden") && OUT="$LOGD/golden.out" && has "RESULT: ALL PASS (0 failures)"
}

# ---- 运行期 / 线程 / UI ----
p_io_reader_garbage_probe() {   # 回放切帧 + Reader 生命周期(M5/L4/L5)
    build io/reader-garbage-probe || return 1
    local d; d=$(rundir reader-garbage)
    cp "$UT/io/reader-garbage-probe/build/reader_garbage_probe/reader_garbage_probe" "$d/" || return 1
    (cd "$d" && run reader-garbage 180 ./reader_garbage_probe) && OUT="$LOGD/reader-garbage.out" && has "reader_garbage_probe: OK (0 failures)" && lacks "FAIL "
}
p_io_reader_envelope_probe() {   # Reader 信封必填(A-6):3C/裸 hex 好帧必填 meta,与解析器复核恒等
    build io/reader-envelope-probe || return 1
    run reader-envelope 60 "$UT/io/reader-envelope-probe/build/reader_envelope_probe/reader_envelope_probe" && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_io_zip_stream_probe() {   # ZIP 流式导出/导入 + CSV 字段树列
    build io/zip-stream-probe || return 1
    local d; d=$(rundir zip-stream)
    cp "$UT/io/zip-stream-probe/build/zip_stream_probe/zip_stream_probe" "$d/" || return 1
    (cd "$d" && run zip-stream 180 ./zip_stream_probe) && OUT="$LOGD/zip-stream.out" && has "zip-stream-probe:" && has ", 0 fail" && lacks "FAIL:"
}
p_ui_paging_race_probe() {   # PacketListModel 盘块换页竞态(M2/M3/M4)
    build ui/paging-race-probe || return 1
    local d; d=$(rundir paging-race)
    cp "$UT/ui/paging-race-probe/build/paging_race_probe/paging_race_probe" "$d/" || return 1
    (cd "$d" && run paging-race 180 ./paging_race_probe) && OUT="$LOGD/paging-race.out" \
        && has "paging_race_probe: OK (0 failures)" && lacks "FAIL "
}
p_app_frame_dispatcher_lifetime_probe() {   # FrameDispatcher 重建生命周期(77b89dc 释放后使用回归),ASan+UBSan 构建
    build app/frame-dispatcher-lifetime-probe || return 1
    local d; d=$(rundir frame-dispatcher-lifetime)
    cp "$UT/app/frame-dispatcher-lifetime-probe/build/frame_dispatcher_lifetime_probe/frame_dispatcher_lifetime_probe" "$d/" || return 1
    (cd "$d" && ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 run frame-dispatcher-lifetime 180 ./frame_dispatcher_lifetime_probe) \
        && OUT="$LOGD/frame-dispatcher-lifetime.out" \
        && has "frame_dispatcher_lifetime_probe: OK" && lacks "ERROR: AddressSanitizer" && lacks "runtime error:"
}
p_app_plugin_unregister_fallback_probe() {   # 外置注销不顶替:注销重建标记 unavailable 不解析;注册到达采集中不切换、空闲时切换
    build app/plugin-unregister-fallback-probe || return 1
    run plugin-unregister-fallback 120 "$UT/app/plugin-unregister-fallback-probe/build/plugin_unregister_fallback_probe/plugin_unregister_fallback_probe" && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_app_downloader_rename_probe() {   # Downloader 重命名失败发 downloadFailed(M6)、不装错文件
    build app/downloader-rename-probe || return 1
    local d; d=$(rundir downloader-rename)
    cp "$UT/app/downloader-rename-probe/build/downloader_rename_probe/downloader_rename_probe" "$d/" || return 1
    (cd "$d" && run downloader-rename 120 ./downloader_rename_probe) && OUT="$LOGD/downloader-rename.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_plugin_ipc_thread_probe() {   # PluginManager 跨线程 IPC + 异步图形(真实 host 子进程)
    local host; host=$(plugin_host) || { echo "  FAIL: bplc-plugin-host 构建失败"; return 1; }
    build plugin/plugin-ipc-thread-probe || return 1
    local d; d=$(rundir plugin-ipc-thread)
    cp "$UT/plugin/plugin-ipc-thread-probe/build/plugin_ipc_thread_probe/plugin_ipc_thread_probe" "$host" "$d/" || return 1
    # 迟到量判定已扣除等 CPU 的调度排队时间(见探针 README),无需重试;300 s 只防挂死
    (cd "$d" && run plugin-ipc-thread 300 ./plugin_ipc_thread_probe) && OUT="$LOGD/plugin-ipc-thread.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks "wait_response called on the GUI thread"
}
p_plugin_ipc_decode_probe() {   # 插件 IPC 反序列化防护(M2 深度/节点数 + 容器计数),探针自充恶意 host 端到端
    build plugin/ipc-decode-probe || return 1
    local d; d=$(rundir ipc-decode)
    cp "$UT/plugin/ipc-decode-probe/build/ipc_decode_probe/ipc_decode_probe" "$d/" || return 1
    (cd "$d" && run ipc-decode 180 ./ipc_decode_probe) && OUT="$LOGD/ipc-decode.out" \
        && has "RESULT: ALL PASS (0 failures)" "e2e hugecount: parse refused" && lacks " FAIL"
}
p_plugin_protocol_registry_probe() {   # 分层注册表(no-shadow/Ext):内置只读/影子拒绝/归属+引用计数/外置共存/(id+归属)选择
    build plugin/protocol-registry-probe || return 1
    run protocol-registry 60 "$UT/plugin/protocol-registry-probe/build/protocol_registry_probe/protocol_registry_probe" && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_plugin_parse_timeout_unregister_probe() {   # A3: 解析超时后工作线程内同步注销注册表条目,fake host 应答 Ping 但不回 ParseRequest
    build plugin/plugin-parse-timeout-unregister-probe || return 1
    local d; d=$(rundir plugin-parse-timeout-unregister)
    cp "$UT/plugin/plugin-parse-timeout-unregister-probe/build/plugin_parse_timeout_unregister_probe/plugin_parse_timeout_unregister_probe" "$d/" || return 1
    (cd "$d" && run plugin-parse-timeout-unregister 120 ./plugin_parse_timeout_unregister_probe) && OUT="$LOGD/plugin-parse-timeout-unregister.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_plugin_proxy_fallback_probe() {   # 外置失效不回退:代理拒收 plugin unavailable,不拿内置顶替
    build plugin/plugin-proxy-fallback-probe || return 1
    run plugin-proxy-fallback 60 "$UT/plugin/plugin-proxy-fallback-probe/build/plugin_proxy_fallback_probe/plugin_proxy_fallback_probe" && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_hello_capabilities_probe() {   # A-5: Hello 能力位 + 注册唯一 id + 下拉框标识,fake host 按清单声明/旧版 4 字段两路
    build plugin/hello-capabilities-probe || return 1
    local d; d=$(rundir hello-capabilities)
    cp "$UT/plugin/hello-capabilities-probe/build/hello_capabilities_probe/hello_capabilities_probe" "$d/" || return 1
    (cd "$d" && run hello-capabilities 120 ./hello_capabilities_probe) && OUT="$LOGD/hello-capabilities.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_proto_convert_probe() {   # 统一 protobuf 阶段0:域结构体↔proto 逐字段往返等值(含 QDataStream 旧路径丢字段)
    build plugin/proto-convert-probe || return 1
    # detect_container_overflow=0:vendored libprotobuf.a 未以 ASan 插桩构建,
    # RepeatedField 容量标注与插桩读端不一致会误报 container-overflow
    ASAN_OPTIONS=detect_container_overflow=0 run proto-convert 60 \
        "$UT/plugin/proto-convert-probe/build/proto_convert_probe/proto_convert_probe" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_proto_wire_probe() {   # 统一 protobuf 阶段1:wire 11 最小支持拒绝/未来版本接受/未知字段与未知类型容忍/全链往返
    build plugin/proto-wire-probe || return 1
    local d; d=$(rundir proto-wire)
    cp "$UT/plugin/proto-wire-probe/build/proto_wire_probe/proto_wire_probe" "$d/" || return 1
    (cd "$d" && run proto-wire 120 ./proto_wire_probe) && OUT="$LOGD/proto-wire.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_native_byte_probe() {   # 统一 protobuf 阶段2:native 字节接口往返/abi 指纹不符不拒绝/旧库无工厂符号拒绝/示例可加载
    build plugin/native-byte-probe || return 1
    local d; d=$(rundir native-byte)
    cp "$UT/plugin/native-byte-probe/build/native_byte_probe/native_byte_probe" \
       "$UT/plugin/native-byte-probe/build/native_byte_probe/libbyte_fixture.so" \
       "$UT/plugin/native-byte-probe/build/native_byte_probe/liblegacy_plugin.so" \
       "$UT/plugin/native-byte-probe/build/native_byte_probe/libecho_parser.so" \
       "$UT/plugin/native-byte-probe/build/native_byte_probe/libcpp_coverage.so" "$d/" || return 1
    (cd "$d" && ASAN_OPTIONS=detect_container_overflow=0:detect_leaks=0 run native-byte 120 ./native_byte_probe) && OUT="$LOGD/native-byte.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_msdu_feed_probe() {   # A-1: MsduInfo feed(manager → 订阅插件,protobuf),逐字段等于直接内置解析(重定向 A-11)
    build plugin/msdu-feed-probe || return 1
    local d; d=$(rundir msdu-feed)
    cp "$UT/plugin/msdu-feed-probe/build/msdu_feed_probe/msdu_feed_probe" "$d/" || return 1
    (cd "$d" && run msdu-feed 120 ./msdu_feed_probe \
        "$FP/nw_frame_20261022_full.bin" "$FP/nw_frame_20261022.bin" \
        "$UT/protocol-nw/learn-probe/crafted/craft_gather.bin" \
        "$UT/protocol-nw/learn-probe/crafted/craft_cascade.bin") && OUT="$LOGD/msdu-feed.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_ext_topo_probe() {   # 字段契约 P2:Ext 解析器→TOPO 端到端(在线/离线/在网数/不填 topo 与 OTHER 不假复活/simple_head 信道观测/导出回填变体)
    build plugin/ext-topo-probe || return 1
    local d; d=$(rundir ext-topo)
    cp "$UT/plugin/ext-topo-probe/build/ext_topo_probe/ext_topo_probe" "$d/" || return 1
    (cd "$d" && ASAN_OPTIONS=detect_container_overflow=0:detect_leaks=0 run ext-topo 120 ./ext_topo_probe) && OUT="$LOGD/ext-topo.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_script_proto_probe() {   # js/lua 统一:脚本 proto 桥(frame 全量/msduState 回传/topoEvent 回 TOPO/深度上限/severity/旧脚本不变)
    build plugin/script-proto-probe || return 1
    local d; d=$(rundir script-proto)
    cp "$UT/plugin/script-proto-probe/build/script_proto_probe/script_proto_probe" "$d/" || return 1
    (cd "$d" && ASAN_OPTIONS=detect_container_overflow=0:detect_leaks=0 run script-proto 120 ./script_proto_probe) && OUT="$LOGD/script-proto.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_manifest_version_probe() {   # manifest 最小版本声明:满足接受/不足拒绝文案含双方版本/旧清单无字段接受/feed 预检与包内复检拒装
    build plugin/manifest-version-probe || return 1
    local d; d=$(rundir manifest-version)
    cp "$UT/plugin/manifest-version-probe/build/manifest_version_probe/manifest_version_probe" "$d/" || return 1
    (cd "$d" && run manifest-version 120 ./manifest_version_probe) && OUT="$LOGD/manifest-version.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_market_discovery_probe() {   # 插件市场 GitHub topic 社区发现 + 三级回落(远端→缓存→内置),注入假网络不联网
    build plugin/market-discovery-probe || return 1
    local d; d=$(rundir market-discovery)
    cp "$UT/plugin/market-discovery-probe/build/market_discovery_probe/market_discovery_probe" "$d/" || return 1
    (cd "$d" && run market-discovery 120 ./market_discovery_probe) && OUT="$LOGD/market-discovery.out" \
        && has "RESULT: ALL PASS (83 checks)" && lacks "FAIL:"
}
p_plugin_compat_probe() {   # 统一 protobuf 阶段4:兼容口径(模拟未来宿主加载旧插件/未知能力位忽略/旧版 Hello/降级标注)
    build plugin/compat-probe || return 1
    local d; d=$(rundir compat)
    cp "$UT/plugin/compat-probe/build/compat_probe/compat_probe" "$d/" || return 1
    (cd "$d" && ASAN_OPTIONS=detect_container_overflow=0:detect_leaks=0 run compat 120 ./compat_probe) && OUT="$LOGD/compat.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_parser_activation_probe() {   # A-2:外置解析器激活通知(ParserActivated)发送门控,选择应用时确定窗口显示、不等首帧
    build plugin/parser-activation-probe || return 1
    local d; d=$(rundir parser-activation)
    cp "$UT/plugin/parser-activation-probe/build/parser_activation_probe/parser_activation_probe" "$d/" || return 1
    (cd "$d" && run parser-activation 120 ./parser_activation_probe) && OUT="$LOGD/parser-activation.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_dissect_reset_probe() {   # A-9:解剖重置广播(ResetDissector,arch 移植)发送门控,ready 收/未 ready 不收
    build plugin/dissect-reset-probe || return 1
    local d; d=$(rundir dissect-reset)
    cp "$UT/plugin/dissect-reset-probe/build/dissect_reset_probe/dissect_reset_probe" "$d/" || return 1
    (cd "$d" && run dissect-reset 120 ./dissect_reset_probe) && OUT="$LOGD/dissect-reset.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_host_error_probe() {   # A-10:host 异常隔离,native 插件 parse 抛异常不杀 host(真实 host + thrower 插件)
    build plugin/host-error-probe || return 1
    local d; d=$(rundir host-error)
    cp "$UT/plugin/host-error-probe/build/host_error_probe/host_error_probe" \
       "$UT/plugin/host-error-probe/build/host_error_probe/bplc-plugin-host" \
       "$UT/plugin/host-error-probe/build/host_error_probe/libthrower.so" "$d/" || return 1
    (cd "$d" && run host-error 120 ./host_error_probe) && OUT="$LOGD/host-error.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_plugin_bus_probe() {   # 插件间通讯总线(PluginMessage,arch 移植)manager 路由:按名投递/未知拒绝/from 覆写防冒充/自寻址不直投
    build plugin/plugin-bus-probe || return 1
    local d; d=$(rundir plugin-bus)
    cp "$UT/plugin/plugin-bus-probe/build/plugin_bus_probe/plugin_bus_probe" "$d/" || return 1
    (cd "$d" && run plugin-bus 120 ./plugin_bus_probe) && OUT="$LOGD/plugin-bus.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_plugin_host_exit_uaf_probe() {   # 宿主退出/崩溃时 QProcess 在自身信号里被 delete(UAF),ASan+UBSan + 释放填充
    build plugin/host-exit-uaf-probe || return 1
    local d; d=$(rundir host-exit-uaf)
    cp "$UT/plugin/host-exit-uaf-probe/build/host_exit_uaf_probe/host_exit_uaf_probe" "$d/" || return 1
    # free_fill_byte:越界读发生在未插桩的 Qt 内部,不填充则旧代码读到完好旧数据不崩
    (cd "$d" && ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:max_free_fill_size=4096:free_fill_byte=190 \
        UBSAN_OPTIONS=halt_on_error=1 run host-exit-uaf 180 ./host_exit_uaf_probe) && OUT="$LOGD/host-exit-uaf.out" \
        && has "asan=1" "RESULT: ALL PASS (0 failures)" && lacks "ERROR: AddressSanitizer" && lacks "runtime error:"
}
p_common_i18n_concurrency_probe() {   # i18n 词典并发(M6),ThreadSanitizer
    local d; d=$(rundir i18n-tsan) f=0
    # ① TSan 自检:故意有数据竞争的程序必须被报出来,证明本 runner 上 TSan 真的生效
    #   (ubuntu-24.04 内核 mmap_rnd_bits=32 时 TSan 直接 FATAL,CI 先把它调到 28)
    printf '#include <thread>\nint g;\nint main(){std::thread t([]{for(int i=0;i<100000;++i)++g;});for(int i=0;i<100000;++i)++g;t.join();return g==1;}\n' > "$d/race.cpp"
    g++ -std=c++17 -fsanitize=thread -g -O1 "$d/race.cpp" -o "$d/race" -pthread || { echo "  FAIL: TSan 自检程序编译失败"; return 1; }
    OUT="$LOGD/tsan-selfcheck.out"
    TSAN_OPTIONS=halt_on_error=1 timeout 60 "$d/race" > "$OUT" 2>&1
    if grep -qF "WARNING: ThreadSanitizer: data race" "$OUT"; then echo "  ok: TSan 自检报出数据竞争(TSan 生效)"; else echo "  FAIL: TSan 自检未报竞争"; tail -20 "$OUT" | sed 's/^/    | /'; return 1; fi
    # ② 探针用 CONFIG+=tsan(-fsanitize=thread)构建,确认二进制确实带 TSan 运行时
    (cd "$d" && qmake "$UT/common/i18n-concurrency-probe/i18n_concurrency_probe.pro" CONFIG+=tsan && make -j"$JOBS") || return 1
    if nm "$d/i18n_concurrency_probe" 2>/dev/null | grep -q "__tsan_init" || ldd "$d/i18n_concurrency_probe" | grep -q libtsan; then
        echo "  ok: i18n_concurrency_probe 链接了 TSan 运行时"
    else echo "  FAIL: i18n_concurrency_probe 未带 -fsanitize=thread"; return 1; fi
    # ③ halt_on_error=1:任何数据竞争报告即非 0 退出
    (cd "$d" && export TSAN_OPTIONS="halt_on_error=1 second_deadlock_stack=1" && run i18n-tsan 300 ./i18n_concurrency_probe) || f=1
    OUT="$LOGD/i18n-tsan.out"
    lacks "WARNING: ThreadSanitizer" || f=1
    has "i18n_concurrency_probe: OK" "wrong=0" || f=1
    return $f
}
p_wireshark_lua_gw2022_app_payload_probe() {   # Lua gw2022_app_spec 与 C++ 同 golden(zh+en);CI 在 wireshark-lua-linux job 直跑 run.sh
    run gw2022-app-payload-lua 120 bash "$UT/wireshark-lua/gw2022-app-payload-probe/run.sh" \
        && has "GW2022 APP PAYLOAD: ALL PASS (zh+en)" && count "RESULT: ALL PASS (1479/1479 pass)" 2
}
p_wireshark_lua_gw2026_app_payload_probe() {   # Lua app_spec 与 C++ 同 golden(zh+en);CI 在 wireshark-lua-linux job 直跑 run.sh
    run gw2026-app-payload-lua 120 bash "$UT/wireshark-lua/gw2026-app-payload-probe/run.sh" \
        && has "GW2026 APP PAYLOAD: ALL PASS (zh+en)" && count "RESULT: ALL PASS (1406/1406 pass)" 2
}
p_wireshark_lua_lang_path_test() {   # Wireshark Lua 插件语言文件路径 + system_is_chinese(不需要 Wireshark)
    run lang-path 120 bash "$UT/wireshark-lua/lang-path-test/run.sh" && has "RESULT: ALL PASS (81/81 passed, 0 failures)"
}
p_app_mirror_probe() {   # 更新镜像解析:需联网(raw.githubusercontent / cloudflare trace / country.is / ipwho.is)
    build app/mirror-probe || return 1
    local f=0 one
    for one in probe/mirror_probe probe_fb/mirror_probe_fb; do
        # config.ini 写到二进制同目录(build/ 已 git-ignore);外部服务偶发超时 ⇒ 失败重试一次
        local B="$UT/app/mirror-probe/build/$one" tag="mirror-${one%%/*}"
        if ! (cd "$(dirname "$B")" && run "$tag" 90 "./$(basename "$B")" auto); then
            echo "  首次失败(外部网络),重试一次"
            (cd "$(dirname "$B")" && run "$tag" 90 "./$(basename "$B")" auto) || { f=1; continue; }
        fi
        OUT="$LOGD/$tag.out"; has "RESOLVED effective=" || f=1
    done
    return $f
}
p_app_updater_filename_probe() {   # 更新包文件名净化(L8):保留设备名改名、穿越/非法字符/空名回归
    build app/updater-filename-probe || return 1
    local d; d=$(rundir updater-filename)
    cp "$UT/app/updater-filename-probe/build/updater_filename_probe/updater_filename_probe" "$d/" || return 1
    (cd "$d" && run updater-filename 120 ./updater_filename_probe) && OUT="$LOGD/updater-filename.out" \
        && has "RESULT: ALL PASS (0 failures)" && lacks " FAIL"
}
p_app_plugin_autotest() {   # 主程序 CONFIG+=plugin_autotest:回放后给各插件面板与主窗口截图并退出
    local host; host=$(plugin_host) || { echo "  FAIL: bplc-plugin-host 构建失败"; return 1; }
    local b="$WORK/app-autotest"
    mkdir -p "$b"
    (cd "$b" && qmake "$REPO/BPLC_STA_Monitor.pro" CONFIG+=release CONFIG-=debug CONFIG+=crash_no_default CONFIG+=plugin_autotest \
        && make -j"$JOBS") > "$LOGD/app-autotest-build.log" 2>&1 || { echo "  FAIL: 主程序构建失败"; tail -40 "$LOGD/app-autotest-build.log" | sed 's/^/    | /'; return 1; }
    cp -f "$host" "$b/" || return 1
    local shots="$WORK/run/plugin-autotest-shots"; rm -rf "$shots"
    (cd "$b" && run plugin-autotest 900 ./BPLC_STA_Monitor -platform offscreen --plugins-dir "$REPO/src/plugin/examples" \
        --replay "$RT" --plugin-autotest "$shots") || return 1
    OUT="$LOGD/plugin-autotest.out"
    has "[autotest] reader finished" "[autotest] shoot start" "[autotest] clear raw data PASS" || return 1
    local n; n=$(ls "$shots"/plugin_*.png 2>/dev/null | wc -l)
    if [ -s "$shots/main.png" ] && [ "$n" -ge 1 ]; then echo "  ok: 截图 main.png + $n 张 plugin_*.png"; ls -la "$shots" | sed 's/^/    | /'
    else echo "  FAIL: 截图缺失(main.png / plugin_*.png=$n)"; ls -la "$shots" 2>&1 | sed 's/^/    | /'; return 1; fi
}

# ======================= 主循环 =======================
[ $# -gt 0 ] || { echo "用法: QT_ROOT=... bash unit_test/ci/probe_suite.sh <探针目录>..." >&2; exit 2; }
pass=0; fail=0; failed=()
for dir in "$@"; do
    fn="p_$(echo "${dir%/}" | tr '/-' '__')"
    gh "::group::$dir"
    echo "== $dir =="
    t0=$(date +%s)
    if ! declare -F "$fn" >/dev/null; then
        echo "  FAIL: probe_suite.sh 未登记 $dir(需新增 $fn)"; rc=1
    else
        "$fn" 2>&1 | tee "$LOGD/$(echo "${dir%/}" | tr '/' '_').log"; rc=${PIPESTATUS[0]}
    fi
    gh "::endgroup::"
    if [ $rc -eq 0 ]; then pass=$((pass+1)); echo "PASS $dir ($(( $(date +%s) - t0 )) s)"
    else fail=$((fail+1)); failed+=("$dir"); echo "FAIL $dir ($(( $(date +%s) - t0 )) s)"; gh "::error::probe $dir failed(日志见上方分组 / $LOGD)"; fi
done
echo "PROBE SUITE: pass=$pass fail=$fail"
for f in "${failed[@]:-}"; do [ -n "$f" ] && echo "  FAILED: $f"; done
[ $fail -eq 0 ]
