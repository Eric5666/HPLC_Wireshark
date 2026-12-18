-- gw2026-app-payload-probe: 无头 Lua 探针 (不依赖 tshark/Wireshark)
-- HDC2.0-4.3 §5.2-§5.12 按规约解析的应用层报文(packet-gw_2026.lua app_spec_decode):
--   读 C++ 探针共用的 vectors.txt 构造 SOF 帧 → 跑 gw.dissector → 记录 APP 控制字之后的
--   app_spec_item / app_spec_group / app_payload 树项(含层级与字节范围)→ 生成与 C++ 探针同格式的
--   「缩进 名 = 值 @载荷偏移+长度」行 → 与 golden.txt 逐行比对。另断言:
--   全部向量:每个节点范围在载荷实际长度之内且不越出最近一个带范围的祖先节点;
--   ok: 无回退、无标红(expert);bad: 无整体回退、至少一个标红(add_expert_info PI_ERROR,行尾 [ERR]);
--   short:/sec: 只有回退原因 + 应用层载荷,两者范围 = 整个载荷;端口号标红 ⇒ 首行「(APP PortNum) [ERR]」;
--   crc: Lua 侧不门控(ICV 校验失败仍解析,与现状一致),只断言 ICV 校验不通过;
--   iaok:/iabad:(0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8,C++ 原内联标注口径,Lua app_spec.decode_ia 逐节点):
--   iaok 无回退/标红/「异常」内联/截断/补 Payload,首节点为协议版本号或上行报文格式;iabad 至少一处异常且不标红;
--   每个此类 ID 至少一条 iaok 与一条 iabad。这 6 个 ID 另出 850fd50 原专用过滤字段的隐藏项(set_hidden):
--   不进 golden(详情树不可见);每条 iaok/iabad 断言隐藏项只用原字段名、范围在载荷内、app.payload(可见+隐藏)
--   恰 1 条、隐藏 crc16 / crc16_ok 与可见 CRC16 节点「0x存值 OK/FAIL」一致。
-- 运行: lua gw2026_app_payload_probe.lua <plugin_dir> <vectors.txt> <golden.txt>
-- 环境: lua5.3/5.4 (纯标准库);run.sh 先以 HPLC_RF_LANG=zh 比对 golden.txt,再以 en 比对 golden_en.txt

local PLUGIN_DIR = arg[1] or "wireshark_support_plugins"
local VECTORS = arg[2]
local GOLDEN = arg[3]
local PLUGIN = "packet-gw_2026.lua"
local EN = os.getenv("HPLC_RF_LANG") == "en"
local FALLBACK_NAME = "(Raw Fallback)"  -- 应用层字段名恒英文
-- 回退说明 / 载荷原文节点名带字节数标注「[NB]」(用户 2026-12-16),按前缀识别
local function is_fallback(name) return name == FALLBACK_NAME or name:sub(1, #FALLBACK_NAME + 2) == FALLBACK_NAME .. " [" end
local function is_payload(name) return name == "Payload" or name:sub(1, 9) == "Payload [" end

-- =========================================================================
-- Tvb / TvbRange stub(字节精确,记录 off/len)
-- =========================================================================
local make_tvb
local function make_range(bytes, off, len)
    local r = {}
    setmetatable(r, {
        __index = function(_, k)
            if k == "uint" then
                return function()
                    local v = 0
                    for i = 0, len - 1 do v = v * 256 + (bytes[off + 1 + i] or 0) end
                    return v
                end
            elseif k == "le_uint" then
                return function()
                    local v = 0
                    for i = 0, len - 1 do v = v + (bytes[off + 1 + i] or 0) * 2 ^ (8 * i) end
                    return v
                end
            elseif k == "len" then
                return function() return len end
            elseif k == "tvb" then
                return function()
                    local sub = {}
                    for i = off + 1, off + len do sub[#sub + 1] = bytes[i] end
                    return make_tvb(sub)
                end
            elseif k == "bytes_str" then
                return function()
                    local s = {}
                    for i = 0, len - 1 do
                        local c = bytes[off + 1 + i] or 0
                        s[#s + 1] = string.char(c >= 32 and c <= 126 and c or 63)
                    end
                    return table.concat(s)
                end
            end
        end,
        __call = function(_, sub_off, sub_len)
            sub_off = sub_off or 0
            if sub_len == nil then sub_len = len - sub_off end
            assert(sub_off >= 0 and sub_len >= 0 and sub_off + sub_len <= len,
                string.format("TvbRange sub-range [%d,%d) exceeds %dB", sub_off, sub_off + sub_len, len))
            return make_range(bytes, off + sub_off, sub_len)
        end,
    })
    r.__range = true
    r.__off = off
    r.__len = len
    return r
end

make_tvb = function(bytes)
    local t = setmetatable({}, {
        __call = function(_, off, len)
            off = off or 0
            if len == nil then len = #bytes - off end
            assert(off >= 0 and len >= 0 and off + len <= #bytes,
                string.format("Tvb range [%d,%d) exceeds %dB", off, off + len, #bytes))
            return make_range(bytes, off, len)
        end,
    })
    t.len = function() return #bytes end
    return t
end

-- =========================================================================
-- Tree stub:记录 (field, value, range off/len, depth, set_text 文案)
-- =========================================================================
local function make_tree(records, own, depth)
    depth = depth or 0
    local t = {}
    setmetatable(t, {
        __index = function(_, k)
            if k == "add" or k == "add_le" then
                return function(_, a, b, c)
                    if type(a) == "table" and a.__proto then
                        return make_tree(records, nil, depth + 1)
                    elseif type(a) == "table" and a.__fname then
                        local v = c
                        local roff, rlen = nil, nil
                        if type(b) == "table" and b.__range then
                            roff, rlen = b.__off, b.__len
                            if v == nil then v = b:le_uint() end
                        else
                            v = (v == nil) and b or v
                        end
                        local rec = { name = a.__fname, value = v, roff = roff, rlen = rlen, depth = depth }
                        records[#records + 1] = rec
                        return make_tree(records, rec, depth + 1)
                    end
                    return make_tree(records, nil, depth + 1)
                end
            elseif k == "add_expert_info" then
                return function(_, _, _, text)
                    if own then own.err = text end
                    records[#records + 1] = { name = "expert", value = text, depth = depth }
                end
            elseif k == "append_text" then
                return function(_, text)
                    local last = own or records[#records]
                    if last and text ~= nil then last.append = (last.append or "") .. tostring(text) end
                end
            elseif k == "set_text" then
                return function(_, text)
                    local last = own or records[#records]
                    if last and text ~= nil then last.text = tostring(text) end
                end
            elseif k == "add_proto_expert_info" then
                return function() end
            elseif k == "set_hidden" then
                -- 隐藏字段(TreeItem:set_hidden):详情树不显示 ⇒ 不进 golden;仍登记、可过滤
                return function(_, b)
                    if own then own.hidden = (b ~= false) end
                end
            end
        end,
    })
    return t
end

local function field_maker(ftype)
    return function(name, label, base, vals, mask)
        return { __fname = name, __ftype = ftype, __mask = mask, __vals = vals }
    end
end
local ProtoField = {
    uint8 = field_maker("uint8"), uint16 = field_maker("uint16"),
    uint24 = field_maker("uint24"), uint32 = field_maker("uint32"),
    uint64 = field_maker("uint64"), ether = field_maker("ether"),
    string = field_maker("string"), bytes = field_maker("bytes"),
    bool = field_maker("bool"), double = field_maker("double"),
}

local gw_proto = nil   -- 插件 Proto("gw_2026") 对象(断言 gw.fields 登记用)
local function load_plugin()
    local dissector_fn = nil
    local G = {}
    for k, v in pairs(_G) do G[k] = v end
    G._G = G
    G.Proto = function(name, desc)
        local p = { __proto = true, name = name, desc = desc }
        if name == "gw_2026" then gw_proto = p end
        return setmetatable(p, {
            __newindex = function(_, k, v)
                if k == "dissector" then dissector_fn = v end
                rawset(p, k, v)
            end,
        })
    end
    G.ProtoField = ProtoField
    G.Field = { new = function() return function() return 45 end end }   -- 载波 (USER0)
    G.base = { DEC = 10, HEX = 16, OCT = 8, NONE = 0, ASCII = 1, RANGE = 2 }
    G.wtap = {}
    local function new_stub()
        return setmetatable({}, {
            __index = function(_, k)
                if k == "PI_PROTOCOL" or k == "PI_WARN" or k == "PI_MALFORMED"
                    or k == "PI_ERROR" or k == "PI_NOTE" then return 0 end
                return new_stub()
            end,
            __call = function() return new_stub() end,
        })
    end
    setmetatable(G, { __index = function(_, k) return new_stub() end })
    local chunk, err = loadfile(PLUGIN_DIR .. "/" .. PLUGIN, "t", G)
    if not chunk then return nil, "loadfile: " .. tostring(err) end
    local ok, perr = pcall(chunk)
    if not ok then return nil, "加载报错: " .. tostring(perr) end
    if not dissector_fn then return nil, "未捕获 gw.dissector" end
    return dissector_fn, nil
end

-- =========================================================================
-- 帧构造:FC 16B + PB 头 1B + MSDU 头 16B + APP_BASE 4B + 载荷 + MSDU CRC32(标准 CRC-32)
-- 应用层载荷在帧内起点 = 37(与 C++ 探针 rel_start 20 = MSDU 头 16 + APP_BASE 4 对应)
-- =========================================================================
local PAYLOAD_OFF = 37

local function crc32(bytes, from, to)
    local crc = 0xFFFFFFFF
    for i = from, to do
        crc = crc ~ bytes[i]
        for _ = 1, 8 do
            if crc & 1 == 1 then crc = (crc >> 1) ~ 0xEDB88320 else crc = crc >> 1 end
        end
    end
    return (~crc) & 0xFFFFFFFF
end

local function build_frame(v)
    local msdu_len = 4 + #v.body
    local f = {}
    for i = 1, 17 do f[i] = 0 end
    f[1] = 0x01                    -- FC byte0: dt=1 (SOF)
    f[2] = 0x34; f[3] = 0x12       -- NID
    f[5] = 0x01; f[7] = 0x01       -- 源/目的 TEI(PHY 层)
    local m = 17                   -- MSDU 头起点(0 基)
    for i = 1, 16 do f[m + i] = 0 end
    f[m + 1] = (v.src & 0x0F) << 4                 -- byte0: version=0 | OSTEI 低 4 位
    f[m + 2] = (v.src >> 4) & 0xFF                 -- byte1: OSTEI 高 8 位
    f[m + 3] = v.dst & 0xFF                        -- byte2: ODTEI 低 8 位
    f[m + 4] = (v.dst >> 8) & 0x0F                 -- byte3: ODTEI 高 4 位 | send_type=0
    f[m + 6] = 0x01                                -- msdu_seq
    f[m + 8] = 48                                  -- msdu_type = 应用层
    f[m + 9] = msdu_len & 0xFF
    f[m + 10] = (msdu_len >> 8) & 0x07
    local a = 33
    f[a + 1] = v.port
    f[a + 2] = v.pid & 0xFF
    f[a + 3] = (v.pid >> 8) & 0xFF
    f[a + 4] = 0x00
    for i = 1, #v.body do f[a + 4 + i] = v.body[i] end
    local crc = crc32(f, a + 1, a + 4 + #v.body)
    if not v.crc_ok then crc = crc ~ 0x5A5A5A5A end
    local c = a + 4 + #v.body
    for i = 0, 3 do f[c + 1 + i] = (crc >> (8 * i)) & 0xFF end
    return f
end

local function hex(bytes, from, len)
    local t = {}
    for i = from, from + len - 1 do t[#t + 1] = string.format("%02x", bytes[i + 1]) end
    return table.concat(t, " ")
end

-- =========================================================================
-- 主流程
-- =========================================================================
local fails, total = 0, 0
local function check(name, ok)
    total = total + 1
    if not ok then fails = fails + 1 end
    print(string.format("%-78s %s", name, ok and "PASS" or "FAIL"))
end

local dissector_fn, err = load_plugin()
if not dissector_fn then print("FATAL: " .. tostring(err)); os.exit(2) end

local vecs = {}
for line in io.lines(VECTORS) do
    if line ~= "" and line:sub(1, 1) ~= "#" then
        local p = {}
        for s in (line .. "|"):gmatch("([^|]*)|") do p[#p + 1] = s end
        local body = {}
        for i = 1, #p[7], 2 do body[#body + 1] = tonumber(p[7]:sub(i, i + 1), 16) end
        vecs[#vecs + 1] = { tag = p[1], pid = tonumber(p[2], 16), port = tonumber(p[3], 16),
            src = tonumber(p[4]), dst = tonumber(p[5]), crc_ok = (p[6] == "ok"), body = body }
    end
end
check("vectors loaded (>= 130)", #vecs >= 130)
local IA_IDS = { 0x0005, 0x00E2, 0x00E3, 0x00E5, 0x00E7, 0x00E8 }
local iaok_ids, iabad_ids = {}, {}
-- 内联标注口径异常判定(同 C++ ia_anomaly):标红 / 「异常」内联 / 截断节点 / 回退 / CRC16 FAIL / 补 Payload
-- (补 Payload = 未按格式解析时的 app_spec_item「Payload」;dissector 照常附加的 app_payload 不算)
local function ia_anomaly(nodes, nerr)
    if nerr > 0 then return true end
    for _, nd in ipairs(nodes) do
        local v = nd.value or ""
        if v:find("(异常", 1, true) or v:find("(invalid", 1, true) or nd.name == "(Message truncated)"
            or nd.name == "(Message truncated)" or is_fallback(nd.name) or v:sub(-5) == " FAIL"
            or (is_payload(nd.name) and nd.kind ~= "gw_2026.app.payload") then
            return true
        end
    end
    return false
end

-- 6 个 ID 的隐藏专用过滤字段只能是 850fd50 时的原字段
local HIDDEN_OK = {}
for _, nm in ipairs({"version", "hdr_len", "dir_bit", "ack_bit", "byte1_rsv4", "byte1_rsv3", "byte1_rsv2",
    "comp_flag", "up_fmt", "truncated", "crc16", "crc16_calc", "crc16_ok", "payload"}) do
    HIDDEN_OK["gw_2026.app." .. nm] = true
end

local actual = {}
local used_fields = {}   -- 全部向量渲染时用到的字段 → 首个向量标签
for _, v in ipairs(vecs) do
    local frame = build_frame(v)
    local records = {}
    local pinfo = { cols = { info = "" } }
    local ok, perr = pcall(dissector_fn, make_tvb(frame), pinfo, make_tree(records))
    check(v.tag .. " 解析无异常", ok)
    for _, r in ipairs(records) do
        if r.name ~= "expert" and used_fields[r.name] == nil then used_fields[r.name] = v.tag end
    end
    if not ok then print("    " .. tostring(perr)) end
    if v.tag:sub(1, 4) == "crc:" then
        local icv_ok = nil
        for _, r in ipairs(records) do if r.name == "gw_2026.mac.icv_ok" then icv_ok = r.value end end
        check(v.tag .. " ICV 校验不通过", icv_ok == false)
    else
        -- APP 控制字之后的应用层节点
        local start, base_depth = nil, 0
        for i, r in ipairs(records) do
            if r.name == "gw_2026.app.ctrl_word" then start = i; base_depth = r.depth end
        end
        check(v.tag .. " 有 APP 控制字", start ~= nil)
        local nodes, fallback = {}, false
        local len = #v.body
        local in_range, why = true, nil
        local nerr = 0
        local port_bad = false
        local ranges = {}   -- depth → {lo, hi}(最近带范围祖先)
        for _, r in ipairs(records) do
            if r.name == "gw_2026.app.port" and r.err then port_bad = true end
        end
        for i = (start or #records) + 1, #records do
            local r = records[i]
            if not r.hidden and (r.name == "gw_2026.app.spec_item" or r.name == "gw_2026.app.spec_group"
                or r.name == "gw_2026.app.payload") then
                local name, value
                if r.name == "gw_2026.app.payload" then
                    -- 可见文案「应用层载荷(Payload) [NB]: …」的大小标注随名记入(C++ golden「Payload [NB]」同口径)
                    name = "Payload" .. ((r.text or ""):match("^[^:]-( %[%d+B%])") or "")
                    value = hex(frame, r.roff, r.rlen)
                else
                    value = tostring(r.value)
                    local text = r.text or ""
                    if value ~= "" then name = text:sub(1, #text - #value - 2) else name = text end
                end
                if #nodes == 0 and is_fallback(name) then fallback = true end
                local d = r.depth - base_depth
                local lo, hi = 0, len
                for dd = d - 1, 0, -1 do
                    if ranges[dd] then lo, hi = ranges[dd][1], ranges[dd][2]; break end
                end
                for dd = d, d + 64 do ranges[dd] = nil end
                local rng = "-"
                if r.roff ~= nil and r.name ~= "gw_2026.app.spec_group" then
                    local s0 = r.roff - PAYLOAD_OFF
                    rng = string.format("%d+%d", s0, r.rlen)
                    if s0 < lo or r.rlen <= 0 or s0 + r.rlen > hi then
                        in_range = false
                        why = why or string.format("%s @%s 越出 [%d,%d)", name, rng, lo, hi)
                    end
                    ranges[d] = { s0, s0 + r.rlen }
                end
                if r.err then nerr = nerr + 1 end
                nodes[#nodes + 1] = { line = string.rep("  ", d) .. name .. " = " .. value .. " @" .. rng
                    .. (r.err and " [ERR]" or ""), name = name, rng = rng, value = value, kind = r.name }
            end
        end
        if port_bad then nerr = nerr + 1 end
        local is_ok = v.tag:sub(1, 3) == "ok:"
        local is_bad = v.tag:sub(1, 4) == "bad:"
        actual[#actual + 1] = "## " .. v.tag
        if port_bad then actual[#actual + 1] = "(APP PortNum) [ERR]" end
        for _, nd in ipairs(nodes) do
            -- 非整体回退时 Lua 照旧附加整段应用层载荷(app_payload),C++ 侧没有;golden 只比按规约节点
            if not (not fallback and nd.kind == "gw_2026.app.payload") then actual[#actual + 1] = nd.line end
        end
        check(v.tag .. " 全部节点高亮范围在载荷/父节点内", in_range)
        if why then print("    " .. why) end
        local bid = v.pid & 0x0FFF
        local nspec = 0
        for _, nd in ipairs(nodes) do if nd.kind ~= "gw_2026.app.payload" then nspec = nspec + 1 end end
        if v.tag:sub(1, 5) == "iaok:" or v.tag:sub(1, 6) == "iabad:" then
            -- 隐藏专用过滤字段(850fd50 原字段):只用原字段名、范围在载荷内;app.payload 可见 + 隐藏恰 1 条;
            -- 可见 CRC16 节点「0x存值 OK/FAIL」与隐藏 crc16 / crc16_ok 一致
            local okh, whyh = true, nil
            local npay, hcrc, hcrc_ok = 0, nil, nil
            for i = (start or #records) + 1, #records do
                local r = records[i]
                if r.name == "gw_2026.app.payload" then npay = npay + 1 end
                if r.hidden then
                    if not HIDDEN_OK[r.name] then okh = false; whyh = whyh or ("非原字段 " .. r.name) end
                    if r.roff ~= nil and (r.roff < PAYLOAD_OFF or r.roff + r.rlen > PAYLOAD_OFF + len) then
                        okh = false; whyh = whyh or (r.name .. " 越出载荷")
                    end
                    if r.name == "gw_2026.app.crc16" then hcrc = r.value end
                    if r.name == "gw_2026.app.crc16_ok" then hcrc_ok = r.value end
                end
            end
            if len > 0 and npay ~= 1 then okh = false; whyh = whyh or ("app.payload " .. npay .. " 条") end
            local vcrc = nil
            for _, nd in ipairs(nodes) do
                if nd.name == "CRC16校验 [16b] [MODBUS]" or nd.name == "CRC16 Check [16b] [MODBUS]" then vcrc = nd.value end
            end
            if vcrc ~= nil then
                if hcrc ~= tonumber(vcrc:match("^0x(%x+)") or "", 16) or hcrc_ok ~= (vcrc:sub(-3) == " OK") then
                    okh = false; whyh = whyh or ("CRC16 隐藏值与可见 " .. vcrc .. " 不一致")
                end
            elseif hcrc ~= nil then
                okh = false; whyh = whyh or "有隐藏 CRC16 无可见 CRC16"
            end
            check(v.tag .. " 隐藏专用字段(原字段名/范围/payload 恰 1 条/CRC16 一致)", okh)
            if whyh then print("    " .. whyh) end
        end
        if v.tag:sub(1, 5) == "iaok:" then
            iaok_ids[bid] = true
            check(v.tag .. " 逐节点解析(无回退/标红/异常/截断/补 Payload)", nspec > 0 and not ia_anomaly(nodes, nerr))
            check(v.tag .. " 首节点为协议版本号或上行报文格式", #nodes > 0 and (nodes[1].name == "协议版本号 [6b]"
                or nodes[1].name == "Protocol Version [6b]" or nodes[1].name == "上行报文格式" or nodes[1].name == "Uplink Format"))
        elseif v.tag:sub(1, 6) == "iabad:" then
            iabad_ids[bid] = true
            check(v.tag .. " 至少一处异常", ia_anomaly(nodes, nerr))
            check(v.tag .. " 不标红(内联标注口径)", nerr == 0)
        elseif is_ok then
            check(v.tag .. " 按规约解析(无回退)", #nodes > 0 and not fallback)
            check(v.tag .. " 无标红节点", nerr == 0)
        elseif is_bad then
            check(v.tag .. " 不整体回退(局部 hex)", #nodes > 0 and not fallback)
            check(v.tag .. " 至少一个标红节点", nerr > 0)
        else
            local whole = string.format("0+%d", len)
            check(v.tag .. " 回退原因节点", fallback)
            check(v.tag .. " 回退只留原因 + 应用层载荷", #nodes == 2 and nodes[2].kind == "gw_2026.app.payload")
            check(v.tag .. " 原因与载荷高亮 = 整个载荷", #nodes == 2 and nodes[1].rng == whole and nodes[2].rng == whole)
            check(v.tag .. " 载荷 hex 原文", #nodes == 2 and nodes[2].value == hex(frame, PAYLOAD_OFF, len))
        end
    end
end

-- 渲染用到的每个字段都登记在 gw.fields(未登记的字段在 Wireshark 里不能过滤;app_spec_item / app_spec_group
-- 曾漏登记)
do
    local reg = {}
    for _, fd in ipairs((gw_proto and rawget(gw_proto, "fields")) or {}) do reg[fd.__fname] = true end
    check("gw.fields 登记 gw_2026.app.spec_item", reg["gw_2026.app.spec_item"] == true)
    check("gw.fields 登记 gw_2026.app.spec_group", reg["gw_2026.app.spec_group"] == true)
    local names = {}
    for nm in pairs(used_fields) do names[#names + 1] = nm end
    table.sort(names)
    local missing = {}
    for _, nm in ipairs(names) do if not reg[nm] then missing[#missing + 1] = nm .. "(" .. used_fields[nm] .. ")" end end
    check(string.format("渲染用到的 %d 个字段均已登记进 gw.fields", #names), #missing == 0)
    if #missing > 0 then print("    未登记: " .. table.concat(missing, ", ")) end
end
for _, id in ipairs(IA_IDS) do
    check(string.format("coverage: 0x%04x (内联标注) 有合法帧", id), iaok_ids[id] == true)
    check(string.format("coverage: 0x%04x (内联标注) 有异常帧", id), iabad_ids[id] == true)
end

local MPB_PREFIX = "gw_2026"
-- GW_2026 表7:byte10 加载模式(bit0-1)=2 动态比特加载、参数(bit2-6)=0 ⇒ 表8 物理块类型 0 = 72B;byte11 bit0-1 = 块数-1
local function mpb_fc(f, n) f[11] = 0x02; f[12] = n - 1 end
local MPB_ZERO_TAGS = { "iaok:0x0005 下行 转发数据长度0", "iaok:0x00E5 聚合帧 长度L=0", "iaok:0x00E3 上行 数据长度0",
    "iabad:0x0005 载荷0字节(截断 + 0 字节 Payload)", "ok:0x0006 透明传输 wrapper 数据长度0" }
-- =========================================================================
-- 多物理块(复核意见一 1,2026-12-14):同一批向量改按多 PB 帧送入(块大小 72B:PB 头 1B + 块体 68B + CRC24 3B,
-- 声明 = 实际块数 2-4,不足 2 块按 2 块补零),MAC 层经插件「块体逻辑视图」读取。真实 Wireshark 里块体视图对
-- len <= 0 抛「Range is out of bounds」,零长节点(转发数据长度 0、聚合帧 L=0、数据长度 0、0 字节载荷等)
-- 曾因 render 原样传 0 长范围而中止整帧解剖。断言:每条多 PB 帧解剖无异常,且应用层可见节点(名/值/标红,
-- 不含高亮偏移与整段载荷 hex)与单 PB 帧逐条一致;零长节点向量须在其中。
-- =========================================================================
local MPB_BODY = 68
local function mpb_nodes(records)
    local start = nil
    for i, r in ipairs(records) do if r.name == MPB_PREFIX .. ".app.ctrl_word" then start = i end end
    if not start then return nil end
    local out = {}
    for i = start + 1, #records do
        local r = records[i]
        if not r.hidden and (r.name == MPB_PREFIX .. ".app.spec_item" or r.name == MPB_PREFIX .. ".app.spec_group") then
            local value = tostring(r.value)
            local text = r.text or ""
            local name = value ~= "" and text:sub(1, #text - #value - 2) or text
            out[#out + 1] = name .. " = " .. value .. (r.err and " [ERR]" or "")
        end
    end
    return out
end
local function mpb_frame(single)
    local mac = {}
    for i = 18, #single do mac[#mac + 1] = single[i] end
    local n = math.max(2, math.ceil(#mac / MPB_BODY))
    if n > 4 then return nil end
    local f = {}
    for i = 1, 16 do f[i] = single[i] end
    mpb_fc(f, n)
    for b = 0, n - 1 do
        f[#f + 1] = 0                                   -- PB 头
        for k = 1, MPB_BODY do f[#f + 1] = mac[b * MPB_BODY + k] or 0 end
        f[#f + 1] = 0; f[#f + 1] = 0; f[#f + 1] = 0     -- CRC24(插件不据 PB CRC 门控 MSDU)
    end
    return f, n
end
do
    local n_run, n_err, n_diff, first_err, first_diff = 0, 0, 0, nil, nil
    local zero_seen = {}
    for _, v in ipairs(vecs) do
        local single = build_frame(v)
        local f = mpb_frame(single)
        if f then
            n_run = n_run + 1
            local r1, r2 = {}, {}
            pcall(dissector_fn, make_tvb(single), { cols = { info = "" } }, make_tree(r1))
            local ok, perr = pcall(dissector_fn, make_tvb(f), { cols = { info = "" } }, make_tree(r2))
            if not ok then
                n_err = n_err + 1
                first_err = first_err or (v.tag .. ": " .. tostring(perr))
            else
                local a, b = mpb_nodes(r1) or {}, mpb_nodes(r2) or {}
                local same = #a == #b
                for i = 1, math.max(#a, #b) do
                    if a[i] ~= b[i] then
                        same = false
                        first_diff = first_diff or string.format("%s 第%d节点: 单PB「%s」 多PB「%s」", v.tag, i,
                            tostring(a[i]), tostring(b[i]))
                        break
                    end
                end
                if not same then n_diff = n_diff + 1 end
            end
            for _, z in ipairs(MPB_ZERO_TAGS) do if v.tag == z then zero_seen[z] = ok end end
        end
    end
    check(string.format("多 PB: %d 条向量按 2-4 块(72B)送入", n_run), n_run >= 100)
    check("多 PB: 全部解剖无异常(无 Range is out of bounds)", n_err == 0)
    if first_err then print("    " .. first_err) end
    check("多 PB: 应用层节点(名/值/标红)与单 PB 逐条一致", n_diff == 0)
    if first_diff then print("    " .. first_diff) end
    for _, z in ipairs(MPB_ZERO_TAGS) do
        check("多 PB 零长节点: " .. z, zero_seen[z] == true)
    end
end

-- golden 逐行比对
local want = {}
for line in io.lines(GOLDEN) do want[#want + 1] = line end
local diff = 0
for i = 1, math.max(#want, #actual) do
    local a, b = want[i] or "<EOF>", actual[i] or "<EOF>"
    if a ~= b then
        diff = diff + 1
        if diff <= 10 then print(string.format("  golden 差异 行%d:\n    want: %s\n    got:  %s", i, a, b)) end
    end
end
check(string.format("字段树与 %s 逐行一致(%d 行)", GOLDEN:match("[^/]+$"), #actual), diff == 0)

print("")
if fails == 0 then
    print(string.format("RESULT: ALL PASS (%d/%d pass)", total, total))
else
    print(string.format("RESULT: %d FAIL (%d/%d pass)", fails, total - fails, total))
end
os.exit(fails == 0 and 0 or 1)
