-- gw2026-dissect-probe: 无头 Lua 探针 (不依赖 tshark/Wireshark)
-- stub tvb/TreeItem/Proto/ProtoField/Field, 加载 packet-gw_2026.lua(R15 另加载 packet-gw_2022.lua 入口), 喂 V6 构造帧,
-- 记录 tree:add 的 (field_name, value, range_len) → 断言 A 批 A1-A6 字段值。
--
-- 运行: lua gw2026_dissect_probe.lua <plugin_dir>
-- 环境: lua5.4 (纯标准库)

local PLUGIN_DIR = arg[1] or "wireshark_support_plugins"
local PLUGIN = "packet-gw_2026.lua"

-- =========================================================================
-- 基础工具
-- =========================================================================
local function band(a, b)
    local r, x = 0, 1
    while a > 0 and b > 0 do
        if a % 2 == 1 and b % 2 == 1 then r = r + x end
        a = math.floor(a / 2); b = math.floor(b / 2); x = x * 2
    end
    return r
end

local function hex(s)
    local t = {}
    s = (s:gsub("%s+", ""))
    for i = 1, #s, 2 do t[#t + 1] = tonumber(s:sub(i, i + 1), 16) end
    return t
end

-- 字节数组 → hex (调试用)
local function bytes_hex(t)
    local out = {}
    for i = 1, #t do out[#out + 1] = string.format("%02x", t[i]) end
    return table.concat(out, " ")
end

-- =========================================================================
-- TvbRange / Tvb stub (记录型, 字节精确)
--   tvb(off, len)          → range (off 0-based, len 字节数)
--   tvb:len() / tvb.len()  → 帧长
--   range:uint()           → 单字节 (off)
--   range:le_uint()        → 小端读 len 字节
-- =========================================================================
local make_tvb
local function make_range(bytes, off, len)
    local r = {}
    setmetatable(r, {
        __index = function(_, k)
            if k == "uint" then
                -- 与 Wireshark TvbRange:uint() 一致:多字节按大端读(1 字节时即该字节)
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
        -- Wireshark TvbRange 可再按 (off, len) 取子范围:range(0, 1)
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
-- Tree stub (记录型): tree:add 记录 (field_name, value, range_len)
-- =========================================================================
-- 桩外契约违例(真实 Wireshark 会出错/读越界的调用): run_dissector 逐帧计入失败
local stub_violations = {}
-- 协议分组(tree:add(proto, range, label))记录:label + 覆盖字节数(R19 回退子树范围断言用)
local group_log = {}
local function make_tree(records, own)
    local t = {}
    setmetatable(t, {
        __index = function(_, k)
            -- add_le: 桩内取值本就按小端(le_uint),与 add 同处理
            if k == "add" or k == "add_le" then
                return function(_, a, b, c)
                    if type(a) == "table" and a.__proto then
                        if type(b) == "table" and b.__range then
                            group_log[#group_log + 1] = { label = tostring(c), len = b.__len }
                        end
                        return make_tree(records)   -- 分组: 返回子 tree (共享 records)
                    elseif type(a) == "table" and a.__fname then
                        local v = c
                        local rlen = nil
                        if type(b) == "table" and b.__range then
                            rlen = b.__len
                            -- 真实 wslua(4.4 wslua_tree.c): FT_BYTES 带显式值时
                            -- proto_tree_add_bytes(.., range.len, luaL_checkstring(值)),按 range
                            -- 长度从该串拷贝且不校验串长;值不是等长原始字节串 ⇒ 越界读堆内存,
                            -- 显示内容逐次运行不同。桩内直接判违例。
                            if c ~= nil and a.__ftype == "bytes"
                                and not (type(c) == "string" and #c == rlen) then
                                stub_violations[#stub_violations + 1] = string.format(
                                    "%s: bytes 字段显式值须为 %d 字节原始串, 实为 %s(%s)",
                                    a.__fname, rlen, type(c), tostring(c))
                            end
                            if v == nil then
                                if a.__ftype == "string" then
                                    v = b:bytes_str()   -- string 字段: 读 ASCII
                                else
                                    v = b:le_uint()
                                end
                            end
                        else
                            v = (v == nil) and b or v   -- add(field, value) 简化形式
                        end
                        -- 真实 Wireshark 行为: 对带掩码的整型字段始终应用掩码, 不论是否传递了值;
                        -- bool 字段传入的是 true/false, 不做位运算
                        if type(v) == "number" and a.__ftype ~= "string" and a.__mask then
                            v = band(v, a.__mask)
                            local mask = a.__mask
                            while mask > 0 and mask % 2 == 0 do
                                v = v / 2; mask = mask / 2
                            end
                        end
                        local rec = { name = a.__fname, value = v, rlen = rlen,
                            text = (a.__vals and a.__vals[v] ~= nil) and a.__vals[v] or nil }
                        records[#records + 1] = rec
                        -- 字段 add 返回值可能被 append_text:绑定到本条 record(与 Wireshark TreeItem 语义一致)
                        return make_tree(records, rec)
                    end
                    return make_tree(records)
                end
            elseif k == "add_expert_info" then
                return function(_, _, _, text)
                    records[#records + 1] = {name = "expert", value = text}
                end
            elseif k == "append_text" or k == "set_text" then
                -- 记录到最近一条 record, 供文案断言 (原先为 no-op)
                return function(_, text)
                    local last = own or records[#records]
                    if last and text ~= nil then
                        last.append = (last.append or "") .. tostring(text)
                    end
                end
            elseif k == "add_proto_expert_info" then
                return function() end
            elseif k == "set_hidden" then
                -- 隐藏字段(TreeItem:set_hidden):详情树不显示,仍可过滤;记录在本条 record 上
                return function(_, b)
                    if own then own.hidden = (b ~= false) end
                end
            end
        end,
    })
    return t
end

-- =========================================================================
-- ProtoField / Proto / Field stub (记录型)
-- =========================================================================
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

-- =========================================================================
-- 加载插件, 捕获 gw.dissector
-- =========================================================================
local function load_plugin(plugin_name)
    local dissector_fn = nil
    local G = {}
    for k, v in pairs(_G) do G[k] = v end
    G._G = G
    G.__protos = {}
    -- Wireshark 首选项桩:Pref.bool(label, default, descr) 返回默认值;gw.prefs.x 读回当前值
    G.Pref = { bool = function(_, default) return default end }
    G.Proto = function(name, desc)
        local p = { __proto = true, name = name, desc = desc, prefs = {} }
        G.__protos[name] = p
        return setmetatable(p, {
            __newindex = function(_, k, v)
                if k == "dissector" then dissector_fn = v end
                rawset(p, k, v)
            end,
        })
    end
    G.ProtoField = ProtoField
    G.Field = { new = function() return function() return G.test_encap or 45 end end }  -- 载波 (USER0)
    G.base = { DEC = 10, HEX = 16, OCT = 8, NONE = 0, ASCII = 1, RANGE = 2 }
    G.wtap = {}
    -- 万能 stub 兜底 (Dissector/DissectorTable/ENC_* 等)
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

    local chunk, err = loadfile(PLUGIN_DIR .. "/" .. (plugin_name or PLUGIN), "t", G)
    if not chunk then return nil, "loadfile: " .. tostring(err) end
    local ok, perr = pcall(chunk)
    if not ok then return nil, "加载报错: " .. tostring(perr) end
    if not dissector_fn then return nil, "未捕获 gw.dissector" end
    return function(tvb, pinfo, tree, encap)
        G.test_encap = encap or 45
        return dissector_fn(tvb, pinfo, tree)
    end, nil, G   -- 第三返回值:插件环境(R19 跨插件共享 _G 钩子用)
end

-- =========================================================================
-- SOF 帧构造: 给定 MMe body (不含 MMe 头 4B), 返回完整 MPDU bytes (1-based)
-- FC(16B) + PB头(1B) + MSDU头(16B) + MMe头(4B) + MMe body + MSDU CRC32(4B)
-- =========================================================================
-- 补零到 FC 16B + 声明 PB(520B):合成帧按完整物理块长度送入,
-- 避免被当作 PB 截断帧(截断会追加告警,干扰"无告警"类断言)
local function pad_to_pb(f)
    for i = #f + 1, 16 + 520 do f[i] = 0x00 end
    return f
end

local function build_sof(mmtype, mme_body)
    local msdu_len = 4 + #mme_body   -- MMe 头 4B + body (11bit 字段)
    local f = {}
    -- FC 16B
    f[1] = 0x01            -- byte0: dt=1 (SOF 数据帧)
    f[2] = 0x34; f[3] = 0x12  -- byte1-2: NID (LE)
    f[4] = 0x00            -- byte3: 保留
    f[5] = 0x01            -- byte4: 源 TEI 低8 (TEI=1 CCO)
    f[6] = 0x00            -- byte5: 源TEI高4(bit0-3)=0 | 目的TEI低4(bit4-7)=0
    f[7] = 0x01            -- byte6: 目的 TEI 高8
    f[8] = 0x00; f[9] = 0x00   -- byte7-8
    f[10] = 0x00           -- byte9
    f[11] = 0x00           -- byte10: mod_mode=0(bit1) mod_param=0(bit2-6→tmi=0→pbsz=520) pb_num=0(bit7)
    f[12] = 0x00           -- byte11: pb_num bit0 = 0 (1 块)
    f[13] = 0x00; f[14] = 0x00; f[15] = 0x00; f[16] = 0x00  -- byte12-15
    -- PB 头 1B (byte16)
    f[17] = 0x00
    -- MSDU 头 16B (byte17-32, mac_off=17)
    local m = 17            -- MSDU 头起始 offset (0-based)
    f[m+1] = 0x00           -- byte17: version=0 (bit0-3)
    f[m+2] = 0x00           -- byte18: OSTEI 低8
    f[m+3] = 0x00           -- byte19: ODTEI 低8
    f[m+4] = 0x00           -- byte20: send_type
    f[m+5] = 0x00           -- byte21: retry/aggregate/rsv0
    f[m+6] = 0x00           -- byte22: msdu_seq 低
    f[m+7] = 0x00           -- byte23: msdu_seq 高
    f[m+8] = 0x00           -- byte24: msdu_type = 0 (管理消息)
    f[m+9] = band(msdu_len, 0xFF)        -- byte25: msdu_len 低8
    f[m+10] = band(math.floor(msdu_len / 256), 0x07)  -- byte26: msdu_len 高3
    f[m+11] = 0x00          -- byte27: restart/proxy
    f[m+12] = 0x00          -- byte28: route_total/left
    f[m+13] = 0x00          -- byte29: bcast/path/addr_flag=0/send_seq高4
    f[m+14] = 0x00          -- byte30: send_seq 低8
    f[m+15] = 0x00          -- offset31: net_seq (byte14)
    f[m+16] = 0x00          -- offset32: link_id (byte15)
    -- MSDU 头 16B = offset 17-32
    -- MMe 头 4B (offset 33-36, msdu_off=33)
    local mm = 33           -- MMe 头起始 offset
    f[mm+1] = band(mmtype, 0xFF)         -- offset33: mmtype 低8
    f[mm+2] = band(math.floor(mmtype / 256), 0xFF)  -- offset34: mmtype 高8
    f[mm+3] = 0x00          -- offset35: 保留
    f[mm+4] = 0x00          -- offset36: 保留
    -- MMe body (byte37 起)
    for i = 1, #mme_body do
        f[mm+4+i] = mme_body[i]
    end
    -- MSDU CRC32 4B (body 之后, 不参与 body_tvb)
    local crc_off = mm + 4 + #mme_body
    f[crc_off+1] = 0x00; f[crc_off+2] = 0x00; f[crc_off+3] = 0x00; f[crc_off+4] = 0x00
    return pad_to_pb(f)
end

-- =========================================================================
-- 应用层 SOF 帧构造: 给定 16bit PacketID(含高 4bit 安全机制) + APP 体(不含
-- APP_BASE 4B), 返回完整 MPDU bytes (1-based)。msdu_type=48 (应用层)。
-- =========================================================================
local function build_app_sof(packet_id, app_body)
    local msdu_len = 4 + #app_body   -- APP_BASE 4B + body (11bit 字段)
    local f = {}
    -- FC 16B(同 build_sof; 每个字节显式赋值, 避免表内空洞使 #f 不可靠)
    f[1] = 0x01            -- byte0: dt=1 (SOF 数据帧)
    f[2] = 0x34; f[3] = 0x12  -- byte1-2: NID (LE)
    f[4] = 0x00            -- byte3: 保留
    f[5] = 0x01            -- byte4: 源 TEI 低8 (TEI=1 CCO)
    f[6] = 0x00            -- byte5: 源TEI高4 | 目的TEI低4
    f[7] = 0x01            -- byte6: 目的 TEI 高8
    f[8] = 0x00; f[9] = 0x00   -- byte7-8
    f[10] = 0x00           -- byte9 (tmi=0)
    f[11] = 0x00           -- byte10
    f[12] = 0x00           -- byte11
    f[13] = 0x00; f[14] = 0x00; f[15] = 0x00; f[16] = 0x00  -- byte12-15
    -- PB 头 1B (byte16)
    f[17] = 0x00
    -- MSDU 头 16B (byte17-32)
    local m = 17
    f[m+1] = 0x00          -- version=0
    f[m+2] = 0x00          -- OSTEI 低8
    f[m+3] = 0x00          -- ODTEI 低8
    f[m+4] = 0x00          -- send_type
    f[m+5] = 0x00          -- retry/aggregate
    f[m+6] = 0x00          -- msdu_seq 低
    f[m+7] = 0x00          -- msdu_seq 高
    f[m+8] = 48            -- msdu_type = 应用层
    f[m+9] = band(msdu_len, 0xFF)        -- msdu_len 低8
    f[m+10] = band(math.floor(msdu_len / 256), 0x07)  -- msdu_len 高3
    f[m+11] = 0x00         -- restart/proxy
    f[m+12] = 0x00         -- route_total/left
    f[m+13] = 0x00         -- bcast/path/addr_flag/send_seq高4
    f[m+14] = 0x00         -- send_seq 低8
    f[m+15] = 0x00         -- net_seq
    f[m+16] = 0x00         -- link_id
    -- APP_BASE 4B (offset 33-36): PortNum + PacketID 2B(低字节在前) + 控制字
    local a = 33
    f[a+1] = 0x11
    f[a+2] = band(packet_id, 0xFF)
    f[a+3] = band(math.floor(packet_id / 256), 0xFF)
    f[a+4] = 0x00
    for i = 1, #app_body do f[a+4+i] = app_body[i] end
    -- MSDU CRC32 4B (不参与断言)
    local crc_off = a + 4 + #app_body
    f[crc_off+1] = 0x00; f[crc_off+2] = 0x00; f[crc_off+3] = 0x00; f[crc_off+4] = 0x00
    return f
end

-- =========================================================================
-- 信标帧构造: 给定条目列表 {{etype=.., data={..}}, ...}, 返回完整 MPDU bytes
-- FC(16B, dt=0) + PB头(1B) + 固定头16B + 管理区(条目) + padding + CRC32(4B) + PBCRC24(3B)
-- tmi=0 → pbsize=520 (beacon_pb_size)
-- =========================================================================
local function build_beacon(entries)
    local pbsize = 520
    local total = 16 + pbsize
    local f = {}
    for i = 1, total do f[i] = 0x00 end
    -- FC 16B
    f[1] = 0x00            -- byte0: dt=0 (信标)
    f[2] = 0x34; f[3] = 0x12  -- byte1-2: NID
    f[5] = 0x01            -- byte4: 源 TEI 低8 (TEI=1)
    -- byte9 bit4-7 = tmi = 0 (已是 0) → pbsize=520
    -- PB 头 byte16 (f[17]) = 0
    -- 固定头 16B (byte16-31, off=16): 全 0
    -- 管理区 byte32 起
    local mgmt_off = 32    -- FC16 + 表21固定头16
    f[mgmt_off + 1] = #entries -- beacon_entry_cnt
    local e_off = mgmt_off + 1 -- byte33: 首条目类型(管理区 byte32 为条目数)
    for n, ent in ipairs(entries) do
        local etype = ent.etype
        local data = ent.data
        local len_bytes = (etype >= 0xC0) and 2 or 1
        f[e_off + 1] = etype
        local len_raw = 1 + len_bytes + #data  -- 头 + len + data
        if len_bytes == 2 then
            f[e_off + 2] = band(len_raw, 0xFF)
            f[e_off + 3] = band(math.floor(len_raw / 256), 0xFF)
        else
            f[e_off + 2] = band(len_raw, 0xFF)
        end
        for i = 1, #data do
            f[e_off + 1 + len_bytes + i] = data[i]
        end
        e_off = e_off + 1 + len_bytes + #data
    end
    -- 其余字节为 padding/CRC32/PBCRC24 (全 0, 不影响断言)
    return f
end

-- =========================================================================
-- 断言框架
-- =========================================================================
local fails, total = 0, 0
local function check(name, got, expect)
    total = total + 1
    local ok = (got == expect)
    if not ok then fails = fails + 1 end
    print(string.format("  %s %-55s got=%s expect=%s", ok and "PASS" or "FAIL",
        name, tostring(got), tostring(expect)))
end

-- 文案断言 (显示实际文案, 便于对照; expect 可为 table → 集合成员匹配, 兼容 zh/en locale)
local function check_txt(name, got, expect)
    total = total + 1
    local ok
    if type(expect) == "table" then
        ok = false
        for _, e in ipairs(expect) do if got == e then ok = true break end end
    else
        ok = (got == expect)
    end
    if not ok then fails = fails + 1 end
    local exp_str = type(expect) == "table" and ("[" .. table.concat(expect, "|") .. "]") or expect
    print(string.format("  %s %-55s got='%s' expect='%s'", ok and "PASS" or "FAIL",
        name, tostring(got), exp_str))
end

-- 子串断言 (文案为 append_text 拼接串时用; expect 为 zh/en 子串表, 任一命中即通过,
-- 与 check_txt 同口径兼容中英双语言环境, 不得只写中文子串)
local function check_substr(name, got, expect)
    total = total + 1
    local ok = false
    for _, e in ipairs(expect) do
        if tostring(got):find(e, 1, true) ~= nil then ok = true break end
    end
    if not ok then fails = fails + 1 end
    print(string.format("  %s %-55s got='%s' expect~'%s'", ok and "PASS" or "FAIL",
        name, tostring(got), table.concat(expect, "|")))
end

-- 从 records 提取某字段的 value 序列 (按出现顺序)
-- field_vals / field_rlen / field_texts / field_append 只看详情树可见项(隐藏字段见 hid_* )
local function field_vals(records, name)
    local out = {}
    for _, r in ipairs(records) do
        if r.name == name and not r.hidden then out[#out + 1] = r.value end
    end
    return out
end

-- 隐藏字段(set_hidden)记录:按出现顺序
local function hid_recs(records, name)
    local out = {}
    for _, r in ipairs(records) do
        if r.name == name and r.hidden then out[#out + 1] = r end
    end
    return out
end
local function hid_val(records, name, idx)
    local r = hid_recs(records, name)[idx or 1]
    return r and r.value
end
local function hid_n(records, name) return #hid_recs(records, name) end

local function field_rlen(records, name, idx)
    local n = 0
    for _, r in ipairs(records) do
        if r.name == name and not r.hidden then
            n = n + 1
            if n == idx then return r.rlen end
        end
    end
    return nil
end

-- 字段值 → 字典文案 (field_vals 同序, 取第 idx 条的 values[value])
local function field_texts(records, name, idx)
    local n = 0
    for _, r in ipairs(records) do
        if r.name == name and not r.hidden then
            n = n + 1
            if n == (idx or 1) then return r.text end
        end
    end
    return nil
end

-- 字段 append_text 文案 (check_txt 同类断言用)
local function field_append(records, name, idx)
    local n = 0
    for _, r in ipairs(records) do
        if r.name == name and not r.hidden then
            n = n + 1
            if n == (idx or 1) then return r.append end
        end
    end
    return nil
end

-- app_spec 渲染的节点(spec_item 带范围 / spec_group 无范围)按序列出: { text = set_text 文案, err = 是否紧跟 expert }
local function spec_nodes(records)
    local out = {}
    for _, r in ipairs(records) do
        if r.name == "gw_2026.app.spec_item" or r.name == "gw_2026.app.spec_group" then
            out[#out + 1] = { text = r.append, err = false }
        elseif r.name == "expert" and #out > 0 and not out[#out].err then
            out[#out].err = true
        end
    end
    return out
end
local function spec_errs(records)
    local n = 0
    for _, nd in ipairs(spec_nodes(records)) do if nd.err then n = n + 1 end end
    return n
end

-- 0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8:与 C++ 对应分支逐节点同口径,渲染为 app_spec_item / app_spec_group
-- (set_text「名: 值」,值为空时只有名)。names 为 zh/en 字段名表,任一命中即可。
local IA_HLEN = {"报文头长度 [6b]", "Header Length [6b]"}
local IA_TRUNC = {"(消息截断)", "(Message truncated)"}
local IA_RSV4 = {"RSV0 [4b]"}   -- byte1 bit4-7 保留:RSV+序号(本报文首个保留字段,用户 2026-12-14)
local IA_RSV3 = {"RSV0 [3b]"}   -- byte1 bit5-7 保留:RSV+序号(本报文首个保留字段,用户 2026-12-14)
local IA_RSV2 = {"RSV0 [2b]"}   -- byte1 bit6-7 保留:RSV+序号(本报文首个保留字段,用户 2026-12-14)
local IA_DIR = {"方向位 [1b]", "Direction Bit [1b]"}
local IA_ACK = {"确认位 [1b]", "Confirm Bit [1b]"}
local IA_COMP = {"数据压缩标志 [3b]", "Data Compression Flag [3b]"}
local IA_UPFMT = {"上行报文格式", "Uplink Format"}
local IA_CRC = {"CRC16校验 [16b] [MODBUS]", "CRC16 Check [16b] [MODBUS]"}
local IA_VER = {"协议版本号 [6b]", "Protocol Version [6b]"}
local function ia_match(text, names)
    for _, nm in ipairs(names) do
        if text == nm then return "" end
        if text:sub(1, #nm + 2) == nm .. ": " then return text:sub(#nm + 3) end
    end
    return nil
end
-- 第一个同名节点的值(无则 nil)
local function ia_val(records, names)
    for _, r in ipairs(records) do
        if (r.name == "gw_2026.app.spec_item" or r.name == "gw_2026.app.spec_group") and r.append then
            local v = ia_match(r.append, names)
            if v ~= nil then return v end
        end
    end
    return nil
end
local function ia_count(records, names)
    local n = 0
    for _, r in ipairs(records) do
        if (r.name == "gw_2026.app.spec_item" or r.name == "gw_2026.app.spec_group") and r.append
            and ia_match(r.append, names) ~= nil then n = n + 1 end
    end
    return n
end
-- 值开头的整数(「1 - 上行」→ 1;「6 (异常,…)」→ 6)
local function ia_num(v) return v and tonumber(v:match("^(%d+)")) or nil end

-- 跑一次 dissector, 返回 records
local capture_frames = {}
local function run_dissector(dissector_fn, frame_bytes, encap)
    if os.getenv("GW2026_PCAP_OUT") then
        local raw = {0, 0, 0, encap == 46 and 1 or 0}
        for _, b in ipairs(frame_bytes) do raw[#raw + 1] = b end
        capture_frames[#capture_frames + 1] = raw
    end
    local records = {}
    local tvb = make_tvb(frame_bytes)
    local pinfo = { cols = { info = "" } }
    local tree = make_tree(records)
    for i = #stub_violations, 1, -1 do stub_violations[i] = nil end
    local ok, perr = pcall(dissector_fn, tvb, pinfo, tree, encap)
    if #stub_violations > 0 then
        total = total + 1
        fails = fails + 1
        for _, msg in ipairs(stub_violations) do print("  FAIL stub contract: " .. msg) end
    end
    if not ok then
        fails = fails + 1
        print("  FAIL dissector exception: " .. tostring(perr))
        return records
    end
    for _, record in ipairs(records) do
        if record.name == "expert" and (tostring(record.value):find("parse failed", 1, true)
            or tostring(record.value):find("解析失败", 1, true)) then
            fails = fails + 1
            print("  FAIL managed dissector exception: " .. tostring(record.value))
        end
    end
    return records
end

-- =========================================================================
-- 主流程
-- =========================================================================
local dissector_fn, err = load_plugin()
if not dissector_fn then
    print("FATAL: " .. tostring(err))
    os.exit(1)
end
print("插件加载成功, gw.dissector 已捕获")

-- ---- A1: 时隙分配 (表27/28/29/30, 信标条目 0xC0) ----
print("\n== A1 表27 时隙分配: 17B 头 + CSMA/绑定CSMA 3B 条目 ==")
do
    -- 17B 头: nc=2, byte1=0x61(中央信标1+CSMA相线2+绑定CSMA相线1), NTB=0x12345678,
    -- 周期=0x0000C350, RF信标时隙长度 10bit=682(0x2AA)
    -- 非中央信标 2条(2B/条) + CSMA 2条(3B/条) + 绑定CSMA 1条(3B)
    local slot = hex("02 61 00 00 50 30 07  78 56 34 12  50 C3 00 00  AA 02"
        .. "  23 01 56 14  64 00 01 C8 00 02  2C 01 03")
    local rec = run_dissector(dissector_fn, build_beacon({{etype = 0xC0, data = slot}}))
    local ntb = field_vals(rec, "gw_2026.beacon.slot.bp_start_ntb")
    local bplen = field_vals(rec, "gw_2026.beacon.slot.bp_len")
    local rflen = field_vals(rec, "gw_2026.beacon.slot.rf_beacon_len")
    local csma_len = field_vals(rec, "gw_2026.beacon.csma.len")
    local csma_phase = field_vals(rec, "gw_2026.beacon.csma.phase")
    local bcsma_len = field_vals(rec, "gw_2026.beacon.bcsma.len")
    local bcsma_phase = field_vals(rec, "gw_2026.beacon.bcsma.phase")
    check("A1 NTB=0x12345678 (off+7)", ntb[1], 0x12345678)
    check("A1 周期=0x0000C350 (off+11)", bplen[1], 0x0000C350)
    check("A1 RF信标时隙长度=682 (10bit@off+15)", rflen[1], 682)
    check("A1 CSMA 2 条", #csma_len, 2)
    check("A1 CSMA[0] 长度=100", csma_len[1], 100)
    check("A1 CSMA[1] 长度=200", csma_len[2], 200)
    check("A1 CSMA[0] 相线=1", csma_phase[1], 1)
    check("A1 CSMA[1] 相线=2", csma_phase[2], 2)
    check("A1 绑定CSMA 1 条", #bcsma_len, 1)
    check("A1 绑定CSMA 长度=300", bcsma_len[1], 300)
    check("A1 绑定CSMA 相线=3", bcsma_phase[1], 3)
    -- B-0: 位域字段显示值 == 右移后的位域值(非 band(byte,mask) 未右移的整字节)
    local csma_pc = field_vals(rec, "gw_2026.beacon.slot.csma_phase_cnt")
    local bcsma_pc = field_vals(rec, "gw_2026.beacon.slot.bcsma_phase_cnt")
    local ncb_type = field_vals(rec, "gw_2026.beacon.ncb.type")
    local ncb_rf_flag = field_vals(rec, "gw_2026.beacon.ncb.rf_flag")
    check("B-0 CSMA相线数 显示值=2 (右移后, 非 0x20)", csma_pc[1], 2)
    check("B-0 绑定CSMA相线数 显示值=1 (右移后, 非 0x40)", bcsma_pc[1], 1)
    check("B-0 非中央信标[0] type=0 (右移后)", ncb_type[1], 0)
    check("B-0 非中央信标[1] type=1 (右移后, 非 0x10)", ncb_type[2], 1)
    check("B-0 非中央信标[0] rf_flag=0 (右移后)", ncb_rf_flag[1], 0)
end

-- ---- A2: 表83 邻居 Option (mmtype 0x0080) ----
print("\n== A2 表83 无线信道冲突上报: 每邻居 2B (ch + Option) ==")
do
    -- MMe body: CCO MAC(6) + 邻居数(1)=2 + 邻居0(ch=5,opt=1) + 邻居1(ch=9,opt=2)
    local body = hex("00 11 22 33 44 55  02  05 01  09 02")
    local rec = run_dissector(dissector_fn, build_sof(0x0080, body))
    local ch = field_vals(rec, "gw_2026.rfccr.nbr_ch")
    local opt = field_vals(rec, "gw_2026.rfccr.nbr_opt")
    check("A2 邻居数==2", #ch, 2)
    check("A2 邻居0 ch=5", ch[1], 5)
    check("A2 邻居1 ch=9 (非 Option 顶替)", ch[2], 9)
    check("A2 邻居0 opt=1", opt[1], 1)
    check("A2 邻居1 opt=2", opt[2], 2)
end

-- ---- A3: 表74/75 网络号宽度可变 (mmtype 0x000A) ----
print("\n== A3 表74/75 网络冲突上报: NID 宽度按 byte7 ==")
do
    -- CCO MAC(6) + 邻居数(1)=2 + 宽度(1)=2 + NID0(2B LE) + NID1(2B LE)
    local body = hex("AA BB CC DD EE FF  02  02  78 56  21 43")
    local rec = run_dissector(dissector_fn, build_sof(0x000A, body))
    local nid = field_vals(rec, "gw_2026.ncr.nbr_nid")
    check("A3 邻居数==2", #nid, 2)
    check("A3 NID0=0x5678", nid[1], 0x5678)
    check("A3 NID1=0x4321", nid[2], 0x4321)
end
-- 宽度=3 的边界
do
    local body = hex("AA BB CC DD EE FF  01  03  78 56 34")
    local rec = run_dissector(dissector_fn, build_sof(0x000A, body))
    local nid = field_vals(rec, "gw_2026.ncr.nbr_nid")
    check("A3 宽度=3 NID0=0x345678", nid[1], 0x345678)
end
-- 宽度=1 的边界
do
    local body = hex("AA BB CC DD EE FF  01  01  7F")
    local rec = run_dissector(dissector_fn, build_sof(0x000A, body))
    local nid = field_vals(rec, "gw_2026.ncr.nbr_nid")
    check("A3 宽度=1 NID0=0x7F", nid[1], 0x7F)
end

-- ---- A4: 表80 奇序号取位 (mmtype 0x000C) ----
print("\n== A4 表80 过零NTB差分: 奇序号取高位 ==")
do
    -- MMe body: TEI(2) + total(1)=2 + ph1(1)=2 + ph2(1)=0 + ph3(1)=0 + base_ntb(4) + 差分(3)=23 61 45
    -- 口径(用户 2026-12-05 00:15 裁定):总数量为三相数量和,与基准无关,即 la+lb+lc = total → total=2 与 ph1=2 一致
    local body = hex("01 00  02  02 00 00  00 00 00 00  23 61 45")
    local rec = run_dissector(dissector_fn, build_sof(0x000C, body))
    local d = field_vals(rec, "gw_2026.zr.ph1_diff")
    check("A4 ph1 有 2 条差分", #d, 2)
    check("A4 diff[0]=0x123", d[1], 0x123)
    check("A4 diff[1]=0x456 (奇序号取高位)", d[2], 0x456)
end

-- ---- A5: 表80 相位游标隔离 (mmtype 0x000C) ----
print("\n== A5 表80 相位游标隔离: 奇数条不跨相重叠 ==")
do
    -- ph1=1(奇) + ph2=1 → ph2 首条应从 byte1 高4 起(不共用 byte0)
    -- 差分 3B: 11 22 33 → ph1 diff=0x211, ph2 diff=0x332
    local body = hex("01 00  02  01 01 00  00 00 00 00  11 22 33")
    local rec = run_dissector(dissector_fn, build_sof(0x000C, body))
    local d1 = field_vals(rec, "gw_2026.zr.ph1_diff")
    local d2 = field_vals(rec, "gw_2026.zr.ph2_diff")
    check("A5 ph1 diff=0x211", d1[1], 0x211)
    check("A5 ph2 diff=0x332 (不跨相重叠)", d2[1], 0x332)
end

-- ---- A6: body 按 body_len 截断 (mmtype 0x004F 诊断) ----
print("\n== A6 管理消息体按 body_len 截断 (表81 诊断) ==")
do
    -- MMe body: vendor_id(2B LE)=0x1234 + custom(3B)=AA BB CC
    local body = hex("34 12  AA BB CC")
    local rec = run_dissector(dissector_fn, build_sof(0x004F, body))
    local vid = field_vals(rec, "gw_2026.diag.vendor_id")
    check("A6 vendor_id=0x1234", vid[1], 0x1234)
    -- custom 区长度 = body_len - 2 = 3 (不含 MSDU 尾 CRC32 4B)
    check("A6 custom 区长度=3 (截断, 不含 CRC32)", field_rlen(rec, "gw_2026.diag.custom", 1), 3)
end

-- ---- L-2: 表41 关联请求 byte16 备选相位 (mmtype 0x0000) ----
print("\n== L-2 表41 关联请求 byte16: 主相线 + 两个备选相位 ==")
do
    local body = {}
    for i = 1, 88 do body[i] = 0x00 end
    body[17] = 0x39  -- byte16: bit0-1 主=1(A) bit2-3 备选1=2(B) bit4-5 备选2=3(C)
    local rec = run_dissector(dissector_fn, build_sof(0x0000, body))
    local ph = field_vals(rec, "gw_2026.assoc_req.phase")
    local alt1 = field_vals(rec, "gw_2026.assoc_req.phase_alt1")
    local alt2 = field_vals(rec, "gw_2026.assoc_req.phase_alt2")
    check("L-2 主相线=1 (bit0-1)", ph[1], 1)
    check("L-2 备选相位1=2 (bit2-3)", alt1[1], 2)
    check("L-2 备选相位2=3 (bit4-5)", alt2[1], 3)
end

-- ---- L-3: 表50 代理变更请求 byte20 备选相位 (mmtype 0x0003) ----
print("\n== L-3 表50 代理变更请求 byte20: 主相线 + 两个备选相位 ==")
do
    local body = {}
    for i = 1, 24 do body[i] = 0x00 end
    body[21] = 0x39  -- byte20: bit0-1 主=1 bit2-3 备选1=2 bit4-5 备选2=3
    local rec = run_dissector(dissector_fn, build_sof(0x0003, body))
    local ph = field_vals(rec, "gw_2026.cproxy_req.phase")
    local alt1 = field_vals(rec, "gw_2026.cproxy_req.phase_alt1")
    local alt2 = field_vals(rec, "gw_2026.cproxy_req.phase_alt2")
    check("L-3 主相线=1 (bit0-1)", ph[1], 1)
    check("L-3 备选相位1=2 (bit2-3)", alt1[1], 2)
    check("L-3 备选相位2=3 (bit4-5)", alt2[1], 3)
end

-- ---- L-4: 表43 版本时间拆 年7/月4/日5 (mmtype 0x0000) ----
print("\n== L-4 表43 版本时间: 拆 年7+月4+日5 ==")
do
    local body = {}
    for i = 1, 88 do body[i] = 0x00 end
    body[47] = 0x9A  -- byte46: 年26(bit0-6) + 月 bit0(bit7)=1
    body[48] = 0xDD  -- byte47: 月 bit1-3=101 + 日27(bit3-7)
    local rec = run_dissector(dissector_fn, build_sof(0x0000, body))
    local yr = field_vals(rec, "gw_2026.assoc_req.ver_year")
    local mo = field_vals(rec, "gw_2026.assoc_req.ver_month")
    local dy = field_vals(rec, "gw_2026.assoc_req.ver_day")
    check("L-4 年=26 (7bit)", yr[1], 26)
    check("L-4 月=11 (4bit)", mo[1], 11)
    check("L-4 日=27 (5bit)", dy[1], 27)
end

-- ---- L-5: 表47 路由子站点表 (mmtype 0x0001 关联确认) ----
print("\n== L-5 表46/47 关联确认路由表: 直连站点 + 代理 + 子站点 ==")
do
    -- 固定头 40B(全0) + 表46 头 8B + 表47: 2 直连(2B/条) + 1 代理(4B+2 子站点)
    local body = {}
    for i = 1, 60 do body[i] = 0x00 end
    body[41] = 0x02; body[42] = 0x00  -- byte40-41: N=2 直连发现站点数
    body[43] = 0x01; body[44] = 0x00  -- byte42-43: M=1 直连代理数
    body[45] = 0x10; body[46] = 0x00  -- byte44-45: 路由表大小
    -- 表47 (byte48 起)
    body[49] = 0x01; body[50] = 0x01  -- 直连[0]: TEI=0x101, link=0
    body[51] = 0x02; body[52] = 0x11  -- 直连[1]: TEI=0x102, link=1(bit4)
    body[53] = 0x01; body[54] = 0x02  -- 代理[0]: TEI=0x201, link=0
    body[55] = 0x02; body[56] = 0x00  -- 代理[0] 子站点数=2
    body[57] = 0x01; body[58] = 0x03  -- 子[0]: TEI=0x301
    body[59] = 0x02; body[60] = 0x03  -- 子[1]: TEI=0x302
    local rec = run_dissector(dissector_fn, build_sof(0x0001, body))
    local sta = field_vals(rec, "gw_2026.assoc_cnf.route.sta_tei")
    local sta_link = field_vals(rec, "gw_2026.assoc_cnf.route.sta_link")
    local pco = field_vals(rec, "gw_2026.assoc_cnf.route.pco_tei")
    local pco_link = field_vals(rec, "gw_2026.assoc_cnf.route.pco_link")
    local ccnt = field_vals(rec, "gw_2026.assoc_cnf.route.pco_child_cnt")
    local child = field_vals(rec, "gw_2026.assoc_cnf.route.pco_child_tei")
    check("L-5 直连站点 2 条", #sta, 2)
    check("L-5 直连[0] TEI=0x101", sta[1], 0x101)
    check("L-5 直连[1] TEI=0x102", sta[2], 0x102)
    check("L-5 直连[0] link=0", sta_link[1], 0)
    check("L-5 直连[1] link=1", sta_link[2], 1)
    check("L-5 代理[0] TEI=0x201", pco[1], 0x201)
    check("L-5 代理[0] link=0", pco_link[1], 0)
    check("L-5 代理[0] 子站点数=2", ccnt[1], 2)
    check("L-5 子[0] TEI=0x301", child[1], 0x301)
    check("L-5 子[1] TEI=0x302", child[2], 0x302)
end

-- ---- L-5b: 表47 路由子表保留位 + 计数越界截断 ----
print("\n== L-5b 表47 路由子表: 保留位与截断标注 ==")
do
    -- 直连[0] byte1 = link(bit4)=1 | 保留(bit5-7)=3 -> 0x70; 子站点 byte1 保留(bit4-7)=5 -> 0x50
    local body = {}
    for i = 1, 60 do body[i] = 0x00 end
    body[41] = 0x01; body[42] = 0x00  -- 直连数=1
    body[43] = 0x01; body[44] = 0x00  -- 代理数=1
    body[49] = 0x01; body[50] = 0x70  -- 直连[0]: TEI=0x101, link=1, 保留=3
    body[51] = 0x01; body[52] = 0x00  -- 代理[0]: TEI=0x201, link=0
    body[53] = 0x01; body[54] = 0x00  -- 代理[0] 子站点数=1
    body[55] = 0x01; body[56] = 0x50  -- 子[0]: TEI=0x301, 保留=5
    local rec = run_dissector(dissector_fn, build_sof(0x0001, body))
    check("L-5b 直连保留(bit5-7)=3", field_vals(rec, "gw_2026.assoc_cnf.route.rsv")[1], 3)
    check("L-5b 子站点保留(bit4-7)=5", field_vals(rec, "gw_2026.assoc_cnf.route.pco_child_rsv")[1], 5)
    check("L-5b 无截断标注", #field_vals(rec, "gw_2026.assoc_cnf.route.truncated"), 0)
end
do
    -- 直连数声明 2, 实际只给 1 条(总长 50B) -> 直连表截断
    local body = {}
    for i = 1, 50 do body[i] = 0x00 end
    body[41] = 0x02; body[42] = 0x00
    body[49] = 0x01; body[50] = 0x01
    local rec = run_dissector(dissector_fn, build_sof(0x0001, body))
    local tr = field_vals(rec, "gw_2026.assoc_cnf.route.truncated")
    check("L-5b 直连表越界有截断标注", #tr, 1)
    check_substr("L-5b 截断文案", tostring(tr[1] or ""), {"截断", "truncated"})
end

-- ---- P3: 表25 路由参数条目 6 字段 (信标条目 0x01) ----
print("\n== P3 表25 路由参数条目: 6 字段 16+16+8+8+8+8 ==")
do
    -- 路由周期=80(2B) + 剩余=60(2B) + 发现列表周期=30(1B) + 老化个数=5(1B) + 无线周期=20(1B) + 无线老化=3(1B)
    local data = hex("50 00 3C 00 1E 05 14 03")
    local rec = run_dissector(dissector_fn, build_beacon({{etype = 0x01, data = data}}))
    local rp = field_vals(rec, "gw_2026.beacon.rp.route_period")
    local rr = field_vals(rec, "gw_2026.beacon.rp.route_remain")
    local dp = field_vals(rec, "gw_2026.beacon.rp.disc_list_period")
    local ac = field_vals(rec, "gw_2026.beacon.rp.rate_age_cnt")
    local rdp = field_vals(rec, "gw_2026.beacon.rfp.dl_period")
    local rac = field_vals(rec, "gw_2026.beacon.rfp.age_cnt")
    check("P3 路由周期=80 (16bit)", rp[1], 80)
    check("P3 路由评估剩余=60 (16bit)", rr[1], 60)
    check("P3 发现列表周期=30 (8bit)", dp[1], 30)
    check("P3 接收率老化周期个数=5 (8bit)", ac[1], 5)
    check("P3 无线发现列表周期=20 (8bit)", rdp[1], 20)
    check("P3 无线接收率老化周期个数=3 (8bit)", rac[1], 3)
end

-- ---- P2: 表23 条目类型: 0x07 信标机制切换, 0x03 保留、0x08 多网络参数 ----
print("\n== P2 表23 条目类型: 0x07 信标机制切换 / 0x03 保留、0x08 多网络参数 ==")
do
    -- 0x07 信标机制切换(表33): 目标机制 ID=2 + 切换 NTB=0x12345678
    local data = hex("02 78 56 34 12")
    local rec = run_dissector(dissector_fn, build_beacon({{etype = 0x07, data = data}}))
    local tgt = field_vals(rec, "gw_2026.beacon.sw_target")
    local ntb = field_vals(rec, "gw_2026.beacon.sw_ntb")
    check("P2 0x07 切换目标机制ID=2", tgt[1], 2)
    check("P2 0x07 切换NTB=0x12345678", ntb[1], 0x12345678)
    local ca = field_vals(rec, "gw_2026.beacon.ca_period")
    check("P2 0x07 不再按信道评估参数解析", #ca, 0)
end
do
    -- 0x03 保留: 不深解析(无路由参数字段产出)
    local rec = run_dissector(dissector_fn, build_beacon({{etype = 0x03, data = hex("11 22")}}))
    local rp = field_vals(rec, "gw_2026.beacon.rp.route_period")
    check("P2 0x03 保留不深解析", #rp, 0)
end
do
    -- 表36:2个网络,不同ID/MAC/频段,验证重复条目步长10B。
    local data = hex("21 34 12 01 02 03 04 05 06 04 05 78 56 11 12 13 14 15 16 06 01")
    local frame = build_beacon({{etype = 0x08, data = data}})
    frame[30] = 0x10 -- payload byte13 bit4:发现列表TF使能
    local rec = run_dissector(dissector_fn, frame)
    check("P2 0x08 network count", field_vals(rec, "gw_2026.beacon.net_count")[1], 2)
    local ids = field_vals(rec, "gw_2026.beacon.net_id")
    check("P2 network0 ID", ids[1], 0x1234)
    check("P2 network1 ID", ids[2], 0x5678)
    check("P2 network1 band", field_vals(rec, "gw_2026.beacon.net_band")[2], 6)
    check("P2 discovery TF enable", field_vals(rec, "gw_2026.beacon.disc_tf_en")[1], 1)
    local short = run_dissector(dissector_fn, build_beacon({{etype = 0x08, data = hex("21 34 12")}}))
    check("P2 truncated network not fabricated", #field_vals(short, "gw_2026.beacon.net_id"), 0)
    check("P2 truncated network warning", #field_vals(short, "expert") > 0, true)
end

-- ---- L-9/L-10: 设备类型枚举 + 厂商代码 ASCII (mmtype 0x0000 关联请求) ----
print("\n== L-9/L-10 表41/42: 设备类型 + 厂商代码 ASCII ==")
do
    local body = {}
    for i = 1, 88 do body[i] = 0x00 end
    body[18] = 0x02   -- byte17: 设备类型=2 (融合终端本地通信单元)
    body[49] = 0x41   -- byte48: 厂商代码 ASCII 'A'
    body[50] = 0x42   -- byte49: 厂商代码 ASCII 'B'
    local rec = run_dissector(dissector_fn, build_sof(0x0000, body))
    local dt = field_vals(rec, "gw_2026.assoc_req.dev_type")
    local vc = field_vals(rec, "gw_2026.assoc_req.vendor_code")
    check("L-9 设备类型=2 (枚举=融合终端本地通信单元)", dt[1], 2)
    check("L-10 厂商代码 ASCII 显示 = AB", vc[1], "AB")
end

-- ---- L-6: 表50/表41 代理变更原因枚举 (mmtype 0x0003) ----
print("\n== L-6 表50/表41 代理变更原因/代理类型枚举 ==")
do
    local body = {}
    for i = 1, 24 do body[i] = 0x00 end
    body[15] = 0x00  -- byte14: 代理类型=0 (站点动态选择的代理)
    body[16] = 0x01  -- byte15: 原因=1 (周期代理变更)
    local rec = run_dissector(dissector_fn, build_sof(0x0003, body))
    local pt = field_vals(rec, "gw_2026.cproxy_req.proxy_type")
    local rs = field_vals(rec, "gw_2026.cproxy_req.reason")
    check("L-6 代理类型=0 (站点动态选择的代理)", pt[1], 0)
    check("L-6 原因=1 (周期代理变更)", rs[1], 1)
end

-- ---- L-8: 表48/51 结果枚举 ----
print("\n== L-8 表48/51 结果枚举 ==")
do
    -- 表51 代理变更确认: byte0 结果=0 (变更成功)
    local body = {}
    for i = 1, 20 do body[i] = 0x00 end
    local rec = run_dissector(dissector_fn, build_sof(0x0004, body))
    local r1 = field_vals(rec, "gw_2026.cproxy_cnf.result")
    check("L-8 表51 代理变更结果=0 (变更成功)", r1[1], 0)
    -- 表48 关联汇总指示: byte0 结果=0 (允许入网)
    local gather = {}
    for i = 1, 16 do gather[i] = 0 end -- 完整固定头,站点数0
    local rec2 = run_dissector(dissector_fn, build_sof(0x0002, gather))
    check("L-8 完整汇总头无解析告警", #field_vals(rec2, "expert"), 0)
    local r2 = field_vals(rec2, "gw_2026.assoc_gather.result")
    check("L-8 表48 汇总结果=0 (允许入网)", r2[1], 0)
end

-- ---- P8: 表28 无线信标标志 0-6 释义 (信标时隙分配条目) ----
-- ---- P2b: 表26 频段通知条目 (0x02) ----
print("\n== P2b 表26 频段通知条目 0x02 ==")
do
    local rec = run_dissector(dissector_fn, build_beacon({{etype = 0x02, data = hex("03 78 56 34 12")}}))
    check("P2b target band", field_vals(rec, "gw_2026.beacon.bc.target_band")[1], 3)
    check("P2b switch remain", field_vals(rec, "gw_2026.beacon.bc.band_remain")[1], 0x12345678)
end

print("\n== P8 表28 无线信标标志 bit5-7 ==")
do
    -- 非中央信标 byte1 = TEI高4(bit0-3) + type(bit4) + rf_flag(bit5-7)=5
    local slot = hex("01 60 00 00 00 00 00  00 00 00 00  00 00 00 00  00 00"
        .. "  00 A1")  -- 非中央信标[0]: TEI=0x100, type=0, rf_flag=5(bit5-7)
    local rec = run_dissector(dissector_fn, build_beacon({{etype = 0xC0, data = slot}}))
    local rf = field_vals(rec, "gw_2026.beacon.ncb.rf_flag")
    check("P8 无线信标标志=5 (同隙载波+无线标准)", rf[1], 5)
end

print("\n== P8b 发现信标省略非中央信标信息(条目长恰为省略形态) ==")
do
    -- 发现信标(固定头全 0 → 信标类型 0):非中央总数 3,CSMA 1 相;条目 = 17B 头 + 1×3B CSMA
    local slot = hex("03 10 00 00 00 00 00  00 00 00 00  00 00 00 00  00 00"
        .. "  C8 00 02")  -- CSMA[0]: 200 ms, 相线 B
    local rec = run_dissector(dissector_fn, build_beacon({{etype = 0xC0, data = slot}}))
    check("P8b 省略形态:CSMA 时隙长度=200", field_vals(rec, "gw_2026.beacon.csma.len")[1], 200)
    check("P8b 省略形态:不展开非中央 TEI", #field_vals(rec, "gw_2026.beacon.ncb.tei"), 0)
end

print("\n== P8c 时隙分配条目截短:各循环按条目边界停读 ==")
do
    -- 非中央总数 3、CSMA 1 相,条目只有 17B 头 + 2B(装下 1 条非中央):既非省略形态也装不下完整形态
    local slot = hex("03 10 00 00 00 00 00  00 00 00 00  00 00 00 00  00 00  00 21")
    local rec = run_dissector(dissector_fn, build_beacon({{etype = 0xC0, data = slot}}))
    check("P8c 只展开条目内 1 条非中央 TEI", #field_vals(rec, "gw_2026.beacon.ncb.tei"), 1)
    check("P8c 不读出条目外的 CSMA", #field_vals(rec, "gw_2026.beacon.csma.len"), 0)
    check("P8c 截短挂 expert", #field_vals(rec, "expert") > 0, true)
end

-- ---- L-7: 保留位渲染 (表41 关联请求, 保留位非零验证) ----
print("\n== L-7 保留位渲染: 表41 相线/模块类型/byte57-59 ==")
do
    local body = {}
    for i = 1, 88 do body[i] = 0x00 end
    body[17] = 0xF9   -- byte16: 相线0x39(bit0-5) + 保留 bit6-7=3
    body[20] = 0xFF   -- byte19: 模块类型=3(bit0-1) + 保留 bit2-7=63
    body[58] = 0xAA; body[59] = 0xBB; body[60] = 0xCC  -- byte57-59 保留
    local rec = run_dissector(dissector_fn, build_sof(0x0000, body))
    local pr = field_vals(rec, "gw_2026.assoc_req.phase_rsv")
    local mr = field_vals(rec, "gw_2026.assoc_req.module_rsv")
    local rv = field_vals(rec, "gw_2026.assoc_req.rsv")
    check("L-7 相线保留位=3 (bit6-7)", pr[1], 3)
    check("L-7 模块类型保留位=63 (bit2-7)", mr[1], 63)
    check("L-7 byte57-59 保留区渲染 (len=3)", field_rlen(rec, "gw_2026.assoc_req.rsv", 1), 3)
end
do
    -- 表29/30 CSMA 时隙相线保留 bit2-7: 17B 头(CSMA相线数=2) + 2 条 CSMA(3B/条)
    -- CSMA[0]: 长度=64(40 00) + 相线字节 0x81(相线=1 + 保留=32)
    local slot2 = "00 60 00 00 00 00 00  00 00 00 00  00 00 00 00  00 00"
        .. "  40 00 81  64 00 02"
    local rec = run_dissector(dissector_fn, build_beacon({{etype = 0xC0, data = hex(slot2)}}))
    local cr = field_vals(rec, "gw_2026.beacon.csma.slot_rsv")
    check("L-7 CSMA[0] 相线保留位=32 (bit2-7)", cr[1], 32)
    check("L-7 CSMA[1] 相线保留位=0", cr[2], 0)
end

-- ---- L-7b: 保留位渲染补齐 (表41/50/51, N-R9-2) ----
print("\n== L-7b 保留位渲染补齐: 表41 候选链路 / 表50 四处 / 表51 两处 ==")
do
    -- 表41 关联请求: 候选[0]链路字节 byte7 bit5-7 保留=7 (掩码 0xE0)
    local body = {}
    for i = 1, 88 do body[i] = 0x00 end
    body[8] = 0xE0    -- byte7: 候选[0]链路保留 bit5-7=7
    local rec = run_dissector(dissector_fn, build_sof(0x0000, body))
    check("L-7b 表41 候选[0]链路保留=7 (bit5-7)", field_vals(rec, "gw_2026.assoc_req.link_rsv")[1], 7)
end
do
    -- 表50 代理变更请求: byte1 bit4-7=15, 候选[0]链路 byte3 bit5-7=7,
    -- byte13 bit4-7=15, byte20 bit6-7=3 (相线低 6 位 0x39 不变)
    local body = {}
    for i = 1, 24 do body[i] = 0x00 end
    body[2] = 0xF0    -- byte1: 站点 TEI 高位保留 bit4-7=15
    body[4] = 0xE0    -- byte3: 候选[0]链路保留 bit5-7=7
    body[14] = 0xF0   -- byte13: 旧代理 TEI 高位保留 bit4-7=15
    body[21] = 0xF9   -- byte20: 相线 0x39(bit0-5) + 保留 bit6-7=3
    local rec = run_dissector(dissector_fn, build_sof(0x0003, body))
    check("L-7b 表50 站点 TEI 高位保留=15 (byte1 bit4-7)", field_vals(rec, "gw_2026.cproxy_req.sta_tei_rsv")[1], 15)
    check("L-7b 表50 候选[0]链路保留=7 (bit5-7)", field_vals(rec, "gw_2026.cproxy_req.link_rsv")[1], 7)
    check("L-7b 表50 旧代理 TEI 高位保留=15 (byte13 bit4-7)", field_vals(rec, "gw_2026.cproxy_req.old_tei_rsv")[1], 15)
    check("L-7b 表50 相线保留=3 (byte20 bit6-7)", field_vals(rec, "gw_2026.cproxy_req.phase_rsv")[1], 3)
end
do
    -- 表51 代理变更确认: byte5 链路 bit5-7=7, byte7 代理 TEI 高位 bit4-7=15
    local body = {}
    for i = 1, 20 do body[i] = 0x00 end
    body[6] = 0xE0    -- byte5: 站点链路保留 bit5-7=7
    body[8] = 0xF0    -- byte7: 代理 TEI 高位保留 bit4-7=15
    local rec = run_dissector(dissector_fn, build_sof(0x0004, body))
    check("L-7b 表51 站点链路保留=7 (byte5 bit5-7)", field_vals(rec, "gw_2026.cproxy_cnf.sta_link_rsv")[1], 7)
    check("L-7b 表51 代理 TEI 高位保留=15 (byte7 bit4-7)", field_vals(rec, "gw_2026.cproxy_cnf.proxy_link_rsv")[1], 15)
end

-- ---- P7 返工: 相线两套字典 + beacon_phase 右移 (=0 断言) ----
print("\n== P7R 相线字典拆分: 0 值语义文案级断言 (表5/41=未知, 表24=全相线) ==")
do
    -- ar_phase=0 → 文案「未知」 (表40, 挂 phase_vals_unknown)
    local body = {}
    for i = 1, 88 do body[i] = 0x00 end
    local rec = run_dissector(dissector_fn, build_sof(0x0000, body))
    local ph = field_vals(rec, "gw_2026.assoc_req.phase")
    check("P7R ar_phase=0 值仍为 0", ph[1], 0)
    check_txt("P7R ar_phase=0 文案=未知", field_texts(rec, "gw_2026.assoc_req.phase"), {"未知", "Unknown"})
end
do
    -- ent_phase=0 → 文案「全相线」 (表24 站点能力条目, 挂 phase_vals_all_lines)
    local cap = hex("01 00 00 00 64 AA BB CC DD EE FF 00 00 00")  -- 13B, byte12 相线=0
    local rec = run_dissector(dissector_fn, build_beacon({{etype = 0x00, data = cap}}))
    local ph = field_vals(rec, "gw_2026.beacon.cap.phase")
    check("P7R ent_phase=0 值仍为 0", ph[1], 0)
    check_txt("P7R ent_phase=0 文案=全相线", field_texts(rec, "gw_2026.beacon.cap.phase"), {"全相线", "All lines"})
end
do
    -- beacon_phase=0 → 文案「未知」 (表5 byte11 bit1-2, 右移后 0-3)
    local rec = run_dissector(dissector_fn, build_beacon({{etype = 0x01, data = hex("50 00 3C 00 1E 05 14 03")}}))
    local ph = field_vals(rec, "gw_2026.beacon.phase")
    check("P7R beacon_phase=0 值仍为 0", ph[1], 0)
    check_txt("P7R beacon_phase=0 文案=未知", field_texts(rec, "gw_2026.beacon.phase"), {"未知", "Unknown"})
end

-- ---- A7: APP PacketID 16bit 整值 + 子字段(低 12bit 业务 ID / 高 4bit 安全机制) ----
print("\n== A7 APP PacketID: 低12bit 业务 ID + 高4bit 安全机制 ==")
do
    -- 0x2004 = 安全机制 2(数据完整性保护) + 业务 ID 0x004(校时)
    local rec = run_dissector(dissector_fn, build_app_sof(0x2004, {0xAA, 0xBB}))
    local pid = field_vals(rec, "gw_2026.app.packet_id")
    local sec = field_vals(rec, "gw_2026.app.security")
    check("A7 0x2004 packet_id=16bit整值", pid[1], 0x2004)
    check("A7 0x2004 business_id 低12bit=0x004", field_vals(rec, "gw_2026.app.business_id")[1], 0x004)
    check("A7 0x2004 安全机制=2", sec[1], 2)
    check_txt("A7 0x2004 业务名=校时", field_texts(rec, "gw_2026.app.business_id"), {"校时", "Time sync"})
    check_txt("A7 0x2004 安全名=完整性", field_texts(rec, "gw_2026.app.security"), {"数据完整性保护", "Integrity Protection"})
    check("A7 APP payload len=2", field_rlen(rec, "gw_2026.app.payload", 1), 2)
end
do
    -- 0x3032 = 安全机制 3(数据全面保护) + 业务 ID 0x032(传输文件数据)
    local rec = run_dissector(dissector_fn, build_app_sof(0x3032, {}))
    local pid = field_vals(rec, "gw_2026.app.packet_id")
    local sec = field_vals(rec, "gw_2026.app.security")
    check("A7 0x3032 packet_id=16bit整值", pid[1], 0x3032)
    check("A7 0x3032 business_id 低12bit=0x032", field_vals(rec, "gw_2026.app.business_id")[1], 0x032)
    check("A7 0x3032 安全机制=3", sec[1], 3)
    check_txt("A7 0x3032 业务名=传输文件数据", field_texts(rec, "gw_2026.app.business_id"), {"传输文件数据", "Transfer file data"})
    check_txt("A7 0x3032 安全名=全面保护", field_texts(rec, "gw_2026.app.security"), {"数据全面保护", "Full Protection"})
end
do
    -- 0x1006 = 安全机制 1(数据机密性保护) + 业务 ID 0x006(通信测试)
    local rec = run_dissector(dissector_fn, build_app_sof(0x1006, {}))
    local pid = field_vals(rec, "gw_2026.app.packet_id")
    local sec = field_vals(rec, "gw_2026.app.security")
    check("A7 0x1006 packet_id=16bit整值", pid[1], 0x1006)
    check("A7 0x1006 business_id 低12bit=0x006", field_vals(rec, "gw_2026.app.business_id")[1], 0x006)
    check("A7 0x1006 安全机制=1", sec[1], 1)
end

-- ---- A8: N-R3-10 bitloading byte3 拆位 + 拒绝文案 ----
print("\n== A8 信道评估请求/拒绝: byte3 拆位与拒绝文案 (表98/99) ==")
do
    -- 表98 请求 4B: srcTEI(0,12) dstTEI(2,12) + byte3
    -- byte3 = 组大小1(bit0-1) | 频段2(bit2-4) | 保留5(bit5-7) = 0xA9
    local rec = run_dissector(dissector_fn, build_sof(0x0011, {0x23, 0x61, 0x45, 0xA9}))
    check("A8 请求 源TEI=0x123", field_vals(rec, "gw_2026.mme.bl.src_tei")[1], 0x123)
    check("A8 请求 目的TEI=0x456", field_vals(rec, "gw_2026.mme.bl.dst_tei")[1], 0x456)
    check("A8 子载波分组大小=1", field_vals(rec, "gw_2026.mme.bl.subc_group")[1], 1)
    check("A8 训练序列频段=2", field_vals(rec, "gw_2026.mme.bl.train_band")[1], 2)
    check("A8 保留(bit5-7)=5", field_vals(rec, "gw_2026.mme.bl.rsv")[1], 5)
    check_txt("A8 频段2 文案", field_texts(rec, "gw_2026.mme.bl.train_band"),
        {"0.781~2.930 MHz", "0.781~2.930MHz"})
    local ap = field_append(rec, "gw_2026.mme.bl.param") or ""
    check_substr("A8 组大小文案含 6 个子载波一组", ap, {"6 个子载波一组", "6 subcarriers/group"})
end
do
    -- 表99 拒绝: byte3 整字节 = 1 (节点正在评估)
    local rec = run_dissector(dissector_fn, build_sof(0x0012, {0x23, 0x61, 0x45, 0x01}))
    check("A8 拒绝原因字段=1", field_vals(rec, "gw_2026.mme.bl.param")[1], 1)
    local ap = field_append(rec, "gw_2026.mme.bl.param") or ""
    check_substr("A8 拒绝文案=节点正在评估", ap, {"节点正在评估", "Node assessment in progress"})
end

-- ---- A9: m14 网络冲突 nid_sz=0 不解析条目 ----
print("\n== A9 网络冲突宽度=0: 不解析邻居条目 (表74/75) ==")
do
    -- CCO MAC(6) + 邻居数=2 + 宽度=0 + 后续字节(宽度0下不得被当作 NID 消费)
    local rec = run_dissector(dissector_fn, build_sof(0x000A,
        {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x02, 0x00, 0x78, 0x56, 0x21, 0x43}))
    check("A9 宽度字段=0", field_vals(rec, "gw_2026.ncr.nid_width")[1], 0)
    check("A9 邻居条目不解析", #field_vals(rec, "gw_2026.ncr.nbr_nid"), 0)
end

-- ---- A10: 扩展业务 ID 显示名 (m13) ----
print("\n== A10 扩展业务 ID 显示名 ==")
do
    local bids = {
        {0x00A4, "配电信息上报", "Distribution info report"},
        {0x00B0, "存储采集扩展配置（非标）", "Storage collection extended configuration (non-standard)"},
        {0x00B1, "存储数据广播时规（非标）", "Storage data broadcast schedule (non-standard)"},
        {0x00B2, "存储数据同步配置（非标）", "Storage data sync configuration (non-standard)"},
        {0x00C1, "认证（非标）", "Authentication (non-standard)"},
        {0x00CC, "存储 HRF 中继心跳（非标）", "Store HRF relay heartbeat (non-standard)"},
    }
    for _, b in ipairs(bids) do
        local rec = run_dissector(dissector_fn, build_app_sof(b[1], {}))
        check(string.format("A10 0x%04X packet_id 整值", b[1]),
            field_vals(rec, "gw_2026.app.packet_id")[1], b[1])
        check(string.format("A10 0x%04X business_id 低12bit", b[1]),
            field_vals(rec, "gw_2026.app.business_id")[1], band(b[1], 0x0FFF))
        check_txt(string.format("A10 0x%04X 显示名", b[1]),
            field_texts(rec, "gw_2026.app.business_id"), {b[2], b[3]})
    end
end
do
    -- N-R5-9: 0x00B3 已与 0x0003 拆分,显示名含(非标);0x0003 显示名不受影响,不含(非标)
    local rec = run_dissector(dissector_fn, build_app_sof(0x00B3, {}))
    check_txt("A10 0x00B3 显示名含非标", field_texts(rec, "gw_2026.app.business_id"),
        {"终端主动并发抄表（非标）", "Terminal concurrent meter reading (non-standard)"})
    local rec3 = run_dissector(dissector_fn, build_app_sof(0x0003, {}))
    check_txt("A10 0x0003 显示名不含非标", field_texts(rec3, "gw_2026.app.business_id"),
        {"终端主动并发抄表", "Terminal concurrent meter reading"})
end

-- ---- A11: N-R2-5 载波频段字典 11.963 / 6.103 ----
print("\n== A11 载波频段字典 (4-1 表19): 11.963 / 6.103 ==")
do
    local body = {}
    for i = 1, 40 do body[i] = 0x00 end
    body[16] = 0xC0       -- byte15 bit5-7 = 6
    local rec = run_dissector(dissector_fn, build_sof(0x0001, body))
    check("A11 载波频段值=6", field_vals(rec, "gw_2026.assoc_cnf.carrier_band")[1], 6)
    check_txt("A11 频段6 文案", field_texts(rec, "gw_2026.assoc_cnf.carrier_band"),
        {"6.103~11.963MHz", "6.103~11.963 MHz"})
end
do
    local body = {}
    for i = 1, 40 do body[i] = 0x00 end
    local rec = run_dissector(dissector_fn, build_sof(0x0001, body))
    check("A11 载波频段值=0", field_vals(rec, "gw_2026.assoc_cnf.carrier_band")[1], 0)
    check_txt("A11 频段0 文案", field_texts(rec, "gw_2026.assoc_cnf.carrier_band"),
        {"1.953~11.963MHz", "1.953~11.963 MHz"})
end

-- ---- A12: N-R3-10 应用层报文头 byte1 逐表字段 + 头长异常 (表16/41/46/51/53/57) ----
print("\n== A12 应用层报文头 byte1: 方向位/确认位/保留位/压缩标志/头长异常 ==")
do
    -- 0x0020 表16: hlen=4, 方向位=1 上行, 确认位=1 确认, 保留(bit6-7)=3
    -- byte0=0x01(版本1 + hlen 低2位 0), byte1=0xF1(hlen 高4位 1 + 方向 1 + 确认 1 + 保留 3)
    local rec = run_dissector(dissector_fn, build_app_sof(0x0020, {0x01, 0xF1, 0xAA, 0x55}))
    check("A12 方向位=1", field_vals(rec, "gw_2026.app.dir_bit")[1], 1)
    check_txt("A12 方向位文案=上行", field_texts(rec, "gw_2026.app.dir_bit"), {"上行", "Uplink"})
    check("A12 确认位=1", field_vals(rec, "gw_2026.app.ack_bit")[1], 1)
    check_txt("A12 确认位文案=确认", field_texts(rec, "gw_2026.app.ack_bit"), {"确认", "ACK"})
    check("A12 表16 保留(bit6-7)=3", field_vals(rec, "gw_2026.app.byte1_rsv2")[1], 3)
end
do
    -- 0x0005 表57: hlen=6, 保留(bit4-7)=8(bit4=0 下行; bit4=1 时按表16 上行确认解析); byte0=0x81, byte1=0x81
    local rec = run_dissector(dissector_fn, build_app_sof(0x0005,
        {0x81, 0x81, 0x03, 0x04, 0x12, 0x34, 0x68, 0xAA, 0x55, 0x16}))
    check("A12 表57 保留(bit4-7)=8", ia_val(rec, IA_RSV4), "8")
    check("A12 表57 头长=6 无异常标注", ia_val(rec, IA_HLEN), "6")
end
do
    -- 0x00E8 表53 下行: hlen=4, 方向位=0 下行, 保留(bit5-7)=6; byte0=0x01, byte1=0xC1
    -- (C++ 同口径:不足表53 最小 11B 时只出截断节点、不出保留位,故补足 11B,抄读表个数 0)
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E8, {0x01, 0xC1, 0x34, 0x44, 0, 0, 0, 0, 0, 0, 0}))
    check("A12 表53 保留(bit5-7)=6", ia_val(rec, IA_RSV3), "6")
    check("A12 表53 方向位=0", ia_num(ia_val(rec, IA_DIR)), 0)
end
do
    -- 0x00E7 表51 读取上行: hlen=14, 方向位=1 上行, 数据压缩标志=1 LZ4; byte0=0x81, byte1=0x33
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E7,
        {0x81, 0x33, 0x22, 0x11, 0x26, 0x11, 0x30, 0x11, 0x22, 0x33, 0x00, 0x00, 0x00, 0x00}))
    check("A12 数据压缩标志=1", ia_num(ia_val(rec, IA_COMP)), 1)
    check_txt("A12 数据压缩标志文案=LZ4", ia_val(rec, IA_COMP), {"1 - LZ4算法", "1 - LZ4 Algorithm"})
end
do
    -- 0x0005 上行(方向位=1)按表16: hlen=4, 确认位=1, 保留(bit6-7)=2; byte0=0x01, byte1=0xB1
    local rec = run_dissector(dissector_fn, build_app_sof(0x0005, {0x01, 0xB1, 0x34, 0x12}))
    check_txt("A13 0x0005 上行格式=表16", ia_val(rec, IA_UPFMT),
        {"确认报文(HDC2.0-4.3 表16)", "Confirm Message (HDC2.0-4.3 Table 16)"})
    check("A13 0x0005 上行 方向位=1", ia_num(ia_val(rec, IA_DIR)), 1)
    check("A13 0x0005 上行 确认位=1", ia_num(ia_val(rec, IA_ACK)), 1)
    check("A13 0x0005 上行 保留(bit6-7)=2", ia_val(rec, IA_RSV2), "2")
    check("A13 0x0005 上行 无 4b 保留", ia_count(rec, IA_RSV4), 0)
    check("A13 0x0005 上行 头长=4 无异常", ia_val(rec, IA_HLEN), "4")
end
do
    -- 0x00E6 上行(方向位=1)头长=2 -> 按表16 期望 4 内联异常; byte0=0x81, byte1=0x10
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E6, {0x81, 0x10, 0x00, 0x00}))
    check_txt("A13 0x00E6 上行格式=表16", field_vals(rec, "gw_2026.app.up_fmt")[1],
        {"确认报文(HDC2.0-4.3 表16)", "Confirm Message (HDC2.0-4.3 Table 16)"})
    check_substr("A13 0x00E6 上行头长异常内联", field_append(rec, "gw_2026.app.hdr_len"),
        {" (异常,规约应为 4)", " (invalid, spec 4)"})
end
do
    -- 0x00E6 下行(方向位=0)按表60 走 app_spec(与 C++ app_spec_temp_threshold 同口径):
    -- RSV0 [4b] + 报警门限值, 无上行格式节点、无标红; byte0=0x81, byte1=0x00, 数据 50 08 = 85.0 ℃
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E6, {0x81, 0x00, 0x50, 0x08}))
    check("A13 0x00E6 下行 无上行格式", #field_vals(rec, "gw_2026.app.up_fmt"), 0)
    check_txt("A13 0x00E6 下行 RSV0 [4b]=0", field_append(rec, "gw_2026.app.spec_item", 3), {"RSV0 [4b]: 0"})
    check_txt("A13 0x00E6 下行 报警门限值 85.0 ℃", field_append(rec, "gw_2026.app.spec_item", 4),
        {"报警门限值 [16b] [BCD XXX.X ℃]: 85.0 ℃", "Alarm Threshold [16b] [BCD XXX.X ℃]: 85.0 ℃"})
    check("A13 0x00E6 下行 头长=2 无异常", field_append(rec, "gw_2026.app.hdr_len") == nil, true)
    check("A13 0x00E6 下行 无标红", spec_errs(rec), 0)
end
do
    -- 0x00E8 表55 上行头长按字段布局 14(用户裁定): 14 无异常; byte0=0x81, byte1=0x13(hlen 高4位 3 + 方向位 1)
    local body = {}
    for i = 1, 14 do body[i] = 0x00 end
    body[1] = 0x81; body[2] = 0x13
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E8, body))
    check("A14 0x00E8 上行头长 14 无异常", ia_val(rec, IA_HLEN), "14")
    -- 12 -> 内联「(异常,规约应为 14)」; byte0=0x01, byte1=0x13
    body[1] = 0x01
    rec = run_dissector(dissector_fn, build_app_sof(0x00E8, body))
    check_substr("A14 0x00E8 上行头长 12 异常内联", ia_val(rec, IA_HLEN),
        {" (异常,规约应为 14)", " (invalid, spec 14)"})
end

-- ---- A15: N-R5-10 上行确认短帧截断节点 (与 C++ try_uplink_confirm 同口径) ----
print("\n== A15 上行确认短帧截断节点 (表16, 不足 4B) ==")
do
    -- 0x0005 上行 3B: byte0=0x01, byte1=0xB1(方向位=1,确认位=1,保留=2,头长=4)
    local rec = run_dissector(dissector_fn, build_app_sof(0x0005, {0x01, 0xB1, 0x34}))
    check("A15 0x0005 上行 3B 有截断节点", ia_count(rec, IA_TRUNC), 1)
    check_substr("A15 0x0005 上行 3B 截断文案", tostring(ia_val(rec, IA_TRUNC) or ""),
        {"期望至少 4 字节，实际 3 字节", "expected at least 4 bytes, got 3"})
    check("A15 0x0005 上行 3B 头长不校验", ia_val(rec, IA_HLEN), "4")
end
do
    -- 0x0005 上行 4B 足长: 无截断节点
    local rec = run_dissector(dissector_fn, build_app_sof(0x0005, {0x01, 0xB1, 0x34, 0x12}))
    check("A15 0x0005 上行 4B 无截断节点", ia_count(rec, IA_TRUNC), 0)
end
do
    -- 0x00E6 上行 2B: byte0=0x81, byte1=0x10(方向位=1,头长=2)
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E6, {0x81, 0x10}))
    check("A15 0x00E6 上行 2B 有截断节点", #field_vals(rec, "gw_2026.app.truncated"), 1)
end

-- ---- A18: 报文头长度字段 uint16 + 掩码 0x0FC0, add_le 取值(byte0 bit6-7 + byte1 bit0-3) ----
print("\n== A18 报文头长度 uint16 掩码取值 ==")
for _, c in ipairs({ {0x81, 0x01, 6}, {0x81, 0x13, 14}, {0xC1, 0x0F, 63} }) do
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E8, {c[1], c[2], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}))
    check(string.format("A18 头长 %02X %02X -> %d", c[1], c[2], c[3]),
        ia_num(ia_val(rec, IA_HLEN)), c[3])
end

-- ---- A19: 0x00E7 读取上行(表51)/0x00E8 上行(表55) CRC16 校验域(byte10-11 小端, MODBUS, 范围 byte12 至末尾) ----
print("\n== A19 上行 CRC16 校验 ==")
do
    -- 响应数据整体长度 9 (09 00) + "123456789"; CRC16/MODBUS(09 00 31..39) = 0xC315, 小端存 15 C3
    local resp = {0x09, 0x00, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39}
    local function up_body(crc_lo, crc_hi)
        local b = {0x81, 0x13, 0x01, 0x00, 0x26, 0x12, 0x05, 0x23, 0x15, 0x00, crc_lo, crc_hi}
        for _, v in ipairs(resp) do b[#b + 1] = v end
        return b
    end
    for _, id in ipairs({0x00E7, 0x00E8}) do
        local tag = string.format("A19 0x%04X", id)
        local rec = run_dissector(dissector_fn, build_app_sof(id, up_body(0x15, 0xC3)))
        -- 值「0x存储值 OK/FAIL」(C++ 同口径:计算值与存储值相等即 OK,不另出计算值节点)
        local cv = ia_val(rec, IA_CRC) or ""
        check(tag .. " CRC16 存储值(小端)", tonumber(cv:match("^0x(%x+)") or "", 16), 0xC315)
        check(tag .. " CRC16 计算值", cv, "0xc315 OK")
        check(tag .. " CRC16 通过", cv:sub(-3) == " OK", true)
        check(tag .. " CRC16 OK 文案", cv:sub(-3), " OK")
        rec = run_dissector(dissector_fn, build_app_sof(id, up_body(0xC3, 0x15)))   -- 大端摆放 → 不通过
        cv = ia_val(rec, IA_CRC) or ""
        check(tag .. " CRC16 大端摆放不通过", cv:sub(-3) == " OK", false)
        check(tag .. " CRC16 FAIL 文案", cv:sub(-5), " FAIL")
    end
    -- 上行不足 14B: 只补截断节点, 不渲染 CRC16
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E8, {0x81, 0x13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}))
    check("A19 0x00E8 上行 13B 无 CRC16", ia_count(rec, IA_CRC), 0)
    -- 下行(表53)无 CRC16 域
    rec = run_dissector(dissector_fn, build_app_sof(0x00E8, {0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}))
    check("A19 0x00E8 下行无 CRC16", ia_count(rec, IA_CRC), 0)
end

-- ---- A23: 0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8 专用过滤字段恢复为隐藏字段 ----
-- 可见树按 C++ 逐节点出 app_spec_item(文案不变,golden 由 gw2026-app-payload-probe 逐行核对);
-- 850fd50 时的专用字段(app.version/hdr_len/dir_bit/ack_bit/byte1_rsv4/3/2/comp_flag/up_fmt/truncated/
-- crc16/crc16_calc/crc16_ok/payload)按原分支补出并 set_hidden:详情树不可见,仍可过滤。值与原语义一致。
print("\n== A23 6 个 ID 专用过滤字段(隐藏) ==")
do
    local A = "gw_2026.app."
    local VIS_FIELDS = {"version", "hdr_len", "dir_bit", "ack_bit", "byte1_rsv4", "byte1_rsv3", "byte1_rsv2",
        "comp_flag", "up_fmt", "truncated", "crc16", "crc16_calc", "crc16_ok"}
    -- 这 6 个 ID 走 decode_ia 时可见树中不得出现专用字段(只出 app_spec_item;app.payload 照旧)
    local function no_visible(rec)
        for _, nm in ipairs(VIS_FIELDS) do if #field_vals(rec, A .. nm) > 0 then return false end end
        return true
    end
    -- 0x0005 下行 表57(hlen=6, 保留 bit4-7=8):版本号/头长/4b 保留,无截断;已解析 ⇒ 可见 app.payload,无隐藏 payload
    local rec = run_dissector(dissector_fn, build_app_sof(0x0005,
        {0x81, 0x81, 0x03, 0x04, 0x12, 0x34, 0x68, 0xAA, 0x55, 0x16}))
    check("A23 0x0005 下行 可见树无专用字段", no_visible(rec), true)
    check("A23 0x0005 下行 隐藏 version=1", hid_val(rec, A .. "version"), 1)
    check("A23 0x0005 下行 隐藏 hdr_len=6", hid_val(rec, A .. "hdr_len"), 6)
    check("A23 0x0005 下行 隐藏 hdr_len 无异常标注", (hid_recs(rec, A .. "hdr_len")[1] or {}).append, nil)
    check("A23 0x0005 下行 隐藏 byte1_rsv4=8", hid_val(rec, A .. "byte1_rsv4"), 8)
    check("A23 0x0005 下行 无隐藏截断", hid_n(rec, A .. "truncated"), 0)
    check("A23 0x0005 下行 可见 payload 1 条", #field_vals(rec, A .. "payload"), 1)
    check("A23 0x0005 下行 无隐藏 payload", hid_n(rec, A .. "payload"), 0)
    -- 0x0005 上行(方向位=1)表16:上行格式/方向位/确认位/2b 保留,头长 4 无异常
    rec = run_dissector(dissector_fn, build_app_sof(0x0005, {0x01, 0xB1, 0x34, 0x12}))
    check_txt("A23 0x0005 上行 隐藏 up_fmt", hid_val(rec, A .. "up_fmt"),
        {"确认报文(HDC2.0-4.3 表16)", "Confirm Message (HDC2.0-4.3 Table 16)"})
    check("A23 0x0005 上行 隐藏 dir_bit=1", hid_val(rec, A .. "dir_bit"), 1)
    check("A23 0x0005 上行 隐藏 ack_bit=1", hid_val(rec, A .. "ack_bit"), 1)
    check("A23 0x0005 上行 隐藏 byte1_rsv2=2", hid_val(rec, A .. "byte1_rsv2"), 2)
    check("A23 0x0005 上行 无隐藏 byte1_rsv4", hid_n(rec, A .. "byte1_rsv4"), 0)
    check("A23 0x0005 上行 隐藏 hdr_len=4", hid_val(rec, A .. "hdr_len"), 4)
    -- 0x0005 载荷 1B:隐藏截断(期望 6);下行 3B:只有截断(期望 6),无版本号/头长(短载荷下行口径)
    rec = run_dissector(dissector_fn, build_app_sof(0x0005, {0x01}))
    check("A23 0x0005 1B 隐藏截断 1 条", hid_n(rec, A .. "truncated"), 1)
    check_substr("A23 0x0005 1B 截断文案", tostring(hid_val(rec, A .. "truncated") or ""),
        {"期望至少 6 字节，实际 1 字节", "expected at least 6 bytes, got 1"})
    check("A23 0x0005 1B 隐藏 payload rlen=1", (hid_recs(rec, A .. "payload")[1] or {}).rlen, 1)
    rec = run_dissector(dissector_fn, build_app_sof(0x0005, {0x81, 0x01, 0x00}))
    check_substr("A23 0x0005 下行 3B 隐藏截断(期望 6)", tostring(hid_val(rec, A .. "truncated") or ""),
        {"期望至少 6 字节，实际 3 字节", "expected at least 6 bytes, got 3"})
    check("A23 0x0005 下行 3B 无隐藏版本号/头长", hid_n(rec, A .. "version") + hid_n(rec, A .. "hdr_len"), 0)
    -- 0x00E2 表41 下行 hlen=16:4b 保留=10;hlen=7(既非 16 也非 15):头长内联「16/15」,无保留位
    local e2 = {0x01, 0xA4}
    for i = 3, 16 do e2[i] = 0 end
    rec = run_dissector(dissector_fn, build_app_sof(0x00E2, e2))
    check("A23 0x00E2 可见树无专用字段", no_visible(rec), true)
    check("A23 0x00E2 隐藏 hdr_len=16", hid_val(rec, A .. "hdr_len"), 16)
    check("A23 0x00E2 隐藏 byte1_rsv4=10", hid_val(rec, A .. "byte1_rsv4"), 10)
    check("A23 0x00E2 hlen=16 无隐藏截断", hid_n(rec, A .. "truncated"), 0)
    rec = run_dissector(dissector_fn, build_app_sof(0x00E2, {0xC1, 0x01, 0, 0}))
    check("A23 0x00E2 hlen=7 隐藏 hdr_len=7", hid_val(rec, A .. "hdr_len"), 7)
    check_substr("A23 0x00E2 hlen=7 隐藏头长异常 16/15", tostring((hid_recs(rec, A .. "hdr_len")[1] or {}).append),
        {"规约应为 16/15", "spec 16/15"})
    check("A23 0x00E2 hlen=7 无隐藏保留位", hid_n(rec, A .. "byte1_rsv4"), 0)
    -- 0x00E3 表44 下行 hlen=20:方向位 0、3b 保留=5;表45 上行 hlen=23 载荷 10B:截断(期望 23)
    local e3 = {0x01, 0xA5}
    for i = 3, 20 do e3[i] = 0 end
    rec = run_dissector(dissector_fn, build_app_sof(0x00E3, e3))
    check("A23 0x00E3 可见树无专用字段", no_visible(rec), true)
    check("A23 0x00E3 下行 隐藏 dir_bit=0", hid_val(rec, A .. "dir_bit"), 0)
    check("A23 0x00E3 下行 隐藏 byte1_rsv3=5", hid_val(rec, A .. "byte1_rsv3"), 5)
    check("A23 0x00E3 下行 隐藏 hdr_len=20", hid_val(rec, A .. "hdr_len"), 20)
    rec = run_dissector(dissector_fn, build_app_sof(0x00E3, {0xC1, 0x15, 0, 0, 0, 0, 0, 0, 0, 0}))
    check("A23 0x00E3 上行 隐藏 dir_bit=1", hid_val(rec, A .. "dir_bit"), 1)
    check_substr("A23 0x00E3 上行 10B 隐藏截断(期望 23)", tostring(hid_val(rec, A .. "truncated") or ""),
        {"期望至少 23 字节，实际 10 字节", "expected at least 23 bytes, got 10"})
    -- 0x00E5 表58 hlen=4:4b 保留=7;载荷 3B:不出版本号/头长、不补截断(原口径)
    rec = run_dissector(dissector_fn, build_app_sof(0x00E5, {0x01, 0x71, 0x00, 0x00}))
    check("A23 0x00E5 可见树无专用字段", no_visible(rec), true)
    check("A23 0x00E5 隐藏 version=1", hid_val(rec, A .. "version"), 1)
    check("A23 0x00E5 隐藏 byte1_rsv4=7", hid_val(rec, A .. "byte1_rsv4"), 7)
    check("A23 0x00E5 隐藏 hdr_len=4", hid_val(rec, A .. "hdr_len"), 4)
    rec = run_dissector(dissector_fn, build_app_sof(0x00E5, {0x01, 0x71, 0x00}))
    check("A23 0x00E5 3B 无隐藏版本号/头长/截断",
        hid_n(rec, A .. "version") + hid_n(rec, A .. "hdr_len") + hid_n(rec, A .. "truncated"), 0)
    check("A23 0x00E5 3B 隐藏 payload rlen=3", (hid_recs(rec, A .. "payload")[1] or {}).rlen, 3)
    -- 0x00E7 表51 / 0x00E8 表55 上行 CRC16:存值小端、计算值 MODBUS(byte12 起)、crc16_ok = 存值==计算值
    -- 同 A19:响应数据 09 00 + "123456789" ⇒ CRC16/MODBUS = 0xC315;15 C3 = OK,C3 15 = FAIL
    local resp = {0x09, 0x00, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39}
    local function up_body(crc_lo, crc_hi)
        local b = {0x81, 0x33, 0x01, 0x00, 0x26, 0x12, 0x05, 0x23, 0x15, 0x00, crc_lo, crc_hi}
        for _, x in ipairs(resp) do b[#b + 1] = x end
        return b
    end
    for _, id in ipairs({0x00E7, 0x00E8}) do
        local tag = string.format("A23 0x%04X 上行", id)
        rec = run_dissector(dissector_fn, build_app_sof(id, up_body(0x15, 0xC3)))
        check(tag .. " 可见树无专用字段", no_visible(rec), true)
        check(tag .. " 隐藏 dir_bit=1", hid_val(rec, A .. "dir_bit"), 1)
        check(tag .. " 隐藏 comp_flag=1", hid_val(rec, A .. "comp_flag"), 1)
        check(tag .. " 隐藏 hdr_len=14", hid_val(rec, A .. "hdr_len"), 14)
        check(tag .. " OK 隐藏 crc16(小端存值)=0xC315", hid_val(rec, A .. "crc16"), 0xC315)
        check(tag .. " OK 隐藏 crc16_calc=0xC315", hid_val(rec, A .. "crc16_calc"), 0xC315)
        check(tag .. " OK 隐藏 crc16_ok=true", hid_val(rec, A .. "crc16_ok"), true)
        check(tag .. " OK 可见 CRC16 节点不变", ia_val(rec, IA_CRC), "0xc315 OK")
        rec = run_dissector(dissector_fn, build_app_sof(id, up_body(0xC3, 0x15)))
        check(tag .. " FAIL 隐藏 crc16(小端存值)=0x15C3", hid_val(rec, A .. "crc16"), 0x15C3)
        check(tag .. " FAIL 隐藏 crc16_calc=0xC315", hid_val(rec, A .. "crc16_calc"), 0xC315)
        check(tag .. " FAIL 隐藏 crc16_ok=false", hid_val(rec, A .. "crc16_ok"), false)
        check(tag .. " FAIL 可见 CRC16 节点不变", ia_val(rec, IA_CRC), "0x15c3 FAIL")
    end
    -- 0x00E7 表49 读取下行 hlen=4:方向位 0、3b 保留=3,载荷 11B 无截断
    rec = run_dissector(dissector_fn, build_app_sof(0x00E7, {0x01, 0x61, 0, 0, 0, 0, 0, 0, 0, 0, 0}))
    check("A23 0x00E7 读取下行 隐藏 dir_bit=0", hid_val(rec, A .. "dir_bit"), 0)
    check("A23 0x00E7 读取下行 隐藏 byte1_rsv3=3", hid_val(rec, A .. "byte1_rsv3"), 3)
    check("A23 0x00E7 读取下行 无隐藏截断", hid_n(rec, A .. "truncated"), 0)
    -- 0x00E7 hlen=9(非 6/15/4/14):未按格式解析 ⇒ 可见「Payload」spec_item、无可见 app.payload;
    -- 隐藏头长内联「6/15/4/14」、无分支字段,隐藏 app.payload 覆盖整段载荷
    rec = run_dissector(dissector_fn, build_app_sof(0x00E7, {0x41, 0x02, 0xAA, 0xBB, 0xCC}))
    check("A23 0x00E7 hlen=9 隐藏 hdr_len=9", hid_val(rec, A .. "hdr_len"), 9)
    check_substr("A23 0x00E7 hlen=9 隐藏头长异常 6/15/4/14", tostring((hid_recs(rec, A .. "hdr_len")[1] or {}).append),
        {"规约应为 6/15/4/14", "spec 6/15/4/14"})
    check("A23 0x00E7 hlen=9 无隐藏分支字段", hid_n(rec, A .. "dir_bit") + hid_n(rec, A .. "byte1_rsv4")
        + hid_n(rec, A .. "byte1_rsv3") + hid_n(rec, A .. "comp_flag"), 0)
    check("A23 0x00E7 hlen=9 无可见 app.payload", #field_vals(rec, A .. "payload"), 0)
    check("A23 0x00E7 hlen=9 隐藏 payload rlen=5", (hid_recs(rec, A .. "payload")[1] or {}).rlen, 5)
    -- 0x00E8 表53 下行 11B:方向位 0、3b 保留=6;上行 13B:截断(期望 14),不出 CRC16
    rec = run_dissector(dissector_fn, build_app_sof(0x00E8, {0x01, 0xC1, 0x34, 0x44, 0, 0, 0, 0, 0, 0, 0}))
    check("A23 0x00E8 下行 隐藏 dir_bit=0", hid_val(rec, A .. "dir_bit"), 0)
    check("A23 0x00E8 下行 隐藏 byte1_rsv3=6", hid_val(rec, A .. "byte1_rsv3"), 6)
    check("A23 0x00E8 下行 无隐藏 CRC16", hid_n(rec, A .. "crc16") + hid_n(rec, A .. "crc16_ok"), 0)
    rec = run_dissector(dissector_fn, build_app_sof(0x00E8, {0x81, 0x13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}))
    check_substr("A23 0x00E8 上行 13B 隐藏截断(期望 14)", tostring(hid_val(rec, A .. "truncated") or ""),
        {"期望至少 14 字节，实际 13 字节", "expected at least 14 bytes, got 13"})
    check("A23 0x00E8 上行 13B 无隐藏 CRC16", hid_n(rec, A .. "crc16") + hid_n(rec, A .. "crc16_calc")
        + hid_n(rec, A .. "crc16_ok"), 0)
    -- 其余 ID 不出隐藏字段(0x0020 仍为可见专用字段)
    rec = run_dissector(dissector_fn, build_app_sof(0x0020, {0x01, 0xF1, 0xAA, 0x55}))
    local nh = 0
    for _, r in ipairs(rec) do if r.hidden then nh = nh + 1 end end
    check("A23 0x0020 无隐藏字段", nh, 0)
end

-- ---- A16: N-R6-2 0x0005 载荷 0 至 1 字节截断节点 (与 C++ 0x0005 分支同口径, 期望至少 6B) ----
print("\n== A16 0x0005 载荷 0 至 1 字节截断节点 ==")
do
    -- 0x0005 载荷 1B: 补截断节点, 期望至少 6 字节
    local rec = run_dissector(dissector_fn, build_app_sof(0x0005, {0x01}))
    check("A16 0x0005 载荷 1B 有截断节点", ia_count(rec, IA_TRUNC), 1)
    check_substr("A16 0x0005 载荷 1B 截断文案", tostring(ia_val(rec, IA_TRUNC) or ""),
        {"期望至少 6 字节，实际 1 字节", "expected at least 6 bytes, got 1"})
end
do
    -- 0x0005 载荷 0B: 补截断节点, 期望至少 6 字节
    local rec = run_dissector(dissector_fn, build_app_sof(0x0005, {}))
    check("A16 0x0005 载荷 0B 有截断节点", ia_count(rec, IA_TRUNC), 1)
    check_substr("A16 0x0005 载荷 0B 截断文案", tostring(ia_val(rec, IA_TRUNC) or ""),
        {"期望至少 6 字节，实际 0 字节", "expected at least 6 bytes, got 0"})
end
do
    -- 0x00E6 载荷 1B: 不足报文头长度 2 ⇒ 整体回退(回退原因 + 载荷 hex, 与 C++ 同口径), 不补截断节点
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E6, {0x81}))
    check("A16 0x00E6 载荷 1B 无截断节点", #field_vals(rec, "gw_2026.app.truncated"), 0)
end
do
    -- 0x00E6 载荷 0B: 同上(只有回退原因), 不补截断节点
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E6, {}))
    check("A16 0x00E6 载荷 0B 无截断节点", #field_vals(rec, "gw_2026.app.truncated"), 0)
end

-- ---- A17: 入口级截断节点扩到各分支 (与 C++ 各分支同口径) + 守卫外取值边界检查 ----
print("\n== A17 各分支入口截断节点与守卫外取值边界 ==")
local function patch_msdu_len(f, len)
    f[26] = band(len, 0xFF)
    f[27] = band(math.floor(len / 256), 0x07)
    return f
end
local function trunc_frame(f, n)
    local t = {}
    for i = 1, n do t[i] = f[i] end
    return t
end
do
    -- 问题一: 0x0005 下行载荷 2/3/5B 各补 1 个截断节点 (用户实测三点)
    for _, n in ipairs({2, 3, 5}) do
        local body = {0x81, 0x01}
        for i = 3, n do body[i] = 0x00 end
        local rec = run_dissector(dissector_fn, build_app_sof(0x0005, body))
        check("A17 0x0005 下行载荷 " .. n .. "B 有截断节点", ia_count(rec, IA_TRUNC), 1)
        check_substr("A17 0x0005 下行载荷 " .. n .. "B 截断文案",
            tostring(ia_val(rec, IA_TRUNC) or ""),
            {"期望至少 6 字节，实际 " .. n .. " 字节", "expected at least 6 bytes, got " .. n})
    end
    -- 0x0005 下行载荷 6B 足长: 无截断节点
    local rec = run_dissector(dissector_fn, build_app_sof(0x0005, {0x81, 0x01, 0x00, 0x00, 0x00, 0x00}))
    check("A17 0x0005 下行载荷 6B 无截断节点", ia_count(rec, IA_TRUNC), 0)
end
do
    -- 0x0020: 载荷不足 4B 补节点 (C++ 表16 分支同口径); 4B 足长无节点
    for _, n in ipairs({1, 2, 3}) do
        local body = {0x81}
        for i = 2, n do body[i] = 0x00 end
        local rec = run_dissector(dissector_fn, build_app_sof(0x0020, body))
        check("A17 0x0020 载荷 " .. n .. "B 有截断节点", #field_vals(rec, "gw_2026.app.truncated"), 1)
        check_substr("A17 0x0020 载荷 " .. n .. "B 截断文案",
            tostring(field_vals(rec, "gw_2026.app.truncated")[1] or ""),
            {"期望至少 4 字节，实际 " .. n .. " 字节", "expected at least 4 bytes, got " .. n})
        -- 可见截断节点带高亮 ⇒ 文案标实际字节数「(消息截断) [NB]」(用户 2026-12-16)
        check_substr("A17 0x0020 载荷 " .. n .. "B 截断节点标字节数",
            tostring(field_append(rec, "gw_2026.app.truncated") or ""),
            {"(消息截断) [" .. n .. "B]: ", "(Message truncated) [" .. n .. "B]: "})
    end
    local rec = run_dissector(dissector_fn, build_app_sof(0x0020, {0x81, 0x00, 0x00, 0x00}))
    check("A17 0x0020 载荷 4B 无截断节点", #field_vals(rec, "gw_2026.app.truncated"), 0)
    -- 应用层载荷原文标实际字节数(C++「Payload [NB]」同口径,用户 2026-12-16)
    check_substr("A17 0x0020 载荷 4B 应用层载荷标字节数", tostring(field_append(rec, "gw_2026.app.payload") or ""),
        {"应用层载荷(Payload) [4B]: 81 00 00 00", "Application Payload [4B]: 81 00 00 00"})
end
do
    -- 0x00E3: 下行不足 20B / 上行不足 23B 补节点
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E3, {0x01, 0x05}))
    check("A17 0x00E3 下行 2B 有截断节点", ia_count(rec, IA_TRUNC), 1)
    check_substr("A17 0x00E3 下行 2B 截断文案", tostring(ia_val(rec, IA_TRUNC) or ""),
        {"期望至少 20 字节，实际 2 字节", "expected at least 20 bytes, got 2"})
    rec = run_dissector(dissector_fn, build_app_sof(0x00E3, {0xC1, 0x15}))
    check("A17 0x00E3 上行 2B 有截断节点", ia_count(rec, IA_TRUNC), 1)
    check_substr("A17 0x00E3 上行 2B 截断文案", tostring(ia_val(rec, IA_TRUNC) or ""),
        {"期望至少 23 字节，实际 2 字节", "expected at least 23 bytes, got 2"})
end
do
    -- 0x00E2: 头长 16 不足 16B / 头长 15 不足 15B 补节点
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E2, {0x01, 0x04}))
    check("A17 0x00E2 头长 16 载荷 2B 有截断节点", ia_count(rec, IA_TRUNC), 1)
    check_substr("A17 0x00E2 头长 16 截断文案", tostring(ia_val(rec, IA_TRUNC) or ""),
        {"期望至少 16 字节，实际 2 字节", "expected at least 16 bytes, got 2"})
    rec = run_dissector(dissector_fn, build_app_sof(0x00E2, {0xC1, 0x03}))
    check("A17 0x00E2 头长 15 载荷 2B 有截断节点", ia_count(rec, IA_TRUNC), 1)
    check_substr("A17 0x00E2 头长 15 截断文案", tostring(ia_val(rec, IA_TRUNC) or ""),
        {"期望至少 15 字节，实际 2 字节", "expected at least 15 bytes, got 2"})
end
do
    -- 0x00E7: 设置下行不足 16B / 设置上行不足 15B / 读取下行不足 11B / 读取上行不足 14B 补节点
    local cases = {
        {body = {0x81, 0x01}, expect = 16, name = "设置下行"},
        {body = {0xC1, 0x03}, expect = 15, name = "设置上行"},
        {body = {0x01, 0x01}, expect = 11, name = "读取下行"},
        {body = {0x81, 0x13}, expect = 14, name = "读取上行"},
    }
    for _, c in ipairs(cases) do
        local rec = run_dissector(dissector_fn, build_app_sof(0x00E7, c.body))
        check("A17 0x00E7 " .. c.name .. " 2B 有截断节点", ia_count(rec, IA_TRUNC), 1)
        check_substr("A17 0x00E7 " .. c.name .. " 截断文案",
            tostring(ia_val(rec, IA_TRUNC) or ""),
            {"期望至少 " .. c.expect .. " 字节，实际 2 字节",
             "expected at least " .. c.expect .. " bytes, got 2"})
    end
end
do
    -- 0x00E8: 下行不足 11B / 上行不足 14B 补节点
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E8, {0x81, 0x00}))
    check("A17 0x00E8 下行 2B 有截断节点", ia_count(rec, IA_TRUNC), 1)
    check_substr("A17 0x00E8 下行 2B 截断文案", tostring(ia_val(rec, IA_TRUNC) or ""),
        {"期望至少 11 字节，实际 2 字节", "expected at least 11 bytes, got 2"})
    rec = run_dissector(dissector_fn, build_app_sof(0x00E8, {0x81, 0x13}))
    check("A17 0x00E8 上行 2B 有截断节点", ia_count(rec, IA_TRUNC), 1)
    check_substr("A17 0x00E8 上行 2B 截断文案", tostring(ia_val(rec, IA_TRUNC) or ""),
        {"期望至少 14 字节，实际 2 字节", "expected at least 14 bytes, got 2"})
end
do
    -- C++ 侧不补截断节点的分支, 脚本侧同样不补: 0x00E5(静默置解析失败)、0x00E6 下行(app_spec 数据不足标红)
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E5, {0x81, 0x00}))
    check("A17 0x00E5 载荷 2B 无截断节点", ia_count(rec, IA_TRUNC), 0)
    rec = run_dissector(dissector_fn, build_app_sof(0x00E6, {0x81, 0x00}))
    check("A17 0x00E6 下行 2B 无截断节点", #field_vals(rec, "gw_2026.app.truncated"), 0)
end
do
    -- 问题二(a): MSDU 长度小于 4 (msdu_len=2, 业务 0x0005): 不报错, 只标截断。
    -- 2026-12-14(PR #35 复核意见四):APP_BASE 本身不足 4B ⇒ 不再越过 MSDU 读端口号/报文 ID(与 C++「应用报文 (截断)」守卫一致),
    -- 截断文案改为 APP_BASE 不足,且不出报文 ID 字段
    local rec = run_dissector(dissector_fn, patch_msdu_len(build_app_sof(0x0005, {}), 2))
    check("A17 msdu_len=2 有截断节点", #field_vals(rec, "gw_2026.app.truncated"), 1)
    check_substr("A17 msdu_len=2 截断文案", tostring(field_vals(rec, "gw_2026.app.truncated")[1] or ""),
        {"MSDU 长度 2 字节，不足 APP_BASE 4 字节", "MSDU length 2 bytes, less than APP_BASE 4 bytes"})
    check("A17 msdu_len=2 不越过 MSDU 读报文 ID", #field_vals(rec, "gw_2026.app.packet_id"), 0)
end
do
    -- 问题二(b): 报文比声明短 (声明载荷 1B, 帧截到 37B): 不报错, 只标截断, 实际 0 字节
    local rec = run_dissector(dissector_fn, trunc_frame(build_app_sof(0x0005, {0x01}), 37))
    check("A17 短报文 0x0005 有截断节点", #field_vals(rec, "gw_2026.app.truncated"), 1)
    check_substr("A17 短报文 0x0005 截断文案", tostring(field_vals(rec, "gw_2026.app.truncated")[1] or ""),
        {"期望至少 6 字节，实际 0 字节", "expected at least 6 bytes, got 0"})
    rec = run_dissector(dissector_fn, trunc_frame(build_app_sof(0x0020, {0x81}), 37))
    check("A17 短报文 0x0020 有截断节点", #field_vals(rec, "gw_2026.app.truncated"), 1)
    check_substr("A17 短报文 0x0020 截断文案", tostring(field_vals(rec, "gw_2026.app.truncated")[1] or ""),
        {"期望至少 4 字节，实际 0 字节", "expected at least 4 bytes, got 0"})
end
do
    -- 0x0020 表16: hlen=5(规约应为 4) -> 报文头长度异常节点; byte0=0x41, byte1=0x01
    local rec = run_dissector(dissector_fn, build_app_sof(0x0020, {0x41, 0x01, 0xAA, 0x55}))
    check_substr("A12 报文头长度异常内联", field_append(rec, "gw_2026.app.hdr_len"),
        {" (异常,规约应为 4)", " (invalid, spec 4)"})
end
do
    -- 表98 训练序列频段 7 号档=保留: byte3=0x1D(组大小 1 + 频段 7 + 保留 0)
    local rec = run_dissector(dissector_fn, build_sof(0x0011, {0x23, 0x61, 0x45, 0x1D}))
    check("A12 训练序列频段=7", field_vals(rec, "gw_2026.mme.bl.train_band")[1], 7)
    check_txt("A12 频段7 文案=保留", field_texts(rec, "gw_2026.mme.bl.train_band"),
        {"保留", "Reserved"})
end
do
    -- 0x00E2 头长不符(hlen=10, 既非 16 又非 15): 保留节点不渲染, 只出异常节点
    -- byte0=0x81, byte1=0x52(hlen 高4位 2 + 保留位 5, 保留位非零以证无节点不是值恰为 0)
    local body = {}
    for i = 1, 16 do body[i] = 0x00 end
    body[1] = 0x81; body[2] = 0x52
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E2, body))
    check("A12 0x00E2 头长不符无保留节点", ia_count(rec, IA_RSV4), 0)
    check_substr("A12 0x00E2 头长异常内联", ia_val(rec, IA_HLEN),
        {" (异常,规约应为 16/15)", " (invalid, spec 16/15)"})
end

-- 表字段独立造帧:不从待测插件复制位域布局。
local function zero_frame(size)
    local f = {}
    for i = 1, size do f[i] = 0 end
    return f
end
local function values(rec, name) return field_vals(rec, "gw_2026." .. name) end
local function has_warning(rec, text)
    for _, r in ipairs(rec) do
        if r.name == "expert" and r.value:find(text, 1, true) then return true end
    end
    return false
end
print("\n== R1 表7 全字段与1-4物理块 ==")
for count = 1, 4 do
    local f = zero_frame(16 + count * 72)
    f[1] = 1
    f[10] = 0xE0 -- FC符号=2,保留=3
    f[11] = 0x8C -- 加载模式0,模式3=72B,加密=1
    f[12] = 0xEC + count - 1 -- 频段6,加载表ID1,广播1,重传1,PB个数
    f[13] = 0x1D -- 增益13,版本1
    f[17] = 0xC0
    f[25] = 49 -- IP报文,避免将零填充误当作管理消息
    local rec = run_dissector(dissector_fn, f)
    check("R1 FC symbols", values(rec, "sof.fch_sym_num")[1], 2)
    check("R1 PB count code", values(rec, "sof.pb_code")[1], count - 1)
    check("R1 actual PB count", #values(rec, "pb.size"), count)
    check("R1 gain", values(rec, "sof.gain")[1], 13)
    check("R1 table ID", values(rec, "sof.load_table_id")[1], 1)
    check("R1 encryption", values(rec, "sof.plc_encrypt")[1], 1)
    check("R1 broadcast", values(rec, "sof.plc_bcast")[1], 1)
    check("R1 retransmit", values(rec, "sof.plc_retrans")[1], 1)
end
-- S4: 表7/表10/表12 FC符号数取值 0:标准FC 1:长FC 2:短FC 3:保留(断言文案,不只断言数值)
for sym, txt in pairs({[0] = {"标准FC", "Standard FC"}, [1] = {"长FC", "Long FC"},
                       [2] = {"短FC", "Short FC"}, [3] = {"保留", "Reserved"}}) do
    local f = zero_frame(16 + 72)
    f[1] = 1
    f[10] = 0xC0 + sym * 16 -- byte9 bit4-5 = FC符号数
    f[11] = 0x0C -- 加载模式0,模式3=72B
    f[17] = 0xC0
    f[25] = 49
    local rec = run_dissector(dissector_fn, f)
    check_txt("R1 FC symbol label " .. sym, field_texts(rec, "gw_2026.sof.fch_sym_num"), txt)
end
print("\n== R2 表13 模式0-28与保留29-31 ==")
for mode = 0, 31 do
    local sizes = {520, 264, 136, 72}
    local size = sizes[mode % 4 + 1]
    local f = zero_frame(16 + size)
    f[1] = 1; f[11] = mode * 4; f[13] = 0x10; f[17] = 0xC0; f[25] = 49
    local rec = run_dissector(dissector_fn, f)
    check("R2 mode " .. mode, values(rec, "pb.size")[1], mode <= 28 and size or nil)
end
print("\n== R3 信标模式15与标准管理区偏移 ==")
do
    local f = build_beacon({{etype = 0x04, data = hex("02 39 78 56 34 12")}})
    f[10] = 0xF0 -- 模式15=72B
    for i = #f, 89, -1 do f[i] = nil end
    local rec = run_dissector(dissector_fn, f)
    check("R3 management item count", values(rec, "beacon.entry_cnt")[1], 1)
    check("R3 RF Option", values(rec, "beacon.rcc.target_option")[1], 2)
    check("R3 target channel", values(rec, "beacon.rcc.target_ch")[1], 0x39)
    check("R3 switch time", values(rec, "beacon.rcc.ch_remain")[1], 0x12345678)
end
print("\n== R4 表18 无线1-4物理块 ==")
for count = 1, 4 do
    local f = zero_frame(16 + count * 72)
    f[1] = 1; f[10] = 0x20; f[11] = count - 1; f[13] = 0x10
    f[17] = 0xC0; f[25] = 49
    local rec = run_dissector(dissector_fn, f, 46)
    check("R4 RF PB count", #values(rec, "pb.size"), count)
    check("R4 RF PB count code", values(rec, "sof.pb_code")[1], count - 1)
end
print("\n== R5 表10-13 下行帧 ==")
for subtype = 2, 3 do
    for _, mode in ipairs({1, 2, 3}) do
        local size = ({520, 264, 136, 72})[mode + 1]
        local f = zero_frame(32 + 2 * size)
        f[1] = 1; f[8] = subtype + 8 -- 2站
        f[11] = 0x80 -- 加密
        f[12] = mode * 8 + 4 -- eFC符号数编码4=16符号,绝非2个PB
        f[13] = 0x10
        if subtype == 2 then
            f[19] = mode + 0xE0 -- 扩展站分集模式+全1保留位,仍仅1PB
        else
            f[20] = mode
        end
        local rec = run_dissector(dissector_fn, f)
        check("R5 eFC symbols code", values(rec, "sof.efc_sym")[1], 4)
        check("R5 encryption", values(rec, "sof.plc_encrypt")[1], 1)
        check("R5 exactly one PB per station", #values(rec, "pb.size"), 2)
        check("R5 no invented count", #values(rec, "sof.st0_pbn"), 0)
        if subtype == 2 then check("R5 eFC reserved 3bit", values(rec, "efc1.st_rsv")[1], 7) end
    end
end
print("\n== R6 表16 网间协调 ==")
do
    local f = zero_frame(16)
    f[1] = 3; f[9] = 0x34; f[10] = 0x12; f[11] = 0xAB
    f[12] = 57; f[13] = 0x1A -- Option2,保留2,版本1
    local rec = run_dissector(dissector_fn, f)
    check("R6 NID excludes reserved byte10", values(rec, "coord.nbr_nid")[1], 0x1234)
    check("R6 RF Option", values(rec, "coord.option")[1], 2)
    check("R6 reserved byte10", values(rec, "coord.rsv10")[1], 0xAB)
    check("R6 reserved byte12", values(rec, "coord.rsv")[1], 2)
end
print("\n== R7 表100 管理消息0x0015 ==")
do
    local rec = run_dissector(dissector_fn, build_sof(0x0015, hex("01 12 34 56 78")))
    check("R7 BRU valid", values(rec, "ce.bru_valid")[1], 1)
    check("R7 BRU SNR", values(rec, "ce.bru_snr")[1], 0x78563412)
end
-- 表100 载荷调制参数 5bit:bit7 为低位(首字节 bit7 是该值 bit0,次字节 bit0-3 为高位),0x80/0x01 -> 3,0x80/0x00 -> 1
for _, c in ipairs({{"04 80 01", 3}, {"04 80 00", 1}}) do
    local rec = run_dissector(dissector_fn, build_sof(0x0015, hex(c[1])))
    check("R7b payload mod bit7 LSB " .. c[1], values(rec, "ce.tmi")[1], c[2])
end
-- BRU SNR 有效: byte1-4 为 BRU SNR 表, SAT 块整段后移 4 字节(不是 1 字节)
do
    local rec = run_dissector(dissector_fn, build_sof(0x0015, hex("05 11 22 33 44 80 01")))
    check("R7c BRU-valid SAT block shifts 4B", values(rec, "ce.tmi")[1], 3)
end
print("\n== R8 表79 沿信息与Q2总量 ==")
for edge = 1, 2 do
    -- total=0(无差值)且 la=lb=lc=0:口径 la+lb+lc=total 下为合法帧,不应告警
    local rec = run_dissector(dissector_fn, build_sof(0x000C,
        {1, edge * 16, 0, 0, 0, 0, 0, 0, 0, 0}))
    check("R8 edge", values(rec, "zr.edge")[1], edge)
    check("R8 no false reserved warning", #values(rec, "zr.tei_rsv"), 1)
    check("R8 legal report no warnings", #field_vals(rec, "expert"), 0)
end
do
    -- total=1 但 ph1=2:口径 la+lb+lc=total 下不一致,应告警
    local rec = run_dissector(dissector_fn, build_sof(0x000C, hex("01 00 01 02 00 00 00 00 00 00 23 61 45")))
    check("R8 inconsistent total warning", #field_vals(rec, "expert") > 0, true)
end
print("\n== R9 表2 单跳消息分发 ==")
for _, msg_type in ipairs({0, 1, 2}) do
    local f = zero_frame(16 + 136)
    f[1] = 1; f[11] = 8; f[13] = 0x10; f[17] = 0xC0
    f[18] = 1; f[19] = msg_type; f[20] = 7 -- 单跳头与7B发现列表固定头
    local rec = run_dissector(dissector_fn, f)
    check("R9 type " .. msg_type .. " discovery header", #values(rec, "rfdl.sta_mac"), msg_type <= 1 and 1 or 0)
    check("R9 no channel-eval misdispatch", #values(rec, "ce.bru_valid"), 0)
    if msg_type == 2 then
        -- 保留类型载荷: bytes 字段只带 range(值=MSDU 原始字节),说明文字走 append_text;
        -- 范围 = MSDU 长度 7B(不含尾部 CRC32/填充)。曾把说明串当 bytes 值传入,真实
        -- tshark 下按 range 长度越界读堆内存,-V 输出逐次运行不同。
        local ie = nil
        for _, r in ipairs(rec) do if r.name == "gw_2026.rfdl.ie.data" then ie = r end end
        check("R9 type 2 reserved payload node", ie ~= nil, true)
        if ie then
            check("R9 type 2 range = MSDU 7B", ie.rlen, 7)
            check("R9 type 2 no explicit bytes value", type(ie.value) ~= "string", true)
            check_substr("R9 type 2 label via append_text", ie.append or "",
                {"保留类型 2 载荷", "Reserved type 2 payload"})
        end
    end
end


print("\n== R10 表7加载模式完整2bit分发 ==")
for mode = 0, 3 do
    local size = mode == 2 and 520 or 72
    local f = zero_frame(16 + size)
    f[1] = 1; f[11] = mode + 12; f[13] = 0x10; f[17] = 0xC0; f[25] = 49
    local rec = run_dissector(dissector_fn, f)
    check("R10 loading mode " .. mode, values(rec, "sof.mod_mode")[1], mode)
    check("R10 PB size mode " .. mode, values(rec, "pb.size")[1], mode < 3 and size or nil)
end
print("\n== R11 表5信标分集模式0-15与精简信标 ==")
for mode = 0, 15 do
    for _, lite in ipairs({false, true}) do
        local size = ({520, 264, 136, 72})[mode % 4 + 1]
        local f = zero_frame(16 + size)
        f[10] = mode * 16; f[13] = 0x10
        f[17] = lite and 16 or 0
        f[(lite and 28 or 32) + 1] = 1
        local pos = (lite and 28 or 32) + 1
        f[pos+1] = 7; f[pos+2] = 7 -- 表33条目:总长7B
        f[pos+3] = 2; f[pos+4] = 0x78; f[pos+5] = 0x56; f[pos+6] = 0x34; f[pos+7] = 0x12
        local rec = run_dissector(dissector_fn, f)
        check("R11 beacon mode " .. mode .. " lite=" .. tostring(lite), values(rec, "beacon.sw_ntb")[1], 0x12345678)
    end
end

print("\n== R12 表14 选择确认不反馈SNR ==")
do
    -- 16B SACK 帧(dt=2): byte4=0xA8(BRU=0/SATID=0/RxPBNum=2/RxStatus=0xA),
    -- 源TEI=0x123, 目的TEI=0x456, 剩余站点数=2, 信道质量=0x5A, 站点负载=0xA5, 扩展帧类型=5。
    -- 旧实现多读 1bit「接收结果」致整段后移 1bit, 本例 9 项在旧实现下全错。
    local f = zero_frame(16)
    f[1] = 2              -- byte0: dt=2 (SACK)
    f[2] = 0x01           -- byte1-2: NID=0x0001
    f[5] = 0xA8           -- byte4
    f[6] = 0x23           -- byte5: 源TEI 低8
    f[7] = 0x61           -- byte6: 源TEI 高4(0x1) | 目的TEI 低4(0x6)
    f[8] = 0x45           -- byte7: 目的TEI 高8
    f[9] = 0xAA           -- byte8: 剩余站点数=2(bit0-1) | 保留=0x2A(bit2-7)
    f[10] = 0x5A          -- byte9: 信道质量
    f[11] = 0xA5          -- byte10: 站点负载
    f[12] = 0x00          -- byte11: 保留
    f[13] = 0x05          -- byte12: 扩展帧类型=5
    local rec = run_dissector(dissector_fn, f)
    check("R12 RxPBNum=2 (4,2,2)", values(rec, "sack.rx_pb_num")[1], 2)
    check("R12 RxStatus=0xA (4,4,4)", values(rec, "sack.rx_status")[1], 0xA)
    check("R12 SrcTEI=0x123 (5,0,12)", values(rec, "sack.src_tei")[1], 0x123)
    check("R12 DstTEI=0x456 (6,4,12)", values(rec, "sack.dst_tei")[1], 0x456)
    check("R12 RemainSTA=2 (8,0,2)", values(rec, "sack.remain_sta")[1], 2)
    check("R12 保留0=0x2A (8,2,6)", values(rec, "sack.rsv0")[1], 0x2A)
    check("R12 ChanQual=0x5A (9,0,8)", values(rec, "sack.chan_qual")[1], 0x5A)
    check("R12 StaLoad=0xA5 (10,0,8)", values(rec, "sack.site_load")[1], 0xA5)
    check("R12 ExtType=5 (12,0,4)", values(rec, "sack.ext_type")[1], 5)
    check("R12 无接收结果字段(表14 无此字段)", #values(rec, "sack.rx_res"), 0)
end

-- ---- A21: 带掩码位域字段传原字节(Wireshark 对传入值同样按掩码取位并右移) ----
print("\n== A21 位域字段传原字节 ==")
do
    -- 表9 信道探测帧: 训练序列频段 (9,6,3) 跨字节(不设掩码直接传值); 训练序列符号数 (10,1,7) 掩码 0xFE
    local f = zero_frame(16)
    f[1] = 1              -- dt=1 (SOF)
    f[8] = 0x01           -- byte7: 帧子类型=1 信道探测
    f[10] = 0x40          -- byte9: bit6=1, bit7=0
    f[11] = 0xAB          -- byte10: bit0=1 | bit1-7=0x55
    local rec = run_dissector(dissector_fn, f)
    check("A21 表9 训练序列频段=5 (9,6,3 跨字节)", values(rec, "sof.train_band")[1], 5)
    check("A21 表9 训练序列频段范围 2B", field_rlen(rec, "gw_2026.sof.train_band", 1), 2)
    check("A21 表9 训练序列符号数=0x55 (10,1,7)", values(rec, "sof.train_sym")[1], 0x55)
end
do
    -- 表9 信道探测帧非回文用例 (N-R9-3): byte9 bit6=1/bit7=0, byte10 bit0=0;
    -- 低位在先得 1, 高位在先得 4, 可区分跨字节位序。
    local f = zero_frame(16)
    f[1] = 1              -- dt=1 (SOF)
    f[8] = 0x01           -- byte7: 帧子类型=1 信道探测
    f[10] = 0x40          -- byte9: bit6=1, bit7=0
    f[11] = 0xAA          -- byte10: bit0=0 | bit1-7=0x55
    local rec = run_dissector(dissector_fn, f)
    check("A21 表9 训练序列频段=1 非回文 (9,6,3 跨字节)", values(rec, "sof.train_band")[1], 1)
    check("A21 表9 训练序列符号数=0x55 (10,1,7)", values(rec, "sof.train_sym")[1], 0x55)
end
do
    -- 表10/11 OFDMA 下行: 站点0分集 (11,3,5) 掩码 0xF8; eFC 站点 RU (b+1,4,4) 掩码 0xF0
    local f = zero_frame(32 + 4 * 72)   -- eFC 16B 后接物理块区(留足 PB 个数字段为 0 时的长度)
    f[1] = 1
    f[8] = 0x0A           -- byte7: 帧子类型=2 | 站点数=1 (bit3-4)
    f[12] = 0xA8          -- byte11: bit3-7 = 0x15
    f[18] = 0x90          -- byte17 (eFC 站点1 byte1): bit4-7 RU=9
    f[19] = 0x03          -- byte18: 分集拷贝模式=3 (72B 物理块)
    local rec = run_dissector(dissector_fn, f)
    check("A21 表10 站点0分集=0x15 (11,3,5)", values(rec, "sof.st0_div")[1], 0x15)
    check("A21 表11 eFC 站点 RU=9", values(rec, "efc1.st_ru")[1], 9)
end
do
    -- 表15 SACK(反馈 SNR, BRU=1): RxPBNum (4,2,2) 掩码 0x0C, RxStatus (4,4,4) 掩码 0xF0
    local f = zero_frame(16)
    f[1] = 2
    f[2] = 0x01
    f[5] = 0xA9           -- byte4: BRU=1 | RxPBNum=2 | RxStatus=0xA
    local rec = run_dissector(dissector_fn, f)
    check("A21 表15 RxPBNum=2", values(rec, "sack15.pbn")[1], 2)
    check("A21 表15 RxStatus=0xA", values(rec, "sack15.status")[1], 0xA)
end
do
    -- 表19 无线 SACK: (4,0,2) 保留 掩码 0x03, 不与 RxPBNum (4,2,2) 重叠
    local f = zero_frame(16)
    f[1] = 2
    f[2] = 0x01
    f[5] = 0xAB           -- byte4: 保留=3 | RxPBNum=2 | RxStatus=0xA
    local rec = run_dissector(dissector_fn, f, 46)
    check("A21 表19 保留(4,0,2)=3", values(rec, "sack.rf_rsv")[1], 3)
    check("A21 表19 RxPBNum=2 不受保留位影响", values(rec, "sack.rx_pb_num")[1], 2)
end

-- ---- A22: OFDMA PB 大小告警格式串 (原 %1/%2 占位致 Lua 抛 invalid conversion, 整帧解析中断) ----
print("\n== A22 OFDMA PB 大小告警 ==")
for _, c in ipairs({{0x00, "72/136/264", "越界(分集拷贝=0 → 520B)"}, {0xF8, "=31)", "非法(分集拷贝=31)"}}) do
    local f = zero_frame(32 + 4 * 72)
    f[1] = 1
    f[8] = 0x0A           -- byte7: 帧子类型=2 OFDMA | 站点数=1
    f[12] = c[1]          -- byte11: 站点0 分集拷贝模式 (11,3,5)
    local rec = run_dissector(dissector_fn, f)
    check("A22 PB 大小" .. c[3] .. " 告警", has_warning(rec, c[2]), true)
end

-- ---- A20: N-R7-4 短载荷下行不渲染头字段 (与 C++ 同口径) ----
print("\n== A20 短载荷下行无头字段 (N-R7-4) ==")
do
    -- 0x0005 下行 2/5B: 无版本号/报文头长度节点, 有截断节点(期望 6)+ Payload 原文(C++ parsed=false 同口径);
    -- 6B 足长对照有头字段、无截断节点(节点为 app_spec_item,见 ia_val)
    for _, n in ipairs({2, 5}) do
        local body = {0x81, 0x01}
        for i = 3, n do body[i] = 0x00 end
        local rec = run_dissector(dissector_fn, build_app_sof(0x0005, body))
        check("A20 0x0005 下行载荷 " .. n .. "B 无版本号节点", ia_count(rec, IA_VER) + #field_vals(rec, "gw_2026.app.version"), 0)
        check("A20 0x0005 下行载荷 " .. n .. "B 无报文头长度节点", ia_count(rec, IA_HLEN) + #field_vals(rec, "gw_2026.app.hdr_len"), 0)
        check("A20 0x0005 下行载荷 " .. n .. "B 有截断节点", ia_count(rec, IA_TRUNC), 1)
        check("A20 0x0005 下行载荷 " .. n .. "B 有载荷节点", ia_count(rec, {"Payload [" .. n .. "B]"}), 1)   -- 原文「[NB]」
    end
    local rec = run_dissector(dissector_fn, build_app_sof(0x0005, {0x81, 0x01, 0x00, 0x00, 0x00, 0x00}))
    check("A20 0x0005 下行载荷 6B 有版本号节点", ia_count(rec, IA_VER), 1)
    check("A20 0x0005 下行载荷 6B 有报文头长度节点", ia_count(rec, IA_HLEN), 1)
    check("A20 0x0005 下行载荷 6B 无截断节点", ia_count(rec, IA_TRUNC), 0)
end
do
    -- 0x00E5 下行 2/3B: 无版本号/报文头长度节点; C++ 只静默置解析失败、不补节点, 故无截断节点
    -- (0x00E6 下行改走 app_spec, 见下方 A20 0x00E6 段)
    for _, id in ipairs({0x00E5}) do
        for _, n in ipairs({2, 3}) do
            local body = {0x81, 0x01}
            for i = 3, n do body[i] = 0x00 end
            local rec = run_dissector(dissector_fn, build_app_sof(id, body))
            local tag = string.format("A20 0x%04X 下行载荷 %dB", id, n)
            check(tag .. " 无版本号节点", ia_count(rec, IA_VER) + #field_vals(rec, "gw_2026.app.version"), 0)
            check(tag .. " 无报文头长度节点", ia_count(rec, IA_HLEN) + #field_vals(rec, "gw_2026.app.hdr_len"), 0)
            check(tag .. " 无截断节点", ia_count(rec, IA_TRUNC) + #field_vals(rec, "gw_2026.app.truncated"), 0)
            check(tag .. " 有载荷节点", ia_count(rec, {"Payload [" .. n .. "B]"}), 1)   -- 原文「[NB]」
        end
        -- 足长对照: 4B 有头字段、无截断节点
        local rec = run_dissector(dissector_fn, build_app_sof(id, {0x81, 0x01, 0x00, 0x00}))
        local tag = string.format("A20 0x%04X 下行载荷 4B", id)
        check(tag .. " 有版本号节点", ia_count(rec, IA_VER), 1)
        check(tag .. " 有报文头长度节点", ia_count(rec, IA_HLEN), 1)
        check(tag .. " 无截断节点", ia_count(rec, IA_TRUNC), 0)
    end
end

do
    -- 0x00E6 下行(表60, app_spec 同 C++): 实际 < 报文头长度 2 ⇒ 整体回退; 2/3B ⇒ 报文头照常、
    -- 报警门限值按实际字节 hex 并标红(载荷长度 N 字节，按规约应为 4 字节); 4B 合法无标红;
    -- 均不渲染旧通用报文头字段(gw_2026.app.version/hdr_len), 不补截断节点
    local rec = run_dissector(dissector_fn, build_app_sof(0x00E6, {0x81}))
    check_substr("A20 0x00E6 下行载荷 1B 整体回退", tostring(field_append(rec, "gw_2026.app.spec_item", 1)),
        {"(回退为原文) [1B]: 载荷长度 1 字节，不足报文头长度 2 字节",
         "(Raw Fallback) [1B]: Payload Is 1 Bytes, Shorter than the Header Length of 2 Bytes"})
    check("A20 0x00E6 下行载荷 1B 只有回退原因", #field_vals(rec, "gw_2026.app.spec_item"), 1)
    for _, n in ipairs({2, 3}) do
        local body = {0x81, 0x00}
        for i = 3, n do body[i] = 0x00 end
        rec = run_dissector(dissector_fn, build_app_sof(0x00E6, body))
        local tag = string.format("A20 0x00E6 下行载荷 %dB", n)
        check(tag .. " 无旧版本号节点", #field_vals(rec, "gw_2026.app.version"), 0)
        check(tag .. " 无截断节点", #field_vals(rec, "gw_2026.app.truncated"), 0)
        local nodes = spec_nodes(rec)
        check(tag .. " 节点数 4(版本/头长/RSV0/门限值)", #nodes, 4)
        check_substr(tag .. " 门限值标红原因", tostring(nodes[4] and nodes[4].text),
            {string.format("载荷长度 %d 字节，按规约应为 4 字节", n), string.format("Payload Is %d Bytes, Spec Requires 4 Bytes", n)})
        check(tag .. " 只有门限值标红", spec_errs(rec) == 1 and nodes[4] ~= nil and nodes[4].err, true)
    end
    rec = run_dissector(dissector_fn, build_app_sof(0x00E6, {0x81, 0x00, 0x00, 0x01}))
    check_txt("A20 0x00E6 下行载荷 4B 门限值 10.0 ℃", field_append(rec, "gw_2026.app.spec_item", 4),
        {"报警门限值 [16b] [BCD XXX.X ℃]: 10.0 ℃", "Alarm Threshold [16b] [BCD XXX.X ℃]: 10.0 ℃"})
    check("A20 0x00E6 下行载荷 4B 无标红", spec_errs(rec), 0)
end

print("")
print("== R13 表19 无线选择确认 ==")
do
    -- 16B SACK 帧(dt=2, encap=46 即无线): byte4 bits0-1 保留/bit2-3 RxPBNum/bit4-7 RxStatus,
    -- 源TEI=0x123, 目的TEI=0x456, byte8 全保留, 信号强度=0x5A, 站点负载=0xA5, 扩展帧类型=5。
    local f = zero_frame(16)
    f[1] = 2              -- byte0: dt=2 (SACK)
    f[2] = 0x01           -- byte1-2: NID=0x0001
    f[5] = 0xA8           -- byte4: 保留(0-1) | RxPBNum=2 (2-3) | RxStatus=0xA (4-7)
    f[6] = 0x23           -- byte5: 源TEI 低8
    f[7] = 0x61           -- byte6: 源TEI 高4 | 目的TEI 低4
    f[8] = 0x45           -- byte7: 目的TEI 高8
    f[9] = 0xAB           -- byte8: 全保留
    f[10] = 0x5A          -- byte9: 信号强度(信道质量)
    f[11] = 0xA5          -- byte10: 站点负载
    f[12] = 0x00          -- byte11: 保留
    f[13] = 0x05          -- byte12: 扩展帧类型=5
    local rec = run_dissector(dissector_fn, f, 46)
    check("R13 无线 RxPBNum=2 (4,2,2)", values(rec, "sack.rx_pb_num")[1], 2)
    check("R13 无线 RxStatus=0xA (4,4,4)", values(rec, "sack.rx_status")[1], 0xA)
    check("R13 无线 byte8 保留=0xAB", values(rec, "sack.rf_rsv8")[1], 0xAB)
    check("R13 无线 SrcTEI=0x123 (5,0,12)", values(rec, "sack.src_tei")[1], 0x123)
    check("R13 无线 DstTEI=0x456 (6,4,12)", values(rec, "sack.dst_tei")[1], 0x456)
    check("R13 信号强度=0x5A (9,0,8)", values(rec, "sack.chan_qual")[1], 0x5A)
    check("R13 无线 StaLoad=0xA5 (10,0,8)", values(rec, "sack.site_load")[1], 0xA5)
    check("R13 无线 ExtType=5 (12,0,4)", values(rec, "sack.ext_type")[1], 5)
    check("R13 无线无 BRU 标志(表19 无此字段)", #values(rec, "sack.bru"), 0)
    check("R13 无线无剩余站点数(表19 无此字段)", #values(rec, "sack.remain_sta"), 0)
end
do
    -- 奇数块数帧 (N-R9-1): byte4=0xAD (保留=1 | RxPBNum=3 | RxStatus=0xA);
    -- 旧掩码 0x07 下保留位得 5, 新掩码 0x03 下得 1, 可区分新旧掩码。
    local f = zero_frame(16)
    f[1] = 2              -- byte0: dt=2 (SACK)
    f[2] = 0x01           -- byte1-2: NID=0x0001
    f[5] = 0xAD           -- byte4: 保留(0-1)=1 | RxPBNum=3 (2-3) | RxStatus=0xA (4-7)
    f[6] = 0x23           -- byte5: 源TEI 低8
    f[7] = 0x61           -- byte6: 源TEI 高4 | 目的TEI 低4
    f[8] = 0x45           -- byte7: 目的TEI 高8
    f[9] = 0x5A           -- byte8: 全保留
    f[10] = 0x5A          -- byte9: 信号强度(信道质量)
    f[11] = 0xA5          -- byte10: 站点负载
    f[12] = 0x00          -- byte11: 保留
    f[13] = 0x05          -- byte12: 扩展帧类型=5
    local rec = run_dissector(dissector_fn, f, 46)
    check("R13 奇数块数 保留(4,0,2)=1", values(rec, "sack.rf_rsv")[1], 1)
    check("R13 奇数块数 RxPBNum=3 (4,2,2)", values(rec, "sack.rx_pb_num")[1], 3)
    check("R13 奇数块数 RxStatus=0xA (4,4,4)", values(rec, "sack.rx_status")[1], 0xA)
    check("R13 奇数块数 byte8 保留=0x5A", values(rec, "sack.rf_rsv8")[1], 0x5A)
end

print("\n== R14 发现列表 2B 信息单元长度小端 + 非位图邻居位流基址(表85/表88) ==")
do
    -- 单跳头(version=1, 消息类型0=无线发现列表, MSDU长度14) + STA MAC + 序号
    -- + IE 0x82(类型2 非位图, 长度类型=2B) 长度 04 00(小端=4) + 内容 04 02 60 a5
    local f = zero_frame(16 + 72)
    f[1] = 1; f[11] = 8; f[13] = 0x10; f[17] = 0xC0
    local sh = hex("01 00 0e 00  00 00 00 00 00 12  90  82 04 00  04 02 60 a5")
    for i, b in ipairs(sh) do f[17 + i] = b end
    local rec = run_dissector(dissector_fn, f)
    check("R14 IE 2B 长度按小端=4", values(rec, "rfdl.ie.len")[1], 4)
    check("R14 IE 内容未越界截断", has_warning(rec, "信息单元长度越界") or has_warning(rec, "IE length out of range"), false)
    -- 组合类型4(TEI12+Rcv8+SNR4):04 | 02 60 a5 → TEI=2 接收率=86 SNR=10
    -- (邻居位流须以 IE 内容为基址,而非 MAC tvb 起点)
    check("R14 邻居 TEI=2", values(rec, "rfdl.nbr.tei")[1], 2)
    check("R14 邻居接收率=86", values(rec, "rfdl.nbr.rate")[1], 86)
    check("R14 邻居 SNR=10", values(rec, "rfdl.nbr.snr")[1], 10)
end

print("\n== R15 packet-gw_2022.lua 入口: 版本0 实抓无线发现列表(表123/125 2B 长度小端) ==")
do
    -- GW_2026 会话下标准版本号=0 的 HRF 单跳无线发现列表实抓帧(MPDU 88B,源 TEI=1)。
    -- packet-gw_2022.lua 是 GW 插件真实入口(先读版本号再分发),此前无任何探针跑它的解剖器;
    -- 与 C++ gw2026-mme-probe rfdl-le 用同一帧,三项邻居值两侧对齐。
    local dis22, err22 = load_plugin("packet-gw_2022.lua")
    check("R15 packet-gw_2022.lua 加载", err22, nil)
    if dis22 then
        local f = hex("01 21 3b 87 01 f0 ff 01 b9 20 00 22 00 2c 69 10"
            .. " c0 01 00 1e 00 00 00 00 00 00 12 90 00 0e 00 00 00 00 00 12 00 40 00 64 64 64 40 09"
            .. " 82 04 00 04 02 60 a5 82 ed 1c 08 00 00 25"
            .. string.rep(" 00", 27) .. " eb 3b d8")
        local rec = run_dissector(dis22, f, 46)
        local v22 = function(name) return field_vals(rec, "gw_2022." .. name) end
        check("R15 IE[1] 2B 长度按小端=4", v22("rfdl.ie.len")[2], 4)
        check("R15 邻居 TEI=2", v22("rfdl.nbr.tei")[1], 2)
        check("R15 邻居接收率=86", v22("rfdl.nbr.rate")[1], 86)
        check("R15 邻居 SNR=10", v22("rfdl.nbr.snr")[1], 10)
    end
end

print("\n== R16 PB 截断照收: 残块呈现 + 截断告警(国网 2022 入口 / 2026 解剖器) ==")
do
    -- 国网 2022 无线 SOF(表30):载荷 PB 大小码 2 → 72B,实收 FCH 16B + 23B(残块)。
    -- FCH CRC24 正确;残块头 c0(START|END seq0)与已收 MAC 头照常呈现,追加截断告警。
    local dis22 = load_plugin("packet-gw_2022.lua")
    if dis22 then
        local f = hex("01 21 3b 87 01 20 00 03 d0 20 00 20 00 f2 f0 b8"
            .. " c0 10 00 02" .. string.rep(" 00", 16) .. " dc c3 40")
        local rec = run_dissector(dis22, f, 46)
        check("R16 2022 截断告警", has_warning(rec, "截断") or has_warning(rec, "Truncated"), true)
        check("R16 2022 残块 PB 体已呈现", #field_vals(rec, "gw_2022.pb.body"), 1)
        check("R16 2022 残块 MAC 源 TEI", field_vals(rec, "gw_2022.mac.ostei")[1], 1)
    end
    -- 国网 2026 SOF:声明 1 块 × 520B,只收前 60B
    local full = build_sof(0x0003, {})
    local cut = {}
    for i = 1, 60 do cut[i] = full[i] end
    local rec = run_dissector(dissector_fn, cut)
    check("R16 2026 截断告警", has_warning(rec, "截断") or has_warning(rec, "Truncated"), true)
    check("R16 2026 残块 PB 体已呈现", #field_vals(rec, "gw_2026.pb.body"), 1)
    -- 完整长度帧不报截断
    local rec_full = run_dissector(dissector_fn, full)
    check("R16 2026 完整帧无截断告警",
        has_warning(rec_full, "截断") or has_warning(rec_full, "Truncated"), false)
end

print("\n== R17 国网 2022 无线精简中央信标实抓: 载荷按 (10,0,4) 查表29 (HDC1.0 4-2 表27/表29) ==")
do
    -- 无线精简中央信标实抓 MPDU 56B: MCS=1、PB 大小码=1 → 40B、类型=2、NetSN=95。
    -- 旧代码在载荷层把 (9,4,4) 的 MCS=1 当 TMI 查载波表得 520, BPCS/PBCS 越界错位;
    -- 新代码按 (10,0,4) 查无线表得 40, 固定头/管理条目/CRC32/PB CRC24 均应正确呈现。
    local dis22 = load_plugin("packet-gw_2022.lua")
    if dis22 then
        local f = hex("00 21 3b 87 46 6a d1 4e 01 10 01 00 00 c6 00 10"
            .. " d2 5f 00 00 00 00 00 12 ca 3a 05 00 01 05 13 01 00 00 04 00 00"
            .. " 00 00 00 12 00 34 f7 ed 4e 85 07 00 b7 42 cd e4 a7 bb 36")
        local rec = run_dissector(dis22, f, 46)
        local v22 = function(name) return field_vals(rec, "gw_2022." .. name) end
        check("R17 2022 无线信标类型=2 中央", v22("beacon.type")[1], 2)
        check("R17 2022 无线信标 NetSN=95", v22("beacon.net_seq")[1], 95)
        check("R17 2022 无线信标 CCO MAC", v22("beacon.cco_mac")[1], 0x120000000000)
        check("R17 2022 无线信标 BPC=342730", v22("beacon.bpc")[1], 342730)
        check("R17 2022 无线信标 BPCS 通过", v22("beacon.bpcs_ok")[1], true)
        check("R17 2022 无线信标 PB CRC24 已呈现", #v22("pb.pbcs"), 1)
        check("R17 2022 无线信标条目头=0x05 精简站点信息", v22("beacon.ent.type")[1], 0x05)
        check("R17 2022 无线信标条目长度=19", v22("beacon.ent.len")[1], 19)
    end
end

print("\n== R18 国网 2022 选择确认帧分介质: 载波表23 / 无线表34 ==")
do
    -- 同一组 FCH 字节: 字节4=0xA1(接收结果=1, 高4位 载波=接收状态 / 无线=保留),
    -- 字节8=0x5B(载波=接收物理块个数3b+保留 / 无线=保留), 字节9=0x3C(载波=信噪比 / 无线=信号强度)
    local dis22 = load_plugin("packet-gw_2022.lua")
    if dis22 then
        local f = hex("02 00 00 00 a1 23 61 45 5b 3c 07 22 00 00 00 00")
        local rf = run_dissector(dis22, f, 46)
        local vr = function(name) return field_vals(rf, "gw_2022." .. name) end
        check("R18 无线 接收结果=1", vr("sack.recv_result")[1], 1)
        check("R18 无线 不呈现接收状态", #vr("sack.recv_status"), 0)
        check("R18 无线 不呈现接收物理块个数", #vr("sack.pb_count"), 0)
        check("R18 无线 字节8 保留=0x5B", vr("sack.rf_rsv8")[1], 0x5B)
        check("R18 无线 信号强度=60", vr("sack.rf_sig")[1], 60)
        check("R18 无线 不呈现信噪比", #vr("sack.chan_qual"), 0)
        local plc = run_dissector(dis22, f, 45)
        local vp = function(name) return field_vals(plc, "gw_2022." .. name) end
        check("R18 载波 接收状态已呈现", #vp("sack.recv_status"), 1)
        check("R18 载波 接收物理块个数=3", vp("sack.pb_count")[1], 3)
        check("R18 载波 信噪比=60", vp("sack.chan_qual")[1], 60)
        check("R18 载波 不呈现无线信号强度", #vp("sack.rf_sig"), 0)
    end
end

print("\n== R19 版本回退: HDC 1.0 帧中 2.0 独有信标条目/MMe(gw_2022 入口 + gw_2026 钩子 + 首选项门控) ==")
do
    -- 用户需求 2026-12-21(与 C++ gw2026-version-fallback-probe 同帧同口径):版本=0 帧由
    -- packet-gw_2022.lua 就地解析;仅当 packet-gw_2026.lua 已加载且首选项 gw_2026.hdc1_fallback
    -- 勾选(选用 GW_2026,默认关)时,经 _G.HPLC_GW2026_HDC20 钩子把 1.0 保留、2.0 定义的条目/MMe
    -- 按 2.0 解析并挂 expert 警告。两脚本同装但未勾选(按 GW_2022)不回退。
    -- 真实 Wireshark 各插件共享 _G;桩内各插件环境独立,按真实语义把钩子拷进 gw_2022 环境。
    local _, e26, G26 = load_plugin("packet-gw_2026.lua")
    local dis22, e22, G22 = load_plugin("packet-gw_2022.lua")
    check("R19 插件加载", (e26 == nil) and (e22 == nil), true)
    local hook = G26 and rawget(G26, "HPLC_GW2026_HDC20")
    check("R19 gw_2026 导出钩子 API_VERSION=2(含 enabled 门控)", hook and hook.API_VERSION, 2)
    local p26 = G26 and G26.__protos and G26.__protos.gw_2026
    check("R19 首选项 gw_2026.hdc1_fallback 已注册且默认关", p26 and p26.prefs.hdc1_fallback, false)
    local function warn_n(rec, zh, en)
        local n = 0
        for _, r in ipairs(rec) do
            if r.name == "expert" and (tostring(r.value):find(zh, 1, true) or tostring(r.value):find(en, 1, true)) then
                n = n + 1
            end
        end
        return n
    end
    local W_ITEM = { "此条目为 HDC 2.0 协议定义", "Item Defined in HDC 2.0" }
    local W_MME = { "此消息为 HDC 2.0 协议定义", "Message Defined in HDC 2.0" }

    -- CRC32(与插件 crc32_le 同算法:poly 0xEDB88320, init/xorout 0xFFFFFFFF),字节表 1-based
    local function crc32(t, i0, n)
        local crc = 0xFFFFFFFF
        for i = i0, i0 + n - 1 do
            crc = crc ~ t[i]
            for _ = 1, 8 do
                if crc & 1 == 1 then crc = (crc >> 1) ~ 0xEDB88320 else crc = crc >> 1 end
            end
        end
        return (~crc) & 0xFFFFFFFF
    end
    local function put32(t, i, v) for k = 0, 3 do t[i + k] = (v >> (8 * k)) & 0xFF end end

    -- HDC 1.0 载波标准信标(HDC1.0-4.2 表38):TMI=2 → 136B;固定头 20B,条目数在载荷 byte20;
    -- BPCS = 帧载荷(PB 前 133B)尾 4B,覆盖其前 129B(bad_bpcs=true 时故意写坏)
    local function beacon10(entries, bad_bpcs)
        local f = {}
        for i = 1, 16 + 136 do f[i] = 0 end
        f[10] = 0x20                       -- byte9 bit4-7 TMI=2
        local p = 16 + 20                  -- 0-based 条目数偏移
        f[p + 1] = #entries
        p = p + 1
        for _, e in ipairs(entries) do
            local lb = (e[1] >= 0xC0) and 2 or 1
            local lr = 1 + lb + #e[2]
            f[p + 1] = e[1]
            f[p + 2] = lr % 256
            if lb == 2 then f[p + 3] = math.floor(lr / 256) end
            for i, b in ipairs(e[2]) do f[p + 1 + lb + i] = b end
            p = p + 1 + lb + #e[2]
        end
        local gb = 136 - 3
        local c = crc32(f, 17, gb - 4)
        if bad_bpcs then c = c ~ 0x1 end
        put32(f, 17 + gb - 4, c)
        return f
    end
    local bcn_items = {
        { 0x06, hex("78563412 f0debc9a") },   -- 万年历(HDC2.0-4.2 表32)
        { 0xC1, hex("02 236145") },           -- 代理角色(HDC2.0-4.2 表34)
        { 0x09, hex("aabb") },                -- 两版均保留
        { 0x03, hex("0a03") },                -- 1.0 无线路由参数(1.0 已定义)
    }
    local bcn = beacon10(bcn_items)
    local bcn_bad = beacon10(bcn_items, true)
    -- 短 0xC1(声明 3 个 TEI,内容仅容 2 个)后接 0x06:TEI 循环不得越过条目内容读入 0x06 条目头
    local bcn_short_c1 = beacon10({
        { 0xC1, hex("03 236145") },
        { 0x06, hex("78563412 f0debc9a") },
    })
    -- HDC 1.0 无线 SOF(HDC1.0-4.2 表30):载荷 PB 大小码 3 → 136B;PB 头 c0 + MSDU 头 16B + MMe 头 4B + 体 + ICV
    local function sof10(mmtype, body, bad_icv)
        local f = {}
        for i = 1, 16 + 136 do f[i] = 0 end
        f[1] = 0x01; f[5] = 0x05; f[6] = 0x10
        f[10] = 0x30                       -- byte9 bit4-7 载荷 PB 大小码 3
        f[17] = 0xC0
        local m = 17                       -- MSDU 头 0-based 起点
        local mlen = 4 + #body
        f[m + 1] = 0x50                    -- 版本 0 / 源 TEI 低 4 位
        f[m + 8] = 0x00                    -- MSDU 类型 0 = 管理消息
        f[m + 9] = mlen % 256
        f[m + 10] = math.floor(mlen / 256) % 8
        f[m + 17] = mmtype % 256
        f[m + 18] = math.floor(mmtype / 256)
        for i, b in ipairs(body) do f[m + 20 + i] = b end
        -- ICV:覆盖 MSDU 数据区(MMe 头 + 体,mlen 字节),存其后 4B(HDC1.0-4.2 MAC 帧 ICV)
        local c = crc32(f, m + 17, mlen)
        if bad_icv then c = c ~ 0x1 end
        put32(f, m + 17 + mlen, c)
        return f
    end
    local b14 = hex("070000 0000000000 01 0900")
    local s14 = sof10(0x0014, b14)
    local s14_bad = sof10(0x0014, b14, true)
    local s30 = sof10(0x0030, hex("0102"))

    -- 仅 GW_2022(未加载 gw_2026,无钩子):不回退
    if dis22 then
        local rec = run_dissector(dis22, bcn, 45)
        check("R19 仅 GW_2022: 信标无回退警告", warn_n(rec, W_ITEM[1], W_ITEM[2]), 0)
        check("R19 仅 GW_2022: 不出 2.0 万年历字段", #field_vals(rec, "gw_2026.beacon.cal_sec"), 0)
        local rm = run_dissector(dis22, s14, 46)
        check("R19 仅 GW_2022: 0x0014 无回退警告", warn_n(rm, W_MME[1], W_MME[2]), 0)
    end
    -- 两脚本同装、首选项未勾选(默认,按 GW_2022 解析):不回退(复核意见 1)
    if dis22 and hook then
        rawset(G22, "HPLC_GW2026_HDC20", hook)
        local rec = run_dissector(dis22, bcn, 45)
        check("R19 同装未选用 GW_2026: 信标无回退警告", warn_n(rec, W_ITEM[1], W_ITEM[2]), 0)
        check("R19 同装未选用 GW_2026: 不出 2.0 万年历字段", #field_vals(rec, "gw_2026.beacon.cal_sec"), 0)
        local rm = run_dissector(dis22, s14, 46)
        check("R19 同装未选用 GW_2026: 0x0014 无回退警告", warn_n(rm, W_MME[1], W_MME[2]), 0)
        rawset(G22, "HPLC_GW2026_HDC20", nil)
    end
    -- 选用 GW_2026(钩子可见 + 首选项勾选)
    if dis22 and hook and p26 then
        rawset(G22, "HPLC_GW2026_HDC20", hook)
        p26.prefs.hdc1_fallback = true
        local rec = run_dissector(dis22, bcn, 45)
        check("R19 信标: 0x06/0xC1 各一条回退警告(共 2)", warn_n(rec, W_ITEM[1], W_ITEM[2]), 2)
        check("R19 信标: 0x06 万年历秒数=305419896", field_vals(rec, "gw_2026.beacon.cal_sec")[1], 305419896)
        local tei = field_vals(rec, "gw_2026.beacon.proxy_tei")
        check("R19 信标: 0xC1 代理 TEI[1]=291", tei[1], 291)
        check("R19 信标: 0xC1 代理 TEI[2]=1110", tei[2], 1110)
        check("R19 信标: 0x03(1.0 已定义)仍按 1.0 解析 无线发现列表周期=10", field_vals(rec, "gw_2022.beacon.rfp.dl_period")[1], 10)
        -- 复核意见 4:BPCS FAIL 不回退
        local rb = run_dissector(dis22, bcn_bad, 45)
        check("R19 信标 BPCS FAIL: 无回退警告", warn_n(rb, W_ITEM[1], W_ITEM[2]), 0)
        check("R19 信标 BPCS FAIL: 不出 2.0 万年历字段", #field_vals(rb, "gw_2026.beacon.cal_sec"), 0)
        -- 复核意见 9:短 0xC1 后接 0x06,TEI 不越条目边界
        local rs = run_dissector(dis22, bcn_short_c1, 45)
        local ts = field_vals(rs, "gw_2026.beacon.proxy_tei")
        check("R19 短 0xC1(声明 3/容 2): 只出 2 个 TEI", #ts, 2)
        check("R19 短 0xC1: 截断 expert 一条", warn_n(rs, "代理角色条目截断", "Truncated proxy role item"), 1)
        check("R19 短 0xC1: 后续 0x06 万年历仍正确=305419896", field_vals(rs, "gw_2026.beacon.cal_sec")[1], 305419896)
        for i = #group_log, 1, -1 do group_log[i] = nil end
        local rm = run_dissector(dis22, s14, 46)
        check("R19 MMe 0x0014: 一条回退警告", warn_n(rm, W_MME[1], W_MME[2]), 1)
        check("R19 MMe 0x0014: 组代理 TEI=7", field_vals(rm, "gw_2026.mme.gc.proxy_tei")[1], 7)
        check("R19 MMe 0x0014: 组员 TEI=9", field_vals(rm, "gw_2026.mme.gc.tei")[1], 9)
        -- 复核意见 3:回退子树只覆盖 MMe 消息体(11B),不含 ICV/填充
        local glen
        for _, g in ipairs(group_log) do
            if g.label:find(W_MME[1], 1, true) or g.label:find(W_MME[2], 1, true) then glen = g.len end
        end
        check("R19 MMe 0x0014: 回退子树范围 = 消息体 11B(不含 ICV/填充)", glen, #b14)
        local rmb = run_dissector(dis22, s14_bad, 46)
        check("R19 MMe 0x0014 ICV FAIL: 无回退警告", warn_n(rmb, W_MME[1], W_MME[2]), 0)
        local r30 = run_dissector(dis22, s30, 46)
        check("R19 MMe 0x0030(两版均保留): 无回退警告", warn_n(r30, W_MME[1], W_MME[2]), 0)
        p26.prefs.hdc1_fallback = false
        rawset(G22, "HPLC_GW2026_HDC20", nil)
    end
end

print("\n== R20 代理角色条目(0xC1)TEI 循环以条目内容为界(复核意见 9,HDC2.0-4.2 表34) ==")
do
    -- gw_2026 原生 HDC 2.0 信标:0xC1 声明 3 个 TEI,内容仅 3B(容 2 个),其后紧接 0x06 万年历;
    -- 旧代码只按整帧长判界,第 3 个 TEI 读入 0x06 条目头字节
    local rec = run_dissector(dissector_fn, build_beacon({
        { etype = 0xC1, data = hex("03 236145") },
        { etype = 0x06, data = hex("78563412 f0debc9a") },
    }))
    local tei = field_vals(rec, "gw_2026.beacon.proxy_tei")
    check("R20 短 0xC1: 只出 2 个 TEI", #tei, 2)
    check("R20 短 0xC1: TEI[1]=291", tei[1], 291)
    check("R20 短 0xC1: TEI[2]=1110", tei[2], 1110)
    local nexp = 0
    for _, r in ipairs(rec) do
        if r.name == "expert" and (tostring(r.value):find("代理角色条目截断", 1, true)
            or tostring(r.value):find("Truncated proxy role item", 1, true)) then nexp = nexp + 1 end
    end
    check("R20 短 0xC1: 截断 expert 一条", nexp, 1)
    check("R20 短 0xC1: 后续 0x06 万年历=305419896", field_vals(rec, "gw_2026.beacon.cal_sec")[1], 305419896)
    -- 完整 0xC1(2 个 TEI,内容 4B)不报截断
    local rok = run_dissector(dissector_fn, build_beacon({ { etype = 0xC1, data = hex("02 236145") } }))
    check("R20 完整 0xC1: 2 个 TEI,无截断", #field_vals(rok, "gw_2026.beacon.proxy_tei"), 2)
end

-- 可选输出完整测试集到DLT_USER4 PCAP,便于真实tshark复核而非仅依赖桩。
local capture_path = os.getenv("GW2026_PCAP_OUT")
if capture_path then
    local out = assert(io.open(capture_path, "wb"))
    out:write(string.pack("<I4I2I2I4I4I4I4", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 151))
    for i, bytes in ipairs(capture_frames) do
        local parts = {}
        for _, b in ipairs(bytes) do parts[#parts+1] = string.char(b) end
        local raw = table.concat(parts)
        out:write(string.pack("<I4I4I4I4", i, 0, #raw, #raw), raw)
    end
    out:close()
    print("PCAP: " .. capture_path .. " (" .. #capture_frames .. " frames)")
end

print(string.format("\nRESULT: %s (%d/%d pass)", fails == 0 and "ALL PASS" or (fails .. " FAIL"), total - fails, total))
os.exit(fails == 0 and 0 or 1)
