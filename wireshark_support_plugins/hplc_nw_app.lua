--[[
hplc_nw_app.lua —— 南网应用层业务报文域公共模块(packet-nw_2021.lua / packet-nw_2026.lua 共用)

与 C++ src/protocol/common/nw_app_sdu.h + nw_meter_frame.h 同口径:
  · 帧长(业务报文头 PacketLen):大于实际载荷,或为 0 而其后有载荷 ⇒ 非法。
  · 业务扩展域(扩展域标识置位):域首 1B 长度 = 域内其余字节数(厂家编码 2B + 扩展数据,值 >= 2)。
    透传类业务按「头长 + 声明内容长度」精确得到业务报文域终点,扩展域须恰好占满其余字节;
    其他业务按尾部候选匹配,唯一候选才切分。定位失败 ⇒ 非法;候选不唯一 ⇒ 不切分、告警。
  · 透传类业务数据单元(SPLC 第5部分 表12/13/14/16/22/23/24/25/26/90/91):声明长度作内容边界,
    超出部分为「多余字节」;声明大于可用、声明为 0 而其后有字节、列表报文长度为 0、头不足 ⇒ 非法。
  · 内嵌电表帧(公共模块 hplc_meter_frame.lua):透传电表入口(数据透传至设备、并发抄读、透传至模块且
    业务代码 0x00)强制校验 —— 自动识别出的规约走声明路径(帧后多余字节、后续帧损坏标红),识别不出而以
    68H 起始按 645 结构选 645/698,其余「无法识别」标红;其他业务只收无失败字段的自动识别结果。
  · 公共模块 hplc_meter_frame.lua 缺失:透传电表入口给出错误节点,其他业务只显示原始数据。

用法(插件内):
  local nw_app = HPLC_NW_APP.new({ f = f, T = T, mac_to_str = mac_to_str, MF = mf_module, MF_err = err,
                                   add_span = add_span })
  nw_app.check_header(items, tvb, bid_defined)  -- 报文头固定取值核对(只告警)
  nw_app.region(tree, tvb, len_item, problems)   -- tvb 自通道控制信息起
API_VERSION 随对外接口变化递增;插件按版本号与所需函数校验(含 _G 缓存),不符按「模块未加载」处理。
]]

local M = { API_VERSION = 3 }

-- 类型/状态具名常量表(与 C++ nw_app_bid.h / nw_app_sdu.h 同名枚举同值同义;Lua 无枚举)
local NwAppPort = { Business = 0x11, Mgmt = 0x13 }              -- SPLC 第5部分 6.1 表1
local NwAppPacketId = { AppPacket = 0x0101 }                   -- SPLC 第5部分 6.2
local NwAppPacketType = { AckNack = 0x0, DataForward = 0x1, Command = 0x2,
    EventReport = 0x3, ReaderFrame = 0x4, BroadcastCmd = 0x5,
    DataSubscribe = 0x6, Test = 0xE, FactoryFrame = 0xF }      -- SPLC 第5部分 6.3.1.3 表7
local NwDataForwardBid = { ToDevice = 0x00, ToModule = 0x01,
    ConcurrentMeterReading = 0x02, InterStationComm = 0x03 }   -- SPLC 第5部分 表9
local NwReaderFrameBid = { CcoProtocol = 0x00, SerialForward = 0x01 }  -- SPLC 第5部分 表9
local NwEventReportBid = { MeterEvent = 0x00, PowerOnOff = 0x01, DeviceEvent = 0x02 }  -- SPLC 第5部分 表9
local NwTransDirection = { Downlink = 0, Uplink = 1 }          -- SPLC 第5部分 表8
local AppVersion = { Current = 1 }                             -- SPLC 第5部分 6.3 本版本固定 1
local BizCode = { Transparent645 = 0x00, PreciseTimeSync = 0x01,
    LoadCurveCollectStore = 0x02, ModuleMonitor = 0x12 }       -- SPLC 第5部分 表15
local DltFrameMarker = { Start = 0x68 }                        -- DL/T 645/698 起始符(表号未核实)
local Dlt645Version = { Unknown = 0 }                          -- 与 C++ Dlt645Version 同义
local RetryFlag = { NoRetry = 0, Retry = 1 }                   -- SPLC 第5部分 表22 配置字 D4/D5
local ResponseStateCode = { Normal = 0 }                       -- SPLC 第5部分 表24(9.3.2.4:0 正常应答)
local PowerEventType = { BitmapPowerOff = 1, AddressPowerOff = 3,
    AddressPowerOn = 4 }                                       -- BPLC-2 §9.6.3 表340/341

local function band(a, b)
    local r, p = 0, 1
    while a > 0 and b > 0 do
        if a % 2 == 1 and b % 2 == 1 then r = r + p end
        a, b, p = math.floor(a / 2), math.floor(b / 2), p * 2
    end
    return r
end

function M.new(ctx)
    local f, T, MF = ctx.f, ctx.T, ctx.MF
    local function TA(zh, en) return en end  -- 字段树节点名恒英文,中文留作注释
    local mac_to_str = ctx.mac_to_str
    -- 应用层地址字段:应用层小端传输,帧内低字节在前,显示高字节在前(与 C++ meter_addr_str 同口径);
    -- 链路层 MAC 按网络字节序传输,仍 mac_to_str 帧序显示
    local function meter_addr_to_str(tvb, off)
        return string.format("%02x:%02x:%02x:%02x:%02x:%02x",
            tvb(off + 5, 1):uint(), tvb(off + 4, 1):uint(), tvb(off + 3, 1):uint(),
            tvb(off + 2, 1):uint(), tvb(off + 1, 1):uint(), tvb(off, 1):uint())
    end
    -- 字节型字段跨物理块时按块分段添加(值与高亮都不含块间 PB 头/CRC);缺省退化为普通添加
    local add_span = ctx.add_span or function(tree, field, tvb, off, len) return tree:add(field, tvb(off, len)) end
    local span_segs = ctx.span_segs or function(_, off, len) return { { off, len } } end
    -- 带显示值的节点:范围跨物理块时首段挂本节点,其余各段作「跨块续段」子节点(高亮不含块间字节)
    local function add_val_span(tree, field, tvb, off, len, value)
        local segs = span_segs(tvb, off, len)
        local it = tree:add(field, tvb(segs[1][1], segs[1][2]), value)
        for i = 2, #segs do
            local tree_cont = it:add(field, tvb(segs[i][1], segs[i][2]), value)
            tree_cont:set_text(string.format(TA("跨块续段 [%dB]", "Continued Across PB [%dB]"), segs[i][2]))
        end
        return it
    end
    local O = {}

    local function u8t(tvb, off) return tvb(off, 1):uint() end
    local function le16(tvb, off) return u8t(tvb, off) + u8t(tvb, off + 1) * 256 end
    local function hex_txt(tvb, off, len)
        local t = {}
        for i = 0, len - 1 do t[#t + 1] = string.format("%02X", u8t(tvb, off + i)) end
        return table.concat(t, " ")
    end
    local function fail(item, text_zh, text_en, expert_zh, expert_en, problems, tag)
        item:append_text(T(text_zh, text_en))
        item:add_expert_info(PI_MALFORMED, PI_ERROR, T(expert_zh, expert_en))
        problems[#problems + 1] = tag
    end
    local function len_err_text(declared, actual)
        return T(string.format(" - 非法:声明 %d 大于实际可用 %d(帧截断) [FAIL]", declared, actual),
                 string.format(" - Illegal: declared %d > actual %d (truncated) [FAIL]", declared, actual))
    end
    local function warn(item, zh, en)
        item:append_text(" (" .. T(zh, en) .. ")")
        item:add_expert_info(PI_PROTOCOL, PI_WARN, T(zh, en))
    end
    -- 字节数标注(与 C++ nw_app_sdu.h 节点名「[NB]」同口径):文案「<名> [NB]」或「<名> [NB]: <值>」
    -- (只改显示文案,字段值/过滤值不变)
    local function sized(item, zh, en, n, value)
        item:set_text(string.format("%s [%dB]", TA(zh, en), n) .. (value and (": " .. value) or ""))
        return item
    end
    -- 原文 bytes 节点(报文内容/多余字节):按物理块分段同 add_span,每段「<名> [NB]: <本段 hex>」
    -- (N = 整段实际字节数,hex 大写空格分隔同 C++ MsgData/TrailingBytes),续段另注「跨块续段」;返回首段
    local function add_bytes_sized(tree, field, tvb, off, len, zh, en)
        local first
        for k, sg in ipairs(span_segs(tvb, off, len)) do
            local it = tree:add(field, tvb(sg[1], sg[2]))
            sized(it, zh, en, len, hex_txt(tvb, sg[1], sg[2])
                .. (k > 1 and string.format(T(" (跨块续段 %dB)", " (continued across PB, %dB)"), sg[2]) or ""))
            first = first or it
        end
        return first
    end
    -- 保留字段:非 0 告警(与 C++ nw_app_sdu.h warn_reserved 同口径)
    local function add_rsv(du, tvb, off, len, text, field, name)
        local it = du:add(field or f.app_fwd_rsv, tvb(off, len), text)
        it:set_text(string.format("%s [%db]: %s", name or TA("保留", "Reserved"), len * 8, text))
        local nz = false
        for i = 0, len - 1 do if u8t(tvb, off + i) ~= 0 then nz = true end end
        if nz then warn(it, "不符:保留位应为 0", "Mismatch: reserved bits should be 0") end
        return it
    end
    local function biz_code_name(code)
        if code == BizCode.Transparent645 then return T("透传 645 报文", "DL/T 645 passthrough")
        elseif code == BizCode.PreciseTimeSync then return T("精准对时", "Precise Time Sync")
        elseif code == BizCode.LoadCurveCollectStore then return T("负荷曲线采集与存储", "Load Curve Collection & Storage")
        elseif code == BizCode.ModuleMonitor then return T("模块监测", "Module Monitoring") end
        return TA("保留", "Reserved")
    end

    -- ── 电表帧节点助手(hplc_meter_frame.lua M.decode 的 A 参数):c = { tvb, n },偏移为 tvb 内绝对偏移 ──
    local A = {}
    function A.u8(c, off)
        if off < 0 or off >= c.n then return 0 end
        return c.tvb(off, 1):uint()
    end
    -- 节点名的比特位/字节数标注(与 C++ common/app_field_size.h annotate 逐字同口径):
    -- 无字节映射 / 已带「[Nb]」「[NB]」⇒ 不变;变长字节串(var)、值为空的分组节点、声明长度 > 8 字节
    -- ⇒「[NB]」(N = 实际覆盖字节数);其余定长字段 ⇒「[Nb]」(N = 声明字节数 × 8);插在已有单位括号之前
    function A.size_annot(name, value, len, l, var)
        if l == nil or l <= 0 or name:find("%[%d+[bB]%]") then return name end
        local sfx
        if var or value == nil or value == "" or (len or 0) > 8 then sfx = string.format("[%dB]", l)
        else sfx = string.format("[%db]", (len or 0) * 8) end
        if name:sub(-1) == "]" then
            local i = name:find(" [", 1, true)
            if i then return name:sub(1, i - 1) .. " " .. sfx .. name:sub(i) end
        end
        return name .. " " .. sfx
    end
    function A.add(list, c, name, value, off, len, lim, var)
        local e = (lim == nil or lim > c.n) and c.n or lim
        local l = math.min(len or 0, e - (off or 0))
        local n = { name = name, value = value, kids = {} }
        if off ~= nil and off >= 0 and l > 0 then n.off = off; n.len = l end
        n.name = A.size_annot(name, value, len, n.len, var)
        list[#list + 1] = n
        return #list
    end
    -- 变长字节串节点(数据域/APDU/信息域/校验结果/转发数据等,C++ Ops::addv):名标「[NB]」
    function A.addv(list, c, name, value, off, len, lim)
        return A.add(list, c, name, value, off, len, lim, true)
    end
    function A.err(list, i, why)
        local n = i and list[i]
        if n == nil then return end
        n.err = (n.err and (n.err .. "; ") or "") .. why
        if n.value == "" then n.value = why else n.value = n.value .. " (" .. why .. ")" end
    end
    function A.fmt(zh, en, ...) return string.format(T(zh, en), ...) end
    function A.req(v) return string.format(T("规约应为 %s", "Spec Requires %s"), v) end
    function A.num(v) return string.format("%d", v) end
    function A.hex(c, off, len)
        if off < 0 or len <= 0 or off >= c.n then return "" end
        local t = {}
        for i = 0, math.min(len, c.n - off) - 1 do t[#t + 1] = string.format("%02x", A.u8(c, off + i)) end
        return table.concat(t, " ")
    end
    function A.hexnum(v, digits) return string.format("0x%0" .. digits .. "x", v) end
    function A.hexb(v) return string.format("0x%02x", v) end
    function A.rhex(c, off, len)
        local t = {}
        for i = len - 1, 0, -1 do t[#t + 1] = string.format("%02x", A.u8(c, off + i)) end
        return table.concat(t)
    end
    function A.tail(list, c, name, off, lim)
        local e = (lim == nil or lim > c.n) and c.n or lim
        if off < 0 or off >= e then return nil end
        return A.add(list, c, name, A.hex(c, off, e - off), off, e - off, e, true)
    end
    function A.unparsed() return TA("未解析数据", "Unparsed Data") end
    function A.extra_name() return TA("多余字节", "Extra Bytes") end
    function A.dlen_why(declared, avail)
        return A.fmt("数据长度字段为 %d，实际剩余 %d 字节", "Data Length Field Is %d, but %d Bytes Remain", declared, avail)
    end

    local function has_err(nodes)
        for _, nd in ipairs(nodes) do
            if nd.err or has_err(nd.kids) then return true end
        end
        return false
    end
    local function render(tree, nodes, c, problems)
        for _, nd in ipairs(nodes) do
            local it
            if nd.off ~= nil and nd.len ~= nil and nd.len > 0 and nd.off + nd.len <= c.n then
                it = add_val_span(tree, f.app_mf_item, c.tvb, nd.off, nd.len, nd.value)
            else
                it = tree:add(f.app_mf_item, nd.value)
            end
            if nd.value ~= "" then it:set_text(nd.name .. ": " .. nd.value) else it:set_text(nd.name) end
            if nd.err then
                it:add_expert_info(PI_MALFORMED, PI_ERROR, nd.err)
                if not problems.meter_frame_fail then
                    problems.meter_frame_fail = true
                    problems[#problems + 1] = T("电表帧校验失败", "Meter Frame FAIL")
                end
            end
            if #nd.kids > 0 then render(it, nd.kids, c, problems) end
        end
    end
    local function add_group(tree, tvb, off, endp, value, kids, c, problems)
        local g = add_val_span(tree, f.app_mf, tvb, off, endp - off, value)
        g:set_text(string.format("MeterFrame [%dB]: %s", endp - off, value))
        render(g, kids, c, problems)
    end

    -- [off, endp) 内嵌电表帧;forced 见文件头。不加节点时返回 false(调用方保留原文 hex)
    function O.meter(tree, tvb, off, endp, problems, forced)
        if off >= endp then return false end
        local c = { tvb = tvb, n = math.min(endp, tvb:len()) }   -- 读取上界 = 声明边界(截断帧字段值不带出界外字节)
        local kids = {}
        if not MF then
            if not forced then return false end
            local i = A.add(kids, c, TA("转发帧解析", "Forwarded Frame Decoding"), "", off, endp - off, endp)
            A.err(kids, i, string.format(T("公共模块 hplc_meter_frame.lua 未加载，仅显示原始数据（%s）",
                "Shared Module hplc_meter_frame.lua Not Loaded, Showing Raw Data Only (%s)"), tostring(ctx.MF_err)))
            add_group(tree, tvb, off, endp, T("无法识别", "Not Recognized"), kids, c, problems)
            return true
        end
        local u8 = function(o) return A.u8(c, o) end
        local kind, _, q = MF.detect(u8, off, endp, MF.NONE, false, true)
        if not forced then
            if kind == MF.NONE then return false end
            MF.decode(A, T, kids, {}, nil, c, MF.NONE, off, endp, Dlt645Version.Unknown)
            if #kids == 0 or has_err(kids) then return false end
            add_group(tree, tvb, off, endp, MF.kind_name(kind), kids, c, problems)
            return true
        end
        local want = kind
        if want == MF.NONE and u8(q) == DltFrameMarker.Start then
            want = MF.is645(u8, q, endp) and MF.DLT645 or MF.DLT698
        end
        if want ~= MF.NONE then
            if kind ~= MF.NONE then
                A.add(kids, c, string.format(TA("识别为 %s", "Detected as %s"), MF.kind_name(kind)), "", off, endp - off, endp)
            end
            MF.decode(A, T, kids, {}, nil, c, want, off, endp, Dlt645Version.Unknown)
        end
        if want == MF.NONE or #kids == 0 then
            kids = {}
            local i = A.addv(kids, c, TA("转发数据", "Forward Data"), A.hex(c, off, endp - off), off, endp - off, endp)
            A.err(kids, i, T("未识别为电表帧(645/698/DLMS/Modbus)", "Not a Meter Frame (645/698/DLMS/Modbus)"))
            add_group(tree, tvb, off, endp, T("无法识别", "Not Recognized"), kids, c, problems)
            return true
        end
        add_group(tree, tvb, off, endp, MF.kind_name(want), kids, c, problems)
        return true
    end

    -- 透传家族(SPLC 第5部分 表9)与业务数据单元头长(含末尾 2B 声明长度)
    local function is_transparent(port, ptype, bid)
        return (ptype == NwAppPacketType.DataForward
                    and ((port == NwAppPort.Business
                          and (bid == NwDataForwardBid.ToDevice or bid == NwDataForwardBid.ConcurrentMeterReading))
                         or (port == NwAppPort.Mgmt
                             and (bid == NwDataForwardBid.ToModule or bid == NwDataForwardBid.InterStationComm))))
            or (ptype == NwAppPacketType.ReaderFrame and port == NwAppPort.Business
                and (bid == NwReaderFrameBid.CcoProtocol or bid == NwReaderFrameBid.SerialForward))
    end
    local function sdu_hdr(ptype, bid, dir)
        if ptype == NwAppPacketType.DataForward and bid == NwDataForwardBid.ConcurrentMeterReading then return (dir == NwTransDirection.Downlink) and 18 or 17 end
        if ptype == NwAppPacketType.ReaderFrame and bid == NwReaderFrameBid.CcoProtocol then return 4 end
        if ptype == NwAppPacketType.ReaderFrame and bid == NwReaderFrameBid.SerialForward then return 12 end
        return 16
    end

    -- 透传类业务数据单元 [region_off, region_end)
    function O.sdu(tree, tvb, region_off, region_end, ptype, bid, dir, problems)
        local hdr = sdu_hdr(ptype, bid, dir)
        local du_len = region_end - region_off
        local du = sized(tree:add(f.app_sdu, tvb(region_off, du_len), string.format("[%dB]", du_len)), "业务数据单元", "Service Data Unit", du_len)
        if du_len < hdr then
            -- 头不足:挂在声明长度字段上、无字节映射(与 C++「Forward Data Length/Message List Length/Message Length [16b]」叶节点同口径)
            local lf = (ptype == NwAppPacketType.ReaderFrame) and f.app_msg_len or ((ptype == NwAppPacketType.DataForward and bid == NwDataForwardBid.ConcurrentMeterReading) and f.app_list_len or f.app_fwd_len)
            local t = du:add(lf,
                T(string.format("非法:业务数据单元仅 %d B,不足头长 %d B(帧截断) [FAIL]", du_len, hdr),
                  string.format("Illegal: service data unit only %d B, header needs %d B (truncated) [FAIL]", du_len, hdr)))
            t:add_expert_info(PI_MALFORMED, PI_ERROR, T("业务数据单元头不完整", "Service data unit header truncated"))
            problems[#problems + 1] = T("长度非法", "Len FAIL")
            return
        end
        local code = (ptype == NwAppPacketType.DataForward and bid == NwDataForwardBid.ToModule) and u8t(tvb, region_off + 13) or 0xFF
        local forced = ptype == NwAppPacketType.DataForward and (bid == NwDataForwardBid.ToDevice or bid == NwDataForwardBid.ConcurrentMeterReading or (bid == NwDataForwardBid.ToModule and code == BizCode.Transparent645))
        local r = region_off
        if ptype == NwAppPacketType.ReaderFrame and bid == NwReaderFrameBid.CcoProtocol then
            -- SPLC 第5部分 表90 抄控器-CCO 协议: 协议类型+序号+报文长度
            du:add(f.app_reader_pt, tvb(r, 1), string.format("0x%02X", u8t(tvb, r)))
            du:add(f.app_reader_seq, tvb(r + 1, 1), string.format("%d", u8t(tvb, r + 1)))
        elseif ptype == NwAppPacketType.ReaderFrame and bid == NwReaderFrameBid.SerialForward then
            -- SPLC 第5部分 表91 数据透传串口转发: 协议类型+启动标志+波特率+序号+保留(3B)+报文长度
            local b1 = u8t(tvb, r + 1)
            du:add(f.app_reader_pt, tvb(r, 1), string.format("0x%02X", u8t(tvb, r)))
            du:add(f.app_reader_start, tvb(r + 1, 1), string.format("%d", band(b1, 0x01)))
            local rit = du:add(f.app_fwd_rsv, tvb(r + 1, 1), string.format("0x%02X", band(b1, 0xFE)))
            rit:set_text(string.format("%s [7b]: 0x%02X", TA("保留", "Reserved"), band(b1, 0xFE)))
            if band(b1, 0xFE) ~= 0 then warn(rit, "不符:保留位应为 0", "Mismatch: reserved bits should be 0") end
            local baud = 0
            for i = 0, 3 do baud = baud + u8t(tvb, r + 2 + i) * 2 ^ (8 * i) end
            du:add(f.app_reader_baud, tvb(r + 2, 4), string.format("%d", baud))
            du:add(f.app_reader_seq, tvb(r + 6, 1), string.format("%d", u8t(tvb, r + 6)))
            add_rsv(du, tvb, r + 7, 3, hex_txt(tvb, r + 7, 3))
        else
            -- 地址序:应用层源/目的地址(主节点、电表、站点间通信 STA)一律小端传输,反序显示
            du:add(f.app_fwd_src, tvb(r, 6), meter_addr_to_str(tvb, r))
            du:add(f.app_fwd_dst, tvb(r + 6, 6), meter_addr_to_str(tvb, r + 6))
            if ptype == NwAppPacketType.DataForward and bid == NwDataForwardBid.ConcurrentMeterReading then
                -- 配置字(SPLC 第5部分 表22)/应答状态(SPLC 第5部分 表24):保留原始字节父节点,并将有定义字段与低 4 位保留位独立展开。
                local b12 = u8t(tvb, r + 12)
                if dir == NwTransDirection.Downlink then
                    local cfg_item = du:add(f.app_cfg, tvb(r + 12, 1), string.format("0x%02X", b12))
                    local no_reply = math.floor(b12 / 0x10) % 2
                    local no_reply_item = cfg_item:add(f.app_cfg_unanswered, tvb(r + 12, 1))
                    no_reply_item:set_text(string.format("%s: %d - %s",
                        TA("未应答重试标志 [D4] [1b]", "No-Reply Retry Flag [D4] [1b]"), no_reply,
                        no_reply == RetryFlag.NoRetry and T("不重试", "No Retry") or T("重试", "Retry")))
                    local deny_retry = math.floor(b12 / 0x20) % 2
                    local deny_item = cfg_item:add(f.app_cfg_deny_retry, tvb(r + 12, 1))
                    deny_item:set_text(string.format("%s: %d - %s",
                        TA("否认重试标志 [D5] [1b]", "Denial Retry Flag [D5] [1b]"), deny_retry,
                        deny_retry == RetryFlag.NoRetry and T("不重试", "No Retry") or T("重试", "Retry")))
                    local max_retry = math.floor(b12 / 0x40)
                    local max_item = cfg_item:add(f.app_cfg_max_retry, tvb(r + 12, 1))
                    max_item:set_text(string.format("%s: %d",
                        TA("最大重试次数 [D6-D7] [2b]", "Maximum Retry Count [D6-D7] [2b]"), max_retry))
                    local reserved = band(b12, 0x0F)
                    local reserved_item = cfg_item:add(f.app_cfg_rsv0, tvb(r + 12, 1))
                    reserved_item:set_text(string.format("%s: 0x%04X",
                        T("RSV0 [D0-D3] [4b]", "RSV0 [D0-D3] [4b]"), reserved))
                    if reserved ~= 0 then
                        warn(reserved_item, "不符:保留位应为 0", "Mismatch: reserved bits should be 0")
                    end
                    du:add(f.app_intv, tvb(r + 13, 1), string.format("%d", u8t(tvb, r + 13)))
                    du:add(f.app_fwd_timeout, tvb(r + 14, 1), string.format("%d", u8t(tvb, r + 14)))
                    add_rsv(du, tvb, r + 15, 1, string.format("0x%02X", u8t(tvb, r + 15)), f.app_cfg_rsv1, "RSV1")
                else
                    local response_item = du:add(f.app_resp_state, tvb(r + 12, 1), string.format("0x%02X", b12))
                    local state = math.floor(b12 / 0x10)
                    local state_item = response_item:add(f.app_resp_code, tvb(r + 12, 1))
                    state_item:set_text(string.format("%s: %d%s",
                        TA("应答状态码 [D7-D4] [4b]", "Response State Code [D7-D4] [4b]"), state,
                        state == ResponseStateCode.Normal and (" - " .. T("正常应答", "Normal Response")) or ""))
                    local reserved = band(b12, 0x0F)
                    local reserved_item = response_item:add(f.app_resp_rsv0, tvb(r + 12, 1))
                    reserved_item:set_text(string.format("%s: 0x%04X",
                        T("RSV0 [D0-D3] [4b]", "RSV0 [D0-D3] [4b]"), reserved))
                    if reserved ~= 0 then
                        warn(reserved_item, "不符:保留位应为 0", "Mismatch: reserved bits should be 0")
                    end
                    if state ~= ResponseStateCode.Normal then
                        warn(state_item, "不符:应答状态码非 0；规约仅说明 0 为正常应答",
                             "Nonzero response status; the spec only identifies 0 as a normal response")
                    end
                    add_rsv(du, tvb, r + 13, 2, hex_txt(tvb, r + 13, 2), f.app_resp_rsv1, "RSV1")
                end
            elseif ptype == NwAppPacketType.DataForward and bid == NwDataForwardBid.ToModule then
                add_rsv(du, tvb, r + 12, 1, string.format("0x%02X", u8t(tvb, r + 12)))
                du:add(f.app_biz_code, tvb(r + 13, 1), string.format("0x%02X - %s", code, biz_code_name(code)))
            elseif dir == NwTransDirection.Downlink then
                du:add(f.app_fwd_timeout, tvb(r + 12, 1), string.format("%d", u8t(tvb, r + 12)))
                add_rsv(du, tvb, r + 13, 1, string.format("0x%02X", u8t(tvb, r + 13)))
            else
                add_rsv(du, tvb, r + 12, 2, hex_txt(tvb, r + 12, 2))
            end
        end
        -- 声明长度(转发数据/报文/报文列表对象) vs 实际可用;声明即内容边界
        local declared = le16(tvb, r + hdr - 2)
        local c_off = r + hdr
        local c_avail = region_end - c_off
        local len_field = (ptype == NwAppPacketType.ReaderFrame) and f.app_msg_len or ((ptype == NwAppPacketType.DataForward and bid == NwDataForwardBid.ConcurrentMeterReading) and f.app_list_len or f.app_fwd_len)
        local len_item = du:add(len_field, tvb(r + hdr - 2, 2), string.format("%d", declared))
        if declared > c_avail then
            len_item:append_text(len_err_text(declared, c_avail))
            len_item:add_expert_info(PI_MALFORMED, PI_ERROR, T("声明长度大于实际可用", "Declared length exceeds actual data"))
            problems[#problems + 1] = T("长度非法", "Len FAIL")
        elseif declared == 0 and c_avail > 0 then
            fail(len_item, string.format(" - 非法:声明长度为 0,其后有 %d B [FAIL]", c_avail),
                 string.format(" - Illegal: declared length 0, %d B follow [FAIL]", c_avail),
                 "声明长度为 0 但其后有数据", "Declared length is 0 but data follows", problems, T("长度非法", "Len FAIL"))
        end
        local c_end = c_off + math.min(declared, c_avail)
        local c_len = c_end - c_off
        local function add_trailing()
            if c_end < region_end then
                add_bytes_sized(du, f.app_trailing, tvb, c_end, region_end - c_end, "多余字节", "Extra Bytes")
            end
        end
        if ptype == NwAppPacketType.DataForward and bid == NwDataForwardBid.ConcurrentMeterReading then
            -- 报文列表对象(SPLC 第5部分 表23): 报文条数 + n×[16b(低 12 位=报文长度)+报文内容]
            local obj
            if c_len > 0 then
                obj = du:add(f.app_list, tvb(c_off, c_len), string.format("[%dB]", c_len))
            else
                obj = du:add(f.app_list, "[0B]")   -- 零长:不带字节范围
            end
            sized(obj, "报文列表对象(SPLC 第5部分 表23)", "Message List Object (SPLC Part 5 Table 23)", c_len)
            if c_len < 1 then add_trailing() return end
            local cnt = u8t(tvb, c_off)
            local cnt_item = obj:add(f.app_msg_cnt, tvb(c_off, 1), string.format("%d", cnt))
            local p = c_off + 1
            local got = 0
            for _ = 1, cnt do
                if p + 2 > c_end then break end
                got = got + 1
                local eraw = le16(tvb, p)
                local elen = band(eraw, 0x0FFF)
                local d_avail = c_end - (p + 2)
                local show = math.min(elen, math.max(d_avail, 0))
                local ent = obj:add(f.app_msg_len, tvb(p, 2), string.format("%d", elen))
                -- SPLC 第5部分 表23:D15~D12 保留、D11~D0 报文长度 ⇒ 12b(SPLC 第5部分 表90 与表91 报文长度为 16b,见字段名;C++「MsgLen [12b]」同口径)
                ent:set_text(string.format("%s [12b]: %d", TA("报文长度", "Message Length"), elen))
                if elen > d_avail then
                    ent:append_text(len_err_text(elen, math.max(d_avail, 0)))
                    ent:add_expert_info(PI_MALFORMED, PI_ERROR, T("报文长度大于实际可用", "Message length exceeds actual data"))
                    problems[#problems + 1] = T("报文长度非法", "MsgLen FAIL")
                elseif elen == 0 then
                    fail(ent, " - 非法:报文长度为 0 [FAIL]", " - Illegal: message length is 0 [FAIL]",
                         "报文长度为 0", "Message length is 0", problems, T("报文长度非法", "MsgLen FAIL"))
                end
                if eraw >= 0x1000 then   -- 16b 中高 4 位保留
                    local h = string.format("%X", math.floor(eraw / 0x1000))
                    warn(ent, "不符:高 4 位保留应为 0(0x" .. h .. ")", "Mismatch: upper 4 reserved bits should be 0 (0x" .. h .. ")")
                end
                if show > 0 and not O.meter(ent, tvb, p + 2, p + 2 + show, problems, true) then
                    add_bytes_sized(ent, f.app_msg_data, tvb, p + 2, show, "报文内容", "Message Content")
                end
                p = p + 2 + show
            end
            if got < cnt then   -- 报文条数大于列表内实际能容纳的条目
                fail(cnt_item, string.format(" - 非法:报文条数 %d 大于实际 %d [FAIL]", cnt, got),
                     string.format(" - Illegal: message count %d > actual %d [FAIL]", cnt, got),
                     "报文条数大于实际", "Message count exceeds actual", problems, T("报文条数非法", "MsgCount FAIL"))
            end
            if p < c_end then   -- 声明条数解析完后列表内仍有剩余字节
                local rest = c_end - p
                local it = add_bytes_sized(obj, f.app_trailing, tvb, p, rest, "多余字节", "Extra Bytes")
                fail(it, string.format(" - 非法:报文条数之外仍有 %d B [FAIL]", rest),
                     string.format(" - Illegal: %d B remain after the declared messages [FAIL]", rest),
                     "报文条数之外仍有剩余字节", "Bytes remain after the declared messages", problems,
                     T("列表剩余字节", "ListRemainder FAIL"))
            end
            add_trailing()
            return
        end
        if c_len > 0 and not O.meter(du, tvb, c_off, c_end, problems, forced) then
            add_bytes_sized(du, f.app_msg_data, tvb, c_off, c_len, "报文内容", "Message Content")
        end
        add_trailing()
    end

    -- 通道控制信息与业务报文头固定取值核对(与 C++ nw_app_sdu.h check_header 同口径),不符只告警。
    -- it = { port, pid, rsv, ctrl_rsv0/ctrl_rsv8(按标准版本号择一组), ver, bid }:插件添加的树节点;bid_defined = 表9 有释义
    function O.check_header(it, tvb, bid_defined)
        if tvb:len() < 12 then return end
        local port = u8t(tvb, 0)
        local ptype = u8t(tvb, 4) % 16
        if port ~= NwAppPort.Business and port ~= NwAppPort.Mgmt then
            warn(it.port, "不符:报文端口号应为 0x11 或 0x13", "Mismatch: port number should be 0x11 or 0x13")
        end
        if le16(tvb, 1) ~= NwAppPacketId.AppPacket then
            warn(it.pid, "不符:应用层报文标识符固定为 0x0101", "Mismatch: application packet ID is fixed at 0x0101")
        end
        if u8t(tvb, 3) ~= 0 then warn(it.rsv, "不符:保留位应为 0", "Mismatch: reserved bits should be 0") end
        -- 控制域保留位按标准版本号处理:ctrl_rsv8 = 双模第2部分 表274 D11~D4 [8b];
        -- ctrl_rsv0 = SPLC 第5部分 表3 D7~D4;未知版本按双模第2部分 表274 的 BPLC 布局检查 D11~D4。
        if it.ctrl_rsv8 and (math.floor(u8t(tvb, 4) / 16) ~= 0 or u8t(tvb, 5) % 16 ~= 0) then
            warn(it.ctrl_rsv8, "不符:保留位应为 0", "Mismatch: reserved bits should be 0")
        end
        if it.ctrl_rsv0 and math.floor(u8t(tvb, 4) / 16) ~= 0 then
            warn(it.ctrl_rsv0, "不符:保留位应为 0", "Mismatch: reserved bits should be 0")
        end
        if u8t(tvb, 7) ~= AppVersion.Current then
            warn(it.ver, "不符:本版本应用版本号固定为 1", "Mismatch: application version is fixed at 1")
        end
        if not bid_defined and ptype < NwAppPacketType.Test then
            warn(it.bid, "不符:SPLC 第5部分 表9 未定义此端口号、帧类型与业务标识组合",
                 "Mismatch: port / frame type / business ID combination not defined in SPLC Part 5 Table 9")
        end
    end

    -- 业务报文头之后:帧长校验 → 业务扩展域 → 透传业务数据单元 / 其他业务电表帧
    function O.region(tree, tvb, len_item, problems)
        if tvb:len() < 12 then return end
        local port = u8t(tvb, 0)
        local ptype = u8t(tvb, 4) % 16
        local ext_flag = math.floor(u8t(tvb, 5) / 16) % 2
        local dir = math.floor(u8t(tvb, 5) / 128)
        local bid = u8t(tvb, 6)
        local pkt_len = le16(tvb, 10)
        local avail = tvb:len() - 12
        if pkt_len > avail then
            fail(len_item, string.format(" - 非法:帧长 %d 大于实际 %d(帧截断) [FAIL]", pkt_len, avail),
                 string.format(" - Illegal: declared %d > actual %d (truncated) [FAIL]", pkt_len, avail),
                 "帧长(表2)大于实际载荷", "Packet length (Table 2) exceeds actual payload", problems,
                 T("帧长非法", "PacketLen FAIL"))
        end
        if pkt_len == 0 then
            if avail > 0 then
                fail(len_item, string.format(" - 非法:帧长为 0,其后有 %d B 载荷 [FAIL]", avail),
                     string.format(" - Illegal: packet length 0, %d B payload follow [FAIL]", avail),
                     "帧长为 0 但其后有载荷", "Packet length is 0 but payload follows", problems,
                     T("帧长非法", "PacketLen FAIL"))
            end
            return
        end
        local region_end = 12 + math.min(pkt_len, avail)
        local region_ok = pkt_len <= avail
        local fwd = is_transparent(port, ptype, bid)
        if ext_flag == 1 then
            local pkt_end = region_end
            local function ext_ok(pos, v)
                sized(add_val_span(tree, f.app_ext, tvb, pos, v + 1, hex_txt(tvb, pos, v + 1)),
                      "业务扩展域", "Extended Domain", v + 1, hex_txt(tvb, pos, v + 1))
                region_end = pos
            end
            local function ext_fail(zh, en)
                local it = tree:add(f.app_ext, T(zh, en))
                region_ok = false
                it:add_expert_info(PI_MALFORMED, PI_ERROR, T("业务扩展域定位失败", "Extended domain not located"))
                problems[#problems + 1] = T("扩展域非法", "ExtDomain FAIL")
            end
            if fwd then
                local hdr = sdu_hdr(ptype, bid, dir)
                if pkt_end - 12 >= hdr then
                    local biz_end = 12 + hdr + le16(tvb, 12 + hdr - 2)
                    if biz_end >= pkt_end then
                        ext_fail("非法:扩展域标识置位,但业务报文域已占满帧长 [FAIL]",
                                 "Illegal: extension flag set, but business data fills the packet length [FAIL]")
                    else
                        local v = u8t(tvb, biz_end)
                        if v >= 2 and biz_end + 1 + v == pkt_end then
                            ext_ok(biz_end, v)
                        else
                            ext_fail(string.format("非法:扩展域长度字节 %d 与剩余 %d B 不符 [FAIL]", v, pkt_end - biz_end - 1),
                                     string.format("Illegal: extension length byte %d does not match remaining %d B [FAIL]",
                                                   v, pkt_end - biz_end - 1))
                        end
                    end
                end
            else
                local found, pos0, v0 = 0, nil, nil
                for v = 2, math.min(255, pkt_end - 13) do
                    local pos = pkt_end - 1 - v
                    if u8t(tvb, pos) == v then
                        found = found + 1
                        if found == 1 then pos0, v0 = pos, v end
                    end
                end
                if found == 1 then
                    ext_ok(pos0, v0)
                elseif found == 0 then
                    ext_fail("非法:扩展域标识置位,但尾部无匹配的扩展域长度字节 [FAIL]",
                             "Illegal: extension flag set, but no matching length byte at tail [FAIL]")
                else
                    local it = tree:add(f.app_ext, string.format(T("位置不唯一(%d 处候选),按业务报文域整段处理",
                        "Position ambiguous (%d candidates), whole region treated as business data"), found))
                    it:add_expert_info(PI_MALFORMED, PI_WARN, T("业务扩展域位置不唯一", "Extended domain position ambiguous"))
                end
            end
        end
        if region_end <= 12 then return end
        if fwd then
            O.sdu(tree, tvb, 12, region_end, ptype, bid, dir, problems)
        else
            O.meter(tree, tvb, 12, region_end, problems, false)
        end
        -- 停上电事件上报(表9 主动上报:0x13 端口 + 帧类型 3 + BID 0x01):帧长非法/扩展域定位失败不解体
        if region_ok and port == NwAppPort.Mgmt and ptype == NwAppPacketType.EventReport and bid == NwEventReportBid.PowerOnOff and f.app_pe then
            O.power_event(tree, tvb, 12, region_end, problems)
        end
    end

    -- 停上电事件上报体(BPLC-2 §9.6.3 表340 位图 / 表341 地址),[off, endp) 为业务报文域;
    -- 与 C++ parse_power_on_off 同口径:体 < 3B 或事件类型非 1/3/4 不解;位图起始 TEI 非法(0 或 > 4095)
    -- 不展开位图;地址方式电表个数大于体内完整表项数 ⇒ 标红,只解完整表项
    function O.power_event(tree, tvb, off, endp, problems)
        local blen = endp - off
        if blen < 3 then return end
        local ev = u8t(tvb, off)
        if ev ~= PowerEventType.BitmapPowerOff and ev ~= PowerEventType.AddressPowerOff and ev ~= PowerEventType.AddressPowerOn then return end
        local g = sized(add_val_span(tree, f.app_pe, tvb, off, blen, string.format("[%dB]", blen)), "停上电事件", "Power On/Off Event", blen)
        g:add(f.app_pe_type, tvb(off, 1), ev)
        if ev == PowerEventType.BitmapPowerOff then
            local start = le16(tvb, off + 1)
            g:add(f.app_pe_start, tvb(off + 1, 2), start)
            if start == 0 or start > 4095 then return end
            for i = 0, blen - 4 do
                local b = u8t(tvb, off + 3 + i)
                for j = 0, 7 do
                    if b ~= 0 and math.floor(b / 2 ^ j) % 2 == 1 then
                        local tei = start + 8 * i + j
                        if tei > 0 and tei <= 4095 then
                            g:add(f.app_pe_tei, tvb(off + 3 + i, 1),
                                string.format(T("TEI=%d(位图第 %d 字节)", "TEI=%d (bitmap byte %d)"), tei, i))
                        end
                    end
                end
            end
            return
        end
        local cnt = le16(tvb, off + 1)
        local cit = g:add(f.app_pe_cnt, tvb(off + 1, 2), cnt)
        local fit = math.floor((blen - 3) / 7)
        if cnt > fit then
            fail(cit, string.format(" - 非法:电表个数 %d 大于实际 %d [FAIL]", cnt, fit),
                 string.format(" - Illegal: meter count %d > actual %d [FAIL]", cnt, fit),
                 "电表个数大于实际", "Meter count exceeds actual", problems, T("电表个数非法", "MeterCount FAIL"))
        end
        for i = 0, math.min(cnt, fit) - 1 do
            local p = off + 3 + 7 * i
            local m = add_val_span(g, f.app_pe_meter, tvb, p, 7, string.format("[%d]", i))
            m:set_text(string.format("%s[%d] [7B]", TA("电表", "Meter"), i))   -- C++「Meter[i] [7B]」同口径
            m:add(f.app_pe_addr, tvb(p, 6), meter_addr_to_str(tvb, p))  -- 电表地址低字节在前,反序显示
            m:add(f.app_pe_state, tvb(p + 6, 1), u8t(tvb, p + 6))
        end
    end

    return O
end

return M
