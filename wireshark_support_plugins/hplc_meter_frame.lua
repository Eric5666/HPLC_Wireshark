--[[
    hplc_meter_frame.lua
    电表/采集类规约帧识别、校验与字段树(packet-gw_2022.lua / packet-gw_2026.lua 共用)
    与 C++ src/protocol/common/meter_frame.h + meter_frame_tree.h 逐字段同口径。

    不是独立 dissector:由 packet-gw_2022.lua / packet-gw_2026.lua 从同一目录 dofile 加载,
    结果缓存在 _G.HPLC_METER_FRAME(两个插件共用一份,不重复加载)。本文件必须与插件放在同一目录;
    缺失时插件仍可加载,转发数据只显示 hex 并给出错误节点。

    API(字节访问 u8 = function(off) 返回 0-255,越界返回 0;偏移均为相对载荷起点的下标):
      M.NONE / M.DLT645 / M.DLT698 / M.MODBUS / M.DLMS   帧规约种类(MODBUS/DLMS 预留,未实现)
      M.fcs16_698(u8, off, len)            CRC-16/PPP(698 HCS/FCS)
      M.cs645(u8, off, len)                645 CS(字节和 mod 256)
      M.fe_count(u8, p, e)                 前导 0xFE 个数
      M.is645(u8, p, e)                    645 帧结构(第 1、8 字节为 0x68)
      M.find698_last(u8, p, e, need_hcs)   698 结束符位置,不像返回 -1
      M.detect(u8, p, e, want, follow)     识别一帧 ⇒ kind, fe, start, last
      M.decode(A, T, kids, out, ip, c, want, off, e)
                                           按解析器节点助手 A(add/err/tail/hex/rhex/hexnum/hexb/num/req/
                                           dlen_why/fmt/unparsed/extra_name/u8)与双语函数 T 出字段树

    纯算术实现(不依赖 bit/bit32/原生位运算符),兼容 Lua 5.1-5.4。
]]

local M = { API_VERSION = 1 }

M.NONE, M.DLT645, M.DLT698, M.MODBUS, M.DLMS = 0, 1, 2, 3, 4

local function bxor(a, b)
    local r, p = 0, 1
    while a > 0 or b > 0 do
        local ba, bb = a % 2, b % 2
        if ba ~= bb then r = r + p end
        a, b, p = math.floor(a / 2), math.floor(b / 2), p * 2
    end
    return r
end

function M.fcs16_698(u8, off, len)
    local fcs = 0xFFFF
    for i = 0, len - 1 do
        fcs = bxor(fcs, u8(off + i))
        for _ = 1, 8 do
            if fcs % 2 == 1 then fcs = bxor(math.floor(fcs / 2), 0x8408) else fcs = math.floor(fcs / 2) end
        end
    end
    return bxor(fcs, 0xFFFF)
end

function M.cs645(u8, off, len)
    local sum = 0
    for i = off, off + len - 1 do sum = sum + u8(i) end
    return sum % 256
end

function M.fe_count(u8, p, e)
    local k = 0
    while p + k < e and u8(p + k) == 0xFE do k = k + 1 end
    return k
end

function M.is645(u8, p, e)
    return p + 7 < e and u8(p) == 0x68 and u8(p + 7) == 0x68
end

function M.find698_last(u8, p, e, need_hcs)
    if p + 3 > e or u8(p) ~= 0x68 then return -1 end
    local lraw = u8(p + 1) + u8(p + 2) * 256
    local flen = (lraw % 16384) * ((math.floor(lraw / 16384) % 2 == 1) and 1024 or 1)
    local last = p + 1 + flen
    if flen < 3 or last >= e or u8(last) ~= 0x16 then return -1 end
    if not need_hcs then return last end
    local alen = u8(p + 4) % 16 + 1
    local hcs = p + 6 + alen
    if hcs + 4 > last then return -1 end
    if u8(hcs) + u8(hcs + 1) * 256 ~= M.fcs16_698(u8, p + 1, hcs - (p + 1)) then return -1 end
    return last
end

-- 识别一帧:want = 声明规约(NONE/预留 ⇒ 不识别);follow = true 为后续帧(只认 want,698 须 HCS 正确)
-- 返回 kind, fe(前导 FE 个数), start(帧首), last(698 结束符位置,其他 -1)
function M.detect(u8, p, e, want, follow)
    if want ~= M.DLT645 and want ~= M.DLT698 then return M.NONE, 0, p, -1 end
    local k = M.fe_count(u8, p, e)
    local q = p + k
    local kind, last = M.NONE, -1
    if follow then
        if want == M.DLT645 then
            if M.is645(u8, q, e) then kind = M.DLT645 end
        else
            last = M.find698_last(u8, q, e, true)
            if last >= 0 then kind = M.DLT698 end
        end
        return kind, k, q, (kind == M.DLT698) and last or -1
    end
    if want == M.DLT645 and M.is645(u8, q, e) then kind = M.DLT645
    else
        if want == M.DLT698 then
            last = M.find698_last(u8, q, e, true)
            if last < 0 then last = M.find698_last(u8, q, e, false) end
            if last >= 0 then kind = M.DLT698 end
        end
        if kind == M.NONE then
            last = M.find698_last(u8, q, e, true)
            if last >= 0 then kind = M.DLT698 elseif M.is645(u8, q, e) then kind = M.DLT645 end
        end
    end
    return kind, k, q, (kind == M.DLT698) and last or -1
end

function M.kind_name(kind)
    if kind == M.DLT645 then return "DL/T 645" end
    if kind == M.DLT698 then return "DL/T 698.45" end
    return ""
end

-- ---------------- 字段树(与 C++ meter_frame_tree.h 同口径) ----------------
local function trunc(A, T, fr, c, off, e, need, got)
    local i = A.tail(fr, c, A.unparsed(), off, e)
    if i then
        A.err(fr, i, A.fmt("帧不完整：需要 %d 字节，实际 %d 字节", "Incomplete Frame: Needs %d Bytes, Got %d", need, got))
    end
end

local function f645(A, T, u8, fr, c, p, e)
    A.add(fr, c, T("起始符", "Start Byte"), A.hexb(0x68), p, 1, e)
    A.add(fr, c, T("地址域 A0-A5", "Address A0-A5"), A.rhex(c, p + 1, 6), p + 1, 6, e)
    A.add(fr, c, T("起始符", "Start Byte"), A.hexb(0x68), p + 7, 1, e)
    if p + 10 > e then trunc(A, T, fr, c, p + 8, e, 12, e - p); return e end
    A.add(fr, c, T("控制码 C", "Control Code C"), A.hexb(u8(p + 8)), p + 8, 1, e)
    local L = u8(p + 9)
    local il = A.add(fr, c, T("数据长度 L", "Data Length L"), A.num(L), p + 9, 1, e)
    local rem = e - (p + 10)
    if L + 2 > rem then
        A.err(fr, il, A.dlen_why(L, math.max(0, rem - 2)))
        A.tail(fr, c, T("数据域(+33H)", "Data Field (+33H)"), p + 10, e)
        return e
    end
    local ok = true
    if L > 0 then A.add(fr, c, T("数据域(+33H)", "Data Field (+33H)"), A.hex(c, p + 10, L), p + 10, L, e) end
    local sum = M.cs645(u8, p, 10 + L)
    local cs = u8(p + 10 + L)
    local ics = A.add(fr, c, T("校验码 CS", "Checksum CS"), A.hexb(cs), p + 10 + L, 1, e)
    if cs ~= sum then
        A.err(fr, ics, string.format(T("CS 计算值 %s，帧中 %s", "CS Calculated %s, Frame Has %s"), A.hexb(sum), A.hexb(cs)))
        ok = false
    end
    local en = u8(p + 11 + L)
    local ie = A.add(fr, c, T("结束符", "End Byte"), A.hexb(en), p + 11 + L, 1, e)
    if en ~= 0x16 then A.err(fr, ie, A.req("0x16")); ok = false end
    if ok then A.add(fr, c, T("校验结果", "Check Result"), T("校验正确", "Check Passed"), p, 12 + L, e) end
    return p + 12 + L
end

local function f698(A, T, u8, fr, c, p, last)
    local e = last + 1
    A.add(fr, c, T("起始符", "Start Byte"), A.hexb(0x68), p, 1, e)
    local lraw = u8(p + 1) + u8(p + 2) * 256
    local lv
    if math.floor(lraw / 16384) % 2 == 1 then lv = string.format("%d KB", lraw % 16384)
    else lv = string.format(T("%d 字节", "%d Bytes"), lraw % 16384) end
    A.add(fr, c, T("长度域 L", "Length Field L"), lv, p + 1, 2, e)
    if p + 5 > last then trunc(A, T, fr, c, p + 3, e, 12, e - p); return e end
    A.add(fr, c, T("控制域 C", "Control Field C"), A.hexb(u8(p + 3)), p + 3, 1, e)
    local af = u8(p + 4)
    local alen = af % 16 + 1
    A.add(fr, c, T("地址特征 AF", "Address Flag AF"), A.hexb(af) .. string.format(
        T(" (地址类型 %d，逻辑地址 %d，地址长度 %d)", " (Address Type %d, Logical Address %d, Address Length %d)"),
        math.floor(af / 64) % 4, math.floor(af / 16) % 4, alen), p + 4, 1, e)
    local hcs = p + 6 + alen
    if hcs + 4 > last then trunc(A, T, fr, c, p + 5, e, 12 + alen - 1, e - p); return e end
    A.add(fr, c, T("服务器地址 SA", "Server Address SA"), A.rhex(c, p + 5, alen), p + 5, alen, e)
    A.add(fr, c, T("客户机地址 CA", "Client Address CA"), A.hexb(u8(p + 5 + alen)), p + 5 + alen, 1, e)
    local ok = true
    local hrx = u8(hcs) + u8(hcs + 1) * 256
    local hcalc = M.fcs16_698(u8, p + 1, hcs - (p + 1))
    local ih = A.add(fr, c, T("帧头校验 HCS", "Header Check HCS"), A.hexnum(hrx, 4), hcs, 2, e)
    if hrx ~= hcalc then
        A.err(fr, ih, string.format(T("HCS 计算值 %s，帧中 %s", "HCS Calculated %s, Frame Has %s"), A.hexnum(hcalc, 4), A.hexnum(hrx, 4)))
        ok = false
    end
    local fcs = last - 2
    if fcs > hcs + 2 then
        A.add(fr, c, T("用户数据 APDU", "User Data APDU"), A.hex(c, hcs + 2, fcs - hcs - 2), hcs + 2, fcs - hcs - 2, e)
    end
    local frx = u8(fcs) + u8(fcs + 1) * 256
    local fcalc = M.fcs16_698(u8, p + 1, fcs - (p + 1))
    local iF = A.add(fr, c, T("帧校验 FCS", "Frame Check FCS"), A.hexnum(frx, 4), fcs, 2, e)
    if frx ~= fcalc then
        A.err(fr, iF, string.format(T("FCS 计算值 %s，帧中 %s", "FCS Calculated %s, Frame Has %s"), A.hexnum(fcalc, 4), A.hexnum(frx, 4)))
        ok = false
    end
    A.add(fr, c, T("结束符", "End Byte"), A.hexb(0x16), last, 1, e)
    if ok then A.add(fr, c, T("校验结果", "Check Result"), T("校验正确", "Check Passed"), p, e - p, e) end
    return e
end

-- 转发数据 [off, e) 按声明规约 want 校验,字段挂到 kids;out[ip] 为规约类型节点(不符时标红)
function M.decode(A, T, kids, out, ip, c, want, off, e)
    if want ~= M.DLT645 and want ~= M.DLT698 then return end
    local u8 = function(o) return A.u8(c, o) end
    local decl = M.kind_name(want)
    local p, kind = off, M.NONE
    local frames, spans = {}, {}
    while p < e do
        local follow = kind ~= M.NONE
        local fk, k, q, last = M.detect(u8, p, e, follow and kind or want, follow)
        if not follow then
            if fk == M.NONE then
                A.err(out, ip, string.format(T("声明 %s，实际帧结构无法识别", "Declared %s, Frame Structure Not Recognized"), decl))
                return
            end
            if fk ~= want then
                A.err(out, ip, string.format(T("声明 %s，实际帧结构为 %s", "Declared %s, Actual Frame Structure Is %s"),
                    decl, M.kind_name(fk)))
            end
            kind = fk
        elseif fk == M.NONE then
            local tl = {}
            local i = A.tail(tl, c, A.extra_name(), p, e)
            if i then A.err(tl, i, A.fmt("帧后多出 %d 字节", "%d Extra Bytes After Frame", e - p)) end
            frames[#frames + 1] = tl
            spans[#spans + 1] = false
            break
        end
        local fr = {}
        if k > 0 then A.add(fr, c, string.format(T("前导 FE×%d", "Preamble FE×%d"), k), A.hex(c, p, k), p, k, e) end
        local fe
        if fk == M.DLT645 then fe = f645(A, T, u8, fr, c, q, e) else fe = f698(A, T, u8, fr, c, q, last) end
        frames[#frames + 1] = fr
        spans[#spans + 1] = { p, fe - p }
        p = fe
    end
    local real = 0
    for _, s in ipairs(spans) do if s then real = real + 1 end end
    for i, fr in ipairs(frames) do
        if real <= 1 or not spans[i] then
            for _, nd in ipairs(fr) do kids[#kids + 1] = nd end
        else
            local g = A.add(kids, c, string.format(T("第%d帧", "Frame %d"), i), "", spans[i][1], spans[i][2], e)
            kids[g].kids = fr
        end
    end
end

return M
