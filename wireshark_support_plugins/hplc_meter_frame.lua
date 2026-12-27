--[[
    hplc_meter_frame.lua
    电表/采集类规约帧识别、校验与字段树(packet-gw_2022.lua / packet-gw_2026.lua / packet-nw_2021.lua / packet-nw_2026.lua 共用)
    与 C++ src/protocol/common/meter_frame.h + meter_frame_tree.h 逐字段同口径。

    不是独立 dissector:由 packet-gw_2022.lua / packet-gw_2026.lua / packet-nw_2021.lua / packet-nw_2026.lua
    从同一目录 dofile 加载,结果缓存在 _G.HPLC_METER_FRAME(各插件共用一份,不重复加载)。本文件必须与插件放在同一目录;
    缺失时插件仍可加载,转发数据只显示 hex 并给出错误节点。

    API(字节访问 u8 = function(off) 返回 0-255,越界返回 0;偏移均为相对载荷起点的下标):
      M.NONE / M.DLT645 / M.DLT698 / M.MODBUS / M.DLMS / M.DLMS_WRAPPER
                                           帧规约种类(DLMS = DLMS/COSEM HDLC,DLMS_WRAPPER = IEC 62056-47)
      M.fcs16_698(u8, off, len)            CRC-16/PPP(698 HCS/FCS)
      M.cs645(u8, off, len)                645 CS(字节和 mod 256)
      M.fe_count(u8, p, e)                 前导 0xFE 个数
      M.is645(u8, p, e)                    645 帧结构(第 1、8 字节为 0x68)
      M.find698_last(u8, p, e, need_hcs)   698 结束符位置,不像返回 -1
      M.crc16_modbus(u8, off, len)         CRC-16/MODBUS
      M.valid645_end / M.valid698_last     645/698 完整校验(自动识别用)
      M.modbus_len(u8, q, e)               Modbus RTU 帧长(公共功能码白名单 + 长度自洽 + CRC 正确),否则 -1
      M.hdlc_close(u8, q, e)               DLMS HDLC 结束标志位置(帧格式类型须 0xA),否则 -1
      M.wrapper_end(u8, q, e)              DLMS wrapper 帧末,否则 -1
      M.detect(u8, p, e, want, follow, strict)
                                           识别一帧 ⇒ kind, fe, start, last, flen
                                           (want = NONE ⇒ 自动识别:透明传输/保留/0x0041 报文内容)
      M.decode(A, T, kids, out, ip, c, want, off, e, ver645)
                                           ver645 = 645 版本(2007/1997/nil 未知,只影响控制码功能码名称);
                                           按解析器节点助手 A(add/err/tail/hex/rhex/hexnum/hexb/num/req/
                                           dlen_why/fmt/unparsed/extra_name/u8)与双语函数 T 出字段树

    纯算术实现(不依赖 bit/bit32/原生位运算符),兼容 Lua 5.1-5.4。
]]

local M = { API_VERSION = 1 }

-- 字段树节点名恒英文;中文第一参留作注释,值/含义仍走调用方 T 双语
local function TA(zh, en) return en end

M.NONE, M.DLT645, M.DLT698, M.MODBUS, M.DLMS, M.DLMS_WRAPPER = 0, 1, 2, 3, 4, 5

-- 类型/状态/功能码具名常量表(与 C++ meter_frame.h 同名枚举同值同义;Lua 无枚举)
-- DL/T 645—2007/DL/T 698.45—2017 帧定界字节(表号未核实,不引表号)
local DltFrameMarker = { Preamble = 0xFE, Start = 0x68, End = 0x16 }
local Dlt645Version = { Unknown = 0, V1997 = 1997, V2007 = 2007 }
-- DL/T 645—2007 控制码 C 功能码 D4-D0(表号未核实,不引表号)
local Dlt645FunctionCode2007 = {
    SecurityAuthentication = 0x03, BroadcastTimeSync = 0x08, ReadData = 0x11,
    ReadFollowingData = 0x12, ReadCommAddress = 0x13, WriteData = 0x14,
    WriteCommAddress = 0x15, Freeze = 0x16, ChangeBaudRate = 0x17,
    ChangePassword = 0x18, ClearMaxDemand = 0x19, ClearMeter = 0x1A,
    ClearEvent = 0x1B, TripCloseAlarmPower = 0x1C, MultifunctionTerminal = 0x1D }
-- DL/T 645—1997 控制码 C 功能码 D4-D0(表号未核实,不引表号)
local Dlt645FunctionCode1997 = {
    ReadData = 0x01, ReadFollowingData = 0x02, RereadData = 0x03, WriteData = 0x04,
    BroadcastTimeSync = 0x08, WriteDeviceAddress = 0x0A, ChangeBaudRate = 0x0C,
    ChangePassword = 0x0F, ClearMaxDemand = 0x10 }
-- DL/T 698.45—2017 控制域功能码/地址类型(表号未核实,不引表号)
local Dlt698FunctionCode = { LinkManagement = 1, UserData = 3 }
local Dlt698AddressType = { Single = 0, Wildcard = 1, Group = 2, Broadcast = 3 }
-- Modbus 公共功能码(V1.1b3 §5.1/§6)、异常码(§7)、MEI(§6.21)、诊断子功能(§6.8)
local ModbusFunctionCode = {
    ReadCoils = 0x01, ReadDiscreteInputs = 0x02, ReadHoldingRegisters = 0x03,
    ReadInputRegisters = 0x04, WriteSingleCoil = 0x05, WriteSingleRegister = 0x06,
    ReadExceptionStatus = 0x07, Diagnostics = 0x08, GetCommEventCounter = 0x0B,
    GetCommEventLog = 0x0C, WriteMultipleCoils = 0x0F, WriteMultipleRegisters = 0x10,
    ReportSlaveId = 0x11, ReadFileRecord = 0x14, WriteFileRecord = 0x15,
    MaskWriteRegister = 0x16, ReadWriteMultipleRegisters = 0x17,
    ReadFifoQueue = 0x18, EncapsulatedInterface = 0x2B }
local ModbusExceptionCode = {
    IllegalFunction = 0x01, IllegalDataAddress = 0x02, IllegalDataValue = 0x03,
    SlaveDeviceFailure = 0x04, Acknowledge = 0x05, SlaveDeviceBusy = 0x06,
    MemoryParityError = 0x08, GatewayPathUnavailable = 0x0A, GatewayTargetFailed = 0x0B }
local ModbusMeiType = { ReadDeviceIdentification = 0x0E }
local ModbusDiagnosticsSubfunction = { ReturnQueryData = 0x0000 }
local ModbusSlaveAddress = { Broadcast = 0 }
local ModbusCoilValue = { Off = 0x0000, On = 0xFF00 }
-- DLMS HDLC(IEC 62056-46)/wrapper(IEC 62056-47)/APDU(IEC 62056-53);表号未核实,不引表号
local HdlcFrameMarker = { Flag = 0x7E }
local HdlcFrameFormatType = { Type3 = 0xA }
local HdlcControlFrameKind = { InformationLowBit = 0, SupervisoryLowBits = 1 }
local HdlcSupervisoryType = { ReceiveReady = 0x01, ReceiveNotReady = 0x05 }
local HdlcUnnumberedType = { Ui = 0x03, Dm = 0x0F, Disc = 0x43, Ua = 0x63, Snrm = 0x83, Frmr = 0x87 }
local LlcHeaderByte = { ControlUi = 0x00, Command = 0xE6, Response = 0xE7 }
local DlmsWrapperVersion = { Version1 = 0x0001 }
local DlmsApduTag = {
    Aarq = 0x60, Aare = 0x61, Rlrq = 0x62, Rlre = 0x63,
    GetRequest = 0xC0, SetRequest = 0xC1, EventNotificationRequest = 0xC2,
    ActionRequest = 0xC3, GetResponse = 0xC4, SetResponse = 0xC5, ActionResponse = 0xC7,
    GloFirst = 0xC8, GloGetRequest = 0xC8, GloSetRequest = 0xC9,
    GloEventNotificationRequest = 0xCA, GloActionRequest = 0xCB,
    GloGetResponse = 0xCC, GloSetResponse = 0xCD, GloActionResponse = 0xCF, GloLast = 0xCF,
    DedFirst = 0xD0, DedGetRequest = 0xD0, DedSetRequest = 0xD1,
    DedEventNotificationRequest = 0xD2, DedActionRequest = 0xD3,
    DedGetResponse = 0xD4, DedSetResponse = 0xD5, DedActionResponse = 0xD7, DedLast = 0xD7,
    ExceptionResponse = 0xD8, GeneralGloCiphering = 0xDB,
    GeneralDedCiphering = 0xDC, GeneralCiphering = 0xDD }
local DlmsApduType = { Normal = 1 }

local function bxor(a, b)
    local r, p = 0, 1
    while a > 0 or b > 0 do
        local ba, bb = a % 2, b % 2
        if ba ~= bb then r = r + p end
        a, b, p = math.floor(a / 2), math.floor(b / 2), p * 2
    end
    return r
end

-- 变长字节串节点(数据域/APDU/信息域/校验结果等,C++ meter_frame_tree.h Ops::addv):名标「[NB]」实际覆盖字节数。
-- 调用方节点助手 A 提供 addv 时用之(用户 2026-12-16 应用层字段大小标注);旧版助手无 addv 时退回 A.add。
function M.addv(A, ...)
    if A.addv then return A.addv(...) end
    return A.add(...)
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
    while p + k < e and u8(p + k) == DltFrameMarker.Preamble do k = k + 1 end
    return k
end

function M.is645(u8, p, e)
    return p + 7 < e and u8(p) == DltFrameMarker.Start and u8(p + 7) == DltFrameMarker.Start
end

function M.find698_last(u8, p, e, need_hcs)
    if p + 3 > e or u8(p) ~= DltFrameMarker.Start then return -1 end
    local lraw = u8(p + 1) + u8(p + 2) * 256
    local flen = (lraw % 16384) * ((math.floor(lraw / 16384) % 2 == 1) and 1024 or 1)
    local last = p + 1 + flen
    if flen < 3 or last >= e or u8(last) ~= DltFrameMarker.End then return -1 end
    if not need_hcs then return last end
    local alen = u8(p + 4) % 16 + 1
    local hcs = p + 6 + alen
    if hcs + 4 > last then return -1 end
    if u8(hcs) + u8(hcs + 1) * 256 ~= M.fcs16_698(u8, p + 1, hcs - (p + 1)) then return -1 end
    return last
end

-- 698 帧头 HCS 校验(不看 L):0x68 + AF 地址长度下帧头完整且 HCS 正确 ⇒ HCS 偏移,否则 -1
-- (声明 698 但 L 指向数据之外 / 所指字节不是 0x16 时,帧头可信 ⇒ 报 L 与实际不符,而非整帧无法识别)
function M.hdr698_hcs(u8, p, e)
    if p + 5 > e or u8(p) ~= DltFrameMarker.Start then return -1 end
    local alen = u8(p + 4) % 16 + 1
    local hcs = p + 6 + alen
    if hcs + 2 > e then return -1 end
    if u8(hcs) + u8(hcs + 1) * 256 ~= M.fcs16_698(u8, p + 1, hcs - (p + 1)) then return -1 end
    return hcs
end

local function be16(u8, off) return u8(off) * 256 + u8(off + 1) end
local function le16(u8, off) return u8(off) + u8(off + 1) * 256 end

-- 645 完整校验(自动识别用):返回帧末(不含)或 -1
function M.valid645_end(u8, q, e)
    if not M.is645(u8, q, e) or q + 10 > e then return -1 end
    local L = u8(q + 9)
    local fe = q + 12 + L
    if fe > e then return -1 end
    if M.cs645(u8, q, 10 + L) ~= u8(q + 10 + L) or u8(q + 11 + L) ~= DltFrameMarker.End then return -1 end
    return fe
end
-- 698 完整校验(结构 + HCS + FCS):返回结束符位置或 -1
function M.valid698_last(u8, q, e)
    local last = M.find698_last(u8, q, e, true)
    if last < 0 then return -1 end
    if le16(u8, last - 2) ~= M.fcs16_698(u8, q + 1, last - 2 - (q + 1)) then return -1 end
    return last
end

-- CRC-16/MODBUS(反射 0xA001,初值 0xFFFF,不取反)
function M.crc16_modbus(u8, off, len)
    local crc = 0xFFFF
    for i = 0, len - 1 do
        crc = bxor(crc, u8(off + i))
        for _ = 1, 8 do
            if crc % 2 == 1 then crc = bxor(math.floor(crc / 2), 0xA001) else crc = math.floor(crc / 2) end
        end
    end
    return crc
end
local MODBUS_FC = { [ModbusFunctionCode.ReadCoils] = true, [ModbusFunctionCode.ReadDiscreteInputs] = true, [ModbusFunctionCode.ReadHoldingRegisters] = true, [ModbusFunctionCode.ReadInputRegisters] = true, [ModbusFunctionCode.WriteSingleCoil] = true, [ModbusFunctionCode.WriteSingleRegister] = true,
                    [ModbusFunctionCode.WriteMultipleCoils] = true, [ModbusFunctionCode.WriteMultipleRegisters] = true, [ModbusFunctionCode.ReadWriteMultipleRegisters] = true }
-- 字段树逐字段拆解的功能码(其余公共功能码只出名称 + 数据 hex;C++ modbus_fc_known 同)
function M.modbus_fc_known(fc) return MODBUS_FC[fc] == true end
-- 公共功能码白名单(V1.1b3 §5.1;用户 2026-12-14 裁定,C++ modbus_fc_public 同)
local MODBUS_FC_PUBLIC = { [ModbusFunctionCode.ReadCoils] = true, [ModbusFunctionCode.ReadDiscreteInputs] = true, [ModbusFunctionCode.ReadHoldingRegisters] = true, [ModbusFunctionCode.ReadInputRegisters] = true, [ModbusFunctionCode.WriteSingleCoil] = true, [ModbusFunctionCode.WriteSingleRegister] = true,
                           [ModbusFunctionCode.ReadExceptionStatus] = true, [ModbusFunctionCode.Diagnostics] = true, [ModbusFunctionCode.GetCommEventCounter] = true, [ModbusFunctionCode.GetCommEventLog] = true, [ModbusFunctionCode.WriteMultipleCoils] = true, [ModbusFunctionCode.WriteMultipleRegisters] = true,
                           [ModbusFunctionCode.ReportSlaveId] = true, [ModbusFunctionCode.ReadFileRecord] = true, [ModbusFunctionCode.WriteFileRecord] = true, [ModbusFunctionCode.MaskWriteRegister] = true, [ModbusFunctionCode.ReadWriteMultipleRegisters] = true, [ModbusFunctionCode.ReadFifoQueue] = true,
                           [ModbusFunctionCode.EncapsulatedInterface] = true }
function M.modbus_fc_public(fc) return MODBUS_FC_PUBLIC[fc] == true end
-- 0x2B / MEI 0x0E 响应帧长(对象列表逐项累加);越界 -1(C++ modbus_mei0e_rsp_len 同)
local function modbus_mei0e_rsp_len(u8, q, e)
    if q + 8 > e then return -1 end
    local num = u8(q + 7)
    local p = q + 8
    for _ = 1, num do
        if p + 2 > e then return -1 end
        p = p + 2 + u8(p + 1)
    end
    return p + 2 - q
end
-- Modbus RTU 帧长(用户 2026-12-14 裁定,C++ modbus_len 同):功能码在公共白名单(或其异常响应)+ 按功能码结构
-- 推得的帧长(请求/响应任一)自洽 + CRC 正确;不再以 [q, e) 整段兜底(08/子功能 0x0000 回送除外)。否则 -1
function M.modbus_len(u8, q, e)
    if q + 4 > e then return -1 end
    local fc = u8(q + 1)
    local cand = {}
    local function c(v) cand[#cand + 1] = v end
    if fc >= 0x80 then
        if not M.modbus_fc_public(fc - 0x80) then return -1 end
        c(5)
    elseif fc >= ModbusFunctionCode.ReadCoils and fc <= ModbusFunctionCode.ReadInputRegisters then c(8); c(5 + u8(q + 2))
    elseif fc == ModbusFunctionCode.WriteSingleCoil or fc == ModbusFunctionCode.WriteSingleRegister then c(8)
    elseif fc == ModbusFunctionCode.ReadExceptionStatus then c(4); c(5)
    elseif fc == ModbusFunctionCode.Diagnostics then
        c(8)
        if be16(u8, q + 2) == ModbusDiagnosticsSubfunction.ReturnQueryData and e - q >= 6 then c(e - q) end
    elseif fc == ModbusFunctionCode.GetCommEventCounter then c(4); c(8)
    elseif fc == ModbusFunctionCode.GetCommEventLog or fc == ModbusFunctionCode.ReportSlaveId then c(4); c(5 + u8(q + 2))
    elseif fc == ModbusFunctionCode.WriteMultipleCoils or fc == ModbusFunctionCode.WriteMultipleRegisters then c(9 + u8(q + 6)); c(8)
    elseif fc == ModbusFunctionCode.ReadFileRecord or fc == ModbusFunctionCode.WriteFileRecord then c(5 + u8(q + 2))
    elseif fc == ModbusFunctionCode.MaskWriteRegister then c(10)
    elseif fc == ModbusFunctionCode.ReadWriteMultipleRegisters then c(13 + u8(q + 10)); c(5 + u8(q + 2))   -- 请求 13+写字节数(C++ 同)
    elseif fc == ModbusFunctionCode.ReadFifoQueue then c(6); c(6 + be16(u8, q + 2))
    elseif fc == ModbusFunctionCode.EncapsulatedInterface then
        if u8(q + 2) ~= ModbusMeiType.ReadDeviceIdentification then return -1 end
        c(7)
        local r = modbus_mei0e_rsp_len(u8, q, e)
        if r > 0 then c(r) end
    else
        return -1
    end
    for _, len in ipairs(cand) do
        if len >= 4 and q + len <= e and M.crc16_modbus(u8, q, len - 2) == le16(u8, q + len - 2) then return len end
    end
    return -1
end

-- HDLC 地址域长度(LSB = 1 结束,只接受 1/2/4 字节),否则 -1
function M.hdlc_addr_len(u8, p, lim)
    for k = 0, 3 do
        if p + k >= lim then return -1 end
        if u8(p + k) % 2 == 1 then
            local len = k + 1
            if len == 3 then return -1 end
            return len
        end
    end
    return -1
end
-- 以 close 为结束标志的布局;不成立返回 nil
function M.hdlc_layout(u8, q, close)
    local dl = M.hdlc_addr_len(u8, q + 3, close)
    if dl < 0 then return nil end
    local sl = M.hdlc_addr_len(u8, q + 3 + dl, close)
    if sl < 0 then return nil end
    local h = { close = close, dl = dl, sl = sl, hdr = 2 + dl + sl + 1 }
    local A = close - q - 1
    if A < h.hdr + 2 then return nil end
    h.has_hcs = A > h.hdr + 2
    if h.has_hcs and A < h.hdr + 4 then return nil end
    h.hcs_ok = h.has_hcs and (le16(u8, q + 1 + h.hdr) == M.fcs16_698(u8, q + 1, h.hdr)) or false
    h.fcs_ok = le16(u8, close - 2) == M.fcs16_698(u8, q + 1, A - 2)
    return h
end
-- DLMS HDLC:起止 0x7E + 帧格式类型 0xA + 地址域合法 + HCS/FCS 至少一个正确;返回结束标志位置或 -1
function M.hdlc_close(u8, q, e)
    if q + 9 > e or u8(q) ~= HdlcFrameMarker.Flag then return -1 end
    -- 帧格式类型须为 0xA(帧格式域高 4 位;用户 2026-12-14 裁定,C++ 同)
    if math.floor(u8(q + 1) / 16) ~= HdlcFrameFormatType.Type3 then return -1 end
    local L = be16(u8, q + 1) % 2048
    local c1 = q + 1 + L
    local cands = { c1, e - 1 }
    for i = 1, 2 do
        local close = cands[i]
        if i == 2 and close == c1 then break end
        if close >= q + 8 and close < e and u8(close) == HdlcFrameMarker.Flag then
            local h = M.hdlc_layout(u8, q, close)
            if h and (h.fcs_ok or (h.has_hcs and h.hcs_ok)) then return close end
        end
    end
    return -1
end
-- DLMS wrapper:版本 0x0001 + 长度恰为剩余;返回帧末或 -1
function M.wrapper_end(u8, q, e)
    -- 头 8B 即可:数据长度为 0 的 wrapper 合法(C++ 同)
    if q + 8 > e or be16(u8, q) ~= DlmsWrapperVersion.Version1 then return -1 end
    if q + 8 + be16(u8, q + 6) == e then return e end
    return -1
end

local function detect_kind_at(u8, q, e, k)
    if k == M.DLMS then
        local close = M.hdlc_close(u8, q, e)
        if close >= 0 then return k, close, 0 end
    elseif k == M.DLMS_WRAPPER then
        local fe = M.wrapper_end(u8, q, e)
        if fe >= 0 then return k, -1, fe - q end
    elseif k == M.MODBUS then
        local len = M.modbus_len(u8, q, e)
        if len >= 0 then return k, -1, len end
    end
    return M.NONE, -1, 0
end

-- 识别一帧(与 C++ detect_meter_frame 同口径):
--   want = DLT645/DLT698(声明路径):首帧原 645/698 顺序,都不像再试 DLMS HDLC → wrapper → Modbus;
--   want = NONE(自动识别):698(HCS+FCS)→ 645(CS/结束符)→ DLMS HDLC → wrapper → Modbus;
--   follow = true 为后续帧,只认 want(strict = 自动识别时 645/698 仍须完整校验)。
-- 返回 kind, fe(前导 FE 个数), start(帧首), last(698 结束符 / HDLC 结束标志,其他 -1), flen(Modbus/wrapper 帧长),
--      bad_len(仅声明 698 首帧:L 与实际不符但帧头 + HCS 正确;其余 nil)
function M.detect(u8, p, e, want, follow, strict)
    local k = M.fe_count(u8, p, e)
    local q = p + k
    local kind, last, flen = M.NONE, -1, 0
    if follow then
        if want == M.DLT645 then
            local ok
            if strict then ok = M.valid645_end(u8, q, e) >= 0 else ok = M.is645(u8, q, e) end
            if ok then kind = M.DLT645 end
        elseif want == M.DLT698 then
            if strict then last = M.valid698_last(u8, q, e) else last = M.find698_last(u8, q, e, true) end
            if last >= 0 then kind = M.DLT698 else last = -1 end
        else
            kind, last, flen = detect_kind_at(u8, q, e, want)
        end
        return kind, k, q, last, flen
    end
    if want == M.NONE then
        last = M.valid698_last(u8, q, e)
        if last >= 0 then return M.DLT698, k, q, last, 0 end
        if M.valid645_end(u8, q, e) >= 0 then return M.DLT645, k, q, -1, 0 end
    else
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
        if kind ~= M.NONE then return kind, k, q, (kind == M.DLT698) and last or -1, 0 end
        -- 声明 698:L 与实际不符但帧头 + HCS 正确(HCS 也错 ⇒ 仍判无法识别):第 6 返回值 bad_len = true。
        -- 排在 645 结构兜底之后:实为 645 帧时 HCS 位置 CRC16 偶然命中不再误报「698 长度不符」(C++ 同)
        if want == M.DLT698 and M.hdr698_hcs(u8, q, e) >= 0 then return M.DLT698, k, q, -1, 0, true end
    end
    for _, kk in ipairs({ M.DLMS, M.DLMS_WRAPPER, M.MODBUS }) do
        kind, last, flen = detect_kind_at(u8, q, e, kk)
        if kind ~= M.NONE then return kind, k, q, last, flen end
    end
    return M.NONE, k, q, -1, 0
end

local KIND_NAME = { [M.DLT645] = "DL/T 645", [M.DLT698] = "DL/T 698.45", [M.MODBUS] = "Modbus RTU",
                    [M.DLMS] = "DLMS HDLC", [M.DLMS_WRAPPER] = "DLMS Wrapper" }
function M.kind_name(kind) return KIND_NAME[kind] or "" end

-- ---------------- 字段树(与 C++ meter_frame_tree.h 同口径) ----------------
local function trunc(A, T, fr, c, off, e, need, got)
    local i = A.tail(fr, c, A.unparsed(), off, e)
    if i then
        A.err(fr, i, A.fmt("帧不完整：需要 %d 字节，实际 %d 字节", "Incomplete Frame: Needs %d Bytes, Got %d", need, got))
    end
end

-- DL/T 645 功能码(控制码 C 的 D4-D0)名称(与 C++ fc645_name 同口径):
--   ver = 2007:DL/T 645—2007《多功能电能表通信协议》「帧结构」控制码 C 的功能码 D4-D0 定义(03H 安全认证取自备案文件);
--   1997:DL/T 645—1997《多功能电能表通信规约》「帧格式」控制码 C 的功能码 D4-D0;0 = 版本未知,按 2007,
--   2007 未定义而 1997 定义的取值注明 1997 含义
local FC645_07 = {
    [Dlt645FunctionCode2007.SecurityAuthentication] = { "安全认证", "Security Authentication" }, [Dlt645FunctionCode2007.BroadcastTimeSync] = { "广播校时", "Broadcast Time Sync" },
    [Dlt645FunctionCode2007.ReadData] = { "读数据", "Read Data" }, [Dlt645FunctionCode2007.ReadFollowingData] = { "读后续数据", "Read Follow-Up Data" },
    [Dlt645FunctionCode2007.ReadCommAddress] = { "读通信地址", "Read Communication Address" }, [Dlt645FunctionCode2007.WriteData] = { "写数据", "Write Data" },
    [Dlt645FunctionCode2007.WriteCommAddress] = { "写通信地址", "Write Communication Address" }, [Dlt645FunctionCode2007.Freeze] = { "冻结命令", "Freeze Command" },
    [Dlt645FunctionCode2007.ChangeBaudRate] = { "更改通信速率", "Change Baud Rate" }, [Dlt645FunctionCode2007.ChangePassword] = { "修改密码", "Change Password" },
    [Dlt645FunctionCode2007.ClearMaxDemand] = { "最大需量清零", "Clear Maximum Demand" }, [Dlt645FunctionCode2007.ClearMeter] = { "电表清零", "Clear Meter" },
    [Dlt645FunctionCode2007.ClearEvent] = { "事件清零", "Clear Events" }, [Dlt645FunctionCode2007.TripCloseAlarmPower] = { "跳合闸、报警、保电", "Trip/Close, Alarm, Power Hold" },
    [Dlt645FunctionCode2007.MultifunctionTerminal] = { "多功能端子输出控制", "Multi-Function Terminal Output Control" },
}
local FC645_97 = {
    [Dlt645FunctionCode1997.ReadData] = { "读数据", "Read Data" }, [Dlt645FunctionCode1997.ReadFollowingData] = { "读后续数据", "Read Follow-Up Data" },
    [Dlt645FunctionCode1997.RereadData] = { "重读数据", "Re-Read Data" }, [Dlt645FunctionCode1997.WriteData] = { "写数据", "Write Data" },
    [Dlt645FunctionCode1997.BroadcastTimeSync] = { "广播校时", "Broadcast Time Sync" }, [Dlt645FunctionCode1997.WriteDeviceAddress] = { "写设备地址", "Write Device Address" },
    [Dlt645FunctionCode1997.ChangeBaudRate] = { "更改通信速率", "Change Baud Rate" }, [Dlt645FunctionCode1997.ChangePassword] = { "修改密码", "Change Password" },
    [Dlt645FunctionCode1997.ClearMaxDemand] = { "最大需量清零", "Clear Maximum Demand" },
}
local function vm(v, m) return v .. " - " .. m end
function M.fc645_name(A, T, fc, ver)
    local t   -- 不用 a and b or c:1997 表无此码(nil)时不得落到 2007 表
    if ver == Dlt645Version.V1997 then t = FC645_97[fc] else t = FC645_07[fc] end
    local m
    if t then m = T(t[1], t[2])
    elseif ver == Dlt645Version.Unknown and FC645_97[fc] then
        m = string.format(T("保留(DL/T 645—1997：%s)", "Reserved (DL/T 645-1997: %s)"), T(FC645_97[fc][1], FC645_97[fc][2]))
    else m = T("保留", "Reserved") end
    return vm(A.hexb(fc), m)
end
local function bit(v, b) return math.floor(v / 2 ^ b) % 2 end
local function f645_ctrl(A, T, u8, fr, ic, c, off, e, ver)
    local v = u8(off)
    local k = {}
    A.add(k, c, TA("传送方向 D7 [1b]", "Transfer Direction D7 [1b]"), vm(A.num(bit(v, 7)), bit(v, 7) == 1
        and T("从站发出的应答帧", "Response Frame from Slave") or T("主站发出的命令帧", "Command Frame from Master")), off, 1, e)
    A.add(k, c, TA("从站应答标志 D6 [1b]", "Slave Response Flag D6 [1b]"), vm(A.num(bit(v, 6)), bit(v, 6) == 1
        and T("从站异常应答", "Slave Abnormal Response") or T("从站正确应答", "Slave Normal Response")), off, 1, e)
    A.add(k, c, TA("后续帧标志 D5 [1b]", "Follow-Up Frame Flag D5 [1b]"), vm(A.num(bit(v, 5)), bit(v, 5) == 1
        and T("有后续数据帧", "Follow-Up Data Frame Present") or T("无后续数据帧", "No Follow-Up Data Frame")), off, 1, e)
    A.add(k, c, TA("功能码 D4-D0 [5b]", "Function Code D4-D0 [5b]"), M.fc645_name(A, T, v % 32, ver), off, 1, e)
    if ic then fr[ic].kids = k end
end

local function f645(A, T, u8, fr, c, p, e, ver)
    A.add(fr, c, TA("起始符", "Start Byte"), A.hexb(DltFrameMarker.Start), p, 1, e)
    A.add(fr, c, TA("地址域 A0-A5", "Address A0-A5"), A.rhex(c, p + 1, 6), p + 1, 6, e)
    A.add(fr, c, TA("起始符", "Start Byte"), A.hexb(DltFrameMarker.Start), p + 7, 1, e)
    if p + 10 > e then trunc(A, T, fr, c, p + 8, e, 12, e - p); return e end
    local icc = A.add(fr, c, TA("控制码 C", "Control Code C"), A.hexb(u8(p + 8)), p + 8, 1, e)
    f645_ctrl(A, T, u8, fr, icc, c, p + 8, e, ver or Dlt645Version.Unknown)
    local L = u8(p + 9)
    local il = A.add(fr, c, TA("数据长度 L", "Data Length L"), A.num(L), p + 9, 1, e)
    local rem = e - (p + 10)
    if L + 2 > rem then
        A.err(fr, il, A.dlen_why(L, math.max(0, rem - 2)))
        A.tail(fr, c, TA("数据域(+33H)", "Data Field (+33H)"), p + 10, e)
        return e
    end
    local ok = true
    if L > 0 then M.addv(A, fr, c, TA("数据域(+33H)", "Data Field (+33H)"), A.hex(c, p + 10, L), p + 10, L, e) end
    local sum = M.cs645(u8, p, 10 + L)
    local cs = u8(p + 10 + L)
    local ics = A.add(fr, c, TA("校验码 CS", "Checksum CS"), A.hexb(cs), p + 10 + L, 1, e)
    if cs ~= sum then
        A.err(fr, ics, string.format(T("CS 计算值 %s，帧中 %s", "CS Calculated %s, Frame Has %s"), A.hexb(sum), A.hexb(cs)))
        ok = false
    end
    local en = u8(p + 11 + L)
    local ie = A.add(fr, c, TA("结束符", "End Byte"), A.hexb(en), p + 11 + L, 1, e)
    if en ~= DltFrameMarker.End then A.err(fr, ie, A.req("0x16")); ok = false end
    if ok then M.addv(A, fr, c, TA("校验结果", "Check Result"), T("校验正确", "Check Passed"), p, 12 + L, e) end
    return p + 12 + L
end

-- 698 帧头(起始符 → CA),L/C/AF 按 DL/T 698.45—2017《面向对象的用电信息数据交换协议》链路层「帧结构」(长度域 L、控制域 C、地址域 A 及地址标志 AF)
-- 拆子字段(与 C++ tree_698_head 同口径);
-- last = 0x16 所在字节(L 不符的帧头-only 路径传 -1)。返回 il(L 节点), hcs(帧头不完整为 nil), ok
local function f698_head(A, T, u8, fr, c, p, e, last)
    local ok = true
    A.add(fr, c, TA("起始符", "Start Byte"), A.hexb(DltFrameMarker.Start), p, 1, e)
    local lraw = u8(p + 1) + u8(p + 2) * 256
    local lv
    if bit(lraw, 14) == 1 then lv = string.format("%d KB", lraw % 16384)
    else lv = string.format(T("%d 字节", "%d Bytes"), lraw % 16384) end
    local rsv = 0
    local il = A.add(fr, c, TA("长度域 L", "Length Field L"), lv, p + 1, 2, e)
    do
        local k = {}
        A.add(k, c, TA("长度 [14b]", "Length [14b]"), A.num(lraw % 16384), p + 1, 2, e)
        A.add(k, c, TA("长度单位 [1b]", "Length Unit [1b]"), vm(A.num(bit(lraw, 14)), bit(lraw, 14) == 1
            and T("千字节", "Kilobytes") or T("字节", "Bytes")), p + 2, 1, e)
        local ir = A.add(k, c, string.format("RSV%d [1b]", rsv), A.num(bit(lraw, 15)), p + 2, 1, e)
        rsv = rsv + 1
        if bit(lraw, 15) == 1 then A.err(k, ir, T("保留位应为 0", "Reserved Bit Must Be 0")); ok = false end
        fr[il].kids = k
    end
    if last >= 0 and p + 5 > last then trunc(A, T, fr, c, p + 3, e, 12, e - p); return il, nil, ok end
    local cv = u8(p + 3)
    local ic = A.add(fr, c, TA("控制域 C", "Control Field C"), A.hexb(cv), p + 3, 1, e)
    do
        local k, o = {}, p + 3
        A.add(k, c, TA("传输方向位 DIR [1b]", "Direction Bit DIR [1b]"), vm(A.num(bit(cv, 7)), bit(cv, 7) == 1
            and T("服务器发出", "Sent by Server") or T("客户机发出", "Sent by Client")), o, 1, e)
        A.add(k, c, TA("启动标志位 PRM [1b]", "Initiator Flag PRM [1b]"), vm(A.num(bit(cv, 6)), bit(cv, 6) == 1
            and T("客户机发起", "Initiated by Client") or T("服务器发起", "Initiated by Server")), o, 1, e)
        A.add(k, c, TA("分帧标志位 [1b]", "Fragmentation Flag [1b]"), vm(A.num(bit(cv, 5)), bit(cv, 5) == 1
            and T("APDU 片段", "APDU Fragment") or T("完整 APDU", "Complete APDU")), o, 1, e)
        A.add(k, c, string.format("RSV%d [1b]", rsv), A.num(bit(cv, 4)), o, 1, e)
        rsv = rsv + 1
        A.add(k, c, TA("扰码标志位 SC [1b]", "Scrambling Flag SC [1b]"), vm(A.num(bit(cv, 3)), bit(cv, 3) == 1
            and T("扰码", "Scrambled") or T("不扰码", "Not Scrambled")), o, 1, e)
        local fn = cv % 8
        local fm
        if fn == Dlt698FunctionCode.LinkManagement then fm = T("链路管理", "Link Management")
        elseif fn == Dlt698FunctionCode.UserData then fm = T("用户数据", "User Data")
        else fm = T("保留", "Reserved") end
        A.add(k, c, TA("功能码 [3b]", "Function Code [3b]"), vm(A.num(fn), fm), o, 1, e)
        fr[ic].kids = k
    end
    local af = u8(p + 4)
    local alen = af % 16 + 1
    local ext = bit(af, 5) == 1
    local iaf = A.add(fr, c, TA("地址特征 AF", "Address Flag AF"), A.hexb(af), p + 4, 1, e)
    do
        local k, o = {}, p + 4
        A.add(k, c, TA("地址长度 [4b]", "Address Length [4b]"),
            string.format(T("%d - 服务器地址 %d 字节", "%d - Server Address %d Bytes"), af % 16, alen), o, 1, e)
        A.add(k, c, TA("逻辑地址 [1b]", "Logical Address [1b]"), A.num(bit(af, 4)), o, 1, e)
        local iext = A.add(k, c, TA("扩展逻辑地址标志 [1b]", "Extended Logical Address Flag [1b]"), vm(A.num(bit(af, 5)), ext
            and T("有扩展逻辑地址", "Extended Logical Address Present") or T("无扩展逻辑地址", "No Extended Logical Address")), o, 1, e)
        local at = math.floor(af / 64) % 4
        local an = ({ [Dlt698AddressType.Single] = T("单地址", "Single Address"),
                      [Dlt698AddressType.Wildcard] = T("通配地址", "Wildcard Address"),
                      [Dlt698AddressType.Group] = T("组地址", "Group Address"),
                      [Dlt698AddressType.Broadcast] = T("广播地址", "Broadcast Address") })[at]
        A.add(k, c, TA("地址类型 [2b]", "Address Type [2b]"), vm(A.num(at), an), o, 1, e)
        if ext and alen < 2 then
            A.err(k, iext, string.format(T("地址长度 %d 字节，容不下扩展逻辑地址与服务器地址",
                "Address Length %d Bytes Cannot Hold Extended Logical Address and Server Address"), alen))
            ok = false
        end
        fr[iaf].kids = k
    end
    local hcs = p + 6 + alen
    if hcs + 2 > e or (last >= 0 and hcs + 4 > last) then
        trunc(A, T, fr, c, p + 5, e, 12 + alen - 1, e - p)
        return il, nil, ok
    end
    if ext and alen >= 2 then
        A.add(fr, c, TA("扩展逻辑地址", "Extended Logical Address"), A.num(u8(p + 5)), p + 5, 1, e)
        A.add(fr, c, TA("服务器地址 SA", "Server Address SA"), A.rhex(c, p + 6, alen - 1), p + 6, alen - 1, e)
    else
        A.add(fr, c, TA("服务器地址 SA", "Server Address SA"), A.rhex(c, p + 5, alen), p + 5, alen, e)
    end
    A.add(fr, c, TA("客户机地址 CA", "Client Address CA"), A.hexb(u8(p + 5 + alen)), p + 5 + alen, 1, e)
    return il, hcs, ok
end

local function f698(A, T, u8, fr, c, p, last)
    local e = last + 1
    local _, hcs, ok = f698_head(A, T, u8, fr, c, p, e, last)
    if not hcs then return e end
    local hrx = u8(hcs) + u8(hcs + 1) * 256
    local hcalc = M.fcs16_698(u8, p + 1, hcs - (p + 1))
    local ih = A.add(fr, c, TA("帧头校验 HCS", "Header Check HCS"), A.hexnum(hrx, 4), hcs, 2, e)
    if hrx ~= hcalc then
        A.err(fr, ih, string.format(T("HCS 计算值 %s，帧中 %s", "HCS Calculated %s, Frame Has %s"), A.hexnum(hcalc, 4), A.hexnum(hrx, 4)))
        ok = false
    end
    local fcs = last - 2
    if fcs > hcs + 2 then
        M.addv(A, fr, c, TA("用户数据 APDU", "User Data APDU"), A.hex(c, hcs + 2, fcs - hcs - 2), hcs + 2, fcs - hcs - 2, e)
    end
    local frx = u8(fcs) + u8(fcs + 1) * 256
    local fcalc = M.fcs16_698(u8, p + 1, fcs - (p + 1))
    local iF = A.add(fr, c, TA("帧校验 FCS", "Frame Check FCS"), A.hexnum(frx, 4), fcs, 2, e)
    if frx ~= fcalc then
        A.err(fr, iF, string.format(T("FCS 计算值 %s，帧中 %s", "FCS Calculated %s, Frame Has %s"), A.hexnum(fcalc, 4), A.hexnum(frx, 4)))
        ok = false
    end
    A.add(fr, c, TA("结束符", "End Byte"), A.hexb(DltFrameMarker.End), last, 1, e)
    if ok then M.addv(A, fr, c, TA("校验结果", "Check Result"), T("校验正确", "Check Passed"), p, e - p, e) end
    return e
end

-- 声明 698、0x68 + HCS 正确但 L 与实际不符:帧头照常拆字段,L 标红,HCS 之后到 e 为「未解析数据」(与 C++ tree_698_badlen 同口径)
local function f698_badlen(A, T, u8, fr, c, p, e)
    local il, hcs = f698_head(A, T, u8, fr, c, p, e, -1)
    local lraw = u8(p + 1) + u8(p + 2) * 256
    local flen = (lraw % 16384) * ((bit(lraw, 14) == 1) and 1024 or 1)
    A.err(fr, il, string.format(T("长度域 L 与实际不符：按 L 帧长 %d 字节，实际剩余 %d 字节",
        "Length Field L Does Not Match: L Gives a %d-Byte Frame, %d Bytes Remain"), flen + 2, e - p))
    if not hcs then return e end
    A.add(fr, c, TA("帧头校验 HCS", "Header Check HCS"), A.hexnum(u8(hcs) + u8(hcs + 1) * 256, 4), hcs, 2, e)
    A.tail(fr, c, A.unparsed(), hcs + 2, e)
    return e
end

-- ---------------- Modbus RTU ----------------
-- Modbus Application Protocol Specification V1.1b3 §6「Function codes descriptions」(01/02/03/04/05/06/0F/10/17 逐字段;
-- §5.1 其余公共功能码 07/08/0B/0C/11/14/15/16/18/2B 只出名称 + 数据 hex,帧长自洽已由 modbus_len 保证)
-- 与 §7「MODBUS Exception Responses」;RTU 帧(地址 1B + 功能码 + 数据 + CRC-16 低字节在前)与从站地址 1-247
-- 见 Modbus over Serial Line Specification and Implementation Guide V1.02 §2.2「MODBUS Addressing rules」、
-- §2.5.1「RTU Transmission Mode」及附录 B「LRC/CRC Generation」
local function modbus_fc_name(T, fc)
    if fc == ModbusFunctionCode.ReadCoils then return T("读线圈", "Read Coils") end
    if fc == ModbusFunctionCode.ReadDiscreteInputs then return T("读离散输入", "Read Discrete Inputs") end
    if fc == ModbusFunctionCode.ReadHoldingRegisters then return T("读保持寄存器", "Read Holding Registers") end
    if fc == ModbusFunctionCode.ReadInputRegisters then return T("读输入寄存器", "Read Input Registers") end
    if fc == ModbusFunctionCode.WriteSingleCoil then return T("写单个线圈", "Write Single Coil") end
    if fc == ModbusFunctionCode.WriteSingleRegister then return T("写单个寄存器", "Write Single Register") end
    if fc == ModbusFunctionCode.WriteMultipleCoils then return T("写多个线圈", "Write Multiple Coils") end
    if fc == ModbusFunctionCode.WriteMultipleRegisters then return T("写多个寄存器", "Write Multiple Registers") end
    if fc == ModbusFunctionCode.ReadWriteMultipleRegisters then return T("读写多个寄存器", "Read/Write Multiple Registers") end
    if fc == ModbusFunctionCode.ReadExceptionStatus then return T("读异常状态", "Read Exception Status") end
    if fc == ModbusFunctionCode.Diagnostics then return T("诊断", "Diagnostics") end
    if fc == ModbusFunctionCode.GetCommEventCounter then return T("读通信事件计数", "Get Comm Event Counter") end
    if fc == ModbusFunctionCode.GetCommEventLog then return T("读通信事件记录", "Get Comm Event Log") end
    if fc == ModbusFunctionCode.ReportSlaveId then return T("报告从站标识", "Report Server ID") end
    if fc == ModbusFunctionCode.ReadFileRecord then return T("读文件记录", "Read File Record") end
    if fc == ModbusFunctionCode.WriteFileRecord then return T("写文件记录", "Write File Record") end
    if fc == ModbusFunctionCode.MaskWriteRegister then return T("屏蔽写寄存器", "Mask Write Register") end
    if fc == ModbusFunctionCode.ReadFifoQueue then return T("读 FIFO 队列", "Read FIFO Queue") end
    if fc == ModbusFunctionCode.EncapsulatedInterface then return T("封装接口传输", "Encapsulated Interface Transport") end
    return T("未知功能码", "Unknown Function Code")
end
local function modbus_ex_name(T, ec)
    if ec == ModbusExceptionCode.IllegalFunction then return T("非法功能", "Illegal Function") end
    if ec == ModbusExceptionCode.IllegalDataAddress then return T("非法数据地址", "Illegal Data Address") end
    if ec == ModbusExceptionCode.IllegalDataValue then return T("非法数据值", "Illegal Data Value") end
    if ec == ModbusExceptionCode.SlaveDeviceFailure then return T("从站设备故障", "Slave Device Failure") end
    if ec == ModbusExceptionCode.Acknowledge then return T("确认(已受理)", "Acknowledge") end
    if ec == ModbusExceptionCode.SlaveDeviceBusy then return T("从站设备忙", "Slave Device Busy") end
    if ec == ModbusExceptionCode.MemoryParityError then return T("存储奇偶差错", "Memory Parity Error") end
    if ec == ModbusExceptionCode.GatewayPathUnavailable then return T("网关路径不可用", "Gateway Path Unavailable") end
    if ec == ModbusExceptionCode.GatewayTargetFailed then return T("网关目标设备响应失败", "Gateway Target Device Failed to Respond") end
    return T("未知异常码", "Unknown Exception Code")
end
local function modbus_regs(A, T, u8, fr, c, zh, en, off, len, e)
    local i = 0
    while i + 1 < len do
        A.add(fr, c, string.format(TA(zh, en), math.floor(i / 2) + 1), A.hexnum(be16(u8, off + i), 4), off + i, 2, e)
        i = i + 2
    end
    if i < len then M.addv(A, fr, c, TA("数据", "Data"), A.hex(c, off + i, len - i), off + i, len - i, e) end
end
local function fmodbus(A, T, u8, fr, c, q, flen)
    local e = q + flen
    local ok = true
    local function bad(i, why) A.err(fr, i, why); ok = false end
    local addr = u8(q)
    local ia = A.add(fr, c, TA("从站地址", "Slave Address"), (addr == ModbusSlaveAddress.Broadcast) and vm("0", T("广播", "Broadcast")) or A.num(addr), q, 1, e)
    if addr > 247 then bad(ia, A.req("0-247")) end
    local fc = u8(q + 1)
    local exc = fc >= 0x80
    local base = fc % 128
    local fcm
    if exc then fcm = string.format(T("异常响应(%s)", "Exception Response (%s)"), modbus_fc_name(T, base))
    else fcm = modbus_fc_name(T, fc) end
    local ifc = A.add(fr, c, TA("功能码", "Function Code"), vm(A.hexb(fc), fcm), q + 1, 1, e)
    local b = q + 2
    local dlen = flen - 4
    local function lenbad(need)
        bad(ifc, A.fmt("帧长 %d 字节，按功能码应为 %d 字节", "Frame Is %d Bytes, Function Code Requires %d Bytes", flen, need))
        if dlen > 0 then M.addv(A, fr, c, TA("数据", "Data"), A.hex(c, b, dlen), b, dlen, e) end
    end
    local function bytecount(bc_off, actual)
        local bc = u8(bc_off)
        local i = A.add(fr, c, TA("字节数", "Byte Count"), A.num(bc), bc_off, 1, e)
        if bc ~= actual then
            bad(i, A.fmt("字节数为 %d，实际数据 %d 字节", "Byte Count Is %d, Actual Data Is %d Bytes", bc, actual))
        end
        return i
    end
    if exc then
        if flen ~= 5 then lenbad(5)
        else
            local ec = u8(b)
            A.add(fr, c, TA("异常码", "Exception Code"), vm(A.hexb(ec), modbus_ex_name(T, ec)), b, 1, e)
        end
    elseif not M.modbus_fc_known(fc) then
        if dlen > 0 then M.addv(A, fr, c, TA("数据", "Data"), A.hex(c, b, dlen), b, dlen, e) end
    elseif fc <= ModbusFunctionCode.ReadInputRegisters then
        local reg = fc >= ModbusFunctionCode.ReadHoldingRegisters
        -- 短于结构最小长(响应 5B)走 lenbad,避免字节数节点压在 CRC 上(C++ 同)
        if flen < 5 then lenbad(5)
        elseif flen == 8 then
            A.add(fr, c, reg and TA("起始寄存器地址", "Starting Register Address") or TA("起始地址", "Starting Address"),
                A.hexnum(be16(u8, b), 4), b, 2, e)
            A.add(fr, c, reg and TA("寄存器数量", "Register Quantity") or TA("数量", "Quantity"), A.num(be16(u8, b + 2)), b + 2, 2, e)
        else
            bytecount(b, flen - 5)
            if reg then modbus_regs(A, T, u8, fr, c, "寄存器值 %d", "Register Value %d", b + 1, flen - 5, e)
            elseif flen > 5 then M.addv(A, fr, c, TA("数据", "Data"), A.hex(c, b + 1, flen - 5), b + 1, flen - 5, e) end
        end
    elseif fc == ModbusFunctionCode.WriteSingleCoil or fc == ModbusFunctionCode.WriteSingleRegister then
        if flen ~= 8 then lenbad(8)
        elseif fc == ModbusFunctionCode.WriteSingleCoil then
            A.add(fr, c, TA("输出地址", "Output Address"), A.hexnum(be16(u8, b), 4), b, 2, e)
            local v = be16(u8, b + 2)
            local vs
            if v == ModbusCoilValue.On then vs = vm(A.hexnum(v, 4), "ON") elseif v == ModbusCoilValue.Off then vs = vm(A.hexnum(v, 4), "OFF") else vs = A.hexnum(v, 4) end
            local iv = A.add(fr, c, TA("输出值", "Output Value"), vs, b + 2, 2, e)
            if v ~= ModbusCoilValue.On and v ~= ModbusCoilValue.Off then bad(iv, A.req("0xFF00/0x0000")) end
        else
            A.add(fr, c, TA("寄存器地址", "Register Address"), A.hexnum(be16(u8, b), 4), b, 2, e)
            A.add(fr, c, TA("寄存器值", "Register Value"), A.hexnum(be16(u8, b + 2), 4), b + 2, 2, e)
        end
    elseif (fc == ModbusFunctionCode.WriteMultipleCoils or fc == ModbusFunctionCode.WriteMultipleRegisters) and flen < 8 then
        -- 短于结构最小长(响应 8B)走 lenbad,避免起始地址/数量节点压 CRC、越过帧末(C++ 同)
        lenbad(8)
    elseif fc == ModbusFunctionCode.WriteMultipleCoils or fc == ModbusFunctionCode.WriteMultipleRegisters then
        A.add(fr, c, TA("起始地址", "Starting Address"), A.hexnum(be16(u8, b), 4), b, 2, e)
        local qty = be16(u8, b + 2)
        A.add(fr, c, TA("数量", "Quantity"), A.num(qty), b + 2, 2, e)
        if flen ~= 8 then
            local actual = flen - 9
            local ib = bytecount(b + 4, actual)
            local need
            if fc == ModbusFunctionCode.WriteMultipleRegisters then need = qty * 2 else need = math.floor((qty + 7) / 8) end
            if u8(b + 4) ~= need then
                bad(ib, A.fmt("数量 %d 需 %d 字节，字节数为 %d", "Quantity %d Needs %d Bytes, Byte Count Is %d", qty, need, u8(b + 4)))
            end
            if fc == ModbusFunctionCode.WriteMultipleRegisters then modbus_regs(A, T, u8, fr, c, "寄存器值 %d", "Register Value %d", b + 5, actual, e)
            elseif actual > 0 then M.addv(A, fr, c, TA("数据", "Data"), A.hex(c, b + 5, actual), b + 5, actual, e) end
        end
    else
        if flen == 5 + u8(b) then
            bytecount(b, flen - 5)
            modbus_regs(A, T, u8, fr, c, "寄存器值 %d", "Register Value %d", b + 1, flen - 5, e)
        elseif flen < 13 then
            lenbad(13)
        else
            A.add(fr, c, TA("读起始地址", "Read Starting Address"), A.hexnum(be16(u8, b), 4), b, 2, e)
            A.add(fr, c, TA("读数量", "Read Quantity"), A.num(be16(u8, b + 2)), b + 2, 2, e)
            A.add(fr, c, TA("写起始地址", "Write Starting Address"), A.hexnum(be16(u8, b + 4), 4), b + 4, 2, e)
            A.add(fr, c, TA("写数量", "Write Quantity"), A.num(be16(u8, b + 6)), b + 6, 2, e)
            bytecount(b + 8, flen - 13)
            modbus_regs(A, T, u8, fr, c, "写寄存器值 %d", "Write Register Value %d", b + 9, flen - 13, e)
        end
    end
    local rx = le16(u8, e - 2)
    local calc = M.crc16_modbus(u8, q, flen - 2)
    local ic = A.add(fr, c, TA("校验码 CRC16", "Checksum CRC16"),
        string.format(T("帧中 %s，计算值 %s", "Frame Has %s, Calculated %s"), A.hexnum(rx, 4), A.hexnum(calc, 4)), e - 2, 2, e)
    if rx ~= calc then
        bad(ic, string.format(T("CRC 计算值 %s，帧中 %s", "CRC Calculated %s, Frame Has %s"), A.hexnum(calc, 4), A.hexnum(rx, 4)))
    end
    if ok then M.addv(A, fr, c, TA("校验结果", "Check Result"), T("校验正确", "Check Passed"), q, flen, e) end
    return e
end

-- ---------------- DLMS/COSEM APDU ----------------
-- IEC 62056-53 COSEM 应用层:xDLMS APDU 标签(GET/SET/ACTION/EVENT-NOTIFICATION 请求/响应、
-- glo-/ded-/general- 加密 APDU、Exception-Response);AARQ/AARE/RLRQ/RLRE 为 ACSE APDU
local DLMS_TAG = { [DlmsApduTag.Aarq] = "AARQ", [DlmsApduTag.Aare] = "AARE", [DlmsApduTag.Rlrq] = "RLRQ", [DlmsApduTag.Rlre] = "RLRE",
    [DlmsApduTag.GetRequest] = "Get-Request", [DlmsApduTag.SetRequest] = "Set-Request", [DlmsApduTag.EventNotificationRequest] = "Event-Notification-Request", [DlmsApduTag.ActionRequest] = "Action-Request",
    [DlmsApduTag.GetResponse] = "Get-Response", [DlmsApduTag.SetResponse] = "Set-Response", [DlmsApduTag.ActionResponse] = "Action-Response", [DlmsApduTag.ExceptionResponse] = "Exception-Response" }
local DLMS_CIPHER = {
    [DlmsApduTag.GloGetRequest] = "glo-get-request", [DlmsApduTag.GloSetRequest] = "glo-set-request", [DlmsApduTag.GloEventNotificationRequest] = "glo-event-notification-request",
    [DlmsApduTag.GloActionRequest] = "glo-action-request", [DlmsApduTag.GloGetResponse] = "glo-get-response", [DlmsApduTag.GloSetResponse] = "glo-set-response", [DlmsApduTag.GloActionResponse] = "glo-action-response",
    [DlmsApduTag.DedGetRequest] = "ded-get-request", [DlmsApduTag.DedSetRequest] = "ded-set-request", [DlmsApduTag.DedEventNotificationRequest] = "ded-event-notification-request",
    [DlmsApduTag.DedActionRequest] = "ded-action-request", [DlmsApduTag.DedGetResponse] = "ded-get-response", [DlmsApduTag.DedSetResponse] = "ded-set-response", [DlmsApduTag.DedActionResponse] = "ded-action-response",
    [DlmsApduTag.GeneralGloCiphering] = "general-glo-ciphering", [DlmsApduTag.GeneralDedCiphering] = "general-ded-ciphering", [DlmsApduTag.GeneralCiphering] = "general-ciphering" }
local DLMS_TYPE = {
    [DlmsApduTag.GetRequest] = { "Normal", "Next", "With-List" },
    [DlmsApduTag.SetRequest] = { "Normal", "With-First-Datablock", "With-Datablock", "With-List", "With-List-And-First-Datablock" },
    [DlmsApduTag.ActionRequest] = { "Normal", "Next-Pblock", "With-List", "With-First-Pblock", "With-List-And-First-Pblock", "With-Pblock" },
    [DlmsApduTag.GetResponse] = { "Normal", "With-Datablock", "With-List" },
    [DlmsApduTag.SetResponse] = { "Normal", "Datablock", "Last-Datablock", "Last-Datablock-With-List", "With-List" },
    [DlmsApduTag.ActionResponse] = { "Normal", "With-Pblock", "With-List", "Next-Pblock" } }
local function dlms_tag_name(A, T, tag)
    if DLMS_TAG[tag] then return DLMS_TAG[tag] end
    if (tag >= DlmsApduTag.GloFirst and tag <= DlmsApduTag.GloLast) or (tag >= DlmsApduTag.DedFirst and tag <= DlmsApduTag.DedLast) or (tag >= DlmsApduTag.GeneralGloCiphering and tag <= DlmsApduTag.GeneralCiphering) then
        return string.format(T("加密 APDU (%s)", "Ciphered APDU (%s)"), DLMS_CIPHER[tag] or A.hexb(tag))
    end
    return T("未知 APDU", "Unknown APDU")
end
local function dlms_apdu(A, T, u8, fr, c, p, e)
    if p >= e then return true end
    local tag = u8(p)
    A.add(fr, c, TA("APDU 标签", "APDU Tag"), vm(A.hexb(tag), dlms_tag_name(A, T, tag)), p, 1, e)
    local req = tag == DlmsApduTag.GetRequest or tag == DlmsApduTag.SetRequest or tag == DlmsApduTag.ActionRequest
    local rsp = tag == DlmsApduTag.GetResponse or tag == DlmsApduTag.SetResponse or tag == DlmsApduTag.ActionResponse
    if not req and not rsp then
        if e - p > 1 then M.addv(A, fr, c, TA("APDU 数据", "APDU Data"), A.hex(c, p + 1, e - p - 1), p + 1, e - p - 1, e) end
        return true
    end
    -- 请求/响应标签后缺类型字节或调用标识:截断标红(0 字节时节点无高亮),不再静默返回(C++ 同)
    local function apdu_short(at, need)
        local i = M.addv(A, fr, c, TA("APDU 不完整", "APDU Incomplete"), A.hex(c, at, e - at), at, e - at, e)
        A.err(fr, i, A.fmt("帧不完整：需要 %d 字节，实际 %d 字节", "Incomplete Frame: Needs %d Bytes, Got %d", need, e - p))
        return false
    end
    if p + 2 > e then return apdu_short(p + 1, 2) end
    local t = u8(p + 1)
    local tn = DLMS_TYPE[tag][t] or T("保留", "Reserved")
    A.add(fr, c, req and TA("请求类型", "Request Type") or TA("响应类型", "Response Type"), vm(A.num(t), tn), p + 1, 1, e)
    if p + 3 > e then return apdu_short(p + 2, 3) end
    A.add(fr, c, TA("调用标识与优先级", "Invoke-Id And Priority"), A.hexb(u8(p + 2)), p + 2, 1, e)
    local r = p + 3
    if req and t == DlmsApduType.Normal then
        if p + 12 > e then trunc(A, T, fr, c, p + 3, e, 12, e - p); return false end
        A.add(fr, c, TA("类标识 Class ID", "Class ID"), A.num(be16(u8, p + 3)), p + 3, 2, e)
        A.add(fr, c, "OBIS", string.format("%d-%d:%d.%d.%d*%d", u8(p + 5), u8(p + 6), u8(p + 7), u8(p + 8), u8(p + 9), u8(p + 10)),
            p + 5, 6, e)
        A.add(fr, c, (tag == DlmsApduTag.ActionRequest) and TA("方法标识", "Method ID") or TA("属性标识", "Attribute ID"), A.num(u8(p + 11)), p + 11, 1, e)
        r = p + 12
    end
    if r < e then M.addv(A, fr, c, TA("其余数据", "Remaining Data"), A.hex(c, r, e - r), r, e - r, e) end
    return true
end

-- ---------------- DLMS/COSEM HDLC ----------------
-- IEC 62056-46 数据链路层(HDLC)「帧格式」:起止标志 0x7E、帧格式域(类型 + 分段位 S + 11bit 帧长度)、
-- 目的/源地址(扩展地址,末字节 LSB=1)、控制域、HCS、信息域、FCS(HCS/FCS 为 CRC-16/X.25)
local function hdlc_addr_text(A, T, u8, c, p, len)
    local raw = A.hex(c, p, len)
    local b0, b1 = math.floor(u8(p) / 2), math.floor(u8(p + 1) / 2)
    local b2, b3 = math.floor(u8(p + 2) / 2), math.floor(u8(p + 3) / 2)
    if len == 1 then return raw .. string.format(T(" (高位地址 %d)", " (Upper Address %d)"), b0) end
    local fmt = T(" (高位地址 %d，低位地址 %d)", " (Upper Address %d, Lower Address %d)")
    if len == 2 then return raw .. string.format(fmt, b0, b1) end
    return raw .. string.format(fmt, b0 * 128 + b1, b2 * 128 + b3)
end
local U_FRAME = { [HdlcUnnumberedType.Snrm] = "SNRM", [HdlcUnnumberedType.Disc] = "DISC", [HdlcUnnumberedType.Ua] = "UA", [HdlcUnnumberedType.Dm] = "DM", [HdlcUnnumberedType.Frmr] = "FRMR", [HdlcUnnumberedType.Ui] = "UI" }
local function hdlc_ctrl_text(T, ctl)
    local pf = math.floor(ctl / 16) % 2
    if ctl % 2 == HdlcControlFrameKind.InformationLowBit then
        return string.format(T("I 帧 N(S)=%d N(R)=%d P/F=%d", "I-Frame N(S)=%d N(R)=%d P/F=%d"),
            math.floor(ctl / 2) % 8, math.floor(ctl / 32) % 8, pf)
    end
    if ctl % 4 == HdlcControlFrameKind.SupervisoryLowBits then
        local s = ctl % 16
        local nm
        if s == HdlcSupervisoryType.ReceiveReady then nm = "RR" elseif s == HdlcSupervisoryType.ReceiveNotReady then nm = "RNR" else nm = T("S 帧", "S-Frame") end
        return string.format("%s N(R)=%d P/F=%d", nm, math.floor(ctl / 32) % 8, pf)
    end
    local u = ctl - pf * 16
    return string.format("%s P/F=%d", U_FRAME[u] or T("未知 U 帧", "Unknown U-Frame"), pf)
end
local function fhdlc(A, T, u8, fr, c, q, close)
    local e = close + 1
    local h = M.hdlc_layout(u8, q, close)
    local ok = true
    A.add(fr, c, TA("起始标志", "Opening Flag"), A.hexb(HdlcFrameMarker.Flag), q, 1, e)
    local fmt = be16(u8, q + 1)
    local typ = math.floor(fmt / 4096)
    local it = A.add(fr, c, TA("帧类型 [4b]", "Frame Type [4b]"), string.format("0x%x", typ), q + 1, 1, e)
    if typ ~= HdlcFrameFormatType.Type3 then A.err(fr, it, A.req("0xA")); ok = false end
    local seg = math.floor(fmt / 2048) % 2
    A.add(fr, c, TA("分段位 S [1b]", "Segmentation Bit S [1b]"),
        vm(A.num(seg), (seg == 1) and T("有后续分段", "More Segments Follow") or T("未分段", "Not Segmented")), q + 1, 1, e)
    local L = fmt % 2048
    local Aa = close - q - 1
    local il = A.add(fr, c, TA("帧长度 [11b]", "Frame Length [11b]"), A.num(L), q + 1, 2, e)
    if L ~= Aa then
        A.err(fr, il, A.fmt("帧长度字段为 %d，实际 %d 字节", "Frame Length Field Is %d, Actual %d Bytes", L, Aa)); ok = false
    end
    local p = q + 3
    A.add(fr, c, TA("目的地址", "Destination Address"), hdlc_addr_text(A, T, u8, c, p, h.dl), p, h.dl, e)
    p = p + h.dl
    A.add(fr, c, TA("源地址", "Source Address"), hdlc_addr_text(A, T, u8, c, p, h.sl), p, h.sl, e)
    p = p + h.sl
    local ctl = u8(p)
    A.add(fr, c, TA("控制域", "Control Field"), vm(A.hexb(ctl), hdlc_ctrl_text(T, ctl)), p, 1, e)
    p = p + 1
    if h.has_hcs then
        local hrx = le16(u8, p)
        local hcalc = M.fcs16_698(u8, q + 1, h.hdr)
        local ih = A.add(fr, c, TA("帧头校验 HCS", "Header Check HCS"), A.hexnum(hrx, 4), p, 2, e)
        if hrx ~= hcalc then
            A.err(fr, ih, string.format(T("HCS 计算值 %s，帧中 %s", "HCS Calculated %s, Frame Has %s"), A.hexnum(hcalc, 4), A.hexnum(hrx, 4)))
            ok = false
        end
        p = p + 2
        local ie = close - 2
        if ie > p then
            local g = M.addv(A, fr, c, TA("信息域", "Information Field"), A.hex(c, p, ie - p), p, ie - p, e)
            -- 只有 I 帧 / UI 帧的信息域承载 LLC + APDU;SNRM/UA 等 U 帧信息域为参数协商,只出 hex
            if ctl % 2 == HdlcControlFrameKind.InformationLowBit or ctl - math.floor(ctl / 16) % 2 * 16 == HdlcUnnumberedType.Ui then
                local k = {}
                local a = p
                if ie - a >= 3 and u8(a) == LlcHeaderByte.Command and (u8(a + 1) == LlcHeaderByte.Command or u8(a + 1) == LlcHeaderByte.Response) and u8(a + 2) == LlcHeaderByte.ControlUi then
                    A.add(k, c, TA("LLC 头", "LLC Header"),
                        vm(A.hex(c, a, 3), (u8(a + 1) == LlcHeaderByte.Command) and T("命令", "Command") or T("响应", "Response")), a, 3, e)
                    a = a + 3
                end
                if not dlms_apdu(A, T, u8, k, c, a, ie) then ok = false end
                fr[g].kids = k
            end
        end
    end
    local frx = le16(u8, close - 2)
    local fcalc = M.fcs16_698(u8, q + 1, Aa - 2)
    local iF = A.add(fr, c, TA("帧校验 FCS", "Frame Check FCS"), A.hexnum(frx, 4), close - 2, 2, e)
    if frx ~= fcalc then
        A.err(fr, iF, string.format(T("FCS 计算值 %s，帧中 %s", "FCS Calculated %s, Frame Has %s"), A.hexnum(fcalc, 4), A.hexnum(frx, 4)))
        ok = false
    end
    A.add(fr, c, TA("结束标志", "Closing Flag"), A.hexb(HdlcFrameMarker.Flag), close, 1, e)
    if ok then M.addv(A, fr, c, TA("校验结果", "Check Result"), T("校验正确", "Check Passed"), q, e - q, e) end
    return e
end

-- ---------------- DLMS/COSEM wrapper ----------------
-- IEC 62056-47 COSEM 传输层「wrapper」协议数据单元:版本 0x0001、源 wPort、目的 wPort、长度(各 2B 大端)
local function fwrapper(A, T, u8, fr, c, q, flen)
    local e = q + flen
    local ver = be16(u8, q)
    local iv = A.add(fr, c, TA("版本号", "Version"), A.hexnum(ver, 4), q, 2, e)
    if ver ~= DlmsWrapperVersion.Version1 then A.err(fr, iv, A.req("0x0001")) end
    A.add(fr, c, TA("源 wPort", "Source wPort"), A.num(be16(u8, q + 2)), q + 2, 2, e)
    A.add(fr, c, TA("目的 wPort", "Destination wPort"), A.num(be16(u8, q + 4)), q + 4, 2, e)
    local len = be16(u8, q + 6)
    local il = A.add(fr, c, TA("数据长度", "Data Length"), A.num(len), q + 6, 2, e)
    local ok = ver == DlmsWrapperVersion.Version1
    if q + 8 + len ~= e then A.err(fr, il, A.dlen_why(len, math.max(0, e - q - 8))); ok = false end
    if not dlms_apdu(A, T, u8, fr, c, q + 8, e) then ok = false end
    -- wrapper 本身不带校验码(IEC 62056-47):与其余四种帧一致出「校验结果」,写明仅结构核对、无校验码(C++ 同)
    if ok then M.addv(A, fr, c, TA("校验结果", "Check Result"), T("结构正确(wrapper 无校验码)", "Structure OK (Wrapper Has No Checksum)"), q, flen, e) end
    return e
end

-- 转发数据 [off, e) 识别并出字段树,字段挂到 kids(与 C++ meter_frame::tree_decode 同口径):
--   want = DLT645/DLT698:按声明规约校验;out[ip] 为规约类型节点,不符/无法识别时标红;
--   want = NONE:自动识别 —— 识别出则先挂「识别为 X」(不标红),帧后不识别字节为「帧后多余字节」(不标红);
--          一帧都识别不出则不加任何节点。
function M.decode(A, T, kids, out, ip, c, want, off, e, ver645)
    local u8 = function(o) return A.u8(c, o) end
    local autod = want == M.NONE
    local decl = M.kind_name(want)
    local p, kind = off, M.NONE
    local frames, spans = {}, {}
    while p < e do
        local follow = kind ~= M.NONE
        local fk, k, q, last, flen, bad_len = M.detect(u8, p, e, follow and kind or want, follow, autod)
        if not follow then
            if fk == M.NONE then
                if not autod then
                    A.err(out, ip, string.format(T("声明 %s，实际帧结构无法识别", "Declared %s, Frame Structure Not Recognized"), decl))
                end
                return
            end
            if not autod and fk ~= want then
                A.err(out, ip, string.format(T("声明 %s，实际帧结构为 %s", "Declared %s, Actual Frame Structure Is %s"),
                    decl, M.kind_name(fk)))
            end
            kind = fk
        elseif fk == M.NONE then
            local tl = {}
            local i = A.tail(tl, c, autod and TA("帧后多余字节", "Trailing Extra Bytes") or A.extra_name(), p, e)
            if i and not autod then A.err(tl, i, A.fmt("帧后多出 %d 字节", "%d Extra Bytes After Frame", e - p)) end
            frames[#frames + 1] = tl
            spans[#spans + 1] = false
            break
        end
        local fr = {}
        if k > 0 then M.addv(A, fr, c, string.format(TA("前导 FE×%d", "Preamble FE×%d"), k), A.hex(c, p, k), p, k, e) end
        local fe = e
        if fk == M.DLT645 then fe = f645(A, T, u8, fr, c, q, e, ver645 or 0)
        elseif fk == M.DLT698 and bad_len then fe = f698_badlen(A, T, u8, fr, c, q, e)
        elseif fk == M.DLT698 then fe = f698(A, T, u8, fr, c, q, last)
        elseif fk == M.MODBUS then fe = fmodbus(A, T, u8, fr, c, q, flen)
        elseif fk == M.DLMS then fe = fhdlc(A, T, u8, fr, c, q, last)
        elseif fk == M.DLMS_WRAPPER then fe = fwrapper(A, T, u8, fr, c, q, flen) end
        frames[#frames + 1] = fr
        spans[#spans + 1] = { p, fe - p }
        p = fe
    end
    local real, last_end = 0, off
    for _, s in ipairs(spans) do if s then real = real + 1; last_end = s[1] + s[2] end end
    if autod then
        A.add(kids, c, string.format(TA("识别为 %s", "Detected as %s"), M.kind_name(kind)), "", off, last_end - off, e)
    end
    for i, fr in ipairs(frames) do
        if real <= 1 or not spans[i] then
            for _, nd in ipairs(fr) do kids[#kids + 1] = nd end
        else
            local g = A.add(kids, c, string.format(TA("第%d帧", "Frame %d"), i), "", spans[i][1], spans[i][2], e)
            kids[g].kids = fr
        end
    end
end

return M
