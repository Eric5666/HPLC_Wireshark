--[[
    packet-nw_2021.lua
    南网 NW_2021 双模通信(高速载波+无线) 数据链路层协议 dissector
    依据: 南网双模 2021 报批稿。字段坐标对照 Qt 监控器 src/protocol/nw_protocol/nw_2021/*
          与 Python 参考 BPLCMonitorPython_SG 的 MPDU_Class.py / MSDU_Class.py。

    与国网 GW_2022 (packet-gw_2022.lua) 的主要差异:
      - FCH byte0: 帧类型(3b) + 接入指示ConInd(1b) + 短网络标识SNID(4b),
        非国网的 DT(3b)+网络类型(5b)+NID(24b)
      - 各帧型 FCH 可变区域字段坐标不同(信标含信标周期计数BPC, SOF 的 PB数/TMI 在字节7)
      - ACK 帧按扩展帧类型细分(常规/网络搜索/同步/无线切频), 非国网 SACK
      - SOF 物理块 = PB头(4B) + 块体(PBSize-8) + 保留(1B) + CRC24(3B),
        非国网的 头(1B) + 体(PBSize-4) + CRC24(3B); 多块时块体需重组出 MAC 帧
      - MAC 帧头 32B长/12B短(MACHeadFlag 决定), MSDU 帧头 = 目的/源MAC(48b)+VLAN(32b)+MSDU类型,
        非国网的 16B 帧头 + MSDU类型单字节
      - 管理消息 MMe: 头 6B(MMVersion+MMType16b+RSV24b), 非国网的 4B MMTYPE
      - FCCS(CRC24) / BPCS(CRC32) / PB CRC24 / MSDU ICV(CRC32) 算法与国网一致

    ★ 字节序约定 (关键, 与 GW_2022 相同):
      - 字节内 bit0 = LSB
      - 跨字节 bit 字段(12bit TEI 等): little-endian bit 序, 用 read_bits()
      - 整字节多字节字段(16/24/32bit): little-endian, 用 le_uint()
      - 时间戳(BTS/基准NTB)=NTB值, 25MHz时钟, 40ns/tick, 约171.8s回绕

    覆盖:
      - MPDU 帧控制 16B (FCH: 帧类型/ConInd/SNID)         [完整]
      - 信标/SOF/ACK(4种扩展)/网间协调 可变区域             [完整]
      - 信标帧载荷: 固定头6B + 管理信息条目 + BPCS + 保留   [完整]
      - SOF 物理块(多块重组) + MAC帧(长/短头/单跳) + MSDU   [完整]
      - MMe 管理消息 17 种 MMType                          [完整]
      - APP 应用层报文(通道控制信息+业务报文头+BID释义)     [完整]
      - FCCS / PB CRC24 / BPCS / MSDU ICV 校验             [完整:原始值+计算值+校验通过标志]

    使用:
      tshark -r capture.pcap -X lua_script:packet-nw_2021.lua -V
      (pcap linktype: USER2=149 载波 / USER3=150 无线, 由 bin2pcap.py --nw 生成)
]]

-- Wireshark Lua 位运算: 标准版有 bit 库, 但为兼容所有环境(含定制版无 bit 库),
-- 全部用纯算术实现, 不依赖 bit/bit32/原生 & 运算符.
local function band(a, b)  -- 按位与
    local r, p = 0, 1
    while a > 0 and b > 0 do
        if a % 2 == 1 and b % 2 == 1 then r = r + p end
        a, b, p = math.floor(a / 2), math.floor(b / 2), p * 2
    end
    return r
end

-- 按位异或 (纯算术, 不依赖 bit 库)
local function bxor(a, b)
    local r, p = 0, 1
    while a > 0 or b > 0 do
        local ba, bb = a % 2, b % 2
        if ba ~= bb then r = r + p end
        a, b, p = math.floor(a / 2), math.floor(b / 2), p * 2
    end
    return r
end

-- CRC24 (poly=0xC60001, init=0, LSB-first, 校验前 len-3 字节, 结果末 3B 小端)
-- 与 Qt fieldspec.h crc24_lsb / Python MPDU_Class.cal_crc24 一致 (GW_2022/NW_2021 同算法)
local crc24_table = {}
for v = 0, 255 do
    local crc = v
    for _ = 1, 8 do
        if band(crc, 1) == 1 then
            crc = bxor(math.floor(crc / 2), 0xC60001)
        else
            crc = math.floor(crc / 2)
        end
    end
    crc24_table[v] = band(crc, 0xFFFFFF)
end

local function crc24_lsb(tvb, off, len)
    local crc = 0
    for i = 0, len - 3 - 1 do
        local idx = band(bxor(crc, tvb(off + i, 1):uint()), 0xFF)
        crc = bxor(math.floor(crc / 256), crc24_table[idx])
    end
    return band(crc, 0xFFFFFF)
end

-- CRC32 (poly=0xEDB88320, init=0xFFFFFFFF, LSB-first, 末取反, 校验前 len-4 字节)
-- 与 Qt fieldspec.h crc32_le / Python cal_crc32 一致 (MSDU ICV/信标 BPCS 同算法)
local crc32_table = {}
for v = 0, 255 do
    local crc = v
    for _ = 1, 8 do
        if band(crc, 1) == 1 then
            crc = bxor(math.floor(crc / 2), 0xEDB88320)
        else
            crc = math.floor(crc / 2)
        end
    end
    crc32_table[v] = crc
end

local function crc32_le(tvb, off, len)
    local crc = 0xFFFFFFFF
    for i = 0, len - 4 - 1 do
        local idx = band(bxor(crc, tvb(off + i, 1):uint()), 0xFF)
        crc = bxor(math.floor(crc / 256), crc32_table[idx])
    end
    return bxor(crc, 0xFFFFFFFF)  -- 末取反
end

-- 语言开关: 与 GW_2022 相同策略 (界面语言 → Wireshark 个人配置目录的 language 文件, 环境变量可覆盖)
local function system_is_chinese()
    -- 1) 区域设置环境变量 (POSIX 优先级 LC_ALL > LC_MESSAGES > LANG, 首个非空者决定; 都没设再看 GNU LANGUAGE)
    local function env(name)
        local v = os.getenv(name)
        if v and v ~= "" then return v end
        return nil
    end
    local lc = env("LC_ALL") or env("LC_MESSAGES") or env("LANG")
    if lc then
        if lc:lower():match("^zh") then return true end
    else
        local language = env("LANGUAGE")
        if language and language:lower():match("^zh") then return true end
    end
    -- 2) 仅 Windows: 注册表 LocaleName (如 zh-CN; GUI 从桌面启动时通常无 LANG)
    --    非 Windows 绝不执行: POSIX shell 会把 "2>nul" 当成重定向到当前目录下名为 nul 的文件并创建它,
    --    而且 Linux/macOS 上本就没有 reg 命令
    local sep = (type(package) == "table" and type(package.config) == "string"
                 and package.config:sub(1, 1)) or "/"
    if sep ~= "\\" or lc then return false end
    if type(io) ~= "table" or type(io.popen) ~= "function" then return false end
    local ok, h = pcall(io.popen, 'reg query "HKCU\\Control Panel\\International" /v LocaleName 2>nul')
    if ok and h then
        local out = h:read("*a") or ""
        h:close()
        if out:lower():match("zh%-") then return true end
    end
    return false
end

-- Wireshark 界面语言文件路径 (跨平台, 取不到返回 nil, 调用方回退默认语言, 绝不抛错)
--   Windows : %APPDATA%\Wireshark\language
--   其他平台: 优先 Wireshark API Dir.personal_config_path("language") (pcall 包住, 存在才用),
--             否则 $XDG_CONFIG_HOME/wireshark/language, 再否则 $HOME/.config/wireshark/language
--             (macOS 的 Wireshark 同样用 ~/.config/wireshark)
-- 旧代码 os.getenv("APPDATA") .. "\\Wireshark\\language" 在 Linux/macOS 上 getenv 返回 nil,
-- 拼接抛错导致整个插件加载失败
local function wireshark_language_file()
    local sep = (type(package) == "table" and type(package.config) == "string"
                 and package.config:sub(1, 1)) or "/"
    local function env(name)
        local v = os.getenv(name)
        if v and v ~= "" then return v end
        return nil
    end
    local function ws_api_path()
        if type(Dir) ~= "table" and type(Dir) ~= "userdata" then return nil end
        local ok_get, fn = pcall(function() return Dir.personal_config_path end)
        if not ok_get or type(fn) ~= "function" then return nil end
        local ok, p = pcall(fn, "language")
        if ok and type(p) == "string" and p ~= "" then return p end
        return nil
    end
    if sep == "\\" then
        local appdata = env("APPDATA")
        if appdata then return appdata .. "\\Wireshark\\language" end
        return ws_api_path()
    end
    local p = ws_api_path()
    if p then return p end
    local xdg = env("XDG_CONFIG_HOME")
    if xdg then return xdg .. sep .. "wireshark" .. sep .. "language" end
    local home = env("HOME")
    if home then return home .. sep .. ".config" .. sep .. "wireshark" .. sep .. "language" end
    return nil
end

local function detect_english()
    -- 1) 环境变量覆盖 (NW_2021_LANG=en/zh)
    local env = os.getenv("NW_2021_LANG")
    if env == "en" then return true end
    if env == "zh" then return false end
    -- 2) 读 Wireshark language 文件
    local lang_file = wireshark_language_file()
    local f = lang_file and io.open(lang_file, "r")
    if f then
        local content = f:read("*a")
        f:close()
        local lang = content:match("language:%s*(%S+)")
        if lang then
            if lang:lower():match("^zh") then return false end
            if lang:lower():match("^en") then return true end
            return not system_is_chinese()
        end
    end
    -- 3) 回退: 系统语言
    return not system_is_chinese()
end

local nw_english = detect_english()

-- 双语显示名: 按界面语言返回中文或英文
local function T(zh, en)
    if nw_english then return en end
    return zh
end
-- 字段树节点名恒英文(链路层与应用层一致);中文第一参留作注释,值/含义/协议描述仍走 T 双语
local function TA(zh, en) return en end

local nw = Proto("nw_2021", T("南网NW_2021 双模通信数据链路层协议", "NW_2021 Dual-Mode Data Link Layer Protocol"))

-- 类型/状态/模式具名常量表(与 C++ NW_2021_* 枚举同名同值;Lua 无枚举;值映射表键为定义处不改)
local NW_2021_FrameType = { BEACON = 0, SOF = 1, ACK = 2, COORD = 3 }
local NW_2021_AckExtType = { Normal = 0, Search = 1, Sync = 2, FrequencySwitch = 3 }
local NW_2021_PacketType = { AckNack = 0x0, DataForward = 0x1, Command = 0x2,
  EventReport = 0x3, ReaderFrame = 0x4, BroadcastCmd = 0x5, DataSubscribe = 0x6,
  Test = 0xE, FactoryFrame = 0xF }
local NW_2021_AckNackBid = { Confirm = 0x00, Deny = 0x01 }
local NW_2021_DataForwardBid = { ToDevice = 0x00, ToModule = 0x01,
  ConcurrentMeterReading = 0x02, InterStationComm = 0x03 }
local NW_2021_CommandBid = { QuerySearchResult = 0x00, IssueSearchList = 0x01,
  FileTransfer = 0x02, EnableDisableNodeEv = 0x03, NodeRestart = 0x04,
  NodeInfoQuery = 0x05, IssueCommAddrMap = 0x06, QueryNodeRunStatus = 0x07,
  QueryNodeChannelInfo = 0x08, QueryModuleRunParam = 0x09, PhaseIdent = 0x10,
  TestFrame = 0xF0 }
local NW_2021_EventReportBid = { MeterEvent = 0x00, PowerOnOff = 0x01, DeviceEvent = 0x02 }
local NW_2021_ReaderFrameBid = { CcoProtocol = 0x00, SerialForward = 0x01 }
local NW_2021_BroadcastCmdBid = { NodeRestart = 0x04, NodeInfoQuery = 0x05,
  QueryNodeRunStatus = 0x07, QueryNodeChannelInfo = 0x08 }
local NW_2021_DataSubscribeBid = { DataSubscription = 0x00 }
local NW_2021_MMeType = { MME_ASSOCREQ = 0x0030, MME_ASSOCCNF = 0x0031,
  MME_CHANGEPROXYREQ = 0x0032, MME_ASSOCIND = 0x0034, MME_CHANGEPROXYCNF = 0x0037,
  MME_ASSOCGATHERIND = 0x003A, MME_CHANGEPROXYBITMAPCNF = 0x003B, MME_LEAVEIND = 0x0049,
  MME_HEARTBEATCHECK = 0x0051, MME_DISCOVERNODELIST = 0x0055, MME_DELAYLEAVEIND = 0x005D,
  MME_SUCCESSRATEREPORT = 0x005E, MME_ZEROCROSSNTBCOLLECTIND = 0x0062,
  MME_ZEROCROSSNTBREPORT = 0x0063, MME_NETDIAGNOSE = 0x0064,
  MME_IOT_ASSOC_REQ = 0x00A0, MME_IOT_ASSOC_IND = 0x00A1, MME_IOT_LEAVE_IND = 0x00A2,
  SplcOnlyFirst = 0x0080, SplcOnlyLast = 0x0085 }
local NW_2021_PortNum = { BUSINESS_PORT = 0x11, MGMT_PORT = 0x13 }
local NW_2021_VlanTag = { MANAGEMENT = 0x8100 }
local NW_2021_MacVersion = { STANDARD = 1, SingleHop = 2 }
local NW_2021_MacHeadFlag = { LONG_HEAD = 0, SHORT_HEAD = 1 }
local NW_2021_BeaconItemType = { STA_CAPABILITY = 0x01, TIME_SLOT_ALLOC = 0x02,
  ROUTE_PARAM = 0x06, BAND_CHANGE = 0x07, BAND_PROBE = 0x0A, CALENDAR_SYNC = 0x0B,
  RF_ROUTE_PARAM = 0x0C, RF_CHANNEL_CHANGE = 0x0D, LITE_STA_SLOT = 0x0E }
local Tei = { Unassigned = 0, Cco = 1, Broadcast = 0xFFF }
local StdVersion = { Bplc = 1, Splc = 2 }
local NwShortMsgType = { Application = 1, RfDiscoverList = 2,
  ReservedFirst = 3, ReservedLast = 127, Ipv4 = 128 }
local TransDirectionFlag = { Downlink = 0x00, Uplink = 0x80 }
local DiagnoseIeType = { StaAttribute = 0, StaRoute = 1, NeighborChannel = 2, NeighborChannelBitmap = 3 }
local MsduTypeByte = { ManagementLow = 0xE1, ManagementHigh = 0x88 }

-- =========================================================================
-- TEI ↔ MAC 映射表 (按 SNID 分组)
-- 从历史帧学习: 关联确认/关联指示/关联汇总/发现列表/信标站点能力条目 都携带 TEI+MAC
-- 之后在 Source/Destination 列附加显示 MAC 地址
-- =========================================================================
local tei_mac_map = {}   -- tei_mac_map[snid][tei] = "xx:xx:xx:xx:xx:xx"
local cur_snid = 0       -- 当前解析帧的 SNID (主 dissector 设置)

-- 6 字节 MAC → "xx:xx:xx:xx:xx:xx"
local function mac_to_str(tvb, off)
    if off + 6 > tvb:len() then return nil end
    return string.format("%02x:%02x:%02x:%02x:%02x:%02x",
        tvb(off,1):uint(), tvb(off+1,1):uint(), tvb(off+2,1):uint(),
        tvb(off+3,1):uint(), tvb(off+4,1):uint(), tvb(off+5,1):uint())
end

-- 记录 TEI → MAC (TEI=0 未分配 / 0xFFF 广播不记录)
local function record_tei_mac(tei, mac_str)
    if not tei or tei == Tei.Unassigned or tei == Tei.Broadcast or not mac_str then return end
    if not tei_mac_map[cur_snid] then tei_mac_map[cur_snid] = {} end
    tei_mac_map[cur_snid][tei] = mac_str
end

-- 查询 TEI → MAC, 无则返回 nil
local function lookup_tei_mac(snid, tei)
    local m = tei_mac_map[snid]
    if not m then return nil end
    return m[tei]
end

-- =========================================================================
-- value_string 表
-- =========================================================================
local dt_vals = {
    [0] = T("信标帧", "Beacon"), [1] = T("SOF", "SOF"),
    [2] = T("ACK 确认帧", "ACK"), [3] = T("网间协调帧", "Coordination"),
}
local ack_ext_type_vals = {
    [0] = T("常规 ACK", "Normal ACK"), [1] = T("网络搜索帧", "Network Search"),
    [2] = T("同步帧", "Sync"),
    [10] = T("时隙预约(南网扩展)", "Slot Reservation"), [11] = T("测距响应(南网扩展)", "Ranging Response"),
    [12] = T("测距请求(南网扩展)", "Ranging Request"),
}
local beacon_type_vals = {
    [0] = T("发现信标", "Discovery Beacon"), [1] = T("代理信标", "Proxy Beacon"), [2] = T("中央信标", "Central Beacon"),
}
-- 相线: 信标可变区域/关联请求用 (0=未知); 站点能力/CSMA时隙用 (0=全相线)
local phase_unk_vals = {
    [0] = T("未知", "Unknown"), [1] = T("A相线", "Line A"), [2] = T("B相线", "Line B"), [3] = T("C相线", "Line C"),
}
local phase_all_vals = {
    [0] = T("全相线", "All lines"), [1] = T("A相线", "Line A"), [2] = T("B相线", "Line B"), [3] = T("C相线", "Line C"),
}
local role_vals = {
    [0] = T("未知", "Unknown"), [1] = T("站点 STA", "STA"), [2] = T("代理站点 PCO", "PCO"), [4] = T("中央协调器 CCO", "CCO"),
}
local rf_ie_type_vals = {
    [0] = T("站点属性信息", "STA attribute info"), [1] = T("站点路由信息", "STA route info"),
    [2] = T("邻居信道信息(非位图版)", "Neighbor channel info (non-bitmap)"),
    [3] = T("邻居信道信息(位图版)", "Neighbor channel info (bitmap)"),
}
local beacon_entry_type_vals = {
    [0x01] = T("站点能力条目", "STA Capability Item"), [0x02] = T("时隙分配条目", "Time Slot Allocation Item"),
    [0x06] = T("路由参数条目", "Route Parameter Item"), [0x07] = T("频段变更条目", "Band Change Item"),
    [0x0A] = T("频段探测条目", "Band Probe Item"), [0x0B] = T("万年历同步条目", "Calendar Sync Item"),
    -- 表142 分配 0x0C/0x0D/0x0E;表152/153 头列 0x09/0x0A 为旧编号残留
    [0x0C] = T("无线路由参数条目", "RF Route Parameter Item"),
    [0x0D] = T("无线信道变更条目", "RF Channel Change Item"),
    [0x0E] = T("精简信标站点信息及时隙条目", "Lite Beacon STA Info & Slot Item"),
}
-- 载波频段(表156,精简信标 0x0E 条目用)
local lite_band_vals = {
    [0] = T("1.953~11.96MHz", "1.953~11.96 MHz"), [1] = T("2.441~5.615MHz", "2.441~5.615 MHz"),
    [2] = T("0.781~2.930MHz", "0.781~2.930 MHz"),
}
local ncb_type_vals = { [0] = T("发现信标", "Discovery Beacon"), [1] = T("代理信标", "Proxy Beacon") }
local msdu_type_long_vals = {
    [0x88E1] = T("管理消息报文", "Management message"), [0x0001] = T("应用层报文", "Application packet"),
}
local msdu_type_short_vals = { [0x01] = T("应用层报文", "Application packet") }
-- MAC 头枚举与 Qt 监控器字典对齐(南网第5部分 表6/表7/表8;字典外值即保留)
local mac_version_vals = {
    [0] = T("保留", "Reserved"), [1] = T("本标准协议", "This standard"),
    [2] = T("保留", "Reserved"), [3] = T("保留", "Reserved"),
}
local mac_send_type_vals = {
    [0] = T("单播,需要确认回应", "Unicast, ACK required"),
    [1] = T("全网广播,不需要回应", "Network broadcast, no ACK"),
    [2] = T("本地广播,不需要回应", "Local broadcast, no ACK"),
    [3] = T("全网广播,需要确认回应", "Network broadcast, ACK required"),
    [4] = T("本地广播,需要确认回应", "Local broadcast, ACK required"),
}
local mac_bcast_dir_vals = {
    [0] = T("保留", "Reserved"), [1] = T("下行广播", "Downlink broadcast"),
    [2] = T("上行广播", "Uplink broadcast"), [3] = T("保留", "Reserved"),
}
-- MCS 释义(南网第2部分 表129, 与国网表28 逐值相同)
local mcs_vals = {
    [0] = T("分集4次 BPSK 码率1/2", "diversity 4, BPSK, code rate 1/2"),
    [1] = T("分集2次 BPSK 码率1/2", "diversity 2, BPSK, code rate 1/2"),
    [2] = T("分集2次 QPSK 码率1/2", "diversity 2, QPSK, code rate 1/2"),
    [3] = T("分集1次 QPSK 码率1/2", "diversity 1, QPSK, code rate 1/2"),
    [4] = T("分集1次 QPSK 码率4/5", "diversity 1, QPSK, code rate 4/5"),
    [5] = T("分集1次 16QAM 码率1/2", "diversity 1, 16QAM, code rate 1/2"),
    [6] = T("分集1次 16QAM 码率4/5", "diversity 1, 16QAM, code rate 4/5"),
}
local mac_head_flag_vals = { [0] = T("长帧头(32B)", "Long head (32B)"), [1] = T("短帧头(12B)", "Short head (12B)") }
local mme_type_vals = {
    [0x0030] = T("关联请求 MMeAssocReq", "MMeAssocReq"),
    [0x0031] = T("关联确认 MMeAssocCnf", "MMeAssocCnf"),
    [0x0032] = T("代理变更请求 MMeChangeProxyReq", "MMeChangeProxyReq"),
    [0x0034] = T("关联指示 MMeAssocInd", "MMeAssocInd"),
    [0x0037] = T("代理变更确认 MMeChangeProxyCnf", "MMeChangeProxyCnf"),
    [0x003A] = T("关联汇总指示 MMeAssocGatherInd", "MMeAssocGatherInd"),
    [0x003B] = T("代理变更确认位图版 MMeChangeProxyBitMapCnf", "MMeChangeProxyBitMapCnf"),
    [0x0049] = T("离线指示 MMeLeaveInd", "MMeLeaveInd"),
    [0x0051] = T("心跳检测 MMeHeartBeatCheck", "MMeHeartBeatCheck"),
    [0x0055] = T("发现列表 MMeDiscoverNodeList", "MMeDiscoverNodeList"),
    [0x005D] = T("延迟离线指示 MMeDelayLeaveInd", "MMeDelayLeaveInd"),
    [0x005E] = T("通信成功率上报 MMeSuccessRateReport", "MMeSuccessRateReport"),
    [0x005F] = T("网络冲突上报 MMeNetworkConflictReport", "MMeNetworkConflictReport"),   -- SPLC-4 表129/BPLC-2 表204
    [0x0062] = T("过零NTB采集指示 MMeZeroCrossNTBCollectInd", "MMeZeroCrossNTBCollectInd"),
    [0x0063] = T("过零NTB上报 MMeZeroCrossNTBReport", "MMeZeroCrossNTBReport"),
    [0x0064] = T("网络诊断 MMeNetDiagnose", "MMeNetDiagnose"),
    [0x0070] = T("无线信道冲突上报 MMeRFChannelConflictReport", "MMeRFChannelConflictReport"),   -- SPLC-4 表137/BPLC-2 表212
    [0x00A0] = T("物联终端接入请求 MMeIoTAssocReq", "MMeIoTAssocReq"),   -- SPLC-4 表242/BPLC-2 表38 段
    [0x00A1] = T("物联终端接入确认 MMeIoTAssocInd", "MMeIoTAssocInd"),   -- SPLC-4 表242/BPLC-2 表38 段
    [0x00A2] = T("物联终端离线指示 MMeIoTLeaveInd", "MMeIoTLeaveInd"),   -- SPLC-4 表242/BPLC-2 表38 段
}
-- 关联确认结果 (表53)
local assoc_cnf_result_vals = {
    [0x00] = T("关联请求成功", "Association succeeded"), [0x01] = T("站点不在白名单中", "STA not in whitelist"),
    [0x03] = T("加入站点个数超过上限", "STA count over limit"), [0x04] = T("没有设置白名单列表", "No whitelist configured"),
    [0x05] = T("代理站点个数超过上限", "PCO count over limit"), [0x06] = T("子站点个数超过上限", "Child STA count over limit"),
    [0x08] = T("重复的MAC地址", "Duplicate MAC address"), [0x09] = T("超过拓扑层级", "Topology level exceeded"),
    [0x0A] = T("站点再次关联请求入网成功", "STA re-association succeeded"),
    [0x0B] = T("新站点试图以自己的子站点为代理入网", "New STA uses own child as proxy"),
    [0x0C] = T("组网拓扑中存在环路", "Loop in topology"), [0x0D] = T("CCO端未知原因出错", "CCO unknown error"),
}
-- 关联指示结果 (表58, 0x07=没有回复 / 0x0A=曾经入网再次入网)
local assoc_ind_result_vals = {
    [0x00] = T("关联请求成功", "Association succeeded"), [0x01] = T("站点不在白名单中", "STA not in whitelist"),
    [0x03] = T("加入站点个数超过上限", "STA count over limit"), [0x04] = T("没有设置白名单列表", "No whitelist configured"),
    [0x05] = T("代理站点个数超过上限", "PCO count over limit"), [0x06] = T("子站点个数超过上限", "Child STA count over limit"),
    [0x07] = T("没有回复", "No reply"), [0x08] = T("重复的MAC地址", "Duplicate MAC address"),
    [0x09] = T("超过拓扑层级", "Topology level exceeded"), [0x0A] = T("曾经入网的站点再次入网", "Former STA rejoined"),
    [0x0B] = T("新站点试图以自己的子站点为代理入网", "New STA uses own child as proxy"),
    [0x0C] = T("组网拓扑中存在环路", "Loop in topology"), [0x0D] = T("CCO端未知原因出错", "CCO unknown error"),
}
local last_pkt_vals = { [0] = T("不是最后一个分包", "Not last fragment"), [1] = T("是最后一个分包", "Last fragment") }
local proxy_change_reason_vals = { [1] = T("周期代理变更", "Periodic proxy change"), [2] = T("快速代理变更", "Fast proxy change") }
local proxy_change_result_vals = { [0] = T("变更成功", "Change succeeded") }
local gather_result_vals = { [0] = T("允许加入网络", "Allow join") }
local leave_reason_vals = {
    [0] = T("站点未入网却收到其报文", "STA not joined but packet received"),
    [2] = T("拓扑层级超过上限", "Topology level exceeds limit"), [4] = T("立即离线", "Leave immediately"),
}
local delay_leave_reason_vals = { [3] = T("站点不在最新白名单中", "STA not in latest whitelist") }
local route_type_vals = {
    [0] = T("错误路由类型", "Incorrect route"), [1] = T("同级路由类型", "Same-Level Route"),
    [2] = T("上级路由类型", "Upper-Level Route"), [3] = T("代理主路径路由类型", "Proxy Main Path Route"),
    [4] = T("上上级路由类型", "Upper-Upper-Level Route"),
}
local single_hop_route_type_vals = {
    [0] = T("错误的路由类型", "Incorrect route type"), [1] = T("同级备份路由类型", "Same-level backup route"),
    [2] = T("上级备份路由类型", "Upper-level backup route"), [3] = T("代理主路径路由类型", "Proxy Main Path Route"),
    [4] = T("上上级路由类型", "Upper-Upper-Level Route"),
}
local rate_calc_vals = { [0] = T("未完成", "Not finished"), [1] = T("已完成", "Finished") }
local device_type_vals = {
    [1] = T("抄控器", "Reader/CCO device"), [2] = T("集中器通信模块", "Concentrator comm module"),
    [3] = T("单相电表通信模块", "Meter comm module"), [4] = T("中继器", "Repeater"),
    [5] = T("II型采集器", "Type-II collector"), [6] = T("I型采集器", "Type-I collector"),
    [7] = T("三相表通信模块", "3-phase meter comm module"),
}
local mac_addr_type_vals = {
    [0] = T("电能表地址", "Meter address"), [1] = T("模块本身MAC地址", "Module MAC address"), [2] = T("采集器地址", "Collector address"),
}
local proxy_type_vals = { [2] = T("动态代理", "Dynamic proxy") }
local band_support_vals = { [0] = T("频段0和频段1", "Band 0 & 1"), [1] = T("频段0/1/2", "Band 0/1/2") }
local boot_reason_vals = { [0] = T("正常重启", "Normal boot") }
local band_vals = { [0] = "Band 0", [1] = "Band 1", [2] = "Band 2" }
local chip_id_vals = {
    [0] = T("保留", "Reserved"), [1] = "HS", [2] = "ES", [3] = "TC", [4] = "LH",
    [5] = "HT", [6] = "RS", [7] = "SW", [8] = "SC",
}
local collect_mode_vals = { [1] = T("下降沿采集", "Falling edge"), [2] = T("上升沿采集", "Rising edge") }
local app_port_vals = { [0x11] = T("业务报文", "Service packet"), [0x13] = T("管理报文", "Management packet") }
local app_packet_id_vals = { [0x0101] = T("CCO-STA 应用层报文", "CCO-STA APP packet") }
local app_packet_type_vals = {
    [0x0] = T("确认/否认", "ACK/NACK"), [0x1] = T("数据转发帧", "Data forward"),
    [0x2] = T("命令帧", "Command"), [0x3] = T("主动上报帧", "Event report"),
    [0x4] = T("抄控器相关协议", "Reader protocol"), [0x5] = T("广播命令帧", "Broadcast command"),
    [0x6] = T("数据订阅路由帧", "Data subscription route"), [0xE] = T("厂家调试", "Vendor debug"),
    [0xF] = T("厂测帧", "Factory frame"),
}

-- 业务标识释义(表9):按 (端口号, 帧类型, 业务标识) 联合判定,端口不匹配即保留组合(返回 nil);
-- 与 C++ src/protocol/common/nw_app_bid.h nw_app_bid_name 逐项一致(中英文案同 register_en)。
local function business_id_name(port, ptype, bid)
    local bp, mp = port == NW_2021_PortNum.BUSINESS_PORT, port == NW_2021_PortNum.MGMT_PORT
    local function on(ok, zh, en) if ok then return T(zh, en) end return nil end
    if ptype == NW_2021_PacketType.AckNack then
        if bid == NW_2021_AckNackBid.Confirm then return on(bp, "确认", "ACK") end
        if bid == NW_2021_AckNackBid.Deny then return on(bp, "否认", "NACK") end
    elseif ptype == NW_2021_PacketType.DataForward then
        if bid == NW_2021_DataForwardBid.ToDevice then return on(bp, "数据透传至设备", "Data Forward to Device") end
        if bid == NW_2021_DataForwardBid.ToModule then return on(mp, "数据透传至模块", "Data Forward to Module") end
        if bid == NW_2021_DataForwardBid.ConcurrentMeterReading then return on(bp, "并发抄读端设备", "Concurrent Meter Reading") end
        if bid == NW_2021_DataForwardBid.InterStationComm then return on(mp, "站点间通信", "Inter-Station Communication") end
    elseif ptype == NW_2021_PacketType.Command then
        if bid == NW_2021_CommandBid.QuerySearchResult then return on(bp, "查询终端搜索结果", "Query Meter Search Result") end
        if bid == NW_2021_CommandBid.IssueSearchList then return on(bp, "下发搜索终端列表", "Distribute Meter Search List") end
        if bid == NW_2021_CommandBid.FileTransfer then return on(bp, "文件传输", "File Transmission") end
        if bid == NW_2021_CommandBid.EnableDisableNodeEv then return on(bp, "允许/禁止从节点事件", "Enable/Disable Node Event") end
        if bid == NW_2021_CommandBid.NodeRestart then return on(bp, "从节点重启", "Reboot Node") end
        if bid == NW_2021_CommandBid.NodeInfoQuery then return on(bp, "从节点信息查询", "Query Node Info") end
        if bid == NW_2021_CommandBid.IssueCommAddrMap then return on(bp, "下发通信地址映射表列表", "Distribute Address Map") end
        if bid == NW_2021_CommandBid.QueryNodeRunStatus then return on(mp, "查询从节点运行状态信息", "Query Node Running Status") end
        if bid == NW_2021_CommandBid.QueryNodeChannelInfo then return on(mp, "查询从节点信道信息", "Query Node Channel Info") end
        if bid == NW_2021_CommandBid.QueryModuleRunParam then return on(mp, "查询模块运行参数", "Query Module Running Parameters") end
        if bid == NW_2021_CommandBid.PhaseIdent then return on(bp, "台区户变关系/相位识别", "Station/Phase Identification") end
        if bid == NW_2021_CommandBid.TestFrame then return on(bp, "测试帧", "Test Frame") end
    elseif ptype == NW_2021_PacketType.EventReport then
        if bid == NW_2021_EventReportBid.MeterEvent then return on(bp, "电表事件主动上报", "Meter Event Report") end
        if bid == NW_2021_EventReportBid.PowerOnOff then return on(mp, "停上电事件上报", "Power On/Off Event Report") end
        if bid == NW_2021_EventReportBid.DeviceEvent then
            if mp then return T("通信模块事件上报", "Comm Module Event Report") end
            return on(bp, "设备事件主动上报", "Device Event Report")
        end
    elseif ptype == NW_2021_PacketType.ReaderFrame then
        if bid == NW_2021_ReaderFrameBid.CcoProtocol then return on(bp, "抄控器-CCO协议", "Reader-CCO Protocol") end
        if bid == NW_2021_ReaderFrameBid.SerialForward then return on(bp, "数据透传串口转发", "Data Forward via UART") end
    elseif ptype == NW_2021_PacketType.BroadcastCmd then
        if bid == NW_2021_BroadcastCmdBid.NodeRestart then return on(bp, "从节点重启", "Reboot Node") end
        if bid == NW_2021_BroadcastCmdBid.NodeInfoQuery then return on(bp, "从节点信息查询", "Query Node Info") end
        if bid == NW_2021_BroadcastCmdBid.QueryNodeRunStatus then return on(mp, "查询从节点运行状态信息", "Query Node Running Status") end
        if bid == NW_2021_BroadcastCmdBid.QueryNodeChannelInfo then return on(mp, "查询从节点信道信息", "Query Node Channel Info") end
    elseif ptype == NW_2021_PacketType.DataSubscribe then
        if bid == NW_2021_DataSubscribeBid.DataSubscription then return on(bp, "数据订阅业务", "Data Subscription") end
    end
    return nil
end

-- =========================================================================
-- ProtoField 定义 (第一参数 = filter abbr, 统一 nw_2021. 前缀)
-- =========================================================================
local f = {}

-- MPDU 帧控制 (16B)
f.fc_dt = ProtoField.uint8 ("nw_2021.fc.dt", TA("帧类型", "Frame Type"), base.DEC, dt_vals, 0x07)
f.fc_conind = ProtoField.bool ("nw_2021.fc.conind", TA("接入指示(ConInd)", "Access Indication (ConInd)"), 8, nil, 0x08)
f.fc_snid = ProtoField.uint8 ("nw_2021.fc.snid", TA("短网络标识(SNID)", "Short Network ID (SNID)"), base.HEX, nil, 0xF0)
f.fc_vf = ProtoField.bytes ("nw_2021.fc.vf", TA("可变区域", "Variant Field"), base.NONE)
f.fc_std_ver = ProtoField.uint8 ("nw_2021.fc.std_ver", TA("标准版本号", "Standard Version"), base.DEC, nil, 0xF0)
f.fc_fccs = ProtoField.uint24 ("nw_2021.fc.fccs", TA("帧控制校验序列(FCCS,CRC24)", "Frame Control Check Sequence (FCCS, CRC24)"), base.HEX)
f.fc_fccs_calc = ProtoField.uint24 ("nw_2021.fc.fccs_calc", TA("FCCS 计算值", "FCCS Calculated"), base.HEX)
f.fc_fccs_ok = ProtoField.bool ("nw_2021.fc.fccs_ok", TA("FCCS 校验通过", "FCCS Check Passed"), 8, nil, 0x01)

-- 信标帧可变区域 (字节1-12, 载波/无线同坐标至源TEI)
f.beacon_bts = ProtoField.uint32 ("nw_2021.beacon.bts", TA("信标时间戳(BTS,原始NTB)", "Beacon Timestamp (BTS, raw NTB)"), base.DEC)
f.beacon_bts_sec = ProtoField.double ("nw_2021.beacon.bts_sec", TA("信标时间戳", "Beacon Timestamp"), base.DEC)
f.beacon_bpc = ProtoField.uint32 ("nw_2021.beacon.bpc", TA("信标周期计数(BPC)", "Beacon Period Count (BPC)"), base.DEC)
f.beacon_src_tei = ProtoField.uint16 ("nw_2021.beacon.src_tei", TA("源TEI", "Source TEI"), base.DEC)
f.beacon_tmi = ProtoField.uint8 ("nw_2021.beacon.tmi", TA("载波映射表索引(TMI)", "Tone Map Index (TMI)"), base.DEC, nil, 0xF0)
f.beacon_symbol_cnt = ProtoField.uint16 ("nw_2021.beacon.symbol_cnt", TA("符号数", "Symbol Count"), base.DEC)
f.beacon_phase = ProtoField.uint8 ("nw_2021.beacon.phase", TA("信标相线", "Beacon Line"), base.DEC, phase_unk_vals, 0x0C)
f.beacon_pblen = ProtoField.uint8 ("nw_2021.beacon.pblen", TA("载荷PB大小(无线)", "Payload PB Size (RF)"), base.DEC, nil, 0x0F)
f.beacon_mcs = ProtoField.uint8 ("nw_2021.beacon.mcs", TA("调制编码方式(MCS,无线)", "MCS (RF)"), base.DEC, mcs_vals, 0xF0)
f.beacon_rsv1 = ProtoField.uint8 ("nw_2021.beacon.rsv1", TA("保留", "Reserved"), base.HEX, nil, 0xF0)
f.beacon_rsv2 = ProtoField.uint8 ("nw_2021.beacon.rsv2", TA("保留", "Reserved"), base.HEX, nil, 0x0F)
f.beacon_rsv3 = ProtoField.uint8 ("nw_2021.beacon.rsv3", TA("保留", "Reserved"), base.HEX, nil, 0x02)

-- SOF 帧可变区域 (字节1-12)
f.sof_src_tei = ProtoField.uint16 ("nw_2021.sof.src_tei", TA("源TEI", "Source TEI"), base.DEC)
f.sof_dst_tei = ProtoField.uint16 ("nw_2021.sof.dst_tei", TA("目的TEI", "Destination TEI"), base.DEC)
f.sof_lid = ProtoField.uint8 ("nw_2021.sof.lid", TA("链路标识符(LID)", "Link Identifier (LID)"), base.DEC)
f.sof_pb_num = ProtoField.uint8 ("nw_2021.sof.pb_num", TA("物理块个数(载波)", "PB Count (PLC)"), base.DEC, nil, 0x0F)
f.sof_tmi = ProtoField.uint8 ("nw_2021.sof.tmi", TA("载波映射表索引(TMI,载波)", "Tone Map Index (TMI, PLC)"), base.DEC, nil, 0xF0)
f.sof_frame_len = ProtoField.uint16 ("nw_2021.sof.frame_len", TA("帧长", "Frame Length"), base.DEC)
f.sof_tmi_ext = ProtoField.uint8 ("nw_2021.sof.tmi_ext", TA("扩展TMI(TMI_EXT)", "Extended TMI"), base.DEC, nil, 0x0F)
f.sof_pblen = ProtoField.uint8 ("nw_2021.sof.pblen", TA("载荷PB大小(无线)", "Payload PB Size (RF)"), base.DEC, nil, 0xF0)
f.sof_mcs = ProtoField.uint8 ("nw_2021.sof.mcs", TA("调制编码方式(MCS,无线)", "MCS (RF)"), base.DEC, mcs_vals, 0x0F)
f.sof_symbol_cnt = ProtoField.uint16 ("nw_2021.sof.symbol_cnt", TA("符号数(载波)", "Symbol Count (PLC)"), base.DEC)
f.sof_tei_filter = ProtoField.uint8 ("nw_2021.sof.tei_filter", TA("目的TEI过滤标志", "Destination TEI Filter Flag"), base.DEC)
f.sof_resend = ProtoField.uint8 ("nw_2021.sof.resend", TA("重传标志", "Re-transmission Flag"), base.DEC)
f.sof_rsv = ProtoField.uint32 ("nw_2021.sof.rsv", TA("保留", "Reserved"), base.HEX)

-- ACK 帧可变区域 (按扩展帧类型, 字节12 低4bit)
f.ack_ext_type = ProtoField.uint8 ("nw_2021.ack.ext_type", TA("扩展帧类型", "Extended Frame Type"), base.DEC, ack_ext_type_vals, 0x0F)
f.ack_rx_res = ProtoField.uint8 ("nw_2021.ack.rx_res", TA("接收结果", "Receive Result"), base.DEC, nil, 0x0F)
f.ack_rx_status = ProtoField.uint8 ("nw_2021.ack.rx_status", TA("接收状态", "Receive Status"), base.HEX, nil, 0xF0)
f.ack_dst_tei = ProtoField.uint16 ("nw_2021.ack.dst_tei", TA("目的TEI", "Destination TEI"), base.DEC)
f.ack_rx_pb_num = ProtoField.uint8 ("nw_2021.ack.rx_pb_num", TA("接收物理块个数", "Received PB Count"), base.DEC, nil, 0xF0)
f.ack_dst_mac = ProtoField.ether ("nw_2021.ack.dst_mac", TA("目的地址(MAC)", "Destination Address (MAC)"))
f.ack_search_tei = ProtoField.uint16 ("nw_2021.ack.search_tei", TA("网络搜索站点TEI", "Search STA TEI"), base.DEC)
f.ack_sync_ts = ProtoField.uint32 ("nw_2021.ack.sync_ts", TA("同步时间戳(NTB)", "Sync Timestamp (NTB)"), base.DEC)
f.ack_sync_tei = ProtoField.uint16 ("nw_2021.ack.sync_tei", TA("同步站点TEI", "Sync STA TEI"), base.DEC)
f.ack_seq = ProtoField.uint8 ("nw_2021.ack.seq", TA("序号", "Sequence Number"), base.DEC)
f.ack_rsv = ProtoField.uint32 ("nw_2021.ack.rsv", TA("保留", "Reserved"), base.HEX)
-- 无线选择确认(双模通信技术规范 第2部分 表132):字节1高半字节全保留
f.ack_rsv_b1 = ProtoField.uint8 ("nw_2021.ack.rsv_b1", TA("保留", "Reserved"), base.HEX, nil, 0xF0)

-- 网间协调帧可变区域 (字节1-12)
f.coord_nbr_bmp = ProtoField.uint16 ("nw_2021.coord.nbr_bmp", TA("邻居网络号位图", "Neighbor Network ID Bitmap"), base.HEX)
f.coord_rf_ch = ProtoField.uint8 ("nw_2021.coord.rf_ch", TA("本网络无线信道编号", "RF Channel Number"), base.DEC)
f.coord_rsv_b3 = ProtoField.uint8 ("nw_2021.coord.rsv_b3", TA("保留", "Reserved"), base.HEX)
f.coord_rsv_opt = ProtoField.uint8 ("nw_2021.coord.rsv_opt", TA("保留", "Reserved"), base.HEX, nil, 0x0C)
f.coord_rsv1 = ProtoField.uint16 ("nw_2021.coord.rsv1", TA("保留", "Reserved"), base.HEX, nil, 0x03FF)
f.coord_duration = ProtoField.uint16 ("nw_2021.coord.duration", TA("持续时间(×40ms)", "Duration (×40ms)"), base.DEC)
f.coord_rsv2 = ProtoField.uint8 ("nw_2021.coord.rsv2", TA("保留", "Reserved"), base.HEX, nil, 0x01)
f.coord_band_end_flag = ProtoField.uint8 ("nw_2021.coord.band_end_flag", TA("带宽截止标志", "Band End Flag"), base.DEC, {[0]=T("无截止","None"),[1]=T("有截止","Ended")}, 0x02)
f.coord_option = ProtoField.uint8 ("nw_2021.coord.option", TA("option", "option"), base.DEC, nil, 0x0C)
f.coord_rsv3 = ProtoField.uint8 ("nw_2021.coord.rsv3", TA("保留", "Reserved"), base.HEX, nil, 0xF0)
f.coord_band_end_offset = ProtoField.uint16 ("nw_2021.coord.band_end_offset", TA("带宽截止偏移(×4ms)", "Band End Offset (×4ms)"), base.DEC)
f.coord_band_start_offset = ProtoField.uint16 ("nw_2021.coord.band_start_offset", TA("带宽开始偏移(×4ms)", "Band Start Offset (×4ms)"), base.DEC)
f.coord_rsv0 = ProtoField.uint8 ("nw_2021.coord.rsv0", TA("保留", "Reserved"), base.HEX, nil, 0x0F)

-- SOF 物理块 (南网: PB头4B + 块体(PBSize-8) + 保留1B + CRC24 3B)
f.pb_hdr = ProtoField.bytes ("nw_2021.pb.hdr", TA("物理块头(PB头)", "PB Header"), base.NONE)
f.pb_size = ProtoField.uint16 ("nw_2021.pb.size", TA("物理块大小", "PB Size"), base.DEC)
f.pb_body = ProtoField.bytes ("nw_2021.pb.body", TA("物理块体(PB Body)", "PB Body"), base.NONE)
f.pb_rsv = ProtoField.uint8 ("nw_2021.pb.rsv", TA("保留", "Reserved"), base.HEX)
f.pb_pbcs = ProtoField.uint24 ("nw_2021.pb.pbcs", TA("物理块检查序列(PBCS,CRC24)", "PB Check Sequence (PBCS, CRC24)"), base.HEX)
f.pb_crc_ok = ProtoField.bool ("nw_2021.pb.crc_ok", TA("CRC24校验通过", "CRC24 Check Passed"), 8, nil, 0x01)
f.pb_crc_calc = ProtoField.uint24 ("nw_2021.pb.crc_calc", TA("CRC24计算值", "CRC24 Calculated"), base.HEX)
f.pb_padding = ProtoField.bytes ("nw_2021.pb.padding", TA("填充(Padding)", "Padding"), base.NONE)

-- 信标帧载荷固定头 (6B)
f.beacon_type = ProtoField.uint8 ("nw_2021.beacon.type", TA("信标类型", "Beacon Type"), base.DEC, beacon_type_vals, 0x07)
f.beacon_net_cplt = ProtoField.bool ("nw_2021.beacon.net_cplt", TA("组网标志位", "Networking Flag"), 8, nil, 0x08)
f.beacon_multi_net = ProtoField.bool ("nw_2021.beacon.multi_net", TA("多网络优选功能标志", "Multi-Network Choose Flag"), 8, nil, 0x20)
f.beacon_start_assoc = ProtoField.bool ("nw_2021.beacon.start_assoc", TA("开始关联标志", "Start Association Flag"), 8, nil, 0x40)
f.beacon_net_seq = ProtoField.uint8 ("nw_2021.beacon.net_seq", TA("组网序列号", "Networking Sequence Number"), base.DEC)
f.beacon_snid = ProtoField.uint8 ("nw_2021.beacon.snid", TA("短网络标识(信标)", "Short Network ID (Beacon)"), base.HEX, nil, 0x0F)
f.beacon_head_rsv = ProtoField.bytes ("nw_2021.beacon.head_rsv", TA("保留", "Reserved"), base.NONE)

-- 信标管理信息
f.beacon_entry_cnt = ProtoField.uint8 ("nw_2021.beacon.entry_cnt", TA("信标条目数", "Beacon Item Count"), base.DEC)
f.beacon_ent_type = ProtoField.uint8 ("nw_2021.beacon.ent.type", TA("信标条目头", "Beacon Item Head"), base.HEX, beacon_entry_type_vals)
f.beacon_ent_len = ProtoField.uint16 ("nw_2021.beacon.ent.len", TA("信标条目长度", "Beacon Item Length"), base.DEC)
f.beacon_ent_data = ProtoField.bytes ("nw_2021.beacon.ent.data", TA("信标条目内容", "Beacon Item Content"), base.NONE)
f.beacon_bpcs = ProtoField.uint32 ("nw_2021.beacon.bpcs", TA("帧载荷校验序列(BPCS,CRC32)", "Beacon Payload Check Sequence (BPCS, CRC32)"), base.HEX)
f.beacon_bpcs_calc = ProtoField.uint32 ("nw_2021.beacon.bpcs_calc", TA("BPCS 计算值", "BPCS Calculated"), base.HEX)
f.beacon_bpcs_ok = ProtoField.bool ("nw_2021.beacon.bpcs_ok", TA("BPCS 校验通过", "BPCS Check Passed"), 8, nil, 0x01)
f.beacon_bpcs_rsv = ProtoField.uint8 ("nw_2021.beacon.bpcs_rsv", TA("保留字节", "Reserved Byte"), base.HEX)

-- 站点能力条目 (0x01, 计量自动化系统双模通信技术规范第2部分 表144, 内容 20B)
f.ent_net_level = ProtoField.uint8 ("nw_2021.beacon.cap.net_level", TA("层级数", "Level"), base.DEC, nil, 0x3F)
f.ent_sta_line = ProtoField.uint8 ("nw_2021.beacon.cap.sta_line", TA("站点相线", "STA Line"), base.DEC, phase_all_vals, 0xC0)
f.ent_tei = ProtoField.uint16 ("nw_2021.beacon.cap.tei", TA("TEI", "TEI"), base.DEC)
f.ent_role = ProtoField.uint8 ("nw_2021.beacon.cap.role", TA("角色", "Role"), base.DEC, role_vals, 0xF0)
f.ent_beacon_usage = ProtoField.uint8 ("nw_2021.beacon.cap.beacon_usage", TA("信标使用标志", "Beacon Usage Flag"), base.DEC, {[0]=T("不使用信标评估信道","Not used for estimation"),[1]=T("使用信标评估信道","Used for estimation")})
f.ent_sta_mac = ProtoField.ether ("nw_2021.beacon.cap.sta_mac", TA("发送信标站点MAC", "Beacon TX STA MAC"), base.NONE)
f.ent_pco_tei = ProtoField.uint16 ("nw_2021.beacon.cap.pco_tei", TA("代理站点TEI", "Proxy TEI"), base.DEC)
f.ent_rf_hop = ProtoField.uint8 ("nw_2021.beacon.cap.rf_hop", TA("链路上RF跳数", "RF Link Hop"), base.DEC, nil, 0xF0)
f.ent_path_rate = ProtoField.uint32 ("nw_2021.beacon.cap.path_rate", TA("路径最低通信成功率", "Path Min Comm Rate"), base.DEC)
f.ent_cap_rsv = ProtoField.bytes ("nw_2021.beacon.cap.rsv", TA("保留", "Reserved"), base.NONE)

-- 时隙分配条目 (0x02, 固定头 24B + 可变长区)
f.ent_nc_beacon_cnt = ProtoField.uint8 ("nw_2021.beacon.slot.nc_beacon_cnt", TA("非中央信标时隙总数", "Non-CCO Beacon Slot Count"), base.DEC)
f.ent_c_beacon_cnt = ProtoField.uint8 ("nw_2021.beacon.slot.c_beacon_cnt", TA("中央信标时隙总数", "CCO Beacon Slot Count"), base.DEC)
f.ent_csma_line_cnt = ProtoField.uint8 ("nw_2021.beacon.slot.csma_line_cnt", TA("CSMA时隙相线个数", "CSMA Slot Line Count"), base.DEC)
f.ent_proxy_beacon_cnt = ProtoField.uint8 ("nw_2021.beacon.slot.proxy_beacon_cnt", TA("代理信标时隙总数", "Proxy Beacon Slot Count"), base.DEC)
f.ent_beacon_slot_len = ProtoField.uint16 ("nw_2021.beacon.slot.beacon_slot_len", TA("信标时隙长度(×100us)", "Beacon Slot Length (×100us)"), base.DEC)
f.ent_csma_slot_size = ProtoField.uint8 ("nw_2021.beacon.slot.csma_slot_size", TA("CSMA时隙大小(×10ms)", "CSMA Slot Size (×10ms)"), base.DEC)
f.ent_bcsma_line_cnt = ProtoField.uint8 ("nw_2021.beacon.slot.bcsma_line_cnt", TA("绑定CSMA相线个数", "Binding CSMA Line Count"), base.DEC)
f.ent_bcsma_lid = ProtoField.uint8 ("nw_2021.beacon.slot.bcsma_lid", TA("绑定CSMA链路标识符", "Binding CSMA Link ID"), base.DEC)
f.ent_tdma_slot_len = ProtoField.uint16 ("nw_2021.beacon.slot.tdma_slot_len", TA("TDMA时隙长度(×100us)", "TDMA Slot Length (×100us)"), base.DEC)
f.ent_tdma_lid = ProtoField.uint8 ("nw_2021.beacon.slot.tdma_lid", TA("TDMA链路标识符", "TDMA Link ID"), base.DEC)
f.ent_bp_start_ntb = ProtoField.uint32 ("nw_2021.beacon.slot.bp_start_ntb", TA("信标周期起始网络基准时", "Beacon Period Start NTB"), base.HEX)
f.ent_bp_len = ProtoField.uint32 ("nw_2021.beacon.slot.bp_len", TA("信标周期长度(×100us)", "Beacon Period Length (×100us)"), base.DEC)
f.ent_slot_rsv = ProtoField.uint32 ("nw_2021.beacon.slot.rsv", TA("保留", "Reserved"), base.HEX)
-- 非中央信标信息 (2B/条)
f.ent_ncb_tei = ProtoField.uint16 ("nw_2021.beacon.ncb.tei", TA("TEI", "TEI"), base.DEC)
f.ent_ncb_type = ProtoField.uint8 ("nw_2021.beacon.ncb.type", TA("信标类型", "Beacon Type"), base.DEC, ncb_type_vals, 0x10)
f.ent_ncb_rsv = ProtoField.uint8 ("nw_2021.beacon.ncb.rsv", TA("保留", "Reserved"), base.HEX, nil, 0xE0)
-- CSMA/绑定CSMA 时隙信息 (4B/条)
f.ent_csma_len = ProtoField.uint24 ("nw_2021.beacon.csma.len", TA("CSMA时隙长度(×100us)", "CSMA Slot Length (×100us)"), base.DEC)
f.ent_csma_phase = ProtoField.uint8 ("nw_2021.beacon.csma.phase", TA("CSMA时隙相线", "CSMA Slot Line"), base.DEC, phase_all_vals)
f.ent_bcsma_len = ProtoField.uint24 ("nw_2021.beacon.bcsma.len", TA("绑定CSMA时隙长度(×100us)", "Binding CSMA Slot Length (×100us)"), base.DEC)
f.ent_bcsma_phase = ProtoField.uint8 ("nw_2021.beacon.bcsma.phase", TA("绑定CSMA时隙相线", "Binding CSMA Slot Line"), base.DEC, phase_all_vals)

-- 路由参数条目 (0x06, 内容 32B)
f.ent_route_period = ProtoField.uint16 ("nw_2021.beacon.rp.route_period", TA("路由周期", "Route Period"), base.DEC)
f.ent_rp_rsv0 = ProtoField.uint16 ("nw_2021.beacon.rp.rsv0", TA("保留", "Reserved"), base.HEX)
f.ent_route_remain = ProtoField.uint16 ("nw_2021.beacon.rp.route_remain", TA("路由评估剩余时间", "Route Estimate Remaining"), base.DEC)
f.ent_rp_rsv1 = ProtoField.bytes ("nw_2021.beacon.rp.rsv1", TA("保留", "Reserved"), base.NONE)
f.ent_rp_cco_mac = ProtoField.ether ("nw_2021.beacon.rp.cco_mac", TA("CCO MAC地址", "CCO MAC Address"))

-- 频段变更条目 (0x07, 内容 5B)
f.ent_target_band = ProtoField.uint8 ("nw_2021.beacon.bc.target_band", TA("目标频段", "Target Band"), base.DEC, band_vals)
f.ent_band_remain = ProtoField.uint32 ("nw_2021.beacon.bc.band_remain", TA("频段切换剩余时间", "Band Switch Remaining"), base.DEC)

-- 万年历同步条目 (0x0B, 内容 8B)
f.ent_cal_time = ProtoField.uint32 ("nw_2021.beacon.cal.time", TA("CCO万年历(秒,自2000-01-01)", "CCO Calendar (s, since 2000-01-01)"), base.DEC)
f.ent_cal_ntb = ProtoField.uint32 ("nw_2021.beacon.cal.ntb", TA("CCO万年历NTB(40ns/tick)", "CCO Calendar NTB (40ns/tick)"), base.DEC)

-- 无线路由参数条目 (0x0C, 表152, 内容 2B)
f.ent_rfp_period = ProtoField.uint8 ("nw_2021.beacon.rfp.period", TA("无线发现列表周期", "RF Discover Period"), base.DEC)
f.ent_rfp_aging = ProtoField.uint8 ("nw_2021.beacon.rfp.aging", TA("无线接收率老化周期个数", "RF Aging Cycles"), base.DEC)
-- 无线信道变更条目 (0x0D, 表153, 内容 6B)
f.ent_rfc_channel = ProtoField.uint8 ("nw_2021.beacon.rfc.channel", TA("目标信道编号", "Target Channel"), base.DEC)
f.ent_rfc_option = ProtoField.uint8 ("nw_2021.beacon.rfc.option", TA("目标信道option", "Target Option"), base.DEC, nil, 0x03)
f.ent_rfc_rsv = ProtoField.uint8 ("nw_2021.beacon.rfc.rsv", TA("保留", "Reserved"), base.HEX, nil, 0xFC)
f.ent_rfc_remain = ProtoField.uint32 ("nw_2021.beacon.rfc.remain", TA("信道切换剩余时间", "Switch Remain Time"), base.DEC)
-- 精简信标站点信息及时隙条目 (0x0E, 计量自动化系统双模通信技术规范第2部分 表155, 内容 17B)
f.ent_lite_tei = ProtoField.uint16 ("nw_2021.beacon.lite.tei", TA("发送信标站点TEI", "Beacon STA TEI"), base.DEC)
f.ent_lite_pcotei = ProtoField.uint16 ("nw_2021.beacon.lite.pcotei", TA("代理站点TEI", "Proxy TEI"), base.DEC)
f.ent_lite_role = ProtoField.uint8 ("nw_2021.beacon.lite.role", TA("角色", "Role"), base.DEC, role_vals, 0x0F)
f.ent_lite_level = ProtoField.uint8 ("nw_2021.beacon.lite.level", TA("层级数", "Level"), base.DEC, nil, 0xF0)
f.ent_lite_mac = ProtoField.ether ("nw_2021.beacon.lite.mac", TA("发送信标站点MAC", "Beacon STA MAC"))
f.ent_lite_hop = ProtoField.uint8 ("nw_2021.beacon.lite.hop", TA("链路RF跳数", "RF Link Hop"), base.DEC, nil, 0x0F)
f.ent_lite_band = ProtoField.uint8 ("nw_2021.beacon.lite.band", TA("载波频段", "Carrier Band"), base.DEC, lite_band_vals, 0x30)
f.ent_lite_rsv = ProtoField.uint8 ("nw_2021.beacon.lite.rsv", TA("保留", "Reserved"), base.HEX, nil, 0xC0)
f.ent_lite_slot_ntb = ProtoField.uint32 ("nw_2021.beacon.lite.slot_ntb", TA("CSMA时隙开始时间(NTB)", "CSMA Slot Start (NTB)"), base.HEX)
f.ent_lite_slot_len = ProtoField.uint16 ("nw_2021.beacon.lite.slot_len", TA("CSMA时隙长度", "CSMA Slot Length"), base.DEC)

-- 精简信标载荷专用头 (表154, 12B, 仅无线;ReduceBeaconFlag=1)
f.lite_reduce = ProtoField.bool ("nw_2021.beacon.lite.reduce", TA("精简信标标志", "Reduce Beacon Flag"), 8, nil, 0x10)
f.lite_rsv0 = ProtoField.bool ("nw_2021.beacon.lite.head_rsv0", TA("保留", "Reserved"), 8, nil, 0x20)
f.lite_usage = ProtoField.bool ("nw_2021.beacon.lite.usage", TA("信标使用标志", "Beacon Usage Flag"), 8, nil, 0x80)
f.lite_cco_mac = ProtoField.ether ("nw_2021.beacon.lite.cco_mac", TA("CCO MAC", "CCO MAC"))
f.lite_period = ProtoField.uint32 ("nw_2021.beacon.lite.period", TA("信标周期计数", "Beacon Period Count"), base.DEC)

-- MAC 帧头 (标准帧 MSDU_BASE: 32B长/12B短; 单跳帧 MSDU_BASE_S: 4B)
f.mac_version = ProtoField.uint8 ("nw_2021.mac.version", TA("MAC帧版本", "MAC Frame Version"), base.DEC, mac_version_vals, 0x06)
f.mac_head_flag = ProtoField.uint8 ("nw_2021.mac.head_flag", TA("MAC帧头标志", "MAC Head Flag"), base.DEC, mac_head_flag_vals, 0x01)
f.mac_msdu_len = ProtoField.uint16 ("nw_2021.mac.msdu_len", TA("MSDU长度", "MSDU Length"), base.DEC)
f.mac_dst_tei = ProtoField.uint16 ("nw_2021.mac.dst_tei", TA("目的TEI", "Destination TEI"), base.DEC)
f.mac_src_tei = ProtoField.uint16 ("nw_2021.mac.src_tei", TA("源TEI", "Source TEI"), base.DEC)
f.mac_restart_cnt = ProtoField.uint8 ("nw_2021.mac.restart_cnt", TA("重启次数", "Restart Count"), base.DEC, nil, 0xF0)
f.mac_bcast_dir = ProtoField.uint8 ("nw_2021.mac.bcast_dir", TA("广播方向", "Broadcast Direction"), base.DEC, mac_bcast_dir_vals, 0xF0)
f.mac_send_type = ProtoField.uint8 ("nw_2021.mac.send_type", TA("发送类型", "Send Type"), base.DEC, mac_send_type_vals, 0x07)
f.mac_msdu_seq = ProtoField.uint16 ("nw_2021.mac.msdu_seq", TA("MSDU序列号", "MSDU Sequence Number"), base.DEC)
f.mac_hdr_rsv = ProtoField.bytes ("nw_2021.mac.hdr_rsv", TA("保留", "Reserved"), base.NONE)
-- MSDU 帧头 (长 18B: MAC48b×2 + VLAN32b + 类型16b; 短 2B: VLAN8b + 类型8b)
f.msdu_dst_mac = ProtoField.ether ("nw_2021.msdu.dst_mac", TA("原始目的MAC地址", "Original Destination MAC"))
f.msdu_src_mac = ProtoField.ether ("nw_2021.msdu.src_mac", TA("原始源MAC地址", "Original Source MAC"))
f.msdu_vlan = ProtoField.uint32 ("nw_2021.msdu.vlan", TA("VLAN标签(0x8100=管理消息)", "VLAN Tag (0x8100=Mgmt)"), base.HEX)
f.msdu_type = ProtoField.uint16 ("nw_2021.msdu.type", TA("MSDU类型", "MSDU Type"), base.HEX, msdu_type_long_vals)
f.msdu_vlan_s = ProtoField.uint8 ("nw_2021.msdu.vlan_s", TA("VLAN标签(短帧头)", "VLAN Tag (short head)"), base.HEX)
f.msdu_type_s = ProtoField.uint8 ("nw_2021.msdu.type_s", TA("MSDU类型(短帧头)", "MSDU Type (short head)"), base.HEX, msdu_type_short_vals)
-- 单跳帧头 (4B)
f.sh_type = ProtoField.uint8 ("nw_2021.sh.msg_type", TA("消息类型", "Message Type"), base.DEC)
f.sh_len = ProtoField.uint16 ("nw_2021.sh.msdu_len", TA("MSDU长度", "MSDU Length"), base.DEC)
f.sh_data = ProtoField.bytes ("nw_2021.sh.data", TA("MSDU载荷", "MSDU Payload"), base.NONE)
-- 无线发现列表(表214)信息单元
f.rf_mac = ProtoField.ether ("nw_2021.rf.mac", TA("站点 MAC 地址", "STA MAC Address"))
f.rf_seq = ProtoField.uint8 ("nw_2021.rf.seq", TA("统计序号", "Sequence Number"), base.DEC)
f.rf_ie_type = ProtoField.uint8 ("nw_2021.rf.ie_type", TA("信息单元类型", "IE Type"), base.DEC, rf_ie_type_vals, 0x7F)
f.rf_ie_ltype = ProtoField.uint8 ("nw_2021.rf.ie_ltype", TA("长度类型", "Length Type"), base.DEC, nil, 0x80)
f.rf_ie_len = ProtoField.uint16 ("nw_2021.rf.ie_len", TA("信息单元长度", "IE Length"), base.DEC)
-- 站点属性信息(表217, 14B)
f.rf_attr_cco = ProtoField.ether ("nw_2021.rf.attr.cco", TA("CCO MAC 地址", "CCO MAC Address"))
f.rf_attr_proxy = ProtoField.uint16 ("nw_2021.rf.attr.proxy", TA("代理 TEI", "Proxy TEI"), base.DEC)
f.rf_attr_role = ProtoField.uint8 ("nw_2021.rf.attr.role", TA("角色", "Role"), base.DEC, role_vals, 0xF0)
f.rf_attr_level = ProtoField.uint8 ("nw_2021.rf.attr.level", TA("层级", "Level"), base.DEC, nil, 0x0F)
f.rf_attr_hop = ProtoField.uint8 ("nw_2021.rf.attr.hop", TA("链路 RF 跳数", "RF Link Hop"), base.DEC, nil, 0xF0)
f.rf_attr_up = ProtoField.uint8 ("nw_2021.rf.attr.up", TA("代理上行接收率", "Proxy Up Rate"), base.DEC)
f.rf_attr_down = ProtoField.uint8 ("nw_2021.rf.attr.down", TA("代理下行接收率", "Proxy Down Rate"), base.DEC)
f.rf_attr_min = ProtoField.uint8 ("nw_2021.rf.attr.min", TA("链路最小接收率", "Min Link Rate"), base.DEC)
f.rf_attr_period = ProtoField.uint8 ("nw_2021.rf.attr.period", TA("无线发现列表周期", "RF Discover Period"), base.DEC)
f.rf_attr_aging = ProtoField.uint8 ("nw_2021.rf.attr.aging", TA("接收率老化周期个数", "Rate Aging Cycles"), base.DEC)
-- 站点路由信息(表218): 每条 2B = 下一跳TEI(12b) + 路由类型(4b)
f.rf_route_next_tei = ProtoField.uint16 ("nw_2021.rf.route.next_tei", TA("下一跳站点TEI", "Next Hop STA TEI"), base.DEC)
f.rf_route_type = ProtoField.uint8 ("nw_2021.rf.route.type", TA("路由类型", "Route Type"), base.DEC, single_hop_route_type_vals, 0xF0)
-- 邻居信道信息(表219/220 非位图版, 表226/227 位图版)
f.rf_ch_combo = ProtoField.uint8 ("nw_2021.rf.ch.combo", TA("组合类型", "Combination Type"), base.DEC, nil, 0x0F)
f.rf_ch_rsv = ProtoField.uint8 ("nw_2021.rf.ch.rsv", TA("保留", "Reserved"), base.HEX, nil, 0xF0)
f.rf_ch_rcv = ProtoField.uint8 ("nw_2021.rf.ch.rcv", TA("接收率", "Receive Rate"), base.DEC)
f.rf_ch_snr = ProtoField.uint8 ("nw_2021.rf.ch.snr", TA("信噪比", "SNR"), base.DEC)
f.rf_ch_rssi = ProtoField.uint8 ("nw_2021.rf.ch.rssi", TA("信号强度", "Signal Strength"), base.DEC)
f.rf_ch_start_tei = ProtoField.uint16 ("nw_2021.rf.ch.start_tei", TA("起始TEI", "Start TEI"), base.DEC)
f.rf_ch_bm = ProtoField.bytes ("nw_2021.rf.ch.bm", TA("位图", "Bitmap"))
-- MSDU 帧尾 ICV (CRC32)
f.mac_icv = ProtoField.uint32 ("nw_2021.mac.icv", TA("完整性校验值(ICV,CRC32)", "Integrity Check Value (ICV, CRC32)"), base.HEX)
f.mac_icv_calc = ProtoField.uint32 ("nw_2021.mac.icv_calc", TA("ICV 计算值", "ICV Calculated"), base.HEX)
f.mac_icv_ok = ProtoField.bool ("nw_2021.mac.icv_ok", TA("ICV 校验通过", "ICV Check Passed"), 8, nil, 0x01)

-- MMe 管理消息头 (6B)
f.mme_version = ProtoField.uint8 ("nw_2021.mme.version", TA("管理消息版本", "Management Message Version"), base.HEX)
f.mme_type = ProtoField.uint16 ("nw_2021.mme.type", TA("管理消息类型(MMType)", "Management Message Type (MMType)"), base.HEX, mme_type_vals)
f.mme_rsv = ProtoField.bytes ("nw_2021.mme.rsv", TA("保留", "Reserved"), base.NONE)

-- 物联终端接入系列(BPLC-2 表39/40/42;体偏移自 MMe 头 6B 之后)
f.mme_iot_rsv = ProtoField.uint8 ("nw_2021.mme.iot.rsv", TA("保留(表39 byte7 高4b)", "Reserved (Table 39 byte7 high)"), base.HEX, nil, 0xF0)
f.mme_iot_rsv2 = ProtoField.uint8 ("nw_2021.mme.iot.rsv2", TA("保留(表39 byte9 高4b)", "Reserved (Table 39 byte9 high)"), base.HEX, nil, 0xF0)
f.mme_iot_mac = ProtoField.ether ("nw_2021.mme.iot.mac", TA("物联终端设备地址", "IoT Device Address"))
f.mme_iot_gw = ProtoField.uint16 ("nw_2021.mme.iot.gw", TA("物联网关设备地址(TEI)", "IoT Gateway TEI"), base.DEC)
f.mme_iot_dev = ProtoField.uint8 ("nw_2021.mme.iot.dev", TA("设备类型", "Device Type"), base.DEC)
f.mme_iot_pwr = ProtoField.uint8 ("nw_2021.mme.iot.pwr", TA("功耗类型", "Power Type"), base.DEC, nil, 0x0F)
f.mme_iot_result = ProtoField.uint8 ("nw_2021.mme.iot.result", TA("接入结果", "Access Result"), base.DEC, {
    [0] = T("允许接入网络", "Allow network access"), [1] = T("认证失败", "Authentication Failed"),
})
f.mme_iot_reason = ProtoField.uint8 ("nw_2021.mme.iot.reason", TA("离线原因", "Leave Reason"), base.DEC, {
    [0] = T("CCO判定未接入网络需重新接入", "Not Joined, Rejoin Required"),
    [1] = T("不在认证名单中", "Not in Authentication List"),
})

-- 关联请求 MMeAssocReq (0x0030)
f.ar_sta_mac = ProtoField.ether ("nw_2021.assoc_req.sta_mac", TA("站点MAC地址", "STA MAC Address"))
f.ar_proxy_tei = ProtoField.uint16 ("nw_2021.assoc_req.proxy_tei", TA("候选代理TEI", "Candidate Proxy TEI"), base.DEC)
f.ar_link_type = ProtoField.bool ("nw_2021.assoc_req.link_type", TA("链路类型(1=无线)", "Link Type (1=RF)"), 8, nil, 0x10)
f.ar_link_rsv = ProtoField.uint8 ("nw_2021.assoc_req.link_rsv", TA("保留", "Reserved"), base.HEX, nil, 0xE0)
f.ar_phase = ProtoField.uint8 ("nw_2021.assoc_req.phase", TA("相线", "Line"), base.DEC, phase_unk_vals)
f.ar_dev_type = ProtoField.uint8 ("nw_2021.assoc_req.dev_type", TA("设备类型", "Device Type"), base.DEC, device_type_vals)
f.ar_rsv = ProtoField.bytes ("nw_2021.assoc_req.rsv", TA("保留", "Reserved"), base.NONE)
f.ar_mac_type = ProtoField.uint8 ("nw_2021.assoc_req.mac_type", TA("MAC地址类型", "MAC Address Type"), base.DEC, mac_addr_type_vals)
f.ar_module = ProtoField.uint8 ("nw_2021.assoc_req.module", TA("模块类型", "Module Type"), base.DEC, nil, 0x03)
f.ar_link = ProtoField.uint8 ("nw_2021.assoc_req.link", TA("链路信息", "Link Info"), base.DEC, nil, 0x7C)
f.ar_assoc_rand = ProtoField.uint32 ("nw_2021.assoc_req.assoc_rand", TA("站点关联随机数", "Association Random Number"), base.DEC)
f.ar_manuf_info = ProtoField.bytes ("nw_2021.assoc_req.manuf_info", TA("厂家自定义信息", "Vendor Custom Info"), base.NONE)
f.ar_boot_reason = ProtoField.uint8 ("nw_2021.assoc_req.boot_reason", TA("系统启动原因", "Boot Reason"), base.DEC, boot_reason_vals)
f.ar_boot_ver = ProtoField.uint8 ("nw_2021.assoc_req.boot_ver", TA("BOOT版本号", "BOOT Version"), base.DEC)
f.ar_soft_ver = ProtoField.uint16 ("nw_2021.assoc_req.soft_ver", TA("软件版本号", "Software Version"), base.DEC)
f.ar_ver_year = ProtoField.uint8 ("nw_2021.assoc_req.ver_year", TA("版本时间-年(+2000)", "Version Year (+2000)"), base.DEC, nil, 0x7F)
f.ar_ver_month = ProtoField.uint8 ("nw_2021.assoc_req.ver_month", TA("版本时间-月", "Version Month"), base.DEC, nil, 0x78)
f.ar_ver_day = ProtoField.uint8 ("nw_2021.assoc_req.ver_day", TA("版本时间-日", "Version Day"), base.DEC, nil, 0xF8)
f.ar_manuf_id = ProtoField.uint16 ("nw_2021.assoc_req.manuf_id", TA("厂家代码", "Manufacturer ID"), base.HEX)
f.ar_chip_code = ProtoField.uint16 ("nw_2021.assoc_req.chip_code", TA("芯片代码", "Chip Code"), base.HEX)
f.ar_hard_rst = ProtoField.uint16 ("nw_2021.assoc_req.hard_rst", TA("硬复位累积次数", "Hard Reset Count"), base.DEC)
f.ar_soft_rst = ProtoField.uint16 ("nw_2021.assoc_req.soft_rst", TA("软复位累积次数", "Soft Reset Count"), base.DEC)
f.ar_proxy_type = ProtoField.uint8 ("nw_2021.assoc_req.proxy_type", TA("代理类型", "Proxy Type"), base.DEC, proxy_type_vals)
f.ar_net_sn = ProtoField.uint8 ("nw_2021.assoc_req.net_sn", TA("组网序列号", "Networking Sequence Number"), base.DEC)
f.ar_mme_ver = ProtoField.uint8 ("nw_2021.assoc_req.mme_ver", TA("MMe版本号", "MMe Version"), base.DEC, nil, 0x1E)
f.ar_band_support = ProtoField.uint8 ("nw_2021.assoc_req.band_support", TA("支持频段标识", "Band Support"), base.DEC, band_support_vals, 0x03)
f.ar_e2e_seq = ProtoField.uint32 ("nw_2021.assoc_req.e2e_seq", TA("端到端序列号", "End-to-End Sequence Number"), base.DEC)

-- 关联确认 MMeAssocCnf (0x0031)
f.ac_sta_mac = ProtoField.ether ("nw_2021.assoc_cnf.sta_mac", TA("站点MAC地址", "STA MAC Address"))
f.ac_result = ProtoField.uint8 ("nw_2021.assoc_cnf.result", TA("结果", "Result"), base.HEX, assoc_cnf_result_vals)
f.ac_sta_level = ProtoField.uint8 ("nw_2021.assoc_cnf.sta_level", TA("站点层级", "STA Level"), base.DEC)
f.ac_sta_tei = ProtoField.uint16 ("nw_2021.assoc_cnf.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)
f.ac_proxy_tei = ProtoField.uint16 ("nw_2021.assoc_cnf.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.ac_total_pkgs = ProtoField.uint8 ("nw_2021.assoc_cnf.total_pkgs", TA("总分包数", "Total Packages"), base.DEC)
f.ac_pkg_idx = ProtoField.uint8 ("nw_2021.assoc_cnf.pkg_idx", TA("分包序号", "Package Index"), base.DEC)
f.ac_last_pkg = ProtoField.uint8 ("nw_2021.assoc_cnf.last_pkg", TA("最后一个分包标识", "Last Packet Flag"), base.DEC, last_pkt_vals)
f.ac_link_type = ProtoField.bool ("nw_2021.assoc_cnf.link_type", TA("链路类型(1=无线)", "Link Type (1=RF)"), 8, nil, 0x01)
f.ac_carrier = ProtoField.uint8 ("nw_2021.assoc_cnf.carrier", TA("载波频段", "Carrier Band"), base.DEC, band_vals, 0x06)
f.ac_assoc_rand = ProtoField.uint32 ("nw_2021.assoc_cnf.assoc_rand", TA("站点关联随机数", "Association Random Number"), base.DEC)
f.ac_reassoc_time = ProtoField.uint32 ("nw_2021.assoc_cnf.reassoc_time", TA("重新关联时间", "Re-association Time"), base.DEC)
f.ac_e2e_seq = ProtoField.uint32 ("nw_2021.assoc_cnf.e2e_seq", TA("端到端序列号", "End-to-End Sequence Number"), base.DEC)
f.ac_path_seq = ProtoField.uint32 ("nw_2021.assoc_cnf.path_seq", TA("路径序号", "Path Sequence Number"), base.DEC)
f.ac_net_sn = ProtoField.uint8 ("nw_2021.assoc_cnf.net_sn", TA("组网序列号", "Networking Sequence Number"), base.DEC)
f.ac_mme_ver = ProtoField.uint8 ("nw_2021.assoc_cnf.mme_ver", TA("MMe版本号", "MMe Version"), base.DEC, nil, 0x0F)
f.ac_detech = ProtoField.bool ("nw_2021.assoc_cnf.detech", TA("detechFlag", "detechFlag"), 8, nil, 0x10)
-- 路由信息 (关联确认/关联指示共用)
f.ri_straight_sta = ProtoField.uint16 ("nw_2021.route_info.straight_sta", TA("直连站点数", "Direct STA Count"), base.DEC)
f.ri_straight_pco = ProtoField.uint16 ("nw_2021.route_info.straight_pco", TA("直连代理数", "Direct PCO Count"), base.DEC)
f.ri_table_size = ProtoField.uint16 ("nw_2021.route_info.table_size", TA("路由表大小", "Route Table Size"), base.DEC)
f.ri_rsv = ProtoField.uint16 ("nw_2021.route_info.rsv", TA("保留", "Reserved"), base.HEX)
f.ri_sta_tei = ProtoField.uint16 ("nw_2021.route_info.sta_tei", TA("直连站点TEI", "Direct STA TEI"), base.DEC)
f.ri_pco_tei = ProtoField.uint16 ("nw_2021.route_info.pco_tei", TA("直连代理TEI", "Direct PCO TEI"), base.DEC)
f.ri_pco_child_cnt = ProtoField.uint16 ("nw_2021.route_info.pco_child_cnt", TA("代理子站点数", "PCO Child Count"), base.DEC)
f.ri_child_tei = ProtoField.uint16 ("nw_2021.route_info.child_tei", TA("子站点TEI", "Child STA TEI"), base.DEC)
f.ri_link_type = ProtoField.bool ("nw_2021.route_info.link_type", TA("链路类型(1=无线)", "Link Type (1=RF)"), 8, nil, 0x10)
f.ri_link_rsv = ProtoField.uint8 ("nw_2021.route_info.link_rsv", TA("保留", "Reserved"), base.HEX, nil, 0xE0)

-- 代理变更请求 MMeChangeProxyReq (0x0032)
f.cpr_sta_tei = ProtoField.uint16 ("nw_2021.cproxy_req.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)
f.cpr_new_proxy = ProtoField.uint16 ("nw_2021.cproxy_req.new_proxy", TA("新代理TEI", "New Proxy TEI"), base.DEC)
f.cpr_link_type = ProtoField.bool ("nw_2021.cproxy_req.link_type", TA("链路类型(1=无线)", "Link Type (1=RF)"), 8, nil, 0x10)
f.cpr_link_rsv = ProtoField.uint8 ("nw_2021.cproxy_req.link_rsv", TA("保留", "Reserved"), base.HEX, nil, 0xE0)
f.cpr_old_proxy = ProtoField.uint16 ("nw_2021.cproxy_req.old_proxy", TA("旧代理TEI", "Old Proxy TEI"), base.DEC)
f.cpr_proxy_type = ProtoField.uint8 ("nw_2021.cproxy_req.proxy_type", TA("代理类型", "Proxy Type"), base.DEC, proxy_type_vals)
f.cpr_reason = ProtoField.uint8 ("nw_2021.cproxy_req.reason", TA("原因", "Reason"), base.DEC, proxy_change_reason_vals)
f.cpr_phase = ProtoField.uint8 ("nw_2021.cproxy_req.phase", TA("站点相线", "STA Line"), base.DEC, phase_unk_vals)
f.cpr_link = ProtoField.uint8 ("nw_2021.cproxy_req.link", TA("链路信息", "Link Info"), base.DEC, nil, 0x1F)
f.cpr_e2e_seq = ProtoField.uint32 ("nw_2021.cproxy_req.e2e_seq", TA("端到端序列号", "End-to-End Sequence Number"), base.DEC)
f.cpr_net_sn = ProtoField.uint8 ("nw_2021.cproxy_req.net_sn", TA("组网序列号", "Networking Sequence Number"), base.DEC)
f.cpr_rsv = ProtoField.bytes ("nw_2021.cproxy_req.rsv", TA("保留", "Reserved"), base.NONE)

-- 关联指示 MMeAssocInd (0x0034)
f.ai_result = ProtoField.uint8 ("nw_2021.assoc_ind.result", TA("结果", "Result"), base.HEX, assoc_ind_result_vals)
f.ai_sta_level = ProtoField.uint8 ("nw_2021.assoc_ind.sta_level", TA("站点层级", "STA Level"), base.DEC)
f.ai_sta_mac = ProtoField.ether ("nw_2021.assoc_ind.sta_mac", TA("站点MAC地址", "STA MAC Address"))
f.ai_cco_mac = ProtoField.ether ("nw_2021.assoc_ind.cco_mac", TA("CCO MAC地址", "CCO MAC Address"))
f.ai_sta_tei = ProtoField.uint16 ("nw_2021.assoc_ind.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)
f.ai_proxy_tei = ProtoField.uint16 ("nw_2021.assoc_ind.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.ai_link_type = ProtoField.bool ("nw_2021.assoc_ind.link_type", TA("链路类型(1=无线)", "Link Type (1=RF)"), 8, nil, 0x01)
f.ai_carrier = ProtoField.uint8 ("nw_2021.assoc_ind.carrier", TA("载波频段", "Carrier Band"), base.DEC, band_vals, 0x06)
f.ai_rsv = ProtoField.bytes ("nw_2021.assoc_ind.rsv", TA("保留", "Reserved"), base.NONE)
f.ai_total_pkgs = ProtoField.uint8 ("nw_2021.assoc_ind.total_pkgs", TA("总分包数", "Total Packages"), base.DEC)
f.ai_pkg_idx = ProtoField.uint8 ("nw_2021.assoc_ind.pkg_idx", TA("分包序号", "Package Index"), base.DEC)
f.ai_last_pkg = ProtoField.uint8 ("nw_2021.assoc_ind.last_pkg", TA("最后一个分包标识", "Last Packet Flag"), base.DEC, last_pkt_vals)
f.ai_assoc_rand = ProtoField.uint32 ("nw_2021.assoc_ind.assoc_rand", TA("站点关联随机数", "Association Random Number"), base.DEC)
f.ai_net_sn = ProtoField.uint8 ("nw_2021.assoc_ind.net_sn", TA("组网序列号", "Networking Sequence Number"), base.DEC)
f.ai_reassoc_time = ProtoField.uint32 ("nw_2021.assoc_ind.reassoc_time", TA("重新关联时间", "Re-association Time"), base.DEC)
f.ai_e2e_seq = ProtoField.uint32 ("nw_2021.assoc_ind.e2e_seq", TA("端到端序列号", "End-to-End Sequence Number"), base.DEC)

-- 代理变更确认 MMeChangeProxyCnf (0x0037)
f.cpc_result = ProtoField.uint32 ("nw_2021.cproxy_cnf.result", TA("结果", "Result"), base.DEC, proxy_change_result_vals)
f.cpc_total_pkgs = ProtoField.uint8 ("nw_2021.cproxy_cnf.total_pkgs", TA("总分包数", "Total Packages"), base.DEC)
f.cpc_pkg_idx = ProtoField.uint8 ("nw_2021.cproxy_cnf.pkg_idx", TA("分包序号", "Package Index"), base.DEC)
f.cpc_sta_tei = ProtoField.uint16 ("nw_2021.cproxy_cnf.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)
f.cpc_proxy_tei = ProtoField.uint16 ("nw_2021.cproxy_cnf.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.cpc_child_cnt = ProtoField.uint16 ("nw_2021.cproxy_cnf.child_cnt", TA("子站点数", "Child STA Count"), base.DEC)
f.cpc_net_sn = ProtoField.uint8 ("nw_2021.cproxy_cnf.net_sn", TA("组网序列号", "Networking Sequence Number"), base.DEC)
f.cpc_link_type = ProtoField.bool ("nw_2021.cproxy_cnf.link_type", TA("链路类型(1=无线)", "Link Type (1=RF)"), 8, nil, 0x01)
f.cpc_rsv = ProtoField.bytes ("nw_2021.cproxy_cnf.rsv", TA("保留", "Reserved"), base.NONE)
f.cpc_e2e_seq = ProtoField.uint32 ("nw_2021.cproxy_cnf.e2e_seq", TA("端到端序列号", "End-to-End Sequence Number"), base.DEC)
f.cpc_path_seq = ProtoField.uint32 ("nw_2021.cproxy_cnf.path_seq", TA("路径序号", "Path Sequence Number"), base.DEC)
f.cpc_child_tei = ProtoField.uint16 ("nw_2021.cproxy_cnf.child_tei", TA("子站点TEI", "Child STA TEI"), base.DEC)

-- 关联汇总指示 MMeAssocGatherInd (0x003A)
f.ag_result = ProtoField.uint8 ("nw_2021.assoc_gather.result", TA("结果", "Result"), base.DEC, gather_result_vals)
f.ag_sta_level = ProtoField.uint8 ("nw_2021.assoc_gather.sta_level", TA("站点层级", "STA Level"), base.DEC)
f.ag_cco_mac = ProtoField.ether ("nw_2021.assoc_gather.cco_mac", TA("CCO MAC地址", "CCO MAC Address"))
f.ag_proxy_tei = ProtoField.uint16 ("nw_2021.assoc_gather.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.ag_net_sn = ProtoField.uint8 ("nw_2021.assoc_gather.net_sn", TA("组网序列号", "Networking Sequence Number"), base.DEC)
f.ag_gather_cnt = ProtoField.uint8 ("nw_2021.assoc_gather.gather_cnt", TA("新站点数", "New STA Count"), base.DEC)
f.ag_carrier = ProtoField.uint8 ("nw_2021.assoc_gather.carrier", TA("载波频段", "Carrier Band"), base.DEC, band_vals, 0x03)
f.ag_rsv = ProtoField.bytes ("nw_2021.assoc_gather.rsv", TA("保留", "Reserved"), base.NONE)
f.ag_sta_mac = ProtoField.ether ("nw_2021.assoc_gather.sta_mac", TA("站点MAC地址", "STA MAC Address"))
f.ag_sta_tei = ProtoField.uint16 ("nw_2021.assoc_gather.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)

-- 代理变更确认位图版 MMeChangeProxyBitMapCnf (0x003B)
f.cpb_result = ProtoField.uint32 ("nw_2021.cproxy_bmp.result", TA("结果", "Result"), base.DEC, proxy_change_result_vals)
f.cpb_sta_tei = ProtoField.uint16 ("nw_2021.cproxy_bmp.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)
f.cpb_proxy_tei = ProtoField.uint16 ("nw_2021.cproxy_bmp.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.cpb_net_sn = ProtoField.uint8 ("nw_2021.cproxy_bmp.net_sn", TA("组网序列号", "Networking Sequence Number"), base.DEC)
f.cpb_child_bmp = ProtoField.bytes ("nw_2021.cproxy_bmp.child_bmp", TA("子站点位图(130B)", "Child STA Bitmap (130B)"), base.NONE)
f.cpb_link_type = ProtoField.bool ("nw_2021.cproxy_bmp.link_type", TA("链路类型(1=无线)", "Link Type (1=RF)"), 8, nil, 0x01)
f.cpb_e2e_seq = ProtoField.uint32 ("nw_2021.cproxy_bmp.e2e_seq", TA("端到端序列号", "End-to-End Sequence Number"), base.DEC)
f.cpb_path_seq = ProtoField.uint32 ("nw_2021.cproxy_bmp.path_seq", TA("路径序号", "Path Sequence Number"), base.DEC)

-- 离线指示 MMeLeaveInd (0x0049)
f.li_sta_tei = ProtoField.uint16 ("nw_2021.leave.sta_tei", TA("离线站点TEI", "Leave STA TEI"), base.DEC)
f.li_reason = ProtoField.uint16 ("nw_2021.leave.reason", TA("原因", "Reason"), base.DEC, leave_reason_vals)
f.li_sta_mac = ProtoField.ether ("nw_2021.leave.sta_mac", TA("离线站点MAC地址", "Leave STA MAC Address"))
f.li_proxy_tei = ProtoField.uint16 ("nw_2021.leave.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.li_rsv = ProtoField.bytes ("nw_2021.leave.rsv", TA("保留", "Reserved"), base.NONE)

-- 心跳检测 MMeHeartBeatCheck (0x0051)
f.hb_ostei = ProtoField.uint16 ("nw_2021.hb.ostei", TA("原始源TEI", "Original Source TEI"), base.DEC)
f.hb_max_disc_tei = ProtoField.uint16 ("nw_2021.hb.max_disc_tei", TA("发现站点数最大的站点TEI", "Max Discovery STA TEI"), base.DEC)
f.hb_max_disc_cnt = ProtoField.uint32 ("nw_2021.hb.max_disc_cnt", TA("最大的发现站点数", "Max Discovery STA Count"), base.DEC)
f.hb_disc_bmp = ProtoField.bytes ("nw_2021.hb.disc_bmp", TA("可发现站点位图(130B)", "Discoverable STA Bitmap (130B)"), base.NONE)
f.hb_rsv = ProtoField.uint8 ("nw_2021.hb.rsv", TA("保留", "Reserved"), base.HEX)

-- 发现列表 MMeDiscoverNodeList (0x0055)
f.dl_tei = ProtoField.uint16 ("nw_2021.dl.tei", TA("TEI", "TEI"), base.DEC)
f.dl_role = ProtoField.uint8 ("nw_2021.dl.role", TA("角色", "Role"), base.DEC, role_vals)
f.dl_level = ProtoField.uint8 ("nw_2021.dl.level", TA("层级", "Level"), base.DEC)
f.dl_mac = ProtoField.ether ("nw_2021.dl.mac", TA("MAC地址", "MAC Address"))
f.dl_proxy_tei = ProtoField.uint16 ("nw_2021.dl.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.dl_rsv = ProtoField.bytes ("nw_2021.dl.rsv", TA("保留", "Reserved"), base.NONE)
f.dl_rate_finish = ProtoField.uint8 ("nw_2021.dl.rate_finish", TA("通信成功率计算完成标志", "Comm Rate Calc Finish"), base.DEC, rate_calc_vals, 0x80)
f.dl_proxy_rate = ProtoField.uint32 ("nw_2021.dl.proxy_rate", TA("代理站点通信成功率", "Proxy Comm Rate"), base.DEC)
f.dl_proxy_dl_rate = ProtoField.uint32 ("nw_2021.dl.proxy_dl_rate", TA("代理站点下行通信成功率", "Proxy Downlink Comm Rate"), base.DEC)
f.dl_sta_cnt = ProtoField.uint16 ("nw_2021.dl.sta_cnt", TA("发现站点数", "Discovered STA Count"), base.DEC)
f.dl_send_cnt = ProtoField.uint16 ("nw_2021.dl.send_cnt", TA("发送发现列表报文个数", "Discovery List TX Count"), base.DEC)
f.dl_up_route_cnt = ProtoField.uint16 ("nw_2021.dl.up_route_cnt", TA("上行路由条目数", "Uplink Route Entry Count"), base.DEC)
f.dl_up_route_size = ProtoField.uint8 ("nw_2021.dl.up_route_size", TA("上行路由条目大小(bit)", "Uplink Route Entry Size (bit)"), base.DEC)
f.dl_route_remain = ProtoField.uint16 ("nw_2021.dl.route_remain", TA("路由周期到期剩余时间", "Route Period Remaining"), base.DEC)
f.dl_phase0 = ProtoField.uint8 ("nw_2021.dl.phase0", TA("相线0(高可信)", "Line 0 (high confidence)"), base.DEC, phase_unk_vals, 0x30)
f.dl_phase1 = ProtoField.uint8 ("nw_2021.dl.phase1", TA("相线1(中可信)", "Line 1 (medium confidence)"), base.DEC, phase_unk_vals, 0x0C)
f.dl_phase2 = ProtoField.uint8 ("nw_2021.dl.phase2", TA("相线2(低可信)", "Line 2 (low confidence)"), base.DEC, phase_unk_vals, 0x03)
f.dl_min_rate = ProtoField.uint8 ("nw_2021.dl.min_rate", TA("最小通信成功率", "Min Comm Rate"), base.DEC)
f.dl_next_hop_tei = ProtoField.uint16 ("nw_2021.dl.next_hop_tei", TA("下一跳站点TEI", "Next Hop STA TEI"), base.DEC)
f.dl_route_type = ProtoField.uint8 ("nw_2021.dl.route_type", TA("路由类型", "Route Type"), base.DEC, route_type_vals)
f.dl_disc_bmp = ProtoField.bytes ("nw_2021.dl.disc_bmp", TA("发现站点列表位图(128B)", "Discovery STA List Bitmap (128B)"), base.NONE)
f.dl_rcv_cnt = ProtoField.uint8 ("nw_2021.dl.rcv_cnt", TA("接收发现列表数", "Received Discovery List Count"), base.DEC)
f.dl_rcv_item = ProtoField.string ("nw_2021.dl.rcv_item", TA("接收发现列表数(按TEI)", "Received Discovery List Count (by TEI)"))

-- 延迟离线指示 MMeDelayLeaveInd (0x005D)
f.dl2_reason = ProtoField.uint16 ("nw_2021.delay_leave.reason", TA("原因", "Reason"), base.DEC, delay_leave_reason_vals)
f.dl2_sta_cnt = ProtoField.uint16 ("nw_2021.delay_leave.sta_cnt", TA("站点总数", "STA Count"), base.DEC)
f.dl2_delay = ProtoField.uint16 ("nw_2021.delay_leave.delay", TA("延迟时间", "Delay Time"), base.DEC)
f.dl2_rsv = ProtoField.bytes ("nw_2021.delay_leave.rsv", TA("保留", "Reserved"), base.NONE)
f.dl2_sta_mac = ProtoField.ether ("nw_2021.delay_leave.sta_mac", TA("站点MAC地址", "STA MAC Address"))

-- 通信成功率上报 MMeSuccessRateReport (0x005E)
f.sr_proxy_tei = ProtoField.uint16 ("nw_2021.sr.proxy_tei", TA("代理站点TEI", "Proxy STA TEI"), base.DEC)
f.sr_sta_cnt = ProtoField.uint16 ("nw_2021.sr.sta_cnt", TA("站点总数", "STA Count"), base.DEC)
f.sr_sta_tei = ProtoField.uint16 ("nw_2021.sr.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)
f.sr_down_rate = ProtoField.uint8 ("nw_2021.sr.down_rate", TA("下行通信成功率", "Downlink Comm Rate"), base.DEC)
f.sr_up_rate = ProtoField.uint8 ("nw_2021.sr.up_rate", TA("上行通信成功率", "Uplink Comm Rate"), base.DEC)

-- 过零NTB采集指示 MMeZeroCrossNTBCollectInd (0x0062)
f.zc_quantity = ProtoField.uint8 ("nw_2021.zc.quantity", TA("采集数量", "Collection Count"), base.DEC)
f.zc_seq = ProtoField.uint8 ("nw_2021.zc.seq", TA("采集序列号", "Collection Sequence Number"), base.DEC)
f.zc_rsv = ProtoField.uint16 ("nw_2021.zc.rsv", TA("保留", "Reserved"), base.HEX)

-- 过零NTB上报 MMeZeroCrossNTBReport (0x0063)
f.zr_tei = ProtoField.uint16 ("nw_2021.zr.tei", TA("TEI", "TEI"), base.DEC)
f.zr_collect_mode = ProtoField.uint8 ("nw_2021.zr.collect_mode", TA("相位特征采集方式", "Collection Mode"), base.DEC, collect_mode_vals, 0x30)
f.zr_seq = ProtoField.uint8 ("nw_2021.zr.seq", TA("采集序列号", "Collection Sequence Number"), base.DEC)
f.zr_total_cnt = ProtoField.uint8 ("nw_2021.zr.total_cnt", TA("告知总数量", "Notified Total Count"), base.DEC)
f.zr_base_ntb = ProtoField.uint32 ("nw_2021.zr.base_ntb", TA("基准NTB", "Base NTB"), base.DEC)
f.zr_rsv = ProtoField.uint8 ("nw_2021.zr.rsv", TA("保留", "Reserved"), base.HEX)
f.zr_ph1_cnt = ProtoField.uint8 ("nw_2021.zr.ph1_cnt", TA("相线1差值数量", "Line A Diff Count"), base.DEC)
f.zr_ph2_cnt = ProtoField.uint8 ("nw_2021.zr.ph2_cnt", TA("相线2差值数量", "Line B Diff Count"), base.DEC)
f.zr_ph3_cnt = ProtoField.uint8 ("nw_2021.zr.ph3_cnt", TA("相线3差值数量", "Line C Diff Count"), base.DEC)
f.zr_diff = ProtoField.uint16 ("nw_2021.zr.diff", TA("过零NTB差值", "Zero-Cross NTB Diff"), base.DEC)

-- 网络诊断 MMeNetDiagnose (0x0064)
f.diag_chip_id = ProtoField.uint16 ("nw_2021.diag.chip_id", TA("芯片厂商ID", "Chip Vendor ID"), base.DEC, chip_id_vals)
f.diag_custom = ProtoField.bytes ("nw_2021.diag.custom", TA("诊断信息", "Diagnose Info"), base.NONE)



-- 应用层报文 APP_BASE (通道控制信息 4B + 业务报文头 8B)
f.app_port = ProtoField.uint8 ("nw_2021.app.port", TA("报文端口号 [8b]", "Port Number [8b]"), base.HEX, app_port_vals)
f.app_packet_id = ProtoField.uint16 ("nw_2021.app.packet_id", TA("报文标识符 [16b]", "Packet ID [16b]"), base.HEX, app_packet_id_vals)
f.app_rsv = ProtoField.uint8 ("nw_2021.app.rsv", TA("保留 [8b]", "Reserved [8b]"), base.HEX)
f.app_packet_type = ProtoField.uint8 ("nw_2021.app.packet_type", TA("帧类型域 [4b]", "Packet Type [4b]"), base.DEC, app_packet_type_vals, 0x0F)
f.app_ctrl_rsv0 = ProtoField.uint8 ("nw_2021.app.ctrl_rsv0", TA("控制域保留 [4b]", "Ctrl Reserved [4b]"), base.HEX, nil, 0xF0)
-- 控制域布局按帧 FCH 标准版本号分派:
--   2(SPLC,SPLC 第4部分 表17)⇒ SPLC 第5部分 表3:D7~D4 保留 [4b](ctrl_rsv0)+ D11~D8 任务优先级 [4b];
--   1(BPLC,双模第2部分 表118)⇒ 双模第2部分 表274:D11~D4 保留 [8b];其他/未知按 BPLC 布局显示。
f.app_task_prio = ProtoField.uint8 ("nw_2021.app.task_prio", TA("任务优先级 [4b]", "Task Priority [4b]"), base.DEC, nil, 0x0F)
f.app_ctrl_rsv8 = ProtoField.uint16("nw_2021.app.ctrl_rsv", TA("控制域保留 [8b]", "Ctrl Reserved [8b]"), base.HEX, nil, 0x0FF0)
f.app_ext_flag = ProtoField.bool ("nw_2021.app.ext_flag", TA("业务扩展域标识位 [1b]", "Extended Field Flag [1b]"), 8, nil, 0x10)
f.app_respond_flag = ProtoField.bool ("nw_2021.app.respond_flag", TA("响应标识位 [1b]", "Response Flag [1b]"), 8, nil, 0x20)
f.app_start_flag = ProtoField.bool ("nw_2021.app.start_flag", TA("启动标志位 [1b]", "Start Flag [1b]"), 8, nil, 0x40)
f.app_trans_dir = ProtoField.bool ("nw_2021.app.trans_dir", TA("传输方向位 [1b]", "Transmission Direction [1b]"), 8, nil, 0x80)
f.app_business_id = ProtoField.uint8 ("nw_2021.app.business_id", TA("业务标识(BID) [8b]", "Business ID (BID) [8b]"), base.HEX)
f.app_bid_desc = ProtoField.string ("nw_2021.app.bid_desc", TA("业务标识释义 [8b]", "Business ID Description [8b]"))
f.app_version = ProtoField.uint8 ("nw_2021.app.version", TA("应用版本号 [8b]", "Application Version [8b]"), base.DEC)
f.app_packet_sn = ProtoField.uint16 ("nw_2021.app.packet_sn", TA("帧序号 [16b]", "Packet SN [16b]"), base.DEC)
f.app_packet_len = ProtoField.uint16 ("nw_2021.app.packet_len", TA("帧长 [16b]", "Packet Length [16b]"), base.DEC)
f.app_payload = ProtoField.bytes ("nw_2021.app.payload", TA("应用层载荷(APP Data)", "Application Payload (APP Data)"), base.NONE)

-- 应用层业务数据单元(透传家族,SPLC 第5部分 表12-16/22-26/90/91)+ 内嵌 645/698 帧校验
-- 与 Qt nw_2021_msdu_parser.cpp parse_app/parse_app_transparent/parse_dl6xx 同口径
f.app_sdu          = ProtoField.string("nw_2021.app.sdu",         TA("业务数据单元", "Service Data Unit"))
f.app_fwd_src      = ProtoField.string("nw_2021.app.fwd.src",     TA("源地址 [48b]", "Source Address [48b]"))
f.app_fwd_dst      = ProtoField.string("nw_2021.app.fwd.dst",     TA("目的地址 [48b]", "Destination Address [48b]"))
f.app_fwd_timeout  = ProtoField.string("nw_2021.app.fwd.tmo",     TA("设备超时时间 [8b] (×100ms)", "Device Timeout [8b] (x100ms)"))
f.app_fwd_rsv      = ProtoField.string("nw_2021.app.fwd.rsv",     TA("保留", "Reserved"))
f.app_fwd_len      = ProtoField.string("nw_2021.app.fwd.len",     TA("转发数据长度 [16b]", "Forward Data Length [16b]"))
f.app_biz_code     = ProtoField.string("nw_2021.app.biz_code",    TA("业务代码(表15) [8b]", "Business Code (Table 15) [8b]"))
f.app_intv         = ProtoField.string("nw_2021.app.intv",        TA("报文间间隔 [8b] (×10ms)", "Message Interval [8b] (x10ms)"))
f.app_cfg          = ProtoField.string("nw_2021.app.cfg",         TA("配置字 [8b]", "Config Word [8b]"))
f.app_cfg_unanswered = ProtoField.uint8("nw_2021.app.cfg.unanswered_retry", TA("未应答重试标志 [D4] [1b]", "No-Reply Retry Flag [D4] [1b]"), base.DEC, nil, 0x10)
f.app_cfg_deny_retry = ProtoField.uint8("nw_2021.app.cfg.deny_retry", TA("否认重试标志 [D5] [1b]", "Denial Retry Flag [D5] [1b]"), base.DEC, nil, 0x20)
f.app_cfg_max_retry = ProtoField.uint8("nw_2021.app.cfg.max_retry", TA("最大重试次数 [D6-D7] [2b]", "Maximum Retry Count [D6-D7] [2b]"), base.DEC, nil, 0xC0)
f.app_cfg_rsv0 = ProtoField.uint8("nw_2021.app.cfg.rsv0", TA("RSV0 [D0-D3] [4b]", "RSV0 [D0-D3] [4b]"), base.HEX, nil, 0x0F)
f.app_cfg_rsv1 = ProtoField.string("nw_2021.app.cfg.rsv1", TA("RSV1", "RSV1"))
f.app_resp_state   = ProtoField.string("nw_2021.app.resp_state",  TA("应答状态 [8b]", "Response State [8b]"))
f.app_resp_code = ProtoField.uint8("nw_2021.app.resp_state.code", TA("应答状态码 [D7-D4] [4b]", "Response State Code [D7-D4] [4b]"), base.DEC, nil, 0xF0)
f.app_resp_rsv0 = ProtoField.uint8("nw_2021.app.resp_state.rsv0", TA("RSV0 [D0-D3] [4b]", "RSV0 [D0-D3] [4b]"), base.HEX, nil, 0x0F)
f.app_resp_rsv1 = ProtoField.string("nw_2021.app.resp_state.rsv1", TA("RSV1", "RSV1"))
f.app_list_len     = ProtoField.string("nw_2021.app.list_len",    TA("报文列表对象长度 [16b]", "Message List Length [16b]"))
f.app_list         = ProtoField.string("nw_2021.app.list",        TA("报文列表对象(SPLC 第5部分 表23)", "Message List Object (SPLC Part 5 Table 23)"))
f.app_msg_cnt      = ProtoField.string("nw_2021.app.msg_cnt",     TA("报文条数 [8b]", "Message Count [8b]"))
f.app_msg_len      = ProtoField.string("nw_2021.app.msg_len",     TA("报文长度 [16b]", "Message Length [16b]"))
f.app_msg_data     = ProtoField.bytes ("nw_2021.app.msg_data",    TA("报文内容", "Message Content"), base.NONE)
f.app_reader_pt    = ProtoField.string("nw_2021.app.reader.pt",   TA("协议类型 [8b]", "Protocol Type [8b]"))
f.app_reader_seq   = ProtoField.string("nw_2021.app.reader.seq",  TA("序号 [8b]", "Sequence [8b]"))
f.app_reader_baud  = ProtoField.string("nw_2021.app.reader.baud", TA("串口波特率 [32b]", "UART Baud Rate [32b]"))
f.app_reader_start = ProtoField.string("nw_2021.app.reader.start", TA("启动标志 [1b]", "Start Flag [1b]"))
f.app_mf           = ProtoField.string("nw_2021.app.mf",          TA("电表帧", "Meter Frame"))
f.app_mf_item      = ProtoField.string("nw_2021.app.mf.item",     TA("电表帧字段", "Meter Frame Field"))
f.app_ext          = ProtoField.string("nw_2021.app.ext",         TA("业务扩展域", "Extended Domain"))
f.app_trailing     = ProtoField.bytes ("nw_2021.app.trailing",    TA("多余字节", "Extra Bytes"), base.NONE)
-- 停上电事件上报体(BPLC-2 §9.6.3 表340/341;与 C++ parse_power_on_off 同口径,体限定在帧长声明的业务报文域)
f.app_pe          = ProtoField.string("nw_2021.app.pe",          TA("停上电事件", "Power On/Off Event"))
f.app_pe_type     = ProtoField.uint8 ("nw_2021.app.pe.type",     TA("事件类型 [8b]", "Event Type [8b]"), base.DEC,
    {[0]=T("保留", "Reserved"), [1]=T("停电事件(位图)", "Power-Off Event (Bitmap)"), [2]=T("保留", "Reserved"),
     [3]=T("停电事件(地址)", "Power-Off Event (Address)"), [4]=T("上电事件(地址)", "Power-On Event (Address)")})
f.app_pe_start    = ProtoField.uint16("nw_2021.app.pe.start_tei", TA("起始 TEI [16b]", "Start TEI [16b]"), base.DEC)
f.app_pe_tei      = ProtoField.string("nw_2021.app.pe.tei",      TA("断电 TEI [1b]", "Power-Off TEI [1b]"))
f.app_pe_cnt      = ProtoField.uint16("nw_2021.app.pe.meter_cnt", TA("电表个数 [16b]", "Meter Count [16b]"), base.DEC)
f.app_pe_meter    = ProtoField.string("nw_2021.app.pe.meter",    TA("电表", "Meter"))
f.app_pe_addr     = ProtoField.string("nw_2021.app.pe.addr",     TA("电表地址 [48b]", "Meter Address [48b]"))
f.app_pe_state    = ProtoField.uint8 ("nw_2021.app.pe.state",    TA("带电状态 [8b]", "Power State [8b]"), base.DEC,
    {[0]=T("停电", "Power Off"), [1]=T("未停电", "Powered")})


-- 媒介头 (串口混合采集 USER4/USER5 格式: [phr_mcs][option][channel][isRF], 之后纯 MPDU)
f.media_phr_mcs = ProtoField.uint8 ("nw_2021.media.phr_mcs", TA("PHR MCS", "PHR MCS"), base.HEX)
f.media_option = ProtoField.uint8 ("nw_2021.media.option", TA("option", "option"), base.HEX)
f.media_channel = ProtoField.uint8 ("nw_2021.media.channel", TA("信道", "Channel"), base.DEC)
f.media_is_rf = ProtoField.uint8 ("nw_2021.media.is_rf", TA("媒介(0=载波,非0=无线)", "Media (0=PLC, non-0=RF)"), base.DEC, {[0]=T("载波 HPLC", "PLC"), [1]=T("无线 RF", "RF")})

-- 原始源/目标地址列 (自定义列引用, 显示 TEI + MAC 映射; 列标题统一英文, 与内置列一致)
f.col_orig_dst = ProtoField.string ("nw_2021.col_orig_dst", "Original Destination Address")
f.col_orig_src = ProtoField.string ("nw_2021.col_orig_src", "Original Source Address")

-- 位图逐字节解析节点 (string, 承载 "值 (TEI列表)" 文本)
f.bmp_byte = ProtoField.string ("nw_2021.bmp.byte", TA("位图字节", "Bitmap Byte"))

nw.fields = {
    f.fc_dt, f.fc_conind, f.fc_snid, f.fc_vf, f.fc_std_ver, f.fc_fccs,
    f.fc_fccs_calc, f.fc_fccs_ok,
    f.beacon_bts, f.beacon_bts_sec, f.beacon_bpc, f.beacon_src_tei,
    f.beacon_tmi, f.beacon_symbol_cnt, f.beacon_phase, f.beacon_pblen,
    f.beacon_mcs, f.beacon_rsv1, f.beacon_rsv2, f.beacon_rsv3,
    f.sof_src_tei, f.sof_dst_tei, f.sof_lid, f.sof_pb_num, f.sof_tmi,
    f.sof_frame_len, f.sof_tmi_ext, f.sof_pblen,
    f.sof_mcs, f.sof_symbol_cnt, f.sof_tei_filter, f.sof_resend, f.sof_rsv,
    f.ack_ext_type, f.ack_rx_res, f.ack_rx_status, f.ack_dst_tei, f.ack_rx_pb_num,
    f.ack_dst_mac, f.ack_search_tei, f.ack_sync_ts, f.ack_sync_tei,
    f.ack_seq, f.ack_rsv, f.ack_rsv_b1,
    f.coord_nbr_bmp, f.coord_rf_ch, f.coord_rsv_b3, f.coord_rsv_opt, f.coord_rsv1, f.coord_duration,
    f.coord_rsv2, f.coord_band_end_flag, f.coord_option, f.coord_rsv3,
    f.coord_band_end_offset, f.coord_band_start_offset, f.coord_rsv0,
    f.pb_hdr, f.pb_size, f.pb_body, f.pb_rsv, f.pb_pbcs, f.pb_crc_ok, f.pb_crc_calc, f.pb_padding,
    f.beacon_type, f.beacon_net_cplt, f.beacon_multi_net, f.beacon_start_assoc,
    f.beacon_net_seq, f.beacon_snid, f.beacon_head_rsv,
    f.beacon_entry_cnt, f.beacon_ent_type, f.beacon_ent_len, f.beacon_ent_data,
    f.beacon_bpcs, f.beacon_bpcs_calc, f.beacon_bpcs_ok, f.beacon_bpcs_rsv,
    f.ent_net_level, f.ent_sta_line, f.ent_tei, f.ent_role, f.ent_beacon_usage,
    f.ent_sta_mac, f.ent_pco_tei, f.ent_rf_hop, f.ent_path_rate, f.ent_cap_rsv,
    f.ent_nc_beacon_cnt, f.ent_c_beacon_cnt, f.ent_csma_line_cnt,
    f.ent_proxy_beacon_cnt, f.ent_beacon_slot_len, f.ent_csma_slot_size,
    f.ent_bcsma_line_cnt, f.ent_bcsma_lid, f.ent_tdma_slot_len, f.ent_tdma_lid,
    f.ent_bp_start_ntb, f.ent_bp_len, f.ent_slot_rsv,
    f.ent_ncb_tei, f.ent_ncb_type, f.ent_ncb_rsv,
    f.ent_csma_len, f.ent_csma_phase, f.ent_bcsma_len, f.ent_bcsma_phase,
    f.ent_route_period, f.ent_rp_rsv0, f.ent_route_remain, f.ent_rp_rsv1, f.ent_rp_cco_mac,
    f.ent_target_band, f.ent_band_remain,
    f.ent_cal_time, f.ent_cal_ntb,
    f.ent_rfp_period, f.ent_rfp_aging,
    f.ent_rfc_channel, f.ent_rfc_option, f.ent_rfc_rsv, f.ent_rfc_remain,
    f.ent_lite_tei, f.ent_lite_pcotei, f.ent_lite_role, f.ent_lite_level,
    f.ent_lite_mac, f.ent_lite_hop, f.ent_lite_band, f.ent_lite_rsv,
    f.ent_lite_slot_ntb, f.ent_lite_slot_len,
    f.lite_reduce, f.lite_rsv0, f.lite_usage, f.lite_cco_mac, f.lite_period,
    f.mac_version, f.mac_head_flag, f.mac_msdu_len, f.mac_dst_tei, f.mac_src_tei,
    f.mac_restart_cnt, f.mac_bcast_dir, f.mac_send_type, f.mac_msdu_seq, f.mac_hdr_rsv,
    f.msdu_dst_mac, f.msdu_src_mac, f.msdu_vlan, f.msdu_type, f.msdu_vlan_s, f.msdu_type_s,
    f.sh_type, f.sh_len, f.sh_data,
    f.mac_icv, f.mac_icv_calc, f.mac_icv_ok,
    f.mme_version, f.mme_type, f.mme_rsv,
    f.mme_iot_rsv, f.mme_iot_rsv2, f.mme_iot_mac, f.mme_iot_gw, f.mme_iot_dev, f.mme_iot_pwr,
    f.mme_iot_result, f.mme_iot_reason,
    f.ar_sta_mac, f.ar_proxy_tei, f.ar_link_type, f.ar_link_rsv, f.ar_phase,
    f.ar_dev_type, f.ar_rsv, f.ar_mac_type, f.ar_module, f.ar_link,
    f.ar_assoc_rand, f.ar_manuf_info, f.ar_boot_reason, f.ar_boot_ver,
    f.ar_soft_ver, f.ar_ver_year, f.ar_ver_month, f.ar_ver_day,
    f.ar_manuf_id, f.ar_chip_code, f.ar_hard_rst, f.ar_soft_rst,
    f.ar_proxy_type, f.ar_net_sn, f.ar_mme_ver, f.ar_band_support, f.ar_e2e_seq,
    f.ac_sta_mac, f.ac_result, f.ac_sta_level, f.ac_sta_tei, f.ac_proxy_tei,
    f.ac_total_pkgs, f.ac_pkg_idx, f.ac_last_pkg, f.ac_link_type, f.ac_carrier,
    f.ac_assoc_rand, f.ac_reassoc_time, f.ac_e2e_seq, f.ac_path_seq,
    f.ac_net_sn, f.ac_mme_ver, f.ac_detech,
    f.ri_straight_sta, f.ri_straight_pco, f.ri_table_size, f.ri_rsv,
    f.ri_sta_tei, f.ri_pco_tei, f.ri_pco_child_cnt, f.ri_child_tei,
    f.ri_link_type, f.ri_link_rsv,
    f.cpr_sta_tei, f.cpr_new_proxy, f.cpr_link_type, f.cpr_link_rsv,
    f.cpr_old_proxy, f.cpr_proxy_type, f.cpr_reason, f.cpr_phase, f.cpr_link,
    f.cpr_e2e_seq, f.cpr_net_sn, f.cpr_rsv,
    f.ai_result, f.ai_sta_level, f.ai_sta_mac, f.ai_cco_mac, f.ai_sta_tei,
    f.ai_proxy_tei, f.ai_link_type, f.ai_carrier, f.ai_rsv,
    f.ai_total_pkgs, f.ai_pkg_idx, f.ai_last_pkg, f.ai_assoc_rand,
    f.ai_net_sn, f.ai_reassoc_time, f.ai_e2e_seq,
    f.cpc_result, f.cpc_total_pkgs, f.cpc_pkg_idx, f.cpc_sta_tei, f.cpc_proxy_tei,
    f.cpc_child_cnt, f.cpc_net_sn, f.cpc_link_type, f.cpc_rsv,
    f.cpc_e2e_seq, f.cpc_path_seq, f.cpc_child_tei,
    f.ag_result, f.ag_sta_level, f.ag_cco_mac, f.ag_proxy_tei, f.ag_net_sn,
    f.ag_gather_cnt, f.ag_carrier, f.ag_rsv, f.ag_sta_mac, f.ag_sta_tei,
    f.cpb_result, f.cpb_sta_tei, f.cpb_proxy_tei, f.cpb_net_sn, f.cpb_child_bmp,
    f.cpb_link_type, f.cpb_e2e_seq, f.cpb_path_seq,
    f.li_sta_tei, f.li_reason, f.li_sta_mac, f.li_proxy_tei, f.li_rsv,
    f.hb_ostei, f.hb_max_disc_tei, f.hb_max_disc_cnt, f.hb_disc_bmp, f.hb_rsv,
    f.dl_tei, f.dl_role, f.dl_level, f.dl_mac, f.dl_proxy_tei, f.dl_rsv,
    f.dl_rate_finish, f.dl_proxy_rate, f.dl_proxy_dl_rate,
    f.dl_sta_cnt, f.dl_send_cnt, f.dl_up_route_cnt, f.dl_up_route_size,
    f.dl_route_remain, f.dl_phase0, f.dl_phase1, f.dl_phase2, f.dl_min_rate,
    f.dl_next_hop_tei, f.dl_route_type, f.dl_disc_bmp, f.dl_rcv_cnt, f.dl_rcv_item,
    f.dl2_reason, f.dl2_sta_cnt, f.dl2_delay, f.dl2_rsv, f.dl2_sta_mac,
    f.sr_proxy_tei, f.sr_sta_cnt, f.sr_sta_tei, f.sr_down_rate, f.sr_up_rate,
    f.zc_quantity, f.zc_seq, f.zc_rsv,
    f.zr_tei, f.zr_collect_mode, f.zr_seq, f.zr_total_cnt, f.zr_base_ntb,
    f.zr_rsv, f.zr_ph1_cnt, f.zr_ph2_cnt, f.zr_ph3_cnt, f.zr_diff,
    f.diag_chip_id, f.diag_custom,
    f.app_port, f.app_packet_id, f.app_rsv, f.app_packet_type,
    f.app_ctrl_rsv0, f.app_task_prio, f.app_ctrl_rsv8, f.app_ext_flag, f.app_respond_flag,
    f.app_start_flag, f.app_trans_dir, f.app_business_id, f.app_bid_desc,
    f.app_version, f.app_packet_sn, f.app_packet_len, f.app_payload,
    f.app_sdu, f.app_fwd_src, f.app_fwd_dst, f.app_fwd_timeout, f.app_fwd_rsv,
    f.app_fwd_len, f.app_biz_code, f.app_intv, f.app_cfg, f.app_cfg_unanswered, f.app_cfg_deny_retry,
    f.app_cfg_max_retry, f.app_cfg_rsv0, f.app_cfg_rsv1, f.app_resp_state, f.app_resp_code, f.app_resp_rsv0, f.app_resp_rsv1,
    f.app_list_len, f.app_list, f.app_msg_cnt, f.app_msg_len, f.app_msg_data,
    f.app_reader_pt, f.app_reader_seq, f.app_reader_baud, f.app_reader_start,
    f.app_mf, f.app_mf_item, f.app_ext, f.app_trailing,
    f.app_pe, f.app_pe_type, f.app_pe_start, f.app_pe_tei, f.app_pe_cnt, f.app_pe_meter, f.app_pe_addr, f.app_pe_state,
    f.media_phr_mcs, f.media_option, f.media_channel, f.media_is_rf,
    f.col_orig_dst, f.col_orig_src,
    f.rf_mac, f.rf_seq, f.rf_ie_type, f.rf_ie_ltype, f.rf_ie_len,
    f.rf_attr_cco, f.rf_attr_proxy, f.rf_attr_role, f.rf_attr_level, f.rf_attr_hop,
    f.rf_attr_up, f.rf_attr_down, f.rf_attr_min, f.rf_attr_period, f.rf_attr_aging,
    f.rf_route_next_tei, f.rf_route_type,
    f.rf_ch_combo, f.rf_ch_rsv, f.rf_ch_rcv, f.rf_ch_snr, f.rf_ch_rssi,
    f.rf_ch_start_tei, f.rf_ch_bm,
    f.bmp_byte,
}

-- =========================================================================
-- 位域读取 helper (little-endian bit 序, 字节内 bit0=LSB, 跨字节连续)
-- =========================================================================
local function read_bits(tvb, start_bit, nbits)
    local val = 0
    for i = 0, nbits - 1 do
        local abs_bit = start_bit + i
        local byte_off = math.floor(abs_bit / 8)
        if byte_off < tvb:len() then
            local b = tvb(byte_off, 1):uint()
            local bit_in_byte = abs_bit % 8
            if band(b, 2 ^ bit_in_byte) ~= 0 then
                val = val + 2 ^ i
            end
        end
    end
    return val
end

-- 小端读多字节字段, 带显式值 (用于跨字节 bit 字段和 le 字段)
local function add_val(tree, field, tvb, off, len, value)
    return tree:add(field, tvb(off, len), value)
end

-- 小端读整字节字段 (逐字节累加: 兼容"块体逻辑视图", 跨块读取仍正确)
local function add_le(tree, field, tvb, off, len)
    local val = 0
    for i = 0, len - 1 do
        val = val + tvb(off + i, 1):uint() * 2 ^ (8 * i)
    end
    return tree:add(field, tvb(off, len), val)
end
-- 块体逻辑视图: 多物理块时把"重组坐标"(各块块体拼接)映射回原始帧坐标.
-- 逐字节读取(1B Range)总是字节精确; (off,len) 跨块时高亮范围顺带覆盖块间字节(值不受影响).
-- 不生成新数据源 → hex 窗口始终显示完整原始帧(PB头/块尾CRC 都在), 点击字段高亮原帧对应字节
local function make_block_view(tvb, base, pbsz, n)
    local body = pbsz - 8  -- NW_2021: PB头4B + 体 + 保留1B + CRC24 3B          -- 块体长
    local inter = pbsz - body      -- 块间字节数
    local total = n * body
    local function map(off)
        local i = math.floor(off / body)
        return base + i * pbsz + (off - i * body)
    end
    local v = setmetatable({}, {
        __call = function(_, off, len)
            off = off or 0
            len = len or (total - off)
            if off < 0 or len <= 0 or off + len > total then
                error("block view: Range is out of bounds")
            end
            local crossings = math.floor((off + len - 1) / body) - math.floor(off / body)
            return tvb(map(off), len + crossings * inter)
        end,
    })
    v.len = function() return total end
    v.body = body    -- 供 add_span 判断跨块分段
    v.phase = 0      -- 本视图 0 偏移在块体坐标中的位置(子视图累加 delta, 供 add_span 对齐块边界)
    return v
end

-- 逻辑视图的子视图 (坐标平移, 供管理消息体/APP 体; 替代 range:tvb() 子集)
local function view_slice(v, delta)
    local s = setmetatable({}, {
        __call = function(_, off, len)
            off = off or 0
            if len == nil then len = v:len() - delta - off end
            return v(off + delta, len)
        end,
    })
    s.len = function() return v:len() - delta end
    if type(v) == "table" then s.body, s.phase = v.body, (v.phase or 0) + delta end   -- 真实 tvb 无 body(无需分段)
    return s
end

-- 逻辑视图的定长子视图(delta 起、最长 len 字节):APP 体必须按 MSDU 帧头声明的
-- msdu_len 裁剪, 否则块体视图会把 PB 块尾填充算进应用层载荷(帧长/645/698 校验失真).
-- 真实 tvb 用 Range 子集; 视图按上限裁剪(delegate 原视图, 跨块逻辑不变).
local function view_clamp(v, delta, len)
    if type(v) ~= "table" then
        return v(delta, math.min(len, v:len() - delta))
    end
    local avail = v.len() - delta
    local n = math.min(len, avail)
    local s = setmetatable({}, {
        __call = function(_, off, l)
            off = off or 0
            if l == nil then l = n - off end
            return v(off + delta, l)
        end,
    })
    s.len = function() return n end
    s.body, s.phase = v.body, (v.phase or 0) + delta
    return s
end

-- 跨块字段分段高亮: 范围跨物理块时按块拆成多个树项(同一字段), 每项只高亮该块内的
-- 数据字节, 不覆盖块间 PB头/CRC; 未跨块/真实 tvb 时等价于普通 tree:add(field, v(off, len))
local function add_span(tree, field, v, off, len)
    if type(v) ~= "table" then
        -- 真实 tvb(单块): 连续, 直接加
        if len == nil then len = v:len() - off end
        return tree:add(field, v(off, len))
    end
    local body = v.body
    if len == nil then len = v.len() - off end
    if len <= 0 then return nil end
    -- 子视图(view_slice/view_clamp)的 0 偏移不在块边界上:按 phase 换算回块体坐标再切分,
    -- 否则分段点错位,段内仍夹带 PB 头/块尾 CRC
    local ph = v.phase or 0
    local a, z = off + ph, off + ph + len - 1
    if not body or math.floor(z / body) == math.floor(a / body) then
        return tree:add(field, v(off, len))
    end
    local last
    for i = math.floor(a / body), math.floor(z / body) do
        local seg_s = math.max(off, i * body - ph)
        local seg_e = math.min(off + len, (i + 1) * body - ph)
        last = tree:add(field, v(seg_s, seg_e - seg_s))
    end
    return last
end


-- 范围 [off, off+len) 按物理块拆成的段列表 { {off, len}, ... }(视图坐标);真实 tvb / 未跨块时只有一段
local function span_segs(v, off, len)
    local body = type(v) == "table" and v.body or nil
    local ph = type(v) == "table" and (v.phase or 0) or 0
    if not body or len <= 0 or math.floor((off + ph + len - 1) / body) == math.floor((off + ph) / body) then
        return { { off, len } }
    end
    local segs = {}
    for i = math.floor((off + ph) / body), math.floor((off + ph + len - 1) / body) do
        local s0 = math.max(off, i * body - ph)
        local e0 = math.min(off + len, (i + 1) * body - ph)
        segs[#segs + 1] = { s0, e0 - s0 }
    end
    return segs
end

-- 12bit TEI @ 字节 off 起 (bit0)
local function add_tei12(tree, field, tvb, off)
    return add_val(tree, field, tvb, off, 2, read_bits(tvb, off * 8, 12))
end

-- 12bit TEI @ 字节 off bit4 起 (右半字节起)
local function add_tei12h(tree, field, tvb, off)
    return add_val(tree, field, tvb, off, 2, read_bits(tvb, off * 8 + 4, 12))
end

-- 位图逐字节解析: bit 全局索引 = TEI (字节i的bit j → TEI = i*8+j)
-- 每字节输出 "值 (TEI列表)", 顶层节点用 bytes 字段, 逐字节子节点用 string
local function dissect_tei_bitmap(tvb, tree, off, size, field, label_zh, label_en)
    if size <= 0 or off + size > tvb:len() then return end
    local bmp_tree = add_span(tree, field, tvb, off, size)
    for i = 0, size - 1 do
        local b = tvb(off + i, 1):uint()
        local teis = {}
        for j = 0, 7 do
            if band(b, 2 ^ j) ~= 0 then
                teis[#teis + 1] = T("TEI", "TEI") .. (i * 8 + j)
            end
        end
        local txt
        if #teis > 0 then
            txt = string.format("0x%02X (%s)", b, table.concat(teis, ", "))
        else
            txt = string.format("0x%02X", b)
        end
        bmp_tree:add(f.bmp_byte, tvb(off + i, 1), string.format(TA("%s[%d]: %s", "%s[%d]: %s"), TA(label_zh, label_en), i, txt))
    end
end

-- =========================================================================
-- PB 块大小查表 (与 nw_2021_pb_table.h 一致, 勿与国网共享)
-- =========================================================================

-- 载波路径 TMI(载波映射表索引) → PB 块大小(字节); TMI 13-14 转查 TMI_EXT
local function plc_pb_size(tmi, tmi_ext)
    if tmi == 0 or tmi == 1 then return 520 end
    if tmi >= 2 and tmi <= 6 then return 136 end
    if tmi >= 7 and tmi <= 10 then return 520 end
    if tmi == 11 or tmi == 12 then return 264 end
    -- TMI 13-14: 转查扩展 TMI_EXT
    if tmi_ext >= 1 and tmi_ext <= 6 then return 520 end
    if tmi_ext >= 10 and tmi_ext <= 14 then return 136 end
    return -1
end

-- 无线路径「载荷 PB 大小」(表130) → PB 块大小(字节)
local function rf_pb_size(pblen)
    if pblen == 0 then return 16 end
    if pblen == 1 then return 40 end
    if pblen == 2 then return 72 end
    if pblen == 3 then return 136 end
    if pblen == 4 then return 264 end
    if pblen == 5 then return 520 end
    return -1
end

-- =========================================================================
-- FCH 可变区域解析 (字节1-12, 帧型各自坐标)
-- =========================================================================

-- 信标帧可变区域: BTS(4B) + BPC(4B) + 源TEI(12b) + [载波TMI/符号数/相线 | 无线载荷PB大小]
local function dissect_beacon_vf(tvb, tree, is_rf)
    local bts_raw = tvb(1, 4):le_uint()
    tree:add(f.beacon_bts, tvb(1, 4), bts_raw)
    -- NTB: 25MHz时钟, 40ns/tick, 换算秒 = NTB / 25e6
    tree:add(f.beacon_bts_sec, tvb(1, 4), bts_raw / 25000000.0):append_text(" s")
    add_le(tree, f.beacon_bpc, tvb, 5, 4)
    add_tei12(tree, f.beacon_src_tei, tvb, 9)
    if is_rf then
        -- 无线信标(第2部分 表128): MCS(10,4,4) + 载荷PB大小(11,0,4) + 保留(11,4,4)/(12,0,4)
        tree:add(f.beacon_mcs, tvb(10, 1))
        tree:add(f.beacon_pblen, tvb(11, 1))
        tree:add(f.beacon_rsv1, tvb(11, 1))
        tree:add(f.beacon_rsv2, tvb(12, 1))
    else
        tree:add(f.beacon_tmi, tvb(10, 1))
        add_val(tree, f.beacon_symbol_cnt, tvb, 11, 2, read_bits(tvb, 11 * 8, 9))
        tree:add(f.beacon_rsv3, tvb(12, 1))
        tree:add(f.beacon_phase, tvb(12, 1))
    end
end

-- SOF 帧可变区域: 源TEI(12b) + 目的TEI(12b) + LID(8b) +
--   载波: PB个数(4b) + TMI(4b) @字节7 + 帧长(12b) @字节8 + TMI_EXT @字节12低4b
--   无线: 帧长(12b) @字节5 + 载荷PB大小(4b) @字节6高4b (仅1个物理块)
local function dissect_sof_vf(tvb, tree, is_rf)
    add_tei12(tree, f.sof_src_tei, tvb, 1)
    add_tei12h(tree, f.sof_dst_tei, tvb, 2)
    tree:add(f.sof_lid, tvb(4, 1))
    if is_rf then
        -- 无线 SOF(第2部分 表131): 帧长(5,0,12) + 载荷PB大小(6,4,4) + MCS(7,0,4) +
        --   TEI过滤(7,4,1) + 重传(7,5,1) + 保留(7,6,2)/(8,0,32)/(12,0,4)
        add_val(tree, f.sof_frame_len, tvb, 5, 2, read_bits(tvb, 5 * 8, 12))
        tree:add(f.sof_pblen, tvb(6, 1))
        tree:add(f.sof_mcs, tvb(7, 1))
        add_val(tree, f.sof_tei_filter, tvb, 7, 1, read_bits(tvb, 7 * 8 + 4, 1))
        add_val(tree, f.sof_resend, tvb, 7, 1, read_bits(tvb, 7 * 8 + 5, 1))
        add_val(tree, f.sof_rsv, tvb, 7, 1, read_bits(tvb, 7 * 8 + 6, 2))
        add_le(tree, f.sof_rsv, tvb, 8, 4)
        add_val(tree, f.sof_rsv, tvb, 12, 1, read_bits(tvb, 12 * 8, 4))
    else
        -- 载波 SOF(第5部分 表16): 保留(5,0,16) + PB个数/TMI(字节7) + 帧长(8,0,12) +
        --   TEI过滤(10,5,1) + 重传(10,6,1) + 符号数(10,7,9) + TMI_EXT(12,0,4)
        add_le(tree, f.sof_rsv, tvb, 5, 2)
        tree:add(f.sof_pb_num, tvb(7, 1))
        tree:add(f.sof_tmi, tvb(7, 1))
        add_val(tree, f.sof_frame_len, tvb, 8, 2, read_bits(tvb, 8 * 8, 12))
        add_val(tree, f.sof_tei_filter, tvb, 10, 1, read_bits(tvb, 10 * 8 + 5, 1))
        add_val(tree, f.sof_resend, tvb, 10, 1, read_bits(tvb, 10 * 8 + 6, 1))
        add_val(tree, f.sof_symbol_cnt, tvb, 10, 2, read_bits(tvb, 10 * 8 + 7, 9))
        tree:add(f.sof_tmi_ext, tvb(12, 1))
    end
end

-- ACK 帧可变区域: 按字节12低4bit 扩展帧类型分流
local function dissect_ack_vf(tvb, tree, is_rf)
    local ext_type = read_bits(tvb, 12 * 8, 4)
    tree:add(f.ack_ext_type, tvb(12, 1))
    if ext_type == NW_2021_AckExtType.Search then
        -- 网络搜索帧(附录 表C-2): 目的地址(48b) + 搜索站点TEI(12b) + 保留 + 序号(字节11)
        tree:add(f.ack_dst_mac, tvb(1, 6))
        add_tei12(tree, f.ack_search_tei, tvb, 7)
        add_val(tree, f.ack_rsv, tvb, 8, 1, read_bits(tvb, 8 * 8 + 4, 4))
        add_le(tree, f.ack_rsv, tvb, 9, 2)
        tree:add(f.ack_seq, tvb(11, 1))
    elseif ext_type == NW_2021_AckExtType.Sync then
        -- 同步帧(附录 表C-3): 同步时间戳(32b) + 同步站点TEI(12b) + 保留 + 序号(字节11)
        add_le(tree, f.ack_sync_ts, tvb, 1, 4)
        add_tei12(tree, f.ack_sync_tei, tvb, 5)
        add_val(tree, f.ack_rsv, tvb, 6, 1, read_bits(tvb, 6 * 8 + 4, 4))
        add_le(tree, f.ack_rsv, tvb, 7, 4)
        tree:add(f.ack_seq, tvb(11, 1))
    elseif is_rf then
        -- 无线选择确认(双模通信技术规范 第2部分 表132):字节1低半字节
        -- 接收结果,高半字节全保留;无接收状态/接收块数
        tree:add(f.ack_rx_res, tvb(1, 1))
        tree:add(f.ack_rsv_b1, tvb(1, 1))
        add_tei12(tree, f.ack_dst_tei, tvb, 2)
        tree:add(f.ack_rsv, tvb(3, 1))
    else
        -- 常规 ACK(0);其余扩展类型(含原"切频")规约未定义,按选择确认帧解析(与 Qt 监控器一致)
        tree:add(f.ack_rx_res, tvb(1, 1))
        tree:add(f.ack_rx_status, tvb(1, 1))
        add_tei12(tree, f.ack_dst_tei, tvb, 2)
        tree:add(f.ack_rx_pb_num, tvb(3, 1))
    end
    -- 10 时隙预约 / 11 测距响应 / 12 测距请求: 南网扩展, 暂不解析(与 Qt 监控器一致)
end

-- 网间协调帧可变区域: 邻居NID位图(16b) + 信道(8b) + 时长(14b,×40ms) +
--   带宽截止标志/option + 带宽截止/开始偏移(16b,×4ms)
local function dissect_coord_vf(tvb, tree, is_rf)
    add_le(tree, f.coord_nbr_bmp, tvb, 1, 2)
    -- 字节3 与 (7,2,2) 按介质定名(与 Qt 监控器一致): 无线=本网络无线信道编号/本网络无线option
    -- (第2部分 表127); 载波=保留(第5部分 表22)
    if is_rf then
        tree:add(f.coord_rf_ch, tvb(3, 1))
    else
        tree:add(f.coord_rsv_b3, tvb(3, 1))
    end
    add_val(tree, f.coord_rsv1, tvb, 4, 2, read_bits(tvb, 4 * 8, 10))
    add_val(tree, f.coord_duration, tvb, 5, 2, read_bits(tvb, 5 * 8 + 2, 14))
    tree:add(f.coord_rsv2, tvb(7, 1))
    tree:add(f.coord_band_end_flag, tvb(7, 1))
    if is_rf then
        tree:add(f.coord_option, tvb(7, 1))
    else
        tree:add(f.coord_rsv_opt, tvb(7, 1))
    end
    tree:add(f.coord_rsv3, tvb(7, 1))
    add_le(tree, f.coord_band_end_offset, tvb, 8, 2)
    add_le(tree, f.coord_band_start_offset, tvb, 10, 2)
    tree:add(f.coord_rsv0, tvb(12, 1))
end

-- =========================================================================
-- 信标帧载荷 (固定头 6B + 管理信息 + BPCS + 保留字节 + PB CRC24)
-- =========================================================================

-- 站点能力条目 (0x01, 计量自动化系统双模通信技术规范第2部分 表144, 内容 20B)
local function dissect_entry_sta_cap(tvb, tree, off)
    tree:add(f.ent_net_level, tvb(off, 1))
    tree:add(f.ent_sta_line, tvb(off, 1))
    local tei = read_bits(tvb, off * 8 + 8, 12)
    add_tei12(tree, f.ent_tei, tvb, off + 1)
    tree:add(f.ent_role, tvb(off + 2, 1))
    tree:add(f.ent_beacon_usage, tvb(off + 3, 1))
    tree:add(f.ent_sta_mac, tvb(off + 4, 6))
    -- 记录 TEI ↔ MAC 映射
    record_tei_mac(tei, mac_to_str(tvb, off + 4))
    add_tei12(tree, f.ent_pco_tei, tvb, off + 10)
    tree:add(f.ent_rf_hop, tvb(off + 11, 1))
    add_le(tree, f.ent_path_rate, tvb, off + 12, 4):append_text(" %")
    tree:add(f.ent_cap_rsv, tvb(off + 16, 4))
end

-- 时隙分配条目 (0x02, 固定头 24B + 可变长区)
-- item_len: 条目内容长;discovery: 本信标为发现信标(省略非中央信标信息,总数仍填总数)
local function dissect_entry_slot_alloc(tvb, tree, off, item_len, discovery)
    local nc_beacon_cnt = tvb(off, 1):uint()
    local csma_cnt = tvb(off + 2, 1):uint()
    local bcsma_cnt = tvb(off + 7, 1):uint()
    tree:add(f.ent_nc_beacon_cnt, tvb(off, 1))
    tree:add(f.ent_c_beacon_cnt, tvb(off + 1, 1))
    tree:add(f.ent_csma_line_cnt, tvb(off + 2, 1))
    tree:add(f.ent_proxy_beacon_cnt, tvb(off + 3, 1))
    add_le(tree, f.ent_beacon_slot_len, tvb, off + 4, 2)
    tree:add(f.ent_csma_slot_size, tvb(off + 6, 1))
    tree:add(f.ent_bcsma_line_cnt, tvb(off + 7, 1))
    tree:add(f.ent_bcsma_lid, tvb(off + 8, 1))
    add_le(tree, f.ent_tdma_slot_len, tvb, off + 9, 2)
    tree:add(f.ent_tdma_lid, tvb(off + 11, 1))
    add_le(tree, f.ent_bp_start_ntb, tvb, off + 12, 4)
    add_le(tree, f.ent_bp_len, tvb, off + 16, 4)
    add_le(tree, f.ent_slot_rsv, tvb, off + 20, 4)
    -- 可变长区从固定头 24B 后开始
    local pos = off + 24
    -- 条目内容末尾:各循环逐条查条目边界(不只查包尾),不读入下一条目
    local item_end = item_len and math.min(off + item_len, tvb:len()) or tvb:len()
    -- 截短:声明条数超出条目长度时停读并挂警告(与国网两版同口径)
    local function warn_truncated()
        tree:add_expert_info(PI_MALFORMED, PI_WARN,
            T("时隙分配条目截短:声明的非中央/CSMA/绑定CSMA信息超出条目长度",
              "Slot allocation entry truncated: declared non-CCO/CSMA/bound CSMA info exceeds entry length"))
    end
    -- 非中央信标信息 (2B/条): TEI 12b + 信标类型 1b + 保留 3b
    -- 发现信标省略非中央信标信息(国网 HDC1.0 4-2 表51 前正文;南网 BPLC 第2部分 表146 注 /
    -- SPLC 第4部分 表63 注;国网 HDC2.0 表27 可填 0):条目长度恰为省略形态(固定头 + CSMA/绑定)
    -- 时 CSMA 紧接固定头;其余(含截短)一律按完整形态,不把非中央信息读成 CSMA
    local nc_show = nc_beacon_cnt
    if discovery and item_len and nc_beacon_cnt > 0 and
       item_len == 24 + 4 * (csma_cnt + bcsma_cnt) then   -- 按声明条数(不封顶),与 C++ 同
        nc_show = 0
        tree:add_expert_info(PI_PROTOCOL, PI_NOTE,
            T("发现信标省略非中央信标信息(不影响时隙计算)",
              "Non-CCO beacon info omitted in discovery beacon (slot calculation unaffected)"))
    end
    for i = 1, nc_show do
        if pos + 2 > item_end then warn_truncated(); return end
        add_tei12(tree, f.ent_ncb_tei, tvb, pos)
        tree:add(f.ent_ncb_type, tvb(pos + 1, 1))
        tree:add(f.ent_ncb_rsv, tvb(pos + 1, 1))
        pos = pos + 2
    end
    -- CSMA 时隙信息 (4B/条): 时隙长度 24b + 相线 8b
    for i = 1, math.min(csma_cnt, 8) do   -- 最多 8 相,与 C++ 解析同一封顶(省略判定按声明条数)
        if pos + 4 > item_end then warn_truncated(); return end
        tree:add(f.ent_csma_len, tvb(pos, 3), tvb(pos, 3):le_uint())
        tree:add(f.ent_csma_phase, tvb(pos + 3, 1))
        pos = pos + 4
    end
    -- 声明超出封顶(与 C++ 时隙规划/字段树同一封顶):CSMA 超出时其后字节仍是 CSMA 条目,不再读绑定
    if csma_cnt > 8 or bcsma_cnt > 8 then
        tree:add_expert_info(PI_MALFORMED, PI_WARN,
            T("声明的 CSMA/绑定 CSMA 条数超过 8,超出部分未解析",
              "Declared CSMA/bound CSMA count exceeds 8, excess not decoded"))
        if csma_cnt > 8 then return end
    end
    -- 绑定 CSMA 时隙信息 (4B/条)
    for i = 1, math.min(bcsma_cnt, 8) do
        if pos + 4 > item_end then warn_truncated(); return end
        tree:add(f.ent_bcsma_len, tvb(pos, 3), tvb(pos, 3):le_uint())
        tree:add(f.ent_bcsma_phase, tvb(pos + 3, 1))
        pos = pos + 4
    end
end

-- 冒烟钩子:仅当测试桩预置 HPLC_SMOKE_HOOKS 表时登记(真实 Wireshark 下不存在,无副作用)
if rawget(_G, "HPLC_SMOKE_HOOKS") then HPLC_SMOKE_HOOKS.slot_alloc = dissect_entry_slot_alloc end

-- 路由参数条目 (0x06, 内容 32B)
local function dissect_entry_route_param(tvb, tree, off)
    add_le(tree, f.ent_route_period, tvb, off, 2):append_text(" s")
    add_le(tree, f.ent_rp_rsv0, tvb, off + 2, 2)
    add_le(tree, f.ent_route_remain, tvb, off + 4, 2):append_text(" s")
    tree:add(f.ent_rp_rsv1, tvb(off + 6, 20))
    tree:add(f.ent_rp_cco_mac, tvb(off + 26, 6))
end

-- 频段变更条目 (0x07, 内容 5B)
local function dissect_entry_band_change(tvb, tree, off)
    tree:add(f.ent_target_band, tvb(off, 1))
    add_le(tree, f.ent_band_remain, tvb, off + 1, 4):append_text(" ms")
end

-- 万年历同步条目 (0x0B, 内容 8B)
local function dissect_entry_calendar(tvb, tree, off)
    add_le(tree, f.ent_cal_time, tvb, off, 4)
    add_le(tree, f.ent_cal_ntb, tvb, off + 4, 4)
end

-- 无线路由参数条目 (0x0C, 表152, 内容 2B;表152 头列 0x09 为旧编号残留)
local function dissect_entry_rf_route_param(tvb, tree, off)
    add_le(tree, f.ent_rfp_period, tvb, off, 1):append_text(" s")
    add_le(tree, f.ent_rfp_aging, tvb, off + 1, 1)
end

-- 无线信道变更条目 (0x0D, 表153, 内容 6B;表153 头列 0x0A 为旧编号残留)
local function dissect_entry_rf_channel_change(tvb, tree, off)
    add_le(tree, f.ent_rfc_channel, tvb, off, 1)
    tree:add(f.ent_rfc_option, tvb(off + 1, 1))
    tree:add(f.ent_rfc_rsv, tvb(off + 1, 1))
    add_le(tree, f.ent_rfc_remain, tvb, off + 2, 4):append_text(" ms")
end

-- 精简信标站点信息及时隙条目 (0x0E, 计量自动化系统双模通信技术规范第2部分 表155, 内容 17B)
local function dissect_entry_lite_sta_slot(tvb, tree, off)
    -- TEI(0,0,12)/代理站点TEI(1,4,12):12b 跨 nibble,取 LE16 后移位
    tree:add(f.ent_lite_tei, tvb(off, 2), band(tvb(off, 2):le_uint(), 0x0FFF))
    tree:add(f.ent_lite_pcotei, tvb(off + 1, 2), math.floor(band(tvb(off + 1, 2):le_uint(), 0xFFF0) / 16))
    tree:add(f.ent_lite_role, tvb(off + 3, 1))
    tree:add(f.ent_lite_level, tvb(off + 3, 1))
    tree:add(f.ent_lite_mac, tvb(off + 4, 6))
    tree:add(f.ent_lite_hop, tvb(off + 10, 1))
    tree:add(f.ent_lite_band, tvb(off + 10, 1))
    tree:add(f.ent_lite_rsv, tvb(off + 10, 1))
    add_le(tree, f.ent_lite_slot_ntb, tvb, off + 11, 4)
    add_le(tree, f.ent_lite_slot_len, tvb, off + 15, 2):append_text(" ms")
end

-- 信标管理信息 (首字节条目数, 随后 头+长度+内容), 返回下一个 offset
-- 条目长度语义(与 Qt nw_2021_beaconparser 一致):
--   长度字段值 len_raw = 头(1B) + 长度字段(1/2B) + 内容
--   内容长 = len_raw - 2 (普通) / len_raw - 3 (0x02 时隙分配, 长度字段 2B)
-- discovery: 本信标为发现信标(信标载荷头 bit0-2 = 0),由调用方逐包传入
local function dissect_beacon_mgmt_info(tvb, tree, off, mgmt_end, discovery)
    if off >= tvb:len() then return off end
    tree:add(f.beacon_entry_cnt, tvb(off, 1))
    local cnt = tvb(off, 1):uint()
    local pos = off + 1
    for i = 1, cnt do
        if pos >= mgmt_end then break end
        local etype = tvb(pos, 1):uint()
        tree:add(f.beacon_ent_type, tvb(pos, 1))
        pos = pos + 1
        -- 长度字段: 时隙分配(0x02)用 2B, 其余 1B (小端)
        local len_bytes = (etype == NW_2021_BeaconItemType.TIME_SLOT_ALLOC) and 2 or 1
        if pos + len_bytes > mgmt_end then break end
        local len_raw = tvb(pos, len_bytes):le_uint()
        tree:add(f.beacon_ent_len, tvb(pos, len_bytes), len_raw)
        pos = pos + len_bytes
        -- 内容长 = len_raw - (头1B + 长度字段len_bytes)
        local item_len = len_raw - (1 + len_bytes)
        if item_len <= 0 or pos + item_len > mgmt_end then break end
        tree:add(f.beacon_ent_data, tvb(pos, item_len))
        -- 按条目类型解析内容
        if etype == NW_2021_BeaconItemType.STA_CAPABILITY then
            dissect_entry_sta_cap(tvb, tree, pos)
        elseif etype == NW_2021_BeaconItemType.TIME_SLOT_ALLOC then
            dissect_entry_slot_alloc(tvb, tree, pos, item_len, discovery)
        elseif etype == NW_2021_BeaconItemType.ROUTE_PARAM then
            dissect_entry_route_param(tvb, tree, pos)
        elseif etype == NW_2021_BeaconItemType.BAND_CHANGE then
            dissect_entry_band_change(tvb, tree, pos)
        elseif etype == NW_2021_BeaconItemType.CALENDAR_SYNC then
            dissect_entry_calendar(tvb, tree, pos)
        elseif etype == NW_2021_BeaconItemType.RF_ROUTE_PARAM then
            dissect_entry_rf_route_param(tvb, tree, pos)
        elseif etype == NW_2021_BeaconItemType.RF_CHANNEL_CHANGE then
            dissect_entry_rf_channel_change(tvb, tree, pos)
        elseif etype == NW_2021_BeaconItemType.LITE_STA_SLOT then
            dissect_entry_lite_sta_slot(tvb, tree, pos)
        end
        -- 0x0A 频段探测 / 0x80-0xEF 厂家自定义 / 其它保留: 仅显示内容 hex
        pos = pos + item_len
    end
    return pos
end

-- 信标帧载荷 (固定头 6B 起始于 off, 整块 pbsize)
-- 结构(与 Qt nw_2021_beaconparser 一致):
--   帧载荷区 gb = [off, off+pbsize-3): 固定头(6B) + 管理区 + BPCS(CRC32,4B) + 保留字节(1B)
--   BPCS 覆盖 gb 前 gb_len-5 字节(固定头+管理区); 块尾 3B 为 PB CRC24
local function dissect_beacon_payload(tvb, tree, off, pbsize, is_rf)
    local gb_end = off + pbsize - 3     -- 帧载荷区末尾(不含 PB CRC24)
    -- 固定头:载波表24/无线表134 为 6B;精简信标(表154,仅无线)为 12B 专用头,管理区自 byte12 起
    -- (ReduceBeaconFlag = byte0 bit4,仅无线帧判定;载波表24 该位为 RSV0)
    local reduce_beacon = is_rf and band(tvb(off, 1):uint(), 0x10) ~= 0
    if reduce_beacon then
        -- 表154 精简信标专用头:类型/组网/精简标志/保留/开始关联/信标使用 + 组网序列号 + CCO MAC + 信标周期计数
        -- 管理区仅含 0x0E 精简信标站点信息及时隙条目
        tree:add(f.beacon_type, tvb(off, 1))
        tree:add(f.beacon_net_cplt, tvb(off, 1))
        tree:add(f.lite_reduce, tvb(off, 1))
        tree:add(f.lite_rsv0, tvb(off, 1))
        tree:add(f.beacon_start_assoc, tvb(off, 1))
        tree:add(f.lite_usage, tvb(off, 1))
        tree:add(f.beacon_net_seq, tvb(off + 1, 1))
        tree:add(f.lite_cco_mac, tvb(off + 2, 6))
        add_le(tree, f.lite_period, tvb, off + 8, 4)
    else
        tree:add(f.beacon_type, tvb(off, 1))
        tree:add(f.beacon_net_cplt, tvb(off, 1))
        tree:add(f.beacon_multi_net, tvb(off, 1))
        tree:add(f.beacon_start_assoc, tvb(off, 1))
        tree:add(f.beacon_net_seq, tvb(off + 1, 1))
        tree:add(f.beacon_snid, tvb(off + 2, 1))
        tree:add(f.beacon_head_rsv, tvb(off + 2, 4))
    end

    -- 信标管理信息:标准信标自 off+6,精简信标自 off+12,到 BPCS 起点(gb_end-5)
    local pos = dissect_beacon_mgmt_info(tvb, tree, reduce_beacon and (off + 12) or (off + 6), gb_end - 5,
        tvb(off, 1):uint() % 8 == 0)

    -- 填充区: 管理区消费终点到 BPCS 前
    if pos < gb_end - 5 then
        tree:add(f.pb_padding, tvb(pos, gb_end - 5 - pos))
    end

    -- BPCS CRC32 (帧载荷区倒数 5..2 字节): 校验 off..gb_end-5 (不含 BPCS 与保留字节)
    if gb_end - 5 >= off then
        local bpcs_rx = tvb(gb_end - 5, 4):le_uint()
        local bpcs_calc = crc32_le(tvb, off, pbsize - 4)
        tree:add(f.beacon_bpcs, tvb(gb_end - 5, 4), bpcs_rx)
        tree:add(f.beacon_bpcs_calc, tvb(gb_end - 5, 4), bpcs_calc)
        tree:add(f.beacon_bpcs_ok, tvb(gb_end - 5, 1), bpcs_calc == bpcs_rx)
    end
    -- 保留字节 (帧载荷区最后 1B)
    tree:add(f.beacon_bpcs_rsv, tvb(gb_end - 1, 1))
    -- PB CRC24 (块尾 3B): 覆盖块内前 pbsize-3 字节
    if off + pbsize <= tvb:len() then
        local crc_rx = tvb(off + pbsize - 3, 3):le_uint()
        local crc_calc = crc24_lsb(tvb, off, pbsize)
        tree:add(f.pb_pbcs, tvb(off + pbsize - 3, 3), crc_rx)
        tree:add(f.pb_crc_calc, tvb(off + pbsize - 3, 3), crc_calc)
        tree:add(f.pb_crc_ok, tvb(off + pbsize - 3, 1), crc_calc == crc_rx)
    end
end

-- =========================================================================
-- MMe 管理消息体解析 (偏移相对 MMe 起点: 0=MMVersion, 1-2=MMType, 消息体从 6 起)
-- =========================================================================

-- 关联请求 (0x0030)
local function dissect_mme_assoc_req(tvb, tree)
    tree:add(f.ar_sta_mac, tvb(6, 6))
    -- 候选代理 TEI x5, 每个 2 字节 (TEI 12b + 链路类型 1b + 保留 3b)
    for i = 0, 4 do
        local p = 12 + i * 2
        add_tei12(tree, f.ar_proxy_tei, tvb, p)
        tree:add(f.ar_link_type, tvb(p + 1, 1))
        tree:add(f.ar_link_rsv, tvb(p + 1, 1))
    end
    tree:add(f.ar_phase, tvb(22, 1))
    tree:add(f.ar_phase, tvb(23, 1))
    tree:add(f.ar_phase, tvb(24, 1))
    tree:add(f.ar_dev_type, tvb(25, 1))
    tree:add(f.ar_rsv, tvb(26, 2))
    tree:add(f.ar_mac_type, tvb(28, 1))
    tree:add(f.ar_module, tvb(29, 1))
    tree:add(f.ar_link, tvb(29, 1))
    add_le(tree, f.ar_assoc_rand, tvb, 30, 4)
    add_span(tree, f.ar_manuf_info, tvb, 34, 18)
    -- 站点版本信息 (10B @52)
    tree:add(f.ar_boot_reason, tvb(52, 1))
    tree:add(f.ar_boot_ver, tvb(53, 1))
    add_le(tree, f.ar_soft_ver, tvb, 54, 2)
    tree:add(f.ar_ver_year, tvb(56, 1))
    add_val(tree, f.ar_ver_month, tvb, 56, 2, read_bits(tvb, 56 * 8 + 7, 4))
    add_val(tree, f.ar_ver_day, tvb, 57, 1, read_bits(tvb, 57 * 8 + 3, 5))
    add_le(tree, f.ar_manuf_id, tvb, 58, 2)
    add_le(tree, f.ar_chip_code, tvb, 60, 2)
    add_le(tree, f.ar_hard_rst, tvb, 62, 2)
    add_le(tree, f.ar_soft_rst, tvb, 64, 2)
    tree:add(f.ar_proxy_type, tvb(66, 1))
    tree:add(f.ar_net_sn, tvb(67, 1))
    tree:add(f.ar_mme_ver, tvb(68, 1))
    tree:add(f.ar_band_support, tvb(69, 1))
    add_le(tree, f.ar_e2e_seq, tvb, 70, 4)
end

-- 路由信息 (关联确认/关联指示共用): 汇总头 8B + 直连站点(2B/条) + 直连代理(4B/条,含子站点)
local function dissect_route_info(tvb, tree, off)
    if off + 8 > tvb:len() then return end
    local sta_sum = read_bits(tvb, off * 8, 16)
    local pco_sum = read_bits(tvb, (off + 2) * 8, 16)
    add_le(tree, f.ri_straight_sta, tvb, off, 2)
    add_le(tree, f.ri_straight_pco, tvb, off + 2, 2)
    add_le(tree, f.ri_table_size, tvb, off + 4, 2)
    add_le(tree, f.ri_rsv, tvb, off + 6, 2)
    local pos = off + 8
    -- 直连站点条目: 每个 2 字节
    for i = 1, sta_sum do
        if pos + 2 > tvb:len() then return end
        add_tei12(tree, f.ri_sta_tei, tvb, pos)
        tree:add(f.ri_link_type, tvb(pos + 1, 1))
        tree:add(f.ri_link_rsv, tvb(pos + 1, 1))
        pos = pos + 2
    end
    -- 直连代理条目: 每个 4 字节 (PCO TEI + 链路 + 子站点数) + 子站点(2B/条)
    for i = 1, pco_sum do
        if pos + 4 > tvb:len() then return end
        add_tei12(tree, f.ri_pco_tei, tvb, pos)
        tree:add(f.ri_link_type, tvb(pos + 1, 1))
        tree:add(f.ri_link_rsv, tvb(pos + 1, 1))
        local child_sum = read_bits(tvb, (pos + 2) * 8, 16)
        add_le(tree, f.ri_pco_child_cnt, tvb, pos + 2, 2)
        pos = pos + 4
        for c = 1, child_sum do
            if pos + 2 > tvb:len() then return end
            add_tei12(tree, f.ri_child_tei, tvb, pos)
            pos = pos + 2
        end
    end
end

-- 关联确认 (0x0031)
local function dissect_mme_assoc_cnf(tvb, tree)
    tree:add(f.ac_sta_mac, tvb(6, 6))
    tree:add(f.ac_result, tvb(12, 1))
    tree:add(f.ac_sta_level, tvb(13, 1))
    local sta_tei = read_bits(tvb, 14 * 8, 12)
    add_tei12(tree, f.ac_sta_tei, tvb, 14)
    add_le(tree, f.ac_proxy_tei, tvb, 16, 2)
    tree:add(f.ac_total_pkgs, tvb(18, 1))
    tree:add(f.ac_pkg_idx, tvb(19, 1))
    tree:add(f.ac_last_pkg, tvb(20, 1))
    tree:add(f.ac_link_type, tvb(21, 1))
    tree:add(f.ac_carrier, tvb(21, 1))
    add_le(tree, f.ac_assoc_rand, tvb, 22, 4)
    add_le(tree, f.ac_reassoc_time, tvb, 26, 4):append_text(" ms")
    add_le(tree, f.ac_e2e_seq, tvb, 30, 4)
    add_le(tree, f.ac_path_seq, tvb, 34, 4)
    tree:add(f.ac_net_sn, tvb(38, 1))
    tree:add(f.ac_mme_ver, tvb(39, 1))
    tree:add(f.ac_detech, tvb(39, 1))
    -- 记录 TEI ↔ MAC 映射 (CCO 分配的站点 TEI 与站点 MAC)
    record_tei_mac(sta_tei, mac_to_str(tvb, 6))
    -- 路由信息 (@42)
    dissect_route_info(tvb, tree, 42)
end

-- 代理变更请求 (0x0032)
local function dissect_mme_cproxy_req(tvb, tree)
    add_le(tree, f.cpr_sta_tei, tvb, 6, 2)
    -- 新代理 TEI x5, 每个 2 字节
    for i = 0, 4 do
        local p = 8 + i * 2
        add_tei12(tree, f.cpr_new_proxy, tvb, p)
        tree:add(f.cpr_link_type, tvb(p + 1, 1))
        tree:add(f.cpr_link_rsv, tvb(p + 1, 1))
    end
    add_le(tree, f.cpr_old_proxy, tvb, 18, 2)
    tree:add(f.cpr_proxy_type, tvb(20, 1))
    tree:add(f.cpr_reason, tvb(21, 1))
    tree:add(f.cpr_phase, tvb(22, 1))
    tree:add(f.cpr_phase, tvb(23, 1))
    tree:add(f.cpr_phase, tvb(24, 1))
    tree:add(f.cpr_link, tvb(25, 1))
    add_le(tree, f.cpr_e2e_seq, tvb, 26, 4)
    tree:add(f.cpr_net_sn, tvb(30, 1))
    tree:add(f.cpr_rsv, tvb(31, 15))
end

-- 关联指示 (0x0034)
local function dissect_mme_assoc_ind(tvb, tree)
    tree:add(f.ai_result, tvb(6, 1))
    tree:add(f.ai_sta_level, tvb(7, 1))
    tree:add(f.ai_sta_mac, tvb(8, 6))
    tree:add(f.ai_cco_mac, tvb(14, 6))
    local sta_tei = read_bits(tvb, 20 * 8, 12)
    add_tei12(tree, f.ai_sta_tei, tvb, 20)
    add_le(tree, f.ai_proxy_tei, tvb, 22, 2)
    tree:add(f.ai_link_type, tvb(24, 1))
    tree:add(f.ai_carrier, tvb(24, 1))
    tree:add(f.ai_rsv, tvb(24, 3))
    tree:add(f.ai_total_pkgs, tvb(27, 1))
    tree:add(f.ai_pkg_idx, tvb(28, 1))
    tree:add(f.ai_last_pkg, tvb(29, 1))
    add_le(tree, f.ai_assoc_rand, tvb, 30, 4)
    tree:add(f.ai_net_sn, tvb(51, 1))
    tree:add(f.ai_rsv, tvb(52, 2))
    add_le(tree, f.ai_reassoc_time, tvb, 54, 4):append_text(" ms")
    add_le(tree, f.ai_e2e_seq, tvb, 58, 4)
    tree:add(f.ai_rsv, tvb(62, 8))
    -- 记录 TEI ↔ MAC 映射
    record_tei_mac(sta_tei, mac_to_str(tvb, 8))
    -- 路由信息 (@70)
    dissect_route_info(tvb, tree, 70)
end

-- 代理变更确认 (0x0037)
local function dissect_mme_cproxy_cnf(tvb, tree)
    add_le(tree, f.cpc_result, tvb, 6, 4)
    tree:add(f.cpc_total_pkgs, tvb(10, 1))
    tree:add(f.cpc_pkg_idx, tvb(11, 1))
    add_le(tree, f.cpc_sta_tei, tvb, 12, 2)
    add_le(tree, f.cpc_proxy_tei, tvb, 14, 2)
    local child_cnt = read_bits(tvb, 128, 16)
    add_le(tree, f.cpc_child_cnt, tvb, 16, 2)
    tree:add(f.cpc_rsv, tvb(18, 1))
    tree:add(f.cpc_net_sn, tvb(19, 1))
    tree:add(f.cpc_link_type, tvb(20, 1))
    tree:add(f.cpc_rsv, tvb(21, 1))
    add_le(tree, f.cpc_e2e_seq, tvb, 22, 4)
    add_le(tree, f.cpc_path_seq, tvb, 26, 4)
    tree:add(f.cpc_rsv, tvb(30, 8))
    -- 子站点条目 (@38): 每个 2 字节 (TEI 12b + 链路类型 + 保留)
    for i = 0, child_cnt - 1 do
        local p = 38 + i * 2
        if p + 2 > tvb:len() then break end
        add_tei12(tree, f.cpc_child_tei, tvb, p)
        tree:add(f.ri_link_type, tvb(p + 1, 1))
        tree:add(f.ri_link_rsv, tvb(p + 1, 1))
    end
end

-- 关联汇总指示 (0x003A)
local function dissect_mme_assoc_gather(tvb, tree)
    tree:add(f.ag_result, tvb(6, 1))
    tree:add(f.ag_sta_level, tvb(7, 1))
    tree:add(f.ag_cco_mac, tvb(8, 6))
    add_tei12(tree, f.ag_proxy_tei, tvb, 14)
    tree:add(f.ag_net_sn, tvb(16, 1))
    local cnt = tvb(17, 1):uint()
    tree:add(f.ag_gather_cnt, tvb(17, 1))
    tree:add(f.ag_carrier, tvb(18, 1))
    tree:add(f.ag_rsv, tvb(19, 15))
    -- 新站点信息 (@34): 每条 8 字节 (MAC 6B + TEI 12b + 保留 4b)
    for i = 0, cnt - 1 do
        local p = 34 + i * 8
        if p + 8 > tvb:len() then break end
        tree:add(f.ag_sta_mac, tvb(p, 6))
        local sta_tei = read_bits(tvb, (p + 6) * 8, 12)
        add_tei12(tree, f.ag_sta_tei, tvb, p + 6)
        -- 记录 TEI ↔ MAC 映射
        record_tei_mac(sta_tei, mac_to_str(tvb, p))
    end
end

-- 代理变更确认位图版 (0x003B)
local function dissect_mme_cproxy_bmp(tvb, tree)
    add_le(tree, f.cpb_result, tvb, 6, 4)
    add_le(tree, f.cpb_sta_tei, tvb, 10, 2)
    add_le(tree, f.cpb_proxy_tei, tvb, 12, 2)
    tree:add(f.cpb_net_sn, tvb(14, 1))
    -- 子站点位图 (@15, 130B)
    dissect_tei_bitmap(tvb, tree, 15, 130, f.cpb_child_bmp, "子站点位图", "Child STA Bitmap")
    tree:add(f.cpb_link_type, tvb(145, 1))
    add_le(tree, f.cpb_e2e_seq, tvb, 146, 4)
    add_le(tree, f.cpb_path_seq, tvb, 150, 4)
end

-- 离线指示 (0x0049)
local function dissect_mme_leave(tvb, tree)
    add_le(tree, f.li_sta_tei, tvb, 6, 2)
    add_le(tree, f.li_reason, tvb, 8, 2)
    tree:add(f.li_sta_mac, tvb(10, 6))
    add_le(tree, f.li_proxy_tei, tvb, 16, 2)
    tree:add(f.li_rsv, tvb(18, 8))
end

-- 心跳检测 (0x0051)
local function dissect_mme_heartbeat(tvb, tree)
    add_le(tree, f.hb_ostei, tvb, 6, 2)
    add_le(tree, f.hb_max_disc_tei, tvb, 8, 2)
    add_le(tree, f.hb_max_disc_cnt, tvb, 10, 4)
    -- 可发现站点位图 (@14, 130B) + 保留 (@144)
    -- 依规约表196: 原始源TEI 0-1 / 发现站点数最大TEI 2-3 / 最大发现数 4-7 /
    --              可发现站点TEI位图 8-137 / 保留 138; body 起点 tvb 6 → 位图 @14
    dissect_tei_bitmap(tvb, tree, 14, 130, f.hb_disc_bmp, "可发现站点位图", "Discoverable STA Bitmap")
    tree:add(f.hb_rsv, tvb(144, 1))
end

-- 发现列表 (0x0055)
local function dissect_mme_disc_list(tvb, tree)
    local tei = read_bits(tvb, 6 * 8, 16)
    add_le(tree, f.dl_tei, tvb, 6, 2)
    tree:add(f.dl_role, tvb(8, 1))
    tree:add(f.dl_level, tvb(9, 1))
    tree:add(f.dl_mac, tvb(10, 6))
    add_le(tree, f.dl_proxy_tei, tvb, 16, 2)
    tree:add(f.dl_rsv, tvb(18, 3))
    tree:add(f.dl_rate_finish, tvb(21, 1))
    add_le(tree, f.dl_proxy_rate, tvb, 22, 4):append_text(" %")
    add_le(tree, f.dl_proxy_dl_rate, tvb, 26, 4):append_text(" %")
    local node_num = read_bits(tvb, 240, 16)
    add_le(tree, f.dl_sta_cnt, tvb, 30, 2)
    add_le(tree, f.dl_send_cnt, tvb, 32, 2)
    local up_route_cnt = read_bits(tvb, 272, 16)
    add_le(tree, f.dl_up_route_cnt, tvb, 34, 2)
    tree:add(f.dl_up_route_size, tvb(36, 1))
    tree:add(f.dl_rsv, tvb(37, 2))
    add_le(tree, f.dl_route_remain, tvb, 39, 2):append_text(" s")
    tree:add(f.dl_phase0, tvb(41, 1))
    tree:add(f.dl_phase1, tvb(41, 1))
    tree:add(f.dl_phase2, tvb(41, 1))
    tree:add(f.dl_min_rate, tvb(42, 1)):append_text(" %")
    tree:add(f.dl_rsv, tvb(43, 5))
    -- 记录 TEI ↔ MAC 映射 (发送发现列表报文的站点)
    record_tei_mac(read_bits(tvb, 6 * 8, 16), mac_to_str(tvb, 10))
    -- 上行路由条目 (@48): 每条 3 字节 (下一跳TEI 12b + 保留4b + 路由类型 8b)
    local pos = 48
    for i = 0, up_route_cnt - 1 do
        if pos + 3 > tvb:len() then break end
        add_tei12(tree, f.dl_next_hop_tei, tvb, pos)
        tree:add(f.ri_link_rsv, tvb(pos + 1, 1))
        tree:add(f.dl_route_type, tvb(pos + 2, 1))
        pos = pos + 3
    end
    -- 发现站点列表位图 (128B, bit 位置 = TEI)
    dissect_tei_bitmap(tvb, tree, pos, 128, f.dl_disc_bmp, "发现站点列表位图", "Discovery STA List Bitmap")
    -- 收到发现列表信息: 条目数 = 位图中置位 bit 总数, 每个 1 字节, 依次对应置位 TEI
    local rcv_pos = pos + 128
    if rcv_pos <= tvb:len() then
        local order = 0
        for bi = 0, 127 do
            local b = tvb(pos + bi, 1):uint()
            for j = 0, 7 do
                if band(b, 2 ^ j) ~= 0 then
                    local tei2 = bi * 8 + j
                    if rcv_pos + order < tvb:len() then
                        local v = tvb(rcv_pos + order, 1):uint()
                        tree:add(f.dl_rcv_cnt, tvb(rcv_pos + order, 1), v)
                        tree:add(f.dl_rcv_item, tvb(rcv_pos + order, 1),
                            string.format(T("接收发现列表数[%d] (TEI %d): %d", "Rcv Discovery List Count[%d] (TEI %d): %d"), order, tei2, v))
                    end
                    order = order + 1
                end
            end
        end
    end
end

-- 延迟离线指示 (0x005D)
local function dissect_mme_delay_leave(tvb, tree)
    add_le(tree, f.dl2_reason, tvb, 6, 2)
    local sta_cnt = read_bits(tvb, 64, 16)
    add_le(tree, f.dl2_sta_cnt, tvb, 8, 2)
    add_le(tree, f.dl2_delay, tvb, 10, 2):append_text(" s")
    tree:add(f.dl2_rsv, tvb(12, 10))
    -- 离线站点 MAC (@22): 每条 6 字节
    for i = 0, sta_cnt - 1 do
        local p = 22 + i * 6
        if p + 6 > tvb:len() then break end
        tree:add(f.dl2_sta_mac, tvb(p, 6))
    end
end

-- 通信成功率上报 (0x005E)
local function dissect_mme_succ_rate(tvb, tree)
    add_le(tree, f.sr_proxy_tei, tvb, 6, 2)
    local cnt = read_bits(tvb, 64, 16)
    add_le(tree, f.sr_sta_cnt, tvb, 8, 2)
    -- 站点成功率条目 (@10): 每条 4 字节 (TEI 16b + 下行 8b + 上行 8b)
    for i = 0, cnt - 1 do
        local p = 10 + i * 4
        if p + 4 > tvb:len() then break end
        add_le(tree, f.sr_sta_tei, tvb, p, 2)
        tree:add(f.sr_down_rate, tvb(p + 2, 1)):append_text(" %")
        tree:add(f.sr_up_rate, tvb(p + 3, 1)):append_text(" %")
    end
end

-- 过零NTB采集指示 (0x0062)
local function dissect_mme_zc_collect(tvb, tree)
    tree:add(f.zc_quantity, tvb(6, 1))
    tree:add(f.zc_seq, tvb(7, 1))
    add_le(tree, f.zc_rsv, tvb, 8, 2)
end

-- 过零NTB上报 (0x0063): 相线1/2/3差值列表 (每差值 2B 16bit, 按相线顺序)
local function dissect_mme_zc_report(tvb, tree)
    add_tei12(tree, f.zr_tei, tvb, 6)
    tree:add(f.zr_collect_mode, tvb(7, 1))
    tree:add(f.zr_seq, tvb(8, 1))
    tree:add(f.zr_total_cnt, tvb(9, 1))
    add_le(tree, f.zr_base_ntb, tvb, 10, 4)
    tree:add(f.zr_rsv, tvb(14, 1))
    local n1 = tvb(15, 1):uint()
    local n2 = tvb(16, 1):uint()
    local n3 = tvb(17, 1):uint()
    tree:add(f.zr_ph1_cnt, tvb(15, 1))
    tree:add(f.zr_ph2_cnt, tvb(16, 1))
    tree:add(f.zr_ph3_cnt, tvb(17, 1))
    local pos = 18
    local function add_diffs(cnt)
        for i = 1, cnt do
            if pos + 2 > tvb:len() then return end
            add_le(tree, f.zr_diff, tvb, pos, 2)
            pos = pos + 2
        end
    end
    add_diffs(n1)
    add_diffs(n2)
    add_diffs(n3)
end

-- 网络诊断 (0x0064)
local function dissect_mme_diag(tvb, tree)
    add_le(tree, f.diag_chip_id, tvb, 6, 2)
    if tvb:len() > 8 then
        add_span(tree, f.diag_custom, tvb, 8, nil)
    end
end

-- 物联终端接入请求 (0x00A0, BPLC-2 表39)
local function dissect_mme_iot_assoc_req(tvb, tree)
    -- 表39:固定体 10B 自 MMe 头 6B 之后(mme[6..15])
    tree:add(f.mme_iot_mac, tvb(6, 6))
    add_val(tree, f.mme_iot_gw, tvb, 12, 2, read_bits(tvb, 96, 12))
    tree:add(f.mme_iot_rsv, tvb(13, 1))
    tree:add(f.mme_iot_dev, tvb(14, 1))
    tree:add(f.mme_iot_pwr, tvb(15, 1))
    tree:add(f.mme_iot_rsv2, tvb(15, 1))   -- 表39 byte9 高4b 保留(与功耗类型同字节)
end
-- 物联终端接入确认 (0x00A1, BPLC-2 表40)
local function dissect_mme_iot_assoc_ind(tvb, tree)
    -- 表40:固定体 7B 自 MMe 头 6B 之后
    tree:add(f.mme_iot_mac, tvb(6, 6))
    tree:add(f.mme_iot_result, tvb(12, 1))
end
-- 物联终端离线指示 (0x00A2, BPLC-2 表42)
local function dissect_mme_iot_leave_ind(tvb, tree)
    -- 表42:固定体 7B 自 MMe 头 6B 之后
    tree:add(f.mme_iot_mac, tvb(6, 6))
    tree:add(f.mme_iot_reason, tvb(12, 1))
end

-- MMe 消息体分发
local function dissect_mme_body(tvb, tree, mmtype)
    if mmtype == NW_2021_MMeType.MME_ASSOCREQ then dissect_mme_assoc_req(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_ASSOCCNF then dissect_mme_assoc_cnf(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_CHANGEPROXYREQ then dissect_mme_cproxy_req(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_ASSOCIND then dissect_mme_assoc_ind(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_CHANGEPROXYCNF then dissect_mme_cproxy_cnf(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_ASSOCGATHERIND then dissect_mme_assoc_gather(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_CHANGEPROXYBITMAPCNF then dissect_mme_cproxy_bmp(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_LEAVEIND then dissect_mme_leave(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_HEARTBEATCHECK then dissect_mme_heartbeat(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_DISCOVERNODELIST then dissect_mme_disc_list(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_DELAYLEAVEIND then dissect_mme_delay_leave(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_SUCCESSRATEREPORT then dissect_mme_succ_rate(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_ZEROCROSSNTBCOLLECTIND then dissect_mme_zc_collect(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_ZEROCROSSNTBREPORT then dissect_mme_zc_report(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_NETDIAGNOSE then dissect_mme_diag(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_IOT_ASSOC_REQ then dissect_mme_iot_assoc_req(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_IOT_ASSOC_IND then dissect_mme_iot_assoc_ind(tvb, tree)
    elseif mmtype == NW_2021_MMeType.MME_IOT_LEAVE_IND then dissect_mme_iot_leave_ind(tvb, tree)
    end
end

-- 管理消息体里「单一 MMe 主体」的 STA MAC 字符串 + TEI(代理转发判定 + STA-N 显示);
-- 无单一主体(批量/网关/无主体)返回 nil,nil。偏移与各 dissect_mme_* 字段一致。
local function mme_body_sta_mac_tei(mmtype, tvb)
    if mmtype == NW_2021_MMeType.MME_ASSOCREQ then return mac_to_str(tvb, 6), 0                          -- 关联请求 STAMACAddr@6(无 TEI)
    elseif mmtype == NW_2021_MMeType.MME_ASSOCCNF then return mac_to_str(tvb, 6), read_bits(tvb, 14 * 8, 12)   -- 关联确认 STAMACAddr@6,STATEI@14
    elseif mmtype == NW_2021_MMeType.MME_ASSOCIND then return mac_to_str(tvb, 8), read_bits(tvb, 20 * 8, 12)   -- 关联指示 STAMACAddr@8,STATEI@20
    elseif mmtype == NW_2021_MMeType.MME_LEAVEIND then return mac_to_str(tvb, 10), read_bits(tvb, 6 * 8, 16)   -- 离网指示 MAC@10,TEI@6
    elseif mmtype == NW_2021_MMeType.MME_DISCOVERNODELIST then return mac_to_str(tvb, 10), read_bits(tvb, 6 * 8, 16)   -- 发现列表 MACAddr@10,STATEI@6
    end
    return nil, nil
end

-- =========================================================================
-- 应用层业务报文域(帧长/业务扩展域/透传业务数据单元/内嵌电表帧):公共模块 hplc_nw_app.lua,
-- 内嵌电表帧识别与校验走 hplc_meter_frame.lua;两者与本插件同目录(packet-nw_2021.lua 共用;
-- 与 C++ src/protocol/common/nw_app_sdu.h + nw_meter_frame.h 同口径)。按本文件所在目录 dofile,
-- 结果缓存在 _G.HPLC_NW_APP / _G.HPLC_METER_FRAME。模块缺失时插件照常加载:hplc_nw_app.lua 缺失 ⇒
-- 应用层载荷只显示原始数据并给出错误节点;hplc_meter_frame.lua 缺失 ⇒ 透传电表入口给出错误节点。
-- 全部挂在 nw_mods 表下(主 chunk 局部变量数受 Lua 200 上限约束)。
-- =========================================================================
local nw_mods = {}
-- 加载并校验:API_VERSION 与所需函数逐一核对(_G 缓存同样核对),旧版或残缺模块按未加载处理
function nw_mods.load(file, key, ver, need)
    local function bad(m)
        if type(m) ~= "table" or rawget(m, "API_VERSION") ~= ver then return "API_VERSION ~= " .. ver end
        for _, fn in ipairs(need) do
            if type(rawget(m, fn)) ~= "function" then return "missing " .. fn end
        end
        return nil
    end
    local g = _G
    if type(g) == "table" then
        local cached = rawget(g, key)
        if cached ~= nil and bad(cached) == nil then return cached end
    end
    local src = ""
    local ok, info = pcall(function() return debug.getinfo(1, "S") end)
    if ok and type(info) == "table" and type(info.source) == "string" then src = info.source end
    local dir = ""
    if src:sub(1, 1) == "@" then dir = src:sub(2):match("^(.*[/\\])") or "" end
    local path = dir .. file
    local lok, m = pcall(dofile, path)
    if not lok then return nil, tostring(m) end
    local why = bad(m)
    if why then return nil, path .. ": unexpected module (" .. why .. ")" end
    if type(g) == "table" then rawset(g, key, m) end
    return m
end
nw_mods.MF, nw_mods.MF_err = nw_mods.load("hplc_meter_frame.lua", "HPLC_METER_FRAME", 1,
    { "decode", "detect", "is645", "kind_name" })
nw_mods.APP, nw_mods.APP_err = nw_mods.load("hplc_nw_app.lua", "HPLC_NW_APP", 3, { "new" })
if nw_mods.APP then
    nw_mods.app = nw_mods.APP.new({ f = f, T = T, mac_to_str = mac_to_str, MF = nw_mods.MF, MF_err = nw_mods.MF_err,
                                     add_span = add_span, span_segs = span_segs })
    for _, fn in ipairs({ "check_header", "region" }) do
        if type(nw_mods.app[fn]) ~= "function" then
            nw_mods.app, nw_mods.APP_err = nil, "hplc_nw_app.lua: instance missing " .. fn
            break
        end
    end
end

-- =========================================================================
-- APP 应用层报文 (通道控制信息 4B + 业务报文头 8B + APP Data)
-- =========================================================================
-- 本帧 FCH 标准版本号(2=SPLC / 1=BPLC / nil=未知),nw.dissector 入口按帧设置,dissect_app 据此分派控制域
local cur_std_ver = nil
local function dissect_app(tvb, tree, pinfo)
    if tvb:len() < 12 then
        -- 通道控制信息 4B + 业务报文头 8B 不全:标红(与 C++ nw_app_sdu::short_header 同口径)
        local n = tvb:len()
        local why = string.format(T("非法:应用层报文仅 %d B,不足报文头 12 B(帧截断) [FAIL]",
            "Illegal: application packet only %d B, header needs 12 B (truncated) [FAIL]"), n)
        local it = (n > 0) and tree:add(f.app_payload, tvb(0, n)) or tree:add(f.app_payload, "")
        if n > 0 then it:set_text(string.format(TA("应用层载荷(APP Data) [%dB]", "Application Payload (APP Data) [%dB]"), n)) end
        it:append_text(" - " .. why)
        it:add_expert_info(PI_MALFORMED, PI_ERROR, why)
        pinfo.cols.info = tostring(pinfo.cols.info) .. " [" .. T("应用头不足", "APP Header Short") .. "]"
        return
    end
    -- 通道控制信息 (4B)
    local hit = {}
    hit.port = tree:add(f.app_port, tvb(0, 1))
    hit.pid = tree:add(f.app_packet_id, tvb(1, 2), read_bits(tvb, 8, 16))
    hit.rsv = tree:add(f.app_rsv, tvb(3, 1))
    -- 业务报文头 (8B)
    local packet_type = band(tvb(4, 1):uint(), 0x0F)
    local bid = tvb(6, 1):uint()
    tree:add(f.app_packet_type, tvb(4, 1))
    -- 控制域 D11~D4 按本帧标准版本号分派(cur_std_ver,入口读 FCH byte12 bit4-7)
    if cur_std_ver == StdVersion.Splc then
        hit.ctrl_rsv0 = tree:add(f.app_ctrl_rsv0, tvb(4, 1))
        tree:add(f.app_task_prio, tvb(5, 1))
    elseif cur_std_ver == StdVersion.Bplc then
        hit.ctrl_rsv8 = add_le(tree, f.app_ctrl_rsv8, tvb, 4, 2)
    else
        hit.ctrl_rsv8 = add_le(tree, f.app_ctrl_rsv8, tvb, 4, 2)
    end
    tree:add(f.app_ext_flag, tvb(5, 1))
    tree:add(f.app_respond_flag, tvb(5, 1))
    tree:add(f.app_start_flag, tvb(5, 1))
    tree:add(f.app_trans_dir, tvb(5, 1))
    hit.bid = tree:add(f.app_business_id, tvb(6, 1))
    -- 业务标识释义 (依赖帧类型域, 表9)
    local port = tvb(0, 1):uint()
    local bid_name = business_id_name(port, packet_type, bid)
    if bid_name then
        tree:add(f.app_bid_desc, tvb(6, 1), bid_name)
    end
    hit.ver = tree:add(f.app_version, tvb(7, 1))
    add_le(tree, f.app_packet_sn, tvb, 8, 2)
    -- 帧长(表2/6.3.5: 业务报文域 L0 + 业务扩展域 L1 总字节数)及其后各层校验见 hplc_nw_app.lua
    local problems = {}
    local len_item = add_le(tree, f.app_packet_len, tvb, 10, 2)
    len_item:append_text(" B")
    -- 应用层载荷 (业务报文头之后, 含业务扩展域)
    if tvb:len() > 12 then
        -- 应用层载荷原文带字节数(C++「APP Data [NB]」同口径):按物理块分段,
        -- 每段「应用层载荷(APP Data) [NB]: <本段 hex>」,续段另注「跨块续段」
        local plen = tvb:len() - 12
        for k, sg in ipairs(span_segs(tvb, 12, plen)) do
            local it = tree:add(f.app_payload, tvb(sg[1], sg[2]))
            local hx = {}
            for i = 0, sg[2] - 1 do hx[#hx + 1] = string.format("%02X", tvb(sg[1] + i, 1):uint()) end
            it:set_text(string.format(TA("应用层载荷(APP Data) [%dB]: %s", "Application Payload (APP Data) [%dB]: %s"),
                plen, table.concat(hx, " "))
                .. (k > 1 and string.format(T(" (跨块续段 %dB)", " (continued across PB, %dB)"), sg[2]) or ""))
        end
    end
    if nw_mods.app then
        nw_mods.app.check_header(hit, tvb, bid_name ~= nil)
        nw_mods.app.region(tree, tvb, len_item, problems)
    elseif tvb:len() > 12 then
        local it = tree:add(f.app_mf_item, string.format(T("公共模块 hplc_nw_app.lua 未加载，应用层载荷仅显示原始数据（%s）",
            "Shared Module hplc_nw_app.lua Not Loaded, Application Payload Shown as Raw Data Only (%s)"), tostring(nw_mods.APP_err)))
        it:add_expert_info(PI_MALFORMED, PI_ERROR, T("公共模块未加载", "Shared module not loaded"))
        problems[#problems + 1] = T("公共模块未加载", "Module Missing")
    end
    -- info 列追加帧类型 + BID 释义(应用层解析告警一并追加)
    local pt_name = app_packet_type_vals[packet_type] or string.format("0x%X", packet_type)
    local cur_info = tostring(pinfo.cols.info)
    if bid_name then
        pinfo.cols.info = cur_info .. string.format(" APP[%s BID=0x%02X %s]", pt_name, bid, bid_name)
    else
        pinfo.cols.info = cur_info .. string.format(" APP[%s BID=0x%02X]", pt_name, bid)
    end
    if #problems > 0 then
        pinfo.cols.info = tostring(pinfo.cols.info) .. " [" .. table.concat(problems, ", ") .. "]"
    end
end

-- =========================================================================
-- 无线发现列表 IE 类型 1/2/3 字段树 (表218 路由 / 表219-220 信道非位图 / 表226-227 信道位图)
-- =========================================================================

-- RSSI 量化值 → 区间含义(表224 4bit / 表225 6bit)
local function rssi_meaning(bits, v)
    if bits == 4 then
        if v == 0 then return "(RSSI<-105dBm)" end
        if v == 15 then return "(RSSI>=0dBm)" end
        local lo = { -105, -95, -86, -80, -74, -68, -62, -56, -48, -42, -36, -30, -20, -10 }
        local hi = { -95, -86, -80, -74, -68, -62, -56, -48, -42, -36, -30, -20, -10, 0 }
        return string.format("(RSSI=%d~%ddBm)", lo[v], hi[v])
    end
    if v == 0 then return "(RSSI<-110dBm)" end
    if v == 63 then return "(RSSI>=14dBm)" end
    return string.format("(RSSI=%d~%ddBm)", -110 + 2 * v - 2, -110 + 2 * v)
end

-- 组合类型 → SNR/RSSI 位宽(表220 非位图 / 表227 位图)
local kChNonBitmapSnrBits = { 0, 4, 6, 0 }
local kChNonBitmapRssiBits = { 0, 0, 6, 4 }
local kChBitmapSnrBits = { 0, 4, 0, 6, 4, 0 }
local kChBitmapRssiBits = { 0, 0, 8, 6, 4, 4 }

-- 渲染一个邻居信道条目(接收率8b + [SNR] + [信号强度]), 返回占用比特数; TEI 由调用方并入节点名
local function render_ch_entry(tree, tvb, bitpos, snr_bits, rssi_bits, rcv_bits, label)
    local total = rcv_bits + snr_bits + rssi_bits
    if bitpos + total > tvb:len() * 8 then return 0 end
    local b0 = math.floor(bitpos / 8)
    local bi = bitpos % 8
    local g = tree:add(nw, tvb(b0, math.floor((bi + total + 7) / 8)), label)
    local o = 0
    if rcv_bits > 0 then
        add_val(g, f.rf_ch_rcv, tvb, b0, 1, read_bits(tvb, bitpos + o, rcv_bits)):append_text(" %")
        o = o + rcv_bits
    end
    if snr_bits > 0 then
        local v = read_bits(tvb, bitpos + o, snr_bits)
        local sn = add_val(g, f.rf_ch_snr, tvb, b0, 1, v)
        if snr_bits == 6 then sn:append_text(string.format(" (SNR=%ddB)", v - 7))
        else sn:append_text(" dB") end
        o = o + snr_bits
    end
    if rssi_bits > 0 then
        local v = read_bits(tvb, bitpos + o, rssi_bits)
        local rs = add_val(g, f.rf_ch_rssi, tvb, b0, 1, v)
        if rssi_bits == 8 then rs:append_text(string.format(" (RSSI=%ddBm)", v - 111))
        else rs:append_text(" " .. rssi_meaning(rssi_bits, v)) end
        o = o + rssi_bits
    end
    return total
end

-- 站点路由信息(表218): 每条 2B = 下一跳TEI(12b) + 路由类型(4b)
local function dissect_rf_route_info(tvb, tree, pos, elen)
    local hop = 0
    local rp = pos
    while rp + 2 <= pos + elen do
        local htree = tree:add(nw, tvb(rp, 2), string.format("NextHop[%d]", hop))
        add_val(htree, f.rf_route_next_tei, tvb, rp, 2, read_bits(tvb, rp * 8, 12))
        htree:add(f.rf_route_type, tvb(rp + 1, 1))
        rp = rp + 2
        hop = hop + 1
    end
end

-- 邻居信道信息 非位图版(表219/220): 组合类型(0,0,4)+保留(0,4,4) + 每邻居 TEI12b+接收率8b+[SNR]+[强度]
local function dissect_rf_channel_non_bitmap(tvb, tree, pos, elen)
    local combo = read_bits(tvb, pos * 8, 4)
    if combo > 3 then return end
    local htree = tree:add(nw, tvb(pos, 1), "ChannelInfoHead")
    htree:add(f.rf_ch_combo, tvb(pos, 1))
    htree:add(f.rf_ch_rsv, tvb(pos, 1))
    local snr_bits = kChNonBitmapSnrBits[combo + 1]
    local rssi_bits = kChNonBitmapRssiBits[combo + 1]
    local bitpos = (pos + 1) * 8
    local idx = 0
    while bitpos + 12 + 8 + snr_bits + rssi_bits <= (pos + elen) * 8 do
        local tei = read_bits(tvb, bitpos, 12)
        local used = render_ch_entry(tree, tvb, bitpos + 12, snr_bits, rssi_bits, 8,
                                     string.format("Neighbor[%d] TEI=%d", idx, tei))
        if used <= 0 then break end
        bitpos = bitpos + 12 + used
        idx = idx + 1
    end
end

-- 邻居信道信息 位图版(表226/227): 组合类型+保留 + 每组 [起始TEI12b+保留4b+位图大小1B+位图+条目]
local function dissect_rf_channel_bitmap(tvb, tree, pos, elen)
    local combo = read_bits(tvb, pos * 8, 4)
    if combo > 5 then return end
    local htree = tree:add(nw, tvb(pos, 1), "ChannelInfoHead")
    htree:add(f.rf_ch_combo, tvb(pos, 1))
    htree:add(f.rf_ch_rsv, tvb(pos, 1))
    local snr_bits = kChBitmapSnrBits[combo + 1]
    local rssi_bits = kChBitmapRssiBits[combo + 1]
    local entry_bits = 8 + snr_bits + rssi_bits
    local off = pos + 1
    local set_idx = 0
    while off + 3 <= pos + elen do
        local start_tei = read_bits(tvb, off * 8, 12)
        local bm_len = tvb(off + 2, 1):uint()
        if off + 3 + bm_len > pos + elen then break end
        local g = tree:add(nw, tvb(off, 3 + bm_len), string.format("BitmapSet[%d]", set_idx))
        add_val(g, f.rf_ch_start_tei, tvb, off, 2, start_tei)
        g:add(f.rf_ch_rsv, tvb(off + 1, 1))
        local bmt = g:add(f.rf_ch_bm, tvb(off + 3, bm_len))
        -- 位图逐位(仅 bit=1): TEI = 起始TEI + k
        for k = 0, bm_len * 8 - 1 do
            local bb = tvb(off + 3 + math.floor(k / 8), 1):uint()
            if band(bb, 2 ^ (k % 8)) ~= 0 then
                local bn = bmt:add(nw, tvb(off + 3 + math.floor(k / 8), 1),
                                   string.format("Neighbor[%d] TEI=%d", k, start_tei + k))
                bn:append_text(string.format(" %s", string.format(T("在位图(第%d字节)", "in bitmap (byte %d)"), math.floor(k / 8))))
            end
        end
        -- 条目(按位图顺序): 接收率8b + [SNR] + [信号强度]
        local bitpos = (off + 3 + bm_len) * 8
        local entry_idx = 0
        for k = 0, bm_len * 8 - 1 do
            if bitpos + entry_bits > (pos + elen) * 8 then break end
            local bb = tvb(off + 3 + math.floor(k / 8), 1):uint()
            if band(bb, 2 ^ (k % 8)) ~= 0 then
                local label = string.format("Neighbor[%d] TEI=%d", entry_idx, start_tei + k)
                    .. string.format(TA(" (位图 byte %d bit %d)", " (bitmap byte %d bit %d)"), math.floor(k / 8), k % 8)
                local used = render_ch_entry(g, tvb, bitpos, snr_bits, rssi_bits, 8, label)
                if used <= 0 then break end
                bitpos = bitpos + used
                entry_idx = entry_idx + 1
            end
        end
        off = math.floor((bitpos + 7) / 8)
        set_idx = set_idx + 1
    end
end

-- =========================================================================
-- MAC 帧解析 (输入为 SOF 各物理块块体重组出的 MAC 帧 tvb)
-- =========================================================================
local function dissect_mac_frame(tvb, tree, pinfo, snid, sof_src_tei)
    local version = read_bits(tvb, 1, 2)   -- byte0 bits1-2: 1=标准帧, 2=单跳帧

    -- 单跳帧 (MSDU_BASE_S, 4B)
    if version == NW_2021_MacVersion.SingleHop then
        local mac_tree = tree:add(nw, tvb(), TA("MAC 帧(单跳)", "MAC Frame (Single-hop)"))
        mac_tree:add(f.mac_version, tvb(0, 1))
        mac_tree:add(f.sh_type, tvb(1, 1))
        local msdu_len = read_bits(tvb, 16, 16)
        mac_tree:add(f.sh_len, tvb(2, 2), msdu_len)
        -- MSDU 载荷 + 帧尾 CRC32 (校验载荷, 不含单跳头)
        if msdu_len > 0 and 4 + msdu_len <= tvb:len() then
            local msg_type = tvb(1, 1):uint()
            -- Info 列: 单跳帧 MSDU 类型摘要(表114, 统一英文, 与内置列一致)
            local sh_name = "Reserved"
            if msg_type == NwShortMsgType.Application then sh_name = "Application Layer Message"
            elseif msg_type == NwShortMsgType.RfDiscoverList then sh_name = "RF Discover List message"
            elseif msg_type == NwShortMsgType.Ipv4 then sh_name = "IPv4 Packet"
            elseif msg_type >= NwShortMsgType.ReservedFirst and msg_type <= NwShortMsgType.ReservedLast then sh_name = "Reserved (mgmt extension)" end
            pinfo.cols.info = tostring(pinfo.cols.info) .. " " .. sh_name
            if msg_type == NwShortMsgType.RfDiscoverList then
                -- 无线发现列表(表214): 站点MAC 6B + 统计序号 1B + IE TLV(表215 类型0-3)
                local rtree = mac_tree:add(nw, tvb(4, msdu_len), TA("无线发现列表", "RF DiscoverNodeList"))
                rtree:add(f.rf_mac, tvb(4, 6))
                rtree:add(f.rf_seq, tvb(10, 1))
                local pos = 11
                local rfdl_end = 4 + msdu_len
                while pos + 1 < rfdl_end do
                    local ie_type = band(tvb(pos, 1):uint(), 0x7F)
                    local ltype = band(tvb(pos, 1):uint(), 0x80)
                    rtree:add(f.rf_ie_type, tvb(pos, 1))
                    rtree:add(f.rf_ie_ltype, tvb(pos, 1))
                    pos = pos + 1
                    local len_bytes = (ltype ~= 0) and 2 or 1
                    if pos + len_bytes > rfdl_end then break end
                    local elen = tvb(pos, 1):uint()
                    if len_bytes == 2 then elen = elen + tvb(pos + 1, 1):uint() * 256 end
                    rtree:add(f.rf_ie_len, tvb(pos, len_bytes), elen)
                    pos = pos + len_bytes
                    if pos + elen > rfdl_end then break end
                    if elen > 0 then
                        local itree = rtree:add(nw, tvb(pos, elen)):
                            append_text(string.format(" [%s]", tostring(rf_ie_type_vals[ie_type] or ie_type)))
                        if ie_type == DiagnoseIeType.StaAttribute and elen >= 14 then
                            -- 站点属性信息(表217, 14B)
                            itree:add(f.rf_attr_cco, tvb(pos, 6))
                            add_val(itree, f.rf_attr_proxy, tvb, pos+6, 2, read_bits(tvb, pos*8+6*8, 12))
                            itree:add(f.rf_attr_role, tvb(pos+7, 1))
                            itree:add(f.rf_attr_level, tvb(pos+8, 1))
                            itree:add(f.rf_attr_hop, tvb(pos+8, 1))
                            itree:add(f.rf_attr_up, tvb(pos+9, 1)):append_text(" %")
                            itree:add(f.rf_attr_down, tvb(pos+10, 1)):append_text(" %")
                            itree:add(f.rf_attr_min, tvb(pos+11, 1)):append_text(" %")
                            itree:add(f.rf_attr_period, tvb(pos+12, 1)):append_text(" s")
                            itree:add(f.rf_attr_aging, tvb(pos+13, 1))
                        elseif ie_type == DiagnoseIeType.StaRoute then
                            -- 站点路由信息(表218)
                            dissect_rf_route_info(tvb, itree, pos, elen)
                        elseif ie_type == DiagnoseIeType.NeighborChannel then
                            -- 邻居信道信息 非位图版(表219/220)
                            dissect_rf_channel_non_bitmap(tvb, itree, pos, elen)
                        elseif ie_type == DiagnoseIeType.NeighborChannelBitmap then
                            -- 邻居信道信息 位图版(表226/227)
                            dissect_rf_channel_bitmap(tvb, itree, pos, elen)
                        end
                    end
                    pos = pos + elen
                end
            else
                add_span(mac_tree, f.sh_data, tvb, 4, msdu_len)
            end
            local icv_off = 4 + msdu_len
            if icv_off + 4 <= tvb:len() then
                local icv_rx = read_bits(tvb, icv_off * 8, 32)
                local icv_calc = crc32_le(tvb, 4, msdu_len + 4)
                tree:add(f.mac_icv, tvb(icv_off, 4), icv_rx)
                tree:add(f.mac_icv_calc, tvb(icv_off, 4), icv_calc)
                tree:add(f.mac_icv_ok, tvb(icv_off, 1), icv_calc == icv_rx)
            end
        end
        return
    end

    if version ~= NW_2021_MacVersion.STANDARD then
        tree:add_expert_info(PI_MALFORMED, PI_WARN, T("未知 MAC 帧版本", "Unknown MAC frame version"))
        return
    end

    -- 标准帧 (MSDU_BASE): MACHeadFlag 决定长(32B)/短(12B)帧头
    local mac_tree = tree:add(nw, tvb(), TA("MAC 帧", "MAC Frame"))
    local head_flag = read_bits(tvb, 0, 1)
    local msdu_len = read_bits(tvb, 16, 16)
    mac_tree:add(f.mac_version, tvb(0, 1))
    mac_tree:add(f.mac_head_flag, tvb(0, 1))
    add_val(mac_tree, f.mac_msdu_len, tvb, 2, 2, msdu_len)
    add_tei12(mac_tree, f.mac_dst_tei, tvb, 4)
    add_tei12h(mac_tree, f.mac_src_tei, tvb, 5)
    mac_tree:add(f.mac_restart_cnt, tvb(7, 1))
    mac_tree:add(f.mac_bcast_dir, tvb(8, 1))
    mac_tree:add(f.mac_send_type, tvb(9, 1))
    add_le(mac_tree, f.mac_msdu_seq, tvb, 10, 2)
    local hdr_len = 12
    if head_flag == NW_2021_MacHeadFlag.LONG_HEAD then
        mac_tree:add(f.mac_hdr_rsv, tvb(12, 20))
        hdr_len = 32
    end

    -- 方向判断 + 原始目标地址列: 源TEI=1(CCO) 且 目的TEI!=0xFFF → 下行; 否则上行
    -- 当前发出者 sof_src_tei != 源TEI → 中继 Relay
    local src_tei = read_bits(tvb, 5 * 8 + 4, 12)
    local dst_tei = read_bits(tvb, 4 * 8, 12)
    local ods
    if dst_tei == Tei.Broadcast then
        ods = T("广播 (TEI 4095)", "Broadcast (TEI 4095)")
    elseif dst_tei == Tei.Cco then
        ods = T("CCO (TEI 1)", "CCO (TEI 1)")
    else
        ods = string.format(T("STA (TEI %d)", "STA (TEI %d)"), dst_tei)
    end
    local odmac = lookup_tei_mac(snid, dst_tei)
    if odmac then ods = ods .. " [" .. odmac .. "]" end
    tree:add(f.col_orig_dst, tvb(4, 2), ods)
    local oss
    if src_tei == Tei.Broadcast then
        oss = T("广播 (TEI 4095)", "Broadcast (TEI 4095)")
    elseif src_tei == Tei.Cco then
        oss = T("CCO (TEI 1)", "CCO (TEI 1)")
    else
        oss = string.format(T("STA (TEI %d)", "STA (TEI %d)"), src_tei)
    end
    local osmac = lookup_tei_mac(snid, src_tei)
    if osmac then oss = oss .. " [" .. osmac .. "]" end
    tree:add(f.col_orig_src, tvb(5, 2), oss)
    local dir_mark = ""
    if dst_tei == Tei.Cco then
        dir_mark = T(" ↑上行", " ↑Uplink")            -- 发给 CCO → 上行(优先)
    elseif src_tei == Tei.Cco and dst_tei ~= Tei.Broadcast then
        dir_mark = T(" ↓下行", " ↓Downlink")          -- CCO 发出(非广播) → 下行
    elseif src_tei ~= Tei.Cco and dst_tei ~= Tei.Broadcast then
        -- P2P(非 CCO,非广播): APP 报文用 TransDirectionFlag(表8 0=下行 1=上行);
        -- 业务报文头 byte1 bit7 = MSDU 载荷起点 + 通道控制信息(4B) + 1;MMe/无 flag → 方向未知 *(与主界面 dir_display 对齐)
        local msdu_hdr = (head_flag == NW_2021_MacHeadFlag.LONG_HEAD) and 18 or 2
        local is_app = (head_flag == NW_2021_MacHeadFlag.SHORT_HEAD)   -- 短帧头只携带应用层报文
        if head_flag == NW_2021_MacHeadFlag.LONG_HEAD then
            is_app = (read_bits(tvb, (hdr_len + 12) * 8, 32) ~= NW_2021_VlanTag.MANAGEMENT)  -- 长帧头 VLAN≠0x8100 → APP
        end
        local tdf = nil
        if is_app then
            local tdf_off = hdr_len + msdu_hdr + 5
            if tdf_off + 1 <= tvb:len() then
                tdf = band(tvb(tdf_off, 1):uint(), 0x80)
            end
        end
        if tdf == TransDirectionFlag.Downlink then
            dir_mark = T(" ↓下行", " ↓Downlink")
        elseif tdf == TransDirectionFlag.Uplink then
            dir_mark = T(" ↑上行", " ↑Uplink")        -- flag=1 → 上行
        else
            dir_mark = T(" *", " *")                  -- 无 flag(MMe/截断) → 方向未知,与主界面 dir_display 的 * 对齐
        end
    elseif src_tei ~= Tei.Cco then
        dir_mark = T(" ↑上行", " ↑Uplink")            -- 广播(dst==0xFFF) src!=1 → 保持现有 ↑
    end
    if sof_src_tei and src_tei and sof_src_tei ~= src_tei then
        dir_mark = dir_mark .. " Relay"
    end
    if dir_mark ~= "" then
        pinfo.cols.info = tostring(pinfo.cols.info) .. dir_mark
    end

    -- MSDU 帧头
    local msdu_off = hdr_len
    local vlan, msdu_type
    local src_mac_str = nil   -- 本跳发送方 MAC(长帧头;代理转发判定用)
    if head_flag == NW_2021_MacHeadFlag.LONG_HEAD then
        -- 长帧头 MSDU_LONGHEAD (18B): 目的/源 MAC + VLAN(32b) + MSDU 类型(16b)
        if msdu_off + 18 > tvb:len() then return end
        mac_tree:add(f.msdu_dst_mac, tvb(msdu_off, 6))
        mac_tree:add(f.msdu_src_mac, tvb(msdu_off + 6, 6))
        src_mac_str = mac_to_str(tvb, msdu_off + 6)
        vlan = read_bits(tvb, (msdu_off + 12) * 8, 32)
        add_val(mac_tree, f.msdu_vlan, tvb, msdu_off + 12, 4, vlan)
        msdu_type = read_bits(tvb, (msdu_off + 16) * 8, 16)
        add_val(mac_tree, f.msdu_type, tvb, msdu_off + 16, 2, msdu_type)
        msdu_off = msdu_off + 18
    else
        -- 短帧头 MSDU_SHORTHEAD (2B): VLAN(8b) + MSDU 类型(8b), 只携带应用层报文
        if msdu_off + 2 > tvb:len() then return end
        vlan = tvb(msdu_off, 1):uint()
        mac_tree:add(f.msdu_vlan_s, tvb(msdu_off, 1))
        msdu_type = tvb(msdu_off + 1, 1):uint()
        mac_tree:add(f.msdu_type_s, tvb(msdu_off + 1, 1))
        msdu_off = msdu_off + 2
    end

    -- MSDU 载荷: VLAN=0x8100 → MMe 管理消息; 否则 APP 应用层报文
    local payload_len = msdu_len - (msdu_off - hdr_len)
    if payload_len > 0 and msdu_off + payload_len <= tvb:len() then
        local body_tvb = view_slice(tvb, msdu_off)
        if vlan == NW_2021_VlanTag.MANAGEMENT then
            -- MMe: 头 6B (MMVersion + MMType 16b + RSV 24b)
            local mmt = mac_tree:add(nw, tvb(msdu_off, payload_len), TA("管理消息(MMe)", "Management Message (MMe)"))
            if payload_len >= 6 then
                local mmtype = read_bits(body_tvb, 8, 16)
                mmt:add(f.mme_version, body_tvb(0, 1))
                mmt:add(f.mme_type, body_tvb(1, 2), mmtype)
                mmt:add(f.mme_rsv, body_tvb(3, 3))
                -- info 列追加管理消息类型
                local mt_name = mme_type_vals[mmtype] or ""
                local cur_info = tostring(pinfo.cols.info)
                if mt_name ~= "" then
                    pinfo.cols.info = cur_info .. string.format(" %s", mt_name)
                else
                    -- 未分配类型统一带“保留”后缀(与 C++ mme_type_name 回落口径一致)
                    pinfo.cols.info = cur_info .. string.format(" MMType=0x%04x (%s)", mmtype, T("保留", "Reserved"))
                end
                -- 消息体 (MMe 头 6B 之后)
                if payload_len > 6 then
                    local ok, err = pcall(dissect_mme_body, body_tvb, mmt, mmtype)
                    if not ok then
                        mmt:add_expert_info(PI_MALFORMED, PI_WARN,
                            T("管理消息体解析失败(可能截断): ", "MMe body parse failed (possibly truncated): ") .. tostring(err))
                    end
                end
                -- 代理转发主体标记(与 C++ packetlistmodel COL_MSDU_TYPE 同口径):
                -- 单一 MMe 主体 MAC ≠ 本跳发送方 MAC → Info 追加 " STA-N [MAC:...]"
                -- ⚠️ 本调用在 dissect_mme_body 的 pcall 之外:按 mmtype 最小长度守卫
                -- (BPLC-2/SPLC-4 同构),防未来 helper 演化引入裸 tvb() 访问时整个 dissector 报错
                local BODY_MIN_LEN = { [0x0030]=12, [0x0031]=16, [0x0034]=22, [0x0049]=16, [0x0055]=16 }
                local body_mac_str, body_tei
                if body_tvb:len() >= (BODY_MIN_LEN[mmtype] or 0) then
                    body_mac_str, body_tei = mme_body_sta_mac_tei(mmtype, body_tvb)
                end
                if body_mac_str and src_mac_str and body_mac_str ~= src_mac_str then
                    local body = (body_tei and body_tei ~= 0)
                        and string.format("STA-%d", body_tei) or "STA-X"
                    pinfo.cols.info = tostring(pinfo.cols.info)
                        .. string.format(" %s [MAC:%s]", body, body_mac_str)
                end
            end
        else
            local app_tree = mac_tree:add(nw, tvb(msdu_off, payload_len), TA("应用层报文", "Application Layer Packet"))
            -- APP 体按 msdu_len 裁剪: 块体视图含 PB 块尾填充, 不裁剪会让帧长/645/698 校验读到填充
            local app_tvb = view_clamp(tvb, msdu_off, payload_len)
            local ok, err = pcall(dissect_app, app_tvb, app_tree, pinfo)
            if not ok then
                app_tree:add_expert_info(PI_MALFORMED, PI_WARN,
                    T("应用层报文解析失败(可能截断): ", "APP parse failed (possibly truncated): ") .. tostring(err))
            end
        end
    end

    -- MSDU 帧尾 4B CRC32: 校验 MSDU 载荷(MAC 帧头之后, 不含帧头)
    local icv_off = hdr_len + msdu_len
    if msdu_len > 0 and icv_off + 4 <= tvb:len() then
        local icv_rx = read_bits(tvb, icv_off * 8, 32)
        local icv_calc = crc32_le(tvb, hdr_len, msdu_len + 4)
        tree:add(f.mac_icv, tvb(icv_off, 4), icv_rx)
        tree:add(f.mac_icv_calc, tvb(icv_off, 4), icv_calc)
        tree:add(f.mac_icv_ok, tvb(icv_off, 1), icv_calc == icv_rx)
    end
end

-- =========================================================================
-- 媒介类型 field extractor (必须在 dissector 注册前定义)
-- =========================================================================
local encap_type_f = Field.new("frame.encap_type")

function nw.dissector(tvb, pinfo, tree)
    -- 媒介判别: USER2(47)=载波 / USER3(48)=无线 / USER5(50)=串口混合采集(帧内媒介头)
    local ev = encap_type_f()
    local evs = ev and tostring(ev) or ""
    local is_rf = (evs == "48")
    -- 标准版本自适应(表16, FCH byte12 bit4-7):==2 为 SPLC(NW_2026),整帧委托
    -- packet-nw_2026.lua 解析(与上位机 NW_2026_Parser 同策略);1=BPLC / 0 保留 →
    -- 继续下方旧布局内联解析。分派在媒介剥离前(与 GW 侧同构): 传原始 tvb(含 USER5
    -- 媒介头), 媒介剥离与媒介类型读取由 nw_2026 自行完成 —— 否则委托后 is_rf 信息
    -- 丢失。FCCS 未校验先分派是刻意的, 坏帧也按其声明版本解析得到更具体的错误信息。
    local fch_off = (evs == "50") and 4 or 0
    if tvb:len() >= fch_off + 16 then
        local std_ver = math.floor(band(tvb(fch_off + 12, 1):uint(), 0xF0) / 16)
        -- 南网分派策略(用户决策 2026-10,与 C++ NW_2026_Parser 同构):SPLC(2026) 是
        -- BPLC(2021) 保留位启用补充、兼容旧帧——仅 SOF 判断标准版本号(新旧 PB/TMI
        -- 布局差异大);信标/ACK/COORD 不判版本号,默认委托 nw_2026 解析,nw_2026 解析
        -- 异常(pcall 失败)时回退下方 BPLC 布局内联解析
        local ftype = band(tvb(fch_off, 1):uint(), 0x07)
        local want_2026 = (ftype ~= NW_2021_FrameType.SOF) or (std_ver == StdVersion.Splc)
        -- 聚合帧例外(用户需求,与 C++ NW_2026_Parser 同构):SOF version!=2 但 PB 头
        -- (表47,FCH 16B 后第 1 个 PB 头 byte2 bit0)聚合标志=1 → nw_2021 无聚合拆分
        -- 能力,委托 nw_2026 本地解析(BPLC 表20 布局 + 级联拆分)。纯分派,不涉
        -- nw_2021→nw_2026 委托;无线聚合 SOF(2026-10-27)同样留在本地做级联拆分
        if (not want_2026) and ftype == NW_2021_FrameType.SOF
           and tvb:len() >= fch_off + 19 then
            local agg = (band(tvb(fch_off + 16 + 2, 1):uint(), 0x01) == 1)
            if agg then
                want_2026 = true
            elseif std_ver == StdVersion.Bplc and tvb:len() >= fch_off + 20 + 32 + 16 + 5 then
                -- 版本回退(用户需求 2026-12-21,与 C++ NW_2026_Parser 同构):无线同样适用,
                -- 去掉原 not is_rf 门控(PB 头 4B 与聚合判别同坐标,媒介无关)。SPLC 向下兼容
                -- BPLC(用户 2026-12-22),nw_2026 按 SPLC 解析,不加警告。
                -- 仅标准版本号 == 1(BPLC):0 与 3-15 为保留值,不按「BPLC 保留、SPLC 定义」重解释。
                -- SPLC 扩展 MMe 例外(用户需求,与 C++ 同构):SOF version=1 非聚合帧
                -- 承载 SPLC-4 表77 扩展 MMe(0x0080-0x0085,BPLC-2 表158 无定义)→ 委托 nw_2026。
                -- 预读: PB 体自 fch_off+20;MACHeadFlag=体0 bit0(0=长 32B/1=短 12B,与
                -- nw_2021_msdu_parser LONG_HEAD=0x0 同口径);MSDU 帧类型 16b LE 长头
                -- 体[mac+16]/短头体[mac+0](0x88E1=管理);MMe 类型 16b LE 帧头后+1..+2
                local mac_f = band(tvb(fch_off + 20, 1):uint(), 0x01)
                local mac_len = (mac_f == NW_2021_MacHeadFlag.LONG_HEAD) and 32 or 12
                local type_off = fch_off + 20 + mac_len + ((mac_f == NW_2021_MacHeadFlag.LONG_HEAD) and 16 or 0)
                if tvb:len() >= type_off + 5
                   and tvb(type_off, 1):uint() == MsduTypeByte.ManagementLow
                   and tvb(type_off + 1, 1):uint() == MsduTypeByte.ManagementHigh then
                    local mme = tvb(type_off + 3, 1):uint()
                              + tvb(type_off + 4, 1):uint() * 256
                    if mme >= NW_2021_MMeType.SplcOnlyFirst and mme <= NW_2021_MMeType.SplcOnlyLast then want_2026 = true end
                end
            end
        end
        if want_2026 then
            pinfo.cols.protocol = is_rf and "NW-RF" or "NW-HPLC"
            local ok, d = pcall(Dissector.get, "nw_2026")
            if ok and d then
                local call_ok = pcall(d.call, d, tvb, pinfo, tree)
                if call_ok then return tvb:len() end
                -- nw_2026 解析异常: 回退下方 BPLC 布局内联解析(分派策略回退路径)
            else
                tree:add_expert_info(PI_PROTOCOL, PI_WARN,
                    T("检测到 SPLC 帧,但 packet-nw_2026.lua 未加载,按 BPLC 布局尽力解析",
                      "SPLC frame detected but packet-nw_2026.lua not loaded; best-effort BPLC parse"))
            end
        end
    end
    if evs == "50" then
        -- USER5 混合格式: [phr_mcs][option][channel][isRF] + MPDU (载波/无线可混在一个抓包里,
        -- 信标/SOF 的载波与无线字段坐标不同, 逐帧按 isRF 自选)
        local mtree = tree:add(nw, tvb(0, 4), TA("媒介头(串口采集)", "Media Header (serial capture)"))
        mtree:add(f.media_phr_mcs, tvb(0, 1))
        mtree:add(f.media_option, tvb(1, 1))
        mtree:add(f.media_channel, tvb(2, 1))
        mtree:add(f.media_is_rf, tvb(3, 1))
        is_rf = tvb(3, 1):uint() ~= 0
        tvb = tvb(4):tvb()
    end
    if is_rf then
        pinfo.cols.protocol = "NW-RF"
    else
        pinfo.cols.protocol = "NW-HPLC"
    end

    cur_std_ver = nil
    if tvb:len() < 16 then
        tree:add_expert_info(PI_MALFORMED, PI_WARN, T("帧长不足 16 字节(最小 MPDU 帧控制)", "Frame < 16 bytes (min FCH)"))
        return 0
    end
    cur_std_ver = math.floor(band(tvb(12, 1):uint(), 0xF0) / 16)

    local dt = band(tvb(0, 1):uint(), 0x07)
    -- SNID 仅 4bit:低位在 FCH(0,4,4),有效取值 1-15(双模通信技术规范第2部分);
    -- 全文无短网络标识高位,信标字节12/载波 SOF 字节5/载波 ACK 字节4/COORD 字节12
    -- 对应比特均为保留,不得合并(5bit 扩展为 SPLC 第4部分才有)
    local snid = read_bits(tvb, 4, 4)
    cur_snid = snid  -- 供 record_tei_mac 记录映射

    -- 源/目的地址列 (Source/Destination 列): 按帧类型提取 TEI
    local src_tei, dst_tei
    local dst_is_mac = false
    if dt == NW_2021_FrameType.BEACON then
        src_tei = read_bits(tvb, 9 * 8, 12)          -- 信标源TEI (FCH 字节9)
    elseif dt == NW_2021_FrameType.SOF then
        src_tei = read_bits(tvb, 1 * 8, 12)          -- SOF 源TEI
        dst_tei = read_bits(tvb, 2 * 8 + 4, 12)      -- SOF 目的TEI
    elseif dt == NW_2021_FrameType.ACK then
        local ext_type = read_bits(tvb, 12 * 8, 4)
        if ext_type == NW_2021_AckExtType.Normal then
            dst_tei = read_bits(tvb, 2 * 8, 12)      -- 常规 ACK 目的TEI
        elseif ext_type == NW_2021_AckExtType.Search or ext_type == NW_2021_AckExtType.FrequencySwitch then
            -- 搜索/切频帧: 目的为 48b MAC 地址, 直接显示
            dst_is_mac = true
            local mac = mac_to_str(tvb, 1)
            if mac then pinfo.cols.dst = mac end
        end
    elseif dt == NW_2021_FrameType.COORD then
        src_tei = 1                                   -- 网间协调帧必然由 CCO 发出 (TEI 1)
    end
    -- 附加 MAC 地址 (历史帧已学到的 TEI↔MAC 映射)
    if src_tei then
        local base
        if src_tei == Tei.Cco then
            base = T("CCO (TEI 1)", "CCO (TEI 1)")
        else
            base = string.format(T("STA (TEI %d)", "STA (TEI %d)"), src_tei)
        end
        local mac = lookup_tei_mac(snid, src_tei)
        if mac then base = base .. " [" .. mac .. "]" end
        pinfo.cols.src = base
    else
        pinfo.cols.src = ""
    end
    if dst_tei then
        local base
        if dst_tei == Tei.Broadcast then
            base = T("广播 (TEI 4095)", "Broadcast (TEI 4095)")
        else
            base = string.format("TEI %d", dst_tei)
        end
        local mac = lookup_tei_mac(snid, dst_tei)
        if mac then base = base .. " [" .. mac .. "]" end
        pinfo.cols.dst = base
    elseif not dst_is_mac then
        pinfo.cols.dst = ""
    end

    pinfo.cols.info = string.format("DT=%s SNID=0x%x", dt_vals[dt] or T("保留", "Reserved").."("..dt..")", snid)

    local root = tree:add(nw, tvb())

    -- MPDU 帧控制 16B
    local fc_tree = root:add(nw, tvb(0, 16), TA("MPDU 帧控制 (FCH)", "MPDU Frame Control (FCH)"))
    fc_tree:add(f.fc_dt, tvb(0, 1))
    fc_tree:add(f.fc_conind, tvb(0, 1))
    fc_tree:add(f.fc_snid, tvb(0, 1))

    local vf_tree = fc_tree:add(f.fc_vf, tvb(1, 12))
    if dt == NW_2021_FrameType.BEACON then
        dissect_beacon_vf(tvb, vf_tree, is_rf)
    elseif dt == NW_2021_FrameType.SOF then
        dissect_sof_vf(tvb, vf_tree, is_rf)
    elseif dt == NW_2021_FrameType.ACK then
        dissect_ack_vf(tvb, vf_tree, is_rf)
    elseif dt == NW_2021_FrameType.COORD then
        dissect_coord_vf(tvb, vf_tree, is_rf)
    end

    fc_tree:add(f.fc_std_ver, tvb(12, 1))
    -- FCCS CRC24: 校验 FCH 前 13 字节(0-12), 存储值字节 13-15
    local fccs_rx = tvb(13, 3):le_uint()
    local fccs_calc = crc24_lsb(tvb, 0, 16)
    fc_tree:add(f.fc_fccs, tvb(13, 3), fccs_rx)
    fc_tree:add(f.fc_fccs_calc, tvb(13, 3), fccs_calc)
    fc_tree:add(f.fc_fccs_ok, tvb(13, 1), fccs_calc == fccs_rx)

    -- 信标帧载荷 (dt=0): 物理块紧跟 FCH
    if dt == NW_2021_FrameType.BEACON and tvb:len() > 16 then
        local pbsize
        if is_rf then
            pbsize = rf_pb_size(read_bits(tvb, 11 * 8, 4))
        else
            pbsize = plc_pb_size(read_bits(tvb, 10 * 8 + 4, 4), 0)
        end
        if pbsize > 0 and 16 + pbsize <= tvb:len() then
            dissect_beacon_payload(tvb, root:add(nw, tvb(16, pbsize), TA("信标帧载荷", "Beacon Payload")), 16, pbsize, is_rf)
        else
            root:add_expert_info(PI_MALFORMED, PI_WARN, T("TMI/载荷PB大小 无效或帧长不足", "Invalid TMI/PBLen or frame too short"))
        end
    end

    -- SOF 帧载荷 (dt=1): 物理块 → 块体重组出 MAC 帧
    if dt == NW_2021_FrameType.SOF and tvb:len() > 16 then
        local pb_num, pbsize
        if is_rf then
            pb_num = 1  -- 无线信道仅 1 个物理块
            pbsize = rf_pb_size(read_bits(tvb, 6 * 8 + 4, 4))
        else
            pb_num = read_bits(tvb, 7 * 8, 4)
            pbsize = plc_pb_size(read_bits(tvb, 7 * 8 + 4, 4), read_bits(tvb, 12 * 8, 4))
        end

        -- 逐 PB 块解析: 南网块 = PB头(4B) + 块体(pbsize-8) + 保留(1B) + CRC24(3B)
        -- MAC 帧统一用"块体逻辑视图"(单块/多块): 不生成新数据源, hex 始终完整显示原始帧
        if pbsize > 8 and pb_num >= 1 and pb_num <= 4 then
            local blocks_done = 0
            for i = 0, pb_num - 1 do
                local bstart = 16 + i * pbsize
                if bstart + pbsize > tvb:len() then break end
                local blk_tree = root:add(nw, tvb(bstart, pbsize),
                    string.format(TA("物理块 %d", "PB %d"), i))
                blk_tree:add(f.pb_size, tvb(bstart, pbsize), pbsize):append_text(" B")
                blk_tree:add(f.pb_hdr, tvb(bstart, 4))
                blk_tree:add(f.pb_body, tvb(bstart + 4, pbsize - 8))
                blk_tree:add(f.pb_rsv, tvb(bstart + pbsize - 4, 1))
                -- CRC24: 块尾 3 字节 (小端), 校验前 pbsize-3 字节 (PB头+块体+保留)
                local crc_rx = tvb(bstart + pbsize - 3, 3):le_uint()
                local crc_calc = crc24_lsb(tvb, bstart, pbsize)
                blk_tree:add(f.pb_pbcs, tvb(bstart + pbsize - 3, 3), crc_rx)
                blk_tree:add(f.pb_crc_calc, tvb(bstart + pbsize - 3, 3), crc_calc)
                blk_tree:add(f.pb_crc_ok, tvb(bstart + pbsize - 3, 1), crc_calc == crc_rx)
                blocks_done = blocks_done + 1
            end
            if blocks_done == pb_num then
                dissect_mac_frame(make_block_view(tvb, 20, pbsize, pb_num), root, pinfo, snid, src_tei)
            end
        else
            root:add_expert_info(PI_MALFORMED, PI_WARN, T("TMI/载荷PB大小 无效或 PB 个数越界", "Invalid TMI/PBLen or PB count out of range"))
        end
    end

    return tvb:len()
end

-- =========================================================================
-- 注册到 USER DLT (南网 NW_2021 专用, 与国网 GW_2022 的 USER0/USER1 区分):
--   USER2 (internal encap 47, pcap linktype 149) = 载波
--   USER3 (internal encap 48, pcap linktype 150) = 无线
-- =========================================================================
local wtap_encap = DissectorTable.get("wtap_encap")
wtap_encap:add(47, nw)
wtap_encap:add(48, nw)
-- USER5(50): 串口混合采集格式(媒介头+MPDU, 载波/无线混采), 见 bplc_serial_extcap.py
wtap_encap:add(50, nw)
