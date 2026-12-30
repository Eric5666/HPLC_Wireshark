--[[
    packet-gw_2026.lua
    国网 GW_2026 双模通信(高速载波+无线) 数据链路层协议 dissector (HDC 2.0)
    依据: 《双模通信互联互通技术规范 第4-2部分：数据链路层通信协议》HDC 2.0 版
          (FC 表4 / SOF 表7-13 / SACK 表14 / MAC 表2-3 / MMe 表40+ / 信标 表21+ /
           单跳无线发现列表 表85-97 / 载波发现列表 表57-71 / 信道评估 表98-102)

    ★ 与 GW_2022(HDC 1.0) 的关系: 版本自适应委托 —— 本文件不注册 wtap_encap,
      由 packet-gw_2022.lua 入口读 FC 标准版本号(byte12 bit4-7):
      版本=0(HDC 1.0) → 旧布局就地解析; 版本=1(HDC 2.0) → 本文件解析。
      (与上位机 GW_2026_Parser 委托 GW_2022_Parser 的架构互为镜像)

    ★ 字节序约定 (关键):
      - 字节内 bit0 = LSB
      - 跨字节 bit 字段(12bit TEI 等): little-endian bit 序, 用 read_bits()
      - 整字节多字节字段(16/24/32bit): little-endian, 用 le_uint()/le_uint24()
      - 时间戳(BTS/基准NTB)=NTB值, 25MHz时钟, 40ns/tick, 约171.8s回绕

    HDC 2.0 相对 1.0 的差异(本文件已体现):
      - FC 表4: NID 24→16bit(byte1-2), byte3 保留
      - SOF 可变区域 表7: byte7 帧类型3b/TF符号位置2b/TF符号数3b, 帧长FL 12b,
        FC符号数(9,4,2), 载荷子载波加载模式(10,0,2)+调制参数(10,2,5), 加密(10,7),
        PB个数(11,0,2), 广播(11,2)/重传(11,3), 频段(11,4,3), 动态加载表ID(11,7),
        增益(12,0,4); 链路标识符移至 MAC 头 byte15
      - SACK 可变区域 表14: 68bit 连续位流(RxStatus 跨字节等)
      - MAC 头 表3: 新增 聚合MAC帧标识(4,5) / 发送帧序号(11,4,12) / 链路标识符(byte15)
      - 单跳头 表2: 新增 聚合MAC帧标识(3,7); 消息类型 1=载波发现列表(表57,组合表 表71 含 BRU 变体)
        / 2-127=保留
      - 无线发现列表 表85-97: IE 内容逐字段(站点属性/路由/邻居信道非位图/位图版)
      - MMe 表40: 0x0008 发现列表改保留(改经单跳帧承载), 新增 0x0011-0x0015
        信道评估请求/拒绝(表98/99)与分组请求(表103/104)/确认(表105/106)、
        信道评估参数更新(表100-102),
        0x0050-0x0055 旧路由族废弃; 关联确认/汇总指示 载波频段 2→3bit(表44/48)
      - 信标 表21: 固定头 byte13 新增 信标机制状态(bit2)/发现信标使能(bit3)/发现列表TF使能(bit4);
              条目新增 0x06 万年历/0x07 信标机制切换/0xC1 代理角色

    使用:
      tshark -r capture.pcap -X lua_script:packet-gw_2022.lua -X lua_script:packet-gw_2026.lua -V
      (委托入口在 packet-gw_2022.lua, 两文件须同时加载)
      HDC 1.0 帧中 1.0 保留、2.0 定义的条目/MMe 按 HDC 2.0 回退解析需显式选用 GW_2026(默认关):
      tshark ... -o gw_2026.hdc1_fallback:TRUE  (Wireshark: 首选项 → Protocols → GW_2026)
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
-- 与 Qt fieldspec.h crc24_lsb / Python MPDU_Class.cal_crc24 一致
-- 查找表法: 预计算 256 项, 每字节 O(1)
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
-- 与 Qt fieldspec.h crc32_le / Python cal_crc32 一致 (MSDU/信标载荷 ICV/BPCS 同算法)
-- 查找表法: 预计算 256 项, 每字节 O(1)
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

-- 语言开关: 读取 Wireshark 界面语言 (Edit→Preferences→Appearance→Language)
-- Wireshark 4.x 把界面语言存于个人配置目录的 language 文件 (Windows: %APPDATA%\Wireshark\language,
-- Linux/macOS: ~/.config/wireshark/language; 内容如 "language: en")
-- Lua pref 在脚本加载阶段恒为默认值, 无法用于决定字段名; 直接读该文件最可靠

-- 判断系统语言是否为中文: 优先 LC_ALL/LC_MESSAGES/LANG 环境变量, 其次仅在 Windows 查注册表 (GUI 从桌面启动时无 LANG)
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
    -- 1) 环境变量覆盖 (HPLC_RF_LANG=en/zh)
    local env = os.getenv("HPLC_RF_LANG")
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
            -- en / en_US 等 → 英文; zh / zh_CN 等 → 中文; system/auto 跟随系统
            if lang:lower():match("^zh") then return false end
            if lang:lower():match("^en") then return true end
            -- system/auto: 回退到系统语言
            return not system_is_chinese()
        end
    end
    -- 3) 回退: 系统语言
    return not system_is_chinese()
end

local hplc_english = detect_english()

-- 双语显示名: 按界面语言返回中文或英文
local function T(zh, en)
    if hplc_english then return en end
    return zh
end
-- 字段树节点名恒英文(链路层与应用层一致);中文第一参留作注释,值/含义/协议描述仍走 T 双语
local function TA(zh, en) return en end

local gw = Proto("gw_2026", T("国网GW_2026 双模通信数据链路层协议(HDC 2.0)", "GW_2026 Dual-Mode Data Link Layer Protocol (HDC 2.0)"))

-- 类型/状态/模式具名常量表(与 C++ GW_2026_* 枚举同名同值;Lua 无枚举;值映射表键为定义处不改)
local GW_2026_FrameType = { BEACON = 0, SOF = 1, ACK = 2, COORD = 3 }
local GW_2026_MsduType = { NET_MANAGEMENT = 0x00, APPLICATION = 0x30, IP = 0x31 }
local GW_2026_MsduSType = { DISCOVERY_LIST = 0x00, CARRIER_DISCOVERY = 0x01, APPLICATION = 0x80, IPV4 = 0x81 }
local GwMacVersion = { Standard = 0, ShortHead = 1 }
local GW_2026_PortNum = { MANAGEMENT_METER_READING = 0x11, UPGRADE = 0x12, SECURITY = 0x1A }
local GW_2026_AppBid = { TERMINAL_METER_READING = 0x0001, ROUTER_METER_READING = 0x0002,
  TERMINAL_CONCURRENT_METER_READING = 0x0003, TIME_SYNC = 0x0004, UNIDIRECTIONAL_SERVICE = 0x0005,
  COMM_TEST = 0x0006, EVENT_REPORT = 0x0008, QUERY_SLAVE_REGISTRATION = 0x0011,
  START_SLAVE_REGISTRATION = 0x0012, STOP_SLAVE_REGISTRATION = 0x0013, CONFIRM_DENY = 0x0020,
  START_UPGRADE = 0x0030, STOP_UPGRADE = 0x0031, TRANSFER_FILE_DATA = 0x0032,
  TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST = 0x0033, QUERY_NODE_UPGRADE_STATUS = 0x0034,
  EXECUTE_UPGRADE = 0x0035, QUERY_NODE_INFO = 0x0036, METER_CONTROLLER_CCO = 0x0040,
  METER_CONTROLLER_SERIAL_FORWARDING = 0x0041, TRANSFORMER_AREA_RELATION = 0x00A1,
  QUERY_ID_INFO = 0x00A2, PRECISE_TIME_SYNC = 0x00A3, MINUTE_COLLECT_TASK_CONFIG = 0x00E2,
  MINUTE_COLLECT_TASK_READ = 0x00E3, MULTI_USER_AGGREGATE_FRAME = 0x00E5,
  TEMP_ALARM_THRESHOLD_CONFIG = 0x00E6, COLLECT_TASK_AGGREGATE_RW = 0x00E7,
  DATA_ITEM_AGGREGATE_READ = 0x00E8 }
local GW_2026_MMeType = { MME_ASSOC_REQ = 0x0000, MME_ASSOC_CNF = 0x0001, MME_ASSOC_GATHER_IND = 0x0002,
  MME_CHANGE_PROXY_REQ = 0x0003, MME_CHANGE_PROXY_CNF = 0x0004, MME_CHANGE_PROXY_BITMAP_CNF = 0x0005,
  MME_LEAVE_IND = 0x0006, MME_HEARTBEAT_CHECK = 0x0007, MME_RESERVED_08 = 0x0008,
  MME_SUCCESS_RATE_REPORT = 0x0009, MME_NETWORK_CONFLICT_REPORT = 0x000A,
  MME_ZERO_CROSS_NTB_COLLECT_IND = 0x000B, MME_ZERO_CROSS_NTB_REPORT = 0x000C,
  MME_CHANNEL_ASSESS_REQ = 0x0011, MME_CHANNEL_ASSESS_REJECT = 0x0012, MME_GROUP_REQ = 0x0013,
  MME_GROUP_CNF = 0x0014, MME_CHANNEL_ASSESS_PARAM_UPDATE = 0x0015, MME_DIAGNOSE = 0x004F,
  MME_RF_CHANNEL_CONFLICT_REPORT = 0x0080 }
local GW_2026_BeaconItemType = { STA_CAPABILITY = 0x00, ROUTE_PARAMETER = 0x01, BAND_CHANGE = 0x02,
  RF_CHANNEL_CHANGE = 0x04, LITE_STA_INFO_SLOT = 0x05, PERPETUAL_CALENDAR = 0x06,
  BEACON_SWITCH = 0x07, MULTI_NETWORK = 0x08, TIME_SLOT_ALLOCATION = 0xC0,
  PROXY_ROLE = 0xC1, DISCOVER_LIST = 0xC2 }
local Tei = { Unassigned = 0, Cco = 1, Broadcast = 0xFFF }
local TransDirection = { Downlink = 0, Uplink = 1 }
local AppProtocolVersion = { Current = 1 }
local ForwardProtocolType = { Dlt645_2007 = 2, Dlt698 = 3 }
local Dlt645Version = { Unknown = 0, V2007 = 2007 }
local EventFunctionCode = { DownFirst = 1, DownLast = 4, UpLast = 3, MeterEventReport = 1 }
local StaEventType = { PowerOffBitmap = 1, PowerOnBitmap = 2, PowerOffAddress = 3,
  PowerOnAddress = 4, OverTemperature = 5 }
local UpgradeResult = { Succeeded = 0 }
local NodeInfoId = { VendorCode = 0x00, VersionInfo = 0x01, Bootloader = 0x02,
  Crc32 = 0x03, FileLength = 0x04, ProductType = 0x05 }
local AreaFeatureType = { Voltage = 1, Frequency = 2, Period = 3, First = 1, Last = 3 }
local AreaCollectType = { StartCollection = 1, CollectInfo = 2, FeatureNotify = 3,
  AreaQuery = 4, AreaResult = 5 }
local CollectionPhase = { Default = 0 }
local CollectionMode = { BothEdges = 3 }
local QueryIdType = { ModuleLegacy = 0, Chip = 1, Module = 2 }
local ConfirmBit = { Ack = 1 }
local TaskNumber = { All = 0xFF, MaxValid = 15 }
local Hdc20ProtocolType2 = { Dlt645_2007 = 2, Dlt698 = 3 }
local Hdc20ProtocolType0 = { Dlt645_2007 = 0, Dlt698 = 1 }
local DeviceTypeBit = { Module = 1 }
local CompressionType = { None = 0, Lz4 = 1, Lzma = 2 }
local SetResult = { Failed = 1 }
local ResponseResult = { Ok = 0 }
local TaskType = { Passive = 0, ActiveReport = 1 }
local DiagnoseIeType = { StaAttribute = 0, StaRoute = 1, NeighborChannel = 2, NeighborChannelBitmap = 3 }
local ChannelEvalSatMode = { Compact = 0 }
local SecurityMechanism = { Plaintext = 0 }  -- HDC2.0-4.3 表2 高 4bit
local SofSubtype = { Data = 0, ChannelSounding = 1, OfdmaDownlink = 2, TdaDownlink = 3,
  ReservedFirst = 4 }  -- HDC2.0-4.2 表7 (7,0,3)
local SofLoadMode = { Static = 0, DynamicPower = 1, DynamicBit = 2 }  -- HDC2.0-4.2 表7

-- 版本回退开关(Wireshark 首选项 gw_2026.hdc1_fallback,默认关):Lua 插件无「会话/所选协议」概念,
-- 版本=0 帧恒由 packet-gw_2022.lua 入口就地解析,两脚本同时安装是 GW_2026 的标准装法,不能据此推断
-- 用户选用了 GW_2026。故由用户在 编辑→首选项→Protocols→GW_2026 显式勾选「选用 GW_2026」后,
-- HDC 1.0 帧中 1.0 保留、2.0 定义的信标条目/MMe 才按 HDC 2.0 解析(与上位机仅 GW_2026 会话回退同口径);
-- 未勾选(含只想按 GW_2022 解析的用户)一律不回退。命令行:tshark -o gw_2026.hdc1_fallback:TRUE。
-- pcall 兜底:无 prefs 的宿主(测试桩)不因注册首选项失败而加载失败,此时视为关闭。
pcall(function()
    gw.prefs.hdc1_fallback = Pref.bool(
        T("选用 GW_2026:HDC 1.0 帧中 2.0 独有条目/管理消息按 HDC 2.0 解析",
          "GW_2026 selected: decode HDC 2.0-only items/MMe in HDC 1.0 frames as HDC 2.0"),
        false,
        T("仅当按国网 GW_2026 解析时勾选;按 GW_2022 解析请保持关闭(默认)",
          "Enable only when decoding as GW_2026; keep off (default) for GW_2022"))
end)
local function hdc1_fallback_enabled()
    local ok, v = pcall(function() return gw.prefs.hdc1_fallback end)
    return ok and v == true
end

-- =========================================================================
-- TEI ↔ MAC 映射表 (按 NID 分组)
-- 从历史帧学习: 关联确认/关联汇总/站点能力条目/发现列表 都携带 TEI+MAC
-- 之后在 Source/Destination 列附加显示 MAC 地址
-- =========================================================================
local tei_mac_map = {}   -- tei_mac_map[nid][tei] = "xx:xx:xx:xx:xx:xx"
local cur_nid = 0        -- 当前解析帧的 NID (主 dissector 设置)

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
    if not tei_mac_map[cur_nid] then tei_mac_map[cur_nid] = {} end
    tei_mac_map[cur_nid][tei] = mac_str
end

-- 查询 TEI → MAC, 无则返回 nil
local function lookup_tei_mac(nid, tei)
    local m = tei_mac_map[nid]
    if not m then return nil end
    return m[tei]
end

-- =========================================================================
-- value_string 表
-- =========================================================================
local dt_vals = {
    [0] = T("Beacon 信标帧", "Beacon"), [1] = T("SOF 数据帧", "SOF"),
    [2] = T("SACK 选择确认帧", "SACK"), [3] = T("网间协调帧", "Coordination"),
}
local network_type_vals = { [0] = T("用电信息采集系统", "Electricity usage information collection system") }
local std_ver_vals = { [0] = T("HDC 1.0(Q/GDW 12087.42)", "HDC 1.0 (Q/GDW 12087.42)"),
                       [1] = T("HDC 2.0(本标准)", "HDC 2.0 (this standard)") }
local send_type_vals = {
    [0] = T("单播", "Unicast"), [1] = T("全网广播", "Full-network broadcast"), [2] = T("本地广播", "Local broadcast"), [3] = T("代理广播", "Proxy broadcast"),
}
-- MCS 释义(4-1 表48; 与南网第2部分表129 逐值相同)
local mcs_vals = {
    [0] = T("分集4次 BPSK 码率1/2", "diversity 4, BPSK, code rate 1/2"),
    [1] = T("分集2次 BPSK 码率1/2", "diversity 2, BPSK, code rate 1/2"),
    [2] = T("分集2次 QPSK 码率1/2", "diversity 2, QPSK, code rate 1/2"),
    [3] = T("分集1次 QPSK 码率1/2", "diversity 1, QPSK, code rate 1/2"),
    [4] = T("分集1次 QPSK 码率4/5", "diversity 1, QPSK, code rate 4/5"),
    [5] = T("分集1次 16QAM 码率1/2", "diversity 1, 16QAM, code rate 1/2"),
    [6] = T("分集1次 16QAM 码率4/5", "diversity 1, 16QAM, code rate 4/5"),
}
-- 无线载荷 PB 大小(表17 信标/表18 SOF 行内定义): 大小码 -> 字节数; >5 为保留值返回 -1
local rf_pb_sizes = { [0] = 16, [1] = 40, [2] = 72, [3] = 136, [4] = 264, [5] = 520 }
local function rf_pb_size(code)
    return rf_pb_sizes[code] or -1
end
local broadcast_dir_vals = {
    [0] = T("双向广播", "Bidirectional broadcast"), [1] = T("下行广播(CCO->STA)", "Downlink broadcast (CCO->STA)"), [2] = T("上行广播(STA->CCO)", "Uplink broadcast (STA->CCO)"),
}
local msdu_type_vals = {
    [0] = T("网络管理消息", "Network management message"), [48] = T("应用层报文", "Application layer packet"), [49] = T("IP 报文", "IP packet"),
}
local msg_type_vals = {
    [0] = T("无线发现列表消息", "RF Discovery list message"), [1] = T("载波发现列表消息", "Carrier Discovery list message"),
    [128] = T("应用层报文", "Application layer packet"), [129] = T("IPv4 报文", "IPv4 packet"),
}
-- 应用层报文 APP_BASE: 端口号 / 报文ID (依据 Qt 监控器 msduparser.cpp)
-- PacketID 低 12bit 业务 ID 掩码(高 4bit 安全机制; 对齐 bplcframe.h kAppBusinessIdMask)
local APP_BUSINESS_ID_MASK = 0x0FFF
-- PacketID 高 4bit 安全机制提取除数(等效右移 12bit,配合 kAppBusinessIdMask)
local APP_SECURITY_ID_DIVISOR = 0x1000
local app_port_vals = {
    [0x11] = T("管理/抄表端口", "Management/Meter-reading port"),
    [0x12] = T("升级端口", "Upgrade port"),
    [0x1A] = T("安全端口", "Security port"),
}
local app_packet_id_vals = {
    [0x0001] = T("终端主动抄表", "Terminal meter reading"),
    [0x0002] = T("路由主动抄表", "Router meter reading"),
    [0x0003] = T("终端主动并发抄表", "Terminal concurrent meter reading"),
    [0x00B3] = T("终端主动并发抄表（非标）", "Terminal concurrent meter reading (non-standard)"),
    [0x0004] = T("校时", "Time sync"),
    [0x0005] = T("单向业务报文", "Unidirectional Service Message"),
    [0x0006] = T("通信测试", "Comm test"),
    [0x0008] = T("事件上报", "Event report"),
    [0x0011] = T("查询从节点主动注册", "Query slave node registration"),
    [0x0012] = T("启动从节点主动注册", "Start slave node registration"),
    [0x0013] = T("停止从节点主动注册", "Stop slave node registration"),
    [0x0020] = T("确认/否认", "Confirm / Deny"),
    [0x0030] = T("开始升级", "Start upgrade"),
    [0x0031] = T("停止升级", "Stop upgrade"),
    [0x0032] = T("传输文件数据", "Transfer file data"),
    [0x0033] = T("传输文件数据(单播转本地广播)", "Transfer file data (unicast to local broadcast)"),
    [0x0034] = T("查询站点升级状态", "Query node upgrade status"),
    [0x0035] = T("执行升级", "Execute upgrade"),
    [0x0036] = T("查询站点信息", "Query node info"),
    [0x0040] = T("抄控器 CCO", "Meter-reading controller CCO"),
    [0x0041] = T("抄控器数据透传串口转发", "Meter-reading controller transparent serial forwarding"),
    [0x00A0] = T("鉴权安全", "Authentication security"),
    [0x00A1] = T("台区户变关系识别", "Transformer-area relation detection"),
    [0x00A2] = T("查询ID信息", "Query ID info"),
    [0x00A3] = T("精准校时", "Precise time sync"),
    [0x00A4] = T("配电信息上报", "Distribution info report"), -- HDC1.0-4.3 表2；HDC2.0-4.3 表2无此 ID
    [0x00B0] = T("存储采集扩展配置（非标）", "Storage collection extended configuration (non-standard)"),
    [0x00B1] = T("存储数据广播时规（非标）", "Storage data broadcast schedule (non-standard)"),
    [0x00B2] = T("存储数据同步配置（非标）", "Storage data sync configuration (non-standard)"),
    [0x00C1] = T("认证（非标）", "Authentication (non-standard)"),
    [0x00CC] = T("存储 HRF 中继心跳（非标）", "Store HRF relay heartbeat (non-standard)"),
    [0x00E2] = T("分钟采集任务配置", "Minute Collection Task Config"),
    [0x00E3] = T("分钟采集任务数据读取", "Minute Collection Task Data Read"),
    [0x00E5] = T("多用户应用聚合帧", "Multi-User Aggregate Frame"),
    [0x00E6] = T("告警温度门限配置", "Alarm Temperature Threshold Config"),
    [0x00E7] = T("采集任务数据汇聚读取/设置", "Collection Task Data Aggregation Read/Set"),
    [0x00E8] = T("数据项抄读汇聚", "Data Item Reading Aggregation"),
}
-- PacketID 高 4bit 安全机制(HDC2.0-4.3 表2/5.1.2);低 12bit 才是业务报文 ID
local app_security_vals = {
    [0] = T("明文传输", "Plaintext Transmission"),
    [1] = T("数据机密性保护", "Confidentiality Protection"),
    [2] = T("数据完整性保护", "Integrity Protection"),
    [3] = T("数据全面保护", "Full Protection"),
    [4] = T("保留", "Reserved"),
    [5] = T("保留", "Reserved"),
    [6] = T("保留", "Reserved"),
    [7] = T("保留", "Reserved"),
    [8] = T("保留", "Reserved"),
    [9] = T("保留", "Reserved"),
    [10] = T("保留", "Reserved"),
    [11] = T("保留", "Reserved"),
    [12] = T("保留", "Reserved"),
    [13] = T("保留", "Reserved"),
    [14] = T("保留", "Reserved"),
    [15] = T("保留", "Reserved"),
}
-- 应用层报文头 byte1 高 4 位取值表(HDC2.0-4.3 各报文格式表,见应用层入口分发表注释)
local app_dir_vals = {
    [0] = T("下行", "Downlink"), [1] = T("上行", "Uplink"),
}
local app_ack_vals = {
    [0] = T("否认", "NACK"), [1] = T("确认", "ACK"),
}
-- 数据压缩标志(表51/表55 byte1 bit5-7):0 不启用/1 LZ4/2 LZMA/其他保留
local app_comp_vals = {
    [0] = T("不启用", "Disabled"), [1] = T("LZ4算法", "LZ4"), [2] = T("LZMA", "LZMA"),
    [3] = T("保留", "Reserved"), [4] = T("保留", "Reserved"), [5] = T("保留", "Reserved"),
    [6] = T("保留", "Reserved"), [7] = T("保留", "Reserved"),
}
local beacon_type_vals = {
    [0] = T("发现信标", "Discovery Beacon"), [1] = T("代理信标", "Proxy Beacon"), [2] = T("中央信标", "Central Beacon"),
}
local link_type_vals = { [0] = T("高速载波链路", "PLC carrier link"), [1] = T("无线链路", "RF link") }
-- 相线两套字典: 表5/表41/表50 V6 明写「0:未知」; 表24/表29/表30 明写「0x0:全相线」
local phase_vals_unknown = { [0] = T("未知", "Unknown"), [1] = T("A相线", "Line A"), [2] = T("B相线", "Line B"), [3] = T("C相线", "Line C") }
local phase_vals_all_lines = { [0] = T("全相线", "All lines"), [1] = T("A相线", "Line A"), [2] = T("B相线", "Line B"), [3] = T("C相线", "Line C") }
-- L-6: 代理类型(表41 byte56/表50 byte14: 0=站点动态选择的代理,其他保留)
local proxy_type_vals = { [0] = T("站点动态选择的代理", "STA-dynamic selected proxy") }
-- L-6: 代理变更原因(表50 byte15: 0=未知 1=周期代理变更,其他保留)
local cproxy_reason_vals = { [0] = T("未知", "Unknown"), [1] = T("周期代理变更", "Periodic proxy change") }
-- L-8: 代理变更确认结果(表51 byte0: 0=变更成功,其他保留)
local cproxy_result_vals = { [0] = T("变更成功", "Change succeeded") }
-- L-8: 关联汇总指示结果(表48 byte0: 固定 0=允许入网)
local gather_result_vals = { [0] = T("允许入网", "Admitted") }
-- P8: 无线信标标志(表28 byte1 bit5-7 / §7.4.1.1: 0-6 七种发送组合,7 保留)
local rf_beacon_flag_vals = {
    [0] = T("仅发送高速载波信标", "Carrier beacon only"), [1] = T("仅发送无线标准信标", "RF standard beacon only"),
    [2] = T("载波信标后发无线标准信标", "Carrier then RF standard"), [3] = T("载波信标后发无线精简信标", "Carrier then RF lite"),
    [4] = T("载波信标+CSMA时隙发无线精简信标", "Carrier + CSMA-slot RF lite"),
    [5] = T("载波信标同时隙发无线标准信标", "Same-slot carrier + RF standard"),
    [6] = T("载波信标同时隙发无线精简信标", "Same-slot carrier + RF lite"),
    [7] = T("保留", "Reserved"),
}
local device_type_vals = {
    [1] = T("抄控器", "Collector"), [2] = T("融合终端本地通信单元", "Concentrator Comm Module"), [3] = T("电表通信单元", "Meter Comm Module"),
    [4] = T("中继器", "Repeater"), [5] = T("II型采集器", "Type II Data Collector"), [6] = T("I型采集器", "Type I Data Collector"),
    [7] = T("三相电表通信单元", "3 Phase Meter Comm Module"),
}
local mac_addr_type_vals = {
    [0] = T("电能表地址作为入网MAC", "Meter address as MAC"), [1] = T("通信模块本身MAC作为入网MAC", "Module MAC as MAC"),
}
local module_type_vals = {
    [0] = T("高速载波单模", "PLC single-mode"), [1] = T("双模(载波+无线)", "Dual-mode (PLC+RF)"), [2] = T("无线单模", "RF single-mode"),
}
local assoc_result_vals = {
    [0x00] = T("关联请求成功", "Association succeeded"), [0x01] = T("站点不在白名单中", "STA not in whitelist"),
    [0x02] = T("站点在黑名单中", "STA in blacklist"), [0x03] = T("站点个数超过上限", "STA count over limit"),
    [0x04] = T("没有设置白名单列表", "No whitelist configured"), [0x05] = T("代理站点个数超过上限", "Proxy count over limit"),
    [0x06] = T("子站点个数超过上限", "Child STA count over limit"), [0x08] = T("重复的MAC地址", "Duplicate MAC address"),
    [0x09] = T("超过拓扑层级", "Exceeds topology level"), [0x0A] = T("站点再次关联请求入网成功", "STA re-association succeeded"),
    [0x0B] = T("新站点试图以自己子站点为代理入网", "New STA uses own child as proxy"), [0x0C] = T("组网拓扑中存在环路", "Loop in topology"),
    [0x0D] = T("CCO端未知原因出错", "CCO unknown error"), [0x0E] = T("无线代理达到上限", "RF proxy over limit"),
}
-- HDC 2.0 频段标识(4-1 表19): 0-6 有效,值3 保留(HDC 2.0 新增 4/5/6)
local carrier_band_vals = {
    [0] = T("1.953~11.963MHz", "1.953~11.963 MHz"), [1] = T("2.441~5.615MHz", "2.441~5.615 MHz"),
    [2] = T("0.781~2.930MHz", "0.781~2.930 MHz"), [3] = T("保留", "Reserved"),
    [4] = T("0.781~5.615MHz", "0.781~5.615 MHz"), [5] = T("0.781~11.963MHz", "0.781~11.963 MHz"),
    [6] = T("6.103~11.963MHz", "6.103~11.963 MHz"), [7] = T("保留", "Reserved"),
}
local route_type_vals = {
    [0] = T("错误", "Error"), [1] = T("同级路由", "Same-Level Route"), [2] = T("上级路由", "Upper-Level Route"),
    [3] = T("代理主路径路由", "Proxy Main Path Route"), [4] = T("上上级路由", "Upper-Upper-Level Route"),
}
local mgmt_type_vals = {
    [0x0000] = T("关联请求 AssocReq", "AssocReq"),
    [0x0001] = T("关联确认 AssocCnf", "AssocCnf"),
    [0x0002] = T("关联汇总指示 AssocGatherInd", "AssocGatherInd"),
    [0x0003] = T("代理变更请求 ChangeProxyReq", "ChangeProxyReq"),
    [0x0004] = T("代理变更确认 ChangeProxyCnf", "ChangeProxyCnf"),
    [0x0005] = T("代理变更确认(位图版) ChangeProxyBitMapCnf", "ChangeProxyBitMapCnf"),
    [0x0006] = T("离线指示 LeaveInd", "LeaveInd"),
    [0x0007] = T("心跳检测 HeartBeatCheck", "HeartBeatCheck"),
    [0x0008] = T("保留(1.0 发现列表,2.0 改经单跳帧/信标承载)", "Reserved (was DiscoverNodeList in 1.0)"),
    [0x0009] = T("通信成功率上报 SuccessRateReport", "SuccessRateReport"),
    [0x000A] = T("网络冲突上报 NetworkConflictReport", "NetworkConflictReport"),
    [0x000B] = T("过零NTB采集指示 ZeroCrossNTBCollectInd", "ZeroCrossNTBCollectInd"),
    [0x000C] = T("过零NTB上报 ZeroCrossNTBReport", "ZeroCrossNTBReport"),
    [0x0011] = T("信道评估请求 MMeChannelAssessReq", "MMeChannelAssessReq"),
    [0x0012] = T("信道评估拒绝 MMeChannelAssessReject", "MMeChannelAssessReject"),
    [0x0013] = T("分组请求 GroupReq", "GroupReq"),
    [0x0014] = T("分组确认 GroupCnf", "GroupCnf"),
    [0x0015] = T("信道评估参数更新 MMeChannelAssessParamUpdate", "MMeChannelAssessParamUpdate"),
    [0x004F] = T("网络诊断报文 Diagnose", "Diagnose"),
    [0x0050] = T("保留(1.0 路由请求)", "Reserved (was RouteRequest in 1.0)"),
    [0x0051] = T("保留(1.0 路由回复)", "Reserved (was RouteReply in 1.0)"),
    [0x0052] = T("保留(1.0 路由错误)", "Reserved (was RouteError in 1.0)"),
    [0x0053] = T("保留(1.0 路由应答)", "Reserved (was RouteAck in 1.0)"),
    [0x0054] = T("保留(1.0 链路确认请求)", "Reserved (was LinkConfirmRequest in 1.0)"),
    [0x0055] = T("保留(1.0 链路确认回应)", "Reserved (was LinkConfirmResponse in 1.0)"),
    [0x0080] = T("无线信道冲突上报 RFChannelConflictReport", "RFChannelConflictReport"),
}
local beacon_entry_type_vals = {
    [0x00] = T("站点能力条目", "STA Capability Item"), [0x01] = T("路由参数条目", "Route Parameter Item"),
    [0x02] = T("频段变更条目", "Band Change Item"),
    [0x04] = T("无线信道变更条目", "RF Channel Change Item"), [0x05] = T("精简信标站点信息及时隙条目", "Lite STA Info & Slot Item"),
    [0x08] = T("台区多网络参数告知条目", "Multi-network Parameters Item"),
    [0x06] = T("万年历条目", "Perpetual Calendar Item"), [0x07] = T("信标机制切换条目", "Beacon Mechanism Switch Item"),
    [0xC0] = T("时隙分配条目", "Time Slot Allocation Item"), [0xC1] = T("代理角色条目", "Proxy Role Item"),
    [0xC2] = T("发现列表条目(载荷在 PB Padding 区)", "Discover List Item (payload in PB padding)"),
}
local role_vals = {
    [0x0] = T("未知", "Unknown"), [0x1] = "STA", [0x2] = "PCO", [0x4] = "CCO",
}
local boot_reason_vals = {
    [0x0] = T("正常启动", "Normal boot"), [0x1] = T("断电重启", "Power-cycle reboot"), [0x2] = T("看门狗复位", "Watchdog reset"), [0x3] = T("程序指针异常", "Program counter fault"),
}
local chip_vendor_vals = {
    [0x0001] = "HS", [0x0002] = "ES", [0x0003] = "TC", [0x0004] = "LH",
    [0x0005] = "HT", [0x0006] = "RS", [0x0007] = "SW", [0x0008] = "SC",
    [0x0009] = "YM", [0x000A] = "QJ", [0x000B] = "HZ", [0x000C] = "ZC",
    [0x000D] = "SP", [0x000E] = "PE", [0x000F] = "NR", [0x0010] = "SL",
    [0x0011] = "MT", [0x0012] = "SI", [0x0013] = "RS", [0x0014] = "XY",
}
local ie_type_vals = {
    [0] = T("站点属性信息", "STA attribute info"), [1] = T("站点路由信息", "STA route info"),
    [2] = T("邻居节点信道信息(非位图版)", "Neighbor channel info (non-bitmap)"), [3] = T("邻居节点信道信息(位图版)", "Neighbor channel info (bitmap)"),
}
local len_type_vals = { [0] = T("1字节", "1 byte"), [1] = T("2字节", "2 bytes") }
local collect_site_vals = { [0] = T("指定单站点采集", "Single STA collect"), [1] = T("指定全网站点采集", "All STA collect") }
local collect_period_vals = { [0] = T("二分之一电力线周期", "Half power-line cycle"), [1] = T("一个电力线周期", "One power-line cycle") }
local payload_type_vals = { [0] = T("未携带负载数据", "No payload data"), [1] = T("传播路径列表", "Propagation path list") }
local leave_reason_vals = {
    [0] = T("CCO通知站点立即离线", "CCO orders immediate leave"), [1] = T("网络拓扑层级超过上限", "Topology level exceeds limit"),
    [2] = T("站点不在最新白名单中", "STA not in latest whitelist"),
}

-- =========================================================================
-- ProtoField 定义 (第一参数 = filter abbr)
-- =========================================================================
local f = {}

-- MPDU 帧控制 (4-2 表4)
f.fc_dt = ProtoField.uint8 ("gw_2026.fc.dt", TA("定界符类型", "Delimiter Type"), base.DEC, dt_vals, 0x07)
f.fc_net_type = ProtoField.uint8 ("gw_2026.fc.net_type", TA("网络类型", "Network Type"),   base.DEC, network_type_vals, 0xF8)
f.fc_nid = ProtoField.uint16 ("gw_2026.fc.nid", TA("网络标识(NID,16bit)", "Network ID (NID, 16bit)"), base.HEX)
f.fc_nid_rsv = ProtoField.uint8 ("gw_2026.fc.nid_rsv", TA("保留(byte3)", "Reserved (byte3)"), base.HEX)
f.fc_vf = ProtoField.bytes ("gw_2026.fc.vf", TA("可变区域", "Variant Field"), base.NONE)
f.fc_std_ver = ProtoField.uint8 ("gw_2026.fc.std_ver", TA("标准版本号", "Standard Version"), base.DEC, std_ver_vals, 0xF0)
f.fc_fccs = ProtoField.uint24 ("gw_2026.fc.fccs", TA("帧控制校验序列(FCCS,CRC24)", "Frame Control Check Sequence (FCCS, CRC24)"), base.HEX)
f.fc_fccs_calc = ProtoField.uint24 ("gw_2026.fc.fccs_calc", TA("FCCS 计算值", "FCCS Calculated"), base.HEX)
f.fc_fccs_ok = ProtoField.bool ("gw_2026.fc.fccs_ok", TA("FCCS 校验通过", "FCCS Check Passed"), 8, nil, 0x01)

-- 物理块头 (表20)
f.pb_seq = ProtoField.uint8 ("gw_2026.pb.seq", TA("序列号", "Sequence Number"), base.DEC, nil, 0x3F)
f.pb_sof = ProtoField.bool ("gw_2026.pb.sof", TA("帧起始标志", "Start of Frame Flag"), 8, nil, 0x40)
f.pb_eof = ProtoField.bool ("gw_2026.pb.eof", TA("帧结束标志", "End of Frame Flag"), 8, nil, 0x80)
f.pb_pbcs = ProtoField.uint24 ("gw_2026.pb.pbcs", TA("物理块检查序列(PBCS,CRC24)", "PB Check Sequence (PBCS, CRC24)"), base.HEX)
f.pb_size = ProtoField.uint16 ("gw_2026.pb.size", TA("物理块大小", "PB Size"), base.DEC)
f.pb_crc_ok = ProtoField.bool ("gw_2026.pb.crc_ok", TA("CRC24校验通过", "CRC24 Check Passed"), 8, nil, 0x01)
f.pb_crc_calc = ProtoField.uint24 ("gw_2026.pb.crc_calc", TA("CRC24计算值", "CRC24 Calculated"), base.HEX)
f.pb_body = ProtoField.bytes ("gw_2026.pb.body", TA("物理块体(PB Body)", "PB Body"), base.NONE)
f.pb_padding = ProtoField.bytes ("gw_2026.pb.padding", TA("填充(Padding)", "Padding"), base.NONE)

-- 信标帧可变区域 (表5 载波)
f.beacon_bts = ProtoField.uint32 ("gw_2026.beacon.bts", TA("信标时间戳(BTS,原始NTB)", "Beacon Timestamp (BTS, raw NTB)"), base.DEC)
f.beacon_bts_sec = ProtoField.double ("gw_2026.beacon.bts_sec", TA("信标时间戳", "Beacon Timestamp"), base.DEC)
f.beacon_src_tei = ProtoField.uint16 ("gw_2026.beacon.src_tei", TA("源TEI", "Source TEI"), base.DEC)
f.beacon_div_mode = ProtoField.uint8 ("gw_2026.beacon.div_mode", TA("分集拷贝基本模式", "Diversity Copy Basic Mode"), base.DEC, nil, 0xF0)
f.beacon_symbol_cnt = ProtoField.uint16 ("gw_2026.beacon.symbol_cnt", TA("符号数", "Symbol Count"), base.DEC)
f.beacon_phase = ProtoField.uint8 ("gw_2026.beacon.phase", TA("相线", "Line"), base.DEC, phase_vals_unknown, 0x06)

-- 信标帧载荷 (表21/表37)
f.beacon_type = ProtoField.uint8 ("gw_2026.beacon.type", TA("信标类型", "Beacon Type"), base.DEC, beacon_type_vals, 0x07)
f.beacon_net_cplt = ProtoField.bool ("gw_2026.beacon.net_cplt", TA("组网标志位", "Networking Flag"), 8, nil, 0x08)
f.beacon_simple = ProtoField.bool ("gw_2026.beacon.simple", TA("精简信标标志", "Lite Beacon Flag"), 8, nil, 0x10)
f.beacon_start_assoc = ProtoField.bool ("gw_2026.beacon.start_assoc", TA("开始关联标志", "Start Association Flag"), 8, nil, 0x40)
f.beacon_use_flag = ProtoField.bool ("gw_2026.beacon.use_flag", TA("信标使用标志", "Beacon Use Flag"), 8, nil, 0x80)
f.beacon_net_seq = ProtoField.uint8 ("gw_2026.beacon.net_seq", TA("组网序列号", "Networking Sequence Number"), base.DEC)
f.beacon_cco_mac = ProtoField.ether ("gw_2026.beacon.cco_mac", TA("CCO MAC地址", "CCO MAC Address"))
f.beacon_bpc = ProtoField.uint32 ("gw_2026.beacon.bpc", TA("信标周期计数(BPC)", "Beacon Period Count (BPC)"), base.DEC)
f.beacon_rf_ch = ProtoField.uint8 ("gw_2026.beacon.rf_ch", TA("本网络无线信道编号", "RF Channel Number"), base.DEC)
-- HDC 2.0 表21 byte13 新增
f.beacon_rf_option = ProtoField.uint8 ("gw_2026.beacon.rf_option", TA("option", "Option"), base.DEC, nil, 0x03)
f.beacon_mech_state = ProtoField.uint8 ("gw_2026.beacon.mech_state", TA("信标机制状态", "Beacon Mechanism State"), base.DEC, {
    [0] = T("固定信标", "Fixed beacon"), [1] = T("竞争信标", "Contention beacon"),
}, 0x04)
f.beacon_disc_en = ProtoField.uint8 ("gw_2026.beacon.disc_en", TA("发现信标发送使能", "Discover Beacon Enable"), base.DEC, {
    [0] = T("未使能", "Disabled"), [1] = T("使能", "Enabled"),
}, 0x08)
f.beacon_rsv13 = ProtoField.uint8 ("gw_2026.beacon.rsv13", TA("保留(byte13 bit5-7)", "Reserved (byte13 bit5-7)"), base.HEX, nil, 0xE0)
f.beacon_disc_tf_en = ProtoField.bool("gw_2026.beacon.disc_tf_en", TA("发现列表TF使能", "Discovery List TF Enable"), 8, nil, 0x10)
f.beacon_rsv14 = ProtoField.uint8("gw_2026.beacon.rsv14", TA("保留(byte14)", "Reserved (byte14)"), base.HEX)
f.beacon_stat_seq = ProtoField.uint8("gw_2026.beacon.stat_seq", TA("统计序号", "Statistics Sequence"), base.DEC)
f.beacon_spread_en = ProtoField.bool("gw_2026.beacon.spread_en", TA("扩频使能", "Spreading Enable"), 8, nil, 0x01)
-- 台区多网络参数告知条目 byte0 bit1-3 保留(HDC2.0-4.2 表36;与 C++ RSV0 [3b] 同位)
f.beacon_multi_rsv = ProtoField.uint8("gw_2026.beacon.multi_rsv", TA("保留0(byte0 bit1-3)", "RSV0 [3b] (byte0 bit1-3)"), base.HEX, nil, 0x0E)
f.beacon_net_count = ProtoField.uint8("gw_2026.beacon.net_count", TA("台区网络数", "Network Count"), base.DEC, nil, 0xF0)
f.beacon_net_id = ProtoField.uint16("gw_2026.beacon.net_id", TA("网络标识", "Network ID"), base.HEX)
f.beacon_net_cco = ProtoField.ether("gw_2026.beacon.net_cco", TA("CCO MAC地址", "CCO MAC Address"))
f.beacon_net_band = ProtoField.uint8("gw_2026.beacon.net_band", TA("工作频段", "Operating Band"), base.DEC)
f.beacon_net_alt_band = ProtoField.uint8("gw_2026.beacon.net_alt_band", TA("备选频段", "Alternate Band"), base.DEC)
-- HDC 2.0 信标新条目(万年历表32/切换表33/代理角色表34)
f.beacon_cal_sec = ProtoField.uint32 ("gw_2026.beacon.cal_sec", TA("万年历时钟(自 2000-01-01 秒数)", "Calendar Seconds (since 2000-01-01)"), base.DEC)
f.beacon_cal_ntb = ProtoField.uint32 ("gw_2026.beacon.cal_ntb", TA("对应 NTB", "Corresponding NTB"), base.DEC)
f.beacon_sw_target = ProtoField.uint8 ("gw_2026.beacon.sw_target", TA("切换目标机制 ID", "Target Mechanism ID"), base.DEC)
f.beacon_sw_ntb = ProtoField.uint32 ("gw_2026.beacon.sw_ntb", TA("切换 NTB 时刻", "Switch NTB"), base.DEC)
f.beacon_proxy_cnt = ProtoField.uint8 ("gw_2026.beacon.proxy_cnt", TA("网络内代理站点总数", "Proxy STA Count"), base.DEC)
f.beacon_proxy_tei = ProtoField.uint16 ("gw_2026.beacon.proxy_tei", TA("代理节点 TEI", "Proxy Node TEI"), base.DEC)
f.beacon_entry_cnt = ProtoField.uint8 ("gw_2026.beacon.entry_cnt", TA("信标条目数", "Beacon Item Count"), base.DEC)
f.beacon_bpcs = ProtoField.uint32 ("gw_2026.beacon.bpcs", TA("帧载荷校验序列(BPCS,CRC32)", "Beacon Payload Check Sequence (BPCS, CRC32)"), base.HEX)
f.beacon_bpcs_calc = ProtoField.uint32 ("gw_2026.beacon.bpcs_calc", TA("BPCS 计算值", "BPCS Calculated"), base.HEX)
f.beacon_bpcs_ok = ProtoField.bool ("gw_2026.beacon.bpcs_ok", TA("BPCS 校验通过", "BPCS Check Passed"), 8, nil, 0x01)

-- 信标管理信息条目 (表22 格式, 条目表23-38)
f.beacon_ent_type = ProtoField.uint8 ("gw_2026.beacon.ent.type", TA("信标条目头", "Beacon Item Head"), base.HEX, beacon_entry_type_vals)
f.beacon_ent_len = ProtoField.uint16 ("gw_2026.beacon.ent.len", TA("信标条目长度", "Beacon Item Length"), base.DEC)
f.beacon_ent_data = ProtoField.bytes ("gw_2026.beacon.ent.data", TA("信标条目内容", "Beacon Item Content"), base.NONE)

-- 站点能力条目 (表24, 旧表47)
f.ent_tei = ProtoField.uint16 ("gw_2026.beacon.cap.tei", TA("TEI", "TEI"), base.DEC)
f.ent_proxy_tei = ProtoField.uint16 ("gw_2026.beacon.cap.proxy_tei", TA("代理站点TEI", "Proxy TEI"), base.DEC)
f.ent_path_rate = ProtoField.uint8 ("gw_2026.beacon.cap.path_rate", TA("路径最低通信成功率", "Path Min Comm Rate"), base.DEC)
f.ent_sta_mac = ProtoField.ether ("gw_2026.beacon.cap.sta_mac", TA("发送信标站点MAC", "Beacon TX STA MAC"), base.NONE)
f.ent_role = ProtoField.uint8 ("gw_2026.beacon.cap.role", TA("角色", "Role"), base.DEC, role_vals, 0x0F)
f.ent_level = ProtoField.uint8 ("gw_2026.beacon.cap.level", TA("层级数", "Level"), base.DEC, nil, 0xF0)
f.ent_proxy_qual = ProtoField.uint8 ("gw_2026.beacon.cap.proxy_qual", TA("代理站点信道质量", "Proxy Channel Quality"), base.DEC)
f.ent_phase = ProtoField.uint8 ("gw_2026.beacon.cap.phase", TA("相线", "Line"), base.DEC, phase_vals_all_lines, 0x03)
f.ent_rf_hop = ProtoField.uint8 ("gw_2026.beacon.cap.rf_hop", TA("链路上RF跳数", "RF Hops on Path"), base.DEC, nil, 0x3C)

-- 路由参数条目 (表25, 旧表48)
f.ent_route_period = ProtoField.uint16 ("gw_2026.beacon.rp.route_period", TA("路由周期", "Route Period"), base.DEC)
f.ent_route_remain = ProtoField.uint16 ("gw_2026.beacon.rp.route_remain", TA("路由评估剩余时间", "Route Estimate Remaining"), base.DEC)
f.ent_disc_list_period = ProtoField.uint8 ("gw_2026.beacon.rp.disc_list_period", TA("发现列表周期", "Discovery List Period"), base.DEC)
f.ent_rate_age_cnt = ProtoField.uint8 ("gw_2026.beacon.rp.rate_age_cnt", TA("接收率老化周期个数", "Rcv Rate Age Period Count"), base.DEC)

-- 频段变更条目 (表26, 旧表49)
f.ent_target_band = ProtoField.uint8 ("gw_2026.beacon.bc.target_band", TA("目标频段", "Target Band"), base.HEX)
f.ent_band_remain = ProtoField.uint32 ("gw_2026.beacon.bc.band_remain", TA("频段切换剩余时间", "Band Switch Remaining"), base.DEC)

-- 时隙分配条目 (表27, 旧表50)
f.ent_nc_beacon_cnt = ProtoField.uint8 ("gw_2026.beacon.slot.nc_beacon_cnt", TA("非中央信标时隙总数", "Non-CCO Beacon Slot Count"), base.DEC)
f.ent_c_beacon_cnt = ProtoField.uint8 ("gw_2026.beacon.slot.c_beacon_cnt", TA("中央信标时隙总数", "CCO Beacon Slot Count"), base.DEC, nil, 0x0F)
f.ent_csma_phase_cnt = ProtoField.uint8 ("gw_2026.beacon.slot.csma_phase_cnt", TA("CSMA时隙支持相线个数", "CSMA Slot Line Count"), base.DEC, nil, 0x30)
f.ent_proxy_beacon_cnt = ProtoField.uint8 ("gw_2026.beacon.slot.proxy_beacon_cnt", TA("代理信标时隙总数", "Proxy Beacon Slot Count"), base.DEC)
f.ent_beacon_slot_len = ProtoField.uint8 ("gw_2026.beacon.slot.beacon_slot_len", TA("信标时隙长度", "Beacon Slot Length"), base.DEC)
f.ent_csma_slice_len = ProtoField.uint8 ("gw_2026.beacon.slot.csma_slice_len", TA("CSMA时隙分片长度(10ms)", "CSMA Slot Slice Length (10ms)"), base.DEC)
f.ent_bcsma_phase_cnt = ProtoField.uint8 ("gw_2026.beacon.slot.bcsma_phase_cnt", TA("绑定CSMA时隙相线个数", "Binding CSMA Slot Line Count"), base.DEC, nil, 0xC0)
f.ent_bcsma_lid = ProtoField.uint8 ("gw_2026.beacon.slot.bcsma_lid", TA("绑定CSMA时隙链路标识符", "Binding CSMA Slot LID"), base.DEC)
f.ent_bp_start_ntb = ProtoField.uint32 ("gw_2026.beacon.slot.bp_start_ntb", TA("信标周期起始网络基准时", "Beacon Period Start NTB"), base.DEC)
f.ent_bp_len = ProtoField.uint32 ("gw_2026.beacon.slot.bp_len", TA("信标周期长度", "Beacon Period Length"), base.DEC)
f.ent_rf_beacon_len = ProtoField.uint16 ("gw_2026.beacon.slot.rf_beacon_len", TA("RF信标时隙长度", "RF Beacon Slot Length"), base.DEC)

-- 非中央信标信息 (表28, 旧表51)
f.ent_ncb_tei = ProtoField.uint16 ("gw_2026.beacon.ncb.tei", TA("TEI", "TEI"), base.DEC)
f.ent_ncb_type = ProtoField.uint8 ("gw_2026.beacon.ncb.type", TA("信标类型", "Beacon Type"), base.DEC, {[0]=T("发现信标", "Discovery Beacon"),[1]=T("代理信标", "Proxy Beacon")}, 0x10)
f.ent_ncb_rf_flag = ProtoField.uint8 ("gw_2026.beacon.ncb.rf_flag", TA("无线信标标志", "RF Beacon Flag"), base.DEC, rf_beacon_flag_vals, 0xE0)

-- CSMA时隙信息 (表29)
f.ent_csma_len = ProtoField.uint16 ("gw_2026.beacon.csma.len", TA("CSMA时隙长度", "CSMA Slot Length"), base.DEC)
f.ent_csma_phase = ProtoField.uint8 ("gw_2026.beacon.csma.phase", TA("CSMA时隙相线", "CSMA Slot Line"), base.DEC, phase_vals_all_lines, 0x03)

-- 绑定CSMA时隙信息 (表30)
f.ent_bcsma_len = ProtoField.uint16 ("gw_2026.beacon.bcsma.len", TA("绑定CSMA时隙长度", "Binding CSMA Slot Length"), base.DEC)
f.ent_bcsma_phase = ProtoField.uint8 ("gw_2026.beacon.bcsma.phase", TA("绑定CSMA时隙相线", "Binding CSMA Slot Line"), base.DEC, phase_vals_all_lines, 0x03)

-- 无线路由参数条目 (已合并至表25, 旧表54)
f.ent_rf_dl_period = ProtoField.uint8 ("gw_2026.beacon.rfp.dl_period", TA("无线发现列表周期", "RF Discovery List Period"), base.DEC)
f.ent_rf_age_cnt = ProtoField.uint8 ("gw_2026.beacon.rfp.age_cnt", TA("无线接收率老化周期个数", "RF Rate Age Period Count"), base.DEC)

-- 无线信道变更条目 (表31)
f.ent_target_option = ProtoField.uint8("gw_2026.beacon.rcc.target_option", TA("目标无线Option模式", "Target RF Option"), base.DEC, nil, 0x03)
f.ent_target_rsv = ProtoField.uint8("gw_2026.beacon.rcc.rsv", TA("保留", "Reserved"), base.HEX, nil, 0xFC)
f.ent_target_ch = ProtoField.uint8 ("gw_2026.beacon.rcc.target_ch", TA("目标信道", "Target Channel"), base.DEC)
f.ent_ch_remain = ProtoField.uint32 ("gw_2026.beacon.rcc.ch_remain", TA("信道切换剩余时间", "Channel Switch Remaining"), base.DEC)

-- 精简信标站点信息及时隙条目 (表38)
f.ent_sb_csma_start = ProtoField.uint32 ("gw_2026.beacon.sb.csma_start", TA("CSMA时隙开始时间(NTB)", "CSMA Slot Start Time (NTB)"), base.DEC)
f.ent_sb_csma_len = ProtoField.uint16 ("gw_2026.beacon.sb.csma_len", TA("CSMA时隙长度", "CSMA Slot Length"), base.DEC)

-- SOF 帧可变区域 (表7 载波 / 表18 无线)
f.sof_src_tei = ProtoField.uint16 ("gw_2026.sof.src_tei", TA("源TEI", "Source TEI"), base.DEC)
f.sof_dst_tei = ProtoField.uint16 ("gw_2026.sof.dst_tei", TA("目的TEI", "Destination TEI"), base.DEC)
f.sof_lid = ProtoField.uint8 ("gw_2026.sof.lid", TA("链路标识符(LID)", "Link Identifier (LID)"), base.DEC)
f.sof_frame_len = ProtoField.uint16 ("gw_2026.sof.frame_len", TA("帧长", "Frame Length"), base.DEC)
f.sof_pb_count = ProtoField.uint8 ("gw_2026.sof.pb_count", TA("物理块个数", "PB Count"), base.DEC, nil, 0xF0)
f.sof_symbol_cnt = ProtoField.uint16 ("gw_2026.sof.symbol_cnt", TA("符号数", "Symbol Count"), base.DEC)
f.sof_bcast = ProtoField.bool ("gw_2026.sof.bcast", TA("广播标志", "Broadcast Flag"), 8, nil, 0x02)
f.sof_retrans = ProtoField.bool ("gw_2026.sof.retrans", TA("重传标志", "Retransmit Flag"), 8, nil, 0x04)
f.sof_encrypt = ProtoField.bool ("gw_2026.sof.encrypt", TA("加密标志(预留)", "Encryption Flag (reserved)"), 8, nil, 0x08)
f.sof_plc_bcast = ProtoField.bool("gw_2026.sof.plc_bcast", TA("广播标志", "Broadcast Flag"), 8, nil, 0x04)
f.sof_plc_retrans = ProtoField.bool("gw_2026.sof.plc_retrans", TA("重传标志", "Retransmit Flag"), 8, nil, 0x08)
f.sof_plc_encrypt = ProtoField.bool("gw_2026.sof.plc_encrypt", TA("加密标志(预留)", "Encryption Flag (reserved)"), 8, nil, 0x80)
f.sof_div_mode = ProtoField.uint8 ("gw_2026.sof.div_mode", TA("分集拷贝基本模式", "Diversity Copy Basic Mode"), base.DEC, nil, 0xF0)
f.sof_div_ext = ProtoField.uint8 ("gw_2026.sof.div_ext", TA("分集拷贝扩展模式", "Diversity Copy Extended Mode"), base.DEC, nil, 0x0F)
f.sof_pb_size = ProtoField.uint8 ("gw_2026.sof.pb_size", TA("载荷PB块大小(无线)", "Payload PB Size (RF)"), base.DEC, nil, 0xF0)
f.sof_mcs = ProtoField.uint8 ("gw_2026.sof.mcs", TA("MCS(无线)", "MCS (RF)"), base.DEC, mcs_vals, 0xF0)
f.sof_rsv = ProtoField.uint16 ("gw_2026.sof.rsv", TA("保留", "Reserved"), base.HEX)
f.sof_rsv4 = ProtoField.uint8 ("gw_2026.sof.rsv4", TA("保留", "Reserved"), base.HEX, nil, 0x0F)
-- HDC 2.0 SOF 可变区域(表7 数据帧)
f.sof_frame_type = ProtoField.uint8 ("gw_2026.sof.frame_type", TA("帧类型", "Frame Type"), base.DEC, {
    [0] = T("数据帧", "Data"), [1] = T("信道探测帧", "Channel Probe"),
    [2] = T("OFDMA下行帧", "OFDMA Downlink"), [3] = T("TDA下行帧", "TDA Downlink"),
}, 0x07)
f.sof_tf_sym_pos = ProtoField.uint8 ("gw_2026.sof.tf_sym_pos", TA("TF符号位置", "TF Symbol Position"), base.DEC, {
    [0] = T("不携带TF", "No TF"), [1] = T("数据载荷之前", "Before payload"), [2] = T("数据载荷之后", "After payload"),
}, 0x18)
f.sof_tf_sym_num = ProtoField.uint8 ("gw_2026.sof.tf_sym_num", TA("TF符号数", "TF Symbol Count"), base.DEC, nil, 0xE0)
-- SOF 子类型专属字段(表9/10/12, 与 Qt 解析器同坐标;仅展示)
f.sof_subc_group = ProtoField.uint8 ("gw_2026.sof.subc_group", TA("子载波分组(表9:0=4个/1=6个一组)", "Subcarrier Group (4/6 per group)"), base.DEC, nil, 0x18)
f.sof_train_band = ProtoField.uint8 ("gw_2026.sof.train_band", TA("训练序列频段标识(表9)", "Training Seq Band"), base.DEC, nil, nil)  -- (9,6,3) 跨字节, 不设掩码, 直接传值
f.sof_train_sym = ProtoField.uint8 ("gw_2026.sof.train_sym", TA("信道探测训练序列符号数(表9,(v+1)*2)", "Training Seq Symbols"), base.DEC, nil, 0xFE)
f.sof_ext_dst = ProtoField.uint16 ("gw_2026.sof.ext_dst", TA("扩展目的TEI(表9)", "Extended Dst TEI"), base.DEC)
f.sof_sta_num = ProtoField.uint8 ("gw_2026.sof.sta_num", TA("站点数(表10/12:1=2站/2=3站/3=4站)", "Station Count"), base.DEC, nil, 0x18)
f.sof_pay_sym = ProtoField.uint16 ("gw_2026.sof.pay_sym", TA("数据载荷符号数(表10/12)", "Payload Symbol Count"), base.DEC)
f.sof_efc_sym = ProtoField.uint8 ("gw_2026.sof.efc_sym", TA("扩展帧控制符号数(表10/12:0:2/1:4/2:8/3:12/4:16)", "eFC Symbol Count"), base.DEC, nil, 0x07)
f.sof_st0_div = ProtoField.uint8 ("gw_2026.sof.st0_div", TA("站点0分集拷贝模式", "Sta0 DivCopy Mode"), base.DEC, nil, 0xF8)
f.sof_st0_ru = ProtoField.uint8 ("gw_2026.sof.st0_ru", TA("站点0RU(表10)", "Sta0 RU"), base.DEC, nil, 0x0F)
f.sof_st0_band = ProtoField.uint8 ("gw_2026.sof.st0_band", TA("站点0TF和数据载荷频段标识(表12)", "Sta0 TF&Payload Band"), base.DEC, nil, 0x07)
f.sof_st0_tf = ProtoField.uint8 ("gw_2026.sof.st0_tf", TA("站点0TF标识(表12:0=携带)", "Sta0 TF Flag"), base.DEC, nil, 0x08)
f.sof_rsv_b12 = ProtoField.uint8 ("gw_2026.sof.rsv_b12", TA("保留(表10/12 byte12 bit4-7)", "Reserved"), base.HEX, nil, 0xF0)
-- eFC 站点字段(表11 OFDMA 每站 3B / 表13 TDA 每站 4B;与 Qt 解析器同坐标)
f.efc1_st_tei = ProtoField.uint16 ("gw_2026.efc1.st_tei", TA("站点目的TEI(表11)", "Station DstTEI"), base.DEC)
f.efc1_st_ru = ProtoField.uint8 ("gw_2026.efc1.st_ru", TA("站点RU(表11)", "Station RU"), base.DEC, nil, 0xF0)
f.efc1_st_div = ProtoField.uint8 ("gw_2026.efc1.st_div", TA("站点分集拷贝模式(表11)", "Station DivCopy"), base.DEC)
f.efc1_st_rsv = ProtoField.uint8 ("gw_2026.efc1.st_rsv", TA("保留(表11)", "Reserved"), base.HEX)
f.efd_st_tei = ProtoField.uint16 ("gw_2026.efd.st_tei", TA("站点目的TEI(表13)", "Station DstTEI"), base.DEC)
f.efd_st_sym = ProtoField.uint16 ("gw_2026.efd.st_sym", TA("站点数据载荷符号数(表13)", "Station Payload Symbols"), base.DEC)
f.efd_st_band = ProtoField.uint8 ("gw_2026.efd.st_band", TA("站点TF与数据载荷频段(表13)", "Station Band"), base.DEC)
f.efd_st_div = ProtoField.uint8 ("gw_2026.efd.st_div", TA("站点分集拷贝模式(表13)", "Station DivCopy"), base.DEC)
f.efd_st_rsv = ProtoField.uint8 ("gw_2026.efd.st_rsv", TA("保留(表13)", "Reserved"), base.HEX)
-- 选择确认 表15(反馈 SNR 版)
f.sack15_pbn = ProtoField.uint8 ("gw_2026.sack15.pbn", TA("接收物理块个数(表15 4,2-3)", "RxPBNum (v+1)"), base.DEC, nil, 0x0C)
f.sack15_status = ProtoField.uint8 ("gw_2026.sack15.status", TA("接收状态(表15 4,4-7)", "RxStatus"), base.DEC, nil, 0xF0)
f.sack15_src = ProtoField.uint16 ("gw_2026.sack15.src", TA("源TEI(表15 5,0,12)", "SrcTEI"), base.DEC)
f.sack15_dst = ProtoField.uint16 ("gw_2026.sack15.dst", TA("目的TEI(表15 6,4,12)", "DstTEI"), base.DEC)
f.sack15_bru = ProtoField.uint8 ("gw_2026.sack15.bru", TA("BRU SNR(表15 档位)", "BRU SNR (level)"), base.DEC)
f.sof_fl = ProtoField.uint16 ("gw_2026.sof.fl", TA("帧长(FL,×10µs)", "Frame Length (FL, ×10µs)"), base.DEC)
f.sof_fl_rsv = ProtoField.uint8 ("gw_2026.sof.fl_rsv", TA("保留(byte9 bit6-7)", "Reserved (byte9 bit6-7)"), base.HEX, nil, 0xC0)
f.sof_fch_sym_num = ProtoField.uint8 ("gw_2026.sof.fch_sym_num", TA("FC符号数", "FC Symbol Count"), base.DEC, {
    [0] = T("标准FC", "Standard FC"), [1] = T("长FC", "Long FC"), [2] = T("短FC", "Short FC"),
    [3] = T("保留", "Reserved"),
}, nil)
f.sof_mod_mode = ProtoField.uint8 ("gw_2026.sof.mod_mode", TA("数据载荷调制方式", "Payload Modulation Mode"), base.DEC, {
    [0] = T("静态加载模式", "Static loading"), [1] = T("动态功率加载模式", "Dynamic power loading"),
    [2] = T("动态比特加载模式", "Dynamic bit loading"),
}, 0x03)
f.sof_mod_param = ProtoField.uint8 ("gw_2026.sof.mod_param", TA("数据载荷调制参数", "Payload Modulation Parameter"), base.DEC, nil, 0x7C)
f.sof_pb_code = ProtoField.uint8 ("gw_2026.sof.pb_code", TA("PB物理块个数(2b编码)", "PB Count (2bit code)"), base.DEC, nil, nil)
f.sof_band = ProtoField.uint8 ("gw_2026.sof.band", TA("TF与数据载荷频段标识", "TF & Payload Band"), base.DEC, carrier_band_vals, 0x70)
f.sof_gain = ProtoField.uint8 ("gw_2026.sof.gain", TA("数据载荷增益", "Payload Gain"), base.DEC, nil, nil)
f.sof_load_table_id = ProtoField.uint8 ("gw_2026.sof.load_table_id", TA("动态加载表ID标识", "Dynamic Load Table ID"), base.DEC, nil, 0x80)
f.beacon_mcs = ProtoField.uint8 ("gw_2026.beacon.mcs", TA("MCS(无线)", "MCS (RF)"), base.DEC, mcs_vals, 0xF0)
f.beacon_pbcode = ProtoField.uint8 ("gw_2026.beacon.pbcode", TA("载荷PB大小(无线)", "Payload PB Size (RF)"), base.DEC, nil, 0x0F)
f.beacon_rsv1 = ProtoField.uint8 ("gw_2026.beacon.rsv1", TA("保留", "Reserved"), base.HEX, nil, 0xF0)
f.beacon_rsv_b11 = ProtoField.uint8 ("gw_2026.beacon.rsv_b11", TA("保留", "Reserved"), base.HEX)
f.beacon_vf_rsv2 = ProtoField.uint8 ("gw_2026.beacon.vf.rsv2", TA("保留", "Reserved"), base.HEX, nil, 0x0F)

-- SACK 帧可变区域 (表14 选择确认 / 表15 反馈SNR)
f.sack_src_tei = ProtoField.uint16 ("gw_2026.sack.src_tei", TA("源TEI", "Source TEI"), base.DEC)
f.sack_dst_tei = ProtoField.uint16 ("gw_2026.sack.dst_tei", TA("目的TEI", "Destination TEI"), base.DEC)
f.sack_chan_qual = ProtoField.uint8 ("gw_2026.sack.chan_qual", TA("信道质量(SNR,dB)", "Channel Quality (SNR, dB)"), base.DEC)
f.sack_site_load = ProtoField.uint8 ("gw_2026.sack.site_load", TA("站点负载(缓存报文数)", "STA Load (buffered packets)"), base.DEC)
f.sack_ext_type = ProtoField.uint8 ("gw_2026.sack.ext_type", TA("扩展帧类型", "Extended Frame Type"), base.DEC, nil, 0x0F)
-- HDC 2.0 SACK 可变区域(表14):68bit 连续位流
f.sack_bru = ProtoField.uint8 ("gw_2026.sack.bru", TA("BRU SNR 反馈标志", "BRU SNR Feedback Flag"), base.DEC, nil, nil)
f.sack_satid = ProtoField.uint8 ("gw_2026.sack.satid", TA("SAT ID 反馈标志", "SAT ID Feedback Flag"), base.DEC, nil, nil)
f.sack_rx_pb_num = ProtoField.uint8 ("gw_2026.sack.rx_pb_num", TA("已接收物理块个数", "Received PB Count"), base.DEC, nil, nil)
f.sack_rx_status = ProtoField.uint8 ("gw_2026.sack.rx_status", TA("接收状态位图", "Receive Status Bitmap"), base.HEX, nil, nil)
f.sack_remain_sta = ProtoField.uint8 ("gw_2026.sack.remain_sta", TA("剩余等待站点个数", "Remaining Waiting STA Count"), base.DEC, nil, nil)
f.sack_rsv0 = ProtoField.uint8 ("gw_2026.sack.rsv0", TA("保留0(byte8 bit2-7)", "Reserved0 (byte8 bit2-7)"), base.HEX, nil, 0xFC)
f.sack_rf_rsv = ProtoField.uint8 ("gw_2026.sack.rf_rsv", TA("RF SACK 保留(字节4 位0-1)", "RF SACK Reserved (byte4 bits0-1)"), base.HEX, nil, 0x03)
f.sack_rf_rsv8 = ProtoField.uint8 ("gw_2026.sack.rf_rsv8", TA("RF SACK 保留(byte8)", "RF SACK Reserved (byte8)"), base.HEX, nil, nil)
f.sack_rsv1 = ProtoField.uint8 ("gw_2026.sack.rsv1", TA("保留1(byte11)", "Reserved1 (byte11)"), base.HEX, nil, nil)

-- 网间协调帧可变区域 (表16, 起始于 FC 字节4)
f.coord_duration = ProtoField.uint16 ("gw_2026.coord.duration", TA("持续时间(1ms)", "Duration (1ms)"), base.DEC)
f.coord_bw_offset = ProtoField.uint16 ("gw_2026.coord.bw_offset", TA("带宽开始偏移(1ms)", "Bandwidth Start Offset (1ms)"), base.DEC)
f.coord_nbr_nid = ProtoField.uint16 ("gw_2026.coord.nbr_nid", TA("接收到的邻居网络号", "Received Neighbor Network ID"), base.HEX)
f.coord_rf_ch = ProtoField.uint8 ("gw_2026.coord.rf_ch", TA("本网络无线信道编号", "RF Channel Number"), base.DEC)

-- 标准 MAC 帧头 (表3)
f.mac_version = ProtoField.uint8 ("gw_2026.mac.version", TA("版本", "Version"), base.DEC, nil, 0x0F)
f.mac_ostei = ProtoField.uint16 ("gw_2026.mac.ostei", TA("原始源TEI", "Original Source TEI"), base.DEC)
f.mac_odtei = ProtoField.uint16 ("gw_2026.mac.odtei", TA("原始目的TEI", "Original Destination TEI"), base.DEC)
f.mac_send_type = ProtoField.uint8 ("gw_2026.mac.send_type", TA("发送类型", "Send Type"), base.DEC, send_type_vals, 0xF0)
f.mac_retry_limit = ProtoField.uint8 ("gw_2026.mac.retry_limit", TA("发送次数限值", "Retry Limit"), base.DEC, nil, 0x1F)
f.mac_rsv0 = ProtoField.uint8 ("gw_2026.mac.rsv0", TA("保留", "Reserved"), base.HEX, nil, 0xE0)
f.mac_msdu_seq = ProtoField.uint16 ("gw_2026.mac.msdu_seq", TA("MSDU序列号", "MSDU Sequence Number"), base.DEC)
f.mac_msdu_type = ProtoField.uint8 ("gw_2026.mac.msdu_type", TA("MSDU类型", "MSDU Type"), base.DEC, msdu_type_vals)
f.mac_msdu_len = ProtoField.uint16 ("gw_2026.mac.msdu_len", TA("MSDU长度", "MSDU Length"), base.DEC)
f.mac_restart_cnt = ProtoField.uint8 ("gw_2026.mac.restart_cnt", TA("重启次数", "Restart Count"), base.DEC, nil, 0x78)
f.mac_proxy_main = ProtoField.bool ("gw_2026.mac.proxy_main", TA("代理主路径标识", "Proxy Main Path Flag"), 8, nil, 0x80)
f.mac_route_total = ProtoField.uint8 ("gw_2026.mac.route_total", TA("路由总跳数", "Total Hops"), base.DEC, nil, 0x0F)
f.mac_route_left = ProtoField.uint8 ("gw_2026.mac.route_left", TA("路由剩余跳数", "Remaining Hops"), base.DEC, nil, 0xF0)
f.mac_bcast_dir = ProtoField.uint8 ("gw_2026.mac.bcast_dir", TA("广播方向", "Broadcast Direction"), base.DEC, broadcast_dir_vals, 0x03)
f.mac_path_repair = ProtoField.bool ("gw_2026.mac.path_repair", TA("路径修复标志", "Path Repair Flag"), 8, nil, 0x04)
f.mac_addr_flag = ProtoField.bool ("gw_2026.mac.addr_flag", TA("MAC地址标志", "MAC Address Flag"), 8, nil, 0x08)
f.mac_rsv1 = ProtoField.uint8 ("gw_2026.mac.rsv1", TA("保留", "Reserved"), base.HEX, nil, 0xF0)
f.mac_rsv2 = ProtoField.uint8 ("gw_2026.mac.rsv2", TA("保留", "Reserved"), base.HEX)
f.mac_net_seq = ProtoField.uint8 ("gw_2026.mac.net_seq", TA("组网序列号", "Networking Sequence Number"), base.DEC)
f.mac_rsv3 = ProtoField.uint8 ("gw_2026.mac.rsv3", TA("保留", "Reserved"), base.HEX)
f.mac_rsv4 = ProtoField.uint8 ("gw_2026.mac.rsv4", TA("保留", "Reserved"), base.HEX)
-- HDC 2.0 MAC 帧头新增(表3)
f.mac_aggregate = ProtoField.bool ("gw_2026.mac.aggregate", TA("聚合MAC帧标识", "Aggregate MAC Frame Flag"), 8, nil, 0x20)
f.mac_send_seq = ProtoField.uint16 ("gw_2026.mac.send_seq", TA("发送帧序号", "Send Frame Sequence"), base.DEC)
f.mac_link_id = ProtoField.uint8 ("gw_2026.mac.link_id", TA("链路标识符", "Link Identifier"), base.DEC)
f.mac_osmac = ProtoField.ether ("gw_2026.mac.osmac", TA("原始源MAC地址", "Original Source MAC"))
f.mac_odmac = ProtoField.ether ("gw_2026.mac.odmac", TA("原始目的MAC地址", "Original Destination MAC"))
f.mac_icv = ProtoField.uint32 ("gw_2026.mac.icv", TA("完整性校验值(ICV,CRC32)", "Integrity Check Value (ICV, CRC32)"), base.HEX)
f.mac_icv_calc = ProtoField.uint32 ("gw_2026.mac.icv_calc", TA("ICV 计算值", "ICV Calculated"), base.HEX)
f.mac_icv_ok = ProtoField.bool ("gw_2026.mac.icv_ok", TA("ICV 校验通过", "ICV Check Passed"), 8, nil, 0x01)


-- 媒介头 (串口混合采集 USER4/USER5 格式: [phr_mcs][option][channel][isRF], 之后纯 MPDU)
f.media_phr_mcs = ProtoField.uint8 ("gw_2026.media.phr_mcs", TA("PHR MCS", "PHR MCS"), base.HEX)
f.media_option = ProtoField.uint8 ("gw_2026.media.option", TA("option", "option"), base.HEX)
f.media_channel = ProtoField.uint8 ("gw_2026.media.channel", TA("信道", "Channel"), base.DEC)
f.media_is_rf = ProtoField.uint8 ("gw_2026.media.is_rf", TA("媒介(0=载波,非0=无线)", "Media (0=PLC, non-0=RF)"), base.DEC, {[0]=T("载波 HPLC", "PLC"), [1]=T("无线 RF", "RF")})

-- 原始目标地址列 (自定义列引用, 显示 ODTEI + MAC 映射)
f.col_orig_dst = ProtoField.string ("gw_2026.col_orig_dst", "Original Destination Address")
f.col_orig_src = ProtoField.string ("gw_2026.col_orig_src", "Original Source Address")

-- 通用保留字段 (各帧共用)
f.rsvd = ProtoField.uint8 ("gw_2026.rsvd", TA("保留", "Reserved"), base.HEX)
-- 信标帧可变区域保留位 (字节11 bit3-7)
f.beacon_vf_rsv = ProtoField.uint8 ("gw_2026.beacon.vf.rsv", TA("保留", "Reserved"), base.HEX, nil, 0xF8)
-- SACK 帧保留 (字节8 bit2-7 和 字节11)
-- 协调帧保留 (字节12 bit0-3)
f.coord_rsv = ProtoField.uint8 ("gw_2026.coord.rsv", TA("保留", "Reserved"), base.HEX, nil, 0x0C)
f.coord_option = ProtoField.uint8("gw_2026.coord.option", TA("本网络无线Option模式", "RF Option"), base.DEC, nil, 0x03)
f.coord_rsv10 = ProtoField.uint8("gw_2026.coord.rsv10", TA("保留(byte10)", "Reserved (byte10)"), base.HEX)

-- 单跳 MAC 帧头 (表2)
f.sh_version = ProtoField.uint8 ("gw_2026.sh.version", TA("版本", "Version"), base.DEC, nil, 0x0F)
f.sh_msgtype = ProtoField.uint8 ("gw_2026.sh.msg_type", TA("消息类型", "Message Type"), base.DEC, msg_type_vals)
f.sh_msdulen = ProtoField.uint16 ("gw_2026.sh.msdu_len", TA("MSDU长度", "MSDU Length"), base.DEC)
f.sh_aggregate = ProtoField.bool ("gw_2026.sh.aggregate", TA("聚合MAC帧标识", "Aggregate MAC Frame Flag"), 8, nil, 0x80)
f.sh_msdu_crc = ProtoField.uint32 ("gw_2026.sh.msdu_crc", TA("MSDU校验(CRC32)", "MSDU CRC32"), base.HEX)
f.sh_msdu_crc_ok = ProtoField.bool ("gw_2026.sh.msdu_crc_ok", TA("MSDU CRC32 校验通过", "MSDU CRC32 OK"), 8, nil, 0xFF)
f.sh_rsv1 = ProtoField.uint8 ("gw_2026.sh.rsv1", TA("保留(byte3 bit3-6)", "Reserved (byte3 bit3-6)"), base.HEX, nil, 0x78)

-- 管理消息头 (表39)
f.mgmt_mmtype = ProtoField.uint16 ("gw_2026.mgmt.mmtype", TA("管理消息类型(MMTYPE)", "Management Message Type (MMTYPE)"), base.HEX, mgmt_type_vals)
f.mgmt_resv = ProtoField.uint16 ("gw_2026.mgmt.reserved", TA("保留", "Reserved"), base.HEX)

-- 关联请求 (表41-43)
f.ar_sta_mac = ProtoField.ether ("gw_2026.assoc_req.sta_mac", TA("站点MAC地址", "STA MAC Address"))
f.ar_proxy_tei = ProtoField.uint16 ("gw_2026.assoc_req.proxy_tei", TA("候选代理TEI", "Candidate Proxy TEI"), base.DEC)
f.ar_link_type = ProtoField.uint8 ("gw_2026.assoc_req.link_type", TA("链路类型", "Link Type"), base.DEC, link_type_vals, 0x10)
f.ar_phase = ProtoField.uint8 ("gw_2026.assoc_req.phase", TA("相线", "Line"), base.DEC, phase_vals_unknown, 0x03)
f.ar_phase_alt1 = ProtoField.uint8 ("gw_2026.assoc_req.phase_alt1", TA("备选相位1", "Alternative Line 1"), base.DEC, phase_vals_unknown, 0x0C)
f.ar_phase_alt2 = ProtoField.uint8 ("gw_2026.assoc_req.phase_alt2", TA("备选相位2", "Alternative Line 2"), base.DEC, phase_vals_unknown, 0x30)
f.ar_dev_type = ProtoField.uint8 ("gw_2026.assoc_req.dev_type", TA("设备类型", "Device Type"), base.DEC, device_type_vals)
f.ar_mac_type = ProtoField.uint8 ("gw_2026.assoc_req.mac_type", TA("MAC地址类型", "MAC Address Type"), base.DEC, mac_addr_type_vals)
f.ar_module = ProtoField.uint8 ("gw_2026.assoc_req.module", TA("模块类型", "Module Type"), base.DEC, module_type_vals, 0x03)
f.ar_assoc_rand = ProtoField.uint32 ("gw_2026.assoc_req.assoc_rand", TA("站点关联随机数", "Association Random Number"), base.HEX)
f.ar_vendor = ProtoField.bytes ("gw_2026.assoc_req.vendor", TA("厂家自定义信息", "Vendor Custom Info"), base.NONE)
f.ar_boot_reason = ProtoField.uint8 ("gw_2026.assoc_req.boot_reason", TA("系统启动原因", "Boot Reason"), base.DEC, boot_reason_vals)
f.ar_boot_ver = ProtoField.uint8 ("gw_2026.assoc_req.boot_ver", TA("BOOT版本号", "BOOT Version"), base.DEC)
f.ar_soft_ver = ProtoField.uint16 ("gw_2026.assoc_req.soft_ver", TA("软件版本号(BCD)", "Software Version (BCD)"), base.HEX)
f.ar_ver_year = ProtoField.uint16 ("gw_2026.assoc_req.ver_year", TA("版本年份", "Version Year"), base.DEC)
f.ar_ver_month = ProtoField.uint8 ("gw_2026.assoc_req.ver_month", TA("版本月份", "Version Month"), base.DEC)
f.ar_ver_day = ProtoField.uint8 ("gw_2026.assoc_req.ver_day", TA("版本日期", "Version Day"), base.DEC)
f.ar_vendor_code = ProtoField.string ("gw_2026.assoc_req.vendor_code", TA("厂商代码(ASCII)", "Vendor Code (ASCII)"))
f.ar_chip_code = ProtoField.uint16 ("gw_2026.assoc_req.chip_code", TA("芯片代码", "Chip Code"), base.DEC)
f.ar_hard_rst = ProtoField.uint16 ("gw_2026.assoc_req.hard_rst", TA("硬复位累积次数", "Hard Reset Count"), base.DEC)
f.ar_soft_rst = ProtoField.uint16 ("gw_2026.assoc_req.soft_rst", TA("软复位累积次数", "Soft Reset Count"), base.DEC)
f.ar_proxy_type = ProtoField.uint8 ("gw_2026.assoc_req.proxy_type", TA("代理类型", "Proxy Type"), base.DEC, proxy_type_vals)
f.ar_e2e_seq = ProtoField.uint32 ("gw_2026.assoc_req.e2e_seq", TA("端到端序列号", "End-to-End Sequence Number"), base.DEC)
f.ar_mgmt_id = ProtoField.bytes ("gw_2026.assoc_req.mgmt_id", TA("管理ID信息(24B)", "Management ID Info (24B)"), base.NONE)

-- 关联确认 (表44-47)
f.ac_sta_mac = ProtoField.ether ("gw_2026.assoc_cnf.sta_mac", TA("站点MAC地址", "STA MAC Address"))
f.ac_cco_mac = ProtoField.ether ("gw_2026.assoc_cnf.cco_mac", TA("CCO MAC地址", "CCO MAC Address"))
f.ac_result = ProtoField.uint8 ("gw_2026.assoc_cnf.result", TA("结果", "Result"), base.HEX, assoc_result_vals)
f.ac_sta_level = ProtoField.uint8 ("gw_2026.assoc_cnf.sta_level", TA("站点层级", "STA Level"), base.DEC)
f.ac_sta_tei = ProtoField.uint16 ("gw_2026.assoc_cnf.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)
f.ac_link_type = ProtoField.uint8 ("gw_2026.assoc_cnf.link_type", TA("链路类型", "Link Type"), base.DEC, link_type_vals, 0x10)
f.ac_carrier_band = ProtoField.uint8 ("gw_2026.assoc_cnf.carrier_band", TA("载波频段(3bit)", "Carrier Band (3bit)"), base.DEC, carrier_band_vals, 0xE0)
f.ac_proxy_tei = ProtoField.uint16 ("gw_2026.assoc_cnf.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.ac_total_pkgs = ProtoField.uint8 ("gw_2026.assoc_cnf.total_pkgs", TA("总分包数", "Total Packages"), base.DEC)
f.ac_pkg_idx = ProtoField.uint8 ("gw_2026.assoc_cnf.pkg_idx", TA("分包序号", "Package Index"), base.DEC)
f.ac_assoc_rand = ProtoField.uint32 ("gw_2026.assoc_cnf.assoc_rand", TA("站点关联随机数", "Association Random Number"), base.HEX)
f.ac_reassoc_time = ProtoField.uint32 ("gw_2026.assoc_cnf.reassoc_time", TA("重新关联时间", "Re-association Time"), base.DEC)
f.ac_e2e_seq = ProtoField.uint32 ("gw_2026.assoc_cnf.e2e_seq", TA("端到端序列号", "End-to-End Sequence Number"), base.DEC)
f.ac_path_seq = ProtoField.uint32 ("gw_2026.assoc_cnf.path_seq", TA("路径序号", "Path Sequence Number"), base.DEC)
f.ac_direct_sta = ProtoField.uint16 ("gw_2026.assoc_cnf.direct_sta", TA("直连站点数", "Direct STA Count"), base.DEC)
f.ac_direct_proxy = ProtoField.uint16 ("gw_2026.assoc_cnf.direct_proxy", TA("直连代理数", "Direct Proxy Count"), base.DEC)
f.ac_route_size = ProtoField.uint16 ("gw_2026.assoc_cnf.route_size", TA("路由表大小", "Route Table Size"), base.DEC)
f.ac_route_sta_tei = ProtoField.uint16 ("gw_2026.assoc_cnf.route.sta_tei", TA("直连发现站点TEI", "Direct STA TEI"), base.DEC)
f.ac_sta_link = ProtoField.uint8 ("gw_2026.assoc_cnf.route.sta_link", TA("直连站点链路类型", "Direct STA Link Type"), base.DEC, link_type_vals, 0x10)
f.ac_pco_tei = ProtoField.uint16 ("gw_2026.assoc_cnf.route.pco_tei", TA("直连代理站点TEI", "Direct PCO TEI"), base.DEC)
f.ac_pco_link = ProtoField.uint8 ("gw_2026.assoc_cnf.route.pco_link", TA("直连代理链路类型", "Direct PCO Link Type"), base.DEC, link_type_vals, 0x10)
f.ac_pco_child_cnt = ProtoField.uint16 ("gw_2026.assoc_cnf.route.pco_child_cnt", TA("该代理下子站点数", "PCO Child STA Count"), base.DEC)
f.ac_pco_child_tei = ProtoField.uint16 ("gw_2026.assoc_cnf.route.pco_child_tei", TA("子站点TEI", "Child STA TEI"), base.DEC)
f.ac_route_rsv2 = ProtoField.uint8 ("gw_2026.assoc_cnf.route.rsv", TA("保留(byte1 bit5-7)", "Reserved (byte1 bit5-7)"), base.HEX, nil, 0xE0)
f.ac_pco_child_rsv = ProtoField.uint8 ("gw_2026.assoc_cnf.route.pco_child_rsv", TA("保留(byte1 bit4-7)", "Reserved (byte1 bit4-7)"), base.HEX, nil, 0xF0)
f.ac_route_truncated = ProtoField.string ("gw_2026.assoc_cnf.route.truncated", TA("路由子表截断", "Route Subtable Truncated"), base.ASCII)

-- 关联汇总指示 (表48-49)
f.ag_result = ProtoField.uint8 ("gw_2026.assoc_gather.result", TA("结果", "Result"), base.DEC, gather_result_vals)
f.ag_sta_level = ProtoField.uint8 ("gw_2026.assoc_gather.sta_level", TA("站点层级", "STA Level"), base.DEC)
f.ag_cco_mac = ProtoField.ether ("gw_2026.assoc_gather.cco_mac", TA("CCO MAC地址", "CCO MAC Address"))
f.ag_proxy_tei = ProtoField.uint16 ("gw_2026.assoc_gather.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.ag_carrier_band = ProtoField.uint8 ("gw_2026.assoc_gather.carrier_band", TA("载波频段(3bit)", "Carrier Band (3bit)"), base.DEC, carrier_band_vals, 0x70)
f.ag_gather_cnt = ProtoField.uint8 ("gw_2026.assoc_gather.gather_cnt", TA("汇总站点数", "Gathered STA Count"), base.DEC)
f.ag_sta_mac = ProtoField.ether ("gw_2026.assoc_gather.sta_mac", TA("站点MAC地址", "STA MAC Address"))
f.ag_sta_tei = ProtoField.uint16 ("gw_2026.assoc_gather.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)

-- 代理变更请求 (表50)
f.cpr_sta_tei = ProtoField.uint16 ("gw_2026.cproxy_req.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)
f.cpr_new_proxy = ProtoField.uint16 ("gw_2026.cproxy_req.new_proxy", TA("新代理TEI", "New Proxy TEI"), base.DEC)
f.cpr_link_type = ProtoField.uint8 ("gw_2026.cproxy_req.link_type", TA("链路类型", "Link Type"), base.DEC, link_type_vals, 0x10)
f.cpr_old_proxy = ProtoField.uint16 ("gw_2026.cproxy_req.old_proxy", TA("旧代理TEI", "Old Proxy TEI"), base.DEC)
f.cpr_proxy_type = ProtoField.uint8 ("gw_2026.cproxy_req.proxy_type", TA("代理类型", "Proxy Type"), base.DEC, proxy_type_vals)
f.cpr_reason = ProtoField.uint8 ("gw_2026.cproxy_req.reason", TA("原因", "Reason"), base.DEC, cproxy_reason_vals)
f.cpr_e2e_seq = ProtoField.uint32 ("gw_2026.cproxy_req.e2e_seq", TA("端到端序列号", "End-to-End Sequence Number"), base.DEC)
f.cpr_phase = ProtoField.uint8 ("gw_2026.cproxy_req.phase", TA("站点相线", "STA Line"), base.DEC, phase_vals_unknown, 0x03)
f.cpr_phase_alt1 = ProtoField.uint8 ("gw_2026.cproxy_req.phase_alt1", TA("备选相位1", "Alternative Line 1"), base.DEC, phase_vals_unknown, 0x0C)
f.cpr_phase_alt2 = ProtoField.uint8 ("gw_2026.cproxy_req.phase_alt2", TA("备选相位2", "Alternative Line 2"), base.DEC, phase_vals_unknown, 0x30)

-- 代理变更确认 (表51-52)
f.cpc_result = ProtoField.uint8 ("gw_2026.cproxy_cnf.result", TA("结果", "Result"), base.DEC, cproxy_result_vals)
-- L-7: 保留位渲染(按复核清单, 对齐 C++ 口径显示原始值)
f.cpr_sta_tei_rsv = ProtoField.uint8 ("gw_2026.cproxy_req.sta_tei_rsv", TA("保留(TEI高位)", "Reserved (TEI high)"), base.HEX, nil, 0xF0)
f.cpr_link_rsv = ProtoField.uint8 ("gw_2026.cproxy_req.link_rsv", TA("保留(链路)", "Reserved (link)"), base.HEX, nil, 0xE0)
f.cpr_old_tei_rsv = ProtoField.uint8 ("gw_2026.cproxy_req.old_tei_rsv", TA("保留(旧代理TEI高位)", "Reserved (old proxy TEI high)"), base.HEX, nil, 0xF0)
f.cpr_phase_rsv = ProtoField.uint8 ("gw_2026.cproxy_req.phase_rsv", TA("保留(相线)", "Reserved (line)"), base.HEX, nil, 0xC0)
f.cpr_rsv = ProtoField.bytes ("gw_2026.cproxy_req.rsv", TA("保留", "Reserved"), base.NONE)
f.ar_link_rsv = ProtoField.uint8 ("gw_2026.assoc_req.link_rsv", TA("保留(候选代理链路)", "Reserved (candidate link)"), base.HEX, nil, 0xE0)
f.ar_phase_rsv = ProtoField.uint8 ("gw_2026.assoc_req.phase_rsv", TA("保留(相线)", "Reserved (line)"), base.HEX, nil, 0xC0)
f.ar_module_rsv = ProtoField.uint8 ("gw_2026.assoc_req.module_rsv", TA("保留(模块类型)", "Reserved (module)"), base.HEX, nil, 0xFC)
f.ar_rsv = ProtoField.bytes ("gw_2026.assoc_req.rsv", TA("保留", "Reserved"), base.NONE)
f.ac_rsv = ProtoField.bytes ("gw_2026.assoc_cnf.rsv", TA("保留(36-39)", "Reserved (36-39)"), base.NONE)
f.ac_route_rsv = ProtoField.bytes ("gw_2026.assoc_cnf.route_rsv", TA("保留(路由表6-7)", "Reserved (route 6-7)"), base.NONE)
f.cpc_byte3_rsv = ProtoField.uint8 ("gw_2026.cproxy_cnf.byte3_rsv", TA("保留(byte3)", "Reserved (byte3)"), base.HEX)
f.cpc_sta_link_rsv = ProtoField.uint8 ("gw_2026.cproxy_cnf.sta_link_rsv", TA("保留(链路)", "Reserved (link)"), base.HEX, nil, 0xE0)
f.cpc_proxy_link_rsv = ProtoField.uint8 ("gw_2026.cproxy_cnf.proxy_link_rsv", TA("保留(代理TEI高位)", "Reserved (proxy TEI high)"), base.HEX, nil, 0xF0)
f.cpc_rsv = ProtoField.bytes ("gw_2026.cproxy_cnf.rsv", TA("保留(18-19)", "Reserved (18-19)"), base.NONE)
f.ncb_tei_rsv = ProtoField.uint8 ("gw_2026.beacon.ncb.tei_rsv", TA("保留(TEI高位)", "Reserved (TEI high)"), base.HEX, nil, 0xF0)
f.csma_slot_rsv = ProtoField.uint8 ("gw_2026.beacon.csma.slot_rsv", TA("保留(时隙相线高位)", "Reserved (slot high)"), base.HEX, nil, 0xFC)
f.cpc_total_pkgs = ProtoField.uint8 ("gw_2026.cproxy_cnf.total_pkgs", TA("总分包数", "Total Packages"), base.DEC)
f.cpc_pkg_idx = ProtoField.uint8 ("gw_2026.cproxy_cnf.pkg_idx", TA("分包序号", "Package Index"), base.DEC)
f.cpc_sta_tei = ProtoField.uint16 ("gw_2026.cproxy_cnf.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)
f.cpc_link_type = ProtoField.uint8 ("gw_2026.cproxy_cnf.link_type", TA("链路类型", "Link Type"), base.DEC, link_type_vals, 0x10)
f.cpc_proxy_tei = ProtoField.uint16 ("gw_2026.cproxy_cnf.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.cpc_e2e_seq = ProtoField.uint32 ("gw_2026.cproxy_cnf.e2e_seq", TA("端到端序列号", "End-to-End Sequence Number"), base.DEC)
f.cpc_path_seq = ProtoField.uint32 ("gw_2026.cproxy_cnf.path_seq", TA("路径序号", "Path Sequence Number"), base.DEC)
f.cpc_child_cnt = ProtoField.uint16 ("gw_2026.cproxy_cnf.child_cnt", TA("子站点数", "Child STA Count"), base.DEC)
f.cpc_child_tei = ProtoField.uint16 ("gw_2026.cproxy_cnf.child_tei", TA("子站点TEI", "Child STA TEI"), base.DEC)

-- 代理变更确认位图版 (表53)
f.cpb_result = ProtoField.uint8 ("gw_2026.cproxy_bmp.result", TA("结果", "Result"), base.DEC)
f.cpb_bitmap_size = ProtoField.uint16 ("gw_2026.cproxy_bmp.bitmap_size", TA("位图大小", "Bitmap Size"), base.DEC)
f.cpb_sta_tei = ProtoField.uint16 ("gw_2026.cproxy_bmp.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)
f.cpb_link_type = ProtoField.uint8 ("gw_2026.cproxy_bmp.link_type", TA("链路类型", "Link Type"), base.DEC, link_type_vals, 0x10)
f.cpb_proxy_tei = ProtoField.uint16 ("gw_2026.cproxy_bmp.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.cpb_e2e_seq = ProtoField.uint32 ("gw_2026.cproxy_bmp.e2e_seq", TA("端到端序列号", "End-to-End Sequence Number"), base.DEC)
f.cpb_path_seq = ProtoField.uint32 ("gw_2026.cproxy_bmp.path_seq", TA("路径序号", "Path Sequence Number"), base.DEC)
f.cpb_child_bmp = ProtoField.bytes ("gw_2026.cproxy_bmp.child_bmp", TA("子站点位图", "Child STA Bitmap"), base.NONE)

-- 离线指示 (表54-55)
f.li_reason = ProtoField.uint16 ("gw_2026.leave.reason", TA("原因", "Reason"), base.DEC, leave_reason_vals)
f.li_sta_cnt = ProtoField.uint16 ("gw_2026.leave.sta_cnt", TA("站点总数", "STA Count"), base.DEC)
f.li_delay = ProtoField.uint16 ("gw_2026.leave.delay", TA("延迟时间", "Delay Time"), base.DEC)
f.li_sta_mac = ProtoField.ether ("gw_2026.leave.sta_mac", TA("站点MAC地址", "STA MAC Address"))

-- 心跳检测 (表56)
f.hb_ostei = ProtoField.uint16 ("gw_2026.hb.ostei", TA("原始源TEI", "Original Source TEI"), base.DEC)
f.hb_max_disc_tei = ProtoField.uint16 ("gw_2026.hb.max_disc_tei", TA("发现站点数最大的站点TEI", "Max Discovery STA TEI"), base.DEC)
f.hb_max_disc_cnt = ProtoField.uint16 ("gw_2026.hb.max_disc_cnt", TA("最大的发现站点数", "Max Discovery STA Count"), base.DEC)
f.hb_bitmap_size = ProtoField.uint16 ("gw_2026.hb.bitmap_size", TA("位图大小", "Bitmap Size"), base.DEC)
f.hb_disc_bmp = ProtoField.bytes ("gw_2026.hb.disc_bmp", TA("发现站点位图", "Discovery STA Bitmap"), base.NONE)

-- 发现列表 (表57, 无线 表85)
f.dl_tei = ProtoField.uint16 ("gw_2026.dl.tei", TA("TEI", "TEI"), base.DEC)
f.dl_proxy_tei = ProtoField.uint16 ("gw_2026.dl.proxy_tei", TA("代理TEI", "Proxy TEI"), base.DEC)
f.dl_role = ProtoField.uint8 ("gw_2026.dl.role", TA("角色", "Role"), base.DEC, role_vals, 0x0F)
f.dl_level = ProtoField.uint8 ("gw_2026.dl.level", TA("层级", "Level"), base.DEC, nil, 0xF0)
f.dl_mac = ProtoField.ether ("gw_2026.dl.mac", TA("MAC地址", "MAC Address"))
f.dl_cco_mac = ProtoField.ether ("gw_2026.dl.cco_mac", TA("CCO MAC地址", "CCO MAC Address"))
f.dl_phase = ProtoField.uint8 ("gw_2026.dl.phase", TA("相线", "Line"), base.DEC, nil, 0x3F)
f.dl_proxy_qual = ProtoField.uint8 ("gw_2026.dl.proxy_qual", TA("代理站点信道质量", "Proxy Channel Quality"), base.DEC)
f.dl_proxy_rate = ProtoField.uint8 ("gw_2026.dl.proxy_rate", TA("代理站点通信成功率", "Proxy Comm Rate"), base.DEC)
f.dl_proxy_dl_rate = ProtoField.uint8 ("gw_2026.dl.proxy_dl_rate", TA("代理站点下行通信成功率", "Proxy Downlink Comm Rate"), base.DEC)
f.dl_sta_cnt = ProtoField.uint16 ("gw_2026.dl.sta_cnt", TA("站点总数", "STA Count"), base.DEC)
f.dl_send_cnt = ProtoField.uint8 ("gw_2026.dl.send_cnt", TA("发送发现列表报文个数", "Discovery List TX Count"), base.DEC)
f.dl_up_route_cnt = ProtoField.uint8 ("gw_2026.dl.up_route_cnt", TA("上行路由条目总数", "Uplink Route Entry Count"), base.DEC)
f.dl_route_remain = ProtoField.uint16 ("gw_2026.dl.route_remain", TA("路由周期到期剩余时间", "Route Period Remaining"), base.DEC)
f.dl_bitmap_size = ProtoField.uint16 ("gw_2026.dl.bitmap_size", TA("位图大小", "Bitmap Size"), base.DEC)
f.dl_min_rate = ProtoField.uint8 ("gw_2026.dl.min_rate", TA("最小通信成功率", "Min Comm Rate"), base.DEC)
f.dl_next_hop_tei = ProtoField.uint16 ("gw_2026.dl.next_hop_tei", TA("下一跳站点TEI", "Next Hop STA TEI"), base.DEC)
f.dl_route_type = ProtoField.uint8 ("gw_2026.dl.route_type", TA("路由类型", "Route Type"), base.DEC, route_type_vals, 0xF0)
f.dl_disc_bmp = ProtoField.bytes ("gw_2026.dl.disc_bmp", TA("发现站点列表位图", "Discovery STA List Bitmap"), base.NONE)
f.dl_rcv_cnt = ProtoField.uint8 ("gw_2026.dl.rcv_cnt", TA("接收发现列表数", "Received Discovery List Count"), base.DEC)
f.dl_rcv_item = ProtoField.string ("gw_2026.dl.rcv_item", TA("接收发现列表数(按TEI)", "Received Discovery List Count (by TEI)"))

-- 通信成功率上报 (表72-73)
f.sr_tei = ProtoField.uint16 ("gw_2026.sr.tei", TA("TEI", "TEI"), base.DEC)
f.sr_sta_cnt = ProtoField.uint16 ("gw_2026.sr.sta_cnt", TA("站点总数", "STA Count"), base.DEC)
f.sr_sta_tei = ProtoField.uint16 ("gw_2026.sr.sta_tei", TA("站点TEI", "STA TEI"), base.DEC)
f.sr_down_rate = ProtoField.uint8 ("gw_2026.sr.down_rate", TA("下行通信成功率", "Downlink Comm Rate"), base.DEC)
f.sr_up_rate = ProtoField.uint8 ("gw_2026.sr.up_rate", TA("上行通信成功率", "Uplink Comm Rate"), base.DEC)

-- 网络冲突上报 (表74-75)
f.ncr_cco_mac = ProtoField.ether ("gw_2026.ncr.cco_mac", TA("CCO MAC地址", "CCO MAC Address"))
f.ncr_nbr_cnt = ProtoField.uint8 ("gw_2026.ncr.nbr_cnt", TA("邻居网络个数", "Neighbor Network Count"), base.DEC)
f.ncr_nid_width = ProtoField.uint8 ("gw_2026.ncr.nid_width", TA("网络号字节宽度", "Network ID Byte Width"), base.DEC)
f.ncr_nbr_nid = ProtoField.uint24 ("gw_2026.ncr.nbr_nid", TA("邻居网络号", "Neighbor Network ID"), base.HEX)

-- 过零NTB采集指示 (表76-78)
f.zc_tei = ProtoField.uint16 ("gw_2026.zc.tei", TA("TEI", "TEI"), base.DEC)
f.zc_tei_rsv = ProtoField.uint8 ("gw_2026.zc.tei_rsv", TA("保留(4bit)", "Reserved (4bit)"), base.HEX)
f.zc_collect_site = ProtoField.uint8 ("gw_2026.zc.collect_site", TA("采集站点", "Collection Site"), base.DEC, collect_site_vals)
f.zc_collect_period = ProtoField.uint8 ("gw_2026.zc.collect_period", TA("采集周期", "Collection Period"), base.DEC, collect_period_vals)
f.zc_collect_cnt = ProtoField.uint8 ("gw_2026.zc.collect_cnt", TA("采集数量", "Collection Count"), base.DEC)

-- 过零NTB上报 (表79-80)
f.zr_tei = ProtoField.uint16 ("gw_2026.zr.tei", TA("TEI", "TEI"), base.DEC)
f.zr_tei_rsv = ProtoField.uint8 ("gw_2026.zr.tei_rsv", TA("保留(2bit)", "Reserved (2bit)"), base.HEX)
f.zr_edge = ProtoField.uint8("gw_2026.zr.edge", TA("沿信息", "Edge"), base.DEC, {
    [0] = T("保留", "Reserved"), [1] = T("上升沿", "Rising edge"),
    [2] = T("下降沿", "Falling edge"), [3] = T("保留", "Reserved"),
})
f.zr_total_cnt = ProtoField.uint8 ("gw_2026.zr.total_cnt", TA("告知总数量", "Notified Total Count"), base.DEC)
f.zr_ph1_cnt = ProtoField.uint8 ("gw_2026.zr.ph1_cnt", TA("相线1差值告知数量", "Line 1 Diff Report Count"), base.DEC)
f.zr_ph2_cnt = ProtoField.uint8 ("gw_2026.zr.ph2_cnt", TA("相线2差值告知数量", "Line 2 Diff Report Count"), base.DEC)
f.zr_ph3_cnt = ProtoField.uint8 ("gw_2026.zr.ph3_cnt", TA("相线3差值告知数量", "Line 3 Diff Report Count"), base.DEC)
f.zr_base_ntb = ProtoField.uint32 ("gw_2026.zr.base_ntb", TA("基准NTB", "Base NTB"), base.DEC)
f.zr_ph1_diff = ProtoField.uint16 ("gw_2026.zr.ph1_diff", TA("相线1过零NTB差值", "Line 1 Zero-Cross NTB Diff"), base.DEC)
f.zr_ph2_diff = ProtoField.uint16 ("gw_2026.zr.ph2_diff", TA("相线2过零NTB差值", "Line 2 Zero-Cross NTB Diff"), base.DEC)
f.zr_ph3_diff = ProtoField.uint16 ("gw_2026.zr.ph3_diff", TA("相线3过零NTB差值", "Line 3 Zero-Cross NTB Diff"), base.DEC)

-- 网络诊断 (表81-82)
f.diag_vendor_id = ProtoField.uint16 ("gw_2026.diag.vendor_id", TA("芯片厂商ID", "Chip Vendor ID"), base.HEX, chip_vendor_vals)
f.diag_custom = ProtoField.bytes ("gw_2026.diag.custom", TA("厂家自定义", "Vendor Custom"), base.NONE)

-- 路由请求 (1.0 旧路由族,0x0050 保留)
f.rreq_version = ProtoField.uint8 ("gw_2026.rreq.version", TA("版本", "Version"), base.DEC)
f.rreq_seq = ProtoField.uint32 ("gw_2026.rreq.seq", TA("路由请求序列号", "Route Request Sequence Number"), base.HEX)
f.rreq_path_pref = ProtoField.bool ("gw_2026.rreq.path_pref", TA("路径优选标志", "Path Preference Flag"), 8, nil, 0x10)
f.rreq_payload_type = ProtoField.uint8 ("gw_2026.rreq.payload_type", TA("负载数据类型", "Payload Data Type"), base.DEC, payload_type_vals, 0x0F)
f.rreq_payload_len = ProtoField.uint8 ("gw_2026.rreq.payload_len", TA("负载数据长度", "Payload Data Length"), base.DEC)

-- 路由回复 (1.0 旧路由族,0x0051 保留)
f.rrep_version = ProtoField.uint8 ("gw_2026.rrep.version", TA("版本", "Version"), base.DEC)
f.rrep_seq = ProtoField.uint32 ("gw_2026.rrep.seq", TA("路由请求序列号", "Route Request Sequence Number"), base.HEX)
f.rrep_payload_type = ProtoField.uint8 ("gw_2026.rrep.payload_type", TA("负载数据类型", "Payload Data Type"), base.DEC, payload_type_vals, 0x0F)
f.rrep_payload_len = ProtoField.uint8 ("gw_2026.rrep.payload_len", TA("负载数据长度", "Payload Data Length"), base.DEC)

-- 路由错误 (1.0 旧路由族,0x0052 保留)
f.rerr_version = ProtoField.uint8 ("gw_2026.rerr.version", TA("版本", "Version"), base.DEC)
f.rerr_seq = ProtoField.uint32 ("gw_2026.rerr.seq", TA("路由请求序列号", "Route Request Sequence Number"), base.HEX)
f.rerr_unreach_cnt = ProtoField.uint8 ("gw_2026.rerr.unreach_cnt", TA("不可达站点数量", "Unreachable STA Count"), base.DEC)
f.rerr_unreach_tei = ProtoField.uint16 ("gw_2026.rerr.unreach_tei", TA("不可达站点TEI", "Unreachable STA TEI"), base.DEC)

-- 路由应答 (1.0 旧路由族,0x0053 保留)
f.rack_version = ProtoField.uint8 ("gw_2026.rack.version", TA("版本", "Version"), base.DEC)
f.rack_seq = ProtoField.uint32 ("gw_2026.rack.seq", TA("路由请求序列号", "Route Request Sequence Number"), base.HEX)

-- 链路确认请求 (1.0 旧路由族,0x0054 保留)
f.lcreq_version = ProtoField.uint8 ("gw_2026.lcreq.version", TA("版本", "Version"), base.DEC)
f.lcreq_seq = ProtoField.uint32 ("gw_2026.lcreq.seq", TA("路由请求序列号", "Route Request Sequence Number"), base.HEX)
f.lcreq_sta_cnt = ProtoField.uint8 ("gw_2026.lcreq.sta_cnt", TA("确认站点数量", "Confirm STA Count"), base.DEC)
f.lcreq_sta_tei = ProtoField.uint16 ("gw_2026.lcreq.sta_tei", TA("确认站点TEI", "Confirm STA TEI"), base.DEC)

-- 链路确认回应 (1.0 旧路由族,0x0055 保留)
f.lcrsp_version = ProtoField.uint8 ("gw_2026.lcrsp.version", TA("版本", "Version"), base.DEC)
f.lcrsp_level = ProtoField.uint8 ("gw_2026.lcrsp.level", TA("层级", "Level"), base.DEC)
f.lcrsp_chan_qual = ProtoField.uint8 ("gw_2026.lcrsp.chan_qual", TA("信道质量", "Channel Quality"), base.DEC)
f.lcrsp_path_pref = ProtoField.bool ("gw_2026.lcrsp.path_pref", TA("路径优选标志", "Path Preference Flag"), 8, nil, 0x01)
f.lcrsp_seq = ProtoField.uint32 ("gw_2026.lcrsp.seq", TA("路由请求序列号", "Route Request Sequence Number"), base.HEX)

-- 无线信道冲突上报 (表83-84)
f.rfccr_cco_mac = ProtoField.ether ("gw_2026.rfccr.cco_mac", TA("CCO MAC地址", "CCO MAC Address"))
-- HDC 2.0 新增 MMe 报文体字段(表98-106)
f.mme_bl_src_tei = ProtoField.uint16 ("gw_2026.mme.bl.src_tei", TA("源 TEI", "Source TEI"), base.DEC)
f.mme_bl_dst_tei = ProtoField.uint16 ("gw_2026.mme.bl.dst_tei", TA("目的 TEI", "Destination TEI"), base.DEC)
f.mme_bl_param = ProtoField.uint8 ("gw_2026.mme.bl.param", TA("子载波分组大小/拒绝原因", "Subcarrier Group Size / Reject Reason"), base.DEC)
f.mme_bl_subc_group = ProtoField.uint8 ("gw_2026.mme.bl.subc_group", TA("子载波分组大小", "Subcarrier Group Size"), base.DEC, nil, 0x03)
-- 表98 训练序列频段标识(3bit,8 档 0-7;7 为保留)
local train_band_vals = {
    [0] = T("1.953~11.96 MHz", "1.953~11.96 MHz"),
    [1] = T("2.441~5.615 MHz", "2.441~5.615 MHz"),
    [2] = T("0.781~2.930 MHz", "0.781~2.930 MHz"),
    [3] = T("保留", "Reserved"),
    [4] = T("0.781~5.615 MHz", "0.781~5.615 MHz"),
    [5] = T("0.781~11.96 MHz", "0.781~11.96 MHz"),
    [6] = T("6.08~11.962 MHz", "6.08~11.962 MHz"),
    [7] = T("保留", "Reserved"),
}
f.mme_bl_train_band = ProtoField.uint8 ("gw_2026.mme.bl.train_band", TA("训练序列频段标识", "Training Sequence Frequency Band"), base.DEC, train_band_vals, 0x1C)
f.mme_bl_rsv = ProtoField.uint8 ("gw_2026.mme.bl.rsv", TA("保留", "Reserved"), base.HEX, nil, 0xE0)
f.mme_grp_rsv = ProtoField.bytes ("gw_2026.mme.grp.rsv", TA("保留(64bit)", "Reserved (64bit)"), base.NONE)
f.mme_grp_num = ProtoField.uint8 ("gw_2026.mme.grp.num", TA("邻居个数(含本站)", "Neighbour Count (incl. self)"), base.DEC)
f.mme_grp_tei = ProtoField.uint16 ("gw_2026.mme.grp.tei", TA("邻居 TEI", "Neighbour TEI"), base.DEC)
f.mme_grp_type = ProtoField.uint8 ("gw_2026.mme.grp.type", TA("类型", "Type"), base.DEC, {
    [0] = T("组成员", "Group member"), [1] = T("候选组代理", "Candidate group proxy"),
}, nil)
f.mme_grp_qplc = ProtoField.uint8 ("gw_2026.mme.grp.qplc", TA("载波信道质量", "PLC Channel Quality"), base.DEC)
f.mme_grp_qrf = ProtoField.uint8 ("gw_2026.mme.grp.qrf", TA("无线信道质量", "RF Channel Quality"), base.DEC)
f.mme_gc_proxy_tei = ProtoField.uint32 ("gw_2026.mme.gc.proxy_tei", TA("组代理 TEI(24bit)", "Group Proxy TEI (24bit)"), base.DEC)
f.mme_gc_rsv = ProtoField.bytes ("gw_2026.mme.gc.rsv", TA("保留(40bit)", "Reserved (40bit)"), base.NONE)
f.mme_gc_num = ProtoField.uint8 ("gw_2026.mme.gc.num", TA("组员个数", "Member Count"), base.DEC)
f.mme_gc_tei = ProtoField.uint16 ("gw_2026.mme.gc.tei", TA("组员 TEI", "Member TEI"), base.DEC)
f.rfccr_nbr_cnt = ProtoField.uint8 ("gw_2026.rfccr.nbr_cnt", TA("邻居网络个数", "Neighbor Network Count"), base.DEC)
f.rfccr_nbr_ch = ProtoField.uint8 ("gw_2026.rfccr.nbr_ch", TA("冲突信道号", "Conflict Channel Number"), base.DEC)
f.rfccr_nbr_opt = ProtoField.uint8 ("gw_2026.rfccr.nbr_opt", TA("Option模式", "Option Mode"), base.DEC)

-- 无线发现列表 (表85-97)
f.rfdl_sta_mac = ProtoField.ether ("gw_2026.rfdl.sta_mac", TA("站点MAC地址", "STA MAC Address"))
f.rfdl_seq = ProtoField.uint8 ("gw_2026.rfdl.seq", TA("统计序号", "Statistics Sequence Number"), base.DEC)
f.rfdl_ie_type = ProtoField.uint8 ("gw_2026.rfdl.ie.type", TA("信息单元类型", "Information Element Type"), base.DEC, ie_type_vals, 0x7F)
f.rfdl_ie_ltype = ProtoField.uint8 ("gw_2026.rfdl.ie.ltype", TA("长度类型", "Length Type"), base.DEC, len_type_vals, 0x80)
f.rfdl_ie_len = ProtoField.uint16 ("gw_2026.rfdl.ie.len", TA("信息单元长度", "Information Element Length"), base.DEC)
f.rfdl_ie_data = ProtoField.bytes ("gw_2026.rfdl.ie.data", TA("信息单元内容", "Information Element Content"), base.NONE)
-- HDC 2.0 RFDL IE 内容逐字段(表86 站点属性 / 表87 站点路由 / 表88 非位图 / 表96 位图)
f.rfdl_attr_cco_mac = ProtoField.ether ("gw_2026.rfdl.attr.cco_mac", TA("CCO MAC 地址", "CCO MAC Address"))
f.rfdl_attr_proxy_tei = ProtoField.uint16 ("gw_2026.rfdl.attr.proxy_tei", TA("代理 TEI", "Proxy TEI"), base.DEC)
f.rfdl_attr_role = ProtoField.uint8 ("gw_2026.rfdl.attr.role", TA("角色", "Role"), base.DEC, role_vals, 0xF0)
f.rfdl_attr_level = ProtoField.uint8 ("gw_2026.rfdl.attr.level", TA("层级", "Level"), base.DEC, nil, 0x0F)
f.rfdl_attr_rfhop = ProtoField.uint8 ("gw_2026.rfdl.attr.rf_hop", TA("链路 RF 跳数", "RF Hop Count"), base.DEC, nil, 0xF0)
f.rfdl_attr_up_rate = ProtoField.uint8 ("gw_2026.rfdl.attr.up_rate", TA("代理上行接收率", "Proxy Up Rate"), base.DEC)
f.rfdl_attr_down_rate = ProtoField.uint8 ("gw_2026.rfdl.attr.down_rate", TA("代理下行接收率", "Proxy Down Rate"), base.DEC)
f.rfdl_attr_min_rate = ProtoField.uint8 ("gw_2026.rfdl.attr.min_rate", TA("链路最小接收率", "Min Link Rate"), base.DEC)
f.rfdl_attr_period = ProtoField.uint8 ("gw_2026.rfdl.attr.period", TA("无线发现列表周期", "RFDL Period"), base.DEC)
f.rfdl_attr_aging = ProtoField.uint8 ("gw_2026.rfdl.attr.aging", TA("接收率老化周期个数", "Rate Aging Cycles"), base.DEC)
-- 表58 载波发现列表站点属性(23B)
f.rfdl_attr_tei = ProtoField.uint16 ("gw_2026.rfdl.attr.tei", TA("发送站点 TEI", "STA TEI"), base.DEC)
f.rfdl_attr_carrier_role = ProtoField.uint8 ("gw_2026.rfdl.attr.carrier_role", TA("角色", "Role"), base.DEC, role_vals, 0x0F)
f.rfdl_attr_carrier_level = ProtoField.uint8 ("gw_2026.rfdl.attr.carrier_level", TA("层级", "Level"), base.DEC, nil, 0xF0)
f.rfdl_attr_phase = ProtoField.uint8 ("gw_2026.rfdl.attr.phase", TA("相线", "Phase"), base.DEC, nil, 0x3F)
f.rfdl_attr_ch_quality = ProtoField.uint8 ("gw_2026.rfdl.attr.ch_quality", TA("代理站点信道质量", "Proxy Channel Quality"), base.DEC)
f.rfdl_attr_comm_rate = ProtoField.uint8 ("gw_2026.rfdl.attr.comm_rate", TA("代理站点通信成功率", "Proxy Comm Rate"), base.DEC)
f.rfdl_attr_down_comm_rate = ProtoField.uint8 ("gw_2026.rfdl.attr.down_comm_rate", TA("代理站点下行通信成功率", "Proxy Down Comm Rate"), base.DEC)
f.rfdl_attr_remain_time = ProtoField.uint16 ("gw_2026.rfdl.attr.remain_time", TA("路由周期到期剩余时间", "Route Remain Time"), base.DEC)
f.rfdl_attr_min_comm_rate = ProtoField.uint8 ("gw_2026.rfdl.attr.min_comm_rate", TA("最小通信成功率", "Min Comm Rate"), base.DEC)
f.rfdl_attr_discover_period = ProtoField.uint8 ("gw_2026.rfdl.attr.discover_period", TA("发现列表周期", "Discover Period"), base.DEC)
f.rfdl_attr_brusnr = ProtoField.uint32 ("gw_2026.rfdl.attr.brusnr", TA("代理BRUSNR信息", "Proxy BRU SNR"), base.DEC)
f.rfdl_route_tei = ProtoField.uint16 ("gw_2026.rfdl.route.tei", TA("下一跳 TEI", "Next-hop TEI"), base.DEC)
f.rfdl_route_type = ProtoField.uint8 ("gw_2026.rfdl.route.type", TA("路由类型", "Route Type"), base.DEC, route_type_vals, 0xF0)
f.rfdl_combo = ProtoField.uint8 ("gw_2026.rfdl.combo", TA("信道信息组合类型", "Channel Info Combo Type"), base.DEC, nil, 0x0F)
f.rfdl_nbr_tei = ProtoField.uint16 ("gw_2026.rfdl.nbr.tei", TA("邻居 TEI", "Neighbor TEI"), base.DEC)
f.rfdl_nbr_rate = ProtoField.uint16 ("gw_2026.rfdl.nbr.rate", TA("接收率", "Receive Rate"), base.DEC)
f.rfdl_nbr_snr = ProtoField.uint16 ("gw_2026.rfdl.nbr.snr", TA("平均信噪比", "Average SNR"), base.DEC)
f.rfdl_nbr_rssi = ProtoField.uint16 ("gw_2026.rfdl.nbr.rssi", TA("信号强度", "Signal Strength"), base.DEC)
f.rfdl_nbr_brusnr = ProtoField.uint32 ("gw_2026.rfdl.nbr.brusnr", TA("BRU SNR(32bit,8×4bit)", "BRU SNR (32bit, 8×4bit)"), base.HEX)
f.rfdl_grp_tei = ProtoField.uint16 ("gw_2026.rfdl.grp.tei", TA("位图起始 TEI", "Bitmap Start TEI"), base.DEC)
f.rfdl_grp_size = ProtoField.uint8 ("gw_2026.rfdl.grp.size", TA("位图大小", "Bitmap Size"), base.DEC)
f.rfdl_grp_bitmap = ProtoField.bytes ("gw_2026.rfdl.grp.bitmap", TA("位图", "Bitmap"), base.NONE)
-- HDC 2.0 信道评估参数更新报文(表100-102, 管理消息0x0015)
f.ce_bru_valid = ProtoField.uint8 ("gw_2026.ce.bru_valid", TA("BRUSNR 有效标志", "BRUSNR Valid Flag"), base.DEC, nil, 0x01)
f.ce_sat_len = ProtoField.uint8 ("gw_2026.ce.sat_len", TA("SAT 配置长度", "SAT Config Length"), base.DEC, nil, 0xFE)
f.ce_bru_snr = ProtoField.uint32 ("gw_2026.ce.bru_snr", TA("BRU SNR 信息表(32bit)", "BRU SNR Table (32bit)"), base.HEX)
f.ce_sat_id = ProtoField.uint8 ("gw_2026.ce.sat_id", TA("SAT ID", "SAT ID"), base.DEC, nil, 0x01)
f.ce_sat_mode = ProtoField.uint8 ("gw_2026.ce.sat_mode", TA("SAT 模式", "SAT Mode"), base.DEC, {
    [0] = T("子载波选择表", "Subcarrier Select Table"), [1] = T("比特加载表", "Bit Loading Table"),
}, 0x02)
f.ce_grp_size = ProtoField.uint8 ("gw_2026.ce.grp_size", TA("单子载波组大小", "Subcarrier Group Size"), base.DEC, nil, 0x0C)
f.ce_tmi = ProtoField.uint8 ("gw_2026.ce.tmi", TA("载荷调制参数", "Payload Mod Param"), base.DEC)
f.ce_gain = ProtoField.uint8 ("gw_2026.ce.gain", TA("数据载荷增益", "Data Payload Gain"), base.DEC, nil, 0xF0)
f.ce_table = ProtoField.bytes ("gw_2026.ce.table", TA("SAT 表", "SAT Table"), base.NONE)

-- 应用层报文 APP_BASE (msdu_type=48, 表 报文ID)
f.app_port = ProtoField.uint8 ("gw_2026.app.port", TA("端口号 [8b]", "Port Number [8b]"), base.HEX, app_port_vals)
-- 报文ID 按 HDC2.0-4.3 表1 为 16bit 整值(含高4bit安全机制), 过滤器 gw_2026.app.packet_id == 0x2004 可直接用;
-- 低 12bit 业务 ID 与高 4bit 安全机制另设子字段
f.app_packet_id = ProtoField.uint16 ("gw_2026.app.packet_id", TA("报文ID [16b]", "Packet ID [16b]"), base.HEX)
f.app_business_id = ProtoField.uint16 ("gw_2026.app.business_id", TA("业务报文ID(PacketID低12bit) [12b]", "Business Packet ID (PacketID Low 12 Bits) [12b]"), base.HEX, app_packet_id_vals)
f.app_version = ProtoField.uint8 ("gw_2026.app.version", TA("协议版本号 [6b]", "Protocol Version [6b]"), base.DEC, nil, 0x3F)
-- 报文头长度 6bit 跨 byte0 bit6-7 + byte1 bit0-3:按 2 字节小端取值,掩码 0x0FC0(bit6-11)
f.app_hdr_len = ProtoField.uint16("gw_2026.app.hdr_len", TA("报文头长度 [6b]", "Header Length [6b]"), base.DEC, nil, 0x0FC0)
-- 应用层报文头 byte1 高 4 位(HDC2.0-4.3 各报文格式表):保留/方向位/确认位/数据压缩标志按表区分
f.app_dir_bit = ProtoField.uint8 ("gw_2026.app.dir_bit", TA("方向位 [1b](byte1 bit4)", "Direction Bit [1b] (byte1 bit4)"), base.DEC, app_dir_vals, 0x10)
f.app_ack_bit = ProtoField.uint8 ("gw_2026.app.ack_bit", TA("确认位 [1b](byte1 bit5)", "Ack Bit [1b] (byte1 bit5)"), base.DEC, app_ack_vals, 0x20)
f.app_byte1_rsv4 = ProtoField.uint8 ("gw_2026.app.byte1_rsv4", "RSV0 [4b]", base.DEC, nil, 0xF0)
f.app_byte1_rsv3 = ProtoField.uint8 ("gw_2026.app.byte1_rsv3", "RSV0 [3b]", base.DEC, nil, 0xE0)
f.app_byte1_rsv2 = ProtoField.uint8 ("gw_2026.app.byte1_rsv2", "RSV0 [2b]", base.DEC, nil, 0xC0)
f.app_up_fmt = ProtoField.string ("gw_2026.app.up_fmt", TA("上行报文格式", "Uplink Format"))
-- 应用层截断节点:与 C++ add_truncated_node 同口径(仅上行确认短帧补,见应用层入口)
f.app_truncated = ProtoField.string ("gw_2026.app.truncated", TA("(消息截断)", "(Message truncated)"), base.ASCII)
f.app_crc16 = ProtoField.uint16 ("gw_2026.app.crc16", TA("CRC16校验 [MODBUS]", "CRC16 Check [MODBUS]"), base.HEX)
f.app_crc16_calc = ProtoField.uint16 ("gw_2026.app.crc16_calc", TA("CRC16 计算值", "CRC16 Calculated"), base.HEX)
f.app_crc16_ok = ProtoField.bool ("gw_2026.app.crc16_ok", TA("CRC16 校验通过", "CRC16 Check Passed"), 8, nil, 0x01)
f.app_comp_flag = ProtoField.uint8 ("gw_2026.app.comp_flag", TA("数据压缩标志 [3b](byte1 bit5-7)", "Data Compression Flag [3b] (byte1 bit5-7)"), base.DEC, app_comp_vals, 0xE0)
f.app_security = ProtoField.uint8 ("gw_2026.app.security", TA("安全机制(PacketID高4bit) [4b]", "Security Mechanism (PacketID High 4 Bits) [4b]"), base.HEX, app_security_vals)
f.app_ctrl_word = ProtoField.uint8 ("gw_2026.app.ctrl_word", TA("报文控制字 [8b]", "Packet Control Word [8b]"), base.HEX)
f.app_payload = ProtoField.bytes ("gw_2026.app.payload", TA("应用层载荷(Payload)", "Application Payload"), base.NONE)
-- 应用层按规约解析节点(HDC2.0-4.3 §5.2-§5.12,app_spec_decode):
-- 字段节点用通用 string 字段 + set_text("名: 值"),纯分组节点用 app_spec_group(无对应字节)
f.app_spec_item = ProtoField.string ("gw_2026.app.spec_item", TA("应用层字段", "Application Field"))
f.app_spec_group = ProtoField.string ("gw_2026.app.spec_group", TA("应用层字段组", "Application Field Group"))


-- 位图逐字节解析节点 (string, 承载 "值 (TEI列表)" 文本)
f.bmp_byte = ProtoField.string ("gw_2026.bmp.byte", TA("位图字节", "Bitmap Byte"))

gw.fields = {
    f.ent_target_option, f.ent_target_rsv,
    f.sof_plc_bcast, f.sof_plc_retrans, f.sof_plc_encrypt,
    f.coord_option, f.coord_rsv10, f.beacon_disc_tf_en, f.beacon_rsv14, f.beacon_stat_seq,
    f.beacon_spread_en, f.beacon_net_count, f.beacon_multi_rsv, f.beacon_net_id,
    f.beacon_net_cco, f.beacon_net_band, f.beacon_net_alt_band, f.zr_edge,
    f.fc_dt, f.fc_net_type, f.fc_nid, f.fc_nid_rsv, f.fc_vf, f.fc_std_ver, f.fc_fccs,
    f.fc_fccs_calc, f.fc_fccs_ok,
    f.pb_seq, f.pb_sof, f.pb_eof, f.pb_pbcs, f.pb_size, f.pb_crc_ok, f.pb_crc_calc,
    f.pb_body, f.pb_padding,
    f.beacon_bts, f.beacon_bts_sec, f.beacon_src_tei, f.beacon_div_mode,
    f.beacon_symbol_cnt, f.beacon_phase, f.beacon_type, f.beacon_net_cplt,
    f.beacon_rf_option, f.beacon_mech_state, f.beacon_disc_en, f.beacon_rsv13,
    f.beacon_cal_sec, f.beacon_cal_ntb, f.beacon_sw_target, f.beacon_sw_ntb, f.beacon_proxy_cnt, f.beacon_proxy_tei,
    f.beacon_simple, f.beacon_start_assoc, f.beacon_use_flag, f.beacon_net_seq,
    f.beacon_cco_mac, f.beacon_bpc, f.beacon_rf_ch, f.beacon_entry_cnt, f.beacon_bpcs,
    f.beacon_bpcs_calc, f.beacon_bpcs_ok,
    f.beacon_ent_type, f.beacon_ent_len, f.beacon_ent_data,
    f.ent_tei, f.ent_proxy_tei, f.ent_path_rate, f.ent_sta_mac, f.ent_role,
    f.ent_level, f.ent_proxy_qual, f.ent_phase, f.ent_rf_hop,
    f.ent_route_period, f.ent_route_remain, f.ent_disc_list_period, f.ent_rate_age_cnt,
    f.ent_target_band, f.ent_band_remain,
    f.ent_nc_beacon_cnt, f.ent_c_beacon_cnt, f.ent_csma_phase_cnt,
    f.ent_proxy_beacon_cnt, f.ent_beacon_slot_len, f.ent_csma_slice_len,
    f.ent_bcsma_phase_cnt, f.ent_bcsma_lid,
    f.ent_bp_start_ntb, f.ent_bp_len, f.ent_rf_beacon_len,
    f.ent_ncb_tei, f.ent_ncb_type, f.ent_ncb_rf_flag,
    f.ent_csma_len, f.ent_csma_phase, f.ent_bcsma_len, f.ent_bcsma_phase,
    f.ent_rf_dl_period, f.ent_rf_age_cnt, f.ent_target_ch, f.ent_ch_remain,
    f.ent_sb_csma_start, f.ent_sb_csma_len,
    f.sof_src_tei, f.sof_dst_tei, f.sof_lid, f.sof_frame_len, f.sof_pb_count,
    f.sof_symbol_cnt, f.sof_bcast, f.sof_retrans, f.sof_encrypt,
    f.sof_div_mode, f.sof_div_ext, f.sof_pb_size, f.sof_mcs, f.sof_rsv, f.sof_rsv4,
    f.sof_frame_type, f.sof_tf_sym_pos, f.sof_tf_sym_num, f.sof_fl, f.sof_fl_rsv,
    f.sof_fch_sym_num, f.sof_mod_mode, f.sof_mod_param, f.sof_pb_code,
    f.sof_band, f.sof_gain, f.sof_load_table_id,
    f.sack_bru, f.sack_satid, f.sack_rx_pb_num, f.sack_rx_status,
    f.sof_subc_group, f.sof_train_band, f.sof_train_sym, f.sof_ext_dst,
    f.sof_sta_num, f.sof_pay_sym, f.sof_efc_sym, f.sof_st0_div,
    f.sof_st0_ru, f.sof_st0_band, f.sof_st0_tf, f.sof_rsv_b12,
    f.efc1_st_tei, f.efc1_st_ru, f.efc1_st_div, f.efc1_st_rsv,
    f.efd_st_tei, f.efd_st_sym, f.efd_st_band, f.efd_st_div, f.efd_st_rsv,
    f.sack15_pbn, f.sack15_status, f.sack15_src, f.sack15_dst, f.sack15_bru,
    f.sack_remain_sta, f.sack_rsv0, f.sack_rf_rsv, f.sack_rf_rsv8, f.sack_rsv1,
    f.mac_aggregate, f.mac_send_seq, f.mac_link_id,
    f.beacon_mcs, f.beacon_pbcode, f.beacon_rsv1, f.beacon_rsv_b11, f.beacon_vf_rsv2,
    f.sack_src_tei, f.sack_dst_tei,
    f.sack_chan_qual, f.sack_site_load, f.sack_ext_type,
    f.coord_duration, f.coord_bw_offset, f.coord_nbr_nid, f.coord_rf_ch,
    f.mac_version, f.mac_ostei, f.mac_odtei, f.mac_send_type,
    f.mac_retry_limit, f.mac_rsv0, f.mac_msdu_seq, f.mac_msdu_type, f.mac_msdu_len,
    f.mac_restart_cnt, f.mac_proxy_main, f.mac_route_total, f.mac_route_left,
    f.mac_bcast_dir, f.mac_path_repair, f.mac_addr_flag, f.mac_rsv1, f.mac_rsv2, f.mac_net_seq,
    f.mac_rsv3, f.mac_rsv4, f.mac_osmac, f.mac_odmac, f.mac_icv,
    f.mac_icv_calc, f.mac_icv_ok,
    f.media_phr_mcs, f.media_option, f.media_channel, f.media_is_rf,
    f.col_orig_dst, f.col_orig_src,
    f.rsvd, f.beacon_vf_rsv, f.coord_rsv,
    f.sh_version, f.sh_msgtype, f.sh_msdulen,
    f.sh_aggregate, f.sh_rsv1, f.sh_msdu_crc, f.sh_msdu_crc_ok,
    f.mgmt_mmtype, f.mgmt_resv,
    f.mme_bl_src_tei, f.mme_bl_dst_tei, f.mme_bl_param,
    f.mme_bl_subc_group, f.mme_bl_train_band, f.mme_bl_rsv,
    f.mme_grp_rsv, f.mme_grp_num, f.mme_grp_tei, f.mme_grp_type, f.mme_grp_qplc, f.mme_grp_qrf,
    f.mme_gc_proxy_tei, f.mme_gc_rsv, f.mme_gc_num, f.mme_gc_tei,
    f.ar_sta_mac, f.ar_proxy_tei, f.ar_link_type, f.ar_phase, f.ar_phase_alt1, f.ar_phase_alt2, f.ar_dev_type,
    f.ar_mac_type, f.ar_module, f.ar_assoc_rand, f.ar_vendor,
    f.ar_boot_reason, f.ar_boot_ver, f.ar_soft_ver,
    f.ar_ver_year, f.ar_ver_month, f.ar_ver_day,
    f.ar_vendor_code, f.ar_chip_code, f.ar_hard_rst, f.ar_soft_rst,
    f.ar_proxy_type, f.ar_e2e_seq, f.ar_mgmt_id,
    f.ac_sta_mac, f.ac_cco_mac, f.ac_result, f.ac_sta_level, f.ac_sta_tei,
    f.ac_link_type, f.ac_carrier_band, f.ac_proxy_tei, f.ac_total_pkgs,
    f.ac_pkg_idx, f.ac_assoc_rand, f.ac_reassoc_time, f.ac_e2e_seq,
    f.ac_path_seq, f.ac_direct_sta, f.ac_direct_proxy, f.ac_route_size,
    f.ac_route_sta_tei, f.ac_sta_link, f.ac_pco_tei, f.ac_pco_link,
    f.ac_pco_child_cnt, f.ac_pco_child_tei, f.ac_route_rsv2, f.ac_pco_child_rsv, f.ac_route_truncated,
    f.ag_result, f.ag_sta_level, f.ag_cco_mac, f.ag_proxy_tei,
    f.ag_carrier_band, f.ag_gather_cnt, f.ag_sta_mac, f.ag_sta_tei,
    f.cpr_sta_tei, f.cpr_new_proxy, f.cpr_link_type, f.cpr_old_proxy,
    f.cpr_proxy_type, f.cpr_reason, f.cpr_e2e_seq, f.cpr_phase, f.cpr_phase_alt1, f.cpr_phase_alt2,
    f.cpr_sta_tei_rsv, f.cpr_link_rsv, f.cpr_old_tei_rsv, f.cpr_phase_rsv, f.cpr_rsv,
    f.ar_link_rsv, f.ar_phase_rsv, f.ar_module_rsv, f.ar_rsv,
    f.ac_rsv, f.ac_route_rsv, f.cpc_byte3_rsv, f.cpc_sta_link_rsv, f.cpc_proxy_link_rsv, f.cpc_rsv,
    f.ncb_tei_rsv, f.csma_slot_rsv,
    f.cpc_result, f.cpc_total_pkgs, f.cpc_pkg_idx, f.cpc_sta_tei,
    f.cpc_link_type, f.cpc_proxy_tei, f.cpc_e2e_seq, f.cpc_path_seq,
    f.cpc_child_cnt, f.cpc_child_tei,
    f.cpb_result, f.cpb_bitmap_size, f.cpb_sta_tei, f.cpb_link_type,
    f.cpb_proxy_tei, f.cpb_e2e_seq, f.cpb_path_seq, f.cpb_child_bmp,
    f.li_reason, f.li_sta_cnt, f.li_delay, f.li_sta_mac,
    f.hb_ostei, f.hb_max_disc_tei, f.hb_max_disc_cnt, f.hb_bitmap_size, f.hb_disc_bmp,
    f.dl_tei, f.dl_proxy_tei, f.dl_role, f.dl_level, f.dl_mac, f.dl_cco_mac,
    f.dl_phase, f.dl_proxy_qual, f.dl_proxy_rate, f.dl_proxy_dl_rate,
    f.dl_sta_cnt, f.dl_send_cnt, f.dl_up_route_cnt, f.dl_route_remain,
    f.dl_bitmap_size, f.dl_min_rate, f.dl_next_hop_tei, f.dl_route_type, f.dl_disc_bmp,
    f.dl_rcv_cnt, f.dl_rcv_item,
    f.sr_tei, f.sr_sta_cnt, f.sr_sta_tei, f.sr_down_rate, f.sr_up_rate,
    f.ncr_cco_mac, f.ncr_nbr_cnt, f.ncr_nid_width, f.ncr_nbr_nid,
    f.zc_tei, f.zc_tei_rsv, f.zc_collect_site, f.zc_collect_period, f.zc_collect_cnt,
    f.zr_tei, f.zr_tei_rsv, f.zr_total_cnt, f.zr_ph1_cnt, f.zr_ph2_cnt, f.zr_ph3_cnt,
    f.zr_base_ntb, f.zr_ph1_diff, f.zr_ph2_diff, f.zr_ph3_diff,
    f.diag_vendor_id, f.diag_custom,
    f.rreq_version, f.rreq_seq, f.rreq_path_pref, f.rreq_payload_type, f.rreq_payload_len,
    f.rrep_version, f.rrep_seq, f.rrep_payload_type, f.rrep_payload_len,
    f.rerr_version, f.rerr_seq, f.rerr_unreach_cnt, f.rerr_unreach_tei,
    f.rack_version, f.rack_seq,
    f.lcreq_version, f.lcreq_seq, f.lcreq_sta_cnt, f.lcreq_sta_tei,
    f.lcrsp_version, f.lcrsp_level, f.lcrsp_chan_qual, f.lcrsp_path_pref, f.lcrsp_seq,
    f.rfccr_cco_mac, f.rfccr_nbr_cnt, f.rfccr_nbr_ch, f.rfccr_nbr_opt,
    f.rfdl_sta_mac, f.rfdl_seq, f.rfdl_ie_type, f.rfdl_ie_ltype,
    f.rfdl_ie_len, f.rfdl_ie_data,
    f.rfdl_attr_cco_mac, f.rfdl_attr_proxy_tei, f.rfdl_attr_role, f.rfdl_attr_level,
    f.rfdl_attr_rfhop, f.rfdl_attr_up_rate, f.rfdl_attr_down_rate, f.rfdl_attr_min_rate,
    f.rfdl_attr_period, f.rfdl_attr_aging, f.rfdl_route_tei, f.rfdl_route_type,
    f.rfdl_attr_tei, f.rfdl_attr_carrier_role, f.rfdl_attr_carrier_level, f.rfdl_attr_phase,
    f.rfdl_attr_ch_quality, f.rfdl_attr_comm_rate, f.rfdl_attr_down_comm_rate,
    f.rfdl_attr_remain_time, f.rfdl_attr_min_comm_rate, f.rfdl_attr_discover_period,
    f.rfdl_attr_brusnr,
    f.rfdl_combo, f.rfdl_nbr_tei, f.rfdl_nbr_rate, f.rfdl_nbr_snr, f.rfdl_nbr_rssi,
    f.rfdl_nbr_brusnr, f.rfdl_grp_tei, f.rfdl_grp_size, f.rfdl_grp_bitmap,
    f.ce_bru_valid, f.ce_sat_len, f.ce_bru_snr, f.ce_sat_id, f.ce_sat_mode,
    f.ce_grp_size, f.ce_tmi, f.ce_gain, f.ce_table,
    f.app_port, f.app_packet_id, f.app_business_id, f.app_security, f.app_ctrl_word, f.app_version, f.app_hdr_len, f.app_payload,
    f.app_dir_bit, f.app_ack_bit, f.app_byte1_rsv4, f.app_byte1_rsv3, f.app_byte1_rsv2, f.app_comp_flag, f.app_up_fmt, f.app_truncated,
    f.app_crc16, f.app_crc16_calc, f.app_crc16_ok,
    f.app_spec_item, f.app_spec_group,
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
    local body = pbsz - 4  -- GW_2022: PB头1B + 体 + CRC24 3B          -- 块体长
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
    return v
end

-- 逻辑视图的子视图 (坐标平移, 供管理消息体/APP 体; 替代 range:tvb() 子集)
-- 可选 max_len: 视图总长上限(管理消息体按 body_len 截断, 防止计数偏大读进 CRC32/填充字节)
local function view_slice(v, delta, max_len)
    local s = setmetatable({}, {
        __call = function(_, off, len)
            off = off or 0
            if len == nil then
                len = v:len() - delta - off
                if max_len and len > max_len - off then len = max_len - off end
            end
            return v(off + delta, len)
        end,
    })
    s.len = function()
        local total = v:len() - delta
        if max_len and total > max_len then total = max_len end
        return total
    end
    if type(v) == "table" then s.body = v.body end   -- 真实 tvb 无 body(无需分段)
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
    if not body or math.floor((off + len - 1) / body) == math.floor(off / body) then
        return tree:add(field, v(off, len))
    end
    local last
    for i = math.floor(off / body), math.floor((off + len - 1) / body) do
        local seg_s = math.max(off, i * body)
        local seg_e = math.min(off + len, (i + 1) * body)
        last = tree:add(field, v(seg_s, seg_e - seg_s))
    end
    return last
end

-- 整段载荷原文 bytes 节点带字节数标注（与 C++ app_field_size::annotate_raw「Payload [NB]」同口径）：
-- 分段同 add_span,每段文案「<label> [NB]: <本段 hex>」(N = 整段实际字节数,hex 小写空格分隔同 C++),
-- 续段另注「跨块续段」;返回首段
local function add_span_sized(tree, field, v, off, len, label)
    if len == nil then len = ((type(v) == "table") and v.len() or v:len()) - off end
    if len <= 0 then return nil end
    local body = (type(v) == "table") and v.body or nil
    local segs = {}
    if not body or math.floor((off + len - 1) / body) == math.floor(off / body) then
        segs[1] = { off, len }
    else
        for i = math.floor(off / body), math.floor((off + len - 1) / body) do
            local seg_s = math.max(off, i * body)
            local seg_e = math.min(off + len, (i + 1) * body)
            segs[#segs + 1] = { seg_s, seg_e - seg_s }
        end
    end
    local first
    for k, sg in ipairs(segs) do
        local it = tree:add(field, v(sg[1], sg[2]))
        local hx = {}
        for i = 0, sg[2] - 1 do hx[#hx + 1] = string.format("%02x", v(sg[1] + i, 1):uint()) end
        local txt = string.format("%s [%dB]: %s", label, len, table.concat(hx, " "))
        if k > 1 then txt = txt .. string.format(T(" (跨块续段 %dB)", " (continued across PB, %dB)"), sg[2]) end
        it:set_text(txt)
        first = first or it
    end
    return first
end

-- 可见「(消息截断)」节点带高亮时标实际字节数「(消息截断) [NB]: …」（说明节点按变长字节串口径，
-- C++ 同名节点无字节映射故不标);值与过滤值不变
local function trunc_sized(it, n, txt)
    if it ~= nil and n > 0 then
        it:set_text(TA("(消息截断)", "(Message truncated)") .. string.format(" [%dB]: ", n) .. txt)
    end
    return it
end


-- 位图逐字节解析: bit 全局索引 = TEI (字节i的bit j → TEI = i*8+j)
-- 每字节输出 "值 (TEI列表)", 如 "2 (TEI1)" / "0x83 (TEI0,TEI1,TEI7)"
-- 顶层节点用 bytes 字段 field (显示原始 hex), 逐字节子节点用 string
-- =========================================================================
-- 按规约解析的应用层报文(HDC2.0-4.3 §5.2-§5.12)
-- 实现依据(规约审读存疑项的判定,维持现有行为):
--   · 报文头长度:HDC2.0-4.3 表3–8、41、43–46、49、51、53、55、58、60 明写的取值均等于该表固定字段字节数,
--     未写数值的表(表16 等)按固定字段字节数取期望值;
--   · 无方向位的报文(0x0030/0x0036 等)按报文头长度区分上下行(两向固定部分长度不同);0x0034 两向同为 12B ⇒ 按 MSDU 源/目的 TEI;
--   · 多字节 BCD 按低字节在前(HDC2.0-4.3 表14 上报温度、表60 报警门限值明写),台区特征电压/频率同此;
--   · 升级状态位图字节数 = ⌈有效块数/8⌉(表24 有效块数说明:块数非 8 的整数倍时末字节高位无效);
--   · 附录A(芯片ID 结构)为资料性附录,只作字段拆分参考,不据以标红;
--   · 安全机制非明文 ⇒ 整体回退原文:加密/完整性保护后的报文布局规约未定义,无法按明文字段解析。
--   (与 C++ gw_2026_msdu_parser.cpp 同口径)
-- 覆盖 0x0001-0x0004/0x0006/0x0008/0x0011-0x0013/0x0030-0x0036/0x0040/0x0041/0x00A1-0x00A3;
-- 0x00E6 下行(表60)同口径(app_spec.temp_threshold / decode_e6)。
-- 与 C++ gw_2026_msdu_parser.cpp app_spec_* / app_fwd_* 逐字段同口径(用户 2026-12-11 18:11 细化规则):
--   ① 实际载荷 ≥ 报文头长度 ⇒ 正常解析报文头;实际 < 报文头长度、安全机制非明文 ⇒ 整体回退
--      「(回退为原文)」+ 应用层载荷原文;
--   ② 长度/个数声明 > 实际剩余 ⇒ 数据体按实际剩余 hex、长度字段标红;声明 < 实际(推断,对称)⇒ 按声明解析
--      + 「多余字节」hex、长度字段标红;无长度字段的定长报文多出字节 ⇒「多余字节」本身标红;
--   ③ 报文头字段不符(版本号、报文头长度、限定取值、端口号、方向)⇒ 该字段标红写明原因;
--      导致后续结构不可信 ⇒ 已能确定的字段之后「未解析数据」hex;
--   ④ 数据体内部结构失败(个数与长度不符、TLV 铺不满、BCD 非法)⇒ 出错字段标红,其后「未解析数据」;
--   ⑤ 转发数据按规约类型校验 DL/T 645 / DL/T 698.45 帧(前导 FE、帧结构识别、CS / CRC-16/PPP);
--   ⑥ 规约保留/未定义内容只出 hex,不标红。
-- 标红 = add_expert_info(PI_MALFORMED, PI_ERROR, 原因),原因同时附在值后「(原因)」。
-- 全部节点 off/len 截到 min(声明, 实际可用),不越出载荷与父节点。
-- 节点 off/len 为相对应用层载荷 b(APP_BASE 4B 之后)的字节号;探针 gw2026-app-payload-probe
-- 用与 C++ 共享的 golden 文件比对两边节点名/值/范围/标红。
-- 全部函数挂在 app_spec 表下(主 chunk 局部变量数受 Lua 200 上限约束);只用纯算术(兼容 Lua 5.2)。
-- =========================================================================
local app_spec = {}

-- 整数位域(LSB 位序,与 C++ get_bits 一致;不用浮点 2^i,避免 Lua 5.4 打印成 "3.0")
function app_spec.bits(c, byte, bit, len)
    local v, pw = 0, 1
    for i = 0, len - 1 do
        local abs = bit + i
        local bi = byte + math.floor(abs / 8)
        local bb = c.B[bi] or 0
        local sh = 1
        for _ = 1, abs % 8 do sh = sh * 2 end
        if math.floor(bb / sh) % 2 == 1 then v = v + pw end
        pw = pw * 2
    end
    return v
end
function app_spec.u8(c, off)
    if off < 0 or off >= c.n then return 0 end
    return c.B[off] or 0
end
function app_spec.fail(c, why) c.why = why; return false end
-- 应用层字段节点名的比特位/字节数标注（与 C++ common/app_field_size.h annotate 逐字同口径）：
-- 无字节映射 / 已带「[Nb]」「[NB]」⇒ 不变;变长字节串(var)、值为空的分组节点、声明长度 > 8 字节
-- ⇒「[NB]」(N = 实际覆盖字节数);其余定长字段 ⇒「[Nb]」(N = 声明字节数 × 8)。
-- 标注插在名中已有单位括号之前(「冻结时标 [BCD]」⇒「冻结时标 [48b] [BCD]」),否则追加在末尾。
function app_spec.size_annot(name, value, len, l, var)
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
-- 追加节点,返回下标;范围截到 [off, min(off+len, lim));节点名按 size_annot 加大小标注(var = 变长字节串)
function app_spec.add(list, c, name, value, off, len, lim, var)
    local e = (lim == nil or lim > c.n) and c.n or lim
    local l = math.min(len or 0, e - (off or 0))
    local n = { name = name, value = value, kids = {} }
    if off ~= nil and off >= 0 and l > 0 then n.off = off; n.len = l end
    n.name = app_spec.size_annot(name, value, len, n.len, var)
    list[#list + 1] = n
    return #list
end
-- 变长字节串节点(事件数据/转发数据/位图/ID 信息等):标注实际覆盖字节数「[NB]」(C++ app_spec_addv)
function app_spec.addv(list, c, name, value, off, len, lim)
    return app_spec.add(list, c, name, value, off, len, lim, true)
end
function app_spec.grp(list, name)
    list[#list + 1] = { name = name, value = "", kids = {} }
    return #list
end
function app_spec.err(list, i, why)
    local n = i and list[i]
    if n == nil then return end   -- 下标无效(nil/越界)忽略,同 C++ 守卫
    n.err = (n.err and (n.err .. "; ") or "") .. why
    if n.value == "" then n.value = why else n.value = n.value .. " (" .. why .. ")" end
end
function app_spec.fmt(zh, en, ...) return string.format(T(zh, en), ...) end
function app_spec.req(v) return string.format(T("规约应为 %s", "Spec Requires %s"), v) end
function app_spec.num(v) return string.format("%d", v) end
function app_spec.hex(c, off, len)
    if off < 0 or len <= 0 or off >= c.n then return "" end
    local t = {}
    for i = 0, math.min(len, c.n - off) - 1 do t[#t + 1] = string.format("%02x", app_spec.u8(c, off + i)) end
    return table.concat(t, " ")
end
function app_spec.hexnum(v, digits) return string.format("0x%0" .. digits .. "x", v) end
function app_spec.hexb(v) return string.format("0x%02x", v) end
function app_spec.rhex(c, off, len)
    local t = {}
    for i = len - 1, 0, -1 do t[#t + 1] = string.format("%02x", app_spec.u8(c, off + i)) end
    return table.concat(t)
end
function app_spec.mac(c, off)
    return string.format("%02x:%02x:%02x:%02x:%02x:%02x", app_spec.u8(c, off), app_spec.u8(c, off + 1),
        app_spec.u8(c, off + 2), app_spec.u8(c, off + 3), app_spec.u8(c, off + 4), app_spec.u8(c, off + 5))
end
-- 应用层地址字段:电表/设备类地址小端传输,帧内低字节在前,显示高字节在前(与 C++ meter_addr_str 同口径);
-- 源/目的 MAC 地址大端传输,台区户变关系识别 MAC(规约明写大端)与正确隶属 CCO 地址、设备 ID(站点 MAC 身份)仍 app_spec.mac 帧序显示
function app_spec.meter_addr(c, off)
    return string.format("%02x:%02x:%02x:%02x:%02x:%02x", app_spec.u8(c, off + 5), app_spec.u8(c, off + 4),
        app_spec.u8(c, off + 3), app_spec.u8(c, off + 2), app_spec.u8(c, off + 1), app_spec.u8(c, off))
end
-- 保留字段 RSV<序号> [Nb]
function app_spec.rsv(list, c, byte, bit, len)
    local nb = math.floor((bit + len + 7) / 8)
    local i = app_spec.add(list, c, string.format("RSV%d [%db]", c.rsv, len),
        app_spec.num(app_spec.bits(c, byte, bit, len)), byte, nb)
    c.rsv = c.rsv + 1
    return i
end
-- 枚举:dict = { [值] = 含义 };未列出为「保留」
function app_spec.enum(v, dict)
    local s = dict[v]
    if s == nil then s = T("保留", "Reserved") end
    return string.format("%d - %s", v, s)
end
function app_spec.proto(v)
    return app_spec.enum(v, { [0] = T("透明传输", "Transparent Transmission"),
        [2] = T("DL/T 645—2007", "DL/T 645—2007"), [3] = T("DL/T 698.45", "DL/T 698.45") })
end
function app_spec.bcd2dec(b)
    local hi, lo = math.floor(b / 16), b % 16
    if hi > 9 or lo > 9 then return -1 end
    return hi * 10 + lo
end
-- 2 字节小端 BCD → 十进制整数;非法返回 -1
function app_spec.bcd16(c, off)
    local lo, hi = app_spec.bcd2dec(app_spec.u8(c, off)), app_spec.bcd2dec(app_spec.u8(c, off + 1))
    if lo < 0 or hi < 0 then return -1 end
    return hi * 100 + lo
end
function app_spec.tail(list, c, name, off, lim)
    local e = (lim == nil or lim > c.n) and c.n or lim
    if off < 0 or off >= e then return nil end
    return app_spec.add(list, c, name, app_spec.hex(c, off, e - off), off, e - off, e, true)
end
function app_spec.unparsed() return TA("未解析数据", "Unparsed Data") end
function app_spec.extra_name() return TA("多余字节", "Extra Bytes") end
function app_spec.extra(list, c, expect)
    local i = app_spec.tail(list, c, app_spec.extra_name(), expect)
    if i then
        app_spec.err(list, i, app_spec.fmt("载荷长度 %d 字节，按规约应为 %d 字节", "Payload Is %d Bytes, Spec Requires %d Bytes", c.n, expect))
    end
end
function app_spec.short(c, need)
    return app_spec.fail(c, app_spec.fmt("载荷长度 %d 字节，不足报文头长度 %d 字节",
        "Payload Is %d Bytes, Shorter than the Header Length of %d Bytes", c.n, need))
end
function app_spec.dlen_why(declared, avail)
    return app_spec.fmt("数据长度字段为 %d，实际剩余 %d 字节", "Data Length Field Is %d, but %d Bytes Remain", declared, avail)
end
function app_spec.ver_hlen(out, c)
    local A = app_spec
    local ver, hlen = A.bits(c, 0, 0, 6), A.bits(c, 0, 6, 6)
    local iv = A.add(out, c, TA("协议版本号 [6b]", "Protocol Version [6b]"), A.num(ver), 0, 1)
    if ver ~= AppProtocolVersion.Current then A.err(out, iv, A.req("1")) end
    local ih = A.add(out, c, TA("报文头长度 [6b]", "Header Length [6b]"), A.num(hlen), 0, 2)
    return hlen, ih
end
-- 返回 -1 整体回退 / 0 报文头长度与表不符(已标红)/ 1 正常
function app_spec.head(out, c, expect)
    local A = app_spec
    local need = math.max(expect, 2)
    if c.n < need then A.short(c, need); return -1 end
    local hlen, ih = A.ver_hlen(out, c)
    if hlen ~= expect then A.err(out, ih, A.req(A.num(expect))); return 0 end
    return 1
end
-- 变长报文头:vars = 允许取值(升序);返回 h, hlen
function app_spec.head_var(out, c, vars)
    local A = app_spec
    local minv, txt, isin = 64, {}, false
    if c.n < 2 then A.short(c, vars[1]); return -1, 0 end
    local hlen = A.bits(c, 0, 6, 6)
    for _, v in ipairs(vars) do
        minv = math.min(minv, v); txt[#txt + 1] = A.num(v)
        if v == hlen then isin = true end
    end
    local need = isin and hlen or minv
    if c.n < need then A.short(c, need); return -1, hlen end
    local _, ih = A.ver_hlen(out, c)
    if not isin then
        A.err(out, ih, A.req(table.concat(txt, "/")))
        A.tail(out, c, A.unparsed(), 1)
        return 0, hlen
    end
    return 1, hlen
end
function app_spec.dir_bad(out, c, value, why, off)
    local A = app_spec
    local i = A.add(out, c, TA("传输方向", "Transfer Direction"), value, -1, 0)
    A.err(out, i, why)
    A.tail(out, c, A.unparsed(), off)
    return true
end
function app_spec.no_dir()
    return T("无法判定上下行(源/目的 TEI 均非 CCO)", "Cannot Determine Direction (Neither Source Nor Destination TEI Is CCO)")
end

-- ---- 转发数据:DL/T 645 / DL/T 698.45 帧校验 ----
-- 识别/校验/字段树在公共模块 hplc_meter_frame.lua(与本插件同目录,GW_2022 / GW_2026 共用;
-- 与 C++ src/protocol/common/meter_frame.h / meter_frame_tree.h 同口径)。本插件只负责「规约类型」→ 期望规约映射。
-- 加载:按本文件所在目录 dofile,结果缓存在 _G.HPLC_METER_FRAME(两个插件共用一份);
-- 文件缺失/加载失败时插件照常注册,转发数据只显示 hex 并在其下挂一个标红的错误节点。
function app_spec.load_meter_frame()
    local g = _G
    if type(g) == "table" then
        local cached = rawget(g, "HPLC_METER_FRAME")
        if type(cached) == "table" and rawget(cached, "API_VERSION") == 1 then return cached end
    end
    local src = ""
    local ok, info = pcall(function() return debug.getinfo(1, "S") end)
    if ok and type(info) == "table" and type(info.source) == "string" then src = info.source end
    local dir = ""
    if src:sub(1, 1) == "@" then dir = src:sub(2):match("^(.*[/\\])") or "" end
    local path = dir .. "hplc_meter_frame.lua"
    local lok, m = pcall(dofile, path)
    if not lok then return nil, tostring(m) end
    if type(m) ~= "table" or rawget(m, "API_VERSION") ~= 1 then return nil, path .. ": unexpected module" end
    if type(g) == "table" then rawset(g, "HPLC_METER_FRAME", m) end
    return m
end
app_spec.mf, app_spec.mf_err = app_spec.load_meter_frame()
-- 转发数据 [off, e) 按规约类型校验,字段挂到 kids;out[ip] 为规约类型节点。
-- 规约类型 2(645)/3(698)按声明校验;透明传输/保留(及 0x0041 报文内容,proto = -1)自动识别
-- (用户 2026-12-13 20:02 裁定):识别出挂「识别为 X」+ 完整字段,识别不出只保留原 hex、不标红。
function app_spec.fwd(kids, out, ip, c, proto, off, e)
    local A = app_spec
    local declared = proto == ForwardProtocolType.Dlt645_2007 or proto == ForwardProtocolType.Dlt698
    local MF = A.mf
    if not MF then
        if not declared then return end
        local i = A.add(kids, c, TA("转发帧解析", "Forwarded Frame Decoding"), "", off, e - off, e)
        A.err(kids, i, string.format(T("公共模块 hplc_meter_frame.lua 未加载，仅显示原始数据（%s）",
            "Shared Module hplc_meter_frame.lua Not Loaded, Showing Raw Data Only (%s)"), tostring(A.mf_err)))
        return
    end
    local want = MF.NONE
    if proto == ForwardProtocolType.Dlt698 then want = MF.DLT698 elseif declared then want = MF.DLT645 end
    -- 645 控制码功能码名称:规约类型 2 = DL/T 645—2007;其余(透明/保留/自动识别)版本未知 = 0
    MF.decode(A, T, kids, out, ip, c, want, off, e, (proto == ForwardProtocolType.Dlt645_2007) and Dlt645Version.V2007 or Dlt645Version.Unknown)
end
function app_spec.body(out, c, il, ip, proto, name, off, declared)
    local A = app_spec
    local avail = math.max(0, c.n - off)
    if declared ~= avail then A.err(out, il, A.dlen_why(declared, avail)) end
    if declared > avail then A.tail(out, c, name, off); return end
    if declared > 0 then
        local id = A.addv(out, c, name, A.hex(c, off, declared), off, declared)
        if ip then
            local kids = {}
            A.fwd(kids, out, ip, c, proto, off, off + declared)
            out[id].kids = kids
        end
    end
    if declared < avail then A.tail(out, c, A.extra_name(), off + declared) end
end
function app_spec.count(out, c, ic, cnt, off, need, name)
    local A = app_spec
    local avail = math.max(0, c.n - off)
    if need ~= avail then
        A.err(out, ic, A.fmt("数量 %d 需 %d 字节，实际剩余 %d 字节", "Count %d Needs %d Bytes, but %d Bytes Remain", cnt, need, avail))
    end
    if need > avail then A.tail(out, c, name, off); return false end
    return true
end

-- 0x0001/0x0002/0x0003 抄表(表3 下行 / 表4 上行,报文头长度 8)
function app_spec.meter_read(out, c, bid, tei_dir)
    local A = app_spec
    local concurrent = (bid == GW_2026_AppBid.TERMINAL_CONCURRENT_METER_READING)
    local h = A.head(out, c, 8)
    if h < 0 then return false end
    local dir = concurrent and tei_dir or A.bits(c, 7, 0, 1)
    if dir < 0 then return A.dir_bad(out, c, "", A.no_dir(), 1) end
    local dlen, proto = A.bits(c, 2, 4, 12), A.bits(c, 2, 0, 4)
    local retry = { [0] = T("不重试", "No Retry"), [1] = T("重试", "Retry") }
    if dir == TransDirection.Downlink then
        local a = A.add(out, c, TA("未应答重试标志 [1b]", "No-Response Retry Flag [1b]"), A.enum(A.bits(c, 1, 4, 1), retry), 1, 1)
        local d = A.add(out, c, TA("否认重试标志 [1b]", "Deny Retry Flag [1b]"), A.enum(A.bits(c, 1, 5, 1), retry), 1, 1)
        local m = A.add(out, c, TA("最大重试次数 [2b]", "Max Retry Count [2b]"), A.num(A.bits(c, 1, 6, 2)), 1, 1)
        if not concurrent then
            if A.bits(c, 1, 4, 1) ~= 0 then A.err(out, a, A.req("0")) end
            if A.bits(c, 1, 5, 1) ~= 0 then A.err(out, d, A.req("0")) end
            if A.bits(c, 1, 6, 2) ~= 0 then A.err(out, m, A.req("0")) end
        end
    else
        local i = A.add(out, c, TA("应答状态 [4b]", "Response Status [4b]"), A.num(A.bits(c, 1, 4, 4)), 1, 1)
        if A.bits(c, 1, 4, 4) ~= 0 then A.err(out, i, A.req("0")) end
    end
    local ip = A.add(out, c, TA("转发数据的规约类型 [4b]", "Forward Data Protocol Type [4b]"), A.proto(proto), 2, 1)
    local il = A.add(out, c, TA("转发数据长度 [12b]", "Forward Data Length [12b]"), A.num(dlen), 2, 2)
    A.add(out, c, TA("报文序号 [16b]", "Message Sequence [16b]"), A.num(A.bits(c, 4, 0, 16)), 4, 2)
    if dir == TransDirection.Downlink then
        A.add(out, c, TA("设备超时时间", "Device Timeout"),
            A.num(A.u8(c, 6)) .. T(" (STA 单位 100ms，采集器单位 200ms)", " (STA unit 100ms, collector unit 200ms)"), 6, 1)
        if concurrent then
            A.add(out, c, TA("报文间间隔 [10ms]", "Inter-Message Interval [10ms]"), A.num(A.u8(c, 7)), 7, 1)
        else
            A.add(out, c, TA("方向位 [1b]", "Direction Bit [1b]"), A.enum(0, { [0] = T("下行", "Downlink") }), 7, 1)
            A.rsv(out, c, 7, 1, 7)
        end
    elseif concurrent then
        A.add(out, c, TA("报文应答状态 [16b]", "Message Response Status [16b]"), A.hexnum(A.bits(c, 6, 0, 16), 4), 6, 2)
    else
        A.rsv(out, c, 6, 0, 8)
        A.add(out, c, TA("方向位 [1b]", "Direction Bit [1b]"), A.enum(1, { [1] = T("上行", "Uplink") }), 7, 1)
        A.rsv(out, c, 7, 1, 7)
    end
    if h == 0 then A.tail(out, c, A.unparsed(), 8); return true end
    A.body(out, c, il, ip, proto, TA("转发数据", "Forward Data"), 8, dlen)
    return true
end

-- 0x0004 校时(表9,报文头 4B)
function app_spec.time_sync(out, c)
    local A = app_spec
    local h = A.head(out, c, 4)
    if h < 0 then return false end
    local dlen = A.bits(c, 2, 4, 12)
    A.rsv(out, c, 1, 4, 4)
    A.rsv(out, c, 2, 0, 4)
    local il = A.add(out, c, TA("数据长度 [12b]", "Data Length [12b]"), A.num(dlen), 2, 2)
    if h == 0 then A.tail(out, c, A.unparsed(), 4); return true end
    A.body(out, c, il, nil, 0, TA("数据(DATA)", "Data (DATA)"), 4, dlen)
    return true
end

-- 0x0006 通信测试(表15,报文头 4B)
function app_spec.comm_test(out, c)
    local A = app_spec
    local h = A.head(out, c, 4)
    if h < 0 then return false end
    local dlen, proto = A.bits(c, 2, 4, 12), A.bits(c, 2, 0, 4)
    A.rsv(out, c, 1, 4, 4)
    local ip = A.add(out, c, TA("转发数据的规约类型 [4b]", "Forward Data Protocol Type [4b]"), A.proto(proto), 2, 1)
    local il = A.add(out, c, TA("转发数据长度 [12b]", "Forward Data Length [12b]"), A.num(dlen), 2, 2)
    if h == 0 then A.tail(out, c, A.unparsed(), 4); return true end
    A.body(out, c, il, ip, proto, TA("转发数据", "Forward Data"), 4, dlen)
    return true
end

-- 0x0008 事件上报(表10-14,报文头 12B)
function app_spec.event(out, c)
    local A = app_spec
    local h = A.head(out, c, 12)
    if h < 0 then return false end
    local dir, func, dlen = A.bits(c, 1, 4, 1), A.bits(c, 1, 6, 6), A.bits(c, 2, 4, 12)
    A.add(out, c, TA("方向位 [1b]", "Direction Bit [1b]"),
        A.enum(dir, { [0] = T("下行", "Downlink"), [1] = T("上行", "Uplink") }), 1, 1)
    A.add(out, c, TA("启动位 [1b]", "Start Bit [1b]"),
        A.enum(A.bits(c, 1, 5, 1), { [0] = T("来自从动站", "From Responder"), [1] = T("来自启动站", "From Initiator") }), 1, 1)
    local fv
    if dir == TransDirection.Downlink then
        fv = A.enum(func, { [1] = T("CCO 应答确认给 STA", "CCO Acknowledges STA"),
            [2] = T("CCO 下发允许事件主动上报给 STA", "CCO Enables STA Event Reporting"),
            [3] = T("CCO 下发禁止事件主动上报给 STA", "CCO Disables STA Event Reporting"),
            [4] = T("CCO 应答事件缓存区满给 STA", "CCO Replies Event Buffer Full to STA") })
    else
        fv = A.enum(func, { [1] = T("STA 主动上报事件给 CCO(电表触发)", "STA Reports Event to CCO (Meter Triggered)"),
            [2] = T("STA 主动上报事件给 CCO(模块触发)", "STA Reports Event to CCO (Module Triggered)"),
            [3] = T("STA 主动上报事件给 CCO(采集器触发)", "STA Reports Event to CCO (Collector Triggered)") })
    end
    local ifn = A.add(out, c, TA("功能码 [6b]", "Function Code [6b]"), fv, 1, 2)
    local func_ok = func >= EventFunctionCode.DownFirst and func <= ((dir == TransDirection.Uplink) and EventFunctionCode.UpLast or EventFunctionCode.DownLast)
    if not func_ok then A.err(out, ifn, A.req((dir == TransDirection.Uplink) and "1-3" or "1-4")) end
    local il = A.add(out, c, TA("转发数据长度 [12b]", "Forward Data Length [12b]"), A.num(dlen), 2, 2)
    A.add(out, c, TA("报文序号 [16b]", "Message Sequence [16b]"), A.num(A.bits(c, 4, 0, 16)), 4, 2)
    A.add(out, c, TA("电能表地址", "Meter MAC Address"), A.meter_addr(c, 6), 6, 6)
    if h == 0 then A.tail(out, c, A.unparsed(), 12); return true end
    local avail = c.n - 12
    if dlen ~= avail then A.err(out, il, A.dlen_why(dlen, avail)) end
    if dlen > avail then A.tail(out, c, TA("数据(DATA)", "Data (DATA)"), 12); return true end
    local lim = 12 + dlen
    local typ = (dlen >= 1) and A.u8(c, 12) or 0
    if dlen == 0 then
        -- 无数据域
    elseif not func_ok then
        A.tail(out, c, TA("数据(DATA)", "Data (DATA)"), 12, lim)
    elseif dir == TransDirection.Uplink and func == EventFunctionCode.MeterEventReport then
        A.tail(out, c, TA("电能表事件数据", "Meter Event Data"), 12, lim)
    elseif dir == TransDirection.Downlink or typ < StaEventType.PowerOffBitmap or typ > StaEventType.OverTemperature then
        A.tail(out, c, TA("数据(DATA)", "Data (DATA)"), 12, lim)
    else
        local g = {}
        local it = A.add(g, c, TA("STA上报事件类型", "STA Event Type"), A.enum(typ, {
            [1] = T("停电事件(位图)", "Power-Off Event (Bitmap)"), [2] = T("上电事件(位图)", "Power-On Event (Bitmap)"),
            [3] = T("停电事件(地址)", "Power-Off Event (Address)"), [4] = T("上电事件(地址)", "Power-On Event (Address)"),
            [5] = T("温度越限事件", "Over-Temperature Event") }), 12, 1, lim)
        if typ <= StaEventType.PowerOnBitmap then
            if dlen < 3 then
                A.err(g, it, A.fmt("事件数据长度 %d 字节，不足 HDC2.0-4.3 表12 固定部分 3 字节",
                    "Event Data Is %d Bytes, Shorter than the Fixed Part of HDC2.0-4.3 Table 12 (3 Bytes)", dlen))
                A.tail(g, c, A.unparsed(), 13, lim)
            else
                local start = A.bits(c, 13, 0, 16)
                A.add(g, c, TA("发生事件站点起始TEI", "Event Start TEI"), A.num(start), 13, 2, lim)
                if dlen > 3 then
                    local ib = A.addv(g, c, TA("发生事件的节点位图", "Event Node Bitmap"), A.hex(c, 15, dlen - 3), 15, dlen - 3, lim)
                    local bm = {}
                    for i = 0, (dlen - 3) * 8 - 1 do
                        if A.bits(c, 15 + math.floor(i / 8), i % 8, 1) == 1 then
                            A.add(bm, c, string.format("TEI %d [1b]", start + i),
                                string.format(T("在位图(第%d字节)", "In Bitmap (Byte %d)"), math.floor(i / 8)), 15 + math.floor(i / 8), 1, lim)
                        end
                    end
                    g[ib].kids = bm
                end
            end
        elseif typ <= StaEventType.PowerOnAddress then
            if dlen < 3 then
                A.err(g, it, A.fmt("事件数据长度 %d 字节，不足 HDC2.0-4.3 表13 固定部分 3 字节",
                    "Event Data Is %d Bytes, Shorter than the Fixed Part of HDC2.0-4.3 Table 13 (3 Bytes)", dlen))
                A.tail(g, c, A.unparsed(), 13, lim)
            else
                local cnt = A.bits(c, 13, 0, 16)
                local ic = A.add(g, c, TA("发生事件的电表个数", "Event Meter Count"), A.num(cnt), 13, 2, lim)
                if dlen ~= 3 + 7 * cnt then
                    A.err(g, ic, A.fmt("电表个数 %d 与数据长度 %d 不符(HDC2.0-4.3 表13 应为 3+7×个数)",
                        "Meter Count %d Does Not Match Data Length %d (HDC2.0-4.3 Table 13: 3+7×Count)", cnt, dlen))
                    A.tail(g, c, A.unparsed(), 15, lim)
                else
                    for i = 0, cnt - 1 do
                        local off = 15 + 7 * i
                        local m = A.grp(g, string.format(TA("电表[%d]", "Meter[%d]"), i + 1) .. " [7B]")
                        local mk = {}
                        A.add(mk, c, TA("电表地址", "Meter Address"), A.meter_addr(c, off), off, 6, lim)
                        A.add(mk, c, TA("带电状态", "Power State"),
                            A.enum(A.u8(c, off + 6), { [0] = T("停电", "Power Off"), [1] = T("未停电", "Powered") }), off + 6, 1, lim)
                        g[m].kids = mk
                    end
                end
            end
        else
            if dlen ~= 9 then
                A.err(g, it, A.fmt("温度越限事件数据长度 %d 字节，HDC2.0-4.3 表14 应为 9 字节",
                    "Over-Temperature Event Data Is %d Bytes, HDC2.0-4.3 Table 14 Requires 9 Bytes", dlen))
            end
            if dlen < 9 then
                A.tail(g, c, A.unparsed(), 13, lim)
            else
                A.add(g, c, TA("发生事件站点地址", "Event Station Address"), A.meter_addr(c, 13), 13, 6, lim)
                local t = A.bcd16(c, 19)
                if t < 0 then
                    local iT = A.add(g, c, TA("上报温度", "Reported Temperature"), A.hex(c, 19, 2), 19, 2, lim)
                    A.err(g, iT, T("上报温度 BCD 编码非法", "Invalid BCD in Reported Temperature"))
                else
                    A.add(g, c, TA("上报温度", "Reported Temperature"),
                        string.format("%d.%d ℃", math.floor(t / 10), t % 10), 19, 2, lim)
                end
                A.tail(g, c, A.extra_name(), 21, lim)
            end
        end
        -- 事件数据为纯分组(无字节映射),名后标注数据域实际字节数(C++ 同)。
        local ig = A.grp(out, TA("事件数据", "Event Data") .. string.format(" [%dB]", dlen))
        out[ig].kids = g
    end
    if dlen < avail then A.tail(out, c, A.extra_name(), lim) end
    return true
end

-- 0x0011 查询从节点注册结果(表6 下行 20 / 表7+图11 上行 36)
function app_spec.reg_query(out, c)
    local A = app_spec
    local h, hlen = A.head_var(out, c, { 20, 36 })
    if h <= 0 then return h == 0 end
    local up = (hlen == 36)
    if not up then
        A.add(out, c, TA("强制应答标志 [1b]", "Forced Response Flag [1b]"), A.enum(A.bits(c, 1, 4, 1),
            { [0] = T("STA 正在搜表不应答，搜表完成应答", "No Reply While STA Searching Meters, Reply When Done"),
              [1] = T("强制应答", "Forced Response") }), 1, 1)
    else
        A.add(out, c, TA("状态字段 [1b]", "Status Field [1b]"), A.enum(A.bits(c, 1, 4, 1),
            { [0] = T("STA 搜表完成", "STA Meter Search Done"), [1] = T("STA 正在搜表", "STA Searching Meters") }), 1, 1)
    end
    local ipar = A.add(out, c, TA("从节点注册参数 [3b]", "Slave Registration Parameter [3b]"), A.num(A.bits(c, 1, 5, 3)), 1, 1)
    if A.bits(c, 1, 5, 3) ~= 0 then A.err(out, ipar, A.req("0")) end
    if not up then
        A.rsv(out, c, 2, 0, 16)
        A.add(out, c, TA("报文序号 [32b]", "Message Sequence [32b]"), A.num(A.bits(c, 4, 0, 32)), 4, 4)
        A.add(out, c, TA("源MAC地址", "Source MAC Address"), A.mac(c, 8), 8, 6)
        A.add(out, c, TA("目的MAC地址", "Destination MAC Address"), A.mac(c, 14), 14, 6)
        A.extra(out, c, 20)
        return true
    end
    local cnt = A.u8(c, 2)
    local ic = A.add(out, c, TA("电能表数量", "Meter Count"), A.num(cnt), 2, 1)
    A.add(out, c, TA("产品类型", "Product Type"), A.enum(A.u8(c, 3), { [0] = T("电能表", "Electricity Meter"),
        [1] = T("I型采集器", "Type I Data Collector"), [2] = T("II型采集器", "Type II Data Collector") }), 3, 1)
    A.add(out, c, TA("设备地址", "Device Address"), A.meter_addr(c, 4), 4, 6)
    A.add(out, c, TA("设备ID", "Device ID"), A.mac(c, 10), 10, 6)
    A.add(out, c, TA("报文序号 [32b]", "Message Sequence [32b]"), A.num(A.bits(c, 16, 0, 32)), 16, 4)
    A.rsv(out, c, 20, 0, 32)
    A.add(out, c, TA("源MAC地址", "Source MAC Address"), A.mac(c, 24), 24, 6)
    A.add(out, c, TA("目的MAC地址", "Destination MAC Address"), A.mac(c, 30), 30, 6)
    if not A.count(out, c, ic, cnt, 36, 8 * cnt, TA("电能表列表", "Meter List")) then return true end
    for i = 0, cnt - 1 do
        local off = 36 + 8 * i
        local m = A.grp(out, string.format(TA("电能表[%d]", "Meter[%d]"), i + 1))
        local mk = {}
        A.add(mk, c, TA("电能表地址", "Meter MAC Address"), A.meter_addr(c, off), off, 6)
        -- 规约类型按表3 取值名称显示(与 C++ 同口径);模块类型 HDC2.0 无取值表,保持原值
        A.add(mk, c, TA("规约类型", "Protocol Type"), A.proto(A.u8(c, off + 6)), off + 6, 1)
        A.add(mk, c, TA("模块类型 [4b]", "Module Type [4b]"), A.num(A.bits(c, off + 7, 0, 4)), off + 7, 1)
        A.rsv(mk, c, off + 7, 4, 4)
        out[m].kids = mk
    end
    A.tail(out, c, A.extra_name(), 36 + 8 * cnt)
    return true
end

-- 0x0012 启动(表5)/ 0x0013 停止(表8)从节点注册,报文头 8B
function app_spec.reg_start_stop(out, c, start)
    local A = app_spec
    local h = A.head(out, c, 8)
    if h < 0 then return false end
    if start then
        local f = A.add(out, c, TA("强制应答标志 [1b]", "Forced Response Flag [1b]"), A.enum(A.bits(c, 1, 4, 1),
            { [0] = T("非强制应答", "Not Forced"), [1] = T("强制应答", "Forced Response") }), 1, 1)
        if A.bits(c, 1, 4, 1) ~= 0 then A.err(out, f, A.req("0")) end
        local p = A.add(out, c, TA("从节点注册参数 [3b]", "Slave Registration Parameter [3b]"), A.num(A.bits(c, 1, 5, 3)), 1, 1)
        if A.bits(c, 1, 5, 3) ~= 1 then A.err(out, p, A.req("1")) end
    else
        A.rsv(out, c, 1, 4, 4)
    end
    A.rsv(out, c, 2, 0, 16)
    A.add(out, c, TA("报文序号 [32b]", "Message Sequence [32b]"), A.num(A.bits(c, 4, 0, 32)), 4, 4)
    if h == 0 then A.tail(out, c, A.unparsed(), 8) else A.extra(out, c, 8) end
    return true
end

-- 0x0030-0x0036 升级(表17-26)
function app_spec.upg_id(out, c, off)
    return app_spec.add(out, c, TA("升级ID", "Upgrade ID"), app_spec.hexnum(app_spec.bits(c, off, 0, 32), 8), off, 4)
end
function app_spec.upg_start(out, c)
    local A = app_spec
    local h, hlen = A.head_var(out, c, { 8, 20 })
    if h <= 0 then return h == 0 end
    if hlen == 8 then
        A.rsv(out, c, 1, 4, 4)
        A.rsv(out, c, 2, 0, 8)
        local rc = A.u8(c, 3)
        A.add(out, c, TA("开始升级结果码", "Start Upgrade Result Code"),
            string.format("%d - %s", rc, (rc == UpgradeResult.Succeeded) and T("处理成功", "Succeeded") or T("处理失败", "Failed")), 3, 1)
        A.upg_id(out, c, 4)
        A.extra(out, c, 8)
        return true
    end
    local blk = A.bits(c, 10, 0, 16)
    A.rsv(out, c, 1, 4, 4)
    A.rsv(out, c, 2, 0, 16)
    local iid = A.upg_id(out, c, 4)
    if A.bits(c, 4, 0, 32) == 0 then A.err(out, iid, A.req(T("非 0", "Non-Zero"))) end
    A.add(out, c, TA("升级时间窗", "Upgrade Time Window"), A.num(A.bits(c, 8, 0, 16)) .. " min", 8, 2)
    local ib = A.add(out, c, TA("升级块大小", "Upgrade Block Size"), A.num(blk) .. " B", 10, 2)
    if blk ~= 100 and blk ~= 200 and blk ~= 300 and blk ~= 400 then A.err(out, ib, A.req("100/200/300/400")) end
    A.add(out, c, TA("升级文件大小", "Upgrade File Size"), A.num(A.bits(c, 12, 0, 32)) .. " B", 12, 4)
    A.add(out, c, TA("文件CRC校验", "File CRC"), A.hexnum(A.bits(c, 16, 0, 32), 8), 16, 4)
    A.extra(out, c, 20)
    return true
end
function app_spec.upg_stop(out, c)
    local A = app_spec
    local h = A.head(out, c, 8)
    if h < 0 then return false end
    A.rsv(out, c, 1, 4, 4)
    A.rsv(out, c, 2, 0, 16)
    A.upg_id(out, c, 4)
    if h == 0 then A.tail(out, c, A.unparsed(), 8) else A.extra(out, c, 8) end
    return true
end
function app_spec.upg_data(out, c)
    local A = app_spec
    local h = A.head(out, c, 12)
    if h < 0 then return false end
    local sz = A.bits(c, 2, 0, 16)
    A.rsv(out, c, 1, 4, 4)
    local il = A.add(out, c, TA("数据块大小", "Data Block Size"), A.num(sz) .. " B", 2, 2)
    A.upg_id(out, c, 4)
    A.add(out, c, TA("数据块编号", "Data Block Number"), A.num(A.bits(c, 8, 0, 32)), 8, 4)
    if h == 0 then A.tail(out, c, A.unparsed(), 12); return true end
    A.body(out, c, il, nil, 0, TA("数据块", "Data Block"), 12, sz)
    return true
end
-- 表20 下行 / 表24 上行(查询站点升级状态上行;表24 题名原文误作「开始升级上行报文数据字段说明」,按图29 上下文更正,
-- HDC1.0-4.3 表45 同错,见 docs/protocol_doc/gw/HDC1.0/第4_3部分应用层_笔误勘误.md):两向报文头均为 12B 且无方向位,按 MSDU 原始源/目的 TEI 判定
function app_spec.upg_status(out, c, tei_dir)
    local A = app_spec
    local h = A.head(out, c, 12)
    if h < 0 then return false end
    if tei_dir < 0 then return A.dir_bad(out, c, "", A.no_dir(), 1) end
    local n = A.bits(c, 2, 0, 16)
    if tei_dir == TransDirection.Downlink then
        A.rsv(out, c, 1, 4, 4)
        A.add(out, c, TA("连续查询的块数", "Queried Block Count"), (n == 0xFFFF)
            and string.format("%d - %s", n, T("查询所有的块状态", "Query All Blocks")) or A.num(n), 2, 2)
        A.add(out, c, TA("起始块号", "Start Block Number"), A.num(A.bits(c, 4, 0, 32)), 4, 4)
        A.upg_id(out, c, 8)
        if h == 0 then A.tail(out, c, A.unparsed(), 12) else A.extra(out, c, 12) end
        return true
    end
    A.add(out, c, TA("升级状态 [4b]", "Upgrade State [4b]"), A.enum(A.bits(c, 1, 4, 4), {
        [0] = T("空闲态", "Idle"), [1] = T("接收进行态", "Receiving"), [2] = T("接收完成态", "Receive Complete"),
        [3] = T("升级进行态", "Upgrading"), [4] = T("试运行态", "Trial Run") }), 1, 1)
    local ic = A.add(out, c, TA("有效块数", "Valid Block Count"), A.num(n), 2, 2)
    A.add(out, c, TA("起始块号", "Start Block Number"), A.num(A.bits(c, 4, 0, 32)), 4, 4)
    A.upg_id(out, c, 8)
    if h == 0 then A.tail(out, c, A.unparsed(), 12); return true end
    local bm = math.floor((n + 7) / 8)
    if not A.count(out, c, ic, n, 12, bm, TA("位图", "Bitmap")) then return true end
    if bm > 0 then A.addv(out, c, TA("位图", "Bitmap"), A.hex(c, 12, bm), 12, bm) end
    A.tail(out, c, A.extra_name(), 12 + bm)
    return true
end
function app_spec.upg_exec(out, c)
    local A = app_spec
    local h = A.head(out, c, 12)
    if h < 0 then return false end
    A.rsv(out, c, 1, 4, 4)
    A.add(out, c, TA("等待复位时间", "Reset Delay"), A.num(A.bits(c, 2, 0, 16)) .. " s", 2, 2)
    A.upg_id(out, c, 4)
    local trial = A.bits(c, 8, 0, 32)
    A.add(out, c, TA("试运行时间", "Trial Run Time"), (trial == 0)
        and ("0 s - " .. T("不需要试运行", "No Trial Run")) or (A.num(trial) .. " s"), 8, 4)
    if h == 0 then A.tail(out, c, A.unparsed(), 12) else A.extra(out, c, 12) end
    return true
end
function app_spec.info_id(id)
    local names = { [0] = T("厂商编号", "Vendor Code"), [1] = T("版本信息", "Version Info"), [2] = "Bootloader",
        [3] = "CRC-32", [4] = T("文件长度", "File Length"), [5] = T("产品类型", "Product Type") }
    return string.format("0x%02x - %s", id, names[id] or T("保留", "Reserved"))
end
function app_spec.upg_info(out, c)
    local A = app_spec
    local h, hlen = A.head_var(out, c, { 4, 8 })
    if h <= 0 then return h == 0 end
    local n = A.u8(c, 3)
    if hlen == 4 then
        A.rsv(out, c, 1, 4, 12)
        local ic = A.add(out, c, TA("信息列表元素个数", "Info List Element Count"), A.num(n), 3, 1)
        if not A.count(out, c, ic, n, 4, n, TA("信息列表", "Info List")) then return true end
        if n > 0 then
            local g = A.grp(out, TA("信息列表", "Info List"))
            local k = {}
            for i = 0, n - 1 do
                A.add(k, c, string.format(TA("元素ID[%d]", "Element ID[%d]"), i + 1), A.info_id(A.u8(c, 4 + i)), 4 + i, 1)
            end
            out[g].kids = k
        end
        A.tail(out, c, A.extra_name(), 4 + n)
        return true
    end
    A.rsv(out, c, 1, 4, 4)
    A.rsv(out, c, 2, 0, 8)
    local ic = A.add(out, c, TA("信息数据列表元素个数", "Info Data List Element Count"), A.num(n), 3, 1)
    A.upg_id(out, c, 4)
    local oob = function(i, need)
        return A.fmt("信息元素[%d]越界：需要 %d 字节，实际 %d 字节", "Info Element[%d] Out of Range: Needs %d Bytes, Got %d", i, need, c.n)
    end
    local off = 8
    for i = 1, n do
        if off + 2 > c.n then
            A.err(out, ic, oob(i, off + 2))
            A.tail(out, c, A.unparsed(), off)
            return true
        end
        local id, len = A.u8(c, off), A.u8(c, off + 1)
        local g = A.grp(out, string.format(TA("信息元素[%d]", "Info Element[%d]"), i))
        local k = {}
        A.add(k, c, TA("元素ID", "Element ID"), A.info_id(id), off, 1)
        local il = A.add(k, c, TA("元素数据长度", "Element Data Length"), A.num(len), off + 1, 1)
        local d = off + 2
        if d + len > c.n then
            A.err(k, il, oob(i, d + len))
            A.tail(k, c, A.unparsed(), d)
            out[g].kids = k
            return true
        end
        local want = -1
        if id == NodeInfoId.VendorCode or id == NodeInfoId.VersionInfo then want = 2 elseif id == NodeInfoId.Bootloader or id == NodeInfoId.ProductType then want = 1
        elseif id == NodeInfoId.Crc32 or id == NodeInfoId.FileLength then want = 4 end
        local v
        local bad_ver = false
        if want >= 0 and len ~= want then
            A.err(k, il, A.fmt("信息元素 0x%02x 数据长度 %d 与 HDC2.0-4.3 表22 规定 %d 字节不符",
                "Info Element 0x%02x Data Length %d Does Not Match HDC2.0-4.3 Table 22 (%d Bytes)", id, len, want))
            v = A.hex(c, d, len)
        elseif id == NodeInfoId.VendorCode then
            -- 厂商编号 2 字节 ASCII;含不可打印字节时改出 hex(C++ 同)
            local b0, b1 = A.u8(c, d), A.u8(c, d + 1)
            if b0 >= 0x20 and b0 <= 0x7E and b1 >= 0x20 and b1 <= 0x7E then v = string.char(b0, b1)
            else v = A.hex(c, d, 2) end
        elseif id == NodeInfoId.Bootloader then
            v = A.num(A.u8(c, d))
        elseif id == NodeInfoId.Crc32 then
            v = A.hexnum(A.bits(c, d, 0, 32), 8)
        elseif id == NodeInfoId.FileLength then
            v = A.num(A.bits(c, d, 0, 32))
        elseif id == NodeInfoId.ProductType then
            v = A.enum(A.u8(c, d), { [0] = T("电能表", "Electricity Meter"), [1] = T("I型采集器", "Type I Data Collector"),
                [2] = T("II型采集器", "Type II Data Collector") })
        elseif id == NodeInfoId.VersionInfo then
            -- 版本信息 2 字节 BCD:HDC2.0-4.3 表22「硬件版本号和软件版本号各占一个字节」;
            -- Ron 2026-12-15 裁定:不拆硬件/软件字节,两字节按传输顺序合成一个 hex 显示,如 01 02 ⇒「0x0102 - 硬件 & 软件版本号」;
            -- 长度须为 2(上方已校验);任一字节非 BCD ⇒ 原文 hex 并标红(与 C++ 同口径)
            local hw, sw = A.u8(c, d), A.u8(c, d + 1)
            if A.bcd2dec(hw) < 0 or A.bcd2dec(sw) < 0 then v = A.hex(c, d, len); bad_ver = true
            else v = A.fmt("0x%02x%02x - 硬件 & 软件版本号", "0x%02x%02x - Hardware & Software Version", hw, sw) end
        else
            v = A.hex(c, d, len)   -- 保留元素:原文
        end
        if len > 0 then
            local iv = A.addv(k, c, TA("元素数据", "Element Data"), v, d, len)
            if bad_ver then A.err(k, iv, T("版本信息 BCD 编码非法", "Invalid BCD in Version Info")) end
        end
        out[g].kids = k
        off = d + len
    end
    -- 多余字节标红归属与规则②一致:有个数/长度字段时由该字段标红,「多余字节」只出 hex(复核意见四统一口径)
    if off < c.n then
        A.err(out, ic, A.fmt("数量 %d 需 %d 字节，实际剩余 %d 字节", "Count %d Needs %d Bytes, but %d Bytes Remain", n, off - 8, c.n - 8))
    end
    A.tail(out, c, A.extra_name(), off)
    return true
end

-- 0x0040 抄控器-CCO(表39,报文头 3B;协议类型 0 = Q/GDW 10376.2,报文内容 hex)
function app_spec.ctrl_cco(out, c)
    local A = app_spec
    if c.n < 3 then return A.short(c, 3) end
    local len = A.bits(c, 1, 0, 16)
    A.add(out, c, TA("协议类型", "Protocol Type"), A.enum(A.u8(c, 0), { [0] = T("Q/GDW 10376.2—2019 协议", "Q/GDW 10376.2—2019 Protocol") }), 0, 1)
    local il = A.add(out, c, TA("报文长度", "Message Length"), A.num(len), 1, 2)
    A.body(out, c, il, nil, 0, TA("报文内容", "Message Content"), 3, len)
    return true
end
-- 0x0041 抄控器数据透传串口转发(表40,报文头 12B;协议类型仅 0 = 透明传输,报文内容自动识别)
function app_spec.ctrl_serial(out, c)
    local A = app_spec
    if c.n < 12 then return A.short(c, 12) end
    local len = A.bits(c, 10, 0, 16)
    local ip = A.add(out, c, TA("协议类型", "Protocol Type"), A.enum(A.u8(c, 0), { [0] = T("透明传输", "Transparent Transmission") }), 0, 1)
    A.add(out, c, TA("启动标志 [1b]", "Start Flag [1b]"), A.enum(A.bits(c, 1, 0, 1),
        { [0] = T("无需转发到串口", "No Serial Forwarding"), [1] = T("需要转发到串口", "Forward to Serial Port") }), 1, 1)
    A.rsv(out, c, 1, 1, 7)
    local baud = A.bits(c, 2, 0, 32)
    A.add(out, c, TA("串口波特率", "Serial Baud Rate"), (baud == 0) and ("0 - " .. T("默认波特率", "Default Baud Rate")) or A.num(baud), 2, 4)
    A.rsv(out, c, 6, 0, 32)
    local il = A.add(out, c, TA("报文长度", "Message Length"), A.num(len), 10, 2)
    -- 报文内容自动识别 645/698/DLMS/Modbus(proto = -1;用户 2026-12-13 20:02 裁定)
    A.body(out, c, il, ip, -1, TA("报文内容", "Message Content"), 12, len)
    return true
end

-- 0x00A1 台区户变关系识别(表28-35)
function app_spec.notify_why(dlen, need)
    return app_spec.fmt("台区特征信息告知数据长度 %d 字节，按序列计应为 %d 字节",
        "Feature Notification Data Is %d Bytes, Sequences Require %d Bytes", dlen, need)
end
-- phase = 报文头采集相位(byte1 bit6-7):1/2/3 ⇒ 仅该出线有效,其余出线固定仍发但为脏数据,
-- 其出线组标「非有效相线」,特征值 BCD 非法不标红(Ron 2026-12-14 裁定);0 ⇒ 三条出线都有效
function app_spec.seq(out, c, off, feature, si, dlen, need_before, phase)
    local A = app_spec
    local sname = string.format(TA("台区特征信息序列%d", "Feature Sequence %d"), si)
    if off + 4 > c.n then
        local i = A.addv(out, c, sname, A.hex(c, off, c.n - off), off, c.n - off)
        A.err(out, i, A.fmt("台区特征信息序列%d不足 4 字节", "Feature Sequence %d Shorter than 4 Bytes", si))
        return -1
    end
    local cnt = A.u8(c, off + 1) + A.u8(c, off + 2) + A.u8(c, off + 3)
    local g = A.grp(out, sname)
    local k = {}
    A.rsv(k, c, off, 0, 8)
    A.add(k, c, TA("第一出线报告数量", "Line 1 Report Count"), A.num(A.u8(c, off + 1)), off + 1, 1)
    A.add(k, c, TA("第二出线报告数量", "Line 2 Report Count"), A.num(A.u8(c, off + 2)), off + 2, 1)
    A.add(k, c, TA("第三出线报告数量", "Line 3 Report Count"), A.num(A.u8(c, off + 3)), off + 3, 1)
    if off + 4 + 2 * cnt > c.n then
        A.err(out, g, A.notify_why(dlen, need_before + 4 + 2 * cnt))
        A.tail(k, c, A.unparsed(), off + 4)
        out[g].kids = k
        return -1
    end
    local p = off + 4
    for line = 0, 2 do
        local lc = A.u8(c, off + 1 + line)
        if lc > 0 then
            local dirty = phase ~= CollectionPhase.Default and phase ~= line + 1
            local ln = string.format(TA("第%d出线", "Line %d"), line + 1)
            if dirty then ln = ln .. " (" .. TA("非有效相线", "Not the Valid Phase Line") .. ")" end
            local lg = A.grp(k, ln)
            local lk = {}
            for i = 1, lc do
                local v, bad = nil, false
                if feature == AreaFeatureType.Voltage then
                    local x = A.bcd16(c, p)
                    bad = x < 0
                    v = bad and A.hex(c, p, 2) or string.format("%d.%d V", math.floor(x / 10), x % 10)
                elseif feature == AreaFeatureType.Frequency then
                    local x = A.bcd16(c, p)
                    bad = x < 0
                    v = bad and A.hex(c, p, 2) or string.format("%d.%02d Hz", math.floor(x / 100), x % 100)
                else
                    local x = A.bits(c, p, 0, 16)
                    if x >= 32768 then x = x - 65536 end
                    v = A.num(x) .. T(" (单位 1/3125000 s)", " (unit 1/3125000 s)")
                end
                local pre = (feature == AreaFeatureType.Voltage) and "V" or ((feature == AreaFeatureType.Frequency) and "F" or "T")
                local iv = A.add(lk, c, pre .. A.num(i), v, p, 2)
                if bad and not dirty then A.err(lk, iv, T("台区特征值 BCD 编码非法", "Invalid BCD in Area Feature Value")) end
                p = p + 2
            end
            k[lg].kids = lk
        end
    end
    out[g].kids = k
    return p
end
function app_spec.area(out, c)
    local A = app_spec
    local h = A.head(out, c, 12)
    if h < 0 then return false end
    local feature, ctype = A.u8(c, 10), A.u8(c, 11)
    local dlen = c.n - 12
    A.add(out, c, TA("方向位 [1b]", "Direction Bit [1b]"),
        A.enum(A.bits(c, 1, 4, 1), { [0] = T("下行", "Downlink"), [1] = T("上行", "Uplink") }), 1, 1)
    A.add(out, c, TA("启动位 [1b]", "Start Bit [1b]"),
        A.enum(A.bits(c, 1, 5, 1), { [0] = T("来自从动站", "From Responder"), [1] = T("来自启动站", "From Initiator") }), 1, 1)
    local phase = A.bits(c, 1, 6, 2)
    A.add(out, c, TA("采集相位 [2b]", "Collection Phase [2b]"), A.enum(phase, {
        [0] = T("默认相位", "Default Phase"), [1] = T("CCO 第一出线相位", "CCO Line 1 Phase"),
        [2] = T("CCO 第二出线相位", "CCO Line 2 Phase"), [3] = T("CCO 第三出线相位", "CCO Line 3 Phase") }), 1, 1)
    A.add(out, c, TA("报文序号 [16b]", "Message Sequence [16b]"), A.num(A.bits(c, 2, 0, 16)), 2, 2)
    A.add(out, c, TA("MAC地址", "MAC Address"), A.mac(c, 4), 4, 6)
    A.add(out, c, TA("特征类型", "Feature Type"), A.enum(feature, { [1] = T("工频电压特征", "Mains Voltage Feature"),
        [2] = T("工频频率特征", "Mains Frequency Feature"), [3] = T("工频周期特征", "Mains Period Feature") }), 10, 1)
    local ict = A.add(out, c, TA("采集类型", "Collection Type"), A.enum(ctype, {
        [1] = T("台区特征采集启动", "Start Feature Collection"), [2] = T("台区特征信息收集", "Collect Feature Info"),
        [3] = T("台区特征信息告知", "Feature Info Notification"), [4] = T("台区判别结果查询", "Area Identification Query"),
        [5] = T("台区判别结果信息", "Area Identification Result") }), 11, 1)
    if h == 0 then A.tail(out, c, A.unparsed(), 12); return true end
    if ctype == AreaCollectType.StartCollection or ctype == AreaCollectType.AreaResult then
        local need = (ctype == AreaCollectType.StartCollection) and 8 or 10
        if dlen ~= need then
            if ctype == AreaCollectType.StartCollection then
                A.err(out, ict, A.fmt("台区特征采集启动数据长度 %d 字节，HDC2.0-4.3 表30 应为 8 字节",
                    "Feature Collection Start Data Is %d Bytes, HDC2.0-4.3 Table 30 Requires 8 Bytes", dlen))
            else
                A.err(out, ict, A.fmt("台区判别结果信息数据长度 %d 字节，HDC2.0-4.3 表35 应为 10 字节",
                    "Area Identification Result Data Is %d Bytes, HDC2.0-4.3 Table 35 Requires 10 Bytes", dlen))
            end
        end
        if dlen < need then A.tail(out, c, TA("数据(DATA)", "Data (DATA)"), 12); return true end
        local g = A.grp(out, TA("数据(DATA)", "Data (DATA)"))
        local k = {}
        if ctype == AreaCollectType.StartCollection then
            A.add(k, c, TA("起始NTB", "Start NTB"), A.num(A.bits(c, 12, 0, 32)), 12, 4)
            A.add(k, c, TA("采集周期", "Collection Period"), A.num(A.u8(c, 16)) .. " s", 16, 1)
            A.add(k, c, TA("采集数量", "Collection Count"), A.num(A.u8(c, 17)), 17, 1)
            A.add(k, c, TA("采集序列号", "Collection Sequence Number"), A.num(A.u8(c, 18)), 18, 1)
            A.rsv(k, c, 19, 0, 8)
        else
            A.add(k, c, "TEI", A.num(A.bits(c, 12, 0, 16)), 12, 2)
            A.add(k, c, TA("台区判别过程结束标志", "Identification Finished Flag"), A.enum(A.u8(c, 14),
                { [0] = T("识别进行中", "In Progress"), [1] = T("识别过程结束", "Finished") }), 14, 1)
            A.add(k, c, TA("台区识别结果", "Area Identification Result"), A.enum(A.u8(c, 15), {
                [0] = T("识别结果未知", "Unknown"), [1] = T("是本台区", "Same Area"), [2] = T("不是本台区", "Different Area") }), 15, 1)
            A.add(k, c, TA("正确隶属CCO地址", "Correct CCO Address"), A.mac(c, 16), 16, 6)
        end
        out[g].kids = k
        A.tail(out, c, A.extra_name(), 12 + need)
        return true
    end
    if ctype == AreaCollectType.CollectInfo or ctype == AreaCollectType.AreaQuery then
        if dlen ~= 0 then
            A.err(out, ict, A.fmt("采集类型 %d 数据域应为空，实际 %d 字节", "Collection Type %d Requires Empty Data, Got %d Bytes", ctype, dlen))
            A.tail(out, c, A.extra_name(), 12)
        end
        return true
    end
    if ctype == AreaCollectType.FeatureNotify and feature >= AreaFeatureType.First and feature <= AreaFeatureType.Last then
        if dlen < 8 then
            A.err(out, ict, A.fmt("台区特征信息告知数据长度 %d 字节，不足 HDC2.0-4.3 表31 固定部分 8 字节",
                "Feature Notification Data Is %d Bytes, Shorter than the Fixed Part of HDC2.0-4.3 Table 31 (8 Bytes)", dlen))
            A.tail(out, c, TA("数据(DATA)", "Data (DATA)"), 12)
            return true
        end
        local mode = A.bits(c, 12, 12, 2)
        local g = A.grp(out, TA("数据(DATA)", "Data (DATA)"))
        local k = {}
        A.add(k, c, "TEI [12b]", A.num(A.bits(c, 12, 0, 12)), 12, 2)
        A.add(k, c, TA("采集方式 [2b]", "Collection Mode [2b]"), A.enum(mode, { [1] = T("下降沿采集", "Falling Edge"),
            [2] = T("上升沿采集", "Rising Edge"), [3] = T("双沿采集", "Both Edges") }), 13, 1)
        A.rsv(k, c, 13, 6, 2)
        A.add(k, c, TA("采集序列号", "Collection Sequence Number"), A.num(A.u8(c, 14)), 14, 1)
        -- 表31(HDC1.0-4.3 表57)「告知总数量 = 台区特征信息序列包含的数据个数」,按 Ron 2026-12-14 裁定:
        -- 采集相位 0 ⇒ 三条出线都有效,应等于该序列三条出线报告数量之和;1/2/3 ⇒ 仅该出线有效,应等于该出线报告数量。
        -- 双沿采集序列1、序列2 各自与告知总数量比对(不相加);不符 ⇒ 告知总数量标红写明采集相位与应有值;
        -- 序列头不足 4 字节(报告数量未知)不比对(与 C++ 同口径)
        local tot = A.u8(c, 15)
        local itot = A.add(k, c, TA("告知总数量", "Notified Total Count"), A.num(tot), 15, 1)
        local function check_tot(so, si)
            if so + 4 > c.n then return end
            local want
            if phase == CollectionPhase.Default then want = A.u8(c, so + 1) + A.u8(c, so + 2) + A.u8(c, so + 3)
            else want = A.u8(c, so + phase) end
            if want == tot then return end
            if phase == CollectionPhase.Default then
                A.err(k, itot, A.fmt("采集相位 0（三条出线均有效）：告知总数量 %d 应等于台区特征信息序列%d三条出线报告数量之和 %d",
                    "Collection Phase 0 (All Three Lines Valid): Notified Total Count %d Should Equal Feature Sequence %d Line Report Count Sum %d",
                    tot, si, want))
            else
                A.err(k, itot, A.fmt("采集相位 %d（仅第%d出线有效）：告知总数量 %d 应等于台区特征信息序列%d第%d出线报告数量 %d",
                    "Collection Phase %d (Only Line %d Valid): Notified Total Count %d Should Equal Feature Sequence %d Line %d Report Count %d",
                    phase, phase, tot, si, phase, want))
            end
        end
        check_tot(20, 1)
        A.add(k, c, TA("起始采集NTB1", "Start Collection NTB1"), A.num(A.bits(c, 16, 0, 32)), 16, 4)
        local p = A.seq(k, c, 20, feature, 1, dlen, 8, phase)
        if p >= 0 and feature == AreaFeatureType.Period and mode == CollectionMode.BothEdges then
            if p + 4 > c.n then
                -- 起始采集NTB2 不足 4 字节或完全缺失(序列1 恰好结束于载荷末尾):一律出该节点并标红
                -- (缺失时 0 字节、无高亮,同 A.seq 对恰好缺失序列头的口径),序列2 随之缺失
                local i = A.add(k, c, TA("起始采集NTB2", "Start Collection NTB2"), A.hex(c, p, c.n - p), p, c.n - p)
                A.err(k, i, A.notify_why(dlen, p + 4 - 12))
                p = -1
            else
                A.add(k, c, TA("起始采集NTB2", "Start Collection NTB2"), A.num(A.bits(c, p, 0, 32)), p, 4)
                check_tot(p + 4, 2)
                p = A.seq(k, c, p + 4, feature, 2, dlen, p + 4 - 12, phase)
            end
        end
        out[g].kids = k
        if p >= 0 and p < c.n then
            local i = A.tail(out, c, A.extra_name(), p)
            A.err(out, i, A.notify_why(dlen, p - 12))
        end
        return true
    end
    A.tail(out, c, TA("数据(DATA)", "Data (DATA)"), 12)
    return true
end

-- 0x00A2 查询ID信息(表37/38,附录A)
function app_spec.query_id(out, c)
    local A = app_spec
    if c.n < 2 then return A.short(c, 4) end
    local dir, idt = A.bits(c, 1, 4, 1), A.bits(c, 1, 5, 3)
    local hok = 1
    if dir == TransDirection.Downlink then
        hok = A.head(out, c, 4)
        if hok < 0 then return false end
    else
        if c.n < 5 then return A.short(c, 5) end
        local h = A.head_var(out, c, { 4, 5 })
        if h < 0 then return false end
        if h == 0 then
            -- 报文头长度不在取值表(4/5,按规约取值不放宽)内 ⇒ 规则③:已能确定的字段(方向位/ID类型/报文序号,位置固定与头长无关)
           -- 照常输出,其后自 byte4「未解析数据」(head_var 已出的 byte1 起未解析数据撤回)
            if #out > 0 and (out[#out].name:gsub(" %[%d+[bB]%]$", "")) == A.unparsed() then out[#out] = nil end
            hok = 0
        end
    end
    A.add(out, c, TA("方向位 [1b]", "Direction Bit [1b]"), A.enum(dir, { [0] = T("下行", "Downlink"), [1] = T("上行", "Uplink") }), 1, 1)
    A.add(out, c, TA("ID类型 [3b]", "ID Type [3b]"), A.enum(idt, {
        [0] = T("模块ID(同历史扩展协议兼容)", "Module ID (Legacy Extension Compatible)"),
        [1] = T("芯片ID", "Chip ID"), [2] = T("模块ID", "Module ID") }), 1, 1)
    A.add(out, c, TA("报文序号 [16b]", "Message Sequence [16b]"), A.num(A.bits(c, 2, 0, 16)), 2, 2)
    if dir == TransDirection.Downlink or hok == 0 then
        if hok == 0 then A.tail(out, c, A.unparsed(), 4) else A.extra(out, c, 4) end
        return true
    end
    local n = A.u8(c, 4)
    local inn = A.add(out, c, TA("ID长度N", "ID Length N"), A.num(n), 4, 1)
    local want = (idt == QueryIdType.Chip) and 24 or (((idt == QueryIdType.ModuleLegacy) or (idt == QueryIdType.Module)) and 11 or -1)
    if want >= 0 and n ~= want then A.err(out, inn, A.req(A.num(want))) end
    local avail = c.n - 5
    if n + 1 > avail then
        A.err(out, inn, A.dlen_why(n, math.max(0, avail - 1)))
        A.tail(out, c, TA("ID信息", "ID Info"), 5)
        return true
    end
    if idt == QueryIdType.Chip and n == 24 then
        local g = A.addv(out, c, TA("ID信息", "ID Info"), A.hex(c, 5, n), 5, n)
        local k = {}
        A.add(k, c, TA("固定值(字节1-3)", "Fixed Value (Bytes 1-3)"), A.hex(c, 5, 3), 5, 3)
        A.add(k, c, TA("固定值(字节4-6，中国电力科学研究院)", "Fixed Value (Bytes 4-6, CEPRI)"), A.hex(c, 8, 3), 8, 3)
        A.add(k, c, TA("设备类型", "Device Type"), A.enum(A.u8(c, 11), { [1] = T("窄带载波通信单元", "Narrowband PLC Unit"),
            [2] = T("高速载波通信单元", "High-Speed PLC Unit"), [3] = T("双模通信单元", "Dual-Mode Communication Unit") }), 11, 1)
        A.add(k, c, TA("厂商代码", "Vendor Code"), A.hex(c, 12, 2), 12, 2)
        A.add(k, c, TA("芯片型号", "Chip Model"), A.hex(c, 14, 2), 14, 2)
        A.add(k, c, TA("设备序列号", "Device Serial Number"), A.hex(c, 16, 5), 16, 5)
        A.add(k, c, TA("校验码", "Check Code"), A.hex(c, 21, 8), 21, 8)
        out[g].kids = k
    elseif n > 0 then
        A.addv(out, c, TA("ID信息", "ID Info"), A.hex(c, 5, n), 5, n)
    end
    A.add(out, c, TA("设备类型", "Device Type"), A.enum(A.u8(c, 5 + n), {
        [1] = T("抄控器", "Collector"), [2] = T("终端本地通信单元", "Terminal Local Communication Unit"),
        [3] = T("单相电表通信单元", "Single-Phase Meter Communication Unit"), [4] = T("中继器", "Repeater"),
        [5] = T("II型采集器", "Type II Data Collector"), [6] = T("I型采集器单元", "Type I Collector Unit"),
        [7] = T("三相电表通信单元", "3-Phase Meter Comm Unit") }), 5 + n, 1)
    -- 多余字节标红归属与规则②一致:有个数/长度字段时由该字段标红,「多余字节」只出 hex(复核意见四统一口径)
    if 6 + n < c.n then A.err(out, inn, A.dlen_why(n, c.n - 6)) end
    A.tail(out, c, A.extra_name(), 6 + n)
    return true
end

-- 0x00A3 精准校时(表36,报文头 8B)
function app_spec.precise_time(out, c)
    local A = app_spec
    local h = A.head(out, c, 8)
    if h < 0 then return false end
    local dlen = A.bits(c, 1, 4, 12)
    local il = A.add(out, c, TA("转发数据长度 [12b]", "Forward Data Length [12b]"), A.num(dlen), 1, 2)
    A.add(out, c, TA("报文序号 [8b]", "Message Sequence [8b]"), A.num(A.u8(c, 3)), 3, 1)
    A.add(out, c, "NTB", A.num(A.bits(c, 4, 0, 32)), 4, 4)
    if h == 0 then A.tail(out, c, A.unparsed(), 8); return true end
    A.body(out, c, il, nil, 0, TA("数据(DATA)", "Data (DATA)"), 8, dlen)
    return true
end

-- 0x00E6 告警温度门限配置下行(表60;报文头长度 2,载荷定长 4B)。与 C++ app_spec_temp_threshold 同口径:
-- 上行(方向位=1,表16 确认报文)仍走下方通用报文头分支,不经此处;实际 < 2 ⇒ 整体回退;
-- 版本号≠1 / 报文头长度≠2 ⇒ 标红,后者 byte2 起「未解析数据」;实际 2-3B ⇒ 报警门限值按实际字节 hex 标红;
-- 实际 > 4B ⇒「多余字节」标红;BCD 非法 ⇒ 报警门限值显示原文 hex 并标红。
function app_spec.temp_threshold(out, c)
    local A = app_spec
    local h = A.head(out, c, 2)
    if h < 0 then return false end
    A.rsv(out, c, 1, 4, 4)
    if h == 0 then A.tail(out, c, A.unparsed(), 2); return true end
    local name = TA("报警门限值 [BCD XXX.X ℃]", "Alarm Threshold [BCD XXX.X ℃]")
    if c.n < 4 then
        local i = A.addv(out, c, name, A.hex(c, 2, c.n - 2), 2, c.n - 2)
        A.err(out, i, A.fmt("载荷长度 %d 字节，按规约应为 %d 字节", "Payload Is %d Bytes, Spec Requires %d Bytes", c.n, 4))
        return true
    end
    -- 小端在前:byte2 = 个位/小数位,byte3 = 百位/十位 ⇒ XXX.X
    local t = A.bcd16(c, 2)
    if t < 0 then
        local i = A.add(out, c, name, A.hex(c, 2, 2), 2, 2)
        A.err(out, i, T("报警门限值 BCD 编码非法", "Invalid BCD in Alarm Threshold"))
    else
        A.add(out, c, name, string.format("%d.%d ℃", math.floor(t / 10), t % 10), 2, 2)
    end
    A.extra(out, c, 4)
    return true
end
-- 0x00E6 下行解析入口(不做端口/安全机制判定,与 C++ switch 分支同口径);返回 ok, nodes, why
function app_spec.decode_e6(B, n)
    local c = { B = B, n = n, rsv = 0, why = nil }
    local out = {}
    local ok = app_spec.temp_threshold(out, c)
    return ok, out, c.why
end

-- =========================================================================
-- 0x0005 单向业务报文(表57,上行表16)、0x00E2 分钟采集任务配置(表41-43)、0x00E3 分钟采集任务数据读取
-- (表44/45)、0x00E5 多用户应用聚合帧(表58/59)、0x00E7 采集任务数据汇聚读取/设置(表46-52)、
-- 0x00E8 数据项抄读汇聚(表53-56):与 C++ gw_2026_msdu_parser.cpp 对应 switch 分支逐节点同口径
-- (原内联标注口径:异常以「(异常,…)」内联在字段值后、不足处补「(消息截断)」节点,不标红;
-- 未按格式解析时调用方在已出节点后补「Payload」载荷原文,同 C++ parsed=false)。
-- 节点 off/len 与 C++ 一致按原值记录(ia_f 不截取;C++ 各分支自身已按实际长度守卫)。
-- 0x00E6 不在此列(下行走 app_spec.decode_e6 表60,上行走下方通用报文头分支)。
-- =========================================================================
-- 原值节点(off/len 不截取,对应 C++ rel_start = app_base + off, rel_len = len;len 可为 0,
-- 由 render 按无范围节点添加)
function app_spec.ia_f(list, name, value, off, len)
    local n = { name = name, value = value, kids = {} }
    if off ~= nil then n.off = off; n.len = len end
    list[#list + 1] = n
    return n
end
-- 变长字节串原值节点(转发数据/数据内容/DATA/数据项N数据等):构造时即标「[NB]」(C++ 构造处 annotate var 同)
function app_spec.ia_fv(list, name, value, off, len)
    local n = app_spec.ia_f(list, name, value, off, len)
    if off ~= nil then n.name = app_spec.size_annot(name, value, len, len, true) end
    return n
end
-- 建完后统一补比特位/字节数标注(C++ app_field_size::annotate_tree 同口径):有范围(off ≥ 0、len > 0)的节点;
-- 名以「(」开头的说明节点与载荷原文「Payload」「EventPacket Payload」按变长字节串标「[NB]」(C++ annotate_raw)
function app_spec.size_tree(nodes)
    for _, nd in ipairs(nodes) do
        if nd.off ~= nil and nd.off >= 0 then
            local raw = nd.name:sub(1, 1) == "(" or nd.name == "Payload" or nd.name == "EventPacket Payload"
            nd.name = app_spec.size_annot(nd.name, nd.value, nd.len, nd.len, raw)
        end
        app_spec.size_tree(nd.kids)
    end
end
function app_spec.ia_g(list, name)
    local n = { name = name, value = "", kids = {} }
    list[#list + 1] = n
    return n
end
function app_spec.ia_trunc(list, need, got)
    list[#list + 1] = { name = TA("(消息截断)", "(Message truncated)"), kids = {},
        value = string.format(T("消息截断：期望至少 %d 字节，实际 %d 字节", "Message truncated: expected at least %d bytes, got %d"), need, got) }
end
-- 同层最后一个同名节点值后追加 note;找不到时追加同名节点(值为 note 去首尾空白)
function app_spec.ia_note(list, name, note)
    for i = #list, 1, -1 do
        if list[i].name == name then list[i].value = list[i].value .. note; return end
    end
    list[#list + 1] = { name = name, value = (note:gsub("^%s+", ""):gsub("%s+$", "")), kids = {} }
end
function app_spec.ia_anom_req(v) return string.format(T(" (异常,规约应为 %s)", " (invalid, spec %s)"), v) end
-- 公共头:协议版本号(异常内联)+ 报文头长度;返回报文头长度,不足 2B 返回 -1
function app_spec.ia_head(out, c)
    local A = app_spec
    if c.n < 2 then return -1 end
    local ver, hlen = A.bits(c, 0, 0, 6), A.bits(c, 0, 6, 6)
    A.ia_f(out, TA("协议版本号 [6b]", "Protocol Version [6b]"),
        A.num(ver) .. (ver == AppProtocolVersion.Current and "" or A.ia_anom_req("1")), 0, 1)
    A.ia_f(out, TA("报文头长度 [6b]", "Header Length [6b]"), A.num(hlen), 0, 2)
    return hlen
end
function app_spec.ia_hlen_anom(out, hlen, expect)
    if hlen < 0 or hlen == expect then return end
    app_spec.ia_note(out, TA("报文头长度 [6b]", "Header Length [6b]"), app_spec.ia_anom_req(app_spec.num(expect)))
end
function app_spec.ia_ud(d) return d == 1 and T("上行", "Uplink") or T("下行", "Downlink") end
function app_spec.ia_dir(out, c)
    local A = app_spec
    if c.n < 2 then return end
    local d = A.bits(c, 1, 4, 1)
    A.ia_f(out, TA("方向位 [1b]", "Direction Bit [1b]"), string.format("%d - %s", d, A.ia_ud(d)), 1, 1)
end
function app_spec.ia_kv(v, s) return string.format("%d - %s", v, s) end
function app_spec.ia_rsv() return T("保留", "Reserved") end
-- 表16 确认报文体(0x0005/0x00E6 上行确认);图21 画有 16b 选项字而表16 无(HDC1.0 图21/表34 同),以表16 为准,
-- 见 docs/protocol_doc/gw/HDC1.0/第4_3部分应用层_笔误勘误.md
function app_spec.ia_confirm_body(out, c)
    local A = app_spec
    A.ia_dir(out, c)
    local cf = A.bits(c, 1, 5, 1)
    A.ia_f(out, TA("确认位 [1b]", "Confirm Bit [1b]"), A.ia_kv(cf, cf == ConfirmBit.Ack and T("确认", "ACK") or T("否认", "NACK")), 1, 1)
    A.ia_f(out, A.ia_rsvf(2), A.num(A.bits(c, 1, 6, 2)), 1, 1)
    A.ia_f(out, TA("报文序号 [16b]", "Message Sequence [16b]"), A.num(A.bits(c, 2, 0, 16)), 2, 2)
end
-- 0x0005 / 0x00E6 上行(方向位=1)按表16 确认报文;返回 true 表示已按上行处理
function app_spec.ia_uplink_confirm(out, c)
    local A = app_spec
    if c.n < 2 or A.bits(c, 1, 4, 1) == 0 then return false end
    A.ia_f(out, TA("上行报文格式", "Uplink Format"), T("确认报文(HDC2.0-4.3 表16)", "Confirm Message (HDC2.0-4.3 Table 16)"))
    if c.n < 4 then
        A.ia_head(out, c)
        A.ia_trunc(out, 4, c.n)
        return true
    end
    local hlen = A.ia_head(out, c)
    A.ia_hlen_anom(out, hlen, 4)
    A.ia_confirm_body(out, c)
    return true
end
-- 6 字节 BCD 冻结时刻 → "YY-MM-DD HH:MM:SS";非法 BCD 显示 "?"
function app_spec.ia_bcd_time(c, off)
    local A = app_spec
    if off + 6 > c.n then return "" end
    local p = {}
    for i = 0, 5 do
        local v = A.bcd2dec(A.u8(c, off + i))
        p[#p + 1] = v < 0 and "?" or string.format("%02d", v)
    end
    return string.format("%s-%s-%s %s:%s:%s", p[1], p[2], p[3], p[4], p[5], p[6])
end
function app_spec.ia_task(v)
    return app_spec.ia_kv(v, v == TaskNumber.All and T("全部任务", "All Tasks")
        or (v <= TaskNumber.MaxValid and T("有效", "Valid") or app_spec.ia_rsv()))
end
function app_spec.ia_p2(v)   -- 协议类型(表42/44/45):2 = 645—2007,3 = 698.45
    return app_spec.ia_kv(v, v == Hdc20ProtocolType2.Dlt645_2007 and T("DL/T 645—2007", "DL/T 645—2007")
        or (v == Hdc20ProtocolType2.Dlt698 and T("DL/T 698.45", "DL/T 698.45") or app_spec.ia_rsv()))
end
function app_spec.ia_p0(v)   -- 协议类型(表47/52/56):0 = 645—2007,1 = 698.45
    return app_spec.ia_kv(v, v == Hdc20ProtocolType0.Dlt645_2007 and T("DL/T 645—2007", "DL/T 645—2007")
        or (v == Hdc20ProtocolType0.Dlt698 and T("DL/T 698.45", "DL/T 698.45") or app_spec.ia_rsv()))
end
function app_spec.ia_comp(v)
    local s = ({ [0] = T("不启用", "Not Enabled"), [1] = T("LZ4算法", "LZ4 Algorithm"), [2] = T("LZMA", "LZMA") })[v]
    return app_spec.ia_kv(v, s or app_spec.ia_rsv())
end
-- CRC16 校验域(表51/55:byte10-11 存值,范围 byte12 起到末尾,MODBUS)
function app_spec.ia_crc16(out, c)
    local A = app_spec
    local stored = A.u8(c, 10) + A.u8(c, 11) * 256
    local calc = 0
    if c.n - 12 > 0 then
        calc = 0xFFFF
        for i = 12, c.n - 1 do
            calc = bxor(calc, A.u8(c, i))
            for _ = 1, 8 do
                if calc % 2 == 1 then calc = bxor(math.floor(calc / 2), 0xA001) else calc = math.floor(calc / 2) end
            end
        end
    end
    A.ia_f(out, TA("CRC16校验 [MODBUS]", "CRC16 Check [MODBUS]"),
        string.format("0x%04x %s", stored, stored == calc and "OK" or "FAIL"), 10, 2)
end
-- 响应数据整体长度(byte12-13)+ 与实际不符内联标注
function app_spec.ia_resp_len(out, c)
    local A = app_spec
    local name = TA("响应数据整体长度 [16b]", "Response Data Total Length [16b]")
    local rl = A.u8(c, 12) + A.u8(c, 13) * 256
    A.ia_f(out, name, A.num(rl), 12, 2)
    if rl ~= c.n - 14 then
        A.ia_note(out, name, string.format(T(" (异常,实际 %s)", " (invalid, actual %s)"), A.num(c.n - 14)))
    end
end
-- 电表响应 byte0(协议类型 4b + 设备类型 1b + 保留 3b)+ MAC(1-6)
function app_spec.ia_meter_b0(mg, c, off)
    local A = app_spec
    local b0 = A.u8(c, off)
    A.ia_f(mg, TA("协议类型 [4b]", "Protocol Type [4b]"), A.ia_p0(b0 % 16), off, 1)
    local dt = math.floor(b0 / 16) % 2
    A.ia_f(mg, TA("设备类型 [1b]", "Device Type [1b]"), A.ia_kv(dt, dt == DeviceTypeBit.Module and T("模块", "Module") or T("电表", "Meter")), off, 1)
    A.ia_f(mg, A.ia_rsvf(3), A.num(math.floor(b0 / 32) % 8), off, 1)
    -- 5.14 电表 MAC:按电表地址小端反序(口径见表47 处说明)
    A.ia_f(mg, TA("电表MAC地址", "Meter MAC Address"), A.meter_addr(c, off + 1), off + 1, 6)
end
function app_spec.ia_compressed(out, c, comp)
    local A = app_spec
    A.ia_fv(out, TA("电表响应数据(压缩)", "Meter Response Data (Compressed)"),
        A.hex(c, 14, c.n - 14) .. " - " .. (comp == CompressionType.Lz4 and T("LZ4算法", "LZ4 Algorithm") or T("LZMA", "LZMA")), 14, c.n - 14)
end

-- ---- 0x0005 单向业务报文(HDC2.0-4.3 表57;上行 §5.15.2 为表16 确认报文) ----
function app_spec.ia_0005(out, c)
    local A = app_spec
    if A.ia_uplink_confirm(out, c) then return true end
    if c.n < 6 then A.ia_trunc(out, 6, c.n); return false end
    local hlen = A.ia_head(out, c)
    A.ia_hlen_anom(out, hlen, 6)   -- 表57 未给数值,按布局 byte0-5 共 6
    A.ia_f(out, A.ia_rsvf(4), A.num(A.bits(c, 1, 4, 4)), 1, 1)
    local proto, dlen = A.bits(c, 2, 0, 4), A.bits(c, 2, 4, 12)
    local ps = ({ [0] = T("透明传输", "Transparent Transmission"), [2] = T("DL/T 645—2007", "DL/T 645—2007"),
        [3] = T("DL/T 698.45", "DL/T 698.45") })[proto] or A.ia_rsv()
    A.ia_f(out, TA("转发数据的规约类型 [4b]", "Forward Data Protocol Type [4b]"), A.ia_kv(proto, ps), 2, 1)
    local lname = TA("转发数据长度 [12b]", "Forward Data Length [12b]")
    A.ia_f(out, lname, A.num(dlen), 2, 2)
    A.ia_f(out, TA("报文序号 [16b]", "Message Sequence [16b]"), A.num(A.bits(c, 4, 0, 16)), 4, 2)
    local avail = math.min(dlen, c.n - 6)
    A.ia_fv(out, TA("转发数据", "Forward Data"), A.hex(c, 6, avail), 6, avail)
    if dlen > avail then
        A.ia_trunc(out, 6 + dlen, c.n)
    elseif dlen < c.n - 6 then
        A.ia_note(out, lname, string.format(T(" (异常,实际余量 %s)", " (invalid, actual remaining %s)"), A.num(c.n - 6)))
    end
    return true
end

-- ---- 0x00E2 分钟采集任务配置(HDC2.0-4.3 表41 下行/表42 任务配置信息/表43 上行) ----
function app_spec.ia_00e2(out, c)
    local A = app_spec
    if c.n < 2 then return false end
    local hl = A.ia_head(out, c)
    if hl ~= 16 and hl ~= 15 then
        A.ia_note(out, TA("报文头长度 [6b]", "Header Length [6b]"), A.ia_anom_req("16/15"))
        return false
    end
    A.ia_f(out, A.ia_rsvf(4), A.num(A.bits(c, 1, 4, 4)), 1, 1)
    local task_n, b13 = TA("任务号", "Task Number"), 0
    if hl == 16 then
        if c.n < 16 then A.ia_trunc(out, 16, c.n); return true end
        A.ia_f(out, TA("报文序号 [32b]", "Message Sequence [32b]"), A.num(A.bits(c, 2, 0, 32)), 2, 4)
        local cfg = A.ia_g(out, TA("任务配置信息", "Task Config Info")).kids
        A.ia_f(cfg, TA("目的MAC地址", "Destination MAC Address"), A.mac(c, 6), 6, 6)
        A.ia_f(cfg, task_n, A.ia_task(A.u8(c, 12)), 12, 1)
        b13 = A.u8(c, 13)
        A.ia_f(cfg, TA("启动/删除标志 [1b]", "Start/Delete Flag [1b]"),
            A.ia_kv(b13 % 2, b13 % 2 == 1 and T("启用", "Enabled") or T("删除", "Delete")), 13, 1)
        A.ia_f(cfg, TA("协议类型 [3b]", "Protocol Type [3b]"), A.ia_p2(math.floor(b13 / 2) % 8), 13, 1)
        local mt = math.floor(b13 / 16) % 4
        local ms = ({ [0] = T("单相表", "Single-Phase Meter"), [1] = T("三相表", "Three-Phase Meter"),
            [2] = T("其他表计", "Other Meter") })[mt] or A.ia_rsv()
        A.ia_f(cfg, TA("表类型 [2b]", "Meter Type [2b]"), A.ia_kv(mt, ms), 13, 1)
        A.ia_f(cfg, A.ia_rsvf(2), A.num(math.floor(b13 / 64) % 4), 13, 1)
        A.ia_f(cfg, TA("采集周期", "Collection Period"), A.num(A.u8(c, 14)) .. " min", 14, 1)
        local n = A.u8(c, 15)
        local nn = TA("数据项个数n", "Data Item Count n")
        A.ia_f(cfg, nn, A.num(n), 15, 1)
        if n > 16 then   -- 表42 注2:数据项个数 n 最大 16
            A.ia_note(cfg, nn, string.format(T(" (异常,规约最大 %s)", " (invalid, spec max %s)"), "16"))
        end
        local np = math.min(n, 16)
        local off, i = 16, 0
        while i < np and off + 5 <= c.n do
            local ig = A.ia_g(cfg, string.format(TA("数据项[%d]", "Data Item [%d]"), i + 1)).kids
            A.ia_f(ig, TA("数据项标识", "Data Item ID"), A.hex(c, off, 4), off, 4)
            A.ia_f(ig, TA("数据项回复长度", "Data Item Reply Length"), A.num(A.u8(c, off + 4)), off + 4, 1)
            off = off + 5
            i = i + 1
        end
        if i < np then A.ia_trunc(cfg, off + 5 * (np - i), c.n) end
    else
        if c.n < 15 then A.ia_trunc(out, 15, c.n); return true end
        A.ia_f(out, TA("报文序号 [32b]", "Message Sequence [32b]"), A.num(A.bits(c, 2, 0, 32)), 2, 4)
        A.ia_f(out, TA("源MAC地址", "Source MAC Address"), A.mac(c, 6), 6, 6)
        A.ia_f(out, task_n, A.ia_task(A.u8(c, 12)), 12, 1)
        b13 = A.u8(c, 13)
        A.ia_f(out, TA("启动/删除标志 [1b]", "Start/Delete Flag [1b]"),
            A.ia_kv(b13 % 2, b13 % 2 == 1 and T("启用", "Enabled") or T("删除", "Delete")), 13, 1)
        local r = math.floor(b13 / 2) % 2
        A.ia_f(out, TA("结果 [1b]", "Result [1b]"), A.ia_kv(r, r == SetResult.Failed and T("设置失败", "Set Failed") or T("设置成功", "Set OK")), 13, 1)
        A.ia_f(out, A.ia_rsvf(6), A.num(math.floor(b13 / 4) % 64), 13, 1)
        A.ia_f(out, TA("采集周期", "Collection Period"), A.num(A.u8(c, 14)) .. " min", 14, 1)
    end
    return true
end

-- ---- 0x00E3 分钟采集任务数据读取(HDC2.0-4.3 表44 下行/表45 上行) ----
function app_spec.ia_00e3(out, c)
    local A = app_spec
    if c.n < 2 then return false end
    local hl = A.ia_head(out, c)
    local down = A.bits(c, 1, 4, 1) == 0
    A.ia_hlen_anom(out, hl, down and 20 or 23)
    A.ia_dir(out, c)
    A.ia_f(out, A.ia_rsvf(3), A.num(A.bits(c, 1, 5, 3)), 1, 1)
    local need = down and 20 or 23
    if c.n < need then A.ia_trunc(out, need, c.n); return true end
    A.ia_f(out, TA("报文序号 [32b]", "Message Sequence [32b]"), A.num(A.bits(c, 2, 0, 32)), 2, 4)
    local b6 = A.u8(c, 6)
    A.ia_f(out, TA("协议类型 [3b]", "Protocol Type [3b]"), A.ia_p2(b6 % 8), 6, 1)
    local mt = math.floor(b6 / 8) % 4
    local ms = ({ [0] = T("单相", "Single Phase"), [1] = T("三相", "Three Phase"),
        [2] = T("其他表计", "Other Meter") })[mt] or A.ia_rsv()
    A.ia_f(out, TA("电表类型 [2b]", "Meter Type [2b]"), A.ia_kv(mt, ms), 6, 1)
    if down then
        A.ia_f(out, A.ia_rsvf(3), A.num(math.floor(b6 / 32) % 8), 6, 1)
        A.ia_f(out, TA("目的MAC地址", "Destination MAC Address"), A.mac(c, 7), 7, 6)
    else
        local r = math.floor(b6 / 32) % 8
        local rs = ({ [0] = T("响应成功", "Response OK"), [1] = T("任务不存在", "Task Not Found"),
            [2] = T("无冻结数据", "No Freeze Data"), [3] = T("其他原因", "Other Reason") })[r] or A.ia_rsv()
        A.ia_f(out, TA("响应结果 [3b]", "Response Result [3b]"), A.ia_kv(r, rs), 6, 1)
        A.ia_f(out, TA("源MAC地址", "Source MAC Address"), A.mac(c, 7), 7, 6)
    end
    A.ia_f(out, TA("任务号", "Task Number"), A.num(A.u8(c, 13)), 13, 1)
    A.ia_f(out, TA("冻结时刻 [BCD]", "Freeze Time [BCD]"), A.ia_bcd_time(c, 14), 14, 6)
    if down then return true end
    A.ia_f(out, TA("报文条数", "Message Count"), A.num(A.u8(c, 20)), 20, 1)
    local dlen = A.bits(c, 21, 0, 16)
    local dn = TA("数据长度 [16b]", "Data Length [16b]")
    A.ia_f(out, dn, A.num(dlen), 21, 2)
    local avail = math.min(dlen, c.n - 23)
    A.ia_fv(out, TA("数据内容", "Data Content"), A.hex(c, 23, avail), 23, avail)
    if dlen > avail then
        A.ia_trunc(out, 23 + dlen, c.n)
    elseif dlen < c.n - 23 then
        A.ia_note(out, dn, string.format(T(" (异常,实际余量 %s)", " (invalid, actual remaining %s)"), A.num(c.n - 23)))
    end
    return true
end

-- ---- 0x00E5 多用户应用聚合帧(HDC2.0-4.3 表58/59) ----
function app_spec.ia_00e5(out, c)
    local A = app_spec
    if c.n < 4 then return false end
    local hl = A.ia_head(out, c)
    A.ia_hlen_anom(out, hl, 4)
    A.ia_f(out, A.ia_rsvf(4), A.num(A.bits(c, 1, 4, 4)), 1, 1)
    A.ia_f(out, A.ia_rsvf(8), A.num(A.u8(c, 2)), 2, 1)
    local n = A.u8(c, 3)
    A.ia_f(out, TA("聚合帧数量", "Aggregate Frame Count"), A.num(n), 3, 1)
    local off, i = 4, 0
    while i < n and off + 8 <= c.n do
        local ag = A.ia_g(out, string.format(TA("聚合帧[%d]", "Aggregate Frame [%d]"), i + 1)).kids
        local L = A.u8(c, off + 6) + A.u8(c, off + 7) * 256
        A.ia_f(ag, TA("目的地址", "Destination Address"), A.meter_addr(c, off), off, 6)
        A.ia_f(ag, TA("长度L [16b]", "Length L [16b]"), A.num(L), off + 6, 2)
        if off + 8 + L <= c.n then
            A.ia_fv(ag, TA("DATA", "DATA"), A.hex(c, off + 8, L), off + 8, L)
        else
            A.ia_trunc(ag, off + 8 + L, c.n)
        end
        off = off + 8 + L
        i = i + 1
    end
    if i < n and off <= c.n then A.ia_trunc(out, off + 8, c.n) end
    return true
end


-- ---- 0x00E7 采集任务数据汇聚读取/设置(HDC2.0-4.3 表46-52) ----
-- 设置下行 表46/47 报文头长度 6;设置上行 表48 报文头长度 15;读取下行 表49/50 报文头长度 4 + 方向位 0;
-- 读取上行 表51/52 报文头长度 14 + 方向位 1 + 数据压缩标志。
function app_spec.ia_00e7(out, c)
    local A = app_spec
    if c.n < 2 then return false end
    local hl = A.ia_head(out, c)
    local dirb = A.bits(c, 1, 4, 1) ~= 0
    if hl == 6 then
        if c.n < 16 then A.ia_trunc(out, 16, c.n); return true end
        A.ia_f(out, A.ia_rsvf(4), A.num(A.bits(c, 1, 4, 4)), 1, 1)
        A.ia_f(out, TA("报文序号 [32b]", "Message Sequence [32b]"), A.num(A.bits(c, 2, 0, 32)), 2, 4)
        -- HDC2.0-4.3 5.14(表46-56)的「电表MAC地址」「抄读表MAC地址」按电表地址语义小端反序显示,
        -- 与 5.13(表41-45)源/目的 MAC 的帧序口径不同:规范未写明本组字节序,暂按电表地址处理;
        -- 本组其余 MAC 字段同此口径。
        A.ia_f(out, TA("电表MAC地址", "Meter MAC Address"), A.meter_addr(c, 6), 6, 6)
        A.ia_f(out, TA("任务号", "Task Number"), A.ia_task(A.u8(c, 12)), 12, 1)
        local b13 = A.u8(c, 13)
        A.ia_f(out, TA("添加/删除标志 [1b]", "Add/Delete Flag [1b]"),
            A.ia_kv(b13 % 2, b13 % 2 == 1 and T("添加", "Add") or T("删除", "Delete")), 13, 1)
        A.ia_f(out, TA("协议类型 [3b]", "Protocol Type [3b]"), A.ia_p0(math.floor(b13 / 2) % 8), 13, 1)
        local dt = math.floor(b13 / 16) % 4
        local ds = ({ [0] = T("电表", "Meter"), [1] = T("模块", "Module") })[dt] or A.ia_rsv()
        A.ia_f(out, TA("设备类型 [2b]", "Device Type [2b]"), A.ia_kv(dt, ds), 13, 1)
        local tt = math.floor(b13 / 64) % 2
        A.ia_f(out, TA("任务类型 [1b]", "Task Type [1b]"),
            A.ia_kv(tt, tt == TaskType.ActiveReport and T("主动上报", "Active Report") or T("被动抄读", "Passive Reading")), 13, 1)
        A.ia_f(out, A.ia_rsvf(1), A.num(math.floor(b13 / 128) % 2), 13, 1)
        local pv = A.num(A.u8(c, 14)) .. " ×15s"
        if tt == TaskType.Passive then pv = pv .. T(" (被动采集,无实际意义)", " (passive collection, not meaningful)") end
        A.ia_f(out, TA("采集周期", "Collection Period"), pv, 14, 1)
        local n = A.u8(c, 15)
        A.ia_f(out, TA("数据项个数n", "Data Item Count n"), A.num(n), 15, 1)
        local off, i = 16, 0
        while i < n and off + 5 <= c.n do
            local ig = A.ia_g(out, string.format(TA("数据项[%d]", "Data Item [%d]"), i + 1)).kids
            A.ia_f(ig, TA("数据项标识", "Data Item ID"), A.hex(c, off, 4), off, 4)
            A.ia_f(ig, TA("数据项回复长度", "Data Item Reply Length"), A.num(A.u8(c, off + 4)), off + 4, 1)
            off = off + 5
            i = i + 1
        end
        if i < n then A.ia_trunc(out, off + 5 * (n - i), c.n) end
    elseif hl == 4 and not dirb then
        if c.n < 11 then A.ia_trunc(out, 11, c.n); return true end
        A.ia_dir(out, c)
        A.ia_f(out, A.ia_rsvf(3), A.num(A.bits(c, 1, 5, 3)), 1, 1)
        A.ia_f(out, TA("报文序号 [16b]", "Message Sequence [16b]"), A.num(A.bits(c, 2, 0, 16)), 2, 2)
        A.ia_f(out, TA("冻结时标 [BCD]", "Freeze Timestamp [BCD]"), A.ia_bcd_time(c, 4), 4, 6)
        local n = A.u8(c, 10)
        A.ia_f(out, TA("抄读表个数", "Read Meter Count"), A.num(n), 10, 1)
        local off, i, inner = 11, 0, false
        while i < n and off + 7 <= c.n do
            local mg = A.ia_g(out, string.format(TA("抄读表[%d]", "Read Meter [%d]"), i + 1)).kids
            -- 5.14 电表 MAC:按电表地址小端反序(口径见表47 处说明)
            A.ia_f(mg, TA("MAC地址", "MAC Address"), A.meter_addr(c, off), off, 6)
            local tc = A.u8(c, off + 6)
            A.ia_f(mg, TA("任务个数", "Task Count"), A.num(tc), off + 6, 1)
            off = off + 7
            local t = 0
            while t < tc and off < c.n do
                A.ia_f(mg, string.format(TA("任务号%d", "Task Number %d"), t + 1), A.num(A.u8(c, off)), off, 1)
                t = t + 1
                off = off + 1
            end
            if tc > 0 and t < tc then
                A.ia_trunc(mg, off + (tc - t), c.n)
                inner = true
            end
            i = i + 1
        end
        if i < n and not inner then A.ia_trunc(out, off + 7, c.n) end
    elseif hl == 15 then
        if c.n < 15 then A.ia_trunc(out, 15, c.n); return true end
        A.ia_f(out, A.ia_rsvf(4), A.num(A.bits(c, 1, 4, 4)), 1, 1)
        A.ia_f(out, TA("报文序号 [32b]", "Message Sequence [32b]"), A.num(A.bits(c, 2, 0, 32)), 2, 4)
        -- 5.14 电表 MAC:按电表地址小端反序(口径见表47 处说明)
        A.ia_f(out, TA("电表MAC地址", "Meter MAC Address"), A.meter_addr(c, 6), 6, 6)
        A.ia_f(out, TA("任务号", "Task Number"), A.ia_task(A.u8(c, 12)), 12, 1)
        local b13 = A.u8(c, 13)
        A.ia_f(out, TA("添加/删除标志 [1b]", "Add/Delete Flag [1b]"),
            A.ia_kv(b13 % 2, b13 % 2 == 1 and T("添加", "Add") or T("删除", "Delete")), 13, 1)
        local r = math.floor(b13 / 2) % 2
        A.ia_f(out, TA("结果 [1b]", "Result [1b]"), A.ia_kv(r, r == SetResult.Failed and T("设置失败", "Set Failed") or T("设置成功", "Set OK")), 13, 1)
        A.ia_f(out, A.ia_rsvf(6), A.num(math.floor(b13 / 4) % 64), 13, 1)
        A.ia_f(out, TA("采集周期", "Collection Period"), A.num(A.u8(c, 14)) .. " ×15s", 14, 1)
    elseif dirb and hl == 14 then
        if c.n < 14 then A.ia_trunc(out, 14, c.n); return true end
        A.ia_dir(out, c)
        local comp = A.bits(c, 1, 5, 3)
        A.ia_f(out, TA("数据压缩标志 [3b]", "Data Compression Flag [3b]"), A.ia_comp(comp), 1, 1)
        A.ia_f(out, TA("报文序号 [16b]", "Message Sequence [16b]"), A.num(A.bits(c, 2, 0, 16)), 2, 2)
        A.ia_f(out, TA("冻结时标 [BCD]", "Freeze Timestamp [BCD]"), A.ia_bcd_time(c, 4), 4, 6)
        A.ia_crc16(out, c)
        A.ia_resp_len(out, c)
        if comp == CompressionType.None and c.n > 14 then
            -- 表52 只解析首个电表的首个任务与首个数据项,其余字节以 任务[*]/数据项[*]/电表[*] 占位(同 C++)
            local off = 14
            if off + 8 <= c.n then
                local mg = A.ia_g(out, string.format(TA("电表[%d]响应", "Meter [%d] Response"), 1)).kids
                A.ia_meter_b0(mg, c, off)
                local tc = A.u8(c, off + 7)
                A.ia_f(mg, TA("任务个数", "Task Count"), A.num(tc), off + 7, 1)
                off = off + 8
                local trunc = false
                if tc > 0 then
                    if off + 2 > c.n then
                        trunc = true
                    else
                        local tg = A.ia_g(mg, string.format(TA("任务[%d]响应", "Task [%d] Response"), 1)).kids
                        A.ia_f(tg, TA("任务号", "Task Number"), A.num(A.u8(c, off)), off, 1)
                        local r = A.u8(c, off + 1)
                        local rs = ({ [0] = T("响应成功", "Response OK"), [1] = T("任务不存在", "Task Not Found"),
                            [2] = T("无冻结数据", "No Freeze Data") })[r] or A.ia_rsv()
                        A.ia_f(tg, TA("响应结果", "Response Result"), A.ia_kv(r, rs), off + 1, 1)
                        off = off + 2
                        if r == ResponseResult.Ok then
                            if off >= c.n then
                                A.ia_trunc(tg, off + 1, c.n)
                            else
                                local il = A.u8(c, off)
                                if off + 1 + il <= c.n then
                                    A.ia_f(tg, string.format(TA("数据项%d长度", "Data Item %d Length"), 1), A.num(il), off, 1)
                                    A.ia_fv(tg, string.format(TA("数据项%d数据", "Data Item %d Data"), 1), A.hex(c, off + 1, il), off + 1, il)
                                    off = off + 1 + il
                                else
                                    A.ia_trunc(tg, off + 1 + il, c.n)
                                    off = c.n
                                end
                            end
                        end
                    end
                end
                local rem_trunc_meter = (tc == 0 and c.n - off < 8)
                if not trunc and tc == 0 and off < c.n and not rem_trunc_meter then
                    local pg = A.ia_f(out, TA("电表[*]响应", "Meter [*] Response"), "", off, c.n - off)
                    A.ia_fv(pg.kids, TA("电表[*]数据", "Meter [*] Data"), A.hex(c, off, c.n - off), off, c.n - off)
                    off = c.n
                end
                if not trunc and off < c.n and not rem_trunc_meter then
                    local pg = A.ia_f(mg, TA("任务[*]响应", "Task [*] Response"), "", off, c.n - off)
                    A.ia_fv(pg.kids, TA("数据项[*]数据", "Data Item [*] Data"), A.hex(c, off, c.n - off), off, c.n - off)
                    off = c.n
                end
                if trunc then
                    A.ia_trunc(mg, off + 2, c.n)
                    off = c.n
                end
            end
            if off < c.n then A.ia_trunc(out, off + 8, c.n) end
        elseif comp ~= CompressionType.None and c.n > 14 then
            A.ia_compressed(out, c, comp)
        end
    else
        A.ia_note(out, TA("报文头长度 [6b]", "Header Length [6b]"), A.ia_anom_req("6/15/4/14"))
        return false
    end
    return true
end

-- ---- 0x00E8 数据项抄读汇聚(HDC2.0-4.3 表53/54 下行,表55/56 上行;上下行以方向位区分) ----
-- 表55 报文头长度标注 12 与字段布局 14 字节不一致,按 14(用户 12-05 裁定,同 GW_2026)。
function app_spec.ia_00e8(out, c)
    local A = app_spec
    if c.n < 2 then return false end
    local hl = A.ia_head(out, c)
    local dirb = A.bits(c, 1, 4, 1) ~= 0
    A.ia_hlen_anom(out, hl, dirb and 14 or 4)
    A.ia_dir(out, c)
    if not dirb then
        if c.n < 11 then A.ia_trunc(out, 11, c.n); return true end
        A.ia_f(out, A.ia_rsvf(3), A.num(A.bits(c, 1, 5, 3)), 1, 1)
        A.ia_f(out, TA("报文序号 [16b]", "Message Sequence [16b]"), A.num(A.bits(c, 2, 0, 16)), 2, 2)
        A.ia_f(out, TA("冻结时标 [BCD]", "Freeze Timestamp [BCD]"), A.ia_bcd_time(c, 4), 4, 6)
        local n = A.u8(c, 10)
        A.ia_f(out, TA("抄读表个数", "Read Meter Count"), A.num(n), 10, 1)
        local off, i, inner = 11, 0, false
        while i < n and off + 7 <= c.n do
            local mg = A.ia_g(out, string.format(TA("抄读表[%d]", "Read Meter [%d]"), i + 1)).kids
            -- 5.14 电表 MAC:按电表地址小端反序(口径见表47 处说明)
            A.ia_f(mg, TA("MAC地址", "MAC Address"), A.meter_addr(c, off), off, 6)
            local ic = A.u8(c, off + 6)
            A.ia_f(mg, TA("数据项个数", "Data Item Count"), A.num(ic), off + 6, 1)
            off = off + 7
            local t = 0
            while t < ic and off < c.n do
                A.ia_f(mg, string.format(TA("数据项标识%d", "Data Item ID %d"), t + 1), string.format("%02x", A.u8(c, off)), off, 1)
                t = t + 1
                off = off + 1
            end
            if ic > 0 and t < ic then
                A.ia_trunc(mg, off + (ic - t), c.n)
                inner = true
            end
            i = i + 1
        end
        if i < n and not inner then A.ia_trunc(out, off + 7, c.n) end
    else
        if c.n < 14 then A.ia_trunc(out, 14, c.n); return true end
        local comp = A.bits(c, 1, 5, 3)
        A.ia_f(out, TA("数据压缩标志 [3b]", "Data Compression Flag [3b]"), A.ia_comp(comp), 1, 1)
        A.ia_f(out, TA("报文序号 [16b]", "Message Sequence [16b]"), A.num(A.bits(c, 2, 0, 16)), 2, 2)
        A.ia_f(out, TA("冻结时标 [BCD]", "Freeze Timestamp [BCD]"), A.ia_bcd_time(c, 4), 4, 6)
        A.ia_crc16(out, c)
        A.ia_resp_len(out, c)
        if comp == CompressionType.None and c.n > 14 then
            -- 表56 未压缩:电表N响应 = byte0 + MAC(1-6) + 数据项个数(7) + n×(长度1B + 数据)
            local off, mi = 14, 0
            while off + 8 <= c.n do
                local mg = A.ia_g(out, string.format(TA("电表[%d]响应", "Meter [%d] Response"), mi + 1)).kids
                A.ia_meter_b0(mg, c, off)
                local ic = A.u8(c, off + 7)
                A.ia_f(mg, TA("数据项个数", "Data Item Count"), A.num(ic), off + 7, 1)
                off = off + 8
                for t = 0, ic - 1 do
                    if off + 1 > c.n then
                        A.ia_trunc(mg, off + 1, c.n)
                        off = c.n
                        break
                    end
                    local il = A.u8(c, off)
                    A.ia_f(mg, string.format(TA("数据项%d长度", "Data Item %d Length"), t + 1), A.num(il), off, 1)
                    if off + 1 + il <= c.n then
                        A.ia_fv(mg, string.format(TA("数据项%d数据", "Data Item %d Data"), t + 1), A.hex(c, off + 1, il), off + 1, il)
                        off = off + 1 + il
                    else
                        A.ia_trunc(mg, off + 1 + il, c.n)
                        off = c.n
                        break
                    end
                end
                mi = mi + 1
            end
            if off < c.n then A.ia_trunc(out, off + 8, c.n) end
        elseif comp ~= CompressionType.None and c.n > 14 then
            A.ia_compressed(out, c, comp)
        end
    end
    return true
end

-- 上述 6 个 ID 的解析入口:返回 parsed, nodes
--   parsed=false ⇒ 调用方在已出节点后补载荷原文「Payload」(同 C++ parsed=false 分支)
app_spec.IA_IDS = {
    [0x0005] = true, [0x00E2] = true, [0x00E3] = true, [0x00E5] = true, [0x00E7] = true, [0x00E8] = true,
}
-- 保留字段节点名 ia_rsvf(docs/CODING_STYLE.md:RSV + 序号,禁 Reserved 全称):先出占位「RSV# [Nb]」,整条报文解析完后
-- 由 ia_rsv_number 按出现顺序(字段树先序)从 0 编号(C++ app_ia_rsv / app_ia_rsv_number 同口径,GW_2022 hdc20_rsvf 同算法)
function app_spec.ia_rsvf(bits) return string.format("RSV# [%db]", bits) end
function app_spec.ia_rsv_number(nodes)
    local k = 0
    local function walk(list)
        for _, nd in ipairs(list) do
            if nd.name:sub(1, 5) == "RSV# " then nd.name = "RSV" .. k .. nd.name:sub(5); k = k + 1 end
            walk(nd.kids)
        end
    end
    walk(nodes)
    return nodes
end
function app_spec.decode_ia(B, n, bid)
    local A = app_spec
    local c = { B = B, n = n, rsv = 0, why = nil }
    local out = {}
    local parsed = false
    if bid == GW_2026_AppBid.UNIDIRECTIONAL_SERVICE then parsed = A.ia_0005(out, c)
    elseif bid == GW_2026_AppBid.MINUTE_COLLECT_TASK_CONFIG then parsed = A.ia_00e2(out, c)
    elseif bid == GW_2026_AppBid.MINUTE_COLLECT_TASK_READ then parsed = A.ia_00e3(out, c)
    elseif bid == GW_2026_AppBid.MULTI_USER_AGGREGATE_FRAME then parsed = A.ia_00e5(out, c)
    elseif bid == GW_2026_AppBid.COLLECT_TASK_AGGREGATE_RW then parsed = A.ia_00e7(out, c)
    elseif bid == GW_2026_AppBid.DATA_ITEM_AGGREGATE_READ then parsed = A.ia_00e8(out, c)
    end
    A.ia_rsv_number(out)
    A.size_tree(out)   -- 比特位/字节数标注（与 C++ annotate_tree 同口径）
    return parsed, out
end

-- ---- 上述 6 个 ID 的专用过滤字段(隐藏) ----
-- 可见树已按 C++ 逐节点出 app_spec_item(decode_ia);为保留 850fd50 时这 6 个 ID 的专用过滤字段
-- (gw_2026.app.version / hdr_len / dir_bit / ack_bit / byte1_rsv4 / byte1_rsv3 / byte1_rsv2 / comp_flag /
-- up_fmt / truncated / crc16 / crc16_calc / crc16_ok / payload),按原分支逐项补出并 set_hidden:
-- 不出现在详情树中(可见文本与 golden 不变),仍可在显示过滤器 / 列 / tshark -e 中使用。
-- 取值与 850fd50 原分支逐条一致(含短载荷下行不出版本号/头长、0x00E2 头长非 16/15 不出保留位、
-- 0x00E7 只按 6/15/4+下行/14+上行 出分支字段、CRC16 小端存值 / MODBUS 计算值 / 存值==计算值)。
-- TreeItem:set_hidden 自 Wireshark 1.x 起提供(1.11.3 起返回自身),3.x / 4.x 均可用。
-- 调用方保证 pl + n 不超出 v(ia_take 守卫);payload_shown = 可见树已附加 gw_2026.app.payload。
function app_spec.ia_hidden(tree, v, pl, n, bid, payload_shown)
    local function hide(it)
        if it ~= nil then it:set_hidden(true) end
        return it
    end
    local ht = {}
    function ht.add(_, ...) return hide(tree:add(...)) end
    function ht.add_le(_, ...) return hide(tree:add_le(...)) end
    local function trunc(need, got)
        local txt = T(string.format("消息截断：期望至少 %d 字节，实际 %d 字节", need, got),
              string.format("Message truncated: expected at least %d bytes, got %d", need, got))
        -- 0 字节载荷无可高亮字节:只带值、不带范围(块体视图不接受 0 长范围)
        if got > 0 then ht:add(f.app_truncated, v(pl, got), txt) else ht:add(f.app_truncated, txt) end
    end
    -- 0x0005 载荷 0 至 1 字节:原外层守卫前的截断节点(期望 6)
    if n < 2 and bid == GW_2026_AppBid.UNIDIRECTIONAL_SERVICE then trunc(6, math.max(n, 0)) end
    -- 0 字节载荷:850fd50 原分支外层守卫 app_payload_len > 0,除上一行 0x0005 截断外不出专用字段(含 app.payload),此处一致
    if n <= 0 then return end
    if n >= 2 then
        local b0 = v(pl, 1):uint()
        local b1 = v(pl + 1, 1):uint()
        local ver = band(b0, 0x3F)
        local hlen = band(math.floor(b0 / 64), 0x03) + band(b1, 0x0F) * 4
        local dir_bit = band(b1, 0x10) / 16
        local short_downlink = (bid == GW_2026_AppBid.UNIDIRECTIONAL_SERVICE and dir_bit == TransDirection.Downlink and n < 6) or (bid == GW_2026_AppBid.MULTI_USER_AGGREGATE_FRAME and n < 4)
        local hit
        if not short_downlink then
            local vit = ht:add(f.app_version, v(pl, 1), ver)
            if ver ~= AppProtocolVersion.Current then vit:append_text(T(" (异常,规约应为 1)", " (invalid, spec 1)")) end
            hit = ht:add_le(f.app_hdr_len, v(pl, 2), hlen * 64)
        end
        local expect, expect_txt, has_crc16 = nil, nil, false
        if short_downlink then
            -- 短载荷下行:不出版本号 / 报文头长度 / 分支字段(原 N-R7-4 口径)
        elseif bid == GW_2026_AppBid.UNIDIRECTIONAL_SERVICE and dir_bit == TransDirection.Uplink then
            -- §5.15.2 上行为表16 确认报文
            ht:add(f.app_up_fmt, v(pl + 1, 1), T("确认报文(HDC2.0-4.3 表16)", "Confirm Message (HDC2.0-4.3 Table 16)"))
            add_val(ht, f.app_dir_bit, v, pl + 1, 1, b1)
            add_val(ht, f.app_ack_bit, v, pl + 1, 1, b1)
            add_val(ht, f.app_byte1_rsv2, v, pl + 1, 1, b1)
            if n < 4 then trunc(4, n) else expect = 4 end
        elseif bid == GW_2026_AppBid.UNIDIRECTIONAL_SERVICE then
            add_val(ht, f.app_byte1_rsv4, v, pl + 1, 1, b1)   -- 表57
            expect = 6
        elseif bid == GW_2026_AppBid.MINUTE_COLLECT_TASK_CONFIG then
            if hlen == 16 or hlen == 15 then                    -- 表41 / 表43
                add_val(ht, f.app_byte1_rsv4, v, pl + 1, 1, b1)
                expect = hlen
            else expect_txt = "16/15" end
        elseif bid == GW_2026_AppBid.MINUTE_COLLECT_TASK_READ then                               -- 表44 / 表45
            add_val(ht, f.app_dir_bit, v, pl + 1, 1, b1)
            add_val(ht, f.app_byte1_rsv3, v, pl + 1, 1, b1)
            expect = (dir_bit == TransDirection.Downlink) and 20 or 23
        elseif bid == GW_2026_AppBid.MULTI_USER_AGGREGATE_FRAME then                               -- 表58
            add_val(ht, f.app_byte1_rsv4, v, pl + 1, 1, b1)
            expect = 4
        elseif bid == GW_2026_AppBid.COLLECT_TASK_AGGREGATE_RW then                               -- 表46 / 48 / 49 / 51
            if hlen == 6 or hlen == 15 then
                add_val(ht, f.app_byte1_rsv4, v, pl + 1, 1, b1)
                expect = hlen
            elseif hlen == 4 and dir_bit == TransDirection.Downlink then
                add_val(ht, f.app_dir_bit, v, pl + 1, 1, b1)
                add_val(ht, f.app_byte1_rsv3, v, pl + 1, 1, b1)
                expect = 4
            elseif hlen == 14 and dir_bit == TransDirection.Uplink then
                add_val(ht, f.app_dir_bit, v, pl + 1, 1, b1)
                add_val(ht, f.app_comp_flag, v, pl + 1, 1, b1)
                expect = 14
                has_crc16 = true
            else
                expect_txt = "6/15/4/14"
            end
        elseif bid == GW_2026_AppBid.DATA_ITEM_AGGREGATE_READ then                               -- 表53 / 表55
            add_val(ht, f.app_dir_bit, v, pl + 1, 1, b1)
            if dir_bit == TransDirection.Downlink then
                add_val(ht, f.app_byte1_rsv3, v, pl + 1, 1, b1)
                expect = 4
            else
                add_val(ht, f.app_comp_flag, v, pl + 1, 1, b1)
                expect = 14
                has_crc16 = true
            end
        end
        if hit ~= nil then
            if expect ~= nil and hlen ~= expect then
                hit:append_text(T(" (异常,规约应为 ", " (invalid, spec ") .. tostring(expect) .. ")")
            elseif expect_txt ~= nil then
                hit:append_text(T(" (异常,规约应为 ", " (invalid, spec ") .. expect_txt .. ")")
            end
        end
        -- 各分支最小固定长度(0x0005 上行确认不足 4B 已在上方补;0x00E5 下行原口径不补)
        local min_len = nil
        if bid == GW_2026_AppBid.UNIDIRECTIONAL_SERVICE and dir_bit == TransDirection.Downlink then min_len = 6
        elseif bid == GW_2026_AppBid.MINUTE_COLLECT_TASK_CONFIG then
            if hlen == 16 or hlen == 15 then min_len = hlen end
        elseif bid == GW_2026_AppBid.MINUTE_COLLECT_TASK_READ then min_len = (dir_bit == TransDirection.Downlink) and 20 or 23
        elseif bid == GW_2026_AppBid.COLLECT_TASK_AGGREGATE_RW then
            if hlen == 6 then min_len = 16
            elseif hlen == 15 then min_len = 15
            elseif hlen == 4 and dir_bit == TransDirection.Downlink then min_len = 11
            elseif hlen == 14 and dir_bit == TransDirection.Uplink then min_len = 14 end
        elseif bid == GW_2026_AppBid.DATA_ITEM_AGGREGATE_READ then min_len = (dir_bit == TransDirection.Downlink) and 11 or 14
        end
        if min_len ~= nil and n < min_len then trunc(min_len, n) end
        -- CRC16 校验域:byte10-11 小端存值,范围 byte12 至载荷末尾,CRC-16/MODBUS
        if has_crc16 and n >= 14 then
            local crc_rx = v(pl + 10, 2):le_uint()
            local crc_calc = 0xFFFF
            for i = 12, n - 1 do
                crc_calc = bxor(crc_calc, v(pl + i, 1):uint())
                for _ = 1, 8 do
                    if band(crc_calc, 1) == 1 then crc_calc = bxor(math.floor(crc_calc / 2), 0xA001)
                    else crc_calc = math.floor(crc_calc / 2) end
                end
            end
            local cit = ht:add_le(f.app_crc16, v(pl + 10, 2))
            cit:append_text((crc_rx == crc_calc) and " OK" or " FAIL")
            ht:add(f.app_crc16_calc, v(pl + 10, 2), crc_calc)
            ht:add(f.app_crc16_ok, v(pl + 10, 1), crc_rx == crc_calc)
        end
    end
    -- 应用层载荷:原分支在载荷非空时总附加(850fd50 外层守卫 app_payload_len > 0;0 字节载荷无可高亮字节,
    -- 原分支同样不附加,故上方 n <= 0 提前返回与原分支一致);可见树未附加(未按格式解析、已出「Payload」)时补隐藏项
    if not payload_shown then add_span(ht, f.app_payload, v, pl, n) end
end

-- 业务 ID → 报文端口号(表2)
app_spec.PORT = {
    [GW_2026_AppBid.TERMINAL_METER_READING] = GW_2026_PortNum.MANAGEMENT_METER_READING, [GW_2026_AppBid.ROUTER_METER_READING] = GW_2026_PortNum.MANAGEMENT_METER_READING, [GW_2026_AppBid.TERMINAL_CONCURRENT_METER_READING] = GW_2026_PortNum.MANAGEMENT_METER_READING, [GW_2026_AppBid.TIME_SYNC] = GW_2026_PortNum.MANAGEMENT_METER_READING, [GW_2026_AppBid.COMM_TEST] = GW_2026_PortNum.MANAGEMENT_METER_READING, [GW_2026_AppBid.EVENT_REPORT] = GW_2026_PortNum.MANAGEMENT_METER_READING,
    [GW_2026_AppBid.QUERY_SLAVE_REGISTRATION] = GW_2026_PortNum.MANAGEMENT_METER_READING, [GW_2026_AppBid.START_SLAVE_REGISTRATION] = GW_2026_PortNum.MANAGEMENT_METER_READING, [GW_2026_AppBid.STOP_SLAVE_REGISTRATION] = GW_2026_PortNum.MANAGEMENT_METER_READING, [GW_2026_AppBid.METER_CONTROLLER_CCO] = GW_2026_PortNum.MANAGEMENT_METER_READING, [GW_2026_AppBid.METER_CONTROLLER_SERIAL_FORWARDING] = GW_2026_PortNum.MANAGEMENT_METER_READING,
    [GW_2026_AppBid.TRANSFORMER_AREA_RELATION] = GW_2026_PortNum.MANAGEMENT_METER_READING, [GW_2026_AppBid.QUERY_ID_INFO] = GW_2026_PortNum.MANAGEMENT_METER_READING, [GW_2026_AppBid.PRECISE_TIME_SYNC] = GW_2026_PortNum.MANAGEMENT_METER_READING,
    [GW_2026_AppBid.START_UPGRADE] = GW_2026_PortNum.UPGRADE, [GW_2026_AppBid.STOP_UPGRADE] = GW_2026_PortNum.UPGRADE, [GW_2026_AppBid.TRANSFER_FILE_DATA] = GW_2026_PortNum.UPGRADE, [GW_2026_AppBid.TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST] = GW_2026_PortNum.UPGRADE, [GW_2026_AppBid.QUERY_NODE_UPGRADE_STATUS] = GW_2026_PortNum.UPGRADE,
    [GW_2026_AppBid.EXECUTE_UPGRADE] = GW_2026_PortNum.UPGRADE, [GW_2026_AppBid.QUERY_NODE_INFO] = GW_2026_PortNum.UPGRADE,
}
-- 仅有下行报文的业务 ID
app_spec.DOWN_ONLY = {
    [GW_2026_AppBid.TIME_SYNC] = true, [GW_2026_AppBid.COMM_TEST] = true, [GW_2026_AppBid.START_SLAVE_REGISTRATION] = true, [GW_2026_AppBid.STOP_SLAVE_REGISTRATION] = true, [GW_2026_AppBid.STOP_UPGRADE] = true,
    [GW_2026_AppBid.TRANSFER_FILE_DATA] = true, [GW_2026_AppBid.TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST] = true, [GW_2026_AppBid.EXECUTE_UPGRADE] = true, [GW_2026_AppBid.PRECISE_TIME_SYNC] = true,
}

-- 端口号不符原因(HDC2.0-4.3 表2 报文端口号)/ 安全机制非明文整体回退原因
function app_spec.port_why(port, want)
    return string.format(T("报文端口号 0x%02x 与 HDC2.0-4.3 表2 规定 0x%02x 不符",
        "Port Number 0x%02x Does Not Match HDC2.0-4.3 Table 2 (0x%02x)"), port, want)
end
function app_spec.sec_why(sec)
    return app_spec.fmt("安全机制为 %d(非明文)，载荷不按明文结构解析",
        "Security Mechanism %d (Not Plaintext), Payload Not Parsed as Plaintext", sec)
end

-- 解析入口:B = 载荷字节(0 基表),n = 载荷长度;返回 ok, nodes, why, port_err
function app_spec.decode(B, n, bid, port, sec, tei_dir)
    local A = app_spec
    local c = { B = B, n = n, rsv = 0, why = nil }
    local out = {}
    local ok
    -- 端口号先于安全机制判定:整体回退(非明文/载荷短于报文头)时端口号不符照样由调用方标红(C++ 同)
    local port_err = nil
    if port ~= A.PORT[bid] then port_err = A.port_why(port, A.PORT[bid]) end
    if sec ~= SecurityMechanism.Plaintext then
        ok = A.fail(c, A.sec_why(sec))
        return ok, out, c.why, port_err
    end
    if A.DOWN_ONLY[bid] and tei_dir == TransDirection.Uplink then
        ok = A.dir_bad(out, c, T("上行", "Uplink"), T("规约未定义该报文的上行格式", "Spec Defines No Uplink Format for This Message"), 0)
    elseif A.DOWN_ONLY[bid] and bid ~= GW_2026_AppBid.TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST and tei_dir < 0 then  -- 0x0033 本地广播由 STA 转发(源/目的均非 CCO 属正常),不标红
        -- 仅下行报文:方向无法判定(源/目的 TEI 均非 CCO)与 0x0003 并发抄表/0x0034 同口径:「传输方向」标红 + 未解析数据(复核意见四,2026-12-14)
        ok = A.dir_bad(out, c, "", A.no_dir(), 0)
    elseif bid == GW_2026_AppBid.TERMINAL_METER_READING or bid == GW_2026_AppBid.ROUTER_METER_READING or bid == GW_2026_AppBid.TERMINAL_CONCURRENT_METER_READING then ok = A.meter_read(out, c, bid, tei_dir)
    elseif bid == GW_2026_AppBid.TIME_SYNC then ok = A.time_sync(out, c)
    elseif bid == GW_2026_AppBid.COMM_TEST then ok = A.comm_test(out, c)
    elseif bid == GW_2026_AppBid.EVENT_REPORT then ok = A.event(out, c)
    elseif bid == GW_2026_AppBid.QUERY_SLAVE_REGISTRATION then ok = A.reg_query(out, c)
    elseif bid == GW_2026_AppBid.START_SLAVE_REGISTRATION then ok = A.reg_start_stop(out, c, true)
    elseif bid == GW_2026_AppBid.STOP_SLAVE_REGISTRATION then ok = A.reg_start_stop(out, c, false)
    elseif bid == GW_2026_AppBid.START_UPGRADE then ok = A.upg_start(out, c)
    elseif bid == GW_2026_AppBid.STOP_UPGRADE then ok = A.upg_stop(out, c)
    elseif bid == GW_2026_AppBid.TRANSFER_FILE_DATA or bid == GW_2026_AppBid.TRANSFER_FILE_DATA_UNICAST_TO_LOCAL_BROADCAST then ok = A.upg_data(out, c)
    elseif bid == GW_2026_AppBid.QUERY_NODE_UPGRADE_STATUS then ok = A.upg_status(out, c, tei_dir)
    elseif bid == GW_2026_AppBid.EXECUTE_UPGRADE then ok = A.upg_exec(out, c)
    elseif bid == GW_2026_AppBid.QUERY_NODE_INFO then ok = A.upg_info(out, c)
    elseif bid == GW_2026_AppBid.METER_CONTROLLER_CCO then ok = A.ctrl_cco(out, c)
    elseif bid == GW_2026_AppBid.METER_CONTROLLER_SERIAL_FORWARDING then ok = A.ctrl_serial(out, c)
    elseif bid == GW_2026_AppBid.TRANSFORMER_AREA_RELATION then ok = A.area(out, c)
    elseif bid == GW_2026_AppBid.QUERY_ID_INFO then ok = A.query_id(out, c)
    elseif bid == GW_2026_AppBid.PRECISE_TIME_SYNC then ok = A.precise_time(out, c)
    else ok = false end
    return ok, out, c.why, port_err
end

-- 渲染节点到 Wireshark 树:v 为 MAC 帧视图,pl = 载荷在 v 中的起点;标红节点挂 expert PI_ERROR。
-- 0 长节点(ia_f/hdc20_f 不截取范围:转发数据/数据内容 0 字节、聚合 DATA L=0、未按格式解析的 0 字节 Payload、
-- 数据项 il=0 等)及越出视图的范围一律按无范围节点添加(group 式,只带值):多物理块时 v 为块体逻辑视图,
-- 其对 len <= 0 / 越界直接 error,调用链无 pcall,传 0 长范围会中止整帧解剖。
function app_spec.render(tree, nodes, v, pl)
    for _, nd in ipairs(nodes) do
        local it
        if nd.off ~= nil and nd.len ~= nil and nd.len > 0 and pl + nd.off >= 0 and pl + nd.off + nd.len <= v:len() then
            it = tree:add(f.app_spec_item, v(pl + nd.off, nd.len), nd.value)
        elseif nd.off ~= nil then
            it = tree:add(f.app_spec_item, nd.value)
        else
            it = tree:add(f.app_spec_group, nd.value)
        end
        if nd.value ~= "" then it:set_text(nd.name .. ": " .. nd.value) else it:set_text(nd.name) end
        if nd.err then it:add_expert_info(PI_MALFORMED, PI_ERROR, nd.err) end
        if #nd.kids > 0 then app_spec.render(it, nd.kids, v, pl) end
    end
end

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
-- 段解析函数
-- =========================================================================

-- HDC 2.0 第4-1部分表13:分集拷贝模式0-28,无TMI_EXT。
local function beacon_pb_size(mode)
    if mode < 0 or mode > 28 then return -1 end
    return ({520, 264, 136, 72})[mode % 4 + 1]
end

local function sof_pb_size(mode)
    return beacon_pb_size(mode)
end

-- 动态加载模式: 调制参数 = 物理块类型编号(表8: 0-3 = 72/136/264/520 B)
local function sof_dynamic_pb_size(ptype)
    local t = { [0]=72, [1]=136, [2]=264, [3]=520 }
    return t[ptype] or -1
end

-- PB 个数 2b 编码 → 块数 (表7: 0-3 = 1-4 块)
local function sof_pb_num_decode(code)
    return code + 1
end

-- 信标帧可变区域 (表5 载波, 起始于 FC 字节4)
local function dissect_beacon_vf(tvb, tree, is_rf)
    local bts_raw = tvb(4, 4):le_uint()
    tree:add(f.beacon_bts, tvb(4, 4), bts_raw)
    -- NTB: 25MHz时钟, 40ns/tick, 换算秒 = NTB / 25e6
    tree:add(f.beacon_bts_sec, tvb(4, 4), bts_raw / 25000000.0):append_text(" s")
    add_val(tree, f.beacon_src_tei, tvb, 8, 2, read_bits(tvb, 8*8, 12))
    if is_rf then
        -- 无线信标(表17): MCS(9,4,4) + 载荷PB大小(10,0,4) + 保留(10,4,4)/(11,0,8)/(12,0,4)
        tree:add(f.beacon_mcs, tvb(9, 1))
        tree:add(f.beacon_pbcode, tvb(10, 1))
        tree:add(f.beacon_rsv1, tvb(10, 1))
        tree:add(f.beacon_rsv_b11, tvb(11, 1))
        tree:add(f.beacon_vf_rsv2, tvb(12, 1))
    else
        -- 载波信标(表5): 分集拷贝基本模式(9,4,4) + 符号数(10,0,9) + 相线(11,1,2) + 保留(11,3,9)
        tree:add(f.beacon_div_mode, tvb(9, 1))
        add_val(tree, f.beacon_symbol_cnt, tvb, 10, 2, read_bits(tvb, 10*8, 9))
        add_val(tree, f.beacon_phase, tvb, 11, 1, tvb(11, 1):uint())  -- 表5 byte11 bit1-2, 传原字节由掩码 0x06 取位
        tree:add(f.beacon_vf_rsv, tvb(11, 1))       -- 字节11 bit3-7 保留
        tree:add(f.beacon_vf_rsv2, tvb(12, 1))      -- 字节12 bit0-3 保留
    end
end

-- SOF 帧可变区域 (起始于 FC 字节4; HDC 2.0 载波 表7(数据帧,帧子类型 分派 表9-13) / 无线 表18)
local sof_frame_type_vals = { [0]="Data", [1]="ChannelProbe", [2]="OFDMA-DL", [3]="TDA-DL" }
local function dissect_sof_vf(tvb, tree, is_rf)
    add_val(tree, f.sof_src_tei, tvb, 4, 2, read_bits(tvb, 4*8, 12))
    add_val(tree, f.sof_dst_tei, tvb, 5, 2, read_bits(tvb, 5*8+4, 12))
    if is_rf then
        -- 无线 SOF(表18): 载荷PB大小(9,4,4) + PB个数(10,0,2)+保留(10,2,7) + 标志(11 低4b) + MCS(11,4,4)
        tree:add(f.sof_pb_size, tvb(9, 1))
        add_val(tree, f.sof_pb_code, tvb, 10, 1, read_bits(tvb, 10*8, 2))
        add_val(tree, f.sof_rsv, tvb, 10, 2, read_bits(tvb, 10*8+2, 7))
        tree:add(f.sof_bcast, tvb(11, 1))
        tree:add(f.sof_retrans, tvb(11, 1))
        tree:add(f.sof_encrypt, tvb(11, 1))
        tree:add(f.sof_mcs, tvb(11, 1))
        tree:add(f.sof_rsv4, tvb(12, 1))
    else
        -- 载波: 帧子类型专属布局(表7 数据帧 / 表9 信道探测 / 表10-11 OFDMA / 表12-13 TDA)
        local ftype = read_bits(tvb, 7*8, 3)
        tree:add(f.sof_frame_type, tvb(7, 1))
        add_val(tree, f.sof_fl, tvb, 8, 2, read_bits(tvb, 8*8, 12))
        if ftype == SofSubtype.ChannelSounding then
            -- 信道探测帧(表9): 子载波分组(7,3-4,0=4个/1=6个一组)/TF符号数(7,5-7)/
            -- FC符号数(9,4-5)——注意与表7 (9,4,2) 位置不同/训练序列频段标识(9,6-7+10,0)/
            -- 训练序列符号数(10,1-7,(v+1)*2)/扩展目的TEI(11,0,12)
            tree:add(f.sof_subc_group, tvb(7, 1))
            tree:add(f.sof_tf_sym_num, tvb(7, 1))
            add_val(tree, f.sof_fch_sym_num, tvb, 9, 1, read_bits(tvb, 9*8+4, 2))
            add_val(tree, f.sof_train_band, tvb, 9, 2, read_bits(tvb, 9*8+6, 3))
            add_val(tree, f.sof_train_sym, tvb, 10, 1, tvb(10, 1):uint())
            add_val(tree, f.sof_ext_dst, tvb, 11, 2, read_bits(tvb, 11*8, 12))
        elseif ftype == SofSubtype.OfdmaDownlink or ftype == SofSubtype.TdaDownlink then
            -- OFDMA 下行(表10-11)/TDA 下行(表12-13)
            tree:add(f.sof_sta_num, tvb(7, 1))
            tree:add(f.sof_tf_sym_num, tvb(7, 1))
            add_val(tree, f.sof_fch_sym_num, tvb, 9, 1, read_bits(tvb, 9*8+4, 2))
            add_val(tree, f.sof_pay_sym, tvb, 9, 2, read_bits(tvb, 9*8+6, 9))
            tree:add(f.sof_efc_sym, tvb(11, 1))
            tree:add(f.sof_plc_encrypt, tvb(10, 1))
                        add_val(tree, f.sof_st0_div, tvb, 11, 1, tvb(11, 1):uint())
            if ftype == SofSubtype.TdaDownlink then
                add_val(tree, f.sof_st0_band, tvb, 12, 1, read_bits(tvb, 12*8, 3))
                tree:add(f.sof_st0_tf, tvb(12, 1))
            else
                add_val(tree, f.sof_st0_ru, tvb, 12, 1, read_bits(tvb, 12*8, 4))
            end
            tree:add(f.sof_rsv_b12, tvb(12, 1))
            -- eFC(自 byte16): 表11 OFDMA 每站 3B×[TEI/RU/分集/RSV] /
            -- 表13 TDA 每站 4B×[TEI/符号数9b/频段/分集/RSV], 站点数决定条数
            -- eFC 固定 16 字节(表11/13 内部字节号 0-15) ⇒ PB 自 byte32 起
            local sn = read_bits(tvb, 7*8+3, 2)
            if tvb:len() < 32 then
                -- eFC 截断(帧长 < 32B): 不读 byte16 之后的站点字段(与 Qt 解析器同口径)
                if sn >= 1 then
                    tree:add_expert_info(PI_MALFORMED, PI_WARN,
                        T("OFDMA/TDA eFC 截断(帧长 < 32B)", "OFDMA/TDA eFC Truncated (Frame Length < 32B)"))
                end
            elseif ftype == SofSubtype.OfdmaDownlink then
                for s = 1, sn do
                    local b = 16 + (s - 1) * 3
                    add_val(tree, f.efc1_st_tei, tvb, b, 2, read_bits(tvb, b*8, 12))
                    add_val(tree, f.efc1_st_ru, tvb, b + 1, 1, tvb(b + 1, 1):uint())
                    add_val(tree, f.efc1_st_div, tvb, b + 2, 1, read_bits(tvb, b*8+16, 5))
                    add_val(tree, f.efc1_st_rsv, tvb, b + 2, 1, read_bits(tvb, b*8+21, 3))
                end
            else
                for s = 1, sn do
                    local b = 16 + (s - 1) * 4
                    add_val(tree, f.efd_st_tei, tvb, b, 2, read_bits(tvb, b*8, 12))
                    add_val(tree, f.efd_st_sym, tvb, b + 1, 2, read_bits(tvb, b*8+12, 9))
                    add_val(tree, f.efd_st_band, tvb, b + 2, 1, read_bits(tvb, b*8+21, 3))
                    add_val(tree, f.efd_st_div, tvb, b + 3, 1, read_bits(tvb, b*8+24, 5))
                    add_val(tree, f.efd_st_rsv, tvb, b + 3, 1, read_bits(tvb, b*8+29, 3))
                end
            end
        else
            -- 数据帧(表7)/保留: 帧子类型 bit 沿用表7 布局
            tree:add(f.sof_tf_sym_pos, tvb(7, 1))
            tree:add(f.sof_tf_sym_num, tvb(7, 1))
            tree:add(f.sof_fl_rsv, tvb(9, 1))
            add_val(tree, f.sof_fch_sym_num, tvb, 9, 1, read_bits(tvb, 9*8+4, 2))
            tree:add(f.sof_mod_mode, tvb(10, 1))
            tree:add(f.sof_mod_param, tvb(10, 1))
            local pb_code = read_bits(tvb, 11*8, 2)
            add_val(tree, f.sof_pb_code, tvb, 11, 1, pb_code)
            tree:add(f.sof_plc_bcast, tvb(11, 1))
            tree:add(f.sof_plc_encrypt, tvb(10, 1))
            tree:add(f.sof_plc_retrans, tvb(11, 1))
            tree:add(f.sof_band, tvb(11, 1))
            local gain = read_bits(tvb, 12*8, 4)
            add_val(tree, f.sof_gain, tvb, 12, 1, gain)
            tree:add(f.sof_load_table_id, tvb(11, 1))
        end
    end
end

-- SACK 帧可变区域 (HDC 2.0: 无线=表19; 载波: BRU SNR 反馈标志=1 → 表15 反馈SNR版; =0 → 表14 不反馈版)
local function dissect_sack_vf(tvb, tree, is_rf)
    if is_rf then
        -- 表19(无线选择确认帧): (4,0,2) 保留, 无 BRU/SAT ID 标志;
        -- 接收物理块个数(4,2,2)/接收状态(4,4,4)/源TEI(5,0,12)/目的TEI(6,4,12)/
        -- (8,0,8) 保留/信道质量=信号强度(9,0,8)/站点负载(10,0,8)/(11,0,8) 保留/
        -- 扩展帧类型(12,0,4);无剩余站点数字段。
        tree:add(f.sack_rf_rsv, tvb(4, 1))               -- (4,0,2) 保留
        add_val(tree, f.sack_rx_pb_num, tvb, 4, 1, read_bits(tvb, 4*8+2, 2))  -- (4,2,2)
        add_val(tree, f.sack_rx_status, tvb, 4, 1, read_bits(tvb, 4*8+4, 4))  -- (4,4,4)
        add_val(tree, f.sack_src_tei, tvb, 5, 2, read_bits(tvb, 5*8, 12))     -- (5,0,12)
        add_val(tree, f.sack_dst_tei, tvb, 6, 2, read_bits(tvb, 6*8+4, 12))   -- (6,4,12)
        tree:add(f.sack_rf_rsv8, tvb(8, 1))             -- (8,0,8) 保留
        add_val(tree, f.sack_chan_qual, tvb, 9, 1, read_bits(tvb, 9*8, 8))    -- (9,0,8) 信道质量=信号强度
        add_val(tree, f.sack_site_load, tvb, 10, 1, read_bits(tvb, 10*8, 8))  -- (10,0,8)
        tree:add(f.sack_rsv1, tvb(11, 1))               -- (11,0,8) 保留
        add_val(tree, f.sack_ext_type, tvb, 12, 1, read_bits(tvb, 12*8, 4))  -- (12,0,4)
        return
    end
    tree:add(f.sack_bru, tvb(4, 1))              -- (4,0,1)
    tree:add(f.sack_satid, tvb(4, 1))            -- (4,1,1)
    local bru_flag = read_bits(tvb, 4*8, 1)
    if bru_flag == 1 then
        -- 表15(反馈SNR版): 接收物理块个数(4,2-3)/接收状态(4,4-7)/
        --   源TEI(5,0,12)/目的TEI(6,4,12)/BRU0-7 SNR(8-11,8×4b)
        add_val(tree, f.sack15_pbn, tvb, 4, 1, tvb(4, 1):uint())
        add_val(tree, f.sack15_status, tvb, 4, 1, tvb(4, 1):uint())
        add_val(tree, f.sack15_src, tvb, 5, 2, read_bits(tvb, 5*8, 12))
        add_val(tree, f.sack15_dst, tvb, 6, 2, read_bits(tvb, 6*8+4, 12))
        -- 档位: 0=无效值; v≥1 → SNR∈[-10+3(v-1), -7+3(v-1)]dB(以表15 行内定义为唯一依据)
        for i = 0, 7 do
            local v = read_bits(tvb, (8 + math.floor(i / 2)) * 8 + (i % 2) * 4, 4)
            local desc
            if v == 0 then
                desc = string.format(T("%d (无效值)", "%d (Invalid)"), v)
            else
                desc = string.format(T("%d (SNR %d~%ddB)", "%d (SNR %d~%d dB)"),
                    v, -10 + 3 * (v - 1), -7 + 3 * (v - 1))
            end
            tree:add(f.sack15_bru, tvb(8 + math.floor(i / 2), 1), desc)
        end
        return
    end
    -- 表14(载波 不反馈SNR版): BRU(4,0)/SATID(4,1) 已在上方入树;
    --   接收物理块个数(4,2,2)/接收状态(4,4,4)/源TEI(5,0,12)/目的TEI(6,4,12)/
    --   剩余站点数(8,0,2)/保留(8,2,6)/信道质量(9,0,8)/站点负载(10,0,8)/
    --   保留(11,0,8)/扩展帧类型(12,0,4)。表14 无独立「接收结果」字段,
    --   该位实为「接收物理块个数」bit0, 故不另读 1bit (与 ack_parser 一致)。
    add_val(tree, f.sack_rx_pb_num, tvb, 4, 1, read_bits(tvb, 4*8+2, 2))  -- (4,2,2)
    add_val(tree, f.sack_rx_status, tvb, 4, 1, read_bits(tvb, 4*8+4, 4))  -- (4,4,4)
    add_val(tree, f.sack_src_tei, tvb, 5, 2, read_bits(tvb, 5*8, 12))     -- (5,0,12)
    add_val(tree, f.sack_dst_tei, tvb, 6, 2, read_bits(tvb, 6*8+4, 12))   -- (6,4,12)
    add_val(tree, f.sack_remain_sta, tvb, 8, 1, read_bits(tvb, 8*8, 2))   -- (8,0,2)
    add_val(tree, f.sack_rsv0, tvb, 8, 1, tvb(8, 1):uint())  -- (8,2,6) 掩码 0xFC, 只取保留位
    add_val(tree, f.sack_chan_qual, tvb, 9, 1, read_bits(tvb, 9*8, 8))    -- (9,0,8)
    add_val(tree, f.sack_site_load, tvb, 10, 1, read_bits(tvb, 10*8, 8))  -- (10,0,8)
    tree:add(f.sack_rsv1, tvb(11, 1))            -- (11,0,8)
    add_val(tree, f.sack_ext_type, tvb, 12, 1, read_bits(tvb, 12*8, 4))  -- (12,0,4)
end

-- 网间协调帧可变区域 (表16, 起始于 FC 字节4)
local function dissect_coord_vf(tvb, tree)
    add_le(tree, f.coord_duration, tvb, 4, 2)
    add_le(tree, f.coord_bw_offset, tvb, 6, 2)
    add_le(tree, f.coord_nbr_nid, tvb, 8, 2)
    tree:add(f.coord_rsv10, tvb(10, 1))
    tree:add(f.coord_rf_ch, tvb(11, 1))
    tree:add(f.coord_option, tvb(12, 1))
    tree:add(f.coord_rsv, tvb(12, 1))     -- 字节12 bit2-3 保留
end

-- 站点能力条目 (表24, 旧表47)
local function dissect_entry_sta_cap(tvb, tree, off)
    local tei = read_bits(tvb, off*8, 12)
    add_val(tree, f.ent_tei, tvb, off, 2, tei)
    add_val(tree, f.ent_proxy_tei, tvb, off+1, 2, read_bits(tvb, off*8+12, 12))
    tree:add(f.ent_path_rate, tvb(off+3, 1)):append_text(" %")
    tree:add(f.ent_sta_mac, tvb(off+4, 6))
    -- 记录 TEI ↔ MAC 映射
    record_tei_mac(tei, mac_to_str(tvb, off+4))
    tree:add(f.ent_role, tvb(off+10, 1))
    tree:add(f.ent_level, tvb(off+10, 1))
    tree:add(f.ent_proxy_qual, tvb(off+11, 1)):append_text(" dB")
    tree:add(f.ent_phase, tvb(off+12, 1))
    tree:add(f.ent_rf_hop, tvb(off+12, 1))
end

-- 路由参数条目 (表25): 6 字段 16+16+8+8+8+8(含无线发现列表周期/无线接收率老化周期个数)
local function dissect_entry_route_param(tvb, tree, off)
    add_le(tree, f.ent_route_period, tvb, off, 2):append_text(" s")
    add_le(tree, f.ent_route_remain, tvb, off+2, 2):append_text(" s")
    tree:add(f.ent_disc_list_period, tvb(off+4, 1)):append_text(" s")
    tree:add(f.ent_rate_age_cnt, tvb(off+5, 1))
    tree:add(f.ent_rf_dl_period, tvb(off+6, 1)):append_text(" s")
    tree:add(f.ent_rf_age_cnt, tvb(off+7, 1))
end

-- 频段变更条目 (表26, 旧表49)
local function dissect_entry_band_change(tvb, tree, off)
    tree:add(f.ent_target_band, tvb(off, 1))
    add_le(tree, f.ent_band_remain, tvb, off+1, 4):append_text(" ms")
end

-- 时隙分配条目 (表27)
-- item_len: 条目内容长;discovery: 本信标为发现信标(省略非中央信标信息,总数仍填总数)
local function dissect_entry_slot_alloc(tvb, tree, off, item_len, discovery)
    -- 固定头 17B(表27): byte0 非中央信标总数 / byte1 bit0-3 中央信标·bit4-5 CSMA相线数·
    -- bit6-7 绑定CSMA相线数 / byte2 保留 / byte3 代理信标总数 / byte4 信标时隙长度 /
    -- byte5 CSMA分片长度 / byte6 绑定CSMA链路标识符 / byte7-10 NTB / byte11-14 周期长度 /
    -- byte15+byte16 bit0-1 RF信标时隙长度(10bit) / byte16 bit2-7 保留
    local nc_beacon_cnt = tvb(off, 1):uint()
    local byte1 = tvb(off+1, 1):uint()
    local csma_phase_cnt = band(byte1, 0x30) / 16   -- bit4-5 → 1-3
    local bcsma_phase_cnt = band(byte1, 0xC0) / 64  -- bit6-7 → 0-3
    tree:add(f.ent_nc_beacon_cnt, tvb(off, 1))
    tree:add(f.ent_c_beacon_cnt, tvb(off+1, 1))
    -- 带掩码的位域字段须传原始字节:Wireshark 对传入值同样按掩码取位并右移(proto_tree_set_uint),
    -- 传已右移的值会被二次掩码而显示为 0 或错值,过滤器也不匹配
    add_val(tree, f.ent_csma_phase_cnt, tvb, off+1, 1, byte1)
    add_val(tree, f.ent_bcsma_phase_cnt, tvb, off+1, 1, byte1)
    -- byte2 保留
    tree:add(f.ent_proxy_beacon_cnt, tvb(off+3, 1))
    tree:add(f.ent_beacon_slot_len, tvb(off+4, 1)):append_text(" ms")
    tree:add(f.ent_csma_slice_len, tvb(off+5, 1))
    tree:add(f.ent_bcsma_lid, tvb(off+6, 1))
    add_le(tree, f.ent_bp_start_ntb, tvb, off+7, 4)
    add_le(tree, f.ent_bp_len, tvb, off+11, 4):append_text(" ms")
    add_val(tree, f.ent_rf_beacon_len, tvb, off+15, 2, read_bits(tvb, (off+15)*8, 10)):append_text(" ms")
    -- 非中央信标信息 (表28): 每条 2 字节 (TEI 12b + 信标类型 1b + 无线信标标志 3b)
    local pos = off + 17
    -- 条目内容末尾:各循环逐条查边界,字段值超出实际长度时不读出条目/包尾
    local item_end = item_len and math.min(off + item_len, tvb:len()) or tvb:len()
    local truncated = false
    -- 发现信标省略非中央信标信息(国网 HDC1.0 4-2 表51 前正文;南网 BPLC 第2部分 表146 注 /
    -- SPLC 第4部分 表63 注;国网 HDC2.0 表27 可填 0):条目长度恰为省略形态(固定头 + CSMA/绑定)
    -- 时 CSMA 紧接固定头;其余(含截短)一律按完整形态,不把非中央信息读成 CSMA
    local nc_show = nc_beacon_cnt
    if discovery and item_len and nc_beacon_cnt > 0 and
       item_len == 17 + 3 * (csma_phase_cnt + bcsma_phase_cnt) then
        nc_show = 0
        tree:add_expert_info(PI_PROTOCOL, PI_NOTE,
            T("发现信标省略非中央信标信息(不影响时隙计算)",
              "Non-CCO beacon info omitted in discovery beacon (slot calculation unaffected)"))
    end
    for i = 1, nc_show do
        if pos + 2 > item_end then truncated = true; break end
        add_val(tree, f.ent_ncb_tei, tvb, pos, 2, read_bits(tvb, pos*8, 12))
        local ncb_byte = tvb(pos+1, 1):uint()
        add_val(tree, f.ent_ncb_type, tvb, pos+1, 1, ncb_byte)      -- bit4
        add_val(tree, f.ent_ncb_rf_flag, tvb, pos+1, 1, ncb_byte)  -- bit5-7
        pos = pos + 2
    end
    -- CSMA时隙信息 (表29): 每条 3 字节 (长度 16b + 相线 2b + 保留 6b)
    for i = 1, csma_phase_cnt do
        if pos + 3 > item_end then truncated = true; break end
        add_le(tree, f.ent_csma_len, tvb, pos, 2):append_text(" ms")
        add_val(tree, f.ent_csma_phase, tvb, pos+2, 1, band(tvb(pos+2, 1):uint(), 0x03))
        add_val(tree, f.csma_slot_rsv, tvb, pos+2, 1, tvb(pos+2, 1):uint())  -- L-7: bit2-7 保留
        pos = pos + 3
    end
    -- 绑定CSMA时隙信息 (表30): 每条 3 字节 (长度 16b + 相线 2b + 保留 6b)
    for i = 1, bcsma_phase_cnt do
        if pos + 3 > item_end then truncated = true; break end
        add_le(tree, f.ent_bcsma_len, tvb, pos, 2):append_text(" ms")
        add_val(tree, f.ent_bcsma_phase, tvb, pos+2, 1, band(tvb(pos+2, 1):uint(), 0x03))
        add_val(tree, f.csma_slot_rsv, tvb, pos+2, 1, tvb(pos+2, 1):uint())  -- L-7: bit2-7 保留
        pos = pos + 3
    end
    if truncated then
        tree:add_expert_info(PI_MALFORMED, PI_WARN,
            T("时隙分配条目截短:声明的非中央/CSMA/绑定CSMA信息超出条目长度",
              "Slot allocation entry truncated: declared non-CCO/CSMA/bound CSMA info exceeds entry length"))
    end
end

-- 无线信道变更条目 (表31)
local function dissect_entry_rf_ch(tvb, tree, off)
    tree:add(f.ent_target_option, tvb(off, 1))
    tree:add(f.ent_target_rsv, tvb(off, 1))
    tree:add(f.ent_target_ch, tvb(off+1, 1))
    add_le(tree, f.ent_ch_remain, tvb, off+2, 4):append_text(" ms")
end

-- 精简信标站点信息及时隙条目 (表38)
local function dissect_entry_simple_beacon(tvb, tree, off)
    add_val(tree, f.ent_tei, tvb, off, 2, read_bits(tvb, off*8, 12))
    add_val(tree, f.ent_proxy_tei, tvb, off+1, 2, read_bits(tvb, off*8+12, 12))
    tree:add(f.ent_role, tvb(off+3, 1))
    tree:add(f.ent_level, tvb(off+3, 1))
    tree:add(f.ent_sta_mac, tvb(off+4, 6))
    tree:add(f.ent_rf_hop, tvb(off+10, 1))
    add_le(tree, f.ent_sb_csma_start, tvb, off+11, 4)
    add_le(tree, f.ent_sb_csma_len, tvb, off+15, 2):append_text(" ms")
end

-- 单条信标条目内容按 HDC2.0-4.2 表23 条目头解析(pos = 内容起点, item_len = 内容长)。
-- 提为独立函数:本文件管理区循环与 packet-gw_2022.lua 的版本回退(HDC 1.0 帧的 2.0 独有条目,
-- 经 _G.HPLC_GW2026_HDC20 钩子)共用同一份解析。
-- discovery: 本信标为发现信标(信标载荷头 bit0-2 = 0),由调用方逐包传入
local function dissect_beacon_entry(tvb, tree, etype, pos, item_len, discovery)
    if etype == GW_2026_BeaconItemType.STA_CAPABILITY then
        dissect_entry_sta_cap(tvb, tree, pos)
    elseif etype == GW_2026_BeaconItemType.ROUTE_PARAMETER then
        dissect_entry_route_param(tvb, tree, pos)
    elseif etype == GW_2026_BeaconItemType.BAND_CHANGE then
        dissect_entry_band_change(tvb, tree, pos)
    elseif etype == GW_2026_BeaconItemType.RF_CHANNEL_CHANGE then
        dissect_entry_rf_ch(tvb, tree, pos)
    elseif etype == GW_2026_BeaconItemType.LITE_STA_INFO_SLOT then
        dissect_entry_simple_beacon(tvb, tree, pos)
    elseif etype == GW_2026_BeaconItemType.PERPETUAL_CALENDAR and item_len >= 8 then
        -- 万年历条目(HDC2.0-4.2 表32): 万历时钟(0,32,自 2000-01-01 秒数) + 对应 NTB(4,32)
        add_le(tree, f.beacon_cal_sec, tvb, pos, 4)
        add_le(tree, f.beacon_cal_ntb, tvb, pos+4, 4)
    elseif etype == GW_2026_BeaconItemType.BEACON_SWITCH and item_len >= 5 then
        -- 信标机制切换条目(HDC2.0-4.2 表33): 切换目标机制 ID(0,8) + 切换 NTB 时刻(1,32)
        tree:add(f.beacon_sw_target, tvb(pos, 1))
        add_le(tree, f.beacon_sw_ntb, tvb, pos+1, 4)
    elseif etype == GW_2026_BeaconItemType.MULTI_NETWORK then
        -- HDC2.0-4.2 表36:固定1B,每网络10B,不跨条目边界读取。
        tree:add(f.beacon_spread_en, tvb(pos, 1))
        tree:add(f.beacon_multi_rsv, tvb(pos, 1))
        tree:add(f.beacon_net_count, tvb(pos, 1))
        local count = read_bits(tvb, pos*8+4, 4)
        for n = 0, count - 1 do
            local b = pos + 1 + n * 10
            if b + 10 > pos + item_len then
                tree:add_expert_info(PI_MALFORMED, PI_WARN,
                    T("台区网络条目截断", "Truncated multi-network entry"))
                break
            end
            add_le(tree, f.beacon_net_id, tvb, b, 2)
            tree:add(f.beacon_net_cco, tvb(b+2, 6))
            tree:add(f.beacon_net_band, tvb(b+8, 1))
            tree:add(f.beacon_net_alt_band, tvb(b+9, 1))
        end
    elseif etype == GW_2026_BeaconItemType.TIME_SLOT_ALLOCATION then
        dissect_entry_slot_alloc(tvb, tree, pos, item_len, discovery)
    elseif etype == GW_2026_BeaconItemType.PROXY_ROLE and item_len >= 1 then
        -- 代理角色条目(HDC2.0-4.2 表34): 代理站点总数(0,8) + 代理 TEI 12b 连续打包序列
        -- (TEI i 位于位偏移 (pos+1)*8 + 12*i;N 为奇数时末条目高 4bit 保留)
        tree:add(f.beacon_proxy_cnt, tvb(pos, 1))
        local cnt = tvb(pos, 1):uint()
        -- 越界以本条目内容终点 pos+item_len 为界(不读入后续条目/填充;与 C++ decode_item_body
        -- PROXY_ROLE 按条目内容 it.size() 判界同口径):TEI i 占 bit [bp, bp+12),需字节至 (bp+11)/8
        local item_end = pos + item_len
        for i = 0, cnt - 1 do
            local bp = (pos + 1) * 8 + 12 * i
            if math.floor((bp + 11) / 8) + 1 > item_end then
                tree:add_expert_info(PI_MALFORMED, PI_WARN,
                    T(string.format("代理角色条目截断: 声明 %d 个 TEI,条目内容仅容 %d 个", cnt, i),
                      string.format("Truncated proxy role item: %d TEIs declared, content holds %d", cnt, i)))
                break
            end
            add_val(tree, f.beacon_proxy_tei, tvb, math.floor(bp / 8), 2, read_bits(tvb, bp, 12))
        end
    end
end

-- 信标管理信息 (表22), 返回下一个 offset (填充区前位置)
-- 条目长度语义(与 Qt beaconparser 一致):
--   长度字段值 len_raw = 头(1B) + 长度字段(1B/2B) + 内容
--   长度字段位宽: etype 0x00-0xBF 为 1B, 0xC0-0xFF 为 2B (表23)
--   内容长 = len_raw - (1 + len_bytes)
local function dissect_beacon_mgmt_info(tvb, tree, off, discovery)
    if off >= tvb:len() then return off end
    tree:add(f.beacon_entry_cnt, tvb(off, 1))
    local pos = off + 1
    local cnt = tvb(off, 1):uint()
    for i = 1, cnt do
        if pos >= tvb:len() then break end
        local etype = tvb(pos, 1):uint()
        tree:add(f.beacon_ent_type, tvb(pos, 1))
        pos = pos + 1
        -- 长度字段位宽: 0x00-0xBF 为 1B, 0xC0-0xFF 为 2B (表23)
        local len_bytes = (etype >= GW_2026_BeaconItemType.TIME_SLOT_ALLOCATION) and 2 or 1
        if pos + len_bytes > tvb:len() then break end
        local len_raw = tvb(pos, len_bytes):le_uint()
        tree:add(f.beacon_ent_len, tvb(pos, len_bytes), len_raw)
        pos = pos + len_bytes
        -- 内容长 = len_raw - (头1B + 长度字段len_bytes)
        local item_len = len_raw - (1 + len_bytes)
        if item_len <= 0 or pos + item_len > tvb:len() then break end
        tree:add(f.beacon_ent_data, tvb(pos, item_len))
        -- 按条目类型解析内容
        dissect_beacon_entry(tvb, tree, etype, pos, item_len, discovery)
        pos = pos + item_len
    end
    return pos
end

-- 标准信标帧载荷 (表21)。off = 载荷起始(16, FC 之后)
-- 结构(与 Qt beaconparser 一致):
--   整帧 MPDU = FC(16B) + PB块(PBSize, 由 表5 byte9 bit4-7 载荷传输模式(TMI)查表)
--   PB块 = 帧载荷(pbsize-3) + PB CRC24(3B)
--   帧载荷 = 固定头(标准16B) + 管理区 + PB Padding + CRC32(尾4B)
local function dissect_beacon_payload(tvb, tree, off, is_rf)
    -- 块大小: 载波由 TMI 定(4-1 表13); 无线由载荷 PB 大小码(10,0,4)查表17,
    -- 字节9 高4bit 为 MCS 不是 TMI
    local pbsize
    if is_rf then
        pbsize = rf_pb_size(read_bits(tvb, 10*8, 4))
    else
        pbsize = beacon_pb_size(read_bits(tvb, 9*8+4, 4))
    end
    if pbsize <= 0 then
        tree:add_expert_info(PI_MALFORMED, PI_WARN, T(is_rf and "载荷 PB 大小码无效" or "TMI 无效", is_rf and "Invalid payload PB size code" or "Invalid TMI"))
        return off
    end
    local gb_end = off + pbsize - 3   -- 帧载荷区末尾(不含 PB CRC24)

    -- 固定头 (标准: 0..15, 16B)
    tree:add(f.beacon_type, tvb(off, 1))
    tree:add(f.beacon_net_cplt, tvb(off, 1))
    tree:add(f.beacon_simple, tvb(off, 1))
    tree:add(f.beacon_start_assoc, tvb(off, 1))
    tree:add(f.beacon_use_flag, tvb(off, 1))
    tree:add(f.beacon_net_seq, tvb(off+1, 1))
    tree:add(f.beacon_cco_mac, tvb(off+2, 6))
    add_le(tree, f.beacon_bpc, tvb, off+8, 4)
    tree:add(f.beacon_rf_ch, tvb(off+12, 1))
    -- HDC 2.0 表21: byte13 = option(0,2b)+信标机制状态(2,1b)+发现信标使能(3,1b)+发现列表TF使能(4,1b)+保留(5-7)
    tree:add(f.beacon_rf_option, tvb(off+13, 1))
    tree:add(f.beacon_mech_state, tvb(off+13, 1))
    tree:add(f.beacon_disc_en, tvb(off+13, 1))
    tree:add(f.beacon_disc_tf_en, tvb(off+13, 1))
    tree:add(f.beacon_rsv13, tvb(off+13, 1))
    tree:add(f.beacon_rsv14, tvb(off+14, 1))
    tree:add(f.beacon_stat_seq, tvb(off+15, 1))

    -- 信标管理信息从 off+16 开始, 消费到 padding 起点
    local pos = dissect_beacon_mgmt_info(tvb, tree, off + 16, tvb(off, 1):uint() % 8 == 0)

    -- PB Padding: 管理区消费终点到 CRC32 前
    if pos < gb_end - 4 then
        tree:add(f.beacon_ent_data, tvb(pos, gb_end - 4 - pos))
    end

    -- BPCS CRC32 (帧载荷尾 4B): 校验帧载荷 off..gb_end-4 (不含 CRC32 本身)
    if gb_end - 4 >= off then
        local bpcs_rx = tvb(gb_end - 4, 4):le_uint()
        local bpcs_calc = crc32_le(tvb, off, gb_end - off)
        tree:add(f.beacon_bpcs, tvb(gb_end - 4, 4), bpcs_rx)
        tree:add(f.beacon_bpcs_calc, tvb(gb_end - 4, 4), bpcs_calc)
        tree:add(f.beacon_bpcs_ok, tvb(gb_end - 4, 1), bpcs_calc == bpcs_rx)
    end
    -- PB CRC24 (块尾 3B)
    if off + pbsize <= tvb:len() then
        tree:add(f.pb_pbcs, tvb(off + pbsize - 3, 3), tvb(off + pbsize - 3, 3):le_uint())
    end
    return off + pbsize
end

-- 精简信标帧载荷 (表37)。固定头仅 12B, 管理区从 off+12 起, 无信道编号/保留段
local function dissect_simple_beacon_payload(tvb, tree, off, is_rf)
    local pbsize
    if is_rf then
        pbsize = rf_pb_size(read_bits(tvb, 10*8, 4))
    else
        pbsize = beacon_pb_size(read_bits(tvb, 9*8+4, 4))
    end
    if pbsize <= 0 then
        tree:add_expert_info(PI_MALFORMED, PI_WARN, T(is_rf and "载荷 PB 大小码无效" or "TMI 无效", is_rf and "Invalid payload PB size code" or "Invalid TMI"))
        return off
    end
    local gb_end = off + pbsize - 3

    tree:add(f.beacon_type, tvb(off, 1))
    tree:add(f.beacon_net_cplt, tvb(off, 1))
    tree:add(f.beacon_simple, tvb(off, 1))
    tree:add(f.beacon_start_assoc, tvb(off, 1))
    tree:add(f.beacon_use_flag, tvb(off, 1))
    tree:add(f.beacon_net_seq, tvb(off+1, 1))
    tree:add(f.beacon_cco_mac, tvb(off+2, 6))
    add_le(tree, f.beacon_bpc, tvb, off+8, 4)

    local pos = dissect_beacon_mgmt_info(tvb, tree, off + 12, tvb(off, 1):uint() % 8 == 0)
    if pos < gb_end - 4 then
        tree:add(f.beacon_ent_data, tvb(pos, gb_end - 4 - pos))
    end
    if gb_end - 4 >= off then
        local bpcs_rx = tvb(gb_end - 4, 4):le_uint()
        local bpcs_calc = crc32_le(tvb, off, gb_end - off)
        tree:add(f.beacon_bpcs, tvb(gb_end - 4, 4), bpcs_rx)
        tree:add(f.beacon_bpcs_calc, tvb(gb_end - 4, 4), bpcs_calc)
        tree:add(f.beacon_bpcs_ok, tvb(gb_end - 4, 1), bpcs_calc == bpcs_rx)
    end
    if off + pbsize <= tvb:len() then
        tree:add(f.pb_pbcs, tvb(off + pbsize - 3, 3), tvb(off + pbsize - 3, 3):le_uint())
    end
    return off + pbsize
end

local function dissect_std_mac_hdr(tvb, tree, off)
    local addr_flag = read_bits(tvb, off*8 + 11*8 + 3, 1)
    tree:add(f.mac_version, tvb(off, 1))
    add_val(tree, f.mac_ostei, tvb, off, 2, read_bits(tvb, off*8+4, 12))
    add_val(tree, f.mac_odtei, tvb, off+2, 2, read_bits(tvb, off*8+2*8, 12))
    tree:add(f.mac_send_type, tvb(off+3, 1))
    tree:add(f.mac_retry_limit, tvb(off+4, 1))
    tree:add(f.mac_aggregate, tvb(off+4, 1))     -- (4,5,1) HDC 2.0 新增
    tree:add(f.mac_rsv0, tvb(off+4, 1))          -- 字节4 bit6-7 保留
    add_le(tree, f.mac_msdu_seq, tvb, off+5, 2)
    tree:add(f.mac_msdu_type, tvb(off+7, 1))
    add_val(tree, f.mac_msdu_len, tvb, off+8, 2, read_bits(tvb, off*8+8*8, 11))
    tree:add(f.mac_restart_cnt, tvb(off+9, 1))
    tree:add(f.mac_proxy_main, tvb(off+9, 1))
    tree:add(f.mac_route_total, tvb(off+10, 1))
    tree:add(f.mac_route_left, tvb(off+10, 1))
    tree:add(f.mac_bcast_dir, tvb(off+11, 1))
    tree:add(f.mac_path_repair, tvb(off+11, 1))
    tree:add(f.mac_addr_flag, tvb(off+11, 1))
    -- 发送帧序号(11,4,12) 跨字节: byte11 bit4-7 + byte12 (HDC 2.0 新增)
    local send_seq = read_bits(tvb, (off+11)*8+4, 12)
    add_val(tree, f.mac_send_seq, tvb, off+11, 2, send_seq)
    tree:add(f.mac_net_seq, tvb(off+13, 1))
    tree:add(f.mac_rsv3, tvb(off+14, 1))         -- 字节14 保留
    tree:add(f.mac_link_id, tvb(off+15, 1))      -- 链路标识符(表3;载波SOF的LID已移至此处)
    local hdr_len = 16
    if addr_flag == 1 then
        tree:add(f.mac_osmac, tvb(off+16, 6))
        tree:add(f.mac_odmac, tvb(off+22, 6))
        hdr_len = 28
    end
    return hdr_len
end

-- 单跳 MAC 帧头 (HDC 2.0 表2: 新增 聚合MAC帧标识(3,7))
local function dissect_sh_mac_hdr(tvb, tree, off)
    tree:add(f.sh_version, tvb(off, 1))
    tree:add(f.sh_msgtype, tvb(off+1, 1))
    add_val(tree, f.sh_msdulen, tvb, off+2, 2, read_bits(tvb, off*8+2*8, 11))
    tree:add(f.sh_rsv1, tvb(off+3, 1))
    tree:add(f.sh_aggregate, tvb(off+3, 1))
    return 4
end

-- =========================================================================
-- 管理消息体解析
-- =========================================================================

-- 关联请求 (表41)
local function dissect_assoc_req(tvb, tree, off)
    tree:add(f.ar_sta_mac, tvb(off, 6))
    -- 候选代理 TEI x5, 每个 2 字节
    for i = 0, 4 do
        local p = off + 6 + i * 2
        add_val(tree, f.ar_proxy_tei, tvb, p, 2, read_bits(tvb, p*8, 12))
        tree:add(f.ar_link_type, tvb(p+1, 1))
        add_val(tree, f.ar_link_rsv, tvb, p+1, 1, tvb(p+1, 1):uint())  -- L-7: 候选链路 bit5-7 保留
    end
    local ar_ph = tvb(off+16, 1):uint()
    add_val(tree, f.ar_phase, tvb, off+16, 1, band(ar_ph, 0x03))        -- bit0-1 主相线
    add_val(tree, f.ar_phase_alt1, tvb, off+16, 1, ar_ph)   -- bit2-3 备选相位1
    add_val(tree, f.ar_phase_alt2, tvb, off+16, 1, ar_ph)  -- bit4-5 备选相位2
    add_val(tree, f.ar_phase_rsv, tvb, off+16, 1, ar_ph)   -- L-7: bit6-7 保留
    tree:add(f.ar_dev_type, tvb(off+17, 1))
    tree:add(f.ar_mac_type, tvb(off+18, 1))
    tree:add(f.ar_module, tvb(off+19, 1))
    add_val(tree, f.ar_module_rsv, tvb, off+19, 1, tvb(off+19, 1):uint())  -- L-7: 模块类型 bit2-7 保留
    add_le(tree, f.ar_assoc_rand, tvb, off+20, 4)
    add_span(tree, f.ar_vendor, tvb, off+24, 18)
    -- 站点版本信息 (表42)
    local vp = off + 42
    tree:add(f.ar_boot_reason, tvb(vp, 1))
    tree:add(f.ar_boot_ver, tvb(vp+1, 1))
    add_le(tree, f.ar_soft_ver, tvb, vp+2, 2)
    -- 表43: 版本时间拆 年(0,0-6,7bit) + 月(0,7+1,0-2,4bit) + 日(1,3-7,5bit);
    -- V6 L-4 要求拆分显示,不渲染整体 16bit 原始值
    add_val(tree, f.ar_ver_year, tvb, vp+4, 1, read_bits(tvb, (vp+4)*8, 7))
    add_val(tree, f.ar_ver_month, tvb, vp+4, 2, read_bits(tvb, (vp+4)*8 + 7, 4))
    add_val(tree, f.ar_ver_day, tvb, vp+5, 1, read_bits(tvb, (vp+4)*8 + 11, 5))
    tree:add(f.ar_vendor_code, tvb(vp+6, 2))   -- ASCII 码, 直接按字符串显示
    add_le(tree, f.ar_chip_code, tvb, vp+8, 2)
    add_le(tree, f.ar_hard_rst, tvb, off+52, 2)
    add_le(tree, f.ar_soft_rst, tvb, off+54, 2)
    tree:add(f.ar_proxy_type, tvb(off+56, 1))
    add_span(tree, f.ar_rsv, tvb, off+57, 3)  -- L-7: byte57-59 保留
    add_le(tree, f.ar_e2e_seq, tvb, off+60, 4)
    add_span(tree, f.ar_mgmt_id, tvb, off+64, 24)
end

-- 关联确认 (表44)
local function dissect_assoc_cnf(tvb, tree, off)
    tree:add(f.ac_sta_mac, tvb(off, 6))
    tree:add(f.ac_cco_mac, tvb(off+6, 6))
    tree:add(f.ac_result, tvb(off+12, 1))
    tree:add(f.ac_sta_level, tvb(off+13, 1))
    local sta_tei = read_bits(tvb, (off+14)*8, 12)
    add_val(tree, f.ac_sta_tei, tvb, off+14, 2, sta_tei)
    tree:add(f.ac_link_type, tvb(off+15, 1))
    tree:add(f.ac_carrier_band, tvb(off+15, 1))
    add_val(tree, f.ac_proxy_tei, tvb, off+16, 2, read_bits(tvb, (off+16)*8, 12))
    tree:add(f.ac_total_pkgs, tvb(off+18, 1))
    tree:add(f.ac_pkg_idx, tvb(off+19, 1))
    add_le(tree, f.ac_assoc_rand, tvb, off+20, 4)
    add_le(tree, f.ac_reassoc_time, tvb, off+24, 4):append_text(" ms")
    add_le(tree, f.ac_e2e_seq, tvb, off+28, 4)
    add_le(tree, f.ac_path_seq, tvb, off+32, 4)
    add_span(tree, f.ac_rsv, tvb, off+36, 4)  -- L-7: byte36-39 保留
    -- 记录 TEI ↔ MAC 映射 (CCO 分配的站点 TEI 与站点 MAC)
    record_tei_mac(sta_tei, mac_to_str(tvb, off))
    -- 路由表信息 (表46): 固定 8B + 表47 路由子站点表(可变长)
    if off + 40 + 8 <= tvb:len() then
        local sta_cnt = tvb(off+40, 2):le_uint()
        local pco_cnt = tvb(off+42, 2):le_uint()
        add_le(tree, f.ac_direct_sta, tvb, off+40, 2)
        add_le(tree, f.ac_direct_proxy, tvb, off+42, 2)
        add_le(tree, f.ac_route_size, tvb, off+44, 2)
        add_span(tree, f.ac_route_rsv, tvb, off+46, 2)  -- L-7: 表46 byte6-7 保留
        -- 表47 路由子站点表 (off+48 起): N 条直连发现站点(2B/条) + 逐代理(4B 固定 + Mi 条子站点 2B/条)
        local p = off + 48
        for i = 0, sta_cnt - 1 do
            if p + 2 > tvb:len() then
                tree:add(f.ac_route_truncated, tvb(p, 0),
                    T("直连发现站点表截断", "Direct STA table truncated"))
                break
            end
            add_val(tree, f.ac_route_sta_tei, tvb, p, 2, read_bits(tvb, p*8, 12))
            add_val(tree, f.ac_sta_link, tvb, p+1, 1, tvb(p+1, 1):uint())  -- bit4
            tree:add(f.ac_route_rsv2, tvb(p+1, 1))  -- bit5-7 保留
            p = p + 2
        end
        for i = 0, pco_cnt - 1 do
            if p + 4 > tvb:len() then
                tree:add(f.ac_route_truncated, tvb(p, 0),
                    T("直连代理表截断", "Direct PCO table truncated"))
                break
            end
            add_val(tree, f.ac_pco_tei, tvb, p, 2, read_bits(tvb, p*8, 12))
            add_val(tree, f.ac_pco_link, tvb, p+1, 1, tvb(p+1, 1):uint())  -- bit4
            tree:add(f.ac_route_rsv2, tvb(p+1, 1))  -- bit5-7 保留
            local mi = tvb(p+2, 2):le_uint()
            add_le(tree, f.ac_pco_child_cnt, tvb, p+2, 2)
            p = p + 4
            for j = 0, mi - 1 do
                if p + 2 > tvb:len() then
                    tree:add(f.ac_route_truncated, tvb(p, 0),
                        T("代理子站点表截断", "PCO child STA table truncated"))
                    break
                end
                add_val(tree, f.ac_pco_child_tei, tvb, p, 2, read_bits(tvb, p*8, 12))
                tree:add(f.ac_pco_child_rsv, tvb(p+1, 1))  -- bit4-7 保留
                p = p + 2
            end
        end
    end
end

-- 关联汇总指示 (表48)
local function dissect_assoc_gather(tvb, tree, off)
    tree:add(f.ag_result, tvb(off, 1))
    tree:add(f.ag_sta_level, tvb(off+1, 1))
    tree:add(f.ag_cco_mac, tvb(off+2, 6))
    add_val(tree, f.ag_proxy_tei, tvb, off+8, 2, read_bits(tvb, (off+8)*8, 12))
    tree:add(f.ag_carrier_band, tvb(off+9, 1))
    local cnt = tvb(off+11, 1):uint()
    tree:add(f.ag_gather_cnt, tvb(off+11, 1))
    -- 站点信息: 每条 8 字节 (MAC 6B + TEI 12bit + 保留4bit)
    for i = 0, cnt - 1 do
        local p = off + 16 + i * 8
        tree:add(f.ag_sta_mac, tvb(p, 6))
        local sta_tei = read_bits(tvb, (p+6)*8, 12)
        add_val(tree, f.ag_sta_tei, tvb, p+6, 2, sta_tei)
        -- 记录 TEI ↔ MAC 映射
        record_tei_mac(sta_tei, mac_to_str(tvb, p))
    end
end

-- 代理变更请求 (表50)
local function dissect_cproxy_req(tvb, tree, off)
    add_val(tree, f.cpr_sta_tei, tvb, off, 2, read_bits(tvb, off*8, 12))
    add_val(tree, f.cpr_sta_tei_rsv, tvb, off+1, 1, tvb(off+1, 1):uint())  -- L-7: byte1 bit4-7 保留
    for i = 0, 4 do
        local p = off + 2 + i * 2
        add_val(tree, f.cpr_new_proxy, tvb, p, 2, read_bits(tvb, p*8, 12))
        tree:add(f.cpr_link_type, tvb(p+1, 1))
        add_val(tree, f.cpr_link_rsv, tvb, p+1, 1, tvb(p+1, 1):uint())  -- L-7: 链路 bit5-7 保留
    end
    add_val(tree, f.cpr_old_proxy, tvb, off+12, 2, read_bits(tvb, (off+12)*8, 12))
    add_val(tree, f.cpr_old_tei_rsv, tvb, off+13, 1, tvb(off+13, 1):uint())  -- L-7: byte13 bit4-7 保留
    tree:add(f.cpr_proxy_type, tvb(off+14, 1))
    tree:add(f.cpr_reason, tvb(off+15, 1))
    add_le(tree, f.cpr_e2e_seq, tvb, off+16, 4)
    local cpr_ph = tvb(off+20, 1):uint()
    add_val(tree, f.cpr_phase, tvb, off+20, 1, band(cpr_ph, 0x03))        -- bit0-1 主相线
    add_val(tree, f.cpr_phase_alt1, tvb, off+20, 1, cpr_ph)   -- bit2-3 备选相位1
    add_val(tree, f.cpr_phase_alt2, tvb, off+20, 1, cpr_ph)  -- bit4-5 备选相位2
    add_val(tree, f.cpr_phase_rsv, tvb, off+20, 1, cpr_ph)   -- L-7: bit6-7 保留
    add_span(tree, f.cpr_rsv, tvb, off+21, 3)  -- L-7: byte21-23 保留
end

-- 代理变更确认 (表51)
local function dissect_cproxy_cnf(tvb, tree, off)
    tree:add(f.cpc_result, tvb(off, 1))
    tree:add(f.cpc_total_pkgs, tvb(off+1, 1))
    tree:add(f.cpc_pkg_idx, tvb(off+2, 1))
    tree:add(f.cpc_byte3_rsv, tvb(off+3, 1))  -- L-7: byte3 保留
    add_val(tree, f.cpc_sta_tei, tvb, off+4, 2, read_bits(tvb, (off+4)*8, 12))
    tree:add(f.cpc_link_type, tvb(off+5, 1))
    add_val(tree, f.cpc_sta_link_rsv, tvb, off+5, 1, tvb(off+5, 1):uint())  -- L-7: 链路 bit5-7 保留
    add_val(tree, f.cpc_proxy_tei, tvb, off+6, 2, read_bits(tvb, (off+6)*8, 12))
    add_val(tree, f.cpc_proxy_link_rsv, tvb, off+7, 1, tvb(off+7, 1):uint())  -- L-7: byte7 bit4-7 保留
    add_le(tree, f.cpc_e2e_seq, tvb, off+8, 4)
    add_le(tree, f.cpc_path_seq, tvb, off+12, 4)
    local child_cnt = read_bits(tvb, (off+16) * 8, 16)
    tree:add(f.cpc_child_cnt, tvb(off+16, 2), child_cnt)
    add_span(tree, f.cpc_rsv, tvb, off+18, 2)  -- L-7: byte18-19 保留
    -- 子站点条目: 每个 2 字节
    for i = 0, child_cnt - 1 do
        local p = off + 20 + i * 2
        add_val(tree, f.cpc_child_tei, tvb, p, 2, read_bits(tvb, p*8, 12))
    end
end

-- 代理变更确认位图版 (表53)
local function dissect_cproxy_bmp(tvb, tree, off)
    tree:add(f.cpb_result, tvb(off, 1))
    local bmp_size = read_bits(tvb, (off+2) * 8, 16)
    tree:add(f.cpb_bitmap_size, tvb(off+2, 2), bmp_size):append_text(" B")
    add_val(tree, f.cpb_sta_tei, tvb, off+4, 2, read_bits(tvb, (off+4)*8, 12))
    tree:add(f.cpb_link_type, tvb(off+5, 1))
    add_val(tree, f.cpb_proxy_tei, tvb, off+6, 2, read_bits(tvb, (off+6)*8, 12))
    add_le(tree, f.cpb_e2e_seq, tvb, off+8, 4)
    add_le(tree, f.cpb_path_seq, tvb, off+12, 4)
    dissect_tei_bitmap(tvb, tree, off+20, bmp_size, f.cpb_child_bmp, "子站点位图", "Child STA Bitmap")
end

-- 离线指示 (表54)
local function dissect_leave(tvb, tree, off)
    add_le(tree, f.li_reason, tvb, off, 2)
    local sta_cnt = read_bits(tvb, (off+2) * 8, 16)
    tree:add(f.li_sta_cnt, tvb(off+2, 2), sta_cnt)
    add_le(tree, f.li_delay, tvb, off+4, 2):append_text(" s")
    for i = 0, sta_cnt - 1 do
        tree:add(f.li_sta_mac, tvb(off+16+i*6, 6))
    end
end

-- 心跳检测 (表56)
local function dissect_heartbeat(tvb, tree, off)
    add_val(tree, f.hb_ostei, tvb, off, 2, read_bits(tvb, off*8, 12))
    add_val(tree, f.hb_max_disc_tei, tvb, off+2, 2, read_bits(tvb, (off+2)*8, 12))
    add_le(tree, f.hb_max_disc_cnt, tvb, off+4, 2)
    local bmp_size = read_bits(tvb, (off+6) * 8, 16)
    tree:add(f.hb_bitmap_size, tvb(off+6, 2), bmp_size):append_text(" B")
    dissect_tei_bitmap(tvb, tree, off+8, bmp_size, f.hb_disc_bmp, "发现站点位图", "Discovery STA Bitmap")
end

-- 发现列表 (表57, 无线 表85)
local function dissect_disc_list(tvb, tree, off)
    local tei = read_bits(tvb, off*8, 12)
    add_val(tree, f.dl_tei, tvb, off, 2, tei)
    add_val(tree, f.dl_proxy_tei, tvb, off+1, 2, read_bits(tvb, (off+1)*8+4, 12))
    tree:add(f.dl_role, tvb(off+3, 1))
    tree:add(f.dl_level, tvb(off+3, 1))
    tree:add(f.dl_mac, tvb(off+4, 6))
    tree:add(f.dl_cco_mac, tvb(off+10, 6))
    -- 记录 TEI ↔ MAC 映射 (发送发现列表报文的站点)
    record_tei_mac(tei, mac_to_str(tvb, off+4))
    tree:add(f.dl_phase, tvb(off+16, 1))
    tree:add(f.dl_proxy_qual, tvb(off+17, 1)):append_text(" dB")
    tree:add(f.dl_proxy_rate, tvb(off+18, 1)):append_text(" %")
    tree:add(f.dl_proxy_dl_rate, tvb(off+19, 1)):append_text(" %")
    add_le(tree, f.dl_sta_cnt, tvb, off+20, 2)
    tree:add(f.dl_send_cnt, tvb(off+22, 1))
    local up_route_cnt = tvb(off+23, 1):uint()
    tree:add(f.dl_up_route_cnt, tvb(off+23, 1))
    add_le(tree, f.dl_route_remain, tvb, off+24, 2):append_text(" s")
    local bmp_size = read_bits(tvb, (off+26) * 8, 16)
    tree:add(f.dl_bitmap_size, tvb(off+26, 2), bmp_size):append_text(" B")
    tree:add(f.dl_min_rate, tvb(off+28, 1)):append_text(" %")
    -- 上行路由条目信息: 每条 2 字节
    local pos = off + 32
    for i = 0, up_route_cnt - 1 do
        add_val(tree, f.dl_next_hop_tei, tvb, pos, 2, read_bits(tvb, pos*8, 12))
        tree:add(f.dl_route_type, tvb(pos+1, 1))
        pos = pos + 2
    end
    dissect_tei_bitmap(tvb, tree, pos, bmp_size, f.dl_disc_bmp, "发现站点列表位图", "Discovery STA List Bitmap")

    -- 接收发现列表信息 (§7.4.9 接收率统计): 条目数 = 位图中置位 bit 总数, 每个 1 字节
    -- 依次对应位图从 0 字节起第 1/2/.../N 个有效 TEI 站点的接收报文数
    local rcv_pos = pos + bmp_size
    if rcv_pos <= tvb:len() then
        -- 收集位图中置位 bit 对应的 TEI (bit 全局索引 = TEI: 字节i的bit j → TEI=i*8+j)
        local set_teis = {}
        for bi = 0, bmp_size - 1 do
            local b = tvb(pos + bi, 1):uint()
            for j = 0, 7 do
                if band(b, 2 ^ j) ~= 0 then
                    set_teis[#set_teis + 1] = bi * 8 + j
                end
            end
        end
        for k = 1, #set_teis do
            local tei = set_teis[k]
            local v = tvb(rcv_pos + k - 1, 1):uint()
            tree:add(f.dl_rcv_cnt, tvb(rcv_pos + k - 1, 1), v)
            tree:add(f.dl_rcv_item, tvb(rcv_pos + k - 1, 1),
                string.format(T("接收发现列表数[%d] (TEI %d): %d", "Rcv Discovery List Count[%d] (TEI %d): %d"), k - 1, tei, v))
        end
    end
end

-- 通信成功率上报 (表72)
local function dissect_succ_rate(tvb, tree, off)
    add_val(tree, f.sr_tei, tvb, off, 2, read_bits(tvb, off*8, 12))
    local cnt = read_bits(tvb, (off+2) * 8, 16)
    tree:add(f.sr_sta_cnt, tvb(off+2, 2), cnt)
    for i = 0, cnt - 1 do
        local p = off + 4 + i * 4
        add_val(tree, f.sr_sta_tei, tvb, p, 2, read_bits(tvb, p*8, 12))
        tree:add(f.sr_down_rate, tvb(p+2, 1)):append_text(" %")
        tree:add(f.sr_up_rate, tvb(p+3, 1)):append_text(" %")
    end
end

-- 网络冲突上报 (表74/75)
local function dissect_net_conflict(tvb, tree, off)
    tree:add(f.ncr_cco_mac, tvb(off, 6))
    local cnt = tvb(off+6, 1):uint()
    local nid_sz = tvb(off+7, 1):uint()   -- 网络号字节宽度(表74 byte7)
    tree:add(f.ncr_nbr_cnt, tvb(off+6, 1))
    tree:add(f.ncr_nid_width, tvb(off+7, 1))
    -- 表75:邻居网络条目 = 每条 NID 按 byte7 宽度字段取(1/2/3B 都对)
    -- nid_sz=0 时跳过、不解析条目(行为与 C++ 口径一致;用户 2026-12-05 已裁定按当前处理方法)
    local p = off + 8
    for i = 0, cnt - 1 do
        if nid_sz == 0 or p + nid_sz > tvb:len() then break end
        add_le(tree, f.ncr_nbr_nid, tvb, p, nid_sz)
        p = p + nid_sz
    end
end

-- 过零NTB采集指示 (表76)
local function dissect_zc_collect(tvb, tree, off)
    local raw16 = tvb(off, 2):le_uint()
    local tei = band(raw16, 0x0FFF)
    local rsv4 = band(math.floor(raw16 / 4096), 0x0F)
    add_val(tree, f.zc_tei, tvb, off, 2, tei)
    local rsv_item = tree:add(f.zc_tei_rsv, tvb(off, 2), rsv4)
    if rsv4 ~= 0 then
        rsv_item:add_expert_info(PI_PROTOCOL, PI_WARN, T("[非零保留位]", "[Non-zero reserved bits]"))
    end
    tree:add(f.zc_collect_site, tvb(off+2, 1))
    tree:add(f.zc_collect_period, tvb(off+3, 1))
    tree:add(f.zc_collect_cnt, tvb(off+4, 1))
end

-- 过零NTB上报 (表79)
local function dissect_zc_report(tvb, tree, off)
    local raw16 = tvb(off, 2):le_uint()
    local tei = band(raw16, 0x0FFF)
    local rsv4 = band(math.floor(raw16 / 16384), 0x03)
    add_val(tree, f.zr_edge, tvb, off+1, 1, band(math.floor(raw16 / 4096), 0x03))
    add_val(tree, f.zr_tei, tvb, off, 2, tei)
    local rsv_item = tree:add(f.zr_tei_rsv, tvb(off, 2), rsv4)
    if rsv4 ~= 0 then
        rsv_item:add_expert_info(PI_PROTOCOL, PI_WARN, T("[非零保留位]", "[Non-zero reserved bits]"))
    end
    tree:add(f.zr_total_cnt, tvb(off+2, 1))
    local ph1 = tvb(off+3, 1):uint()
    local ph2 = tvb(off+4, 1):uint()
    local ph3 = tvb(off+5, 1):uint()
    local total = tvb(off+2, 1):uint()
    if total > 0 and ph1 + ph2 + ph3 ~= total then
        tree:add_expert_info(PI_PROTOCOL, PI_WARN,
            T("告知总数量与各相线差值数量不一致(总数只算差分)",
              "Total count differs from phase differences (total counts only diffs)"))
    end
    tree:add(f.zr_ph1_cnt, tvb(off+3, 1))
    tree:add(f.zr_ph2_cnt, tvb(off+4, 1))
    tree:add(f.zr_ph3_cnt, tvb(off+5, 1))
    add_le(tree, f.zr_base_ntb, tvb, off+6, 4)
    -- 过零NTB差值(表80): 12bit 连续打包, 全局字节游标跨相线连续(与 C++ read12 同口径)。
    -- 偶序号 = cur 字节全 8bit + cur+1 低 4bit(吃 1B); 奇序号 = cur 高 4bit + cur+1 全 8bit(吃 2B)。
    -- 跨相线 start_even 由前序相线累计条数奇偶决定, 避免某相奇数条时下一相首条与末条共用字节。
    local cur = 0   -- 相对 off+10 的字节游标
    local truncated = false
    local function add_diffs(field, cnt, start_even)
        for i = 0, cnt - 1 do
            if truncated then return end
            -- even = 当前条目是否为"偶序号"打包位; start_even 决定该相线首条奇偶。
            -- 用 == 而非 a and b or c(后者在 b 为 false 时误回退到 c)
            local even = (i % 2 == 0) == start_even
            local base_off = off + 10 + cur
            -- 越界保护(与 C++ 同口径: 每条需 cur、cur+1 两字节): 截断包标注后停止,
            -- 避免 tvb 越界抛错导致整包 Malformed
            if base_off + 2 > tvb:len() then
                truncated = true
                tree:add_expert_info(PI_MALFORMED, PI_WARN,
                    string.format(T("过零NTB差值截断: 期望至少 %d 字节, 实际 %d 字节",
                                    "Zero-cross NTB diff truncated: need at least %d bytes, got %d"),
                                  base_off + 2 - off, tvb:len() - off))
                return
            end
            local v
            if even then
                v = read_bits(tvb, base_off * 8, 12)       -- cur 全 8bit + cur+1 低 4bit
                cur = cur + 1
            else
                v = read_bits(tvb, base_off * 8 + 4, 12)   -- cur 高 4bit + cur+1 全 8bit
                cur = cur + 2
            end
            add_val(tree, field, tvb, base_off, 2, v)
        end
    end
    add_diffs(f.zr_ph1_diff, ph1, true)
    add_diffs(f.zr_ph2_diff, ph2, (ph1 % 2) == 0)
    add_diffs(f.zr_ph3_diff, ph3, ((ph1 + ph2) % 2) == 0)
end

-- 网络诊断 (表81)
local function dissect_diag(tvb, tree, off)
    add_le(tree, f.diag_vendor_id, tvb, off, 2)
    add_span(tree, f.diag_custom, tvb, off+2, nil)
end

-- 路由请求 (1.0 旧路由族,0x0050 保留)
local function dissect_rreq(tvb, tree, off)
    tree:add(f.rreq_version, tvb(off, 1))
    add_le(tree, f.rreq_seq, tvb, off+1, 4)
    tree:add(f.rreq_path_pref, tvb(off+5, 1))
    tree:add(f.rreq_payload_type, tvb(off+5, 1))
    tree:add(f.rreq_payload_len, tvb(off+6, 1))
end

-- 路由回复 (1.0 旧路由族,0x0051 保留)
local function dissect_rrep(tvb, tree, off)
    tree:add(f.rrep_version, tvb(off, 1))
    add_le(tree, f.rrep_seq, tvb, off+1, 4)
    tree:add(f.rrep_payload_type, tvb(off+5, 1))
    tree:add(f.rrep_payload_len, tvb(off+6, 1))
end

-- 路由错误 (1.0 旧路由族,0x0052 保留)
local function dissect_rerr(tvb, tree, off)
    tree:add(f.rerr_version, tvb(off, 1))
    add_le(tree, f.rerr_seq, tvb, off+1, 4)
    local cnt = tvb(off+6, 1):uint()
    tree:add(f.rerr_unreach_cnt, tvb(off+6, 1))
    for i = 0, cnt - 1 do
        add_le(tree, f.rerr_unreach_tei, tvb, off+7+i*2, 2)
    end
end

-- 路由应答 (1.0 旧路由族,0x0053 保留)
local function dissect_rack(tvb, tree, off)
    tree:add(f.rack_version, tvb(off, 1))
    add_le(tree, f.rack_seq, tvb, off+4, 4)
end

-- 链路确认请求 (1.0 旧路由族,0x0054 保留)
local function dissect_lcreq(tvb, tree, off)
    tree:add(f.lcreq_version, tvb(off, 1))
    add_le(tree, f.lcreq_seq, tvb, off+1, 4)
    local cnt = tvb(off+6, 1):uint()
    tree:add(f.lcreq_sta_cnt, tvb(off+6, 1))
    for i = 0, cnt - 1 do
        add_le(tree, f.lcreq_sta_tei, tvb, off+7+i*2, 2)
    end
end

-- 链路确认回应 (1.0 旧路由族,0x0055 保留)
local function dissect_lcrsp(tvb, tree, off)
    tree:add(f.lcrsp_version, tvb(off, 1))
    tree:add(f.lcrsp_level, tvb(off+1, 1))
    tree:add(f.lcrsp_chan_qual, tvb(off+2, 1))
    tree:add(f.lcrsp_path_pref, tvb(off+3, 1))
    add_le(tree, f.lcrsp_seq, tvb, off+4, 4)
end

-- 无线信道冲突上报 (表83/84)
local function dissect_rfccr(tvb, tree, off)
    tree:add(f.rfccr_cco_mac, tvb(off, 6))
    local cnt = tvb(off+6, 1):uint()
    tree:add(f.rfccr_nbr_cnt, tvb(off+6, 1))
    -- 表84:邻居网络条目 = 每邻居 2 字节(无线信道号 @2i + Option模式 @2i+1);完整性 7+2cnt
    for i = 0, cnt - 1 do
        local entry_off = off + 7 + 2 * i
        if entry_off + 2 > tvb:len() then break end
        tree:add(f.rfccr_nbr_ch, tvb(entry_off, 1))
        tree:add(f.rfccr_nbr_opt, tvb(entry_off + 1, 1))
    end
end

-- 无线/载波发现列表 (表85/表57, 单跳帧消息类型0/1)
-- carrier=false: 无线版,组合表 表89(非位图 0-9)/表97(位图 0-10),无 BRU 变体
-- carrier=true : 载波版,组合表 表63(0-10)/表71(0-11),combo10/11 含 BRUSNR32(表59)
local rfdl_combo_nonbitmap = {  -- {rcv,snr,rssi,bru} 位宽(表89/表63)
    {8,0,0,0},{0,4,0,0},{0,0,8,0},{0,0,4,0},{8,4,0,0},
    {6,0,6,0},{0,6,6,0},{8,6,6,0},{0,4,4,0},{8,0,4,0},{0,0,0,32},
}
local rfdl_combo_bitmap = {     -- (表97/表71)
    {8,0,0,0},{0,4,0,0},{0,0,8,0},{0,0,4,0},{8,4,0,0},
    {8,0,8,0},{0,6,6,0},{8,6,6,0},{8,4,4,0},{0,4,4,0},{8,0,4,0},{0,0,0,32},
}
local function rfdl_db_str(v32)
    -- 表59: 32bit = 8×4bit BRU SNR; 0=无效值, v>=1 → [-10+3(v-1), -7+3(v-1)]dB (v=15 为 32~35dB)
    local parts = {}
    for b = 0, 7 do
        local v = math.floor(v32 / 2 ^ (4 * b)) % 0x10
        if v == 0 then
            parts[#parts + 1] = T("无效", "invalid")
        else
            parts[#parts + 1] = string.format("%d~%d", -10 + 3 * (v - 1), -7 + 3 * (v - 1))
        end
    end
    return table.concat(parts, ",")
end
-- 渲染一条邻居信道信息(位流), 返回下一条起始位; 调用方保证不越界
-- (树节点字节范围按 bitpos 取整: rel_start=floor(bp/8), rel_len=ceil((bp%8+bits)/8))
local function rfdl_neighbour(tree, tvb, bitpos, cb, has_tei, tei, idx, carrier, loc_sfx)
    local ntree = tree:add(gw, string.format(TA("Neighbor[%d]", "Neighbor[%d]"), idx)
        .. (loc_sfx or ""))
    local bp = bitpos
    if has_tei then
        add_val(ntree, f.rfdl_nbr_tei, tvb, math.floor(bp / 8), 2, tei)
        bp = bp + 12
    end
    if cb[1] > 0 then
        local v = read_bits(tvb, bp, cb[1])
        local pct = (cb[1] == 6) and v * 2 or v
        local it = add_val(ntree, f.rfdl_nbr_rate, tvb, math.floor(bp / 8), 2, v)
        it:append_text(string.format(" (%d%%)", pct))
        bp = bp + cb[1]
    end
    if cb[2] > 0 then
        local v = read_bits(tvb, bp, cb[2])
        -- SNR 映射两簇不同(勿混): 无线=表91(6bit 连续,量化值=SNR+6)/表92(4bit 非均匀,-6 起至 >25);
        -- 载波=表65(6bit 连续,量化值=SNR+10)/表66(4bit 3dB 步进,-10 起,15 档 >35)
        local it = add_val(ntree, f.rfdl_nbr_snr, tvb, math.floor(bp / 8), 2, v)
        local note
        if v == 0 then
            note = carrier and T("(SNR≤-10dB)", "(SNR≤-10dB)") or T("(SNR≤-6dB)", "(SNR≤-6dB)")
        elseif carrier then
            note = (cb[2] == 6) and string.format(T("(SNR=%ddB)", "(SNR=%ddB)"), v - 10)
                   or ((v == 15) and T("(SNR>35dB)", "(SNR>35dB)")
                       or string.format(T("(SNR %d~%ddB)", "(SNR %d~%ddB)"), v * 3 - 13, v * 3 - 10))
        elseif cb[2] == 6 then
            note = string.format(T("(SNR=%ddB)", "(SNR=%ddB)"), v - 6)
        else
            -- 表92 非均匀: 1-11 档 2dB 步进,12-14 档 3dB 步进(上界 -4,-2,0,2,4,6,8,10,12,14,16,19,22,25)
            local hi = { -4, -2, 0, 2, 4, 6, 8, 10, 12, 14, 16, 19, 22, 25 }
            local lo = (v == 1) and -6 or hi[v - 2]
            note = (v == 15) and T("(SNR>25dB)", "(SNR>25dB)")
                   or string.format(T("(SNR %d~%ddB)", "(SNR %d~%ddB)"), lo, hi[v - 1])
        end
        it:append_text(" " .. note)
        bp = bp + cb[2]
    end
    if cb[3] > 0 then
        local v = read_bits(tvb, bp, cb[3])
        -- RSSI 映射两簇不同(勿混): 无线=表93(8bit v=RSSI+110)/表94(4bit 非均匀,-105 起)/表95(6bit 2dB 步进,-110 起);
        -- 载波=表67(8bit v=RSSI+100,-100 起)/表68(4bit 非均匀,-95 起)/表69(6bit 2dB 步进,-100 起)
        local it = add_val(ntree, f.rfdl_nbr_rssi, tvb, math.floor(bp / 8), 2, v)
        local note
        if cb[3] == 8 then
            note = string.format(T("(RSSI=%ddBm)", "(RSSI=%ddBm)"), v - (carrier and 100 or 110))
        elseif cb[3] == 6 then
            local base = carrier and 100 or 110
            note = (v == 0) and string.format(T("(RSSI≤-%ddBm)", "(RSSI≤-%ddBm)"), base)
                   or string.format(T("(RSSI %d~%ddBm)", "(RSSI %d~%ddBm)"), v * 2 - base, v * 2 - base + 2)
        else
            -- 4bit 区间硬编码(表68 载波/-95 起至 >10 / 表94 无线/-105 起至 >0, 勿混)
            local lo_hi
            if carrier then
                lo_hi = { {-95,-86},{-86,-80},{-80,-74},{-74,-68},{-68,-62},{-62,-56},
                          {-56,-48},{-48,-42},{-42,-36},{-36,-30},{-30,-20},{-20,-10},{-10,0},{0,10} }
            else
                lo_hi = { {-105,-95},{-95,-86},{-86,-80},{-80,-74},{-74,-68},{-68,-62},
                          {-62,-56},{-56,-48},{-48,-42},{-42,-36},{-36,-30},{-30,-20},{-20,-10},{-10,0} }
            end
            if v == 0 then
                note = carrier and T("(RSSI≤-95dBm)", "(RSSI≤-95dBm)") or T("(RSSI≤-105dBm)", "(RSSI≤-105dBm)")
            elseif v == 15 then
                note = carrier and T("(RSSI>10dBm)", "(RSSI>10dBm)") or T("(RSSI>0dBm)", "(RSSI>0dBm)")
            else
                note = string.format(T("(RSSI %d~%ddBm)", "(RSSI %d~%d dBm)"), lo_hi[v][1], lo_hi[v][2])
            end
        end
        it:append_text(" " .. note)
        bp = bp + cb[3]
    end
    if cb[4] > 0 then
        local v = read_bits(tvb, bp, 32)
        ntree:add(f.rfdl_nbr_brusnr, tvb(math.floor(bp / 8), 4), v):
            append_text(string.format(T(" (dB: %s)", " (dB: %s)"), rfdl_db_str(v)))
        bp = bp + 32
    end
    return bp
end
local function dissect_rfdl_ie_content(tree, tvb, pos, elen, ie_type, carrier)
    if elen <= 0 then return end
    local ok, err = pcall(function()
        if ie_type == DiagnoseIeType.StaAttribute and ((not carrier and elen >= 14) or (carrier and elen >= 23)) then
            if carrier then
                -- 站点属性信息(表58, 23B 定长, 载波发现列表)
                add_val(tree, f.rfdl_attr_tei, tvb, pos, 2, read_bits(tvb, pos*8, 12))
                add_val(tree, f.rfdl_attr_proxy_tei, tvb, pos+1, 2, read_bits(tvb, pos*8+12, 12))
                tree:add(f.rfdl_attr_carrier_role, tvb(pos+3, 1))
                tree:add(f.rfdl_attr_carrier_level, tvb(pos+3, 1))
                tree:add(f.rfdl_attr_cco_mac, tvb(pos+4, 6))
                tree:add(f.rfdl_attr_phase, tvb(pos+10, 1))
                tree:add(f.rfdl_attr_ch_quality, tvb(pos+11, 1)):append_text(" dB")
                tree:add(f.rfdl_attr_comm_rate, tvb(pos+12, 1)):append_text(" %")
                tree:add(f.rfdl_attr_down_comm_rate, tvb(pos+13, 1)):append_text(" %")
                add_le(tree, f.rfdl_attr_remain_time, tvb, pos+14, 2):append_text(" s")
                tree:add(f.rfdl_attr_min_comm_rate, tvb(pos+16, 1)):append_text(" %")
                tree:add(f.rfdl_attr_discover_period, tvb(pos+17, 1)):append_text(" s")
                tree:add(f.rfdl_attr_aging, tvb(pos+18, 1))
                add_le(tree, f.rfdl_attr_brusnr, tvb, pos+19, 4)
            else
                -- 站点属性信息(表86, 14B 定长, 无线发现列表)
                tree:add(f.rfdl_attr_cco_mac, tvb(pos, 6))
                add_val(tree, f.rfdl_attr_proxy_tei, tvb, pos+6, 2, read_bits(tvb, pos*8+6*8, 12))
                tree:add(f.rfdl_attr_role, tvb(pos+7, 1))
                tree:add(f.rfdl_attr_level, tvb(pos+8, 1))
                tree:add(f.rfdl_attr_rfhop, tvb(pos+8, 1))
                tree:add(f.rfdl_attr_up_rate, tvb(pos+9, 1)):append_text(" %")
                tree:add(f.rfdl_attr_down_rate, tvb(pos+10, 1)):append_text(" %")
                tree:add(f.rfdl_attr_min_rate, tvb(pos+11, 1)):append_text(" %")
                tree:add(f.rfdl_attr_period, tvb(pos+12, 1)):append_text(" s")
                tree:add(f.rfdl_attr_aging, tvb(pos+13, 1))
            end
        elseif ie_type == DiagnoseIeType.StaRoute then
            -- 站点路由信息(载波表60/无线表87): 每条 2B = 下一跳 TEI 12b + 路由类型 4b(bit4-7)
            local n = math.floor(elen / 2)
            for i = 0, n - 1 do
                local p = pos + i * 2
                local it = tree:add(gw, string.format(TA("Route[%d]", "Route[%d]"), i))
                add_val(it, f.rfdl_route_tei, tvb, p, 2, read_bits(tvb, p*8, 12))
                it:add(f.rfdl_route_type, tvb(p+1, 1))
            end
        elseif ie_type == DiagnoseIeType.NeighborChannel then
            -- 邻居信道信息非位图版(表88/表62 + 组合表 表89/表63)
            local combo = band(tvb(pos, 1):uint(), 0x0F)
            local tbl = carrier and rfdl_combo_nonbitmap or rfdl_combo_nonbitmap
            local max_combo = carrier and 10 or 9
            local ct = tree:add(f.rfdl_combo, tvb(pos, 1))
            if combo <= max_combo then
                -- 表88/62 头语义:TEI 12b + Rcv/SNR/RSSI/BRUSNR 按组合类型附加
                local cb0 = tbl[combo+1]
                local entry = 12 + cb0[1] + cb0[2] + cb0[3] + cb0[4]
                local sem = "TEI"
                if cb0[1] > 0 then sem = sem .. string.format("+Rcv%db", cb0[1]) end
                if cb0[2] > 0 then sem = sem .. string.format("+SNR%db", cb0[2]) end
                if cb0[3] > 0 then sem = sem .. string.format("+RSSI%db", cb0[3]) end
                if cb0[4] > 0 then sem = sem .. string.format("+BRUSNR%db", cb0[4]) end
                ct:append_text(string.format(T(" - %s (%db/邻居)", " - %s (%db/neighbor)"), sem, entry))
            else
                ct:append_text(T(" (保留)", " (Reserved)"))
            end
            if combo > max_combo then return end
            -- 表88/62 头:保留(0,4-7,4b)
            tree:add(gw, tvb(pos, 1), TA("RSV [4b]", "RSV [4b]"))
            local cb = tbl[combo+1]
            local entry_bits = 12 + cb[1] + cb[2] + cb[3] + cb[4]
            -- 邻居条目自内容 byte1 起;read_bits/rfdl_neighbour 用 tvb 绝对位,须加 pos 基址
            local bitpos = (pos + 1) * 8
            local i = 0
            while bitpos + entry_bits <= (pos + elen) * 8 do
                local tei = read_bits(tvb, bitpos, 12)
                bitpos = rfdl_neighbour(tree, tvb, bitpos, cb, true, tei, i, carrier)
                i = i + 1
            end
        elseif ie_type == DiagnoseIeType.NeighborChannelBitmap then
            -- 邻居信道信息位图版(表96/表70 + 组合表 表97/表71)
            -- 组: 起始TEI 12b + 保留4b + 位图大小1B + 位图L B + 逐置位邻居条目
            local combo = band(tvb(pos, 1):uint(), 0x0F)
            local tbl = carrier and rfdl_combo_bitmap or rfdl_combo_bitmap
            local max_combo = carrier and 11 or 10
            local ct = tree:add(f.rfdl_combo, tvb(pos, 1))
            if combo <= max_combo then
                -- 表96/70 头语义:Rcv/SNR/RSSI/BRUSNR 按组合类型附加(无 TEI,位图定位)
                local cb0 = tbl[combo+1]
                local entry = cb0[1] + cb0[2] + cb0[3] + cb0[4]
                local sem = ""
                if cb0[1] > 0 then sem = sem .. string.format("Rcv%db", cb0[1]) end
                if cb0[2] > 0 then sem = sem .. string.format("%sSNR%db", sem ~= "" and "+" or "", cb0[2]) end
                if cb0[3] > 0 then sem = sem .. string.format("%sRSSI%db", sem ~= "" and "+" or "", cb0[3]) end
                if cb0[4] > 0 then sem = sem .. string.format("%sBRUSNR%db", sem ~= "" and "+" or "", cb0[4]) end
                if sem == "" then sem = T("无附加字段", "no extra fields") end
                ct:append_text(string.format(T(" - %s (%db/邻居)", " - %s (%db/neighbor)"), sem, entry))
            else
                ct:append_text(T(" (保留)", " (Reserved)"))
            end
            if combo > max_combo then return end
            -- 表96/70 头:保留(0,4-7,4b)
            tree:add(gw, tvb(pos, 1), TA("RSV [4b]", "RSV [4b]"))
            local cb = tbl[combo+1]
            local entry_bits = cb[1] + cb[2] + cb[3] + cb[4]
            local off = 1
            local k = 0
            while off + 3 < elen do
                local start_tei = read_bits(tvb, (pos+off)*8, 12)
                local bm_len = tvb(pos+off+2, 1):uint()
                if off + 3 + bm_len > elen then break end
                local bmp = tvb(pos+off+3, bm_len)
                local g = tree:add(gw, string.format(TA("Group[%d] StartTEI=%d", "Group[%d] StartTEI=%d"), k, start_tei))
                add_val(g, f.rfdl_grp_tei, tvb, pos+off, 2, start_tei)
                -- 表96/70:组保留(起始TEI 高 4bit, off+1 bit4-7)
                g:add(gw, tvb(pos+off+1, 1), TA("RSV [4b]", "RSV [4b]"))
                g:add(f.rfdl_grp_size, tvb(pos+off+2, 1), bm_len):append_text(" B")
                local teis = {}
                local nk = 0
                for bi = 0, bm_len - 1 do
                    local b = tvb(pos+off+3+bi, 1):uint()
                    for j = 0, 7 do
                        if band(b, 2 ^ j) ~= 0 then
                            nk = nk + 1
                            teis[#teis + 1] = tostring(math.floor(start_tei + bi * 8 + j))
                        end
                    end
                end
                local bmp_item = g:add(f.rfdl_grp_bitmap, bmp)
                bmp_item:append_text(string.format(" (TEI: %s)", #teis > 0 and table.concat(teis, ",") or "-"))
                -- 位图逐位(仅 bit=1):值标注该 bit 所在的字节号(位图内第 bi 字节),与 C++ RFDL 位图逐位渲染一致
                for bi2 = 0, bm_len - 1 do
                    local b2 = tvb(pos+off+3+bi2, 1):uint()
                    for j2 = 0, 7 do
                        if band(b2, 2 ^ j2) ~= 0 then
                            bmp_item:add(gw, tvb(pos+off+3+bi2, 1),
                                string.format(TA("Neighbor[%d] TEI=%d = 在位图(第%d字节)",
                                                "Neighbor[%d] TEI=%d = in bitmap (byte %d)"),
                                              bi2*8+j2, start_tei + bi2*8+j2, bi2))
                        end
                    end
                end
                local bitpos = (off + 3 + bm_len) * 8
                local i = 0
                for bi = 0, bm_len - 1 do
                    local b = tvb(pos+off+3+bi, 1):uint()
                    for j = 0, 7 do
                        if band(b, 2 ^ j) ~= 0 then
                            if bitpos + entry_bits > elen * 8 then break end
                            -- rfdl_neighbour 返回绝对 bit 位, 换算回相对 pos 的位偏移
                            local absp = rfdl_neighbour(g, tvb, (pos*8) + bitpos, cb, false,
                                start_tei + bi*8 + j, i, carrier,
                                string.format(TA(" (位图 byte %d bit %d)", " (bitmap byte %d bit %d)"), bi, j))
                            bitpos = absp - pos*8
                            i = i + 1
                        end
                    end
                end
                off = math.floor(bitpos / 8) + (bitpos % 8 ~= 0 and 1 or 0)
                k = k + 1
            end
        end
    end)
    if not ok then
        tree:add_expert_info(PI_MALFORMED, PI_WARN,
            T("IE 内容解析失败(可能截断): ", "IE content parse failed (truncated?): ") .. tostring(err))
    end
end
local pfx_route, pfx_nbr, pfx_grp  -- (已改用 gw proto 子树,保留占位避免外部引用)

-- 无线/载波发现列表 (表85/表57)
local function dissect_rfdl(tvb, tree, off, carrier, limit)
    -- limit: 单跳 MSDU 结束(不含 MSDU CRC32), 防止把尾部 CRC32 误解析为 IE
    limit = limit or tvb:len()
    tree:add(f.rfdl_sta_mac, tvb(off, 6))
    tree:add(f.rfdl_seq, tvb(off+6, 1))
    local pos = off + 7
    while pos + 1 < limit do
        local ie_type = band(tvb(pos, 1):uint(), 0x7F)
        local ltype = band(tvb(pos, 1):uint(), 0x80)
        tree:add(f.rfdl_ie_type, tvb(pos, 1))
        tree:add(f.rfdl_ie_ltype, tvb(pos, 1))
        pos = pos + 1
        local len_bytes = (ltype ~= 0) and 2 or 1
        if pos + len_bytes > limit then break end
        -- 2B 长度小端(低字节在前),与全规约多字节字段约定一致
        local elen = tvb(pos, len_bytes):le_uint()
        tree:add_le(f.rfdl_ie_len, tvb(pos, len_bytes))
        pos = pos + len_bytes
        if pos + elen > limit then
            tree:add_expert_info(PI_MALFORMED, PI_WARN,
                T("信息单元长度越界(截断)", "IE length out of range (truncated)"))
            break
        end
        if elen > 0 then
            local itree = tree:add(f.rfdl_ie_data, tvb(pos, elen))
            dissect_rfdl_ie_content(itree, tvb, pos, elen, ie_type, carrier)
        end
        pos = pos + elen
    end
end

-- 信道评估参数更新报文 (表100-102, 管理消息0x0015)
-- byte0: BRUSNR有效标志(0,0,1)+SAT配置长度(0,1-7); 标志=1 后随 4B BRU SNR(表59);
-- SAT 配置固定头 2B: byte0 ID(1b)+模式(1b)+组大小(2b)+保留, byte0 bit7 载荷调制参数低位+byte1 bit0-3 高4位+增益4b;
-- 段数自 byte2(4b/5b 按 表101/102), 后随 N+1 段位图
local function dissect_ch_eval(tvb, tree, off)
    local bru_valid = band(tvb(off, 1):uint(), 0x01)
    local sat_len = math.floor(band(tvb(off, 1):uint(), 0xFE) / 2)
    tree:add(f.ce_bru_valid, tvb(off, 1))
    tree:add(f.ce_sat_len, tvb(off, 1))
    local pos = off + 1
    if bru_valid == 1 then
        if pos + 4 > tvb:len() then return end
        local v = tvb(pos, 4):le_uint()
        tree:add(f.ce_bru_snr, tvb(pos, 4), v):
            append_text(string.format(T(" (dB: %s)", " (dB: %s)"), rfdl_db_str(v)))
        pos = pos + 4
    end
    if sat_len <= 0 or pos + sat_len > tvb:len() then return end
    local sat = tvb(pos, sat_len)
    local stree = tree:add(f.ce_table, sat)
    stree:append_text(": " .. TA("SAT 配置", "SAT Config"))
    if sat_len < 2 then return end
    stree:add(f.ce_sat_id, sat(0, 1))
    stree:add(f.ce_sat_mode, sat(0, 1))
    local grp = math.floor(band(sat(0, 1):uint(), 0x0C) / 4)
    stree:add(f.ce_grp_size, sat(0, 1)):append_text(
        string.format(T(" (%d 个/组)", " (%d/group)"), (grp <= 3) and ({4,6,8,12})[grp + 1] or 0))
    stree:add(f.ce_tmi, sat(0, 2), read_bits(sat, 7, 5))
    stree:add(f.ce_gain, sat(1, 1))
    if sat_len >= 3 then
        local mode = band(sat(0, 1):uint(), 0x02) / 2
        local seg_bits = (mode == ChannelEvalSatMode.Compact) and 4 or 5
        local seg_cnt = read_bits(sat, 2*8, seg_bits) + 1
        local tbl_bytes = math.min(1 + seg_cnt, sat_len - 2)
        local tbl_item = stree:add(f.ce_table, sat(2, tbl_bytes)):
            append_text(string.format(T(" [%d 段]", " [%d segments]"), seg_cnt))
        -- 表101(位图,1bit/组)/表102(阶数,2bit/组)逐位/逐组(与 C++ parse_channel_eval 对齐)
        local meaning = { T("不使用", "unused"), T("BPSK", "BPSK"), T("QPSK", "QPSK"), T("16QAM", "16QAM") }
        for k = 0, tbl_bytes - 2 do
            local b = sat(3 + k, 1):uint()
            if mode == ChannelEvalSatMode.Compact then
                for j = 0, 7 do
                    if band(b, 2 ^ j) ~= 0 then
                        tbl_item:add(gw, sat(3 + k, 1),
                            string.format(TA("Segment[%d] = 在位图(第%d字节)",
                                            "Segment[%d] = in bitmap (byte %d)"), k * 8 + j, k))
                    end
                end
            else
                for j = 0, 3 do
                    local v = band(math.floor(b / 2 ^ j), 0x03)
                    tbl_item:add(gw, sat(3 + k, 1),
                        string.format(TA("Group[%d] = %d - %s", "Group[%d] = %d - %s"),
                                      k * 4 + j, v, meaning[v + 1]))
                end
            end
        end
    end
end

-- 信道评估请求(表98)/拒绝(表99): 4B = 源TEI(0,12) + 目的TEI(2,12) + byte3
-- (请求: bit0-1 子载波分组大小 0-3=4/6/8/12 个一组, bit2-4 训练序列频段标识, bit5-7 保留;
--  拒绝: 整字节 0x0 未定义/0x1 节点正在评估/0x2 评估节点已满)
local function dissect_bitloading_train(tvb, tree, off, is_reject)
    add_val(tree, f.mme_bl_src_tei, tvb, off, 2, read_bits(tvb, off*8, 12))
    add_val(tree, f.mme_bl_dst_tei, tvb, off+1, 2, read_bits(tvb, (off+1)*8+4, 12))
    if not is_reject then
        local group_size = read_bits(tvb, (off+3)*8, 2)
        local train_band = read_bits(tvb, (off+3)*8+2, 3)
        add_val(tree, f.mme_bl_subc_group, tvb, off+3, 1, group_size)
        tree:add(f.mme_bl_train_band, tvb(off+3, 1))
        tree:add(f.mme_bl_rsv, tvb(off+3, 1))
        local git = tree:add(f.mme_bl_param, tvb(off+3, 1), group_size)
        git:append_text((group_size <= 3) and
            string.format(T(" (%d 个子载波一组)", " (%d subcarriers/group)"), ({4,6,8,12})[group_size+1])
            or T(" (保留)", " (Reserved)"))
    else
        local v = tvb(off+3, 1):uint()
        local it = tree:add(f.mme_bl_param, tvb(off+3, 1), v)
        local rs = { T("未定义", "Undefined"), T("节点正在评估", "Node assessment in progress"), T("评估节点已满", "Assessment node full") }
        it:append_text((v <= 2) and string.format(" (%s)", tostring(rs[v+1])) or T(" (保留)", " (Reserved)"))
    end
end

-- 分组请求(表103/104): 保留 8B + 邻居个数(8,8) + 邻居列表 每条 3B
-- (TEI 12b + 类型 1b + 保留 3b + 载波信道质量 4b + 无线信道质量 4b)
local function dissect_group_req(tvb, tree, off)
    if off + 9 > tvb:len() then return end
    tree:add(f.mme_grp_rsv, tvb(off, 8))
    local n = tvb(off+8, 1):uint()
    tree:add(f.mme_grp_num, tvb(off+8, 1), n)
    local p = off + 9
    for i = 0, n - 1 do
        if p + 3 > tvb:len() then break end
        local it = tree:add(gw, string.format(TA("Neighbour[%d] (3B)", "Neighbour[%d] (3B)"), i))
        add_val(it, f.mme_grp_tei, tvb, p, 2, read_bits(tvb, p*8, 12))
        -- 类型 1b (byte+1 bit4, 表104: 0=组成员/1=候选组代理), 与 C++ get_bits(b,off+1,4,1) 一致
        add_val(it, f.mme_grp_type, tvb, p+1, 1, read_bits(tvb, (p+1)*8+4, 1))
        add_val(it, f.mme_grp_qplc, tvb, p+2, 1, band(tvb(p+2,1):uint(), 0x0F))
        add_val(it, f.mme_grp_qrf, tvb, p+2, 1, math.floor(band(tvb(p+2,1):uint(), 0xF0) / 16))
        p = p + 3
    end
end

-- 分组确认(表105/106): 组代理TEI(0,24) + 保留(3,40) + 组员个数(8,8) + 组员 每条 2B(TEI 12b+保留4b)
local function dissect_group_cnf(tvb, tree, off)
    if off + 9 > tvb:len() then return end
    tree:add(f.mme_gc_proxy_tei, tvb(off, 3), tvb(off, 3):le_uint())
    tree:add(f.mme_gc_rsv, tvb(off+3, 5))
    local n = tvb(off+8, 1):uint()
    tree:add(f.mme_gc_num, tvb(off+8, 1), n)
    local p = off + 9
    for i = 0, n - 1 do
        if p + 2 > tvb:len() then break end
        add_val(tree, f.mme_gc_tei, tvb, p, 2, read_bits(tvb, p*8, 12))
        p = p + 2
    end
end

-- 管理消息体分发 (HDC 2.0 表40: 0x0008 改保留; 0x0050-0x0055 废弃; 新增 0x0011-0x0014)
local function dissect_mgmt_body(tvb, tree, off, mmtype)
    if mmtype == GW_2026_MMeType.MME_ASSOC_REQ then dissect_assoc_req(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_ASSOC_CNF then dissect_assoc_cnf(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_ASSOC_GATHER_IND then dissect_assoc_gather(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_CHANGE_PROXY_REQ then dissect_cproxy_req(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_CHANGE_PROXY_CNF then dissect_cproxy_cnf(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_CHANGE_PROXY_BITMAP_CNF then dissect_cproxy_bmp(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_LEAVE_IND then dissect_leave(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_HEARTBEAT_CHECK then dissect_heartbeat(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_RESERVED_08 then
        -- HDC 2.0 表40: 0x0008 发现列表改保留(改经单跳帧/信标 0xC2 承载), 保留 hex
        local t = tree:add(f.rfdl_ie_data, tvb(off))
        t:append_text(": " .. T("保留(1.0 发现列表,2.0 不再使用)", "Reserved (1.0 DiscoverNodeList, unused in 2.0)"))
    elseif mmtype == GW_2026_MMeType.MME_SUCCESS_RATE_REPORT then dissect_succ_rate(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_NETWORK_CONFLICT_REPORT then dissect_net_conflict(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_ZERO_CROSS_NTB_COLLECT_IND then dissect_zc_collect(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_ZERO_CROSS_NTB_REPORT then dissect_zc_report(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_CHANNEL_ASSESS_REQ then dissect_bitloading_train(tvb, tree, off, false)
    elseif mmtype == GW_2026_MMeType.MME_CHANNEL_ASSESS_REJECT then dissect_bitloading_train(tvb, tree, off, true)
    elseif mmtype == GW_2026_MMeType.MME_GROUP_REQ then dissect_group_req(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_GROUP_CNF then dissect_group_cnf(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_CHANNEL_ASSESS_PARAM_UPDATE then dissect_ch_eval(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_DIAGNOSE then dissect_diag(tvb, tree, off)
    elseif mmtype == GW_2026_MMeType.MME_RF_CHANNEL_CONFLICT_REPORT then dissect_rfccr(tvb, tree, off)
    end
end

-- 管理消息头 (表39), 返回 mmtype
local function dissect_mgmt_hdr(tvb, tree, off)
    add_le(tree, f.mgmt_mmtype, tvb, off, 2)
    add_le(tree, f.mgmt_resv, tvb, off+2, 2)
    return read_bits(tvb, off * 8, 16)
end

-- =========================================================================
-- 版本回退钩子(用户需求 2026-12-21,与上位机 GW_2026_Parser::apply_hdc1_fallback 同口径):
-- HDC 1.0(版本=0)帧由 packet-gw_2022.lua 入口就地按 1.0 解析;仅当本文件已加载且首选项
-- gw_2026.hdc1_fallback 已勾选(选用 GW_2026,见文件头 Pref 说明;默认关)时,1.0 保留、HDC 2.0 已定义的
-- 信标条目(HDC1.0-4.2 表46 / HDC2.0-4.2 表23:0x06/0x07/0x08/0xC1/0xC2)与管理消息(HDC1.0-4.2 表59 /
-- HDC2.0-4.2 表40:0x0011-0x0015)经此钩子按 2.0 解析,由 gw_2022 侧挂 expert PI_WARN。两版都保留的值
-- 钩子返回 nil,保持原状。与 HPLC_METER_FRAME 同样经 _G 共享。
-- API_VERSION 2:新增 enabled()(首选项门控);gw_2022 侧只认 2,旧钩子(无门控)不再生效。
-- =========================================================================
local HDC20_ONLY_BEACON = { [0x06] = true, [0x07] = true, [0x08] = true, [0xC1] = true, [0xC2] = true }
local HDC20_ONLY_MME = { [0x0011] = true, [0x0012] = true, [0x0013] = true, [0x0014] = true, [0x0015] = true }
_G.HPLC_GW2026_HDC20 = {
    API_VERSION = 2,
    -- 是否选用 GW_2026(首选项 gw_2026.hdc1_fallback,默认 false);false 时 gw_2022 不回退
    enabled = function() return hdc1_fallback_enabled() end,
    -- 条目头 1.0 保留、2.0 定义时返回 2.0 名称,否则 nil
    beacon_item_name = function(etype)
        if HDC20_ONLY_BEACON[etype] then return beacon_entry_type_vals[etype] end
        return nil
    end,
    -- 按 2.0 解析条目内容(pos = 内容起点, item_len = 内容长)
    dissect_beacon_item = function(tvb, tree, etype, pos, item_len)
        dissect_beacon_entry(tvb, tree, etype, pos, item_len)
    end,
    -- MMe 类型 1.0 保留、2.0 定义时返回 2.0 名称,否则 nil
    mme_name = function(mmtype)
        if HDC20_ONLY_MME[mmtype] then return mgmt_type_vals[mmtype] end
        return nil
    end,
    -- 按 2.0 解析 MMe 消息体(off = 消息体起点,MMe 头 4B 之后)
    dissect_mme = function(tvb, tree, off, mmtype)
        dissect_mgmt_body(tvb, tree, off, mmtype)
    end,
}

-- =========================================================================
-- 媒介类型 field extractor (必须在 dissector 注册前定义)
-- =========================================================================
local encap_type_f = Field.new("frame.encap_type")

function gw.dissector(tvb, pinfo, tree)
    -- 媒介判别: USER0(45)=载波 / USER1(46)=无线 / USER4(49)=串口混合采集(帧内媒介头)。
    -- 本文件仅经 packet-gw_2022.lua 委托进入(不注册 wtap_encap), 媒介头剥离由本文件负责。
    local ev = encap_type_f()
    local evs = ev and tostring(ev) or ""
    local is_rf = (evs == "46")
    if evs == "49" then
        -- USER4 混合格式: [phr_mcs][option][channel][isRF] + MPDU
        local mtree = tree:add(gw, tvb(0, 4), TA("媒介头(串口采集)", "Media Header (serial capture)"))
        mtree:add(f.media_phr_mcs, tvb(0, 1))
        mtree:add(f.media_option, tvb(1, 1))
        mtree:add(f.media_channel, tvb(2, 1))
        mtree:add(f.media_is_rf, tvb(3, 1))
        is_rf = tvb(3, 1):uint() ~= 0
        tvb = tvb(4):tvb()
    end
    if is_rf then
        pinfo.cols.protocol = "RF"
    else
        pinfo.cols.protocol = "HPLC"
    end

    if tvb:len() < 16 then
        tree:add_expert_info(PI_MALFORMED, PI_WARN, T("帧长不足 16 字节(最小 MPDU 帧控制)", "Frame shorter than 16 bytes (minimum MPDU frame control)"))
        return 0
    end

    local dt = band(tvb(0, 1):uint(), 0x07)
    local nid = tvb(1, 2):le_uint()   -- HDC 2.0 表4: NID 16bit(byte1-2),byte3 保留
    cur_nid = nid  -- 供 record_tei_mac 记录映射

    -- 源/目的地址列 (Source/Destination 列): 按帧类型提取 TEI
    local src_tei, dst_tei
    if dt == GW_2026_FrameType.BEACON then
        src_tei = read_bits(tvb, 8*8, 12)      -- 信标源TEI (FC 字节8)
    elseif dt == GW_2026_FrameType.SOF then
        src_tei = read_bits(tvb, 4*8, 12)      -- SOF 源TEI
        dst_tei = read_bits(tvb, 5*8+4, 12)    -- SOF 目的TEI
    elseif dt == GW_2026_FrameType.ACK then
        src_tei = read_bits(tvb, 5*8, 12)      -- SACK 源TEI
        dst_tei = read_bits(tvb, 6*8+4, 12)    -- SACK 目的TEI
    elseif dt == GW_2026_FrameType.COORD then
        src_tei = 1                            -- 网间协调帧必然由 CCO 发出 (TEI 1)
    end
    -- 附加 MAC 地址 (历史帧已学到的 TEI↔MAC 映射)
    if src_tei then
        local base
        if src_tei == Tei.Cco then
            base = T("CCO (TEI 1)", "CCO (TEI 1)")
        else
            base = string.format(T("STA (TEI %d)", "STA (TEI %d)"), src_tei)
        end
        local mac = lookup_tei_mac(nid, src_tei)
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
        local mac = lookup_tei_mac(nid, dst_tei)
        if mac then base = base .. " [" .. mac .. "]" end
        pinfo.cols.dst = base
    else
        pinfo.cols.dst = ""
    end

    pinfo.cols.info = string.format("DT=%s NID=0x%04x", dt_vals[dt] or T("Reserved", "Reserved").."("..dt..")", nid)

    local root = tree:add(gw, tvb())

    -- MPDU 帧控制 16B (表4)
    local fc_tree = root:add(gw, tvb(0, 16), TA("MPDU 帧控制 (FC)", "MPDU Frame Control (FC)"))
    fc_tree:add(f.fc_dt, tvb(0, 1))
    fc_tree:add(f.fc_net_type, tvb(0, 1))
    fc_tree:add(f.fc_nid, tvb(1, 2), nid)
    fc_tree:add(f.fc_nid_rsv, tvb(3, 1))

    local vf_tree = fc_tree:add(f.fc_vf, tvb(4, 9))
    if dt == GW_2026_FrameType.BEACON then
        dissect_beacon_vf(tvb, vf_tree, is_rf)
    elseif dt == GW_2026_FrameType.SOF then
        dissect_sof_vf(tvb, vf_tree, is_rf)
    elseif dt == GW_2026_FrameType.ACK then
        dissect_sack_vf(tvb, vf_tree, is_rf)
    elseif dt == GW_2026_FrameType.COORD then
        dissect_coord_vf(tvb, vf_tree)
    end

    fc_tree:add(f.fc_std_ver, tvb(12, 1))
    -- FCCS CRC24: 校验 FC 前 13 字节(0-12), 存储值字节 13-15
    local fccs_rx = tvb(13, 3):le_uint()
    local fccs_calc = crc24_lsb(tvb, 0, 16)
    fc_tree:add(f.fc_fccs, tvb(13, 3), fccs_rx)
    fc_tree:add(f.fc_fccs_calc, tvb(13, 3), fccs_calc)
    fc_tree:add(f.fc_fccs_ok, tvb(13, 1), fccs_calc == fccs_rx)

    -- 信标帧载荷 (dt=0)
    if dt == GW_2026_FrameType.BEACON and tvb:len() > 16 then
        -- 信标物理块无物理块头, 载荷直接跟在 FC 后
        -- 块大小: 载波由 TMI 定(4-1 表13); 无线由载荷PB大小码(10,0,4)查表17
        local bpbsize
        if is_rf then
            bpbsize = rf_pb_size(read_bits(tvb, 10*8, 4))
        else
            bpbsize = beacon_pb_size(read_bits(tvb, 9*8+4, 4))
        end
        if bpbsize > 0 and 16 + bpbsize > tvb:len() then
            -- 捕获截断: 帧长低于对应信标物理块, 仅提示不展开(避免逐字段越界)
            root:add_expert_info(PI_MALFORMED, PI_WARN,
                string.format(T("帧长 %d B 低于信标物理块 %d B(可能截断)",
                                "Frame %d B shorter than beacon PB %d B (truncated?)"),
                              tvb:len(), bpbsize))
        else
            -- 精简信标标志在载荷首字节 bit4
            local simple = band(tvb(16, 1):uint(), 0x10) ~= 0
            if simple then
                dissect_simple_beacon_payload(tvb, root:add(gw, tvb(16), TA("精简信标帧载荷", "Lite Beacon Payload")), 16, is_rf)
            else
                dissect_beacon_payload(tvb, root:add(gw, tvb(16), TA("信标帧载荷", "Beacon Payload")), 16, is_rf)
            end
        end
    end

    -- SOF 帧载荷: 物理块 -> MAC 帧 (dt=1)
    if dt == GW_2026_FrameType.SOF and tvb:len() > 16 then
        -- PB 块大小: 载波由分集拷贝模式定; 无线1-4块,
        --   块大小由载荷PB大小码(9,4,4)查表18, 码>5 为保留值(pbsz=-1, 不分段)
        local pb_count, pbsz
        if is_rf then
            pb_count = read_bits(tvb, 10*8, 2) + 1
            pbsz = rf_pb_size(read_bits(tvb, 9*8+4, 4))
        else
            -- 载波 SOF 按帧子类型分派(表7 (7,0,3)):
            --   0=数据帧(表7) 1=信道探测帧(表9) 2=OFDMA下行(表10/11) 3=TDA下行(表12/13)
            local sof_dt = read_bits(tvb, 7*8, 3)
            if sof_dt == SofSubtype.ChannelSounding then
                -- 表9(信道探测帧)无 PB/调制/PB个数字段: 载荷为训练序列, 不带数据物理块
                root:add(gw, tvb(16), TA("信道探测帧无数据物理块(HDC2.0-4.2 表9 无 PB 字段)",
                                        "No Data PB in Channel Sounding Frame (HDC2.0-4.2 Table 9 Has No PB Field)"))
                return tvb:len()
            elseif sof_dt == SofSubtype.OfdmaDownlink or sof_dt == SofSubtype.TdaDownlink then
                -- 多站点(OFDMA 表10/11, TDA 表12/13): 逐站点 PB 分组
                -- eFC 固定 16 字节(表11/13 内部字节号 0-15) ⇒ PB 起点 = 16+16 = 32
                local is_ofdma = (sof_dt == SofSubtype.OfdmaDownlink)
                local sn = read_bits(tvb, 7*8+3, 2)   -- 站点数(7,3,2): 0保留 1:2站 2:3站 3:4站
                local n_sites = (sn >= 1 and sn <= 3) and (sn + 1) or 0
                if n_sites == 0 then
                    root:add_expert_info(PI_MALFORMED, PI_WARN,
                        T("OFDMA/TDA 站点数为保留值 0(HDC2.0-4.2 表10/表12 仅定义 1-3)",
                          "OFDMA/TDA Station Count Is Reserved Value 0 (HDC2.0-4.2 Tables 10/12 Define 1-3 Only)"))
                elseif tvb:len() < 32 then
                    -- eFC(byte16-31)截断: 拒绝逐站 PB 分组, 避免越界取 tvb(与 Qt 解析器同口径)
                    root:add_expert_info(PI_MALFORMED, PI_WARN,
                        T("OFDMA/TDA eFC 截断(帧长 < 32B)", "OFDMA/TDA eFC Truncated (Frame Length < 32B)"))
                    return tvb:len()
                else
                    local blk = 32
                    for s = 0, n_sites - 1 do
                        local tei, cmode, spin
                        if s == 0 then
                            tei = read_bits(tvb, 5*8+4, 12)                -- 表10 (5,4,12) 站点0 TEI
                            cmode = read_bits(tvb, 11*8+3, 5)              -- 表10 (11,3,5)
                            spin = 1
                        else
                            local b = 16 + (s - 1) * (is_ofdma and 3 or 4)
                            tei = read_bits(tvb, b*8, 12)                  -- 表11/13 (b,0,12)
                            cmode = is_ofdma and read_bits(tvb, (b+2)*8, 5)  -- 表11 (b+2,0,5)
                                              or  read_bits(tvb, (b+3)*8, 5)  -- 表13 (b+3,0,5)
                            spin = 1
                        end
                        local ssz = sof_pb_size(cmode)
                        if ssz <= 0 then
                            root:add_expert_info(PI_MALFORMED, PI_WARN,
                                string.format(T("PB 大小非法(分集拷贝=%d)", "Invalid PB Size (DivCopy=%d)"), cmode))
                            return tvb:len()
                        end
                        if is_ofdma and ssz ~= 72 and ssz ~= 136 and ssz ~= 264 then
                            root:add_expert_info(PI_MALFORMED, PI_WARN,
                                string.format(T("OFDMA PB 大小越界(分集拷贝=%d → %dB，协议限 72/136/264)",
                                    "OFDMA PB Size Out of Range (DivCopy=%d -> %dB, Protocol Allows 72/136/264 Only)"), cmode, ssz))
                            return tvb:len()
                        end
                        local st_tree = root:add(gw, tvb(blk, 1),
                            string.format(TA("站点 %d PB 分组 (TEI=%d, 分集拷贝=%d, %d 块 × %d B)",
                                            "Station %d PB Group (TEI=%d, DivCopy=%d, %d Block(s) x %d B)"),
                                          s, tei, cmode, spin, ssz))
                        for j = 0, spin - 1 do
                            local bstart = blk + j * ssz
                            if bstart + ssz > tvb:len() then
                                st_tree:add_expert_info(PI_MALFORMED, PI_WARN,
                                    T("PB 块超出帧长", "PB Block Exceeds Frame Length"))
                                break
                            end
                            local bt = st_tree:add(gw, tvb(bstart, ssz), string.format(TA("物理块 %d", "PB %d"), j))
                            bt:add(f.pb_size, tvb(bstart, ssz), ssz):append_text(" B")
                            bt:add(f.pb_seq, tvb(bstart, 1))
                            bt:add(f.pb_sof, tvb(bstart, 1))
                            bt:add(f.pb_eof, tvb(bstart, 1))
                            bt:add(f.pb_body, tvb(bstart + 1, ssz - 4))
                            local crc_rx = tvb(bstart + ssz - 3, 3):le_uint()
                            local crc_calc = crc24_lsb(tvb, bstart, ssz)
                            bt:add(f.pb_pbcs, tvb(bstart + ssz - 3, 3), crc_rx)
                            bt:add(f.pb_crc_calc, tvb(bstart + ssz - 3, 3), crc_calc)
                            bt:add(f.pb_crc_ok, tvb(bstart + ssz - 3, 1), crc_calc == crc_rx)
                        end
                        blk = blk + spin * ssz
                    end
                end
                return tvb:len()
            elseif sof_dt >= SofSubtype.ReservedFirst then
                root:add_expert_info(PI_MALFORMED, PI_WARN,
                    T("帧子类型为保留值(HDC2.0-4.2 表7 仅定义 0-3)",
                      "Frame Subtype Is Reserved Value (HDC2.0-4.2 Table 7 Defines 0-3 Only)"))
                return tvb:len()
            end

            -- sof_dt == 0 数据帧(表7): 现状逻辑保持不变
            -- HDC 2.0 表7: 加载模式(10,0,2)/参数(10,2-6)/PB个数(11,0,2)
            -- 0=静态/1=动态功率加载:参数=TMI 编号查表;2=动态比特加载:参数=物理块类型编号(表8);3=保留
            local mod_mode = read_bits(tvb, 10*8, 2)
            local mod_param = read_bits(tvb, 10*8+2, 5)
            pb_count = sof_pb_num_decode(read_bits(tvb, 11*8, 2))
            if mod_mode == SofLoadMode.Static or mod_mode == SofLoadMode.DynamicPower then
                pbsz = sof_pb_size(mod_param)
            elseif mod_mode == SofLoadMode.DynamicBit then
                pbsz = sof_dynamic_pb_size(mod_param)
            else
                root:add_expert_info(PI_MALFORMED, PI_WARN,
                    T("载荷加载模式为保留值", "Reserved payload loading mode"))
                return tvb:len()
            end
        end

        -- 逐 PB 块解析: 头(1B) + 体(pbsz-4) + CRC24(3B)
        -- MAC 帧解析基准: 多块时 MSDU 跨物理块(中间夹块尾CRC24/下块头),
        -- 用"块体逻辑视图"把重组坐标映射回原帧 — 不生成新数据源, hex 始终完整显示原始帧
        local mac_tvb = tvb
        local mac_off = 17  -- 单块路径: 第一块体起始 = FC16 + 头1 (块体连续, 直接用原帧)
        if pbsz > 0 and pb_count >= 1 and pb_count <= 4 then
            local blocks_done = 0
            for i = 0, pb_count - 1 do
                local bstart = 16 + i * pbsz
                if bstart + pbsz > tvb:len() then
                    -- 截断照收: 声明块未收全, 残块头/已收块体照常呈现, 标注截断
                    root:add_expert_info(PI_MALFORMED, PI_WARN,
                        string.format(T("截断: PB 块不完整, 声明 %d 块仅收到 %d 块",
                                        "Truncated: %d PB declared, %d received"),
                                      pb_count, blocks_done))
                    pinfo.cols.info = tostring(pinfo.cols.info) ..
                        string.format(T(" (截断: 声明 %d 块仅收到 %d 块)",
                                        " (truncated: %d PB declared, %d received)"),
                                      pb_count, blocks_done)
                    if bstart < tvb:len() then
                        local avail = tvb:len() - bstart
                        local pt = root:add(gw, tvb(bstart, avail),
                            string.format(TA("物理块 %d (截断, %d/%d B)", "PB %d (truncated, %d/%d B)"),
                                          i, avail, pbsz))
                        pt:add(f.pb_seq, tvb(bstart, 1))
                        pt:add(f.pb_sof, tvb(bstart, 1))
                        pt:add(f.pb_eof, tvb(bstart, 1))
                        if avail > 1 then
                            pt:add(f.pb_body, tvb(bstart + 1, math.min(avail - 1, pbsz - 4)))
                        end
                    end
                    break
                end
                local blk_tree = root:add(gw, tvb(bstart, pbsz),
                    string.format(TA("物理块 %d", "PB %d"), i))
                blk_tree:add(f.pb_size, tvb(bstart, pbsz), pbsz):append_text(" B")
                blk_tree:add(f.pb_seq, tvb(bstart, 1))
                blk_tree:add(f.pb_sof, tvb(bstart, 1))
                blk_tree:add(f.pb_eof, tvb(bstart, 1))
                -- 体: 头后 pbsz-4 字节 (先整体标记, padding 后面再切)
                blk_tree:add(f.pb_body, tvb(bstart + 1, pbsz - 4))
                -- CRC24: 块末 3 字节 (小端), 校验前 pbsz-3 字节
                local crc_rx = tvb(bstart + pbsz - 3, 3):le_uint()
                local crc_calc = crc24_lsb(tvb, bstart, pbsz)
                blk_tree:add(f.pb_pbcs, tvb(bstart + pbsz - 3, 3), crc_rx)
                blk_tree:add(f.pb_crc_calc, tvb(bstart + pbsz - 3, 3), crc_calc)
                blk_tree:add(f.pb_crc_ok, tvb(bstart + pbsz - 3, 1), crc_calc == crc_rx)
                blocks_done = blocks_done + 1
            end
            if blocks_done == pb_count and pb_count > 1 then
                mac_tvb = make_block_view(tvb, 17, pbsz, pb_count)
                mac_off = 0
            end
        else
            -- 无法查表时, 退化为旧行为: 仅读首块头
            local pb_off = 16
            local pb_tree = root:add(gw, tvb(pb_off, 1), TA("物理块头", "PB Header"))
            pb_tree:add(f.pb_seq, tvb(pb_off, 1))
            pb_tree:add(f.pb_sof, tvb(pb_off, 1))
            pb_tree:add(f.pb_eof, tvb(pb_off, 1))
        end

        if mac_off < mac_tvb:len() then
            local version = read_bits(mac_tvb, mac_off*8, 4)
            local mac_tree = root:add(gw, mac_tvb(mac_off), TA("MAC 帧", "MAC Frame"))
            local msdu_off
            if version == GwMacVersion.Standard then
                local hdr_len = dissect_std_mac_hdr(mac_tvb, mac_tree, mac_off)
                msdu_off = mac_off + hdr_len
            elseif version == GwMacVersion.ShortHead then
                -- 单跳帧(表2,4B 头): 消息类型 0=无线发现列表(表85) / 1=载波发现列表(表57)
                -- / 2-127=保留 / 128=应用层 / 129=IPv4
                local hdr_len = dissect_sh_mac_hdr(mac_tvb, mac_tree, mac_off)
                msdu_off = mac_off + hdr_len
                -- 单跳 MSDU 长度(表2, 11bit @byte2): IE 解析上界(不含尾部 MSDU CRC32 4B)
                local sh_msdu_len = read_bits(mac_tvb, mac_off*8+2*8, 11)
                local msdu_end = msdu_off + sh_msdu_len
                local msg_type = mac_tvb(mac_off+1, 1):uint()
                if msg_type == GW_2026_MsduSType.DISCOVERY_LIST then
                    dissect_rfdl(mac_tvb, mac_tree, msdu_off, false, msdu_end)
                elseif msg_type == GW_2026_MsduSType.CARRIER_DISCOVERY then
                    dissect_rfdl(mac_tvb, mac_tree, msdu_off, true, msdu_end)
                elseif msg_type == GW_2026_MsduSType.IPV4 then
                    if msdu_off < mac_tvb:len() then
                        mac_tree:add(gw, mac_tvb(msdu_off), TA("IPv4 报文", "IPv4 Packet"))
                    end
                elseif msg_type ~= GW_2026_MsduSType.APPLICATION then
                    -- 其他类型保留: hex 展示, 范围限于 MSDU(不含尾部 CRC32/填充)。
                    -- ProtoField.bytes 的第三参数是字段的原始字节值: wslua 按 range 长度从该
                    -- Lua 串拷贝(不校验串长), 传说明文字会越界读堆内存, 显示值逐次运行不同;
                    -- 说明文字只能 append_text。
                    local n = math.min(msdu_end, mac_tvb:len()) - msdu_off
                    if n > 0 then
                        local it = add_span(mac_tree, f.rfdl_ie_data, mac_tvb, msdu_off, n)
                        it:append_text(" (" .. string.format(T("保留类型 %d 载荷", "Reserved type %d payload"), msg_type) .. ")")
                    end
                end
                -- 单跳 MSDU CRC32 (覆盖 MSDU, 不含 4B 单跳头): 展示并校验
                if msdu_end + 4 <= mac_tvb:len() then
                    local crc_rx = mac_tvb(msdu_end, 4):le_uint()
                    -- crc32_le(tvb,off,len) 校验前 len-4 字节: 传入长度须含 4B CRC 本身
                    local crc_calc = crc32_le(mac_tvb, msdu_off, sh_msdu_len + 4)
                    add_val(mac_tree, f.sh_msdu_crc, mac_tvb, msdu_end, 4, crc_rx)
                    mac_tree:add(f.sh_msdu_crc_ok, mac_tvb(msdu_end, 1), crc_calc == crc_rx)
                end
                return tvb:len()
            else
                msdu_off = mac_off + 16
            end

            local msdu_type = mac_tvb(mac_off+7, 1):uint()
            local msdu_len = read_bits(mac_tvb, mac_off*8+8*8, 11)

            -- 方向判断: OSTEI=1(源CCO) 且 ODTEI!=0xFFF → 下行; 否则上行
            -- 当前发出者 src_tei != OSTEI → 中继 Relay
            if version == GwMacVersion.Standard and mac_off + 16 <= mac_tvb:len() then
                local ostei = read_bits(mac_tvb, mac_off*8+4, 12)
                local odtei = read_bits(mac_tvb, mac_off*8+2*8, 12)
                -- 原始目标地址列: ODTEI 格式化 + MAC 映射
                local ods
                if odtei == Tei.Broadcast then
                    ods = T("广播 (TEI 4095)", "Broadcast (TEI 4095)")
                elseif odtei == Tei.Cco then
                    ods = T("CCO (TEI 1)", "CCO (TEI 1)")
                else
                    ods = string.format(T("STA (TEI %d)", "STA (TEI %d)"), odtei)
                end
                local odmac = lookup_tei_mac(nid, odtei)
                if odmac then ods = ods .. " [" .. odmac .. "]" end
                tree:add(f.col_orig_dst, mac_tvb(mac_off+2, 2), ods)
                local oss
                if ostei == Tei.Broadcast then
                    oss = T("广播 (TEI 4095)", "Broadcast (TEI 4095)")
                elseif ostei == Tei.Cco then
                    oss = T("CCO (TEI 1)", "CCO (TEI 1)")
                else
                    oss = string.format(T("STA (TEI %d)", "STA (TEI %d)"), ostei)
                end
                local osmac = lookup_tei_mac(nid, ostei)
                if osmac then oss = oss .. " [" .. osmac .. "]" end
                tree:add(f.col_orig_src, mac_tvb(mac_off, 2), oss)
                local dir_mark = ""
                if ostei == Tei.Cco and odtei ~= Tei.Broadcast then
                    dir_mark = T(" ↓下行", " ↓Downlink")
                elseif ostei ~= Tei.Cco then
                    dir_mark = T(" ↑上行", " ↑Uplink")
                end
                if src_tei and ostei and src_tei ~= ostei then
                    dir_mark = dir_mark .. " Relay"
                end
                if dir_mark ~= "" then
                    pinfo.cols.info = tostring(pinfo.cols.info) .. dir_mark
                end
            end

            -- 管理消息
            if msdu_type == GW_2026_MsduType.NET_MANAGEMENT and msdu_off + 4 <= mac_tvb:len() then
                local mgmt_tree = mac_tree:add(gw, mac_tvb(msdu_off), TA("管理消息", "Management Message"))
                local mmtype = dissect_mgmt_hdr(mac_tvb, mgmt_tree, msdu_off)
                -- info 列追加管理消息类型
                local mt_name = mgmt_type_vals[mmtype] or ""
                local cur_info = tostring(pinfo.cols.info)
                if mt_name ~= "" then
                    pinfo.cols.info = cur_info .. string.format(" %s", mt_name)
                else
                    pinfo.cols.info = cur_info .. string.format(" MMTYPE=0x%04x", mmtype)
                end
                -- 消息体 = MSDU 去掉 4 字节管理消息头
                local body_off = msdu_off + 4
                local body_len = msdu_len - 4
                if body_len > 0 then
                    local avail = mac_tvb:len() - body_off
                    if avail > 0 then
                        -- 子视图(坐标平移到消息体起点, off 从 0 起; 不生成新数据源;
                        -- 长度截到 body_len, 防止计数偏大读进 MSDU 尾 CRC32/填充字节)
                        local body_tvb = view_slice(mac_tvb, body_off, body_len)
                        local ok, err = pcall(dissect_mgmt_body, body_tvb, mgmt_tree, 0, mmtype)
                        if not ok then
                            mgmt_tree:add_expert_info(PI_MALFORMED, PI_WARN,
                                T("管理消息体解析失败(可能截断): ", "Management message body parse failed (possibly truncated): ") .. tostring(err))
                        end
                    end
                end
            end

            -- 应用层报文 (msdu_type=48): APP_BASE = 端口号 + 报文ID + 控制字
            -- MSDU 长度不足 APP_BASE 4B:不出应用层字段(否则端口号/报文 ID 读到 ICV 字节;C++ 同款守卫,摘要「应用报文 (截断)」)
            if msdu_type == GW_2026_MsduType.APPLICATION and msdu_len < 4 then
                -- 仍出 gw_2026.app.truncated(可过滤,同原「MSDU 长度小于 4 只标截断」口径);范围只覆盖 MSDU 实有字节
                local txt = T(string.format("应用层报文截断：MSDU 长度 %d 字节，不足 APP_BASE 4 字节", msdu_len),
                              string.format("Application packet truncated: MSDU length %d bytes, less than APP_BASE 4 bytes", msdu_len))
                local at = mac_tree:add(gw, TA("应用层报文 (截断)", "Application Layer Packet (truncated)"))
                if msdu_len > 0 and msdu_off + msdu_len <= mac_tvb:len() then
                    trunc_sized(at:add(f.app_truncated, mac_tvb(msdu_off, msdu_len), txt), msdu_len, txt)
                else
                    at:add(f.app_truncated, txt)
                end
            end
            if msdu_type == GW_2026_MsduType.APPLICATION and msdu_len >= 4 and msdu_off + 4 <= mac_tvb:len() then
                local app_tree = mac_tree:add(gw, mac_tvb(msdu_off), TA("应用层报文", "Application Layer Packet"))
                local port_it = app_tree:add(f.app_port, mac_tvb(msdu_off, 1))
                local packet_id = read_bits(mac_tvb, (msdu_off + 1) * 8, 16)
                -- PacketID = 高 4bit 安全机制 + 低 12bit 业务报文 ID(HDC2.0-4.3 表2/5.1.2)
                local business_id = band(packet_id, APP_BUSINESS_ID_MASK)
                local security_id = math.floor(packet_id / APP_SECURITY_ID_DIVISOR)
                local pid_it = app_tree:add(f.app_packet_id, mac_tvb(msdu_off + 1, 2), packet_id)
                pid_it:add(f.app_business_id, mac_tvb(msdu_off + 1, 2), business_id)
                pid_it:add(f.app_security, mac_tvb(msdu_off + 2, 1), security_id)
                app_tree:add(f.app_ctrl_word, mac_tvb(msdu_off + 3, 1))
                -- 应用层载荷 = MSDU 去掉 4 字节 APP_BASE
                local app_payload_len = msdu_len - 4
                -- 0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8:按 C++ 对应分支逐节点出 app_spec_item(app_spec.decode_ia);
                -- 载荷长度非负且在帧内时由该路径处理(含 0 至 1 字节载荷的截断节点)
                local ia_id = app_spec.IA_IDS[business_id] == true
                -- 0x0005/0x00E2/0x00E3/0x00E5/0x00E6/0x00E7/0x00E8(HDC2.0-4.3 表2,内联标注 / 表60 分支):与 §5.2-§5.12 本组同口径
                -- (用户 2026-12-14 裁定,C++ 同)——端口号须为表2 规定的 0x11,不符 ⇒ 端口号标红;安全机制非明文 ⇒
                -- 整体回退原文(不走 decode_ia / 表60 / 通用报文头分支)
                local hdc20x = business_id == GW_2026_AppBid.UNIDIRECTIONAL_SERVICE or business_id == GW_2026_AppBid.MINUTE_COLLECT_TASK_CONFIG or business_id == GW_2026_AppBid.MINUTE_COLLECT_TASK_READ
                    or business_id == GW_2026_AppBid.MULTI_USER_AGGREGATE_FRAME or business_id == GW_2026_AppBid.TEMP_ALARM_THRESHOLD_CONFIG or business_id == GW_2026_AppBid.COLLECT_TASK_AGGREGATE_RW or business_id == GW_2026_AppBid.DATA_ITEM_AGGREGATE_READ
                local sec_fb = hdc20x and security_id ~= SecurityMechanism.Plaintext
                local ia_take = ia_id and not sec_fb and app_payload_len >= 0
                    and msdu_off + 4 + app_payload_len <= mac_tvb:len()
                -- 载荷不足 2B 时的截断节点(C++ 同口径):0x0005 下行不足 6B 补节点(期望 6;仅 MSDU 长度
                -- 小于 4 或报文比声明短、未走 decode_ia 时),0x0020 不足 4B 补节点(期望 4);
                -- 其余分支在 C++ 侧只静默置解析失败、不补节点。
                -- 放在外层守卫之前,使 0 至 1 字节载荷也能补节点。
                -- 取值范围按实际可用字节截取:MSDU 长度小于 4 时声明载荷为负、报文比声明短时
                -- 声明载荷超出帧长,直接取 tvb 会报错;此处先算可用字节再取值,两种情形都只标截断。
                local function add_short_trunc(expect_n, declared_len)
                    local avail = mac_tvb:len() - (msdu_off + 4)
                    if avail < 0 then avail = 0 end
                    local show_len = math.min(math.max(declared_len, 0), avail)
                    local txt = T(string.format("消息截断：期望至少 %d 字节，实际 %d 字节", expect_n, show_len),
                          string.format("Message truncated: expected at least %d bytes, got %d", expect_n, show_len))
                    -- 0 字节(0x0020 载荷 0 字节、0x0005 声明长度为负)无可高亮字节:只带值、不带范围
                    -- (块体视图不接受 0 长范围,同 ia_hidden 的 trunc 守卫)
                    if show_len > 0 then trunc_sized(app_tree:add(f.app_truncated, mac_tvb(msdu_off + 4, show_len), txt), show_len, txt)
                    else app_tree:add(f.app_truncated, txt) end
                end
                if app_payload_len < 2 then
                    if business_id == GW_2026_AppBid.UNIDIRECTIONAL_SERVICE and not ia_take and not sec_fb then
                        add_short_trunc(6, app_payload_len)
                    elseif business_id == GW_2026_AppBid.CONFIRM_DENY then
                        add_short_trunc(4, app_payload_len)
                    end
                end
                -- HDC2.0-4.3 §5.2-§5.12 报文(app_spec.PORT 有登记):按规约解析,非法字段标红(expert PI_ERROR)
                -- 并按规则局部 hex;仅实际 < 报文头长度、安全机制非明文时整体回退为回退原因 + 应用层载荷原文
                -- (下方 app_payload);不走下方通用报文头分支(C++ app_spec_parse 同口径)
                local spec_id = app_spec.PORT[business_id] ~= nil
                -- 上述七个 ID(两个方向):端口号须为 HDC2.0-4.3 表2 规定的 0x11,不符 ⇒ 端口号标红(C++ 同)
                if hdc20x then
                    local e6_port = mac_tvb(msdu_off, 1):uint()
                    if e6_port ~= 0x11 then
                        local why = app_spec.port_why(e6_port, 0x11)
                        port_it:append_text(" (" .. why .. ")")
                        port_it:add_expert_info(PI_MALFORMED, PI_ERROR, why)
                    end
                end
                -- 0x00E6 下行(方向位=0,或载荷不足 2B 无法判方向)按表60 走 app_spec 同口径(C++ 同);
                -- 上行(方向位=1)仍按表16 确认报文走下方通用报文头分支
                -- 安全机制非明文:0x00E6 两个方向均整体回退原文(与本组同口径,C++ 同),也走此分支
                local e6_down = business_id == GW_2026_AppBid.TEMP_ALARM_THRESHOLD_CONFIG and (security_id ~= SecurityMechanism.Plaintext or app_payload_len < 2
                    or msdu_off + 6 > mac_tvb:len() or band(mac_tvb(msdu_off + 5, 1):uint(), 0x10) == 0)
                if (spec_id or e6_down or sec_fb) and (app_payload_len <= 0 or msdu_off + 4 + app_payload_len <= mac_tvb:len()) then
                    local n = math.max(app_payload_len, 0)
                    local pl = msdu_off + 4
                    local B = {}
                    for i = 0, n - 1 do B[i] = mac_tvb(pl + i, 1):uint() end
                    -- 无方向位报文的上/下行:MSDU 原始源 TEI=1(CCO)⇒ 下行,原始目的 TEI=1 ⇒ 上行
                    local ostei = read_bits(mac_tvb, mac_off * 8 + 4, 12)
                    local odtei = read_bits(mac_tvb, (mac_off + 2) * 8, 12)
                    local tei_dir = (ostei == Tei.Cco) and TransDirection.Downlink or ((odtei == Tei.Cco) and TransDirection.Uplink or -1)
                    local ok, nodes, why, port_err
                    if spec_id then
                        ok, nodes, why, port_err = app_spec.decode(B, n, business_id, mac_tvb(msdu_off, 1):uint(),
                            security_id, tei_dir)
                    elseif security_id ~= SecurityMechanism.Plaintext then
                        ok, nodes, why = false, {}, app_spec.sec_why(security_id)
                    else
                        ok, nodes, why = app_spec.decode_e6(B, n)
                    end
                    -- 端口号不符:端口号字段标红写明原因(解析成功与整体回退均标)
                    if port_err then
                        port_it:append_text(" (" .. port_err .. ")")
                        port_it:add_expert_info(PI_MALFORMED, PI_ERROR, port_err)
                    end
                    if ok then
                        app_spec.render(app_tree, nodes, mac_tvb, pl)
                    else
                        local it
                        if n > 0 then it = app_tree:add(f.app_spec_item, mac_tvb(pl, n), why)
                        else it = app_tree:add(f.app_spec_item, why) end
                        -- 「(回退为原文) [NB]」N = 载荷实际字节数(0 字节无高亮不标;C++ annotate_raw 同口径)
                        it:set_text(TA("(回退为原文)", "(Raw Fallback)") .. (n > 0 and string.format(" [%dB]", n) or "")
                            .. ": " .. why)
                    end
                end
                local skip_payload = false
                if ia_take then
                    local n = app_payload_len
                    local pl = msdu_off + 4
                    local B = {}
                    for i = 0, n - 1 do B[i] = mac_tvb(pl + i, 1):uint() end
                    local parsed, nodes = app_spec.decode_ia(B, n, business_id)
                    if not parsed then
                        -- 未按格式解析:已出节点后补载荷原文(同 C++ parsed=false「Payload」),不再重复附加应用层载荷
                        app_spec.ia_fv(nodes, "Payload", app_spec.hex({ B = B, n = n }, 0, n), 0, n)
                        skip_payload = true
                    end
                    app_spec.render(app_tree, nodes, mac_tvb, pl)
                    -- 850fd50 时的专用过滤字段(app.crc16/crc16_ok/comp_flag/version/hdr_len/…)补为隐藏字段:
                    -- 详情树不可见、可见文本不变,显示过滤器仍可用;应用层载荷可见时不重复
                    app_spec.ia_hidden(app_tree, mac_tvb, pl, n, business_id,
                        (not skip_payload) and n > 0)
                end
                if not skip_payload and app_payload_len > 0 and msdu_off + 4 + app_payload_len <= mac_tvb:len() then
                    -- 应用层报文头(HDC2.0-4.3 各报文格式表):byte0 bits0-5 协议版本号(应=1),
                    -- byte0 bits6-7 + byte1 bits0-3 报文头长度(6bit,各表期望值不同);
                    -- byte1 bits4-7 由各表另行定义(保留/方向位/确认位),按业务报文 ID 分发渲染。
                    -- 本通用分支只剩 0x0020(表16,按布局字节0-3 共4字节)、0x00E6 上行(表16 确认,期望 4)
                    -- 与其余未按格式解析的 ID(只出版本号/报文头长度);0x0005/0x00E2/0x00E3/0x00E5/0x00E7/0x00E8
                    -- 已由上方 app_spec.decode_ia 逐节点处理,0x00E6 下行由上方 app_spec(表60)处理。
                    if app_payload_len >= 2 and not spec_id and not e6_down and not ia_take and not sec_fb then
                        local pl = msdu_off + 4
                        local b0 = mac_tvb(pl, 1):uint()
                        local b1 = mac_tvb(pl + 1, 1):uint()
                        local ver = band(b0, 0x3F)
                        local hlen = band(math.floor(b0 / 64), 0x03) + band(b1, 0x0F) * 4
                        local dir_bit = band(b1, 0x10) / 16
                        local vit = app_tree:add(f.app_version, mac_tvb(pl, 1), ver)
                        if ver ~= AppProtocolVersion.Current then
                            vit:append_text(T(" (异常,规约应为 1)", " (invalid, spec 1)"))
                        end
                        local hit = app_tree:add_le(f.app_hdr_len, mac_tvb(pl, 2), hlen * 64)
                        local expect = nil       -- 报文头长度期望值(nil=无规约期望值,不校验)
                        if business_id == GW_2026_AppBid.TEMP_ALARM_THRESHOLD_CONFIG and dir_bit == TransDirection.Uplink then
                            -- §5.17.2 上行为表16 确认报文(与 C++ try_uplink_confirm 同口径):
                            -- byte1 bit4 方向位,bit5 确认位,bit6-7 保留;头长期望 4(不足 4B 的截断帧不校验)
                            -- 说明节点不带字节映射(C++ try_uplink_confirm「上行报文格式」同口径,无大小标注)
                            app_tree:add(f.app_up_fmt, T("确认报文(HDC2.0-4.3 表16)", "Confirm Message (HDC2.0-4.3 Table 16)"))
                            add_val(app_tree, f.app_dir_bit, mac_tvb, pl + 1, 1, b1)
                            add_val(app_tree, f.app_ack_bit, mac_tvb, pl + 1, 1, b1)
                            add_val(app_tree, f.app_byte1_rsv2, mac_tvb, pl + 1, 1, b1)
                            if app_payload_len < 4 then
                                -- 与 C++ try_uplink_confirm 同口径:不足 4B 的上行确认帧补截断节点
                                -- (期望至少 4 字节);已截断的短帧不校验头长,不设 expect、不内联异常标注
                                local ttx = T(string.format("消息截断：期望至少 4 字节，实际 %d 字节", app_payload_len),
                                      string.format("Message truncated: expected at least 4 bytes, got %d", app_payload_len))
                                trunc_sized(app_tree:add(f.app_truncated, mac_tvb(pl, app_payload_len), ttx), app_payload_len, ttx)
                            else expect = 4 end
                        elseif business_id == GW_2026_AppBid.CONFIRM_DENY then
                            -- HDC2.0-4.3 表16:byte1 bit4 方向位,bit5 确认位,bit6-7 保留
                            add_val(app_tree, f.app_dir_bit, mac_tvb, pl + 1, 1, b1)
                            add_val(app_tree, f.app_ack_bit, mac_tvb, pl + 1, 1, b1)
                            add_val(app_tree, f.app_byte1_rsv2, mac_tvb, pl + 1, 1, b1)
                            expect = 4
                        end
                        -- 报文头长度与期望值不符时在该字段后内联标注(与 C++ annotate_field 同口径,不另起节点)
                        if expect ~= nil and hlen ~= expect then
                            hit:append_text(T(" (异常,规约应为 ", " (invalid, spec ") .. tostring(expect) .. ")")
                        end
                        -- 0x0020 最小固定长度 4(C++ 同口径):载荷不足时补截断节点
                        if business_id == GW_2026_AppBid.CONFIRM_DENY and app_payload_len < 4 then
                            local ttx = T(string.format("消息截断：期望至少 %d 字节，实际 %d 字节", 4, app_payload_len),
                                  string.format("Message truncated: expected at least %d bytes, got %d", 4, app_payload_len))
                            trunc_sized(app_tree:add(f.app_truncated, mac_tvb(pl, app_payload_len), ttx), app_payload_len, ttx)
                        end
                    end
                    add_span_sized(app_tree, f.app_payload, mac_tvb, msdu_off + 4, app_payload_len,
                        TA("应用层载荷(Payload)", "Application Payload"))
                end
                -- info 列追加报文 ID 说明(业务 ID 已掩低 12bit)
                local pid_name = app_packet_id_vals[business_id] or ""
                local cur_info = tostring(pinfo.cols.info)
                if pid_name ~= "" then
                    pinfo.cols.info = cur_info .. string.format(" APP[%s]", pid_name)
                else
                    pinfo.cols.info = cur_info .. string.format(" APP[ID=0x%04x]", business_id)
                end
            end

            -- ICV CRC32 在 MSDU 末尾: 校验 MSDU(msdu_off..icv_off, 不含 MAC 帧头)
            local icv_off = msdu_off + msdu_len
            if msdu_len > 0 and icv_off + 4 <= mac_tvb:len() then
                local icv_rx = read_bits(mac_tvb, icv_off * 8, 32)
                local icv_calc = crc32_le(mac_tvb, msdu_off, msdu_len + 4)
                tree:add(f.mac_icv, mac_tvb(icv_off, 4), icv_rx)
                tree:add(f.mac_icv_calc, mac_tvb(icv_off, 4), icv_calc)
                tree:add(f.mac_icv_ok, mac_tvb(icv_off, 1), icv_calc == icv_rx)
            end

            -- padding: 重组流中 MAC 帧(头+MSDU+ICV)结束到末块块体终点的填充区
            if mac_off == 0 then
                local pad_start = msdu_off + msdu_len + 4  -- ICV 之后
                if pad_start < mac_tvb:len() then
                    add_span(root, f.pb_padding, mac_tvb, pad_start, nil)
                end
            end
        end
    end

    return tvb:len()
end

-- =========================================================================
-- 注册:仅注册协议名(供 packet-gw_2022.lua 按 FC 标准版本号委托调用),
-- 不注册 wtap_encap —— 入口分发在 packet-gw_2022.lua(版本 0=1.0 / 1=2.0)
-- =========================================================================
