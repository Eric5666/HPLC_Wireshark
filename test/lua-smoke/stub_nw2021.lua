--[[ headless Wireshark API 桩(v2):供 packet-nw_2026.lua 冒烟测试
     覆盖: Proto / ProtoField / base / Field / TVB(len,调用,uint,le_uint,tvb) /
           TreeItem(add,append_text,add_expert_info) / PI_MALFORMED / PI_WARN ]]

-- 显式固定插件语言开关: NW_2026_LANG / NW_2021_LANG = en → 界面文案走英文分支, 断言用英文名
os.getenv = function(k)
    if k == "NW_2026_LANG" or k == "NW_2021_LANG" then return "en" end
    return nil
end
-- fengari 的 io 库没有 open/popen: 桩成"文件不存在", 避免语言文件探测路径报错
if type(io) == "table" then
    io.open = function() return nil end
    io.popen = nil
end

base = { NONE = 0, DEC = 1, HEX = 2, BOOL = 3, OCT = 4, DEC_HEX = 5, HEX_DEC = 6, STRING = 7, LOCAL = 8 }

created_protos = {}
created_fields = {}
local fcount = 0
local function mk(kind)
    return function(abbrev, name, ...)
        fcount = fcount + 1
        local fld = { kind = kind, abbrev = abbrev, name = name, id = fcount }
        created_fields[#created_fields + 1] = fld
        return fld
    end
end
ProtoField = {
    uint8 = mk("uint8"), uint16 = mk("uint16"), uint24 = mk("uint24"),
    uint32 = mk("uint32"), uint64 = mk("uint64"), int8 = mk("int8"),
    bool = mk("bool"), bytes = mk("bytes"), double = mk("double"),
    float = mk("float"), ether = mk("ether"), string = mk("string"), none = mk("none"),
}

function Proto(name, desc)
    local p = { name = name, desc = desc, fields = {} }
    created_protos[#created_protos + 1] = p
    return p
end

PI_MALFORMED = 1
PI_PROTOCOL = 4
PI_WARN = 2
PI_ERROR = 3

local cur_encap = 47
function set_encap(v) cur_encap = v end
Field = { new = function(_) return function() return cur_encap end end }

-- ---------------- TVB ----------------
local TVB = {}
TVB.__index = TVB
function new_tvb(data, off0, len)
    off0 = off0 or 0
    len = len or (#data - off0)
    return setmetatable({ data = data, off0 = off0, length = len }, TVB)
end
function TVB:len() return self.length end
function TVB:__call(off, len)
    off = off or 0
    len = len or (self.length - off)
    if off < 0 or len < 0 or off + len > self.length then
        error(string.format("tvb range OOB: off=%d len=%d size=%d", off, len, self.length))
    end
    return new_tvb(self.data, self.off0 + off, len)
end
function TVB:uint()
    local v = 0
    for i = 1, self.length do v = v * 256 + string.byte(self.data, self.off0 + i) end
    return v
end
function TVB:le_uint()
    local v = 0
    for i = self.length, 1, -1 do v = v * 256 + string.byte(self.data, self.off0 + i) end
    return v
end
function TVB:tvb() return new_tvb(self.data, self.off0, self.length) end
function TVB:bytes() return string.sub(self.data, self.off0 + 1, self.off0 + self.length) end

-- ---------------- TreeItem ----------------
local TreeItem = {}
TreeItem.__index = TreeItem
function make_tree(label)
    return setmetatable({ name = label or "", children = {}, labels = {}, expert = {} }, TreeItem)
end
function TreeItem:add(field, a, b)
    local item = make_tree()
    if type(field) == "table" then
        item.name = field.name or field.desc or "?"
        item.field = field
    else
        item.name = tostring(field)
    end
    if type(a) == "string" then
        item.labels[#item.labels + 1] = a
    elseif a ~= nil then
        -- 与真实 Wireshark 一致:带零长 TvbRange 添加字段会抛错(零长节点须不带范围添加)
        if type(a) == "table" and a.length == 0 then
            error("zero-length TvbRange added to tree: " .. tostring(item.name))
        end
        item.range = a
        if type(b) == "string" then item.labels[#item.labels + 1] = b else item.value = b end
    elseif b ~= nil then
        if type(b) == "string" then item.labels[#item.labels + 1] = b else item.value = b end
    end
    table.insert(self.children, item)
    return item
end
function TreeItem:append_text(s)
    self.labels[#self.labels + 1] = tostring(s)
    return self
end
function TreeItem:set_text(s)
    self.labels = { tostring(s) }
    return self
end
-- Error 级记作 "EXPERT:文本",其余(Warning 等)记作 "WARN:文本"(与真机 tshark 校验口径一致)
function TreeItem:add_expert_info(_grp, sev, msg)
    self.expert[#self.expert + 1] = (sev == PI_ERROR and "" or "\1") .. tostring(msg)
    return self
end

-- ---------------- 汇总辅助 ----------------
function tree_blob(node)
    local t = { node.name }
    for _, l in ipairs(node.labels) do t[#t + 1] = l end
    for _, e in ipairs(node.expert) do
        if e:sub(1, 1) == "\1" then t[#t + 1] = "WARN:" .. e:sub(2) else t[#t + 1] = "EXPERT:" .. e end
    end
    for _, c in ipairs(node.children) do t[#t + 1] = tree_blob(c) end
    return table.concat(t, "\n")
end
function find_items(node, name, out)
    out = out or {}
    if node.name == name then out[#out + 1] = node end
    for _, c in ipairs(node.children) do find_items(c, name, out) end
    return out
end
-- ---- NW_2021 plugin extra deps (registration / delegation) ----
DissectorTable = { get = function(_) return { add = function() end } end }
Dissector = { get = function(_) return nil end }
