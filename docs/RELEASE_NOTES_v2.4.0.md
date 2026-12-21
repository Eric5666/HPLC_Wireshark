# 发版说明 v2.4.0 / Release Notes v2.4.0

自 v2.3.1 以来：字段名恒英文、字段名与消息名搜索、CSV 字段树列与 ZIP 导入导出、安装器与菜单修复。
Since v2.3.1: constant-English field names, field/message name search, CSV field-tree column with ZIP import/export, installer and menu fixes.

## 升级须知 / Upgrade notes

- 盘块格式升 23 版，旧版块按未索引处理，字段名搜索走解码回退，结果精确。
  Disk block format is now v23; older blocks are treated as unindexed and name search falls back to decoding, staying exact.
- 首次默认密码不变，启动弹框明示并提示到管理页修改，请及时改掉。
  First-run default passwords are unchanged and shown in the startup dialog; change them promptly.
- `update.json` 的 `latest-version` 在 Release 资产就绪后抬到 `2.4.0`。
  `latest-version` in `update.json` is raised to `2.4.0` once release assets are ready.

## 字段名恒英文 / Constant-English field names

- 全部层级（链路、应用、管理）字段树节点名在程序与脚本两侧恒为英文，中文留源码注释；显示过滤缩写不变，值、枚举含义、专家信息、摘要与协议根描述保持双语。
  Field-tree node names at every layer are constant English in both the program and scripts, Chinese kept in source comments; filter abbreviations unchanged, values, enum meanings, expert info, summaries and protocol-root descriptions stay bilingual.
- 同一中文键不得登记冲突英文名，C++ 与 Lua 英文名及南网业务标识名跨侧对齐并有持续集成硬检查。
  Conflicting English registrations are gated in CI, as is C++/Lua name alignment.

## 字段名与消息名搜索 / Field and message name search

- 显示过滤新增前缀：`f:词` 只搜字段名，`msg:词` 只搜消息名，普通词默认不并入名字匹配，现有结果不变；中文词经反查命中英文节点，如搜万年历。
  New display-filter prefixes: `f:` searches field names only, `msg:` message names only; plain terms do not match names by default, and Chinese terms match English nodes via reverse lookup.
- 每帧只存两字节组名集合编号，十万帧约二百千字节，过滤查表完成；名字归一化剥索引与位宽，搜序号与位宽不命中。未索引帧回退遍历树，热区、盘块与 MCP 三路结果一致。
  Each frame stores a two-byte name-set id (about 200 KB per 100k frames); names are normalised, unindexed frames fall back to tree walking, and hot, disk-block and MCP paths agree.

## CSV 字段树列与 ZIP / CSV tree column and ZIP

- CSV 导出可选完整字段树列（默认关），含帧控制头，缩进文本入单元格，换行正确转义，超三万字符截断标注，公式注入转义豁免单独连字符与纯数字。
  Optional full field-tree CSV column (off by default) including the frame-control header, with proper quoting, truncation marking and formula-injection escaping.
- 导出可打包为 ZIP（流式写入），拖放、选文件与 MCP 打开抓包均透明解压；读端校验 CRC，拒绝路径穿越、加密条目与解压膨胀，内层条目名无双后缀。
  Exports can be packed as ZIP (streamed); drag-drop, file picker and MCP open_capture decompress transparently, with CRC validation and zip-slip, encryption and expansion guards.

## 安装器与菜单 / Installer and menus

- 升级与卸载前按可执行路径在安装目录下停本产品四个进程释放库占用，绝不按进程名全系统杀；取消安装不误停正在服务的 MCP 小工具。
  Install and uninstall stop the four product processes by executable path under the install directory only, never by name system-wide; cancelling does not stop a serving MCP tool.
- MCP 项独立成菜单，报文封装留在工具菜单且菜单名缩短；管理票据无效或过期跳回登录页，管理登录锁定返回尝试过多提示。
  MCP items have their own menu, frame wrap stays in Tools with a shorter label; invalid admin tickets redirect to the login page and locked admin login reports too many attempts.

## 构建与质量门禁 / Build and quality gates

- MCP 小工具冒烟扩至 139 项全过，持续集成钉死用例数；Claude、Codex、Copilot 三家在测试台实测通过，审计日志为准。
  MCP smoke is 139 cases, pinned in CI; Claude, Codex and Copilot retested on the test rig, judged by the audit log.
