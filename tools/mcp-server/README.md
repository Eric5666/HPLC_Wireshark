# HPLC_Wireshark MCP 服务器

独立小工具:把 HPLC_Wireshark 的抓包解析能力做成 MCP 服务器,供 agent 调用。
可由主程序 MCP 菜单拉起(随主程序打包,同目录),也可独立启动。
管理网页由小工具自带(`/admin`),主程序打开的即该页。

## 形态与安全口径

- 传输:MCP Streamable HTTP(官方),端点 `POST /mcp`;`initialize` 发 `Mcp-Session-Id`,
  后续请求须带此头;`DELETE /mcp` 终止会话;`GET /mcp` 本期无推送流,返回 405。
- 登录:两种方式。①连接后调用 `login` 工具(用户名 + 统一连接密码);
  ②请求头自动登录(magpie 统一入口,见下节):`initialize` 带
  `X-Hplc-Password: <连接密码>`(直连客户端也可用
  `Authorization: Bearer <连接密码>`)
  与 `X-Hplc-User: <用户名>`(缺省 `magpie`),会话直接登录,免调
  `login`。两种方式同一校验:限流、黑白名单、常数时间哈希比对;
  请求头密码错返回 401 并计入限流。请求头密码仅在 TLS 或回环
  对端接受,明文对外不收。每个会话是一个隔离句柄:各自打开的抓包
  互不影响,多用户并发调用互不干扰;同一文件+协议的解析结果
  跨句柄共享缓存。
- 黑白名单:黑名单默认空,白名单默认关;条目为用户名或 IP(精确匹配),登录时检查。
- 对外开放:非回环监听强制 TLS(证书+私钥 PEM,私钥 RSA 或 EC),即管理页
  与 MCP 均须 HTTPS;明文仅限回环地址,除非显式
  `--insecure-allow-plain-external`(仅可信局域网调试)。
- Host/Origin 校验(DNS rebinding 防护):`/mcp` 与 `/admin*` 一律校验,
  违例 403。回环监听只认回环 Host/Origin 且端口须合监听端口;非回环
  要求 Origin 与 Host 同主机同端口。管理写请求另校验 Referer 同口径,
  配合自定义请求头与 SameSite=Strict cookie 防 CSRF。可选配置
  `allowed_hosts`(主机名/IP 清单,可带 `:端口`):非空时所有监听
  模式下 Host 必须命中清单(缺 Host 亦拒绝),与回环规则叠加;
  明文对外监听(`allow_plain_external`)时强烈建议同时配置,
  把可达的 Host 名收窄到自己的域名/IP。
- 并发解析:`open_capture` 未缓存解析最多 4 个并发,超出直接报错重试;
  进程收到 SIGTERM/SIGINT(Windows 另含控制台 CTRL_BREAK/CTRL_C/
  CTRL_CLOSE,主程序停止即发 CTRL_BREAK)时先停监听、断连接,再等待
  在途解析结束才退出。
- 文件范围:`open_capture` 只允许访问 `allowed_dirs` 目录清单内的文件。
- 落盘存储(默认开):`spill_to_disk` 为真时解析流式进行,内存只留
  紧凑帧索引(约 100 B/帧 + 搜索文本/摘要),字段树、原始字节等
  重数据每 256 帧一块投递独立写线程(有界队列背压)压缩写入临时
  溢出文件,与解析并行,写错误使打开报错;索引预存每帧最高
  severity 与 MSDU 指纹哈希,分析与异常扫描只读索引不解压块,
  工具按索引扫描或按块
  随机读(32 块 LRU 解码缓存),十一工具输出与全内存模式一致
  (`open_capture`/`capture_summary` 另回 `spill_bytes` 溢出字节数,
  `estimated_memory_bytes` 为索引估算)。`spill_dir` 为溢出目录
  (空=系统缓存目录下 `hplc-mcp-spill`,新建时权限 0700、文件
  0600;启动时清理属主进程已退出的陈旧溢出文件;文件生命周期绑定
  共享抓包,最后一个句柄释放即删除,Windows 为 delete-on-close)。
  `max_spill_bytes` 单抓包溢出配额(默认 8 GiB,<=0 不限,超限
  打开报错)。`spill_to_disk` 设假回旧全内存路径(条目全驻内存,
  实测约 16 KB/帧)。
- 容量上限(配置可调):`max_capture_bytes` 单抓包文件大小上限
  (默认 512 MiB,超限拒绝打开;关落盘时大文件全驻内存,宜调小)、
  `max_capture_frames` 单抓包帧数上限(默认 2000000)、
  `max_capture_memory_bytes` 单抓包驻内存估算预算(默认 1 GiB,
  落盘时只计帧索引+搜索文本,关落盘时计全部条目;解析中估算
  超限即中止报错,不返回部分结果)、
  `max_total_capture_memory_bytes` 全局共享解析内存预算(默认
  2 GiB,口径同上,4 路并发解析与已驻留抓包合计估算上限,解析中
  原子预留、超额拒绝,抓包释放归还;以上任一设 <=0 为该项不限)、
  `max_connections` 同时连接数
  (默认 128)、`max_sessions` 已登录 MCP 会话数(默认 256,满时
  登录/`initialize` 请求头登录返回 503)。未登录会话不占已登录
  名额,另有单 IP 上限 `max_unauth_sessions_per_ip`(默认 16)与
  短空闲超时 `unauth_session_idle_timeout_sec`(默认 60 秒)。
- 密码存储:带盐 PBKDF2-HMAC-SHA256;旧版无盐 SHA-256 哈希仍可登录,
  成功后自动升级并回写配置。慢哈希校验在工作线程跑,不阻塞事件
  循环;校验成功结果进进程内缓存,同一密码重复校验(请求头自动
  登录的重复 `initialize`)只做一次 SHA-256 加定长比较。
- 登录限流:同 IP 连续失败达阈值锁定一段时间(默认 5 次/60 秒)。
- 工具全部只读;帧引用一律 1 起帧序号,与主界面行号一致。

## magpie 统一入口

配合 magpie 资源库/路由把本服务作为统一 MCP 入口分发给各 agent:

1. magpie 资源库(Library → MCP)添加 URL 型服务器,名称
   `hplc-wireshark`,地址 `http://127.0.0.1:9477/mcp`(按实际监听改)。
2. 给条目加请求头:`X-Hplc-Password: <连接密码>` 与
   `X-Hplc-User: <agent 名称>`。用户名按 agent 区分(如 claude、
   codex、copilot),管理页与审计日志据此辨认,黑白名单也可按名管。
   资源库条目请用 `X-Hplc-Password`,不要用 `Authorization: Bearer`:
   实测经 magpie 分发后 Codex 握手发送失败,三家均以
   `X-Hplc-Password` 通过;`Authorization: Bearer` 仅留直连客户端。
3. 勾选要给的 agent;可选打开 MCP 路由,各 agent 只剩一个 magpie
   入口(工具名带服务器前缀,部分 agent 走按需查找)。重启 agent 后
   连接即自动登录,直接调工具,不用再粘贴密码提示词。

注意:连接密码存在 magpie 配置里,改密码后同步改资源库请求头;
路由打开后拿到 magpie 网关密钥的人可调用库内全部服务器,密钥勿外给;
非回环部署须 TLS,请求头密码明文对外会被拒绝。

## 工具

| 工具 | 说明 |
|---|---|
| `login(username, password)` | 登录,绑定用户到本句柄 |
| `logout()` | 注销并释放本句柄打开的抓包 |
| `open_capture(path, protocol)` | 打开并解析抓包;protocol 必填:`GW_2022`/`GW_2026`/`NW_2021`/`NW_2026`(抓包文件不带协议标识)。返回帧数、时间范围、分布 |
| `capture_summary()` | 本句柄抓包摘要:总数、接受/拒收、标红帧、帧型/协议分布 |
| `query_frames(filter, offset, limit)` | 显示过滤查询(与界面同语法:`\|` 或、`&` 与、帧型关键词、`sta-<TEI>`、MAC 模式、子串),分页返回帧行 |
| `get_frame_tree(index)` | 单帧 MSDU/信标字段树(name/value/severity/rel_start/rel_len/children)+ MPDU 标量;FCH/MPDU 位域树暂不含 |
| `get_context_frames(index, before, after)` | 中心帧前后上下文行(同 query 行形,钳制文件边界) |
| `get_topology()` | 本句柄抓包拓扑:按 NID 的节点(TEI/MAC/父/角色/在线状态)、待入网、异常汇总 |
| `list_anomalies(offset, limit)` | 异常帧清单:标红/拒收(带原因)/severity>=2 节点,分页+总数 |
| `analyze_capture(sections, bucket_seconds, limit, index, src_tei, dst_tei)` | 一站式分析,sections 可选 statistics/conflicts/path 缺省全出。statistics:成功率(总/帧型/站点/ACK 接收)、广播与信标数量及周期均值/中位/抖动/缺周期估计、各层级节点数、邻居数分布、时间桶。conflicts:按时间桶以坏帧率、ACK 失败率、重传估计推断冲突嫌疑窗并给证据帧号(推断,非实测;重传=SOF 重发标志或同源 TEI+MSDU 序号+摘要 10 秒内重复)。path:以 MSDU 指纹(body 哈希+原始源/目的 TEI+序号)跨跳匹配同一报文,给逐跳时刻与源到目的总耗时;可按帧号、原始源/目的 TEI 查,缺省出最近多跳;同内容周期报文同指纹,trace 按间隔超 30 秒、单段超 5 秒、源 TEI 非连续再现、剩余跳数回升拆段,单条至多返回 64 跳(首尾各 32,hops_omitted 计中间省略,截断时 complete_evidence 为假),须结合跳 TEI 与剩余跳数判读 |
| `search_protocol_docs(query, limit)` | 检索用户自备协议文档(配置 `docs_dir` 下的 md;文档不随包,未配置/目录不存在时返回空命中加说明,不报错),返回文档路径/行号/摘录 |

## 管理网页

同端口 `/admin`,独立管理密码(`admin_password_hash`;未设则禁用并打日志)。
功能:登录者列表(用户名/IP/连接与活动时间/状态/当前抓包/句柄)、剔除、
改连接密码、改管理密码、黑名单(保存即断命中会话)、
白名单开关与名单(启用即断名单外会话);默认白名单关、黑名单空。
改密码须验旧密码:改连接密码即断开全部现存 MCP 会话(须以新密码重登);
改管理密码使其他管理 cookie 失效,当前会话保留。
改动原子回写配置文件(无配置路径时仅内存,页面有警告);永不回传哈希。
主程序拉起时生成一次性票据(经环境变量 `HPLC_MCP_ADMIN_TICKET_FILE`
指向的 0600 票据文件传入,读后即删;单次、5 分钟,错票尝试不使真票
失效但计入限流),打开管理页免登录。
页面中英双语可切换,默认跟随配置 `language`。

## 主程序拉起与打包

主程序「工具」菜单:启动/停止 MCP 服务器、打开管理页、复制 Agent 配置
提示词。启动成功后弹出规范提示词(地址/登录/使用规则),复制粘贴给
agent 即可自行添加并连接;菜单项可随时再打开。首次生成配置
(可写配置目录 `mcp_server.json`):连接密码与管理密码首次均为默认
`admin`(弹框明示,请到管理页修改;改后以新密码为准,删哈希重置回到
默认 `admin`),接入提示词里直接嵌入;配置只存哈希;默认回环
9477、允许目录为文档目录。外部已启动时只打开管理页不接管;
主程序退出停掉自己拉起的进程。Windows 安装包与 Linux 压缩包/AppImage
均随包 `hplc_mcp_server`(主程序同目录)。协议文档不随包
(md 提取件与 pdf 原件都不带);`search_protocol_docs` 仅当用户在
配置里把 `docs_dir` 指向自备文档目录(md)时才有内容,缺省为空;
未配置时该工具返回空命中加说明,不报错。

## 构建

```bash
mkdir build-mcp && cd build-mcp
qmake ../tools/mcp-server/mcp_server.pro CONFIG+=release
make -j4
```

只链接 Qt Core/Network/SerialPort,不链接 Gui/Widgets(SerialPort 仅因
ReaderWorker 头文件引用其类型)。

## 运行

```bash
# 生成密码哈希写入配置
./hplc_mcp_server --hash-password 'your-password'
# 按配置启动
./hplc_mcp_server --config config.json
# 或命令行直启(本地调试)
./hplc_mcp_server --listen 127.0.0.1 --port 9477 \
    --password 'your-password' --allow-dir /path/to/captures
```

配置字段见 `config.example.json`。`password` 明文字段仅供本地调试,
正式部署用 `password_hash`。

## 已知限制

- 解析结果共享缓存(弱引用回收):落盘模式下内存只随帧索引增长
  (约 100 B/帧 + 文本),重数据在溢出文件(见上落盘存储),磁盘
  占用靠 `max_spill_bytes` 配额兜底;关落盘时全驻内存(约
  16 KB/帧),靠文件大小、帧数、内存估算预算三道上限防 OOM。
  插件通用字段树 `dissect_fields` 不驻内存也不落盘(本工具只跑
  内置解析器,该字段恒空且无工具消费,解析时直接丢弃)。
- 无服务器推送流(GET 405);批请求不支持(MCP 2025-06-18 已移除)。
- 黑白名单为精确匹配(无 CIDR);TLS 私钥 RSA 或 EC;管理会话空闲 30 分钟失效。
- 解析文案语言进程级(config `language`:en/zh),启动时定。
