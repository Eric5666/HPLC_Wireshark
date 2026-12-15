# HPLC_Wireshark MCP 服务器

独立小工具:把 HPLC_Wireshark 的抓包解析能力做成 MCP 服务器,供 agent 调用。
可由主程序拉起(后续阶段),也可独立启动。管理网页为第二阶段,本期配置走 JSON 文件。

## 形态与安全口径

- 传输:MCP Streamable HTTP(官方),端点 `POST /mcp`;`initialize` 发 `Mcp-Session-Id`,
  后续请求须带此头;`DELETE /mcp` 终止会话;`GET /mcp` 本期无推送流,返回 405。
- 登录:连接后须先调用 `login` 工具(用户名 + 统一连接密码),登录成功才可调用其余工具。
  每个会话是一个隔离句柄:各自打开的抓包互不影响,多用户并发调用互不干扰;
  同一文件+协议的解析结果跨句柄共享缓存。
- 黑白名单:黑名单默认空,白名单默认关;条目为用户名或 IP(精确匹配),登录时检查。
- 对外开放:非回环监听强制 TLS(证书+私钥 PEM);明文仅限回环地址,
  除非显式 `--insecure-allow-plain-external`。
- 文件范围:`open_capture` 只允许访问 `allowed_dirs` 目录清单内的文件。
- 登录限流:同 IP 连续失败达阈值锁定一段时间(默认 5 次/60 秒)。
- 工具全部只读;帧引用一律 1 起帧序号,与主界面行号一致。

## 工具(第一期)

| 工具 | 说明 |
|---|---|
| `login(username, password)` | 登录,绑定用户到本句柄 |
| `logout()` | 注销并释放本句柄打开的抓包 |
| `open_capture(path, protocol)` | 打开并解析抓包;protocol 必填:`GW_2022`/`GW_2026`/`NW_2021`/`NW_2026`(抓包文件不带协议标识)。返回帧数、时间范围、分布 |
| `capture_summary()` | 本句柄抓包摘要:总数、接受/拒收、标红帧、帧型/协议分布 |
| `query_frames(filter, offset, limit)` | 显示过滤查询(与界面同语法:`\|` 或、`&` 与、帧型关键词、`sta-<TEI>`、MAC 模式、子串),分页返回帧行 |
| `get_frame_tree(index)` | 单帧 MSDU/信标字段树(name/value/severity/rel_start/rel_len/children)+ MPDU 标量;FCH/MPDU 位域树本期不含 |

后续阶段:上下文帧、拓扑查询、异常清单、协议文档检索、管理网页
(登录者管理、剔除、改密码、黑白名单维护)、主程序拉起与打包分发。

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

## 已知限制(第一期)

- 解析结果驻内存(共享缓存,弱引用回收),大抓包内存占用与帧数成正比;不落盘。
- 无服务器推送流(GET 405);批请求不支持(MCP 2025-06-18 已移除)。
- 黑白名单/密码变更需改配置重启;在线管理(剔除等)待管理网页阶段。
- 解析文案语言进程级(config `language`:en/zh),启动时定。
