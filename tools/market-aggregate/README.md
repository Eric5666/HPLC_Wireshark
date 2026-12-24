# market-aggregate — 社区插件聚合目录（community.json）

插件市场客户端（`src/plugin/market/market_discovery.*`）读社区插件时，**先读聚合目录**：

```
https://raw.githubusercontent.com/aron566/BPLC_Plugin_Market/dist/community.json
```

目录不可用（不存在、`version`≠1、topic 不符、`generated` 早于 48 h、为空、校验后无有效仓库）
才回落到实时 GitHub topic 搜索，再回落到磁盘缓存。设计参照 yetone/magpie 的插件目录
（工作流定时聚合 → dist 分支 → 客户端先读目录、失败才实时搜索）。

> **这些文件要装到官方市场仓库 `aron566/BPLC_Plugin_Market` 才会生效。**
> 放在 HPLC_Wireshark 的 `tools/` 下 GitHub 不会运行它们；这里只是待安装的副本
> （本次无法从 Eric5666 账号 fork 市场仓库提 PR，故先随 PR #39 提交）。

## 安装（维护者，在 BPLC_Plugin_Market 仓库）

| 本目录文件 | 放到市场仓库 |
|---|---|
| `aggregate_community.py` | 仓库根目录 `aggregate_community.py`（与 `update_market_json.py` 同级） |
| `community-aggregate.yml` | `.github/workflows/community-aggregate.yml` |
| `test_aggregate_community.py` | 可选：仓库根目录，离线自测 |

1. 复制上面两个（或三个）文件，提交到 `main`。
2. 仓库 *Settings → Actions → General → Workflow permissions* 允许 *Read and write*
   （工作流已声明 `permissions: contents: write`，组织/仓库默认只读时需打开）。
3. *Actions → community-aggregate → Run workflow* 手动跑一次；之后每 30 分钟自动跑。
   首次运行会创建 `dist` 分支（单个 orphan commit，强推覆盖，不累积历史）。

不需要额外 secret：搜索用工作流自带的 `GITHUB_TOKEN`（认证后 30 次/分钟），
raw `market.json` 匿名读取。

## 工作流做什么

1. GitHub 搜索 `topic:bplc-plugin archived:false fork:false`，按 stars 降序，分页（每页 100，最多 10 页）；
   跳过归档/禁用/fork 仓库和官方 owner（`aron566`）名下的仓库；owner / 仓库名 / 默认分支按客户端同一白名单校验。
   限流（429，或 403 + `x-ratelimit-remaining: 0` / 正文含 rate limit）时按 `Retry-After` / `x-ratelimit-reset`
   等一次（≤ 120 s），再限流则本轮失败、`dist` 保持原样。
2. 取 stars 最多的 50 个仓库，读
   `https://raw.githubusercontent.com/<owner>/<repo>/<default_branch>/market.json`（≤ 1 MiB）。
   只解析 JSON，不运行这些仓库的任何代码。
3. 条目规则与客户端 `parse_unofficial` 一致：名称须过 `plugin_name_is_safe`
   （`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`）；版本只留 64 位十六进制 `sha256` + `https` 包地址的；
   无可用版本的插件不收；非 https 的 `readme_url` 删除；`min_app_version` / `min_api_version` /
   `min_wire_version` / `platforms` / `abi` 等字段原样保留。客户端读目录后仍逐条复核一遍。
4. 写 `community.json`：

   ```json
   {
     "version": 1,
     "generated": "2026-12-24T02:00:00Z",
     "topic": "bplc-plugin",
     "plugins": [{
       "repo": "owner/name", "owner": "owner", "default_branch": "main",
       "stars": 3, "pushed": "2026-12-20T08:00:00Z",
       "source": "https://raw.githubusercontent.com/owner/name/main/market.json",
       "entries": [ /* 该仓库 market.json 的 plugins（已过滤） */ ]
     }]
   }
   ```

   插件列表没变且上次 `generated` 不足 24 h 时不推送（避免每 30 分钟一个提交）；
   超过 24 h 即使没变也重推一次，保证客户端看到的 `generated` 始终在 48 h 有效期内。

## 镜像规则

社区来源不走镜像，只走官方地址；镜像只用于官方 feed/聚合文件。
`community.json` 在官方仓库里，客户端可按官方 feed 选中的镜像前缀拉取；
各社区仓库的 `market.json`、包、README 一律直连原地址。

## 本地自测

```
python3 tools/market-aggregate/test_aggregate_community.py      # 离线，假 HTTP
GITHUB_TOKEN=... python3 tools/market-aggregate/aggregate_community.py --out /tmp/community.json
```

客户端侧可用 `BPLC_MARKET_CATALOG=file:///tmp/community.json`（调试构建或 `BPLC_ALLOW_FILE_FEED=1`）
前插一个本地目录试读；`BPLC_MARKET_CATALOG=off` 强制只走实时搜索。
