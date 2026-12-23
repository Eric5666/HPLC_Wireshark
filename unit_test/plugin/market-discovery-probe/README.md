# market-discovery-probe

插件市场社区发现与回落回归探针（`src/plugin/market/market_discovery.*`）：

- GitHub 搜索 JSON 解析（`market_discovery::parse_search`）：上限 50 个仓库、跳过归档/禁用仓库、
  owner / name / default_branch 不合法（`..`、空格等）一律跳过、大小写重复去重、主页地址由 owner/name
  自行拼接（不信任响应里的 `html_url`）、错误体 / 非法 JSON 报错。
- 限流判定（`is_rate_limited`）：429、403 + `x-ratelimit-remaining: 0`、403 + 正文含 "rate limit"。
- 社区条目（`parse_unofficial`）：标为 `MarketOrigin::Unofficial`、author 缺省为仓库 owner、
  source = raw market.json 地址、只留 sha256 合法且包地址为 http(s) 的版本、非法名称整条丢弃、
  非 http(s) 的 readme_url 清空、feed 自称 official 无效。
- 社区条目最小版本：`min_api_version` / `min_wire_version` / `min_app_version` 原样保留、条目照常列出；
  宿主不足时 `install_market_plugin` 在下载前同步拒装，文案含双方版本（与官方条目同一预检；
  包内 plugin.json 复检见 manifest-version-probe）。
- 合并（`merge`）：官方同名优先，社区重名先到先得，丢弃项写日志与 `dropped`。
- 缓存（`write_cache` / `read_cache`）：QSaveFile 临时文件 + 改名，不留临时文件；内置副本 qrc 可解析。
- `MarketLoader`（注入假网络，QTimer 异步回调，不联网）：
  远端全通（镜像前缀改写 raw 地址、搜索 API 不走镜像、并发 ≤ 4、写缓存）；
  topic TTL 内用缓存不打 API、过期/「刷新」走远端；限流时保留缓存结果，无磁盘缓存时保留本会话上次结果；
  官方 feed 远端失败 → 缓存 → 缓存损坏/远端体无 `plugins` 数组 → 内置副本；离线首次运行 → 内置 + 无社区；
  topic 为空/非法 → 关闭（不调 API）、换 topic 不复用旧缓存、`BPLC_MARKET_TOPIC=` 关闭；
  重入时作废上一轮只发一次 `loaded`；默认 fetcher 读 `file://` feed、拒绝 `ftp://` 回落缓存。

## 构建与运行

```
QT_ROOT=/path/to/Qt/6.11.3/gcc_64 bash build.sh
./build/market_discovery_probe/market_discovery_probe
```

无输入文件（feed / 搜索结果现场合成；缓存写在临时目录，`BPLC_MARKET_CACHE_DIR` 指向临时目录）。
预期：`RESULT: ALL PASS (83 checks)`，exit 0。CI 由 `unit_test/ci/probe_suite.sh` 登记并钉死检查数。
