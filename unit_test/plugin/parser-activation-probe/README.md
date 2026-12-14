# parser-activation-probe (A-2)

外置解析器激活通知 `ParserActivated` 的发送门控。窗口显示在选择协议并
应用时确定,不等首帧(用户 2026-12-14 定,方案 a①):生效解析器成为声明
了 `provides_windows` 的外置代理时,MainWindow 隐藏宿主五视图并经
`PluginManager::notify_parser_activated` 发 `true` 让插件开自己的窗口;
切回内置/注销时发 `false`,插件自己关窗。本探针只验 manager 侧门控
(MainWindow 的 `setVisible` 接线靠代码复核,不建 MainWindow,同 A-1
探针取舍)。

## 机制

- 可执行文件自复制为 `bplc-plugin-host`,`--socket` 参数进入 fake-host
  模式(同 A-5 探针的做法)。
- fake host 像真实 host 一样按清单声明生成 Hello 第 5 字段能力位;
  收到 `ParserActivated` 后把 `active` 值逐行追加进插件目录的
  `activation.txt`,供主程序侧断言到达与顺序。
- 两个夹具:
  - `a2-parser`:声明 `has_parser` + `provides_windows` → ready 并
    注册,注册 id = `a2-parser`;
  - `a2-silent`:清单带 `no_hello:true`,fake host 只连接不发 Hello
    → 运行时存在且 connected(`connected.txt` 落盘证明),永不 ready。

## 断言

1. `notify(A2_PARSER, a2-parser, true)` 返回 true,收到 `true`;
2. `notify(..., false)` 返回 true,随后收到 `false`,顺序不乱;
3. 未 ready 的运行时不发,返回 false,且什么都收不到
   (registration_id 传空与该运行时当前空注册 id 相符,使失败只能
   归因于未 ready 这一道门);
4. registration_id 不匹配不发,返回 false(同协议 id 被另一插件
   接管时,旧归属的信号绝不能发到新插件头上);
5. 无此运行时(内置协议/未知 id)不发,返回 false。

## 运行

```bash
bash build.sh   # ASan+UBSan 构建到 ./build/parser_activation_probe/
./build/parser_activation_probe/parser_activation_probe
```

预期 `RESULT: ALL PASS (0 failures)`,exit 0。
`probe_suite.sh` 的 `p_plugin_parser_activation_probe` 同样跑它。
必须以 ASan+UBSan 构建运行(build.sh 已加)。
