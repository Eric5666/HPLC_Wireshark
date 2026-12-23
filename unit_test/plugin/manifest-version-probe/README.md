# manifest-version-probe

manifest 最小版本声明探针（`plugin.json` 的 `api_version` /
`min_wire_version` / `min_app_version` 与市场 feed 的
`min_api_version` / `min_wire_version` / `min_app_version`）：

- 兼容口径：声明是插件要求的**最低**宿主版本，宿主 ≥ 声明即接受、
  无上限；不足拒绝且文案含双方版本。
- 旧清单无新字段（`min_wire_version=0`、`min_app_version` 空）恒接受，
  行为不变；写了但形态非法（负数/非整数/非点分数字）按无效清单拒绝。
- 市场安装：feed 最小版本下载前预检拒装；包内 `plugin.json` 复检
  （离线安装同路）拒装且不部署；满足声明的包正常安装。

## 构建与运行

```
QT_ROOT=/path/to/Qt/6.11.3/gcc_64 bash build.sh
./build/manifest_version_probe/manifest_version_probe
```

无输入文件（zip 用 miniz 现场合成，宿主版本固定为 app 2.4.3 /
api 1 / wire 11 断言）。预期：`RESULT: ALL PASS (0 failures)`，exit 0。
