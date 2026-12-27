# Material Icons 子集字体

- 上游:Material Icons Regular 1.017(Google material-design-icons 仓库
  `font/MaterialIcons-Regular.ttf`),许可证 Apache-2.0,全文见同目录
  `LICENSE-MaterialIcons.txt`。
- 上游文件 SHA-256:`ef149f08bdd2ff09a4e2c8573476b7b0f3fbb15b623954ade59899e7175bedda`
- 子集文件:`material-icons-subset.ttf`(fontTools subset 生成,仅保留下表
  码点 + .notdef,名称表全保留),SHA-256:
  `f096cddfc1e289020138d5442de466aa7bfef894797a2f92505beee0cb285ca9`
- 生成命令:

  ```sh
  python3 -m fontTools.subset MaterialIcons-Regular.ttf \
    --output-file=material-icons-subset.ttf \
    --unicodes=U+E034,U+E037,U+E038,U+E042,U+E047,U+E26B,U+E2C6,U+E3FA,U+E5CA,U+E627,U+E80D,U+E86C,U+E872,U+E8B8,U+E8EC,U+E9F4 \
    --layout-features='' --name-IDs='*' \
    --notdef-glyph --notdef-outline --recommended-glyphs
  ```

## 码点表

| 码点 | 字形名 | 用途 |
| --- | --- | --- |
| U+E034 | pause | 暂停双杠 |
| U+E037 | play_arrow | 开始白三角 / 跳转橙三角 |
| U+E038 | play_circle_filled | 开始绿圆 |
| U+E042 | replay | 跳转紫回转箭头 |
| U+E047 | stop | 停止/暂停方块底与白芯 |
| U+E26B | bar_chart | 备用(未用) |
| U+E2C6 | file_upload | 导出箭头+托盘 |
| U+E3FA | lens | 设置轴心 / 拓扑节点圆 |
| U+E5CA | check | 应用白勾 |
| U+E627 | sync | 更新双弧 |
| U+E80D | share | 拓扑连线与节点 |
| U+E86C | check_circle | 备用(未用) |
| U+E872 | delete | 清空垃圾桶 |
| U+E8B8 | settings | 设置齿轮 |
| U+E8EC | view_column | 自动列宽三列 |
| U+E9F4 | hub | 星形布局连线 |

绘制逻辑见 `../toolbaricons.cpp`(分层叠色:缩放/偏移/裁剪)。
