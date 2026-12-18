# name-vocab-probe

解析仓内回归抓包（南网/国网样本），导出归一化名字全集与
`vocab_golden.txt` 比对：总数低于词表上限、无数字索引残留、
新增/删除名字逐行报出。局限：只覆盖抓包实际出现的帧型/消息，
未出现字段名不在金标内。

```
./build.sh
./build/name_vocab_probe <repo_root>            # 门禁
./build/name_vocab_probe <repo_root> --record   # 有意变更后重录
```
