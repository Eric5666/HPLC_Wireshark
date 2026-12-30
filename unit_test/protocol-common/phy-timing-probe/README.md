# phy-timing-probe

载波物理层帧时序 `src/common/phy_timing.h` 回归。

- 常数与查表：符号步长 59.28/51.52 µs、前导 13×40.96、FC 符号数表（国网 HDC1.0/HDC2.0、南网）、HDC1.0/BPLC TMI 符号数公式（含南网实网频段0 TMI 3/4/9/10 = 59/38/72/41）。
- 合成帧：HDC2.0、SPLC 前导不定长 ⇒ `exact=false`；HDC2.0 SOF 与 SPLC 数据帧无载荷符号数字段 ⇒ 按帧长减预期尾段估算；SPLC 训练帧例外，按表24/25 的 TF + PL 符号数精确计算；南网 Bitloading 训练帧单播不预留 SACK；是否等 SACK 只看目的 TEI（广播标志位置 1 但目的 TEI 为具体站点时，指定该站回 SACK，国网与南网都覆盖；目的 TEI 0 不等）；无线不计算。
- 解析器取位：合成 SPLC 训练帧 FC，核对 `symbol_num = TF + PL`（MIMO 训练帧的 PL 字段即使不为 0 也不计入）。
- 实网：`unit_test/ci/roundtrip/roundtrip_test.bin`（国网 HDC1.0 频段2）SOF 符号数字段与公式 347/347 吻合、帧长尾段自检全 Ok、SOF→SACK 推出的 RIFS 中位数 400–420 µs。

```bash
bash build.sh && ./build/phy_timing_probe            # 期望 RESULT: ALL PASS (80 pass, 0 fail)
./build/phy_timing_probe <repo-root> <南网抓包.bin>    # 可选：额外核对一份南网实网抓包（不入库）；SPLC 训练帧帧长里有约 265 µs 固定段，预期报「不符」，单独计数，不计入断言
```
