# phy-timing-probe

载波物理层帧时序 `src/common/phy_timing.h` 回归。

- 常数与查表：符号步长 59.28/51.52 µs、前导 13×40.96、FC 符号数表（国网 HDC1.0/HDC2.0、南网）、HDC1.0/BPLC TMI 符号数公式（含南网实网频段0 TMI 3/4/9/10 = 59/38/72/41）。
- 合成帧：HDC2.0、SPLC 前导不定长 ⇒ `exact=false`；HDC2.0/SPLC SOF 无符号数字段 ⇒ 按帧长减预期尾段估算；南网 Bitloading 训练帧单播不预留 SACK；无线不计算。
- 实网：`unit_test/ci/roundtrip/roundtrip_test.bin`（国网 HDC1.0 频段2）SOF 符号数字段与公式 347/347 吻合、帧长尾段自检全 Ok、SOF→SACK 推出的 RIFS 中位数 400–420 µs。

```bash
bash build.sh && ./build/phy_timing_probe            # 期望 RESULT: ALL PASS (45 pass, 0 fail)
./build/phy_timing_probe <repo-root> <南网抓包.bin>    # 可选：额外核对一份南网实网抓包（不入库）
```
