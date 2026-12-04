# gw2026-multi-crc-probe

GW_2026 OFDMA/TDA 多站逐站 CRC 进 `mpdu.pb_crc_oks` 回归用例。

## 测什么

直接调用 `gw_2026_sof::assemble()`，载波 SOF（表 7 帧子类型 2=OFDMA /
3=TDA）2 站合成帧，每站 1 块 136B（分集拷贝模式 2，HDC2.0 4-1
物理层 表 18），GW 布局头 1B + 体 + CRC24 3B（用户 2026-10-30 定：
逐站 CRC 进 `mpdu.pb_crc_oks`，且该字段只针对 PB 块 CRC）：

- OFDMA 全好：`pb_crc_oks == [true, true]`；
- OFDMA 翻转站 0 / 站 1 / 双站：对应位 false，其余 true；
- TDA 全好：`[true, true]`；TDA 翻转站 1：`[true, false]`；
- 多站汇总 `pb_num` 为 0（不参与均一组装）。

## 运行

```sh
# Linux/CI
./build.sh
./build/gw2026_multi_crc_probe/gw2026_multi_crc_probe
# Windows(MinGW)
QT_ROOT=C:/Qt/6.11.3/mingw_64 ./build.sh
./build/gw2026_multi_crc_probe/release/gw2026_multi_crc_probe.exe
```

期望 `RESULT: ALL PASS`，exit 0。

本轮实跑 **90 条断言**（不含 `RESULT:` 行）。较上轮 71 条增加 19 条，均为随目录改名（fbb402b）
补入的多站组装用例，覆盖 eFC CRC24 闸门后的路径；既有用例未删改：

- `Q4 tda-2/3/4sta`：TDA 2–4 站，每组 3 条（no error / stations==n / each sta pb_num==1），共 9 条；
- `Q4 ofdma-3/4sta`：OFDMA 3–4 站，每组 2 条（no error / stations==n），共 4 条；
- `R1 ofdma-264B`：每站 1 块 264B，2 条（no error / pb_size==264）；
- `R2 tda-pb264` / `R2 tda-pb520`：TDA 每站 264B、520B，各 1 条，共 2 条；
- `R2 tda-copy_mode29 rejected`：表外分集模式拒收，1 条；
- `Q4 tda-sn0 rejected`：TDA 站点数码 0（保留）拒收，1 条。
