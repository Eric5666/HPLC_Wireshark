# topo-anim-probe

拓扑图帧动画纯逻辑探针:ACK 失败归一(国网 2022 载波/无线、国网 2026、
南网的 RxRes/RxStatus/RxPBNum 语义)、采样合并(同方向合并窗/同屏上限/
ACK 失败优先挤占)、星形布局坐标、蜜蜂弧线位置,以及 topo_input 帧分类
(信标不飞/广播喇叭/ACK 反向/SACK 不打叉/多站逐站)。

构建:`bash build.sh`(Qt 查找同其它探针),产物 `build/topo_anim_probe/`。
CI 计数钉在 `unit_test/ci/probe_suite.sh` 的 p_topo_anim_probe。
