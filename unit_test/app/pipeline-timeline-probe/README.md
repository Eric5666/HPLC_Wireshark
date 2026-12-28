# pipeline-timeline-probe

状态栏流水线控件（src/statusbar/pipelinewidget.*）与信道时间轴控件
（src/app/channeltimeline.*）探针。

覆盖：帧长单位换算（载波 10us/无线 100us，12-bit 上限 4095）、时基放大
逐档细化至 10us/格与缩小逐档粗化对称、标签精度随档位（微秒/毫秒/秒）、
10us 档落点/聚合/命中/吸附/测量/平移、波形高按总帧长比例
满刻度 2096 字节与聚合列最大帧长、长时历史粗化上限动态放宽缩小到顶
与适配全部首帧入窗、ACK 不重复计数、重叠区间并集占用率、断段不连、像素列聚合、点击定位、流水状态机、
控件点击/悬浮/滚轮/回看跟随信号、100 万帧聚合耗时。

构建运行：bash build.sh 后运行 build/pipeline_timeline_probe/pipeline_timeline_probe
（QT_QPA_PLATFORM=offscreen）。CI 经 unit_test/ci/probe_suite.sh 登记，
输出计数钉在 probe_suite.sh 与 protocol-regression.yml。
