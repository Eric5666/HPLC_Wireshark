# pipeline-timeline-probe

状态栏流水线控件（src/statusbar/pipelinewidget.*）与信道时间轴控件
（src/app/channeltimeline.*）探针。

覆盖：帧长单位换算（载波 10us/无线 100us，12-bit 上限 4095）、ACK 不重复
计数、重叠区间并集占用率、断段不连、像素列聚合、点击定位、流水状态机、
控件点击/悬浮/滚轮/回看跟随信号、100 万帧聚合耗时。

构建运行：bash build.sh 后运行 build/pipeline_timeline_probe/pipeline_timeline_probe
（QT_QPA_PLATFORM=offscreen）。CI 经 unit_test/ci/probe_suite.sh 登记，
输出计数钉在 probe_suite.sh 与 protocol-regression.yml。
