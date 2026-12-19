/// @file imsdufeedplugin.h
/// @brief A-1 MsduInfo feed:native 插件可选接口
/// @details 插件根实例同时实现此接口时,后端在每次内置解析出完整 MSDU 后
///          调 on_msdu_info;不实现则静默忽略。清单须声明
///          subscribe_msdu_info 才会收到 feed(能力位门控在 manager)。
///          实现者须快速返回(通知,无回复);慢处理会拖慢同进程的解析响应。
///          本接口独立于 IProtocolParserPlugin(不继承 IPlugin,避免多重
///          继承的菱形基类);MsduFeedMeta 定义见 msdu_feed_meta.h。
#ifndef BPLC_IMSDUFEEDPLUGIN_H
#define BPLC_IMSDUFEEDPLUGIN_H

#include "bplcframe.h"  // MsduInfo
#include "msdu_feed_meta.h"  // plugin_ipc::MsduFeedMeta(SDK,无 protobuf 依赖)

/// @brief MsduInfo feed 插件接口 IID
#define BPLC_MSDU_FEED_PLUGIN_IID "com.bplc.monitor.MsduFeedPlugin/1.0"

/// @brief 订阅 A-1 MsduInfo feed 的 native 插件接口(可选)
class IMsduFeedPlugin {
public:
    virtual ~IMsduFeedPlugin() = default;
    /// @brief 内置解析出完整 MSDU 时的通知(meta 为帧关联信息)
    virtual void on_msdu_info(const MsduInfo& msdu,
                              const plugin_ipc::MsduFeedMeta& meta) = 0;
};

Q_DECLARE_INTERFACE(IMsduFeedPlugin, BPLC_MSDU_FEED_PLUGIN_IID)

#endif // BPLC_IMSDUFEEDPLUGIN_H
