/// @file imsdufeedplugin.h
/// @brief A-1 MsduInfo feed:native 插件可选接口(字节传参)
/// @details 入参是 plugin_wire.proto MsduInfoFeed 的 protobuf 字节
///          (含 FrameMeta 关联信息与 MsduInfo,不含字段树/原始体,
///          A-1 定版)。清单须声明 subscribe_msdu_info 才收到。
///          通知无回复,实现须快速返回。
#ifndef BPLC_IMSDUFEEDPLUGIN_H
#define BPLC_IMSDUFEEDPLUGIN_H

#include "iplugin.h"

namespace bplc_plugin {

/// @brief feed 订阅接口(query_interface(InterfaceKind::MsduFeed))
class IMsduFeedPlugin {
public:
    virtual ~IMsduFeedPlugin() = default;
    /// @brief 内置解析出完整 MSDU 时的通知(MsduInfoFeed 字节)
    virtual void on_msdu_info(const uint8_t* feed, size_t feed_len) = 0;
};

}  // namespace bplc_plugin

#endif  // BPLC_IMSDUFEEDPLUGIN_H
