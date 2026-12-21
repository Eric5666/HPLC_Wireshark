/// @file idissectresetplugin.h
/// @brief A-9 解剖重置:native 插件可选接口
/// @details 新采集/回放/协议切换/导入重建分发器时调用,插件清
///          跨帧状态(重组、累计统计等)。通知无回复,须快速返回。
#ifndef BPLC_IDISSECTRESETPLUGIN_H
#define BPLC_IDISSECTRESETPLUGIN_H

#include "iplugin.h"

namespace bplc_plugin {

/// @brief 重置通知接口(query_interface(InterfaceKind::DissectReset))
class IDissectResetPlugin {
public:
    virtual ~IDissectResetPlugin() = default;
    /// @brief 清除跨帧状态
    virtual void dissect_reset() = 0;
};

}  // namespace bplc_plugin

#endif  // BPLC_IDISSECTRESETPLUGIN_H
