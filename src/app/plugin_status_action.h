/// @file plugin_status_action.h
/// @brief 插件非 ready 状态对采集的动作判定(纯函数,探针可测)
/// @details 只有当前生效的外置解析器(plugin_id == 生效协议 id)进入
///          非 ready 才停采集;只是被选中(保存的选择串指向它、尚未
///          生效,采集仍走内置/其他解析器)的插件只提示不可用,绝不
///          停掉与它无关的采集;无关插件忽略。空闲时生效插件也只
///          提示不可用(不说"采集已停止")。
#ifndef BPLC_PLUGIN_STATUS_ACTION_H
#define BPLC_PLUGIN_STATUS_ACTION_H

#include <QString>

namespace plugin_status {

enum class Action {
    Ignore,             ///< 无关插件:不动分发器、不停采集、不提示
    UnavailableNotice,  ///< 只提示不可用,不停采集
    StopCapture,        ///< 生效解析器失效且采集中:停采集并点名提示
};

inline Action decide(const QString& plugin_id,
                     const QString& active_protocol_id,
                     bool selected, bool capture_running) {
    const bool active = !active_protocol_id.isEmpty() &&
                        plugin_id == active_protocol_id;
    if (!active && !selected) return Action::Ignore;
    if (active && capture_running) return Action::StopCapture;
    return Action::UnavailableNotice;
}

} // namespace plugin_status

#endif // BPLC_PLUGIN_STATUS_ACTION_H
