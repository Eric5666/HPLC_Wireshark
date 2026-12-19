/// @file msdu_feed_meta.h
/// @brief A-1 feed 元信息(SDK 头文件,不依赖 protobuf 生成类型)
#ifndef BPLC_MSDU_FEED_META_H
#define BPLC_MSDU_FEED_META_H
#include <QtGlobal>
namespace plugin_ipc {
/// @brief A-1 feed 条目的元信息(proto FrameMeta 的域内镜像)
struct MsduFeedMeta {
    qint64  epoch_ms = 0;
    quint32 ntb_timestamp = 0;
    qint64  arrival_us = 0;
    quint32 net_id = 0;
    quint32 channel = 0;
    bool    is_rf = false;
    quint32 protocol = 0;
    bool    accepted = false;
};
} // namespace plugin_ipc
#endif
