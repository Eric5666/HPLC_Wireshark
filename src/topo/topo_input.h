#ifndef BPLC_TOPO_INPUT_H
#define BPLC_TOPO_INPUT_H

#include "bplcframe.h"
#include "topo_anim.h"
#include <QMetaType>
#include <QVector>

/// @brief One decoded frame normalized for topology replay (pure QtCore).
/// @details Lives here (not topo_worker.h) so headless consumers such as the
///          MCP server tool can replay topology without linking QtSql.
struct TopoFrameInput {
    qint64 frame_index = 0;
    qint64 epoch_ms = 0;
    quint32 net_id = 0;
    bool is_rf = false;
    QVector<TopoEvent> events;
    bool has_channel_info = false;
    quint16 reporter_tei = 0;
    TopoEvent channel_event;
    quint16 frame_src_tei = 0;
    quint16 frame_dst_tei = 0;
    bool msdu_present = false;
    quint16 msdu_src_tei = 0;
    quint64 msdu_src_mac = 0;
    int restart_count = -1;
    TopoEventKind frame_kind = TopoEventKind::Other;
    /// Frame-animation events normalized from this frame (bee/megaphone/
    /// ACK red-cross); beacons and inter-network coordination frames
    /// count as broadcasts (megaphone); empty for non-animated frames.
    /// Bypass channel for the topology view only; never fed to TopoState.
    QVector<TopoFrameAnimEvent> anim_events;
};
Q_DECLARE_METATYPE(TopoFrameInput)

/// Convert one decoded packet into the immutable input consumed by the topology service.
/// This keeps protocol-field interpretation out of MainWindow and makes it testable.
TopoFrameInput make_topo_frame_input(const PacketEntry& entry);

#endif  // BPLC_TOPO_INPUT_H
