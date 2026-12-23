/// @file plugin_parser_proxy.cpp
#include "plugin_parser_proxy.h"
#include "plugin_manager.h"

PluginParserProxy::PluginParserProxy(const QString& protocol_id)
    : m_protocol_id(protocol_id) {}

ProtocolVariant PluginParserProxy::variant() const {
    // 插件协议无对应枚举值:返回 GW_2022 占位。
    // 注意:variant() 仅用于内置协议的 switch 分支,插件路径不依赖它。
    return ProtocolVariant::GW_2022;
}

ParseResult PluginParserProxy::parse(const BplcFrame& in, MsduState& msdu,
                                     const ParseFilter& f) {
    // 生效外置解析器失效(崩溃/超时/注销)时不再逐帧懒回退内置续跑:
    // 用户 2026-12-19 定——停止采集、状态栏亮异常,由用户重新选择协议
    // 后再启动(停采集由 MainWindow 收 plugin_status_changed 后执行)。
    // 本层只负责不如实冒充:插件不可用即拒收并点明原因,绝不拿同 id
    // 内置或其他协议的结果顶替;状态信号到达前的竞态窗口里至多拒掉
    // 在途帧,不会静默换解析器。MsduState 只经插件路径推进,不再有
    // 内置/插件来回切换共用同一重组状态的问题。插件正常拒帧
    // (accept=false)走 parse_via_plugin 正常返回,不在此列。
    ParseResult r;
    if (!PluginManager::instance().parse_via_plugin(m_protocol_id, in, msdu, f, &r,
                                                    m_display, m_probe)) {
        r.accept = false;
        if (r.reject_reason.isEmpty())
            r.reject_reason = QString::fromLatin1(kPluginUnavailableReason);
    }
    return r;
}

std::unique_ptr<IProtocolParser> make_plugin_parser(const QString& protocol_id) {
    if (!PluginManager::instance().is_plugin_protocol(protocol_id))
        return nullptr;
    return std::make_unique<PluginParserProxy>(protocol_id);
}
