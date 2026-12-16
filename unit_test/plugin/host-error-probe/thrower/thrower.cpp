/// @file thrower.cpp
/// @brief A-10 探针用 native 插件:parse() 隔次抛 C++ 异常
/// @details 奇数次调用抛 std::runtime_error("boom from thrower"),
///          偶数次正常 accept。探针据此断言:异常被 host 接住并以
///          accept=false + 异常文本回复,host 存活、后续请求照常应答。
#include <QObject>

#include <stdexcept>

#include "iprotocolparserplugin.h"

/// @brief 隔次抛异常的解析器
class ThrowerParser : public IProtocolParser {
public:
    ProtocolVariant variant() const override { return ProtocolVariant::GW_2022; }

    ParseResult parse(const BplcFrame& in, MsduState& msdu,
                      const ParseFilter& f) override {
        Q_UNUSED(msdu); Q_UNUSED(f);
        if (++m_calls % 2 == 1)
            throw std::runtime_error("boom from thrower");
        ParseResult r;
        r.meta = in.meta;
        r.raw_wire = in.raw_wire;
        r.arrival_us = in.arrival_us;
        r.payload_for_log = in.data;
        r.accept = true;
        r.msdu.present = true;
        r.msdu.summary = QStringLiteral("THROWER ok");
        return r;
    }

private:
    int m_calls = 0;
};

/// @brief THROWER 插件
class ThrowerPlugin : public QObject, public IProtocolParserPlugin {
    Q_OBJECT
    Q_PLUGIN_METADATA(IID BPLC_PARSER_PLUGIN_IID)
    Q_INTERFACES(IPlugin IProtocolParserPlugin)
public:
    QString id() const override { return QStringLiteral("a10-thrower"); }
    QString display_name() const override { return QStringLiteral("A10 抛异常插件"); }
    QString version() const override { return QStringLiteral("1.0.0"); }
    QString description() const override {
        return QStringLiteral("A-10 探针:parse() 隔次抛异常");
    }
    QString author() const override { return QStringLiteral("BPLC Team"); }
    QString protocol_id() const override { return QStringLiteral("THROWER"); }

    bool initialize() override { return true; }
    void shutdown() override {}

    IProtocolParser* create_parser() override { return new ThrowerParser(); }
};

#include "thrower.moc"
