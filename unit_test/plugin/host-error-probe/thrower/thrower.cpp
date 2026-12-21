/// @file thrower.cpp
/// @brief A-10/M8 探针用 native 插件:parse() 三段循环(字节接口)
/// @details 第 1 次抛 std::runtime_error("boom from thrower"),第 2 次
///          正常拒帧 accept=false + 固定原因,第 3 次正常 accept,之后
///          循环。探针据此断言:异常被 host 接住、正常拒帧原因干净
///          且不误判协议错误停用、host 存活后续照常应答。
#include <stdexcept>

#include "ipluginbus.h"
#include "iprotocolparserplugin.h"
#include "plugin_wire.pb.h"

namespace pbmsg = ::bplc::plugin::ipc;

namespace {

class ThrowerParser : public bplc_plugin::IParserInstance {
public:
    bool parse(const uint8_t* request, size_t request_len,
               std::string* response, std::string* error) override {
        pbmsg::ParseRequest req;
        if (!req.ParseFromArray(request, int(request_len))) {
            *error = "ParseRequest is not valid protobuf";
            return false;
        }
        const int call = ++m_calls % 3;
        if (call == 1) throw std::runtime_error("boom from thrower");
        pbmsg::ParseResponse resp;
        resp.set_seq(req.seq());
        resp.set_ok(true);
        *resp.mutable_msdu_state() = req.msdu_state();
        pbmsg::ParseResult* r = resp.mutable_result();
        *r->mutable_meta() = req.frame().meta();
        if (call == 2) {
            r->set_accept(false);
            r->set_reject_reason("thrower normal reject");
        } else {
            r->set_raw_wire(req.frame().raw_wire());
            r->set_arrival_us(req.frame().arrival_us());
            r->set_payload_for_log(req.frame().data());
            r->set_accept(true);
            r->mutable_msdu()->set_present(true);
            r->mutable_msdu()->set_summary("THROWER ok");
        }
        if (!resp.SerializeToString(response)) {
            *error = "ParseResponse serialize failed";
            return false;
        }
        return true;
    }

private:
    int m_calls = 0;
};

/// @brief THROWER 插件(兼总线:收到触发 topic 时回发近上限 payload,
///        供 host 装帧核算断言:恰好 1 MiB 应被本地拒绝不断开,
///        cap-4KiB 应正常到达主进程)
class ThrowerPlugin : public bplc_plugin::IPlugin,
                      public bplc_plugin::IProtocolParserPlugin,
                      public bplc_plugin::IPluginBusAware {
public:
    std::string id() const override { return "a10-thrower"; }
    std::string display_name() const override { return "A10 抛异常插件"; }
    std::string version() const override { return "1.0.0"; }
    std::string description() const override {
        return "A-10 探针:parse() 隔次抛异常";
    }
    std::string author() const override { return "BPLC Team"; }
    bool initialize() override { return true; }
    void shutdown() override {}
    void* query_interface(bplc_plugin::InterfaceKind kind) override {
        if (kind == bplc_plugin::InterfaceKind::Parser)
            return static_cast<bplc_plugin::IProtocolParserPlugin*>(this);
        if (kind == bplc_plugin::InterfaceKind::Bus)
            return static_cast<bplc_plugin::IPluginBusAware*>(this);
        return nullptr;
    }
    std::string protocol_id() const override { return "THROWER"; }
    bplc_plugin::IParserInstance* create_parser() override {
        return new ThrowerParser();
    }
    void set_bus_sender(SendFn fn) override { m_send = std::move(fn); }
    void on_plugin_message(const std::string& /*from*/,
                           const std::string& topic,
                           const uint8_t* /*payload*/,
                           size_t /*payload_len*/) override {
        if (!m_send) return;
        if (topic == "send-exactcap")
            m_send("probe", "exactcap", std::string(1024 * 1024, 'z'));
        else if (topic == "send-nearcap")
            m_send("probe", "nearcap",
                   std::string(1024 * 1024 - 4096, 'y'));
    }

private:
    SendFn m_send;
};

}  // namespace

BPLC_PLUGIN_EXPORT bplc_plugin::IPlugin* bplc_create_plugin() {
    return new ThrowerPlugin();
}
BPLC_PLUGIN_EXPORT void bplc_destroy_plugin(bplc_plugin::IPlugin* p) {
    delete p;
}
