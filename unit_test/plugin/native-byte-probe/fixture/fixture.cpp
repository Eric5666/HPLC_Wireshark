/// @file fixture.cpp
/// @brief native-byte-probe 夹具:全能力接口字节插件
/// @details 每个回调把解码结果追加写到 $BPLC_PROBE_OUT 文件,
///          探针据此断言字节往返(feed/bus/激活/重置/图形)。
#include <cstdio>
#include <cstdlib>
#include <fstream>

#include "idissectresetplugin.h"
#include "igraphicsplugin.h"
#include "imsdufeedplugin.h"
#include "iparseractivatedplugin.h"
#include "ipluginbus.h"
#include "iprotocolparserplugin.h"
#include "plugin_wire.pb.h"

namespace pbmsg = ::bplc::plugin::ipc;

namespace {

void log_line(const std::string& s) {
    const char* path = std::getenv("BPLC_PROBE_OUT");
    if (!path) return;
    std::ofstream f(path, std::ios::app | std::ios::binary);
    f << s << "\n";
}

// 1x1 透明 PNG
const unsigned char kPng[] = {137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 31, 21, 196, 137, 0, 0, 0, 11, 73, 68, 65, 84, 120, 156, 99, 96, 0, 2, 0, 0, 5, 0, 1, 122, 94, 171, 63, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130};

class FixtureParser : public bplc_plugin::IParserInstance {
public:
    bool parse(const uint8_t* request, size_t request_len,
               std::string* response, std::string* error) override {
        pbmsg::ParseRequest req;
        if (!req.ParseFromArray(request, int(request_len))) {
            *error = "bad ParseRequest";
            return false;
        }
        log_line("parse data=" + req.frame().data() +
                 " dc_row=" +
                 std::to_string(req.display_context().row_index()));
        pbmsg::ParseResponse resp;
        resp.set_seq(req.seq());
        resp.set_ok(true);
        *resp.mutable_msdu_state() = req.msdu_state();
        resp.mutable_msdu_state()->set_received_count(
            req.msdu_state().received_count() + 1);
        pbmsg::ParseResult* r = resp.mutable_result();
        r->set_accept(true);
        r->mutable_msdu()->set_present(true);
        r->mutable_msdu()->set_summary("FIXTURE");
        return resp.SerializeToString(response);
    }
};

class FixturePlugin : public bplc_plugin::IPlugin,
                      public bplc_plugin::IProtocolParserPlugin,
                      public bplc_plugin::IGraphicsPlugin,
                      public bplc_plugin::IMsduFeedPlugin,
                      public bplc_plugin::IParserActivatedPlugin,
                      public bplc_plugin::IDissectResetPlugin,
                      public bplc_plugin::IPluginBusAware {
public:
    std::string id() const override { return "byte-fixture"; }
    std::string display_name() const override { return "Byte Fixture"; }
    std::string version() const override { return "1.0.0"; }
    std::string description() const override { return "probe fixture"; }
    std::string author() const override { return "probe"; }
    bool initialize() override { return true; }
    void shutdown() override {}
    void* query_interface(bplc_plugin::InterfaceKind kind) override {
        using K = bplc_plugin::InterfaceKind;
        switch (kind) {
        case K::Parser:
            return static_cast<bplc_plugin::IProtocolParserPlugin*>(this);
        case K::Graphics:
            return static_cast<bplc_plugin::IGraphicsPlugin*>(this);
        case K::MsduFeed:
            return static_cast<bplc_plugin::IMsduFeedPlugin*>(this);
        case K::ParserActivated:
            return static_cast<bplc_plugin::IParserActivatedPlugin*>(this);
        case K::DissectReset:
            return static_cast<bplc_plugin::IDissectResetPlugin*>(this);
        case K::Bus:
            return static_cast<bplc_plugin::IPluginBusAware*>(this);
        }
        return nullptr;
    }
    std::string protocol_id() const override { return "FIXTURE_2026"; }
    bplc_plugin::IParserInstance* create_parser() override {
        return new FixtureParser();
    }
    bool has_graphics() const override { return true; }
    void preferred_size(int* w, int* h) const override {
        *w = 320;
        *h = 200;
    }
    bool render_png(int w, int h, std::string* png,
                    std::string* /*error*/) override {
        log_line("render " + std::to_string(w) + "x" + std::to_string(h));
        png->assign(reinterpret_cast<const char*>(kPng), sizeof(kPng));
        return true;
    }
    bool handle_event(const uint8_t* event, size_t event_len) override {
        pbmsg::GraphicsEvent e;
        if (!e.ParseFromArray(event, int(event_len))) return false;
        log_line("event type=" + std::to_string(int(e.type())) +
                 " x=" + std::to_string(e.x()) +
                 " delta=" + std::to_string(e.delta_y()));
        return true;
    }
    void on_msdu_info(const uint8_t* feed, size_t feed_len) override {
        pbmsg::MsduInfoFeed f;
        if (!f.ParseFromArray(feed, int(feed_len))) {
            log_line("feed BAD");
            return;
        }
        log_line("feed summary=" + f.msdu().summary() +
                 " epoch=" + std::to_string(f.meta().epoch_ms()) +
                 " tree=" + std::to_string(f.msdu().tree_size()));
    }
    void on_parser_activated(bool active) override {
        log_line(active ? "activated 1" : "activated 0");
    }
    void dissect_reset() override { log_line("reset"); }
    void set_bus_sender(SendFn fn) override { m_send = std::move(fn); }
    void on_plugin_message(const std::string& from,
                           const std::string& topic,
                           const uint8_t* payload,
                           size_t payload_len) override {
        log_line("bus from=" + from + " topic=" + topic +
                 " len=" + std::to_string(payload_len) + " bytes=" +
                 std::string(reinterpret_cast<const char*>(payload),
                             payload_len));
        if (m_send) m_send("probe", "reply", std::string("a\0b", 3));
    }

private:
    SendFn m_send;
};

}  // namespace

BPLC_PLUGIN_EXPORT bplc_plugin::IPlugin* bplc_create_plugin() {
    return new FixturePlugin();
}
BPLC_PLUGIN_EXPORT void bplc_destroy_plugin(bplc_plugin::IPlugin* p) {
    delete p;
}
