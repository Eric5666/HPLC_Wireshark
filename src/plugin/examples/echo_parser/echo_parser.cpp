/// @file echo_parser.cpp
/// @brief 示例插件:ECHO_2024 协议解析器(字节接口,验证全链路)
/// @details 只依赖 plugin_api 纯标准库头 + 发布 plugin_wire.proto
///          生成代码:入参 ParseRequest 字节,出参 ParseResponse
///          字节。接受所有帧,返回演示字段树。
#include <cstdio>

#include "iprotocolparserplugin.h"
#include "plugin_wire.pb.h"

namespace pbmsg = ::bplc::plugin::ipc;

namespace {

class EchoParser : public bplc_plugin::IParserInstance {
public:
    bool parse(const uint8_t* request, size_t request_len,
               std::string* response, std::string* error) override {
        pbmsg::ParseRequest req;
        if (!req.ParseFromArray(request, int(request_len))) {
            *error = "ParseRequest is not valid protobuf";
            return false;
        }
        const pbmsg::BplcFrame& in = req.frame();
        pbmsg::ParseResponse resp;
        resp.set_seq(req.seq());
        resp.set_ok(true);
        *resp.mutable_msdu_state() = req.msdu_state();
        pbmsg::ParseResult* r = resp.mutable_result();
        *r->mutable_meta() = in.meta();
        r->set_raw_wire(in.raw_wire());
        r->set_arrival_us(in.arrival_us());
        r->set_payload_for_log(in.data());
        r->set_accept(true);
        r->mutable_mpdu()->set_frame_type(1);  // SOF
        if (!in.data().empty())
            r->mutable_mpdu()->set_frame_len(
                uint32_t(in.data().size()));
        pbmsg::MsduInfo* msdu = r->mutable_msdu();
        msdu->set_present(true);
        msdu->set_summary("ECHO Plugin Frame");
        pbmsg::FieldNode* root = msdu->add_tree();
        root->set_name("ECHO_2024");
        root->set_value(std::to_string(in.data().size()) + " bytes");
        root->set_rel_start(0);
        root->set_rel_len(int32_t(in.data().size()));
        pbmsg::FieldNode* len_node = root->add_children();
        len_node->set_name("Length");
        len_node->set_value(std::to_string(in.data().size()));
        if (!in.data().empty()) {
            char buf[8];
            std::snprintf(buf, sizeof(buf), "0x%02X",
                          unsigned(uint8_t(in.data()[0])));
            pbmsg::FieldNode* first = root->add_children();
            first->set_name("FirstByte");
            first->set_value(buf);
            first->set_rel_start(0);
            first->set_rel_len(1);
        }
        if (!resp.SerializeToString(response)) {
            *error = "ParseResponse serialize failed";
            return false;
        }
        return true;
    }
};

class EchoParserPlugin : public bplc_plugin::IPlugin,
                         public bplc_plugin::IProtocolParserPlugin {
public:
    std::string id() const override { return "echo-parser"; }
    std::string display_name() const override { return "ECHO 示例插件"; }
    std::string version() const override { return "1.0.0"; }
    std::string description() const override {
        return "示例协议解析器插件,验证插件系统全链路";
    }
    std::string author() const override { return "BPLC Team"; }
    bool initialize() override { return true; }
    void shutdown() override {}
    void* query_interface(bplc_plugin::InterfaceKind kind) override {
        if (kind == bplc_plugin::InterfaceKind::Parser)
            return static_cast<bplc_plugin::IProtocolParserPlugin*>(this);
        return nullptr;
    }
    std::string protocol_id() const override { return "ECHO_2024"; }
    bplc_plugin::IParserInstance* create_parser() override {
        return new EchoParser();
    }
};

}  // namespace

BPLC_PLUGIN_EXPORT bplc_plugin::IPlugin* bplc_create_plugin() {
    return new EchoParserPlugin();
}
BPLC_PLUGIN_EXPORT void bplc_destroy_plugin(bplc_plugin::IPlugin* p) {
    delete p;
}
