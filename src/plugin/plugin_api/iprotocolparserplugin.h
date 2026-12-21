/// @file iprotocolparserplugin.h
/// @brief 协议解析器插件接口(字节传参,纯标准库)
/// @details 请求/响应均为 plugin_wire.proto 的 protobuf 字节:
///          parse() 入参是 ParseRequest 序列化字节,出参 resp 填
///          ParseResponse 序列化字节(seq 须回填请求值,msdu_state
///          回传更新后的重组状态)。插件用发布 .proto 生成的代码
///          编解码,宿主不传任何 C++ 结构体。
#ifndef BPLC_IPROTOCOLPARSERPLUGIN_H
#define BPLC_IPROTOCOLPARSERPLUGIN_H

#include "iplugin.h"

namespace bplc_plugin {

/// @brief 解析器实例(create_parser 每次返回独立实例,调用方拥有)
class IParserInstance {
public:
    virtual ~IParserInstance() = default;
    /// @brief 解析一帧。
    /// @param request ParseRequest protobuf 字节
    /// @param response 出参:ParseResponse protobuf 字节
    /// @param error 出参:失败原因(返回 false 时填)
    /// @return false=解析失败(宿主按插件错误处理;正常拒帧应在
    ///         ParseResponse.result.accept=false 里表达)
    virtual bool parse(const uint8_t* request, size_t request_len,
                       std::string* response, std::string* error) = 0;
};

/// @brief 协议解析器能力接口(query_interface(InterfaceKind::Parser))
class IProtocolParserPlugin {
public:
    virtual ~IProtocolParserPlugin() = default;
    /// @brief 协议唯一标识(大写,如 "MYPROTO_2024")
    virtual std::string protocol_id() const = 0;
    /// @brief 创建解析器实例(调用方拥有所有权,delete 释放)
    virtual IParserInstance* create_parser() = 0;
};

}  // namespace bplc_plugin

#endif  // BPLC_IPROTOCOLPARSERPLUGIN_H
