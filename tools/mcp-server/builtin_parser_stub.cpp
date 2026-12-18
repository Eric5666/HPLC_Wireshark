/// @file builtin_parser_stub.cpp
/// @brief 无注册表目标的 make_builtin_parser_by_id 空实现
/// @details 本目标是无界面小工具(QT -= gui),刻意不链接
///          protocolfactory(其头文件链带 Widgets),也没有各协议
///          provider 的静态自注册,进程内根本不存在协议注册表。
///          NW_2026 解析器构造时经 make_builtin_parser_by_id 取
///          BPLC 委托解析器(只取内置层);在此返回 nullptr 是
///          如实回答"无注册表",委托随即走其既有回退,直接构造
///          内置 NW_2021_Parser——无插件环境下这正是正确行为。
///          若本目标将来链接真实注册表,须删本文件:与
///          protocolfactory.cpp 的同名定义重复,链接期会强制二选一。
#include "iprotocolparser.h"

#include <QString>
#include <memory>

std::unique_ptr<IProtocolParser> make_builtin_parser_by_id(const QString& /*protocol_id*/) {
    return nullptr;
}
