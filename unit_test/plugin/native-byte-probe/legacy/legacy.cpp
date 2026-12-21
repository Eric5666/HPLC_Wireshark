/// @file legacy.cpp
/// @brief 旧架构插件替身:无 bplc_create_plugin 工厂符号
/// @details 探针断言宿主明确拒绝并写明原因,不静默尝试旧路径。
extern "C" int legacy_dummy_export() { return 42; }
