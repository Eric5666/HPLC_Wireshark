# native-byte-probe

统一 protobuf 阶段 2:native 字节接口探针。NativeBackend 直连断言
全接口夹具 parse/feed/bus/激活/重置/图形字节往返、无 abi 与 abi
布局指纹不符均可加载、旧架构库(无 `bplc_create_plugin` 工厂符号)
明确拒绝、示例 echo_parser/cpp_coverage 字节接口可加载。
