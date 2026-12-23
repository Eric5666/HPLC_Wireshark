#!/usr/bin/env bash
# 插件 SDK 随包收集:把发布契约 .proto、plugin_api 头、开发指南与
# 示例源码拷到目标 sdk/ 目录。Linux 包(package_linux.sh,AppImage
# 复用其 AppDir)与 Windows 包(package_ci.sh / package.sh)共用,
# 保证三条打包路径的 SDK 内容一致。
# 用法: bash scripts/package_sdk.sh <目标 sdk 目录>
#
# 布局:
#   sdk/plugin_wire.proto   发布契约(唯一)
#   sdk/plugin_api/*.h      native 纯标准库头
#   sdk/docs/*.md           PLUGIN_SDK 开发指南 + PROTOBUF_IPC /
#                           HOST_API / MARKET 契约文档
#   sdk/examples/<示例>/    9 个示例插件源码(native 2 / js 3 / lua 4)
set -e
cd "$(dirname "$0")/.."
DEST="${1:?用法: package_sdk.sh <目标 sdk 目录>}"

rm -rf "$DEST"
mkdir -p "$DEST/plugin_api" "$DEST/docs" "$DEST/examples"

cp src/plugin/ipc/plugin_wire.proto "$DEST/"
cp src/plugin/plugin_api/*.h "$DEST/plugin_api/"
cp src/plugin/docs/PLUGIN_SDK.md src/plugin/docs/PROTOBUF_IPC.md \
   src/plugin/docs/HOST_API.md src/plugin/docs/MARKET.md "$DEST/docs/"
# 示例全量(源码+清单+.pro,合计约 184KB):.pro 是仓内构建文件,
# SDK 内独立构建命令见 PLUGIN_SDK.md §5。
cp -r src/plugin/examples/. "$DEST/examples/"

# 自检:件数与仓库源逐字节一致,漏拷/拷旧直接失败,不让残缺 SDK 流出去。
# 期望件数 = 1(.proto) + plugin_api 头 + 4(docs) + 示例文件。
exp=$((1 + $(ls src/plugin/plugin_api/*.h | wc -l) + 4 \
       + $(find src/plugin/examples -type f | wc -l)))
n=$(find "$DEST" -type f | wc -l)
if [ "$n" -ne "$exp" ]; then
    echo "错误: SDK 分发件应为 $exp 个, 实际 $n" >&2
    exit 1
fi
check() {  # check <仓库源> <包内路径>
    if ! cmp -s "$1" "$2"; then
        echo "错误: 打包 SDK 与仓库源不一致: $1 -> $2" >&2
        exit 1
    fi
}
check src/plugin/ipc/plugin_wire.proto "$DEST/plugin_wire.proto"
for f in src/plugin/plugin_api/*.h; do
    check "$f" "$DEST/plugin_api/$(basename "$f")"
done
for f in PLUGIN_SDK.md PROTOBUF_IPC.md HOST_API.md MARKET.md; do
    check "src/plugin/docs/$f" "$DEST/docs/$f"
done
(cd src/plugin/examples && find . -type f) | while read -r f; do
    check "src/plugin/examples/$f" "$DEST/examples/$f"
done
echo "SDK 分发件自检通过: $n 个($DEST)"
