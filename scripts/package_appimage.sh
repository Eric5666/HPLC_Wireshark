#!/usr/bin/env bash
# Linux AppImage 打包:在 package_linux.sh 的 AppDir 基础上加 AppRun/桌面文件/
# 图标,用 appimagetool 打包成单个镜像文件。
# 用法: bash scripts/package_appimage.sh [版本号,默认 1.0.1]
#
# 产物: dist/BPLC_STA_Monitor_v<VER>_linux_<arch>.AppImage(arch = uname -m,
# 如 x86_64 / aarch64,可用 ARCH= 覆盖)
# 双击运行(需可执行权限);无 FUSE 的环境用 --appimage-extract-and-run 运行,
# 或 --appimage-extract 解开后跑 AppRun。
#
# 依赖: appimagetool(缺失时自动下载;可用 APPIMAGETOOL_BIN 指定现成的,
# 或 APPIMAGETOOL_URL 覆盖下载地址)。其余构建依赖与 package_linux.sh 相同。
set -e
cd "$(dirname "$0")/.."
VER="${1:-1.0.1}"
ARCH="${ARCH:-$(uname -m)}"

echo "== 1/3 构建 AppDir(复用 Linux 打包脚本,只做到 AppDir,不打 tar.gz)"
APPDIR_ONLY=1 bash scripts/package_linux.sh "$VER"

echo "== 2/3 补 AppImage 所需文件(AppRun/桌面文件/图标)"
cat > AppDir/AppRun <<'EOF'
#!/usr/bin/env bash
# AppImage 入口:设置库路径与 Qt 插件路径后启动主程序
HERE="$(cd "$(dirname "$0")" && pwd)"
export LD_LIBRARY_PATH="$HERE/usr/lib:$LD_LIBRARY_PATH"
export QT_PLUGIN_PATH="$HERE/usr/lib/qt6/plugins"
exec "$HERE/usr/bin/BPLC_STA_Monitor" "$@"
EOF
chmod +x AppDir/AppRun
# 桌面文件与图标:图标名须与桌面文件 Icon 字段一致
cp scripts/io.github.aron566.BPLC_STA_Monitor.desktop AppDir/io.github.aron566.BPLC_STA_Monitor.desktop
mkdir -p AppDir/usr/share/icons/hicolor/256x256/apps
cp icons/app.png AppDir/BPLC_STA_Monitor.png
cp icons/app.png AppDir/usr/share/icons/hicolor/256x256/apps/BPLC_STA_Monitor.png
# 桌面文件同时放进 usr/share/applications:元数据校验工具按应用商店
# 规矩在那里找桌面文件,只放镜像根目录会报 desktop-file-not-found。
mkdir -p AppDir/usr/share/applications
cp scripts/io.github.aron566.BPLC_STA_Monitor.desktop AppDir/usr/share/applications/io.github.aron566.BPLC_STA_Monitor.desktop
# 应用商店元数据(缺它打包工具会报 upstream metadata 缺失警告):
# 标识须与桌面文件名一致,文件放在 usr/share/metainfo 下。
# 打包工具只认 .appdata.xml 后缀,应用商店两种后缀都认,同一份源文件
# 拷两份名字,两边都不得罪。
mkdir -p AppDir/usr/share/metainfo
cp scripts/BPLC_STA_Monitor.metainfo.xml AppDir/usr/share/metainfo/io.github.aron566.BPLC_STA_Monitor.metainfo.xml
cp scripts/BPLC_STA_Monitor.metainfo.xml AppDir/usr/share/metainfo/io.github.aron566.BPLC_STA_Monitor.appdata.xml
# 校验:桌面文件与图标缺一不可,否则 appimagetool 报错退出
[ -f AppDir/io.github.aron566.BPLC_STA_Monitor.desktop ] || { echo "错误: 桌面文件缺失" >&2; exit 1; }
[ -f AppDir/usr/share/applications/io.github.aron566.BPLC_STA_Monitor.desktop ] || { echo "错误: 桌面文件缺失" >&2; exit 1; }
[ -f AppDir/BPLC_STA_Monitor.png ] || { echo "错误: 图标缺失" >&2; exit 1; }
[ -f AppDir/usr/share/metainfo/io.github.aron566.BPLC_STA_Monitor.metainfo.xml ] || { echo "错误: 元数据文件缺失" >&2; exit 1; }
[ -f AppDir/usr/share/metainfo/io.github.aron566.BPLC_STA_Monitor.appdata.xml ] || { echo "错误: 元数据文件缺失" >&2; exit 1; }
[ -x AppDir/AppRun ] || { echo "错误: AppRun 缺失或不可执行" >&2; exit 1; }
# 桌面文件快速校验(有 desktop-file-validate 时用,没有就跳过)
if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate AppDir/io.github.aron566.BPLC_STA_Monitor.desktop
fi
# 元数据格式校验(有 appstreamcli 时用,没有就跳过)
if command -v appstreamcli >/dev/null 2>&1; then
    appstreamcli validate AppDir/usr/share/metainfo/io.github.aron566.BPLC_STA_Monitor.metainfo.xml
fi
echo "AppRun/桌面文件/图标/元数据就绪"

echo "== 3/3 appimagetool 打包"
# 找 appimagetool:环境变量指定 > 3rdparty 缓存 > 自动下载
APPIMAGETOOL="${APPIMAGETOOL_BIN:-3rdparty/appimagetool/appimagetool-${ARCH}.AppImage}"
if [ ! -x "$APPIMAGETOOL" ]; then
    mkdir -p 3rdparty/appimagetool
    URL="${APPIMAGETOOL_URL:-https://github.com/AppImage/appimagetool/releases/download/continuous/appimagetool-${ARCH}.AppImage}"
    echo "下载 appimagetool: $URL"
    curl -L --fail -o "$APPIMAGETOOL" "$URL"
    chmod +x "$APPIMAGETOOL"
fi
mkdir -p dist
OUT="dist/BPLC_STA_Monitor_v${VER}_linux_${ARCH}.AppImage"
# --appimage-extract-and-run:无 FUSE 的环境(容器/CI)也能跑 appimagetool 本身
ARCH="$ARCH" "$APPIMAGETOOL" --appimage-extract-and-run AppDir "$OUT"
ls -la "$OUT"
echo "DONE: $OUT"
