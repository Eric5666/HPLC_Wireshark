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
# 注意:
# - 系统库不打进包:按 AppImage excludelist 剔除 glibc 全家、GL、X11/xcb、
#   fontconfig/freetype、dbus/glib 等,由目标系统提供;否则换个发行版就
#   可能启动即崩(系统 ld-linux 加载包里的 libc),打包的 libGL 还会绕开
#   显卡驱动。Qt 自身的库保留。
# - glibc 下限:在 ubuntu-24.04 上构建,只能在同等或更新的发行版上跑;
#   要兼容 22.04 需换更老的构建镜像(构建流程目前仍为 ubuntu-24.04)。
# - 内置更新仍走 tar.gz:update.json 的 Linux 地址是压缩包,镜像用户点
#   更新拿到的是压缩包;发版说明里要写清楚,镜像目前只作手动下载。
#
# 依赖: appimagetool(缺失时自动下载 1.9.1 发布版并校验 sha256;可用
# APPIMAGETOOL_BIN 指定现成的,或 APPIMAGETOOL_URL 覆盖下载地址)。
# 其余构建依赖与 package_linux.sh 相同。
set -e
cd "$(dirname "$0")/.."
VER="${1:-1.0.1}"
ARCH="${ARCH:-$(uname -m)}"
# SKIP_BUILD=1:跳过第 1 步构建,复用现成的 AppDir(构建流程先跑
# package_linux.sh 打好 tar.gz 再调本脚本时用;避免重编一遍,符号包与
# 镜像同一次构建产物一致,崩溃才能符号化)。
if [ -z "$SKIP_BUILD" ]; then
echo "== 1/3 构建 AppDir(复用 Linux 打包脚本,只做到 AppDir,不打 tar.gz)"
APPDIR_ONLY=1 bash scripts/package_linux.sh "$VER"
else
echo "== 1/3 跳过构建,复用现成 AppDir(SKIP_BUILD=1)"
[ -x AppDir/usr/bin/BPLC_STA_Monitor ] || { echo "错误: SKIP_BUILD=1 但 AppDir 未就绪(缺 AppDir/usr/bin/BPLC_STA_Monitor),请先跑 package_linux.sh" >&2; exit 1; }
fi

echo "== 2/3 补 AppImage 所需文件(AppRun/桌面文件/图标)"
cat > AppDir/AppRun <<'EOF'
#!/usr/bin/env bash
# AppImage 入口:设置库路径与 Qt 插件路径后启动主程序
HERE="$(cd "$(dirname "$0")" && pwd)"
export LD_LIBRARY_PATH="$HERE/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export QT_PLUGIN_PATH="$HERE/usr/lib/qt6/plugins"
exec "$HERE/usr/bin/BPLC_STA_Monitor" "$@"
EOF
chmod +x AppDir/AppRun
# 系统库不打进包(AppImage excludelist,2026-12-09 版,另加 dbus/glib):
# glibc 全家、libstdc++/libgcc_s、GL、X11/xcb、fontconfig/freetype、
# dbus/glib 由目标系统提供。Qt 自身的库不在此列,保留。
for lib in ld-linux.so.2 ld-linux-x86-64.so.2 libanl.so.1 libBrokenLocale.so.1 \
    libcidn.so.1 libc.so.6 libdl.so.2 libm.so.6 libmvec.so.1 \
    libnss_compat.so.2 libnss_dns.so.2 libnss_files.so.2 libnss_hesiod.so.2 \
    libnss_nisplus.so.2 libnss_nis.so.2 libpthread.so.0 libresolv.so.2 \
    librt.so.1 libthread_db.so.1 libutil.so.1 libstdc++.so.6 libGL.so.1 \
    libEGL.so.1 libGLdispatch.so.0 libGLX.so.0 libOpenGL.so.0 libdrm.so.2 \
    libglapi.so.0 libgbm.so.1 libxcb.so.1 libX11.so.6 libX11-xcb.so.1 \
    libwayland-client.so.0 libasound.so.2 libfontconfig.so.1 libfreetype.so.6 \
    libharfbuzz.so.0 libcom_err.so.2 libexpat.so.1 libgcc_s.so.1 \
    libgpg-error.so.0 libICE.so.6 libSM.so.6 libusb-1.0.so.0 libuuid.so.1 \
    libz.so.1 libjack.so.0 libpipewire-0.3.so.0 libxcb-dri3.so.0 \
    libxcb-dri2.so.0 libfribidi.so.0 libgmp.so.10 libdbus-1.so.3 \
    libglib-2.0.so.0 libgobject-2.0.so.0; do
    rm -f "AppDir/usr/lib/$lib"
done
# 自检:Qt 主库必须还在,系统库必须已剔除
[ -f AppDir/usr/lib/libQt6Core.so.6 ] || { echo "错误: 剔除系统库后 Qt 主库丢失" >&2; exit 1; }
for lib in libc.so.6 libstdc++.so.6 libGL.so.1 libX11.so.6 libdbus-1.so.3; do
    [ ! -e "AppDir/usr/lib/$lib" ] || { echo "错误: 系统库 $lib 未剔除" >&2; exit 1; }
done
echo "系统库已按 excludelist 剔除,剩余 $(ls AppDir/usr/lib/*.so* 2>/dev/null | wc -l) 个库"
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
# 钉住 1.9.1 发布版(不用 continuous 浮动版),默认下载地址验 sha256。
APPIMAGETOOL_VER="1.9.1"
case "$ARCH" in
    x86_64) APPIMAGETOOL_SHA256="ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0" ;;
    aarch64) APPIMAGETOOL_SHA256="f0837e7448a0c1e4e650a93bb3e85802546e60654ef287576f46c71c126a9158" ;;
    *) APPIMAGETOOL_SHA256="" ;;
esac
APPIMAGETOOL="${APPIMAGETOOL_BIN:-3rdparty/appimagetool/appimagetool-${ARCH}.AppImage}"
if [ ! -x "$APPIMAGETOOL" ]; then
    mkdir -p 3rdparty/appimagetool
    URL="${APPIMAGETOOL_URL:-https://github.com/AppImage/appimagetool/releases/download/${APPIMAGETOOL_VER}/appimagetool-${ARCH}.AppImage}"
    echo "下载 appimagetool ${APPIMAGETOOL_VER}: $URL"
    curl -L --fail -o "$APPIMAGETOOL" "$URL"
    chmod +x "$APPIMAGETOOL"
    # 仅默认下载地址验 sha256(指定 APPIMAGETOOL_URL 时来源未知,不验)
    if [ -z "$APPIMAGETOOL_URL" ] && [ -n "$APPIMAGETOOL_SHA256" ]; then
        echo "$APPIMAGETOOL_SHA256  $APPIMAGETOOL" | sha256sum -c - || { echo "错误: appimagetool sha256 校验失败" >&2; exit 1; }
    fi
fi
mkdir -p dist
OUT="dist/BPLC_STA_Monitor_v${VER}_linux_${ARCH}.AppImage"
# --appimage-extract-and-run:无 FUSE 的环境(容器/CI)也能跑 appimagetool 本身
ARCH="$ARCH" "$APPIMAGETOOL" --appimage-extract-and-run AppDir "$OUT"
ls -la "$OUT"
echo "DONE: $OUT"
