#!/bin/bash
# Build this case with qmake in shadow build dirs under ./build/.
# Usage: ./build.sh
set -e
cd "$(dirname "$0")"
# qmake 查找顺序: $QMAKE → $QT_ROOT/bin/qmake → PATH 上的 qmake → 默认 $HOME/qt/6.11.3/gcc_64
QT="${QT_ROOT:-$HOME/qt/6.11.3/gcc_64}"
QMAKE="${QMAKE:-}"
[ -z "$QMAKE" ] && [ -x "$QT/bin/qmake" ] && QMAKE="$QT/bin/qmake"
[ -z "$QMAKE" ] && QMAKE="$(command -v qmake || command -v qmake6 || true)"
[ -n "$QMAKE" ] || { echo "qmake not found: set QMAKE= or QT_ROOT= or put qmake on PATH" >&2; exit 1; }
for pro in gw2026_multi_crc_probe.pro; do
  name="$(basename "$pro" .pro)"
  mkdir -p "build/$name"
  (cd "build/$name" && "$QMAKE" "../../$pro" && make)
  echo "built build/$name/"
done
