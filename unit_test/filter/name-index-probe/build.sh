#!/bin/bash
set -e
cd "$(dirname "$0")"
REPO_ROOT="$(cd ../../.. && pwd)"
QT="${QT_ROOT:-${QT:-$HOME/qt/6.11.3/gcc_64}}"
[ -d "$QT" ] || QT="$HOME/qt/6.11.2/gcc_64"
mkdir -p build
g++ -std=c++17 -fPIC -I"$REPO_ROOT/src/common" -I"$QT/include" -I"$QT/include/QtCore" \
  name_index_probe.cpp "$REPO_ROOT/src/common/name_index.cpp" "$REPO_ROOT/src/common/i18n.cpp" \
  -L"$QT/lib" -Wl,-rpath,"$QT/lib" -lQt6Core -o build/name_index_probe
echo "built build/name_index_probe"
