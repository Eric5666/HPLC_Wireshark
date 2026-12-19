#!/bin/bash
set -e
cd "$(dirname "$0")"
QT="${QT_ROOT:-${QT:-$HOME/qt/6.11.3/gcc_64}}"
[ -d "$QT" ] || QT="$HOME/qt/6.11.2/gcc_64"
mkdir -p build
(cd build && "$QT/bin/qmake" ../name_vocab_probe.pro CONFIG+=release CONFIG-=debug && make -j"${JOBS:-4}")
echo "built build/name_vocab_probe"
