#!/bin/bash
# On the target Linux builder, stage its Bash and runtime for the hook test.
set -euo pipefail
dest=${1:?new guest shell directory}
mkdir "$dest"
mkdir -p "$dest/usr/bin"
cp -L /bin/bash "$dest/usr/bin/bash"
ln -s bash "$dest/usr/bin/sh"
ldd /bin/bash | awk '{for (i=1;i<=NF;i++) if ($i ~ /^\//) print $i}' |
while read -r lib; do
    mkdir -p "$dest${lib%/*}"
    cp -L "$lib" "$dest$lib"
done
