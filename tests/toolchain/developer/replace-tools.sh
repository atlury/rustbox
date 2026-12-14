#!/bin/bash
# Reuse the collected binutils in a fresh private copy of a developer stage.
set -euo pipefail
export COPYFILE_DISABLE=1
src=${1:?developer stage}
tools=${2:?collected binutils}/tools
out=${3:?new stage}
target=$(<"$src/gcc-tools/target")
programs=(ar as ld nm objdump objcopy readelf strip)
for tool in "${programs[@]}"; do
    [[ -f $tools/$tool && ! -L $tools/$tool && -x $tools/$tool ]]
done
python3 -B "$(dirname "$0")/architecture.py" "$target" "$tools" "${programs[@]}"
mkdir "$out"
bsdtar -cf - -C "$src" root gcc-tools uapi.tar.gz | bsdtar xf - -C "$out"
for tool in "${programs[@]}"; do
    srcbin=$tools/$tool
    file=usr/local/bin/$tool
    dest=$out/root/$file
    [[ -f $dest && ! -L $dest ]]
    [[ ! $dest -ef $src/root/$file ]]
    # Keep every alias pointing to the same new inode.
    cat "$srcbin" >"$dest"
    cmp "$srcbin" "$dest"
    shasum -a 256 "$srcbin" | awk -v path="$tool" '{print $1 "  " path}'
done >"$out/gcc-tools/binutils.sha256"
for t in as ld; do
    [[ $out/root/usr/local/$target/bin/$t -ef $out/root/usr/bin/$t ]]
done
bsdtar --uid 0 --gid 0 -czf "$out/developer.tar.gz" -C "$out/root" . "@$(cd "$out" && pwd)/uapi.tar.gz"
