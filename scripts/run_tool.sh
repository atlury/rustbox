#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
tool_image=${RUSTBOX_TOOL_IMAGE:-rustbox-tools:2026-11-19}
vol_arg1=
vol_arg2=
vol_arg3=
vol_arg4=
if [ "${1:-}" = "--multicall-test-volume" ]; then
    volume=$2
    shift 2
    vol_arg1=--mount
    vol_arg2="type=volume,src=$volume,dst=/rustbox-test-elf,readonly"
    vol_arg3=--env
    vol_arg4="RUSTBOX_TEST_ELF=/rustbox-test-elf/rustbox"
elif [ -n "${RUSTBOX_TEST_ELF:-}" ]; then
    vol_arg3=--env
    vol_arg4="RUSTBOX_TEST_ELF=$RUSTBOX_TEST_ELF"
fi

if docker run --rm --platform linux/amd64 --volume "$root:/work:ro" "$tool_image" true </dev/null >/dev/null 2>&1; then
    exec docker run --rm \
      --platform linux/amd64 \
      --interactive \
      ${vol_arg1:+"$vol_arg1" "$vol_arg2"} ${vol_arg3:+"$vol_arg3" "$vol_arg4"} \
      --volume "$root:/work" \
      --volume rustbox-coreutils-source-9.12:/rustbox-source:ro \
      --volume rustbox-coreutils-9.12:/rustbox-coreutils \
      --volume rustbox-util-linux-source-2.42.4:/rustbox-util-linux-source:ro \
      --volume rustbox-util-linux-2.42.4:/rustbox-util-linux \
      --volume rustbox-m4-1.4.21:/rustbox-m4 \
      --volume rustbox-pkgconf-3.0.11:/rustbox-pkgconf \
      --volume rustbox-file-5.48:/rustbox-file \
      --volume rustbox-patch-2.8:/rustbox-patch \
      --volume rustbox-sed-4.10:/rustbox-sed \
      --volume rustbox-diffutils-3.12:/rustbox-diffutils \
      --volume rustbox-grep-3.12:/rustbox-grep \
      --volume rustbox-bc-1.08.2:/rustbox-bc \
      --volume rustbox-attr-2.6.0:/rustbox-attr \
      --volume rustbox-acl-2.4.0:/rustbox-acl \
      --volume rustbox-lz4-1.11.1:/rustbox-lz4 \
      --volume rustbox-gzip-1.14:/rustbox-gzip \
      --volume rustbox-less-710:/rustbox-less \
      --volume rustbox-xz-5.8.4:/rustbox-xz \
      --volume rustbox-zstd-1.5.7:/rustbox-zstd \
      --volume rustbox-tar-1.35:/rustbox-tar \
      --volume rustbox-ncurses-6.6:/rustbox-ncurses \
      --volume rustbox-findutils-4.10.0:/rustbox-findutils \
      --volume rustbox-gawk-5.4.0:/rustbox-gawk \
      --volume rustbox-flex-2.6.4:/rustbox-flex \
      --volume rustbox-bison-3.8.2:/rustbox-bison \
      --volume rustbox-curl-8.23.0:/rustbox-curl \
      --volume rustbox-inetutils-2.8:/rustbox-inetutils \
      --volume rustbox-kmod-34.3:/rustbox-kmod \
      --volume rustbox-procps-ng-4.0.7:/rustbox-procps \
      --volume rustbox-shadow-4.20.4:/rustbox-shadow \
      --volume rustbox-iproute2-7.3.0:/rustbox-iproute2 \
      --volume rustbox-e2fsprogs-1.47.4:/rustbox-e2fsprogs \
      --workdir /work \
      "$tool_image" "$@"
fi

# Fallback when host VirtioFS bind-mount is disconnected: use named volume rustbox-work-sync.
sync_vol=${RUSTBOX_WORK_SYNC_VOLUME:-rustbox-work-sync}
docker volume create "$sync_vol" </dev/null >/dev/null

if ! docker run --rm --platform linux/amd64 --volume "$sync_vol:/work" "$tool_image" test -f /work/.static-seeded-v1 </dev/null >/dev/null 2>&1; then
    (
        cd "$root"
        COPYFILE_DISABLE=1 tar -cf - \
            build/gawk-5.4.0-hybrid/c-residue \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-01-stable/target/release/libcoreutils_small_01_reachable.a \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-02-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-03-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-04-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-05-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-12-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-13-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-17-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-18-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-20-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-21-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-22-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-23-stable/target/release \
            work/analysis/coreutils-9.12/translations/c2rust-0.22.1/true-false-stable/target/release \
            work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1 \
            work/analysis/pkgconf-3.0.11/translations/c2rust-0.22.1 \
            work/analysis/curl-8.23.0/oracle \
            work/analysis/rustbox-multicall-dispatch.json \
            work/analysis/bison-3.8.2/oracle/gcc-root \
            work/analysis/less-710/normalized \
            work/analysis/lz4-1.11.1/normalized \
            work/analysis/ncurses-6.6/normalized/gcc-root \
            work/analysis/tar-1.35/normalized/clang-root \
            work/analysis/xz-5.8.4/normalized/c2rust-source \
            work/analysis/xz-5.8.4/normalized/clang-root \
            work/upstream/bison-3.8.2 \
            work/upstream/e2fsprogs-1.47.4 \
            | docker run --rm -i --platform linux/amd64 --volume "$sync_vol:/work" "$tool_image" \
                sh -c 'tar -xf - -C /work && touch /work/.static-seeded-v1'
    )
fi

# Pre-sync workspace sources and scripts into volume (preserve /work/target and seeded archives)
sync_list=""
for p in Cargo.toml Cargo.lock README.md AGENTS.md src crates bridges tests scripts batches upstream evidence proofs/RustboxCore.lean proofs/RustboxCore proofs/CheckVectors.lean proofs/lakefile.lean proofs/lakefile.toml proofs/lean-toolchain work/tmp/candidate-elf; do
    if [ -e "$root/$p" ]; then
        sync_list="$sync_list $p"
    fi
done
# shellcheck disable=SC2086
(
    cd "$root"
    COPYFILE_DISABLE=1 tar -cf - $sync_list \
        | docker run --rm -i --platform linux/amd64 --volume "$sync_vol:/work" "$tool_image" \
            sh -c 'rm -rf /work/src /work/crates /work/bridges /work/tests /work/scripts /work/batches /work/proofs && tar -xf - -C /work'
)

set +e
docker run --rm \
  --platform linux/amd64 \
  --interactive \
  ${vol_arg1:+"$vol_arg1" "$vol_arg2"} ${vol_arg3:+"$vol_arg3" "$vol_arg4"} \
  --volume "$sync_vol:/work" \
  --volume rustbox-coreutils-source-9.12:/rustbox-source:ro \
  --volume rustbox-coreutils-9.12:/rustbox-coreutils \
  --volume rustbox-util-linux-source-2.42.4:/rustbox-util-linux-source:ro \
  --volume rustbox-util-linux-2.42.4:/rustbox-util-linux \
  --volume rustbox-m4-1.4.21:/rustbox-m4 \
  --volume rustbox-pkgconf-3.0.11:/rustbox-pkgconf \
  --volume rustbox-file-5.48:/rustbox-file \
  --volume rustbox-patch-2.8:/rustbox-patch \
  --volume rustbox-sed-4.10:/rustbox-sed \
  --volume rustbox-diffutils-3.12:/rustbox-diffutils \
  --volume rustbox-grep-3.12:/rustbox-grep \
  --volume rustbox-bc-1.08.2:/rustbox-bc \
  --volume rustbox-attr-2.6.0:/rustbox-attr \
  --volume rustbox-acl-2.4.0:/rustbox-acl \
  --volume rustbox-lz4-1.11.1:/rustbox-lz4 \
  --volume rustbox-gzip-1.14:/rustbox-gzip \
  --volume rustbox-less-710:/rustbox-less \
  --volume rustbox-xz-5.8.4:/rustbox-xz \
  --volume rustbox-zstd-1.5.7:/rustbox-zstd \
  --volume rustbox-tar-1.35:/rustbox-tar \
  --volume rustbox-ncurses-6.6:/rustbox-ncurses \
  --volume rustbox-findutils-4.10.0:/rustbox-findutils \
  --volume rustbox-gawk-5.4.0:/rustbox-gawk \
  --volume rustbox-flex-2.6.4:/rustbox-flex \
  --volume rustbox-bison-3.8.2:/rustbox-bison \
  --volume rustbox-curl-8.23.0:/rustbox-curl \
  --volume rustbox-inetutils-2.8:/rustbox-inetutils \
  --volume rustbox-kmod-34.3:/rustbox-kmod \
  --volume rustbox-procps-ng-4.0.7:/rustbox-procps \
  --volume rustbox-shadow-4.20.4:/rustbox-shadow \
  --volume rustbox-iproute2-7.3.0:/rustbox-iproute2 \
  --volume rustbox-e2fsprogs-1.47.4:/rustbox-e2fsprogs \
  --workdir /work \
  "$tool_image" "$@"
rc=$?
set -e

# Post-sync evidence and multicall outputs back to host repo
docker run --rm --platform linux/amd64 --volume "$sync_vol:/work:ro" "$tool_image" \
    sh -c 'cd /work && existing=""; for p in evidence work/tmp/native-batches work/tmp/candidate-elf work/analysis/lz4-1.11.1/multicall work/analysis/gzip-1.14/multicall work/analysis/zstd-1.5.7/multicall work/analysis/xz-5.8.4/multicall work/analysis/flex-2.6.4/multicall work/analysis/bison-3.8.2/multicall; do [ -e "$p" ] && existing="$existing $p"; done; [ -n "$existing" ] && tar -cf - $existing' </dev/null \
    | tar -xf - -C "$root" 2>/dev/null || true

exit "$rc"

