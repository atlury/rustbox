#!/usr/bin/env bash
# Linux image builder. All writes stay inside a new work directory.
set -euo pipefail
root=$(realpath "${1:?root with zpk and in-tree PID 1}")
probe=$(realpath "${2:?native guest probe}")
packages=$(realpath "${3:?text package fixtures}")
work=${4:?new work directory}
shell=$(realpath "${5:?guest-shell.sh output}")
test -x "$shell/usr/bin/sh"
test -x "$root/usr/bin/zpk"
test -x "$root/sbin/init"
mkdir "$work"
cd "$work"
cp -a "$root" tree
cp -a "$shell/." tree/
ln -s usr/bin tree/bin
mkdir -p tree/{dev,etc,proc,sys,tmp,run}
cp "$probe" tree/usr/bin/probe
cp -R "$packages" tree/packages
touch tree/persistent-test
cat >tree/etc/init.toml <<'EOF'
[system]
boot_mode = "sys"
[[service]]
name = "persistence"
exec = "/usr/bin/probe"
runlevel = "boot"
oneshot = true
EOF
truncate -s 64M root.ext4
mke2fs -q -t ext4 -F -b 4096 -m 0 -d tree root.ext4
e2fsck -fn root.ext4
