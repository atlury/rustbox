#!/usr/bin/env bash
# Linux image builder. All writes stay inside a new work directory.
set -euo pipefail
source "$(dirname "$0")/merge-bin.sh"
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
rustbox_merge_bin tree
mkdir -p tree/{dev,etc,proc,sys,tmp,run}
cp "$probe" tree/usr/bin/probe
cp -R "$packages" tree/packages
touch tree/persistent-test
if [[ ${RUSTBOX_TEST_OVERRIDE:-0} == 1 ]]; then touch tree/expect-override; fi
if [[ ${RUSTBOX_TEST_REPOSITORY:-} == 1 || ${RUSTBOX_TEST_REPOSITORY:-} == reboot ]]; then touch tree/test-repository; fi
mkdir -p tree/{etc,usr/lib}/sysusers.d
echo 'u masked 202' >tree/usr/lib/sysusers.d/fixture.conf
cat >tree/etc/sysusers.d/fixture.conf <<'EOF'
m rbworker builders
g builders 100
g rbworker 410
u rbworker 411 "Build worker" / /bin/false
u rblog -
EOF
cat >tree/etc/init.toml <<'EOF'
[system]
boot_mode = "sys"
[[service]]
name = "service-account"
exec = "/usr/bin/probe identity"
runlevel = "boot"
user = "rbworker"
oneshot = true

[[service]]
name = "persistence"
depends = ["service-account"]
exec = "/usr/bin/probe"
runlevel = "boot"
oneshot = true
EOF
if [[ ${RUSTBOX_TEST_RECOVERY:-0} == 1 ]]; then
    touch tree/expect-recovery
    cat >>tree/etc/init.toml <<'EOF'
[[service]]
name = "recovery"
exec = "/usr/bin/probe recover"
user = "rbworker"
runlevel = "boot"
restart = "on-failure"
restart_delay = 1
restart_max_delay = 1
EOF
fi
truncate -s 64M root.ext4
mke2fs -q -t ext4 -F -b 4096 -m 0 -d tree root.ext4
e2fsck -fn root.ext4
