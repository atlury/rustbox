#!/bin/sh
# Translate the archived multicall interface to the selected stage.
cmd=$1
shift
bin=${0%/*}/bin
export PATH="$bin:/shell"
# Keep signal and pipe ownership with the streaming tests.
case "$cmd" in dd|cut) exec "$bin/$cmd" "$@" ;; esac
exec /usr/bin/timeout -k 1 5 "$bin/$cmd" "$@"
