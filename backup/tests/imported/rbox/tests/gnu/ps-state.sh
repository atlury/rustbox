#!/bin/sh
# Minimal procfs-backed ps interface required by GNU tail's overlay test.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu

if [ "$#" -eq 4 ] && [ "$1" = -o ] && [ "$2" = state= ] && [ "$3" = -p ]; then
    case $4 in *[!0-9]*|'') exit 1;; esac
    sed -n '/^State:[[:space:]]*\([[:alpha:]]\).*/s//\1/p' "/proc/$4/status"
    exit
fi

echo "ps-state: unsupported test invocation" >&2
exit 2
