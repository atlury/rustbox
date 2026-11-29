#!/bin/sh
# Preserve GCC LTO while giving each translation unit a repeatable symbol seed.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
for input do
    case "$input" in
        *.c) exec gcc "-frandom-seed=$input" "$@" ;;
    esac
done
exec gcc "$@"
