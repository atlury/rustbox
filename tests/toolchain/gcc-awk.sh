#!/bin/bash
# GCC config.status uses two AC_SUBST_FILE inputs outside ARGV.
set -eu
extra=()
if [[ -f Make-hooks && -f option-includes.mk ]]; then
    extra=(--input Make-hooks --input option-includes.mk)
fi
exec "$RUSTBOX_GCC_BIN/awk" "${extra[@]}" "$@"
