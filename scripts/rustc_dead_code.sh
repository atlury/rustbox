#!/bin/sh
# SPDX-License-Identifier: 0BSD
# Preserve Cargo's compiler and flags. Only library invocations need dead-code diagnostics.
for arg do
    case "$arg" in
        lib.rs|*/lib.rs)
            set -- "$@" -A warnings --force-warn dead_code
            break ;;
    esac
done
if [ -n "${RUSTBOX_PRIOR_WORKSPACE_WRAPPER:-}" ]; then
    exec "$RUSTBOX_PRIOR_WORKSPACE_WRAPPER" "$@"
fi
exec "$@"
