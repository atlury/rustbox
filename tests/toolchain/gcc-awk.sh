#!/bin/bash
# GCC config.status uses two AC_SUBST_FILE inputs outside ARGV.
set -eu
# Libtool asks awk to run cat through a shell. Expand just the declared
# Debian loader include directly in Bash, without passing data to a shell.
if [[ $# == 1 && $1 == '/^include / { system(sprintf("cd /etc; cat %s 2>/dev/null", $2)); skip = 1; } { if (!skip) print $0; skip = 0; }' ]]; then
    shopt -s nullglob
    while IFS= read -r line || [[ -n $line ]]; do
        case $line in
            'include /etc/ld.so.conf.d/*.conf')
                for f in /etc/ld.so.conf.d/*.conf; do "$RUSTBOX_GCC_BIN/cat" "$f"; done ;;
            'include '*) echo 'awk: unsupported loader include' >&2; exit 1 ;;
            *) printf '%s\n' "$line" ;;
        esac
    done
    exit 0
fi
# Use the staged Awk's in-process C-locale sort for this exact GCC release.
if [[ ${1:-} == -f && ${2:-} == */opt-gather.awk && -n ${RUSTBOX_GATHER:-} ]]; then
    set -- -f "$RUSTBOX_GATHER" "${@:3}"
fi
extra=()
if [[ -f Make-hooks && -f option-includes.mk ]]; then
    extra=(--input Make-hooks --input option-includes.mk)
fi
exec "$RUSTBOX_GCC_BIN/awk" "${extra[@]}" "$@"
