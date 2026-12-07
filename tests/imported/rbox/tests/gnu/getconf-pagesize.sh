#!/bin/sh
# Minimal getconf fallback for Coreutils tests that only request PAGESIZE.
# SPDX-License-Identifier: GPL-3.0-or-later
case ${1:-} in
    PAGESIZE|PAGE_SIZE) printf '4096\n' ;;
    *) exit 1 ;;
esac
