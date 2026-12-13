#!/bin/bash
# Declare only the extra operands used by the glibc 2.39 generators.
set -eu
extra=()
for arg do
    case "$arg" in
        buildroot=*) out=${arg#buildroot=} ;;
        defsfile=*) defs=${arg#defsfile=} ;;
        */gen-sorted.awk) extra=(--build-root .) ;;
        */versions.awk)
            [[ "$out" == "$RUSTBOX_GLIBC_OBJ/" && "$defs" == "$out"Versions.all ]] || exit 2
            extra=(--input "$defs")
            for f in Versions.tmp first-versions.h ldbl-compat-choose.h \
                {ld,libBrokenLocale,libanl,libc,libc_malloc_debug,libdl,libm,libmvec,libnsl,libnss_compat,libnss_db,libnss_dns,libnss_files,libnss_hesiod,libpthread,libresolv,librt,libthread_db,libutil}.map; do
                extra+=(--generate "$out$f")
            done ;;
    esac
done
exec "$RUSTBOX_GLIBC_BIN/awk" "${extra[@]}" "$@"
