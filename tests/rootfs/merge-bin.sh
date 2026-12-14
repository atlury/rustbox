# Merge only the early-boot aliases in a fresh copy of a Rustbox stage.
rustbox_merge_bin() (
    cd "$1" || exit 1
    if [[ -d bin && ! -L bin ]]; then
        for tool in mount umount; do
            [[ $(readlink "bin/$tool") == ../usr/bin/rustbox-primitives &&
               $(readlink "usr/bin/$tool") == rustbox-primitives ]] || exit 1
        done
        rm bin/mount bin/umount
        rmdir bin || exit 1
    fi
    ln -s usr/bin bin
)
