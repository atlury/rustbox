#!/bin/sh
# Run in the same guest as run.sh. Some archived properties skip a failed encoder.
set -eu
qa=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export RBOX_PATH="$work/dispatch" PROPTEST_CASES=32 PROPTEST_RNG_SEED=20261215 PROPTEST_MAX_SHRINK_ITERS=12
cat > "$RBOX_PATH" <<'DRIVER'
#!/bin/sh
name=$1
shift
"$STAGE/$name" "$@" || { rc=$?; echo "$name $rc" >>"$RBOX_PATH.errors"; exit "$rc"; }
DRIVER
chmod +x "$RBOX_PATH"
failed=0
for STAGE in "$2" "$3"; do
    export STAGE
    echo "BEGIN $STAGE"
    python3 "$qa/direct.py" "$STAGE" "$qa" || failed=1
    : > "$RBOX_PATH.errors"
    timeout -k 2 75 "$qa/properties" --test-threads=1 || failed=1
    echo "SUBCOMMAND_ERRORS $(wc -l <"$RBOX_PATH.errors")"
    if [ -s "$RBOX_PATH.errors" ]; then failed=1; fi
    echo "END $STAGE"
done
exit "$failed"
