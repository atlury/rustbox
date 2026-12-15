#!/bin/sh
# Run the same line ending and escaping assertions with GNU programs.
set -eu
export LC_ALL=C
sed --version | head -1
gawk --version | head -1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
ln -s "$(command -v sed)" "$work/bin/sed"
ln -s "$(command -v gawk)" "$work/bin/awk"
export RBOX_PATH="$work/dispatch"
cp "$1/dispatch.sh" "$RBOX_PATH"
chmod +x "$RBOX_PATH"
"$1/posix" --test-threads=1 alternate_sed:: ::text::sed:: posix_awk_getline_from_file posix_awk_gsub_literal_ampersand
