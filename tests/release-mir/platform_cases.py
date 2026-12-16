"""Check successful and failed publications with independent guest observers."""
import bz2, gzip, io, lzma, tarfile
from offline_guest import run


def prepare(root, _):
    payload = bytes(range(256))*1025 + b"end"
    (root/"data").write_bytes(payload)
    for name, codec in [("gzip", gzip), ("xz", lzma), ("bzip2", bz2)]:
        (root/name).write_bytes(codec.compress(payload))
    with tarfile.open(root/"input.tar", "w", format=tarfile.PAX_FORMAT) as archive:
        info = tarfile.TarInfo("tree/inside")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    return r"""
B=/bin/busybox
cd /tmp
for codec in gzip xz bzip2; do
    i=$codec
    /rb/$codec -dc </$codec >out
    $B cmp /data out
done
i=tar
/rb/tar -xf /input.tar
$B cmp /data tree/inside
/rb/tar -cf created.tar tree/
/bin/busybox tar -xOf created.tar tree/inside >out
$B cmp /data out
i=cpio
printf 'tree\ntree/inside\n' | /rb/cpio -o -H newc >archive
$B mkdir dst
(cd dst && /rb/cpio -id <../archive)
$B cmp /data dst/tree/inside
i=sort
printf 'zed\nace\nace\n' >rows
/rb/sort -u -o rows rows
printf 'ace\nzed\n' >want
$B cmp rows want
i=sed
/rb/sed -i.bak s/ace/one/ rows
$B cmp rows.bak want
printf 'one\nzed\n' >expected
$B cmp rows expected
i=patch
if /rb/diff -u rows want >changes; then exit 1; else test $? = 1; fi
/rb/patch rows <changes
$B cmp rows want
if /rb/patch rows <changes; then exit 1; fi
$B cmp rows want
"""


run("platform", "gzip xz bzip2 tar cpio sort sed diff patch", prepare)
