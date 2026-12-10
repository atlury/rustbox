# SPDX-License-Identifier: GPL-3.0-or-later
"""Check findmnt sibling ordering, filtered ancestors and flat submount order."""

from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
rows = [
    (10, 0, "/", "tmpfs"),
    (24, 12, "/a/z", "tmpfs"),
    (12, 10, "/a", "ext4"),
    (11, 10, "/b", "ext4"),
    (17, 12, "/a/d", "ext4"),
    (12, 10, "/c", "tmpfs"),
    (90, 90, "/self", "tmpfs"),
]
cases = [
    ([], "/\n|-/b\n|-/a\n| |-/a/d\n| `-/a/z\n`-/c\n/self\n"),
    (["-R", "--id", "12"], "/a\n|-/a/d\n`-/a/z\n/c\n"),
    (["-t", "ext4"], "/b\n/a\n`-/a/d\n"),
    (["-l", "-R", "--id", "12"], "/a\n/a/d\n/a/z\n/c\n"),
    (["-R", "--id", "222"], ""),
    (["-f", "-t", "ext4"], "/a\n"),
    (["-f", "-R"], "/\n"),
    (["-R", "-Q", "ID == 17"], "/a/d\n"),
    (["-f", "-R", "-M", "/a", "-Q", "ID == 17"], "/a/d\n"),
    (["-f", "-R", "-M", "/a", "-Q", 'FSTYPE == "tmpfs"'], "/a/z\n"),
    (["-f", "-R", "--id", "12"], "/a\n|-/a/d\n`-/a/z\n"),
    (["-f", "-l", "-R", "--id", "12"], "/a\n/a/d\n/a/z\n"),
]
with tempfile.TemporaryDirectory() as directory:
    table = Path(directory, "mountinfo")
    table.write_text("".join(f"{i} {parent} 0:1 / {target} rw - {fs} dev rw\n"
                             for i, parent, target, fs in rows))
    for options, expected in cases:
        result = subprocess.run([binary, "findmnt", "--tab-file", table, "-ano", "TARGET", *options],
                                capture_output=True)
        assert (result.returncode, result.stdout, result.stderr) == (
            0 if expected else 1, expected.encode(), b""
        ), (options, result)

    for options, status in [(["-R"], 0), (["-R", "-l"], 1), (["-R", "-M", "/a"], 0),
                            (["-R", "-M", "/absent"], 1), (["-t", "ext4"], 0),
                            (["-l", "-t", "ext4"], 1), (["-M", "/absent", "--tree"], 0)]:
        result = subprocess.run([binary, "findmnt", "-F", table, "-o", "TARGET", "-Q", "ID == 222", *options],
                                capture_output=True)
        assert (result.returncode, result.stdout, result.stderr) == (status, b"", b""), (options, result)

    for target, status in [("/a", 0), ("/absent", 1)]:
        result = subprocess.run([binary, "findmnt", "-F", table, "-RJ", "-M", target, "-Q", "ID == 222"],
                                capture_output=True)
        assert (result.returncode, result.stderr) == (status, b"")
        if status == 0:
            assert json.loads(result.stdout) == {"filesystems": []}
        else:
            assert not result.stdout

    for options in [[], ["-t", "ext4"], ["-o", "ID"]]:
        result = subprocess.run([binary, "findmnt", "-F", table, "-J", "-Q", "ID == 222", *options],
                                capture_output=True, check=True)
        assert not result.stderr and json.loads(result.stdout) == {"filesystems": []}

    fstab = Path(directory, "fstab")
    fstab.write_text("dev /a ext4 rw 0 0\n")
    result = subprocess.run([binary, "findmnt", "-s", "--tree", "-F", fstab, "-Q", 'TARGET == "/absent"'],
                            capture_output=True)
    assert (result.returncode, result.stdout, result.stderr) == (1, b"", b"")

    fstab.write_bytes(b'LABEL="a"b"c"suffix /a ext4 rw 0 0\n'
                      b"PARTLABEL='two\\040words' /b xfs rw 0 0\n"
                      b'UUID="open /c ext4 rw 0 0\n')
    tags = json.loads(subprocess.check_output(
        [binary, "findmnt", "-sJF", fstab, "-o", "LABEL,PARTLABEL,UUID"]))["filesystems"]
    assert [(r["label"], r["partlabel"], r["uuid"]) for r in tags] == [
        ('a"b"c', None, None), (None, "two words", None), (None, None, None)]
    fstab.write_text("dev /a ext4 rw 0 0\n")

    # Repeated tables preserve input order, duplicate rows and raw-byte filenames.
    second = os.fsencode(directory) + (b"/mount-\xff" if sys.platform.startswith("linux") else b"/second")
    with open(second, "wb") as stream:
        stream.write(b"31 0 0:3 / /second rw - ext4 dev rw\n")

    def query(*options, **env):
        r = subprocess.run([binary, "findmnt", "-F", table, *options], capture_output=True,
                           env={**os.environ, "LC_ALL": "C", **env})
        return r.returncode, r.stdout, r.stderr

    paths = "".join(f"{target}\n" for _, _, target, _ in rows).encode()
    assert query("-F", second, "-nro", "TARGET") == (0, paths + b"/second\n", b"")
    assert query("-F", second, "--tree", "-t", "absent") == (1, b"", b"")
    missing = second + b"-absent"
    assert query("-F", missing) == (1, b"", b"findmnt: can't read " + missing + b": No such file or directory\n")

    size = table.stat().st_size + os.stat(second).st_size
    for key, limit in [("RUSTBOX_MAX_ITEM_BYTES", size), ("RUSTBOX_MAX_ENTRIES", len(rows) + 1)]:
        assert query("-F", second, "-nro", "TARGET", **{key: str(limit)}) == (0, paths + b"/second\n", b"")
        assert query("-F", second, "-nro", "TARGET", **{key: str(limit - 1)}) == (
            1, b"", b"findmnt: can't read " + second + b": File too large\n")

    table.write_text("11 0 0:1 / / rw - ext4 dev rw\n12 11 0:2 / /proc rw - proc proc rw\n"
                     "13 12 0:3 / /proc/sub rw - ext4 dev rw\n14 11 0:4 / /tmp rw - tmpfs tmpfs rw\n")
    for opts, expected in [
        (["--tree", "-fR", "--pseudo"], b"/proc\n`-/proc/sub\n"),
        (["-D"], b"/\n/proc/sub\n/tmp\n"),
        (["-DA"], b"/\n/proc\n/proc/sub\n/tmp\n"),
        (["--real", "-l"], b"/\n/proc/sub\n"),
        (["--real", "-l", "-i", "-t", "ext4"], b"/proc\n/tmp\n"),
    ]:
        assert query(*opts, "-ano", "TARGET") == (0, expected, b""), opts
    assert query("-no", "TARGET", "-D") == (0, b"/\n/proc/sub\n/tmp\n", b"")
    assert query("-f", "-S", "proc", "--real", "-nro", "TARGET") == (0, b"/proc\n", b"")
    assert query("--pseudo", "--real") == (1, b"", b"findmnt: options --pseudo and --real cannot be combined\n")

    assert query("-N", "1", "-s") == (1, b"", b"findmnt: options --task and --fstab cannot be combined\n")

    def json_rows(*options):
        code, data, err = query("-J", *options)
        assert (code, err) == (0, b""), options
        return json.loads(data)["filesystems"]

    doc = json_rows("-o", "TARGET,ID,PARENT,TID,SOURCES")
    assert [(r["target"], r["id"]) for r in doc] == [("/", 11)]
    assert doc[0]["parent"] is None and doc[0]["tid"] is None and doc[0]["sources"] == ["dev"]
    proc, tmp = doc[0]["children"]
    assert [proc["id"], tmp["id"]] == [12, 14] and proc["children"][0]["parent"] == 12
    assert [r["id"] for r in json_rows("-o", "ID")] == [11, 12, 13, 14]
    assert [r["target"] for r in json_rows("-lo", "TARGET")] == ["/", "/proc", "/proc/sub", "/tmp"]
    doc = json_rows("-o", "TARGET", "-Q", "ID != 12")
    assert doc == [{"target": "/", "children": [{"target": "/proc/sub"}, {"target": "/tmp"}]}]
    all_cols = json_rows("-f", "--output-all")[0]
    assert len(all_cols) == 29 and all_cols["sources"] == ["dev"] and all_cols["label"] is None
    assert query("-o", "") == (1, b"", b"")
    assert query("-o", "ID,bad,FREQ") == (1, b"", b"findmnt: unknown column: bad,FREQ\n")
    assert query("-Q", "missing == 9") == (1, b"", b"findmnt: unknown column: missing\n")
    fstab_result = subprocess.check_output([binary, "findmnt", "-sJF", fstab, "-o", "FREQ,PASSNO,ID,FSROOT"])
    assert json.loads(fstab_result)["filesystems"] == [{"freq": 0, "passno": 0, "id": None, "fsroot": None}]

    if Path("/proc/self/mountinfo").exists():
        link = Path(directory, "task")
        link.symlink_to(f"/proc/{os.getpid()}/mountinfo")
        result = subprocess.run([binary, "findmnt", "-F", link, "-fnro", "TID"], capture_output=True)
        assert (result.returncode, result.stdout.strip(), result.stderr) == (0, str(os.getpid()).encode(), b"")
        assert query("-N", str(os.getpid()), "-fnro", "TID", "-Q", f"TID == {os.getpid()}") == (
            0, f"{os.getpid()}\n".encode(), b"")

    table.write_text("11 0 0:1 /bind /t rw - tmpfs none rw\n")
    assert json_rows("-o", "SOURCE,SOURCES") == [{"source": "none[/bind]", "sources": ["none[/bind]"]}]
    assert json_rows("-v", "-o", "SOURCE,SOURCES") == [{"source": "none", "sources": ["none"]}]

    # Distinct byte paths must stay distinct during both matching and display.
    table.write_bytes(b"11 0 0:0 / /m\xff rw - tmpfs dev\xfe rw\n"
                      b"12 11 0:1 / /m\xef\xbf\xbd rw - tmpfs child rw\n")
    for opt, key in [("-M", b"/m\xff"), ("-T", b"/m\xff"), ("-S", b"dev\xfe")]:
        assert query(opt, key, "-nro", "TARGET,SOURCE") == (0, b"/m\\xff dev\\xfe\n", b"")
    assert query("-M", b"/m\xff", "-nPo", "TARGET") == (0, b'TARGET="/m\\xff"\n', b"")
    doc = json_rows("-o", "TARGET,SOURCE,MAJ:MIN")
    assert doc[0]["target"] == "/m\u00ff" and doc[0]["source"] == "dev\u00fe"
    assert doc[0]["maj:min"] is None and doc[0]["children"][0]["target"] == "/m\ufffd"

    # Only the leaf is visible when the intermediate filesystems are filtered.
    depth = 4096
    table.write_text("".join(
        f"{i} {i - 1} 0:1 / /m{i} rw - {'ext4' if i == depth else 'tmpfs'} dev rw\n"
        for i in range(1, depth + 1)
    ))
    result = subprocess.run([binary, "findmnt", "--tab-file", table, "-ano", "TARGET", "-t", "ext4"],
                            capture_output=True)
    assert (result.returncode, result.stdout, result.stderr) == (0, f"/m{depth}\n".encode(), b"")
