#!/usr/bin/env python3
"""Exercise source and backup publication through the installed Bison applet."""
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
original = b'%no_lines\n%%\ns: "x";\n'
updated = original.replace(b"%no_lines", b"%no-lines")


def update(source, success):
    result = subprocess.run([binary, "bison", "--update", source], capture_output=True)
    assert (result.returncode == 0) == success, (result.returncode, result.stderr)
    assert (b"was updated" in result.stderr) == success, result.stderr
    return result.stderr


with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    src = Path("grammar.y")
    backup = Path("grammar.y~")
    src.write_bytes(original)
    src.chmod(0o600)
    update(src, True)
    assert src.read_bytes() == updated and backup.read_bytes() == original
    assert src.stat().st_mode & 0o777 == 0o600

    src.write_bytes(original)
    backup.write_bytes(b"previous backup")
    alias = Path("other-name")
    os.link(src, alias)
    src.chmod(0o664)
    old_mask = os.umask(0o077)
    update(src, True)
    os.umask(old_mask)
    assert src.read_bytes() == updated and backup.read_bytes() == b"previous backup"
    assert alias.samefile(src) and alias.read_bytes() == updated
    assert src.stat().st_mode & 0o777 == 0o664
    alias.unlink()

    src.write_bytes(original)
    def limit_writes():
        resource.setrlimit(resource.RLIMIT_FSIZE, (8, 8))

    for keep_backup in [True, False]:
        if not keep_backup:
            backup.unlink()
        result = subprocess.run([binary, "bison", "--update", src], capture_output=True,
                                preexec_fn=limit_writes)
        assert result.returncode == 1 and b"was updated" not in result.stderr
        assert src.read_bytes() == original
        if keep_backup:
            assert backup.read_bytes() == b"previous backup"
        else:
            assert not backup.exists()

    backup.mkdir()
    update(src, False)
    assert src.read_bytes() == original and backup.is_dir()
    assert set(os.listdir()) == {src.name, backup.name}

    backup.rmdir()
    long_name = Path("g" * os.pathconf(".", "PC_NAME_MAX"))
    src.rename(long_name)
    update(long_name, False)
    assert long_name.read_bytes() == original and os.listdir() == [long_name.name]

    # The closing quote ends at column 4 on line two, before column 9 on line one.
    multiline = b'        %name-prefix\n"x" %token A\n%%\ns: A;\n'
    src.write_bytes(multiline)
    stderr = update(src, True)
    assert b"%name-prefix\\n" in stderr
    assert src.read_bytes() == b'        %define api.prefix {x} %token A\n%%\ns: A;\n'
    assert backup.read_bytes() == multiline
