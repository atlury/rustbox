"""Read-only util-linux checks. The only fstab operations use fake mode."""
from pathlib import Path
from subprocess import run, PIPE
import sys
from tempfile import TemporaryDirectory

root = Path(sys.argv[1]).resolve()
def observe(directory, command, *args):
    result = run([directory / command, *args], stdout=PIPE, stderr=PIPE, timeout=5)
    assert result.returncode >= 0, (command, args, result)
    return result.returncode, result.stdout

count = 0
def compare(*args):
    global count
    reference = observe(Path('/usr/bin'), *args)
    result = observe(root, *args)
    assert result == reference, (args, reference, result)
    count += 1

for path in ['/', '/proc', '/proc/version', '/sys', '/dev', '.', '/bin/sh']:
    compare('mountpoint', '-q', path)
    compare('mountpoint', '-d', path)
    for selector in ['-T', '-M']:
        compare('findmnt', '-nro', 'TARGET,FSTYPE,MAJ:MIN', selector, path)
compare('mountpoint', '-q', '/proc/not-a-real-file')
compare('findmnt', '-nro', 'TARGET,ID', '-S', 'proc')
compare('findmnt', '-nro', 'TARGET,ID', '-t', 'sysfs')
status, lines = observe(root, 'mount', '-t', 'tmpfs')
assert status == 0
expected = [row.split()[4] for row in Path('/proc/self/mountinfo').read_bytes().splitlines()
            if row.split(b' - ')[1].split()[0] == b'tmpfs']
assert [row.split(b' on ')[1].split(b' type ')[0] for row in lines.splitlines()] == expected
with TemporaryDirectory() as temp:
    fstab = Path(temp) / 'fstab'
    def fake(*args):
        return observe(root, 'mount', '-fv', '-T', fstab, *args)
    fstab.write_bytes(br"""# fixture
proc /proc proc defaults
tmpfs /omit tmpfs noauto
none none swap defaults
tmpfs /boot\040volume tmpfs noauto,auto 0 0
""")
    assert fake('-a') == (0, b'tmpfs on /boot volume type tmpfs\n')
    assert fake('/omit') == (0, b'tmpfs on /omit type tmpfs\n')
    assert fake('-a', '-t', 'ext4') == (0, b'')
    assert fake('/missing')[0] != 0
    with fstab.open('ab') as f:
        f.write(b'incomplete\n')
    assert fake('-a') == (1, b'')
print(count, 'util-linux comparisons, live tmpfs list and 5 fstab cases passed')
