"""Only synthetic syslog input on the host. Live kernel reads run inside QEMU."""
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from subprocess import run,PIPE
root=Path(sys.argv[1]).resolve()

def capture(*args):
    return run(args,stdout=PIPE,stderr=PIPE,check=True,timeout=15).stdout

with TemporaryDirectory(dir='.') as work:
    log=Path(work)/'syslog'
    log.write_bytes(b''.join(f'<{n}>[{n:5d}.123456] message {n}\n'.encode() for n in range(16)))
    checks=[[],['-r'],['-t'],['-k'],['-u'],['-tl','err,warn'],['-l','warn+'],['-l','0,2,7']]
    for flags in checks:
        args=['-F',log,*flags]
        a=capture('/usr/bin/dmesg',*args)
        b=capture(root/'dmesg',*args)
        assert a and a==b,(flags,a[:120],b[:120])
    log.write_bytes(b'<6>[    1.000000] message\x1b[31m\n')
    assert capture(root/'dmesg','-tF',log)==b'message\\x1b[31m\n'

devices=sorted(Path('/sys/bus/pci/devices').iterdir())
def row(d):
    def attr(n):
        return int((d/n).read_text(),16)
    rev=attr('revision')
    suffix=f' (rev {rev:02x})' if rev else ''
    return f"{d.name} {attr('class')>>8:04x}: {attr('vendor'):04x}:{attr('device'):04x}{suffix}\n"
expected=[row(d) for d in devices]
pci=root/'lspci'
assert expected and capture(pci,'-Dn').decode()==''.join(expected)
assert capture(pci,'-Dns',devices[0].name).decode()==expected[0]
pair=expected[0].split()[2]
assert capture(pci,'-Dn','-d',pair).decode()==''.join(r for r in expected if r.split()[2]==pair)
for flags in [['-d','bad-id:0'],['-s','invalid']]:
    p=run([pci,*flags],stdout=PIPE,stderr=PIPE,timeout=10)
    assert p.returncode==1 and not p.stdout
print('8 dmesg comparisons, escaped control byte and 3 PCI checks passed for',len(devices),'devices')
