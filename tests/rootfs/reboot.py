"""Boot a copy of the synthetic ext4 test root four times, with no initrd."""
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if not __debug__:sys.exit("assertions required")
arch, kernel, source, work=sys.argv[1:]
machine,cpu,console,device={
    'aarch64': ('virt','cortex-a72','ttyAMA0','virtio-blk-device'),
    'x86_64': ('q35','max','ttyS0','virtio-blk-pci'),
}[arch]
work=Path(work)
work.mkdir()
image=work/'guest.raw'
assert Path(source).is_file() and Path(source).stat().st_size==64<<20
shutil.copyfile(source,image)
identity=None
for stage in range(1,5):
    serial=work/f'stage{stage}.log'
    cmd=[f'qemu-system-{arch}','-machine',machine,'-cpu',cpu,'-accel','tcg',
         '-m','768','-nic','none','-display','none','-monitor','none',
         '-serial','stdio','-no-reboot','-kernel',kernel,
         '-drive','if=none,id=root,format=raw,file='+str(image).replace(',',',,'),
         '-device',device+',drive=root,serial=RBPERSIST',
         '-append',f'console={console} root=/dev/vda rootwait rw init=/sbin/init lsm=landlock panic=1 rustbox.stage={stage}']
    with serial.open('wb') as out:
        subprocess.run(cmd,check=True,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,timeout=90)
    log=serial.read_text(errors='replace')
    assert f'RUSTBOX_PERSIST_PASS {stage} signed' in log and 'RUSTBOX_BOOT_FAIL' not in log,serial
    assert 'unknown short option' not in log and 'WARNING: umount' not in log, serial
    assert log.count('Unmount helper completed') == 1, serial
    assert any('EXT4-fs (vda): re-mounted' in s and ' ro.' in s for s in log.splitlines()),serial
    accounts=[line.split()[1:] for line in log.splitlines() if line.startswith("RBACCT ")]
    assert len(accounts)==1 and accounts[0][:2]==['411','410'],serial
    assert len(accounts[0])==6 and len(set(accounts[0][2:]))==4,serial
    if identity is None:identity=accounts[0]
    assert accounts[0]==identity and 'WARNING: sysusers' not in log,serial
    versions=[s.strip() for s in log.splitlines() if s.startswith('RUSTBOX_SERVICE_PASS ')]
    assert versions==([f'RUSTBOX_SERVICE_PASS {max(1,stage-1)}'] if stage<4 else []),serial
    assert 'reboot: Power down' in log,serial
    # Kernel clock initialization matters even on a clean poweroff. Without
    # PL031 the ARM guest wrote deletion times at the Unix epoch.
    with image.open('rb') as disk:
        disk.seek(1024+44)
        mounted,written=struct.unpack('<II',disk.read(8))
    assert mounted and written,(serial,mounted,written)
    with (work/'timestamps.log').open('a') as f:
        print(stage,mounted,written,file=f)
    print(arch,stage,'passed and powered off',flush=True)
