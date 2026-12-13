"""Boot a copy of the synthetic ext4 test root with no initrd."""
from pathlib import Path
import os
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
override=os.getenv("RUSTBOX_TEST_OVERRIDE")=="1"
inode=None
requests={}
repository=os.environ.get("RUSTBOX_TEST_REPOSITORY","")
assert repository in ("","1","reboot")
if repository:
    # version, complete indexes, interrupted packages, complete packages
    requests={1:["RBHTTP 1 1 0 0","RBHTTP 1 0 0 1"],
              2:["RBHTTP 2 1 0 0","RBHTTP 2 0 1 0","RBHTTP 2 0 0 1"]}
steps=["stage1","stage2","stage3","stage4"]
if repository=="reboot":
    steps.insert(1,"interrupt")
    requests["interrupt"],requests[2]=requests[2][:2],requests[2][2:]
for step in steps:
    stage=2 if step=="interrupt" else int(step[-1])
    serial=work/f'{step}.log'
    cmd=[f'qemu-system-{arch}','-machine',machine,'-cpu',cpu,'-accel','tcg',
         '-m','768','-nic','none','-display','none','-monitor','none',
         '-serial','stdio','-no-reboot','-kernel',kernel,
         '-drive','if=none,id=root,format=raw,file='+str(image).replace(',',',,'),
         '-device',device+',drive=root,serial=RBPERSIST',
         '-append',f'console={console} root=/dev/vda rootwait rw init=/sbin/init lsm=landlock panic=1 rustbox.stage={stage}']
    if repository=="reboot" and stage==2:
        cmd[-1]+=" rustbox.transfer="+("interrupt" if step=="interrupt" else "retry")
    with serial.open('wb') as out:
        subprocess.run(cmd,check=True,stdin=subprocess.DEVNULL,stdout=out,stderr=subprocess.STDOUT,timeout=90)
    log=serial.read_text(errors='replace')
    assert f'RUSTBOX_PERSIST_PASS {stage} signed' in log and 'RUSTBOX_BOOT_FAIL' not in log,serial
    assert 'unknown short option' not in log and 'WARNING: umount' not in log, serial
    assert log.count('Unmount helper completed') == 1, serial
    assert any('EXT4-fs (vda): re-mounted' in s and ' ro.' in s for s in log.splitlines()),serial
    traffic=[s.strip() for s in log.splitlines() if s.startswith("RBHTTP ")]
    assert traffic==requests.get(step if step=="interrupt" else stage,[]),(serial,traffic)
    if os.getenv("RUSTBOX_TEST_RECOVERY") == "1":
        retries = [s for s in log.splitlines() if "Service 'recovery' exited" in s]
        assert len(retries) == 1 and "(status 17), restarting in 1s (attempt 1)" in retries[0], serial
        row, = [s.split() for s in log.splitlines() if s.startswith("RBRECOVER ")]
        assert row[3:] == ["411", "410"] and int(row[1]) > 1 and int(row[2]) > 1 and row[1] != row[2], serial
    accounts=[line.split()[1:] for line in log.splitlines() if line.startswith("RBACCT ")]
    assert len(accounts)==1 and accounts[0][:2]==['411','410'],serial
    assert len(accounts[0])==6 and len(set(accounts[0][2:]))==4,serial
    if identity is None:identity=accounts[0]
    assert accounts[0]==identity and 'WARNING: sysusers' not in log,serial
    versions=[s.strip() for s in log.splitlines() if s.startswith('RUSTBOX_SERVICE_PASS ')]
    source="local-" if override and stage>1 else ""
    assert versions==([f'RUSTBOX_SERVICE_PASS {source}{max(1,stage-1)}'] if stage<4 else []),serial
    configs=[s for s in log.splitlines() if s.startswith("RBCONFIG ")]
    if override:
        if inode is None:
            inode=int(configs[0].split()[1])
            assert inode>0,serial
        count=3 if stage==2 and repository!="reboot" else 2 if stage in (2,3) else 1
        assert configs==[f"RBCONFIG {inode}"]*count,serial
    else:
        assert not configs,serial
    assert 'reboot: Power down' in log,serial
    # Kernel clock initialization matters even on a clean poweroff. Without
    # PL031 the ARM guest wrote deletion times at the Unix epoch.
    with image.open('rb') as disk:
        disk.seek(1024+44)
        mounted,written=struct.unpack('<II',disk.read(8))
    assert mounted and written,(serial,mounted,written)
    with (work/'timestamps.log').open('a') as f:
        print(step,mounted,written,file=f)
    print(arch,step,'passed and powered off',flush=True)
