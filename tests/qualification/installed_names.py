"""Installed applet identities and the suites that supply their positive cases."""
import hashlib, os

arches = ('aarch64','x86_64')
profiles = ('full','compact')
# Each external suite must return success before its cases are credited.
suites = {
    'dns':'dig host nslookup',
    'interface':'curl wget',
    'archive':'modinfo',
    'kernel':'depmod insmod modprobe rmmod',
    'nine':'nc nft passwd ping rustbox-accounts ssh ssh-keygen su sudo useradd',
    'wave':('blkdiscard blockdev fsfreeze fstrim logname stty swapoff swapon '
            'agetty bridge crontab dmidecode dumpe2fs e2label efibootmgr efivar ethtool findfs '
            'getty gpgv hwclock keyctl klogd ldconfig logger losetup lsusb mdev mount ntpdig '
            'pivot_root rfkill rust-init script switch_root syslogd tc udhcpc umount wdctl zramctl'),
}
positive = set(suites) | set('output bytes child format value effect decode lines process roundtrip success'.split())


def damaged_aliases(lines):
    """Remove, duplicate or corrupt each boot path observation independently."""
    for i,line in enumerate(lines):
        if line.startswith('ALIAS '):
            for replacement in ([],[line,line],[line+'0']):
                yield lines[:i]+replacement+lines[i+1:]


def inventory(stage):
    files = {}
    result = {}
    for arch in arches:
        for mode in profiles:
            folder = stage/arch/mode/'usr/bin'
            for f in folder.iterdir():
                binary = f.resolve(strict=True)
                if binary.parent!=folder or not binary.is_file() or not os.access(f,os.X_OK):
                    raise ValueError(('invalid installed command',f))
                if binary not in files:
                    files[binary] = hashlib.sha256(binary.read_bytes()).hexdigest()
                result[arch,mode,f.name] = (binary.name,files[binary])
    return result
