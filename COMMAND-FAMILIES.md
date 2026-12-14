# Rustbox command-family catalog

This catalog maps command families to shared operations or to the project that owns the interface. Command names include aliases and historical spellings from the inventory. Reference tools can run on a comparison host. The rootfs uses `rust-init` for PID 1 and service supervision and `zpk-rs` for package installation, upgrades, removal, and package queries. [Project goal](GOAL.md) · [Source inventory](https://www.linux.org/threads/the-ultimate-list-of-linux-terminal-commands.57914/)

The [engine catalog](engines/CATALOG.md) records competing implementations, provider options, compiler checks and workload comparisons for each family.

The source inventory reports 1,786 items. The command lists below contain 1,661 distinct spellings after grouping and deduplication. The full installation matches 267 of them across 306 installed names and 14 executables. Compact matches 266 across 305 names and 13 executables, omitting objdump. Both architectures agree. Exact spelling can overstate coverage when an interface differs, and misses operations provided by Bash, rust-init and external packages.

Run [the inventory check](tests/rootfs/catalog.py) with `python3 tests/rootfs/catalog.py ARM64_ROOT X86_64_ROOT` on staged roots of the same profile. Add `--missing` to review candidates by family. Choose additions by a demonstrated workload and [check providers first](engines/CATALOG.md#providers-for-remaining-administration-workloads).

## Help

Index manual entries once for name and keyword lookup. Share the pager with text tools. Bash owns help for its builtins.

`help`, `whatis`, `man`, `apropos`, `info`.

## File and directory operations

Group path resolution, directory traversal, metadata, copying, and links by operation. Evaluate uutils for core commands. Bash owns changes to the current shell directory and its directory stack.

`ls`, `dir`, `vdir`, `tree`, `cd`, `pwd`, `ln`, `link`, `unlink`, `hardlink`, `cp`, `mv`, `rm`, `touch`,
`stat`, `mkdir`, `mktemp`, `rmdir`, `install`, `mklost+found`, `pushd`, `popd`, `dirs`, `find`, `mknod`,
`readlink`, `realpath`, `basename`, `dirname`, `namei`, `pathchk`, `rename`, `locate`, `updatedb`,
`updatedb.findutils`.

## File info and manipulation

Separate byte inspection, file locking, executable resources, and disk-image formats. Reuse the byte reader across hex dump and file identification.

`file`, `flock`, `lslocks`, `lsinitramfs`, `mkinitramfs`, `unmkinitramfs`, `split`, `shred`, `od`,
`hexdump`, `hd`, `xxd`, `wrestool`, `extresso`, `genresscript`, `icotool`, `fincore`, `isosize`,
`genisoimage`, `isoinfo`, `isodump`, `isovfy`, `devdump`, `fmt`, `truncate`.

## Text and text file manipulation

Share record scanning, slicing, comparison, sorting, and paging where semantics agree. Editors, patch application, and structured JSON queries need their own operations.

`editor`, `nano`, `vi`, `vim`, `ed`, `red`, `cat`, `tac`, `cut`, `rev`, `fold`, `tee`, `less`, `more`,
`most`, `tail`, `multitail`, `head`, `wc`, `nl`, `diff`, `diff3`, `wdiff`, `sdiff`, `patch`, `cmp`,
`comm`, `join`, `paste`, `sort`, `uniq`, `column`, `shuf`, `tr`, `jq`, `dos2unix`, `unix2dos`,
`highlight`, `echo`, `printf`, `numfmt`, `pr`, `ptx`.

## Regex and regex-like

Share pattern compilation where dialect and match selection agree. Process selection, sed editing, and awk evaluation each retain their own command semantics.

`grep`, `pgrep`, `sed`, `awk`, `gawk`, `navk`, `mawk`, `jawk`, `bwk`.

## File system permissions and ownership

Reuse descriptor-relative access and permission parsing. Give ACLs, inode flags, ownership, and shell umask their distinct semantics.

`chown`, `chgrp`, `chmod`, `umask`, `chacl`, `getfacl`, `setfacl`, `lsattr`, `chattr`.

## Users and groups management

Share account lookup and record parsing. Account updates need locking, validated writes, and consistency across passwd, shadow, group, and gshadow.

`w`, `who`, `pinky`, `finger`, `id`, `whoami`, `logname`, `lslogins`, `users`, `groups`, `passwd`,
`gpasswd`, `chage`, `chfn`, `newgrp`, `pwconv`, `pwunconv`, `grpconv`, `grpunconv`, `pwck`, `grpck`,
`useradd`, `userdel`, `usermod`, `groupadd`, `groupdel`, `groupmod`, `adduser`, `deluser`, `addgroup`,
`delgroup`, `visudo`, `vipw`, `vigr`, `update-passwd`, `newusers`, `chpasswd`.

## Terminal and shell

Share terminal capabilities, line settings, and console handling. Bash provides parent-shell state, expansion, and job control. Other shell names describe compatibility surfaces.

`sh`, `bash`, `zsh`, `chsh`, `login`, `sulogin`, `logout`, `env`, `printenv`, `type`, `which`, `whereis`,
`bind`, `script`, `clear`, `exit`, `history`, `hash`, `alias`, `unalias`, `eval`, `xargs`, `source`,
`compgen`, `complete`, `compopt`, `suspend`, `fc`, `tty`, `stty`, `agetty`, `tabs`, `expand`, `unexpand`,
`tput`, `tset`, `tic`, `infocmp`, `infotocap`, `captoinfo`, `setterm`, `dircolors`, `setfont`, `chvt`,
`openvt`, `deallocvt`.

## Process info and management

Reuse process snapshots for listing, selection, and monitoring. Signals, namespaces, scheduling, credentials, and timeouts require distinct operations and privileges.

`ps`, `pstree`, `pmap`, `pidof`, `lsof`, `fuser`, `kill`, `killall`, `pkill`, `pidwait`, `wait`, `watch`,
`top`, `htop`, `iotop`, `time`, `times`, `strace`, `strace64`, `ltrace`, `xtrace`, `chroot`, `schroot`,
`pivot_root`, `nice`, `renice`, `ionice`, `chrt`, `prlimit`, `setpriv`, `run-parts`, `runuser`, `pkexec`,
`su`, `sg`, `sudo`, `setsid`, `setuid`, `super`, `lsns`, `nsenter`, `unshare`, `nohup`, `uclampset`,
`stdbuf`, `timeout`, `ulimit`, `jobs`, `bg`, `fg`, `disown`, `nocache`, `cachedel`, `cachestats`,
`newuidmap`, `newgidmap`, `getsubids`, `pidstat`, `at`, `atd`, `atq`, `atrm`, `batch`.

## Hardware info and management

Share sysfs discovery and identifier decoding. Keep device-specific queries and privileged writes in the relevant device engine.

`nproc`, `lscpu`, `lsusb`, `lspci`, `lsmem`, `lsscsi`, `chcpu`, `chmem`, `eject`, `setpci`,
`update-pciids`, `dmidecode`, `biosdecode`, `vpddecode`, `ownership`, `clinfo`, `hdparm`, `acpi`,
`acpitool`, `ratbagctl`, `inxi`, `lshw`, `hwinfo`, `usbreset`, `usb-devices`, `usbhid-dump`, `xrandr`,
`autorandr`, `pcm`, `nvtop`, `nvidia-smi`, `rfkill`, `uhubctl`, `tapestat`, `iostat`, `mpstat`, `cvt`,
`ldattach`, `taskset`, `wdctl`, `fwupdmgr`, `fwupdtool`, `dbxtool`.

### Power management

Use a common device snapshot for battery and power readings. Changes to power policy need their own control path.

`upower`, `powertop`, `powerstat`, `tlp`.

## System info and management

Share procfs and sysfs readers for system identity, memory, counters, and kernel settings. Route service lifecycle through rust-init.

`hostname`, `hostid`, `uname`, `arch`, `setarch`, `lsb_release`, `locale`, `localedef`, `locale-gen`,
`getent`, `crontab`, `free`, `vmstat`, `slabtop`, `ctrlaltdel`, `choom`, `readprofile`, `rtcwake`, `wall`,
`write`, `mesg`, `talk`, `sa1`, `sa2`, `sadc`, `sadf`, `sar`, `sar.sysstat`, `atop`, `sysctl`.

### Time and date

Share time conversion, calendar, and formatting logic. Keep clock adjustment, RTC access, and NTP protocol handling distinct.

`date`, `hwclock`, `uptime`, `ntpd`, `ntpq`, `ntpkeygen`, `ntpleapfetch`, `ntpmon`, `ntptime`, `ntptrace`,
`ntpwait`, `ntpdig`, `ntploggps`, `ntplogtemp`, `ntpviz`, `ncal`, `cal`.

### Logs

Share record decoding, filtering, and rotation. Read service lifecycle events through rust-init’s logging interface.

`lnav`, `dmesg`, `wtmpdb`, `lastlog2`, `utmpdump`, `logger`, `savelog`, `logrotate`.

## Module management

Share module metadata and dependency resolution. Loading and unloading add privileged kernel operations.

`kmod`, `lsmod`, `modinfo`, `insmod`, `modprobe`, `rmmod`, `depmod`, `dkms`.

## Archives

Separate container formats from compression codecs. Reuse streaming decompression for list, extract, grep, compare, and pager commands with bounded expansion.

`7z`, `7za`, `7zr`, `zip`, `unzip`, `rar`, `unrar`, `cabextract`, `tar`, `gzip`, `gunzip`, `zcat`,
`bzip2`, `bunzip2`, `bzcat`, `bzip2recover`, `xz`, `unxz`, `xzcat`, `lzma`, `unlzma`, `lzcat`, `zstd`,
`unzstd`, `zstdcat`, `zstdless`, `plzip`, `lzip`, `lzop`, `znew`, `zforce`, `gzexe`, `zdiff`, `bzdiff`,
`xzdiff`, `lzdiff`, `zcmp`, `bzcmp`, `xzcmp`, `lzcmp`, `zless`, `bzless`, `xzless`, `lzless`, `zmore`,
`bzmore`, `xzmore`, `lzmore`, `zgrep`, `bzgrep`, `xzgrep`, `lzgrep`, `zegrep`, `bzegrep`, `xzegrep`,
`lzegrep`, `zfgrep`, `bzfgrep`, `xzfgrep`, `lzfgrep`, `cpio`.

## Fonts

Share font metadata parsing, indexing, and matching across font discovery commands.

`fc-list`, `fc-match`, `fc-cache`, `fc-cat`, `fc-pattern`, `fc-query`, `fc-scan`.

## Keyboard

Share console keymap, Unicode map, and bitmap font readers. Desktop input methods and X keyboard configuration use their respective protocols.

`setxkbmap`, `xkbbell`, `xkbcomp`, `xkbevd`, `xkbprint`, `xkbvleds`, `xkbwatch`, `codepage`, `dumpkeys`,
`fgconsole`, `getkeycodes`, `kbd_mode`, `kbdinfo`, `kbdrate`, `loadkeys`, `loadunimap`, `mapscrn`,
`mk_modmap`, `psfaddtable`, `psfgettable`, `psfstriptable`, `psfxtable`, `resizecons`, `screendump`,
`setkeycodes`, `setleds`, `setlogcons`, `setmetamode`, `setvesablank`, `setvtrgb`, `showconsolefont`,
`showkey`, `splitfont`, `unicode_start`, `unicode_stop`, `vcstime`, `ibus`, `ibus-daemon`, `ibus-setup`.

## Clipboard

Share byte transfer and MIME selection. Use distinct X11 and Wayland clipboard backends.

`xclip`, `wl-copy`, `wl-paste`.

## Audio

Separate PCM, MIDI, mixer control, and session protocols. Reuse device enumeration and event handling where applicable.

`wpctl`, `pw-dump`, `pulseaudio`, `start-pulseaudio-x11`, `pactl`, `pacmd`, `pamixer`, `alsactl`,
`alsaloop`, `alsamixer`, `alsaucm`, `amixer`, `amidi`, `aplay`, `arecord`, `aplaymidi`, `arecordmidi`,
`aconnect`, `aseqnet`, `aseqdump`, `iecset`, `speaker-test`, `fluidsynth`.

## Graphics and gaming

Group graphics capability queries by API. Desktop compatibility tools remain identified separately.

`glxinfo`, `vulkaninfo`, `winetricks`.

## Printing

Share IPP request handling, printer discovery, queue status, and job control. Legacy spooler protocols need their own adapters.

`lp`, `lpadmin`, `lpmove`, `lpoptions`, `lpstat`, `cancel`, `cupsaccept`, `cupsctl`, `cupsdisable`,
`cupsenable`, `cupsreject`, `cupstestppd`, `lpbanner`, `lpc`, `lpd`, `lpf`, `lpq`, `lpr`, `lprm`,
`lprng_certs`, `lprng_index_certs`, `monitor`, `pclbanner`, `psbanner`, `checkpc`, `ippeveprinter`,
`ippfind`, `ippserver`, `ipptool`.

## Networking

Group links, routes, and traffic control around netlink. DNS, Wi-Fi control, packet capture, and connection tracking have separate protocol engines.

`ip`, `ss`, `host`, `ping`, `nmcli`, `nm-online`, `nmtui`, `nft`, `dig`, `mdig`, `nslookup`, `traceroute`,
`tc`, `bridge`, `wpa_cli`, `wpa_supplicant`, `wpa_passphrase`, `whois`, `iw`, `ethtool`, `arping`,
`tcpdump`, `iftop`, `tor`, `conntrack`, `vnstat`, `unbound`, `unbound-control`, `unbound-control-setup`,
`unbound-checkconf`, `unbound-host`, `unbound-anchor`, `routel`, `delv`, `nsupdate`, `genl`, `lnstat`,
`nstat`, `rtacct`, `rtmon`, `rtstat`, `arpd`, `ctstat`, `dcb`, `devlink`, `rdma`, `tipc`, `vdpa`,
`dnstap-read`.

### Bluetooth

Share controller discovery, device identifiers, and status events across Bluetooth management commands.

`bluetoothctl`, `bluemoon`, `btattach`, `btmgmt`, `btmon`, `ciptool`, `gatttool`, `hciattach`,
`hciconfig`, `hcitool`, `hex2hcd`, `obexctl`, `rctest`, `rfcomm`, `sdptool`, `l2ping`, `l2test`,
`mpris-proxy`.

### mDNS

Share DNS record encoding, interface selection, service discovery, and publication.

`avahi-browse`, `avahi-browse-domains`, `avahi-publish`, `avahi-publish-address`, `avahi-publish-service`,
`avahi-resolve`, `avahi-resolve-address`, `avahi-resolve-host-name`, `avahi-set-host-name`.

## Remoting and file transfer

Prioritize HTTPS fetching for source builds. Share URL, stream, and transport handling where protocols agree. SSH, mail, and incremental backup retain their own semantics.

`wget`, `curl`, `rsync`, `ssh`, `sftp`, `tnftp`, `ftp-ssl`, `exim4`, `mailq`, `rsmtp`, `rmail`, `runq`,
`newaliases`, `rdiff-backup`, `rdiff-backup-delete`, `rdiff-backup-old`, `rdiff-backup-statistics`.

## Boot management

Share EFI variable and boot-entry handling. Coordinate initramfs and boot artifacts with zpk-rs and rust-init.

`efivar`, `efibootmgr`, `update-initramfs`.

### Secure boot

Group EFI signature-list parsing and signed-image verification. Keep signing keys and firmware variable updates behind distinct operations.

`mokutil`, `sbsign`, `sbverify`, `sbattach`, `sbkeysync`, `sbsiglist`, `sbvarsign`, `efi-readvar`,
`efi-updatevar`, `cert-to-efi-hash-list`, `cert-to-efi-sig-list`, `hash-to-efi-sig-list`,
`sig-list-to-certs`, `sign-efi-sig-list`.

### GRUB

Group Linux-hosted GRUB image, configuration, environment, and installation workflows. Validate produced artifacts with a bootloader consumer.

`grub-mkconfig`, `grub-kbdcomp`, `grub-mkimage`, `grub-mkrescue`, `grub-mknetdir`, `grub-editenv`,
`grub-file`, `grub-fstest`, `grub-glue-efi`, `grub-macbless`, `grub-menulst2cfg`, `grub-mkdevicemap`,
`grub-mkfont`, `grub-mklayout`, `grub-mkpasswd-pbkdf2`, `grub-mkrelpath`, `grub-mkstandalone`,
`grub-mount`, `grub-probe`, `grub-render-label`, `grub-script-check`, `grub-syslinux2cfg`, `grub-install`,
`grub-reboot`, `grub-set-default`, `update-grub`, `update-grub2`, `grub-imageboot`.

## Security

Group capability inspection, integrity checking, audit records, and AppArmor policy operations by their kernel interfaces. Delegate package integrity to zpk-rs.

`capsh`, `getcap`, `getpcaps`, `setcap`, `captree`, `firejail`, `captest`, `filecap`, `netcap`, `pscap`,
`aide`, `tiger`, `tigexp`, `chkrootkit`, `chklastlog`, `chkwtmp`, `logcheck`, `logcheck-test`, `logtail`,
`logtail2`, `auditctl`, `aureport`, `ausearch`, `augenrules`, `aa-enabled`, `aa-exec`, `aa-features-abi`,
`aa-load`, `aa-remove-unknown`, `aa-teardown`, `apparmor_parser`, `aa-status`, `apparmor_status`,
`aa-unconfined`, `aa-enforce`, `aa-complain`, `aa-disable`, `aa-audit`, `aa-autodep`, `aa-easyprof`,
`aa-genprof`, `aa-cleanprof`, `aa-mergeprof`, `aa-logprof`, `aa-decode`, `aa-update-browser`, `aa-notify`,
`pwgen`, `xauth`, `mcookie`, `secret-tool`.

## Cryptography

Share digest, certificate, and signature primitives only when the algorithm and format agree. Keep trust policy and key access explicit.

`keychain`, `osslsigncode`, `keyctl`, `request-key`, `sum`, `cksum`, `md5sum`, `sha1sum`, `sha224sum`,
`sha256sum`, `sha384sum`, `sha512sum`, `b2sum`, `openssl`, `update-ca-certificates`, `certutil`,
`cmsutil`, `crlutil`, `derdump`, `modutil`, `nss-pp`, `pk12util`, `signtool`, `signver`, `ssltap`,
`vfychain`, `vfyserv`.

### ssh

Share SSH key formats with the transport engine. Agent access and key-file operations have different trust boundaries.

`ssh-agent`, `ssh-add`, `ssh-keygen`, `ssh-keyscan`, `ssh-copy-id`, `ssh-argv0`.

### gpg

Group OpenPGP packet and keyring handling. Card, agent, and S/MIME services use distinct protocols.

`gpg`, `keyboxd`, `dirmngr`, `dirmngr-client`, `gpg-card`, `scdaemon`, `gpg-connect-agent`, `gpgconf`,
`addgnupghome`, `applygnupgdefaults`, `gpg-mail-tube`, `gpgparsemail`, `gpgsplit`, `gpgtar`, `kbxutil`,
`lspgpot`, `migrate-pubring-from-classic-gpg`, `watchgnupg`, `gpgsm`.

### Encoding and decoding

Share base-N transforms with explicit alphabets, padding, wrapping, and byte-level error behavior.

`basenc`, `base64`, `base32`, `base16`, `base32hex`, `base32plain`, `base64mime`, `base64pem`,
`base64plain`, `base64url`, `basez`, `hex`.

## Storage and file system

Separate block discovery, partition tables, mount state, and filesystem-specific operations. Reuse validated image readers before adding mutating operations.

`fdisk`, `cfdisk`, `sfdisk`, `parted`, `dd`, `sync`, `du`, `df`, `mountpoint`, `findmnt`, `findfs`,
`blkid`, `blkzone`, `blockdev`, `wipefs`, `lsblk`, `mount`, `umount`, `swapon`, `swapoff`, `swaplabel`,
`losetup`, `partprobe`, `fstrim`, `fsfreeze`, `blkdiscard`, `fsck`, `badblocks`, `e2fsck`, `mkfs`,
`mke2fs`, `mkswap`, `resize2fs`, `e2label`, `e4defrag`, `e2freefrag`, `tune2fs`, `dumpe2fs`,
`e2mmpstatus`, `e2image`, `e2scrub`, `e2scrub_all`, `e2undo`, `e4crypt`, `debugfs`, `mdadm`, `mdmon`,
`addpart`, `delpart`, `partx`, `resizepart`, `fallocate`, `fdformat`, `smartctl`, `nvme-cli`, `wodim`,
`cifsiostat`, `switch_root`, `zramctl`, `udisks`, `udisksctl`, `udisksd`, `extundelete`, `testdisk`,
`photorec`.

### fuse3

Group FUSE mount lifecycle handling around the Linux FUSE interface.

`fusermount`, `fusermount3`, `mount.fuse`, `mount.fuse3`.

### NTFS

Share volume, attribute, and metadata readers. Keep repair, resize, and undelete behavior independently testable.

`lowntfs-3g`, `mkfs.ntfs`, `mkntfs`, `mount.lowntfs-3g`, `mount.ntfs-3g`, `mount.ntfs`, `ntfs-3g`,
`ntfs-3g.probe`, `ntfscat`, `ntfsclone`, `ntfscluster`, `ntfscmp`, `ntfscp`, `ntfsdecrypt`,
`ntfsfallocate`, `ntfsfix`, `ntfsinfo`, `ntfslabel`, `ntfsls`, `ntfsprogs`, `ntfsrecover`, `ntfsresize`,
`ntfssecaudit`, `ntfstruncate`, `ntfsundelete`, `ntfsusermap`, `ntfswipe`.

### LVM and cryptsetup

Separate physical-volume, volume-group, and logical-volume metadata from encrypted-volume formats. Share device discovery where applicable.

`pvmove`, `pvchange`, `pvck`, `pvcreate`, `pvdisplay`, `pvremove`, `pvresize`, `pvs`, `pvscan`,
`vgcfgbackup`, `vgcfgrestore`, `vgchange`, `vgck`, `vgconvert`, `vgcreate`, `vgdisplay`, `vgexport`,
`vgextend`, `vgimport`, `vgimportclone`, `vgimportdevices`, `vgmerge`, `vgmknodes`, `vgreduce`,
`vgremove`, `vgrename`, `vgs`, `vgscan`, `vgsplit`, `lvchange`, `lvconvert`, `lvcreate`, `lvdisplay`,
`lvextend`, `lvmconfig`, `lvmdevices`, `lvmdiskscan`, `lvmdump`, `lvreduce`, `lvremove`, `lvrename`,
`lvresize`, `lvs`, `lvscan`, `cryptsetup`.

## Virtual machine

Share host inventory and guest communication where interfaces agree. Emulation, orchestration, networking, and image access each have a distinct engine.

`spice-vdagent`, `swtpm`, `virt-top`.

### qemu-system-x86

Treat machine emulation as a separate provider. Verify guest architecture and machine type independently of host architecture.

`kvm`, `qemu-system-amd64`, `qemu-system-i386`, `qemu-system-x86_64-microvm`, `qemu-system-x86_64`.

### libvirt-clients

Group domain, host, and capability queries around the libvirt management protocol.

`virsh`, `virt-admin`, `virt-host-validate`, `virt-login-shell`, `virt-pki-validate`, `virt-xml-validate`.

### virt-install

Share domain XML handling and provisioning with the virtualization management engine.

`virt-install`, `virt-clone`, `virt-xml`.

### qemu-utils

Share disk image and block-export formats. Keep guest image operations separate from virtual machine execution.

`qemu-img`, `qemu-io`, `qemu-make-debian-root`, `qemu-nbd`.

### swtpm-tools

Group virtual TPM state, certificates, and provisioning by TPM interface.

`swtpm-create-tpmca`, `swtpm-localca`, `swtpm_bios`, `swtpm_cert`, `swtpm_ioctl`, `swtpm_localca`,
`swtpm_setup`.

### openvswitch-switch

Separate OVSDB configuration, datapath control, and OpenFlow. Reuse record and event handling within each protocol.

`ovs-ctl`, `ovs-dpctl-top`, `ovs-dpctl`, `ovs-pcap`, `ovs-tcpdump`, `ovs-tcpundump`, `ovs-vlan-test`,
`ovs-vsctl`, `ovs-vswitchd`, `ovsdb-server`, `ovs-appctl`, `ovs-kmod-ctl`, `ovs-l3ping`, `ovs-ofctl`,
`ovs-parse-backtrace`, `ovs-pki`, `ovs-test`, `ovs-testcontroller`, `ovsdb-client`, `ovsdb-tool`,
`vtep-ctl`.

### libguestfs-tools

Share offline guest filesystem inspection and image access. Mutating workflows require separate tests on disposable images.

`guestfish`, `guestmount`, `guestunmount`, `libguestfs-make-fixed-appliance`, `libguestfs-test-tool`,
`virt-alignment-scan`, `virt-builder-repository`, `virt-builder`, `virt-cat`, `virt-copy-in`,
`virt-copy-out`, `virt-customize`, `virt-df`, `virt-dib`, `virt-diff`, `virt-edit`, `virt-filesystems`,
`virt-format`, `virt-get-kernel`, `virt-index-validate`, `virt-inspector`, `virt-list-filesystems`,
`virt-list-partitions`, `virt-log`, `virt-ls`, `virt-make-fs`, `virt-rescue`, `virt-resize`,
`virt-sparsify`, `virt-sysprep`, `virt-tail`, `virt-tar-in`, `virt-tar-out`, `virt-tar`, `virt-win-reg`.

### virt-p2v

Treat migration and image conversion as workflows over storage and guest configuration.

`p2v-building`, `p2v-hacking`, `p2v-release-notes`, `virt-p2v-make-disk`, `virt-p2v-make-kickstart`,
`virt-p2v-make-kiwi`, `virt-p2v`.

## Build and development

Start with Flex scanner tables and Bison parser tables. Reuse archive and ELF readers across build helpers. Run generated artifacts in the consuming build. Bash and GNU Make are external.

`git`, `perl`, `python3`, `flex`, `bison`, `m4`, `autoconf`, `automake`, `make`, `gcc`, `g++`, `ar`, `ld`,
`ld.so`, `ld-linux.so`, `ldconfig`, `ldd`, `pldd`, `sprof`, `size`, `readelf`, `objdump`, `objcopy`, `nm`,
`fakeroot`, `checkbashisms`, `cmake`, `nasm`.

## GNU roff utilities

Share roff input, macro expansion, and document processing. Add preprocessors and output drivers by format.

`eqn`, `geqn`, `gpic`, `groff`, `grog`, `grops`, `grotty`, `gtbl`, `neqn`, `nroff`, `pic`, `preconv`,
`soelim`, `tbl`, `troff`, `addftinfo`, `afmtodit`, `chem`, `eqn2graph`, `gdiffmk`, `glilypond`, `gperl`,
`gpinyin`, `grap2graph`, `grn`, `grodvi`, `groffer`, `grohtml`, `grolbp`, `grolj4`, `gropdf`, `gxditview`,
`hpftodit`, `indxbib`, `lkbib`, `lookbib`, `mmroff`, `pdfmom`, `pdfroff`, `pfbtops`, `pic2graph`,
`post-grohtml`, `pre-grohtml`, `refer`, `roff2dvi`, `roff2html`, `roff2pdf`, `roff2ps`, `roff2text`,
`roff2x`, `tfmtodit`, `xtotroff`.

## Miscellaneous

Assign each command to its actual operation, such as arithmetic, UUID generation, media, or stream monitoring.

`yes`, `seq`, `expr`, `factor`, `dc`, `reportbug`, `uuidgen`, `rig`, `progress`, `mt`, `rmt`, `ffmpeg`,
`irssi`, `yt-dlp`, `espeak`.

## Fun

Group terminal display and animation where they share an implementation. Prioritize after build and daily administration workloads.

`cmatrix`, `cowsay`, `sl`, `lolcat`, `toilet`, `fortune`, `aafire`, `aainfo`, `aasavefont`, `aatest`,
`bb`, `tty-clock`, `hollywood`.

## Shell scripting

Bash owns builtins that change the invoking shell. Independent predicates, argument parsing, and timers can also have external commands.

`line`, `read`, `readarray`, `readonly`, `getopt`, `getopts`, `export`, `sleep`, `builtin`, `caller`,
`command`, `declare`, `typeset`, `enable`, `let`, `local`, `mapfile`, `trap`, `set`, `unset`, `shopt`,
`test`, `shift`, `exec`, `select`, `until`, `true`, `false`.

## Scripting keywords

Bash parses and executes shell grammar. Verify these entries through scripts that invoke Rustbox tools.

`break`, `continue`, `return`, `if`, `elif`, `else`, `then`, `fi`, `case`, `esac`, `for`, `in`, `while`,
`do`, `done`.

## Deprecated

Map observed legacy invocations to a supported interface only after checking behavior. Route init and shutdown compatibility through rust-init.

`dhclient`, `arp`, `ifconfig`, `iptunnel`, `mii-tool`, `nameif`, `netstat`, `route`, `iwconfig`,
`iwevent`, `iwgetid`, `iwlist`, `iwpriv`, `iwspy`, `ifctrstat`, `ifdown`, `ifparse`, `ifquery`, `ifup`,
`egrep`, `fgrep`, `rgrep`, `ipset`, `cron`, `service`, `lesskey`, `skill`, `snice`, `ftp`, `scp`, `init`,
`telinit`, `runlevel`, `poweroff`, `reboot`, `shutdown`, `halt`, `brctl`, `telnet`, `lsipc`, `ipcs`,
`ipcmk`, `ipcrm`, `last`, `lpinfo`, `pg`, `tailf`, `tunelp`.

### iptables

Group legacy firewall rule parsing, listing, and translation by backend. Validate rule semantics against the corresponding Linux interface.

`iptables`, `ip6tables`, `arptables`, `ebtables`, `iptables-nft`, `ip6tables-nft`, `arptables-nft`,
`ebtables-nft`, `iptables-legacy`, `ip6tables-legacy`, `iptables-translate`, `ip6tables-translate`,
`ebtables-translate`, `iptables-restore-translate`, `ip6tables-restore-translate`, `iptables-save`,
`ip6tables-save`, `arptables-save`, `ebtables-save`, `iptables-nft-save`, `ip6tables-nft-save`,
`arptables-nft-save`, `ebtables-nft-save`, `iptables-legacy-save`, `ip6tables-legacy-save`,
`iptables-restore`, `ip6tables-restore`, `arptables-restore`, `ebtables-restore`, `iptables-nft-restore`,
`ip6tables-nft-restore`, `arptables-nft-restore`, `ebtables-nft-restore`, `iptables-legacy-restore`,
`ip6tables-legacy-restore`, `iptables-apply`, `ip6tables-apply`, `iptables-extensions`, `iptables-xml`,
`nfnl_osf`, `xtables-nft`, `xtables-legacy-multi`, `xtables-legacy`, `xtables-monitor`,
`xtables-nft-multi`, `xtables-translate`.

## Obsolete

Keep a historical reference for existing scripts. Require an identified consumer before assigning implementation work.

`rarp`, `plipconfig`, `slattach`, `airdriver-ng`, `faillog`, `lastb`, `lastlog`, `bccmd`, `hid2hci`,
`raw`.

## Pentesting

Reference inventory for defensive asset discovery, local diagnostics, and audit requirements.

`nc`, `netcat`, `hping3`, `medusa`, `mdk3`, `macchanger`, `crunch`, `hashcat`.

### cowpatty

Reference suite for Wi-Fi security assessment. Track wireless interface inventory and link diagnostics under networking.

`cowpatty`, `genpmk`.

### nmap

Reference suite for network inventory. Scope Rustbox work to authorized inventory and diagnostic workflows.

`nmap`, `ncat`, `ndiff`, `nping`.

### hydra

Reference suite. Local account and credential-policy auditing belongs to the identity and security categories.

`hydra`, `dpl4hydra`, `hydra-wizard`, `pw-inspector`.

### aircrack-ng

Reference suite. Radio inventory and link diagnostics belong to the networking engine.

`airbase-ng`, `aircrack-ng`, `airdecap-ng`, `airdecloak-ng`, `airdrop-ng`, `aireplay-ng`, `airgraph-ng`,
`airodump-join`, `airmon-ng`, `airodump-ng`, `airodump-ng-oui-update`, `airolib-ng`, `airserv-ng`,
`airtun-ng`, `besside-ng`, `besside-ng-crawler`, `easside-ng`, `packetforge-ng`, `tkiptun-ng`,
`wesside-ng`, `airventriloquist-ng`, `buddy-ng`, `makeivs-ng`, `ivstools`, `kstats`, `wpaclean`, `dcrack`.

### metasploit-framework

Reference suite. Track defensive asset and software inventory through their owning engines.

`msf-egghunter`, `msf-exe2vba`, `msf-exe2vbs`, `msf-find_badchars`, `msf-halflm_second`,
`msf-hmac_sha1_crack`, `msf-java_deserializer`, `msf-jsobfu`, `msf-makeiplist`, `msf-md5_lookup`,
`msf-metasm_shell`, `msf-msf_irb_shell`, `msf-nasm_shell`, `msf-pattern_create`, `msf-pattern_offset`,
`msf-pdf2xdp`, `msf-virustotal`, `msfconsole`, `msfd`, `msfdb`, `msfrpc`, `msfrpcd`, `msfupdate`,
`msfvenom`.

### john

Reference suite. Local account-format and password-policy inspection belong to the identity and security engines.

`john`, `SIPdump`, `base64conv`, `bitlocker2john`, `calc_stat`, `cprepair`, `dmg2john`, `eapmd5tojohn`,
`genmkvpwd`, `gpg2john`, `hccap2john`, `keepass2john`, `mailer`, `mkvcalcproba`, `putty2john`,
`racf2john`, `rar2john`, `raw2dyna`, `tgtsnarf`, `uaf2john`, `unafs`, `undrop`, `unique`, `unshadow`,
`vncpcap2john`, `wpapcap2john`, `zip2john`, `1password2john`, `7z2john`, `DPAPImk2john`, `adxcsouf2john`,
`aem2john`, `aix2john`, `andotp2john`, `androidbackup2john`, `androidfde2john`, `ansible2john`,
`apex2john`, `applenotes2john`, `aruba2john`, `atmail2john`, `axcrypt2john`, `bestcrypt2john`,
`bitcoin2john`, `bitshares2john`, `bitwarden2john`, `bks2john`, `blockchain2john`, `ccache2john`,
`cisco2john`, `cracf2john`, `dashlane2john`, `deepsound2john`, `diskcryptor2john`, `ecryptfs2john`,
`ejabberd2john`, `electrum2john`, `encfs2john`, `enpass2john`, `enpass5tojohn`, `ethereum2john`,
`filezilla2john`, `geli2john`, `hccapx2john`, `htdigest2john`, `ibmiscanner2john`, `ikescan2john`,
`ios7tojohn`, `itunes_backup2john`, `iwork2john`, `kdcdump2john`, `keychain2john`, `keyring2john`,
`keystore2john`, `kirbi2john`, `known_hosts2john`, `krb2john`, `kwallet2john`, `lastpass2john`,
`ldif2john`, `libreoffice2john`, `lion2john`, `lotus2john`, `luks2john`, `mac2john`, `mcafee_epo2john`,
`monero2john`, `money2john`, `mosquitto2john`, `mozilla2john`, `multibit2john`, `neo2john`, `office2john`,
`openbsd_softraid2john`, `openssl2john`, `padlock2john`, `pcap2john`, `pdf2john`, `pem2john`, `pfx2john`,
`pgpdisk2john`, `pgpsda2john`, `pgpwde2john`, `prosody2john`, `ps_token2john`, `pse2john`, `pwsafe2john`,
`radius2john`, `restic2john`, `sap2john`, `sense2john`, `signal2john`, `sipdump2john`, `ssh2john`,
`sspr2john`, `staroffice2john`, `strip2john`, `telegram2john`, `tezos2john`, `truecrypt2john`, `vdi2john`,
`vmx2john`, `zed2john`.

## GRUB CLI

These commands run before Linux starts. Track them as GRUB compatibility references and test generated boot artifacts in a VM.

### Loader commands

Group preboot image loading and chainloading by image format and firmware contract.

`appleloader`, `freedos`, `kfreebsd_loadenv`, `kfreebsd_module_elf`, `kfreebsd_module`, `kfreebsd`,
`knetbsd_module_elf`, `knetbsd_module`, `knetbsd`, `kopenbsd`, `kopenbsd_ramdisk`,
`legacy_initrd_nounzip`, `legacy_initrd`, `legacy_kernel`, `module2`, `module`, `multiboot2`, `multiboot`,
`ntldr`, `plan9`, `pxechainloader`, `truecrypt`, `xnu_kernel64`, `xnu_kernel`, `xnu_kextdir`, `xnu_kext`,
`xnu_mkext`, `xnu_ramdisk`, `xnu_resume`, `xnu_splash`, `chainloader`, `initrd`, `initrd16`, `linux`,
`linux16`, `xen_hypervisor`, `xen_module`.

### General commands

Group preboot terminal selection and serial settings under the bootloader interface.

`serial`, `terminal_input`, `terminal_output`, `terminfo`.

### Command-line commands

Track bootloader scripting, storage, verification, and display separately from identically named Linux commands.

`[`, `acpi`, `authenticate`, `background_color`, `background_image`, `badram`, `blocklist`, `boot`, `cat`,
`clear`, `cmosclean`, `cmosdump`, `cmostest`, `cmp`, `configfile`, `cpuid`, `crc`, `cryptomount`,
`cutmem`, `date`, `devicetree`, `distrust`, `drivemap`, `echo`, `efitextmode`, `eval`, `export`, `false`,
`fwsetup`, `gdbinfo`, `gettext`, `gptsync`, `halt`, `hashsum`, `help`, `hexdump`, `insmod`, `keystatus`,
`list_env`, `list_trusted`, `load_env`, `loadfont`, `loopback`, `ls`, `lsfonts`, `lsmod`, `md5sum`,
`module`, `multiboot`, `nativedisk`, `normal`, `normal_exit`, `parttool`, `password`, `password_pbkdf2`,
`plainmount`, `play`, `probe`, `rdmsr`, `read`, `reboot`, `regexp`, `rmmod`, `save_env`, `search`,
`sendkey`, `set`, `sha1sum`, `sha256sum`, `sha512sum`, `sleep`, `smbios`, `source`, `test`, `true`,
`trust`, `unset`, `verify_detached`, `videoinfo`, `wrmsr`.

### Networking commands

Track bootloader network setup and discovery in the preboot environment.

`net_add_addr`, `net_add_dns`, `net_add_route`, `net_bootp`, `net_del_addr`, `net_del_dns`,
`net_del_route`, `net_dhcp`, `net_get_dhcp_option`, `net_ipv6_autoconf`, `net_ls_addr`, `net_ls_cards`,
`net_ls_dns`, `net_ls_routes`, `net_nslookup`, `net_set_vlan`.

### Undocumented commands

Keep these as compatibility references until a concrete boot recipe establishes their behavior.

`all_functional_test`, `backtrace`, `boottime`, `cacheinfo`, `cbmemc`, `cmosset`, `coreboot_boottime`,
`dump`, `efiemu_loadcore`, `efiemu_prepare`, `efiemu_unload`, `exit`, `extract_entries_configfile`,
`extract_entries_source`, `extract_legacy_entries_configfile`, `extract_legacy_entries_source`,
`extract_syslinux_entries_configfile`, `extract_syslinux_entries_source`, `fakebios`, `file`, `fix_video`,
`fpswa`, `functional_test`, `gdbstub_break`, `gdbstub`, `gdbstub_stop`, `hdparm`, `hexdump_random`, `inb`,
`inl`, `inw`, `jpegtest`, `keymap`, `legacy_check_password`, `legacy_configfile`, `legacy_password`,
`legacy_source`, `loadbios`, `lsacpi`, `lsapm`, `lscoreboot`, `lsdev`, `lsefi`, `lsefimmap`,
`lsefisystab`, `lsmmap`, `lspci`, `lssal`, `lsspd`, `macppcbless`, `mactelbless`, `net_set_vlan`, `outb`,
`outl`, `outw`, `pcidump`, `pngtest`, `read_byte`, `read_dword`, `read_word`, `setpci`, `suspend`,
`syslinux_configfile`, `syslinux_source`, `test_blockarg`, `testload`, `testspeed`, `tgatest`, `time`,
`tr`, `usb`, `vbeinfo`, `vbetest`, `videotest`, `write_byte`, `write_dword`, `write_word`, `xen_cat`,
`xen_ls`, `xnu_devprop_load`, `xnu_uuid`, `zfs-bootfs`, `zfsinfo`, `zfskey`.
