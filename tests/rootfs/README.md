# Package lifecycle in a disposable boot

The [optional upstream overlays](admin/README.md) cover administration, network services, filesystem recovery and virtual consoles. They share one packaging helper and can be selected separately. The [job tests](wave-jobs.sh) exercise native pidof, renice and run-parts.

Use a clean Rustbox full or compact stage, a native Linux 6.12.0 kernel with Landlock and the matching test module. The provider is the separate zpk-rs package engine. This check used version 1.0.3 at commit `ec54237254993c15d4d67e40ed1711af51b37e8a` without its optional OS builder. Cargo uses the provider's own lockfile and needs its dependency cache populated. Set `ZIG` to an absolute path to Zig for cross-compiling the provider's C libraries, or supply the target C toolchain in the environment. The two tested builds used Zig 0.14.1.

Run from the Rustbox checkout with `arch` set to `aarch64` or `x86_64` and an absolute work path.

```sh
tests/rootfs/build-provider.sh ../zpk-rs "$arch" "$work/zpk"
make release install TARGET="$arch-unknown-linux-musl" DESTDIR="$work/root" \
  ZPK_BIN="$work/zpk/$arch-unknown-linux-musl/release/zpk"
python3 tests/rootfs/packages.py "$work/packages"
rustc -O --edition=2024 tests/pkgconf-boot.rs -o "$work/boot"
rustc -O --edition=2024 --target "$arch-unknown-linux-musl" -C linker=rust-lld \
  -C strip=symbols tests/pkgconf-boot.rs -o "$work/probe"
```

On Linux of the target architecture, run the following with the staged files, guest probe, fixtures and module available locally.

```sh
tests/rootfs/image.sh "$arch" "$work/root" "$work/probe" "$module" "$work/packages" "$work/image"
```

Boot the generated archive using the host driver and QEMU. The guest has no network interface and the probe runs as a one-shot service under the in-tree rust-init.

```sh
"$work/boot" --image "$arch" "$kernel" "$work/image/root.gz" "$work/boot-log"
grep RUSTBOX_ZPK_PASS "$work/boot-log/serial.log"
grep RUSTBOX_MOUNT_PASS "$work/boot-log/serial.log"
```

This exercises a new database under `/run`, two local package versions, installed payload and owner checks, removal and a final inventory check. Before upgrading, the probe tries a half-copied version 2 archive and requires failure with the version 1 payload, service definition and owner still present. The generator packages a version file and a native service definition. The generator signs both packages and their separate repository indexes with one disposable RSA key. OpenSSL verifies each RSA/SHA-256 signature. The APK v2 Q1 control identifier is used for index compatibility. Only the public key enters the guest. The service runs zpk verify and installs both fixtures without an untrusted-package override. Transactions disable package scripts and network access. The persistent disk test below exercises the signed local indexes and package scripts. The probe, test packages and marker are absent from the staged root. Omit `ZPK_BIN` for the base tools alone.

The image builder supplies an fstab only in the guest. PID 1 mounts tmpfs with an escaped target and ordered access flags. The probe checks the kernel's live mount table, mode, writes, duplicate suppression, noauto, unmount, mount by type and a same-device bind. Do not invoke the guest probe on a running host.

For the read-only util-linux checks, run `python3 tests/rootfs/mounts.py "$root/usr/bin"` on Linux. To replay the independent option model, run `FSTAB_TRACE="$PWD/fstab.trace" cargo test --frozen -p rustbox-init-core --test order` on the target and `lean --run proofs/MountOptions.lean fstab.trace` on the proof host. The trace covers every ordered triple of 15 options. Lean proves last-setting and preservation rules for individual flags and checks the observations. It does not verify the Rust parser or Linux syscalls for all inputs.

## Filesystem signatures

On a Linux fixture host with e2fsprogs and util-linux, run `python3 tests/rootfs/blkid.py --generate heads`. Transfer that directory to both Linux targets and run `python3 tests/rootfs/blkid.py "$root/usr/bin" heads`. The driver reconstructs sparse test files from the first 128 KiB of each image. It never enables swap or mounts a filesystem.

Both profiles passed 66 util-linux comparisons on each architecture. The checks cover default and low-level probing, output modes, tag and token selection, missing and short files. The independent checks include refusal of a FIFO and unchanged fixture bytes. Rustbox emits the swap last block as in util-linux 2.41.5. Version 2.39.3 omits it. A synthetic 64-bit ext header exercises the high block count in the filesystem size. The test uses the complete block count times block size since the tested util-linux calculation discarded the high word.

The guest [block checks](mounts.rs) read exactly 4,096 bytes from each test device. The read-only disk must have the expected MBR magic and disk ID. The swap fixture must have the version-1 magic, last page index 4,095, label and nonzero UUID. The ext4 loop image must have the expected superblock magic and nonzero UUID. The driver compares the CLI values with the bytes and checks that these header reads and queries leave all 4,096 bytes unchanged. The UUID check repeats after the ext4 remount sequence. Only QEMU virtual disks and a guest loop device are covered.

## Partition tables

Run `python3 tests/rootfs/partitions.py "$root/usr/bin" layouts.trace` on each target with util-linux fdisk, sfdisk and blkid available as references. The driver creates sparse regular files in a private temporary directory. It compares complete dumps, disk sizes, selected numeric columns and label tags. It checks write refusal, damaged headers and entry arrays, and compares bytes before and after read-only operations. Run `lean --run proofs/PartitionBounds.lean layouts.trace` to check 63 further observations. Lean proves bounds, extent length and nonintersection properties for natural-number sector intervals. The finite observations connect the model to fdisk output on two-entry DOS images.

The reader uses upstream mbrman 0.7.0 without features. The crates.io archive SHA-256 is `f218900724d0a49bcd9322febf774e4fb0703a2b3c65cd7570568c4e6647ee43`. The vendored source is unchanged. GPT uses the existing little-endian and CRC implementations. The evaluated gpt_disk_io 0.17.0 requires bytemuck. The GPT profile accepts revision 1.0 headers of 92 bytes and at most 4,096 entries of 128 bytes. Dumps reject control characters, quotes and backslashes in names. Device paths must be UTF-8. There is no automatic recovery.

Run `python3 tests/rootfs/partition-create.py "$root/usr/bin" created.trace` and `lean --run proofs/PartitionBounds.lean created.trace`. The driver only uses private regular images. It compares four full images against util-linux, edits each primary type with both tools and checks the one-byte change. The trace comes from reparsing raw sector bytes or checking every byte after rejection. Both the read and write tests use the same Lean acceptance condition for 63 two-entry layouts.

Run `python3 tests/rootfs/partition-edit.py "$root/usr/bin" edited.trace` and `lean --run proofs/PartitionEdits.lean edited.trace` for primary metadata changes. Use `sfdisk --disk-id IMAGE [0xXXXXXXXX]` for an eight-digit hexadecimal ID. Use `sfdisk --activate IMAGE` to list bootable partitions, append primary numbers to replace the selection or append a single dash to clear it. `-A` is equivalent. Writes require an unshared regular file with one or more supported DOS primaries. Keep offline copies for recovery. The tests use four 1 MiB partitions in an 8 MiB image with marked payloads and check every byte. They compare reads and the result of writes. The Rustbox editing commands are silent on successful writes.

Creation accepts a script up to 8192 bytes starting with `label: dos`. Use one to four lines such as `start=2048, size=4096, type=83, bootable`. Units are sectors of 512 bytes. The optional label ID uses `label-id: 0x12345678` before the partitions. Supported primary types are 82, 83, b, c and ef. Dry runs (`-n`) take the same exclusive advisory lock on a writable image as creation. To query or change a primary type use `sfdisk --part-type IMAGE NUMBER [TYPE]`. Work on offline copies. The lock requires cooperating writers. A short write or sync failure can leave an incomplete update.

## Read-only disk and process checks

Set `RUSTBOX_TEST_DISK=1` on the host boot-driver command for a fresh, read-only 16 MiB virtio block device. The driver creates a sparse DOS image with one partition in the new boot-log directory. The guest kernel must have a built-in virtio block driver. Check for `RUSTBOX_DISK_PASS` and the final boot marker. No host block device is used.

Run `python3 tests/rootfs/processes.py "$root/usr/bin" /usr/bin` with procps-ng and psmisc in the reference directory. An optional third argument selects a separate psmisc directory. The test starts three private child processes and compares snapshots, extended regular expressions, count and list modes, parent filters, argument matching and selection by start time. The child names exercise whitespace and a closing parenthesis. The two signal-zero comparisons use the same selection predicates as the signal delivery check. The test sends TERM only to the newest matching child and verifies the other two survive. A separate nested child tree keeps the observer outside the selected subtree. Its ASCII rendering must match psmisc byte for byte both with and without PIDs.

Run TLC on [ProcessSelection.tla](../../proofs/ProcessSelection.tla) with its adjacent configuration. The model allows up to three occupants of a PID slot with identical start ticks. It checks eventual completion and that a delivered signal refers to the process observed at both checks. Changing the send step to use the live numeric PID instead of the pinned generation violates NoReplacement. The model assumes Linux pidfd identity semantics. A process can change its own name or image after the final read.

## Counter and key reports

Run `python3 tests/rootfs/counters.py "$root/usr/bin" /usr` with the reference vmstat in bin and sysctl in sbin under the second argument. The independent rate calculation uses uptime and raw counters. Linux iowait can decrease, so the monotonicity check excludes it. Capture a plain `vmstat` from each installed profile and run `lean --run proofs/CpuShares.lean REPORT...` against the saved reports.

## Swap checks

Run `python3 tests/rootfs/swap.py "$root/usr/bin" swap.trace` on Linux with util-linux and procfs available. The regular-file comparisons run entirely in a private temporary directory. They use the generated UUID as input to util-linux and compare every byte of the images. Run `lean --run proofs/SwapExtent.lean swap.trace` to check the observed signature positions, versions and usable page ranges.

Use `RUSTBOX_TEST_SWAP=1` on the host boot driver in a separate run from the read-only disk check. It creates a fresh 16 MiB image behind a QEMU snapshot. The guest checks the drive serial and capacity and requires an empty swap table before running the write test. Require both RUSTBOX_SWAP_PASS and RUSTBOX_BOOT_PASS. No host swap configuration is used.

## Loop-backed filesystem

Set `RUSTBOX_TEST_VOLUME=1` for both image.sh and the host boot command. Build the fixture with e2fsprogs or supply a compressed blank 16 MiB ext4 filesystem named loop.ext4.gz in the parent of the new image directory. The guest kernel needs loop, ext4 and discard support. The test attaches only the copy carried inside its own initramfs. It exercises freeze and thaw on that mount, checks trim and read-only behavior, then reuses the same loop number for a 1 MiB mapping at offset 4 KiB. Require RUSTBOX_VOLUME_PASS and the boot marker. The read-only virtio test can run alongside it.

## Persistent root and package state

On Linux with e2fsprogs, build a fresh test disk from the staged root, static guest probe and local package fixtures. Boot a separate copy with QEMU. The host driver uses TCG and the guest kernel must include virtio block, devtmpfs and ext4.

```sh
# Stage Bash from the target Linux builder. Keep the shell out of the release.
tests/rootfs/guest-shell.sh "$work/shell"
tests/rootfs/persistent.sh "$work/root" "$work/probe" "$work/packages" "$work/ext" "$work/shell"
python3 tests/rootfs/reboot.py "$arch" "$kernel" "$work/ext/root.ext4" "$work/boots"
e2fsck -fn "$work/boots/guest.raw"
dumpe2fs -h "$work/boots/guest.raw" | grep 'Filesystem state'
debugfs -R 'cat /rb-hooks' "$work/boots/guest.raw"
lean --run proofs/PackageBoot.lean "$work/boots"
```

The first boot installs 1.0 on the test disk with no automatic enablement. An explicit rust-init enable triggers a live reload and the service writes its version to /run. The second boot checks version 1, the payload and database owner before upgrading to 2.0. The third checks version 2 before disabling and removing the package. The fourth checks absence of the service, enablement marker, payload and package record. The serial logs must contain exactly one service marker per boot for the sequence 1, 1, 2 and none on boot four. Each boot must log its own stage, the ext4 read-only remount and poweroff. All four profile and architecture combinations passed. Network access stays disabled. These disks include the target builder’s external Bash and shared libraries. The signed local repositories are selected by path in /etc/apk/repositories. The driver installs by name, makes the second archive temporarily unavailable, requires upgrade to fail and checks the original owner, payload, unit and running version before retry. The two package scripts record the installed versions after install and upgrade. The final hook log must contain exactly `post-install rb-test 1.0-r0 1` followed by `post-upgrade rb-test 2.0-r0 2`. Lean compares the serial observations with a model of package version, service enablement, hook count and startup. Power loss during publication remains untested. The base image contains a dedicated one-shot service and signed test fixtures. Never use it as a production root.

### Administrator service overrides

Set `RUSTBOX_TEST_OVERRIDE=1` for both persistent.sh and reboot.py. Combine with the recovery and repository reboot options below for five cold boots. Rebuild the probe first. Use `lean --run proofs/PackageBoot.lean --override "$work/boots"` for this mode.

After the first live start the probe creates /etc/rust-init/services/rb-service.toml with mode 0640. Its command reads the installed payload and reports local-1 or local-2. The package command reports its own version directly. A short download, reboot and retry must leave the local definition in effect while the package-owned unit updates to version 2. The probe compares the source and enabled status reported by rust-init services with the expected inventory. It checks the local bytes, mode and owner and reports the inode at each subsequent package observation. After disablement and removal the final boot must retain the file without launching the service. The driver and Lean both require the original inode throughout. This tests an orderly shutdown after a transfer failure. It does not simulate a power cut during disk writes.

### Service recovery

Set `RUSTBOX_TEST_RECOVERY=1` for both persistent.sh and reboot.py with a freshly compiled probe. This also works with the interrupted repository mode below. On each boot the supervisor launches a test service as rbworker. That service records its PID and exits with status 17. The replacement records a second PID and waits for shutdown. The observer checks the record owners, absence of the old process, replacement process name and parent. After the boot run use `lean --run proofs/InitRetry.lean --boots "$work/boots"/stage*.log` and include interrupt.log for the five-boot mode. This checks the supervisor's reported delay and lifecycle order against the recorded PIDs.

### Signed repository over loopback

For a new disk and boot directory set `RUSTBOX_TEST_REPOSITORY=1` for **both** persistent.sh and reboot.py to fetch by name over HTTP. Set it to `reboot` for both to add a cold boot before retry. Repeat the filesystem and Lean checks above. Use only the synthetic test environment with QEMU `-nic none`. The repository listens on guest loopback only. The provider's plain HTTP option applies only to those index and package transfers. Package signature checks stay enabled. No private signing key enters the guest.

The server serves only the two synthetic version directories and returns 404 for the optional delta. In an earlier trial the fixture stopped serving when it saw the delta request and the guest timed out. The corrected fixture records complete indexes, half-length responses and complete packages independently. Each initial update must fetch exactly one index. The interrupted transfer advertises the complete length and disconnects halfway. The test checks the prior payload, unit, recorded owner, hook log, enablement and running service version before retry.

In the five-boot test the second boot shuts down after this failure. The third starts version 1, verifies the same state, and upgrades with one complete package transfer and no additional index fetch. Version 2 starts on boot four before removal. Boot five confirms removal. Lean checks transaction and service order, including the transfer records in this mode. All four combinations of architecture and profile passed both modes. The [delivery model](../../proofs/PackageDelivery.tla) uses two chunks and allows one short attempt before successful delivery. It compares an immediate retry and an orderly restart with the same index. Weak fairness applies to the aggregate next step. The model treats successful publication and its hook as one transition. The test covers application-level transfer failure with clean shutdown. It does not cover abrupt power loss, external connectivity, HTTPS or trust-store provisioning.

## Process launch settings

Run `python3 tests/rootfs/scheduler.py "$root/usr/bin" affinity.trace` on Linux with CPUs 0 through 3 available and util-linux commands in /usr/bin. The optional trace requires these four CPUs. Check it with `lean --run proofs/Affinity.lean affinity.trace`. The test inspects only its own PID and changes settings only for child commands. For each nonempty subset of the first four CPUs it observes sched_getaffinity after exec using both a list and a hexadecimal mask.

## PCI and log reports

Run `python3 tests/rootfs/reports.py "$root/usr/bin"` with sysfs and util-linux. The host comparisons use a private syslog-format file. Only the volume guest test checks the kernel ring, by requiring the startup line in two consecutive snapshots.

## Child monitoring and open descriptors

Run `python3 tests/rootfs/watch.py "$root/usr/bin" /usr/bin` with procps watch and a shell available. The test compares invocation counts using a private file, verifies merged output and checks that M4 still observes shell status. The ordinary command mode of watch uses /bin/sh. Use -x for direct execution.

Run `python3 tests/rootfs/descriptors.py "$root/usr/bin"` as an ordinary user with an accessible working directory. It inspects only that Python process. The fixture compares names with os.readlink, including a deleted file with a newline, and verifies that data in the pipe remains unread.

A staged install with ZPK_BIN supplies `/etc/apk/protected_paths.d/10-rustbox-services.list` when absent. Its one prefix covers package-owned definitions only. Without it the first persistent upgrade in these tests left the active unit at version 1 and wrote version 2 beside it with the .apk-new suffix. Preserve local overrides in /etc/rust-init/services. Check the effective policy separately if a local rules file exists.

## Filesystem signature removal

Generate the same heads as for blkid. Run `python3 tests/rootfs/wipefs.py "$root/usr/bin" heads wipe.trace` on each Linux target, then `lean --run proofs/WipeExtent.lean wipe.trace`. The test uses only private regular files. It compares every byte against util-linux and an independent expected image, checks unchanged files after refusals, and constructs overlapping swap and ext4 signatures with both valid and damaged ext4 checksums. The trace records actual changed intervals. Keep the swap fixture at the tested 4 KiB page size.

## Namespace launch

In a disposable guest image build enable `RUSTBOX_TEST_NAMESPACES=1` for image.sh. Use a kernel with mount, UTS, IPC, network and cgroup namespaces. Check `RUSTBOX_NAMESPACE_PASS 62` and the boot marker, then run `lean --run proofs/Namespaces.lean serial.log`. The probe compares each launch with the namespace inodes of itself and its own waiting child. It joins that child for the duration of a tmpfs test and verifies the mount never appears in the parent. Both profiles passed on ARM64 and x86_64. These checks require guest privileges and are only intended for the private QEMU fixture.

## DNS

Run `python3 tests/rootfs/dns.py --bind reference.json` on a host with BIND dig and nslookup in /usr/bin. The reference runs on a temporary high port. Copy the file to the test Linux environment and run `python3 tests/rootfs/dns.py "$root/usr/bin" reference.json dns.trace` where loopback TCP/UDP 53 are free and available to the test user. The driver uses an explicit server on 127.0.0.1. It never replaces the system resolver. The 14 comparisons include IPv4, IPv6, reverse, alias, truncated UDP retry, TCP, TTL, NXDOMAIN and empty answers. Host output is checked independently. Run `lean --run proofs/DnsSelection.lean dns.trace` for 32 combinations of status, owner, alias and requested versus returned address type.

## Local source downloads

Run `cargo test --frozen -p rustbox-fetch --lib` on each Linux target. Run `python3 tests/rootfs/fetch.py "$root/usr/bin" source.tar.gz fetch.trace` in an isolated working directory with Python ssl, openssl and localhost mapped to loopback. Then run `lean --run proofs/FetchPublication.lean fetch.trace` and `lean --run proofs/FetchRedirect.lean fetch.redirect`. The second trace records exit status, final contents and server request counts. Tests include a relative URL with repeated slashes and a query, 301/302/303/307/308 chains, ten versus eleven redirects, an HTTP to HTTPS transition, rejected HTTPS downgrade, wrong issuer, user information, repeated and oversized Location fields, a loop and a truncated final response. The tested input was the crates.io archive of simple-dns 0.13.1, SHA-256 `8aea2b78df6bbe38fb98d2c8140ada65fb63a314246a0c38626140dd21c69ff7`. This is test data only. The temporary directory contains one-use certificates and keys and is removed after the test.

The test compares stdout and the full published file with the original source. It also runs system curl where available. Each transport has a chunked success, digest mismatch, short body and missing resource. A wrong hostname and unrelated trust root must fail without replacing the existing file. The trace records status and file identity. Additional checks cover a missing output, linked files and temporary-file cleanup. Tests use local HTTP/1.1 and OpenSSL TLS 1.3 with the supplied CA. No external servers or host trust-store changes are involved.

## Local network in a disposable guest

Use the [guest kernel configuration](../module-tools/README.md#clean-kernel-through-boot), `RUSTBOX_TEST_NETWORK=1` when building the test image, and QEMU with `-nic none`. Require RUSTBOX_NETWORK_PASS and RUSTBOX_DELIVERY_PASS in the serial log. For both address families the guest must reject binds before assignment and after removal. It must exchange binary UDP payloads in both directions while assigned and verify the sender addresses. The network test uses guest loopback and, for the five-module image, a dummy interface with no external link. Require RUSTBOX_GATEWAY_PASS in that image. IPv4 and IPv6 routes through a gateway must appear in both the Rustbox listing and the kernel route tables. Duplicate adds must fail, deletion must remove each route, and unloading the dummy driver must remove the device. It compares link flags with sysfs, binds sockets to added IPv4 and IPv6 addresses, rejects duplicates and bad prefixes, checks both route tables against procfs, then removes the entries. It compares numeric ss rows with private listening, datagram and connected sockets. An in-guest DNS server handles two queries from the staged client, which then fetches an HTTP response by name from the loopback server. Loopback is brought down before completion.

## Paging

On Linux run `python3 tests/rootfs/pager.py "$root/usr/bin"`. The fixture owns a pseudo-terminal, sets its dimensions and compares termios before and after each process. Cases include page and row motion, search and repeat, first and last pages, UTF-8 and control rendering, interruption during the prompt and search, and quitting a still-open input pipe. Redirection is checked against the exact source bytes including all 256 byte values.

### Scripted editing

Record the reference with `python3 tests/rootfs/editor.py /usr/bin/ed ed.json --record` (GNU ed 1.21.1). Copy that same JSON to each Linux target. Use `python3 tests/rootfs/editor.py "$BIN/ed" ed.json ed.trace` and `lean --run proofs/Editor.lean ed.trace`. The harness preserves the multicall link name and uses a private temporary directory.

### ZIP interoperability

Use `python3 tests/rootfs/zip.py --reference fixtures` on a system with Info-ZIP. Transfer the two files in fixtures to each Linux target. With a fresh output directory, run `python3 tests/rootfs/zip.py "$BIN" fixtures out`. Return the two generated archives, run `unzip -t` from Info-ZIP on each and run `lean --run proofs/ZipLayout.lean out/*.zip`.

### JSON filters

Record status and stdout with `python3 tests/rootfs/json_query.py /usr/bin/jq jq.json --record` (jq 1.7.1-apple). Copy the same JSON to each test system and run `python3 tests/rootfs/json_query.py "$BIN/jq" jq.json jq.trace`. Use `lean --run proofs/JsonInteger.lean jq.trace` to check the additional integer arithmetic results. Use `lean --run proofs/JsonLines.lean jq.trace.lines` for raw line lengths. The latter test sends all eight-character patterns of LF and x in a single stream, ending with an unterminated record. The pipe test also requires the first complete line to be readable before EOF.

A persistent ARM64 run caught interleaved serial output from the service and PID 1. The service now assembles a complete console line and writes it before publishing readiness. The verifier still requires an exact version line on stages 1–3 and no version line on stage 4. The interrupted run is excluded. A new matrix passed all 16 cold boots and four offline filesystem checks.

### Release archive consistency

Build full and compact installations into separate empty directories. Keep each install paired with its Cargo feature selection. Run the following for both architectures before comparing with the boot images.

```sh
python3 -B tests/rootfs/release.py --compare-install "$full" "$release/rustbox-full-$arch.tar.gz"
python3 -B tests/rootfs/release.py --compare-install "$compact" "$release/rustbox-compact-$arch.tar.gz"
```

The comparison checks the non-directory inventory, file modes and bytes, and symlink targets. It catches a binary copied between profiles even when the executable sizes match.

Run `python3 tests/rootfs/release.py "$release"` in the repository. The release directory contains the rustbox-{full,compact,rootfs,smallroot}-ARCH.tar.gz files, linux-6.12.0-ARCH.tar.gz with full.cpio.gz and compact.cpio.gz, glibc-2.39-ARCH-sysroot.tar.gz, and ARCH/{sysroot.sha256,symlinks.txt} from each installed glibc tree. The checker reads trusted local archives in memory.

Each newc image must carry the corresponding staged files and links, including zpk and its protection rules. The checker compares contents, modes, ELF machine, the five matching modules and modules.dep. Linux symlinks have mode 0777 even when the Darwin staging tree records 0755. Guest-only fixtures, configuration and the probe are additional entries. The glibc checks compare all regular file bytes including hardlinked files and every symlink target. The release checker also requires direct links to an installed executable, the two PID 1 paths, and the same names, command modes and link targets on each architecture. Within an architecture only objdump can be missing in compact. Each profile is compared with its own boot image. Independently compiled binaries of the same name and size can differ in bytes across profiles. These checks complement the actual boots.

### Timed procfs reports

Run `python3 tests/rootfs/sampling.py "$root/usr/bin" /usr samples.trace` with procps-ng free and vmstat installed under /usr/bin. Run `lean --run proofs/CpuShares.lean --series samples.trace` on the host. The test compares free headings and blank lines, checks counts and minimum elapsed times, excludes an extra final sleep, bounds vmstat interval rates with independent kernel snapshots and checks invalid requests. It samples the same pinned files each time. Concurrent changes between file reads, hotplug and monitoring beyond the tested intervals remain unqualified.

### Service identities

For a separate AddressSanitizer check on the ARM64 Mac host, use the following command with the test toolchain. The 16 portable init-core tests passed with rustc 1.99.0. This excludes Linux-only code, including fstab and the PID 1 platform bindings.

```sh
RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Zsanitizer=address -Cdebuginfo=1" \
    cargo test --target aarch64-apple-darwin --frozen -p rustbox-init-core --tests
```

The persistent fixture uses synthetic account files on its private ext4 disk. The local configuration masks a vendor declaration. Each boot runs a one-shot service by user name and checks the UID and primary GID on a newly created file. The probe compares all four account files byte for byte, including membership and automatic assignment, checks modes and ownership and prints RBACCT. The reboot driver requires stable inodes across all four stages. No host account files are involved.

On each Linux target run `ACCOUNT_TRACE="$PWD/allocation.trace" cargo test --frozen -p rustbox-init-core --test accounts` in a private directory with the workspace manifest. Run `lean --run proofs/ServiceIds.lean allocation.trace` on the returned trace. Each bit reserves a candidate ID through a group ID, user ID or existing primary group. The trace contains all 256 subsets of 100 through 107. Test exhaustion separately over all 900 candidates. Run `tlc -config proofs/ServiceIds.cfg proofs/ServiceIds.tla` for two cooperating invocations of an identical batch, each interrupted at most once and retried under weak fairness.

Use trusted, quiescent boot trees. This subset reads UTF-8 regular files with one link, up to 1 MiB per database and 1 MiB combined declarations. It supports u NAME [ID [COMMENT [HOME [SHELL]]]], g NAME [ID] and m USER GROUP with a dash for omitted optional fields. Membership runs after user and group creation. Explicit IDs exclude zero and the maximum u32. Existing users retain their attributes. Home paths are created for new users without changing ownership. Shell paths are stored as data. A declaration error warns and skips the batch.

The runtime locks the etc directory against cooperating writers, stages all changed databases and publishes gshadow, group, shadow and passwd in that order. Each rename is individually synced. Existing UID, GID and rwx bits are preserved. ACLs and extended attributes are outside this profile. Interrupted updates can leave a prefix of changes, created directories or temporary files. The model assumes individual successful renames, identical plans on retry and durable sync. It excludes power failure and unrelated account editors.

## Accounts, loopback networking and SSH

[The guest test](nine.sh) runs as PID 1 inside [a temporary QEMU initramfs](nine.py) without a disk or a network interface other than loopback. **Do not run the shell script on a host.** The Python driver uses host cpio with newc and root ownership, QEMU system emulation and local Alpine 3.22 main packages for the matching architecture. It copies a fixed set of files. The guest references are test inputs only.

Use a directory of trusted local APKs with the filenames below. The driver expects the Alpine linux-virt package renamed to `virt.apk` and the remaining packages named without versions.

| Local files | Version used |
| --- | --- |
| virt.apk | 6.12.121-r0 |
| busybox.apk | 1.37.0-r21 |
| musl.apk | 1.2.5-r13 |
| libcrypto3.apk | 3.5.10-r0 |
| zlib.apk | 1.4-r0 |
| openssh-server.apk, openssh-server-common.apk, openssh-keygen.apk | 10.0_p1-r12 |

```sh
for arch in aarch64 x86_64; do
  for profile in full compact; do
    python3 tests/rootfs/nine.py "$arch" "$work/$profile-$arch/usr/bin" \
      "$work/virt-$arch" "$work/$arch-$profile.serial" || exit 1
  done
done
```

Each of the four runs passed the following checks.

* Create a locked local login with a matching primary group, allocate system and login IDs and reject duplicates and UID zero. Change a disposable password using the console and a pipe. Check confirmation failure, no terminal echo, restored terminal settings, unchanged shadow data on failure, shadow mode, status, locking, unlocking and expiry. Check target UID, GID, login directory and rejection of non-root administration and root targets.
* Exchange IPv4 and IPv6 ICMP datagrams over loopback. Send binary data to a BusyBox TCP listener and receive its reply. The guest permits group zero to open Linux ping sockets. These commands accept numeric addresses and localhost. The TCP client closes its send half at stdin EOF.
* Load crc32c_generic, libcrc32c, nfnetlink and nf_tables. Create an inet table, check filtered and unfiltered listings, reject duplicate creation, list empty chains and sets, delete the table and verify absence. The packaged Rustbox 6.12.0 kernels lack CONFIG_NF_TABLES. These results apply to the Alpine kernel above.
* Generate fresh Ed25519 host and user keys in memory-backed files. Compare public keys in both directions with OpenSSH and compare fingerprints. Check host-key generation twice, refuse existing outputs, private files with loose modes and final symlinks. Use a loopback OpenSSH server with password authentication disabled. Reject a wrong host key, execute a command with the pinned key, distinguish stdout and stderr, propagate status 17 and transfer 1,100,000 bytes across a receive window update.

### Command boundaries

The four account links share `rustbox-accounts`. Install it as 0755. It accepts an existing root caller only. `useradd [-r] [-M] [-u UID] [-s SHELL] [-d HOME] NAME` records the home path without creating a home. The shared PID 1 writer locks the trusted /etc directory and stages changes before publishing passwd last. Each rename is atomic. The files together have no rollback after an interruption. Use cooperating writers. The lock does not coordinate with other account implementations.

`passwd NAME` needs a canonical terminal and an existing shadow row. The pipe-only `passwd --stdin NAME` reads one nonempty line of up to 256 bytes through EOF. Both use musl SHA512-crypt with 100,000 rounds. Status reports shadow days. Other operations are -l, -u and -e. `su [-] [-s SHELL] [-c COMMAND] NAME` and `sudo [-n] -u NAME [--] COMMAND ...` set the selected non-root user's groups, GID, UID and a small environment. PAM, sudoers, non-root authorization and setuid installation are outside this profile.

`nft` supports listing tables, chains and sets, plus named table add, create and delete. The boot expansion adds ordinary chains, priority-zero input chains and unconditional accept or drop rules. Conditional expressions remain open. `nc` connects to one TCP peer. Listen mode and UDP remain open. `ping` requires an allowed ping group.

`ssh-keygen -A` creates only the Ed25519 host key under an existing /etc/ssh. Generation with `-f FILE -t ed25519 -N ''` explicitly selects an unencrypted identity. Both names are staged before publication. An interruption or a conflicting second rename can leave only the private file. Use `-y -f FILE` to recover its public key. Use `-l -f FILE.pub` to print a fingerprint.

The experimental client takes `ssh -i FILE -o UserKnownHostsFile=FILE [-p PORT] USER@ADDRESS COMMAND ...`. It requires one matching plain Ed25519 pin, an unencrypted Ed25519 identity and an explicit command. It joins command arguments with spaces for the remote shell. The transport supports one session with no stdin, a 30-second socket timeout and a 64 MiB inbound wire limit. It has no terminal, forwarding, agent, password authentication, rekey or post-quantum exchange. The interoperability tests do not establish cryptographic correctness. Independent review remains open.

## Boot and administration expansion

Use the [same trusted Alpine packages](#accounts-loopback-networking-and-ssh) and staged commands as for nine.py. The [driver](wave.py) also needs llvm-objcopy (or set LLVM_OBJCOPY), Rust with rust-lld and the matching Linux musl targets, cpio, make, mke2fs, mksquashfs and both QEMU system emulators. Set `release` to the directory with glibc 2.39 sysroots and GCC 14.2.0 plus binutils 2.42 archives. Only the guest shell, fixtures, selected commands, libraries and modules enter each disposable initramfs. The reference shell runs BusyBox commands, while native commands under test run through the staged links in /rb.

On macOS, Homebrew provides `mksquashfs` in `squashfs`. Set the paths for
the other image tools in the shell that runs the installed command sweep.

```sh
brew install squashfs e2fsprogs llvm
export PATH="$(brew --prefix e2fsprogs)/sbin:$PATH"
export LLVM_OBJCOPY="$(brew --prefix llvm)/bin/llvm-objcopy"
```

```sh
for arch in aarch64 x86_64; do
  for profile in full compact; do
    python3 tests/rootfs/wave.py "$arch" "$work/$profile-$arch/usr/bin" \
      "$work/virt-$arch" "$work/wave-$arch-$profile.serial" "$release" || exit 1
  done
done
```

The driver attaches no disk. It uses QEMU restricted user networking with the built-in DHCP server and no port forwarding. Run the shell fragments only inside the disposable guest. The scripts change its clock, mounts, network policy and block devices. The result requires 37 markers in order, a mounted overlay, no skipped fixtures and no reported shell fallback. Checks include terminal dimensions and login records, a pending write across freeze and thaw, trim on a loop device and swap priority and removal in /proc/swaps. Test fixtures include an external login stand-in, reference executables and libraries. Booting the standalone Rustbox release without fixtures is a separate workload.

* [Service checks](wave-services.sh) cover local syslog messages and kernel records, getty and agetty over a real console, a loopback SNTP responder with one mismatched reply, and a DHCP lease with the kernel on-link route. SNTP accepts a single numeric peer and has no authentication. RTC handling assumes UTC. The DHCP client requires -q and handles initial IPv4 acquisition. It applies an address and optional gateway or invokes a specified absolute hook. Renewal and built-in DNS configuration remain open. The two log daemons run in the foreground. Arrange external retention and restart for the log file. Getty needs an external login executable. The default configuration skips it when login is absent and suppresses the shell fallback when getty is installed.
* [Root handoff](wave.sh) tests a rejected move, a successful move, a read-only loop mount, switch_root as PID 1 and pivot_root in the new namespace. Switch_root retains the initial root in memory. The in-tree PID 1 mounts a real SquashFS base through the staged mount applet and creates the overlay in process. Only the final base has the root crontab. Its job confirms a new file appears in the upper layer and leaves the base unchanged. EROFS itself, shutdown after a successful overlay boot and persistent state restoration remain unqualified. The crontab accepts up to 128 numeric five-field UTC jobs in 64 KiB and runs them through /bin/sh. The tests check invalid replacement, listing, removal and dispatch. Per-user tables, percent input and missed-job replay remain open.
* [Storage](wave-storage.sh) verifies GPT creation by fdisk and sfdisk on blank regular images, unchanged refusals, both copies of the partition table on readback, ext labels and selected header fields. Use [wave-gpt.py](wave-gpt.py) on Linux with the staged bin directory and util-linux partx on PATH for independent CRC, geometry and Unicode checks. Writes use 512-byte sectors and 128 GPT slots. They require exclusive access to an offline copy and offer no crash recovery. Partx reports only. The guest checks a disposable loop discard against zeroes, compares iostat counts with sysfs and exercises zram. [Device tests](wave-mdev.sh) use private tmpfs nodes and kernel sysfs with default mode 0600. Custom device policy remains open.
* [Process checks](wave-process.sh) cover timed child status, sessions, privilege reduction, visible namespace and process information, batch top, file capabilities and synthetic EFI data. Fuser considers visible open descriptors, root, current directory and executable. Local rsync handles multiple sources, recursion, dry runs, checksums, itemization, hard links (-H) and directory timestamp exclusion (-O). Its archive subset preserves ordinary permissions, timestamps and safe relative symlinks. Directory contents and same-named directories merge recursively. First source directory metadata wins. The first pass rejects duplicate non-directory destinations, incompatible types and unsafe links before publication. This assumes stable inputs. Later I/O failures can leave partial updates. Deletion, ownership, ACLs and xattrs remain open.
* [Daemon transfers](rsync-provider.py) require explicit `--provider`, a separately supplied root-owned /usr/libexec/rsync, its loader and libraries. One endpoint must be local and one must be an rsync daemon URL. The [loopback test](rsync-provider.sh) checks dry run, upload, download, hard links, checksum updates, exit status 23 and missing or recursive provider refusal. Run `python3 tests/rootfs/rsync-provider.py "$arch" "$stage/usr/bin" "$packages" "$log"` with the extra Alpine packages listed in the driver. Upstream rsync 3.5.2 and seven additional libraries cost 3,569,496 bytes on ARM64 or 3,512,048 on x86_64 beyond existing musl and zlib. Native remote protocol, SSH transport and authentication remain open.
* [Offline labels](wave-ext.py) cover 32 MiB ext2, ext3 and ext4 regular files with 1 KiB and 4 KiB blocks. Run `python3 tests/rootfs/wave-ext.py "$stage/usr/bin"` on Linux in a writable temporary directory with e2fsprogs on PATH. The test checks every changed byte, including backup superblocks and CRC32C, and runs e2fsck after each label change. The x86_64 matrix passed 18 checks. Both guests exercised a clean ext4 file and rejected a mounted loop image. Writing requires a private directory, an unshared clean image up to 1 GiB with supported geometry and synchronized superblocks, and an exclusive write lease. Atomic replacement needs space for the entire image and can expand sparse files. Device writes remain unsupported.
* [Boot selection](wave-efi.sh) exercises efibootmgr BootNext and BootOrder changes and removal with synthetic variables in a private RAM directory. Selected entries must be active, distinct and well-formed. The [EDK2 test](wave-uefi.py) also boots disposable QEMU pflash copies. Run `python3 tests/rootfs/wave-uefi.py "$arch" "$stage/usr/bin" "$packages" "$qemu_datadir" "$log"` with the same virtual kernel packages. It expects the QEMU EDK2 setup application and internal shell. A first kernel boot checks actual efivarfs changes, errors and readback after remount. A second process uses the same private variable store and verifies the internal shell remains first, with the firmware setup application restored second by EDK2. No physical firmware was tested. Efivar stays read-only. Creation of boot entries and Secure Boot changes remain outside this profile.
* [Loader tests](wave-ldconfig.sh) read glibc 2.39 output, check native SONAME links and numeric version priority, then use the glibc loader with libc available only via the new cache. Refused cache replacements leave the original contents unchanged. Use trusted absolute library directories and absolute configuration includes. The native reader and writer handle glibc format 1.1 with a single little-endian ELF64 ABI. Mixed caches, hardware capability variants, auxiliary caches and chroot mode remain open.
* [Source lines](wave.sh) compare the native addr2line output against GNU binutils 2.42. The [extended script](wave-addr2line.sh) needs GCC, GNU addr2line, objcopy and readelf (or GNU_ADDR2LINE, GNU_OBJCOPY and GNU_READELF), nm and /rb/addr2line. It checks DWARF 4 and 5, stdin, duplicate and unknown addresses. Linked little-endian ELF64 inputs can use ordinary DWARF, ELF zlib compression or GNU .zdebug sections. Section-relative queries use -j. Expanded sections share a 256 MiB limit. Bad checksums, incorrect sizes, truncated streams and trailing input must fail before output. Zstandard compression remains unsupported. Relocatable objects, split debug files, inline chains and demangling remain open.
* [Admin checks](wave-admin.sh) cover selected SMBIOS records, synthetic rfkill and watchdog status, random output shape, capability reporting and dropping, and keyctl features and quota. [Hardware checks](wave-hardware.sh) exercise numeric PCI and USB identifiers and optional local name tables. No physical firmware, radios or watchdogs are changed.
* [Interface reports](wave-links.sh) cover a disposable bridge port, qdisc listing and link state. [Filtering](wave-nft.sh) tests ordinary chains, priority-zero input hooks and ordered unconditional accept and drop rules with loopback delivery and IPv4/IPv6 separation. The optional external network diagnostics use the existing guest BusyBox. The installer adds only two links and requires a provider built with both commands. The external checks cover duplicate address detection for the guest lease and a loopback route.
* [Console checks](wave-console.sh) and [terminal checks](wave-extra-console.sh) exercise byte conversion, UUIDs, calendars, dc, native Linux utmp layouts, simple man and mdoc rendering, and single-file vi editing over a PTY. Script requires a new output file and disables input echo. Programs can still print what they read. [Additional PTY tests](wave-console-pty.py) require a Linux guest with Python. Full vi and roff compatibility remain open.
* [Signature checks](wave-gpgv.sh) exercise eight valid and eighteen rejected cases. The [public fixtures](fixture) come from [GnuPG](openpgp-fixture.sh). Only one detached v4 binary signature and one explicitly supplied, self-certified primary key with one user ID are accepted. Algorithms are RSA and Ed25519Legacy with SHA-256, SHA-384 or SHA-512. SHA-1 calculates v4 fingerprints. The parser rejects subkeys, extra packets and unsupported certificate structures. General distribution keyrings, trust policy and independent cryptographic review remain open.
