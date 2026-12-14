# Optional administration and networking tools

The Rustbox install owns the core commands. These separately selectable providers use upstream Linux executables and shared libraries. The Rust no_std and unsafe-code checks cover the native applets. External ELF binaries have separate provenance and guest tests.

## Building a root overlay

Use Python 3.10 or later. Choose the groups needed in the image. Only an explicit `--fetch` downloads missing cache files. The first fetch for an administration or networking group populates the administration package lock. An offline build reads only the selected inputs.

```sh
arch=x86_64  # or aarch64
cache=target/providers
overlay=target/tools-$arch.tar.gz
python3 -B tests/rootfs/optional.py "$arch" "$cache" "$overlay" admin lan wifi openssh recovery console --fetch
python3 -B tests/rootfs/optional.py "$arch" "$cache" target/rebuilt.tar.gz console recovery openssh wifi lan admin
cmp "$overlay" target/rebuilt.tar.gz
```

[The packer](../providers.py) verifies versioned APK hashes and ELF targets and never runs APK hooks. The combined archive shares identical libraries and rejects conflicting paths. Use the output on a compatible musl image. To check an existing **private staging tree** first, use `providers.install(optional.combined(arch, cache), root)` with tests/rootfs on the Python path. The helper rejects file conflicts and symlink parents. Keep the glibc developer image separate. The archive contains no user database, host keys, active SSH configuration or wireless credentials.

| Group | Selected functions | ARM64 bytes | x86_64 bytes |
| --- | --- | ---: | ---: |
| admin | shadow account editing and login, PAM, sulogin, getent, logrotate | 2,598,469 | 1,802,261 |
| lan | dhcpcd with resolver hook and iproute2 as ip-full | 2,747,042 | 2,523,074 |
| wifi | iw, wpa_supplicant and wpa_cli | 9,438,504 | 9,543,776 |
| openssh | openssh client, sshd and its two session helpers | 8,612,240 | 8,827,768 |
| [recovery](../RECOVERY.md) | ext tools, fsck and partprobe | 3,540,597 | 2,878,077 |
| [console](../kbd/README.md) | kbd tools, two keymaps and two fonts | 1,747,314 | 1,142,650 |
| All groups together | 93 paths with shared libraries counted once | 20,335,078 | 18,292,534 |
| All groups compressed | reproducible gzip archive on the test host | 8,207,654 | 7,912,112 |

Individual rows include musl. The largest overlap is libcrypto between Wi-Fi and OpenSSH. The default Rustbox image includes none of these overlays. Rustbox ssh, ssh-keygen and ip retain their names. Use openssh for PTYs and ip-full for policy routing. Git, Python, Perl, Autoconf, Automake and CMake remain external development tools.

## Operating boundaries

* Use a single account writer at a time. The test creates users with Rustbox, then runs shadow groupadd, groupmod, groupdel, usermod, chage, userdel, pwck and grpck. Provide matching passwd, shadow, group and gshadow records and home directories. This profile uses local identities. The [login policy](login.pam) uses pam_unix and pam_nologin. A deny policy covers unknown PAM services. No setuid bits are installed. Start agetty as root.
* Supply the service accounts and directories required by your selected providers. The [guest fixture](guest.sh) creates disposable identities. For continuous DHCP run one foreground `/sbin/dhcpcd -4 -B eth0` service under rust-init in place of the one-shot udhcpc service. The test uses a private hook to observe lease events. DNS publication and real uplink changes remain untested. Configure logrotate with an explicit state path and rotation policy.
* OpenSSH needs a service account, host keys and site-specific server policy. The test restricts the server to a guest loopback interface and checks an unprivileged shell. The package leaves service activation to the administrator. Physical Wi-Fi and firmware remain separate from the [simulated radio test](WIFI.md).

## Reproducing the checks

Use the [nine.py inputs](../README.md) for the architecture in `packages`, a staged Rustbox installation in `root`, and an external target zpk-rs executable in `zpk`. The extra dnsmasq package is a test fixture. Run only the Python drivers on the host.

```sh
PYTHONPATH=tests/rootfs python3 -B -c 'import providers,sys; providers.fetch(*sys.argv[1:])' "$arch" "$cache" tests/rootfs/admin/fixture.sha256
python3 -B tests/rootfs/admin/guest.py "$arch" "$root/usr/bin" "$packages" "$cache" target/admin-$arch.log
python3 -B tests/rootfs/admin/transaction.py "$arch" "$root" "$packages" "$zpk" "$overlay" target/tools-$arch.log
```

The first guest tests real console login with a fresh temporary account, locked-root rescue timeout, log rotation and policy routing. Two network namespaces connected by veth exercise automatic T1 renewal and a separate requested renewal against dnsmasq. The check requires three DHCP acknowledgements. The OpenSSH client and Rustbox client execute a command and the upstream client also requests a PTY. Neither guest has an external NIC or attached disk.

The second driver makes a disposable signed package from the combined archive. It checks offline verification, installation, ownership, command execution inside a copy of the root, removal and the original command hashes and link targets. The test key is temporary. Distribution signing and upgrades of these overlays remain separate work.

## Input provenance

The [package lock](SHA256SUMS) uses Alpine 3.22 main except for community's shadow and shadow-login. Both targets' inputs and the [dnsmasq fixture](fixture.sha256) passed offline apk verification using the matching architecture keys in the local Alpine image before pinning. The loader, libraries and programs are selected by [exact path or unique filename pattern](provider.py). Consult the corresponding [Alpine source recipes](https://gitlab.alpinelinux.org/alpine/aports/-/tree/3.22-stable) and [package metadata](SOURCES.md) for upstream versions, license terms and source archives. This repository carries the selection and checksums. Binary redistribution requires the corresponding upstream notices and source materials.
