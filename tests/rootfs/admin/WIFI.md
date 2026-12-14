# Offline WPA2 guest test

Run `wifi.py` on the build host. The shell script is PID 1 inside the
temporary guest only. QEMU uses TCG with no NIC or attached disk. Two
Linux `mac80211_hwsim` radios communicate entirely inside the guest.

Supply a staged Rustbox `usr/bin` for the target, a cache containing the
[Wi-Fi overlay](provider.py) APKs from [SHA256SUMS](SHA256SUMS), and a
second cache with the [radio fixture APKs](wifi.sha256). Both caches
use `ARCH/name-version.apk` relative paths from Alpine 3.22 main. They
may be the same directory. The test reads local files and verifies all
package hashes before staging. It never runs package installation scripts.
The additional packages are guest-only inputs. The pinned Linux LTS
kernel supplies the simulated radio module missing from the virt package.

The initial ARM64 and x86_64 runs used signed Alpine linux-lts 6.12.121-r0,
hostapd 2.11-r4 and BusyBox 1.37.0-r21. The APK control signatures and
payload digests of these six fixtures were verified against Alpine's
[ARM64](https://alpinelinux.org/keys/alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub)
and [x86_64](https://alpinelinux.org/keys/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub)
keys when establishing the pins. Repeated boots check the full package
SHA-256 hashes in the two manifests.

From the repository root, use Python 3, cpio and the matching QEMU system
emulator. For a pair of stage directories, set `STAGES` to their parent.

```sh
for arch in aarch64 x86_64; do
    python3 tests/rootfs/admin/wifi.py "$arch" "$STAGES/$arch/usr/bin" \
        "$PROVIDER_CACHE" "$WIFI_CACHE" "$arch.wifi.serial" || exit 1
done
```

Rustbox `insmod` loads the selected LTS modules. Rustbox `unshare` and
`nsenter` separate the station from the access point, so the same host's
local route cannot deliver the test packets. Rustbox `mcookie` generates
a new passphrase per boot. It stays inside the guest.

The access point uses hostapd 2.11. The station uses the upstream
wpa_supplicant 2.11 and iw overlay. Before and after a deliberate
disconnect, the test checks the station's WPA2-PSK and CCMP negotiation,
the expected BSSID, the kernel link report and hostapd's authorization
of that station. BusyBox assigns documentation-range IPv4 addresses
and checks two echo replies across the simulated link. Both daemon
control sockets must disappear before `WIFI_ASSOC_PASS`.

The test does not measure physical radio or firmware support, DHCP,
roaming, WPA3, external connectivity or production authentication.
