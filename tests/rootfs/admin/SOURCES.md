# Alpine 3.22 provider sources

The two targets share the following package versions. License identifiers come from APKINDEX. The linked recipes identify upstream sources and Alpine patches.

| Package | Source recipe | Version | License |
| --- | --- | --- | --- |
| acl-libs | [acl](https://gitlab.alpinelinux.org/alpine/aports/-/blob/8bac74716d06c84627ab02d101fd9d2bafd0a34c/main/acl/APKBUILD) | 2.3.2-r1 | LGPL-2.1-or-later AND GPL-2.0-or-later |
| dbus-libs | [dbus](https://gitlab.alpinelinux.org/alpine/aports/-/blob/381a25c709d4a3c46ee09af802464c08ec6b17e4/main/dbus/APKBUILD) | 1.16.6-r0 | AFL-2.1 OR GPL-2.0-or-later |
| dhcpcd | [dhcpcd](https://gitlab.alpinelinux.org/alpine/aports/-/blob/5bb8228b2863e40a5152c72c4a54c76128453f17/main/dhcpcd/APKBUILD) | 10.2.3-r0 | BSD-2-Clause |
| dnsmasq | [dnsmasq](https://gitlab.alpinelinux.org/alpine/aports/-/blob/aa94dc017c99478480f5bac95a8cff1b0d4af9f0/main/dnsmasq/APKBUILD) | 2.91-r1 | GPL-2.0-or-later |
| iproute2-minimal | [iproute2](https://gitlab.alpinelinux.org/alpine/aports/-/blob/c432580e7c774b1b180e11782e8dd8f570cd2dcb/main/iproute2/APKBUILD) | 6.15.0-r0 | GPL-2.0-or-later |
| iw | [iw](https://gitlab.alpinelinux.org/alpine/aports/-/blob/8eb8183bdae879445973711fb2466397753d7e43/main/iw/APKBUILD) | 6.9-r0 | ISC |
| libbsd | [libbsd](https://gitlab.alpinelinux.org/alpine/aports/-/blob/02365e78d654a7beb23fd35d7d69f4a649009ede/main/libbsd/APKBUILD) | 0.12.2-r0 | BSD-3-Clause |
| libcap2 | [libcap](https://gitlab.alpinelinux.org/alpine/aports/-/blob/f1c200cd047f2bbd6dfffc9ddb73d9e3a980cdea/main/libcap/APKBUILD) | 2.78-r0 | BSD-3-Clause OR GPL-2.0-only |
| libcrypto3 | [openssl](https://gitlab.alpinelinux.org/alpine/aports/-/blob/f8fa79965fd31253ef78cd8b81743935fb50ff5a/main/openssl/APKBUILD) | 3.5.10-r0 | Apache-2.0 |
| libelf | [elfutils](https://gitlab.alpinelinux.org/alpine/aports/-/blob/dc9603691bcc8473911a223cfd0f3e713e6a5e2c/main/elfutils/APKBUILD) | 0.193-r0 | GPL-3.0-or-later AND ( GPL-2.0-or-later OR LGPL-3.0-or-later ) |
| libmd | [libmd](https://gitlab.alpinelinux.org/alpine/aports/-/blob/73e716067b9edc32c4cc7818cb7d206e57fdde15/main/libmd/APKBUILD) | 1.1.0-r0 | BSD-3-Clause AND BSD-2-Clause AND ISC AND Beerware AND Public Domain |
| libmnl | [libmnl](https://gitlab.alpinelinux.org/alpine/aports/-/blob/fc95c59998285564fbcb0bfb2443898c62e10171/main/libmnl/APKBUILD) | 1.0.5-r2 | LGPL-2.1-or-later |
| libnl3 | [libnl3](https://gitlab.alpinelinux.org/alpine/aports/-/blob/4084996615c2a6601e26eedde99e3ae66e7d6ab7/main/libnl3/APKBUILD) | 3.11.0-r0 | LGPL-2.1-or-later |
| libssl3 | [openssl](https://gitlab.alpinelinux.org/alpine/aports/-/blob/f8fa79965fd31253ef78cd8b81743935fb50ff5a/main/openssl/APKBUILD) | 3.5.10-r0 | Apache-2.0 |
| linux-pam | [linux-pam](https://gitlab.alpinelinux.org/alpine/aports/-/blob/2999dc18dd4a2dd0fd19355b4131a3440d7951e3/main/linux-pam/APKBUILD) | 1.7.1-r0 | BSD-3-Clause |
| logrotate | [logrotate](https://gitlab.alpinelinux.org/alpine/aports/-/blob/6613d926183b79c1d5bd4b53d99564a1165bcfbe/main/logrotate/APKBUILD) | 3.21.0-r1 | GPL-2.0-or-later |
| musl | [musl](https://gitlab.alpinelinux.org/alpine/aports/-/blob/ddaf59b84bc6983a37d6e24d2210c2c4791642bb/main/musl/APKBUILD) | 1.2.5-r13 | MIT |
| musl-utils | [musl](https://gitlab.alpinelinux.org/alpine/aports/-/blob/ddaf59b84bc6983a37d6e24d2210c2c4791642bb/main/musl/APKBUILD) | 1.2.5-r13 | MIT AND BSD-2-Clause AND GPL-2.0-or-later |
| openssh-client-default | [openssh](https://gitlab.alpinelinux.org/alpine/aports/-/blob/fae345088f9eca10229138c50a214440b0813dab/main/openssh/APKBUILD) | 10.0_p1-r12 | SSH-OpenSSH |
| openssh-server | [openssh](https://gitlab.alpinelinux.org/alpine/aports/-/blob/fae345088f9eca10229138c50a214440b0813dab/main/openssh/APKBUILD) | 10.0_p1-r12 | SSH-OpenSSH |
| pcsc-lite-libs | [pcsc-lite](https://gitlab.alpinelinux.org/alpine/aports/-/blob/aca6cb57574714704f08b228f4db8c49fd1487de/main/pcsc-lite/APKBUILD) | 2.3.3-r0 | BSD-3-Clause AND BSD-2-Clause AND ISC |
| popt | [popt](https://gitlab.alpinelinux.org/alpine/aports/-/blob/d3abe30d43524bed75a29a3006e703ab51836548/main/popt/APKBUILD) | 1.19-r4 | MIT |
| util-linux-login | [util-linux](https://gitlab.alpinelinux.org/alpine/aports/-/blob/b91fb14e28957c6f5a13c02eb9ec136c82ebd50e/main/util-linux/APKBUILD) | 2.41.6-r1 | GPL-2.0-or-later AND BSD-1-Clause |
| wpa_supplicant | [wpa_supplicant](https://gitlab.alpinelinux.org/alpine/aports/-/blob/734553e64effd8acbcee741df4d1651dcce1c440/main/wpa_supplicant/APKBUILD) | 2.11-r2 | BSD-3-Clause |
| zlib | [zlib](https://gitlab.alpinelinux.org/alpine/aports/-/blob/a01d2885b6dc5443913a4a40f3689984ab66e7bb/main/zlib/APKBUILD) | 1.4-r0 | Zlib |
| zstd-libs | [zstd](https://gitlab.alpinelinux.org/alpine/aports/-/blob/6976715f48fa7f64eff750fa550f4047844b521a/main/zstd/APKBUILD) | 1.6.0-r1 | BSD-3-Clause OR GPL-2.0-or-later |
| shadow | [shadow](https://gitlab.alpinelinux.org/alpine/aports/-/blob/33fa3463c9c09cf1c57f3c499f3b8d50a8da2a20/community/shadow/APKBUILD) | 4.17.3-r0 | BSD-3-Clause |
| shadow-login | [shadow](https://gitlab.alpinelinux.org/alpine/aports/-/blob/33fa3463c9c09cf1c57f3c499f3b8d50a8da2a20/community/shadow/APKBUILD) | 4.17.3-r0 | BSD-3-Clause |
