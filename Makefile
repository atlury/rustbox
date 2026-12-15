# Stage binaries produced by cargo for one Linux target.
PREFIX ?= /usr
BINDIR = $(DESTDIR)$(PREFIX)/bin
WITH_OBJDUMP ?= 1

# Release packages share the frozen local workspace. Only the full profile includes objdump.
TARGET ?= $(shell uname -m | sed s/arm64/aarch64/)-unknown-linux-musl
TARGET_DIR ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)
BIN_DIR ?= $(abspath $(TARGET_DIR))/$(TARGET)/release
.PHONY: release install
# macOS strips the Rust toolchain library path when starting system Make.
ifeq ($(shell uname -s),Darwin)
CARGO_ENV = DYLD_LIBRARY_PATH="$$(rustc --print sysroot)/lib"
endif
release:
	$(CARGO_ENV) cargo build --frozen --release --target-dir "$(TARGET_DIR)" --target "$(TARGET)" -p rust-init -p rustbox-accounts -p rustbox-generator-abi --bins $(if $(filter 0,$(WITH_OBJDUMP)),--no-default-features --features rustbox-generator-abi/compact)
install:
ifneq ($(filter-out /,$(strip $(DESTDIR))),)
	@test ! -L "$(DESTDIR)/sbin" && test ! -L "$(DESTDIR)/bin" || { echo 'stage in a fresh root before merging /usr' >&2; exit 1; }
endif
	@test -n "$(BIN_DIR)" || { echo 'set BIN_DIR to the target release directory' >&2; exit 1; }
	install -d "$(BINDIR)"
	install -m 755 "$(BIN_DIR)/rustbox-accounts" "$(BIN_DIR)/rust-init" "$(BIN_DIR)/rustbox-archive" "$(BIN_DIR)/rustbox-primitives" "$(BIN_DIR)/rustbox-elf" "$(BIN_DIR)/flex" "$(BIN_DIR)/bison" "$(BIN_DIR)/sed" "$(BIN_DIR)/jq" "$(BIN_DIR)/awk" "$(BIN_DIR)/bc" "$(BIN_DIR)/m4" "$(BIN_DIR)/pkgconf" "$(BINDIR)/"
	@set -e; for cmd in useradd passwd su sudo; do ln -sf rustbox-accounts "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in rustbox-kmod kmod depmod modinfo lsmod insmod modprobe rmmod mkinitramfs lsinitramfs unmkinitramfs rustbox-compress tar cpio zip unzip zipinfo gzip gunzip zcat xz unxz xzcat zstd unzstd zstdcat lz4 lz4c unlz4 lz4cat bzip2 bunzip2 bzcat; do ln -sf rustbox-archive "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in addr2line ar nm size ranlib readelf strip objcopy strings; do ln -sf rustbox-elf "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in bridge tc ethtool dmidecode rfkill wdctl capsh mcookie keyctl cal ncal script utmpdump setsid setpriv time lsns top pmap fuser iostat getcap setcap efibootmgr efivar rsync findfs blockdev fallocate blkdiscard zramctl partx dumpe2fs e2label lsusb mdev pivot_root switch_root hexdump xxd rev column uuidgen uuidparse clear reset man nroff vi gpgv ntpdig hwclock rustbox-fs rustbox-text rustbox-env rustbox-hash rustbox-encode mount umount fsfreeze fstrim losetup mkswap swapon swapoff findmnt mountpoint lsblk lspci dmesg free vmstat sysctl lsmem lscpu ginstall shred du df dircolors sync mknod mkfifo link unlink pwd pathchk truncate ls dir vdir cp mv ln install rm touch chmod chown chgrp getfacl setfacl chacl getfattr setfattr attr mkdir rmdir mktemp basename dirname readlink realpath stat more less pr ptx csplit shuf factor fmt tac nl numfmt split expand unexpand fold seq tee dd echo printf yes cat head tail wc tsort paste cut comm uniq sort tr join od which flock ldd ldconfig getopt find xargs locate updatedb file blkid wipefs fdisk sfdisk ps pgrep pkill pstree pidof renice run-parts lsof watch unshare nsenter taskset chrt ionice prlimit stty who pinky timeout uptime chroot ip ss nft nc ping ssh ssh-keygen curl wget dig host nslookup hostid logname users hostname nice nohup kill tty arch groups whoami printenv env date id uname getconf nproc sleep expr test '[' true false sum cksum b2sum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum basenc base32 base64; do ln -sf rustbox-primitives "$(BINDIR)/$$cmd"; done
	ln -sf bc "$(BINDIR)/dc"
	@set -e; for cmd in crontab udhcpc getty agetty logger syslogd klogd; do ln -sf rust-init "$(BINDIR)/$$cmd"; done
	ln -sf awk "$(BINDIR)/gawk"
	ln -sf pkgconf "$(BINDIR)/pkg-config"
	ln -sf sed "$(BINDIR)/grep"
	@set -e; for cmd in ed egrep fgrep diff cmp diff3 sdiff patch; do ln -sf sed "$(BINDIR)/$$cmd"; done
ifneq ($(filter-out /,$(strip $(DESTDIR))),)
	install -d "$(DESTDIR)/sbin" "$(DESTDIR)/bin"
	@set -e; for cmd in mount umount; do ln -sf "../$(patsubst /%,%,$(PREFIX))/bin/rustbox-primitives" "$(DESTDIR)/bin/$$cmd"; done
	@set -e; for cmd in udhcpc getty agetty syslogd klogd; do ln -sf "../$(patsubst /%,%,$(PREFIX))/bin/rust-init" "$(DESTDIR)/sbin/$$cmd"; done
	@set -e; for cmd in ldconfig mdev hwclock ip switch_root pivot_root; do ln -sf "../$(patsubst /%,%,$(PREFIX))/bin/rustbox-primitives" "$(DESTDIR)/sbin/$$cmd"; done
	@set -e; for cmd in depmod modprobe insmod rmmod lsmod modinfo; do ln -sf "../$(patsubst /%,%,$(PREFIX))/bin/rustbox-archive" "$(DESTDIR)/sbin/$$cmd"; done
	ln -sf "../$(patsubst /%,%,$(PREFIX))/bin/rust-init" "$(DESTDIR)/sbin/init"
	ln -sf "$(patsubst /%,%,$(PREFIX))/bin/rust-init" "$(DESTDIR)/init"
endif
ifeq ($(WITH_OBJDUMP),1)
	install -m 755 "$(BIN_DIR)/objdump" "$(BINDIR)/"
endif
ifneq ($(strip $(ZPK_BIN)),)
	install -m 755 "$(ZPK_BIN)" "$(BINDIR)/zpk"
ifneq ($(filter-out /,$(strip $(DESTDIR))),)
	@set -e; rules="$(DESTDIR)/etc/apk/protected_paths.d/10-rustbox-services.list"; \
	if [ ! -e "$$rules" ] && [ ! -L "$$rules" ]; then \
	    mkdir -p "$${rules%/*}"; install -m 644 applets/rust-init/etc/10-rustbox-services.list "$$rules"; \
	fi
endif
endif

# Optional for hybrid images that already carry the target's BusyBox and loader.
# Keep it out of both Rust-only profiles and never replace another provider.
.PHONY: install-net-diagnostics
install-net-diagnostics:
	@test -n "$(filter-out /,$(strip $(DESTDIR)))" && test "$(PREFIX)" = /usr && test -x "$(DESTDIR)/bin/busybox" || { echo 'stage a /usr image with /bin/busybox first' >&2; exit 1; }
	@set -e; install -d "$(BINDIR)"; cd "$(BINDIR)"; \
	for cmd in arping traceroute; do \
	    if [ -e "$$cmd" ] || [ -L "$$cmd" ]; then test "$$(readlink "$$cmd")" = ../../bin/busybox || exit 1; fi; \
	done; \
	for cmd in arping traceroute; do test -L "$$cmd" || ln -s ../../bin/busybox "$$cmd"; done
