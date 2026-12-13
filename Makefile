# Stage binaries produced by cargo for one Linux target.
PREFIX ?= /usr
BINDIR = $(DESTDIR)$(PREFIX)/bin
WITH_OBJDUMP ?= 1

# Both packages share the frozen local workspace. Only the full profile includes objdump.
TARGET ?= $(shell uname -m | sed s/arm64/aarch64/)-unknown-linux-musl
TARGET_DIR ?= $(if $(CARGO_TARGET_DIR),$(CARGO_TARGET_DIR),target)
BIN_DIR ?= $(abspath $(TARGET_DIR))/$(TARGET)/release
.PHONY: release install
# macOS strips the Rust toolchain library path when starting system Make.
ifeq ($(shell uname -s),Darwin)
CARGO_ENV = DYLD_LIBRARY_PATH="$$(rustc --print sysroot)/lib"
endif
release:
	$(CARGO_ENV) cargo build --frozen --release --target-dir "$(TARGET_DIR)" --target "$(TARGET)" -p rust-init -p rustbox-generator-abi --bins $(if $(filter 0,$(WITH_OBJDUMP)),--no-default-features --features rustbox-generator-abi/compact)
install:
	@test -n "$(BIN_DIR)" || { echo 'set BIN_DIR to the target release directory' >&2; exit 1; }
	install -d "$(BINDIR)"
	install -m 755 "$(BIN_DIR)/rust-init" "$(BIN_DIR)/rustbox-archive" "$(BIN_DIR)/rustbox-encode" "$(BIN_DIR)/rustbox-hash" "$(BIN_DIR)/rustbox-env" "$(BIN_DIR)/rustbox-fs" "$(BIN_DIR)/rustbox-text" "$(BIN_DIR)/rustbox-elf" "$(BIN_DIR)/flex" "$(BIN_DIR)/bison" "$(BIN_DIR)/sed" "$(BIN_DIR)/jq" "$(BIN_DIR)/awk" "$(BIN_DIR)/bc" "$(BIN_DIR)/m4" "$(BIN_DIR)/pkgconf" "$(BINDIR)/"
	@set -e; for cmd in rustbox-kmod kmod depmod modinfo lsmod insmod modprobe rmmod mkinitramfs lsinitramfs unmkinitramfs rustbox-compress tar cpio zip unzip zipinfo gzip gunzip zcat xz unxz xzcat zstd unzstd zstdcat lz4 lz4c unlz4 lz4cat bzip2 bunzip2 bzcat; do ln -sf rustbox-archive "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in ar nm size ranlib readelf strip objcopy strings; do ln -sf rustbox-elf "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in mount umount fsfreeze fstrim losetup mkswap swapon swapoff findmnt mountpoint lsblk lspci dmesg free vmstat sysctl lsmem lscpu ginstall shred du df dircolors sync mknod mkfifo link unlink pwd pathchk truncate ls dir vdir cp mv ln install rm touch chmod chown chgrp getfacl setfacl chacl getfattr setfattr attr mkdir rmdir mktemp basename dirname readlink realpath stat; do ln -sf rustbox-fs "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in more less pr ptx csplit shuf factor fmt tac nl numfmt split expand unexpand fold seq tee dd echo printf yes cat head tail wc tsort paste cut comm uniq sort tr join od; do ln -sf rustbox-text "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in which flock ldd getopt find xargs locate updatedb file blkid wipefs fdisk sfdisk ps pgrep pkill pstree lsof watch unshare nsenter taskset chrt ionice prlimit stty who pinky timeout uptime chroot ip ss curl wget dig host nslookup hostid logname users hostname nice nohup kill tty arch groups whoami printenv env date id uname nproc sleep expr test '[' true false; do ln -sf rustbox-env "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in sum cksum b2sum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum; do ln -sf rustbox-hash "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in basenc base32 base64; do ln -sf rustbox-encode "$(BINDIR)/$$cmd"; done
	ln -sf awk "$(BINDIR)/gawk"
	ln -sf pkgconf "$(BINDIR)/pkg-config"
	ln -sf sed "$(BINDIR)/grep"
	@set -e; for cmd in ed egrep fgrep diff cmp diff3 sdiff patch; do ln -sf sed "$(BINDIR)/$$cmd"; done
ifneq ($(filter-out /,$(strip $(DESTDIR))),)
	install -d "$(DESTDIR)/sbin"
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
