# Stage binaries produced by cargo for one Linux target.
PREFIX ?= /usr
BINDIR = $(DESTDIR)$(PREFIX)/bin
WITH_OBJDUMP ?= 1

.PHONY: install
install:
	@test -n "$(BIN_DIR)" || { echo 'set BIN_DIR to the target release directory' >&2; exit 1; }
	install -d "$(BINDIR)"
	install -m 755 "$(BIN_DIR)/rustbox-archive" "$(BIN_DIR)/rustbox-encode" "$(BIN_DIR)/rustbox-hash" "$(BIN_DIR)/rustbox-env" "$(BIN_DIR)/rustbox-fs" "$(BIN_DIR)/rustbox-text" "$(BIN_DIR)/rustbox-elf" "$(BIN_DIR)/flex" "$(BIN_DIR)/bison" "$(BIN_DIR)/sed" "$(BIN_DIR)/awk" "$(BIN_DIR)/bc" "$(BIN_DIR)/m4" "$(BIN_DIR)/pkgconf" "$(BINDIR)/"
	@set -e; for cmd in rustbox-compress tar cpio gzip gunzip zcat xz unxz xzcat zstd unzstd zstdcat lz4 lz4c unlz4 lz4cat bzip2 bunzip2 bzcat; do ln -sf rustbox-archive "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in ar nm size ranlib readelf strip objcopy strings; do ln -sf rustbox-elf "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in shred du df dircolors sync mknod mkfifo link unlink pwd pathchk truncate ls dir vdir cp mv ln install rm touch chmod chown chgrp getfacl setfacl chacl getfattr setfattr attr mkdir rmdir mktemp basename dirname readlink realpath stat; do ln -sf rustbox-fs "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in pr ptx csplit shuf factor fmt tac nl numfmt split expand unexpand fold seq tee dd echo printf yes cat head tail wc tsort paste cut comm uniq sort tr join od; do ln -sf rustbox-text "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in find xargs locate updatedb file stty who pinky timeout uptime chroot hostid logname users hostname nice nohup kill tty arch groups whoami printenv env date id uname nproc sleep expr test '[' true false; do ln -sf rustbox-env "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in sum cksum b2sum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum; do ln -sf rustbox-hash "$(BINDIR)/$$cmd"; done
	@set -e; for cmd in basenc base32 base64; do ln -sf rustbox-encode "$(BINDIR)/$$cmd"; done
	ln -sf pkgconf "$(BINDIR)/pkg-config"
	ln -sf sed "$(BINDIR)/grep"
	@set -e; for cmd in diff cmp diff3 sdiff patch; do ln -sf sed "$(BINDIR)/$$cmd"; done
ifeq ($(WITH_OBJDUMP),1)
	install -m 755 "$(BIN_DIR)/objdump" "$(BINDIR)/"
endif
