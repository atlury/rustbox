# Stage binaries produced by cargo for one Linux target.
PREFIX ?= /usr
BINDIR = $(DESTDIR)$(PREFIX)/bin
WITH_OBJDUMP ?= 1

.PHONY: install
install:
	@test -n "$(BIN_DIR)" || { echo 'set BIN_DIR to the target release directory' >&2; exit 1; }
	install -d "$(BINDIR)"
	install -m 755 "$(BIN_DIR)/rustbox-elf" "$(BIN_DIR)/flex" "$(BIN_DIR)/bison" "$(BIN_DIR)/sed" "$(BIN_DIR)/awk" "$(BIN_DIR)/bc" "$(BIN_DIR)/pkgconf" "$(BINDIR)/"
	@set -e; for cmd in ar nm size ranlib readelf strip objcopy strings; do ln -sf rustbox-elf "$(BINDIR)/$$cmd"; done
	ln -sf pkgconf "$(BINDIR)/pkg-config"
	ln -sf sed "$(BINDIR)/grep"
ifeq ($(WITH_OBJDUMP),1)
	install -m 755 "$(BIN_DIR)/objdump" "$(BINDIR)/"
endif
