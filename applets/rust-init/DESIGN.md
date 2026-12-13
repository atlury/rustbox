# rust-init — Minimal Rust Init System for AgentOS

## Overview

PID 1 process + service supervisor + overlay commit manager.
Single static binary, zero C dependencies, pure Rust with musl.
Replaces OpenRC + lbu + alpine-conf for an inference-focused OS.

## Three Boot Modes

### Mode 1: Diskless (RPi-style, lbu commit)

```
FAT32 USB/SD card:
  /boot/vmlinuz
  /boot/initramfs.cpio.gz
  /apks/                      ← cached .apk files (local repo)
  /hostname.apkovl.tar.gz     ← committed state overlay
  /.boot_repository           ← marker: load apks before network

Boot → initramfs → tmpfs root → restore apkovl → load cached apks → init
```

- Entire OS runs from RAM
- Changes lost on reboot unless committed
- `rust-init commit` saves /etc + included paths to apkovl on boot media
- zpk reinstalls cached packages from local `/apks/` at boot (no network needed)

### Mode 2: System disk (traditional HDD/SSD)

```
Disk:
  Partition 1: ESP (FAT32, 512MB) — kernel + bootloader
  Partition 2: root (ext4/xfs)   — full system
  Partition 3: swap (optional)

Boot → kernel → root from disk → init
```

- Traditional Linux install, everything persistent
- No overlay, no commit needed
- zpk works normally

### Mode 3: EROFS + overlay (appliance mode)

```
FAT32 USB/SD or disk:
  /boot/vmlinuz
  /boot/initramfs.cpio.gz
  /system/rootfs.erofs          ← read-only base (EROFS)
  /state/current.tar.gz         ← committed overlay state
  /state/snapshots/             ← named snapshots
  /data/                        ← persistent data (models, logs)

Boot → initramfs → mount EROFS (read-only) → tmpfs overlay → restore state → init
```

- EROFS base is immutable (faster random access than squashfs)
- Writes go to tmpfs overlay
- `rust-init commit` saves overlay to FAT32
- Upgrade = replace rootfs.erofs, keep state
- Why EROFS over squashfs: 4KiB clusters for fast random access to model files,
  zstd compression, lower memory overhead during decompression

## PID 1 Core Responsibilities

### Filesystem Setup
- Mount proc, sysfs, devtmpfs, devpts, tmpfs (/dev/shm, /tmp, /run)
- Parse /etc/fstab, mount all filesystems
- Run fsck on fstab entries with passno > 0 (sys mode only)

### Device Management
- Load kernel modules from /etc/modules and /etc/modules-load.d/*.conf
- Run mdev -s (busybox) or udevd (eudev) for device hotplug

### System Configuration
- Set hostname from /etc/hostname (sethostname syscall)
- Apply sysctl from /etc/sysctl.conf and /etc/sysctl.d/*.conf
- Set clock from hardware clock (hwclock -s)

### Signal Handling
- SIGCHLD → reap zombie children (waitpid(-1), PID 1 duty)
- SIGTERM → graceful shutdown sequence
- SIGINT  → reboot (ctrl-alt-del)
- SIGUSR1 → commit overlay (trigger from command line)

### Shutdown Sequence
- Send SIGTERM to all services
- Wait up to 10 seconds for graceful stop
- Send SIGKILL to remaining
- sync filesystems
- umount all
- reboot or poweroff

## Service Management

### Config Format (/etc/init.toml)

```toml
[system]
hostname = "agentos"
timezone = "UTC"
boot_mode = "auto"          # auto | diskless | sys | erofs

[modules]
load = ["i915", "xe"]

[network]
interfaces = [
    { name = "lo", auto = true },
    { name = "eth0", dhcp = true },
]

[commit]
include = ["/etc", "/root", "/var/lib/zpk"]
exclude = ["/etc/init.d"]
media = "/media/usb"
backup_limit = 3

[logging]
target = "file"             # file | syslog | kmsg
directory = "/var/log"

[[service]]
name = "sysctl"
runlevel = "sysinit"
exec = "/sbin/sysctl --system"
oneshot = true

[[service]]
name = "network"
runlevel = "boot"
exec = "/sbin/udhcpc -i eth0 -q -b"
oneshot = true

[[service]]
name = "syslog"
runlevel = "boot"
exec = "/sbin/syslogd -n"
restart = "always"

[[service]]
name = "inference-server"
runlevel = "default"
exec = "/usr/bin/openvino-server --model /data/models/llm"
restart = "on-failure"
depends = ["network"]
user = "inference"
env = { OPENVINO_DEVICE = "GPU" }
memory_limit = "4G"

[[service]]
name = "getty-tty1"
runlevel = "default"
exec = "/sbin/getty 38400 tty1"
restart = "always"

[[service]]
name = "getty-serial"
runlevel = "default"
exec = "/sbin/getty 115200 ttyS0"
restart = "always"
condition = "console=ttyS0"
```

### Runlevels (sequential, not parallel)

1. **sysinit** — mount, devices, clock, sysctl (oneshot only)
2. **boot** — fsck, fstab, network, hostname, syslog
3. **default** — user services, getty, inference server

### Service Properties

| Property | Type | Description |
|----------|------|-------------|
| name | string | Unique service identifier |
| runlevel | string | sysinit, boot, or default |
| exec | string | Command to run |
| oneshot | bool | Run once, don't supervise (default: false) |
| restart | string | always, on-failure, never (default: never) |
| depends | [string] | Start after these services complete |
| user | string | Run as this user (default: root) |
| group | string | Run as this group |
| env | map | Environment variables |
| condition | string | Only start if kernel cmdline contains this |
| memory_limit | string | Cgroup memory limit (e.g. "4G") |
| ready_cmd | string | Readiness check command |
| restart_delay | int | Seconds between restart attempts (default: 1) |
| restart_max_delay | int | Max backoff delay (default: 60) |
| socket | string | Socket activation: listen on this address (e.g. "0.0.0.0:8080") |
| cpu_limit | string | Cgroup CPU limit (e.g. "200%" for 2 cores) |

### Restart Backoff

When a service crashes and restart = "always" or "on-failure":
- 1st crash: wait 1s, restart
- 2nd crash: wait 2s, restart
- 3rd crash: wait 4s, restart
- ...doubles until restart_max_delay (default 60s)
- Resets to 1s after service runs successfully for 60s

## Overlay Commit / Snapshot / Rollback

### Commands (via rust-init binary)

```
rust-init commit [-d] [-v]              # save overlay to boot media
rust-init snapshot <name>               # named snapshot
rust-init rollback [<name>]             # restore snapshot or wipe overlay
rust-init diff                          # list changed files in overlay
rust-init status                        # boot mode, uptime, services, last commit
```

### Commit Mechanism

1. Find overlay upper directory (parse /proc/mounts for overlayfs)
2. Find boot media (parse /proc/cmdline or /etc/init.toml commit.media)
3. Create tar.gz of overlay upper, respecting include/exclude paths
4. Save as hostname.apkovl.tar.gz on boot media
5. Optionally delete old versions (-d flag, respects backup_limit)
6. Run pre/post hooks from /etc/init.d/pre-commit.d/ and post-commit.d/

### Boot Restore

1. Detect boot mode from kernel cmdline or /etc/init.toml
2. If diskless/erofs: find apkovl on boot media
3. Extract into overlay upper directory
4. If .boot_repository exists: mount apk cache, run zpk to restore packages

## Console / Getty

- Parse kernel cmdline for console= parameter
- Spawn getty on configured ttys (from init.toml)
- Conditional getty: only spawn serial getty if console=ttyS0 in cmdline
- Emergency shell: if default runlevel fails, drop to root shell

## Hardware / Platform

- x86_64 UEFI: EFI stub or GRUB boot
- x86_64 BIOS: syslinux/GRUB legacy
- aarch64: RPi, Jetson, generic ARM64
- GPU detection: load modules based on /sys/bus/pci PCI IDs:
  - Intel: 8086:* → i915, xe
  - NVIDIA: 10de:* → nvidia (or nouveau)
  - AMD: 1002:* → amdgpu

## Architecture

```
rust-init (single static musl binary)
│
├── main()                        ← PID 1 entry point
│   ├── detect_boot_mode()        → diskless | sys | erofs
│   ├── mount_virtual_fs()        → proc, sys, dev, devpts, shm, tmp, run
│   ├── restore_overlay()         → extract apkovl if diskless/erofs
│   ├── load_config()             → parse /etc/init.toml
│   ├── run_runlevel("sysinit")   → modules, sysctl, clock, devices
│   ├── run_runlevel("boot")      → fstab, fsck, network, hostname, syslog
│   ├── run_runlevel("default")   → user services, getty
│   └── supervision_loop()        → reap zombies, restart crashed services
│
├── commit()                      → tar overlay → boot media
├── snapshot(name)                → named commit
├── rollback(name)                → wipe overlay, restore
├── diff()                        → list overlay changes
├── status()                      → show mode, uptime, services
│
└── shutdown(reboot|poweroff)     → stop all → sync → umount → syscall

Subcommand dispatch:
  /sbin/init              → PID 1 mode (main supervision loop)
  rust-init commit        → overlay commit
  rust-init snapshot X    → named snapshot
  rust-init rollback      → rollback
  rust-init diff          → show changes
  rust-init status        → show status
  rust-init shutdown      → graceful shutdown
  rust-init reboot        → graceful reboot
```

## Pure Rust — Zero C Dependencies

### Why pure Rust matters for PID 1
- PID 1 is the first userspace process — if it crashes, kernel panics
- No glibc/musl dependency = no dynamic linker failure mode
- Static binary = works on any Linux kernel regardless of userspace
- Memory safety guarantees prevent the class of bugs that kill init systems

### Syscalls via inline assembly (no libc)
Instead of linking against libc for syscalls, use Rust's `syscall!` macro
or the `linux-raw-sys` + `rustix` approach:

```rust
// Direct syscall, no libc needed
unsafe fn sys_mount(src: &str, target: &str, fstype: &str, flags: u64) -> i64 {
    // SYS_mount = 165 on x86_64
    core::arch::asm!("syscall", ...)
}
```

Or use the `rustix` crate which provides safe Rust wrappers around raw
Linux syscalls without linking to libc.

### Build target
```
cargo build --release --target x86_64-unknown-linux-musl
# or for truly zero libc:
cargo build --release --target x86_64-unknown-linux-none (nightly)
```

### Dependencies (minimal, no-std compatible)

```toml
[dependencies]
# Config parsing — no-std TOML parser or minimal custom parser
# Tar creation — minimal tar writer (or custom, tar format is simple)
# Compression — miniz_oxide (pure Rust deflate, no-std)
# Syscalls — rustix (raw Linux syscalls, no libc)
```

## Estimated Size

| Module | Lines | Description |
|--------|:-----:|-------------|
| config.rs | 150 | TOML parser (minimal, custom) |
| boot.rs | 100 | Boot mode detection, overlay restore |
| mount.rs | 120 | Mount handling, fstab parsing |
| modules.rs | 50 | Kernel module loading |
| service.rs | 250 | Service manager, dependency ordering |
| supervisor.rs | 150 | Process supervision, restart backoff |
| commit.rs | 200 | Overlay commit/snapshot/rollback/diff |
| console.rs | 80 | Getty spawning, cmdline parsing |
| signal.rs | 80 | Signal handling, zombie reaping |
| shutdown.rs | 60 | Shutdown sequence |
| logging.rs | 60 | Log to file/kmsg |
| main.rs | 100 | Entry point, subcommand dispatch |
| **Total** | **~1400** | |

Binary size: ~500KB-1MB (static musl), ~200-400KB (no-std/no-libc)

## Comparison

|  | OpenRC | systemd | Finit | rust-init |
|---|:---:|:---:|:---:|:---:|
| Language | C + shell | C | C | Rust |
| Binary size | ~10MB | ~30MB | ~2MB | ~557KB |
| Crate dependencies | N/A | N/A | N/A | **0** |
| Service config | Shell scripts | Unit files | finit.conf | TOML |
| Dependency ordering | Yes (complex) | Yes (complex) | Conditions | Simple (`depends`) |
| Overlay/commit | External (lbu) | No | No | **Built-in** |
| Boot modes | Via alpine-conf | N/A | N/A | **Built-in** |
| Socket activation | No | Yes | No | **Yes** |
| Cgroups | Optional | Integrated | No | **Yes** |
| C dependency | glibc/musl | glibc | glibc/musl | musl (static) |
| Memory safety | No | No | No | **Yes** |
| Crash = kernel panic | Maybe | Maybe | Maybe | **Prevented by design** |
