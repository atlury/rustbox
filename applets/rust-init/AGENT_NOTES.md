# Agent Notes

`rust-init` is the Neurulus init/runtime core. It is intentionally Alpine-inspired and is meant to replace OpenRC-like runtime responsibilities in the long-term `zpk-rs + rust-init` stack.

## Current Role

`rust-init` owns:

- PID 1 behavior
- boot modes
- service supervision
- timers
- socket activation
- `sd_notify`-style readiness handling
- commit/snapshot/rollback
- service enable/disable/list CLI

It should not become a full systemd clone. It should be a strong native init/runtime for a distro whose package policy we control.

## Boot/Persistence Model

Existing mode concepts are intentional:

- `diskless`
- `sys`
- `erofs`
- `apkovl`-style commit artifacts
- package cache restore concepts
- `zpk` naming where aligned with the long-term `zpk-rs` direction

Earlier concern about Alpine naming was resolved: the stack is intentionally Alpine-inspired, so `apkovl`, cache restore, and `setup-alpine`-style concepts are not drift by themselves.

## Runtime Tightening Already Done

The runtime core was improved substantially:

- quoted/escaped argv parsing replaced naive whitespace splitting
- timers use the same argv parser
- calendar timers support `HH:MM`, `utc:HH:MM`, and `local:HH:MM`
- socket activation supports TCP and Unix sockets
- service relation fields exist:
  - `after`
  - `before`
  - `wants`
  - `requires`
  - `conflicts`
- hard dependencies must be active before a service starts
- timeout/force behavior does not bypass hard requirements
- `wants` influences scheduling without becoming a hard dependency
- `sd_notify` parsing supports `READY=1`, `STATUS=...`, and `MAINPID=...`
- supervisor can adopt `MAINPID` when valid
- `setup.rs` reuses repo `etc/init.toml` instead of embedding a second template
- `disk.rs` no longer hardcodes `x86_64-efi`; it selects `x86_64-efi` or `arm64-efi`

Verification previously passed:

```sh
cargo build --manifest-path /root/final-os/rust-init/Cargo.toml
cargo check --manifest-path /root/final-os/rust-init/Cargo.toml --target aarch64-unknown-linux-gnu
cargo test --manifest-path /root/final-os/rust-init/Cargo.toml
```

The last known test count was 20 passing.

## Service Layout

The current native service model is:

- global config: `/etc/init.toml`
- package-owned service definitions: `/etc/rust-init/package/services/*.toml`
- admin overrides: `/etc/rust-init/services/*.toml`
- enablement markers: `/etc/rust-init/enabled/<name>`

CLI:

```sh
rust-init services
rust-init enable <name>
rust-init disable <name>
```

Package services are disabled by default. Image assembly or the admin explicitly enables services.

## Repo-Side Runtime Assets

`rust-init/etc` is the source of target-facing config/data:

- `etc/init.toml`
- `etc/initramfs.conf`
- `etc/gpu-modules.conf`
- `etc/features.d/*.modules`
- `etc/services/*` examples and baseline service snippets

Runtime reads installed target paths under `/etc`, not the repo paths directly.

`/etc/features.d` is canonical. `/etc/mkinitfs/features.d` is accepted for compatibility.

## Old ISO Baseline

`/root/neurulus.iso` had a working old binary and inline `/etc/init.toml` services:

- `udevd`
- `udev-trigger`
- `udev-settle`
- `compositor`
- `getty-tty1`

Those were added as native baseline examples under:

- `etc/services/baseline/`

Keep inline `/etc/init.toml` support. The package service directory model is an addition, not a replacement for base boot config.

## Boundaries

Do not make `rust-init` absorb package management.

Do not import every distro `.service` file automatically. If a foreign systemd unit is useful, translate it manually or write native TOML.

Before touching `zpk-rs`, discuss changes first.

## Useful Next Work

- Add more integration-style supervisor tests.
- Define actual image assembly behavior around `etc/init.toml` plus enabled markers.
- Keep `disk.rs` as legacy installer code until raw image and boot media strategy is explicit.
- Re-test generic ARM64 boot if cross-linker and QEMU environment are available.
