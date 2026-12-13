# rust-init Runtime Layout

`rust-init` separates global system config, package-owned service definitions,
admin overrides, and enablement state.

## Runtime Paths

- Global config:
  - `/etc/init.toml`
- Package-owned service definitions:
  - `/etc/rust-init/package/services/*.toml`
- Admin override service definitions:
  - `/etc/rust-init/services/*.toml`
- Enablement markers:
  - `/etc/rust-init/enabled/<name>`

## Loading Order

At boot and on reload, `rust-init` loads configuration in this order:

1. `/etc/init.toml`
2. `/etc/rust-init/package/services/*.toml`
3. `/etc/rust-init/services/*.toml`
4. `/etc/rust-init/enabled/<name>`

Inline `[[service]]` and `[[timer]]` entries in `/etc/init.toml` remain
supported. Package/admin service files are only activated when a matching
enablement marker exists.

## Ownership Model

- `/etc/rust-init/package/services`
  - package-owned defaults
  - installed and removed by the package manager
- `/etc/rust-init/services`
  - admin/local overrides
  - not overwritten by package upgrades
- `/etc/rust-init/enabled`
  - explicit enablement state
  - separate from service definitions

## CLI Management

`rust-init` can manage marker-based enablement directly:

- `rust-init services`
  - list package/admin services and timers, with source and enabled state
- `rust-init enable <name>`
  - create `/etc/rust-init/enabled/<name>` and request a live reload
- `rust-init disable <name>`
  - remove `/etc/rust-init/enabled/<name>` and request a live reload

The reload applies newly installed, changed, enabled, and disabled units to the
running supervisor. A reboot is not required. Repeating `enable` or `disable`
still requests a reload, which is useful after a package upgrades a unit while
leaving its marker unchanged.

## Service File Format

Service definition files use the same native TOML format as `[[service]]` and
`[[timer]]` entries in `/etc/init.toml`.

Example service:

```toml
[[service]]
name = "seatd"
runlevel = "boot"
exec = "/usr/bin/seatd -g video"
restart = "always"
```

Example timer:

```toml
[[timer]]
name = "model-refresh"
exec = "/usr/bin/refresh-models.sh"
interval = "6h"
```

## Repo-side Examples

Example service files live in:

- `etc/services/example-seatd.toml`
- `etc/services/example-dbus.toml`
- `etc/services/example-networkmanager.toml`
- `etc/services/baseline/`

These are source examples for packaging and image construction. The installed
runtime locations are still `/etc/rust-init/package/services` and
`/etc/rust-init/services`.

`etc/services/baseline/` is the first native baseline bundle derived from the
older `neurulus.iso` image. It preserves the small working boot set from that
image in the current service-file model:

- `udevd`
- `udev-trigger`
- `udev-settle`
- `compositor`
- `getty-tty1`
