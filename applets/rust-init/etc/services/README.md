# rust-init Service Sources

This directory contains repo-side source service definitions for packaging and
image assembly.

## Baseline Bundle

`baseline/` is the first native baseline bundle derived from the older
`neurulus.iso` image. It captures the small service set that image actually
booted with:

- `udevd`
- `udev-trigger`
- `udev-settle`
- `compositor`
- `getty-tty1`

These files are source material. At runtime, package-owned service definitions
are installed under:

- `/etc/rust-init/package/services/*.toml`

Admin overrides live under:

- `/etc/rust-init/services/*.toml`

Enablement markers live under:

- `/etc/rust-init/enabled/<name>`
