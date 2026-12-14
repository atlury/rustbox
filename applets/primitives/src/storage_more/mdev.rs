// SPDX-License-Identifier: GPL-3.0-or-later
//! Coldplug inventory and device-node events. Trust numbers from sysfs, never
//! manufacture a node solely on the strength of caller-supplied environment.
use super::{Access, String, Sys, linux::Devices, number, write_fd};
use rustbox_core::mode::linux_makedev;

fn field<'a>(event: &'a [u8], key: &[u8]) -> Result<&'a [u8], String> {
    event
        .split(|&c| c == b'\n')
        .find_map(|line| line.strip_prefix(key))
        .ok_or("incomplete kernel event".into())
}

fn apply(
    dev: &Devices,
    block: bool,
    major: u32,
    minor: u32,
    expected: Option<&[u8]>,
    remove: bool,
) -> Result<(), String> {
    if major == 0 || major >= 4096 || minor >= 1 << 20 {
        return Err("invalid device number".into());
    }
    let id = linux_makedev(major, minor);
    let Some(event) = dev.event(block, major, minor)? else {
        if remove {
            return dev.apply(expected.ok_or("missing remove name")?, block, id, true);
        }
        // A coldplug listing can include devices that have since disappeared.
        if expected.is_none() {
            return Ok(());
        }
        return Err("device absent from sysfs".into());
    };
    if remove {
        return Err("refusing to remove a live device".into());
    }
    let name = field(&event, b"DEVNAME=")?;
    if expected.is_some_and(|v| v != name)
        || number(field(&event, b"MAJOR=")?)? != major
        || number(field(&event, b"MINOR=")?)? != minor
    {
        return Err("mismatched device event".into());
    }
    dev.apply(name, block, id, false)
}

pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    if matches!(args, [b"--help"]) {
        return write_fd(1, b"mdev -s | mdev (kernel hotplug environment)\n");
    }
    let sys = Sys::confine(Access::Env)?;
    if sys.getuid() != 0 {
        return Err("mdev requires root".into());
    }
    match args {
        [b"-s"] => {
            let dev = Devices::open()?;
            for block in [false, true] {
                for name in dev.ids(block)? {
                    let mut fields = name.splitn(2, |&c| c == b':');
                    let major = number(fields.next().unwrap_or_default())?;
                    let minor = number(fields.next().ok_or("invalid sysfs device")?)?;
                    apply(&dev, block, major, minor, None, false)?;
                }
            }
            Ok(())
        }
        [] => {
            let env = |k: &[u8]| sys.env_var(k).ok_or("missing hotplug variable");
            let remove = match env(b"ACTION")?.as_slice() {
                b"add" | b"change" => false,
                b"remove" => true,
                _ => return Ok(()),
            };
            let Some(name) = sys.env_var(b"DEVNAME") else {
                return Ok(());
            };
            if !env(b"DEVPATH")?.starts_with(b"/devices/") {
                return Err("invalid device event".into());
            }
            let block = env(b"SUBSYSTEM")? == b"block";
            apply(
                &Devices::open()?,
                block,
                number(&env(b"MAJOR")?)?,
                number(&env(b"MINOR")?)?,
                Some(&name),
                remove,
            )
        }
        _ => Err("expected mdev -s or kernel event".into()),
    }
}
