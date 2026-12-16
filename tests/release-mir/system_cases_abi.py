"""Check the platform syscall sites against two exported Linux UAPI headers."""
import re, sys
from pathlib import Path
from abi import graph
from values import bodies

# Expected services by caller, independent of target numbers.
services = """
openat2 enter::{closure#0} environment::metadata at2 pin_at efi::directory relative_fd
getdents64 metadata::entries directory_records stream::walk::{closure#0}
getcwd paths::cwd
openat paths::pin files::reopen_data files::open_create_mode removal::open entries::make_directory entries::entry_is_directory entries::temporary_at entries::unused_temporary entries::entry_is_symlink split::remove resize::descriptor rewrite::read stream::reopen rooted_input open_input outputs
faccessat2 paths::check_access_at removal::rm_access
statx paths::extended_at
keyctl keyring_features
execveat rsync_daemon
getpriority process_more::get
sched_getaffinity affinity
sched_setaffinity set_affinity
ioprio_get ioprio
ioprio_set set_ioprio
sched_getattr policy
sched_setscheduler set_policy
prlimit64 limit set_limit
pread64 files::regular_pread::{closure#0}
finit_module files::insert_module
delete_module files::remove_module
renameat2 files::rename_flags shred::rename editor::save key_pair
copy_file_range files::copy_file_range_fd
utimensat files::utimensat_path
fchmodat2 attributes::change_mode
openat,utimensat attributes::touch_time
openat,getdents64 entries::nonempty_entry_dir
openat,openat,openat split::create
openat,openat archive_session
pivot_root primitives::pivot_root
mount_setattr primitives::unmount
sync primitives::disk_usage_inputs
nanosleep primitives::nanosleep
memfd_create generate prepare_sort::{closure#1}::{closure#0}
renameat rewrite::publish
landlock_create_ruleset ruleset
landlock_add_rule add_rule
landlock_restrict_self seal
capget,capset limit_caps
pidfd_open stream::open
pidfd_send_signal stream::send
swapon,swapoff storage::swap
syslog,syslog kernel_log
close_range close_extra_fds
"""


def check(text, header):
    numbers = dict(re.findall(r"^#define __NR_(\w+) (\d+)$", header, re.M))
    expected = {name: [numbers[k] for k in seq.split(",")]
                for seq, *names in map(str.split, services.strip().splitlines()) for name in names}
    dynamic = {"flush::flush": "copy _23", "flush::flush::{closure#1}": "move _8"}
    count = 0
    for _, sig, body in bodies(text):
        if "syscall(" not in body:
            continue
        name = re.sub(r"<impl at [^>]+>::", "", sig[3:].split("(")[0])
        code = graph(body)
        args = re.findall(r"\bsyscall\(([^,)]+)", code)
        if name in dynamic:
            if args != [dynamic.pop(name)]:
                raise ValueError(name)
            if name == "flush::flush":
                modes = re.findall(r"Access::(Sync\w+); _40 = const (\d+)_i64", code)
                want = dict(SyncAll=numbers["sync"], SyncFile=numbers["fsync"],
                            SyncData=numbers["fdatasync"], SyncFs=numbers["syncfs"])
                if len(modes) != 4 or dict(modes) != want:
                    raise ValueError(modes)
        elif args:
            if args != [f"const {n}_i64" for n in expected.pop(name)]:
                raise ValueError((name, args))
            count += len(args)
    if expected or dynamic:
        raise ValueError((expected, dynamic))
    return count


if __name__ == "__main__":
    root, arm, x86 = map(Path, sys.argv[1:])
    for arch, path in [("aarch64", arm), ("x86_64", x86)]:
        mir, = (root/(arch+"-unknown-linux-musl/release/deps")).glob("rustbox_sys-*.mir")
        print(arch, check(mir.read_text(), path.read_text()), "literal calls and four flush modes")
