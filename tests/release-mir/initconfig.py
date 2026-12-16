"""Relate init parser choices to unit, timer and account contracts."""
import re
from graph_group import certify, check_layouts
from abi import graph
from values import bodies


def dispatch(blocks, start, default):
    # Follow string comparisons to their result blocks in evaluation order.
    choices = {}
    i = start
    while i != default:
        test, name, jump = re.fullmatch(
            r'(_\d+) = <str as PartialEq>::eq\((?:move|copy) _\d+, const "(\w+)"\) -> '
            r'\[return: bb(\d+), unwind unreachable\];', blocks[i]).groups()
        if name in choices:
            raise ValueError("repeated choice")
        miss, hit = re.fullmatch(
            rf'switchInt\(move {test}\) -> \[0: bb(\d+), otherwise: bb(\d+)\];', blocks[int(jump)]).groups()
        choices[name] = int(re.fullmatch(
            r'_0 = const (?:Option::<i32>::Some\()?(\d+)_(?:u8|i32)\)?; goto -> bb\d+;', blocks[int(hit)])[1])
        i = int(miss)
    return choices


def parameters(rows):
    signals = dict(HUP=1, INT=2, QUIT=3, KILL=9, USR1=10, USR2=12, TERM=15)
    if dispatch(rows["signal"].splitlines(), 4, 5) != signals | {"SIG"+k: v for k, v in signals.items()}:
        raise ValueError("signal names")
    levels = rows["rank"].splitlines()
    if dispatch(levels, 0, 1) != dict(sysinit=0, boot=1) or not levels[1].startswith("_0 = const 2_u8;"):
        raise ValueError("logger order")
    ranges = re.findall(r'parse_field\(move _\d+, const (\d+)_u8, const (\d+)_u8\)', rows["fiveFields"])
    if [(int(lo), int(hi)) for lo, hi in ranges] != [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)]:
        raise ValueError("cron ranges")
    for key, owner, field, expected in (("backupLimit", "defaults", "commit_backup_limit", 3),
                                         ("restartDelay", "parse", "restart_delay", 1),
                                         ("maxDelay", "parse", "restart_max_delay", 60)):
        value, = re.findall(field + r": const (\d+)_", rows[owner])
        result, = re.findall(r"_0 = const (\d+)_", rows[key])
        if result != value or int(value) != expected:
            raise ValueError(key)


def validate(arch, files, out):
    crates = ("rustbox_init_core",)
    check_layouts(arch, out, crates, {
        "accounts::Accounts": "named passwd group shadow gshadow",
        "accounts::AccountRow": "named name uid gid dir shell",
        "cron::CronMask": "named min hour dom mon dow flags",
        "fstab::Options": "named flags data noauto nofail user",
        "fstab::Entry": "named source target kind options pass",
        "Config": "named hostname timezone boot_mode parallel auto_reload modules commit_include commit_exclude commit_media commit_backup_limit log_target log_directory services timers",
        "TimerEntry": "named name exec interval calendar on_boot user",
        "ServiceConfig": "named name runlevel exec oneshot oneshot_timeout restart depends after before wants requires conflicts user group env condition memory_limit cpu_limit socket ready_cmd restart_delay restart_max_delay tty log_service service_dir setup_exec finish_exec down_signal notification_fd notify disabled_by_default",
        "Notification": "named ready status",
    })
    names = ("validName ids member freeId plan systemId groups append cronField fiveFields cronMatch "
             "nextAfter decode fstab validate sourcePath entries units apply signal rank promote defaults "
             "parse backupLimit restartDelay maxDelay configNames argv duration receive").split()
    hits = certify(arch, out, files, "initconfig", "InitConfig", "InitConfigConstants", crates, 29, names)
    path, = [p for p in files if p.name.startswith("rustbox_init_core-")]
    keys = {sig: key for (_, _, sig), (_, key) in hits.items()}
    parameters({keys[s]: graph(b) for _, s, b in bodies(path.read_text()) if s in keys})
    return hits
