"""Linux reports, process control, native loaders and local copies."""
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    check_layouts(arch, out, crates, {
        "process_more::privs::Caps": "named permitted inheritable effective root",
        "process_more::rsync::Sync": "named flags suffix mask checking links",
        "system::KernelTree": "tuple 0",
        "system::cpu::Cache": "named ids seen size total ways",
        "reports::Names": "tuple 0",
        "processes::Task": "named pid ppid group sid tty priority nice state start threads comm args uid handle",
    })
    names = ("admin capsh deviceClass classTag classField classArg dmi dmiArg split splitArg boot option efi "
             "renice priority parts drop decode encode parse showCaps caps scaled top topArg map mapArg io "
             "ioArg namespaces nsArg fuser existing scan scanArg digest absolute daemon sync children "
             "visit visitName visitArg process apply mdev which flock loader ldd watch watchArg soname "
             "compare component inspect config existsFile ldconfig openSys memory samples free report "
             "reportArg lsmem caches cacheArg lscpu cpuKey cpuArg sysctl sysctlArg counter vmstat "
             "vmReport fields product bus usb pci pciArg levels dmesg task snapshot snapshotArg run "
             "runArg hierarchy tree treeArg descriptors pidof execute mask scheduler schedule limits "
             "resource hard soft limitArg").split()
    scope = ("absolute admin apply boot bus caches caps capsh class compare component config counter "
             "daemon descriptors digest dmesg dmi drop_privs existing exists flock free free_report "
             "fuser hierarchy iostat ldconfig ldd levels limits load_option loader lscpu lsmem lsns mask "
             "mdev memory parts pci pidof pmap process_more processes renice reports rsync scaled "
             "scheduler snapshot soname_pread sysctl system task top usb vm_report vmstat watch which").split()
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn soname_pread(" in p.read_text()]
    path, = files
    text = path.read_text()
    stat = [(crates[0], sig.replace("libc::x86_64::stat", "libc::aarch64::stat"), sig)
            for _, sig, _ in bodies(text) if "libc::x86_64::stat" in sig and
            sig[3:].split("(",1)[0] in ("existing", "rsync::scan", "digest")]
    variants = ("caps existing scan scanArg digest absolute sync visit visitName visitArg "
                "loader soname inspect existsFile ldconfig lscpu").split()
    hits = certify(arch, out, files, "systemtools", "SystemTools", "SystemToolsConstants",
                   crates, 186, names, variants, scope, stat)
    adjust, = [graph(b) for _, s, b in bodies(text) if s.startswith("fn renice::{closure#4}(")]
    if ("::saturating_add(" not in adjust or
        "::clamp(move _4, const -20_i32, const 19_i32)" not in adjust):
        raise ValueError("expected bounded relative priority")
    return hits
