"""Linux metadata, process, timer and stream operations."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_sys",)
    check_layouts(arch, out, crates, {
        "metadata::AuditLog": "named fd remaining",
        "metadata::SearchDirs": "named pins indices",
        "paths::Paths": "tuple 0",
        "paths::Inode": "tuple 0",
        "paths::Cache": "Default Always Never",
        "primitives::process_more::Parts": "tuple 0",
        "primitives::process_more::Program": "tuple 0",
        "primitives::storage_more::Devices": "named sys dev",
        "primitives::timeout::ExecReply": "tuple 0",
        "primitives::timeout::Launch": "Command1 Part2",
        "primitives::locking::LockMode": "Shared Exclusive Unlock",
        "primitives::locking::LockOutcome": "Busy Acquired1",
        "primitives::locking::Lock": "named fd _owner",
        "primitives::resolver::DnsPeer": "named udp tcp",
        "primitives::resolver::WebStream": "tuple 0",
        "primitives::rtnetlink::RouteSocket": "tuple 0",
        "Fd": "tuple 0",
    })
    names = ("mounted relocate enter setup initPath component setting personality openMeta dirent pinMeta "
             "entries readMeta snapshot predicate confine cwd pin access metadata extended filesystem "
             "target session usage ticks directory numbered inspect procMeta namespaces namespaceArg "
             "holders holder holderArg openProc features dropAll daemon get set program exec pinBlock "
             "blockName block getBlock blockValue discard allocate zram fsInfo openBlock ids event apply "
             "applyArg clock wait timeout monitor timespec deadlinePtr capture spawn spawnArg replyDrop waitAny affinity "
             "setAffinity policy limit setLimit lockOpen attempt acquire realtime utc setTime rtc socket "
             "prepare query queryTcp readTcp send monotonic duration ntp tcp echo endInput ready publish "
             "download downloadArg read write connectNet sendNet readNet").split()
    scope = ("affinity block block_name block_value dirent discard drop_all enter filesystem holders "
             "keyring_features limit locking metadata monotonic mounted numbered paths personality "
             "policy process_more realtime relocate resolver rsync_daemon rtc rtnetlink session "
             "set_affinity set_limit set_time setting storage_more ticks timeout usage utc zram_write").split()
    x86 = ['relocate', 'setup', 'setting', 'openMeta', 'pinMeta', 'entries', 'cwd', 'pin', 'access', 'extended', 'target', 'directory', 'holders', 'openProc', 'features', 'daemon', 'get', 'program', 'exec', 'pinBlock', 'blockName', 'block', 'allocate', 'zram', 'openBlock', 'ids', 'apply', 'affinity', 'setAffinity', 'policy', 'limit', 'setLimit', 'lockOpen', 'rtc']
    sigs = [('rustbox_sys', 'fn paths::<impl at crates/rustbox-sys/src/paths.rs:49:1: 49:11>::check_access_at(_1: &Inode, _2: i32, _3: *const u8) -> Result<(), i32> {', 'fn paths::<impl at crates/rustbox-sys/src/paths.rs:49:1: 49:11>::check_access_at(_1: &Inode, _2: i32, _3: *const i8) -> Result<(), i32> {'), ('rustbox_sys', 'fn paths::<impl at crates/rustbox-sys/src/paths.rs:49:1: 49:11>::extended_at(_1: &Inode, _2: Cache, _3: *const u8) -> Result<statx, i32> {', 'fn paths::<impl at crates/rustbox-sys/src/paths.rs:49:1: 49:11>::extended_at(_1: &Inode, _2: Cache, _3: *const i8) -> Result<statx, i32> {'), ('rustbox_sys', 'fn paths::<impl at crates/rustbox-sys/src/paths.rs:49:1: 49:11>::target_at(_1: &Inode, _2: *const u8) -> Result<alloc::vec::Vec<u8>, i32> {', 'fn paths::<impl at crates/rustbox-sys/src/paths.rs:49:1: 49:11>::target_at(_1: &Inode, _2: *const i8) -> Result<alloc::vec::Vec<u8>, i32> {')]
    files = [p for p in files if p.name.startswith("rustbox_sys-") and "fn paths::" in p.read_text()]
    return certify(arch, out, files, "systemcalls", "SystemCalls", "SystemCallsConstants",
                   crates, 22, names, x86, scope, sigs)
