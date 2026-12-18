"""Check file and environment bindings, including target-specific signatures."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_sys",)
    check_layouts(arch, out, crates, {
        "primitives::environment::Redirect": "tuple 0",
        "primitives::environment::NewRoot": "tuple 0",
        "primitives::environment::LoginHome": "tuple 0",
        "primitives::environment::LoginDevices": "tuple 0",
        "primitives::password::Secret": "tuple 0",
        "primitives::flush::Flush": "All File Data Filesystem",
        "primitives::files::Slot": "named path base dir rel",
        "primitives::files::Files": "named sys job sealed ancestors source_pins inputs outputs suffix proc link_errors exchange copy_links",
        "primitives::removal::Removal": "tuple 0",
        "primitives::attributes::AttrOp": "Mode Owner Read Xattr Acl Touch1",
        "primitives::attributes::Handle": "named pin data",
        "primitives::attributes::Target": "named link followed children",
        "primitives::entries::Entries": "named dirs known_dirs names template op",
        "primitives::listing::Root": "named name link followed parent",
        "primitives::listing::Listing": "named roots attr_slot",
        "primitives::split::Pieces": "named directory proc_fds input_id prefix leaf_offset",
        "primitives::shred::Wipe": "named _pin file parent leaf id",
        "primitives::resize::Target": "Open1 Missing2",
        "primitives::resize::Resize": "named targets order",
        "primitives::transfer::AlignedBuf": "named raw offset len",
    })
    names = ("inherited visit raw eachEnv vars includes chdir candidates execEnv ignore signals "
             "applySignals input nohup pinEnv current enter groups envMeta confirm prompt pipe finish "
             "password flush openFlush doFlush atTwo paths prepare prepareArg stat kind readDir bytes "
             "pread preadArg insertModule removeModule copyRange install writable ownerPath owner "
             "setTimes getX listX setX removeX part partArg openRm remove removeArg rmAt rmStat rmDir "
             "rmAccess unlink pinOperand pin handle list records collect emptyPath lookupArg attrPath "
             "lookupPage timezone touch touchArg time attrs mode chown getAttr listAttr setAttr "
             "removeAttr attrBytes parent pinEntry inputs node directory isDir rmdir temporary tempAt "
             "unused random unlinkTemp isSym nonempty listing inode lsStat readList select selectArg "
             "xattrs hasCap columns columnsArg cwd birth searchRemove split splitRm splitCreate "
             "splitWrite splitFinish shred shredArg finishData checkedParent rename shredUnlink output "
             "resize resizeArg resizeMode descriptor resizeFinish resizeOpen transfer flags valid data "
             "openWrite openInput setFlags clearDirect partialWrite read boottime sync installSignal "
             "ignoreSignal poll syncParent outputKey stagePair setExchange").split()
    scope = ("at2 attr_bytes attr_path attributes data_fd directory_records empty_path entries "
             "environment files flags flush handle list listing lookup_arg lookup_page part_with "
             "password pin_at pin_operand removal resize shred split transfer valid").split()
    x86 = ['outputKey', 'syncParent', 'inherited', 'visit', 'includes', 'execEnv', 'nohup', 'pinEnv', 'current', 'envMeta', 'pipe', 'password', 'flush', 'openFlush', 'prepare', 'kind', 'readDir', 'preadArg', 'insertModule', 'removeModule', 'copyRange', 'writable', 'setTimes', 'part', 'openRm', 'remove', 'rmStat', 'rmDir', 'pin', 'handle', 'list', 'records', 'collect', 'emptyPath', 'attrPath', 'lookupPage', 'time', 'pinEntry', 'directory', 'isDir', 'tempAt', 'unused', 'isSym', 'nonempty', 'listing', 'inode', 'readList', 'searchRemove', 'split', 'splitRm', 'splitCreate', 'shred', 'rename', 'resize', 'resizeArg', 'descriptor', 'resizeOpen', 'valid', 'data', 'openWrite', 'openInput', 'setFlags', 'clearDirect']
    sigs = [('rustbox_sys', 'fn empty_path() -> *const u8 {', 'fn empty_path() -> *const i8 {'), ('rustbox_sys', 'fn attr_path() -> *const u8 {', 'fn attr_path() -> *const i8 {')]
    files = [p for p in files if p.name.startswith("rustbox_sys-") and "fn paths::" in p.read_text()]
    return certify(arch, out, files, "filebindings", "FileBindings", "FileBindingsConstants",
                   crates, 59, names, x86, scope, sigs)
