"""Linux terminal, file publication, worker and archive contracts."""
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_sys",)
    check_layouts(arch, out, crates, {
        "primitives::terminal::TermiosState": "named c_iflag c_oflag c_cflag c_lflag c_line c_cc",
        "primitives::terminal::Terminal": "tuple 0",
        "rewrite::patch::Change": "Create Replace Delete",
        "rewrite::patch::Parents": "named fds created",
        "rewrite::editor::Editor": "named dir name stamp",
        "rewrite::Temporary": "named dir name published",
        "rewrite::Edited": "Continue Quit1 Failed1 Unreadable1",
        "rewrite::EditTargets": "named dirs entries",
        "sandbox::PathBeneath": "named access parent",
        "sandbox::BpfBstOp": "JeqAllow:k,jf_miss JgeRight:k,right_idx",
        "stream::Reader": "tuple 0",
        "stream::Disk": "tuple 0 1 2",
        "stream::ScratchSide": "First Second",
        "stream::SearchInput": "File1 Directory1",
        "stream::diff::DiffKind": "File Dir Link",
        "stream::storage::VolumeOp": "Freeze Thaw Trim1",
        "stream::storage::LoopConfig": "named fd block_size identity offset limit obsolete flags names_key_init reserved",
        "workers::Task": "tuple 0 1",
        "ArchiveSession": "named dir proc_fds parent build_root output existed",
        "StackCStr": "named buf len",
    })
    names = ("probeStdin probeError termOpen termState rawState setTerm window resize pager editor watch hidden key keyArg "
             "script scriptArg pump waitShell insert getMut confine confineArg confinePath installed presentCount cpuInput positive cpuLimit hierarchy quotaCount "
             "checksum reportArg dateInputs dateArg envVar envArg pivot mount unmount diskUsage "
             "nameLength stat kind session terminal nanosleep clock config mapInsert identity dropPatch "
             "patchFiles patchArg editRead editSave editSaveArg generate generateArg efiDir readVar "
             "selectVar record read dropFile outputName lockDir replaceable newOutput closeOutput "
             "prepare sorted file fileArg patchOutput patchOutputArg transform each reportLimit reports "
             "worker editScript editScriptArg edit editArg editPath editFlag editResult publish pipe "
             "privateIndex replaceableIndex keyInput keyPair keyArgWrite restrict ruleset addRule sealRules "
             "forFiles parentMount tree emitArg buildTree emitTree filter filterArg fileReader streamOpen "
             "filterOutput filterOutputArg sortOutput sortOutputArg prepareSort prepareSortArg "
             "prepareSortPath generator login pinInput pinFile pipeAnon inputType openStream send "
             "namespaces search searchArg size sizeBlocks matchesType rootedReader directories children "
             "childArg regular walk walkArg optional relative reopen scriptFile sameDiff diffChildren "
             "diffArg diskTarget swap storageOpen nextData erase active replace update volume loopFree "
             "loopOpen configure relabel relabelArg kernelLog addresses busAttribute descriptors run "
             "available map mapArg failure statFd statRaw elfInput "
             "readSource inputFd eachElf pinDir rootedInput readBytes archive fdNum procFd fdPath member "
             "existing openInput write outputs lockDirectory unixTime wipe").split()
    scope = ["<impl at crates/rustbox-sys/src/lib.rs:552:1: 552:20>"] + ("add_rule anonymous_pipe "
             "cpu_limit hierarchy archive_session available build_allow_bst check_edit_script check_input_type "
             "close_extra_fds configuration configure_loop descriptor_names diff disk_target each "
             "each_elf edit_script edit_tree editor efi elf_input elf_reports emit_allow_tree "
             "emit_arg_in failure fd_num_cstr fd_path file file_reader filter_output for_files pinned_mount_id generate "
             "generator_inputs init_args input_fd kernel_log key_input key_pair limit_caps "
             "limit_resources lock_directory login_database loop_free map_insert optional_open outputs "
             "patch_files patch_output pin_directory pin_file pin_input pipe prepare_sort primitives "
             "private_index proc_fd_cstr read_bytes read_source read_var relabel_image relative_fd "
             "replaceable_raw_index report_limit restrict rewrite rooted_input rooted_reader ruleset run "
             "sandbox seal search_inputs sort_output sorted stat stat_raw storage stream terminal "
             "transform_file unix_time volume wait_shell wipe_bytes workers write_record").split()
    x86 = ['cpuInput', 'termOpen', 'script', 'envVar', 'envArg', 'pivot', 'mount', 'diskUsage', 'kind', 'terminal', 'nanosleep', 'config', 'dropPatch', 'patchFiles', 'editRead', 'editSave', 'generate', 'efiDir', 'readVar', 'selectVar', 'read', 'lockDir', 'replaceable', 'prepare', 'patchOutput', 'edit', 'editArg', 'publish', 'privateIndex', 'replaceableIndex', 'keyInput', 'keyPair', 'restrict', 'forFiles', 'parentMount', 'filter', 'fileReader', 'streamOpen', 'prepareSortPath', 'inputType', 'namespaces', 'size', 'sizeBlocks', 'matchesType', 'rootedReader', 'directories', 'children', 'childArg', 'regular', 'walkArg', 'reopen', 'sameDiff', 'diffChildren', 'diffArg', 'diskTarget', 'swap', 'loopFree', 'configure', 'relabelArg', 'kernelLog', 'addresses', 'descriptors', 'readSource', 'pinDir', 'rootedInput', 'readBytes', 'archive', 'fdPath', 'openInput', 'outputs']
    files = [p for p in files if p.name.startswith("rustbox_sys-") and "fn paths::" in p.read_text()]
    poll = "rustbox_sys sandbox::filter::promoted[30] _1 = [const libc::SYS_ppoll"
    tail = "]; _0 = &_1; return;"
    variants = [(poll+tail, poll+", const libc::SYS_poll"+tail)]
    return certify(arch, out, files, "sysplatform", "Platform", "PlatformConstants",
                   crates, 98, names, x86, scope, x86_constants=variants)
