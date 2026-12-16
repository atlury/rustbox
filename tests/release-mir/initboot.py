"""PID 1 configuration, module discovery, boot, snapshots and shutdown."""
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def rounding(rows, scale):
    # The normalized first two blocks must calculate the proved quotient
    # before narrowing and split that same value into whole and tenths.
    if (not rows[0].startswith(f"_2 = Ge(copy _1, const {scale}_u64); ") or
            not rows[0].endswith("otherwise: bb1];") or
            not rows[1].startswith(
                "_7 = copy _1 as u128 (IntToInt); _6 = Mul(move _7, const 10_u128); "
                f"_5 = Add(move _6, const {scale//2}_u128); _4 = Div(move _5, const {scale}_u128); "
                "_3 = move _4 as u64 (IntToInt); _11 = Div(copy _3, const 10_u64); "
                "_10 = &_11; _13 = Rem(copy _3, const 10_u64); _12 = &_13; ")):
        raise ValueError(("size rounding", scale))


def validate(arch, files, out):
    crates = ("rust_init",)
    check_layouts(arch, out, crates, {
        "modules::PciModuleRule": "named key modules", "boot::InitramfsConf": "named entries",
        "boot::BootMode": "Diskless System Erofs",
    })
    names = ("config configError runtime services serviceError scripts smallFile quote logLink units "
             "tomls enabled defaultRoute procEarly virtualFs stdio fstab mountOption point mounted add "
             "fromCmdline load features loadModules gpu pci fallback files credentials user group "
             "triggers commitChild childArg logCycle eligible adopt adoptFilter fingerprint paths "
             "snapshotName upper commit snapshot rollback diff walk media wipe backups byDate hooks "
             "byName timestamp human ttyPath consoles interactive resolveTty handlers writeSlices "
             "control shutdown symbols symbol tryBoot pidShutdown unmount reap signalAll release "
             "configure logDir cmdline rescue rescueMatch shell reapShell detect bootMedia getSetting "
             "initramfs restore extract modloop cache overlay state upperDir inject system sysctl "
             "sysctlOrder formatBytes").split()
    scope = ("attach_fallback_log_stdio boot can_adopt check_default_route check_rescue_mode "
             "chrono_timestamp cleanup_old_backups cmd_commit cmd_diff cmd_rollback cmd_snapshot "
             "collect_script_dir_services commit compute_config_fingerprint detect_boot_mode "
             "detect_gpu_modules do_shutdown eligible_child ensure_dev_stdio_symlinks extract_apkovl "
             "find_overlay_upper fingerprint_paths format_bytes from_cmdline has_log_cycle human_bytes "
             "init_trigger_inotify inject_default_services is_mounted_in is_mountpoint "
             "is_safe_tty_subpath kallsyms_has_symbol kernel_cmdline load load_config "
             "load_enabled_markers load_feature_modules load_initramfs_conf load_modules "
             "load_pci_module_rules load_runtime_config load_runtime_config_with_sv lookup_gid "
             "lookup_uid_gid modules mount_boot_media mount_fstab mount_modloop mount_proc_early "
             "mount_virtual_fs open_log_file_with_ram_fallback parse_consoles_from perform_pid1_shutdown "
             "quote_exec_path read_small_regular_file reap_remaining_until reap_until_pid_exits "
             "reconfigure release_for_shutdown request_tryboot resolve_log_symlink "
             "resolve_service_credentials resolve_service_tty resolve_writable_log_path "
             "restore_apk_cache restore_apkovl restore_erofs_state run_bounded_umount run_hooks "
             "select_interactive_tty send_control_request_to setup_erofs_overlay setup_signal_handlers "
             "signal_all_except_self sorted_toml_files spawn_commit_child spawn_rescue_shell "
             "sysctl_files system_setup validate_name validate_upper_path visit_units walk wipe_dir "
             "write_slices_nonblock").split()
    hits = certify(arch, out, files, "initboot", "InitBoot", "InitBootConstants",
                   crates, 40, names, scope=scope)
    path, = [p for p in files if p.name.startswith("rust_init-")]
    scales = {"human": 1 << 20, "formatBytes": 1 << 30}
    selected = {sig: scales[n] for (_, _, sig), (_, n) in hits.items() if n in scales}
    for _, sig, body in bodies(path.read_text()):
        if sig in selected:
            rounding(graph(body).splitlines(), selected.pop(sig))
    if selected:
        raise ValueError("missing size formatters")
    return hits
