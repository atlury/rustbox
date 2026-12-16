"""Boot administration, service limits, account files and client commands."""
import re
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rust_init",)
    check_layouts(arch, out, crates, {
        "watchdog::HardwareWatchdog": "named device interval next_pet healthy",
        "watchdog::WatchdogSeen": "named mtime len last_activity",
        "dhcp::Reply": "named kind address server mask router dns seconds",
        "tmpfiles::IdDbCache": "named passwd group", "UnitInfo": "named service timer down",
    })
    names = ("cgroup assign cleanup size fixed cpu watchdog pet keepalive stale services timer calendar "
             "now due parse invalid command commandError publish getty priority logger logPath logs "
             "helpers reply acquire dhcp tmpConfs databaseText databaseError tmpfiles tmpLine lookup "
             "lookupField clean database update sysusers provision member rotate rotateAll rotation "
             "setup ask yesNo hostname timezone password network hostKeys sshd sshdLine lbu apkcache "
             "media writeConfig defaults updateField answer enabled enabledName install sysMode dataMode "
             "rootfs grub target extlinux runCmd uuid kernel run validate option usage init validName "
             "service reload requestReload enable setEnabled list inventory inventoryEntry fetch status "
             "top condition summary").split()
    scope = ("acquire ask ask_yesno assign_pid calendar_now_hms check_calendar check_rotation "
             "check_service_watchdogs clean_old_files cleanup_cgroup cmd_cond cmd_enable_disable "
             "cmd_install_disk cmd_ps cmd_reload cmd_services cmd_setup cmd_status cmd_svc_control "
             "cmd_top collect_tmpfile_confs collect_unit_inventory command copy_rootfs database "
             "default_init_toml_template detect_grub_efi_target dhcp fetch_live_status find_kernel_in "
             "get_uuid_from_fstab getty helpers host_keys install_data_mode install_extlinux "
             "install_grub_efi install_sys_mode logger logs lookup_name_id next_keepalive_ms parse "
             "parse_calendar_spec parse_cpu_limit parse_fixed_u64 parse_size pet_if_due priority "
             "process_sysusers process_tmpfile_line_with_cache process_tmpfiles provision "
             "record_and_check_stale reply request_reload_at rotate_all_logs rotate_log run "
             "run_answer_file run_cmd run_init run_timer set_unit_enabled_from setup setup_apkcache "
             "setup_cgroup setup_hardware_watchdog setup_hostname setup_lbu setup_networking "
             "setup_root_password setup_sshd setup_timezone tmpfiles update update_init_toml_field usage "
             "validate_cli_args validate_svc_name write_init_toml").split()
    hits = certify(arch, out, files, "initadmin", "InitAdmin", "InitAdminConstants",
                   crates, 78, names, ("logs","tmpLine","database","target"), scope)
    path, = [p for p in files if p.name.startswith("rust_init-")]
    # Distinguish the percent and direct CPU scales and the returned period.
    expected = {"cpu": [100_000, 1000, 100_000], "size": [1<<30, 1<<20, 1<<10, 1],
                "now": [86400, 3600, 3600, 60, 60], "due": [55*60]}
    checks = {s: n for (_, _, s), (_, n) in hits.items() if n in expected or n == "target"}
    for _, sig, body in bodies(path.read_text()):
        if sig not in checks:
            continue
        name = checks.pop(sig)
        rows = graph(body)
        if name == "target":
            literals = re.findall(r'const "([^"]+)"', rows)
            if literals != [arch, "x86_64", "x86_64-efi", arch, "aarch64", "arm64-efi"]:
                raise ValueError(("bootloader target", arch))
        elif [int(n) for n in re.findall(r"const (\d+)_u64", rows)] != expected[name]:
            raise ValueError(("service units", name))
    if checks:
        raise ValueError("missing admin checks")
    return hits
