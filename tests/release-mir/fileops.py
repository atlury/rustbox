"""File mutations, operand preservation, ACLs and identity selection."""
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    check_layouts(arch, out, crates, {
        "ports::acl_tools::IdTables": "named uid_to_name name_to_uid gid_to_name name_to_gid",
        "ports::acl_tools::ParsedAclSpecItem": "named is_default tag id perm conditional_exec",
        "ports::chown_common::DerefMode": "CliOnly Always Never",
        "ports::chown_common::ChangeStatus": "Succeeded Failed NoChangeRequested",
        "ports::cp::DirAttr": "named dst_path src_st restore_mode",
        "ports::cp::CopyState": "named seen_links copied_dirs seen_cli_files created_set ancestors top_src top_dst copy_into_self",
    })
    names = ("colon user group relative readAcl standard tabular shortAcl getAcl aclFirst aclSecond "
             "permissions parseAcl upsert finalize removeAttr writeAcl setAcl setEntries chacl changes "
             "applyChange changeOne attr encode getAttr encodeField setAttr dash modeTree chmod chmodArg "
             "preserveRoot parsePair specNames join change ownerSpec ownership ownerHelp chown arrow "
             "backupType argBackup envBackup suffix splitName backupPath backup sparse copyStream hole "
             "maxVersion willNumber tree missing target justCreated justLink backupSrc sameEntry sameFile writable prompt "
             "metadata xattrs preserve parents restore copyOne skipped cp idValue identical mkdirs "
             "install stripFile pid signals send kill stageNames stageBytes stageRandom").split()
    scope = ("acl_tools apply_chmod_recursive apply_ownership apply_preserve_attr check_backup_not_src "
             "check_missing_operands check_not_just_created check_not_just_created_symlink chmod "
             "chown_common copy_attr_and_mode copy_one prepare_staged copy_reg_bytes copy_reg_stream copy_xattrs cp describe_change "
             "emit_preserve_root_fail emit_verbose_arrow encode_attr_val files_have_identical_content "
             "finalize_acl_entries find_max_backup_version will_make_numbered_backup find_backup_path format_acl_standard format_short_acl "
             "format_spec_names install install_mkdir_parents is_dash_mode is_writable_dest "
             "join_opt_user_group kill list_signals load_colon_map make_backup make_dir_parents_private "
             "parse_acl_spec_list parse_pid_i32 parse_u32_id parse_user_group_spec prompt_overwrite "
             "re_protect_parents read_acls_for_path remove_tree remove_xattr_ign resolve_backup_suffix "
             "resolve_backup_type run_attr run_chacl run_chown_or_chgrp run_getfacl run_getfattr "
             "run_setfacl run_setfattr same_dir_entry same_file_ok send_signals split_parent_and_base "
             "strip_abs_display strip_installed tabular_perm_str target_path_for "
             "try_parse_user_group_with_sep upsert_entry write_acls_for_path write_sparse_chunked").split()
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn target_path_for(" in p.read_text()]
    path, = files
    text = path.read_text()
    stat = [(crates[0], sig.replace("libc::x86_64::stat", "libc::aarch64::stat"), sig)
            for _, sig, _ in bodies(text) if "libc::x86_64::stat" in sig and
            sig[3:].split("(",1)[0] in scope]
    variants = ("readAcl getAcl setAcl chacl getAttr modeTree chmod ownership chown copyStream tree "
                "missing justCreated justLink backupSrc sameEntry sameFile writable prompt metadata "
                "parents restore copyOne cp mkdirs install stageBytes").split()
    hits = certify(arch, out, files, "fileops", "FileOps", "FileOpsConstants",
                   crates, 117, names, variants, scope, stat)
    # On the non-directory path, the returned bytes must come directly
    # from the destination argument, before any source path processing.
    target, = [graph(b).splitlines() for _, s, b in bodies(text) if s.startswith("fn target_path_for(")]
    if (target[0] != "switchInt(copy _3) -> [0: bb1, otherwise: bb2];" or
        target[1] != "_0 = alloc::slice::<impl [u8]>::to_vec(move _2) -> [return: bb13, unwind unreachable];" or
        target[13] != "return;"):
        raise ValueError("expected literal destination copy")
    return hits
