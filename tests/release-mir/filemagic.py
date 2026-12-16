"""File identification and bounded input contracts."""
from graph_group import certify, check_layouts

scope = set("""file_cmd read_fd_bounded read_list_file_bounded find_gnu_build_id dynamic_tail
classify_elf is_valid_tar_header try_gzip_peek try_bzip2_peek validate_bounded_json
detect_text_encoding classify_shebang match_magics classify_buffer classify_symlink_path
classify_mode_special classify_target run_file EXEC_MAGICS ARCHIVE_MAGICS MEDIA_MAGICS FILE_SPECS""".split())


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn run_file(" in p.read_text()]
    check_layouts(arch, out, crates, {
        "ports::file_cmd::MimeMode": "Human MimeFull MimeType MimeEncoding",
        "ports::file_cmd::Classification": "named desc mime_type charset",
        "ports::file_cmd::JState": "Value ObjKeyOrEnd ObjKey AfterValue",
    })
    names = ("render fdBound listFile buildId dynamicTail elfKind dynRange noteSize noteFallback tarSum "
             "gzipBound bzipBound jsonDepth jsonString jsonNumber encoding shebang magic buffer symlinkKind "
             "special target output").split()
    return certify(arch, out, files, "filemagic", "FileMagic", "FileConstants", crates, 39, names,
                   ("listFile", "symlinkKind", "target"), scope=scope)
