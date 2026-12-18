"""File and process utilities, record splitting, checksums and encoding."""
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    check_layouts(arch, out, crates, {
        "ports::shred::RemoveMethod": "None Unlink Wipe WipeSync",
        "ports::shred::ShredRng": "named state source",
        "ports::nl::NumberStyle": "All NonEmpty None Regex1",
        "ports::nl::NumberFormat": "LeftNoLz RightNoLz RightLz",
        "ports::nl::Section": "Header Body Footer Text",
        "ports::rm::RmStatus": "Ok Declined Error",
        "ports::rm::DirectoryRead": "Entries2 PermissionDenied Missing",
        "ports::split::SplitMode": "Lines1 Bytes1 LineBytes1 ChunkBytes2 ChunkLines2 ChunkRound2",
        "ports::split::SuffixGen": "named alphabet prefix add_suffix auto_widen digits started fixed_digits",
        "ports::base_codec::GroupDecoder": "named value used",
    })
    names = ("choose random pattern generate syncData pass incname wipeName wipeFile shred node duration "
             "verbose timeout signed legacy nice user groups primary supplement chroot groupArg nohup "
             "redirect randomName mktemp fallback move moveArg style rangeInt number nl ranges padding "
             "stripSuffix delimiter numfmt numField numRecord chars validateName pathchk dot logical pwd "
             "prompt removed excise readDir recursive remove ignore verboseDir parents rmdir chunks "
             "chunkArg suffix nextName step pieces split stream first second third fourth touchOne touch "
             "touchArg resize truncate speed save parseSave control visible describe describeFlag "
             "termios stty sttyArg sttySet sttyFinal tty unlink dispatch invoke digestHelp length digits "
             "bsd checkLine chunksRead compute hashOne hashTwo hashThree hashFour checksum check codec "
             "encode update transform encodeStream decodeStream").split()
    scope = ("apply_termios_noarg base_codec bsd_split_3 char_len_in_locale chroot compute_digest "
             "copy_move_fallback decode_stream describe dispatch_port do_ftruncate do_wipefd dopass "
             "dosync emit_removed_verbose emit_verbose encode_stream excise_entry fill_random "
             "fill_random_xs fill_uid_primary_group fillpattern find_delim format_line_number "
             "format_stty_save format_verbose_signal genpattern has_dot_component help_text_fixed_digest "
             "ignorable_failure incname invoke is_legacy_nice_arg logical_getcwd mknod mktemp mv nice nl "
             "nohup numfmt parse_additional_groups parse_cc_char parse_chunks_spec parse_duration_arg "
             "parse_field_ranges parse_i64_range parse_length_num parse_padding_isize parse_signed_i64 "
             "parse_stty_save parse_style pathchk prompt_remove pwd read_chunks read_dir_entries "
             "remove_parents remove_recursive resolve_supplemental_groups resolve_userspec rm rmdir "
             "run_checksum_applet shred speed_text split split_3_check_line stream_pieces "
             "strip_mbs_suffix stty timeout touch touch_one transform truncate tty unlink "
             "valid_digest_digits validate_file_name visible wipename").split()
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn valid_digest_digits(" in p.read_text()]
    path, = files
    text = path.read_text()
    stat = [(crates[0], sig.replace("libc::x86_64::stat", "libc::aarch64::stat"), sig)
            for _, sig, _ in bodies(text) if "libc::x86_64::stat" in sig and
            sig[3:].split("(",1)[0] in scope]
    variants = "wipeFile fallback move logical readDir recursive remove touch resize truncate".split()
    hits = certify(arch, out, files, "utilities", "Utilities", "UtilitiesConstants",
                   crates, 160, names, variants, scope, stat)
    # Each SHA-2 callback must pass its entire second argument, once,
    # to the matching captured state and then return success.
    feeds = [graph(b).splitlines() for _, s, b in bodies(text)
             if s.startswith("fn compute_digest::{closure#") and "update_mut" in b]
    if len(feeds) != 4:
        raise ValueError("expected four SHA-2 feeds")
    for (call, ret), bits in zip(feeds, (224, 256, 384, 512)):
        if (f"((*_1).0: &mut rustbox_primitive_core::digest::Sha{bits})" not in call or
            not call.endswith(f"Sha{bits}::update_mut(move _4, move _2) -> [return: bb1, unwind unreachable];") or
            ret != "_0 = const core::result::Result::<(), i32>::Ok(()); return;"):
            raise ValueError("incorrect SHA-2 feed")
    return hits
