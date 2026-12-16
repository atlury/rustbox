"""Directory ordering, links, file sizes and filesystem usage."""
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    check_layouts(arch, out, crates, {
        "ports::ls::TimeKind": "Mtime Ctime Atime Btime",
        "ports::ls::HumanOpts": "named block_size autoscale base_1000 grouping unit_suffix si_b_suffix",
        "ports::ls::ColorExt": "named ext seq exact_match ignored",
        "ports::ls::LsColors": "named enabled indicators ext_list color_symlink_as_referent",
        "ports::ls::AclKind": "None Yes LsmOnly Unknown",
        "ports::ls::Cell": "named width pad_name",
    })
    names = ("quoted trim line dircolors parseLine header sanitize mounts mountRow scaled percent df "
             "dfArg dfField dfFilter dfPrint threshold sepBytes blockSpec size entry add measure du link "
             "relative linkOne ln linkArg human humanSize posixTime thousands month time width question "
             "quoteName defaults colored nonempty known escapes colors indicator cmp key color push "
             "prepare emit normal printColor uri hyperlink normalize canonical indent sort order ext "
             "rendered longSize extra padded render rowFirst rowSecond rowThird rowFourth target acl "
             "stat statEntry directory unsigned invalid timeStyle list listArg mkdir mkdirArg mkfifo").split()
    scope = ("append_du_entry apply_block_spec canonicalize_can_missing convert_abs_rel detect_acl df "
             "dircolors do_link du emit_color_seq emit_time_style_invalid entry_color ext_of "
             "file_escape_uri format_human_size format_long_size_field format_ls_time format_pct "
             "format_scaled format_size indent_columns indicator_char is_posix_time_locale key "
             "known_term_type link link_target_full_path list_directory ln locale_month_abbr "
             "locale_name_cmp locale_thousands_sep locale_thousands_sep_bytes ls measure mkdir mkfifo "
             "name_extra_quoted normalize_logical_path parse_c_uint_auto parse_funky_string "
             "parse_human_opts_spec parse_ls_colors parse_threshold parse_time_style_env_or_cli "
             "prep_non_filename_text print_color_indicator push_indicator push_padded qmark_sanitize "
             "quote_ls_name render_entries run_with_personality sanitize_df_cell set_normal_color "
             "sort_entries stat_entry_with_type write_hyperlink_open write_rendered_name").split()
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn ext_of(" in p.read_text()]
    hits = certify(arch, out, files, "listings", "Listings", "ListingsConstants",
                   crates, 136, names, ["df", "linkOne", "ln"], scope)
    # Preserve the final separator, including at offset zero. The range
    # starts at the index returned by rposition, without a second branch.
    blocks = {s.split("(")[0]: graph(b).splitlines() for _, s, b in bodies(files[0].read_text())
              if s.startswith(("fn ext_of(", "fn format_pct("))}
    key = blocks["fn ext_of"]
    if ("::rposition::<" not in key[1] or
        "switchInt(move _5) -> [0: bb4, 1: bb5, otherwise: bb3]" not in key[2] or
        not key[4].startswith('_0 = const b"" ') or
        not key[5].startswith("_6 = copy ((_2 as Some).0: usize); _7 = core::ops::RangeFrom::<usize> { start: copy _6 }; _0 = ") or
        "::index(move _1, move _7)" not in key[5]):
        raise ValueError("extension must include final dot")
    pct = blocks["fn format_pct"]
    if (not pct[0].startswith("_3 = Add(copy _1, copy _2); switchInt(copy _3) -> [0: bb1, otherwise: bb3]") or
        not pct[1].startswith('_4 = const b"-" ') or
        not pct[3].startswith("_6 = Mul(copy _1, const 100_u128); _5 = core::num::<impl u128>::div_ceil(move _6, move _3)")):
        raise ValueError("expected upward rounding of used space")
    return hits
