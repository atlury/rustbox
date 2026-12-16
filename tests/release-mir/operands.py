"""Block transfers, option handling, tiny commands and numeric output."""
import re
from abi import graph
from graph_group import certify, check_layouts
from values import bodies


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    fields = ("program_name locale in_file out_file in_fd out_fd ibs obs cbs conv in_flags out_flags "
              "status skip_records skip_bytes seek_records seek_bytes max_records max_bytes r_full "
              "r_partial w_full w_partial w_bytes reported_w_bytes r_truncate partread prev_nread "
              "warn_partial_read input_seekable input_seek_errno input_offset output_offset "
              "i_nocache o_nocache i_nocache_eof o_nocache_eof i_pending o_pending final_op_was_seek "
              "page_size start_ns next_ns progress_len trans_table translation_needed newline_ch "
              "space_ch col pending_spaces oc ibuf obuf shared_one_buf cleaned")
    check_layouts(arch, out, crates, {
        "ports::dd::DdState": "named " + fields,
        "ports::dd::StatusLevel": "Default None Noxfer Progress",
        "ports::dd::IntParseErr": "Ok Invalid Overflow",
        "ports::printf::ArgCursor": "named curr_arg curr_s_arg end_arg direc_arg",
        "ports::seq::Operand": "named value width precision",
        "ports::tee::OutputError": "Sigpipe Warn WarnNoPipe Exit ExitNoPipe",
        "ports::ul_getopt::ShellKind": "Bash Tcsh",
        "ports::ul_getopt::TargetArgKind": "None Required Optional",
    })
    names = ("human delta factor integer symbols diagFile diagMem ibuf obuf advance transfer stats "
             "signals retry synchronize cleanup roundCache invalidate once fullblock writeSlice "
             "writeOutput outputChar simple block unblock skip afterError copyDD dd usage parse echo "
             "splitString expandArgs signalCsv assignment printEntry env usageEnv signalEntry tabError "
             "expand expandChunk parseWidth adjustColumn fold foldChunk appendGroup groups uid gid "
             "idSpec identity strict threads nproc printenv escape constant cInt imax floatArg intField "
             "floatField argument bound printf flush scanArg seqFormat scanDigits increment fastStep "
             "seqFast zero seq finite sleep tee teeError pipeError boolHelp boolRun normalize shortOpt "
             "longOpt diagnostic output shortValue shortEmpty longValue longEmpty getopt getoptName arch "
             "uname unexpand unexpandChunk whoami yes sync envEntry").split()
    scope = ("adjust_column append_group char_constant_value dd emit_escape emit_float_field "
             "emit_tab_error emit_target_err env expand expand_split_args find_short fold format_delta_g "
             "format_int_field generate_output get_curr_arg groups human_bytes_dd id incr_decimal "
             "match_long nproc parse_c_int_core parse_dd_integer parse_dd_single_factor parse_fast_step "
             "parse_id_spec parse_imax parse_inline_bound parse_ldbl parse_omp_threads parse_seq_format "
             "parse_sig_csv parse_symbol_list parse_width ports print_env_entry printenv printf push_gid "
             "push_normalized push_uid run_arch run_bool run_seq_fast run_uname scan_arg seq "
             "set_raw_assignment split_string_args tee true_false ul_getopt unexpand whoami").split()
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn parse_dd_integer(" in p.read_text()]
    hits = certify(arch, out, files, "operands", "Operands", "OperandsConstants",
                   crates, 118, names, ("skip", "copyDD", "dd", "teeError"), scope)
    path, = files
    text = path.read_text()
    if re.findall(r"^const SEQ_FAST_STEP_LIMIT: .*", text, re.M) != ["const SEQ_FAST_STEP_LIMIT: u64 = const 200_u64;"]:
        raise ValueError("decimal step limit")
    sig, = [s for (_, _, s), (_, name) in hits.items() if name == "roundCache"]
    blocks, = [graph(b).splitlines() for _, s, b in bodies(text) if s == sig]
    # Resolve the input/output selector to actual struct fields.
    branches = re.fullmatch(r"switchInt\(copy _2\) -> \[0: bb(\d+), otherwise: bb(\d+)\];", blocks[0])
    for dest, expected in zip(branches.groups(), ["o_pending", "i_pending"]):
        idx = int(re.search(r"\.(\d+): i64", blocks[int(dest)])[1])
        if fields.split()[idx] != expected:
            raise ValueError("dd pending counter")
    if "Rem(copy _5, const 131072_i64)" not in blocks[5]:
        raise ValueError("dd cache modulus")
    return hits
