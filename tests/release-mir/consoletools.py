"""Console, session records, count formatting and applet selection."""
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    check_layouts(arch, out, crates, {
        "console_more::gpgv::Key": "named created alg material fingerprint",
        "login::Record": "named kind time usec address pid line user host id termination exit",
        "sessions::Row": "named line host suffix",
        "sessions::Who": "named state idle short exit",
        "records::Records": "named reader buf start end eof",
        "tr::Run": "named byte count",
        "tr::Set": "named runs wildcard size classes equiv",
        "Options": "named flags values operands",
    })
    names = ("reverse hexdump hexArg calendar dump dumpArg script load take length packet verify gpgv "
             "gpgArg inflate literal render roff next prev draw vi console textArg clocks factorLine "
             "factor session records users logname loginArg uptime uptimeArg fullname timestamp report "
             "reportArg reportField pinkyLong pinky pinkyArg row who whoCount whoArg hostid record sum checksum "
             "unquote members parse parseArg offsets translation tr counts printCounts wc options info "
             "fsStartup envStartup envArg envSelect table pathPart hostname fs text isFs isText startup "
             "startArg primitives defaultValue").split()
    scope = ["<impl at applets/primitives/src/lib.rs:194:1: 194:17>"] + (
             "calendar checksum clocks "
             "console_more dispatch_table draw dump env_startup factor fs fs_startup fullname gpgv "
             "hostid inflate is_fs_applet is_text_applet length literal load login login_uid logname packet "
             "parse_options pinky pinky_long prev primitives primitives_startup print_counts read_counts "
             "records report roff run_hostname run_path_part script sessions sum text timestamp tr "
             "translation unquote users vi wc who").split()
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn read_counts(" in p.read_text()]
    hits = certify(arch, out, files, "consoletools", "ConsoleTools", "ConsoleToolsConstants",
                   crates, 140, names, ["records"], scope)
    # The Linux utmp time fields have different widths on the two ABIs.
    size, start, width = (400, 344, 8) if arch == "aarch64" else (384, 340, 4)
    records, = [graph(b) for _, s, b in bodies(files[0].read_text()) if s.startswith("fn records(")]
    addr = start + 2*width
    if f"const {size}_usize" not in records:
        raise ValueError("unexpected utmp size")
    for lo, hi in [(44, 76), (start, start+width), (start+width, addr), (addr, addr+16)]:
        if f"start: {lo}_usize, end: {hi}_usize" not in records:
            raise ValueError("unexpected utmp field")
    # Follow the field reads through the array passed to zip.
    check_layouts(arch, out, ("rustbox_primitive_core",), {
        "wc_core::WcCounts": "named lines words chars bytes max_line_length",
    })
    counts, = [graph(b) for _, s, b in bodies(files[0].read_text()) if s.startswith("fn print_counts(")]
    fields = "; ".join(f"_{11+i} = copy ((*_1).{i}: u64)" for i in range(5))
    order = ", ".join(f"move _{11+i}" for i in range(5))
    if ('_9 = const b"lwmcL"' not in counts or "iter(move _9)" not in counts or
            f"{fields}; _10 = [{order}]" not in counts or "zip::<[u64; 5]>(move _8, move _10)" not in counts):
        raise ValueError("unexpected wc field order")
    return hits
