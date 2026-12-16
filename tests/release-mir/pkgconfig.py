"""Package metadata, version matching, traversal, and flag rendering."""
from graph_group import certify
from values import declarations


def validate(arch, files, out):
    table, = [v for k,v in declarations(out/(arch+".types")).items() if k.startswith("rustbox_pkgconf-")]
    for key, fields in (
        ("fragment::Flag","word argument"), ("fragment::Flags","list bytes"), ("pc::Dep","name constraint"),
        ("pc::Package","title description provides version version_warning var_names vars public private "
                       "conflicts cflags private_cflags libs private_libs"),
        ("personality::Personality","triplet root dirs includes libraries static_link pure"),
        ("Options","help about tool_version minimum relocate debug no_cache short_errors dont_relocate requires "
                   "requires_private variables path uninstalled no_uninstalled ignore_conflicts env_only validate "
                   "errors_stdout shared digraph simulate env personality dump_personality log depth prefix_var "
                   "list list_names no_provides pure internal msvc filter print_provides flags libs static_link "
                   "exists version variable constraint errors dirs definitions roots define_prefix keep_i keep_l"),
        ("Entry","named_object dir file package"), ("Visit","id uninstalled private internal"),
        ("Walk","path skip_internal visits steps private_flags"),
        ("Graph","matches by_dir misses_dir roots files no_cache short_errors trace_fd warn_fd definitions "
                 "entries catalog budget uninstalled prefix_var depth ignore_conflicts audit no_provides")):
        if table[key] != [["named "+fields]]:
            raise ValueError(("unexpected pkgconf layout", key))
    reports = "Provides Digraph Version Path Variables Variable Requires Private".split()
    if table["inspect::Output"] != [["tuple 0"]] or table["inspect::Report"] != [
            [tag,str(i),"unit"] for i,tag in enumerate(reports)]:
        raise ValueError("unexpected pkgconf report layout")
    names = ("words kind fragments fragment extend render keep msvc escapeWord write node graph "
             "inspection inspect versionCheck accepts accept requirements split operator part version "
             "expand charge parse display key parts compare personality dump arguments paths load "
             "scan resolve provider valid bounded visit order rooted normalize query filterPath "
             "builtin relocate run").split()
    return certify(arch, out, files, "pkgconfig", "PkgConfig", "PkgConstants", ("rustbox_pkgconf",), 23, names)
