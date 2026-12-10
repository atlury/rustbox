#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Generate Linux/GNU/POSIX semantic HTML specifications for the 16 new utility families
(covering 22 newly added applets) under work/standards/upstream-html/rustbox-extras/man/.

Follows mandoc -T html section/dl semantics so parse_all_html_denominators.py extracts
html_synopsis, html_opt, html_subcmd, html_env, html_exit, and normative html_clause items
directly from the specification HTML (Sortix inverted denominator style).
"""

from __future__ import annotations

import html
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "work" / "standards" / "upstream-html" / "rustbox-extras" / "man"


def esc(s: str) -> str:
    return html.escape(s, quote=False)


def render_spec(
    filename: str,
    title: str,
    summary: str,
    synopsis: str,
    description: str,
    options: list[tuple[str, str]],
    commands: list[tuple[str, str]] | None = None,
    env_vars: list[tuple[str, str]] | None = None,
    exits: list[tuple[str, str]] | None = None,
) -> None:
    parts = [
        "<!DOCTYPE html>",
        f"<html><head><meta charset='utf-8'><title>{esc(title)}</title></head><body>",
        "<h1 class=\"Sh\">NAME</h1>",
        f"<p>{esc(summary)}</p>",
        "<h1 class=\"Sh\">SYNOPSIS</h1>",
        f"<p><code>{esc(synopsis)}</code></p>",
        "<h1 class=\"Sh\">DESCRIPTION</h1>",
        f"<p>{esc(description)}</p>",
        "<h1 class=\"Sh\">OPTIONS</h1>",
        "<dl>",
    ]
    for dt_html, dd in options:
        parts.append(f"  <dt>{dt_html}</dt><dd>{esc(dd)}</dd>")
    parts.append("</dl>")

    if commands:
        parts.append("<h1 class=\"Sh\">COMMANDS</h1>")
        parts.append("<dl>")
        for cmd, dd in commands:
            parts.append(f"  <dt><code>{esc(cmd)}</code></dt><dd>{esc(dd)}</dd>")
        parts.append("</dl>")

    if env_vars:
        parts.append("<h1 class=\"Sh\">ENVIRONMENT</h1>")
        parts.append("<dl>")
        for var, dd in env_vars:
            parts.append(f"  <dt>{esc(var)}</dt><dd>{esc(dd)}</dd>")
        parts.append("</dl>")

    ex_rows = exits or [("0", "Successful completion."), ("1", "An error occurred.")]
    parts.append("<h1 class=\"Sh\">EXIT STATUS</h1>")
    parts.append("<dl>")
    for code, dd in ex_rows:
        parts.append(f"  <dt>{esc(code)}</dt><dd>{esc(dd)}</dd>")
    parts.append("</dl>")

    parts.append("</body></html>")
    (OUT_DIR / filename).write_text("\n".join(parts) + "\n", encoding="utf-8")


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    render_spec(
        "bzip2.1.html",
        "BZIP2(1)",
        "bzip2, bunzip2, bzcat - block-sorting file compressor",
        "bzip2 [-cdfhkqstvz123456789LV] [--help] [--version] [file ...]",
        "The bzip2 utility shall compress and decompress files using Burrows-Wheeler block sorting and Huffman coding. When invoked as bunzip2 it defaults to decompression, and when invoked as bzcat it decompresses to standard output.",
        [
            ("-c, --stdout", "Compress or decompress to standard output without deleting inputs."),
            ("-d, --decompress", "Force decompression of named files or standard input."),
            ("-z, --compress", "Force compression regardless of invocation name."),
            ("-t, --test", "Check integrity of compressed files and exit with status zero if valid."),
            ("-k, --keep", "Keep input files during compression or decompression."),
            ("-f, --force", "Force overwrite of existing output files."),
            ("-q, --quiet", "Suppress noncritical warning and error diagnostics."),
            ("-v, --verbose", "Print compression ratio and progress diagnostics."),
            ("-s, --small", "Reduce memory usage during compression and decompression."),
            ("-1, --fast", "Use 100k block size."),
            ("-9, --best", "Use 900k block size."),
            ("-L, --license", "Display software version and license information."),
            ("-h, --help", "Display usage help and exit."),
            ("-V, --version", "Output version information and exit."),
        ],
        exits=[("0", "Normal exit."), ("1", "Environmental or corrupt stream error."), ("2", "Unrecognized option or corrupt compressed data.")],
    )

    render_spec(
        "cpio.1.html",
        "CPIO(1)",
        "cpio - copy files to and from archives",
        "cpio {-o|--create} [-0ABHLV] [-H FORMAT] [-F ARCHIVE] < name-list | cpio {-i|--extract} [-0BHLdmnuvf] [-H FORMAT] [-E FILE] [-I ARCHIVE] [pattern...] | cpio {-p|--pass-through} [-0Ldlmuv] DEST-DIR < name-list",
        "The cpio utility shall copy files into or out of newc, crc, odc, bin, or ustar cpio archives, or pass files directly to a destination directory.",
        [
            ("-o, --create", "Run in copy-out mode reading pathnames from standard input."),
            ("-i, --extract", "Run in copy-in mode extracting files from an archive."),
            ("-p, --pass-through", "Run in copy-pass mode copying files to the destination directory."),
            ("-t, --list", "Print a table of contents of the archive."),
            ("-H, --format=<var>FORMAT</var>", "Use archive format newc, crc, odc, bin, or ustar."),
            ("-F, --file=<var>FILE</var>", "Use FILE instead of standard input or standard output."),
            ("-I <var>FILE</var>", "Read archive from FILE in copy-in mode."),
            ("-O <var>FILE</var>", "Write archive to FILE in copy-out mode."),
            ("-0, --null", "Read a list of NUL-terminated filenames."),
            ("-d, --make-directories", "Create leading directories as needed."),
            ("-m, --preserve-modification-time", "Retain previous file modification times."),
            ("-u, --unconditional", "Replace all files unconditionally even if older."),
            ("-L, --dereference", "Dereference symbolic links and copy target files."),
            ("-l, --link", "Link files instead of copying when possible."),
            ("-f, --nonmatching", "Copy only files that do not match any pattern."),
            ("-E, --pattern-file=<var>FILE</var>", "Read additional selection patterns from FILE."),
            ("-n, --numeric-uid-gid", "Display numeric user and group IDs with -tv."),
            ("-R, --owner=<var>USER</var>", "Set file ownership to USER[:GROUP]."),
            ("-v, --verbose", "List the files processed."),
            ("--no-absolute-filenames", "Strip leading slashes from extracted pathnames."),
            ("--to-stdout", "Extract regular file contents to standard output."),
            ("--only-verify-crc", "Verify CRC checksums of archive members without extracting."),
            ("--reproducible", "Zero modification times and normalize inodes deterministically."),
            ("--quiet", "Do not print the count of blocks copied."),
            ("--help", "Display usage help and exit."),
            ("--version", "Output version information and exit."),
        ],
    )

    render_spec(
        "which.1.html",
        "WHICH(1)",
        "which - shows the full path of shell commands",
        "which [-asvVh] [--all] [--silent] [--help] [--version] [--] programname ...",
        "The which utility shall search the directories listed in PATH and print the full pathname of each executable command.",
        [
            ("-a, --all", "Print all matching pathnames of each argument in PATH order."),
            ("-s, --silent", "Suppress output and exit with status 0 if all executables exist."),
            ("--quiet", "Alias for --silent."),
            ("-h, --help", "Display help message and exit."),
            ("-v, -V, --version", "Display version information and exit."),
        ],
        env_vars=[("PATH", "Colon-separated list of directories searched for executable files.")],
        exits=[("0", "All specified commands were found and executable."), ("1", "One or more commands were not found or not executable."), ("2", "An invalid option was specified.")],
    )

    render_spec(
        "wget.1.html",
        "WGET(1)",
        "wget - non-interactive network retriever",
        "wget [option]... [URL]...",
        "The wget utility shall retrieve files using HTTP, HTTPS, FTP, and local file URLs and write them cleanly with GNU Wget exit semantics.",
        [
            ("-q, --quiet", "Turn off Wget status output."),
            ("-v, --verbose", "Turn on verbose output."),
            ("-nv, --no-verbose", "Turn off verbose output without being completely quiet."),
            ("-O, --output-document=<var>FILE</var>", "Write retrieved documents to FILE or standard output for '-'."),
            ("-P, --directory-prefix=<var>PREFIX</var>", "Save files under directory PREFIX."),
            ("-i, --input-file=<var>FILE</var>", "Read URLs from a local FILE."),
            ("-c, --continue", "Resume getting a partially-downloaded file via HTTP Range."),
            ("--spider", "Probe URL availability without saving response content."),
            ("-S, --server-response", "Print the headers sent by HTTP servers."),
            ("-t, --tries=<var>NUMBER</var>", "Set number of retries to NUMBER."),
            ("-T, --timeout=<var>SECONDS</var>", "Set network timeout values to SECONDS."),
            ("--connect-timeout=<var>SEC</var>", "Set TCP connect timeout in seconds."),
            ("--read-timeout=<var>SEC</var>", "Set socket read timeout in seconds."),
            ("--max-redirect=<var>NUM</var>", "Set maximum number of redirects to follow."),
            ("-U, --user-agent=<var>AGENT</var>", "Identify as AGENT to HTTP servers."),
            ("--header=<var>STRING</var>", "Send additional header line STRING with HTTP requests."),
            ("--referer=<var>URL</var>", "Include Referer: URL header."),
            ("--post-data=<var>STRING</var>", "Send STRING as an HTTP POST request body."),
            ("--no-check-certificate", "Skip TLS server certificate verification."),
            ("--ca-certificate=<var>FILE</var>", "Use FILE as TLS CA bundle."),
            ("--no-proxy", "Disable proxy environment variables."),
            ("-4, --inet4-only", "Force IPv4 connections only."),
            ("-6, --inet6-only", "Force IPv6 connections only."),
            ("-h, --help", "Print help summary and exit."),
            ("-V, --version", "Display Wget version and exit."),
        ],
        exits=[("0", "No problems occurred."), ("1", "Generic error."), ("2", "Parse error."), ("4", "Network failure."), ("5", "TLS verification failure."), ("8", "Server issued an HTTP error response.")],
    )

    render_spec(
        "c99.1.html",
        "C99(1)",
        "c99 - compile standard C99 programs",
        "c99 [-c] [-D name[=value]]... [-E] [-g] [-I directory]... [-L directory]... [-l library]... [-O optlevel] [-o outfile] [-s] [-U name]... operand...",
        "The c99 utility is a POSIX.1-2024 ISO/IEC 9899:1999 C compiler interface that shall translate C source files and link object files into executables.",
        [
            ("-c", "Suppress the link-edit phase and compile to object files."),
            ("-D <var>NAME</var>", "Define a preprocessor macro NAME[=VALUE]."),
            ("-E", "Copy C-language source files to standard output after preprocessing."),
            ("-g", "Produce symbolic debugging information."),
            ("-I <var>DIR</var>", "Add DIR to header search path."),
            ("-L <var>DIR</var>", "Add DIR to library search path."),
            ("-l <var>LIB</var>", "Search library named libLIB."),
            ("-O <var>LEVEL</var>", "Optimize generated code."),
            ("-o <var>FILE</var>", "Use FILE instead of default a.out output pathname."),
            ("-s", "Produce object or executable files with symbol table removed."),
            ("-U <var>NAME</var>", "Remove any initial definition of macro NAME."),
            ("--help", "Display usage help and exit."),
            ("--version", "Display version information and exit."),
        ],
    )

    render_spec(
        "poweroff.8.html",
        "POWEROFF(8)",
        "poweroff, reboot, halt - stop or restart the system",
        "poweroff [-fnwhd] [--help] [--version]",
        "The poweroff, reboot, and halt utilities shall sync filesystems (unless -n is specified) and invoke Linux sys_reboot to power off, restart, or halt the kernel.",
        [
            ("-f, --force", "Force immediate halt, poweroff, or reboot syscall."),
            ("-n, --no-sync", "Do not sync filesystems before calling sys_reboot."),
            ("-w, --wtmp-only", "Do not halt, poweroff, or reboot; only return cleanly."),
            ("-d, --no-wtmp", "Do not write wtmp entry."),
            ("-p, --poweroff", "Power off the machine."),
            ("--reboot", "Reboot the machine."),
            ("--halt", "Halt the machine."),
            ("-h, --help", "Display help message and exit."),
            ("--version", "Output version information and exit."),
        ],
    )

    render_spec(
        "nc.1.html",
        "NC(1)",
        "nc, netcat - arbitrary TCP, UDP, and Unix-domain connections and listens",
        "nc [-46klNnuUvz] [-p source_port] [-s source_addr] [-w timeout] [-q seconds] [hostname] [port]",
        "The nc utility shall read and write data across TCP, UDP, and AF_UNIX network connections.",
        [
            ("-l, --listen", "Listen for incoming connections rather than initiating an outbound connection."),
            ("-k, --keep-open", "Keep listening after current client disconnects."),
            ("-p, --source-port <var>PORT</var>", "Specify source or listening port number."),
            ("-s, --source <var>ADDR</var>", "Specify local source/bind IP address."),
            ("-u, --udp", "Use UDP datagrams instead of TCP."),
            ("-U, --unixsock", "Use AF_UNIX domain sockets."),
            ("-4", "Use IPv4 addresses only."),
            ("-6", "Use IPv6 addresses only."),
            ("-n", "Do not perform DNS hostname lookups."),
            ("-z", "Zero-I/O port scanning mode."),
            ("-w, --wait <var>SECS</var>", "Timeout for connections and idle reads in seconds."),
            ("-N", "Shutdown network socket write half on standard input EOF."),
            ("-q <var>SECS</var>", "Quit SECS seconds after EOF on standard input."),
            ("-v, --verbose", "Produce verbose diagnostic messages on standard error."),
            ("-h, --help", "Display usage help and exit."),
            ("--version", "Output version information and exit."),
        ],
    )

    render_spec(
        "zip.1.html",
        "ZIP(1)",
        "zip - package and compress (archive) files",
        "zip [-dfhjqruvyT0123456789] [-x pattern] [-@] zipfile [file ...]",
        "The zip utility shall package and compress files into standard PKZIP archives using Store (0) or Deflate (8).",
        [
            ("-r, --recurse-paths", "Travel directory structures recursively."),
            ("-q, --quiet", "Quiet operation suppressing informational output."),
            ("-v, --verbose", "Verbose output and version information."),
            ("-0", "Store files uncompressed."),
            ("-1", "Compress faster."),
            ("-9", "Compress better."),
            ("-j, --junk-paths", "Store only basenames without directory paths."),
            ("-y, --symlinks", "Store symbolic links rather than dereferencing targets."),
            ("-d, --delete", "Remove specified entries from an existing zip archive."),
            ("-u, --update", "Update existing entries if newer or add new files."),
            ("-f, --freshen", "Replace existing archive entries only if files are newer."),
            ("-T, --test", "Test integrity of the resulting zip archive."),
            ("-@, --names-stdin", "Read file list from standard input."),
            ("-x, --exclude <var>PAT</var>", "Exclude files matching pattern PAT."),
            ("-h, --help", "Display help and exit."),
            ("-V, --version", "Output version information and exit."),
        ],
    )

    render_spec(
        "unzip.1.html",
        "UNZIP(1)",
        "unzip - list, test and extract compressed files in a ZIP archive",
        "unzip [-cjlnopqtZ1] [-d exdir] [-x xlist] file[.zip] [list...]",
        "The unzip utility shall list, integrity-check, and extract Store, Deflate, and Bzip2 entries from PKZIP archives.",
        [
            ("-l", "List archive files in short format."),
            ("-v", "List archive files verbosely or print version when given alone."),
            ("-t", "Test compressed archive data and verify CRC-32 checksums."),
            ("-p", "Extract files to standard output without filenames."),
            ("-c", "Extract files to standard output with header lines."),
            ("-d <var>DIR</var>", "Extract files into destination directory DIR."),
            ("-o", "Overwrite existing files without prompting."),
            ("-n", "Never overwrite existing files."),
            ("-j", "Junk paths and extract files into a flat directory."),
            ("-q", "Perform operations quietly."),
            ("-Z", "Run in zipinfo mode."),
            ("-1", "Print bare filenames only when listing."),
            ("-x <var>PAT</var>", "Exclude archive members matching PAT."),
            ("-h, --help", "Display help message and exit."),
            ("--version", "Output version information and exit."),
        ],
    )

    render_spec(
        "readelf.1.html",
        "READELF(1)",
        "readelf - display information about ELF files",
        "readelf [-aehlnrsdgAvHW] [-x sec] [-p sec] elf-file...",
        "The readelf utility shall display ELF32 and ELF64 headers, program segments, section headers, symbol tables, relocations, notes, and dynamic entries.",
        [
            ("-a, --all", "Display all ELF headers, sections, symbols, relocations, and dynamic entries."),
            ("-h, --file-header", "Display the ELF file header."),
            ("-l, --program-headers", "Display program headers (segments)."),
            ("--segments", "Alias for --program-headers."),
            ("-S, --section-headers", "Display section headers."),
            ("--sections", "Alias for --section-headers."),
            ("-e, --headers", "Equivalent to -h -l -S."),
            ("-s, --syms", "Display static and dynamic symbol tables."),
            ("--symbols", "Alias for --syms."),
            ("--dyn-syms", "Display only the dynamic symbol table."),
            ("-n, --notes", "Display core or ELF notes."),
            ("-r, --relocs", "Display relocation sections."),
            ("-d, --dynamic", "Display PT_DYNAMIC and SHT_DYNAMIC entries."),
            ("-g, --section-groups", "Display ELF section groups."),
            ("-A, --arch-specific", "Display architecture-specific attributes."),
            ("-x, --hex-dump=<var>SEC</var>", "Dump section SEC in hexadecimal."),
            ("-p, --string-dump=<var>SEC</var>", "Dump printable strings from section SEC."),
            ("-W, --wide", "Allow output lines wider than 80 columns."),
            ("-H, --help", "Display help and exit."),
            ("-v, --version", "Display version number and exit."),
        ],
    )

    render_spec(
        "xxd.1.html",
        "XXD(1)",
        "xxd - make a hexdump or do the reverse",
        "xxd [-abehiruv] [-c cols] [-g bytes] [-l len] [-n name] [-o offset] [-p] [-s seek] [infile [outfile]]",
        "The xxd utility shall create a hexadecimal dump of binary input or convert a hexdump back into binary with -r.",
        [
            ("-a", "Toggle autoskip replacing nul lines with '*'."),
            ("-b", "Output binary digit dump instead of hex."),
            ("-c <var>COLS</var>", "Format COLS octets per line."),
            ("-e", "Switch to little-endian hexdump."),
            ("-g <var>BYTES</var>", "Separate output every BYTES octets."),
            ("-i", "Output in C include array style."),
            ("-l <var>LEN</var>", "Stop after LEN octets."),
            ("-n <var>NAME</var>", "Set array variable name for -i output."),
            ("-o <var>OFF</var>", "Add OFF to displayed file offset."),
            ("-p, -ps", "Output plain postscript-style continuous hexdump."),
            ("-r", "Reverse operation: convert hexdump back into binary."),
            ("-s <var>SEEK</var>", "Seek to byte offset SEEK before reading."),
            ("-u", "Use upper-case hexadecimal letters."),
            ("-h", "Display help summary and exit."),
            ("-v", "Display version information and exit."),
        ],
    )

    render_spec(
        "tree.1.html",
        "TREE(1)",
        "tree - list contents of directories in a tree-like format",
        "tree [-adfhilpqrstuACDFJNQUx] [-L level] [-P pattern] [-I pattern] [-o filename] [--dirsfirst] [--noreport] [--charset ascii] [directory ...]",
        "The tree utility shall recursively list files and directories in an indented depth tree or JSON structure.",
        [
            ("-a", "List all files including hidden dot files."),
            ("-d", "List directories only."),
            ("-f", "Print the full path prefix for each file."),
            ("-i", "Do not print indentation lines."),
            ("-A", "Use ANSI line graphics indentation characters."),
            ("-s", "Print byte size of each file."),
            ("-h", "Print human-readable file sizes."),
            ("-p", "Print file permissions."),
            ("-F", "Append file type indicator symbols."),
            ("-r", "Reverse sort order."),
            ("-t", "Sort entries by modification time."),
            ("-U", "Do not sort directory entries."),
            ("-J", "Emit output formatted as JSON."),
            ("-L <var>LEVEL</var>", "Max display depth of the directory tree."),
            ("-P <var>PATTERN</var>", "List only files matching glob PATTERN."),
            ("-I <var>PATTERN</var>", "Ignore files matching glob PATTERN."),
            ("-o <var>FILE</var>", "Write tree output to FILE."),
            ("--dirsfirst", "List directories before regular files."),
            ("--noreport", "Omit the trailing summary line."),
            ("--charset=<var>CHARSET</var>", "Use ASCII or UTF-8 drawing characters."),
            ("--help", "Display usage help and exit."),
            ("--version", "Output version information and exit."),
        ],
    )

    render_spec(
        "dos2unix.1.html",
        "DOS2UNIX(1)",
        "dos2unix, unix2dos - DOS/Mac to Unix and vice versa text file format converter",
        "dos2unix [-fhkmnqV] [--keep-bom] [--remove-bom] [--add-bom] [--convmode MODE] [file ...]",
        "The dos2unix utility shall convert CRLF line endings to LF while safely skipping binary files unless -f is passed; unix2dos converts LF to CRLF.",
        [
            ("-f, --force", "Force conversion of binary files."),
            ("-k, --keepdate", "Keep output file timestamp matching input file."),
            ("-n, --newfile", "Convert infile to distinct outfile pair."),
            ("-o, --oldfile", "Convert files in-place."),
            ("-i, --info", "Display line-ending and BOM statistics without modifying files."),
            ("-q, --quiet", "Suppress informational messages."),
            ("--keep-bom", "Preserve existing Unicode Byte Order Mark."),
            ("--remove-bom", "Strip Unicode Byte Order Mark from output."),
            ("--add-bom", "Prepend UTF-8 Byte Order Mark."),
            ("--convmode=<var>MODE</var>", "Set line conversion mode (ascii or mac)."),
            ("-h, --help", "Display usage help and exit."),
            ("-V, --version", "Display version number and exit."),
        ],
    )

    render_spec(
        "jq.1.html",
        "JQ(1)",
        "jq - Command-line JSON processor",
        "jq [-cejnrsCMRS] [--tab] [--indent N] [-f file] [--arg name value] [--argjson name value] filter [files...]",
        "The jq utility shall parse JSON streams and transform values using filter pipelines, object construction, slicing, and builtins.",
        [
            ("-c, --compact-output", "Output compact single-line JSON instead of pretty-printed indentation."),
            ("-n, --null-input", "Do not read input; provide null as single filter input."),
            ("-e, --exit-status", "Set exit status based on last truthy/falsy output value."),
            ("-s, --slurp", "Read all input values into a single array."),
            ("-R, --raw-input", "Read each input line as a JSON string rather than parsing JSON."),
            ("-r, --raw-output", "Write string results unquoted without JSON escaping."),
            ("-j, --join-output", "Suppress newlines between outputs like -r without separator."),
            ("-S, --sort-keys", "Sort object keys lexicographically on output."),
            ("--tab", "Use tab characters for pretty indentation."),
            ("--indent <var>N</var>", "Use N spaces per indentation level."),
            ("-f, --from-file <var>FILE</var>", "Read jq filter program from FILE."),
            ("--arg <var>NAME VAL</var>", "Bind variable $NAME to string value VAL."),
            ("--argjson <var>NAME VAL</var>", "Bind variable $NAME to parsed JSON value VAL."),
            ("-M, --monochrome-output", "Disable ANSI color output."),
            ("-C, --color-output", "Enable ANSI color output."),
            ("-h, --help", "Display help message and exit."),
            ("-V, --version", "Output version string and exit."),
        ],
        commands=[
            ("keys / length / type", "Inspect object keys, collection length, and JSON value types."),
            ("map(f) / select(p)", "Transform array elements and filter stream values cleanly."),
            ("to_entries / from_entries", "Convert between objects and key/value entry arrays."),
        ],
        exits=[("0", "Normal exit."), ("2", "Usage problem."), ("3", "jq program compile error."), ("5", "Runtime or parse error.")],
    )

    render_spec(
        "screen.1.html",
        "SCREEN(1)",
        "screen - screen manager with VT100/ANSI terminal emulation",
        "screen [-dmDrRxLS] [-X cmd] [-h] [-v] [cmd [args]]",
        "The screen utility shall multiplex physical terminals across detached or attached PTY sessions.",
        [
            ("-d", "Detach an elsewhere-running screen session or combine with -m to start detached."),
            ("-m", "Ignore STY and create a new session; start detached when combined with -d or -D."),
            ("-D", "Detach and logout remotely, or combine with -m to start detached."),
            ("-S <var>NAME</var>", "Set session socket name."),
            ("-ls", "List running screen sockets."),
            ("-list", "Alias for -ls."),
            ("-r", "Reattach to a detached screen session."),
            ("-x", "Attach to an already-attached screen session."),
            ("-X <var>CMD</var>", "Send remote command (stuff, hardcopy, screen, next, prev, kill, quit)."),
            ("-wipe", "Clean dead sockets from socket directory and list remaining sessions."),
            ("-v, --version", "Print Screen version information."),
            ("-h, --help", "Print help message and exit."),
        ],
    )

    render_spec(
        "tmux.1.html",
        "TMUX(1)",
        "tmux - terminal multiplexer",
        "tmux [-L socket-name] [-S socket-path] [-f file] [-h] [-V] [command [flags]]",
        "The tmux utility shall create, manage, attach, send keys to, and capture PTY windows inside client-server sessions.",
        [
            ("-L <var>NAME</var>", "Specify server socket name inside tmux socket directory."),
            ("-S <var>PATH</var>", "Specify full alternative server socket path."),
            ("-f <var>FILE</var>", "Specify configuration file path."),
            ("-h, --help", "Display help message and exit."),
            ("-V, --version", "Display tmux version and exit."),
        ],
        commands=[
            ("new-session", "Create a new session with optional -d detached flag and shell command."),
            ("list-sessions", "List active sessions on the target server socket."),
            ("has-session", "Test whether the target server session exists."),
            ("send-keys", "Send literal or named keystrokes to the active pane."),
            ("capture-pane", "Capture visible pane buffer and print it with -p."),
            ("new-window", "Create a new PTY window inside the active session."),
            ("list-windows", "List windows in the active session."),
            ("select-window", "Switch the active window by id, name, next, or prev."),
            ("kill-window", "Terminate a window in the active session."),
            ("kill-session", "Destroy the current session and server."),
            ("kill-server", "Terminate all windows and shut down the tmux server."),
        ],
    )

    print(f"Generated 16 specification HTML files in {OUT_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
