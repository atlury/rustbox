// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::vec::Vec;
use rustbox_core::diag::{append_try_help, format_error, format_version};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_sys::{Sys, TermiosState};

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const VALID_NOARG_SETTINGS: &[&str] = &[
    "size", "speed", "drain", "-drain",
    "clocal", "-clocal", "cread", "-cread", "crtscts", "-crtscts",
    "cstopb", "-cstopb", "hup", "-hup", "hupcl", "-hupcl",
    "parenb", "-parenb", "parodd", "-parodd", "cmspar", "-cmspar",
    "cs5", "cs6", "cs7", "cs8",
    "brkint", "-brkint", "icrnl", "-icrnl", "ignbrk", "-ignbrk",
    "igncr", "-igncr", "ignpar", "-ignpar", "imaxbel", "-imaxbel",
    "inlcr", "-inlcr", "inpck", "-inpck", "istrip", "-istrip",
    "iutf8", "-iutf8", "iuclc", "-iuclc", "ixany", "-ixany",
    "ixoff", "-ixoff", "ixon", "-ixon", "parmrk", "-parmrk", "tandem", "-tandem",
    "bs0", "bs1", "cr0", "cr1", "cr2", "cr3", "ff0", "ff1", "nl0", "nl1",
    "ocrnl", "-ocrnl", "ofdel", "-ofdel", "ofill", "-ofill", "olcuc", "-olcuc",
    "onlcr", "-onlcr", "onlret", "-onlret", "onocr", "-onocr", "opost", "-opost",
    "tab0", "tab1", "tab2", "tab3", "tabs", "-tabs", "vt0", "vt1",
    "crterase", "-crterase", "crtkill", "-crtkill", "ctlecho", "-ctlecho",
    "echo", "-echo", "echoctl", "-echoctl", "echoe", "-echoe",
    "echok", "-echok", "echoke", "-echoke", "echonl", "-echonl",
    "echoprt", "-echoprt", "extproc", "-extproc", "flusho", "-flusho",
    "icanon", "-icanon", "iexten", "-iexten", "isig", "-isig",
    "noflsh", "-noflsh", "prterase", "-prterase", "tostop", "-tostop",
    "xcase", "-xcase",
    "lcase", "-lcase", "LCASE", "-LCASE", "cbreak", "-cbreak",
    "cooked", "-cooked", "crt", "dec", "decctlq", "-decctlq", "ek",
    "evenp", "-evenp", "litout", "-litout", "nl", "-nl", "oddp", "-oddp",
    "parity", "-parity", "pass8", "-pass8", "raw", "-raw", "sane",
];

const VALID_ONEARG_SETTINGS: &[&str] = &[
    "intr", "quit", "erase", "kill", "eof", "eol", "eol2", "swtch",
    "start", "stop", "susp", "rprnt", "werase", "lnext", "discard",
    "min", "time", "line", "ispeed", "ospeed", "rows", "cols", "columns",
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"Usage: ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [-F DEVICE | --file=DEVICE] [SETTING]...\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(b" [-F DEVICE | --file=DEVICE] [-a|--all]\n  or:  ");
    out.extend_from_slice(program_name);
    out.extend_from_slice(
        concat!(
            " [-F DEVICE | --file=DEVICE] [-g|--save]\n",
            "Print or change terminal characteristics.\n\n",
            "Mandatory arguments to long options are mandatory for short options too.\n",
            "  -a, --all          print all current settings in human-readable form\n",
            "  -g, --save         print all current settings in a stty-readable form\n",
            "  -F, --file=DEVICE  open and use DEVICE instead of standard input\n",
            "      --help\n",
            "         display this help and exit\n",
            "      --version\n",
            "         output version information and exit\n\n",
            "Optional - before SETTING indicates negation.  An * marks non-POSIX\n",
            "settings.  The underlying system defines which settings are available.\n\n",
            "Special characters:\n",
            " * discard CHAR  CHAR will toggle discarding of output\n",
            "   eof CHAR      CHAR will send an end of file (terminate the input)\n",
            "   eol CHAR      CHAR will end the line\n",
            " * eol2 CHAR     alternate CHAR for ending the line\n",
            "   erase CHAR    CHAR will erase the last character typed\n",
            "   intr CHAR     CHAR will send an interrupt signal\n",
            "   kill CHAR     CHAR will erase the current line\n",
            " * lnext CHAR    CHAR will enter the next character quoted\n",
            "   quit CHAR     CHAR will send a quit signal\n",
            " * rprnt CHAR    CHAR will redraw the current line\n",
            "   start CHAR    CHAR will restart the output after stopping it\n",
            "   stop CHAR     CHAR will stop the output\n",
            "   susp CHAR     CHAR will send a terminal stop signal\n",
            " * swtch CHAR    CHAR will switch to a different shell layer\n",
            " * werase CHAR   CHAR will erase the last word typed\n\n",
            "Special settings:\n",
            "   N             set the input and output speeds to N bauds\n",
            "   cols N        tell the kernel that the terminal has N columns\n",
            " * columns N     same as cols N\n",
            " * [-]drain      wait for transmission before applying settings (on by default)\n",
            "   ispeed N      set the input speed to N\n",
            " * line N        use line discipline N\n",
            "   min N         with -icanon, set N characters minimum for a completed read\n",
            "   ospeed N      set the output speed to N\n",
            "   rows N        tell the kernel that the terminal has N rows\n",
            "   size          print the number of rows and columns according to the kernel\n",
            "   speed         print the terminal speed\n",
            "   time N        with -icanon, set read timeout of N tenths of a second\n\n",
            "Control settings:\n",
            "   [-]clocal     disable modem control signals\n",
            "   [-]cread      allow input to be received\n",
            " * [-]crtscts    enable RTS/CTS handshaking\n",
            "   csN           set character size to N bits, N in [5..8]\n",
            "   [-]cstopb     use two stop bits per character (one with '-')\n",
            "   [-]hup        send a hangup signal when the last process closes the tty\n",
            "   [-]hupcl      same as [-]hup\n",
            "   [-]parenb     generate parity bit in output and expect parity bit in input\n",
            "   [-]parodd     set odd parity (or even parity with '-')\n",
            " * [-]cmspar     use \"stick\" (mark/space) parity\n\n",
            "Input settings:\n",
            "   [-]brkint     breaks cause an interrupt signal\n",
            "   [-]icrnl      translate carriage return to newline\n",
            "   [-]ignbrk     ignore break characters\n",
            "   [-]igncr      ignore carriage return\n",
            "   [-]ignpar     ignore characters with parity errors\n",
            " * [-]imaxbel    beep and do not flush a full input buffer on a character\n",
            "   [-]inlcr      translate newline to carriage return\n",
            "   [-]inpck      enable input parity checking\n",
            "   [-]istrip     clear high (8th) bit of input characters\n",
            " * [-]iutf8      assume input characters are UTF-8 encoded\n",
            " * [-]iuclc      translate uppercase characters to lowercase\n",
            " * [-]ixany      let any character restart output, not only start character\n",
            "   [-]ixoff      enable sending of start/stop characters\n",
            "   [-]ixon       enable XON/XOFF flow control\n",
            "   [-]parmrk     mark parity errors (with a 255-0-character sequence)\n",
            "   [-]tandem     same as [-]ixoff\n\n",
            "Output settings:\n",
            " * bsN           backspace delay style, N in [0..1]\n",
            " * crN           carriage return delay style, N in [0..3]\n",
            " * ffN           form feed delay style, N in [0..1]\n",
            " * nlN           newline delay style, N in [0..1]\n",
            " * [-]ocrnl      translate carriage return to newline\n",
            " * [-]ofdel      use delete characters for fill instead of NUL characters\n",
            " * [-]ofill      use fill (padding) characters instead of timing for delays\n",
            " * [-]olcuc      translate lowercase characters to uppercase\n",
            " * [-]onlcr      translate newline to carriage return-newline\n",
            " * [-]onlret     newline performs a carriage return\n",
            " * [-]onocr      do not print carriage returns in the first column\n",
            "   [-]opost      postprocess output\n",
            " * tabN          horizontal tab delay style, N in [0..3]\n",
            " * tabs          same as tab0\n",
            " * -tabs         same as tab3\n",
            " * vtN           vertical tab delay style, N in [0..1]\n\n",
            "Local settings:\n",
            "   [-]crterase   echo erase characters as backspace-space-backspace\n",
            " * crtkill       kill all line by obeying the echoprt and echoe settings\n",
            " * -crtkill      kill all line by obeying the echoctl and echok settings\n",
            " * [-]ctlecho    echo control characters in hat notation ('^c')\n",
            "   [-]echo       echo input characters\n",
            " * [-]echoctl    same as [-]ctlecho\n",
            "   [-]echoe      same as [-]crterase\n",
            "   [-]echok      echo a newline after a kill character\n",
            " * [-]echoke     same as [-]crtkill\n",
            "   [-]echonl     echo newline even if not echoing other characters\n",
            " * [-]echoprt    echo erased characters backward, between '\\' and '/'\n",
            " * [-]extproc    enable \"LINEMODE\"; useful with high latency links\n",
            " * [-]flusho     discard output\n",
            "   [-]icanon     enable special characters: erase, kill, werase, rprnt\n",
            "   [-]iexten     enable non-POSIX special characters\n",
            "   [-]isig       enable interrupt, quit, and suspend special characters\n",
            "   [-]noflsh     disable flushing after interrupt and quit special characters\n",
            " * [-]prterase   same as [-]echoprt\n",
            " * [-]tostop     stop background jobs that try to write to the terminal\n",
            " * [-]xcase      with icanon, escape with '\\' for uppercase characters\n\n",
            "Combination settings:\n",
            " * [-]LCASE      same as [-]lcase\n",
            "   cbreak        same as -icanon\n",
            "   -cbreak       same as icanon\n",
            "   cooked        same as brkint ignpar istrip icrnl ixon opost isig\n",
            "                 icanon, eof and eol characters to their default values\n",
            "   -cooked       same as raw\n",
            "   crt           same as echoe echoctl echoke\n",
            "   dec           same as echoe echoctl echoke -ixany intr ^c erase 0177\n",
            "                 kill ^u\n",
            " * [-]decctlq    same as [-]ixany\n",
            "   ek            erase and kill characters to their default values\n",
            "   evenp         same as parenb -parodd cs7\n",
            "   -evenp        same as -parenb cs8\n",
            " * [-]lcase      same as xcase iuclc olcuc\n",
            "   litout        same as -parenb -istrip -opost cs8\n",
            "   -litout       same as parenb istrip opost cs7\n",
            "   nl            same as -icrnl -onlcr\n",
            "   -nl           same as icrnl -inlcr -igncr onlcr -ocrnl -onlret\n",
            "   oddp          same as parenb parodd cs7\n",
            "   -oddp         same as -parenb cs8\n",
            "   [-]parity     same as [-]evenp\n",
            "   pass8         same as -parenb -istrip cs8\n",
            "   -pass8        same as parenb istrip cs7\n",
            "   raw           same as -ignbrk -brkint -ignpar -parmrk -inpck -istrip\n",
            "                 -inlcr -igncr -icrnl -ixon -ixoff -icanon -opost\n",
            "                 -isig -iuclc -ixany -imaxbel -xcase min 1 time 0\n",
            "   -raw          same as cooked\n",
            "   sane          same as cread -ignbrk brkint -inlcr -igncr icrnl\n",
            "                 icanon iexten echo echoe echok -echonl -noflsh\n",
            "                 -ixoff -iutf8 -iuclc -ixany imaxbel -xcase -olcuc -ocrnl\n",
            "                 opost -ofill onlcr -onocr -onlret nl0 cr0 tab0 bs0 vt0 ff0\n",
            "                 isig -tostop -ofdel -echoprt echoctl echoke -extproc -flusho,\n",
            "                 all special characters to their default values\n\n",
            "Handle the tty line connected to standard input.  Without arguments,\n",
            "prints baud rate, line discipline, and deviations from stty sane.  In\n",
            "settings, CHAR is taken literally, or coded as in ^c, 0x37, 0177 or\n",
            "127; special values ^- or undef used to disable special characters.\n\n",
            "Report bugs to: <bug-coreutils@gnu.org>.\n",
            "GNU coreutils home page: <https://www.gnu.org/software/coreutils/>\n",
            "General help using GNU software: <https://www.gnu.org/gethelp/>\n",
            "Full documentation <https://www.gnu.org/software/coreutils/stty>\n",
            "or available locally via: info '(coreutils) stty invocation'\n",
        )
        .as_bytes(),
    );
    out
}

fn baud_rate(cflag: u32) -> u32 {
    let code = cflag & 0o010017;
    match code {
        0o000001 => 50,
        0o000002 => 75,
        0o000003 => 110,
        0o000004 => 134,
        0o000005 => 150,
        0o000006 => 200,
        0o000007 => 300,
        0o000010 => 600,
        0o000011 => 1200,
        0o000012 => 1800,
        0o000013 => 2400,
        0o000014 => 4800,
        0o000015 => 9600,
        0o000016 => 19200,
        0o000017 => 38400,
        0o010001 => 57600,
        0o010002 => 115200,
        _ => 38400,
    }
}

fn format_stty_save(st: &TermiosState) -> Vec<u8> {
    let mut s = format!("{:x}:{:x}:{:x}:{:x}", st.c_iflag, st.c_oflag, st.c_cflag, st.c_lflag);
    for b in st.c_cc {
        s.push(':');
        s.push_str(&format!("{b:x}"));
    }
    s.push('\n');
    s.into_bytes()
}

fn emit_invalid_arg(program_name: &[u8], arg: &[u8], locale: LocaleKind, sys: &mut dyn Sys) -> i32 {
    let mut msg = Vec::from(&b"invalid argument "[..]);
    msg.extend_from_slice(&quote_locale(arg, locale));
    let mut err = format_error(program_name, None, &msg);
    append_try_help(&mut err, program_name);
    emit_stderr(sys, &err);
    1
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let locale = current_locale(sys);
    let mut show_all = false;
    let mut show_save = false;
    let mut device: Option<&[u8]> = None;
    let mut settings: Vec<&[u8]> = Vec::new();
    let mut past_double_dash = false;

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i];
        if !past_double_dash {
            if a == b"--help" {
                let text = help_text(program_name);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            if a == b"--version" {
                let text = format_version("stty", &["David MacKenzie"]);
                return match write_stdout_checked(sys, program_name, &text, 1) {
                    Ok(()) => 0,
                    Err(code) => code,
                };
            }
            if a == b"--" {
                past_double_dash = true;
                i += 1;
                continue;
            }
            if a == b"-a" || a == b"--all" {
                show_all = true;
                i += 1;
                continue;
            }
            if a == b"-g" || a == b"--save" {
                show_save = true;
                i += 1;
                continue;
            }
            if let Some(d) = a.strip_prefix(b"--file=") {
                device = Some(d);
                i += 1;
                continue;
            }
            if a == b"-F" || a == b"--file" {
                let Some(&d) = args.get(i + 1) else {
                    let mut msg = Vec::from(&b"option requires an argument -- '"[..]);
                    msg.push(b'F');
                    msg.push(b'\'');
                    let mut err = format_error(program_name, None, &msg);
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return 1;
                };
                device = Some(d);
                i += 2;
                continue;
            }
            if let Some(d) = a.strip_prefix(b"-F") {
                device = Some(d);
                i += 1;
                continue;
            }
        }
        settings.push(a);
        i += 1;
    }

    if (show_all || show_save) && !settings.is_empty() {
        emit_stderr(
            sys,
            &format_error(
                program_name,
                None,
                b"the options for verbose and stty-readable output styles are\nmutually exclusive with setting terminal modes",
            ),
        );
        return 1;
    }

    // Validate all settings tokens before opening/querying tty so invalid tokens match GNU stty.
    let mut k = 0usize;
    while k < settings.len() {
        let tok = settings[k];
        if let Ok(s) = core::str::from_utf8(tok) {
            if VALID_NOARG_SETTINGS.contains(&s) || tok.iter().all(|b| b.is_ascii_digit()) {
                k += 1;
                continue;
            }
            if VALID_ONEARG_SETTINGS.contains(&s) {
                if k + 1 >= settings.len() {
                    let mut msg = Vec::from(&b"missing argument to "[..]);
                    msg.extend_from_slice(&quote_locale(tok, locale));
                    let mut err = format_error(program_name, None, &msg);
                    append_try_help(&mut err, program_name);
                    emit_stderr(sys, &err);
                    return 1;
                }
                k += 2;
                continue;
            }
        }
        return emit_invalid_arg(program_name, tok, locale, sys);
    }

    let dev_name = device.unwrap_or(b"standard input");
    let fd = if let Some(path) = device {
        match sys.open_file_read(path) {
            Ok(f) => f,
            Err(errno) => {
                emit_stderr(
                    sys,
                    &format_error(program_name, Some(errno), &quote_shell_escape_colon(path, locale)),
                );
                return 1;
            }
        }
    } else {
        0
    };

    let state = match sys.tcgetattr_fd(fd) {
        Ok(st) => st,
        Err(errno) => {
            if device.is_some() {
                let _ = sys.close_fd(fd);
            }
            emit_stderr(
                sys,
                &format_error(
                    program_name,
                    Some(errno),
                    &quote_shell_escape_colon(dev_name, locale),
                ),
            );
            return 1;
        }
    };

    let mut out = Vec::new();
    if show_save {
        out = format_stty_save(&state);
    } else if settings.contains(&b"size".as_slice()) {
        match sys.tiocgwinsz_fd(fd) {
            Ok((r, c)) => out = format!("{r} {c}\n").into_bytes(),
            Err(errno) => {
                if device.is_some() {
                    let _ = sys.close_fd(fd);
                }
                emit_stderr(
                    sys,
                    &format_error(
                        program_name,
                        Some(errno),
                        &quote_shell_escape_colon(dev_name, locale),
                    ),
                );
                return 1;
            }
        }
    } else if settings.contains(&b"speed".as_slice()) {
        out = format!("{}\n", baud_rate(state.c_cflag)).into_bytes();
    } else if settings.is_empty() || show_all {
        let baud = baud_rate(state.c_cflag);
        if show_all {
            let (rows, cols) = sys.tiocgwinsz_fd(fd).unwrap_or((0, 0));
            out = format!("speed {baud} baud; rows {rows}; columns {cols}; line = {};\n", state.c_line).into_bytes();
        } else {
            out = format!("speed {baud} baud; line = {};\n", state.c_line).into_bytes();
        }
    }

    if device.is_some() {
        let _ = sys.close_fd(fd);
    }
    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    0
}
