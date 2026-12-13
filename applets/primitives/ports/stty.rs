// SPDX-License-Identifier: GPL-3.0-or-later

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rustbox_core::diag::{append_try_help, format_error, format_version};
use rustbox_core::locale::LocaleKind;
use rustbox_core::quote::{quote_locale, quote_shell_escape_colon};
use rustbox_sys::primitives::{Sys, Terminal, TermiosState};

use crate::common::{current_locale, emit_stderr, write_stdout_checked};

const VALID_ONEARG_SETTINGS: &[&str] = &[
    "intr", "quit", "erase", "kill", "eof", "eol", "eol2", "swtch", "start", "stop", "susp",
    "rprnt", "werase", "lnext", "discard", "min", "time", "line", "ispeed", "ospeed", "rows",
    "cols", "columns",
];

fn help_text(program_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_bytes!(
        out,
        b"Usage: ",
        program_name,
        b" [-F DEVICE | --file=DEVICE] [SETTING]...\n  or:  ",
        program_name,
        b" [-F DEVICE | --file=DEVICE] [-a|--all]\n  or:  ",
        program_name
    );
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

const BAUD: [u32; 32] = [
    0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 0, 57600,
    115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000,
    3000000, 3500000, 4000000,
];
fn baud_rate(bits: u32) -> u32 {
    BAUD[((bits & 15) | ((bits >> 8) & 16)) as usize]
}
fn baud_to_cflag(rate: u32) -> Option<u32> {
    let i = BAUD.iter().position(|&v| v == rate)? as u32;
    Some((i & 15) | ((i & 16) << 8))
}
fn speed_text(bits: u32, verbose: bool) -> String {
    let output = baud_rate(bits);
    let input = baud_rate(bits >> 16);
    match (input != 0 && input != output, verbose) {
        (true, true) => format!("ispeed {input} baud; ospeed {output} baud;"),
        (true, false) => format!("{input} {output}\n"),
        (false, true) => format!("speed {output} baud;"),
        (false, false) => format!("{output}\n"),
    }
}
fn format_stty_save(st: &TermiosState) -> Vec<u8> {
    let mut s = format!(
        "{:x}:{:x}:{:x}:{:x}",
        st.c_iflag, st.c_oflag, st.c_cflag, st.c_lflag
    );
    for b in st.c_cc {
        s.push(':');
        s.push_str(&format!("{b:x}"));
    }
    s.push('\n');
    s.into_bytes()
}

fn parse_stty_save(tok: &[u8]) -> Option<TermiosState> {
    let s = core::str::from_utf8(tok).ok()?;
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 36 {
        return None;
    }
    let c_iflag = u32::from_str_radix(parts[0], 16).ok()?;
    let c_oflag = u32::from_str_radix(parts[1], 16).ok()?;
    let c_cflag = u32::from_str_radix(parts[2], 16).ok()?;
    let c_lflag = u32::from_str_radix(parts[3], 16).ok()?;
    let mut c_cc = [0u8; 32];
    for (idx, p) in parts[4..].iter().enumerate() {
        c_cc[idx] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(TermiosState {
        c_iflag,
        c_oflag,
        c_cflag,
        c_lflag,
        c_line: 0,
        c_cc,
    })
}

fn parse_cc_char(tok: &[u8]) -> Option<u8> {
    if tok == b"^-" || tok == b"undef" {
        return Some(0);
    }
    if tok == b"^?" {
        return Some(0x7f);
    }
    if tok.len() == 2 && tok[0] == b'^' {
        let ch = tok[1].to_ascii_uppercase();
        if (b'@'..=b'_').contains(&ch) {
            return Some(ch - b'@');
        }
        return None;
    }
    if tok.len() == 1 {
        return Some(tok[0]);
    }
    let s = core::str::from_utf8(tok).ok()?;
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u8::from_str_radix(hex, 16).ok();
    }
    if let Some(oct) = s.strip_prefix('0') {
        if !oct.is_empty() {
            return u8::from_str_radix(oct, 8).ok();
        }
    }
    s.parse::<u8>().ok()
}

const CBAUD_MASK: u32 = 0o010017;
const CSIZE: u32 = 0o000060;
const CS5: u32 = 0o000000;
const CS6: u32 = 0o000020;
const CS7: u32 = 0o000040;
const CS8: u32 = 0o000060;
const CSTOPB: u32 = 0o000100;
const CREAD: u32 = 0o000200;
const PARENB: u32 = 0o000400;
const PARODD: u32 = 0o001000;
const HUPCL: u32 = 0o002000;
const CLOCAL: u32 = 0o004000;
const CRTSCTS: u32 = 0x8000_0000;
const CMSPAR: u32 = 0o10000000000;

const IGNBRK: u32 = 0o000001;
const BRKINT: u32 = 0o000002;
const IGNPAR: u32 = 0o000004;
const PARMRK: u32 = 0o000010;
const INPCK: u32 = 0o000020;
const ISTRIP: u32 = 0o000040;
const INLCR: u32 = 0o000100;
const IGNCR: u32 = 0o000200;
const ICRNL: u32 = 0o000400;
const IUCLC: u32 = 0o001000;
const IXON: u32 = 0o002000;
const IXANY: u32 = 0o004000;
const IXOFF: u32 = 0o010000;
const IMAXBEL: u32 = 0o020000;
const IUTF8: u32 = 0o040000;

const OPOST: u32 = 0o000001;
const OLCUC: u32 = 0o000002;
const ONLCR: u32 = 0o000004;
const OCRNL: u32 = 0o000010;
const ONOCR: u32 = 0o000020;
const ONLRET: u32 = 0o000040;
const OFILL: u32 = 0o000100;
const OFDEL: u32 = 0o000200;
const NLDLY: u32 = 0o000400;
const CRDLY: u32 = 0o003000;
const TABDLY: u32 = 0o014000;
const BSDLY: u32 = 0o020000;
const VTDLY: u32 = 0o040000;
const FFDLY: u32 = 0o100000;

const ISIG: u32 = 0o000001;
const ICANON: u32 = 0o000002;
const XCASE: u32 = 0o000004;
const ECHO: u32 = 0o000010;
const ECHOE: u32 = 0o000020;
const ECHOK: u32 = 0o000040;
const ECHONL: u32 = 0o000100;
const NOFLSH: u32 = 0o000200;
const TOSTOP: u32 = 0o000400;
const ECHOCTL: u32 = 0o001000;
const ECHOPRT: u32 = 0o002000;
const ECHOKE: u32 = 0o004000;
const FLUSHO: u32 = 0o010000;
const EXTPROC: u32 = 0o200000;
const IEXTEN: u32 = 0o100000;

// name, flag word, bits, mask, reversible, sane setting, display
const MODES: &[(&str, u8, u32, u32, bool, i8, bool)] = &[
    ("parenb", 0, PARENB, PARENB, true, 0, true),
    ("parodd", 0, PARODD, PARODD, true, 0, true),
    ("cmspar", 0, CMSPAR, CMSPAR, true, 0, true),
    ("cs5", 0, CS5, CSIZE, false, 0, true),
    ("cs6", 0, CS6, CSIZE, false, 0, true),
    ("cs7", 0, CS7, CSIZE, false, 0, true),
    ("cs8", 0, CS8, CSIZE, false, 0, true),
    ("hupcl", 0, HUPCL, HUPCL, true, 0, true),
    ("hup", 0, HUPCL, HUPCL, true, 0, false),
    ("cstopb", 0, CSTOPB, CSTOPB, true, 0, true),
    ("cread", 0, CREAD, CREAD, true, 1, true),
    ("clocal", 0, CLOCAL, CLOCAL, true, 0, true),
    ("crtscts", 0, CRTSCTS, CRTSCTS, true, 0, true),
    ("ignbrk", 1, IGNBRK, IGNBRK, true, -1, true),
    ("brkint", 1, BRKINT, BRKINT, true, 1, true),
    ("ignpar", 1, IGNPAR, IGNPAR, true, 0, true),
    ("parmrk", 1, PARMRK, PARMRK, true, 0, true),
    ("inpck", 1, INPCK, INPCK, true, 0, true),
    ("istrip", 1, ISTRIP, ISTRIP, true, 0, true),
    ("inlcr", 1, INLCR, INLCR, true, -1, true),
    ("igncr", 1, IGNCR, IGNCR, true, -1, true),
    ("icrnl", 1, ICRNL, ICRNL, true, 1, true),
    ("ixon", 1, IXON, IXON, true, 0, true),
    ("ixoff", 1, IXOFF, IXOFF, true, -1, true),
    ("tandem", 1, IXOFF, IXOFF, true, 0, false),
    ("iuclc", 1, IUCLC, IUCLC, true, -1, true),
    ("ixany", 1, IXANY, IXANY, true, -1, true),
    ("imaxbel", 1, IMAXBEL, IMAXBEL, true, 1, true),
    ("iutf8", 1, IUTF8, IUTF8, true, -1, true),
    ("opost", 2, OPOST, OPOST, true, 1, true),
    ("olcuc", 2, OLCUC, OLCUC, true, -1, true),
    ("ocrnl", 2, OCRNL, OCRNL, true, -1, true),
    ("onlcr", 2, ONLCR, ONLCR, true, 1, true),
    ("onocr", 2, ONOCR, ONOCR, true, -1, true),
    ("onlret", 2, ONLRET, ONLRET, true, -1, true),
    ("ofill", 2, OFILL, OFILL, true, -1, true),
    ("ofdel", 2, OFDEL, OFDEL, true, -1, true),
    ("nl1", 2, NLDLY, NLDLY, false, -1, true),
    ("nl0", 2, 0, NLDLY, false, 1, true),
    ("cr3", 2, CRDLY, CRDLY, false, -1, true),
    ("cr2", 2, 0o2000, CRDLY, false, -1, true),
    ("cr1", 2, 0o1000, CRDLY, false, -1, true),
    ("cr0", 2, 0, CRDLY, false, 1, true),
    ("tab3", 2, TABDLY, TABDLY, false, -1, true),
    ("tab2", 2, 0o10000, TABDLY, false, -1, true),
    ("tab1", 2, 0o4000, TABDLY, false, -1, true),
    ("tab0", 2, 0, TABDLY, false, 1, true),
    ("bs1", 2, BSDLY, BSDLY, false, -1, true),
    ("bs0", 2, 0, BSDLY, false, 1, true),
    ("vt1", 2, VTDLY, VTDLY, false, -1, true),
    ("vt0", 2, 0, VTDLY, false, 1, true),
    ("ff1", 2, FFDLY, FFDLY, false, -1, true),
    ("ff0", 2, 0, FFDLY, false, 1, true),
    ("isig", 3, ISIG, ISIG, true, 1, true),
    ("icanon", 3, ICANON, ICANON, true, 1, true),
    ("iexten", 3, IEXTEN, IEXTEN, true, 1, true),
    ("echo", 3, ECHO, ECHO, true, 1, true),
    ("echoe", 3, ECHOE, ECHOE, true, 1, true),
    ("crterase", 3, ECHOE, ECHOE, true, 0, false),
    ("echok", 3, ECHOK, ECHOK, true, 1, true),
    ("echonl", 3, ECHONL, ECHONL, true, -1, true),
    ("noflsh", 3, NOFLSH, NOFLSH, true, -1, true),
    ("xcase", 3, XCASE, XCASE, true, -1, true),
    ("tostop", 3, TOSTOP, TOSTOP, true, -1, true),
    ("echoprt", 3, ECHOPRT, ECHOPRT, true, -1, true),
    ("prterase", 3, ECHOPRT, ECHOPRT, true, 0, false),
    ("echoctl", 3, ECHOCTL, ECHOCTL, true, 1, true),
    ("ctlecho", 3, ECHOCTL, ECHOCTL, true, 0, false),
    ("echoke", 3, ECHOKE, ECHOKE, true, 1, true),
    ("crtkill", 3, ECHOKE, ECHOKE, true, 0, false),
    ("flusho", 3, FLUSHO, FLUSHO, true, -1, true),
    ("extproc", 3, EXTPROC, EXTPROC, true, -1, true),
];
const CC: &[(&str, usize, u8)] = &[
    ("intr", 0, 3),
    ("quit", 1, 28),
    ("erase", 2, 127),
    ("kill", 3, 21),
    ("eof", 4, 4),
    ("eol", 11, 0),
    ("eol2", 16, 0),
    ("swtch", 7, 0),
    ("start", 8, 17),
    ("stop", 9, 19),
    ("susp", 10, 26),
    ("rprnt", 12, 18),
    ("werase", 14, 23),
    ("lnext", 15, 22),
    ("discard", 13, 15),
];
fn visible(mut c: u8) -> String {
    if c == 0 {
        return "<undef>".into();
    }
    let mut s = String::new();
    if c >= 128 {
        s.push_str("M-");
        c -= 128;
    }
    if c < 32 {
        s.push('^');
        s.push((c + 64) as char);
    } else if c == 127 {
        s.push_str("^?");
    } else {
        s.push(c as char);
    }
    s
}
fn describe(st: &TermiosState, all: bool, window: Option<(u16, u16)>, width: usize) -> Vec<u8> {
    fn word(out: &mut Vec<u8>, col: &mut usize, width: usize, s: &str) {
        if *col != 0 {
            if col.saturating_add(s.len()) >= width {
                out.push(b'\n');
                *col = 0;
            } else {
                out.push(b' ');
                *col += 1;
            }
        }
        out.extend(s.bytes());
        *col += s.len();
    }
    let mut out = Vec::new();
    let mut col = 0;
    word(&mut out, &mut col, width, &speed_text(st.c_cflag, true));
    if all && let Some((r, c)) = window {
        word(
            &mut out,
            &mut col,
            width,
            &format!("rows {r}; columns {c};"),
        );
    }
    word(&mut out, &mut col, width, &format!("line = {};", st.c_line));
    out.push(b'\n');
    col = 0;
    for &(name, idx, def) in CC {
        if all || st.c_cc[idx] != def {
            word(
                &mut out,
                &mut col,
                width,
                &format!("{name} = {};", visible(st.c_cc[idx])),
            );
        }
    }
    if all || st.c_lflag & ICANON == 0 {
        word(
            &mut out,
            &mut col,
            width,
            &format!("min = {}; time = {};", st.c_cc[6], st.c_cc[5]),
        );
    }
    if col != 0 {
        out.push(b'\n');
    }
    for (i, bits) in [st.c_cflag, st.c_iflag, st.c_oflag, st.c_lflag]
        .into_iter()
        .enumerate()
    {
        col = 0;
        for &(name, group, value, mask, rev, sane, display) in MODES {
            if !display || usize::from(group) != i {
                continue;
            }
            let on = bits & mask == value;
            if on && (all || sane < 0) {
                word(&mut out, &mut col, width, name);
            } else if !on && rev && (all || sane > 0) {
                word(&mut out, &mut col, width, &format!("-{name}"));
            }
        }
        if col != 0 {
            out.push(b'\n');
        }
    }
    out
}
fn apply_termios_noarg(st: &mut TermiosState, tok: &str) -> Result<Option<bool>, ()> {
    let name = tok.strip_prefix('-').unwrap_or(tok);
    if let Some(m) = MODES.iter().find(|m| m.0 == name) {
        let bits = match m.1 {
            0 => &mut st.c_cflag,
            1 => &mut st.c_iflag,
            2 => &mut st.c_oflag,
            _ => &mut st.c_lflag,
        };
        if tok.starts_with('-') {
            if !m.4 {
                return Err(());
            }
            *bits &= !m.2;
        } else {
            *bits = (*bits & !m.3) | m.2;
        }
        return Ok(None);
    }
    if let Ok(baud) = tok.parse::<u32>() {
        let bits = baud_to_cflag(baud).ok_or(())?;
        st.c_cflag = (st.c_cflag & !(CBAUD_MASK | CBAUD_MASK << 16)) | bits | bits << 16;
        return Ok(None);
    }

    match tok {
        "drain" => return Ok(Some(true)),
        "-drain" => return Ok(Some(false)),
        "tabs" => st.c_oflag &= !TABDLY,
        "-tabs" => st.c_oflag = (st.c_oflag & !TABDLY) | TABDLY,
        "decctlq" => st.c_iflag &= !IXANY,
        "-decctlq" => st.c_iflag |= IXANY,
        "crt" => st.c_lflag |= ECHOE | ECHOCTL | ECHOKE,
        "dec" => {
            st.c_lflag |= ECHOE | ECHOCTL | ECHOKE;
            st.c_iflag &= !IXANY;
            for &(_, i, value) in CC {
                st.c_cc[i] = value;
            }
            st.c_cc[5] = 0;
            st.c_cc[0] = 3; // ^C
            st.c_cc[2] = 0x7f; // erase
            st.c_cc[3] = 21; // ^U
        }
        "ek" => {
            st.c_cc[2] = 0x7f;
            st.c_cc[3] = 21;
        }
        "evenp" | "parity" => {
            st.c_cflag = (st.c_cflag & !(CSIZE | PARODD)) | PARENB | CS7;
        }
        "-evenp" | "-parity" | "-oddp" => {
            st.c_cflag = (st.c_cflag & !(CSIZE | PARENB)) | CS8;
        }
        "oddp" => {
            st.c_cflag = (st.c_cflag & !CSIZE) | PARENB | PARODD | CS7;
        }
        "pass8" => {
            st.c_cflag = (st.c_cflag & !(CSIZE | PARENB)) | CS8;
            st.c_iflag &= !ISTRIP;
        }
        "-pass8" => {
            st.c_cflag = (st.c_cflag & !CSIZE) | PARENB | CS7;
            st.c_iflag |= ISTRIP;
        }
        "litout" => {
            st.c_cflag = (st.c_cflag & !(CSIZE | PARENB)) | CS8;
            st.c_iflag &= !ISTRIP;
            st.c_oflag &= !OPOST;
        }
        "-litout" => {
            st.c_cflag = (st.c_cflag & !CSIZE) | PARENB | CS7;
            st.c_iflag |= ISTRIP;
            st.c_oflag |= OPOST;
        }
        "lcase" | "LCASE" => {
            st.c_lflag |= XCASE;
            st.c_iflag |= IUCLC;
            st.c_oflag |= OLCUC;
        }
        "-lcase" | "-LCASE" => {
            st.c_lflag &= !XCASE;
            st.c_iflag &= !IUCLC;
            st.c_oflag &= !OLCUC;
        }
        "nl" => {
            st.c_iflag &= !ICRNL;
            st.c_oflag &= !ONLCR;
        }
        "-nl" => {
            st.c_iflag = (st.c_iflag & !(INLCR | IGNCR)) | ICRNL;
            st.c_oflag = (st.c_oflag & !(OCRNL | ONLRET)) | ONLCR;
        }
        "raw" | "-cooked" => {
            st.c_iflag = 0;
            st.c_oflag &= !OPOST;
            st.c_lflag &= !(ISIG | ICANON | XCASE);
            st.c_cc[6] = 1; // VMIN
            st.c_cc[5] = 0; // VTIME
        }
        "-raw" | "cooked" => {
            st.c_iflag |= BRKINT | IGNPAR | ISTRIP | ICRNL | IXON;
            st.c_oflag |= OPOST;
            st.c_lflag |= ISIG | ICANON;
        }
        "sane" => {
            for &(_, i, value) in CC {
                st.c_cc[i] = value;
            }
            st.c_cc[5] = 0;
            st.c_cc[6] = 1;
            for &(_, group, value, mask, _, sane, _) in MODES {
                let bits = match group {
                    0 => &mut st.c_cflag,
                    1 => &mut st.c_iflag,
                    2 => &mut st.c_oflag,
                    _ => &mut st.c_lflag,
                };
                if sane > 0 {
                    *bits = (*bits & !mask) | value;
                } else if sane < 0 {
                    *bits &= !(mask | value);
                }
            }
        }
        _ => return Err(()),
    }
    Ok(None)
}

fn emit_invalid_arg(program_name: &[u8], arg: &[u8], locale: LocaleKind, sys: &mut Sys) -> i32 {
    let mut msg = Vec::from(&b"invalid argument "[..]);
    msg.extend_from_slice(&quote_locale(arg, locale));
    let mut err = format_error(program_name, None, &msg);
    append_try_help(&mut err, program_name);
    emit_stderr(sys, &err);
    1
}

pub fn run(program_name: &[u8], args: &[&[u8]], sys: &mut Sys) -> i32 {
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
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &help_text(program_name),
                    1,
                );
            }
            if a == b"--version" {
                return crate::common::emit_stdout_exit(
                    sys,
                    program_name,
                    &format_version("stty", &["David MacKenzie"]),
                    1,
                );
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

    if (show_all && show_save) || (show_all || show_save) && !settings.is_empty() {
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
        if parse_stty_save(tok).is_some() {
            k += 1;
            continue;
        }
        if let Ok(s) = core::str::from_utf8(tok) {
            if matches!(s, "size" | "speed")
                || apply_termios_noarg(&mut TermiosState::default(), s).is_ok()
            {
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
                if !matches!(
                    s,
                    "min" | "time" | "line" | "ispeed" | "ospeed" | "rows" | "cols" | "columns"
                ) {
                    if parse_cc_char(settings[k + 1]).is_none() {
                        return emit_invalid_arg(program_name, settings[k + 1], locale, sys);
                    }
                } else if !core::str::from_utf8(settings[k + 1])
                    .ok()
                    .and_then(|v| v.parse::<u32>().ok())
                    .is_some_and(|v| match s {
                        "ispeed" | "ospeed" => baud_to_cflag(v).is_some(),
                        "rows" | "cols" | "columns" => v <= u16::MAX.into(),
                        _ => v <= 255,
                    })
                {
                    return emit_invalid_arg(program_name, settings[k + 1], locale, sys);
                }
                k += 2;
                continue;
            }
        }
        return emit_invalid_arg(program_name, tok, locale, sys);
    }

    let dev_name = device.unwrap_or(b"standard input");
    let changing = settings.iter().any(|v| !matches!(*v, b"speed" | b"size"));
    let display_cols = sys.terminal_columns().filter(|&n| n > 0).map(usize::from);
    let cols_env = sys
        .env_var(b"COLUMNS")
        .and_then(|v| core::str::from_utf8(&v).ok()?.parse::<usize>().ok())
        .filter(|&v| v > 0);
    let tty = match Terminal::open(device, changing) {
        Ok(t) => t,
        Err(e) => {
            emit_stderr(sys, &format_error(program_name, Some(e), dev_name));
            return 1;
        }
    };
    let mut state = match tty.state() {
        Ok(st) => st,
        Err(errno) => {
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
    } else if settings.as_slice() == [b"size".as_slice()] {
        match tty.size() {
            Ok((r, c)) => out = format!("{r} {c}\n").into_bytes(),
            Err(errno) => {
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
    } else if settings.as_slice() == [b"speed".as_slice()] {
        out = speed_text(state.c_cflag, false).into_bytes();
    } else if settings.is_empty() || show_all {
        let w = tty.size().ok();
        out = describe(&state, show_all, w, display_cols.or(cols_env).unwrap_or(80));
    } else {
        let mut mutated_termios = false;
        let mut drain = true;
        let mut new_rows: Option<u16> = None;
        let mut new_cols: Option<u16> = None;
        let mut idx = 0usize;
        while idx < settings.len() {
            let tok = settings[idx];
            if let Some(saved) = parse_stty_save(tok) {
                let line = state.c_line;
                state = saved;
                state.c_line = line;
                mutated_termios = true;
                idx += 1;
                continue;
            }
            let s = core::str::from_utf8(tok).unwrap_or("");
            if VALID_ONEARG_SETTINGS.contains(&s) {
                let val_tok = settings[idx + 1];
                match s {
                    "rows" => {
                        let r = core::str::from_utf8(val_tok)
                            .ok()
                            .and_then(|v| v.parse::<u16>().ok())
                            .unwrap();
                        new_rows = Some(r);
                    }
                    "cols" | "columns" => {
                        let c = core::str::from_utf8(val_tok)
                            .ok()
                            .and_then(|v| v.parse::<u16>().ok())
                            .unwrap();
                        new_cols = Some(c);
                    }
                    "ispeed" | "ospeed" => {
                        if let Some(bits) = core::str::from_utf8(val_tok)
                            .ok()
                            .and_then(|v| v.parse::<u32>().ok())
                            .and_then(baud_to_cflag)
                        {
                            let shift = if s == "ispeed" { 16 } else { 0 };
                            state.c_cflag =
                                (state.c_cflag & !(CBAUD_MASK << shift)) | bits << shift;
                            mutated_termios = true;
                        }
                    }
                    "line" => {
                        state.c_line = core::str::from_utf8(val_tok)
                            .ok()
                            .and_then(|v| v.parse::<u8>().ok())
                            .unwrap_or(0);
                        mutated_termios = true;
                    }
                    _ => {
                        let cc_idx = match s {
                            "intr" => Some(0usize),
                            "quit" => Some(1),
                            "erase" => Some(2),
                            "kill" => Some(3),
                            "eof" => Some(4),
                            "time" => Some(5),
                            "min" => Some(6),
                            "swtch" => Some(7),
                            "start" => Some(8),
                            "stop" => Some(9),
                            "susp" => Some(10),
                            "eol" => Some(11),
                            "rprnt" => Some(12),
                            "discard" => Some(13),
                            "werase" => Some(14),
                            "lnext" => Some(15),
                            "eol2" => Some(16),
                            _ => None,
                        };
                        if let (Some(ci), Some(v)) = (
                            cc_idx,
                            if matches!(s, "min" | "time") {
                                core::str::from_utf8(val_tok)
                                    .ok()
                                    .and_then(|s| s.parse::<u8>().ok())
                            } else {
                                parse_cc_char(val_tok)
                            },
                        ) {
                            state.c_cc[ci] = v;
                            mutated_termios = true;
                        }
                    }
                }
                idx += 2;
                continue;
            }
            if s == "size" || s == "speed" {
                if s == "size" {
                    match tty.size() {
                        Ok((r, c)) => out.extend(format!("{r} {c}\n").bytes()),
                        Err(_) => return 1,
                    }
                } else {
                    out.extend(speed_text(state.c_cflag, false).bytes());
                }
                idx += 1;
                continue;
            }
            if let Ok(opt_drain) = apply_termios_noarg(&mut state, s) {
                if let Some(d) = opt_drain {
                    drain = d;
                } else {
                    mutated_termios = true;
                }
            } else {
                return emit_invalid_arg(program_name, tok, locale, sys);
            }
            idx += 1;
        }
        if new_rows.is_some() || new_cols.is_some() {
            if let Err(errno) = tty.resize(new_rows, new_cols) {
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
        if mutated_termios {
            if let Err(errno) = tty.set(drain, &state) {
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
    }
    if !out.is_empty() {
        if let Err(code) = write_stdout_checked(sys, program_name, &out, 1) {
            return code;
        }
    }
    0
}
