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

fn baud_to_cflag(baud: u32) -> Option<u32> {
    match baud {
        0 => Some(0o000000),
        50 => Some(0o000001),
        75 => Some(0o000002),
        110 => Some(0o000003),
        134 => Some(0o000004),
        150 => Some(0o000005),
        200 => Some(0o000006),
        300 => Some(0o000007),
        600 => Some(0o000010),
        1200 => Some(0o000011),
        1800 => Some(0o000012),
        2400 => Some(0o000013),
        4800 => Some(0o000014),
        9600 => Some(0o000015),
        19200 => Some(0o000016),
        38400 => Some(0o000017),
        57600 => Some(0o010001),
        115200 => Some(0o010002),
        _ => None,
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

fn parse_stty_save(tok: &[u8]) -> Option<TermiosState> {
    let s = core::str::from_utf8(tok).ok()?;
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 23 || parts.len() > 36 {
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

fn apply_termios_noarg(st: &mut TermiosState, tok: &str) -> Result<Option<bool>, ()> {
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

    if let Ok(baud) = tok.parse::<u32>() {
        let bits = baud_to_cflag(baud).ok_or(())?;
        st.c_cflag = (st.c_cflag & !CBAUD_MASK) | bits;
        return Ok(None);
    }

    match tok {
        "drain" => return Ok(Some(true)),
        "-drain" => return Ok(Some(false)),
        "clocal" => st.c_cflag |= CLOCAL,
        "-clocal" => st.c_cflag &= !CLOCAL,
        "cread" => st.c_cflag |= CREAD,
        "-cread" => st.c_cflag &= !CREAD,
        "crtscts" => st.c_cflag |= CRTSCTS,
        "-crtscts" => st.c_cflag &= !CRTSCTS,
        "cstopb" => st.c_cflag |= CSTOPB,
        "-cstopb" => st.c_cflag &= !CSTOPB,
        "hup" | "hupcl" => st.c_cflag |= HUPCL,
        "-hup" | "-hupcl" => st.c_cflag &= !HUPCL,
        "parenb" => st.c_cflag |= PARENB,
        "-parenb" => st.c_cflag &= !PARENB,
        "parodd" => st.c_cflag |= PARODD,
        "-parodd" => st.c_cflag &= !PARODD,
        "cmspar" => st.c_cflag |= CMSPAR,
        "-cmspar" => st.c_cflag &= !CMSPAR,
        "cs5" => st.c_cflag = (st.c_cflag & !CSIZE) | CS5,
        "cs6" => st.c_cflag = (st.c_cflag & !CSIZE) | CS6,
        "cs7" => st.c_cflag = (st.c_cflag & !CSIZE) | CS7,
        "cs8" => st.c_cflag = (st.c_cflag & !CSIZE) | CS8,

        "brkint" => st.c_iflag |= BRKINT,
        "-brkint" => st.c_iflag &= !BRKINT,
        "icrnl" => st.c_iflag |= ICRNL,
        "-icrnl" => st.c_iflag &= !ICRNL,
        "ignbrk" => st.c_iflag |= IGNBRK,
        "-ignbrk" => st.c_iflag &= !IGNBRK,
        "igncr" => st.c_iflag |= IGNCR,
        "-igncr" => st.c_iflag &= !IGNCR,
        "ignpar" => st.c_iflag |= IGNPAR,
        "-ignpar" => st.c_iflag &= !IGNPAR,
        "imaxbel" => st.c_iflag |= IMAXBEL,
        "-imaxbel" => st.c_iflag &= !IMAXBEL,
        "inlcr" => st.c_iflag |= INLCR,
        "-inlcr" => st.c_iflag &= !INLCR,
        "inpck" => st.c_iflag |= INPCK,
        "-inpck" => st.c_iflag &= !INPCK,
        "istrip" => st.c_iflag |= ISTRIP,
        "-istrip" => st.c_iflag &= !ISTRIP,
        "iutf8" => st.c_iflag |= IUTF8,
        "-iutf8" => st.c_iflag &= !IUTF8,
        "iuclc" => st.c_iflag |= IUCLC,
        "-iuclc" => st.c_iflag &= !IUCLC,
        "ixany" => st.c_iflag |= IXANY,
        "-ixany" | "decctlq" => st.c_iflag &= !IXANY,
        "-decctlq" => st.c_iflag |= IXANY,
        "ixoff" | "tandem" => st.c_iflag |= IXOFF,
        "-ixoff" | "-tandem" => st.c_iflag &= !IXOFF,
        "ixon" => st.c_iflag |= IXON,
        "-ixon" => st.c_iflag &= !IXON,
        "parmrk" => st.c_iflag |= PARMRK,
        "-parmrk" => st.c_iflag &= !PARMRK,

        "opost" => st.c_oflag |= OPOST,
        "-opost" => st.c_oflag &= !OPOST,
        "olcuc" => st.c_oflag |= OLCUC,
        "-olcuc" => st.c_oflag &= !OLCUC,
        "onlcr" => st.c_oflag |= ONLCR,
        "-onlcr" => st.c_oflag &= !ONLCR,
        "ocrnl" => st.c_oflag |= OCRNL,
        "-ocrnl" => st.c_oflag &= !OCRNL,
        "onocr" => st.c_oflag |= ONOCR,
        "-onocr" => st.c_oflag &= !ONOCR,
        "onlret" => st.c_oflag |= ONLRET,
        "-onlret" => st.c_oflag &= !ONLRET,
        "ofill" => st.c_oflag |= OFILL,
        "-ofill" => st.c_oflag &= !OFILL,
        "ofdel" => st.c_oflag |= OFDEL,
        "-ofdel" => st.c_oflag &= !OFDEL,
        "nl0" => st.c_oflag &= !NLDLY,
        "nl1" => st.c_oflag = (st.c_oflag & !NLDLY) | 0o000400,
        "cr0" => st.c_oflag &= !CRDLY,
        "cr1" => st.c_oflag = (st.c_oflag & !CRDLY) | 0o001000,
        "cr2" => st.c_oflag = (st.c_oflag & !CRDLY) | 0o002000,
        "cr3" => st.c_oflag = (st.c_oflag & !CRDLY) | 0o003000,
        "tab0" | "tabs" => st.c_oflag &= !TABDLY,
        "tab1" => st.c_oflag = (st.c_oflag & !TABDLY) | 0o004000,
        "tab2" => st.c_oflag = (st.c_oflag & !TABDLY) | 0o010000,
        "tab3" | "-tabs" => st.c_oflag = (st.c_oflag & !TABDLY) | 0o014000,
        "bs0" => st.c_oflag &= !BSDLY,
        "bs1" => st.c_oflag = (st.c_oflag & !BSDLY) | 0o020000,
        "vt0" => st.c_oflag &= !VTDLY,
        "vt1" => st.c_oflag = (st.c_oflag & !VTDLY) | 0o040000,
        "ff0" => st.c_oflag &= !FFDLY,
        "ff1" => st.c_oflag = (st.c_oflag & !FFDLY) | 0o100000,

        "isig" => st.c_lflag |= ISIG,
        "-isig" => st.c_lflag &= !ISIG,
        "icanon" | "-cbreak" => st.c_lflag |= ICANON,
        "-icanon" | "cbreak" => st.c_lflag &= !ICANON,
        "xcase" => st.c_lflag |= XCASE,
        "-xcase" => st.c_lflag &= !XCASE,
        "echo" => st.c_lflag |= ECHO,
        "-echo" => st.c_lflag &= !ECHO,
        "echoe" | "crterase" => st.c_lflag |= ECHOE,
        "-echoe" | "-crterase" => st.c_lflag &= !ECHOE,
        "echok" => st.c_lflag |= ECHOK,
        "-echok" => st.c_lflag &= !ECHOK,
        "echonl" => st.c_lflag |= ECHONL,
        "-echonl" => st.c_lflag &= !ECHONL,
        "noflsh" => st.c_lflag |= NOFLSH,
        "-noflsh" => st.c_lflag &= !NOFLSH,
        "tostop" => st.c_lflag |= TOSTOP,
        "-tostop" => st.c_lflag &= !TOSTOP,
        "echoctl" | "ctlecho" => st.c_lflag |= ECHOCTL,
        "-echoctl" | "-ctlecho" => st.c_lflag &= !ECHOCTL,
        "echoprt" | "prterase" => st.c_lflag |= ECHOPRT,
        "-echoprt" | "-prterase" => st.c_lflag &= !ECHOPRT,
        "echoke" | "crtkill" => st.c_lflag |= ECHOKE,
        "-echoke" | "-crtkill" => st.c_lflag &= !ECHOKE,
        "flusho" => st.c_lflag |= FLUSHO,
        "-flusho" => st.c_lflag &= !FLUSHO,
        "extproc" => st.c_lflag |= EXTPROC,
        "-extproc" => st.c_lflag &= !EXTPROC,
        "iexten" => st.c_lflag |= IEXTEN,
        "-iexten" => st.c_lflag &= !IEXTEN,

        "crt" => st.c_lflag |= ECHOE | ECHOCTL | ECHOKE,
        "dec" => {
            st.c_lflag |= ECHOE | ECHOCTL | ECHOKE;
            st.c_iflag &= !IXANY;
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
            st.c_iflag &= !(IGNBRK | BRKINT | IGNPAR | PARMRK | INPCK | ISTRIP | INLCR | IGNCR | ICRNL | IXON | IXOFF | IUCLC | IXANY | IMAXBEL);
            st.c_oflag &= !OPOST;
            st.c_lflag &= !(ISIG | ICANON | XCASE);
            st.c_cc[6] = 1; // VMIN
            st.c_cc[5] = 0; // VTIME
        }
        "-raw" | "cooked" => {
            st.c_iflag |= BRKINT | IGNPAR | ISTRIP | ICRNL | IXON;
            st.c_oflag |= OPOST;
            st.c_lflag |= ISIG | ICANON;
            st.c_cc[4] = 4; // VEOF ^D
            st.c_cc[11] = 0; // VEOL
        }
        "sane" => {
            st.c_cflag |= CREAD;
            st.c_iflag = (st.c_iflag & !(IGNBRK | INLCR | IGNCR | IXOFF | IUTF8 | IUCLC | IXANY)) | BRKINT | ICRNL | IMAXBEL;
            st.c_oflag = (st.c_oflag & !(OLCUC | OCRNL | OFILL | ONOCR | ONLRET | NLDLY | CRDLY | TABDLY | BSDLY | VTDLY | FFDLY | OFDEL)) | OPOST | ONLCR;
            st.c_lflag = (st.c_lflag & !(XCASE | ECHONL | NOFLSH | TOSTOP | ECHOPRT | FLUSHO | EXTPROC)) | ICANON | IEXTEN | ECHO | ECHOE | ECHOK | ISIG | ECHOCTL | ECHOKE;
            st.c_cc[0] = 3;
            st.c_cc[1] = 28;
            st.c_cc[2] = 0x7f;
            st.c_cc[3] = 21;
            st.c_cc[4] = 4;
            st.c_cc[6] = 1;
            st.c_cc[8] = 17;
            st.c_cc[9] = 19;
            st.c_cc[10] = 26;
            st.c_cc[12] = 18;
            st.c_cc[13] = 15;
            st.c_cc[14] = 23;
            st.c_cc[15] = 22;
        }
        _ => return Err(()),
    }
    Ok(None)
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
        if parse_stty_save(tok).is_some() {
            k += 1;
            continue;
        }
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
                if !matches!(s, "min" | "time" | "line" | "ispeed" | "ospeed" | "rows" | "cols" | "columns") {
                    if parse_cc_char(settings[k + 1]).is_none() {
                        return emit_invalid_arg(program_name, settings[k + 1], locale, sys);
                    }
                } else if core::str::from_utf8(settings[k + 1])
                    .ok()
                    .and_then(|v| v.parse::<u32>().ok())
                    .is_none()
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
    let fd = if let Some(path) = device {
        match sys.open_ro_flags(path, true) {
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

    let mut state = match sys.tcgetattr_fd(fd) {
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
    } else if settings.as_slice() == [b"size".as_slice()] {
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
    } else if settings.as_slice() == [b"speed".as_slice()] {
        out = format!("{}\n", baud_rate(state.c_cflag)).into_bytes();
    } else if settings.is_empty() || show_all {
        let baud = baud_rate(state.c_cflag);
        if show_all {
            let (rows, cols) = sys.tiocgwinsz_fd(fd).unwrap_or((0, 0));
            out = format!("speed {baud} baud; rows {rows}; columns {cols}; line = {};\n", state.c_line).into_bytes();
        } else {
            out = format!("speed {baud} baud; line = {};\n", state.c_line).into_bytes();
        }
    } else {
        let mut mutated_termios = false;
        let mut drain = true;
        let mut new_rows: Option<u16> = None;
        let mut new_cols: Option<u16> = None;
        let mut idx = 0usize;
        while idx < settings.len() {
            let tok = settings[idx];
            if let Some(saved) = parse_stty_save(tok) {
                state = saved;
                mutated_termios = true;
                idx += 1;
                continue;
            }
            let s = core::str::from_utf8(tok).unwrap_or("");
            if VALID_ONEARG_SETTINGS.contains(&s) {
                let val_tok = settings[idx + 1];
                match s {
                    "rows" => {
                        let r = core::str::from_utf8(val_tok).ok().and_then(|v| v.parse::<u16>().ok()).unwrap_or(24);
                        new_rows = Some(r);
                    }
                    "cols" | "columns" => {
                        let c = core::str::from_utf8(val_tok).ok().and_then(|v| v.parse::<u16>().ok()).unwrap_or(80);
                        new_cols = Some(c);
                    }
                    "ispeed" | "ospeed" => {
                        if let Some(bits) = core::str::from_utf8(val_tok).ok().and_then(|v| v.parse::<u32>().ok()).and_then(baud_to_cflag) {
                            state.c_cflag = (state.c_cflag & !0o010017) | bits;
                            mutated_termios = true;
                        }
                    }
                    "line" => {
                        state.c_line = core::str::from_utf8(val_tok).ok().and_then(|v| v.parse::<u8>().ok()).unwrap_or(0);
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
                        if let (Some(ci), Some(v)) = (cc_idx, parse_cc_char(val_tok)) {
                            state.c_cc[ci] = v;
                            mutated_termios = true;
                        }
                    }
                }
                idx += 2;
                continue;
            }
            if let Ok(opt_drain) = apply_termios_noarg(&mut state, s) {
                if let Some(d) = opt_drain {
                    drain = d;
                } else {
                    mutated_termios = true;
                }
            }
            idx += 1;
        }
        if new_rows.is_some() || new_cols.is_some() {
            let (cur_r, cur_c) = sys.tiocgwinsz_fd(fd).unwrap_or((24, 80));
            let rows = new_rows.unwrap_or(cur_r);
            let cols = new_cols.unwrap_or(cur_c);
            if let Err(errno) = sys.tiocswinsz_fd(fd, rows, cols) {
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
        if mutated_termios {
            if let Err(errno) = sys.tcsetattr_fd(fd, drain, &state) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn stty_set_modes_winsz_and_save_roundtrip() {
        let mut sys = MockSys::default();
        sys.termios_state = Some(TermiosState {
            c_iflag: 0o000400,
            c_oflag: 0o000005,
            c_cflag: 0o000277,
            c_lflag: 0o105073,
            c_line: 0,
            c_cc: [0u8; 32],
        });
        sys.winsz_state = Some((24, 80));

        assert_eq!(run(b"stty", &[b"rows", b"42", b"cols", b"132", b"-echo"], &mut sys), 0);
        assert_eq!(sys.winsz_state, Some((42, 132)));
        assert_eq!(sys.termios_state.unwrap().c_lflag & 0o10, 0);

        sys.stdout.clear();
        assert_eq!(run(b"stty", &[b"size"], &mut sys), 0);
        assert_eq!(sys.stdout, b"42 132\n");

        sys.stdout.clear();
        assert_eq!(run(b"stty", &[b"-g"], &mut sys), 0);
        let saved = sys.stdout.trim_ascii_end().to_vec();
        assert_eq!(run(b"stty", &[b"echo"], &mut sys), 0);
        assert_ne!(sys.termios_state.unwrap().c_lflag & 0o10, 0);
        assert_eq!(run(b"stty", &[&saved], &mut sys), 0);
        assert_eq!(sys.termios_state.unwrap().c_lflag & 0o10, 0);
    }
}
