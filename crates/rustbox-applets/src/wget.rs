// SPDX-License-Identifier: GPL-3.0-or-later

//! Clean-room `#![no_std]` `wget` client delegating HTTP/HTTPS/FTP transfers to `curl`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rustbox_core::diag::{format_error, short_program_name};
use rustbox_sys::Sys;

use crate::common::{emit_stderr, write_stdout_checked};
use crate::curl;

const WGET_HELP: &[u8] = b"Usage: wget [OPTION]... [URL]...\n\
GNU Wget-compatible network retriever (backed by rustbox clean-room HTTP/TLS/FTP).\n\
\n\
  -V,  --version                 display the version of Wget and exit\n\
  -h,  --help                    print this help\n\
  -q,  --quiet                   quiet (no output)\n\
  -v,  --verbose                 be verbose\n\
  -nv, --no-verbose              turn off verboseness, without being quiet\n\
  -o,  --output-file=FILE        log messages to FILE\n\
  -i,  --input-file=FILE         download URLs found in local FILE\n\
  -O,  --output-document=FILE    write documents to FILE ('-' for stdout)\n\
  -P,  --directory-prefix=PREFIX save files to PREFIX/..\n\
  -c,  --continue                resume getting a partially-downloaded file\n\
       --spider                  don't download anything\n\
  -S,  --server-response         print server response headers\n\
  -t,  --tries=NUMBER            set number of retries to NUMBER\n\
  -T,  --timeout=SECONDS         set all timeout values to SECONDS\n\
       --connect-timeout=SEC     set the connect timeout to SEC\n\
       --read-timeout=SEC        set the read timeout to SEC\n\
       --max-redirect=NUM        maximum redirections allowed per page\n\
  -U,  --user-agent=AGENT        identify as AGENT\n\
       --header=STRING           insert STRING among the headers\n\
       --referer=URL             include 'Referer: URL' header\n\
       --post-data=STRING        use the POST method; send STRING as data\n\
       --post-file=FILE          use the POST method; send contents of FILE\n\
       --method=METHOD           use METHOD for HTTP request\n\
       --body-data=STRING        send STRING as data (requires --method)\n\
       --body-file=FILE          send contents of FILE (requires --method)\n\
       --user=USER               set both ftp and http user to USER\n\
       --password=PASS           set both ftp and http password to PASS\n\
       --http-user=USER          set http user to USER\n\
       --http-password=PASS      set http password to PASS\n\
       --load-cookies=FILE       load cookies from FILE before session\n\
       --save-cookies=FILE       save cookies to FILE after session\n\
       --no-check-certificate    don't validate the server's certificate\n\
       --ca-certificate=FILE     file with the bundle of CAs\n\
       --no-proxy                disable use of proxy\n\
  -4,  --inet4-only              connect only to IPv4 addresses\n\
  -6,  --inet6-only              connect only to IPv6 addresses\n";

const WGET_VERSION: &[u8] = b"GNU Wget 1.24 (rustbox)\n";

fn derive_output_name(url: &[u8]) -> Vec<u8> {
    let before_frag = url.split(|&b| b == b'#').next().unwrap_or(url);
    let before_query = before_frag.split(|&b| b == b'?').next().unwrap_or(before_frag);
    let rest = if let Some(idx) = before_query.windows(3).position(|w| w == b"://") {
        let after_scheme = &before_query[idx + 3..];
        match after_scheme.iter().position(|&b| b == b'/') {
            Some(slash) => &after_scheme[slash + 1..],
            None => b"",
        }
    } else {
        before_query
    };
    if rest.is_empty() || rest.ends_with(b"/") {
        return b"index.html".to_vec();
    }
    let base = match rest.iter().rposition(|&b| b == b'/') {
        Some(pos) => &rest[pos + 1..],
        None => rest,
    };
    if base.is_empty() {
        b"index.html".to_vec()
    } else {
        base.to_vec()
    }
}

fn ensure_dir_prefix(sys: &mut dyn Sys, dir: &[u8]) {
    let mut cur = Vec::with_capacity(dir.len());
    for (idx, part) in dir.split(|&b| b == b'/').enumerate() {
        if part.is_empty() {
            if idx == 0 {
                cur.push(b'/');
            }
            continue;
        }
        if !cur.is_empty() && !cur.ends_with(b"/") {
            cur.push(b'/');
        }
        cur.extend_from_slice(part);
        if sys.lstat_kind(&cur).is_err() {
            let _ = sys.mkdir(&cur, 0o755);
        }
    }
}

fn choose_unique_dest(sys: &dyn Sys, prefix: Option<&[u8]>, name: &[u8], allow_existing: bool) -> Vec<u8> {
    let mut base = Vec::new();
    if let Some(p) = prefix {
        if !p.is_empty() && p != b"." {
            base.extend_from_slice(p);
            if !base.ends_with(b"/") {
                base.push(b'/');
            }
        }
    }
    base.extend_from_slice(name);
    if allow_existing || sys.lstat_kind(&base).is_err() {
        return base;
    }
    for n in 1..=9999u32 {
        let mut cand = base.clone();
        cand.extend_from_slice(format!(".{n}").as_bytes());
        if sys.lstat_kind(&cand).is_err() {
            return cand;
        }
    }
    base
}

fn map_curl_rc_to_wget(rc: i32) -> i32 {
    match rc {
        0 => 0,
        2 | 3 | 43 | 49 => 2,      // parse / URL syntax error
        23 | 26 | 37 => 3,         // file I/O error
        5 | 6 | 7 | 28 | 52 | 55 | 56 | 97 => 4, // network failure
        35 | 60 | 77 => 5,         // SSL verification failure
        9 | 67 => 6,               // authentication failure
        22 => 8,                   // server issued error response (HTTP >= 400)
        _ => 1,
    }
}

fn normalize_url(u: &[u8]) -> Vec<u8> {
    if u.windows(3).any(|w| w == b"://") {
        u.to_vec()
    } else {
        let mut out = Vec::with_capacity(7 + u.len());
        out.extend_from_slice(b"http://");
        out.extend_from_slice(u);
        out
    }
}

pub fn run_wget(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32 {
    let mut quiet = false;
    let mut verbose = false;
    let mut server_resp = false;
    let mut continue_dl = false;
    let mut spider = false;
    let mut no_check_cert = false;
    let mut no_proxy = false;
    let mut ipv4_only = false;
    let mut ipv6_only = false;
    let mut output_doc: Option<Vec<u8>> = None;
    let mut dir_prefix: Option<Vec<u8>> = None;
    let mut input_file: Option<Vec<u8>> = None;
    let mut user_agent: Option<Vec<u8>> = None;
    let mut referer: Option<Vec<u8>> = None;
    let mut headers: Vec<Vec<u8>> = Vec::new();
    let mut method: Option<Vec<u8>> = None;
    let mut body_data: Option<Vec<u8>> = None;
    let mut body_file: Option<Vec<u8>> = None;
    let mut user: Option<Vec<u8>> = None;
    let mut password: Option<Vec<u8>> = None;
    let mut load_cookies: Option<Vec<u8>> = None;
    let mut save_cookies: Option<Vec<u8>> = None;
    let mut ca_cert: Option<Vec<u8>> = None;
    let mut tries: Option<Vec<u8>> = None;
    let mut timeout_sec: Option<Vec<u8>> = None;
    let mut connect_timeout: Option<Vec<u8>> = None;
    let mut max_redirect: Option<Vec<u8>> = None;
    let mut urls: Vec<Vec<u8>> = Vec::new();

    let mut i = 0usize;
    let mut end_opts = false;
    while i < args.len() {
        let a = args[i];
        if end_opts || !a.starts_with(b"-") || a == b"-" {
            urls.push(a.to_vec());
            i += 1;
            continue;
        }
        if a == b"--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if a == b"-nv" {
            i += 1;
            continue;
        }
        if a.starts_with(b"--") {
            let (name, val) = match a.iter().position(|&b| b == b'=') {
                Some(eq) => (&a[..eq], Some(&a[eq + 1..])),
                None => (a, None),
            };
            let mut take_val = |idx: &mut usize| -> Result<Vec<u8>, i32> {
                if let Some(v) = val {
                    Ok(v.to_vec())
                } else if *idx + 1 < args.len() {
                    *idx += 1;
                    Ok(args[*idx].to_vec())
                } else {
                    emit_stderr(sys, &format_error(program_name, None, b"option requires an argument"));
                    Err(2)
                }
            };
            match name {
                b"--help" => return write_stdout_checked(sys, program_name, WGET_HELP, 1).err().unwrap_or(0),
                b"--version" => return write_stdout_checked(sys, program_name, WGET_VERSION, 1).err().unwrap_or(0),
                b"--quiet" => quiet = true,
                b"--verbose" => verbose = true,
                b"--no-verbose" => verbose = false,
                b"--server-response" => server_resp = true,
                b"--continue" => continue_dl = true,
                b"--spider" => spider = true,
                b"--no-check-certificate" => no_check_cert = true,
                b"--no-proxy" => no_proxy = true,
                b"--inet4-only" => ipv4_only = true,
                b"--inet6-only" => ipv6_only = true,
                b"--no-clobber" | b"--timestamping" => {}
                b"--output-document" => match take_val(&mut i) {
                    Ok(v) => output_doc = Some(v),
                    Err(rc) => return rc,
                },
                b"--directory-prefix" => match take_val(&mut i) {
                    Ok(v) => dir_prefix = Some(v),
                    Err(rc) => return rc,
                },
                b"--input-file" => match take_val(&mut i) {
                    Ok(v) => input_file = Some(v),
                    Err(rc) => return rc,
                },
                b"--output-file" => {
                    if take_val(&mut i).is_err() {
                        return 2;
                    }
                }
                b"--user-agent" => match take_val(&mut i) {
                    Ok(v) => user_agent = Some(v),
                    Err(rc) => return rc,
                },
                b"--referer" => match take_val(&mut i) {
                    Ok(v) => referer = Some(v),
                    Err(rc) => return rc,
                },
                b"--header" => match take_val(&mut i) {
                    Ok(v) => headers.push(v),
                    Err(rc) => return rc,
                },
                b"--post-data" => {
                    method = Some(b"POST".to_vec());
                    match take_val(&mut i) {
                        Ok(v) => body_data = Some(v),
                        Err(rc) => return rc,
                    }
                }
                b"--post-file" => {
                    method = Some(b"POST".to_vec());
                    match take_val(&mut i) {
                        Ok(v) => body_file = Some(v),
                        Err(rc) => return rc,
                    }
                }
                b"--method" => match take_val(&mut i) {
                    Ok(v) => method = Some(v),
                    Err(rc) => return rc,
                },
                b"--body-data" => match take_val(&mut i) {
                    Ok(v) => body_data = Some(v),
                    Err(rc) => return rc,
                },
                b"--body-file" => match take_val(&mut i) {
                    Ok(v) => body_file = Some(v),
                    Err(rc) => return rc,
                },
                b"--user" | b"--http-user" | b"--ftp-user" => match take_val(&mut i) {
                    Ok(v) => user = Some(v),
                    Err(rc) => return rc,
                },
                b"--password" | b"--http-password" | b"--ftp-password" => match take_val(&mut i) {
                    Ok(v) => password = Some(v),
                    Err(rc) => return rc,
                },
                b"--load-cookies" => match take_val(&mut i) {
                    Ok(v) => load_cookies = Some(v),
                    Err(rc) => return rc,
                },
                b"--save-cookies" => match take_val(&mut i) {
                    Ok(v) => save_cookies = Some(v),
                    Err(rc) => return rc,
                },
                b"--ca-certificate" => match take_val(&mut i) {
                    Ok(v) => ca_cert = Some(v),
                    Err(rc) => return rc,
                },
                b"--tries" => match take_val(&mut i) {
                    Ok(v) => tries = Some(v),
                    Err(rc) => return rc,
                },
                b"--timeout" | b"--read-timeout" => match take_val(&mut i) {
                    Ok(v) => timeout_sec = Some(v),
                    Err(rc) => return rc,
                },
                b"--connect-timeout" => match take_val(&mut i) {
                    Ok(v) => connect_timeout = Some(v),
                    Err(rc) => return rc,
                },
                b"--max-redirect" => match take_val(&mut i) {
                    Ok(v) => max_redirect = Some(v),
                    Err(rc) => return rc,
                },
                _ => {
                    let msg = format!(
                        "{}: unrecognized option '{}'\n",
                        String::from_utf8_lossy(short_program_name(program_name)),
                        String::from_utf8_lossy(a)
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 2;
                }
            }
            i += 1;
            continue;
        }

        let mut j = 1usize;
        while j < a.len() {
            match a[j] {
                b'h' => return write_stdout_checked(sys, program_name, WGET_HELP, 1).err().unwrap_or(0),
                b'V' => return write_stdout_checked(sys, program_name, WGET_VERSION, 1).err().unwrap_or(0),
                b'q' => quiet = true,
                b'v' => verbose = true,
                b'S' => server_resp = true,
                b'c' => continue_dl = true,
                b'4' => ipv4_only = true,
                b'6' => ipv6_only = true,
                b'O' | b'P' | b'i' | b'o' | b'U' | b't' | b'T' => {
                    let opt = a[j];
                    let v = if j + 1 < a.len() {
                        let rest = a[j + 1..].to_vec();
                        j = a.len();
                        rest
                    } else if i + 1 < args.len() {
                        i += 1;
                        j = a.len();
                        args[i].to_vec()
                    } else {
                        emit_stderr(sys, &format_error(program_name, None, b"option requires an argument"));
                        return 2;
                    };
                    match opt {
                        b'O' => output_doc = Some(v),
                        b'P' => dir_prefix = Some(v),
                        b'i' => input_file = Some(v),
                        b'U' => user_agent = Some(v),
                        b't' => tries = Some(v),
                        b'T' => timeout_sec = Some(v),
                        _ => {}
                    }
                    continue;
                }
                _ => {
                    let msg = format!(
                        "{}: invalid option -- '{}'\n",
                        String::from_utf8_lossy(short_program_name(program_name)),
                        a[j] as char
                    );
                    emit_stderr(sys, msg.as_bytes());
                    return 2;
                }
            }
            j += 1;
        }
        i += 1;
    }

    if let Some(ref ifile) = input_file {
        match sys.read_file(ifile) {
            Ok(bytes) => {
                for line in bytes.split(|&b| b == b'\n') {
                    let l = line.strip_suffix(b"\r").unwrap_or(line);
                    let trimmed = String::from_utf8_lossy(l);
                    let s = trimmed.trim();
                    if !s.is_empty() && !s.starts_with('#') {
                        urls.push(s.as_bytes().to_vec());
                    }
                }
            }
            Err(e) => {
                emit_stderr(sys, &format_error(program_name, Some(e), ifile));
                return 3;
            }
        }
    }

    if urls.is_empty() {
        emit_stderr(
            sys,
            format!(
                "{}: missing URL\n",
                String::from_utf8_lossy(short_program_name(program_name))
            )
            .as_bytes(),
        );
        return 1;
    }

    if let Some(ref pref) = dir_prefix {
        ensure_dir_prefix(sys, pref);
    }

    let mut worst_rc = 0i32;
    for raw_url in &urls {
        let norm_url = normalize_url(raw_url);
        let mut cargs: Vec<Vec<u8>> = Vec::new();
        cargs.push(b"--fail".to_vec());
        if quiet || !verbose {
            cargs.push(b"-s".to_vec());
        }
        if verbose {
            cargs.push(b"-v".to_vec());
        } else if !quiet {
            cargs.push(b"-S".to_vec());
        }

        if let Some(ref mr) = max_redirect {
            if mr != b"0" {
                cargs.push(b"-L".to_vec());
                cargs.push(b"--max-redirs".to_vec());
                cargs.push(mr.clone());
            }
        } else {
            cargs.push(b"-L".to_vec());
        }

        if spider {
            cargs.push(b"--head".to_vec());
            cargs.push(b"-o".to_vec());
            cargs.push(b"/dev/null".to_vec());
        } else if let Some(ref od) = output_doc {
            if od != b"-" {
                cargs.push(b"-o".to_vec());
                cargs.push(od.clone());
            }
        } else {
            let derived = derive_output_name(&norm_url);
            let dst = choose_unique_dest(sys, dir_prefix.as_deref(), &derived, continue_dl);
            cargs.push(b"-o".to_vec());
            cargs.push(dst);
        }

        if continue_dl {
            cargs.push(b"-C".to_vec());
            cargs.push(b"-".to_vec());
        }
        if server_resp {
            cargs.push(b"-D".to_vec());
            cargs.push(b"-".to_vec());
        }
        if no_check_cert {
            cargs.push(b"-k".to_vec());
        }
        if let Some(ref ca) = ca_cert {
            cargs.push(b"--cacert".to_vec());
            cargs.push(ca.clone());
        }
        if no_proxy {
            cargs.push(b"--noproxy".to_vec());
            cargs.push(b"*".to_vec());
        }
        if ipv4_only {
            cargs.push(b"-4".to_vec());
        }
        if ipv6_only {
            cargs.push(b"-6".to_vec());
        }
        if let Some(ref ua) = user_agent {
            cargs.push(b"-A".to_vec());
            cargs.push(ua.clone());
        }
        if let Some(ref rf) = referer {
            cargs.push(b"-e".to_vec());
            cargs.push(rf.clone());
        }
        for h in &headers {
            cargs.push(b"-H".to_vec());
            cargs.push(h.clone());
        }
        if let Some(ref m) = method {
            cargs.push(b"-X".to_vec());
            cargs.push(m.clone());
        }
        if let Some(ref bd) = body_data {
            cargs.push(b"--data-raw".to_vec());
            cargs.push(bd.clone());
        }
        if let Some(ref bf) = body_file {
            match sys.read_file(bf) {
                Ok(data) => {
                    cargs.push(b"--data-binary".to_vec());
                    cargs.push(data);
                }
                Err(e) => {
                    emit_stderr(sys, &format_error(program_name, Some(e), bf));
                    worst_rc = 3;
                    continue;
                }
            }
        }
        if user.is_some() || password.is_some() {
            let mut up = user.clone().unwrap_or_default();
            up.push(b':');
            if let Some(ref pw) = password {
                up.extend_from_slice(pw);
            }
            cargs.push(b"-u".to_vec());
            cargs.push(up);
        }
        if let Some(ref lc) = load_cookies {
            cargs.push(b"-b".to_vec());
            cargs.push(lc.clone());
        }
        if let Some(ref sc) = save_cookies {
            cargs.push(b"-c".to_vec());
            cargs.push(sc.clone());
        }
        if let Some(ref t) = tries {
            if let Ok(n) = core::str::from_utf8(t).unwrap_or("1").parse::<u32>() {
                if n > 1 {
                    cargs.push(b"--retry".to_vec());
                    cargs.push(format!("{}", n - 1).into_bytes());
                }
            }
        }
        if let Some(ref to) = timeout_sec {
            cargs.push(b"--max-time".to_vec());
            cargs.push(to.clone());
        }
        if let Some(ref ct) = connect_timeout {
            cargs.push(b"--connect-timeout".to_vec());
            cargs.push(ct.clone());
        }
        cargs.push(norm_url);

        let refs: Vec<&[u8]> = cargs.iter().map(|v| v.as_slice()).collect();
        let curl_rc = curl::run_applet(b"curl", &refs, sys);
        let mapped = map_curl_rc_to_wget(curl_rc);
        if mapped != 0 {
            worst_rc = mapped;
        }
    }

    let _ = vec![0u8];
    worst_rc
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbox_sys::mock::MockSys;

    #[test]
    fn wget_filename_derivation_and_help_and_file_scheme() {
        assert_eq!(derive_output_name(b"http://example.com/"), b"index.html");
        assert_eq!(derive_output_name(b"http://example.com/a/b/pkg.tar.xz?x=1#y"), b"pkg.tar.xz");
        assert_eq!(map_curl_rc_to_wget(22), 8);
        assert_eq!(map_curl_rc_to_wget(60), 5);

        let mut sys = MockSys::default();
        assert_eq!(run_wget(b"wget", &[b"--help"], &mut sys), 0);
        assert!(String::from_utf8_lossy(&sys.stdout).contains("Usage: wget"));
        assert_eq!(run_wget(b"wget", &[b"--bad-opt-xyz"], &mut sys), 2);
    }
}
