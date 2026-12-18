"""Run duration accumulation and the wait loop against scripted service replies."""
import argparse
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[2]


def function(file,name,indent=''):
    source = (ROOT/file).read_text()
    prefix = '\n'+indent+'pub fn '+name+'('
    if source.count(prefix)!=1:
        raise ValueError(name)
    end = '\n'+indent+'}\n'
    body = source.split(prefix)[1].split(end,1)[0]
    return prefix+body+end


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--saturation',action='store_true',
                        help='also require saturation of requests outside the signed seconds range')
    options = parser.parse_args()
    add = function('engines/primitive-core/src/sleep.rs','add_sleep_durations')
    wait = function('crates/rustbox-sys/src/primitives.rs','nanosleep','    ')
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        src = d/'wait.rs'
        src.write_text(HARNESS.replace('// ADD',add).replace('// WAIT',wait))
        for checked in ('yes','no'):
            print('overflow-checks='+checked,flush=True)
            run(['rustc','--edition=2024','-O','-C','overflow-checks='+checked,src,'-o',d/'wait'],
                timeout=120,check=True)
            run([d/'wait',*(['--saturation'] if options.saturation else [])],timeout=30,check=True)


HARNESS = r"""
use std::cell::{Cell,RefCell};
use std::mem::MaybeUninit;

// ADD
struct Sys;
impl Sys {
// WAIT
}

type Time = (i64,i64);
type Reply = (Time, i32, Option<Time>);
thread_local! {
    static REPLIES: RefCell<Vec<Reply>> = const { RefCell::new(Vec::new()) };
    static ERROR: Cell<Option<i32>> = const { Cell::new(None) };
}

fn errno() -> i32 {
    ERROR.with(|e| e.take().expect("errno without a failed call"))
}

#[allow(non_camel_case_types,non_upper_case_globals)]
mod libc {
    use super::*;
    pub const EINTR: i32 = 4;
    pub const SYS_nanosleep: i64 = 101;
    pub struct timespec { pub tv_sec:i64, pub tv_nsec:i64 }

    pub unsafe fn syscall(nr:i64,req:&timespec,left:*mut timespec) -> i64 {
        assert_eq!(nr,SYS_nanosleep);
        let (expected,err,remainder) = REPLIES.with(|q| q.borrow_mut().pop().expect("extra call"));
        assert_eq!((req.tv_sec,req.tv_nsec),expected);
        if let Some((tv_sec,tv_nsec)) = remainder {
            assert_eq!(err,EINTR);
            // Only an interrupted call initializes the caller's remainder.
            unsafe { left.write(timespec{tv_sec,tv_nsec}) };
        }
        if err==0 { return 0; }
        ERROR.with(|e| assert_eq!(e.replace(Some(err)),None));
        -1
    }
}

const BILLION:u128 = 1_000_000_000;
fn ns((s,n):(u64,u32)) -> u128 { s as u128 * BILLION + n as u128 }
fn pair(total:u128) -> (u64,u32) { ((total/BILLION) as u64,(total%BILLION) as u32) }

fn main() {
    let extended = std::env::args().any(|arg| arg=="--saturation");
    let mut sums = 0;
    let mut traces = 0;
    let limit = ns((u64::MAX,999_999_999));
    let mut values = vec![];
    for s in [0,1,2,60,86400,i64::MAX as u64,i64::MAX as u64+1,u64::MAX-1,u64::MAX] {
        for n in [0,1,499_999_999,500_000_000,500_000_001,999_999_999] {
            values.push((s,n));
        }
    }
    for &a in &values {
        for &b in &values {
            let sum = add_sleep_durations(a,b);
            assert_eq!(sum,pair((ns(a)+ns(b)).min(limit)));
            sums+=1;
            for &c in &values {
                let all = add_sleep_durations(sum,c);
                assert_eq!(all,pair((ns(a)+ns(b)+ns(c)).min(limit)));
                sums+=1;
            }
        }
        if !extended && a.0>i64::MAX as u64 { continue; }
        for n in [0,1,2,7,32,1024] {
            for terminal in [0,1,5,11,14,22,75] {
                let mut remaining = ns(a).min(ns((i64::MAX as u64,999_999_999)));
                let mut replies = Vec::new();
                for i in 0..=n {
                    let time = |x:u128| ((x/BILLION) as i64,(x%BILLION) as i64);
                    let current = time(remaining);
                    if i==n {
                        replies.push((current,terminal,None));
                    } else {
                        // Include unchanged, shortened, and zero remainders.
                        remaining = match i%3 { 0=>remaining/2, 1=>remaining, _=>remaining.saturating_sub(1) };
                        replies.push((current,libc::EINTR,Some(time(remaining))));
                    }
                }
                replies.reverse();
                REPLIES.with(|q| assert!(q.replace(replies).is_empty()));
                let result = Sys.nanosleep(a.0,a.1);
                assert_eq!(result,if terminal==0 { Ok(()) } else { Err(terminal) });
                REPLIES.with(|q| assert!(q.borrow().is_empty()));
                ERROR.with(|e| assert_eq!(e.get(),None));
                traces+=1;
            }
        }
    }
    assert_eq!((sums,traces),(160380,if extended { 2268 } else { 1512 }));
    println!("{sums} sums and {traces} wait traces passed");
}
"""

if __name__=='__main__':
    main()
