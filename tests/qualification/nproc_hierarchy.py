"""Exercise the release quota walk with a scripted kernel input reader."""
from pathlib import Path
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().parents[2]/'crates/rustbox-sys/src/primitives/processors.rs'


def main():
    source = SOURCE.read_text()
    # Keep parsing, membership selection and traversal exactly as compiled.
    # Supply only affinity, Linux constants and the file observation boundary.
    functions = []
    for name in ('fn positive','fn cpu_limit','fn hierarchy','pub(super) fn quota_count'):
        start = '\n'+name+'('
        if source.count(start)!=1:
            raise ValueError(name)
        functions.append(start+source.split(start)[1].split('\n}\n',1)[0]+'\n}\n')
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp)/'walk.rs'
        src.write_text(HARNESS.replace('// FUNCTIONS',''.join(functions)))
        for checked in ('yes','no'):
            binary = Path(tmp)/'walk'
            subprocess.run(['rustc','--edition=2024','-O','-C','overflow-checks='+checked,src,'-o',binary],
                           timeout=120,check=True)
            subprocess.run([binary],timeout=30,check=True)
            print('quota traversal passed with overflow-checks='+checked)


HARNESS = r'''
extern crate alloc;
use std::{cell::RefCell, collections::VecDeque};
mod processors {
    use super::*;
    mod libc {
        pub const PATH_MAX: i32 = 4096;
        pub const ENOENT: i32 = 2;
    }
    type Input = Result<Vec<u8>, i32>;
    thread_local! {
        static SCRIPT: RefCell<VecDeque<(String,usize,Input)>> = RefCell::default();
    }
    fn cpu_input(path: &[u8], limit: usize) -> Input {
        SCRIPT.with(|queue| {
            let (expected, bound, answer) = queue.borrow_mut().pop_front().expect("unexpected read");
            assert_eq!(path, expected.as_bytes());
            assert_eq!(limit, bound);
            answer
        })
    }
    fn affinity_count() -> Result<usize, String> { Ok(9) }
    // FUNCTIONS

    pub fn check(membership: Input, files: Vec<(String,Input)>, expected: usize) {
        SCRIPT.with(|queue| {
            let mut q = queue.borrow_mut();
            q.push_back(("/proc/self/cgroup".into(),65536,membership));
            for (group, result) in files {
                q.push_back((format!("/sys/fs/cgroup{group}/cpu.max"),4096,result));
            }
        });
        assert_eq!(quota_count(),expected);
        SCRIPT.with(|queue| assert!(queue.borrow().is_empty(), "missed ancestor"));
    }
}

fn main() {
    use processors::check;
    check(Err(2), vec![], 9);
    check(Err(5), vec![], 0);
    check(Err(13), vec![], 0);
    check(Ok(vec![]), vec![], 9);
    check(Ok(b"4:cpu:/legacy\n".to_vec()), vec![], 9);
    for bad in ["0::/x", "0::\n", "0::relative\n", "0:://\n", "0::/a/\n",
                "0::/a/.\n", "0::/../x\n", "0::/x//y\n", "0::/a\n0::/b\n"] {
        check(Ok(bad.into()), vec![], 0);
    }
    check(Ok(format!("0::/{}\n","a".repeat(4095)).into_bytes()), vec![], 0);
    check(Ok(b"0::/\n".to_vec()), vec![("".into(),Ok(b"5 4\n".to_vec()))], 2);

    // Expected ceilings are literal. An absent controller is neutral.
    // The first hard error terminates the trace, including at the root.
    let states = [(Err(2),9), (Ok(b"max 100\n".to_vec()),9),
                  (Ok(b"1000 100\n".to_vec()),9), (Ok(b"301 100\n".to_vec()),4),
                  (Ok(b"80 100\n".to_vec()),1), (Ok(b"1 0\n".to_vec()),0),
                  (Err(13),0), (Err(5),0), (Err(27),0)];
    let groups = ["/one/a b/.ok", "/one/a b", "/one", ""];
    let total = states.len().pow(groups.len() as u32);
    for mut code in 0..total {
        let mut files = Vec::new();
        let mut answer = 9;
        for group in groups {
            let (input, ceiling) = &states[code%states.len()];
            files.push((group.into(),input.clone()));
            answer = answer.min(*ceiling);
            if answer==0 { break; }
            code /= states.len();
        }
        check(Ok(b"5:devices:/legacy\n0::/one/a b/.ok\n".to_vec()),files,answer);
    }
    // Longest path with one-byte names for which the entire file name
    // plus a trailing NUL fits in 4096 bytes on these Linux targets.
    let path = "/x".repeat(2036);
    assert_eq!(format!("/sys/fs/cgroup{path}/cpu.max").len(),4094);
    let files = (0..=2036).rev().map(|n| ("/x".repeat(n),Err(2))).collect();
    check(Ok(format!("0::{path}\n").into_bytes()),files,9);
    println!("{total} four-level combinations and 17 boundary cases");
}
'''


if __name__=='__main__':
    main()
