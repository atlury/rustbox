// SPDX-License-Identifier: GPL-3.0-or-later
use super::{options, stream, write_fd};
use alloc::{collections::VecDeque, string::String, vec, vec::Vec};

struct Item<'a> {
    name: &'a [u8],
    count: usize,
    printed: bool,
    successors: Vec<usize>,
}

pub(super) fn run(args: &[&[u8]]) -> Result<(), String> {
    let opt = options(args, &[], false, b"")?;
    if opt.info(b"tsort [FILE]\n")? {
        return Ok(());
    }
    let path = match opt.operands.as_slice() {
        [] => b"-",
        [name] => *name,
        _ => return Err("tsort: extra operand".into()),
    };
    let files = stream::confine(&[path])?;
    let reader = files[0].open()?;
    let mut data = Vec::new();
    let mut buf = [0; 16384];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        data.try_reserve(n)
            .map_err(|_| "tsort: input exceeds available memory")?;
        data.extend_from_slice(&buf[..n]);
    }

    let mut ids: rustbox_core::fxhash::FxMap<&[u8], usize> = rustbox_core::fxhash::FxMap::new();
    let mut items = Vec::new();
    let mut previous: Option<usize> = None;
    for word in data
        .split(|b| matches!(b, b' ' | b'\t' | b'\n'))
        .filter(|w| !w.is_empty())
    {
        let id = *ids.get_or_insert_with(word, || {
            let id = items.len();
            items.push(Item {
                name: word,
                count: 0,
                printed: false,
                successors: Vec::new(),
            });
            id
        });
        if let Some(from) = previous.take() {
            if from != id {
                items[from].successors.push(id);
                items[id].count += 1;
            }
        } else {
            previous = Some(id);
        }
    }
    if previous.is_some() {
        return Err("tsort: odd number of tokens".into());
    }
    drop(ids);
    let mut inorder: Vec<usize> = (0..items.len()).collect();
    inorder.sort_unstable_by(|&a, &b| items[a].name.cmp(items[b].name));
    let mut n_strings = inorder.len();
    let mut output_lines = Vec::with_capacity(n_strings);
    let mut loop_groups = Vec::new();

    while n_strings > 0 {
        let mut queue: VecDeque<usize> = VecDeque::new();
        for &idx in &inorder {
            if items[idx].count == 0 && !items[idx].printed {
                queue.push_back(idx);
            }
        }

        while let Some(cur) = queue.pop_front() {
            output_lines.push(items[cur].name);
            items[cur].printed = true;
            n_strings -= 1;

            // Iterate in reverse Vec order because C prepends new successors to `j->top`.
            let sucs = core::mem::take(&mut items[cur].successors);
            for &suc in sucs.iter().rev() {
                items[suc].count -= 1;
                if items[suc].count == 0 {
                    queue.push_back(suc);
                }
            }
        }

        if n_strings > 0 {
            let mut cycle = Vec::new();
            let mut loop_head: Option<usize> = None;
            let mut qlink: Vec<Option<usize>> = vec![None; items.len()];

            'outer: loop {
                let mut progress_node = None;
                for &k in &inorder {
                    if items[k].count == 0 {
                        continue;
                    }
                    if loop_head.is_none() {
                        loop_head = Some(k);
                        progress_node = Some(k);
                    } else {
                        let target = loop_head.unwrap();
                        if let Some(pos) = items[k].successors.iter().rposition(|&s| s == target) {
                            if qlink[k].is_some() {
                                let mut cur_opt = loop_head;
                                while let Some(cur) = cur_opt {
                                    cycle.push(items[cur].name);
                                    if cur == k {
                                        let removed = items[k].successors.remove(pos);
                                        items[removed].count -= 1;
                                        break 'outer;
                                    }
                                    cur_opt = qlink[cur];
                                }
                                break 'outer;
                            } else {
                                qlink[k] = loop_head;
                                loop_head = Some(k);
                                progress_node = Some(k);
                            }
                        }
                    }
                }
                if progress_node.is_none() || loop_head.is_none() {
                    break;
                }
            }

            if !cycle.is_empty() {
                loop_groups.push(cycle);
            } else {
                return Err("tsort: inconsistent cycle".into());
            }
        }
    }

    let mut out = Vec::new();
    for word in output_lines {
        out.extend_from_slice(word);
        out.push(b'\n');
    }
    write_fd(1, &out)?;
    for cycle in &loop_groups {
        for b in [b"tsort: ".as_slice(), path, b": input contains a loop:\n"] {
            write_fd(2, b)?;
        }
        for word in cycle {
            for b in [b"tsort: ".as_slice(), word, b"\n"] {
                write_fd(2, b)?;
            }
        }
    }
    if !loop_groups.is_empty() {
        stream::exit(1);
    }
    Ok(())
}
