// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use core::fmt;

// Limit repeated metadata output before extending the allocation.
struct Output(String);
impl fmt::Write for Output {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if s.len() > (16 << 20) - self.0.len() {
            return Err(fmt::Error);
        }
        self.0.push_str(s);
        Ok(())
    }
}
fn graph_node(
    out: &mut Output,
    dot: bool,
    id: &str,
    version: Option<&str>,
    edges: &[Dep],
) -> fmt::Result {
    if dot {
        writeln!(out, "\"{id}\" [fontname=Sans fontsize=8]")?;
        for d in edges {
            writeln!(out, "\"{}\" -- \"{id}\" [fontname=Sans fontsize=8]", d.name)?;
        }
    } else {
        writeln!(out, "node '{id}' {{")?;
        if let Some(v) = version {
            writeln!(out, "    version = '{v}';")?;
        }
        for d in edges {
            write!(out, "    dependency '{}'", d.name)?;
            if let Some((op, v)) = &d.constraint {
                writeln!(
                    out,
                    " {{\n        comparator = '{op}';\n        version = '{v}';\n    }};"
                )?;
            } else {
                writeln!(out, ";")?;
            }
        }
        writeln!(out, "}};")?;
    }
    Ok(())
}

fn render_graph(
    out: &mut Output,
    dot: bool,
    roots: &[Dep],
    entries: &[Entry],
    order: &[Visit],
) -> fmt::Result {
    if dot {
        out.write_str("graph deptree {\nedge [color=blue len=7.5 fontname=Sans fontsize=8]\nnode [fontname=Sans fontsize=8]\n")?;
    }
    graph_node(out, dot, "virtual:world", None, roots)?;
    for v in order {
        let e = &entries[v.id];
        graph_node(
            out,
            dot,
            e.file.strip_suffix(".pc").unwrap_or(&e.file),
            Some(&e.package.version),
            &e.package.public,
        )?;
    }
    if dot {
        writeln!(out, "}}")?;
    }
    Ok(())
}

pub(super) fn simulation(roots: &[Dep], entries: &[Entry], order: &[Visit]) -> Result<(), String> {
    let mut out = Output(String::new());
    render_graph(&mut out, false, roots, entries, order)
        .map_err(|_| "package query output exceeds 16 MiB")?;
    write_fd(1, out.0.as_bytes())
}

#[derive(Clone, Copy, PartialEq)]
enum Report {
    Provides,
    Digraph,
    Version,
    Path,
    Variables,
    Variable,
    Requires,
    Private,
}

pub(super) fn inspection(
    o: &Options,
    g: &mut Graph<'_>,
    order: &[Visit],
    root: &str,
) -> Result<String, String> {
    let mut ids = Vec::new();
    for d in &o.roots {
        ids.push(g.resolve_from(d, None)?.0);
    }
    let mut out = Output(String::new());
    let mut render = || -> fmt::Result {
        use Report::*;
        for (report, enabled) in [
            (Provides, o.print_provides),
            (Digraph, o.digraph),
            (Version, o.version),
            (Path, o.path),
            (Variables, o.variables),
            (Variable, o.variable.is_some()),
            (Requires, o.requires),
            (Private, o.requires_private),
        ] {
            if !enabled {
                continue;
            }
            if report == Digraph {
                render_graph(&mut out, true, &o.roots, &g.entries, order)?;
                continue;
            }
            for (i, &id) in ids.iter().enumerate() {
                let e = &g.entries[id];
                let p = &e.package;
                match report {
                    Provides => {
                        for d in &p.provides {
                            writeln!(out, "{d}")?;
                        }
                        writeln!(
                            out,
                            "{} = {}",
                            e.file.strip_suffix(".pc").unwrap_or(&e.file),
                            p.version
                        )?;
                    }
                    Version => writeln!(out, "{}", p.version)?,
                    Path => {
                        if let Some(dir) = g.roots.get(e.dir) {
                            writeln!(out, "{}/{}", dir.trim_end_matches('/'), e.file)?;
                        }
                    }
                    Variables => {
                        for k in &p.var_names {
                            writeln!(out, "{k}")?;
                        }
                    }
                    Variable => {
                        if i != 0 {
                            out.write_char(' ')?;
                        }
                        if let Some(value) = o.variable.as_ref().and_then(|k| p.vars.get(k)) {
                            let value = rooted(value, root);
                            let value = if root.is_empty() {
                                value
                            } else {
                                normalize_path(value)
                            };
                            out.write_str(&value)?;
                        }
                    }
                    Requires => {
                        for d in &p.public {
                            writeln!(out, "{d}")?;
                        }
                    }
                    Private => {
                        for (d, _) in &p.private {
                            writeln!(out, "{d}")?;
                        }
                    }
                    Digraph => unreachable!(),
                }
            }
            if report == Variable {
                writeln!(out)?;
            }
        }
        Ok(())
    };
    render().map_err(|_| "package query output exceeds 16 MiB")?;
    Ok(out.0)
}
