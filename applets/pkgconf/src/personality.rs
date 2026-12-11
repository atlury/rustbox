// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use core::fmt::Write;

pub(super) struct Personality {
    pub triplet: String,
    pub root: Option<String>,
    pub dirs: Vec<String>,
    pub includes: Vec<String>,
    pub libraries: Vec<String>,
    pub static_link: bool,
    pub pure: bool,
}

impl Personality {
    pub fn load(file: Option<&str>) -> Result<Self, String> {
        let arch = format!("/usr/lib/{TRIPLET}");
        let mut p = Self {
            triplet: "default".into(),
            root: None,
            dirs: Vec::new(),
            includes: Vec::new(),
            libraries: Vec::new(),
            static_link: false,
            pure: false,
        };
        let Some(file) = file else {
            p.dirs.extend(paths(&format!("/usr/local/lib/{TRIPLET}/pkgconfig:/usr/local/lib/pkgconfig:/usr/local/share/pkgconfig:{arch}/pkgconfig:/usr/lib/pkgconfig:/usr/share/pkgconfig")));
            p.includes.push("/usr/include".into());
            p.libraries.extend(paths(&format!(
                "/usr/lib:/lib:/usr/lib64:/lib64:{arch}:/lib/{TRIPLET}"
            )));
            return Ok(p);
        };
        for line in rustbox_sys::metadata::personality(file)?.lines() {
            let Some((key, value)) = line.split('#').next().unwrap_or("").split_once(':') else {
                continue;
            };
            let v = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "triplet" => p.triplet = v.into(),
                "sysrootdir" => p.root = Some(v.into()),
                "defaultsearchpaths" => p.dirs.extend(paths(v)),
                "systemincludepaths" => p.includes.extend(paths(v)),
                "systemlibrarypaths" => p.libraries.extend(paths(v)),
                "wantdefaultpure" | "wantdefaultstatic" => {
                    let yes =
                        v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes") || v == "1";
                    if key.trim().eq_ignore_ascii_case("wantdefaultpure") {
                        p.pure = yes;
                    } else {
                        p.static_link = yes;
                    }
                }
                _ => {}
            }
        }
        Ok(p)
    }

    pub fn dump(&self) -> String {
        let mut s = format!("Triplet: {}\n", self.triplet);
        if let Some(root) = &self.root {
            writeln!(s, "SysrootDir: {root}").unwrap();
        }
        for (key, paths) in [
            ("DefaultSearchPaths", &self.dirs),
            ("SystemIncludePaths", &self.includes),
            ("SystemLibraryPaths", &self.libraries),
        ] {
            write!(s, "{key}: ").unwrap();
            for path in paths {
                write!(s, "{path} ").unwrap();
            }
            s.push('\n');
        }
        s
    }
}
