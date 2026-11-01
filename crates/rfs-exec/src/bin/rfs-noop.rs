//! `rfs-noop` (M1+ dispatch profile): a stand-in for `rfs-exec` under
//! `NINJA_ACTION_WRAPPER` that runs nothing. It creates each `--out` as an
//! empty file (so restat edges and their dependents still run) and exits 0.
//! A build with it measures what Ninja and process spawning alone cost.
//!
//! Its outputs are empty files: never use them, and clean `out/` after
//! (coverage.sh's clean does). It touches no store.

use std::fs;
use std::path::Path;

fn main() {
    let mut it = std::env::args_os().skip(1);
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("--out") => {
                if let Some(p) = it.next() {
                    let p = Path::new(&p);
                    if let Some(d) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                        let _ = fs::create_dir_all(d);
                    }
                    let _ = fs::File::create(p);
                }
            }
            Some("--rule") | Some("--depfile") => {
                it.next();
            }
            Some("--") => break,
            _ => {}
        }
    }
}
