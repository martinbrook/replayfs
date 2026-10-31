//! Debug front end: `rfs-trace [--] cmd args...` prints the trace as JSON.
//! Useful for comparing against `strace -f -e trace=%file`.

use std::path::PathBuf;

use anyhow::{Context, Result};
use rfs_store::hashcache::HashCache;

fn main() -> Result<()> {
    let mut argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if argv.first().is_some_and(|a| a == "--") {
        argv.remove(0);
    }
    anyhow::ensure!(!argv.is_empty(), "usage: rfs-trace [--] cmd args...");
    // No PATH search in the tracer: resolve argv[0] here.
    let prog = PathBuf::from(&argv[0]);
    if prog.components().count() == 1 {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let found = std::env::split_paths(&path)
            .map(|d| d.join(&prog))
            .find(|p| p.is_file())
            .with_context(|| format!("{} not found in PATH", prog.display()))?;
        argv[0] = found.into_os_string();
    }
    let cmd = rfs_trace::Command {
        argv,
        env: std::env::vars_os().collect(),
        cwd: std::env::current_dir()?,
        stdout: None,
        stderr: None,
    };
    let trace = rfs_trace::trace_with(rfs_trace::Backend::from_env()?, &cmd, &HashCache::disabled())?;
    println!("{}", serde_json::to_string_pretty(&trace)?);
    Ok(())
}
