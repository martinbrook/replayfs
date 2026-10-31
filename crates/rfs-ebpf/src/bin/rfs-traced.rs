//! The replayfs M2 trace daemon. Run as root (CAP_BPF + CAP_PERFMON + CAP_SYS_ADMIN);
//! `rfs-exec` with `RFS_TRACER=ebpf` connects to it.
//!
//! Usage: rfs-traced [--socket PATH] [--mode OCTAL]
//!   --socket  default /run/rfs-traced.sock
//!   --mode    socket permissions, default 0666 (sessions can only trace the
//!             caller's own children, see remote.rs)

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use rfs_ebpf::{classes, remote, Collector};

fn main() -> Result<()> {
    let mut socket = PathBuf::from(remote::DEFAULT_SOCKET);
    let mut mode = 0o666;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--socket" => socket = args.next().context("--socket PATH")?.into(),
            "--mode" => mode = u32::from_str_radix(&args.next().context("--mode OCTAL")?, 8)?,
            other => bail!("unknown argument {other}"),
        }
    }
    let collector: &'static Collector = Box::leak(Box::new(Collector::load(&classes())?));
    remote::serve(collector, &socket, mode)
}
