//! Load the programs, trace one command, print its raw events.
//! Usage (root): cargo run -p rfs-ebpf --example probe -- /bin/cat /etc/hostname
use std::ffi::CString;

use nix::unistd::{fork, ForkResult};
use rfs_ebpf::{classes, Collector, Events};

fn main() -> anyhow::Result<()> {
    env_logger::init();
    let c = Collector::load(&classes())?;
    let mut s = c.local()?;
    let argv: Vec<CString> = std::env::args().skip(1).map(|a| CString::new(a).unwrap()).collect();
    let mut argv_p: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argv_p.push(std::ptr::null());
    let (rd, wr) = nix::unistd::pipe()?;
    let child = match unsafe { fork() }? {
        ForkResult::Child => unsafe {
            let mut b = [0u8; 1];
            libc::read(std::os::fd::AsRawFd::as_raw_fd(&rd), b.as_mut_ptr() as *mut _, 1);
            libc::execv(argv_p[0], argv_p.as_ptr());
            libc::_exit(127);
        },
        ForkResult::Parent { child } => child,
    };
    s.track(child.as_raw())?;
    nix::unistd::write(&wr, b"x")?;
    nix::sys::wait::waitpid(child, None)?;
    for e in s.sync()? {
        println!("{e:?}");
    }
    println!("lost: {}", s.lost());
    Ok(())
}
