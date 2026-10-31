//! `rfs-traced`: one root daemon holds the BPF programs; each traced action
//! (an unprivileged `rfs-exec`) talks to it over a unix socket.
//!
//! One connection is one action. Client to daemon, one line each:
//!
//! ```text
//! TRACK <pid>      start tracing <pid>; it must be the caller's child, same uid
//! SYNC <seq>       answer with a barrier once every committed record is sent
//! ```
//!
//! Daemon to client, frames of `[u32 kind][u32 len][payload]`:
//! `1` raw ring record, `2` barrier `{u64 seq, u64 lost}`, `3` reply line
//! (`OK <flags>` / `ERR <message>`). The first frame is a reply carrying the
//! collector's flags. Closing the connection ends the session.

use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};

use crate::{events, Collector, Event, Events, Session};

pub const DEFAULT_SOCKET: &str = "/run/rfs-traced.sock";

const K_EVENT: u32 = 1;
const K_BARRIER: u32 = 2;
const K_REPLY: u32 = 3;
const FLAG_LOOKUP: u32 = 1;
const FLAG_EXEC: u32 = 2;

fn frame(w: &mut impl Write, kind: u32, payload: &[u8]) -> std::io::Result<()> {
    let mut b = Vec::with_capacity(8 + payload.len());
    b.extend_from_slice(&kind.to_ne_bytes());
    b.extend_from_slice(&(payload.len() as u32).to_ne_bytes());
    b.extend_from_slice(payload);
    w.write_all(&b)
}

// ---------------------------------------------------------------- daemon

/// Serve until the listener fails. Each connection gets its own thread.
pub fn serve(collector: &'static Collector, socket: &Path, mode: u32) -> Result<()> {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).with_context(|| format!("binding {}", socket.display()))?;
    std::fs::set_permissions(socket, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
    eprintln!(
        "rfs-traced: listening on {} (lookup facts: {}, exec facts: {})",
        socket.display(),
        collector.has_lookup_facts(),
        collector.has_exec_facts()
    );
    for conn in listener.incoming() {
        let conn = match conn {
            Ok(c) => c,
            Err(e) => {
                eprintln!("rfs-traced: accept: {e}");
                continue;
            }
        };
        std::thread::spawn(move || {
            if let Err(e) = client(collector, conn) {
                eprintln!("rfs-traced: session ended: {e:#}");
            }
        });
    }
    Ok(())
}

fn peer(conn: &UnixStream) -> Result<(i32, u32)> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            conn.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if r != 0 {
        bail!("SO_PEERCRED: {}", std::io::Error::last_os_error());
    }
    Ok((cred.pid, cred.uid))
}

/// (ppid, uid) of `pid`.
fn parent_and_uid(pid: i32) -> Result<(i32, u32)> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
    let field = |name: &str| -> Option<&str> { status.lines().find_map(|l| l.strip_prefix(name)).map(str::trim) };
    let ppid = field("PPid:").and_then(|v| v.parse().ok()).context("PPid")?;
    let uid = field("Uid:")
        .and_then(|v| v.split_whitespace().next())
        .and_then(|v| v.parse().ok())
        .context("Uid")?;
    Ok((ppid, uid))
}

fn client(collector: &'static Collector, conn: UnixStream) -> Result<()> {
    let (peer_pid, peer_uid) = peer(&conn)?;
    let mut session = collector.session()?;
    let mut out = conn.try_clone()?;
    let mut flags = 0;
    if collector.has_lookup_facts() {
        flags |= FLAG_LOOKUP;
    }
    if collector.has_exec_facts() {
        flags |= FLAG_EXEC;
    }
    frame(&mut out, K_REPLY, format!("OK {flags}").as_bytes())?;
    // The socket stays blocking: a clone shares the file description, so a
    // non-blocking reader would make `out` fail with EAGAIN as soon as a
    // burst of records fills the send buffer. Commands are read with
    // MSG_DONTWAIT instead, and writes block until the client catches up.
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let mut fds = [
            libc::pollfd {
                fd: conn.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: session.wake_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        unsafe { libc::poll(fds.as_mut_ptr(), 2, 1000) };
        // One write for the whole batch.
        let mut b = Vec::new();
        for r in session.take_raw() {
            frame(&mut b, K_EVENT, &r)?;
        }
        out.write_all(&b)?;
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
            continue;
        }
        loop {
            let n = unsafe {
                libc::recv(
                    conn.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n == 0 {
                return Ok(()); // client gone: session drops, untracks
            }
            if n < 0 {
                let e = std::io::Error::last_os_error();
                match e.kind() {
                    std::io::ErrorKind::WouldBlock => break,
                    std::io::ErrorKind::Interrupted => continue,
                    _ => return Err(e.into()),
                }
            }
            pending.extend_from_slice(&buf[..n as usize]);
            while let Some(i) = pending.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = pending.drain(..=i).collect();
                let line = String::from_utf8_lossy(&line[..i]);
                command(collector, &mut session, &mut out, line.trim(), peer_pid, peer_uid)?;
            }
        }
    }
}

fn command(
    _c: &Collector,
    session: &mut Session,
    out: &mut UnixStream,
    line: &str,
    peer_pid: i32,
    peer_uid: u32,
) -> Result<()> {
    let (cmd, arg) = line.split_once(' ').unwrap_or((line, ""));
    match cmd {
        "TRACK" => {
            let pid: i32 = arg.parse().context("TRACK pid")?;
            let reply = match parent_and_uid(pid) {
                Ok((ppid, uid)) if ppid == peer_pid && (uid == peer_uid || peer_uid == 0) => match session.track(pid) {
                    Ok(()) => "OK".to_string(),
                    Err(e) => format!("ERR {e:#}"),
                },
                Ok(_) => format!("ERR {pid} is not a child of {peer_pid} with uid {peer_uid}"),
                Err(e) => format!("ERR {pid}: {e:#}"),
            };
            frame(out, K_REPLY, reply.as_bytes())?;
        }
        "SYNC" => {
            let seq: u64 = arg.parse().context("SYNC seq")?;
            for r in session.sync_raw()? {
                frame(out, K_EVENT, &r)?;
            }
            let mut b = seq.to_ne_bytes().to_vec();
            b.extend_from_slice(&session.lost().to_ne_bytes());
            frame(out, K_BARRIER, &b)?;
        }
        other => bail!("unknown command {other:?}"),
    }
    Ok(())
}

// ---------------------------------------------------------------- client

/// An action's event stream through `rfs-traced`.
pub struct Remote {
    conn: UnixStream,
    /// Bytes read but not yet a whole frame.
    pending: Vec<u8>,
    seq: u64,
    lost: u64,
    flags: u32,
}

enum Frame {
    Event(Vec<u8>),
    Barrier(u64, u64),
    Reply(String),
}

impl Remote {
    pub fn connect(socket: &Path) -> Result<Remote> {
        let conn =
            UnixStream::connect(socket).with_context(|| format!("connecting to rfs-traced at {}", socket.display()))?;
        let mut r = Remote {
            conn,
            pending: Vec::new(),
            seq: 0,
            lost: 0,
            flags: 0,
        };
        match r.next_frame(true)? {
            Some(Frame::Reply(s)) if s.starts_with("OK") => {
                r.flags = s[2..].trim().parse().unwrap_or(0);
            }
            _ => bail!("rfs-traced: unexpected greeting"),
        }
        Ok(r)
    }

    /// One frame; `block`: wait for it, else `None` if none is complete.
    fn next_frame(&mut self, block: bool) -> Result<Option<Frame>> {
        loop {
            if self.pending.len() >= 8 {
                let kind = u32::from_ne_bytes(self.pending[0..4].try_into().unwrap());
                let len = u32::from_ne_bytes(self.pending[4..8].try_into().unwrap()) as usize;
                if self.pending.len() >= 8 + len {
                    let payload: Vec<u8> = self.pending[8..8 + len].to_vec();
                    self.pending.drain(..8 + len);
                    return Ok(Some(match kind {
                        K_EVENT => Frame::Event(payload),
                        K_BARRIER if len == 16 => Frame::Barrier(
                            u64::from_ne_bytes(payload[0..8].try_into().unwrap()),
                            u64::from_ne_bytes(payload[8..16].try_into().unwrap()),
                        ),
                        K_REPLY => Frame::Reply(String::from_utf8_lossy(&payload).into_owned()),
                        _ => bail!("rfs-traced: bad frame kind {kind}"),
                    }));
                }
            }
            self.conn.set_nonblocking(!block)?;
            let mut buf = vec![0u8; 1 << 16];
            match self.conn.read(&mut buf) {
                Ok(0) => bail!("rfs-traced closed the connection"),
                Ok(n) => self.pending.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn send(&mut self, line: &str) -> Result<()> {
        self.conn.set_nonblocking(false)?;
        self.conn.write_all(format!("{line}\n").as_bytes())?;
        Ok(())
    }
}

impl Events for Remote {
    fn track(&mut self, tgid: i32) -> Result<()> {
        self.send(&format!("TRACK {tgid}"))?;
        // No events can precede the reply: nothing is tracked yet.
        match self.next_frame(true)? {
            Some(Frame::Reply(s)) if s == "OK" => Ok(()),
            Some(Frame::Reply(s)) => Err(anyhow!("rfs-traced: {s}")),
            _ => bail!("rfs-traced: unexpected frame"),
        }
    }

    fn wake_fd(&self) -> RawFd {
        self.conn.as_raw_fd()
    }

    fn take(&mut self) -> Result<Vec<Event>> {
        let mut out = Vec::new();
        while let Some(f) = self.next_frame(false)? {
            if let Frame::Event(r) = f {
                out.extend(events::parse(&r));
            }
        }
        Ok(out)
    }

    fn sync(&mut self) -> Result<Vec<Event>> {
        self.seq += 1;
        let seq = self.seq;
        self.send(&format!("SYNC {seq}"))?;
        let mut out = Vec::new();
        loop {
            match self.next_frame(true)? {
                Some(Frame::Event(r)) => out.extend(events::parse(&r)),
                Some(Frame::Barrier(s, lost)) if s == seq => {
                    self.lost = lost;
                    return Ok(out);
                }
                _ => {}
            }
        }
    }

    fn lost(&mut self) -> u64 {
        self.lost
    }

    fn lookup_facts(&self) -> bool {
        self.flags & FLAG_LOOKUP != 0
    }
}
