//! M6: client side of the `rfs-remote` daemon's Unix-socket protocol
//! (docs/m6-design.md S3). Kept here, std-only, so `rfs-exec` talks to the
//! shared cache without linking a gRPC stack.
//!
//! One request per connection: a single JSON line in, a single JSON line
//! out. Every error (no daemon, timeout, cache down) is returned to the
//! caller, which treats it as a miss.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;

#[derive(Clone, Debug)]
pub struct RemoteClient {
    pub socket: PathBuf,
}

impl RemoteClient {
    /// `$RFS_REMOTE` (the daemon's socket), if set and not empty.
    pub fn from_env() -> Option<RemoteClient> {
        let s = std::env::var_os("RFS_REMOTE").filter(|s| !s.is_empty())?;
        Some(RemoteClient { socket: s.into() })
    }

    pub fn call(&self, req: &Value, timeout: Duration) -> io::Result<Value> {
        let mut s = UnixStream::connect(&self.socket)?;
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))?;
        let mut line = serde_json::to_vec(req)?;
        line.push(b'\n');
        s.write_all(&line)?;
        let mut out = String::new();
        BufReader::new(s).read_line(&mut out)?;
        let v: Value = serde_json::from_str(&out).map_err(io::Error::other)?;
        match v.get("error") {
            Some(e) => Err(io::Error::other(e.to_string())),
            None => Ok(v),
        }
    }
}
