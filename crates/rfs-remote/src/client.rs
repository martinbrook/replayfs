//! REAPI client for the shared cache (docs/m6-design.md S1).
//!
//! Every request names the BLAKE3 digest function, so the local CAS key of a
//! blob is also its key in Buildbarn and nothing is rehashed.

use std::collections::HashSet;
use std::io::Read as _;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use rfs_store::cas::Cas;
use rfs_store::Digest;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt;
use tonic::transport::{Channel, Endpoint};
use tonic::Code;

use crate::proto::bs::byte_stream_client::ByteStreamClient;
use crate::proto::bs::{ReadRequest, WriteRequest};
use crate::proto::re::action_cache_client::ActionCacheClient;
use crate::proto::re::batch_update_blobs_request::Request as UpdateReq;
use crate::proto::re::capabilities_client::CapabilitiesClient;
use crate::proto::re::content_addressable_storage_client::ContentAddressableStorageClient;
use crate::proto::re::{
    self, ActionResult, BatchReadBlobsRequest, BatchUpdateBlobsRequest, FindMissingBlobsRequest,
    GetActionResultRequest, GetCapabilitiesRequest, UpdateActionResultRequest,
};

pub const BLAKE3: i32 = re::digest_function::Value::Blake3 as i32;

/// Largest gRPC message we send or accept (bb-storage is configured with
/// 16 MiB, docs/buildbarn.md).
const MAX_MSG: usize = 16 << 20;
/// Batch RPCs carry at most this many blob bytes; bigger blobs go through
/// ByteStream. Below the REAPI default of 4 MiB.
const DEFAULT_BATCH: u64 = 3 << 20;
/// ByteStream chunk size.
const CHUNK: usize = 1 << 20;
/// Digests per FindMissingBlobs request.
const FIND_CHUNK: usize = 10_000;
const UNARY_TIMEOUT: Duration = Duration::from_secs(60);
/// A stream that makes no progress for this long fails.
const STREAM_IDLE: Duration = Duration::from_secs(120);

/// A blob reference: content digest and size (REAPI digests carry both).
pub type Blob = (Digest, u64);

pub fn rdigest(d: &Digest, size: u64) -> re::Digest {
    re::Digest {
        hash: d.to_hex(),
        size_bytes: size as i64,
    }
}

pub fn from_rdigest(d: &re::Digest) -> Option<Blob> {
    Some((Digest::from_hex(&d.hash)?, u64::try_from(d.size_bytes).ok()?))
}

pub fn empty_digest() -> Digest {
    Digest::of(b"")
}

#[derive(Clone)]
pub struct Remote {
    ch: Channel,
    instance: String,
    batch: u64,
}

fn status(e: tonic::Status, what: &str) -> anyhow::Error {
    anyhow::anyhow!("{what}: {} ({})", e.message(), e.code())
}

async fn unary<T>(what: &str, f: impl std::future::Future<Output = Result<T, tonic::Status>>) -> Result<T> {
    match tokio::time::timeout(UNARY_TIMEOUT, f).await {
        Ok(r) => r.map_err(|e| status(e, what)),
        Err(_) => bail!("{what}: timed out"),
    }
}

impl Remote {
    /// `endpoint` is `grpc://host:port` (as in docs/buildbarn.md) or
    /// `http://host:port`. The channel connects lazily and reconnects by
    /// itself; [`Remote::check`] verifies the server.
    pub fn new(endpoint: &str, instance: &str) -> Result<Remote> {
        let uri = match endpoint.strip_prefix("grpc://") {
            Some(rest) => format!("http://{rest}"),
            None => endpoint.to_owned(),
        };
        let ch = Endpoint::from_shared(uri)
            .context("bad endpoint")?
            .connect_timeout(Duration::from_secs(5))
            .tcp_nodelay(true)
            // Large ByteStream uploads stall on the 64 KiB HTTP/2 default window.
            .initial_stream_window_size(Some(16 << 20))
            .initial_connection_window_size(Some(64 << 20))
            .http2_keep_alive_interval(Duration::from_secs(30))
            .connect_lazy();
        Ok(Remote {
            ch,
            instance: instance.to_owned(),
            batch: DEFAULT_BATCH,
        })
    }

    /// GetCapabilities: the server must offer BLAKE3. Also picks the batch
    /// size limit.
    pub async fn check(&mut self) -> Result<String> {
        let mut c = CapabilitiesClient::new(self.ch.clone());
        let caps = unary(
            "GetCapabilities",
            c.get_capabilities(GetCapabilitiesRequest {
                instance_name: self.instance.clone(),
            }),
        )
        .await?
        .into_inner();
        let cc = caps.cache_capabilities.unwrap_or_default();
        if !cc.digest_functions.contains(&BLAKE3) {
            bail!(
                "server does not offer the BLAKE3 digest function ({:?})",
                cc.digest_functions
            );
        }
        if cc.max_batch_total_size_bytes > 0 {
            // Leave room for the request's own framing.
            self.batch = self
                .batch
                .min((cc.max_batch_total_size_bytes as u64).saturating_sub(64 << 10));
        }
        Ok(format!(
            "digest_functions={:?} max_batch_total_size_bytes={}",
            cc.digest_functions, cc.max_batch_total_size_bytes
        ))
    }

    fn cas(&self) -> ContentAddressableStorageClient<Channel> {
        ContentAddressableStorageClient::new(self.ch.clone())
            .max_decoding_message_size(MAX_MSG)
            .max_encoding_message_size(MAX_MSG)
    }

    fn ac(&self) -> ActionCacheClient<Channel> {
        ActionCacheClient::new(self.ch.clone())
            .max_decoding_message_size(MAX_MSG)
            .max_encoding_message_size(MAX_MSG)
    }

    fn bs(&self) -> ByteStreamClient<Channel> {
        ByteStreamClient::new(self.ch.clone())
            .max_decoding_message_size(MAX_MSG)
            .max_encoding_message_size(MAX_MSG)
    }

    fn prefix(&self) -> String {
        if self.instance.is_empty() {
            String::new()
        } else {
            format!("{}/", self.instance)
        }
    }

    /// The subset of `blobs` the server does not have. The empty blob is
    /// never reported missing.
    pub async fn find_missing(&self, blobs: &[Blob]) -> Result<HashSet<Digest>> {
        let mut missing = HashSet::new();
        let want: Vec<&Blob> = blobs.iter().filter(|(_, s)| *s > 0).collect();
        for chunk in want.chunks(FIND_CHUNK) {
            let r = unary(
                "FindMissingBlobs",
                self.cas().find_missing_blobs(FindMissingBlobsRequest {
                    instance_name: self.instance.clone(),
                    blob_digests: chunk.iter().map(|(d, s)| rdigest(d, *s)).collect(),
                    digest_function: BLAKE3,
                }),
            )
            .await?
            .into_inner();
            for d in r.missing_blob_digests {
                if let Some((d, _)) = from_rdigest(&d) {
                    missing.insert(d);
                }
            }
        }
        Ok(missing)
    }

    /// Upload in-memory blobs (records, the synthetic Action/Command).
    pub async fn upload_bytes(&self, items: Vec<(Digest, Vec<u8>)>) -> Result<u64> {
        let mut total = 0;
        let mut batch: Vec<UpdateReq> = Vec::new();
        let mut size = 0u64;
        for (d, data) in items {
            let n = data.len() as u64;
            total += n;
            if n > self.batch {
                self.write_stream(d, n, Box::new(std::io::Cursor::new(data))).await?;
                continue;
            }
            if size + n > self.batch {
                self.batch_update(std::mem::take(&mut batch)).await?;
                size = 0;
            }
            size += n;
            batch.push(UpdateReq {
                digest: Some(rdigest(&d, n)),
                data,
            });
        }
        if !batch.is_empty() {
            self.batch_update(batch).await?;
        }
        Ok(total)
    }

    /// Upload blobs from the local CAS.
    pub async fn upload_from_cas(&self, cas: &Cas, blobs: &[Blob]) -> Result<u64> {
        let mut total = 0;
        let mut batch: Vec<UpdateReq> = Vec::new();
        let mut size = 0u64;
        for &(d, n) in blobs {
            total += n;
            if n > self.batch {
                let f = std::fs::File::open(cas.path(&d)).with_context(|| format!("blob {}", d.to_hex()))?;
                self.write_stream(d, n, Box::new(f)).await?;
                continue;
            }
            if size + n > self.batch {
                self.batch_update(std::mem::take(&mut batch)).await?;
                size = 0;
            }
            let data = cas.read(&d).with_context(|| format!("blob {}", d.to_hex()))?;
            if data.len() as u64 != n {
                bail!("blob {} changed size", d.to_hex());
            }
            size += n;
            batch.push(UpdateReq {
                digest: Some(rdigest(&d, n)),
                data,
            });
        }
        if !batch.is_empty() {
            self.batch_update(batch).await?;
        }
        Ok(total)
    }

    async fn batch_update(&self, reqs: Vec<UpdateReq>) -> Result<()> {
        let r = unary(
            "BatchUpdateBlobs",
            self.cas().batch_update_blobs(BatchUpdateBlobsRequest {
                instance_name: self.instance.clone(),
                requests: reqs,
                digest_function: BLAKE3,
            }),
        )
        .await?
        .into_inner();
        for x in r.responses {
            if let Some(s) = x.status.filter(|s| s.code != 0) {
                bail!(
                    "BatchUpdateBlobs {}: {} (code {})",
                    x.digest.map(|d| d.hash).unwrap_or_default(),
                    s.message,
                    s.code
                );
            }
        }
        Ok(())
    }

    async fn write_stream(&self, d: Digest, n: u64, mut src: Box<dyn std::io::Read + Send>) -> Result<()> {
        let name = format!("{}uploads/{}/blobs/blake3/{}/{n}", self.prefix(), uuid4(), d.to_hex());
        let (tx, rx) = mpsc::channel::<WriteRequest>(4);
        let reader = tokio::task::spawn_blocking(move || -> Result<()> {
            let mut off = 0u64;
            let mut first = true;
            loop {
                let mut buf = vec![0u8; CHUNK];
                let mut got = 0;
                while got < CHUNK {
                    let k = src.read(&mut buf[got..])?;
                    if k == 0 {
                        break;
                    }
                    got += k;
                }
                buf.truncate(got);
                if got == 0 {
                    bail!("blob {} is shorter than {n} bytes", d.to_hex());
                }
                let last = off + got as u64 >= n;
                let req = WriteRequest {
                    resource_name: if first { name.clone() } else { String::new() },
                    write_offset: off as i64,
                    finish_write: last,
                    data: buf,
                };
                first = false;
                off += got as u64;
                if tx.blocking_send(req).is_err() {
                    return Ok(());
                }
                if last {
                    return Ok(());
                }
            }
        });
        let resp = tokio::time::timeout(
            Duration::from_secs(600) + Duration::from_secs(n / (10 << 20)),
            self.bs().write(ReceiverStream::new(rx)),
        )
        .await;
        reader.await??;
        let resp = match resp {
            Ok(r) => r.map_err(|e| status(e, "ByteStream.Write"))?.into_inner(),
            Err(_) => bail!("ByteStream.Write {}: timed out", d.to_hex()),
        };
        // A server may report the full size early when it already has the blob.
        if resp.committed_size != n as i64 {
            bail!(
                "ByteStream.Write {}: committed {} of {n}",
                d.to_hex(),
                resp.committed_size
            );
        }
        Ok(())
    }

    /// Read small blobs into memory (BatchReadBlobs). Every returned blob is
    /// checked against its digest; a missing or corrupt one is an error.
    pub async fn read_small(&self, blobs: &[Blob]) -> Result<Vec<(Digest, Vec<u8>)>> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < blobs.len() {
            let mut size = 0;
            let mut j = i;
            while j < blobs.len() && (j == i || size + blobs[j].1 <= self.batch) {
                size += blobs[j].1;
                j += 1;
            }
            let r = unary(
                "BatchReadBlobs",
                self.cas().batch_read_blobs(BatchReadBlobsRequest {
                    instance_name: self.instance.clone(),
                    digests: blobs[i..j].iter().map(|(d, s)| rdigest(d, *s)).collect(),
                    digest_function: BLAKE3,
                }),
            )
            .await?
            .into_inner();
            for x in r.responses {
                let hash = x.digest.as_ref().map(|d| d.hash.clone()).unwrap_or_default();
                if let Some(s) = x.status.filter(|s| s.code != 0) {
                    bail!("BatchReadBlobs {hash}: {} (code {})", s.message, s.code);
                }
                let d = Digest::from_hex(&hash).context("bad digest in BatchReadBlobs")?;
                if Digest::of(&x.data) != d {
                    bail!("BatchReadBlobs {hash}: content does not match its digest");
                }
                out.push((d, x.data));
            }
            i = j;
        }
        if out.len() != blobs.len() {
            bail!("BatchReadBlobs returned {} of {} blobs", out.len(), blobs.len());
        }
        Ok(out)
    }

    /// Fetch blobs into the local CAS, each checked against its digest
    /// before it is committed. Returns bytes transferred.
    pub async fn fetch_into(&self, cas: &Cas, blobs: &[Blob]) -> Result<u64> {
        let mut small = Vec::new();
        let mut total = 0;
        for &(d, n) in blobs {
            if cas.contains(&d) {
                continue;
            }
            if n == 0 {
                cas.put_verified(b"", &d)?;
            } else if n > self.batch {
                self.read_stream(cas, d, n).await?;
                total += n;
            } else {
                small.push((d, n));
            }
        }
        for (d, data) in self.read_small(&small).await? {
            total += data.len() as u64;
            cas.put_verified(&data, &d)?;
        }
        Ok(total)
    }

    async fn read_stream(&self, cas: &Cas, d: Digest, n: u64) -> Result<()> {
        let name = format!("{}blobs/blake3/{}/{n}", self.prefix(), d.to_hex());
        let mut s = unary(
            "ByteStream.Read",
            self.bs().read(ReadRequest {
                resource_name: name,
                read_offset: 0,
                read_limit: 0,
            }),
        )
        .await?
        .into_inner();
        let mut w = cas.writer(d)?;
        loop {
            match tokio::time::timeout(STREAM_IDLE, s.next()).await {
                Err(_) => bail!("ByteStream.Read {}: stalled", d.to_hex()),
                Ok(None) => break,
                Ok(Some(m)) => w.write(&m.map_err(|e| status(e, "ByteStream.Read"))?.data)?,
            }
        }
        w.finish().with_context(|| format!("ByteStream.Read {}", d.to_hex()))
    }

    /// GetActionResult. `None` when the server has no (complete) entry.
    pub async fn get_ac(&self, action: &re::Digest) -> Result<Option<ActionResult>> {
        let r = tokio::time::timeout(
            UNARY_TIMEOUT,
            self.ac().get_action_result(GetActionResultRequest {
                instance_name: self.instance.clone(),
                action_digest: Some(action.clone()),
                inline_stdout: false,
                inline_stderr: false,
                digest_function: BLAKE3,
            }),
        )
        .await;
        match r {
            Err(_) => bail!("GetActionResult: timed out"),
            Ok(Ok(r)) => Ok(Some(r.into_inner())),
            Ok(Err(e)) if e.code() == Code::NotFound => Ok(None),
            Ok(Err(e)) => Err(status(e, "GetActionResult")),
        }
    }

    pub async fn update_ac(&self, action: &re::Digest, result: ActionResult) -> Result<()> {
        unary(
            "UpdateActionResult",
            self.ac().update_action_result(UpdateActionResultRequest {
                instance_name: self.instance.clone(),
                action_digest: Some(action.clone()),
                action_result: Some(result),
                digest_function: BLAKE3,
            }),
        )
        .await?;
        Ok(())
    }
}

/// A random UUID v4 for ByteStream upload names.
fn uuid4() -> String {
    let mut b = [0u8; 16];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_err()
    {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        b = (t ^ ((std::process::id() as u128) << 64)).to_le_bytes();
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}
