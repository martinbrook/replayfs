//! In-memory REAPI cache for tests (the cloud sandbox can't pull the
//! bb-storage image; CI tests against the real one too). It does what
//! replayfs relies on from bb-storage: BLAKE3, ByteStream, and an AC that
//! only returns entries whose output blobs are all in the CAS. It does not
//! check that uploaded bytes match their digest, so tests can plant corrupt
//! blobs.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

use crate::client::BLAKE3;
use crate::proto::bs::byte_stream_server::{ByteStream, ByteStreamServer};
use crate::proto::bs::{ReadRequest, ReadResponse, WriteRequest, WriteResponse};
use crate::proto::google::rpc;
use crate::proto::re::action_cache_server::{ActionCache, ActionCacheServer};
use crate::proto::re::capabilities_server::{Capabilities, CapabilitiesServer};
use crate::proto::re::content_addressable_storage_server::{
    ContentAddressableStorage, ContentAddressableStorageServer,
};
use crate::proto::re::{self, *};

#[derive(Default)]
pub struct Inner {
    pub cas: HashMap<String, Vec<u8>>,
    pub ac: HashMap<String, ActionResult>,
}

#[derive(Clone, Default)]
pub struct Fake(pub Arc<Mutex<Inner>>);

impl Fake {
    pub fn evict(&self, hex: &str) -> bool {
        self.0.lock().unwrap().cas.remove(hex).is_some()
    }

    pub fn corrupt(&self, hex: &str) -> bool {
        match self.0.lock().unwrap().cas.get_mut(hex) {
            Some(b) if !b.is_empty() => {
                b[0] ^= 0xff;
                true
            }
            _ => false,
        }
    }

    pub fn ac_len(&self) -> usize {
        self.0.lock().unwrap().ac.len()
    }

    pub fn cas_len(&self) -> usize {
        self.0.lock().unwrap().cas.len()
    }

    /// Serve on `addr` (port 0 = any); returns the bound address.
    pub async fn serve(self, addr: SocketAddr) -> std::io::Result<SocketAddr> {
        let l = tokio::net::TcpListener::bind(addr).await?;
        let bound = l.local_addr()?;
        let inc = tokio_stream::wrappers::TcpListenerStream::new(l);
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .initial_stream_window_size(Some(16 << 20))
                .initial_connection_window_size(Some(64 << 20))
                .add_service(ActionCacheServer::new(self.clone()))
                .add_service(
                    ContentAddressableStorageServer::new(self.clone())
                        .max_decoding_message_size(16 << 20)
                        .max_encoding_message_size(16 << 20),
                )
                .add_service(CapabilitiesServer::new(self.clone()))
                .add_service(ByteStreamServer::new(self.clone()))
                .serve_with_incoming(inc)
                .await;
        });
        Ok(bound)
    }
}

fn need_blake3(f: i32) -> Result<(), Status> {
    if f == BLAKE3 {
        Ok(())
    } else {
        Err(Status::invalid_argument("fake cache serves BLAKE3 only"))
    }
}

fn hash_of(d: &Option<re::Digest>) -> String {
    d.as_ref().map(|d| d.hash.clone()).unwrap_or_default()
}

#[tonic::async_trait]
impl ActionCache for Fake {
    async fn get_action_result(&self, r: Request<GetActionResultRequest>) -> Result<Response<ActionResult>, Status> {
        let r = r.into_inner();
        need_blake3(r.digest_function)?;
        let g = self.0.lock().unwrap();
        let res =
            g.ac.get(&hash_of(&r.action_digest))
                .cloned()
                .ok_or_else(|| Status::not_found("no entry"))?;
        // bb-storage completenessChecking.
        let complete = res.output_files.iter().all(|f| {
            f.digest
                .as_ref()
                .is_some_and(|d| d.size_bytes == 0 || g.cas.contains_key(&d.hash))
        });
        if !complete {
            return Err(Status::not_found("incomplete"));
        }
        Ok(Response::new(res))
    }

    async fn update_action_result(
        &self,
        r: Request<UpdateActionResultRequest>,
    ) -> Result<Response<ActionResult>, Status> {
        let r = r.into_inner();
        need_blake3(r.digest_function)?;
        let res = r.action_result.unwrap_or_default();
        self.0.lock().unwrap().ac.insert(hash_of(&r.action_digest), res.clone());
        Ok(Response::new(res))
    }
}

#[tonic::async_trait]
impl ContentAddressableStorage for Fake {
    async fn find_missing_blobs(
        &self,
        r: Request<FindMissingBlobsRequest>,
    ) -> Result<Response<FindMissingBlobsResponse>, Status> {
        let r = r.into_inner();
        need_blake3(r.digest_function)?;
        let g = self.0.lock().unwrap();
        Ok(Response::new(FindMissingBlobsResponse {
            missing_blob_digests: r
                .blob_digests
                .into_iter()
                .filter(|d| !g.cas.contains_key(&d.hash))
                .collect(),
        }))
    }

    async fn batch_update_blobs(
        &self,
        r: Request<BatchUpdateBlobsRequest>,
    ) -> Result<Response<BatchUpdateBlobsResponse>, Status> {
        let r = r.into_inner();
        need_blake3(r.digest_function)?;
        let mut g = self.0.lock().unwrap();
        let mut responses = Vec::new();
        for q in r.requests {
            let h = hash_of(&q.digest);
            g.cas.insert(h, q.data);
            responses.push(batch_update_blobs_response::Response {
                digest: q.digest,
                status: Some(rpc::Status::default()),
            });
        }
        Ok(Response::new(BatchUpdateBlobsResponse { responses }))
    }

    async fn batch_read_blobs(
        &self,
        r: Request<BatchReadBlobsRequest>,
    ) -> Result<Response<BatchReadBlobsResponse>, Status> {
        let r = r.into_inner();
        need_blake3(r.digest_function)?;
        let g = self.0.lock().unwrap();
        let responses = r
            .digests
            .into_iter()
            .map(|d| match g.cas.get(&d.hash) {
                Some(b) => batch_read_blobs_response::Response {
                    digest: Some(d),
                    data: b.clone(),
                    status: Some(rpc::Status::default()),
                },
                None => batch_read_blobs_response::Response {
                    digest: Some(d),
                    data: vec![],
                    status: Some(rpc::Status {
                        code: tonic::Code::NotFound as i32,
                        message: "not found".into(),
                    }),
                },
            })
            .collect();
        Ok(Response::new(BatchReadBlobsResponse { responses }))
    }
}

#[tonic::async_trait]
impl Capabilities for Fake {
    async fn get_capabilities(
        &self,
        _: Request<GetCapabilitiesRequest>,
    ) -> Result<Response<ServerCapabilities>, Status> {
        Ok(Response::new(ServerCapabilities {
            cache_capabilities: Some(CacheCapabilities {
                digest_functions: vec![re::digest_function::Value::Sha256 as i32, BLAKE3],
                max_batch_total_size_bytes: 4 << 20,
            }),
        }))
    }
}

/// `.../blobs/blake3/<hash>/<size>`: the hash.
fn resource_hash(name: &str) -> Result<String, Status> {
    let p: Vec<&str> = name.split('/').collect();
    let i = p
        .iter()
        .position(|x| *x == "blobs")
        .ok_or_else(|| Status::invalid_argument("bad resource name"))?;
    if p.get(i + 1) != Some(&"blake3") {
        return Err(Status::invalid_argument("fake cache serves BLAKE3 only"));
    }
    p.get(i + 2)
        .map(|s| s.to_string())
        .ok_or_else(|| Status::invalid_argument("bad resource name"))
}

type ReadStream = Pin<Box<dyn Stream<Item = Result<ReadResponse, Status>> + Send>>;

#[tonic::async_trait]
impl ByteStream for Fake {
    type ReadStream = ReadStream;

    async fn read(&self, r: Request<ReadRequest>) -> Result<Response<ReadStream>, Status> {
        let h = resource_hash(&r.get_ref().resource_name)?;
        let data = self
            .0
            .lock()
            .unwrap()
            .cas
            .get(&h)
            .cloned()
            .ok_or_else(|| Status::not_found("not found"))?;
        let chunks: Vec<Result<ReadResponse, Status>> = data
            .chunks(1 << 20)
            .map(|c| Ok(ReadResponse { data: c.to_vec() }))
            .collect();
        Ok(Response::new(Box::pin(tokio_stream::iter(chunks))))
    }

    async fn write(&self, r: Request<Streaming<WriteRequest>>) -> Result<Response<WriteResponse>, Status> {
        let mut s = r.into_inner();
        let mut name = String::new();
        let mut data = Vec::new();
        while let Some(m) = s.next().await {
            let m = m?;
            if name.is_empty() {
                name = m.resource_name.clone();
            }
            if m.write_offset as usize != data.len() {
                return Err(Status::invalid_argument("bad write_offset"));
            }
            data.extend_from_slice(&m.data);
            if m.finish_write {
                break;
            }
        }
        let h = resource_hash(&name)?;
        let n = data.len() as i64;
        self.0.lock().unwrap().cas.insert(h, data);
        Ok(Response::new(WriteResponse { committed_size: n }))
    }
}
