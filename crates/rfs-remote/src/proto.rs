//! Generated from `proto/` (a wire-compatible subset of REAPI v2 and
//! google.bytestream). Module nesting mirrors the proto packages so the
//! generated cross-package paths resolve.
#![allow(clippy::all, clippy::pedantic)]

pub mod build {
    pub mod bazel {
        pub mod remote {
            pub mod execution {
                pub mod v2 {
                    tonic::include_proto!("build.bazel.remote.execution.v2");
                }
            }
        }
    }
}

pub mod google {
    pub mod rpc {
        tonic::include_proto!("google.rpc");
    }
    pub mod bytestream {
        tonic::include_proto!("google.bytestream");
    }
}

pub use build::bazel::remote::execution::v2 as re;
pub use google::bytestream as bs;
