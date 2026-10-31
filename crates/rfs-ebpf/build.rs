//! Compiles the BPF program with clang. The object carries BTF, and aya
//! applies the CO-RE relocations against the running kernel at load time,
//! so no libbpf/libelf is needed on the build or target machine.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("rfs.bpf.o");
    let clang = std::env::var("CLANG").unwrap_or_else(|_| "clang".into());
    let st = Command::new(&clang)
        .args(["-g", "-O2", "-target", "bpf", "-D__TARGET_ARCH_x86", "-Wall", "-Werror"])
        .args(["-I", "src/bpf", "-c", "src/bpf/rfs.bpf.c", "-o"])
        .arg(&out)
        .status()
        .unwrap_or_else(|e| panic!("running {clang}: {e}"));
    assert!(st.success(), "clang failed on src/bpf/rfs.bpf.c");
    println!("cargo:rerun-if-changed=src/bpf");
    println!("cargo:rerun-if-env-changed=CLANG");
}
