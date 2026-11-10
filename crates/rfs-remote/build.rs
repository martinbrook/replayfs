// Compiles the vendored REAPI subset with protox (pure Rust), so building
// needs no protoc.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let fds = protox::compile(["reapi.proto", "bytestream.proto"], ["proto"])?;
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_fds(fds)?;
    println!("cargo:rerun-if-changed=proto");
    Ok(())
}
