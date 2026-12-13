//! Generates Rust code for `proto/` hermetically: `protox` (a pure-Rust
//! protobuf compiler) parses the `.proto` files, so no system `protoc` is
//! needed, then `tonic-prost-build` emits messages, clients and servers.

use std::path::PathBuf;

use prost::Message;

const PROTO_ROOT: &str = "proto";
const PROTOS: &[&str] = &["proto/kubeify/agent/v1/agent.proto"];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for proto in PROTOS {
        println!("cargo:rerun-if-changed={proto}");
    }
    println!("cargo:rerun-if-changed={PROTO_ROOT}");

    let fds = protox::compile(PROTOS, [PROTO_ROOT])?;

    // Kept for gRPC server reflection / debugging tools.
    let out_dir = PathBuf::from(std::env::var("OUT_DIR")?);
    std::fs::write(out_dir.join("kubeify_descriptor.bin"), fds.encode_to_vec())?;

    tonic_prost_build::configure()
        .skip_debug([".kubeify.agent.v1.GithubRunner"])
        .build_client(true)
        .build_server(true)
        .compile_fds(fds)?;
    Ok(())
}
