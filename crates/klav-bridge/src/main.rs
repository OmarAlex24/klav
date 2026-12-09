//! `klav-bridge` (ADR 0058 §5.1): the whole program is
//! [`klav_bridge::cli::main`], which the `klav` binary also runs when it is
//! started as `klav-bridge`.

use std::process::ExitCode;

/// The commit this binary was built from (`klav-daemon/build.rs`): only
/// `--version` reads it.
#[allow(dead_code)]
mod build {
    include!(concat!(env!("OUT_DIR"), "/build_identity.rs"));
}

fn main() -> ExitCode {
    klav_bridge::cli::main(build::version())
}
