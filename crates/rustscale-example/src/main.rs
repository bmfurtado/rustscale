//! A rustscale with one more plugin. This file is all it takes; see
//! `docs/plugins.md`.

use std::process::ExitCode;

fn main() -> ExitCode {
    rustscale_server::App::new()
        .plugin(rustscale_example::RelayFile)
        .run()
}
