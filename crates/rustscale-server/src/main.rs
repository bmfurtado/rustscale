//! The `rustscale` program: the server library's [`App`] with no plugins
//! but rustscale's own.

use std::process::ExitCode;

use rustscale_server::App;

fn main() -> ExitCode {
    App::new().run()
}
