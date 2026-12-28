use std::process::ExitCode;

use clap::Parser;
use frontier_web::{WebCli, run_web_daemon};

fn main() -> ExitCode {
    let cli = WebCli::parse();
    run_web_daemon(cli, None)
}
