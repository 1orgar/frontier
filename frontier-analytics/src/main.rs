use std::process::ExitCode;

use clap::Parser;
use frontier_analytics::{AnalyticsCli, run_analytics_daemon};

fn main() -> ExitCode {
    let cli = AnalyticsCli::parse();
    run_analytics_daemon(cli, None)
}
