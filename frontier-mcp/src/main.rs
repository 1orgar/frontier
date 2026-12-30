use std::process::ExitCode;

use clap::Parser;
use frontier_mcp::{McpCli, run_mcp_daemon};

fn main() -> ExitCode {
    run_mcp_daemon(McpCli::parse(), None)
}
