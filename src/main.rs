use std::process::ExitCode;

fn main() -> ExitCode {
    frontier::run_frontier_cli(std::env::args(), None)
}
