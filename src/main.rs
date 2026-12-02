use clap::Parser;
use std::{
    io::{self, Write},
    process::ExitCode,
};
use warden_rust::cli::{Cli, Command, render};

#[tokio::main]
async fn main() -> ExitCode {
    let Cli {
        command: Command::Audit { options, format },
    } = Cli::parse();
    let report = warden_rust::audit(&options).await;
    if writeln!(io::stdout().lock(), "{}", render(&report, format)).is_err() {
        eprintln!("Warden could not write its report.");
        return ExitCode::from(2);
    }
    ExitCode::from(report.exit_code)
}
