use clap::Parser;
use std::{
    io::{self, Write},
    process::ExitCode,
};
use warden_rust::{
    Runner,
    cli::{self, Cli, Command, Native},
};

#[tokio::main]
async fn main() -> ExitCode {
    let runner = Runner::new();
    let outcome = match Cli::parse().command {
        Command::Audit(command) => cli::audit(&runner, &command, Native::default()).await,
        Command::Baseline(command) => cli::baseline(&runner, &command, Native::default()).await,
        Command::Init(command) => cli::init(&command),
        Command::Rules => cli::Outcome {
            stdout: cli::rules(),
            ..cli::Outcome::default()
        },
    };
    for diagnostic in &outcome.diagnostics {
        eprintln!("{diagnostic}");
    }
    if writeln!(io::stdout().lock(), "{}", outcome.stdout).is_err() {
        eprintln!("Warden could not write its output.");
        return ExitCode::from(2);
    }
    ExitCode::from(outcome.exit_code)
}
