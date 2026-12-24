//! dontrun: report every place in a folder or zip where code could run on its own.
//!
//! A straight port of the Python version in `src/dontrun`, module by module.

use std::process::ExitCode;

mod checks;
mod cli;
mod demo;
mod finding;
mod gitconfig;
mod gitobjects;
mod harden;
mod indicators;
mod pyast;
mod pyjson;
mod pystr;
mod re;
mod reftree;
mod report;
mod rules;
mod sarif;
mod scanner;
mod tree;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ExitCode::from(cli::run(&args))
}
