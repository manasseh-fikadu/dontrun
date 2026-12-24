//! Command line: `dontrun <folder or .zip>`.
//!
//! Exit codes: 0 clean, 1 warnings, 2 critical, 3 dontrun couldn't scan. Usage
//! errors also exit 3, not clap's usual 2, so they never look like a
//! critical finding.

use std::ffi::OsString;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};

use clap::error::ErrorKind;
use clap::{Args, Parser, ValueEnum};

use crate::report::{exit_code, safe, to_json, to_text};
use crate::rules::{self, RULES, Severity, rule_text};
use crate::sarif::to_sarif;
use crate::scanner::{ScanResult, scan_all};
use crate::tree::{Limits, MIB, open_tree};
use crate::{demo, harden, pystr};

const EXIT_ERROR: u8 = 3;

#[derive(Args)]
#[group(multiple = false)]
struct Format {
    /// Print JSON instead of text
    #[arg(long)]
    json: bool,
    /// Print SARIF 2.1.0, for GitHub code scanning
    #[arg(long)]
    sarif: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Floor {
    Warning,
    Critical,
}

/// Report every place in a folder or zip where code could run on its own when
/// you open, install, test or commit it. Reads files only; runs nothing.
#[derive(Parser)]
#[command(
    name = "dontrun",
    version,
    args_override_self = true,
    infer_long_args = true,
    after_help = "Exit codes: 0 clean, 1 warnings, 2 critical, 3 couldn't scan. \
                  Run 'dontrun explain' to list the rules, or 'dontrun explain RULE' for one. \
                  Run 'dontrun demo' to scan a harmless copy of a booby-trapped repo, or \
                  'dontrun harden' to check your own git, editor and npm settings."
)]
struct Scan {
    /// Folder or .zip to scan
    target: PathBuf,
    #[command(flatten)]
    format: Format,
    /// Scan only the files as given, not every branch and tag in .git
    #[arg(long)]
    no_branches: bool,
    /// Hide findings below this severity; the exit code follows what's shown
    #[arg(long, value_enum, default_value = "warning")]
    min_severity: Floor,
    /// Hide findings in paths matching GLOB, such as 'tests/*' (repeatable)
    #[arg(long, value_name = "GLOB")]
    exclude: Vec<String>,
    /// Skip files bigger than this
    #[arg(long, value_name = "MB", default_value_t = Limits::default().max_file_size / MIB)]
    #[arg(help_heading = "Limits")]
    max_file_size: u64,
    /// Stop reading a zip past this unpacked size
    #[arg(long, value_name = "MB", default_value_t = Limits::default().max_total_size / MIB)]
    #[arg(help_heading = "Limits")]
    max_total_size: u64,
    /// Read at most this many zip entries
    #[arg(long, value_name = "N", default_value_t = Limits::default().max_entries)]
    #[arg(help_heading = "Limits")]
    max_entries: usize,
    /// Skip zip entries that unpack more than R times their size
    #[arg(long, value_name = "R", default_value_t = Limits::default().max_ratio)]
    #[arg(help_heading = "Limits")]
    max_ratio: f64,
}

/// Scan a harmless copy of a booby-trapped repo, built in memory
#[derive(Parser)]
#[command(name = "dontrun demo", infer_long_args = true)]
struct Demo {
    #[command(flatten)]
    format: Format,
}

/// Check your own git, editor and npm settings. Reads them; changes nothing
#[derive(Parser)]
#[command(name = "dontrun harden", infer_long_args = true)]
struct Harden {
    /// Print JSON instead of text
    #[arg(long)]
    json: bool,
}

fn parse<T: Parser>(args: &[OsString]) -> Result<T, u8> {
    T::try_parse_from([OsString::from("dontrun")].iter().chain(args)).map_err(|err| {
        let _ = err.print();
        let asked = matches!(
            err.kind(),
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
        );
        if asked { 0 } else { EXIT_ERROR }
    })
}

fn print(text: &str) {
    // Nothing useful is left to do when stdout is closed, as in `dontrun x | head -1`.
    let _ = writeln!(std::io::stdout().lock(), "{text}");
}

fn color() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn explain(args: &[OsString]) -> u8 {
    let Some(id) = args.first() else {
        let width = RULES.iter().map(|r| r.id.len()).max().unwrap_or(0);
        let rows = RULES
            .iter()
            .map(|r| format!("{:<width$}  {}", r.id, r.title));
        print(&rows.collect::<Vec<_>>().join("\n"));
        return 0;
    };
    let id = id.to_string_lossy();
    let Some(rule) = rules::find(&id) else {
        let id = pystr::repr(&safe(&id));
        eprintln!("dontrun: no rule named {id}; run 'dontrun explain' for the list");
        return EXIT_ERROR;
    };
    print(&rule_text(rule));
    0
}

fn report(label: &str, result: &ScanResult, format: &Format) -> u8 {
    let ScanResult {
        findings,
        refs_scanned,
    } = result;
    print(&if format.json {
        to_json(label, findings, refs_scanned)
    } else if format.sarif {
        to_sarif(findings, refs_scanned)
    } else {
        to_text(label, findings, color(), refs_scanned)
    });
    exit_code(findings)
}

fn scan(args: Scan) -> u8 {
    let limits = Limits {
        max_file_size: args.max_file_size.saturating_mul(MIB),
        max_total_size: args.max_total_size.saturating_mul(MIB),
        max_entries: args.max_entries,
        max_ratio: args.max_ratio,
    };
    let label = pystr::path_str(&args.target.to_string_lossy());
    let target = if args.target.to_str().is_some() {
        Path::new(&label)
    } else {
        &args.target
    };
    let tree = match open_tree(target, limits) {
        Ok(tree) => tree,
        Err(why) => {
            eprintln!("dontrun: {}", safe(&why));
            return EXIT_ERROR;
        }
    };
    let mut result = scan_all(tree.as_ref(), limits, !args.no_branches);
    let floor = match args.min_severity {
        Floor::Warning => Severity::Warning,
        Floor::Critical => Severity::Critical,
    };
    result.findings.retain(|f| {
        f.severity >= floor && !args.exclude.iter().any(|p| pystr::fnmatch(&f.path, p))
    });
    report(&label, &result, &args.format)
}

pub fn run(args: &[OsString]) -> u8 {
    // `explain`, `demo` and `harden` are words, not flags, so a folder with one of those
    // names needs a path such as ./explain.
    let result = match args.first().and_then(|a| a.to_str()) {
        Some("explain") => return explain(&args[1..]),
        Some("demo") => parse(&args[1..]).map(|args: Demo| match demo::scan() {
            Ok(result) => report(demo::LABEL, &result, &args.format),
            Err(err) => {
                eprintln!("dontrun: {err}");
                EXIT_ERROR
            }
        }),
        Some("harden") => parse(&args[1..]).map(|args: Harden| {
            let areas = harden::run();
            print(&if args.json {
                harden::to_json(&areas)
            } else {
                harden::to_text(&areas, color())
            });
            harden::exit_code(&areas)
        }),
        _ => parse(args).map(scan),
    };
    result.unwrap_or_else(|code| code)
}
