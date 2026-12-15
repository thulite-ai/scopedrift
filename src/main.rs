//! Command-line interface for `scopedrift`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use scopedrift::diff::{FailOn, diff_catalogs};
use scopedrift::error::{Error, Result};
use scopedrift::git::{parse_rev_range, read_git_blob};
use scopedrift::lockfile::Lockfile;
use scopedrift::parse::{FormatSelection, parse_catalog};
use scopedrift::render::{VERSION, render_diff_human, render_diff_json, render_lock_json};
use scopedrift::waiver::{apply_waivers, parse_waivers};

const EXIT_CLEAN: u8 = 0;
const EXIT_VIOLATION: u8 = 1;
const EXIT_ERROR: u8 = 2;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "scopedrift: {err}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run(args: &[String]) -> Result<u8> {
    let Some(first) = args.first() else {
        print_usage(&mut io::stderr())?;
        return Err(Error::Usage(String::from(
            "missing subcommand (expected `diff`, `lock`, `verify`, or `git`)",
        )));
    };

    match first.as_str() {
        "-h" | "--help" => {
            print_usage(&mut io::stdout())?;
            Ok(EXIT_CLEAN)
        }
        "-V" | "--version" => {
            writeln!(io::stdout(), "scopedrift {VERSION}")?;
            Ok(EXIT_CLEAN)
        }
        "diff" => run_diff(args.get(1..).unwrap_or(&[])),
        "lock" => run_lock(args.get(1..).unwrap_or(&[])),
        "verify" => run_verify(args.get(1..).unwrap_or(&[])),
        "git" => run_git(args.get(1..).unwrap_or(&[])),
        other => Err(Error::Usage(format!(
            "unknown subcommand `{other}` (expected `diff`, `lock`, `verify`, or `git`)"
        ))),
    }
}

fn run_diff(args: &[String]) -> Result<u8> {
    let mut format = FormatSelection::Auto;
    let mut fail_on = FailOn::Widening;
    let mut waivers_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_diff_usage(&mut io::stdout())?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            json_output = true;
            i += 1;
        } else if let Some((val, step)) = take_option(args, i, "--format")? {
            format = parse_format_arg(val)?;
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--fail-on")? {
            fail_on = parse_fail_on_arg(val)?;
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--waivers")? {
            waivers_path = Some(PathBuf::from(val));
            i += step;
        } else if arg == "--" {
            if let Some(rest) = args.get(i + 1..) {
                positionals.extend(rest.iter().cloned());
            }
            break;
        } else if arg.starts_with('-') && arg != "-" {
            return Err(Error::Usage(format!("unknown option `{arg}` for `diff`")));
        } else {
            positionals.push(arg.clone());
            i += 1;
        }
    }

    if positionals.len() != 2 {
        return Err(Error::Usage(String::from(
            "`diff` requires exactly two positional arguments: <before> <after>",
        )));
    }
    let Some(before_arg) = positionals.first() else {
        return Err(Error::Usage(String::from("missing <before> path")));
    };
    let Some(after_arg) = positionals.get(1) else {
        return Err(Error::Usage(String::from("missing <after> path")));
    };
    if before_arg == "-" && after_arg == "-" {
        return Err(Error::Usage(String::from(
            "cannot read both <before> and <after> from stdin `-`",
        )));
    }

    let before_text = read_input(before_arg)?;
    let after_text = read_input(after_arg)?;

    let before_cat = parse_catalog(&before_text, format)?;
    let after_cat = parse_catalog(&after_text, format)?;
    let mut report = diff_catalogs(&before_cat, &after_cat);

    if let Some(path) = waivers_path {
        let waiver_text = fs::read_to_string(&path)?;
        let waivers = parse_waivers(&waiver_text)?;
        apply_waivers(&mut report, &waivers);
    }

    emit_diff_report("diff", &report, fail_on, json_output)
}

fn run_lock(args: &[String]) -> Result<u8> {
    let mut format = FormatSelection::Auto;
    let mut output_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_lock_usage(&mut io::stdout())?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            json_output = true;
            i += 1;
        } else if let Some((val, step)) = take_option(args, i, "--format")? {
            format = parse_format_arg(val)?;
            i += step;
        } else if let Some((val, step)) = take_short_or_long_option(args, i, "-o", "--output")? {
            output_path = Some(PathBuf::from(val));
            i += step;
        } else if arg == "--" {
            if let Some(rest) = args.get(i + 1..) {
                positionals.extend(rest.iter().cloned());
            }
            break;
        } else if arg.starts_with('-') && arg != "-" {
            return Err(Error::Usage(format!("unknown option `{arg}` for `lock`")));
        } else {
            positionals.push(arg.clone());
            i += 1;
        }
    }

    if positionals.len() != 1 {
        return Err(Error::Usage(String::from(
            "`lock` requires exactly one positional argument: <input>",
        )));
    }
    let Some(input_arg) = positionals.first() else {
        return Err(Error::Usage(String::from("missing <input> path")));
    };

    let input_text = read_input(input_arg)?;
    let catalog = parse_catalog(&input_text, format)?;
    let lockfile = Lockfile::from_catalog(&catalog);
    let lock_toml = lockfile.to_toml();

    if let Some(out_path) = output_path {
        fs::write(&out_path, &lock_toml)?;
        if json_output {
            io::stdout().write_all(render_lock_json(&lockfile).as_bytes())?;
        }
    } else if json_output {
        io::stdout().write_all(render_lock_json(&lockfile).as_bytes())?;
    } else {
        io::stdout().write_all(lock_toml.as_bytes())?;
    }

    Ok(EXIT_CLEAN)
}

fn run_verify(args: &[String]) -> Result<u8> {
    let mut format = FormatSelection::Auto;
    let mut fail_on = FailOn::Any;
    let mut lock_path: Option<PathBuf> = None;
    let mut waivers_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_verify_usage(&mut io::stdout())?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            json_output = true;
            i += 1;
        } else if let Some((val, step)) = take_option(args, i, "--format")? {
            format = parse_format_arg(val)?;
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--fail-on")? {
            fail_on = parse_fail_on_arg(val)?;
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--lock")? {
            lock_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--waivers")? {
            waivers_path = Some(PathBuf::from(val));
            i += step;
        } else if arg == "--" {
            if let Some(rest) = args.get(i + 1..) {
                positionals.extend(rest.iter().cloned());
            }
            break;
        } else if arg.starts_with('-') && arg != "-" {
            return Err(Error::Usage(format!("unknown option `{arg}` for `verify`")));
        } else {
            positionals.push(arg.clone());
            i += 1;
        }
    }

    if positionals.len() != 1 {
        return Err(Error::Usage(String::from(
            "`verify` requires exactly one positional argument: <input>",
        )));
    }
    let Some(input_arg) = positionals.first() else {
        return Err(Error::Usage(String::from("missing <input> path")));
    };
    let Some(lock_file_path) = lock_path else {
        return Err(Error::Usage(String::from(
            "`verify` requires `--lock <file>`",
        )));
    };

    let lock_text = fs::read_to_string(&lock_file_path)?;
    let lockfile = Lockfile::parse(&lock_text)?;

    let input_text = read_input(input_arg)?;
    let current = parse_catalog(&input_text, format)?;
    let mut report = lockfile.verify(&current);

    if let Some(path) = waivers_path {
        let waiver_text = fs::read_to_string(&path)?;
        let waivers = parse_waivers(&waiver_text)?;
        apply_waivers(&mut report, &waivers);
    }

    emit_diff_report("verify", &report, fail_on, json_output)
}

fn run_git(args: &[String]) -> Result<u8> {
    let mut format = FormatSelection::Auto;
    let mut fail_on = FailOn::Widening;
    let mut path_arg: Option<String> = None;
    let mut repo_dir: Option<PathBuf> = None;
    let mut waivers_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_git_usage(&mut io::stdout())?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            json_output = true;
            i += 1;
        } else if let Some((val, step)) = take_option(args, i, "--format")? {
            format = parse_format_arg(val)?;
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--fail-on")? {
            fail_on = parse_fail_on_arg(val)?;
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--path")? {
            path_arg = Some(val.to_owned());
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--repo")? {
            repo_dir = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--waivers")? {
            waivers_path = Some(PathBuf::from(val));
            i += step;
        } else if arg == "--" {
            if let Some(rest) = args.get(i + 1..) {
                positionals.extend(rest.iter().cloned());
            }
            break;
        } else if arg.starts_with('-') {
            return Err(Error::Usage(format!("unknown option `{arg}` for `git`")));
        } else {
            positionals.push(arg.clone());
            i += 1;
        }
    }

    if positionals.len() != 1 {
        return Err(Error::Usage(String::from(
            "`git` requires exactly one positional argument: <base>..<head>",
        )));
    }
    let Some(revspec) = positionals.first() else {
        return Err(Error::Usage(String::from(
            "missing <base>..<head> argument",
        )));
    };
    let Some(rel_path) = path_arg else {
        return Err(Error::Usage(String::from("`git` requires `--path <file>`")));
    };

    let (base_rev, head_rev) = parse_rev_range(revspec)?;
    let before_text = read_git_blob(repo_dir.as_deref(), &base_rev, &rel_path)?;
    let after_text = read_git_blob(repo_dir.as_deref(), &head_rev, &rel_path)?;

    let before_cat = parse_catalog(&before_text, format)?;
    let after_cat = parse_catalog(&after_text, format)?;
    let mut report = diff_catalogs(&before_cat, &after_cat);

    if let Some(path) = waivers_path {
        let waiver_text = fs::read_to_string(&path)?;
        let waivers = parse_waivers(&waiver_text)?;
        apply_waivers(&mut report, &waivers);
    }

    emit_diff_report("git", &report, fail_on, json_output)
}

fn emit_diff_report(
    command: &str,
    report: &scopedrift::DiffReport,
    fail_on: FailOn,
    json_output: bool,
) -> Result<u8> {
    let rendered = if json_output {
        render_diff_json(command, report, fail_on)
    } else {
        render_diff_human(command, report, fail_on)
    };
    io::stdout().write_all(rendered.as_bytes())?;
    if report.has_violation(fail_on) {
        Ok(EXIT_VIOLATION)
    } else {
        Ok(EXIT_CLEAN)
    }
}

fn read_input(path: &str) -> Result<String> {
    if path == "-" {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        Ok(buf)
    } else {
        Ok(fs::read_to_string(path)?)
    }
}

fn take_option<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<Option<(&'a str, usize)>> {
    let Some(arg) = args.get(idx) else {
        return Ok(None);
    };
    if arg == flag {
        let Some(val) = args.get(idx + 1) else {
            return Err(Error::Usage(format!("option `{flag}` requires a value")));
        };
        return Ok(Some((val.as_str(), 2)));
    }
    if let Some(rest) = arg.strip_prefix(flag)
        && let Some(val) = rest.strip_prefix('=')
    {
        return Ok(Some((val, 1)));
    }
    Ok(None)
}

fn take_short_or_long_option<'a>(
    args: &'a [String],
    idx: usize,
    short: &str,
    long: &str,
) -> Result<Option<(&'a str, usize)>> {
    if let Some(found) = take_option(args, idx, long)? {
        return Ok(Some(found));
    }
    take_option(args, idx, short)
}

fn parse_format_arg(val: &str) -> Result<FormatSelection> {
    FormatSelection::parse_name(val).ok_or_else(|| {
        Error::Usage(format!(
            "invalid `--format` value `{val}` (expected auto|mcp|openai|anthropic|manifest)"
        ))
    })
}

fn parse_fail_on_arg(val: &str) -> Result<FailOn> {
    FailOn::parse_name(val).ok_or_else(|| {
        Error::Usage(format!(
            "invalid `--fail-on` value `{val}` (expected widening|description|any)"
        ))
    })
}

fn print_usage(w: &mut impl io::Write) -> io::Result<()> {
    writeln!(
        w,
        "scopedrift {VERSION} — deterministic diff & rug-pull verifier for AI agent tool catalogs\n\
         \n\
         USAGE:\n\
           scopedrift diff <before> <after> [OPTIONS]\n\
           scopedrift lock <input> [-o <file>] [OPTIONS]\n\
           scopedrift verify <input> --lock <file> [OPTIONS]\n\
           scopedrift git <base>..<head> --path <file> [--repo <dir>] [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --format <auto|mcp|openai|anthropic|manifest>   Catalog format (default: auto)\n\
           --fail-on <widening|description|any>            Failure policy (diff/git: widening; verify: any)\n\
           --waivers <file.toml>                           Fail-closed waiver file\n\
           --json                                          Emit deterministic Schema-1 JSON\n\
           -h, --help                                      Print help\n\
           -V, --version                                   Print version\n\
         \n\
         EXIT CODES:\n\
           0  Clean / within policy\n\
           1  Policy violation (drift detected)\n\
           2  Usage, parse, integrity, or I/O error"
    )
}

fn print_diff_usage(w: &mut impl io::Write) -> io::Result<()> {
    writeln!(
        w,
        "USAGE:\n\
           scopedrift diff <before> <after> [--format <fmt>] [--fail-on <widening|description|any>] [--waivers <file.toml>] [--json]"
    )
}

fn print_lock_usage(w: &mut impl io::Write) -> io::Result<()> {
    writeln!(
        w,
        "USAGE:\n\
           scopedrift lock <input> [-o|--output <file>] [--format <fmt>] [--json]"
    )
}

fn print_verify_usage(w: &mut impl io::Write) -> io::Result<()> {
    writeln!(
        w,
        "USAGE:\n\
           scopedrift verify <input> --lock <file> [--format <fmt>] [--fail-on <widening|description|any>] [--waivers <file.toml>] [--json]"
    )
}

fn print_git_usage(w: &mut impl io::Write) -> io::Result<()> {
    writeln!(
        w,
        "USAGE:\n\
           scopedrift git <base>..<head> --path <file> [--repo <dir>] [--format <fmt>] [--fail-on <widening|description|any>] [--waivers <file.toml>] [--json]"
    )
}
