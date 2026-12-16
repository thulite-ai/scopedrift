//! Command-line interface for `scopedrift`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use scopedrift::cross::{NamedCatalog, audit_fleet};
use scopedrift::diff::{FailOn, diff_catalogs};
use scopedrift::error::{Error, Result};
use scopedrift::git::{parse_rev_range, read_git_blob};
use scopedrift::lockfile::Lockfile;
use scopedrift::parse::{FormatSelection, parse_catalog};
use scopedrift::probe::{ClientIdentity, probe_equivocation};
use scopedrift::render::{
    VERSION, render_diff_human_with_explain, render_diff_json, render_diff_sarif,
    render_error_evidence_v1, render_error_sarif, render_evidence_v1, render_fleet_human,
    render_fleet_json, render_lock_json, render_probe_human, render_probe_json,
};
use scopedrift::sign::{
    DEFAULT_SSH_NAMESPACE, sign_file_ssh, verify_bytes_ssh, verify_lockfile_sha256,
};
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
            "missing subcommand (expected `diff`, `lock`, `verify`, `git`, `probe`, or `audit-fleet`)",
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
        "probe" => run_probe(args.get(1..).unwrap_or(&[])),
        "audit-fleet" => run_audit_fleet(args.get(1..).unwrap_or(&[])),
        other => Err(Error::Usage(format!(
            "unknown subcommand `{other}` (expected `diff`, `lock`, `verify`, `git`, `probe`, or `audit-fleet`)"
        ))),
    }
}

struct OutputSinks {
    json_output: bool,
    explain: bool,
    sarif_path: Option<PathBuf>,
    evidence_path: Option<PathBuf>,
}

fn write_error_sinks(command: &str, sinks: &OutputSinks, err: &Error) {
    let msg = err.to_string();
    if let Some(p) = &sinks.sarif_path {
        let _ = fs::write(p, render_error_sarif(command, &msg));
    }
    if let Some(p) = &sinks.evidence_path {
        let _ = fs::write(p, render_error_evidence_v1(command, &msg));
    }
}

fn run_diff(args: &[String]) -> Result<u8> {
    let mut format = FormatSelection::Auto;
    let mut fail_on = FailOn::Widening;
    let mut waivers_path: Option<PathBuf> = None;
    let mut sinks = OutputSinks {
        json_output: false,
        explain: false,
        sarif_path: None,
        evidence_path: None,
    };
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_diff_usage(&mut io::stdout())?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            sinks.json_output = true;
            i += 1;
        } else if arg == "--explain" {
            sinks.explain = true;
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
        } else if let Some((val, step)) = take_option(args, i, "--sarif")? {
            sinks.sarif_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--evidence")? {
            sinks.evidence_path = Some(PathBuf::from(val));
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

    let exec = || -> Result<u8> {
        let before_text = read_input(before_arg)?;
        let after_text = read_input(after_arg)?;

        let before_cat = parse_catalog(&before_text, format)?;
        let after_cat = parse_catalog(&after_text, format)?;
        let mut report = diff_catalogs(&before_cat, &after_cat);

        if let Some(path) = &waivers_path {
            let waiver_text = fs::read_to_string(path)?;
            let waivers = parse_waivers(&waiver_text)?;
            apply_waivers(&mut report, &waivers);
        }

        let uri = if after_arg == "-" {
            None
        } else {
            Some(after_arg.as_str())
        };
        emit_diff_report("diff", &report, fail_on, &sinks, uri)
    };

    match exec() {
        Ok(code) => Ok(code),
        Err(err) => {
            write_error_sinks("diff", &sinks, &err);
            Err(err)
        }
    }
}

fn run_lock(args: &[String]) -> Result<u8> {
    let mut format = FormatSelection::Auto;
    let mut output_path: Option<PathBuf> = None;
    let mut sign_key: Option<PathBuf> = None;
    let mut namespace = String::from(DEFAULT_SSH_NAMESPACE);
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
        } else if let Some((val, step)) = take_option(args, i, "--sign-key")? {
            sign_key = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--namespace")? {
            val.clone_into(&mut namespace);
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
    if sign_key.is_some() && output_path.is_none() {
        return Err(Error::Usage(String::from(
            "`--sign-key` requires `-o|--output <file>` so `ssh-keygen -Y sign` can write `<file>.sig`",
        )));
    }

    let input_text = read_input(input_arg)?;
    let catalog = parse_catalog(&input_text, format)?;
    let lockfile = Lockfile::from_catalog(&catalog);
    let lock_toml = lockfile.to_toml();

    if let Some(out_path) = output_path {
        fs::write(&out_path, &lock_toml)?;
        if let Some(key) = sign_key {
            sign_file_ssh(&key, &namespace, &out_path)?;
        }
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

#[allow(
    clippy::too_many_lines,
    reason = "CLI argument parsing and verification dispatch for `verify`"
)]
fn run_verify(args: &[String]) -> Result<u8> {
    let mut format = FormatSelection::Auto;
    let mut fail_on = FailOn::Any;
    let mut lock_path: Option<PathBuf> = None;
    let mut waivers_path: Option<PathBuf> = None;
    let mut expect_lock_sha256: Option<String> = None;
    let mut sig_path: Option<PathBuf> = None;
    let mut allowed_signers: Option<PathBuf> = None;
    let mut principal: Option<String> = None;
    let mut namespace = String::from(DEFAULT_SSH_NAMESPACE);
    let mut sinks = OutputSinks {
        json_output: false,
        explain: false,
        sarif_path: None,
        evidence_path: None,
    };
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_verify_usage(&mut io::stdout())?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            sinks.json_output = true;
            i += 1;
        } else if arg == "--explain" {
            sinks.explain = true;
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
        } else if let Some((val, step)) = take_option(args, i, "--expect-lock-sha256")? {
            expect_lock_sha256 = Some(val.to_owned());
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--sig")? {
            sig_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--allowed-signers")? {
            allowed_signers = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--principal")? {
            principal = Some(val.to_owned());
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--namespace")? {
            val.clone_into(&mut namespace);
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--waivers")? {
            waivers_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--sarif")? {
            sinks.sarif_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--evidence")? {
            sinks.evidence_path = Some(PathBuf::from(val));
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
    let ssh_flags_any = sig_path.is_some() || allowed_signers.is_some() || principal.is_some();
    if ssh_flags_any && !(sig_path.is_some() && allowed_signers.is_some() && principal.is_some()) {
        return Err(Error::Usage(String::from(
            "SSH lockfile verification requires `--sig`, `--allowed-signers`, and `--principal` together",
        )));
    }

    let exec = || -> Result<u8> {
        let lock_text = fs::read_to_string(&lock_file_path)?;
        if let Some(expected) = &expect_lock_sha256 {
            verify_lockfile_sha256(lock_text.as_bytes(), expected)?;
        }
        if let (Some(sig), Some(signers), Some(ident)) = (&sig_path, &allowed_signers, &principal) {
            verify_bytes_ssh(lock_text.as_bytes(), sig, signers, ident, &namespace)?;
        }

        let lockfile = Lockfile::parse(&lock_text)?;

        let input_text = read_input(input_arg)?;
        let current = parse_catalog(&input_text, format)?;
        let mut report = lockfile.verify(&current);

        if let Some(path) = &waivers_path {
            let waiver_text = fs::read_to_string(path)?;
            let waivers = parse_waivers(&waiver_text)?;
            apply_waivers(&mut report, &waivers);
        }

        let uri = if input_arg == "-" {
            None
        } else {
            Some(input_arg.as_str())
        };
        emit_diff_report("verify", &report, fail_on, &sinks, uri)
    };

    match exec() {
        Ok(code) => Ok(code),
        Err(err) => {
            write_error_sinks("verify", &sinks, &err);
            Err(err)
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "CLI argument parsing and git-range diff dispatch for `git`"
)]
fn run_git(args: &[String]) -> Result<u8> {
    let mut format = FormatSelection::Auto;
    let mut fail_on = FailOn::Widening;
    let mut path_arg: Option<String> = None;
    let mut repo_dir: Option<PathBuf> = None;
    let mut waivers_path: Option<PathBuf> = None;
    let mut waivers_from_base: Option<String> = None;
    let mut sinks = OutputSinks {
        json_output: false,
        explain: false,
        sarif_path: None,
        evidence_path: None,
    };
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_git_usage(&mut io::stdout())?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            sinks.json_output = true;
            i += 1;
        } else if arg == "--explain" {
            sinks.explain = true;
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
        } else if let Some((val, step)) = take_option(args, i, "--waivers-from-base")? {
            waivers_from_base = Some(val.to_owned());
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--sarif")? {
            sinks.sarif_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--evidence")? {
            sinks.evidence_path = Some(PathBuf::from(val));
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
    if waivers_path.is_some() && waivers_from_base.is_some() {
        return Err(Error::Usage(String::from(
            "cannot pass both `--waivers` and `--waivers-from-base`",
        )));
    }

    let exec = || -> Result<u8> {
        let (base_rev, head_rev) = parse_rev_range(revspec)?;
        let before_text = read_git_blob(repo_dir.as_deref(), &base_rev, &rel_path)?;
        let after_text = read_git_blob(repo_dir.as_deref(), &head_rev, &rel_path)?;

        let before_cat = parse_catalog(&before_text, format)?;
        let after_cat = parse_catalog(&after_text, format)?;
        let mut report = diff_catalogs(&before_cat, &after_cat);

        if let Some(base_waiver_rel) = &waivers_from_base {
            let waiver_text = read_git_blob(repo_dir.as_deref(), &base_rev, base_waiver_rel)?;
            let waivers = parse_waivers(&waiver_text)?;
            apply_waivers(&mut report, &waivers);
        } else if let Some(path) = &waivers_path {
            let waiver_text = fs::read_to_string(path)?;
            let waivers = parse_waivers(&waiver_text)?;
            apply_waivers(&mut report, &waivers);
        }

        emit_diff_report("git", &report, fail_on, &sinks, Some(rel_path.as_str()))
    };

    match exec() {
        Ok(code) => Ok(code),
        Err(err) => {
            write_error_sinks("git", &sinks, &err);
            Err(err)
        }
    }
}

fn run_probe(args: &[String]) -> Result<u8> {
    let mut clients: Vec<ClientIdentity> = Vec::new();
    let mut repeats: usize = 1;
    let mut timeout_ms: u64 = 10_000;
    let mut output_path: Option<PathBuf> = None;
    let mut json_output = false;
    let mut explain = false;
    let mut server_cmd: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_probe_usage(&mut io::stdout())?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            json_output = true;
            i += 1;
        } else if arg == "--explain" {
            explain = true;
            i += 1;
        } else if let Some((val, step)) = take_option(args, i, "--as")? {
            clients.push(ClientIdentity::parse(val));
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--repeat")? {
            repeats = val.parse::<usize>().map_err(|_| {
                Error::Usage(format!("invalid `--repeat` value `{val}` (expected >= 1)"))
            })?;
            if repeats == 0 {
                return Err(Error::Usage(String::from("`--repeat` must be >= 1")));
            }
            i += step;
        } else if let Some((val, step)) = take_option(args, i, "--timeout-ms")? {
            timeout_ms = val.parse::<u64>().map_err(|_| {
                Error::Usage(format!(
                    "invalid `--timeout-ms` value `{val}` (expected positive integer)"
                ))
            })?;
            if timeout_ms == 0 {
                return Err(Error::Usage(String::from("`--timeout-ms` must be >= 1")));
            }
            i += step;
        } else if let Some((val, step)) = take_short_or_long_option(args, i, "-o", "--output")? {
            output_path = Some(PathBuf::from(val));
            i += step;
        } else if arg == "--" {
            if let Some(rest) = args.get(i + 1..) {
                server_cmd.extend(rest.iter().cloned());
            }
            break;
        } else if arg.starts_with('-') {
            return Err(Error::Usage(format!("unknown option `{arg}` for `probe`")));
        } else {
            server_cmd.extend(args.get(i..).unwrap_or(&[]).iter().cloned());
            break;
        }
    }

    if server_cmd.is_empty() {
        return Err(Error::Usage(String::from(
            "`probe` requires a server command after `--`, e.g. `scopedrift probe -- node server.js`",
        )));
    }
    let multi_view = clients.len() > 1 || repeats > 1;
    if clients.is_empty() {
        clients.push(ClientIdentity {
            name: String::from("scopedrift"),
            version: String::from(VERSION),
        });
    }

    let report = probe_equivocation(
        &server_cmd,
        &clients,
        repeats,
        Duration::from_millis(timeout_ms),
    )?;

    if let Some(out_path) = output_path {
        let mut merged = report.baseline.merged_tools_json.to_canonical_json();
        merged.push('\n');
        fs::write(&out_path, merged)?;
    } else if !multi_view && !json_output {
        // Single-shot capture prints the merged `{"tools":[...]}` JSON directly so it
        // pipes straight into `scopedrift lock -` or `redeye manifest snapshot`.
        let mut merged = report.baseline.merged_tools_json.to_canonical_json();
        merged.push('\n');
        io::stdout().write_all(merged.as_bytes())?;
        return Ok(EXIT_CLEAN);
    }

    let rendered = if json_output {
        render_probe_json(&report)
    } else {
        render_probe_human(&report, explain)
    };
    io::stdout().write_all(rendered.as_bytes())?;

    if report.has_equivocation() {
        Ok(EXIT_VIOLATION)
    } else {
        Ok(EXIT_CLEAN)
    }
}

fn run_audit_fleet(args: &[String]) -> Result<u8> {
    let mut format = FormatSelection::Auto;
    let mut json_output = false;
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_fleet_usage(&mut io::stdout())?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            json_output = true;
            i += 1;
        } else if let Some((val, step)) = take_option(args, i, "--format")? {
            format = parse_format_arg(val)?;
            i += step;
        } else if arg == "--" {
            if let Some(rest) = args.get(i + 1..) {
                positionals.extend(rest.iter().cloned());
            }
            break;
        } else if arg.starts_with('-') {
            return Err(Error::Usage(format!(
                "unknown option `{arg}` for `audit-fleet`"
            )));
        } else {
            positionals.push(arg.clone());
            i += 1;
        }
    }

    if positionals.len() < 2 {
        return Err(Error::Usage(String::from(
            "`audit-fleet` requires at least two catalog files (`[label=]<path>`)",
        )));
    }

    let mut catalogs = Vec::with_capacity(positionals.len());
    for entry in &positionals {
        let (label, path_str) = if let Some((lbl, p)) = entry.split_once('=')
            && !lbl.is_empty()
            && !p.is_empty()
        {
            (lbl.to_owned(), p)
        } else {
            let derived = Path::new(entry)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(entry.as_str())
                .to_owned();
            (derived, entry.as_str())
        };
        let text = fs::read_to_string(path_str)?;
        let catalog = parse_catalog(&text, format)?;
        catalogs.push(NamedCatalog {
            server: label,
            catalog,
        });
    }

    let report = audit_fleet(&catalogs);
    let rendered = if json_output {
        render_fleet_json(&report)
    } else {
        render_fleet_human(&report)
    };
    io::stdout().write_all(rendered.as_bytes())?;

    if report.has_findings() {
        Ok(EXIT_VIOLATION)
    } else {
        Ok(EXIT_CLEAN)
    }
}

fn emit_diff_report(
    command: &str,
    report: &scopedrift::DiffReport,
    fail_on: FailOn,
    sinks: &OutputSinks,
    artifact_uri: Option<&str>,
) -> Result<u8> {
    let exit_code = if report.has_violation(fail_on) {
        EXIT_VIOLATION
    } else {
        EXIT_CLEAN
    };
    if let Some(path) = &sinks.sarif_path {
        fs::write(
            path,
            render_diff_sarif(command, report, fail_on, artifact_uri),
        )?;
    }
    if let Some(path) = &sinks.evidence_path {
        fs::write(
            path,
            render_evidence_v1(command, report, fail_on, exit_code),
        )?;
    }
    let rendered = if sinks.json_output {
        render_diff_json(command, report, fail_on)
    } else {
        render_diff_human_with_explain(command, report, fail_on, sinks.explain)
    };
    io::stdout().write_all(rendered.as_bytes())?;
    Ok(exit_code)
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

fn print_usage(w: &mut dyn io::Write) -> io::Result<()> {
    writeln!(
        w,
        "scopedrift {VERSION} - Deterministic diff engine & lockfile verifier for AI agent tool catalogs\n\n\
         USAGE:\n\
         \x20 scopedrift diff <before> <after> [--format <fmt>] [--fail-on <policy>] [--waivers <file>] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n\
         \x20 scopedrift lock <input> [-o|--output <file>] [--format <fmt>] [--sign-key <key>] [--namespace <ns>] [--json]\n\
         \x20 scopedrift verify <input> --lock <file> [--expect-lock-sha256 <hex>] [--sig <file> --allowed-signers <file> --principal <id>] [--waivers <file>] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n\
         \x20 scopedrift git <base>..<head> --path <file> [--repo <dir>] [--waivers-from-base <file>|--waivers <file>] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n\
         \x20 scopedrift probe [--as <client[:ver]>]... [--repeat <N>] [--timeout-ms <N>] [-o <file>] [--explain] [--json] -- <server-cmd> [args...]\n\
         \x20 scopedrift audit-fleet [--format <fmt>] [--json] <[label=]file1> <[label=]file2> [...]\n\n\
         EXIT CODES:\n\
         \x20 0  Clean / within policy (or all violating findings covered by valid waivers)\n\
         \x20 1  Policy violation (unwaived drift, equivocation, or cross-server finding detected)\n\
         \x20 2  Usage error, parse error, incomplete paginated catalog, signature/pin failure, or I/O error"
    )
}

fn print_diff_usage(w: &mut dyn io::Write) -> io::Result<()> {
    writeln!(
        w,
        "USAGE:\n\
         \x20 scopedrift diff <before> <after> [--format auto|mcp|openai|anthropic|manifest] [--fail-on widening|description|any] [--waivers <file.toml>] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n\n\
         Pass `-` for either <before> or <after> to read from stdin."
    )
}

fn print_lock_usage(w: &mut dyn io::Write) -> io::Result<()> {
    writeln!(
        w,
        "USAGE:\n\
         \x20 scopedrift lock <input> [-o|--output <file>] [--format auto|mcp|openai|anthropic|manifest] [--sign-key <keyfile>] [--namespace <ns>] [--json]\n\n\
         Generates a canonical SCOPEDRIFT-LOCK-1 lockfile and optionally signs it via `ssh-keygen -Y sign`."
    )
}

fn print_verify_usage(w: &mut dyn io::Write) -> io::Result<()> {
    writeln!(
        w,
        "USAGE:\n\
         \x20 scopedrift verify <input> --lock <file> [--expect-lock-sha256 <hex>] [--sig <file> --allowed-signers <file> --principal <id> [--namespace <ns>]] [--format <fmt>] [--fail-on widening|description|any] [--waivers <file.toml>] [--explain] [--json] [--sarif <file>] [--evidence <file>]"
    )
}

fn print_git_usage(w: &mut dyn io::Write) -> io::Result<()> {
    writeln!(
        w,
        "USAGE:\n\
         \x20 scopedrift git <base>..<head> --path <repo-relative-file> [--repo <dir>] [--format <fmt>] [--fail-on widening|description|any] [--waivers-from-base <repo-relative-file>|--waivers <file.toml>] [--explain] [--json] [--sarif <file>] [--evidence <file>]"
    )
}

fn print_probe_usage(w: &mut dyn io::Write) -> io::Result<()> {
    writeln!(
        w,
        "USAGE:\n\
         \x20 scopedrift probe [--as <client[:ver]>]... [--repeat <N>] [--timeout-ms <N>] [-o <file.json>] [--explain] [--json] -- <server-cmd> [args...]\n\n\
         Captures a complete paginated MCP tools/list catalog over stdio, or detects client/temporal equivocation across multiple `--as` identities or `--repeat` passes."
    )
}

fn print_fleet_usage(w: &mut dyn io::Write) -> io::Result<()> {
    writeln!(
        w,
        "USAGE:\n\
         \x20 scopedrift audit-fleet [--format auto|mcp|openai|anthropic|manifest] [--json] <[label=]file1> <[label=]file2> [...]\n\n\
         Audits multiple server catalogs for cross-server tool shadowing, confusable names, and private-read + external-egress pairs."
    )
}
