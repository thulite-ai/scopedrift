//! Command-line interface for `scopedrift`.

#![forbid(unsafe_code)]
#![deny(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "these macros panic when a write fails"
)]

mod regression;

use std::ffi::OsString;
use std::fs;
use std::io::{self, IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use scopedrift::cross::{NamedCatalog, audit_fleet};
use scopedrift::diff::{FailOn, diff_catalogs};
use scopedrift::error::{Error, Result};
use scopedrift::evidence::{Evidence, Subject};
use scopedrift::git::{parse_rev_range, read_git_blob};
use scopedrift::json::{JsonValue, visible_json};
use scopedrift::lockfile::Lockfile;
use scopedrift::model::InputFormat;
use scopedrift::parse::{FormatSelection, parse_catalog};
use scopedrift::probe::{ClientIdentity, ProbeTarget, probe_target_equivocation};
use scopedrift::probe_http::HttpEndpoint;
use scopedrift::render::{
    VERSION, render_diff_human_styled, render_diff_json, render_diff_sarif, render_error_line,
    render_error_sarif, render_fleet_human_styled, render_fleet_json, render_lock_json,
    render_probe_human_styled, render_probe_json, sanitize_terminal, should_use_color,
};
use scopedrift::sign::{
    DEFAULT_SSH_NAMESPACE, sha256_bytes_hex, sign_bytes_ssh, signature_path, verify_bytes_ssh,
    verify_lockfile_sha256,
};
use scopedrift::waiver::{apply_waivers, parse_waivers};

const EXIT_CLEAN: u8 = 0;
const EXIT_ERROR: u8 = 2;

fn main() -> ExitCode {
    let raw: Vec<OsString> = std::env::args_os().skip(1).collect();
    let args: Result<Vec<String>> = raw
        .iter()
        .map(|arg| {
            arg.to_str().map(str::to_owned).ok_or_else(|| {
                Error::Usage(format!("argument `{}` is not valid UTF-8", arg.display()))
            })
        })
        .collect();
    let args = args.inspect_err(|err| {
        // A path that is not UTF-8 never got a report, so its word can be empty here.
        let words = raw.iter().map(|arg| arg.to_str().unwrap_or_default());
        let words: Vec<String> = words.map(str::to_owned).collect();
        if let [command, rest @ ..] = words.as_slice() {
            retire_reports(command, rest, err);
        }
    });
    match args.and_then(|args| run(&args)) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            let color = should_use_color(io::stderr().is_terminal());
            let _ = writeln!(
                io::stderr(),
                "{}",
                render_error_line(&err.to_string(), color)
            );
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn run(args: &[String]) -> Result<u8> {
    let Some(first) = args.first() else {
        let _ = io::stderr().write_all(USAGE.as_bytes());
        return Err(Error::Usage(String::from(
            "missing subcommand (expected `diff`, `replay`, `check-attenuation`, `lock`, `verify`, `git`, `probe`, or `audit-fleet`)",
        )));
    };

    let rest = args.get(1..).unwrap_or(&[]);
    match first.as_str() {
        "-h" | "--help" => {
            print_out(USAGE)?;
            Ok(EXIT_CLEAN)
        }
        "-V" | "--version" => {
            print_out(&format!("scopedrift {VERSION}\n"))?;
            Ok(EXIT_CLEAN)
        }
        "diff" | "check-attenuation" => run_comparison(first, rest),
        "replay" => regression::replay(rest),
        "lock" => run_lock(rest),
        "verify" => run_verify(rest),
        "git" => run_git(rest),
        "probe" => run_probe(rest),
        "audit-fleet" => run_audit_fleet(rest),
        other => Err(Error::Usage(format!(
            "unknown subcommand `{other}` (expected `diff`, `replay`, `check-attenuation`, `lock`, `verify`, `git`, `probe`, or `audit-fleet`)"
        ))),
    }
    .inspect_err(|err| retire_reports(first, rest, err))
}

#[derive(Default)]
struct OutputSinks {
    json_output: bool,
    explain: bool,
    sarif_path: Option<PathBuf>,
    evidence_path: Option<PathBuf>,
}

/// Records an error (exit `2`) in the requested report files. A file that
/// cannot be written is reported too, since a stale one may still be there.
fn write_error_sinks(command: &str, sinks: &OutputSinks, err: &Error, subjects: &[Subject]) {
    let msg = err.to_string();
    let write = |path: &Option<PathBuf>, text: &dyn Fn() -> String| {
        if let Some(p) = path
            && let Err(e) = fs::write(p, text())
        {
            let note = format!("scopedrift: cannot write `{}`: {e}", p.display());
            let _ = writeln!(io::stderr(), "{}", sanitize_terminal(&note));
        }
    };
    write(&sinks.sarif_path, &|| render_error_sarif(command, &msg));
    write(&sinks.evidence_path, &|| {
        Evidence::for_error(command, &msg)
            .with_subjects(subjects.iter().cloned())
            .to_json()
    });
}

/// A command line that is refused checks nothing, so a report from an earlier run must not
/// stand in for this one. Any other file is left alone, such as the report of another tool:
/// these words may name anything. Options stop at `--`; the words after it belong to the
/// probed server.
fn retire_reports(command: &str, args: &[String], err: &Error) {
    let end = args.iter().position(|arg| arg == "--");
    let args = args.get(..end.unwrap_or(args.len())).unwrap_or(args);
    // A run that failed later on has already said so in its reports.
    let stale = |flag: &str, kind: &str, error: &str| {
        (0..args.len())
            .filter_map(|i| take_option(args, i, flag).ok().flatten())
            .map(|(path, _)| PathBuf::from(path))
            .find(|path| {
                path.is_file()
                    && fs::read_to_string(path)
                        .is_ok_and(|old| old.contains(kind) && !old.contains(error))
            })
    };
    let sinks = OutputSinks {
        sarif_path: stale(
            "--sarif",
            "\"driver\": {\n          \"name\": \"scopedrift\"",
            "\"executionSuccessful\": false",
        ),
        evidence_path: stale(
            "--evidence",
            "\"schema\": \"thulite-evidence-v1\",\n  \"tool\": \"scopedrift\"",
            "\"outcome\": \"unknown\"",
        ),
        ..OutputSinks::default()
    };
    write_error_sinks(command, &sinks, err, &[]);
}

/// Runs `body`, recording any error in the requested report files together with
/// the inputs read so far.
fn with_error_sinks(
    command: &str,
    sinks: &OutputSinks,
    body: impl FnOnce(&mut Vec<Subject>) -> Result<u8>,
) -> Result<u8> {
    let mut subjects = Vec::new();
    body(&mut subjects).inspect_err(|err| {
        write_error_sinks(command, sinks, err, &subjects);
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "CLI argument parsing and comparison for `diff` and `check-attenuation`"
)]
fn run_comparison(command: &str, args: &[String]) -> Result<u8> {
    let attenuation = command == "check-attenuation";
    let (usage, left, right) = if attenuation {
        (ATTENUATION_USAGE, "parent", "child")
    } else {
        (DIFF_USAGE, "before", "after")
    };
    let mut format = FormatSelection::Auto;
    let mut fail_on = FailOn::Widening;
    let mut export_tests = None;
    let mut waivers_path: Option<PathBuf> = None;
    let mut sinks = OutputSinks::default();
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_out(usage)?;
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
        } else if !attenuation && let Some((val, step)) = take_option(args, i, "--fail-on")? {
            fail_on = parse_fail_on_arg(val)?;
            i += step;
        } else if !attenuation && let Some((val, step)) = take_output(args, i, "--export-tests")? {
            if export_tests.replace(PathBuf::from(val)).is_some() {
                return Err(Error::Usage("duplicate --export-tests".into()));
            }
            i += step;
        } else if !attenuation && let Some((val, step)) = take_option(args, i, "--waivers")? {
            waivers_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_output(args, i, "--sarif")? {
            sinks.sarif_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_output(args, i, "--evidence")? {
            sinks.evidence_path = Some(PathBuf::from(val));
            i += step;
        } else if arg == "--" {
            if let Some(rest) = args.get(i + 1..) {
                positionals.extend(rest.iter().cloned());
            }
            break;
        } else if arg.starts_with('-') && arg != "-" {
            return Err(Error::Usage(format!(
                "unknown option `{arg}` for `{command}`"
            )));
        } else {
            positionals.push(arg.clone());
            i += 1;
        }
    }

    let [before_arg, after_arg] = positionals.as_slice() else {
        return Err(Error::Usage(format!(
            "`{command}` requires exactly two positional arguments: <{left}> <{right}>"
        )));
    };
    if before_arg == "-" && after_arg == "-" {
        return Err(Error::Usage(format!(
            "cannot read both <{left}> and <{right}> from stdin `-`"
        )));
    }
    if let Some(path) = &export_tests {
        regression::check_destination(path, &sinks)?;
    }
    check_outputs(
        [Path::new(before_arg), Path::new(after_arg)]
            .into_iter()
            .chain(waivers_path.as_deref()),
        &[("--export-tests", export_tests.as_deref())],
        &sinks,
    )?;
    with_error_sinks(command, &sinks, |subjects| {
        let before_text = read_input(&format!("{left}_catalog"), before_arg, subjects)?;
        let after_text = read_input(&format!("{right}_catalog"), after_arg, subjects)?;

        let before_cat = parse_catalog(&before_text, format)?;
        let after_cat = parse_catalog(&after_text, format)?;
        let mut report = diff_catalogs(&before_cat, &after_cat);

        // A definite violation still fails. Never pass an incomplete comparison.
        if attenuation && !report.has_violation(fail_on) && !report.unresolved_refs.is_empty() {
            return Err(Error::Schema(format!(
                "cannot establish attenuation: {}",
                report.unresolved_refs.join(", ")
            )));
        }
        if let Some(path) = &waivers_path {
            let waiver_text = read_file("waivers", path, subjects)?;
            let waivers = parse_waivers(&waiver_text)?;
            apply_waivers(&mut report, &waivers);
        }

        if let Some(path) = &export_tests {
            regression::export(path, &report, &before_cat, &after_cat)?;
        }
        let artifact = if after_arg == "-" {
            None
        } else {
            Some(after_arg.as_str())
        };
        let evidence =
            Evidence::for_diff(command, &report, fail_on).with_subjects(subjects.iter().cloned());
        emit_diff_report(command, &report, fail_on, &sinks, artifact, &evidence)
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "CLI argument parsing and output for `lock`"
)]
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
            print_out(LOCK_USAGE)?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            json_output = true;
            i += 1;
        } else if let Some((val, step)) = take_option(args, i, "--format")? {
            format = parse_format_arg(val)?;
            i += step;
        } else if let Some((val, step)) = take_answer(args, i)? {
            output_path = val.map(PathBuf::from);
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

    let sig_path = sign_key
        .as_ref()
        .and(output_path.as_deref())
        .map(signature_path);
    check_outputs(
        [Path::new(input_arg)]
            .into_iter()
            .chain(sign_key.as_deref()),
        &[
            ("--output", output_path.as_deref()),
            ("the signature", sig_path.as_deref()),
        ],
        &OutputSinks::default(),
    )?;

    let input_text = read_input("catalog", input_arg, &mut Vec::new())?;
    let catalog = parse_catalog(&input_text, format)?;
    let lockfile = Lockfile::from_catalog(&catalog);
    let lock_toml = lockfile.to_toml();

    if let Some(out_path) = output_path {
        // Sign the exact buffer that is written, before touching either file.
        let signature = match sign_key {
            Some(key) => Some(sign_bytes_ssh(&key, &namespace, lock_toml.as_bytes())?),
            None => None,
        };
        write_file_bytes(&out_path, lock_toml.as_bytes())?;
        let sig_written = if let Some(signature) = signature {
            let sig_path = signature_path(&out_path);
            write_file_bytes(&sig_path, &signature)?;
            Some(sig_path)
        } else {
            None
        };
        if json_output {
            print_out(&render_lock_json(&lockfile))?;
        } else {
            let lock_sha = sha256_bytes_hex(lock_toml.as_bytes());
            let count = lockfile.tools.len();
            let unit = if lockfile.source_format == InputFormat::A2a {
                if count == 1 { "skill" } else { "skills" }
            } else if count == 1 {
                "tool"
            } else {
                "tools"
            };
            let clean_path = sanitize_terminal(&out_path.display().to_string());
            if let Some(sig_path) = sig_written {
                let clean_sig = sanitize_terminal(&sig_path.display().to_string());
                print_out(&format!(
                    "wrote {clean_path} ({count} {unit}, sha256={lock_sha}, sig={clean_sig})\n"
                ))?;
            } else {
                print_out(&format!(
                    "wrote {clean_path} ({count} {unit}, sha256={lock_sha})\n"
                ))?;
            }
        }
    } else if json_output {
        print_out(&render_lock_json(&lockfile))?;
    } else {
        print_out(&lock_toml)?;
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
    let mut sinks = OutputSinks::default();
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_out(VERIFY_USAGE)?;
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
        } else if let Some((val, step)) = take_output(args, i, "--sarif")? {
            sinks.sarif_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_output(args, i, "--evidence")? {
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

    check_outputs(
        [Path::new(input_arg), &lock_file_path]
            .into_iter()
            .chain(sig_path.as_deref())
            .chain(allowed_signers.as_deref())
            .chain(waivers_path.as_deref()),
        &[],
        &sinks,
    )?;
    with_error_sinks("verify", &sinks, |subjects| {
        // Pin, signature, parse and receipt all use this one buffer.
        let lock_text = read_file("lockfile", &lock_file_path, subjects)?;
        if let Some(expected) = &expect_lock_sha256 {
            verify_lockfile_sha256(lock_text.as_bytes(), expected)?;
        }
        if let (Some(sig), Some(signers), Some(ident)) = (&sig_path, &allowed_signers, &principal) {
            verify_bytes_ssh(lock_text.as_bytes(), sig, signers, ident, &namespace)?;
        }

        let lockfile = Lockfile::parse(&lock_text)?;

        let input_text = read_input("current_catalog", input_arg, subjects)?;
        let current = parse_catalog(&input_text, format)?;
        let mut report = lockfile.verify(&current);

        if let Some(path) = &waivers_path {
            let waiver_text = read_file("waivers", path, subjects)?;
            let waivers = parse_waivers(&waiver_text)?;
            apply_waivers(&mut report, &waivers);
        }

        let artifact = if input_arg == "-" {
            None
        } else {
            Some(input_arg.as_str())
        };
        let mut evidence = Evidence::for_diff("verify", &report, fail_on)
            .with_subjects(std::mem::take(subjects))
            .with_detail(
                "lockfile_sha256_pin_checked",
                JsonValue::Bool(expect_lock_sha256.is_some()),
            )
            .with_detail(
                "lockfile_ssh_signature_verified",
                JsonValue::Bool(sig_path.is_some()),
            );
        if let Some(ident) = &principal {
            evidence = evidence
                .with_detail("lockfile_ssh_principal", JsonValue::String(ident.clone()))
                .with_detail(
                    "lockfile_ssh_namespace",
                    JsonValue::String(namespace.clone()),
                );
        }
        emit_diff_report("verify", &report, fail_on, &sinks, artifact, &evidence)
    })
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
    let mut sinks = OutputSinks::default();
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_out(GIT_USAGE)?;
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
        } else if let Some((val, step)) = take_output(args, i, "--sarif")? {
            sinks.sarif_path = Some(PathBuf::from(val));
            i += step;
        } else if let Some((val, step)) = take_output(args, i, "--evidence")? {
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

    // The files in the work tree are not read, but they are what the paths name.
    let repo = repo_dir.as_deref().unwrap_or(Path::new("."));
    let mut inputs = vec![repo.join(&rel_path)];
    inputs.extend(waivers_from_base.as_ref().map(|path| repo.join(path)));
    inputs.extend(waivers_path.clone());
    check_outputs(inputs.iter().map(PathBuf::as_path), &[], &sinks)?;
    with_error_sinks("git", &sinks, |subjects| {
        let (base_rev, head_rev) = parse_rev_range(revspec)?;
        let mut read_blob = |role: &str, rev: &str, path: &str| -> Result<String> {
            let text = read_git_blob(repo_dir.as_deref(), rev, path)?;
            let name = format!("{rev}:{path}");
            subjects.push(Subject::of_bytes(role, &name, text.as_bytes()));
            Ok(text)
        };
        let before_text = read_blob("before_catalog", &base_rev, &rel_path)?;
        let after_text = read_blob("after_catalog", &head_rev, &rel_path)?;

        let before_cat = parse_catalog(&before_text, format)?;
        let after_cat = parse_catalog(&after_text, format)?;
        let mut report = diff_catalogs(&before_cat, &after_cat);

        if let Some(base_waiver_rel) = &waivers_from_base {
            let waiver_text = read_blob("waivers", &base_rev, base_waiver_rel)?;
            let waivers = parse_waivers(&waiver_text)?;
            apply_waivers(&mut report, &waivers);
        } else if let Some(path) = &waivers_path {
            let waiver_text = read_file("waivers", path, subjects)?;
            let waivers = parse_waivers(&waiver_text)?;
            apply_waivers(&mut report, &waivers);
        }

        let evidence =
            Evidence::for_diff("git", &report, fail_on).with_subjects(std::mem::take(subjects));
        emit_diff_report(
            "git",
            &report,
            fail_on,
            &sinks,
            Some(rel_path.as_str()),
            &evidence,
        )
    })
}

#[allow(
    clippy::too_many_lines,
    reason = "CLI argument parsing and transport dispatch for `probe`"
)]
fn run_probe(args: &[String]) -> Result<u8> {
    let mut clients: Vec<ClientIdentity> = Vec::new();
    let mut repeats: usize = 1;
    let mut timeout_ms: u64 = 10_000;
    let mut output_path: Option<PathBuf> = None;
    let mut url: Option<String> = None;
    let mut sinks = OutputSinks::default();
    let mut server_cmd: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_out(PROBE_USAGE)?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            sinks.json_output = true;
            i += 1;
        } else if arg == "--explain" {
            sinks.explain = true;
            i += 1;
        } else if let Some((val, step)) = take_option(args, i, "--url")? {
            url = Some(val.to_owned());
            i += step;
        } else if let Some((val, step)) = take_output(args, i, "--evidence")? {
            sinks.evidence_path = Some(PathBuf::from(val));
            i += step;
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
        } else if let Some((val, step)) = take_answer(args, i)? {
            output_path = val.map(PathBuf::from);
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

    if server_cmd.is_empty() && url.is_none() {
        return Err(Error::Usage(String::from(
            "`probe` requires a target: pass a server command after `--` (e.g. `scopedrift probe -- node server.js`) or `--url http://...`",
        )));
    }
    if !server_cmd.is_empty() && url.is_some() {
        return Err(Error::Usage(String::from(
            "`probe` accepts either a server command after `--` or `--url http://...`, not both",
        )));
    }
    let endpoint = url.as_deref().map(HttpEndpoint::parse).transpose()?;
    let target = match &endpoint {
        Some(endpoint) => ProbeTarget::Http(endpoint),
        None => ProbeTarget::Stdio(&server_cmd),
    };
    let multi_view = clients.len() > 1 || repeats > 1;
    if clients.is_empty() {
        clients.push(ClientIdentity {
            name: String::from("scopedrift"),
            version: String::from(VERSION),
        });
    }

    check_outputs(
        server_cmd.iter().map(Path::new),
        &[("--output", output_path.as_deref())],
        &sinks,
    )?;
    with_error_sinks("probe", &sinks, |subjects| {
        let report = probe_target_equivocation(
            target,
            &clients,
            repeats,
            Duration::from_millis(timeout_ms),
        )?;
        let mut merged = report.baseline.merged_tools_json.to_canonical_json();
        merged.push('\n');
        if let Some(out_path) = &output_path {
            write_file_bytes(out_path, merged.as_bytes())?;
            subjects.push(Subject::of_bytes(
                "output_catalog",
                &out_path.display().to_string(),
                merged.as_bytes(),
            ));
        }
        let evidence = Evidence::for_probe(&report).with_subjects(std::mem::take(subjects));
        write_evidence(&sinks, &evidence)?;

        // Single-shot capture prints the merged `{"tools":[...]}` JSON directly so it
        // pipes straight into `scopedrift lock -` or another tool. A pipe gets the
        // exact bytes the digests are made from; a terminal gets escapes in place of
        // characters that hide or reorder text.
        let on_terminal = io::stdout().is_terminal();
        let stdout_color = should_use_color(on_terminal);
        let rendered = if output_path.is_none() && !multi_view && !sinks.json_output {
            if on_terminal {
                visible_json(&merged)
            } else {
                merged
            }
        } else if sinks.json_output {
            render_probe_json(&report)
        } else {
            render_probe_human_styled(&report, sinks.explain, stdout_color)
        };
        print_out(&rendered)?;
        Ok(evidence.exit_code())
    })
}

fn run_audit_fleet(args: &[String]) -> Result<u8> {
    let mut format = FormatSelection::Auto;
    let mut sinks = OutputSinks::default();
    let mut positionals: Vec<String> = Vec::new();

    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-h" || arg == "--help" {
            print_out(FLEET_USAGE)?;
            return Ok(EXIT_CLEAN);
        } else if arg == "--json" {
            sinks.json_output = true;
            i += 1;
        } else if let Some((val, step)) = take_output(args, i, "--evidence")? {
            sinks.evidence_path = Some(PathBuf::from(val));
            i += step;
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

    let entries = label_fleet_entries(&positionals)?;
    check_outputs(entries.iter().map(|(_, path)| Path::new(path)), &[], &sinks)?;
    with_error_sinks("audit-fleet", &sinks, |subjects| {
        let mut catalogs = Vec::with_capacity(entries.len());
        for (server, path) in entries {
            let text = read_file("fleet_catalog", Path::new(&path), subjects)?;
            let catalog = parse_catalog(&text, format)?;
            catalogs.push(NamedCatalog { server, catalog });
        }
        let report = audit_fleet(&catalogs);
        let evidence = Evidence::for_fleet(&report).with_subjects(std::mem::take(subjects));
        write_evidence(&sinks, &evidence)?;
        let stdout_color = should_use_color(io::stdout().is_terminal());
        let rendered = if sinks.json_output {
            render_fleet_json(&report)
        } else {
            render_fleet_human_styled(&report, stdout_color)
        };
        print_out(&rendered)?;
        Ok(evidence.exit_code())
    })
}

/// Splits `[label=]path` arguments. Labels default to the file stem, or to the
/// whole path when two stems collide: servers sharing a label would be audited
/// as one and their cross-server findings lost.
fn label_fleet_entries(args: &[String]) -> Result<Vec<(String, String)>> {
    let stem = |path: &str| {
        Path::new(path)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(path)
            .to_owned()
    };
    let parsed: Vec<(Option<&str>, &str)> = args
        .iter()
        .map(|entry| match entry.split_once('=') {
            Some((label, path)) if !label.is_empty() && !path.is_empty() => (Some(label), path),
            _ => (None, entry.as_str()),
        })
        .collect();
    let mut out: Vec<(String, String)> = Vec::with_capacity(parsed.len());
    for &(label, path) in &parsed {
        let shared = parsed
            .iter()
            .filter(|&&(_, p)| stem(p) == stem(path))
            .count()
            > 1;
        let label = match label {
            Some(label) => label.to_owned(),
            None if shared => path.to_owned(),
            None => stem(path),
        };
        if out.iter().any(|(seen, _)| *seen == label) {
            return Err(Error::Usage(format!(
                "`audit-fleet` server label `{label}` is used twice; name each catalog with `label=path`"
            )));
        }
        out.push((label, path.to_owned()));
    }
    Ok(out)
}

fn emit_diff_report(
    command: &str,
    report: &scopedrift::DiffReport,
    fail_on: FailOn,
    sinks: &OutputSinks,
    artifact_path: Option<&str>,
    evidence: &Evidence,
) -> Result<u8> {
    if let Some(path) = &sinks.sarif_path {
        write_file_bytes(
            path,
            render_diff_sarif(command, report, fail_on, artifact_path).as_bytes(),
        )?;
    }
    write_evidence(sinks, evidence)?;
    let stdout_color = should_use_color(io::stdout().is_terminal());
    let rendered = if sinks.json_output {
        render_diff_json(command, report, fail_on)
    } else {
        render_diff_human_styled(command, report, fail_on, sinks.explain, stdout_color)
    };
    print_out(&rendered)?;
    Ok(evidence.exit_code())
}

/// What tells one file from another: every path to a regular file gives the same answer,
/// and so does every path to a place where there is no file yet. Devices and pipes have none.
fn file_id(path: &Path) -> Option<PathBuf> {
    match fs::metadata(path) {
        #[cfg(unix)]
        Ok(meta) if meta.is_file() => {
            use std::os::unix::fs::MetadataExt as _;
            Some(PathBuf::from(format!("{}:{}", meta.dev(), meta.ino())))
        }
        #[cfg(not(unix))]
        Ok(meta) if meta.is_file() => fs::canonicalize(path).ok(),
        Ok(_) => None,
        Err(_) => {
            // A link to a file that is not there yet names that file. Linux follows 40 links.
            let mut path = path.to_path_buf();
            for _ in 0..40 {
                let Ok(target) = fs::read_link(&path) else {
                    break;
                };
                path.pop();
                path.push(target);
            }
            let folder = path.parent().filter(|p| !p.as_os_str().is_empty());
            let folder = fs::canonicalize(folder.unwrap_or(Path::new("."))).ok()?;
            Some(folder.join(path.file_name()?))
        }
    }
}

/// Refuses an output that would destroy an input file or another output. Call it before the
/// error reports can write to one of them.
fn check_outputs<'a>(
    inputs: impl IntoIterator<Item = &'a Path>,
    outputs: &[(&str, Option<&Path>)],
    sinks: &OutputSinks,
) -> Result<()> {
    // The catalog may come from a file through stdin, as in `lock - -o x < x`.
    let stdin = Path::new("/dev/stdin");
    let mut taken: Vec<(PathBuf, String)> = inputs
        .into_iter()
        .map(|path| if path == Path::new("-") { stdin } else { path })
        .filter_map(|path| Some((file_id(path)?, String::from("is an input file"))))
        .collect();
    let reports = [
        ("--sarif", sinks.sarif_path.as_deref()),
        ("--evidence", sinks.evidence_path.as_deref()),
    ];
    for (name, path) in outputs.iter().chain(&reports) {
        let Some(path) = path else { continue };
        let Some(id) = file_id(path) else { continue };
        if let Some((_, why)) = taken.iter().find(|(other, _)| *other == id) {
            return Err(Error::Usage(format!(
                "`{name} {}` {why}; write it somewhere else",
                path.display()
            )));
        }
        taken.push((id, format!("names the same file as `{name}`")));
    }
    Ok(())
}

fn write_evidence(sinks: &OutputSinks, evidence: &Evidence) -> Result<()> {
    if let Some(path) = &sinks.evidence_path {
        write_file_bytes(path, evidence.to_json().as_bytes())?;
    }
    Ok(())
}

/// Writes an answer to stdout. A reader that left early, such as `head`, is not an error.
fn print_out(text: &str) -> Result<()> {
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(err) if err.kind() != io::ErrorKind::BrokenPipe => {
            Err(Error::io_write(Path::new("<stdout>"), err))
        }
        _ => Ok(()),
    }
}

fn write_file_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes).map_err(|err| Error::io_write(path, err))
}

fn read_input(role: &str, path: &str, subjects: &mut Vec<Subject>) -> Result<String> {
    if path == "-" {
        let mut bytes = Vec::new();
        io::stdin().read_to_end(&mut bytes)?;
        bind_input(role, "<stdin>", bytes, subjects)
    } else {
        read_file(role, Path::new(path), subjects)
    }
}

fn read_file(role: &str, path: &Path, subjects: &mut Vec<Subject>) -> Result<String> {
    let name = path.display().to_string();
    let bytes = fs::read(path).map_err(|err| Error::io_read(path, err))?;
    bind_input(role, &name, bytes, subjects)
}

/// Records the digest of the bytes just read, then decodes that same buffer.
fn bind_input(
    role: &str,
    name: &str,
    bytes: Vec<u8>,
    subjects: &mut Vec<Subject>,
) -> Result<String> {
    subjects.push(Subject::of_bytes(role, name, &bytes));
    String::from_utf8(bytes).map_err(|_| Error::Schema(format!("`{name}` is not valid UTF-8")))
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

/// The path an output option names. A word of its own that starts with `-` is the next option,
/// so the path was left out. `--evidence=-x` and `--evidence ./-x` name a file called that.
fn take_output<'a>(args: &'a [String], idx: usize, flag: &str) -> Result<Option<(&'a str, usize)>> {
    match take_option(args, idx, flag)? {
        Some((path, step)) if path.is_empty() || (step == 2 && path.starts_with('-')) => Err(
            Error::Usage(format!("option `{flag}` requires a file to write")),
        ),
        found => Ok(found),
    }
}

/// The value of `-o`, where `-` means stdout, as leaving the option out does.
fn take_answer(args: &[String], idx: usize) -> Result<Option<(Option<&str>, usize)>> {
    for flag in ["--output", "-o"] {
        if let Some(("-", step)) = take_option(args, idx, flag)? {
            return Ok(Some((None, step)));
        }
        if let Some((path, step)) = take_output(args, idx, flag)? {
            return Ok(Some((Some(path), step)));
        }
    }
    Ok(None)
}

fn parse_format_arg(val: &str) -> Result<FormatSelection> {
    FormatSelection::parse_name(val).ok_or_else(|| {
        Error::Usage(format!(
            "invalid `--format` value `{val}` (expected auto|mcp|openai|anthropic|manifest|a2a)"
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

const USAGE: &str = concat!(
    "scopedrift ",
    env!("CARGO_PKG_VERSION"),
    " - Deterministic diff engine & lockfile verifier for AI agent tool catalogs\n\n\
     USAGE:\n\
     \x20 scopedrift diff <before> <after> [--export-tests <new-file>] [--format <fmt>] [--fail-on <policy>] [--waivers <file>] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n\
     \x20 scopedrift replay <tests.json> --before|--after <catalog> [--format <fmt>]\n\
     \x20 scopedrift check-attenuation <parent> <child> [--format <fmt>] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n\
     \x20 scopedrift lock <input> [-o|--output <file>] [--format <fmt>] [--sign-key <key>] [--namespace <ns>] [--json]\n\
     \x20 scopedrift verify <input> --lock <file> [--expect-lock-sha256 <hex>] [--sig <file> --allowed-signers <file> --principal <id>] [--waivers <file>] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n\
     \x20 scopedrift git <base>..<head> --path <file> [--repo <dir>] [--waivers-from-base <file>|--waivers <file>] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n\
     \x20 scopedrift probe [--as <client[:ver]>]... [--repeat <N>] [--timeout-ms <N>] [-o <file>] [--evidence <file>] [--explain] [--json] (-- <server-cmd> [args...] | --url http://<host>[:port]/<path>)\n\
     \x20 scopedrift audit-fleet [--format <fmt>] [--evidence <file>] [--json] <[label=]file1> <[label=]file2> [...]\n\n\
     EXIT CODES:\n\
     \x20 0  Clean / within policy (or all violating findings covered by valid waivers)\n\
     \x20 1  Policy violation (unwaived drift, equivocation, or cross-server finding detected)\n\
     \x20 2  Usage error, parse error, incomplete paginated catalog, signature/pin failure, or I/O error\n"
);

const ATTENUATION_USAGE: &str = "USAGE:\n  scopedrift check-attenuation <parent> <child> [--format auto|mcp|openai|anthropic|manifest|a2a] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n\nFails on added authority, schema widening or suspicious text. Pass `-` for either catalog to read from stdin.\n";

const DIFF_USAGE: &str = "USAGE:\n\
     \x20 scopedrift diff <before> <after> [--export-tests <new-file>] [--format auto|mcp|openai|anthropic|manifest|a2a] [--fail-on widening|description|any] [--waivers <file.toml>] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n\n\
     Pass `-` for either <before> or <after> to read from stdin.\n";

const LOCK_USAGE: &str = "USAGE:\n\
     \x20 scopedrift lock <input> [-o|--output <file>] [--format auto|mcp|openai|anthropic|manifest|a2a] [--sign-key <keyfile>] [--namespace <ns>] [--json]\n\n\
     Generates a canonical SCOPEDRIFT-LOCK-1 lockfile and optionally signs it via `ssh-keygen -Y sign`.\n";

const VERIFY_USAGE: &str = "USAGE:\n\
     \x20 scopedrift verify <input> --lock <file> [--expect-lock-sha256 <hex>] [--sig <file> --allowed-signers <file> --principal <id> [--namespace <ns>]] [--format <fmt>] [--fail-on widening|description|any] [--waivers <file.toml>] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n";

const GIT_USAGE: &str = "USAGE:\n\
     \x20 scopedrift git <base>..<head> --path <repo-relative-file> [--repo <dir>] [--format <fmt>] [--fail-on widening|description|any] [--waivers-from-base <repo-relative-file>|--waivers <file.toml>] [--explain] [--json] [--sarif <file>] [--evidence <file>]\n";

const PROBE_USAGE: &str = "USAGE:\n\
     \x20 scopedrift probe [--as <client[:ver]>]... [--repeat <N>] [--timeout-ms <N>] [-o <file.json>] [--evidence <file>] [--explain] [--json] (-- <server-cmd> [args...] | --url http://<host>[:port]/<path>)\n\n\
     Captures a complete paginated MCP tools/list catalog over stdio or plaintext Streamable HTTP, or detects client/temporal equivocation across multiple `--as` identities or `--repeat` passes.\n";

const FLEET_USAGE: &str = "USAGE:\n\
     \x20 scopedrift audit-fleet [--format auto|mcp|openai|anthropic|manifest|a2a] [--evidence <file>] [--json] <[label=]file1> <[label=]file2> [...]\n\n\
     Audits multiple server catalogs for cross-server tool shadowing, confusable names, and private-read + external-egress pairs.\n";
