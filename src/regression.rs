//! Data-only schema tests. Replay checks the saved values and never calls a tool.
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::Path;

use scopedrift::json::{JsonValue as Json, parse_json};
use scopedrift::witness::validate_value;
use scopedrift::{
    Catalog, DiffReport, Error, FormatSelection, Result, WitnessStatus, parse_catalog,
};

const FORMAT: &str = "scopedrift-tests-v1";
const USAGE: &str = "scopedrift replay <tests.json> --before|--after <catalog> [--format <fmt>]";

fn invalid(msg: &str) -> Error {
    Error::Schema(format!("regression tests: {msg}"))
}

fn field<'a>(row: &'a Json, key: &str) -> Result<&'a str> {
    row.get(key)
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid(&format!("missing or invalid {key}")))
}

fn evaluate(row: &Json, catalog: &Catalog) -> Result<bool> {
    let tool = field(row, "tool")?;
    let path = field(row, "path")?;
    let value = row.get("value").ok_or_else(|| invalid("missing value"))?;
    let spec = catalog
        .tools
        .get(tool)
        .ok_or_else(|| invalid(&format!("no tool {tool}")))?;
    let schema = match path.split(['.', '[']).next() {
        Some("inputSchema") => &spec.input_schema,
        Some("outputSchema") => &spec.output_schema,
        _ => return Err(invalid("unknown schema path")),
    };
    // Missing schemas have the same unconstrained semantics as witness synthesis.
    let empty = Json::Object(std::collections::BTreeMap::new());
    validate_value(value, schema.as_ref().unwrap_or(&empty), 0)
        .ok_or_else(|| invalid(&format!("inconclusive validation for {tool} {path}")))
}

/// A new file cannot be canonicalized, but its parent directory can.
pub(super) fn check_destination(path: &Path, sinks: &super::OutputSinks) -> Result<()> {
    let destination = |p: &Path| {
        let parent = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = p
            .file_name()
            .ok_or_else(|| invalid("output must name a file"))?;
        let dir = fs::canonicalize(parent).map_err(|e| Error::io_write(p, e))?;
        Ok::<_, Error>(dir.join(name))
    };
    if path.try_exists().map_err(|e| Error::io_write(path, e))? || path.is_symlink() {
        return Err(invalid("--export-tests requires a new file"));
    }
    let target = destination(path)?;
    for other in [&sinks.sarif_path, &sinks.evidence_path]
        .into_iter()
        .flatten()
    {
        if other.is_symlink() && !other.exists() {
            return Err(invalid("report path is a dangling link"));
        }
        if destination(other)? == target {
            return Err(invalid("choose a distinct file for --export-tests"));
        }
    }
    Ok(())
}

pub(super) fn export(
    path: &Path,
    report: &DiffReport,
    before: &Catalog,
    after: &Catalog,
) -> Result<()> {
    let mut tests = Vec::new();
    for f in &report.findings {
        let Some(witness) = &f.witness else { continue };
        if witness.status != WitnessStatus::Verified {
            continue;
        }
        let value = witness
            .example_json
            .as_deref()
            .ok_or_else(|| invalid("missing witness"))?;
        let row = Json::Object(
            [
                ("tool".into(), Json::String(f.tool.clone())),
                ("path".into(), Json::String(f.path.clone())),
                ("value".into(), parse_json(value)?),
                ("before".into(), Json::Bool(false)),
                ("after".into(), Json::Bool(true)),
            ]
            .into(),
        );
        if evaluate(&row, before)? || !evaluate(&row, after)? {
            return Err(invalid("witness failed independent replay"));
        }
        tests.push(row);
    }
    let suite = Json::Object(
        [
            ("format".into(), Json::String(FORMAT.into())),
            ("tests".into(), Json::Array(tests)),
        ]
        .into(),
    );
    let mut file = File::create_new(path).map_err(|e| Error::io_write(path, e))?;
    writeln!(file, "{}", suite.to_canonical_json()).map_err(|e| Error::io_write(path, e))
}

pub(super) fn replay(args: &[String]) -> Result<u8> {
    if matches!(args, [flag] if flag=="--help" || flag=="-h") {
        super::print_out(&format!(
            "{USAGE}\nChecks the selected schema expectations without invoking any tool.\n"
        ))?;
        return Ok(0);
    }
    let [tests, side, input, rest @ ..] = args else {
        return Err(Error::Usage(USAGE.into()));
    };
    let expect = match side.as_str() {
        "--before" => false,
        "--after" => true,
        _ => return Err(Error::Usage(USAGE.into())),
    };
    let format = match rest {
        [] => FormatSelection::Auto,
        [arg, val] if arg == "--format" => super::parse_format_arg(val)?,
        _ => return Err(Error::Usage(USAGE.into())),
    };
    let read = |s: &str| fs::read_to_string(s).map_err(|err| Error::io_read(Path::new(s), err));
    let suite = parse_json(&read(tests)?)?;
    if field(&suite, "format")? != FORMAT {
        return Err(invalid("unsupported format"));
    }
    let cases = suite
        .get("tests")
        .and_then(Json::as_array)
        .filter(|c| !c.is_empty())
        .ok_or_else(|| invalid("expected at least one verified case"))?;
    let catalog = parse_catalog(&read(input)?, format)?;
    let mut failed = 0;
    let mut report = String::new();
    for (i, row) in cases.iter().enumerate() {
        if row.get("before") != Some(&Json::Bool(false))
            || row.get("after") != Some(&Json::Bool(true))
        {
            return Err(invalid("invalid before/after expectations"));
        }
        let accepted = evaluate(row, &catalog)?;
        let ok = accepted == expect;
        failed += usize::from(!ok);
        let label =
            super::sanitize_terminal(&format!("{} {}", field(row, "tool")?, field(row, "path")?));
        let _ = writeln!(
            report,
            "{}  {}  {label}  {}",
            i + 1,
            if ok { "PASS" } else { "FAIL" },
            if accepted { "accepted" } else { "rejected" }
        );
    }
    let _ = writeln!(report, "{} cases, {failed} failed ({side})", cases.len());
    super::print_out(&report)?;
    Ok(u8::from(failed != 0))
}
