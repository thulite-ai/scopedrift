//! WASI entry point for the browser lab.
//!
//! Reads one JSON request from stdin and writes one JSON response to stdout:
//!
//! ```text
//! {"before": "<catalog text>", "after": "<catalog text>", "fail_on": "widening"}
//! {"exit_code": 1, "error": null, "human": "...", "report": "...", "evidence": "..."}
//! ```
//!
//! `report` and `evidence` are strings holding the exact bytes the command-line
//! tool would write. Exported functions would need an `unsafe` attribute, so
//! the module talks over WASI streams instead.

#![forbid(unsafe_code)]

use std::io::{self, Read as _, Write as _};

use scopedrift::json::{JsonNumber, JsonValue, parse_json};
use scopedrift::render::{render_diff_human_with_explain, render_diff_json};
use scopedrift::{
    Error, Evidence, FailOn, FormatSelection, Result, Subject, diff_catalogs, parse_catalog,
};

struct Response {
    error: JsonValue,
    human: String,
    report: String,
    evidence: Evidence,
}

fn field<'a>(request: &'a JsonValue, key: &str) -> Result<&'a str> {
    request
        .get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| Error::Usage(format!("request needs a string `{key}`")))
}

fn compare(request: &str, subjects: &mut Vec<Subject>) -> Result<Response> {
    let request = parse_json(request)?;
    let fail_on = field(&request, "fail_on")?;
    let fail_on = FailOn::parse_name(fail_on)
        .ok_or_else(|| Error::Usage(format!("unknown fail_on `{fail_on}`")))?;
    let mut catalog = |role: &str, key: &str| {
        let text = field(&request, key)?;
        subjects.push(Subject::of_bytes(
            role,
            &format!("{key}.json"),
            text.as_bytes(),
        ));
        parse_catalog(text, FormatSelection::Auto).map_err(|err| match err {
            Error::JsonParse {
                message,
                line,
                column,
            } => Error::Schema(format!("{key}.json:{line}:{column}: {message}")),
            other => other,
        })
    };
    let before = catalog("before_catalog", "before")?;
    let after = catalog("after_catalog", "after")?;
    let report = diff_catalogs(&before, &after);
    Ok(Response {
        error: JsonValue::Null,
        human: render_diff_human_with_explain("diff", &report, fail_on, true),
        report: render_diff_json("diff", &report, fail_on),
        evidence: Evidence::for_diff("diff", &report, fail_on),
    })
}

fn main() -> io::Result<()> {
    let mut request = String::new();
    io::stdin().read_to_string(&mut request)?;
    let mut subjects = Vec::new();
    let response = compare(&request, &mut subjects).unwrap_or_else(|err| {
        let message = err.to_string();
        Response {
            human: format!("scopedrift: {message}\n"),
            report: String::new(),
            evidence: Evidence::for_error("diff", &message),
            error: JsonValue::String(message),
        }
    });
    let evidence = response.evidence.with_subjects(subjects);
    let exit_code = JsonNumber::Int(i128::from(evidence.exit_code()));
    let body = JsonValue::Object(
        [
            ("exit_code", JsonValue::Number(exit_code)),
            ("error", response.error),
            ("human", JsonValue::String(response.human)),
            ("report", JsonValue::String(response.report)),
            ("evidence", JsonValue::String(evidence.to_json())),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect(),
    );
    io::stdout().write_all(body.to_canonical_json().as_bytes())
}
