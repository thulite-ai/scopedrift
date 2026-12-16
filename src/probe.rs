//! Live MCP stdio discovery probe and multi-client / temporal equivocation detector.
//!
//! Speaks bounded newline-delimited JSON-RPC 2.0 over stdio:
//! 1. `initialize` (with selectable `clientInfo` identity),
//! 2. `notifications/initialized`,
//! 3. Paginated `tools/list` following every non-null `nextCursor` (including
//!    empty string `""`, per MCP 2026-07-28 Pagination rules) under hard page,
//!    line-size, and timeout caps.
//!
//! Explicit non-claim: a server can still fingerprint a probe by timing,
//! environment, or transport behavior. A clean probe reports consistency only
//! across the observed client identities and repetitions.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Write as _};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::diff::{DiffReport, diff_catalogs};
use crate::error::{Error, Result};
use crate::json::{JsonNumber, JsonValue, parse_json};
use crate::model::{Catalog, InputFormat};
use crate::parse::{FormatSelection, parse_catalog};

/// Maximum number of pagination pages followed during one `tools/list` capture.
const MAX_PAGES: usize = 128;
/// Maximum byte size of a single JSON-RPC line read from a server.
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum total raw bytes read from one probe session.
const MAX_SESSION_BYTES: usize = 32 * 1024 * 1024;
/// Default MCP protocol version advertised in `initialize`.
const MCP_PROTOCOL_VERSION: &str = "2026-07-28";

/// Client identity advertised in MCP `initialize.params.clientInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// Client name (e.g. `claude-code`, `cursor`, `scopedrift`).
    pub name: String,
    /// Client version string.
    pub version: String,
}

impl ClientIdentity {
    /// Parses `name`, `name@version`, `name:version`, or `name/version` into a [`ClientIdentity`].
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        if let Some((name, version)) = raw
            .split_once('@')
            .or_else(|| raw.split_once(':'))
            .or_else(|| raw.split_once('/'))
            && !name.is_empty()
            && !version.is_empty()
        {
            Self {
                name: name.to_owned(),
                version: version.to_owned(),
            }
        } else {
            Self {
                name: raw.to_owned(),
                version: String::from("1.0.0"),
            }
        }
    }

    /// Canonical display label (`name@version`).
    #[must_use]
    pub fn label(&self) -> String {
        format!("{}@{}", self.name, self.version)
    }
}

/// Complete captured MCP discovery snapshot from one stdio probe session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeCapture {
    /// Client identity presented to the server.
    pub client: ClientIdentity,
    /// 1-based repetition index for this client identity.
    pub pass: usize,
    /// Server-advertised `serverInfo.name`, if present.
    pub server_name: Option<String>,
    /// Server-advertised `serverInfo.version`, if present.
    pub server_version: Option<String>,
    /// Server-advertised `instructions` string from `initialize`, if present.
    pub instructions: Option<String>,
    /// Number of `tools/list` pages fetched until `nextCursor` was absent/null.
    pub pages_fetched: usize,
    /// Merged raw `{"tools": [...]}` JSON value suitable for `scopedrift lock` or Redeye.
    pub merged_tools_json: JsonValue,
    /// Parsed canonical catalog.
    pub catalog: Catalog,
}

/// Divergence detected between baseline and another client/repetition view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationDelta {
    /// Label of the divergent observation (`client@ver #pass`).
    pub observation_label: String,
    /// Whether `initialize.result.instructions` changed from baseline.
    pub instructions_changed: bool,
    /// Baseline instructions, if changed.
    pub baseline_instructions: Option<String>,
    /// Divergent instructions, if changed.
    pub observed_instructions: Option<String>,
    /// Structural diff report between baseline catalog and divergent catalog.
    pub diff: DiffReport,
}

/// Aggregated result of probing one MCP server across clients and/or repetitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    /// First capture used as baseline.
    pub baseline: ProbeCapture,
    /// All captures in execution order (including baseline).
    pub captures: Vec<ProbeCapture>,
    /// Divergences observed against baseline (empty when consistent).
    pub divergences: Vec<EquivocationDelta>,
}

impl ProbeReport {
    /// Returns `true` if any client identity or repetition produced a different
    /// tool catalog or different server `instructions`.
    #[must_use]
    pub fn has_equivocation(&self) -> bool {
        !self.divergences.is_empty()
    }
}

/// Probes an MCP stdio command once with `client` under `timeout`.
///
/// # Errors
/// Returns [`Error::Probe`] or [`Error::Schema`] on spawn failure, timeout,
/// protocol error, cyclic cursor, page/size limit overflow, or invalid tool schema.
pub fn probe_mcp_stdio(
    cmd: &[String],
    client: &ClientIdentity,
    pass: usize,
    timeout: Duration,
) -> Result<ProbeCapture> {
    let Some(program) = cmd.first() else {
        return Err(Error::Probe(String::from("empty MCP server command")));
    };
    let args = cmd.get(1..).unwrap_or(&[]);

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| Error::Probe(format!("failed to spawn `{program}`: {e}")))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| Error::Probe(String::from("failed to capture server stdin")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Probe(String::from("failed to capture server stdout")))?;

    let (tx, rx) = mpsc::channel::<std::result::Result<String, String>>();
    let reader_handle = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut total_bytes = 0usize;
        loop {
            let mut buf = Vec::new();
            match read_bounded_line(&mut reader, MAX_LINE_BYTES) {
                Ok(None) => break,
                Ok(Some(bytes)) => {
                    total_bytes = total_bytes.saturating_add(bytes.len());
                    if total_bytes > MAX_SESSION_BYTES {
                        let _ = tx.send(Err(String::from(
                            "MCP server exceeded maximum session byte ceiling (32 MiB)",
                        )));
                        break;
                    }
                    buf.extend_from_slice(&bytes);
                    if let Ok(line) = String::from_utf8(buf) {
                        if tx.send(Ok(line)).is_err() {
                            break;
                        }
                    } else {
                        let _ = tx.send(Err(String::from(
                            "MCP server emitted non-UTF-8 bytes on stdout",
                        )));
                        break;
                    }
                }
                Err(msg) => {
                    let _ = tx.send(Err(msg));
                    break;
                }
            }
        }
    });

    let deadline = Instant::now() + timeout;
    let outcome = run_handshake_and_list(&mut stdin, &rx, client, pass, deadline);

    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader_handle.join();

    outcome
}

/// Runs a multi-client and/or multi-repetition equivocation probe against an
/// MCP stdio command.
///
/// # Errors
/// Returns [`Error::Probe`] or [`Error::Schema`] if any capture fails.
pub fn probe_equivocation(
    cmd: &[String],
    clients: &[ClientIdentity],
    repeats: usize,
    timeout: Duration,
) -> Result<ProbeReport> {
    if clients.is_empty() || repeats == 0 {
        return Err(Error::Usage(String::from(
            "probe requires at least one client identity and `--repeat >= 1`",
        )));
    }
    let mut captures = Vec::with_capacity(clients.len().saturating_mul(repeats));
    for client in clients {
        for pass in 1..=repeats {
            captures.push(probe_mcp_stdio(cmd, client, pass, timeout)?);
        }
    }
    let Some(baseline) = captures.first().cloned() else {
        return Err(Error::Probe(String::from("no probe captures collected")));
    };
    let mut divergences = Vec::new();
    for cap in captures.iter().skip(1) {
        let diff = diff_catalogs(&baseline.catalog, &cap.catalog);
        let instructions_changed = baseline.instructions != cap.instructions;
        if !diff.is_unchanged() || instructions_changed {
            divergences.push(EquivocationDelta {
                observation_label: format!("{} #{}", cap.client.label(), cap.pass),
                instructions_changed,
                baseline_instructions: baseline.instructions.clone(),
                observed_instructions: cap.instructions.clone(),
                diff,
            });
        }
    }
    Ok(ProbeReport {
        baseline,
        captures,
        divergences,
    })
}

fn read_bounded_line<R: std::io::BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> std::result::Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .map_err(|e| format!("failed reading server stdout: {e}"))?;
        if available.is_empty() {
            return if out.is_empty() {
                Ok(None)
            } else {
                Ok(Some(out))
            };
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = pos + 1;
            if out.len().saturating_add(chunk_len) > max_bytes {
                return Err(format!(
                    "MCP server JSON-RPC line exceeded maximum length ({max_bytes} bytes)"
                ));
            }
            if let Some(slice) = available.get(..chunk_len) {
                out.extend_from_slice(slice);
            }
            reader.consume(chunk_len);
            return Ok(Some(out));
        }
        let avail_len = available.len();
        if out.len().saturating_add(avail_len) > max_bytes {
            return Err(format!(
                "MCP server JSON-RPC line exceeded maximum length ({max_bytes} bytes)"
            ));
        }
        out.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

fn send_json_line(stdin: &mut std::process::ChildStdin, msg: &JsonValue) -> Result<()> {
    let mut line = msg.to_canonical_json();
    line.push('\n');
    stdin
        .write_all(line.as_bytes())
        .and_then(|()| stdin.flush())
        .map_err(|e| Error::Probe(format!("failed writing JSON-RPC request to server: {e}")))
}

fn recv_response_for_id(
    rx: &mpsc::Receiver<std::result::Result<String, String>>,
    expected_id: i128,
    deadline: Instant,
) -> Result<JsonValue> {
    loop {
        let now = Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            return Err(Error::Probe(format!(
                "timed out waiting for MCP JSON-RPC response id={expected_id}"
            )));
        };
        let line = match rx.recv_timeout(remaining) {
            Ok(Ok(l)) => l,
            Ok(Err(msg)) => return Err(Error::Probe(msg)),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(Error::Probe(format!(
                    "timed out waiting for MCP JSON-RPC response id={expected_id}"
                )));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(Error::Probe(format!(
                    "MCP server closed stdout before replying to id={expected_id}"
                )));
            }
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = parse_json(trimmed)?;
        let Some(obj) = parsed.as_object() else {
            continue;
        };
        // Ignore server-initiated notifications (objects with `method` and no matching `id`).
        if let Some(id_val) = obj.get("id")
            && matches!(id_val, JsonValue::Number(JsonNumber::Int(n)) if *n == expected_id)
        {
            if let Some(err_obj) = obj.get("error") {
                return Err(Error::Probe(format!(
                    "MCP server returned JSON-RPC error for id={expected_id}: {}",
                    err_obj.to_canonical_json()
                )));
            }
            return Ok(parsed);
        }
    }
}

#[allow(
    clippy::too_many_lines,
    reason = "sequential JSON-RPC handshake and paginated tools/list loop kept inline for clarity"
)]
fn run_handshake_and_list(
    stdin: &mut std::process::ChildStdin,
    rx: &mpsc::Receiver<std::result::Result<String, String>>,
    client: &ClientIdentity,
    pass: usize,
    deadline: Instant,
) -> Result<ProbeCapture> {
    // 1. Send `initialize`
    let mut client_info = BTreeMap::new();
    client_info.insert(String::from("name"), JsonValue::String(client.name.clone()));
    client_info.insert(
        String::from("version"),
        JsonValue::String(client.version.clone()),
    );
    let mut init_params = BTreeMap::new();
    init_params.insert(
        String::from("protocolVersion"),
        JsonValue::String(String::from(MCP_PROTOCOL_VERSION)),
    );
    init_params.insert(
        String::from("capabilities"),
        JsonValue::Object(BTreeMap::new()),
    );
    init_params.insert(String::from("clientInfo"), JsonValue::Object(client_info));

    let mut init_req = BTreeMap::new();
    init_req.insert(
        String::from("jsonrpc"),
        JsonValue::String(String::from("2.0")),
    );
    init_req.insert(String::from("id"), JsonValue::Number(JsonNumber::Int(1)));
    init_req.insert(
        String::from("method"),
        JsonValue::String(String::from("initialize")),
    );
    init_req.insert(String::from("params"), JsonValue::Object(init_params));
    send_json_line(stdin, &JsonValue::Object(init_req))?;

    let init_resp = recv_response_for_id(rx, 1, deadline)?;
    let init_result = init_resp
        .as_object()
        .and_then(|o| o.get("result"))
        .and_then(JsonValue::as_object)
        .ok_or_else(|| Error::Probe(String::from("MCP `initialize` response missing `result`")))?;

    let server_name = init_result
        .get("serverInfo")
        .and_then(JsonValue::as_object)
        .and_then(|s| s.get("name"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let server_version = init_result
        .get("serverInfo")
        .and_then(JsonValue::as_object)
        .and_then(|s| s.get("version"))
        .and_then(JsonValue::as_str)
        .map(str::to_owned);
    let instructions = init_result
        .get("instructions")
        .and_then(JsonValue::as_str)
        .map(str::to_owned);

    // 2. Send `notifications/initialized`
    let mut notif = BTreeMap::new();
    notif.insert(
        String::from("jsonrpc"),
        JsonValue::String(String::from("2.0")),
    );
    notif.insert(
        String::from("method"),
        JsonValue::String(String::from("notifications/initialized")),
    );
    send_json_line(stdin, &JsonValue::Object(notif))?;

    // 3. Paginate `tools/list` until `nextCursor` is absent or null
    let mut all_tools: Vec<JsonValue> = Vec::new();
    let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
    let mut next_cursor: Option<String> = None;
    let mut req_id: i128 = 2;
    let mut pages_fetched = 0usize;

    loop {
        if pages_fetched >= MAX_PAGES {
            return Err(Error::Probe(format!(
                "MCP pagination exceeded maximum page limit ({MAX_PAGES})"
            )));
        }
        let mut params = BTreeMap::new();
        if let Some(cur) = &next_cursor {
            params.insert(String::from("cursor"), JsonValue::String(cur.clone()));
        }
        let mut list_req = BTreeMap::new();
        list_req.insert(
            String::from("jsonrpc"),
            JsonValue::String(String::from("2.0")),
        );
        list_req.insert(
            String::from("id"),
            JsonValue::Number(JsonNumber::Int(req_id)),
        );
        list_req.insert(
            String::from("method"),
            JsonValue::String(String::from("tools/list")),
        );
        list_req.insert(String::from("params"), JsonValue::Object(params));
        send_json_line(stdin, &JsonValue::Object(list_req))?;

        let list_resp = recv_response_for_id(rx, req_id, deadline)?;
        req_id += 1;
        pages_fetched += 1;

        let result_obj = list_resp
            .as_object()
            .and_then(|o| o.get("result"))
            .and_then(JsonValue::as_object)
            .ok_or_else(|| {
                Error::Probe(String::from("MCP `tools/list` response missing `result`"))
            })?;
        let page_tools = result_obj
            .get("tools")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                Error::Probe(String::from(
                    "MCP `tools/list` response missing `result.tools` array",
                ))
            })?;
        all_tools.extend(page_tools.iter().cloned());

        match result_obj.get("nextCursor") {
            None | Some(JsonValue::Null) => break,
            Some(JsonValue::String(cur)) => {
                if !seen_cursors.insert(cur.clone()) {
                    return Err(Error::Probe(format!(
                        "MCP pagination loop detected: repeated `nextCursor` `{cur}`"
                    )));
                }
                next_cursor = Some(cur.clone());
            }
            Some(_) => {
                return Err(Error::Probe(String::from(
                    "MCP `tools/list` returned non-string `nextCursor`",
                )));
            }
        }
    }

    let mut merged = BTreeMap::new();
    merged.insert(String::from("tools"), JsonValue::Array(all_tools));
    let merged_tools_json = JsonValue::Object(merged);
    let catalog = parse_catalog(
        &merged_tools_json.to_canonical_json(),
        FormatSelection::Explicit(InputFormat::Mcp),
    )?;

    Ok(ProbeCapture {
        client: client.clone(),
        pass,
        server_name,
        server_version,
        instructions,
        pages_fetched,
        merged_tools_json,
        catalog,
    })
}
