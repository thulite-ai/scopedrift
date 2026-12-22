//! Live MCP discovery probe and multi-client / temporal equivocation detector.
//!
//! Speaks bounded JSON-RPC 2.0 over stdio or plaintext Streamable HTTP (see
//! [`crate::probe_http`]):
//! 1. `initialize` (with selectable `clientInfo` identity),
//! 2. `notifications/initialized`,
//! 3. Paginated `tools/list` following every non-null `nextCursor` (including
//!    empty string `""`, per MCP 2026-07-28 Pagination rules) under hard page,
//!    message-size, session-size and timeout caps.
//!
//! Server-initiated `ping` requests are answered; every other server request
//! (`roots/list`, `sampling/createMessage`, ...) is left unanswered.
//!
//! Explicit non-claim: a server can recognize a probe and behave for it. See
//! [`PROBE_NON_CLAIMS`]. A clean probe reports consistency only across the
//! observed client identities and repetitions.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufReader, Write as _};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::diff::{DiffReport, diff_catalogs};
use crate::error::{Error, Result};
use crate::json::{JsonNumber, JsonValue, parse_json};
use crate::model::{Catalog, InputFormat};
use crate::parse::{FormatSelection, parse_catalog};
use crate::probe_http::{HttpEndpoint, HttpTransport};

/// Maximum number of pagination pages followed during one `tools/list` capture.
const MAX_PAGES: usize = 128;
/// Maximum byte size of a single JSON-RPC message read from a server.
pub(crate) const MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum total raw bytes read from one probe session.
pub(crate) const MAX_SESSION_BYTES: usize = 32 * 1024 * 1024;
/// Messages buffered between the stdout reader thread and the handshake.
const READER_QUEUE: usize = 64;
/// Default MCP protocol version advertised in `initialize`.
const MCP_PROTOCOL_VERSION: &str = "2026-07-28";

/// What a probe result does not establish.
pub const PROBE_NON_CLAIMS: [&str; 4] = [
    "consistency_covers_only_the_observed_client_identities_and_repetitions",
    "server_can_fingerprint_probe_by_timing_environment_or_transport_behavior",
    "server_can_fingerprint_probe_by_initialize_shape_empty_capabilities_canonical_key_order_or_unanswered_callbacks_such_as_roots_list",
    "http_probe_is_plaintext_only_no_bundled_tls_client_and_no_peer_authentication",
];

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

/// Complete captured MCP discovery snapshot from one probe session.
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
    /// Transport used: `stdio` or `http`.
    pub transport: &'static str,
    /// Probed program name, or the URL without its query. Arguments and query
    /// strings are left out because they often carry credentials.
    pub target: String,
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

/// Server addressed by a probe.
#[derive(Debug, Clone, Copy)]
pub enum ProbeTarget<'a> {
    /// Command and arguments of a stdio server.
    Stdio(&'a [String]),
    /// Plaintext Streamable HTTP endpoint.
    Http(&'a HttpEndpoint),
}

impl ProbeTarget<'_> {
    fn capture(
        self,
        client: &ClientIdentity,
        pass: usize,
        timeout: Duration,
    ) -> Result<ProbeCapture> {
        match self {
            Self::Stdio(cmd) => probe_mcp_stdio(cmd, client, pass, timeout),
            Self::Http(endpoint) => probe_mcp_http(endpoint, client, pass, timeout),
        }
    }
}

/// Probes an MCP stdio command once with `client` under `timeout`.
///
/// On Unix the server runs in its own process group and the whole group is
/// killed when the probe ends, so helper processes do not outlive it. A process
/// that leaves the group (`setsid`) escapes the kill but cannot delay the
/// return: no read, write or thread join blocks past the deadline.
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
    let deadline = deadline_after(timeout)?;
    let mut transport = StdioTransport::spawn(cmd)?;
    run_handshake_and_list(&mut transport, client, pass, deadline)
}

/// Probes a Streamable HTTP MCP endpoint once with `client` under `timeout`.
///
/// # Errors
/// Returns [`Error::Probe`] or [`Error::Schema`] on connection failure, timeout,
/// HTTP or JSON-RPC protocol error, cyclic cursor, page/size limit overflow, or
/// invalid tool schema.
pub fn probe_mcp_http(
    endpoint: &HttpEndpoint,
    client: &ClientIdentity,
    pass: usize,
    timeout: Duration,
) -> Result<ProbeCapture> {
    let deadline = deadline_after(timeout)?;
    let mut transport = HttpTransport::new(endpoint, client);
    let outcome = run_handshake_and_list(&mut transport, client, pass, deadline);
    transport.close(deadline);
    outcome
}

fn deadline_after(timeout: Duration) -> Result<Instant> {
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| Error::Usage(String::from("probe timeout is too large")))
}

/// Request/response channel to one MCP server session.
pub(crate) trait Transport {
    /// Sends a request and waits for the response carrying `id`.
    fn request(&mut self, message: &JsonValue, id: i128, deadline: Instant) -> Result<JsonValue>;
    /// Sends a message that expects no response.
    fn notify(&mut self, message: &JsonValue, deadline: Instant) -> Result<()>;
    /// Records the protocol version negotiated by `initialize`.
    fn negotiated(&mut self, _version: &str) -> Result<()> {
        Ok(())
    }
}

/// Classified message received from a server.
pub(crate) enum Incoming {
    /// Response to the outstanding request.
    Response(JsonValue),
    /// Server `ping`; the value is the reply to send.
    Ping(JsonValue),
    /// Blank line, notification, or a server request the probe does not serve.
    Ignored,
}

/// Parses one JSON-RPC message and matches it against the outstanding request.
pub(crate) fn classify_message(text: &str, expected_id: i128) -> Result<Incoming> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Incoming::Ignored);
    }
    let parsed = parse_json(trimmed)?;
    let Some(obj) = parsed.as_object() else {
        return Ok(Incoming::Ignored);
    };
    let id = obj.get("id");
    // A message with `method` is a server request or notification, even when it
    // reuses the id the probe is waiting for.
    if let Some(method) = obj.get("method") {
        return Ok(match id {
            Some(id @ (JsonValue::String(_) | JsonValue::Number(_)))
                if method.as_str() == Some("ping") =>
            {
                Incoming::Ping(object([
                    ("jsonrpc", text_value("2.0")),
                    ("id", id.clone()),
                    ("result", JsonValue::Object(BTreeMap::new())),
                ]))
            }
            _ => Incoming::Ignored,
        });
    }
    if id != Some(&JsonValue::Number(JsonNumber::Int(expected_id))) {
        return Ok(Incoming::Ignored);
    }
    if let Some(err_obj) = obj.get("error") {
        return Err(Error::Probe(format!(
            "MCP server returned JSON-RPC error for id={expected_id}: {}",
            err_obj.to_canonical_json()
        )));
    }
    Ok(Incoming::Response(parsed))
}

/// Time left before `deadline`, or a timeout error naming `what`.
pub(crate) fn remaining(deadline: Instant, what: &str) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| timed_out(what))
}

pub(crate) fn timed_out(what: &str) -> Error {
    Error::Probe(format!("timed out {what}"))
}

type LineResult = std::result::Result<String, String>;

struct StdioTransport {
    child: Child,
    /// Lines for the writer thread; `None` once the session is shut down.
    to_writer: Option<mpsc::SyncSender<Vec<u8>>>,
    written: mpsc::Receiver<std::io::Result<()>>,
    lines: mpsc::Receiver<LineResult>,
}

impl StdioTransport {
    fn spawn(cmd: &[String]) -> Result<Self> {
        let Some((program, args)) = cmd.split_first() else {
            return Err(Error::Probe(String::from("empty MCP server command")));
        };
        let mut command = Command::new(program);
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(unix)]
        std::os::unix::process::CommandExt::process_group(&mut command, 0);
        let mut child = command
            .spawn()
            .map_err(|e| Error::Probe(format!("failed to spawn `{program}`: {e}")))?;

        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            kill_process_group(&mut child);
            return Err(Error::Probe(String::from(
                "failed to capture server stdin/stdout",
            )));
        };

        // Both pipes are served by detached threads: either can block for as
        // long as some descendant of the server holds the other end, so the
        // handshake only ever waits on channels with a timeout.
        let (line_tx, lines) = mpsc::sync_channel::<LineResult>(READER_QUEUE);
        thread::spawn(move || read_lines(stdout, &line_tx));
        let (to_writer, from_probe) = mpsc::sync_channel::<Vec<u8>>(1);
        let (ack_tx, written) = mpsc::sync_channel(1);
        thread::spawn(move || {
            for line in from_probe {
                let outcome = stdin.write_all(&line).and_then(|()| stdin.flush());
                if ack_tx.send(outcome).is_err() {
                    break;
                }
            }
        });

        Ok(Self {
            child,
            to_writer: Some(to_writer),
            written,
            lines,
        })
    }
}

impl Drop for StdioTransport {
    fn drop(&mut self) {
        self.to_writer = None;
        kill_process_group(&mut self.child);
    }
}

/// Kills the server and every process still in its group, then reaps it.
///
/// The group is signalled before the server is reaped, so its process group id
/// cannot have been reused.
fn kill_process_group(child: &mut Child) {
    #[cfg(unix)]
    {
        let group = format!("-{}", child.id());
        let quiet = |cmd: &mut Command| {
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        };
        // The shell's built-in covers systems without a `kill` program.
        if !quiet(Command::new("kill").args(["-KILL", "--", &group])) {
            quiet(Command::new("sh").args(["-c", "kill -KILL -- \"$1\"", "sh", &group]));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn read_lines(stdout: std::process::ChildStdout, lines: &mpsc::SyncSender<LineResult>) {
    let mut reader = BufReader::new(stdout);
    let mut total_bytes = 0usize;
    loop {
        let message = match read_bounded_line(&mut reader, MAX_MESSAGE_BYTES) {
            Ok(None) => return,
            Ok(Some(bytes)) => {
                total_bytes = total_bytes.saturating_add(bytes.len());
                if total_bytes > MAX_SESSION_BYTES {
                    Err(String::from(
                        "MCP server exceeded maximum session byte ceiling (32 MiB)",
                    ))
                } else {
                    String::from_utf8(bytes)
                        .map_err(|_| String::from("MCP server emitted non-UTF-8 bytes on stdout"))
                }
            }
            Err(msg) => Err(msg),
        };
        let failed = message.is_err();
        if lines.send(message).is_err() || failed {
            return;
        }
    }
}

impl Transport for StdioTransport {
    fn request(&mut self, message: &JsonValue, id: i128, deadline: Instant) -> Result<JsonValue> {
        self.notify(message, deadline)?;
        let what = format!("waiting for MCP JSON-RPC response id={id}");
        loop {
            let line = match self.lines.recv_timeout(remaining(deadline, &what)?) {
                Ok(Ok(line)) => line,
                Ok(Err(msg)) => return Err(Error::Probe(msg)),
                Err(mpsc::RecvTimeoutError::Timeout) => return Err(timed_out(&what)),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(Error::Probe(format!(
                        "MCP server closed stdout before replying to id={id}"
                    )));
                }
            };
            match classify_message(&line, id)? {
                Incoming::Response(response) => return Ok(response),
                Incoming::Ping(reply) => self.notify(&reply, deadline)?,
                Incoming::Ignored => {}
            }
        }
    }

    fn notify(&mut self, message: &JsonValue, deadline: Instant) -> Result<()> {
        let mut line = message.to_canonical_json();
        line.push('\n');
        let closed = || Error::Probe(String::from("MCP server session is closed"));
        self.to_writer
            .as_ref()
            .ok_or_else(closed)?
            .send(line.into_bytes())
            .map_err(|_| closed())?;
        let what = "writing a JSON-RPC message to the server";
        match self.written.recv_timeout(remaining(deadline, what)?) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(Error::Probe(format!(
                "failed writing JSON-RPC request to server: {e}"
            ))),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(timed_out(what)),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(closed()),
        }
    }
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
    probe_target_equivocation(ProbeTarget::Stdio(cmd), clients, repeats, timeout)
}

/// Runs a multi-client and/or multi-repetition equivocation probe against any
/// [`ProbeTarget`].
///
/// # Errors
/// Returns [`Error::Probe`] or [`Error::Schema`] if any capture fails.
pub fn probe_target_equivocation(
    target: ProbeTarget<'_>,
    clients: &[ClientIdentity],
    repeats: usize,
    timeout: Duration,
) -> Result<ProbeReport> {
    if clients.is_empty() || repeats == 0 {
        return Err(Error::Usage(String::from(
            "probe requires at least one client identity and `--repeat >= 1`",
        )));
    }
    let mut captures = Vec::new();
    for client in clients {
        for pass in 1..=repeats {
            captures.push(target.capture(client, pass, timeout)?);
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
    let (transport, target) = match target {
        ProbeTarget::Stdio(cmd) => ("stdio", cmd.first().cloned().unwrap_or_default()),
        ProbeTarget::Http(endpoint) => ("http", endpoint.redacted_url()),
    };
    Ok(ProbeReport {
        transport,
        target,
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

fn text_value(text: &str) -> JsonValue {
    JsonValue::String(text.to_owned())
}

fn object<const N: usize>(entries: [(&str, JsonValue); N]) -> JsonValue {
    JsonValue::Object(
        entries
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect(),
    )
}

fn request_message(id: i128, method: &str, params: JsonValue) -> JsonValue {
    object([
        ("jsonrpc", text_value("2.0")),
        ("id", JsonValue::Number(JsonNumber::Int(id))),
        ("method", text_value(method)),
        ("params", params),
    ])
}

fn run_handshake_and_list(
    transport: &mut dyn Transport,
    client: &ClientIdentity,
    pass: usize,
    deadline: Instant,
) -> Result<ProbeCapture> {
    // 1. Send `initialize`
    let init_params = object([
        ("protocolVersion", text_value(MCP_PROTOCOL_VERSION)),
        ("capabilities", JsonValue::Object(BTreeMap::new())),
        (
            "clientInfo",
            object([
                ("name", text_value(&client.name)),
                ("version", text_value(&client.version)),
            ]),
        ),
    ]);
    let init_resp =
        transport.request(&request_message(1, "initialize", init_params), 1, deadline)?;
    let init_result = init_resp
        .as_object()
        .and_then(|o| o.get("result"))
        .and_then(JsonValue::as_object)
        .ok_or_else(|| Error::Probe(String::from("MCP `initialize` response missing `result`")))?;
    if let Some(version) = init_result
        .get("protocolVersion")
        .and_then(JsonValue::as_str)
    {
        transport.negotiated(version)?;
    }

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
    transport.notify(
        &object([
            ("jsonrpc", text_value("2.0")),
            ("method", text_value("notifications/initialized")),
        ]),
        deadline,
    )?;

    // 3. Paginate `tools/list`
    let (all_tools, pages_fetched) = list_all_tools(transport, deadline)?;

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

/// Follows `tools/list` pages until `nextCursor` is absent or null.
fn list_all_tools(
    transport: &mut dyn Transport,
    deadline: Instant,
) -> Result<(Vec<JsonValue>, usize)> {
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
        let params = match &next_cursor {
            Some(cursor) => object([("cursor", text_value(cursor))]),
            None => JsonValue::Object(BTreeMap::new()),
        };
        let list_resp = transport.request(
            &request_message(req_id, "tools/list", params),
            req_id,
            deadline,
        )?;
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
        // A saved snapshot with this marker is refused; a live page is too.
        if let Some(kind) = result_obj.get("resultType")
            && kind.as_str() != Some("complete")
        {
            return Err(Error::Schema(format!(
                "incomplete MCP `tools/list` page: `resultType` is `{}` (expected `\"complete\"`)",
                kind.to_canonical_json()
            )));
        }
        all_tools.extend(page_tools.iter().cloned());

        match result_obj.get("nextCursor") {
            None | Some(JsonValue::Null) => return Ok((all_tools, pages_fetched)),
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
}
