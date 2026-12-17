//! Plaintext Streamable HTTP transport for [`crate::probe`].
//!
//! A minimal HTTP/1.1 client over [`std::net::TcpStream`]: one connection per
//! JSON-RPC message, `application/json` and `text/event-stream` responses,
//! `Mcp-Session-Id` and `MCP-Protocol-Version` headers, and a deadline that is
//! re-applied before every read and write.
//!
//! Deliberately unsupported: `https://` (no TLS client is bundled), redirects,
//! content codings, and resuming a dropped event stream.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs as _};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::json::JsonValue;
use crate::probe::{
    ClientIdentity, Incoming, MAX_MESSAGE_BYTES, MAX_SESSION_BYTES, Transport, classify_message,
    remaining, timed_out,
};

/// Maximum size of one response's status line and headers.
const MAX_HEAD_BYTES: usize = 64 * 1024;
/// Longest wait for a courtesy exchange (ping reply, session `DELETE`).
const COURTESY_WAIT: Duration = Duration::from_millis(500);

/// Validated `http://` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpEndpoint {
    host: String,
    port: u16,
    authority: String,
    path_and_query: String,
}

impl HttpEndpoint {
    /// Parses an `http://host[:port][/path][?query]` URL.
    ///
    /// # Errors
    /// Returns [`Error::Usage`] for `https://` and every other scheme, embedded
    /// credentials, and malformed hosts, ports or characters.
    pub fn parse(url: &str) -> Result<Self> {
        let usage = |msg: String| Err(Error::Usage(msg));
        let Some((scheme, rest)) = url.split_once("://") else {
            return usage(String::from("`--url` must start with `http://`"));
        };
        if scheme.eq_ignore_ascii_case("https") {
            return usage(String::from(
                "`--url` does not support `https://`: scopedrift bundles no TLS client. \
                 Terminate TLS in a local tunnel (for example `stunnel` or `socat`) and \
                 probe its `http://127.0.0.1:<port>` address",
            ));
        }
        if !scheme.eq_ignore_ascii_case("http") {
            return usage(format!(
                "unsupported `--url` scheme `{scheme}` (only `http://`)"
            ));
        }
        if !rest.bytes().all(|b| b.is_ascii_graphic()) {
            return usage(String::from(
                "`--url` may only contain printable ASCII without spaces",
            ));
        }
        let rest = rest.split('#').next().unwrap_or(rest);
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(split);
        if authority.contains('@') {
            return usage(String::from("`--url` must not embed credentials"));
        }
        let (host, port) = split_authority(authority)?;
        Ok(Self {
            host,
            port,
            authority: authority.to_owned(),
            path_and_query: if tail.starts_with('/') {
                tail.to_owned()
            } else {
                format!("/{tail}")
            },
        })
    }

    /// The URL without its query string, which may carry credentials.
    #[must_use]
    pub fn redacted_url(&self) -> String {
        let path = self
            .path_and_query
            .split('?')
            .next()
            .unwrap_or(&self.path_and_query);
        format!("http://{}{path}", self.authority)
    }

    fn connect(&self, deadline: Instant) -> Result<TcpStream> {
        let what = format!("connecting to {}", self.authority);
        let mut last_error = String::from("no address found");
        for addr in self.resolve(deadline)? {
            match TcpStream::connect_timeout(&addr, remaining(deadline, &what)?) {
                Ok(stream) => return Ok(stream),
                Err(e) if is_timeout(&e) => return Err(timed_out(&what)),
                Err(e) => last_error = e.to_string(),
            }
        }
        Err(Error::Probe(format!(
            "failed to connect to {}: {last_error}",
            self.authority
        )))
    }

    fn resolve(&self, deadline: Instant) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = self.host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, self.port)]);
        }
        // The system resolver has no timeout of its own.
        let (tx, rx) = mpsc::sync_channel(1);
        let target = (self.host.clone(), self.port);
        thread::spawn(move || {
            let _ = tx.send(target.to_socket_addrs().map(Iterator::collect));
        });
        let what = format!("resolving `{}`", self.host);
        match rx.recv_timeout(remaining(deadline, &what)?) {
            Ok(Ok(addrs)) => Ok(addrs),
            Ok(Err(e)) => Err(Error::Probe(format!(
                "failed to resolve `{}`: {e}",
                self.host
            ))),
            Err(_) => Err(timed_out(&what)),
        }
    }
}

fn split_authority(authority: &str) -> Result<(String, u16)> {
    let invalid = || Error::Usage(format!("invalid host or port `{authority}` in `--url`"));
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(invalid)?;
        host.parse::<std::net::Ipv6Addr>().map_err(|_| invalid())?;
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':').ok_or_else(invalid)?)
        };
        (host, port)
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let name_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b':'));
    let port = match port {
        None => 80,
        Some(text) if text.bytes().all(|b| b.is_ascii_digit()) => {
            text.parse::<u16>().map_err(|_| invalid())?
        }
        Some(_) => return Err(invalid()),
    };
    if !name_ok || port == 0 {
        return Err(invalid());
    }
    Ok((host.to_owned(), port))
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// One Streamable HTTP session.
pub(crate) struct HttpTransport<'a> {
    endpoint: &'a HttpEndpoint,
    user_agent: String,
    session_id: Option<String>,
    protocol_version: Option<String>,
    bytes_read: usize,
}

impl<'a> HttpTransport<'a> {
    pub(crate) fn new(endpoint: &'a HttpEndpoint, client: &ClientIdentity) -> Self {
        let token = |raw: &str| -> String {
            raw.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_') {
                        c
                    } else {
                        '-'
                    }
                })
                .collect()
        };
        Self {
            endpoint,
            user_agent: format!("{}/{}", token(&client.name), token(&client.version)),
            session_id: None,
            protocol_version: None,
            bytes_read: 0,
        }
    }

    /// Ends the session, if the server opened one, without reporting failures:
    /// servers may refuse `DELETE`, and the capture is already complete.
    pub(crate) fn close(&mut self, deadline: Instant) {
        if self.session_id.is_some() {
            let _ = self.exchange("DELETE", None, courtesy_deadline(deadline));
        }
    }

    fn exchange(
        &mut self,
        method: &str,
        body: Option<&str>,
        deadline: Instant,
    ) -> Result<Response> {
        let mut head = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\n\
             Accept: application/json, text/event-stream\r\nAccept-Encoding: identity\r\n\
             Connection: close\r\n",
            self.endpoint.path_and_query, self.endpoint.authority, self.user_agent
        );
        let mut header = |name: &str, value: &str| {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        };
        if let Some(session) = &self.session_id {
            header("Mcp-Session-Id", session);
        }
        if let Some(version) = &self.protocol_version {
            header("MCP-Protocol-Version", version);
        }
        if let Some(text) = body {
            header("Content-Type", "application/json");
            header("Content-Length", &text.len().to_string());
        }
        head.push_str("\r\n");
        head.push_str(body.unwrap_or(""));

        let mut stream = self.endpoint.connect(deadline)?;
        write_all_by(&mut stream, head.as_bytes(), deadline)?;
        let budget = MAX_SESSION_BYTES.saturating_sub(self.bytes_read);
        Response::read_head(Wire {
            stream,
            deadline,
            buffer: Vec::new(),
            consumed: 0,
            budget,
        })
    }

    fn post(&mut self, message: &JsonValue, deadline: Instant) -> Result<Response> {
        let response = self.exchange("POST", Some(&message.to_canonical_json()), deadline)?;
        match response.status {
            200..=299 => Ok(response),
            300..=399 => Err(Error::Probe(format!(
                "MCP server answered HTTP {} (redirects are not followed)",
                response.status
            ))),
            status => Err(Error::Probe(format!("MCP server answered HTTP {status}"))),
        }
    }

    fn note_usage(&mut self, response: &Response) {
        let budget = MAX_SESSION_BYTES.saturating_sub(self.bytes_read);
        self.bytes_read += budget.saturating_sub(response.wire.budget);
    }

    fn read_json_response(response: &mut Response, id: i128) -> Result<JsonValue> {
        let mut body = Vec::new();
        while let Some(chunk) = response.next_chunk()? {
            extend_capped(&mut body, &chunk)?;
        }
        match classify_message(&utf8(body)?, id)? {
            Incoming::Response(value) => Ok(value),
            Incoming::Ping(_) | Incoming::Ignored => Err(Error::Probe(format!(
                "MCP server's JSON body does not answer id={id}"
            ))),
        }
    }

    /// Reads events until the response arrives; the server may keep the stream
    /// open afterwards.
    fn read_event_stream(
        &mut self,
        response: &mut Response,
        id: i128,
        deadline: Instant,
    ) -> Result<JsonValue> {
        let mut parser = EventParser::default();
        while let Some(chunk) = response.next_chunk()? {
            for event in parser.feed(&chunk)? {
                match classify_message(&utf8(event)?, id)? {
                    Incoming::Response(value) => return Ok(value),
                    // A single-threaded server may not accept the reply until
                    // this stream ends, so it must not stall the probe.
                    Incoming::Ping(reply) => {
                        let _ = self.post(&reply, courtesy_deadline(deadline));
                    }
                    Incoming::Ignored => {}
                }
            }
        }
        Err(Error::Probe(format!(
            "MCP event stream ended before replying to id={id}"
        )))
    }
}

fn courtesy_deadline(deadline: Instant) -> Instant {
    Instant::now()
        .checked_add(COURTESY_WAIT)
        .map_or(deadline, |soon| soon.min(deadline))
}

impl Transport for HttpTransport<'_> {
    fn request(&mut self, message: &JsonValue, id: i128, deadline: Instant) -> Result<JsonValue> {
        let mut response = self.post(message, deadline)?;
        if self.session_id.is_none()
            && let Some(session) = response.header("mcp-session-id")?
        {
            self.session_id = Some(header_token("Mcp-Session-Id", session)?);
        }
        if let Some(coding) = response.header("content-encoding")?
            && !coding.eq_ignore_ascii_case("identity")
        {
            return Err(Error::Probe(String::from(
                "MCP server used a content coding the probe did not accept",
            )));
        }
        let media = response.header("content-type")?.unwrap_or("");
        let media = media
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let outcome = match media.as_str() {
            "application/json" => Self::read_json_response(&mut response, id),
            "text/event-stream" => self.read_event_stream(&mut response, id, deadline),
            _ => Err(Error::Probe(format!(
                "MCP server answered id={id} with neither `application/json` nor `text/event-stream`"
            ))),
        };
        self.note_usage(&response);
        outcome
    }

    fn notify(&mut self, message: &JsonValue, deadline: Instant) -> Result<()> {
        self.post(message, deadline).map(|_| ())
    }

    fn negotiated(&mut self, version: &str) -> Result<()> {
        self.protocol_version = Some(header_token("protocolVersion", version)?);
        Ok(())
    }
}

/// Accepts a server-chosen value for reuse in a request header only if it is
/// visible ASCII, which also rules out header injection.
fn header_token(name: &str, value: &str) -> Result<String> {
    if value.is_empty() || value.len() > 4096 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::Probe(format!(
            "MCP server sent an invalid `{name}` value"
        )));
    }
    Ok(value.to_owned())
}

fn utf8(bytes: Vec<u8>) -> Result<String> {
    String::from_utf8(bytes)
        .map_err(|_| Error::Probe(String::from("MCP server sent a non-UTF-8 message")))
}

fn extend_capped(buf: &mut Vec<u8>, more: &[u8]) -> Result<()> {
    if buf.len().saturating_add(more.len()) > MAX_MESSAGE_BYTES {
        return Err(Error::Probe(format!(
            "MCP server message exceeded maximum length ({MAX_MESSAGE_BYTES} bytes)"
        )));
    }
    buf.extend_from_slice(more);
    Ok(())
}

fn write_all_by(stream: &mut TcpStream, mut data: &[u8], deadline: Instant) -> Result<()> {
    let what = "sending an HTTP request";
    while !data.is_empty() {
        let sent = stream
            .set_write_timeout(Some(remaining(deadline, what)?))
            .and_then(|()| stream.write(data));
        match sent {
            Ok(0) => {
                return Err(Error::Probe(String::from(
                    "MCP server closed the connection during a request",
                )));
            }
            Ok(n) => data = data.get(n..).unwrap_or(&[]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if is_timeout(&e) => return Err(timed_out(what)),
            Err(e) => return Err(Error::Probe(format!("failed {what}: {e}"))),
        }
    }
    Ok(())
}

/// Buffered, deadline-bound and size-bound connection reader.
struct Wire {
    stream: TcpStream,
    deadline: Instant,
    buffer: Vec<u8>,
    consumed: usize,
    budget: usize,
}

impl Wire {
    fn available(&self) -> &[u8] {
        self.buffer.get(self.consumed..).unwrap_or(&[])
    }

    /// Reads more bytes; returns `false` at end of stream.
    fn fill(&mut self) -> Result<bool> {
        let what = "waiting for an HTTP response";
        self.buffer.drain(..self.consumed);
        self.consumed = 0;
        let mut chunk = [0u8; 8192];
        loop {
            let read = self
                .stream
                .set_read_timeout(Some(remaining(self.deadline, what)?))
                .and_then(|()| self.stream.read(&mut chunk));
            match read {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    self.budget = self.budget.checked_sub(n).ok_or_else(|| {
                        Error::Probe(String::from(
                            "MCP server exceeded maximum session byte ceiling (32 MiB)",
                        ))
                    })?;
                    self.buffer.extend_from_slice(chunk.get(..n).unwrap_or(&[]));
                    return Ok(true);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if is_timeout(&e) => return Err(timed_out(what)),
                Err(e) => return Err(Error::Probe(format!("failed {what}: {e}"))),
            }
        }
    }

    /// Reads one line without its terminator.
    fn line(&mut self, max: usize) -> Result<String> {
        let mut scanned = 0;
        loop {
            let found = self
                .available()
                .iter()
                .skip(scanned)
                .position(|&b| b == b'\n');
            if let Some(offset) = found {
                let end = scanned + offset;
                let raw = self.available().get(..end).unwrap_or(&[]);
                let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
                let text = std::str::from_utf8(raw)
                    .map_err(|_| malformed("non-UTF-8 header"))?
                    .to_owned();
                self.consumed += end + 1;
                return Ok(text);
            }
            scanned = self.available().len();
            if scanned > max {
                return Err(malformed("oversized header line"));
            }
            if !self.fill()? {
                return Err(malformed("truncated response"));
            }
        }
    }

    /// Takes up to `max` buffered bytes, reading when none are buffered.
    /// Returns an empty vector at end of stream.
    fn take(&mut self, max: usize) -> Result<Vec<u8>> {
        if self.available().is_empty() && !self.fill()? {
            return Ok(Vec::new());
        }
        let available = self.available();
        let out = available
            .get(..max.min(available.len()))
            .unwrap_or(&[])
            .to_vec();
        self.consumed += out.len();
        Ok(out)
    }
}

fn malformed(what: &str) -> Error {
    Error::Probe(format!("malformed HTTP response: {what}"))
}

enum Framing {
    Length(usize),
    /// Bytes left in the current chunk; `None` before the first chunk.
    Chunked(Option<usize>),
    UntilClose,
    Done,
}

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    framing: Framing,
    wire: Wire,
}

impl Response {
    fn read_head(mut wire: Wire) -> Result<Self> {
        loop {
            let status_line = wire.line(MAX_HEAD_BYTES)?;
            let status = parse_status(&status_line)?;
            let mut headers = Vec::new();
            let mut size = status_line.len();
            loop {
                let line = wire.line(MAX_HEAD_BYTES)?;
                if line.is_empty() {
                    break;
                }
                size += line.len();
                if size > MAX_HEAD_BYTES {
                    return Err(malformed("oversized headers"));
                }
                let (name, value) = line
                    .split_once(':')
                    .filter(|(name, _)| !name.is_empty() && !name.contains([' ', '\t']))
                    .ok_or_else(|| malformed("invalid header line"))?;
                headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
            }
            if (100..200).contains(&status) {
                continue;
            }
            let mut response = Self {
                status,
                headers,
                framing: Framing::UntilClose,
                wire,
            };
            response.framing = response.body_framing()?;
            return Ok(response);
        }
    }

    /// Returns a header that may occur at most once.
    fn header(&self, name: &str) -> Result<Option<&str>> {
        let mut found = self.headers.iter().filter(|(n, _)| n == name);
        let first = found.next().map(|(_, value)| value.as_str());
        if found.next().is_some() {
            return Err(malformed("repeated header"));
        }
        Ok(first)
    }

    fn body_framing(&self) -> Result<Framing> {
        if self.status == 204 {
            return Ok(Framing::Done);
        }
        if let Some(coding) = self.header("transfer-encoding")? {
            if !coding.eq_ignore_ascii_case("chunked") {
                return Err(malformed("unsupported transfer coding"));
            }
            return Ok(Framing::Chunked(None));
        }
        match self.header("content-length")? {
            None => Ok(Framing::UntilClose),
            Some(text) if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => text
                .parse()
                .map(Framing::Length)
                .map_err(|_| malformed("invalid Content-Length")),
            Some(_) => Err(malformed("invalid Content-Length")),
        }
    }

    /// Returns the next decoded body bytes, or `None` at the end of the body.
    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            match self.framing {
                Framing::Done | Framing::Length(0) => return Ok(None),
                Framing::UntilClose => {
                    let data = self.wire.take(usize::MAX)?;
                    return Ok((!data.is_empty()).then_some(data));
                }
                Framing::Length(left) => {
                    let data = self.body_bytes(left)?;
                    self.framing = Framing::Length(left - data.len());
                    return Ok(Some(data));
                }
                Framing::Chunked(Some(left)) if left > 0 => {
                    let data = self.body_bytes(left)?;
                    self.framing = Framing::Chunked(Some(left - data.len()));
                    return Ok(Some(data));
                }
                Framing::Chunked(previous) => {
                    if previous.is_some() && !self.wire.line(2)?.is_empty() {
                        return Err(malformed("invalid chunk terminator"));
                    }
                    let line = self.wire.line(1024)?;
                    let digits = line.split(';').next().unwrap_or("").trim();
                    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(malformed("invalid chunk size"));
                    }
                    let size = usize::from_str_radix(digits, 16)
                        .map_err(|_| malformed("invalid chunk size"))?;
                    // Trailers after the last chunk carry nothing the probe uses.
                    self.framing = if size == 0 {
                        Framing::Done
                    } else {
                        Framing::Chunked(Some(size))
                    };
                }
            }
        }
    }

    fn body_bytes(&mut self, left: usize) -> Result<Vec<u8>> {
        let data = self.wire.take(left)?;
        if data.is_empty() {
            return Err(malformed("truncated body"));
        }
        Ok(data)
    }
}

fn parse_status(line: &str) -> Result<u16> {
    let mut parts = line.splitn(3, ' ');
    let version_ok = matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0"));
    let status = parts
        .next()
        .filter(|code| code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|code| code.parse::<u16>().ok());
    match status {
        Some(code) if version_ok && code >= 100 => Ok(code),
        _ => Err(malformed("invalid status line")),
    }
}

/// Incremental `text/event-stream` parser yielding the data of each `message`
/// event.
#[derive(Default)]
struct EventParser {
    line: Vec<u8>,
    data: Option<Vec<u8>>,
    other_type: bool,
    after_cr: bool,
    started: bool,
}

impl EventParser {
    fn feed(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut events = Vec::new();
        for &b in bytes {
            let after_cr = std::mem::replace(&mut self.after_cr, b == b'\r');
            match b {
                b'\n' if after_cr => {}
                b'\n' | b'\r' => {
                    let mut line = std::mem::take(&mut self.line);
                    if !std::mem::replace(&mut self.started, true)
                        && line.starts_with(b"\xEF\xBB\xBF")
                    {
                        line.drain(..3);
                    }
                    events.extend(self.end_line(&line)?);
                }
                _ => extend_capped(&mut self.line, &[b])?,
            }
        }
        Ok(events)
    }

    fn end_line(&mut self, line: &[u8]) -> Result<Option<Vec<u8>>> {
        if line.is_empty() {
            let data = self.data.take();
            let other_type = std::mem::take(&mut self.other_type);
            return Ok(data.filter(|_| !other_type));
        }
        let colon = line.iter().position(|&b| b == b':').unwrap_or(line.len());
        let (field, rest) = line.split_at(colon);
        let value = rest.strip_prefix(b":").unwrap_or(rest);
        let value = value.strip_prefix(b" ").unwrap_or(value);
        match field {
            b"data" => {
                if let Some(data) = &mut self.data {
                    extend_capped(data, b"\n")?;
                }
                extend_capped(self.data.get_or_insert_default(), value)?;
            }
            b"event" => self.other_type = !value.is_empty() && value != b"message",
            // Comments, `id`, `retry` and unknown fields.
            _ => {}
        }
        Ok(None)
    }
}
