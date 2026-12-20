//! Loopback HTTP readiness verification against FastAPI's `GET /api/v1/ready`.
//!
//! Uses a direct `127.0.0.1` TCP connection with strict timeouts and bounded
//! response reading so readiness confirms the actual FastAPI readiness payload
//! (`status == "ready"` and `checks.database == "ok"`) without external HTTP
//! dependencies or accidental proxy/DNS hops.

use crate::backend::config::ApiToken;
use serde::Deserialize;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::Duration;

const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const READY_PATH: &str = "/api/v1/ready";

/// Result of a single readiness probe attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadinessOutcome {
    Ready,
    NotReady(String),
}

/// Trait enabling deterministic unit testing of readiness polling.
pub trait ReadinessProbe: Send + Sync {
    fn check_ready(&self, port: u16, timeout: Duration) -> ReadinessOutcome;

    /// Probe with the launch token; every backend route requires it.
    fn check_ready_with_token(
        &self,
        port: u16,
        _token: &ApiToken,
        timeout: Duration,
    ) -> ReadinessOutcome {
        self.check_ready(port, timeout)
    }
}

/// Real loopback HTTP/1.1 probe targeting `http://127.0.0.1:<port>/api/v1/ready`.
#[derive(Debug, Default, Clone)]
pub struct LoopbackReadinessProbe;

#[derive(Debug, Deserialize)]
struct ReadyChecks {
    database: String,
}

#[derive(Debug, Deserialize)]
struct ReadyPayload {
    status: String,
    checks: ReadyChecks,
}

impl ReadinessProbe for LoopbackReadinessProbe {
    fn check_ready(&self, port: u16, timeout: Duration) -> ReadinessOutcome {
        probe_ready(port, timeout, "")
    }

    fn check_ready_with_token(
        &self,
        port: u16,
        token: &ApiToken,
        timeout: Duration,
    ) -> ReadinessOutcome {
        let authorization = format!("Authorization: Bearer {}\r\n", token.expose_secret());
        probe_ready(port, timeout, &authorization)
    }
}

fn probe_ready(port: u16, timeout: Duration, authorization: &str) -> ReadinessOutcome {
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(err) => return ReadinessOutcome::NotReady(format!("connect failed: {err}")),
    };

    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let request = format!(
            "GET {READY_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nAccept: application/json\r\n{authorization}\r\n"
        );
    if let Err(err) = stream.write_all(request.as_bytes()) {
        return ReadinessOutcome::NotReady(format!("request write failed: {err}"));
    }

    let mut buf = Vec::with_capacity(1024);
    let mut limited = stream.take(MAX_RESPONSE_BYTES as u64);
    if let Err(err) = limited.read_to_end(&mut buf) {
        return ReadinessOutcome::NotReady(format!("response read failed: {err}"));
    }

    parse_readiness_http_response(&buf)
}

/// Parse an HTTP/1.1 response from `/api/v1/ready` and verify HTTP 200 + JSON readiness payload.
pub fn parse_readiness_http_response(raw: &[u8]) -> ReadinessOutcome {
    let text = match std::str::from_utf8(raw) {
        Ok(t) => t,
        Err(_) => return ReadinessOutcome::NotReady("non-UTF-8 HTTP response".to_string()),
    };

    let Some((header_block, body_raw)) = text.split_once("\r\n\r\n") else {
        return ReadinessOutcome::NotReady("malformed HTTP response (missing headers)".to_string());
    };

    let status_line = header_block.lines().next().unwrap_or_default();
    let status_code: Option<u16> = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok());

    match status_code {
        Some(200) => {}
        Some(code) => {
            return ReadinessOutcome::NotReady(format!("readiness endpoint returned HTTP {code}"));
        }
        None => {
            return ReadinessOutcome::NotReady("missing HTTP status code".to_string());
        }
    }

    // Handle chunked transfer encoding defensively if ever emitted by an ASGI server.
    let is_chunked = header_block.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let json_body = if is_chunked {
        decode_chunked_body(body_raw).unwrap_or_else(|| body_raw.to_string())
    } else {
        body_raw.to_string()
    };

    match serde_json::from_str::<ReadyPayload>(json_body.trim()) {
        Ok(payload) if payload.status == "ready" && payload.checks.database == "ok" => {
            ReadinessOutcome::Ready
        }
        Ok(payload) => ReadinessOutcome::NotReady(format!(
            "backend reported status='{}', database='{}'",
            payload.status, payload.checks.database
        )),
        Err(err) => ReadinessOutcome::NotReady(format!("invalid readiness JSON payload: {err}")),
    }
}

fn decode_chunked_body(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = raw;
    loop {
        let (size_line, after_size) = rest.split_once("\r\n")?;
        let hex_size = size_line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(hex_size, 16).ok()?;
        if chunk_len == 0 {
            break;
        }
        if after_size.len() < chunk_len + 2 {
            return None;
        }
        out.push_str(&after_size[..chunk_len]);
        rest = &after_size[chunk_len + 2..];
    }
    Some(out)
}
