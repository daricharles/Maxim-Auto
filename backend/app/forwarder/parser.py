"""Strict request parser and the nine-row allow-list (spec §4.4, §5).

Nothing is normalised: a request that is not byte-for-byte what a row allows is refused. No percent
encoding is accepted in paths, ``+`` is not accepted in query values, repeated query keys are
refused, and only five headers exist.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from app.forwarder.models import (
    HEX64,
    MAX_AUTH_HEADER,
    MAX_HEAD,
    MAX_INFO_RESPONSE,
    MAX_INSPECT_RESPONSE,
    MAX_LIST_RESPONSE,
    MAX_REQUEST_LINE,
    MAX_SNAPSHOT_BODY,
    ParsedRequest,
    Refusal,
    Route,
)

_METHODS = frozenset({"GET", "POST", "DELETE"})
_ALLOWED_HEADERS = frozenset(
    {"host", "content-length", "content-type", "x-cs-authorization", "connection"}
)
_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_CL = re.compile(r"^[0-9]{1,7}$")
_PCT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_PRINTABLE = re.compile(r"^[\x21-\x7e]+$")
_VALUE = re.compile(r"^[\x20-\x7e]*$")


def _framing() -> Refusal:
    return Refusal("bad_request_framing")


def parse_request(raw: bytes) -> ParsedRequest:
    """Parse one request. Raises ``Refusal`` (``bad_request_framing`` or ``size_exceeded``)."""
    end = raw.find(b"\r\n\r\n")
    if end < 0:
        raise Refusal("size_exceeded" if len(raw) > MAX_HEAD else "bad_request_framing")
    if end > MAX_HEAD:
        raise Refusal("size_exceeded")
    try:
        head = raw[:end].decode("ascii")
    except UnicodeDecodeError:
        raise _framing() from None
    body = raw[end + 4 :]
    lines = head.split("\r\n")
    if any(("\n" in ln or "\r" in ln or "\x00" in ln) for ln in lines):
        raise _framing()
    if len(lines[0]) > MAX_REQUEST_LINE:
        raise Refusal("size_exceeded")
    parts = lines[0].split(" ")
    if len(parts) != 3 or parts[2] != "HTTP/1.1":
        raise _framing()
    method, target, _ = parts
    if method not in _METHODS:
        raise Refusal("not_allow_listed")
    path, query = _split_target(target)
    headers = _headers(lines[1:])
    return ParsedRequest(method, path, query, headers, body)


def _split_target(target: str) -> tuple[str, dict[str, str]]:
    if (
        not _PRINTABLE.match(target)
        or "#" in target
        or "\\" in target
        or not target.startswith("/")
    ):
        raise _framing()
    path, sep, raw_query = target.partition("?")
    if "%" in path or "//" in path or (len(path) > 1 and path.endswith("/")):
        raise _framing()
    if any(seg in (".", "..") for seg in path.split("/")):
        raise _framing()
    query: dict[str, str] = {}
    if sep:
        if not raw_query:
            raise _framing()
        for pair in raw_query.split("&"):
            key, eq, value = pair.partition("=")
            if not key or not eq or "%" in key or "+" in key or "+" in value or _PCT.search(value):
                raise _framing()
            if key in query:
                raise _framing()
            try:
                query[key] = unquote(value, errors="strict")
            except UnicodeDecodeError:
                raise _framing() from None
    return path, query


def _headers(lines: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in lines:
        if not line or line[0] in " \t":
            raise _framing()
        name, colon, value = line.partition(":")
        if not colon or not _NAME.match(name):
            raise _framing()
        value = value.strip(" \t")
        if not _VALUE.match(value):
            raise _framing()
        key = name.lower()
        if key not in _ALLOWED_HEADERS or key in out:
            raise _framing()
        out[key] = value
    if "connection" in out and out["connection"].lower() != "close":
        raise _framing()
    if len(out.get("x-cs-authorization", "")) > MAX_AUTH_HEADER:
        raise Refusal("size_exceeded")
    if "content-length" in out and not _CL.match(out["content-length"]):
        raise _framing()
    return out


def _require_query(req: ParsedRequest, exact: dict[str, str] | None) -> None:
    if exact is None:
        if req.query:
            raise Refusal("not_allow_listed")
    elif req.query != exact:
        raise Refusal("not_allow_listed")


def _no_body(req: ParsedRequest) -> None:
    if req.body or req.headers.get("content-length", "0") != "0" or "content-type" in req.headers:
        raise _framing()


def _object_id(segment: str) -> str:
    if not HEX64.match(segment):
        raise Refusal("bad_object_id")
    return segment


def route(req: ParsedRequest) -> Route:
    """Match exactly one row or refuse. Authorization header only where a row takes one."""
    segs = req.path.split("/")[1:]
    m = req.method
    has_auth = "x-cs-authorization" in req.headers
    found: Route
    if m == "GET" and req.path == "/info":
        _require_query(req, None)
        found = Route("R1", "read", "/info", max_response=MAX_INFO_RESPONSE)
    elif m == "GET" and req.path == "/containers/json":
        _only_keys(req, {"filters", "all", "limit"}, must={"filters"})
        found = Route("R2", "read", "/containers/json", max_response=MAX_LIST_RESPONSE)
    elif m == "GET" and req.path == "/networks":
        _only_keys(req, {"filters"}, must={"filters"})
        found = Route("R3", "read", "/networks", max_response=MAX_LIST_RESPONSE)
    elif m == "GET" and len(segs) == 3 and segs[0] == "containers" and segs[2] == "json":
        _require_query(req, None)
        found = Route(
            "R4", "read", "/containers/{id}/json", _object_id(segs[1]),
            object_kind="container", max_response=MAX_INSPECT_RESPONSE,
        )  # fmt: skip
    elif m == "GET" and len(segs) == 2 and segs[0] == "networks":
        _require_query(req, None)
        found = Route(
            "R5", "read", "/networks/{id}", _object_id(segs[1]),
            object_kind="network", max_response=MAX_INSPECT_RESPONSE,
        )  # fmt: skip
    elif m == "POST" and len(segs) == 3 and segs[0] == "containers" and segs[2] == "kill":
        _require_query(req, {"signal": "SIGKILL"})
        found = Route(
            "K1", "destructive", "/containers/{id}/kill", _object_id(segs[1]),
            action="kill", object_kind="container",
        )  # fmt: skip
    elif m == "DELETE" and len(segs) == 2 and segs[0] == "containers":
        _require_query(req, {"force": "1"})
        found = Route(
            "D1", "destructive", "/containers/{id}", _object_id(segs[1]),
            action="remove", object_kind="container",
        )  # fmt: skip
    elif m == "DELETE" and len(segs) == 2 and segs[0] == "networks":
        _require_query(req, None)
        found = Route(
            "D2", "destructive", "/networks/{id}", _object_id(segs[1]),
            action="remove", object_kind="network",
        )  # fmt: skip
    elif m == "POST" and req.path == "/_cs/snapshot":
        _require_query(req, None)
        found = Route("S1", "snapshot", "/_cs/snapshot")
    else:
        raise Refusal("not_allow_listed")

    if found.kind == "snapshot":
        if has_auth:
            raise _framing()
        _snapshot_framing(req)
    else:
        _no_body(req)
        if has_auth and found.kind != "destructive":
            raise _framing()
    return found


def _only_keys(req: ParsedRequest, allowed: set[str], *, must: set[str]) -> None:
    if not set(req.query) <= allowed:
        raise Refusal("not_allow_listed")
    if not must <= set(req.query):
        raise Refusal("installation_label_missing")


def _snapshot_framing(req: ParsedRequest) -> None:
    if req.headers.get("content-type") != "application/json":
        raise _framing()
    declared = req.headers.get("content-length")
    if declared is None:
        raise _framing()
    if int(declared) > MAX_SNAPSHOT_BODY or len(req.body) > MAX_SNAPSHOT_BODY:
        raise Refusal("size_exceeded")
    if int(declared) != len(req.body):
        raise _framing()
