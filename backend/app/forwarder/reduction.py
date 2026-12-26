"""Inspect and list reduction (spec §6; owner decision 2026-12-26: a requirement).

The forwarder never returns a daemon body. Every response is **built from a whitelist**, so a field
that is not named here cannot appear: environment, command, entrypoint, mounts, binds, log paths and
every label that is not ``cybersentinel.*``. Malformed daemon data is refused, not passed along.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

LABEL_PREFIX = "cybersentinel."
ANNOTATION_PREFIX = "io.cybersentinel."


class MalformedDaemonResponse(Exception):
    """The daemon returned something the reduction cannot trust."""


def _dump(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )


def _prefixed(raw: object, prefix: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise MalformedDaemonResponse("labels are not a mapping")
    return {
        k: v
        for k, v in raw.items()
        if isinstance(k, str) and isinstance(v, str) and k.startswith(prefix)
    }


def _text(doc: Mapping[str, Any], key: str) -> str:
    v = doc.get(key)
    return v if isinstance(v, str) else ""


def _mapping(doc: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    v = doc.get(key)
    if v is None:
        return {}
    if not isinstance(v, Mapping):
        raise MalformedDaemonResponse(f"{key} is not an object")
    return v


def _load(body: bytes) -> Any:
    try:
        return json.loads(body)
    except ValueError as exc:
        raise MalformedDaemonResponse("not JSON") from exc


def container_projection(doc: object) -> dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise MalformedDaemonResponse("inspect is not an object")
    state = _mapping(doc, "State")
    host = _mapping(doc, "HostConfig")
    pid = state.get("Pid")
    running = state.get("Running")
    return {
        "Id": _text(doc, "Id"),
        "Name": _text(doc, "Name"),
        "Created": _text(doc, "Created"),
        "Image": _text(doc, "Image"),
        "AppArmorProfile": _text(doc, "AppArmorProfile"),
        "State": {
            "Status": _text(state, "Status"),
            "Running": running if isinstance(running, bool) else False,
            "Pid": pid if isinstance(pid, int) and not isinstance(pid, bool) else 0,
        },
        "Config": {"Labels": _prefixed(_mapping(doc, "Config").get("Labels"), LABEL_PREFIX)},
        "HostConfig": {
            "NetworkMode": _text(host, "NetworkMode"),
            "Runtime": _text(host, "Runtime"),
            "Annotations": _prefixed(host.get("Annotations"), ANNOTATION_PREFIX),
        },
    }


def network_projection(doc: object) -> dict[str, Any]:
    if not isinstance(doc, Mapping):
        raise MalformedDaemonResponse("inspect is not an object")
    internal = doc.get("Internal")
    return {
        "Id": _text(doc, "Id"),
        "Name": _text(doc, "Name"),
        "Created": _text(doc, "Created"),
        "Driver": _text(doc, "Driver"),
        "Internal": internal if isinstance(internal, bool) else False,
        "Labels": _prefixed(doc.get("Labels"), LABEL_PREFIX),
    }


def reduce_container_inspect(body: bytes) -> bytes:
    return _dump(container_projection(_load(body)))


def reduce_network_inspect(body: bytes) -> bytes:
    return _dump(network_projection(_load(body)))


def _names(raw: object) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [n for n in raw if isinstance(n, str)]


def reduce_container_list(body: bytes) -> bytes:
    docs = _load(body)
    if not isinstance(docs, list):
        raise MalformedDaemonResponse("list is not an array")
    out: list[dict[str, Any]] = []
    for d in docs:
        if not isinstance(d, Mapping):
            raise MalformedDaemonResponse("list entry is not an object")
        created = d.get("Created")
        out.append(
            {
                "Id": _text(d, "Id"),
                "Names": _names(d.get("Names")),
                "Labels": _prefixed(d.get("Labels"), LABEL_PREFIX),
                "State": _text(d, "State"),
                "Created": created
                if isinstance(created, int) and not isinstance(created, bool)
                else 0,
            }
        )
    return _dump(out)


def reduce_network_list(body: bytes) -> bytes:
    docs = _load(body)
    if not isinstance(docs, list):
        raise MalformedDaemonResponse("list is not an array")
    out: list[dict[str, Any]] = []
    for d in docs:
        if not isinstance(d, Mapping):
            raise MalformedDaemonResponse("list entry is not an object")
        out.append(
            {
                "Id": _text(d, "Id"),
                "Name": _text(d, "Name"),
                "Labels": _prefixed(d.get("Labels"), LABEL_PREFIX),
                "Created": _text(d, "Created"),
            }
        )
    return _dump(out)
