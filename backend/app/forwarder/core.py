"""The forwarder core: peer check, parse, allow-list, then the read or destructive pipeline.

``Forwarder.handle(raw, peer_uid)`` is the whole surface. It never raises for a bad request; every
refusal is a ``Response`` with a reason from the closed set, an audit record and a counter. A bug
(an unexpected exception) is also a refusal, never an action.

The destructive pipeline runs in the order of spec §7. The nonce is consumed at step 9, after every
earlier check has passed, so a request refused early cannot burn a nonce.
"""

from __future__ import annotations

import base64
import binascii
import itertools
import json
import logging
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

from pydantic import ValidationError

from app.creation_broker.signing import SignedRecord
from app.forwarder.models import (
    MAX_FILTERS_JSON,
    AuditEntry,
    AuditSink,
    Clock,
    Counters,
    DaemonClient,
    DaemonResponse,
    DaemonUnavailable,
    ForwarderConfig,
    ParsedRequest,
    Refusal,
    Response,
    Route,
    status_for,
)
from app.forwarder.parser import parse_request, route
from app.forwarder.reduction import (
    MalformedDaemonResponse,
    reduce_container_inspect,
    reduce_container_list,
    reduce_network_inspect,
    reduce_network_list,
)
from app.forwarder.state import ReplayCache, SnapshotStore
from app.reaper.forwarder_messages import (
    Authorization,
    ForwarderMessageError,
    ForwarderVerifier,
    IntentSnapshot,
    require_epoch,
    require_fresh_authorization,
    require_fresh_snapshot,
)
from app.reaper.models import LABEL_EXECUTION, LABEL_INSTALLATION

logger = logging.getLogger(__name__)

_LIMIT = re.compile(r"^[1-9][0-9]{0,3}$")
_FILTER_KEYS = frozenset({"label", "status"})
_MAX_FILTER_ITEMS = 16
_MAX_FILTER_ITEM_LEN = 256


def _wrap[T](fn: Callable[[], T]) -> T:
    """Turn a message-layer refusal into a core refusal with the same closed reason."""
    try:
        return fn()
    except ForwarderMessageError as exc:
        raise Refusal(exc.reason) from exc


def _string_set(raw: object) -> set[str] | None:
    if isinstance(raw, list) and all(isinstance(x, str) for x in raw):
        items = {x for x in raw if isinstance(x, str)}
    elif isinstance(raw, dict) and all(isinstance(k, str) and v is True for k, v in raw.items()):
        items = {k for k in raw}
    else:
        return None
    if len(items) > _MAX_FILTER_ITEMS or any(len(i) > _MAX_FILTER_ITEM_LEN for i in items):
        return None
    return items


def validate_filters(raw: str, installation_id: str) -> str:
    """The ``filters`` JSON must carry this installation's label; returned in one canonical form."""
    if len(raw.encode("utf-8")) > MAX_FILTERS_JSON:
        raise Refusal("size_exceeded")
    try:
        doc: Any = json.loads(raw)
    except ValueError:
        raise Refusal("not_allow_listed") from None
    if not isinstance(doc, dict) or not set(doc) <= _FILTER_KEYS:
        raise Refusal("not_allow_listed")
    labels = _string_set(doc.get("label"))
    if labels is None or f"{LABEL_INSTALLATION}={installation_id}" not in labels:
        raise Refusal("installation_label_missing")
    out: dict[str, list[str]] = {"label": sorted(labels)}
    if "status" in doc:
        status = _string_set(doc["status"])
        if status is None:
            raise Refusal("not_allow_listed")
        out["status"] = sorted(status)
    return json.dumps(out, sort_keys=True, separators=(",", ":"))


def _decode_signed(raw: str, reason: str) -> SignedRecord:
    try:
        data = base64.b64decode(raw, validate=True)
        return SignedRecord.model_validate_json(data)
    except (binascii.Error, ValueError, ValidationError):
        raise Refusal(reason) from None


class Forwarder:
    def __init__(
        self,
        config: ForwarderConfig,
        verifier: ForwarderVerifier,
        daemon: DaemonClient,
        clock: Clock,
        sink: AuditSink | None = None,
    ) -> None:
        self._cfg = config
        self._verifier = verifier
        self._daemon = daemon
        self._clock = clock
        self._sink = sink
        self._started_ns = clock.boot_ns()
        self._snapshots = SnapshotStore()
        self._replay = ReplayCache(config.replay_capacity, config.replay_margin_ns)
        self._ids = itertools.count(1)
        self.counters = Counters()

    # -- entry point ---------------------------------------------------------------------------

    def handle(self, raw: bytes, peer_uid: int) -> Response:
        rid = next(self._ids)
        now = self._clock.boot_ns()
        method, template, object_id = "-", "-", None
        try:
            if peer_uid != self._cfg.reaper_uid:
                raise Refusal("peer_uid_denied")
            req = parse_request(raw)
            method = req.method
            rt = route(req)
            template, object_id = rt.template, rt.object_id
            if rt.kind == "snapshot":
                resp = self._publish_snapshot(req, now)
            elif rt.kind == "read":
                resp = self._read(req, rt)
            else:
                resp = self._destructive(req, rt, now)
        except Refusal as refusal:
            resp = Response(status_for(refusal.reason), b"", refusal.reason)
        except Exception as exc:  # a bug is a refusal, never an action
            logger.error("forwarder internal error: %s", type(exc).__name__)
            resp = Response(500, b"", "internal_error")
        self._audit(rid, now, peer_uid, method, template, object_id, resp)
        return resp

    def _audit(
        self,
        rid: int,
        now: int,
        peer_uid: int,
        method: str,
        template: str,
        object_id: str | None,
        resp: Response,
    ) -> None:
        if resp.reason is not None:
            self.counters.bump(resp.reason)
        if self._sink is not None:
            outcome = resp.reason if resp.reason is not None else "ok"
            self._sink.record(
                AuditEntry(
                    rid,
                    now,
                    peer_uid,
                    method,
                    template,
                    resp.reason,
                    object_id,
                    outcome,
                    resp.status,
                )
            )

    # -- daemon access -------------------------------------------------------------------------

    def _daemon_call(self, method: str, target: str, max_body: int) -> DaemonResponse:
        try:
            resp = self._daemon.request(method, f"{self._cfg.prefix}{target}", max_body=max_body)
        except DaemonUnavailable:
            raise Refusal("daemon_unavailable") from None
        if len(resp.body) > max_body:
            raise Refusal("size_exceeded")
        return resp

    # -- reads (R1 to R5) ----------------------------------------------------------------------

    def _read(self, req: ParsedRequest, rt: Route) -> Response:
        if rt.row == "R1":
            resp = self._daemon_call("GET", "/info", rt.max_response)
            return self._ok_json(resp)
        if rt.row in ("R2", "R3"):
            filters = validate_filters(req.query["filters"], self._cfg.installation_id)
            query = f"filters={quote(filters, safe='')}"
            if rt.row == "R2":
                for key in ("all", "limit"):
                    if key in req.query:
                        value = req.query[key]
                        ok = (
                            value in ("0", "1", "true", "false")
                            if key == "all"
                            else _LIMIT.match(value)
                        )
                        if not ok:
                            raise Refusal("not_allow_listed")
                        query += f"&{key}={value}"
            path = "/containers/json" if rt.row == "R2" else "/networks"
            resp = self._daemon_call("GET", f"{path}?{query}", rt.max_response)
            return self._reduced(
                resp, reduce_container_list if rt.row == "R2" else reduce_network_list
            )
        path = f"/containers/{rt.object_id}/json" if rt.row == "R4" else f"/networks/{rt.object_id}"
        resp = self._daemon_call("GET", path, rt.max_response)
        if resp.status == 404:
            return Response(404)
        return self._reduced(
            resp, reduce_container_inspect if rt.row == "R4" else reduce_network_inspect
        )

    @staticmethod
    def _ok_json(resp: DaemonResponse) -> Response:
        if resp.status != 200:
            raise Refusal("daemon_unavailable")
        return Response(200, resp.body)

    @staticmethod
    def _reduced(resp: DaemonResponse, fn: Callable[[bytes], bytes]) -> Response:
        if resp.status != 200:
            raise Refusal("daemon_unavailable")
        try:
            return Response(200, fn(resp.body))
        except MalformedDaemonResponse:
            raise Refusal("daemon_unavailable") from None

    # -- snapshot publication (S1, spec §8) ------------------------------------------------------

    def _publish_snapshot(self, req: ParsedRequest, now: int) -> Response:
        signed = _decode_json_record(req.body)
        snap = _wrap(lambda: self._verifier.verify_snapshot(signed))
        _wrap(lambda: require_fresh_snapshot(snap, boot_id=self._clock.boot_id, now_boot_ns=now))
        _wrap(lambda: require_epoch(snap.ledger_epoch, self._cfg.accepted_epoch))
        if snap.installation_id != self._cfg.installation_id:
            raise Refusal("installation_label_missing")
        self._snapshots.offer(snap)
        return Response(204)

    # -- destructive pipeline (K1, D1, D2; spec §7) ----------------------------------------------

    def _destructive(self, req: ParsedRequest, rt: Route, now: int) -> Response:
        cfg = self._cfg
        # 3. authorization present
        header = req.headers.get("x-cs-authorization")
        if not header:
            raise Refusal("no_authorization")
        # 4. signature (authz domain, pinned key), then the pinned epoch
        signed = _decode_signed(header, "auth_signature_invalid")
        auth = _wrap(lambda: self._verifier.verify_authorization(signed))
        _wrap(lambda: require_epoch(auth.ledger_epoch, cfg.accepted_epoch))
        # 5. hold-off after our own restart
        if now - self._started_ns < cfg.holdoff_ns:
            raise Refusal("holdoff_after_restart")
        # 6. freshness on our own clock and boot id
        _wrap(
            lambda: require_fresh_authorization(auth, boot_id=self._clock.boot_id, now_boot_ns=now)
        )
        # 7. binding to this request
        if auth.action != rt.action or auth.object_id != rt.object_id:
            raise Refusal("auth_object_mismatch")
        if auth.object_kind != rt.object_kind:
            raise Refusal("kind_mismatch")
        # 8. a live snapshot of the same installation and epoch
        snap = self._live_snapshot(auth, now)
        # 9. replay: the nonce is consumed here and nowhere earlier
        self._replay.consume(auth.nonce, auth.expires_boot_ns, now)
        # 10. the daemon is the one the reaper named
        self._check_engine(auth, snap)
        # 11. independent ownership check of the object itself
        if self._ownership(rt, auth, snap) is None:
            return Response(404, b"", "object_absent")
        # 12. act
        return self._act(rt)

    def _live_snapshot(self, auth: Authorization, now: int) -> IntentSnapshot:
        snap = self._snapshots.current
        if snap is None:
            raise Refusal("snapshot_missing_or_expired")
        try:
            require_fresh_snapshot(snap, boot_id=self._clock.boot_id, now_boot_ns=now)
        except ForwarderMessageError:
            raise Refusal("snapshot_missing_or_expired") from None
        if snap.ledger_epoch != self._cfg.accepted_epoch or snap.ledger_epoch != auth.ledger_epoch:
            raise Refusal("epoch_mismatch")
        installation = self._cfg.installation_id
        if snap.installation_id != installation or auth.installation_id != installation:
            raise Refusal("installation_label_missing")
        return snap

    def _check_engine(self, auth: Authorization, snap: IntentSnapshot) -> None:
        resp = self._daemon_call("GET", "/info", 256 * 1024)
        if resp.status != 200:
            raise Refusal("daemon_unavailable")
        try:
            info = json.loads(resp.body)
        except ValueError:
            raise Refusal("daemon_unavailable") from None
        engine = info.get("ID") if isinstance(info, dict) else None
        if not isinstance(engine, str) or not engine:
            raise Refusal("daemon_unavailable")
        if engine != snap.daemon_id or engine != auth.daemon_id:
            raise Refusal("engine_id_mismatch")

    def _ownership(self, rt: Route, auth: Authorization, snap: IntentSnapshot) -> bool | None:
        """True when the object is ours and active; None when the daemon reports it gone."""
        path = (
            f"/containers/{rt.object_id}/json"
            if rt.object_kind == "container"
            else f"/networks/{rt.object_id}"
        )
        resp = self._daemon_call("GET", path, 1024 * 1024)
        if resp.status == 404:
            return None
        if resp.status != 200:
            raise Refusal("daemon_unavailable")
        try:
            doc = json.loads(resp.body)
        except ValueError:
            raise Refusal("daemon_unavailable") from None
        if not isinstance(doc, dict):
            raise Refusal("daemon_unavailable")
        if doc.get("Id") != rt.object_id or not _kind_matches(doc, rt.object_kind):
            raise Refusal("kind_mismatch")
        raw = (
            (doc.get("Config") or {}).get("Labels")
            if rt.object_kind == "container"
            else doc.get("Labels")
        )
        labels = raw if isinstance(raw, dict) else {}
        if labels.get(LABEL_INSTALLATION) != snap.installation_id:
            raise Refusal("installation_label_missing")
        execution = labels.get(LABEL_EXECUTION)
        if (
            not isinstance(execution, str)
            or execution not in snap.active_execution_ids
            or execution != auth.execution_id
        ):
            raise Refusal("execution_not_active")
        return True

    def _act(self, rt: Route) -> Response:
        if rt.row == "K1":
            method, target = "POST", f"/containers/{rt.object_id}/kill?signal=SIGKILL"
        elif rt.row == "D1":
            method, target = "DELETE", f"/containers/{rt.object_id}?force=1"
        else:
            method, target = "DELETE", f"/networks/{rt.object_id}"
        resp = self._daemon_call(method, target, 64 * 1024)
        if resp.status == 404:
            return Response(404, b"", "object_absent")
        if resp.status >= 500:
            raise Refusal("daemon_unavailable")
        return Response(resp.status)  # the body is dropped on purpose


def _kind_matches(doc: dict[str, Any], kind: str | None) -> bool:
    if kind == "container":
        return "State" in doc and isinstance(doc.get("Config"), dict)
    return "Driver" in doc and "State" not in doc


def _decode_json_record(body: bytes) -> SignedRecord:
    try:
        return SignedRecord.model_validate_json(body)
    except ValidationError:
        raise Refusal("snapshot_signature_invalid") from None
