"""The backend's client of the creation broker (C-1): ``hello``, ``prepare``, ``start``.

(ADR-020 §6.8, §7.2.)

Transport is the broker's socket (mode 0600, the backend's account only). This module carries no
authority: the broker decides every request, and the backend never accepts a receipt it has not
verified itself. A transport failure, malformed reply or unusable ``hello`` raises
``ClientUnavailable`` (readiness denies); a refusal is a normal result with a reason.

``prepare`` asks the broker to create (not start) the declared objects and returns the receipt only
after ``verify_receipt`` accepted it against the request, the broker's *fresh* boot id, clock and
daemon id, so a stale, widened or mismatched receipt never reaches the fence. Nothing here retries:
a repeated ``prepare`` is the broker's replay store's business, not this client's.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from app.creation_broker.receipt import ReceiptError, verify_receipt
from app.creation_broker.records import (
    HEX64,
    IDENTITY_TTL_MS,
    DaemonIdentityRecord,
    ProvisionReceipt,
    ProvisionRequest,
)
from app.creation_broker.signing import RecordVerifier, SignatureError, SignedRecord
from app.reaper_service.wire import MAX_REPLY, Rpc, WireError
from app.services.real_launch.clients import BrokerHello, ClientUnavailable

MAX_REQUEST = 512 * 1024  # the broker's frame cap
_REPLY_KEYS = {"status", "reason", "receipt", "started", "hello", "identity"}
_HELLO_KEYS = {
    "boot_id", "observed_at_ms", "daemon_id", "deployment_fingerprint", "controls_hash",
    "replay_store_ok", "real_enabled",
}  # fmt: skip
_ENGINE = re.compile(r"^.{1,256}$")

_MAX_STARTED = 64


def parse_broker_reply(raw: bytes) -> dict[str, Any]:
    """The broker's closed reply shape, or ``WireError``."""
    if len(raw) > MAX_REPLY:
        raise WireError("the broker's reply is too large")
    try:
        out = json.loads(raw)
    except ValueError as exc:
        raise WireError("the broker's reply is not JSON") from exc
    if not isinstance(out, dict) or set(out) != _REPLY_KEYS:
        raise WireError("the broker's reply has an unexpected shape")
    status, reason = out["status"], out["reason"]
    if status == "ok":
        if reason is not None:
            raise WireError("the broker's reply has an unexpected shape")
    elif status == "refused":
        if not isinstance(reason, str) or not reason or len(reason) > 128:
            raise WireError("the broker's reply has an unexpected shape")
        if any(out[k] is not None for k in ("receipt", "started", "hello", "identity")):
            raise WireError("the broker's reply has an unexpected shape")
    else:
        raise WireError("the broker's reply has an unexpected shape")
    return out


@dataclass(frozen=True, slots=True)
class PrepareResult:
    ok: bool
    reason: str | None
    receipt: SignedRecord | None = None
    receipt_record: ProvisionReceipt | None = None


@dataclass(frozen=True, slots=True)
class StartResult:
    ok: bool
    reason: str | None
    started: tuple[str, ...] = ()


class BrokerBackendClient:
    def __init__(self, rpc: Rpc, *, receipt_verifier: RecordVerifier) -> None:
        self._rpc, self._receipts = rpc, receipt_verifier

    def _call(self, doc: dict[str, Any]) -> dict[str, Any]:
        if len(json.dumps(doc, separators=(",", ":"))) > MAX_REQUEST - 64:
            raise ClientUnavailable("the request is too large for the broker")
        try:
            return self._rpc.call(doc)
        except WireError as exc:
            raise ClientUnavailable(str(exc)) from exc

    # -- readiness ---------------------------------------------------------------------------

    def hello(self) -> BrokerHello:
        out = self._call({"verb": "hello"})
        data = out["hello"]
        if out["status"] != "ok" or not isinstance(data, dict):
            raise ClientUnavailable(f"the broker refused: {out['reason']}")
        try:
            if set(data) != _HELLO_KEYS:
                raise ClientUnavailable("the broker's hello has an unexpected shape")
            boot, daemon, fp = data["boot_id"], data["daemon_id"], data["deployment_fingerprint"]
            controls, at = data["controls_hash"], data["observed_at_ms"]
            flags = [data["replay_store_ok"], data["real_enabled"]]
            if (
                not isinstance(boot, str) or not 0 < len(boot) <= 64
                or not isinstance(daemon, str) or not _ENGINE.match(daemon)
                or not isinstance(fp, str) or not HEX64.match(fp)
                or not isinstance(controls, str) or (controls != "" and not HEX64.match(controls))
                or isinstance(at, bool) or not isinstance(at, int) or at < 0
                or not all(isinstance(f, bool) for f in flags)
            ):  # fmt: skip
                raise ClientUnavailable("the broker's hello is malformed")
        except KeyError as exc:
            raise ClientUnavailable("the broker's hello is malformed") from exc
        return BrokerHello(
            boot_id=boot,
            observed_at_ms=at,
            daemon_id=daemon,
            deployment_fingerprint=fp,
            controls_hash=controls,
            replay_store_ok=flags[0],
            real_enabled=flags[1],
        )

    # -- daemon identity -----------------------------------------------------------------------

    def daemon_identity(self, nonce: str) -> DaemonIdentityRecord:
        """The broker's signed statement of its daemon's identity (ADR-020 §36), or
        ``ClientUnavailable``. Accepted only when the signature verifies against the pinned key, the
        nonce is ours, the lifetime is short and a *fresh* broker reading falls inside it."""
        out = self._call({"verb": "daemon_identity", "nonce": nonce})
        if out["status"] != "ok":
            raise ClientUnavailable(f"the broker refused: {out['reason']}")
        if out["identity"] is None or any(
            out[k] is not None for k in ("receipt", "started", "hello")
        ):
            raise ClientUnavailable("the broker's identity reply has an unexpected shape")
        try:
            record = self._receipts.verify(
                SignedRecord.model_validate(out["identity"]),
                DaemonIdentityRecord,
                "daemon_identity",
            )
        except (ValidationError, SignatureError) as exc:
            raise ClientUnavailable("the broker's daemon identity is not verified") from exc
        if record.nonce != nonce:
            raise ClientUnavailable("the broker's daemon identity answers another request")
        if not 0 < record.expires_at - record.issued_at <= IDENTITY_TTL_MS:
            raise ClientUnavailable("the broker's daemon identity has an unacceptable lifetime")
        fresh = self.hello()
        if fresh.boot_id != record.boot_id or not (
            record.issued_at <= fresh.observed_at_ms <= record.expires_at
        ):
            raise ClientUnavailable("the broker's daemon identity is stale")
        return record

    # -- prepare / start ---------------------------------------------------------------------

    def prepare(self, signed: SignedRecord, request: ProvisionRequest) -> PrepareResult:
        out = self._call(
            {"verb": "prepare", "record": signed.model_dump(), "request": request.model_dump_json()}
        )
        if out["status"] != "ok":
            return PrepareResult(False, out["reason"])
        if (
            out["receipt"] is None
            or out["started"] is not None
            or out["hello"] is not None
            or out["identity"] is not None
        ):
            raise ClientUnavailable("the broker's prepare reply has an unexpected shape")
        try:
            receipt = SignedRecord.model_validate(out["receipt"])
        except ValidationError as exc:
            raise ClientUnavailable("the broker's receipt is malformed") from exc
        # The receipt's clock is the broker's: judge it against a fresh reading, never our own.
        fresh = self.hello()
        try:
            record = verify_receipt(
                receipt,
                request,
                verifier=self._receipts,
                boot_id=fresh.boot_id,
                now_ms=fresh.observed_at_ms,
                daemon_id=fresh.daemon_id,
            )
        except ReceiptError as exc:
            return PrepareResult(False, f"receipt_{exc.reason}")
        return PrepareResult(True, None, receipt, record)

    def start(self, signed: SignedRecord, final_spec_json: str) -> StartResult:
        out = self._call(
            {"verb": "start", "record": signed.model_dump(), "final_spec": final_spec_json}
        )
        if out["status"] != "ok":
            return StartResult(False, out["reason"])
        started = out["started"]
        if (
            out["receipt"] is not None
            or out["hello"] is not None
            or out["identity"] is not None
            or not isinstance(started, list)
            or len(started) > _MAX_STARTED
            or not all(isinstance(s, str) and HEX64.match(s) for s in started)
        ):
            raise ClientUnavailable("the broker's start reply has an unexpected shape")
        return StartResult(True, None, tuple(started))
