"""ADR-020 §7.7 Model B: HTTPS hostname-scope attestation. Host-free, temporary databases only.

Domain evaluator, migration 0028, the service and API, the builder and fence gates (HTTPS to a
hostname stays refused without a holding attestation), and the report wording.
"""

from __future__ import annotations

import dataclasses
import sqlite3
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain import hostname_attestation as ha
from app.domain.hostname_attestation import (
    AttestationExpectation,
    AttestationFact,
    AttestationInvalid,
    attestation_reasons,
)
from app.domain.launch_decision import HostnameScopeBasis
from app.services.real_launch.builder import (
    EgressPins,
    RealRequestDenied,
    build_real_request,
)
from tests.test_migration_0021_execution_classification import _connect
from tests.test_real_launch_builder_readiness import adapter, ctx
from tests.test_scanning_engine import _alembic_config

NOW = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)
ENG = "33333333-3333-4333-8333-333333333333"
IP = "10.0.0.5"
PINS = EgressPins(IP, 443)
NAMES = ("app.lab.test", "www.lab.test")


def fact(**over: Any) -> AttestationFact:
    base: dict[str, Any] = {
        "attestation_id": "a1",
        "engagement_id": ENG,
        "pinned_ip": IP,
        "hostnames": NAMES,
        "evidence_present": True,
        "valid_from": NOW - timedelta(days=1),
        "valid_until": NOW + timedelta(days=1),
        "revoked": False,
        "content_hash": "c" * 64,
    }
    base.update(over)
    return AttestationFact(**base)


def expect(**over: Any) -> AttestationExpectation:
    base: dict[str, Any] = {
        "engagement_id": ENG,
        "pinned_ips": (IP,),
        "hostnames": ("app.lab.test",),
    }
    base.update(over)
    return AttestationExpectation(**base)


# -- the pure evaluator --


def test_a_holding_attestation_has_no_reasons() -> None:
    assert attestation_reasons(fact(), expect(), now=NOW) == ()
    assert attestation_reasons(fact(), expect(bound_hash="c" * 64), now=NOW) == ()


@pytest.mark.parametrize(
    ("fact_over", "expect_over", "reason"),
    [
        ({"engagement_id": "x"}, {}, "attestation_engagement_mismatch"),
        ({"evidence_present": False}, {}, "attestation_evidence_missing"),
        ({"revoked": True}, {}, "attestation_revoked"),
        ({"valid_from": NOW + timedelta(seconds=1)}, {}, "attestation_not_yet_valid"),
        ({"valid_until": NOW}, {}, "attestation_expired"),  # the end is exclusive
        ({}, {"pinned_ips": ("10.0.0.6",)}, "attestation_ip_not_covered"),
        ({}, {"pinned_ips": ()}, "attestation_ip_not_covered"),
        ({}, {"hostnames": ("evil.lab.test",)}, "attestation_hostname_not_covered"),
        ({}, {"hostnames": ()}, "attestation_hostname_not_covered"),
        ({}, {"bound_hash": "d" * 64}, "attestation_changed"),
    ],
)
def test_each_way_an_attestation_stops_holding(
    fact_over: dict[str, Any], expect_over: dict[str, Any], reason: str
) -> None:
    assert reason in attestation_reasons(fact(**fact_over), expect(**expect_over), now=NOW)


def test_no_attestation_denies() -> None:
    assert attestation_reasons(None, expect(), now=NOW) == ("attestation_missing",)


def test_every_covered_hostname_must_be_attested_not_just_one() -> None:
    both = expect(hostnames=("app.lab.test", "other.lab.test"))
    assert "attestation_hostname_not_covered" in attestation_reasons(fact(), both, now=NOW)


def test_normalisation_refuses_ip_literals_wildcards_ports_and_schemes() -> None:
    assert ha.normalize_hostname(" App.Lab.Test ") == "app.lab.test"
    for bad in (
        "10.0.0.5",
        "*.lab.test",
        "app.lab.test:443",
        "https://app.lab.test",
        "localhost",
        "",
    ):
        with pytest.raises(AttestationInvalid):
            ha.normalize_hostname(bad)
    assert ha.normalize_pinned_ip("10.0.0.5") == "10.0.0.5"
    for bad_ip in ("::1", "10.0.0.0/24", "host", "300.1.1.1"):
        with pytest.raises(AttestationInvalid):
            ha.normalize_pinned_ip(bad_ip)


def test_the_content_hash_covers_every_claim() -> None:
    base: dict[str, Any] = {
        "engagement_id": ENG,
        "pinned_ip": IP,
        "hostnames": NAMES,
        "evidence": "ticket 1",
        "attested_by": "owner",
        "valid_from": NOW,
        "valid_until": NOW + timedelta(days=1),
    }
    h = ha.content_hash(**base)
    assert h == ha.content_hash(**{**base, "hostnames": tuple(reversed(NAMES))})  # order-free
    for key, value in {
        "engagement_id": "x",
        "pinned_ip": "10.0.0.6",
        "hostnames": ("app.lab.test",),
        "evidence": "ticket 2",
        "attested_by": "other",
        "valid_from": NOW - timedelta(hours=1),
        "valid_until": NOW + timedelta(days=2),
    }.items():
        assert ha.content_hash(**{**base, key: value}) != h, key


# -- the builder gate --


def _https_ctx(**over: Any) -> Any:
    base: dict[str, Any] = {
        "egress": PINS,
        "pinned_target_set_hash": PINS.set_hash(),
        "hostname_scope_basis": HostnameScopeBasis.ATTESTED_DEDICATED_IP,
        "https": True,
        "hostnames": ("app.lab.test",),
        "attestation": fact(),
        "now_wall": NOW,
        "engagement_id": ENG,
    }
    base.update(over)
    return ctx(**base)


def _adapter() -> Any:
    from app.services.network_policy import ExecutionNetworkMode

    return adapter(network_mode=ExecutionNetworkMode.INTERNAL_ONLY)


def test_https_to_a_hostname_with_a_holding_attestation_builds() -> None:
    bundle = build_real_request(_adapter(), _https_ctx())
    assert bundle.backend_request.hostname_scope_basis is HostnameScopeBasis.ATTESTED_DEDICATED_IP


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"attestation": None}, "attestation_missing"),
        ({"attestation": fact(revoked=True)}, "attestation_revoked"),
        ({"attestation": fact(valid_until=NOW)}, "attestation_expired"),
        ({"hostnames": ("evil.lab.test",)}, "attestation_hostname_not_covered"),
        ({"now_wall": None}, "attestation_clock_missing"),
        ({"https": False}, "attestation_not_applicable"),
        ({"hostnames": ()}, "attestation_not_applicable"),
        ({"egress": None, "pinned_target_set_hash": None}, "attestation_not_applicable"),
    ],
)
def test_without_a_holding_attestation_the_https_hostname_launch_is_refused(
    over: dict[str, Any], reason: str
) -> None:
    with pytest.raises(RealRequestDenied) as exc:
        build_real_request(_adapter(), _https_ctx(**over))
    assert exc.value.reason == reason


@pytest.mark.parametrize(
    "basis",
    [
        HostnameScopeBasis.NOT_APPLICABLE_IP_TARGET,
        HostnameScopeBasis.HTTP_HOST_HEADER,
        HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK,
    ],
)
def test_https_to_a_hostname_stays_refused_under_any_other_basis(
    basis: HostnameScopeBasis,
) -> None:
    with pytest.raises(RealRequestDenied) as exc:
        build_real_request(_adapter(), _https_ctx(hostname_scope_basis=basis, attestation=None))
    assert exc.value.reason == "https_hostname_enforcement_unavailable"


def test_a_stray_attestation_is_not_accepted_where_none_is_needed() -> None:
    plain = ctx(
        egress=PINS,
        pinned_target_set_hash=PINS.set_hash(),
        hostname_scope_basis=HostnameScopeBasis.NOT_APPLICABLE_IP_TARGET,
        attestation=fact(),
    )
    with pytest.raises(RealRequestDenied) as exc:
        build_real_request(_adapter(), plain)
    assert exc.value.reason == "attestation_not_required"


def test_tls_interception_is_not_built_and_stays_refused() -> None:
    with pytest.raises(RealRequestDenied) as exc:
        build_real_request(
            _adapter(), _https_ctx(hostname_scope_basis=HostnameScopeBasis.TLS_INTERCEPT)
        )
    assert exc.value.reason == "tls_intercept_unavailable"


def test_plain_ip_http_launches_are_unaffected() -> None:
    bundle = build_real_request(
        _adapter(),
        ctx(
            egress=PINS,
            pinned_target_set_hash=PINS.set_hash(),
            hostname_scope_basis=HostnameScopeBasis.NOT_APPLICABLE_IP_TARGET,
        ),
    )
    assert (
        bundle.backend_request.hostname_scope_basis is HostnameScopeBasis.NOT_APPLICABLE_IP_TARGET
    )


# -- the fence gate --


def _fence_reasons(
    *, fact_: AttestationFact | None, exp: AttestationExpectation | None, wall: datetime | None
) -> tuple[str, ...]:
    from app.services.real_launch.fence import assess_real_fence
    from app.services.real_launch.readiness import Verdict
    from tests.test_real_launch_fence_spec import Env, fence_facts

    with tempfile.TemporaryDirectory() as tmp:
        facts = fence_facts(Env(Path(tmp)))
        assert facts.bundle is not None
        attested = dataclasses.replace(
            facts.bundle.backend_request,
            hostname_scope_basis=HostnameScopeBasis.ATTESTED_DEDICATED_IP,
        )
        facts = dataclasses.replace(
            facts,
            bundle=dataclasses.replace(facts.bundle, backend_request=attested),
            attestation=fact_,
            attestation_expect=exp,
            now_wall=wall,
        )
        report = assess_real_fence(facts, readiness=Verdict(True, ()))
    return tuple(r for r in report.real if r.startswith("attestation"))


def test_the_fence_repeats_the_attestation_check_with_the_prelaunch_hash() -> None:
    bound = expect(bound_hash="c" * 64)
    assert _fence_reasons(fact_=fact(), exp=bound, wall=NOW) == ()
    assert "attestation_revoked" in _fence_reasons(fact_=fact(revoked=True), exp=bound, wall=NOW)
    assert "attestation_expired" in _fence_reasons(
        fact_=fact(), exp=bound, wall=NOW + timedelta(days=2)
    )
    assert "attestation_changed" in _fence_reasons(
        fact_=fact(content_hash="d" * 64), exp=bound, wall=NOW
    )
    assert _fence_reasons(fact_=None, exp=bound, wall=NOW) == ("attestation_missing",)
    assert _fence_reasons(fact_=fact(), exp=None, wall=NOW) == ("attestation_facts_missing",)
    assert _fence_reasons(fact_=fact(), exp=bound, wall=None) == ("attestation_facts_missing",)
    assert _fence_reasons(fact_=fact(), exp=expect(), wall=NOW) == (
        "attestation_not_bound_at_prelaunch",
    )


# -- migration 0028 --

REV_0027, REV_0028 = "20261224_0027", "20261224_0028"
TRIGGERS = {
    "trg_hostname_attestations_frozen",
    "trg_hostname_attestations_revocation_final",
    "trg_hostname_attestations_no_delete",
}
COLS = "id, engagement_id, pinned_ip, hostnames_json, evidence, attested_by, valid_from, " \
    "valid_until, content_hash, created_at"  # fmt: skip


def _upgraded(tmp_path: Path) -> Path:
    path = tmp_path / "att.db"
    command.upgrade(_alembic_config(f"sqlite+aiosqlite:///{path}"), "head")
    return path


def _seed(conn: sqlite3.Connection) -> str:
    eid = "e1111111-1111-4111-8111-111111111111"
    conn.execute(
        "INSERT INTO engagements (id, name, status, allow_private_targets, redirect_policy, "
        "created_at, updated_at) VALUES (?, 'e', 'draft', 0, 'deny', "
        "'2026-12-28 00:00:00', '2026-12-28 00:00:00')",
        (eid,),
    )
    conn.execute(
        f"INSERT INTO hostname_scope_attestations ({COLS}) VALUES "  # noqa: S608
        "('a1', ?, '10.0.0.5', '[\"app.lab.test\"]', 'ticket', 'owner', "
        "'2026-12-28 00:00:00', '2026-12-29 00:00:00', ?, '2026-12-28 00:00:00')",
        (eid, "c" * 64),
    )
    return eid


def test_the_table_and_its_triggers_exist_at_head(tmp_path: Path) -> None:
    with _connect(_upgraded(tmp_path)) as conn:
        assert conn.execute("SELECT version_num FROM alembic_version").fetchone()[0] == REV_0028
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        assert TRIGGERS <= names


def test_an_attestation_is_frozen_except_a_single_final_revocation(tmp_path: Path) -> None:
    with _connect(_upgraded(tmp_path)) as conn:
        _seed(conn)
        for col, value in (
            ("evidence", "other"),
            ("pinned_ip", "10.0.0.9"),
            ("hostnames_json", '["x.lab.test"]'),
            ("valid_until", "2027-01-01 00:00:00"),
            ("content_hash", "d" * 64),
            ("attested_by", "x"),
        ):
            with pytest.raises(sqlite3.DatabaseError, match="cannot be edited"):
                conn.execute(f"UPDATE hostname_scope_attestations SET {col} = ?", (value,))  # noqa: S608
        conn.execute("UPDATE hostname_scope_attestations SET revoked_at = '2026-12-28 01:00:00'")
        with pytest.raises(sqlite3.DatabaseError, match="revocation is final"):
            conn.execute("UPDATE hostname_scope_attestations SET revoked_at = NULL")
        with pytest.raises(sqlite3.DatabaseError, match="revocation is final"):
            conn.execute("UPDATE hostname_scope_attestations SET revoked_at = '2026-12-29'")
        with pytest.raises(sqlite3.DatabaseError, match="cannot be deleted"):
            conn.execute("DELETE FROM hostname_scope_attestations")


def test_the_constraints_refuse_a_bad_window_empty_evidence_and_a_bad_hash(tmp_path: Path) -> None:
    with _connect(_upgraded(tmp_path)) as conn:
        eid = _seed(conn)
        base = (
            f"INSERT INTO hostname_scope_attestations ({COLS}) VALUES "  # noqa: S608
            "(?, ?, '10.0.0.5', '[]', ?, 'o', ?, ?, ?, '2026-12-28 00:00:00')"
        )
        good = ("2026-12-28 00:00:00", "2026-12-29 00:00:00", "c" * 64)
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(base, ("b1", eid, "  ", *good))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(base, ("b2", eid, "e", good[1], good[0], good[2]))  # until <= from
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(base, ("b3", eid, "e", good[0], good[1], "Z" * 64))


def test_downgrade_is_refused_while_attestations_exist_and_works_when_empty(
    tmp_path: Path,
) -> None:
    from app.core.database_guard import DatabaseGuardError

    path = _upgraded(tmp_path)
    cfg = _alembic_config(f"sqlite+aiosqlite:///{path}")
    with _connect(path) as conn:
        _seed(conn)
    with pytest.raises(DatabaseGuardError):
        command.downgrade(cfg, REV_0027)
    with _connect(path) as conn:
        assert conn.execute("SELECT version_num FROM alembic_version").fetchone()[0] == REV_0028
    empty = tmp_path / "empty"
    empty.mkdir()
    path2 = _upgraded(empty)
    command.downgrade(_alembic_config(f"sqlite+aiosqlite:///{path2}"), REV_0027)
    with _connect(path2) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "hostname_scope_attestations" not in tables


# -- the service and the API --


async def _engagement(api: AsyncClient) -> str:
    made = await api.post("/api/v1/engagements", json={"name": "Lab"})
    assert made.status_code == 201
    return str(made.json()["id"])


def _body(**over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "pinned_ip": IP,
        "hostnames": ["App.Lab.Test", "www.lab.test", "app.lab.test"],
        "evidence": "Change ticket 4711: 10.0.0.5 is a dedicated lab VIP.",
        "attested_by": "owner@example.invalid",
        "valid_until": (datetime.now(UTC) + timedelta(days=7)).isoformat(),
    }
    base.update(over)
    return base


@pytest.mark.asyncio
async def test_create_list_and_revoke_with_audit_and_the_standing_notice(
    api_client: AsyncClient, db_session: AsyncSession
) -> None:
    eid = await _engagement(api_client)
    url = f"/api/v1/engagements/{eid}/hostname-attestations"
    made = await api_client.post(url, json=_body())
    assert made.status_code == 201, made.text
    row = made.json()
    assert row["hostnames"] == ["app.lab.test", "www.lab.test"]  # normalised, de-duplicated
    assert row["notice"] == ha.NOTICE and row["revoked_at"] is None
    assert len(row["content_hash"]) == 64
    listed = await api_client.get(url)
    assert listed.json()["total"] == 1
    revoked = await api_client.post(f"{url}/{row['id']}/revoke")
    assert revoked.status_code == 200 and revoked.json()["revoked_at"] is not None
    again = await api_client.post(f"{url}/{row['id']}/revoke")
    assert again.status_code == 409
    events = (
        await db_session.execute(
            text(
                "SELECT event_type, metadata_json FROM audit_events "
                "WHERE event_type LIKE 'hostname%'"
            )
        )
    ).all()
    assert [e[0] for e in events] == [
        "hostname_attestation.created",
        "hostname_attestation.revoked",
    ]
    assert "Change ticket" not in "".join(str(e[1]) for e in events)  # never the evidence text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "over",
    [
        {"pinned_ip": "::1"},
        {"pinned_ip": "10.0.0.0/24"},
        {"hostnames": ["10.0.0.5"]},
        {"hostnames": ["*.lab.test"]},
        {"hostnames": []},
        {"evidence": "   "},
        {"attested_by": " "},
        {"valid_until": (datetime.now(UTC) - timedelta(days=1)).isoformat()},
        {"valid_until": (datetime.now(UTC) + timedelta(days=91)).isoformat()},
        {"surprise": "field"},
    ],
)
async def test_invalid_attestations_are_refused(
    api_client: AsyncClient, over: dict[str, Any]
) -> None:
    eid = await _engagement(api_client)
    res = await api_client.post(
        f"/api/v1/engagements/{eid}/hostname-attestations", json=_body(**over)
    )
    assert res.status_code in (400, 422), res.text


@pytest.mark.asyncio
async def test_an_unknown_engagement_or_attestation_is_not_found(api_client: AsyncClient) -> None:
    missing = "99999999-9999-4999-8999-999999999999"
    assert (
        await api_client.post(f"/api/v1/engagements/{missing}/hostname-attestations", json=_body())
    ).status_code == 404
    eid = await _engagement(api_client)
    other = await _engagement(api_client)
    made = await api_client.post(f"/api/v1/engagements/{eid}/hostname-attestations", json=_body())
    aid = made.json()["id"]
    wrong = await api_client.post(f"/api/v1/engagements/{other}/hostname-attestations/{aid}/revoke")
    assert wrong.status_code == 404  # an attestation belongs to one engagement only


@pytest.mark.asyncio
async def test_the_newest_attestation_for_an_ip_is_what_a_launch_reads(
    api_client: AsyncClient, db_session: AsyncSession
) -> None:
    from app.repositories.hostname_attestation_repository import read_attestation

    eid = await _engagement(api_client)
    url = f"/api/v1/engagements/{eid}/hostname-attestations"
    first = (await api_client.post(url, json=_body())).json()
    assert (await read_attestation(db_session, eid, IP)).content_hash == first["content_hash"]  # type: ignore[union-attr]
    second = (await api_client.post(url, json=_body(evidence="renewed"))).json()
    got = await read_attestation(db_session, eid, IP)
    assert got is not None and got.content_hash == second["content_hash"] != first["content_hash"]
    # a launch bound to the first attestation now sees "changed", never the older permissive row
    assert "attestation_changed" in attestation_reasons(
        got, expect(engagement_id=eid, bound_hash=first["content_hash"]), now=datetime.now(UTC)
    )
    await api_client.post(f"{url}/{second['id']}/revoke")
    got = await read_attestation(db_session, eid, IP)
    assert got is not None and got.revoked  # the newest is revoked: the older one is not used
    assert await read_attestation(db_session, eid, "10.0.0.99") is None


# -- the report wording --


def test_the_report_states_that_hostname_scope_is_not_technically_enforced() -> None:
    from app.services.results_service import ResultsService

    notice = ResultsService._notice(simulated=False, attested=True)
    assert notice is not None and ha.NOTICE in notice
    both = ResultsService._notice(simulated=True, attested=True)
    assert both is not None and "mock scanner" in both and ha.NOTICE in both
    assert ResultsService._notice(simulated=False, attested=False) is None
    fields = ResultsService._scope_fields(HostnameScopeBasis.ATTESTED_DEDICATED_IP.value)
    assert fields["hostname_scope_notice"] == ha.NOTICE
    assert "hostname_scope_notice" not in ResultsService._scope_fields("ip_literal_only")
    assert ResultsService._scope_fields(None) == {"hostname_scope_basis": None}


# -- evidence for C-HTTPS-SCOPE (ADR-020 section 26: Model B accepted, Model A refused) --


def test_https_scope_control_model_b_is_disclosed_and_model_a_is_refused() -> None:
    """The control holds only in this form: attested IP scope with a standing disclosure.

    - Model B (an operator attestation that a pinned IP serves only the listed hostnames) builds,
      and every report that carries it states that hostname scope is not technically enforced.
    - Model A (TLS interception) is refused even when a holding attestation is present, so the
      disclosure can never be skipped by choosing the other basis.
    """
    from app.services.results_service import ResultsService

    built = build_real_request(_adapter(), _https_ctx())
    assert built.backend_request.hostname_scope_basis is HostnameScopeBasis.ATTESTED_DEDICATED_IP
    assert ha.NOTICE == "HTTPS hostname scope is not technically enforced; IP scope only"
    notice = ResultsService._notice(simulated=False, attested=True)
    assert notice is not None and ha.NOTICE in notice
    fields = ResultsService._scope_fields(HostnameScopeBasis.ATTESTED_DEDICATED_IP.value)
    assert fields["hostname_scope_notice"] == ha.NOTICE

    with pytest.raises(RealRequestDenied) as exc:
        build_real_request(
            _adapter(), _https_ctx(hostname_scope_basis=HostnameScopeBasis.TLS_INTERCEPT)
        )
    assert exc.value.reason == "tls_intercept_unavailable"
    with pytest.raises(RealRequestDenied) as exc:
        build_real_request(_adapter(), _https_ctx(attestation=None))
    assert exc.value.reason == "attestation_missing"
