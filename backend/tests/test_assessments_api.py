"""Authenticated REST API integration tests for Phase 3C.2 Assessments."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from app.api.deps import get_dns_client
from app.core.config import Settings
from app.domain.dns_policy import DNSFamilyQueryStatus, DNSRecordType, RawAddressAnswer
from app.main import create_app
from app.services.engagement_policy.dns_resolver import DNS_RESOLVER_VERSION, RawDNSResolution
from tests.conftest import run_alembic_upgrade


class _MockApiDNS:
    def __init__(self, *, ip: str = "93.184.216.34", raise_exc: Exception | None = None) -> None:
        self._ip = ip
        self._raise_exc = raise_exc
        self.calls: list[str] = []

    @property
    def resolver_version(self) -> str:
        return DNS_RESOLVER_VERSION

    async def resolve(self, hostname: str) -> RawDNSResolution:
        self.calls.append(hostname)
        if self._raise_exc is not None:
            raise self._raise_exc
        now = datetime.now(UTC)
        import time

        return RawDNSResolution(
            requested_hostname=hostname,
            cname_hops=(),
            a_status=DNSFamilyQueryStatus.OK,
            aaaa_status=DNSFamilyQueryStatus.NO_ANSWER,
            answers=(RawAddressAnswer(DNSRecordType.A, self._ip, 45, hostname),),
            resolver_version=DNS_RESOLVER_VERSION,
            uses_explicit_nameservers=False,
            resolved_at=now,
            monotonic_resolved_at=time.monotonic(),
        )


async def _create_auth_app(
    tmp_path: Path,
    *,
    dns_client: _MockApiDNS | None = None,
) -> tuple[object, str]:
    token = f"test-token-{uuid4().hex}"
    db_file = tmp_path / f"assess_api_{uuid4().hex[:8]}.db"
    db_url = f"sqlite+aiosqlite:///{db_file}"
    await run_alembic_upgrade(db_url, "head")
    settings = Settings(
        env="testing",
        database_url=db_url,
        api_token=SecretStr(token),
        log_level="WARNING",
    )
    app = create_app(settings=settings)
    if dns_client is not None:
        app.dependency_overrides[get_dns_client] = lambda: dns_client
    return app, token


async def _seed_eng_target_auth(
    client: AsyncClient,
    headers: dict[str, str],
    *,
    status: str = "active",
    target_type: str = "ip",
    target_value: str = "93.184.216.34",
) -> tuple[str, str]:
    eng_resp = await client.post(
        "/api/v1/engagements",
        headers=headers,
        json={"name": f"API Eng {uuid4().hex[:6]}", "status": status},
    )
    assert eng_resp.status_code == 201
    eng_id = str(eng_resp.json()["id"])

    tgt_resp = await client.post(
        f"/api/v1/engagements/{eng_id}/targets",
        headers=headers,
        json={"name": "Primary", "target_type": target_type, "value": target_value},
    )
    assert tgt_resp.status_code == 201
    tgt_id = str(tgt_resp.json()["id"])

    now = datetime.now(UTC)
    auth_resp = await client.post(
        f"/api/v1/engagements/{eng_id}/authorizations",
        headers=headers,
        json={
            "authorization_reference": "SOW-API-3C2",
            "authorized_by": "CISO",
            "valid_from": (now - timedelta(hours=1)).isoformat(),
            "valid_until": (now + timedelta(hours=4)).isoformat(),
        },
    )
    assert auth_resp.status_code == 201
    return eng_id, tgt_id


@pytest.mark.asyncio
async def test_assessment_api_authentication_and_token_isolation(tmp_path: Path) -> None:
    """All 4 assessment endpoints enforce Bearer auth; health stays public; token never leaks."""
    dns = _MockApiDNS()
    app, token = await _create_auth_app(tmp_path, dns_client=dns)
    valid_headers = {"Authorization": f"Bearer {token}"}
    bad_headers = {"Authorization": "Bearer wrong-token"}

    async with (
        app.router.lifespan_context(app),  # type: ignore[attr-defined]
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,  # type: ignore[arg-type]
    ):
        # No route is public, health and readiness included
        assert (await client.get("/api/v1/health")).status_code == 401
        assert (await client.get("/api/v1/ready")).status_code == 401

        fake_eng = str(uuid4())
        fake_tgt = str(uuid4())
        fake_ass = str(uuid4())

        # Missing & invalid tokens rejected with 401 on all 4 endpoints
        for hdrs in ({}, bad_headers):
            assert (
                await client.post(
                    f"/api/v1/engagements/{fake_eng}/assessments",
                    headers=hdrs,
                    json={"target_id": fake_tgt, "name": "Test"},
                )
            ).status_code == 401
            assert (
                await client.get(
                    f"/api/v1/engagements/{fake_eng}/assessments",
                    headers=hdrs,
                )
            ).status_code == 401
            assert (
                await client.get(f"/api/v1/assessments/{fake_ass}", headers=hdrs)
            ).status_code == 401
            assert (
                await client.post(
                    f"/api/v1/assessments/{fake_ass}/cancel",
                    headers=hdrs,
                    json={"reason": "No longer needed"},
                )
            ).status_code == 401

        # Valid token succeeds and never leaks token in response body
        eng_id, tgt_id = await _seed_eng_target_auth(client, valid_headers)
        create_resp = await client.post(
            f"/api/v1/engagements/{eng_id}/assessments",
            headers=valid_headers,
            json={"target_id": tgt_id, "name": "Auth Check"},
        )
        assert create_resp.status_code == 201
        assert token not in create_resp.text
        assert create_resp.json()["allows_execution"] is False


@pytest.mark.asyncio
async def test_assessment_api_creation_outcomes_validation_and_injection_rejection(
    tmp_path: Path,
) -> None:
    """Creation invokes Checkpoint A, maps ALLOW/DENY/INDETERMINATE, rejects injected fields."""
    dns = _MockApiDNS()
    app, token = await _create_auth_app(tmp_path, dns_client=dns)
    headers = {"Authorization": f"Bearer {token}"}

    async with (
        app.router.lifespan_context(app),  # type: ignore[attr-defined]
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,  # type: ignore[arg-type]
    ):
        eng_active, tgt_host = await _seed_eng_target_auth(
            client,
            headers,
            target_type="hostname",
            target_value="app.example.com",
        )
        _eng_other, tgt_other = await _seed_eng_target_auth(client, headers)
        eng_draft, tgt_draft = await _seed_eng_target_auth(client, headers, status="draft")

        # 1. Hostname ALLOW -> POLICY_VERIFIED via Checkpoint A + DNS
        r_ok = await client.post(
            f"/api/v1/engagements/{eng_active}/assessments",
            headers=headers,
            json={"target_id": tgt_host, "name": "Host Check", "description": "Scope verified"},
        )
        assert r_ok.status_code == 201
        body = r_ok.json()
        assert body["status"] == "policy_verified"
        assert body["checkpoint_a_outcome"] == "allow"
        assert body["checkpoint_a_snapshot_id"] is not None
        assert body["allows_execution"] is False
        assert dns.calls == ["app.example.com"]

        # 2. DENY (draft engagement) -> POLICY_DENIED
        r_deny = await client.post(
            f"/api/v1/engagements/{eng_draft}/assessments",
            headers=headers,
            json={"target_id": tgt_draft, "name": "Draft Check"},
        )
        assert r_deny.status_code == 201
        assert r_deny.json()["status"] == "policy_denied"
        assert r_deny.json()["checkpoint_a_outcome"] == "deny"
        assert r_deny.json()["allows_execution"] is False

        # 3. INDETERMINATE (DNS failure) -> POLICY_INDETERMINATE
        app.dependency_overrides[get_dns_client] = lambda: _MockApiDNS(  # type: ignore[attr-defined]
            raise_exc=RuntimeError("DNS timeout")
        )
        r_indet = await client.post(
            f"/api/v1/engagements/{eng_active}/assessments",
            headers=headers,
            json={"target_id": tgt_host, "name": "Timeout Check"},
        )
        assert r_indet.status_code == 201
        assert r_indet.json()["status"] == "policy_indeterminate"
        assert r_indet.json()["checkpoint_a_outcome"] == "indeterminate"
        assert r_indet.json()["allows_execution"] is False

        # 4. Cross-engagement target and nonexistent engagement -> 404
        assert (
            await client.post(
                f"/api/v1/engagements/{eng_active}/assessments",
                headers=headers,
                json={"target_id": tgt_other, "name": "Cross Target"},
            )
        ).status_code == 404
        assert (
            await client.post(
                f"/api/v1/engagements/{uuid4()}/assessments",
                headers=headers,
                json={"target_id": tgt_host, "name": "Missing Eng"},
            )
        ).status_code == 404

        # 5. Invalid UUID, blank name, and client-injected policy/execution fields -> 422
        assert (
            await client.post(
                "/api/v1/engagements/not-a-uuid/assessments",
                headers=headers,
                json={"target_id": tgt_host, "name": "Bad Eng"},
            )
        ).status_code == 422
        assert (
            await client.post(
                f"/api/v1/engagements/{eng_active}/assessments",
                headers=headers,
                json={"target_id": tgt_host, "name": "   "},
            )
        ).status_code == 422
        for injected in (
            {"target_id": tgt_host, "name": "Inj", "allows_execution": True},
            {"target_id": tgt_host, "name": "Inj", "status": "policy_verified"},
            {"target_id": tgt_host, "name": "Inj", "checkpoint_a_outcome": "allow"},
            {"target_id": tgt_host, "name": "Inj", "checkpoint_a_snapshot_id": str(uuid4())},
        ):
            assert (
                await client.post(
                    f"/api/v1/engagements/{eng_active}/assessments",
                    headers=headers,
                    json=injected,
                )
            ).status_code == 422


@pytest.mark.asyncio
async def test_assessment_api_retrieval_listing_pagination_and_cancellation(
    tmp_path: Path,
) -> None:
    """Verify engagement-scoped listing, deterministic ordering, retrieval, and cancellation."""
    dns = _MockApiDNS()
    app, token = await _create_auth_app(tmp_path, dns_client=dns)
    headers = {"Authorization": f"Bearer {token}"}

    async with (
        app.router.lifespan_context(app),  # type: ignore[attr-defined]
        AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client,  # type: ignore[arg-type]
    ):
        eng_a, tgt_a = await _seed_eng_target_auth(client, headers)
        eng_b, tgt_b = await _seed_eng_target_auth(client, headers)
        eng_draft, tgt_draft = await _seed_eng_target_auth(client, headers, status="draft")

        a1 = (
            await client.post(
                f"/api/v1/engagements/{eng_a}/assessments",
                headers=headers,
                json={"target_id": tgt_a, "name": "First A"},
            )
        ).json()
        a2 = (
            await client.post(
                f"/api/v1/engagements/{eng_a}/assessments",
                headers=headers,
                json={"target_id": tgt_a, "name": "Second A"},
            )
        ).json()
        b1 = (
            await client.post(
                f"/api/v1/engagements/{eng_b}/assessments",
                headers=headers,
                json={"target_id": tgt_b, "name": "Only B"},
            )
        ).json()
        denied = (
            await client.post(
                f"/api/v1/engagements/{eng_draft}/assessments",
                headers=headers,
                json={"target_id": tgt_draft, "name": "Denied"},
            )
        ).json()

        # 1. Retrieval by ID & 404 on missing
        got = await client.get(f"/api/v1/assessments/{a1['id']}", headers=headers)
        assert got.status_code == 200
        assert got.json()["id"] == a1["id"]
        assert got.json()["allows_execution"] is False
        assert (
            await client.get(f"/api/v1/assessments/{uuid4()}", headers=headers)
        ).status_code == 404

        # 2. Engagement-scoped listing, deterministic ordering, and pagination validation
        list_a = (
            await client.get(
                f"/api/v1/engagements/{eng_a}/assessments?limit=1&offset=0",
                headers=headers,
            )
        ).json()
        assert list_a["total"] == 2
        assert len(list_a["items"]) == 1
        assert list_a["items"][0]["id"] == a2["id"]  # newest-first
        assert all(item["engagement_id"] == eng_a for item in list_a["items"])
        assert b1["id"] not in [item["id"] for item in list_a["items"]]

        assert (
            await client.get(
                f"/api/v1/engagements/{eng_a}/assessments?limit=0",
                headers=headers,
            )
        ).status_code == 422
        assert (
            await client.get(
                f"/api/v1/engagements/{eng_a}/assessments?limit=101",
                headers=headers,
            )
        ).status_code == 422
        assert (
            await client.get(
                f"/api/v1/engagements/{eng_a}/assessments?offset=-1",
                headers=headers,
            )
        ).status_code == 422

        # 3. Cancellation validation (missing / blank reason / extra status field -> 422)
        for bad_cancel in (
            {},
            {"reason": ""},
            {"reason": "   "},
            {"reason": "ok", "status": "cancelled"},
        ):
            assert (
                await client.post(
                    f"/api/v1/assessments/{a1['id']}/cancel",
                    headers=headers,
                    json=bad_cancel,
                )
            ).status_code == 422

        # 4. Cannot cancel POLICY_DENIED (409) or missing assessment (404)
        assert (
            await client.post(
                f"/api/v1/assessments/{denied['id']}/cancel",
                headers=headers,
                json={"reason": "Try cancel denied"},
            )
        ).status_code == 409
        assert (
            await client.post(
                f"/api/v1/assessments/{uuid4()}/cancel",
                headers=headers,
                json={"reason": "Try cancel missing"},
            )
        ).status_code == 404

        # 5. Valid cancellation succeeds (200) and repeat fails (409)
        secret_reason = "CONFIDENTIAL_REASON_NOT_IN_AUDIT"
        c_ok = await client.post(
            f"/api/v1/assessments/{a1['id']}/cancel",
            headers=headers,
            json={"reason": secret_reason},
        )
        assert c_ok.status_code == 200
        assert c_ok.json()["status"] == "cancelled"
        assert c_ok.json()["cancelled_at"] is not None
        assert c_ok.json()["allows_execution"] is False

        c_repeat = await client.post(
            f"/api/v1/assessments/{a1['id']}/cancel",
            headers=headers,
            json={"reason": "Second attempt"},
        )
        assert c_repeat.status_code == 409

        # Audit log records assessment.cancelled without raw cancellation reason
        audit_resp = await client.get(
            "/api/v1/audit/events?event_type=assessment.cancelled",
            headers=headers,
        )
        assert audit_resp.status_code == 200
        assert secret_reason not in audit_resp.text
        assert audit_resp.json()["items"][0]["metadata"]["has_cancellation_reason"] is True

        # 6. Concurrent cancellation on a2: exactly one 200 and one 409
        r1, r2 = await asyncio.gather(
            client.post(
                f"/api/v1/assessments/{a2['id']}/cancel",
                headers=headers,
                json={"reason": "Concurrent 1"},
            ),
            client.post(
                f"/api/v1/assessments/{a2['id']}/cancel",
                headers=headers,
                json={"reason": "Concurrent 2"},
            ),
        )
        assert sorted([r1.status_code, r2.status_code]) == [200, 409]
