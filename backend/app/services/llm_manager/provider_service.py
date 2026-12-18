"""Provider-independent LLM Provider management and connectivity diagnostics (Milestone 2)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from uuid import uuid4

import httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import NotFoundError
from app.domain.audit import AuditOutcome
from app.domain.llm import (
    LLMHealthCheckResult,
    LLMHealthStatus,
    LLMProviderKind,
    LLMProviderLocality,
    LLMProviderRecord,
    classify_provider_url,
)
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.environment_repository import SQLAlchemyLLMProviderRepository
from app.services.audit_service import AuditService
from app.services.llm_manager.secret_store import SecretStore, redact_secrets


class LLMProviderService:
    """Manages LLM provider configs, OS-keyring credentials, and connectivity validation."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        secret_store: SecretStore,
        http_transport: httpx.AsyncBaseTransport | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._session = session
        self._repo = SQLAlchemyLLMProviderRepository(session)
        self._audit = AuditService(SQLAlchemyAuditRepository(session))
        self._secrets = secret_store
        self._transport = http_transport
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    async def create_provider(
        self,
        *,
        name: str,
        provider_kind: LLMProviderKind,
        base_url: str,
        default_model: str,
        api_key: str | None = None,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> LLMProviderRecord:
        cleaned_url, locality = classify_provider_url(base_url, kind=provider_kind)
        provider_id = str(uuid4())
        cred_ref = f"llm-provider-{provider_id}"
        cred_configured = False
        if api_key is not None and api_key.strip():
            self._secrets.set_secret(cred_ref, api_key.strip())
            cred_configured = True
        elif self._secrets.has_secret(cred_ref):
            cred_configured = True

        now = self._now_fn().astimezone(UTC)
        record = LLMProviderRecord(
            id=provider_id,
            name=name.strip(),
            provider_kind=provider_kind,
            locality=locality,
            base_url=cleaned_url,
            default_model=default_model.strip(),
            credential_ref=cred_ref,
            credential_configured=cred_configured,
            is_enabled=True,
            last_health_status=LLMHealthStatus.UNKNOWN,
            last_health_error=None,
            last_checked_at=None,
            created_at=now,
            updated_at=now,
        )
        created = await self._repo.create(record, commit=False)
        await self._audit.record_event(
            event_type="llm.provider_created",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="llm_provider",
            resource_id=created.id,
            metadata={
                "provider_kind": created.provider_kind.value,
                "locality": created.locality.value,
                "credential_configured": created.credential_configured,
            },
            commit=False,
        )
        await self._session.commit()
        return created

    async def list_providers(self) -> list[LLMProviderRecord]:
        return await self._repo.list_all()

    async def get_provider(self, provider_id: str) -> LLMProviderRecord:
        rec = await self._repo.get_by_id(provider_id)
        if rec is None:
            raise NotFoundError(f"LLM provider '{provider_id}' was not found.")
        return rec

    async def delete_provider(
        self,
        provider_id: str,
        *,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> None:
        rec = await self.get_provider(provider_id)
        if rec.credential_ref:
            self._secrets.delete_secret(rec.credential_ref)
        await self._repo.delete(provider_id, commit=False)
        await self._audit.record_event(
            event_type="llm.provider_deleted",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="llm_provider",
            resource_id=provider_id,
            metadata={"name": rec.name},
            commit=False,
        )
        await self._session.commit()

    async def test_connectivity(
        self,
        provider_id: str,
        *,
        allow_external_probe: bool = False,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> LLMHealthCheckResult:
        """Validate provider connectivity, auth, and model availability without leaking secrets."""
        rec = await self.get_provider(provider_id)
        now = self._now_fn().astimezone(UTC)

        if rec.locality is LLMProviderLocality.EXTERNAL_CLOUD and not allow_external_probe:
            result = LLMHealthCheckResult(
                provider_id=rec.id,
                status=LLMHealthStatus.CONSENT_REQUIRED,
                detail=(
                    "External cloud provider connectivity test requires explicit operator "
                    "consent (ADR-005)."
                ),
                available_models=(),
                checked_at=now,
            )
            await self._persist_health(rec.id, result, actor=actor, source=source)
            return result

        api_key = self._secrets.get_secret(rec.credential_ref) if rec.credential_ref else None
        extra_secrets = (api_key,) if api_key else ()

        headers: dict[str, str] = {"Accept": "application/json"}
        if rec.provider_kind is LLMProviderKind.OPENAI_COMPATIBLE:
            probe_url = (
                f"{rec.base_url}/models"
                if rec.base_url.endswith("/v1")
                else f"{rec.base_url}/v1/models"
            )
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
        elif rec.provider_kind is LLMProviderKind.GEMINI:
            probe_url = f"{rec.base_url}/v1beta/models"
            if api_key:
                headers["x-goog-api-key"] = api_key
        else:  # CLAUDE_PROXY (hardened loopback)
            probe_url = f"{rec.base_url}/health"
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=8.0,
                follow_redirects=False,
            ) as client:
                resp = await client.get(probe_url, headers=headers)
        except httpx.HTTPError as exc:
            safe_err = redact_secrets(str(exc), extra_secrets=extra_secrets)[:300]
            result = LLMHealthCheckResult(
                provider_id=rec.id,
                status=LLMHealthStatus.CONNECTION_FAILED,
                detail=f"Connection failed: {safe_err}",
                available_models=(),
                checked_at=now,
            )
            await self._persist_health(rec.id, result, actor=actor, source=source)
            return result

        if resp.status_code in {401, 403}:
            result = LLMHealthCheckResult(
                provider_id=rec.id,
                status=LLMHealthStatus.AUTH_FAILED,
                detail=f"Provider rejected authentication (HTTP {resp.status_code}).",
                available_models=(),
                checked_at=now,
            )
        elif resp.status_code == 429:
            result = LLMHealthCheckResult(
                provider_id=rec.id,
                status=LLMHealthStatus.QUOTA_EXCEEDED,
                detail="Provider returned HTTP 429 (rate limit or quota exceeded).",
                available_models=(),
                checked_at=now,
            )
        elif resp.status_code >= 400:
            result = LLMHealthCheckResult(
                provider_id=rec.id,
                status=LLMHealthStatus.CONNECTION_FAILED,
                detail=f"Provider returned unexpected HTTP {resp.status_code}.",
                available_models=(),
                checked_at=now,
            )
        else:
            models: list[str] = []
            try:
                body = resp.json()
                if isinstance(body, dict):
                    raw_data = body.get("data") or body.get("models") or []
                    if isinstance(raw_data, list):
                        for entry in raw_data[:100]:
                            if isinstance(entry, dict):
                                mid = entry.get("id") or entry.get("name")
                                if isinstance(mid, str) and mid.strip():
                                    models.append(mid.strip())
            except Exception:
                models = []

            if (
                models
                and rec.default_model not in models
                and not any(m.endswith(f"/{rec.default_model}") for m in models)
            ):
                result = LLMHealthCheckResult(
                    provider_id=rec.id,
                    status=LLMHealthStatus.UNSUPPORTED_MODEL,
                    detail=(
                        f"Connected, but configured model '{rec.default_model}' was not listed "
                        f"among {len(models)} available model(s)."
                    ),
                    available_models=tuple(models),
                    checked_at=now,
                )
            else:
                result = LLMHealthCheckResult(
                    provider_id=rec.id,
                    status=LLMHealthStatus.OK,
                    detail=f"Provider reachable and validated ({len(models)} model(s) discovered).",
                    available_models=tuple(models),
                    checked_at=now,
                )

        await self._persist_health(rec.id, result, actor=actor, source=source)
        return result

    async def _persist_health(
        self,
        provider_id: str,
        result: LLMHealthCheckResult,
        *,
        actor: str,
        source: str,
    ) -> None:
        await self._repo.update_fields(
            provider_id,
            updates={
                "last_health_status": result.status.value,
                "last_health_error": None if result.status is LLMHealthStatus.OK else result.detail,
                "last_checked_at": result.checked_at,
                "updated_at": result.checked_at,
            },
            commit=False,
        )
        await self._audit.record_event(
            event_type="llm.provider_tested",
            actor=actor,
            source=source,
            outcome=(
                AuditOutcome.SUCCESS
                if result.status is LLMHealthStatus.OK
                else AuditOutcome.FAILURE
            ),
            resource_type="llm_provider",
            resource_id=provider_id,
            metadata={"status": result.status.value},
            commit=False,
        )
        await self._session.commit()


def build_advisory_troubleshooting(error_message: str, *, builder_mode: str) -> str:
    """Produce deterministic, advisory-only troubleshooting guidance (never auto-executes)."""
    lower = error_message.lower()
    if "rootless_builder_required" in lower or "rootful" in lower:
        return (
            "Advisory: Host Docker daemon is running rootful. Enable rootless Docker/BuildKit "
            "or opt in to constrained rootful builds via "
            "CYBERSENTINEL_ALLOW_ROOTFUL_BUILD_WITH_CONSTRAINTS=true after reviewing Dockerfile."
        )
    if "docker.sock" in lower or "privileged" in lower:
        return (
            "Advisory: Repository requests prohibited privileged/Docker-socket access. "
            "This tool cannot be prepared safely without an adapted non-privileged Dockerfile."
        )
    if "network" in lower or "could not resolve" in lower or "temporary failure" in lower:
        return (
            "Advisory: Isolated build failed while fetching dependencies. Verify whether the "
            "Dockerfile requires pinned offline wheels/packages or an approved build-time network."
        )
    if "health check" in lower or "entrypoint" in lower:
        return (
            "Advisory: Image built, but non-network startup validation failed. Inspect the "
            "Dockerfile ENTRYPOINT/CMD and required environment variables."
        )
    return (
        f"Advisory ({builder_mode}): Review the redacted build log excerpt, verify required "
        "configuration fields and pinned base images, then retry preparation."
    )
