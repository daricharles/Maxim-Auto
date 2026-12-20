"""Controlled Tool Environment Preparation & Configuration Service (Milestone 2)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from types import MappingProxyType
from uuid import uuid4

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.db.models.control import UnverifiedWorkModel
from app.db.session import DatabaseManager
from app.domain.audit import AuditOutcome
from app.domain.environments import (
    BuilderIsolationMode,
    EnvironmentBuildStatus,
    PreparationPlan,
    ToolConfigFieldSpec,
    ToolConfigurationRecord,
    ToolEnvironmentRecord,
)
from app.domain.tools import ToolProfileRecord, ToolReadinessStatus, validate_tool_transition
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.environment_repository import (
    SQLAlchemyLLMProviderRepository,
    SQLAlchemyToolConfigurationRepository,
    SQLAlchemyToolEnvironmentRepository,
)
from app.repositories.tool_profile_repository import SQLAlchemyToolProfileRepository
from app.services.audit_service import AuditService
from app.services.environment_manager.docker_builder import (
    EnvironmentBuilderProtocol,
    inspect_dockerfile,
)
from app.services.llm_manager.provider_service import build_advisory_troubleshooting
from app.services.llm_manager.secret_store import SecretStore
from app.services.repository_analyzer.workspace import RepositoryWorkspaceManager
from app.services.work_guard import assert_work_allowed


class EnvironmentPreparationService:
    """Generates preparation plans, persists tool configs, and runs isolated builds."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        db_manager: DatabaseManager,
        workspace_manager: RepositoryWorkspaceManager,
        secret_store: SecretStore,
        builder: EnvironmentBuilderProtocol,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._session = session
        self._db_manager = db_manager
        self._tool_repo = SQLAlchemyToolProfileRepository(session)
        self._config_repo = SQLAlchemyToolConfigurationRepository(session)
        self._env_repo = SQLAlchemyToolEnvironmentRepository(session)
        self._llm_repo = SQLAlchemyLLMProviderRepository(session)
        self._audit = AuditService(SQLAlchemyAuditRepository(session))
        self._workspace = workspace_manager
        self._secrets = secret_store
        self._builder = builder
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    async def get_preparation_plan(self, tool_id: str) -> PreparationPlan:
        tool = await self._tool_repo.get_by_id(tool_id)
        if tool is None:
            raise NotFoundError(f"Tool profile '{tool_id}' was not found.")

        analysis = dict(tool.analysis or {})
        runtime = analysis.get("runtime_and_dependencies") or {}
        llm = analysis.get("llm_requirements") or {}
        risks = analysis.get("security_risks") or []

        manifests: list[str] = list(runtime.get("manifests") or [])
        dockerfile_rel = next(
            (m for m in manifests if m.lower().endswith("dockerfile") or "dockerfile" in m.lower()),
            None,
        )

        base_images: tuple[str, ...] = ()
        mutable_risks: list[str] = []
        blocking_findings: list[str] = []

        for r in risks:
            if isinstance(r, dict) and r.get("severity") == "critical":
                blocking_findings.append(f"{r.get('title', 'Critical risk')}: {r.get('file_path')}")

        if dockerfile_rel and tool.workspace_relpath:
            repo_path = self._workspace.resolve_safe_relpath(tool.workspace_relpath)
            if (repo_path / dockerfile_rel).is_file():
                insp = inspect_dockerfile(repo_path, dockerfile_rel)
                base_images = insp.base_images
                mutable_risks.extend(insp.mutable_dependency_risks)
                blocking_findings.extend(insp.blocking_findings)

        env_vars: list[str] = list(runtime.get("environment_variables") or [])
        config_fields: list[ToolConfigFieldSpec] = []
        for var in env_vars[:40]:
            is_secret = any(tok in var.upper() for tok in ("KEY", "TOKEN", "SECRET", "PASS"))
            config_fields.append(
                ToolConfigFieldSpec(
                    name=var,
                    required=is_secret,
                    is_secret=is_secret,
                    default_value=None,
                    evidence_path=manifests[0] if manifests else "static_analysis",
                    uncertain=True,
                    description=(
                        "Detected in repository environment/source references; "
                        "verify requirement before preparation."
                    ),
                )
            )

        mode, mode_note = await self._builder.detect_isolation_mode()
        compatible = bool(dockerfile_rel) and not blocking_findings
        if not dockerfile_rel:
            compat_reason = (
                "No Dockerfile detected in repository; requires a reviewed container template."
            )
            build_method = "unsupported_no_dockerfile"
        elif blocking_findings:
            compat_reason = (
                "Repository contains blocking security findings (e.g. privileged/docker.sock)."
            )
            build_method = "blocked_security_policy"
        else:
            compat_reason = "Dockerfile detected with no blocking directives."
            build_method = "isolated_docker_build"

        can_prepare = (
            compatible
            and tool.pinned_commit_sha is not None
            and tool.workspace_relpath is not None
            and mode is not BuilderIsolationMode.UNAVAILABLE
            and "ROOTLESS_BUILDER_REQUIRED" not in mode_note
        )

        return PreparationPlan(
            tool_profile_id=tool.id,
            pinned_commit_sha=tool.pinned_commit_sha,
            compatible=compatible,
            compatibility_reason=compat_reason,
            build_method=build_method,
            dockerfile_path=dockerfile_rel,
            base_images=base_images,
            mutable_dependency_risks=tuple(dict.fromkeys(mutable_risks)),
            blocking_security_findings=tuple(dict.fromkeys(blocking_findings)),
            config_fields=tuple(config_fields),
            llm_required=llm.get("requirement_level") == "required",
            llm_providers_detected=tuple(llm.get("providers_detected") or ()),
            builder_isolation_mode=mode,
            builder_isolation_note=mode_note,
            can_prepare=can_prepare,
        )

    async def get_configuration(self, tool_id: str) -> ToolConfigurationRecord | None:
        tool = await self._tool_repo.get_by_id(tool_id)
        if tool is None:
            raise NotFoundError(f"Tool profile '{tool_id}' was not found.")
        return await self._config_repo.get_by_tool_id(tool_id)

    async def save_configuration(
        self,
        tool_id: str,
        *,
        non_secret_values: Mapping[str, str],
        secret_values: Mapping[str, str],
        llm_provider_id: str | None = None,
        llm_model: str | None = None,
        operator_approved: bool = False,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> ToolConfigurationRecord:
        tool = await self._tool_repo.get_by_id(tool_id)
        if tool is None:
            raise NotFoundError(f"Tool profile '{tool_id}' was not found.")
        if tool.status in {ToolReadinessStatus.REMOVED, ToolReadinessStatus.DISABLED}:
            raise ConflictError("Cannot configure a disabled or removed tool.")

        if llm_provider_id is not None:
            provider = await self._llm_repo.get_by_id(llm_provider_id)
            if provider is None:
                raise NotFoundError(f"LLM provider '{llm_provider_id}' was not found.")

        existing = await self._config_repo.get_by_tool_id(tool_id)
        secret_refs: dict[str, str] = (
            dict(existing.secret_field_refs) if existing is not None else {}
        )
        for key, raw_val in secret_values.items():
            if raw_val and raw_val.strip():
                ref = f"tool-{tool_id[:8]}-{key.lower()}"
                self._secrets.set_secret(ref, raw_val.strip())
                secret_refs[key] = ref

        now = self._now_fn().astimezone(UTC)
        cfg = ToolConfigurationRecord(
            id=existing.id if existing is not None else str(uuid4()),
            tool_profile_id=tool_id,
            non_secret_values=MappingProxyType(dict(non_secret_values)),
            secret_field_refs=MappingProxyType(secret_refs),
            llm_provider_id=llm_provider_id,
            llm_model=llm_model.strip() if llm_model else None,
            operator_approved=operator_approved,
            approved_at=now if operator_approved else None,
            created_at=existing.created_at if existing is not None else now,
            updated_at=now,
        )
        saved = await self._config_repo.upsert(cfg, commit=False)

        # Configuration changes invalidate prior READY status (requires re-preparation)
        if tool.status is ToolReadinessStatus.READY:
            validate_tool_transition(
                tool.status,
                ToolReadinessStatus.CONFIGURATION_REQUIRED,
                allow_environment_transitions=True,
            )
            await self._tool_repo.update_fields(
                tool_id,
                updates={
                    "status": ToolReadinessStatus.CONFIGURATION_REQUIRED.value,
                    "updated_at": now,
                },
                commit=False,
            )

        await self._audit.record_event(
            event_type="tool.configuration_saved",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="tool_profile",
            resource_id=tool_id,
            metadata={
                "non_secret_keys": sorted(non_secret_values.keys()),
                "secret_keys_configured": sorted(secret_refs.keys()),
                "llm_provider_id": llm_provider_id,
                "operator_approved": operator_approved,
            },
            commit=False,
        )
        await self._session.commit()
        return saved

    async def prepare_environment(
        self,
        tool_id: str,
        *,
        operator_approved: bool,
        cancel_event: asyncio.Event | None = None,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> ToolEnvironmentRecord:
        """Record, build and validate in one call."""
        _record, build = await self.begin_preparation(
            tool_id, operator_approved=operator_approved, actor=actor, source=source
        )
        return await build(cancel_event)

    async def begin_preparation(
        self,
        tool_id: str,
        *,
        operator_approved: bool,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> tuple[
        ToolEnvironmentRecord,
        Callable[[asyncio.Event | None], Awaitable[ToolEnvironmentRecord]],
    ]:
        """Validate and record the attempt; the returned coroutine does the build.

        The build uses no request-scoped session, so it can outlive the request.
        """
        if not operator_approved:
            raise ValidationAppError(
                "Explicit operator approval is required before preparing an isolated environment."
            )

        tool = await self._tool_repo.get_by_id(tool_id)
        if tool is None:
            raise NotFoundError(f"Tool profile '{tool_id}' was not found.")
        if tool.pinned_commit_sha is None or tool.workspace_relpath is None:
            raise ConflictError("Tool must have a pinned commit and cloned workspace before prep.")

        plan = await self.get_preparation_plan(tool_id)
        if not plan.compatible or plan.dockerfile_path is None:
            raise ConflictError(
                f"Tool is not eligible for preparation: {plan.compatibility_reason}"
            )

        validate_tool_transition(
            tool.status,
            ToolReadinessStatus.PREPARING_ENVIRONMENT,
            allow_environment_transitions=True,
        )

        now = self._now_fn().astimezone(UTC)
        env_id = str(uuid4())
        env_rec = ToolEnvironmentRecord(
            id=env_id,
            tool_profile_id=tool.id,
            pinned_commit_sha=tool.pinned_commit_sha,
            build_method=plan.build_method,
            builder_isolation_mode=plan.builder_isolation_mode,
            status=EnvironmentBuildStatus.PREPARING,
            operator_approved=True,
            base_images=plan.base_images,
            mutable_dependency_risks=plan.mutable_dependency_risks,
            image_ref=None,
            image_digest=None,
            health_check_passed=False,
            health_check_detail=None,
            cleanup_verified=False,
            build_logs_excerpt=None,
            troubleshooting_advice=None,
            error_message=None,
            metadata=MappingProxyType({"dockerfile_path": plan.dockerfile_path}),
            started_at=now,
            finished_at=None,
            created_at=now,
            updated_at=now,
        )
        await self._env_repo.create(env_rec, commit=False)
        await self._tool_repo.update_fields(
            tool.id,
            updates={
                "status": ToolReadinessStatus.PREPARING_ENVIRONMENT.value,
                "error_message": None,
                "updated_at": now,
            },
            commit=False,
        )
        await self._audit.record_event(
            event_type="tool.environment_preparation_started",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="tool_environment",
            resource_id=env_id,
            metadata={
                "tool_profile_id": tool.id,
                "pinned_commit_sha": tool.pinned_commit_sha,
                "builder_isolation_mode": plan.builder_isolation_mode.value,
            },
            commit=False,
        )
        await assert_work_allowed(self._session)
        await self._session.commit()

        async def build(cancel_event: asyncio.Event | None) -> ToolEnvironmentRecord:
            return await self._run_build(
                env_id=env_id,
                tool=tool,
                plan=plan,
                cancel_event=cancel_event,
                actor=actor,
                source=source,
            )

        return env_rec, build

    async def _run_build(
        self,
        *,
        env_id: str,
        tool: ToolProfileRecord,
        plan: PreparationPlan,
        cancel_event: asyncio.Event | None,
        actor: str,
        source: str,
    ) -> ToolEnvironmentRecord:
        assert tool.workspace_relpath is not None and plan.dockerfile_path is not None  # noqa: S101
        # Run controlled build + validation outside open SQLite transactions!
        repo_path = self._workspace.resolve_safe_relpath(tool.workspace_relpath)
        outcome = await self._builder.build_and_validate(
            env_id=env_id,
            tool_id=tool.id,
            repo_path=repo_path,
            dockerfile_relpath=plan.dockerfile_path,
            cancel_event=cancel_event,
        )

        finished_at = self._now_fn().astimezone(UTC)
        if outcome.daemon_build_unverified:
            async with self._db_manager.session_factory() as sess:
                sess.add(
                    UnverifiedWorkModel(
                        kind="environment_build",
                        item_id=env_id,
                        reason="the build was killed; the daemon may still be running it",
                        created_at=finished_at,
                    )
                )
                await sess.commit()
        if (
            outcome.succeeded
            and outcome.image_digest
            and outcome.health_check_passed
            and outcome.cleanup_verified
        ):
            env_status = EnvironmentBuildStatus.READY
            tool_status = ToolReadinessStatus.READY
            advice = None
            audit_outcome = AuditOutcome.SUCCESS
            audit_event = "tool.environment_ready"
        else:
            env_status = (
                EnvironmentBuildStatus.CANCELLED
                if outcome.cancelled
                else EnvironmentBuildStatus.FAILED
            )
            tool_status = (
                ToolReadinessStatus.NEEDS_ATTENTION
                if outcome.error_message and "ROOTLESS_BUILDER_REQUIRED" in outcome.error_message
                else ToolReadinessStatus.FAILED
            )
            advice = build_advisory_troubleshooting(
                outcome.error_message or outcome.health_check_detail,
                builder_mode=outcome.builder_isolation_mode.value,
            )
            audit_outcome = AuditOutcome.FAILURE
            audit_event = (
                "tool.environment_cancelled" if outcome.cancelled else "tool.environment_failed"
            )

        async with self._db_manager.session_factory() as sess:
            env_repo = SQLAlchemyToolEnvironmentRepository(sess)
            tool_repo = SQLAlchemyToolProfileRepository(sess)
            audit = AuditService(SQLAlchemyAuditRepository(sess))
            updated_env = await env_repo.update_fields(
                env_id,
                updates={
                    "builder_isolation_mode": outcome.builder_isolation_mode.value,
                    "status": env_status.value,
                    "image_ref": outcome.image_ref,
                    "image_digest": outcome.image_digest,
                    "health_check_passed": outcome.health_check_passed,
                    "health_check_detail": outcome.health_check_detail,
                    "cleanup_verified": outcome.cleanup_verified,
                    "build_logs_excerpt": outcome.logs_excerpt,
                    "troubleshooting_advice": advice,
                    "error_message": outcome.error_message,
                    "finished_at": finished_at,
                    "updated_at": finished_at,
                },
                commit=False,
            )
            if updated_env is None:
                raise NotFoundError(f"Tool environment '{env_id}' disappeared during build.")
            await tool_repo.update_fields(
                tool.id,
                updates={
                    "status": tool_status.value,
                    "error_message": outcome.error_message,
                    "updated_at": finished_at,
                },
                commit=False,
            )
            await audit.record_event(
                event_type=audit_event,
                actor=actor,
                source=source,
                outcome=audit_outcome,
                resource_type="tool_environment",
                resource_id=env_id,
                metadata={
                    "tool_profile_id": tool.id,
                    "status": env_status.value,
                    "image_digest": outcome.image_digest,
                    "health_check_passed": outcome.health_check_passed,
                    "cleanup_verified": outcome.cleanup_verified,
                },
                commit=False,
            )
            await sess.commit()
            return updated_env

    async def list_environments(self, tool_id: str) -> list[ToolEnvironmentRecord]:
        tool = await self._tool_repo.get_by_id(tool_id)
        if tool is None:
            raise NotFoundError(f"Tool profile '{tool_id}' was not found.")
        return await self._env_repo.list_by_tool(tool_id)
