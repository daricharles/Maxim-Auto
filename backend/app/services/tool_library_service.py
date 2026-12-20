"""Tool Library & Repository Management service (Milestone 1).

Coordinates:
- Safe HTTPS repository URL validation (SSRF/DNS/redirect checks)
- Duplicate detection (`reject`, `reuse`, `new_version`)
- Bounded concurrency-1 clone + commit pinning + static analysis
- Cooperative cancellation and workspace cleanup
- Hybrid manual controls (metadata overrides, manual review flags, retry, disable/enable, remove)
- Audit logging for every significant lifecycle operation
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.db.session import DatabaseManager
from app.domain.audit import AuditOutcome
from app.domain.tools import (
    ACTIVE_IMPORT_STATUSES,
    MAX_ERROR_MESSAGE_LEN,
    DuplicateImportStrategy,
    ToolManualOverrides,
    ToolProfileRecord,
    ToolReadinessStatus,
    validate_tool_transition,
)
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.tool_profile_repository import SQLAlchemyToolProfileRepository
from app.services.audit_service import AuditService
from app.services.repository_analyzer.git_cloner import (
    GitClonerProtocol,
    RepositoryCloneError,
)
from app.services.repository_analyzer.static_analyzer import StaticRepositoryAnalyzer
from app.services.repository_analyzer.url_validator import (
    RepositoryUrlValidator,
    ValidatedRepositoryUrl,
    validate_requested_ref,
)
from app.services.repository_analyzer.workspace import RepositoryWorkspaceManager
from app.services.work_guard import assert_work_allowed

logger = logging.getLogger(__name__)
MAX_TOOL_LIST_LIMIT = 100


class ToolImportCoordinator:
    """Process-wide bounded concurrency=1 coordinator & cancellation registry for repo imports."""

    def __init__(self) -> None:
        self._semaphore = asyncio.Semaphore(1)
        self._cancel_events: dict[str, asyncio.Event] = {}
        self._tasks: dict[str, asyncio.Task[ToolProfileRecord]] = {}
        self.blocked = False  # set while emergency stop is latched

    def active(self) -> list[str]:
        return sorted(self._cancel_events)

    def cancel_all(self) -> None:
        for event in self._cancel_events.values():
            event.set()

    def register_cancel_event(self, tool_id: str) -> asyncio.Event:
        ev = asyncio.Event()
        if self.blocked:
            ev.set()
        self._cancel_events[tool_id] = ev
        return ev

    def request_cancel(self, tool_id: str) -> bool:
        ev = self._cancel_events.get(tool_id)
        if ev is None:
            return False
        ev.set()
        return True

    def clear(self, tool_id: str) -> None:
        self._cancel_events.pop(tool_id, None)
        self._tasks.pop(tool_id, None)

    @property
    def semaphore(self) -> asyncio.Semaphore:
        return self._semaphore

    def track_task(self, tool_id: str, task: asyncio.Task[ToolProfileRecord]) -> None:
        self._tasks[tool_id] = task


class ToolLibraryService:
    """Application service for importing, analyzing, and managing Tool Profiles."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        db_manager: DatabaseManager,
        url_validator: RepositoryUrlValidator,
        workspace_manager: RepositoryWorkspaceManager,
        git_cloner: GitClonerProtocol,
        static_analyzer: StaticRepositoryAnalyzer | None = None,
        coordinator: ToolImportCoordinator | None = None,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        self._session = session
        self._db_manager = db_manager
        self._repo = SQLAlchemyToolProfileRepository(session)
        self._audit = AuditService(SQLAlchemyAuditRepository(session))
        self._url_validator = url_validator
        self._workspace = workspace_manager
        self._cloner = git_cloner
        self._analyzer = static_analyzer or StaticRepositoryAnalyzer()
        self._coordinator = coordinator or ToolImportCoordinator()
        self._now_fn = now_fn or (lambda: datetime.now(UTC))

    async def import_repository(
        self,
        *,
        repository_url: str,
        requested_ref: str | None = None,
        duplicate_strategy: DuplicateImportStrategy = DuplicateImportStrategy.REJECT,
        run_async: bool = False,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> ToolProfileRecord:
        """Validate URL, handle duplicates, persist IMPORTED profile, and clone+analyze."""
        safe_ref = validate_requested_ref(requested_ref)
        validated_url = await self._url_validator.validate_for_clone(repository_url)

        existing = await self._repo.list_active_by_canonical_url(validated_url.canonical_url)
        if existing:
            if duplicate_strategy is DuplicateImportStrategy.REUSE:
                return existing[0]
            if duplicate_strategy is DuplicateImportStrategy.REJECT:
                raise ConflictError(
                    f"Repository '{validated_url.canonical_url}' is already imported "
                    f"(existing tool_id={existing[0].id}). Choose 'reuse' or 'new_version'."
                )
            # DuplicateImportStrategy.NEW_VERSION proceeds to create a new profile record;
            # DB unique index on (canonical_repo_url, pinned_commit_sha) still prevents
            # duplicate non-removed records pointing to the exact same pinned commit.

        now = self._now_fn().astimezone(UTC)
        tool_id = str(uuid4())
        initial_record = ToolProfileRecord(
            id=tool_id,
            name=validated_url.repo_name,
            description=None,
            canonical_repo_url=validated_url.canonical_url,
            original_repo_url=validated_url.original_url,
            repo_host=validated_url.host,
            repo_owner=validated_url.owner,
            repo_name=validated_url.repo_name,
            requested_ref=safe_ref,
            pinned_commit_sha=None,
            detected_version=None,
            license_spdx=None,
            status=ToolReadinessStatus.IMPORTED,
            previous_status_before_disable=None,
            workspace_relpath=None,
            analysis={},
            manual_overrides=ToolManualOverrides(),
            error_message=None,
            is_executable=False,
            imported_at=None,
            analyzed_at=None,
            created_at=now,
            updated_at=now,
        )
        created = await self._repo.create(initial_record, commit=False)
        await self._audit.record_event(
            event_type="tool.import_started",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="tool_profile",
            resource_id=created.id,
            metadata={
                "canonical_repo_url": created.canonical_repo_url,
                "requested_ref": safe_ref,
                "duplicate_strategy": duplicate_strategy.value,
            },
            commit=False,
        )
        await assert_work_allowed(self._session)
        await self._session.commit()

        if run_async:
            task = asyncio.create_task(
                self._execute_clone_and_analyze(
                    tool_id=created.id,
                    validated_url=validated_url,
                    requested_ref=safe_ref,
                    actor=actor,
                    source=source,
                ),
                name=f"tool-import-{created.id}",
            )
            self._coordinator.track_task(created.id, task)
            return created

        return await self._execute_clone_and_analyze(
            tool_id=created.id,
            validated_url=validated_url,
            requested_ref=safe_ref,
            actor=actor,
            source=source,
        )

    async def _execute_clone_and_analyze(
        self,
        *,
        tool_id: str,
        validated_url: ValidatedRepositoryUrl,
        requested_ref: str | None,
        actor: str,
        source: str,
    ) -> ToolProfileRecord:
        cancel_event = self._coordinator.register_cancel_event(tool_id)
        try:
            async with self._coordinator.semaphore:
                # Step 1: Clone and pin commit SHA (no open DB transaction!)
                clone_result = await self._cloner.clone_and_pin(
                    tool_id=tool_id,
                    validated_url=validated_url,
                    requested_ref=requested_ref,
                    cancel_event=cancel_event,
                )

                # Step 2: Transition IMPORTED -> ANALYZING with pinned commit & workspace
                now = self._now_fn().astimezone(UTC)
                async with self._db_manager.session_factory() as sess:
                    repo = SQLAlchemyToolProfileRepository(sess)
                    audit = AuditService(SQLAlchemyAuditRepository(sess))
                    updated = await repo.update_fields(
                        tool_id,
                        updates={
                            "status": ToolReadinessStatus.ANALYZING.value,
                            "pinned_commit_sha": clone_result.pinned_commit_sha,
                            "workspace_relpath": clone_result.workspace.workspace_relpath,
                            "imported_at": now,
                            "error_message": None,
                            "updated_at": now,
                        },
                        commit=False,
                    )
                    if updated is None:
                        raise NotFoundError(f"Tool profile '{tool_id}' disappeared during import.")
                    await audit.record_event(
                        event_type="tool.import_completed",
                        actor=actor,
                        source=source,
                        outcome=AuditOutcome.SUCCESS,
                        resource_type="tool_profile",
                        resource_id=tool_id,
                        metadata={
                            "pinned_commit_sha": clone_result.pinned_commit_sha,
                            "file_count": clone_result.workspace.file_count,
                            "total_bytes": clone_result.workspace.total_bytes,
                        },
                        commit=False,
                    )
                    await sess.commit()

                if cancel_event.is_set():
                    raise RepositoryCloneError("Analysis cancelled by operator.", cancelled=True)

                # Step 3: Static read-only repository analysis (off event loop thread)
                analysis_result = await asyncio.to_thread(
                    self._analyzer.analyze,
                    clone_result.workspace.repo_path,
                    fallback_name=validated_url.repo_name,
                )

                if cancel_event.is_set():
                    raise RepositoryCloneError("Analysis cancelled by operator.", cancelled=True)

                # Step 4: Persist final Milestone 1 analysis status (NEVER 'ready')
                finished_at = self._now_fn().astimezone(UTC)
                async with self._db_manager.session_factory() as sess:
                    repo = SQLAlchemyToolProfileRepository(sess)
                    audit = AuditService(SQLAlchemyAuditRepository(sess))
                    final = await repo.update_fields(
                        tool_id,
                        updates={
                            "name": analysis_result.detected_name,
                            "description": analysis_result.detected_description,
                            "detected_version": analysis_result.detected_version,
                            "license_spdx": analysis_result.license_spdx,
                            "status": analysis_result.recommended_status.value,
                            "analysis_json": analysis_result.analysis,
                            "analyzed_at": finished_at,
                            "error_message": None,
                            "updated_at": finished_at,
                        },
                        commit=False,
                    )
                    if final is None:
                        raise NotFoundError(
                            f"Tool profile '{tool_id}' disappeared during analysis."
                        )
                    await audit.record_event(
                        event_type="tool.analysis_completed",
                        actor=actor,
                        source=source,
                        outcome=AuditOutcome.SUCCESS,
                        resource_type="tool_profile",
                        resource_id=tool_id,
                        metadata={
                            "status": final.status.value,
                            "pinned_commit_sha": final.pinned_commit_sha,
                            "risk_count": len(analysis_result.analysis.get("security_risks", [])),
                            "is_executable": False,
                        },
                        commit=False,
                    )
                    await sess.commit()
                    return final
        except Exception as exc:
            is_cancelled = isinstance(exc, RepositoryCloneError) and exc.cancelled
            err_text = str(exc)[:MAX_ERROR_MESSAGE_LEN]
            # Clean up workspace on failure/cancel
            try:
                self._workspace.cleanup_workspace(tool_id)
            except Exception:
                logger.warning("Workspace cleanup failed for tool %s", tool_id, exc_info=True)
            failed_at = self._now_fn().astimezone(UTC)
            async with self._db_manager.session_factory() as sess:
                repo = SQLAlchemyToolProfileRepository(sess)
                audit = AuditService(SQLAlchemyAuditRepository(sess))
                failed_rec = await repo.update_fields(
                    tool_id,
                    updates={
                        "status": ToolReadinessStatus.FAILED.value,
                        "workspace_relpath": None,
                        "error_message": err_text,
                        "updated_at": failed_at,
                    },
                    commit=False,
                )
                await audit.record_event(
                    event_type="tool.import_cancelled" if is_cancelled else "tool.import_failed",
                    actor=actor,
                    source=source,
                    outcome=AuditOutcome.FAILURE,
                    resource_type="tool_profile",
                    resource_id=tool_id,
                    metadata={"error": err_text, "cancelled": is_cancelled},
                    commit=False,
                )
                await sess.commit()
                if failed_rec is not None:
                    return failed_rec
            raise
        finally:
            self._coordinator.clear(tool_id)

    async def list_tools(
        self,
        *,
        status: ToolReadinessStatus | None = None,
        include_removed: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[ToolProfileRecord], int]:
        if limit < 1 or limit > MAX_TOOL_LIST_LIMIT:
            raise ValidationAppError(f"limit must be between 1 and {MAX_TOOL_LIST_LIMIT}.")
        if offset < 0:
            raise ValidationAppError("offset must be non-negative.")
        return await self._repo.list_profiles(
            status=status,
            include_removed=include_removed,
            limit=limit,
            offset=offset,
        )

    async def get_tool(self, tool_id: str) -> ToolProfileRecord:
        record = await self._repo.get_by_id(tool_id)
        if record is None:
            raise NotFoundError(f"Tool profile '{tool_id}' was not found.")
        return record

    async def update_manual_metadata(
        self,
        tool_id: str,
        *,
        display_name: str | None = None,
        description: str | None = None,
        operator_notes: str | None = None,
        marked_for_manual_review: bool | None = None,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> ToolProfileRecord:
        record = await self.get_tool(tool_id)
        if record.status is ToolReadinessStatus.REMOVED:
            raise ConflictError("Cannot edit metadata of a removed tool profile.")

        now = self._now_fn().astimezone(UTC)
        current = record.manual_overrides
        new_overrides = ToolManualOverrides(
            display_name=display_name.strip() if display_name is not None else current.display_name,
            description=description.strip() if description is not None else current.description,
            operator_notes=(
                operator_notes.strip() if operator_notes is not None else current.operator_notes
            ),
            marked_for_manual_review=(
                marked_for_manual_review
                if marked_for_manual_review is not None
                else current.marked_for_manual_review
            ),
            updated_at=now,
        )
        updates: dict[str, object] = {
            "manual_overrides_json": new_overrides.to_dict(),
            "updated_at": now,
        }
        if marked_for_manual_review is True and record.status in {
            ToolReadinessStatus.ANALYSIS_COMPLETED,
            ToolReadinessStatus.CONFIGURATION_REQUIRED,
        }:
            validate_tool_transition(record.status, ToolReadinessStatus.NEEDS_ATTENTION)
            updates["status"] = ToolReadinessStatus.NEEDS_ATTENTION.value

        updated = await self._repo.update_fields(tool_id, updates=updates, commit=False)
        if updated is None:
            raise NotFoundError(f"Tool profile '{tool_id}' was not found.")
        await self._audit.record_event(
            event_type="tool.metadata_updated",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="tool_profile",
            resource_id=tool_id,
            metadata={
                "marked_for_manual_review": new_overrides.marked_for_manual_review,
                "has_display_name_override": new_overrides.display_name is not None,
                "has_description_override": new_overrides.description is not None,
            },
            commit=False,
        )
        await self._session.commit()
        return updated

    async def retry_tool(
        self,
        tool_id: str,
        *,
        run_async: bool = False,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> ToolProfileRecord:
        record = await self.get_tool(tool_id)
        if record.status is not ToolReadinessStatus.FAILED:
            raise ConflictError(
                "Only failed tool profiles can be retried "
                f"(current status: '{record.status.value}')."
            )
        validate_tool_transition(record.status, ToolReadinessStatus.IMPORTED)
        validated_url = await self._url_validator.validate_for_clone(record.original_repo_url)

        now = self._now_fn().astimezone(UTC)
        reset = await self._repo.update_fields(
            tool_id,
            updates={
                "status": ToolReadinessStatus.IMPORTED.value,
                "error_message": None,
                "pinned_commit_sha": None,
                "workspace_relpath": None,
                "updated_at": now,
            },
            commit=False,
        )
        if reset is None:
            raise NotFoundError(f"Tool profile '{tool_id}' was not found.")
        await self._audit.record_event(
            event_type="tool.retried",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="tool_profile",
            resource_id=tool_id,
            metadata={"canonical_repo_url": record.canonical_repo_url},
            commit=False,
        )
        await assert_work_allowed(self._session)
        await self._session.commit()

        if run_async:
            task = asyncio.create_task(
                self._execute_clone_and_analyze(
                    tool_id=tool_id,
                    validated_url=validated_url,
                    requested_ref=record.requested_ref,
                    actor=actor,
                    source=source,
                ),
                name=f"tool-retry-{tool_id}",
            )
            self._coordinator.track_task(tool_id, task)
            return reset

        return await self._execute_clone_and_analyze(
            tool_id=tool_id,
            validated_url=validated_url,
            requested_ref=record.requested_ref,
            actor=actor,
            source=source,
        )

    async def cancel_tool_import(
        self,
        tool_id: str,
        *,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> ToolProfileRecord:
        record = await self.get_tool(tool_id)
        if record.status not in ACTIVE_IMPORT_STATUSES:
            raise ConflictError(
                f"Tool '{tool_id}' is not actively importing or analyzing "
                f"(status: '{record.status.value}')."
            )
        signalled = self._coordinator.request_cancel(tool_id)
        if not signalled:
            # No active in-memory task (e.g. interrupted before restart) — fail closed & clean up
            self._workspace.cleanup_workspace(tool_id)
            now = self._now_fn().astimezone(UTC)
            updated = await self._repo.update_fields(
                tool_id,
                updates={
                    "status": ToolReadinessStatus.FAILED.value,
                    "workspace_relpath": None,
                    "error_message": "Import cancelled by operator.",
                    "updated_at": now,
                },
                commit=False,
            )
            if updated is None:
                raise NotFoundError(f"Tool profile '{tool_id}' was not found.")
            await self._audit.record_event(
                event_type="tool.import_cancelled",
                actor=actor,
                source=source,
                outcome=AuditOutcome.SUCCESS,
                resource_type="tool_profile",
                resource_id=tool_id,
                metadata={"in_flight": False},
                commit=False,
            )
            await self._session.commit()
            return updated
        return record

    async def disable_tool(
        self,
        tool_id: str,
        *,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> ToolProfileRecord:
        record = await self.get_tool(tool_id)
        validate_tool_transition(record.status, ToolReadinessStatus.DISABLED)
        now = self._now_fn().astimezone(UTC)
        updated = await self._repo.update_fields(
            tool_id,
            updates={
                "status": ToolReadinessStatus.DISABLED.value,
                "previous_status_before_disable": record.status.value,
                "disabled_at": now,
                "updated_at": now,
            },
            commit=False,
        )
        if updated is None:
            raise NotFoundError(f"Tool profile '{tool_id}' was not found.")
        await self._audit.record_event(
            event_type="tool.disabled",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="tool_profile",
            resource_id=tool_id,
            metadata={"previous_status": record.status.value},
            commit=False,
        )
        await self._session.commit()
        return updated

    async def enable_tool(
        self,
        tool_id: str,
        *,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> ToolProfileRecord:
        record = await self.get_tool(tool_id)
        if record.status is not ToolReadinessStatus.DISABLED:
            raise ConflictError("Only disabled tools can be re-enabled.")
        target_status = (
            record.previous_status_before_disable
            if record.previous_status_before_disable is not None
            else ToolReadinessStatus.NEEDS_ATTENTION
        )
        validate_tool_transition(record.status, target_status)
        now = self._now_fn().astimezone(UTC)
        updated = await self._repo.update_fields(
            tool_id,
            updates={
                "status": target_status.value,
                "previous_status_before_disable": None,
                "disabled_at": None,
                "updated_at": now,
            },
            commit=False,
        )
        if updated is None:
            raise NotFoundError(f"Tool profile '{tool_id}' was not found.")
        await self._audit.record_event(
            event_type="tool.enabled",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="tool_profile",
            resource_id=tool_id,
            metadata={"restored_status": target_status.value},
            commit=False,
        )
        await self._session.commit()
        return updated

    async def remove_tool(
        self,
        tool_id: str,
        *,
        actor: str = "operator",
        source: str = "desktop_api",
    ) -> ToolProfileRecord:
        record = await self.get_tool(tool_id)
        validate_tool_transition(record.status, ToolReadinessStatus.REMOVED)
        self._coordinator.request_cancel(tool_id)
        self._workspace.cleanup_workspace(tool_id)
        now = self._now_fn().astimezone(UTC)
        updated = await self._repo.update_fields(
            tool_id,
            updates={
                "status": ToolReadinessStatus.REMOVED.value,
                "workspace_relpath": None,
                "removed_at": now,
                "updated_at": now,
            },
            commit=False,
        )
        if updated is None:
            raise NotFoundError(f"Tool profile '{tool_id}' was not found.")
        await self._audit.record_event(
            event_type="tool.removed",
            actor=actor,
            source=source,
            outcome=AuditOutcome.SUCCESS,
            resource_type="tool_profile",
            resource_id=tool_id,
            metadata={
                "canonical_repo_url": record.canonical_repo_url,
                "pinned_commit_sha": record.pinned_commit_sha,
            },
            commit=False,
        )
        await self._session.commit()
        return updated
