"""Seed *valid* launch evidence for tests that need a RUNNING execution without the worker.

RUNNING now requires a permitting fence decision (ADR-020 Stage 4), enforced by the database.
These helpers write the same append-only records the real services write (request artifact,
prelaunch decision, final spec artifact, fence decision) on a temporary test database, so the
real triggers still run. They do not evaluate anything and are never used by production code.
"""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.execution import AssessmentExecutionModel
from app.db.models.launch_decision import (
    ExecutionLaunchArtifactModel,
    ExecutionLaunchDecisionModel,
)
from app.domain.controls_manifest import controls_manifest_hash
from app.domain.execution_classification import ExecutionClass, RecordedNetworkMode
from app.domain.launch_decision import (
    FinalLaunchSpec,
    HostnameScopeBasis,
    ProvisionRequest,
    simulation_resource_requirements,
)
from app.services.launch_permission import deployment_fingerprint

FAR_FUTURE_NS = 10**18
TEST_BOOT_ID = "test-boot"
TEST_RUNTIME_KIND = "rootless"
TEST_DAEMON_ID = "test-daemon"
# Appended to a raw `SET status = 'preparing'` UPDATE so the row has the runtime identity the
# fence requires (identity is write-once and can only be assigned while leaving QUEUED).
PREPARING_IDENTITY_SQL = f"runtime_kind = '{TEST_RUNTIME_KIND}', daemon_id = '{TEST_DAEMON_ID}'"


async def seed_fence_decision(session: AsyncSession, execution_id: str) -> str:
    """Insert request, prelaunch, final-spec and fence rows; return the fence decision id."""
    session.expire_all()
    execution = await session.get(AssessmentExecutionModel, execution_id)
    assert execution is not None, "execution must exist"
    assert execution.status == "preparing", "seed launch evidence while the row is preparing"
    assert execution.runtime_kind and execution.daemon_id, "row needs a runtime identity"
    now = datetime.now(UTC)
    request = ProvisionRequest(
        execution_id=execution.id,
        assessment_id=execution.assessment_id,
        engagement_id=execution.engagement_id,
        target_id=execution.target_id,
        run_id=execution.run_id,
        execution_class=ExecutionClass(execution.execution_class),
        adapter_id=execution.tool_id,
        adapter_version=execution.tool_version,
        network_mode=RecordedNetworkMode(execution.network_mode),
        runtime_kind=execution.runtime_kind,
        daemon_id=execution.daemon_id,
        deployment_fingerprint=deployment_fingerprint(),
        controls_manifest_hash=controls_manifest_hash(),
        pinned_target_set_hash=None,
        lifetime_deadline_boot_ns=FAR_FUTURE_NS,
        hostname_scope_basis=HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK,
        boot_id=TEST_BOOT_ID,
        resource_requirements=simulation_resource_requirements(
            adapter_id=execution.tool_id,
            adapter_version=execution.tool_version,
            timeout_seconds=execution.timeout_seconds,
        ),
    )
    spec = FinalLaunchSpec(
        request_hash=request.request_hash,
        envelope_hash=request.envelope_hash,
        execution_id=execution.id,
        execution_class=request.execution_class,
        adapter_id=request.adapter_id,
        adapter_version=request.adapter_version,
        network_mode=request.network_mode,
        runtime_kind=execution.runtime_kind,
        daemon_id=execution.daemon_id,
        boot_id=TEST_BOOT_ID,
        container_name=f"cs-exec-{execution.id}",
        mounts=(),
        entries=(),
        timeout_seconds=execution.timeout_seconds,
        effective_deadline_boot_ns=FAR_FUTURE_NS,
    )
    snapshot_id = (
        await session.execute(
            text("SELECT checkpoint_b_snapshot_id FROM assessment_executions WHERE id = :i"),
            {"i": execution.id},
        )
    ).scalar_one()
    common = {
        "execution_id": execution.id,
        "assessment_id": execution.assessment_id,
        "engagement_id": execution.engagement_id,
        "target_id": execution.target_id,
    }
    session.add(
        ExecutionLaunchArtifactModel(
            id=str(uuid4()),
            kind="provision_request",
            canonical_json=request.canonical(),
            sha256=request.request_hash,
            boot_id=TEST_BOOT_ID,
            created_at=now,
            **common,
        )
    )
    await session.flush()

    def decision(stage: str, outcome: str, *, final_spec_hash: str | None, prior: str | None):
        return ExecutionLaunchDecisionModel(
            id=str(uuid4()),
            run_id=execution.run_id,
            stage=stage,
            outcome=outcome,
            reason_codes_json=[],
            execution_class=execution.execution_class,
            adapter_id=execution.tool_id,
            adapter_version=execution.tool_version,
            network_mode=execution.network_mode,
            runtime_kind=execution.runtime_kind,
            daemon_id=execution.daemon_id,
            deployment_fingerprint=request.deployment_fingerprint,
            controls_manifest_hash=request.controls_manifest_hash,
            boot_id=TEST_BOOT_ID,
            engagement_permitted_classes_json=["simulation"],
            policy_snapshot_id=snapshot_id,
            pinned_target_set_hash=None,
            pins_valid_until_boot_ns=None,
            lifetime_deadline_boot_ns=FAR_FUTURE_NS,
            authority_valid_until_boot_ns=FAR_FUTURE_NS,
            hostname_scope_basis=HostnameScopeBasis.NOT_APPLICABLE_NO_NETWORK.value,
            provision_request_hash=request.request_hash,
            envelope_hash=request.envelope_hash,
            resource_requirements_hash=request.resource_requirements_hash,
            provision_decision_id=prior,
            final_spec_hash=final_spec_hash,
            decided_at=now,
            **common,
        )

    prelaunch = decision("prelaunch", "provision_authorized", final_spec_hash=None, prior=None)
    session.add(prelaunch)
    await session.flush()
    session.add(
        ExecutionLaunchArtifactModel(
            id=str(uuid4()),
            kind="final_spec",
            canonical_json=spec.canonical(),
            sha256=spec.final_spec_hash,
            boot_id=TEST_BOOT_ID,
            created_at=now,
            **common,
        )
    )
    await session.flush()
    fence = decision(
        "fence", "launch_permitted", final_spec_hash=spec.final_spec_hash, prior=prelaunch.id
    )
    session.add(fence)
    await session.flush()
    return fence.id


async def permitted(request: Any, runtime: Any) -> Any:
    """Return `request` carrying a real permit for the daemon `runtime` verifies.

    Used by tests that call a real `DockerCliRuntime.run_scanner` directly: the runtime refuses
    to start anything without a live, matching, unused permit (ADR-020 section 6.4), and there
    is no test bypass, so the permit comes from the process authority like production's.
    """
    from app.services.launch_permit import process_permit_authority

    daemon_id = await runtime.verify_daemon()
    permit = process_permit_authority().issue(
        execution_id=request.execution_id,
        fence_decision_id="test-fence-decision",
        final_spec_hash="0" * 64,
        execution_class="simulation",
        adapter_id=request.profile.tool_id,
        adapter_version="1.0.0",
        runtime_kind="test",
        daemon_id=daemon_id,
        deployment_fingerprint=deployment_fingerprint(),
        timeout_seconds=request.timeout_seconds,
    )
    return dataclasses.replace(request, permit=permit)
