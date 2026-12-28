"""FastAPI dependency providers."""

from __future__ import annotations

import hmac
from collections.abc import AsyncIterator
from functools import partial

from fastapi import Depends, Header, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.exceptions import ServiceUnavailableError, UnauthorizedError
from app.core.transport import TransportMode
from app.db.session import DatabaseManager
from app.domain.runtime import RuntimeKind
from app.domain.scanners import ClosedScannerRegistry
from app.repositories.assessment_repository import SQLAlchemyAssessmentRepository
from app.repositories.audit_repository import SQLAlchemyAuditRepository
from app.repositories.authorization_repository import SQLAlchemyAuthorizationRepository
from app.repositories.engagement_repository import SQLAlchemyEngagementRepository
from app.repositories.execution_repository import SQLAlchemyExecutionRepository
from app.repositories.finding_repository import (
    SQLAlchemyEvidenceRepository,
    SQLAlchemyFindingRepository,
)
from app.repositories.hostname_attestation_repository import (
    SQLAlchemyHostnameAttestationRepository,
)
from app.repositories.policy_snapshot_repository import SQLAlchemyPolicySnapshotRepository
from app.repositories.preferences_repository import SQLAlchemyPreferencesRepository
from app.repositories.run_repository import SQLAlchemyAssessmentRunRepository
from app.repositories.scope_exclusion_repository import SQLAlchemyScopeExclusionRepository
from app.repositories.target_repository import SQLAlchemyTargetRepository
from app.services.assessment_service import AssessmentService
from app.services.audit_service import AuditService
from app.services.authorization_service import AuthorizationService
from app.services.control_service import ControlPlane
from app.services.engagement_class_permission_service import EngagementClassPermissionService
from app.services.engagement_policy.checkpoint_service import PolicyCheckpointService
from app.services.engagement_policy.dns_resolver import (
    AsyncDNSClient,
    DnspythonResolver,
    DNSResolverConfig,
)
from app.services.engagement_policy.service import EngagementPolicyService
from app.services.engagement_service import EngagementService
from app.services.environment_manager.service import EnvironmentPreparationService
from app.services.execution_service import ExecutionService
from app.services.hostname_attestation_service import HostnameAttestationService
from app.services.llm_manager.provider_service import LLMProviderService
from app.services.llm_manager.secret_store import OSKeyringSecretStore, SecretStore
from app.services.llm_manager.tool_broker import ToolLLMBroker
from app.services.preferences_service import PreferencesService
from app.services.real_launch.gateway import RealLaunchGateway
from app.services.repository_analyzer.git_cloner import GitCloner
from app.services.repository_analyzer.url_validator import RepositoryUrlValidator
from app.services.repository_analyzer.workspace import RepositoryWorkspaceManager
from app.services.run_service import AssessmentRunService
from app.services.runtime_factory import ContainerRuntimeFactory
from app.services.scope_exclusion_service import ScopeExclusionService
from app.services.target_service import TargetService
from app.services.tool_library_service import ToolImportCoordinator, ToolLibraryService
from app.services.work_guard import WorkRegistry, assert_work_allowed


def get_app_settings(request: Request) -> Settings:
    """Return the validated Settings instance attached to the FastAPI app."""
    settings: Settings = request.app.state.settings
    return settings


def get_db_manager(request: Request) -> DatabaseManager:
    """Return the DatabaseManager attached to the FastAPI app."""
    manager: DatabaseManager | None = getattr(request.app.state, "db_manager", None)
    if manager is None:
        raise ServiceUnavailableError("Database subsystem is not initialized.")
    return manager


async def get_db_session(
    db_manager: DatabaseManager = Depends(get_db_manager),
) -> AsyncIterator[AsyncSession]:
    """Yield a managed AsyncSession per request."""
    async with db_manager.session() as session:
        yield session


def get_audit_service(
    session: AsyncSession = Depends(get_db_session),
) -> AuditService:
    """Provide an append-only AuditService bound to the current request session."""
    repository = SQLAlchemyAuditRepository(session)
    return AuditService(repository)


def get_preferences_service(
    session: AsyncSession = Depends(get_db_session),
) -> PreferencesService:
    """Provide a PreferencesService bound to the current request session."""
    repository = SQLAlchemyPreferencesRepository(session)
    audit_service = AuditService(SQLAlchemyAuditRepository(session))
    return PreferencesService(repository, audit_service=audit_service)


def get_engagement_service(
    session: AsyncSession = Depends(get_db_session),
) -> EngagementService:
    """Provide an EngagementService bound to the current request session."""
    repository = SQLAlchemyEngagementRepository(session)
    audit_service = AuditService(SQLAlchemyAuditRepository(session))
    return EngagementService(repository, audit_service=audit_service)


def get_target_service(
    session: AsyncSession = Depends(get_db_session),
) -> TargetService:
    """Provide a TargetService bound to the current request session."""
    target_repo = SQLAlchemyTargetRepository(session)
    engagement_repo = SQLAlchemyEngagementRepository(session)
    audit_service = AuditService(SQLAlchemyAuditRepository(session))
    return TargetService(target_repo, engagement_repo, audit_service=audit_service)


def get_authorization_service(
    session: AsyncSession = Depends(get_db_session),
) -> AuthorizationService:
    """Provide an AuthorizationService bound to the current request session."""
    auth_repo = SQLAlchemyAuthorizationRepository(session)
    engagement_repo = SQLAlchemyEngagementRepository(session)
    audit_service = AuditService(SQLAlchemyAuditRepository(session))
    return AuthorizationService(auth_repo, engagement_repo, audit_service=audit_service)


def get_hostname_attestation_service(
    session: AsyncSession = Depends(get_db_session),
) -> HostnameAttestationService:
    """Provide a HostnameAttestationService bound to the current request session."""
    return HostnameAttestationService(
        SQLAlchemyHostnameAttestationRepository(session),
        SQLAlchemyEngagementRepository(session),
        AuditService(SQLAlchemyAuditRepository(session)),
    )


def get_class_permission_service(
    session: AsyncSession = Depends(get_db_session),
) -> EngagementClassPermissionService:
    """Provide the engagement class-permission service bound to the request session."""
    return EngagementClassPermissionService(
        session, AuditService(SQLAlchemyAuditRepository(session))
    )


def get_scope_exclusion_service(
    session: AsyncSession = Depends(get_db_session),
) -> ScopeExclusionService:
    """Provide a ScopeExclusionService bound to the current request session."""
    exclusion_repo = SQLAlchemyScopeExclusionRepository(session)
    engagement_repo = SQLAlchemyEngagementRepository(session)
    audit_service = AuditService(SQLAlchemyAuditRepository(session))
    return ScopeExclusionService(exclusion_repo, engagement_repo, audit_service=audit_service)


def get_engagement_policy_service(
    session: AsyncSession = Depends(get_db_session),
) -> EngagementPolicyService:
    """Provide an EngagementPolicyService bound to the current request session."""
    engagement_repo = SQLAlchemyEngagementRepository(session)
    target_repo = SQLAlchemyTargetRepository(session)
    auth_repo = SQLAlchemyAuthorizationRepository(session)
    exclusion_repo = SQLAlchemyScopeExclusionRepository(session)
    audit_service = AuditService(SQLAlchemyAuditRepository(session))
    return EngagementPolicyService(
        engagement_repo,
        target_repo,
        auth_repo,
        exclusion_repo,
        audit_service=audit_service,
    )


def get_dns_client(
    settings: Settings = Depends(get_app_settings),
) -> AsyncDNSClient:
    """Provide the bounded asynchronous DNS resolver configured from Settings."""
    return DnspythonResolver(config=DNSResolverConfig.from_settings(settings))


def get_assessment_service(
    session: AsyncSession = Depends(get_db_session),
    dns_client: AsyncDNSClient = Depends(get_dns_client),
) -> AssessmentService:
    """Provide an AssessmentService sharing one AsyncSession with Checkpoint A and Audit."""
    assessment_repo = SQLAlchemyAssessmentRepository(session)
    engagement_repo = SQLAlchemyEngagementRepository(session)
    target_repo = SQLAlchemyTargetRepository(session)
    auth_repo = SQLAlchemyAuthorizationRepository(session)
    exclusion_repo = SQLAlchemyScopeExclusionRepository(session)
    snapshot_repo = SQLAlchemyPolicySnapshotRepository(session)
    audit_service = AuditService(SQLAlchemyAuditRepository(session))
    checkpoint_service = PolicyCheckpointService(
        engagement_repository=engagement_repo,
        target_repository=target_repo,
        authorization_repository=auth_repo,
        exclusion_repository=exclusion_repo,
        snapshot_repository=snapshot_repo,
        dns_client=dns_client,
        audit_service=audit_service,
    )
    return AssessmentService(
        assessment_repository=assessment_repo,
        engagement_repository=engagement_repo,
        target_repository=target_repo,
        checkpoint_service=checkpoint_service,
        audit_service=audit_service,
        execution_repository=SQLAlchemyExecutionRepository(session),
        run_repository=SQLAlchemyAssessmentRunRepository(session),
    )


def get_scanner_registry() -> ClosedScannerRegistry:
    """Provide the closed, server-controlled scanner registry."""
    return ClosedScannerRegistry()


def get_execution_repository(
    session: AsyncSession = Depends(get_db_session),
) -> SQLAlchemyExecutionRepository:
    return SQLAlchemyExecutionRepository(session)


def get_finding_repository(
    session: AsyncSession = Depends(get_db_session),
) -> SQLAlchemyFindingRepository:
    return SQLAlchemyFindingRepository(session)


def get_evidence_repository(
    session: AsyncSession = Depends(get_db_session),
) -> SQLAlchemyEvidenceRepository:
    return SQLAlchemyEvidenceRepository(session)


def get_runtime_factory(request: Request) -> ContainerRuntimeFactory:
    """Return the startup-selected container runtime factory."""
    factory: ContainerRuntimeFactory = request.app.state.runtime_factory
    return factory


def get_execution_service(
    session: AsyncSession = Depends(get_db_session),
    dns_client: AsyncDNSClient = Depends(get_dns_client),
    runtime_factory: ContainerRuntimeFactory = Depends(get_runtime_factory),
) -> ExecutionService:
    """Provide an ExecutionService sharing one AsyncSession with Checkpoint B and Audit."""
    assessment_repo = SQLAlchemyAssessmentRepository(session)
    execution_repo = SQLAlchemyExecutionRepository(session)
    engagement_repo = SQLAlchemyEngagementRepository(session)
    target_repo = SQLAlchemyTargetRepository(session)
    auth_repo = SQLAlchemyAuthorizationRepository(session)
    exclusion_repo = SQLAlchemyScopeExclusionRepository(session)
    snapshot_repo = SQLAlchemyPolicySnapshotRepository(session)
    audit_service = AuditService(SQLAlchemyAuditRepository(session))
    checkpoint_service = PolicyCheckpointService(
        engagement_repository=engagement_repo,
        target_repository=target_repo,
        authorization_repository=auth_repo,
        exclusion_repository=exclusion_repo,
        snapshot_repository=snapshot_repo,
        dns_client=dns_client,
        audit_service=audit_service,
    )
    return ExecutionService(
        assessment_repository=assessment_repo,
        execution_repository=execution_repo,
        checkpoint_service=checkpoint_service,
        audit_service=audit_service,
        runtime_binding=runtime_factory.binding,
    )


def get_tool_import_coordinator(request: Request) -> ToolImportCoordinator:
    """Return the app-scoped concurrency=1 ToolImportCoordinator."""
    coordinator: ToolImportCoordinator | None = getattr(
        request.app.state, "tool_import_coordinator", None
    )
    if coordinator is None:
        coordinator = ToolImportCoordinator()
        request.app.state.tool_import_coordinator = coordinator
    return coordinator


def get_tool_library_service(
    session: AsyncSession = Depends(get_db_session),
    db_manager: DatabaseManager = Depends(get_db_manager),
    settings: Settings = Depends(get_app_settings),
    dns_client: AsyncDNSClient = Depends(get_dns_client),
    coordinator: ToolImportCoordinator = Depends(get_tool_import_coordinator),
) -> ToolLibraryService:
    """Provide a ToolLibraryService with managed workspace, DNS-validated URLs, and Git cloner."""
    workspace = RepositoryWorkspaceManager(settings.work_dir / "tool_repos")
    url_validator = RepositoryUrlValidator(dns_client=dns_client)
    git_cloner = GitCloner(workspace)
    return ToolLibraryService(
        session=session,
        db_manager=db_manager,
        url_validator=url_validator,
        workspace_manager=workspace,
        git_cloner=git_cloner,
        coordinator=coordinator,
    )


def get_secret_store() -> SecretStore:
    """Provide the ADR-011 OS keyring secret store with explicit dev env overrides."""
    return OSKeyringSecretStore()


def get_llm_provider_service(
    session: AsyncSession = Depends(get_db_session),
    secret_store: SecretStore = Depends(get_secret_store),
) -> LLMProviderService:
    """Provide the provider-independent LLMProviderService."""
    return LLMProviderService(session=session, secret_store=secret_store)


def get_environment_preparation_service(
    session: AsyncSession = Depends(get_db_session),
    db_manager: DatabaseManager = Depends(get_db_manager),
    settings: Settings = Depends(get_app_settings),
    secret_store: SecretStore = Depends(get_secret_store),
    runtime_factory: ContainerRuntimeFactory = Depends(get_runtime_factory),
) -> EnvironmentPreparationService:
    """Provide the isolated EnvironmentPreparationService."""
    workspace = RepositoryWorkspaceManager(settings.work_dir / "tool_repos")
    builder = runtime_factory.builder(
        allow_rootful_constrained_build=settings.allow_rootful_constrained_build,
    )
    return EnvironmentPreparationService(
        session=session,
        db_manager=db_manager,
        workspace_manager=workspace,
        secret_store=secret_store,
        builder=builder,
    )


def get_run_repository(
    session: AsyncSession = Depends(get_db_session),
) -> SQLAlchemyAssessmentRunRepository:
    """Provide the AssessmentRun persistence repository."""
    return SQLAlchemyAssessmentRunRepository(session)


def get_tool_llm_broker(request: Request) -> ToolLLMBroker:
    """Return the shared backend-owned ToolLLMBroker singleton."""
    broker: ToolLLMBroker = request.app.state.tool_llm_broker
    return broker


async def _rootless_available(factory: ContainerRuntimeFactory) -> bool:
    if factory.selected is not RuntimeKind.ROOTLESS:
        return False
    available, _ = await factory.availability()
    return available


def get_run_service(
    session: AsyncSession = Depends(get_db_session),
    execution_service: ExecutionService = Depends(get_execution_service),
    broker: ToolLLMBroker = Depends(get_tool_llm_broker),
    runtime_factory: ContainerRuntimeFactory = Depends(get_runtime_factory),
) -> AssessmentRunService:
    """Provide the multi-tool AssessmentRun orchestration service with live broker wiring."""
    return AssessmentRunService(
        run_repository=SQLAlchemyAssessmentRunRepository(session),
        assessment_repository=SQLAlchemyAssessmentRepository(session),
        execution_repository=SQLAlchemyExecutionRepository(session),
        execution_service=execution_service,
        audit_service=AuditService(SQLAlchemyAuditRepository(session)),
        broker=broker,
        rootless_available=partial(_rootless_available, runtime_factory),
    )


def require_api_token(
    settings: Settings = Depends(get_app_settings),
    authorization: str | None = Header(default=None),
) -> None:
    """Route-level repeat of `TransportGuard`'s check; it never allows an open mode."""
    if settings.transport is TransportMode.SYSTEM_UNIX:
        return  # access is controlled by the socket's permissions
    expected_secret = settings.api_token
    if expected_secret is None:
        raise UnauthorizedError("Authentication is not configured.")

    if not authorization or not authorization.startswith("Bearer "):
        raise UnauthorizedError("Missing or malformed Bearer authorization header.")

    provided_token = authorization.removeprefix("Bearer ").strip()
    expected_token = expected_secret.get_secret_value()
    if not hmac.compare_digest(provided_token.encode(), expected_token.encode()):
        raise UnauthorizedError("Invalid authentication token.")


def get_control_plane(request: Request) -> ControlPlane:
    control: ControlPlane = request.app.state.control
    return control


def get_real_launch_gateway(request: Request) -> RealLaunchGateway:
    gateway: RealLaunchGateway = request.app.state.real_launch_gateway
    return gateway


async def require_work_allowed(session: AsyncSession = Depends(get_db_session)) -> None:
    """Refuse routes that start new work while emergency stop is latched."""
    await assert_work_allowed(session)
    await session.rollback()


def get_work_registry(request: Request) -> WorkRegistry:
    registry: WorkRegistry = request.app.state.work_registry
    return registry
