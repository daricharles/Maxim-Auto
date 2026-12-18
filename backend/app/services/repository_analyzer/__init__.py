"""Safe Git repository ingestion and static repository intelligence (Milestone 1)."""

from app.services.repository_analyzer.git_cloner import (
    CloneResult,
    GitCloner,
    GitClonerProtocol,
    RepositoryCloneError,
)
from app.services.repository_analyzer.pinned_proxy import PinnedGitConnectProxy
from app.services.repository_analyzer.static_analyzer import (
    StaticAnalysisResult,
    StaticRepositoryAnalyzer,
)
from app.services.repository_analyzer.url_validator import (
    RepositoryUrlValidator,
    ValidatedRepositoryUrl,
    canonicalize_repository_url,
)
from app.services.repository_analyzer.workspace import (
    RepositoryWorkspaceManager,
    WorkspaceSafetyLimits,
    WorkspaceVerificationResult,
)

__all__ = [
    "CloneResult",
    "GitCloner",
    "GitClonerProtocol",
    "PinnedGitConnectProxy",
    "RepositoryCloneError",
    "RepositoryUrlValidator",
    "RepositoryWorkspaceManager",
    "StaticAnalysisResult",
    "StaticRepositoryAnalyzer",
    "ValidatedRepositoryUrl",
    "WorkspaceSafetyLimits",
    "WorkspaceVerificationResult",
    "canonicalize_repository_url",
]
