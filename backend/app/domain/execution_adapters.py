"""Generalized, provider-independent ExecutionAdapter contract and closed registry (ADR-010).

Security invariants:
- Adapters are strictly application-managed (zero arbitrary Python plugin loading).
- Adapters NEVER authorize their own execution, expand target scope, or bypass
  Checkpoint A, Checkpoint B, or PrelaunchAuthorizationGate.
- `MockExecutionAdapter` preserves the existing deterministic mock scanner as a
  permanent regression adapter (`network_mode=NONE`).
- `ShannonExecutionAdapter` targets pinned commit `ccd96a286f635c6d1d7ccab1e353f7146ed81fc0`
  with non-root direct worker entrypoint override, `:ro` source mount, mandatory
  assessment-scoped Temporal sidecar, and Tool LLM Broker env injection. It fails
  closed on readiness checks when no rootless-built Shannon image is available.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol

from app.core.exceptions import NotFoundError, ValidationAppError
from app.domain.execution_classification import ExecutionClassification, classify_adapter
from app.domain.scanners import (
    MOCK_SCANNER_ID,
    MOCK_SCANNER_VERSION,
    MockScannerAdapter,
    ParsedScannerOutput,
    ScannerResourceLimits,
)
from app.services.network_policy import ExecutionNetworkMode

SHANNON_TOOL_ID = "shannon"
SHANNON_PINNED_COMMIT_SHA = "ccd96a286f635c6d1d7ccab1e353f7146ed81fc0"
SHANNON_ADAPTER_VERSION = "0.0.0-ccd96a28"
SHANNON_DEFAULT_IMAGE = "cybersentinel/shannon-worker:ccd96a28"


@dataclass(frozen=True, slots=True)
class AdapterMountSpec:
    """Explicit, validated container volume mount."""

    host_path: str
    container_path: str
    read_only: bool = True

    def __post_init__(self) -> None:
        if not self.host_path.strip() or not self.container_path.startswith("/"):
            raise ValidationAppError(
                "Mount spec requires valid host_path and absolute container_path."
            )
        if "docker.sock" in self.host_path or "docker.sock" in self.container_path:
            raise ValidationAppError(
                "Mounting the Docker socket into tool containers is prohibited."
            )


@dataclass(frozen=True, slots=True)
class AdapterCapabilities:
    """Declarative capability and isolation requirements for an ExecutionAdapter."""

    tool_id: str
    tool_version: str
    display_name: str
    pinned_commit_sha: str | None
    supported_target_types: tuple[str, ...]
    requires_llm_broker: bool
    requires_temporal_sidecar: bool
    requires_source_mount_ro: bool
    network_mode: ExecutionNetworkMode
    output_formats: tuple[str, ...]
    resource_limits: ScannerResourceLimits
    is_simulated: bool = False


@dataclass(frozen=True, slots=True)
class AdapterReadinessResult:
    """Outcome of verifying environment/image readiness before launch."""

    ready: bool
    image_ref: str
    image_digest: str | None
    reason_code: str
    detail: str


@dataclass(frozen=True, slots=True)
class AdapterExecutionPlan:
    """Validated, server-constructed launch plan produced by an ExecutionAdapter."""

    execution_id: str
    tool_id: str
    tool_version: str
    image_ref: str
    entrypoint_override: tuple[str, ...] | None
    command_args: tuple[str, ...]
    env_vars: Mapping[str, str]
    mounts: tuple[AdapterMountSpec, ...]
    network_mode: ExecutionNetworkMode
    requires_temporal_sidecar: bool
    requires_llm_broker: bool
    timeout_seconds: int
    run_as_user: str = "65532:65532"
    read_only_root: bool = True


class ExecutionAdapter(Protocol):
    """Provider-independent contract implemented by every supported execution adapter."""

    @property
    def capabilities(self) -> AdapterCapabilities: ...

    def validate_config(self, config: Mapping[str, Any]) -> Mapping[str, Any]: ...

    def verify_readiness(
        self,
        *,
        image_ref: str | None = None,
        image_digest: str | None = None,
        image_present: bool = False,
        rootless_available: bool = False,
    ) -> AdapterReadinessResult: ...

    def build_execution_plan(
        self,
        *,
        execution_id: str,
        target_value: str,
        validated_config: Mapping[str, Any],
        timeout_seconds: int,
        output_dir_host: Path,
        source_dir_host: Path | None = None,
        broker_base_url: str | None = None,
        broker_token: str | None = None,
        llm_model: str | None = None,
        temporal_address: str | None = None,
    ) -> AdapterExecutionPlan: ...

    def parse_output(
        self,
        *,
        stdout: bytes,
        stderr: bytes,
        target_value: str,
    ) -> ParsedScannerOutput: ...


class MockExecutionAdapter:
    """Permanent regression ExecutionAdapter wrapping the deterministic MockScannerAdapter."""

    def __init__(self, inner: MockScannerAdapter | None = None) -> None:
        self._inner = inner or MockScannerAdapter()
        self._capabilities = AdapterCapabilities(
            tool_id=MOCK_SCANNER_ID,
            tool_version=MOCK_SCANNER_VERSION,
            display_name=self._inner.profile.display_name,
            pinned_commit_sha=None,
            supported_target_types=("url", "hostname", "ip", "cidr"),
            requires_llm_broker=False,
            requires_temporal_sidecar=False,
            requires_source_mount_ro=False,
            network_mode=ExecutionNetworkMode.NONE,
            output_formats=("json",),
            resource_limits=self._inner.profile.resource_limits,
            is_simulated=True,
        )

    @property
    def capabilities(self) -> AdapterCapabilities:
        return self._capabilities

    @property
    def inner_scanner(self) -> MockScannerAdapter:
        return self._inner

    def validate_config(self, config: Mapping[str, Any]) -> Mapping[str, Any]:
        return self._inner.validate_config(config)

    def verify_readiness(
        self,
        *,
        image_ref: str | None = None,
        image_digest: str | None = None,
        image_present: bool = False,
        rootless_available: bool = False,
    ) -> AdapterReadinessResult:
        ref = image_ref or self._inner.profile.image_ref
        if not image_present:
            return AdapterReadinessResult(
                ready=False,
                image_ref=ref,
                image_digest=image_digest,
                reason_code="IMAGE_NOT_BUILT",
                detail=f"Mock scanner image '{ref}' is not present locally.",
            )
        return AdapterReadinessResult(
            ready=True,
            image_ref=ref,
            image_digest=image_digest,
            reason_code="READY",
            detail="Mock scanner image is ready for network-disabled execution.",
        )

    def build_execution_plan(
        self,
        *,
        execution_id: str,
        target_value: str,
        validated_config: Mapping[str, Any],
        timeout_seconds: int,
        output_dir_host: Path,
        source_dir_host: Path | None = None,
        broker_base_url: str | None = None,
        broker_token: str | None = None,
        llm_model: str | None = None,
        temporal_address: str | None = None,
    ) -> AdapterExecutionPlan:
        env = self._inner.build_container_env(
            validated_config=validated_config,
            target_value=target_value,
            execution_id=execution_id,
        )
        return AdapterExecutionPlan(
            execution_id=execution_id,
            tool_id=self._capabilities.tool_id,
            tool_version=self._capabilities.tool_version,
            image_ref=self._inner.profile.image_ref,
            entrypoint_override=None,
            command_args=(),
            env_vars=MappingProxyType(dict(env)),
            mounts=(),
            network_mode=ExecutionNetworkMode.NONE,
            requires_temporal_sidecar=False,
            requires_llm_broker=False,
            timeout_seconds=timeout_seconds,
        )

    def parse_output(
        self,
        *,
        stdout: bytes,
        stderr: bytes,
        target_value: str,
    ) -> ParsedScannerOutput:
        return self._inner.parse_output(stdout=stdout, stderr=stderr, target_value=target_value)


_SHANNON_ALLOWED_CONFIG_KEYS: frozenset[str] = frozenset(
    {"exploit", "pipeline_testing", "agentic_sast", "sarif_output"}
)


class ShannonExecutionAdapter:
    """Dedicated adapter for Shannon (pinned `ccd96a286f635c6d1d7ccab1e353f7146ed81fc0`).

    Security properties:
    - Never uses Shannon's host CLI or Docker socket.
    - Overrides entrypoint to invoke `node apps/worker/dist/temporal/worker.js` directly
      as a non-root user (bypassing `entrypoint.sh`'s root `su`/`useradd`).
    - Mounts authorized source directory strictly read-only (`/workspace/repo:ro`) and
      explicitly scoped output directory writable (`/workspace/output:rw`).
    - Requires an assessment-scoped internal Temporal sidecar (`TEMPORAL_ADDRESS`) and
      Tool LLM Broker credentials (`SHANNON_AI_BASE_URL`, `SHANNON_AI_API_KEY`).
    - Fails closed on readiness checks when rootless Docker or the built image is absent.
    """

    def __init__(self, *, image_ref: str = SHANNON_DEFAULT_IMAGE) -> None:
        self._image_ref = image_ref
        self._capabilities = AdapterCapabilities(
            tool_id=SHANNON_TOOL_ID,
            tool_version=SHANNON_ADAPTER_VERSION,
            display_name="Shannon Autonomous White-Box Web/API Pentester",
            pinned_commit_sha=SHANNON_PINNED_COMMIT_SHA,
            supported_target_types=("url", "api", "source_code"),
            requires_llm_broker=True,
            requires_temporal_sidecar=True,
            requires_source_mount_ro=True,
            network_mode=ExecutionNetworkMode.RESTRICTED_EGRESS,
            output_formats=("sarif", "json", "markdown"),
            resource_limits=ScannerResourceLimits(
                cpu_quota=2.0,
                memory_mb=1024,
                pids_limit=256,
                tmpfs_mb=64,
                max_output_bytes=1024 * 1024,
                default_timeout_seconds=300,
                max_timeout_seconds=1800,
            ),
            is_simulated=False,
        )

    @property
    def capabilities(self) -> AdapterCapabilities:
        return self._capabilities

    def validate_config(self, config: Mapping[str, Any]) -> Mapping[str, Any]:
        if not isinstance(config, Mapping):
            raise ValidationAppError("Shannon tool_config must be a JSON object.")
        unknown = set(config.keys()) - _SHANNON_ALLOWED_CONFIG_KEYS
        if unknown:
            raise ValidationAppError(f"Unsupported Shannon config keys: {sorted(unknown)}.")
        exploit = config.get("exploit", False)
        pipeline_testing = config.get("pipeline_testing", False)
        agentic_sast = config.get("agentic_sast", False)
        sarif_output = config.get("sarif_output", True)
        for name, val in (
            ("exploit", exploit),
            ("pipeline_testing", pipeline_testing),
            ("agentic_sast", agentic_sast),
            ("sarif_output", sarif_output),
        ):
            if not isinstance(val, bool):
                raise ValidationAppError(f"Shannon config '{name}' must be a boolean.")
        return MappingProxyType(
            {
                "exploit": exploit,
                "pipeline_testing": pipeline_testing,
                "agentic_sast": agentic_sast,
                "sarif_output": sarif_output,
            }
        )

    def verify_readiness(
        self,
        *,
        image_ref: str | None = None,
        image_digest: str | None = None,
        image_present: bool = False,
        rootless_available: bool = False,
    ) -> AdapterReadinessResult:
        ref = image_ref or self._image_ref
        if not rootless_available:
            return AdapterReadinessResult(
                ready=False,
                image_ref=ref,
                image_digest=image_digest,
                reason_code="ROOTLESS_DOCKER_REQUIRED",
                detail=(
                    "Shannon requires a rootless Docker/BuildKit environment to build and run "
                    "safely. Rootful Docker builds remain disabled by default."
                ),
            )
        if not image_present:
            return AdapterReadinessResult(
                ready=False,
                image_ref=ref,
                image_digest=image_digest,
                reason_code="IMAGE_NOT_BUILT",
                detail=(
                    f"Shannon worker image '{ref}' has not been built for pinned commit "
                    f"{SHANNON_PINNED_COMMIT_SHA[:8]}."
                ),
            )
        return AdapterReadinessResult(
            ready=True,
            image_ref=ref,
            image_digest=image_digest,
            reason_code="READY",
            detail="Shannon worker image is built and ready under rootless isolation.",
        )

    def build_execution_plan(
        self,
        *,
        execution_id: str,
        target_value: str,
        validated_config: Mapping[str, Any],
        timeout_seconds: int,
        output_dir_host: Path,
        source_dir_host: Path | None = None,
        broker_base_url: str | None = None,
        broker_token: str | None = None,
        llm_model: str | None = None,
        temporal_address: str | None = None,
    ) -> AdapterExecutionPlan:
        if source_dir_host is None:
            raise ValidationAppError(
                "Shannon requires an explicitly authorized read-only source directory mount."
            )
        if not broker_base_url or not broker_token or not llm_model:
            raise ValidationAppError(
                "Shannon requires Tool LLM Broker credentials "
                "(broker_base_url, broker_token, llm_model)."
            )
        if not temporal_address:
            raise ValidationAppError(
                "Shannon requires an assessment-scoped internal Temporal sidecar address."
            )

        task_queue = f"cs-shannon-{execution_id[:12]}"
        workflow_id = f"cs-wf-{execution_id}"
        cmd_args: list[str] = [
            "apps/worker/dist/temporal/worker.js",
            target_value,
            "/workspace/repo",
            "--task-queue",
            task_queue,
            "--workflow-id",
            workflow_id,
            "--output",
            "/workspace/output",
        ]
        if validated_config.get("pipeline_testing"):
            cmd_args.append("--pipeline-testing")

        env_vars = {
            "TEMPORAL_ADDRESS": temporal_address,
            "SHANNON_AI_BASE_URL": broker_base_url,
            "SHANNON_AI_API_KEY": broker_token,
            "SHANNON_AI_MODEL": llm_model,
            "NO_COLOR": "1",
        }
        mounts = (
            AdapterMountSpec(
                host_path=str(source_dir_host.resolve()),
                container_path="/workspace/repo",
                read_only=True,
            ),
            AdapterMountSpec(
                host_path=str(output_dir_host.resolve()),
                container_path="/workspace/output",
                read_only=False,
            ),
        )
        return AdapterExecutionPlan(
            execution_id=execution_id,
            tool_id=self._capabilities.tool_id,
            tool_version=self._capabilities.tool_version,
            image_ref=self._image_ref,
            entrypoint_override=("node",),
            command_args=tuple(cmd_args),
            env_vars=MappingProxyType(env_vars),
            mounts=mounts,
            network_mode=ExecutionNetworkMode.RESTRICTED_EGRESS,
            requires_temporal_sidecar=True,
            requires_llm_broker=True,
            timeout_seconds=timeout_seconds,
            run_as_user="65532:65532",
            read_only_root=True,
        )

    def parse_output(
        self,
        *,
        stdout: bytes,
        stderr: bytes,
        target_value: str,
    ) -> ParsedScannerOutput:
        return ParsedScannerOutput(
            scanner_id=self._capabilities.tool_id,
            scanner_version=self._capabilities.tool_version,
            is_simulated=False,
            findings=(),
            summary=(
                "Shannon outputs are ingested via EvidenceNormalizationPipeline "
                "(SARIF 2.1.0 / JSON)."
            ),
        )


HTTP_PROBE_TOOL_ID = "http-probe"
HTTP_PROBE_ADAPTER_VERSION = "1.0.0"
HTTP_PROBE_LIMITS = ScannerResourceLimits(
    cpu_quota=0.5,
    memory_mb=64,
    pids_limit=16,
    tmpfs_mb=4,
    max_output_bytes=4096,
    default_timeout_seconds=60,
    max_timeout_seconds=120,
)
HTTP_PROBE_CAPABILITIES = AdapterCapabilities(
    tool_id=HTTP_PROBE_TOOL_ID,
    tool_version=HTTP_PROBE_ADAPTER_VERSION,
    display_name="HTTP probe (loopback fixture)",
    pinned_commit_sha=None,
    supported_target_types=("url",),
    requires_llm_broker=False,
    requires_temporal_sidecar=False,
    requires_source_mount_ro=False,
    network_mode=ExecutionNetworkMode.INTERNAL_ONLY,
    output_formats=("jsonl",),
    resource_limits=HTTP_PROBE_LIMITS,
    is_simulated=False,
)


class HttpProbeExecutionAdapter:
    """The registry entry that makes ``real`` *creatable* for the HTTP probe (ADR-020 section 27).

    Registration is identity and classification only; it grants no launch authority. The legacy
    worker claims ``simulation`` rows only, so nothing here is a launch path: a plan is refused,
    readiness is always "not ready", and output is never parsed here (the real-launch pipeline
    interprets harvested output itself, behind the fence).
    """

    @property
    def capabilities(self) -> AdapterCapabilities:
        return HTTP_PROBE_CAPABILITIES

    def validate_config(self, config: Mapping[str, Any]) -> Mapping[str, Any]:
        if not isinstance(config, Mapping) or len(config) != 0:
            raise ValidationAppError("The HTTP probe takes no tool configuration.")
        return MappingProxyType({})

    def verify_readiness(
        self,
        *,
        image_ref: str | None = None,
        image_digest: str | None = None,
        image_present: bool = False,
        rootless_available: bool = False,
    ) -> AdapterReadinessResult:
        return AdapterReadinessResult(
            ready=False,
            image_ref=image_ref or "",
            image_digest=image_digest,
            reason_code="real_launch_pipeline_only",
            detail="The HTTP probe starts only through the real-launch pipeline and its fence.",
        )

    def build_execution_plan(
        self,
        *,
        execution_id: str,
        target_value: str,
        validated_config: Mapping[str, Any],
        timeout_seconds: int,
        output_dir_host: Path,
        source_dir_host: Path | None = None,
        broker_base_url: str | None = None,
        broker_token: str | None = None,
        llm_model: str | None = None,
        temporal_address: str | None = None,
    ) -> AdapterExecutionPlan:
        raise ValidationAppError(
            "The HTTP probe is launched only by the real-launch pipeline, never by an adapter plan."
        )

    def parse_output(
        self, *, stdout: bytes, stderr: bytes, target_value: str
    ) -> ParsedScannerOutput:
        raise ValidationAppError("HTTP probe output is interpreted only by the real-launch fence.")


class ExecutionAdapterRegistry:
    """Closed, application-managed registry of supported ExecutionAdapters (no dynamic plugins).

    Fail-closed (ADR-020 D4):
    - Construction requires an explicit, non-empty tuple. An empty collection raises; it
      never activates defaults. Defaults come only from `ExecutionAdapterRegistry.default()`.
    - Resolution requires an exact `(tool_id, tool_version)` match. There is no id-only
      fallback and no "latest version" behavior.
    - A duplicate `(tool_id, tool_version)` raises rather than silently replacing an adapter.
    """

    def __init__(self, adapters: tuple[ExecutionAdapter, ...]) -> None:
        if not isinstance(adapters, tuple) or not adapters:
            raise ValidationAppError(
                "ExecutionAdapterRegistry requires a non-empty tuple of adapters; "
                "use ExecutionAdapterRegistry.default() for the built-in set."
            )
        registered: dict[tuple[str, str], ExecutionAdapter] = {}
        for adapter in adapters:
            cap = adapter.capabilities
            key = (cap.tool_id, cap.tool_version)
            if key in registered:
                raise ValidationAppError(
                    f"Duplicate execution adapter registration for {cap.tool_id!r} "
                    f"version {cap.tool_version!r}."
                )
            # Fail closed on a simulation adapter that is not network-disabled.
            classify_adapter(is_simulated=cap.is_simulated, network_mode=cap.network_mode)
            registered[key] = adapter
        self._adapters: dict[tuple[str, str], ExecutionAdapter] = registered

    @classmethod
    def default(cls) -> ExecutionAdapterRegistry:
        """The built-in adapter set. Registration is not enablement: real adapters stay denied."""
        return cls((MockExecutionAdapter(), ShannonExecutionAdapter(), HttpProbeExecutionAdapter()))

    def resolve(self, *, tool_id: str, tool_version: str) -> ExecutionAdapter:
        if not isinstance(tool_id, str) or not isinstance(tool_version, str):
            raise NotFoundError("Execution adapter identity requires an exact id and version.")
        found = self._adapters.get((tool_id, tool_version))
        if found is None:
            raise NotFoundError(
                f"Execution adapter '{tool_id}' (version={tool_version!r}) is not registered."
            )
        return found

    def classify(self, *, tool_id: str, tool_version: str) -> ExecutionClassification:
        """Class and network mode for an exact registered adapter, derived from capabilities."""
        cap = self.resolve(tool_id=tool_id, tool_version=tool_version).capabilities
        return classify_adapter(is_simulated=cap.is_simulated, network_mode=cap.network_mode)

    def list_capabilities(self) -> tuple[AdapterCapabilities, ...]:
        return tuple(a.capabilities for a in self._adapters.values())
