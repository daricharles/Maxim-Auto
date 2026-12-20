"""Backend-controlled execution network policy and isolated Docker network management.

Security invariants:
- `NONE` preserves the existing `--network=none` baseline for the mock scanner.
- `RESTRICTED_EGRESS` creates a dedicated, per-execution Docker **`--internal`** network
  (`cs-internal-<execution_id>`) with ZERO default gateway, ZERO direct NAT egress, and
  inter-container communication (ICC) disabled so tool containers CANNOT bypass egress
  controls via direct TCP, UDP, raw sockets, alternate DNS resolvers, or external LLM calls.
- All permitted HTTP/HTTPS target traffic is routed exclusively through the per-execution
  backend-owned `ExecutionEgressProxy` over an execution-scoped Unix domain socket, which
  enforces pinned target IPs, scope boundaries, private-target opt-in, and redirect checks.
- Every destination IP is revalidated immediately before network setup against
  `classify_ip_address()`:
  - Tier 1 (loopback, link-local, cloud metadata `169.254.169.254`, `fd00:ec2::254`,
    unspecified, multicast, reserved) is unconditionally denied.
  - Tier 2 (private RFC1918 / ULA) is denied unless `allow_private_targets=True`
    is explicitly authorized by the engagement policy.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from app.core.exceptions import ValidationAppError
from app.domain.address_policy import AddressPolicyTier, classify_ip_address
from app.services.docker_endpoint import DockerEndpoint, rootful_endpoint

_SAFE_NETWORK_NAME_RE = re.compile(r"^cs-(?:net|internal)-[0-9a-f\-]{36}$")
_SAFE_SERVICE_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9\-]{0,62}$")

CLOUD_METADATA_IPS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "fd00:ec2::254",
    }
)


class ExecutionNetworkMode(StrEnum):
    """Explicit backend-controlled network isolation mode for a child execution."""

    NONE = "none"
    INTERNAL_ONLY = "internal_only"
    RESTRICTED_EGRESS = "restricted_egress"


@dataclass(frozen=True, slots=True)
class ApprovedInfrastructureEndpoint:
    """Explicitly approved internal infrastructure dependency (e.g., broker or sidecar)."""

    name: str
    host: str
    port: int

    def __post_init__(self) -> None:
        if not _SAFE_SERVICE_HOST_RE.match(self.name):
            raise ValidationAppError(f"Invalid infrastructure endpoint name: {self.name!r}.")
        if not self.host.strip():
            raise ValidationAppError("Infrastructure endpoint host must be non-empty.")
        if (
            isinstance(self.port, bool)
            or not isinstance(self.port, int)
            or self.port < 1
            or self.port > 65535
        ):
            raise ValidationAppError("Infrastructure endpoint port must be within [1, 65535].")


@dataclass(frozen=True, slots=True)
class ExecutionNetworkPolicy:
    """Validated, immutable network policy bound to one child execution."""

    execution_id: str
    mode: ExecutionNetworkMode
    allowed_target_ips: tuple[str, ...] = ()
    allowed_infrastructure: tuple[ApprovedInfrastructureEndpoint, ...] = ()
    allow_private_targets: bool = False
    enable_icc: bool = False

    def __post_init__(self) -> None:
        try:
            parsed = UUID(self.execution_id)
        except ValueError as exc:
            raise ValidationAppError("execution_id must be a canonical UUID.") from exc
        if str(parsed) != self.execution_id:
            raise ValidationAppError("execution_id must be lowercase canonical UUID.")
        if self.enable_icc and self.mode is not ExecutionNetworkMode.INTERNAL_ONLY:
            raise ValidationAppError(
                "Inter-container communication is disabled except on dedicated single-execution "
                "internal sidecar networks."
            )
        if self.mode is ExecutionNetworkMode.NONE and (
            self.allowed_target_ips or self.allowed_infrastructure
        ):
            raise ValidationAppError("Network mode 'none' cannot specify egress allowlists.")

        normalized_ips: list[str] = []
        for raw_ip in self.allowed_target_ips:
            norm = validate_egress_destination_ip(
                raw_ip, allow_private_targets=self.allow_private_targets
            )
            normalized_ips.append(norm)
        object.__setattr__(self, "allowed_target_ips", tuple(sorted(set(normalized_ips))))

    @property
    def docker_network_name(self) -> str | None:
        if self.mode is ExecutionNetworkMode.NONE:
            return None
        # Both INTERNAL_ONLY and RESTRICTED_EGRESS use `--internal` networks so
        # tool containers never receive direct NAT/Internet routing.
        name = f"cs-internal-{self.execution_id}"
        if not _SAFE_NETWORK_NAME_RE.match(name):
            raise ValidationAppError("Constructed Docker network name is invalid.")
        return name

    def is_destination_ip_permitted(self, ip_str: str) -> bool:
        """Fail-closed check whether `ip_str` is explicitly allowlisted by this policy."""
        if self.mode is not ExecutionNetworkMode.RESTRICTED_EGRESS:
            return False
        try:
            norm = validate_egress_destination_ip(
                ip_str, allow_private_targets=self.allow_private_targets
            )
        except ValidationAppError:
            return False
        return norm in self.allowed_target_ips


def validate_egress_destination_ip(ip_str: str, *, allow_private_targets: bool) -> str:
    """Revalidate a destination IP against CyberSentinelAI's address policy (fail-closed)."""
    if not isinstance(ip_str, str) or not ip_str.strip():
        raise ValidationAppError("Destination IP must be a non-empty string.")
    try:
        parsed = ipaddress.ip_address(ip_str.strip())
    except ValueError as exc:
        raise ValidationAppError(f"Invalid destination IP address: {ip_str!r}.") from exc

    normalized = str(parsed)
    if normalized in CLOUD_METADATA_IPS:
        raise ValidationAppError(
            f"Destination IP '{normalized}' is a prohibited cloud metadata endpoint."
        )

    classification = classify_ip_address(normalized)
    if classification.tier is AddressPolicyTier.TIER_1_PROHIBITED:
        raise ValidationAppError(
            f"Destination IP '{normalized}' is prohibited by hard-deny address policy "
            f"({classification.reason_code.value})."
        )
    if classification.tier is AddressPolicyTier.TIER_2_PRIVATE_OPT_IN and not allow_private_targets:
        raise ValidationAppError(
            f"Private destination IP '{normalized}' requires explicit engagement "
            "allow_private_targets opt-in."
        )
    return normalized


@dataclass(frozen=True, slots=True)
class ProvisionedExecutionNetwork:
    """Handle to a provisioned per-execution isolated Docker network."""

    execution_id: str
    network_name: str
    docker_network_id: str | None
    mode: ExecutionNetworkMode
    internal_only: bool


class NetworkRuntimeProtocol(Protocol):
    """Protocol for creating/removing isolated Docker networks (mockable in unit tests)."""

    async def create_network(
        self,
        *,
        name: str,
        internal: bool,
        enable_icc: bool,
        labels: dict[str, str],
    ) -> str: ...

    async def remove_network(self, name_or_id: str) -> bool: ...

    async def network_exists(self, name_or_id: str) -> bool: ...


class DockerCliNetworkRuntime:
    """Executes constrained `docker network` commands via `create_subprocess_exec` (no shell)."""

    def __init__(
        self,
        *,
        endpoint: DockerEndpoint | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._endpoint = endpoint or rootful_endpoint()
        self._timeout = timeout_seconds

    async def _run(self, args: Sequence[str]) -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            *self._endpoint.command(*args),
            env=self._endpoint.env(),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=self._timeout)
        return (
            proc.returncode or 0,
            stdout_b.decode("utf-8", errors="replace").strip(),
            stderr_b.decode("utf-8", errors="replace").strip(),
        )

    async def create_network(
        self,
        *,
        name: str,
        internal: bool,
        enable_icc: bool,
        labels: dict[str, str],
    ) -> str:
        if not _SAFE_NETWORK_NAME_RE.match(name):
            raise ValidationAppError(f"Refusing to create unsafe Docker network name: {name!r}.")
        argv = [
            "network",
            "create",
            "--driver",
            "bridge",
            "--opt",
            f"com.docker.network.bridge.enable_icc={'true' if enable_icc else 'false'}",
        ]
        if internal:
            argv.append("--internal")
        for key, value in sorted(labels.items()):
            argv.extend(["--label", f"{key}={value}"])
        argv.append(name)
        rc, out, err = await self._run(argv)
        if rc != 0 or not out:
            raise RuntimeError(f"Failed to create isolated Docker network '{name}': {err}")
        return out.splitlines()[0].strip()

    async def remove_network(self, name_or_id: str) -> bool:
        rc, _, _ = await self._run(["network", "rm", name_or_id])
        return rc == 0

    async def network_exists(self, name_or_id: str) -> bool:
        rc, _, _ = await self._run(["network", "inspect", name_or_id])
        return rc == 0


class DockerNetworkPolicyManager:
    """Provisions, enforces, and tears down per-execution isolated Docker networks."""

    def __init__(self, runtime: NetworkRuntimeProtocol) -> None:
        # Required: a default would silently bind networks to the rootful daemon.
        self._runtime = runtime

    async def provision(self, policy: ExecutionNetworkPolicy) -> ProvisionedExecutionNetwork:
        """Create the per-execution isolated network (no-op for `NONE`)."""
        if policy.mode is ExecutionNetworkMode.NONE:
            return ProvisionedExecutionNetwork(
                execution_id=policy.execution_id,
                network_name="none",
                docker_network_id=None,
                mode=ExecutionNetworkMode.NONE,
                internal_only=True,
            )

        network_name = policy.docker_network_name
        if network_name is None:
            raise ValidationAppError("Network name required for non-NONE execution network mode.")
        # Enforce `--internal` unconditionally for all non-NONE execution networks
        # so direct outbound TCP/UDP/ICMP/DNS bypass is impossible at the network layer.
        internal_only = True
        network_id = await self._runtime.create_network(
            name=network_name,
            internal=internal_only,
            enable_icc=policy.enable_icc,
            labels={
                "cybersentinel.execution_id": policy.execution_id,
                "cybersentinel.network_mode": policy.mode.value,
                "cybersentinel.managed": "true",
            },
        )
        return ProvisionedExecutionNetwork(
            execution_id=policy.execution_id,
            network_name=network_name,
            docker_network_id=network_id,
            mode=policy.mode,
            internal_only=internal_only,
        )

    async def teardown(self, provisioned: ProvisionedExecutionNetwork) -> bool:
        """Remove a provisioned per-execution network and verify it no longer exists."""
        if provisioned.mode is ExecutionNetworkMode.NONE:
            return True
        target = provisioned.docker_network_id or provisioned.network_name
        await self._runtime.remove_network(target)
        return not await self._runtime.network_exists(target)
