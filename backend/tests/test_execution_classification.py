"""ADR-020 Stage 1: execution class, network mode and the fail-closed adapter registry."""

from __future__ import annotations

import pytest

from app.core.exceptions import NotFoundError, ValidationAppError
from app.domain.execution_adapters import (
    SHANNON_ADAPTER_VERSION,
    SHANNON_TOOL_ID,
    AdapterCapabilities,
    ExecutionAdapterRegistry,
    MockExecutionAdapter,
    ShannonExecutionAdapter,
)
from app.domain.execution_classification import (
    DEFAULT_PERMITTED_EXECUTION_CLASSES,
    ELIGIBLE_EXECUTION_CLASSES,
    ExecutionClass,
    ExecutionClassification,
    RecordedNetworkMode,
    classify_adapter,
    classify_homogeneous,
    is_class_eligible,
    parse_permitted_classes,
    require_consistent_classification,
)
from app.domain.scanners import MOCK_SCANNER_ID, MOCK_SCANNER_VERSION
from app.services.network_policy import ExecutionNetworkMode

# --- registry ---------------------------------------------------------------------------


def test_empty_registry_raises_and_never_loads_defaults() -> None:
    with pytest.raises(ValidationAppError):
        ExecutionAdapterRegistry(())
    with pytest.raises(TypeError):
        ExecutionAdapterRegistry()  # type: ignore[call-arg]
    with pytest.raises(ValidationAppError):
        ExecutionAdapterRegistry([])  # type: ignore[arg-type]
    with pytest.raises(ValidationAppError):
        ExecutionAdapterRegistry(None)  # type: ignore[arg-type]


def test_default_factory_builds_the_builtin_set() -> None:
    registry = ExecutionAdapterRegistry.default()
    ids = {(c.tool_id, c.tool_version) for c in registry.list_capabilities()}
    assert ids == {
        (MOCK_SCANNER_ID, MOCK_SCANNER_VERSION),
        (SHANNON_TOOL_ID, SHANNON_ADAPTER_VERSION),
        ("http-probe", "1.0.0"),  # registered so `real` is creatable for it alone (section 27)
    }


def test_explicit_registry_contains_only_what_was_given() -> None:
    registry = ExecutionAdapterRegistry((MockExecutionAdapter(),))
    registry.resolve(tool_id=MOCK_SCANNER_ID, tool_version=MOCK_SCANNER_VERSION)
    with pytest.raises(NotFoundError):
        registry.resolve(tool_id=SHANNON_TOOL_ID, tool_version=SHANNON_ADAPTER_VERSION)


def test_resolution_requires_exact_id_and_version() -> None:
    registry = ExecutionAdapterRegistry.default()
    assert isinstance(
        registry.resolve(tool_id=MOCK_SCANNER_ID, tool_version=MOCK_SCANNER_VERSION),
        MockExecutionAdapter,
    )
    for bad_version in ("9.9.9", "", MOCK_SCANNER_VERSION + " ", SHANNON_ADAPTER_VERSION):
        with pytest.raises(NotFoundError):
            registry.resolve(tool_id=MOCK_SCANNER_ID, tool_version=bad_version)
    with pytest.raises(NotFoundError):
        registry.resolve(tool_id="nmap", tool_version="1.0.0")
    with pytest.raises(NotFoundError):
        registry.resolve(tool_id=MOCK_SCANNER_ID, tool_version=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        registry.resolve(tool_id=MOCK_SCANNER_ID)  # type: ignore[call-arg]


def test_duplicate_registration_raises() -> None:
    with pytest.raises(ValidationAppError):
        ExecutionAdapterRegistry((MockExecutionAdapter(), MockExecutionAdapter()))


def test_simulated_adapter_with_a_network_is_refused_at_registration() -> None:
    class _BadMock(MockExecutionAdapter):
        @property
        def capabilities(self) -> AdapterCapabilities:
            from dataclasses import replace

            return replace(
                super().capabilities, network_mode=ExecutionNetworkMode.RESTRICTED_EGRESS
            )

    with pytest.raises(ValidationAppError):
        ExecutionAdapterRegistry((_BadMock(),))


# --- classification ---------------------------------------------------------------------


def test_classification_is_derived_from_adapter_capabilities() -> None:
    registry = ExecutionAdapterRegistry.default()
    mock = registry.classify(tool_id=MOCK_SCANNER_ID, tool_version=MOCK_SCANNER_VERSION)
    assert mock == ExecutionClassification(ExecutionClass.SIMULATION, RecordedNetworkMode.NONE)
    shannon = registry.classify(tool_id=SHANNON_TOOL_ID, tool_version=SHANNON_ADAPTER_VERSION)
    assert shannon.execution_class is ExecutionClass.REAL
    assert shannon.network_mode is RecordedNetworkMode.RESTRICTED_EGRESS
    assert isinstance(
        registry.resolve(tool_id=SHANNON_TOOL_ID, tool_version=SHANNON_ADAPTER_VERSION),
        ShannonExecutionAdapter,
    )


def test_classify_unregistered_tool_fails_closed() -> None:
    with pytest.raises(NotFoundError):
        ExecutionAdapterRegistry.default().classify(tool_id="nmap", tool_version="1.0.0")


def test_simulation_requires_network_none() -> None:
    for mode in (
        ExecutionNetworkMode.INTERNAL_ONLY,
        ExecutionNetworkMode.RESTRICTED_EGRESS,
    ):
        with pytest.raises(ValidationAppError):
            classify_adapter(is_simulated=True, network_mode=mode)
    with pytest.raises(ValidationAppError):
        ExecutionClassification(ExecutionClass.SIMULATION, RecordedNetworkMode.UNRECORDED)


def test_legacy_pair_must_be_consistent() -> None:
    require_consistent_classification(ExecutionClass.UNCLASSIFIED, RecordedNetworkMode.UNRECORDED)
    with pytest.raises(ValidationAppError):
        require_consistent_classification(ExecutionClass.UNCLASSIFIED, RecordedNetworkMode.NONE)
    with pytest.raises(ValidationAppError):
        require_consistent_classification(ExecutionClass.REAL, RecordedNetworkMode.UNRECORDED)


def test_runs_must_be_homogeneous() -> None:
    sim = ExecutionClassification(ExecutionClass.SIMULATION, RecordedNetworkMode.NONE)
    real = ExecutionClassification(ExecutionClass.REAL, RecordedNetworkMode.RESTRICTED_EGRESS)
    assert classify_homogeneous([sim, sim]) is ExecutionClass.SIMULATION
    with pytest.raises(ValidationAppError):
        classify_homogeneous([sim, real])
    with pytest.raises(ValidationAppError):
        classify_homogeneous([])


# --- real stays denied ------------------------------------------------------------------


def test_only_simulation_is_eligible_and_real_is_denied() -> None:
    assert ELIGIBLE_EXECUTION_CLASSES == frozenset({ExecutionClass.SIMULATION})
    assert is_class_eligible(ExecutionClass.SIMULATION)
    assert not is_class_eligible(ExecutionClass.REAL)
    assert not is_class_eligible(ExecutionClass.UNCLASSIFIED)
    # The built-in real adapter classifies as real and is therefore not eligible.
    shannon = ExecutionAdapterRegistry.default().classify(
        tool_id=SHANNON_TOOL_ID, tool_version=SHANNON_ADAPTER_VERSION
    )
    assert not is_class_eligible(shannon.execution_class)


def test_eligibility_takes_no_configuration_or_engagement_input() -> None:
    import inspect

    assert list(inspect.signature(is_class_eligible).parameters) == ["execution_class"]
    assert DEFAULT_PERMITTED_EXECUTION_CLASSES == (ExecutionClass.SIMULATION,)


def test_permitted_class_validation_is_closed() -> None:
    assert parse_permitted_classes(["simulation"]) == (ExecutionClass.SIMULATION,)
    for bad in (["unclassified"], ["bogus"], ["simulation", "simulation"], [1]):
        with pytest.raises(ValidationAppError):
            parse_permitted_classes(bad)  # type: ignore[arg-type]
    # Storing `real` as permitted does not make it eligible.
    assert not is_class_eligible(parse_permitted_classes(["real"])[0])


def test_classes_are_not_launch_authority_markers() -> None:
    from app.domain.executions import AssessmentExecutionRecord

    fields = AssessmentExecutionRecord.__dataclass_fields__
    assert fields["allows_execution"].default is False
    assert "execution_class" in fields and "network_mode" in fields
