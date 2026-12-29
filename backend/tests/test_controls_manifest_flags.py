"""Per-flag guards for the `real` controls manifest (ADR-020 section 9, amendment section 23).

`real_controls_satisfied()` is all-or-nothing, so a flag must never become `True` on a promise.
This module keeps one registry that names, for every flag, the existing tests that cover the
control. A flag may be `True` only when it has evidence and the evidence resolves to real test
functions; a control that still has no evidence (a pending implementation) must stay `False`.

The evidence lists are necessary, not sufficient: they show a control has named tests, not that
the host qualification passed. Flipping a flag is still an owner-visible change.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from types import MappingProxyType

import pytest

from app.domain import controls_manifest as manifest

TESTS = Path(__file__).parent
ADR = (
    TESTS.parent.parent
    / "docs"
    / "adr"
    / "ADR-020-execution-launch-authority-and-runtime-gating.md"
)

Ref = tuple[str, str]  # (test module without .py, test function name)

EVIDENCE: dict[str, tuple[Ref, ...]] = {
    "C-FENCE": (
        ("test_launch_fence_stage4", "test_authority_can_only_narrow"),
        ("test_launch_fence_stage4", "test_live_checks_are_never_delegated_to_the_prelaunch_row"),
        (
            "test_launch_hardening_stage5",
            "test_the_domain_predicate_and_the_trigger_agree_on_non_widening",
        ),
    ),
    "C-PROVISION": (
        (
            "test_real_launch_fence_spec",
            "test_spec_is_derived_from_request_receipt_and_evidence",
        ),
        ("test_real_launch_fence_spec", "test_receipt_defects_are_refused"),
        (
            "test_runtime_slot_providers",
            "test_a_full_request_gets_a_receipt_binding_every_declared_slot",
        ),
    ),
    "C-REPLAY": (
        (
            "test_creation_broker_protocol",
            "test_valid_provision_is_accepted_once_and_then_refused_as_replay",
        ),
        ("test_creation_broker_protocol", "test_boot_is_compared_before_expiry"),
        ("test_creation_broker_service", "test_a_replayed_provision_record_is_refused"),
    ),
    "C-TIME": (
        (
            "test_real_launch_record",
            "test_lifetime_never_exceeds_deadline_receipt_or_launch_validity",
        ),
        (
            "test_real_launch_record",
            "test_narrowed_deadline_is_honoured_and_widening_is_refused",
        ),
        ("test_launch_fence_stage4", "test_a_provisioning_delay_shortens_the_container_timeout"),
    ),
    "C-READINESS": (
        ("test_real_launch_builder_readiness", "test_all_ready_passes"),
        ("test_real_launch_builder_readiness", "test_each_denial"),
        ("test_real_launch_builder_readiness", "test_no_cached_ready"),
    ),
    "C-PLAN": (
        (
            "test_real_launch_http_probe",
            "test_a_reviewed_image_and_a_private_ip_target_produce_a_closed_plan",
        ),
        ("test_real_launch_builder_readiness", "test_builds_no_network_bundle_that_agrees"),
    ),
    "C-BUILDER": (
        ("test_real_launch_builder_readiness", "test_container_is_locked_down"),
        ("test_real_launch_builder_readiness", "test_refusals"),
        ("test_real_launch_builder_readiness", "test_divergence_is_detected"),
    ),
    "C-BROKER-RT": (
        (
            "test_creation_broker_runtime",
            "test_nothing_in_the_app_reaches_the_runtime_or_the_docker_cli_from_it",
        ),
        (
            "test_creation_broker_runtime",
            "test_container_methods_fail_closed_even_when_everything_is_ready",
        ),
    ),
    "C-BROKER-VAL": (
        (
            "test_creation_broker_protocol",
            "test_container_slots_are_checked_against_the_brokers_own_policy",
        ),
        ("test_creation_broker_protocol", "test_a_request_altered_after_signing_is_refused"),
    ),
    "C-MOUNTS": (
        ("test_creation_broker_protocol", "test_output_handle_must_be_one_the_broker_knows"),
        (
            "test_apparmor_cs_tool_profile",
            "test_mount_paths_follow_the_brokers_target_format_and_the_output_handle",
        ),
    ),
    "C-RTDIR": (
        ("test_entry_verification", "test_any_difference_between_observed_and_declared_denies"),
        ("test_entry_verification", "test_a_missing_or_extra_entry_denies"),
        (
            "test_entry_verification",
            "test_matching_observations_become_independent_evidence_for_the_spec",
        ),
    ),
    "C-SECRETS": (
        (
            "test_real_launch_egress",
            "test_the_credential_is_served_only_for_the_auth_entry_of_a_reserved_run",
        ),
        (
            "test_real_launch_egress",
            "test_finish_revokes_the_proxy_before_the_credentials_and_only_once_the_scan_stopped",
        ),
    ),
    "C-APPARMOR": (
        (
            "test_apparmor_cs_tool_profile",
            "test_runtime_mount_is_not_listable_and_only_the_socket_is_writable",
        ),
        (
            "test_apparmor_cs_tool_profile",
            "test_only_the_wrapper_and_the_tool_may_execute_and_shells_are_denied_with_audit",
        ),
    ),
    "C-ROOTLESS": (
        ("test_rootless_id_mapping", "test_unexpected_or_insufficient_maps_fail_closed"),
        ("test_rootless_id_mapping", "test_chown_verifies_the_mapped_owner_and_group"),
    ),
    "C-NET": (
        (
            "test_real_launch_egress",
            "test_egress_needs_internal_only_and_the_pinned_set_of_that_destination",
        ),
        (
            "test_creation_broker_protocol",
            "test_internal_only_without_a_network_slot_is_accepted_only_for_the_egress_shape",
        ),
        ("test_real_launch_builder_readiness", "test_internal_only_adds_named_network_slot"),
    ),
    "C-EGRESS": (
        (
            "test_real_launch_egress",
            "test_a_prebound_proxy_serves_authenticated_requests_and_only_to_the_pinned_target",
        ),
        (
            "test_real_launch_egress",
            "test_the_address_policy_still_refuses_loopback_metadata_and_unopted_private_targets",
        ),
    ),
    "C-UDS": (
        ("test_uds_transport_hardening", "test_private_dir_is_tightened_and_symlinks_refused"),
        ("test_uds_transport_hardening", "test_egress_severs_established_tunnel"),
    ),
    "C-IMAGE": (
        (
            "test_real_launch_http_probe",
            "test_the_shipped_approved_list_is_empty_so_nothing_is_planned",
        ),
        (
            "test_real_launch_http_probe",
            "test_the_recipe_has_no_mutable_tags_no_shell_and_no_invented_digest",
        ),
    ),
    "C-REAPER": (
        ("test_reaper_protocol", "test_clean_execution_is_verified_with_the_right_witnesses"),
        ("test_reaper_protocol", "test_without_a_credential_witness_the_row_is_not_verified"),
        ("test_reaper_protocol", "test_verified_is_final_and_nothing_is_deleted"),
    ),
    "C-SIDECAR": (
        (
            "test_real_sidecar_denial",
            "test_every_registered_adapter_that_needs_a_sidecar_is_refused_by_the_builder",
        ),
        ("test_real_sidecar_denial", "test_the_broker_refuses_a_sidecar_container_by_default"),
        ("test_real_sidecar_denial", "test_no_deployment_file_can_enable_sidecars"),
    ),
    "C-LLMBROKER": (
        # Lease issued and revoked (with a proof), mounted as llm.sock/llm.auth, revoked on every
        # exit before teardown continues, and the claude-proxy dispatcher revoked with it.
        (
            "test_real_launch_llm_broker",
            "test_reserve_issues_one_lease_and_serves_it_as_the_llm_auth_entry",
        ),
        (
            "test_real_launch_llm_broker",
            "test_a_revoke_that_does_not_take_effect_denies_the_launch",
        ),
        (
            "test_real_launch_llm_broker",
            "test_the_lease_is_reserved_before_provisioning_and_activated_just_before_start",
        ),
        (
            "test_real_launch_llm_broker",
            "test_every_stop_after_provisioning_tears_the_broker_down",
        ),
        (
            "test_real_launch_llm_broker",
            "test_finish_revokes_the_broker_before_the_credentials_and_only_once_the_scan_stopped",
        ),
        (
            "test_real_launch_llm_production",
            "test_teardown_cancels_an_inflight_upstream_call_and_refuses_later_ones",
        ),
        (
            "test_real_launch_llm_production",
            "test_finish_revokes_the_dispatcher_before_the_credentials_are_reported",
        ),
        (
            "test_real_launch_llm_production",
            "test_a_run_that_needs_a_model_is_refused_when_no_proxy_is_configured",
        ),
        (
            "test_claude_proxy_dispatcher",
            "test_a_transport_timeout_is_a_timeout_error_and_is_not_retried",
        ),
    ),
    "C-HTTPS-SCOPE": (
        # Model B accepted by the owner for this gate, Model A refused (ADR-020 section 26).
        (
            "test_hostname_attestation",
            "test_https_scope_control_model_b_is_disclosed_and_model_a_is_refused",
        ),
        ("test_hostname_attestation", "test_tls_interception_is_not_built_and_stays_refused"),
        (
            "test_hostname_attestation",
            "test_without_a_holding_attestation_the_https_hostname_launch_is_refused",
        ),
        (
            "test_hostname_attestation",
            "test_the_fence_repeats_the_attestation_check_with_the_prelaunch_hash",
        ),
        (
            "test_hostname_attestation",
            "test_the_report_states_that_hostname_scope_is_not_technically_enforced",
        ),
    ),
    "C-AUDIT": (
        (
            "test_launch_decisions_stage3",
            "test_simulation_prelaunch_is_recorded_with_artifact_audit_and_no_launch",
        ),
        ("test_launch_hardening_stage5", "test_an_unrecorded_prelaunch_denial_is_audited"),
        ("test_audit", "test_audit_metadata_redacts_secrets_before_persistence"),
    ),
}

# Controls whose implementation is still owed (ADR-020 section 23). They have no evidence yet and
# must stay False until the change that lands them adds it and moves them into EVIDENCE.
PENDING: dict[str, str] = {}


def _test_functions(module: str) -> set[str]:
    path = TESTS / f"{module}.py"
    assert path.is_file(), f"evidence module {module}.py does not exist"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {
        node.name
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.name.startswith("test_")
    }


def _adr_flag_names() -> set[str]:
    text = ADR.read_text(encoding="utf-8")
    section = text.split("## 9. Controls manifest", 1)[1].split("\n## 10.", 1)[0]
    return set(re.findall(r"^\| (C-[A-Z0-9-]+) \|", section, flags=re.MULTILINE))


def test_the_registry_covers_exactly_the_manifest_and_the_adr_table() -> None:
    names = set(manifest.REAL_REQUIRED_CONTROLS)
    assert names == set(EVIDENCE) | set(PENDING)
    assert not set(EVIDENCE) & set(PENDING)
    assert names == _adr_flag_names()


@pytest.mark.parametrize("flag", sorted(EVIDENCE))
def test_every_evidence_reference_names_a_real_test_function(flag: str) -> None:
    refs = EVIDENCE[flag]
    assert refs, f"{flag} is in EVIDENCE without any reference"
    for module, function in refs:
        assert function in _test_functions(module), f"{flag}: {module}::{function} not found"


@pytest.mark.parametrize("flag", sorted(manifest.REAL_REQUIRED_CONTROLS))
def test_a_flag_may_be_true_only_with_resolving_evidence(flag: str) -> None:
    if manifest.REAL_REQUIRED_CONTROLS[flag] is not True:
        return
    assert flag not in PENDING, f"{flag} is True but its implementation is still pending"
    assert EVIDENCE.get(flag), f"{flag} is True without named evidence"


@pytest.mark.parametrize("flag", sorted(PENDING))
def test_a_pending_control_stays_false(flag: str) -> None:
    assert manifest.REAL_REQUIRED_CONTROLS[flag] is False, PENDING[flag]


def test_the_manifest_is_read_only_and_booleans_only() -> None:
    assert isinstance(manifest.REAL_REQUIRED_CONTROLS, MappingProxyType)
    assert all(isinstance(v, bool) for v in manifest.REAL_REQUIRED_CONTROLS.values())
    with pytest.raises(TypeError):
        manifest.REAL_REQUIRED_CONTROLS["C-FENCE"] = True  # type: ignore[index]


@pytest.mark.parametrize("flag", sorted(manifest.REAL_REQUIRED_CONTROLS))
def test_one_true_flag_alone_never_satisfies_real_and_changes_the_hash(
    flag: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = {name: False for name in manifest.REAL_REQUIRED_CONTROLS}
    monkeypatch.setattr(manifest, "REAL_REQUIRED_CONTROLS", MappingProxyType(dict(base)))
    base_hash = manifest.controls_manifest_hash()
    one = dict(base)
    one[flag] = True
    monkeypatch.setattr(manifest, "REAL_REQUIRED_CONTROLS", MappingProxyType(one))
    assert manifest.real_controls_satisfied() is False
    assert flag not in manifest.unmet_real_controls()
    assert len(manifest.unmet_real_controls()) == len(base) - 1
    assert manifest.controls_manifest_hash() != base_hash


def test_every_flag_true_is_the_only_way_to_satisfy_real(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    everything = {name: True for name in manifest.REAL_REQUIRED_CONTROLS}
    monkeypatch.setattr(manifest, "REAL_REQUIRED_CONTROLS", MappingProxyType(everything))
    assert manifest.real_controls_satisfied() is True
    assert manifest.unmet_real_controls() == ()
