"""Nuclei adapter skeleton: planner, environment policy, flat output, strict parser, boundaries."""

from __future__ import annotations

import ast
import dataclasses
import json
import urllib.request
from pathlib import Path

import pytest

from app.core.exceptions import NotFoundError
from app.domain.execution_adapters import ExecutionAdapterRegistry
from app.domain.launch_decision import HostnameScopeBasis
from app.domain.scanners import FindingSeverity
from app.services.network_policy import ExecutionNetworkMode
from app.services.real_launch import nuclei
from app.services.real_launch.builder import build_real_request
from app.services.real_launch.nuclei import (
    APPROVED_IMAGES,
    CAPABILITIES,
    NucleiPlanner,
    PlannedTarget,
    environment_violations,
    flat_output_violation,
    loopback_target_violation,
    parse_flat_output,
    reaper_readable,
    to_scanner_output,
)
from tests.nuclei_fixture import (
    DIGEST,
    FIXTURE_REGISTRY,
    PINNED_SET,
    image,
    jsonl,
    loopback_server,
    record,
)
from tests.test_real_launch_builder_readiness import ctx as base_ctx

TARGET = "http://127.0.0.1:8080"


def planner(*, approved=None, url: str | None = TARGET, observed: str | None = DIGEST):  # type: ignore[no-untyped-def]
    async def targets(_id: str) -> PlannedTarget | None:
        return None if url is None else PlannedTarget(url, PINNED_SET)

    async def digest(_image: object) -> str | None:
        return observed

    return NucleiPlanner(
        targets, digest, approved=(image(),) if approved is None else tuple(approved)
    )


# ---- planner ------------------------------------------------------------------------------------


async def test_the_plan_names_the_digest_entrypoint_and_a_closed_argument_list() -> None:
    plan = await planner().plan("e1")
    assert plan is not None
    assert plan.image_digest == DIGEST and plan.entrypoint_id == nuclei.ENTRYPOINT_ID
    assert plan.env == {}
    assert plan.hostname_scope_basis is HostnameScopeBasis.NOT_APPLICABLE_IP_TARGET
    assert plan.pinned_target_set_hash == PINNED_SET
    expected = [p for slot in nuclei.FIXED_SLOTS for p in FIXTURE_REGISTRY[slot]]
    expected += ["-fx-target", TARGET, "-fx-output", nuclei.OUTPUT_FILE]
    assert list(plan.args) == expected


async def test_the_shipped_approved_list_is_empty_so_the_default_planner_denies() -> None:
    assert APPROVED_IMAGES == ()
    p = NucleiPlanner(planner().targets, planner().observed_digest)  # defaults
    assert await p.plan_or_reason("e1") == (None, "no_approved_image")


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"url": None}, "target_unavailable"),
        ({"url": "https://127.0.0.1:8443"}, "target_scheme_not_http"),
        ({"url": "http://10.0.0.5:8080"}, "target_not_loopback_fixture"),
        ({"url": "http://localhost:8080"}, "target_not_loopback_fixture"),
        ({"observed": None}, "image_digest_mismatch"),
        ({"observed": "sha256:" + "d" * 64}, "image_digest_mismatch"),
    ],
)
async def test_the_planner_refuses_and_remembers_why(
    kwargs: dict[str, object], reason: str
) -> None:
    p = planner(**kwargs)  # type: ignore[arg-type]
    assert await p.plan("e1") is None
    assert p.refusals["e1"] == reason


async def test_a_bad_pinned_set_is_refused() -> None:
    async def targets(_id: str) -> PlannedTarget:
        return PlannedTarget(TARGET, "not-a-hash")

    p = NucleiPlanner(targets, planner().observed_digest, approved=(image(),))
    assert await p.plan_or_reason("e1") == (None, "pinned_target_set_invalid")


def test_capabilities_are_real_internal_only_and_unregistered() -> None:
    assert CAPABILITIES.is_simulated is False
    assert CAPABILITIES.network_mode is ExecutionNetworkMode.INTERNAL_ONLY
    registry = ExecutionAdapterRegistry.default()
    assert nuclei.TOOL_ID not in {c.tool_id for c in registry.list_capabilities()}
    with pytest.raises(NotFoundError):
        registry.classify(tool_id=nuclei.TOOL_ID, tool_version=nuclei.ADAPTER_VERSION)


async def test_the_plan_is_accepted_by_the_request_builder_as_an_ordinary_real_request() -> None:
    plan = await planner().plan("e1")
    assert plan is not None
    bundle = build_real_request(
        plan.adapter,
        base_ctx(
            image_digest=plan.image_digest,
            entrypoint_id=plan.entrypoint_id,
            args=plan.args,
            env=plan.env,
            pinned_target_set_hash=plan.pinned_target_set_hash,
            hostname_scope_basis=plan.hostname_scope_basis,
        ),
    )
    assert bundle.broker_request is not None


# ---- environment policy -------------------------------------------------------------------------


def test_a_clean_declaration_has_no_violations() -> None:
    assert environment_violations(CAPABILITIES, image(), DIGEST) == ()


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"entrypoint_umask": "077"}, "entrypoint_umask_not_022"),
        ({"has_shell_entrypoint": True}, "shell_entrypoint"),
        ({"non_root": False}, "image_runs_as_root"),
        ({"read_only_root": False}, "root_filesystem_writable"),
        ({"image_digest": "latest"}, "image_digest_invalid"),
        ({"template_set_hash": "x"}, "template_set_hash_invalid"),
        ({"output_file": "sub/out.jsonl"}, "output_path_nested"),
        ({"output_file": "../out.jsonl"}, "output_path_nested"),
    ],
)
def test_image_declarations_that_break_policy_are_refused(
    over: dict[str, object], reason: str
) -> None:
    assert reason in environment_violations(
        CAPABILITIES, image(**over), over.get("image_digest", DIGEST)
    )  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"is_simulated": True}, "adapter_simulated"),
        (
            {"network_mode": ExecutionNetworkMode.RESTRICTED_EGRESS},
            "network_mode_not_internal_only",
        ),
        ({"network_mode": ExecutionNetworkMode.NONE}, "network_mode_not_internal_only"),
        ({"requires_source_mount_ro": True}, "source_mount_declared"),
        ({"requires_temporal_sidecar": True}, "sidecar_declared"),
        ({"requires_llm_broker": True}, "llm_broker_declared"),
        ({"supported_target_types": ("url", "cidr")}, "target_types_not_url_only"),
    ],
)
def test_capabilities_with_prohibited_needs_are_refused(
    over: dict[str, object], reason: str
) -> None:
    caps = dataclasses.replace(CAPABILITIES, **over)  # type: ignore[arg-type]
    assert reason in environment_violations(caps, image(), DIGEST)


def test_the_registry_must_be_closed_and_free_of_intrusive_modes() -> None:
    missing = {k: v for k, v in FIXTURE_REGISTRY.items() if k != "rate_limit"}
    assert "arg_registry_not_closed" in environment_violations(
        CAPABILITIES, image(arg_registry=missing), DIGEST
    )
    extra = {**FIXTURE_REGISTRY, "free_form": ("-x",)}
    assert "arg_registry_not_closed" in environment_violations(
        CAPABILITIES, image(arg_registry=extra), DIGEST
    )
    for bad in ("-fx-headless", "-fx-interactsh-server", "-fx-proxy", "-fx-dast", "-fx-code"):
        reg = {**FIXTURE_REGISTRY, "templates": (bad, "/opt/templates")}
        assert "arg_prohibited:templates" in environment_violations(
            CAPABILITIES, image(arg_registry=reg), DIGEST
        )
    for shape in ((), ("noflag",), ("-ok", "-also-a-flag"), ("-ok", "a b"), ("-ok", "x;y")):
        reg = {**FIXTURE_REGISTRY, "templates": shape}
        assert "arg_registry_slot_invalid:templates" in environment_violations(
            CAPABILITIES, image(arg_registry=reg), DIGEST
        )
    reg = {**FIXTURE_REGISTRY, "target": ("-fx-target", "x")}  # the planner appends the value
    assert "arg_registry_slot_invalid:target" in environment_violations(
        CAPABILITIES, image(arg_registry=reg), DIGEST
    )


def test_a_negating_slot_may_name_the_feature_it_turns_off_but_no_other_slot_may() -> None:
    reg = {**FIXTURE_REGISTRY, "no_update_check": ("-disable-update-check",)}
    assert environment_violations(CAPABILITIES, image(arg_registry=reg), DIGEST) == ()
    reg = {**FIXTURE_REGISTRY, "rate_limit": ("-update-rate", "5")}
    assert "arg_prohibited:rate_limit" in environment_violations(
        CAPABILITIES, image(arg_registry=reg), DIGEST
    )


# ---- flat output and the umask contract ---------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "reason"),
    [
        ("results.jsonl", None),
        ("a/b.jsonl", "output_path_nested"),
        ("/abs.jsonl", "output_path_nested"),
        ("..\\x", "output_path_nested"),
        ("a\x00b", "output_path_nested"),
        ("", "output_name_invalid"),
        (".", "output_name_invalid"),
        ("..", "output_name_invalid"),
        (".hidden", "output_name_invalid"),
        ("sp ace", "output_name_invalid"),
        ("x" * 65, "output_name_invalid"),
    ],
)
def test_output_must_be_one_plain_file_name(name: str, reason: str | None) -> None:
    assert flat_output_violation(name) == reason


def test_umask_022_files_are_reaper_readable_and_0600_files_are_not(tmp_path: Path) -> None:
    import os

    path = tmp_path / "r.jsonl"
    old = os.umask(0o022)
    try:
        path.write_bytes(b"x")
    finally:
        os.umask(old)
    assert reaper_readable(path.stat().st_mode)
    path.chmod(0o600)
    assert not reaper_readable(path.stat().st_mode)
    assert not reaper_readable(tmp_path.stat().st_mode)  # a directory is not a result file


def test_the_planned_arguments_never_name_a_subdirectory() -> None:
    args = nuclei.build_args(image(), TARGET)
    assert args[-1] == nuclei.OUTPUT_FILE and "/" not in args[-1]


# ---- target shape -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        (TARGET, None),
        ("http://127.0.0.1:8080/", None),
        ("http://127.0.0.1", "target_port_invalid"),
        ("http://127.0.0.1:80", "target_port_invalid"),
        ("http://127.0.0.1:8080/x", "target_not_a_bare_origin"),
        ("http://127.0.0.1:8080/?q=1", "target_not_a_bare_origin"),
        ("http://u:p@127.0.0.1:8080", "target_not_loopback_fixture"),
        ("http://127.0.0.2:8080", "target_not_loopback_fixture"),
        ("http://[::1]:8080", "target_not_loopback_fixture"),
        ("ftp://127.0.0.1:8080", "target_scheme_not_http"),
        ("http://127.0.0.1:8080 ", "target_invalid"),
        ("http://127.0.0.1:99999", "target_invalid"),
    ],
)
def test_the_first_target_is_a_bare_plain_http_loopback_origin(
    url: str, reason: str | None
) -> None:
    assert loopback_target_violation(url) == reason


# ---- parser -------------------------------------------------------------------------------------


def test_a_good_line_parses_and_hashes_the_raw_bytes() -> None:
    raw = jsonl(record(TARGET))
    result = parse_flat_output(raw, target_url=TARGET)
    assert result.clean and len(result.records) == 1
    r = result.records[0]
    assert (r.template_id, r.severity, r.line) == ("fixture-banner", FindingSeverity.INFO, 1)
    assert result.raw_bytes == len(raw) and len(result.raw_sha256) == 64


def test_bad_lines_are_reported_by_line_and_good_lines_survive() -> None:
    raw = jsonl(record(TARGET)) + b"{not json\n" + jsonl(record(TARGET, **{"template-id": "two"}))
    result = parse_flat_output(raw, target_url=TARGET)
    assert [r.line for r in result.records] == [1, 3]
    assert [(e.line, e.code) for e in result.errors] == [(2, "malformed_json")]


@pytest.mark.parametrize(
    ("line", "code"),
    [
        (b"", "empty_line"),
        (b"[]", "not_an_object"),
        (b'"x"', "not_an_object"),
        (b'{"a":1,"a":2}', "malformed_json"),
        (b"\xff\xfe", "malformed_json"),
        (b"x" * (16 * 1024 + 1), "line_too_long"),
        (json.dumps(record(TARGET, extra=1)).encode(), "unexpected_field:extra"),
        (json.dumps(record(TARGET, request="GET /")).encode(), "unexpected_field:request"),
        (
            json.dumps({k: v for k, v in record(TARGET).items() if k != "type"}).encode(),
            "missing_field:type",
        ),
        (json.dumps(record(TARGET, info="x")).encode(), "info_not_an_object"),
        (
            json.dumps(record(TARGET, info={"name": "n", "severity": "info", "x": 1})).encode(),
            "unexpected_info_field:x",
        ),
        (json.dumps(record(TARGET, info={"name": "n"})).encode(), "missing_info_field"),
        (
            json.dumps(record(TARGET, info={"name": "n", "severity": "urgent"})).encode(),
            "severity_unknown",
        ),
        (
            json.dumps(record(TARGET, info={"name": "n", "severity": "unknown"})).encode(),
            "severity_unknown",
        ),
        (json.dumps(record(TARGET, **{"template-id": 5})).encode(), "field_invalid:template-id"),
        (json.dumps(record(TARGET, **{"template-id": ""})).encode(), "field_empty:template-id"),
        (
            json.dumps(record(TARGET, **{"template-id": "a\u0000b"})).encode(),
            "field_invalid:template-id",
        ),
        (
            json.dumps(record(TARGET, **{"template-id": "x" * 3000})).encode(),
            "field_invalid:template-id",
        ),
        (
            json.dumps(
                record(TARGET, info={"name": "n", "severity": "info", "tags": "t"})
            ).encode(),
            "tags_invalid",
        ),
        (
            json.dumps(
                record(TARGET, info={"name": "n", "severity": "info", "tags": ["t"] * 33})
            ).encode(),
            "tags_invalid",
        ),
        (
            json.dumps(record(TARGET, **{"extracted-results": [[[[[[["deep"]]]]]]]})).encode(),
            "too_deep",
        ),
    ],
)
def test_a_rejected_line_has_a_stable_code(line: bytes, code: str) -> None:
    result = parse_flat_output(line + b"\n", target_url=TARGET)
    assert not result.records
    assert [e.code for e in result.errors] == [code]


def test_a_record_for_another_host_is_rejected_not_trusted() -> None:
    other = record(TARGET, host="127.0.0.1:9", **{"matched-at": "http://127.0.0.1:9"})
    external = record(TARGET, host="example.com", **{"matched-at": "http://example.com"})
    userinfo = record(TARGET, **{"matched-at": "http://x@127.0.0.1:8080"})
    for doc in (other, external, userinfo):
        result = parse_flat_output(jsonl(doc), target_url=TARGET)
        assert not result.records and result.errors[0].code == "host_outside_target"


def test_oversized_or_overlong_output_is_refused_whole() -> None:
    big = jsonl(record(TARGET)) * 3
    result = parse_flat_output(big, target_url=TARGET, max_bytes=len(big) - 1)
    assert not result.records and [e.code for e in result.errors] == ["output_too_large"]
    many = b"\n".join(json.dumps(record(TARGET)).encode() for _ in range(1001)) + b"\n"
    assert [e.code for e in parse_flat_output(many, target_url=TARGET).errors] == ["too_many_lines"]
    assert parse_flat_output(b"", target_url=TARGET).clean


def test_a_bad_target_refuses_everything() -> None:
    result = parse_flat_output(jsonl(record(TARGET)), target_url="http://127.0.0.1:99999")
    assert not result.records and result.errors[0].code == "target_invalid"


def test_findings_are_unverified_nonsimulated_and_keep_the_hash_in_the_summary() -> None:
    result = parse_flat_output(jsonl(record(TARGET)), target_url=TARGET)
    out = to_scanner_output(result, tool_version="v")
    assert out.is_simulated is False and len(out.findings) == 1
    finding = out.findings[0]
    assert finding.is_simulated is False and finding.metadata["verification"] == "unverified"
    assert finding.affected_asset == TARGET and result.raw_sha256 in out.summary


# ---- loopback fixture ---------------------------------------------------------------------------


def test_the_loopback_fixture_serves_only_on_127_0_0_1_and_matches_the_target_rules() -> None:
    with loopback_server() as origin:
        assert loopback_target_violation(origin) is None
        with urllib.request.urlopen(origin, timeout=5) as response:  # noqa: S310 - loopback only
            assert response.status == 200 and b"fixture" in response.read()
        result = parse_flat_output(jsonl(record(origin)), target_url=origin)
        assert result.clean and len(result.records) == 1
    with pytest.raises(OSError), urllib.request.urlopen(origin, timeout=2):  # noqa: S310
        pass  # the server is gone: nothing keeps listening


# ---- boundaries: still unwired, still denied ----------------------------------------------------


def test_nothing_outside_the_package_imports_the_adapter_and_it_only_uses_the_handoff_types() -> (
    None
):
    app = Path(__file__).resolve().parents[1] / "app"
    me = app / "services" / "real_launch" / "nuclei.py"
    reusers = (  # reuse the shape helpers / the planned-target type only
        app / "services" / "real_launch" / "http_probe.py",
        app / "services" / "real_launch" / "probe_install.py",
    )
    for path in app.rglob("*.py"):
        if path != me and path not in reusers:
            assert "real_launch.nuclei" not in path.read_text(), path
    imported = {
        node.module
        for node in ast.walk(ast.parse(me.read_text()))
        if isinstance(node, ast.ImportFrom) and node.module
    }
    assert not {m for m in imported if m.startswith(("app.api", "app.db", "app.reaper"))}
    assert "subprocess" not in me.read_text() and "os.system" not in me.read_text()


def test_the_skeleton_does_not_move_any_gate() -> None:
    import inspect

    from app.domain.controls_manifest import REAL_REQUIRED_CONTROLS
    from app.reaper.engine import Reaper

    assert {k for k, v in REAL_REQUIRED_CONTROLS.items() if v} == {"C-SIDECAR"}  # ADR-020 §25
    default = inspect.signature(Reaper.__init__).parameters["accepted_classes"].default
    assert default == frozenset()
