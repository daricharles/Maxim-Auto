"""Host-free tests for the first real tool, ``cs-http-probe`` (planner, parser, binary).

The binary tests compile ``execution/images/http-probe/*.c`` with the local C compiler into a temp
directory and run it against the loopback fixture only; they are skipped when no compiler exists.
"""

# ruff: noqa: S603  (the tests run binaries they just compiled from this repository)
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from app.creation_broker.canonical import sha256_hex
from app.domain.scanners import FindingSeverity
from app.services.real_launch import http_probe as hp
from app.services.real_launch.builder import EgressPins
from app.services.real_launch.harvest import HarvestResult
from app.services.real_launch.nuclei import PlannedTarget, reaper_readable
from tests.nuclei_fixture import loopback_server

DIGEST = "sha256:" + "d" * 64
URL = "http://10.0.0.5:8080"
PINNED_SET = sha256_hex(["10.0.0.5:8080"])
ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "execution" / "images" / "http-probe"


def image(**over: Any) -> hp.ApprovedProbeImage:
    base: dict[str, Any] = {"image_digest": DIGEST, "entrypoint_umask": hp.REQUIRED_UMASK}
    base.update(over)
    return hp.ApprovedProbeImage(**base)


def planner(
    *,
    approved: tuple[hp.ApprovedProbeImage, ...] | None = None,
    url: str | None = URL,
    observed: str | None = DIGEST,
    pinned: str = PINNED_SET,
) -> hp.HttpProbePlanner:
    async def targets(_eid: str) -> PlannedTarget | None:
        return None if url is None else PlannedTarget(url, pinned)

    async def seen(_img: hp.ApprovedProbeImage) -> str | None:
        return observed

    return hp.HttpProbePlanner(
        targets, seen, approved=(image(),) if approved is None else approved
    )  # fmt: skip


def line(**over: Any) -> bytes:
    doc: dict[str, Any] = {
        "schema": hp.SCHEMA, "url": URL, "status": 200, "bytes": 31, "server": "fixture/1",
        "elapsed_ms": 3,
    }  # fmt: skip
    doc.update(over)
    return json.dumps(doc).encode() + b"\n"


# -- the shipped state denies ------------------------------------------------------------------


async def test_the_shipped_approved_list_is_empty_so_nothing_is_planned() -> None:
    assert hp.APPROVED_IMAGES == ()
    p = hp.HttpProbePlanner(
        planner().targets,
        planner().observed_digest,  # default approved list
    )
    assert await p.plan("e") is None and p.refusals["e"] == "no_approved_image"


# -- planner -----------------------------------------------------------------------------------


async def test_a_reviewed_image_and_a_private_ip_target_produce_a_closed_plan() -> None:
    p = planner()
    plan = await p.plan("e1")
    assert plan is not None
    assert plan.args == ("--egress", URL) and plan.env == {}
    assert plan.entrypoint_id == "http-probe-v1" and plan.egress == EgressPins("10.0.0.5", 8080)
    assert plan.image_digest == DIGEST and plan.pinned_target_set_hash == PINNED_SET
    assert plan.adapter.is_simulated is False and plan.adapter.supported_target_types == ("url",)
    assert p.planned_urls == {"e1": URL}


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"approved": ()}, "no_approved_image"),
        ({"url": None}, "target_unavailable"),
        ({"url": "https://10.0.0.5:8443"}, "target_scheme_not_http"),
        ({"url": "http://127.0.0.1:8080"}, "target_loopback_not_proxyable"),
        ({"url": "http://localhost:8080"}, "target_not_ipv4_literal"),
        ({"url": "http://10.0.0.5"}, "target_port_invalid"),
        ({"url": "http://10.0.0.5:0"}, "target_port_invalid"),
        ({"url": "http://010.0.0.5:8080"}, "target_not_ipv4_literal"),
        ({"url": "http://u:p@10.0.0.5:8080"}, "target_invalid"),
        ({"url": "http://10.0.0.5:8080/x"}, "target_not_a_bare_origin"),
        ({"pinned": sha256_hex(["10.0.0.5:8081"])}, "pinned_target_set_mismatch"),
        ({"pinned": "nothex"}, "pinned_target_set_invalid"),
        ({"observed": None}, "image_digest_mismatch"),
        ({"observed": "sha256:" + "e" * 64}, "image_digest_mismatch"),
        ({"approved": (image(image_digest="latest"),)}, "image_digest_invalid"),
        ({"approved": (image(entrypoint_umask="077"),)}, "entrypoint_umask_not_022"),
        ({"approved": (image(has_shell_entrypoint=True),)}, "shell_entrypoint"),
        ({"approved": (image(non_root=False),)}, "image_runs_as_root"),
        ({"approved": (image(read_only_root=False),)}, "root_filesystem_writable"),
        ({"approved": (image(output_file="out/results.jsonl"),)}, "output_path_nested"),
    ],
)
async def test_the_planner_refuses_on_any_doubt(kwargs: dict[str, Any], reason: str) -> None:
    p = planner(**kwargs)
    assert await p.plan("e") is None
    assert p.refusals["e"] == reason and p.planned_urls == {}


def test_the_adapter_declaration_is_internal_only_with_no_extras() -> None:
    assert hp.environment_violations(hp.CAPABILITIES, image(), DIGEST) == ()
    assert hp.CAPABILITIES.requires_llm_broker is False
    assert hp.CAPABILITIES.requires_source_mount_ro is False
    assert hp.CAPABILITIES.requires_temporal_sidecar is False


# -- strict parser -----------------------------------------------------------------------------


def test_a_well_formed_line_parses_into_one_unverified_informational_finding() -> None:
    result = hp.parse_output(line(), planned_url=URL)
    assert result.errors == () and result.record is not None and result.record.status == 200
    out = hp.to_scanner_output(result)
    assert out.is_simulated is False and len(out.findings) == 1
    (f,) = out.findings
    assert f.severity is FindingSeverity.INFO and f.affected_asset == URL
    assert f.metadata["verification"] == "unverified" and f.is_simulated is False
    assert result.raw_sha256 in out.summary


def test_a_tool_reported_error_is_a_record_and_yields_no_finding() -> None:
    raw = (json.dumps({"schema": hp.SCHEMA, "url": URL, "error": "connect_failed"}) + "\n").encode()
    result = hp.parse_output(raw, planned_url=URL)
    assert result.record is not None and result.record.error == "connect_failed"
    assert hp.to_scanner_output(result).findings == ()


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        (b"", "output_empty"),
        (b"x" * 5000, "output_too_large"),
        (b"\xff\xfe\n", "output_not_utf8"),
        (b'{"a":1}', "output_not_one_line"),
        (line() + line(), "output_not_one_line"),
        (b"not json\n", "line_not_json"),
        (b"[1]\n", "schema_mismatch"),
        (line(schema="cs-http-probe/2"), "schema_mismatch"),
        (line(url="http://127.0.0.1:18081"), "url_not_the_planned_target"),
        (line(extra=1), "fields_not_exact"),
        (line(status=99), "status_invalid"),
        (line(status=True), "status_invalid"),
        (line(status="200"), "status_invalid"),
        (line(bytes=-1), "bytes_invalid"),
        (line(bytes=70000), "bytes_invalid"),
        (line(elapsed_ms=-5), "elapsed_invalid"),
        (line(server="a" * 129), "server_invalid"),
        (line(server="bad\u0007"), "server_invalid"),
        (
            (json.dumps({"schema": hp.SCHEMA, "url": URL, "error": "rm -rf"}) + "\n").encode(),
            "error_code_unknown",
        ),
        (
            b'{"schema":"cs-http-probe/1","url":"' + URL.encode() + b'","status":200,"bytes":1,'
            b'"server":"s","elapsed_ms":1,"status":201}\n',
            "line_not_json",
        ),
    ],
)
def test_the_parser_rejects_everything_outside_the_schema(raw: bytes, code: str) -> None:
    result = hp.parse_output(raw, planned_url=URL)
    assert result.record is None and result.errors == (code,)


# -- harvest -> interpreter --------------------------------------------------------------------


def _harvest(tmp_path: Path, raw: bytes | None, *, files: list[str] | None = None,
             rejected: tuple[tuple[str, str], ...] = ()) -> HarvestResult:  # fmt: skip
    dest = tmp_path / "h"
    dest.mkdir()
    names = files if files is not None else ([hp.OUTPUT_FILE] if raw is not None else [])
    for name in names:
        (dest / name).write_bytes(raw or b"")
    return HarvestResult(dest, tuple((n, len(raw or b""), "0" * 64) for n in names), rejected)


def test_the_interpreter_accepts_exactly_the_planned_output(tmp_path: Path) -> None:
    out = hp.interpret_harvest(lambda _e: URL)("e", _harvest(tmp_path, line()))
    assert out.reason_codes == () and out.parsed is not None and out.raw == line()


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"files": ["results.jsonl", "extra.txt"]}, "output_files_unexpected"),
        ({"files": []}, "output_files_unexpected"),
        ({"rejected": (("link", "symlink"),)}, "harvest_rejected_symlink"),
    ],
)
def test_the_interpreter_records_unexpected_files_and_rejections(
    tmp_path: Path, kwargs: dict[str, Any], code: str
) -> None:
    out = hp.interpret_harvest(lambda _e: URL)("e", _harvest(tmp_path, line(), **kwargs))
    assert out.parsed is None and code in out.reason_codes


def test_the_interpreter_fails_on_an_unknown_target_a_bad_line_or_a_tool_error(
    tmp_path: Path,
) -> None:
    assert (
        "planned_target_unknown"
        in hp.interpret_harvest(lambda _e: None)("e", _harvest(tmp_path, line())).reason_codes
    )
    (tmp_path / "x").mkdir()
    bad = hp.interpret_harvest(lambda _e: URL)("e", _harvest(tmp_path / "x", b"nope\n"))
    assert bad.parsed is None and bad.reason_codes == ("line_not_json",)
    err = (json.dumps({"schema": hp.SCHEMA, "url": URL, "error": "timeout"}) + "\n").encode()
    (tmp_path / "y").mkdir()
    out = hp.interpret_harvest(lambda _e: URL)("e", _harvest(tmp_path / "y", err))
    assert out.parsed is None and out.reason_codes == ("tool_reported_timeout",)


# -- recipe text -------------------------------------------------------------------------------


def test_the_recipe_has_no_mutable_tags_no_shell_and_no_invented_digest() -> None:
    text = (SRC / "Dockerfile").read_text()
    code = "\n".join(
        ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")
    )
    assert "ARG BUILDER_IMAGE\n" in code and "FROM ${BUILDER_IMAGE} AS build" in code
    assert "FROM scratch" in code and "USER 65532:65532" in code
    assert ":latest" not in text and "sha256:" not in code
    assert "ENTRYPOINT" not in code and "CMD" not in code and "/bin/sh" not in code
    assert "ADD " not in code and "curl" not in code and "apt" not in code


def test_the_sources_create_no_directory_and_resolve_no_name() -> None:
    probe = (SRC / "probe.c").read_text()
    for banned in ("mkdir", "getaddrinfo", "gethostbyname", "system(", "popen", "fork(", "exec"):
        assert banned not in probe, banned
    assert '"/mnt/output/results.jsonl"' in probe and "O_EXCL" in probe and "O_NOFOLLOW" in probe
    wrapper = (SRC / "cs-umask-exec.c").read_text()
    assert "umask(022)" in wrapper and "execv(" in wrapper and "getenv" not in wrapper
    assert "system(" not in wrapper and "execvp" not in wrapper


# -- the real binaries against the loopback fixture --------------------------------------------

needs_cc = pytest.mark.skipif(shutil.which("gcc") is None, reason="no C compiler")


@pytest.fixture(scope="module")
def built(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    if shutil.which("gcc") is None:
        pytest.skip("no C compiler")
    out = tmp_path_factory.mktemp("probe-build")
    results = out / "results.jsonl"
    flags = ["gcc", "-O2", "-Wall", "-Wextra", "-Werror"]
    probe, wrapper = out / "cs-http-probe", out / "cs-umask-exec"
    subprocess.run(
        [*flags, f'-DOUT_PATH="{results}"', "-o", str(probe), str(SRC / "probe.c")], check=True
    )
    subprocess.run([*flags, "-o", str(wrapper), str(SRC / "cs-umask-exec.c")], check=True)
    return {"probe": probe, "wrapper": wrapper, "results": results}


def _run(argv: list[str], *, umask: int = 0o077) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        argv, capture_output=True, timeout=60, env={}, preexec_fn=lambda: os.umask(umask)
    )


@needs_cc
def test_the_probe_writes_one_valid_line_with_umask_022_through_the_wrapper(
    built: dict[str, Path],
) -> None:
    built["results"].unlink(missing_ok=True)
    with loopback_server() as origin:
        done = _run([str(built["wrapper"]), str(built["probe"]), origin])
        assert done.returncode == 0, done.stderr
        raw = built["results"].read_bytes()
        mode = stat.S_IMODE(built["results"].stat().st_mode)
        result = hp.parse_output(raw, planned_url=origin)
    assert result.errors == () and result.record is not None
    assert result.record.status == 200 and result.record.server.startswith("BaseHTTP")
    assert mode == 0o644  # the wrapper's umask 022 beat the caller's 077 (harvestable)


@needs_cc
def test_without_the_wrapper_a_restrictive_umask_leaves_a_file_the_harvester_refuses(
    built: dict[str, Path],
) -> None:
    built["results"].unlink(missing_ok=True)
    with loopback_server() as origin:
        assert _run([str(built["probe"]), origin]).returncode == 0
    mode = stat.S_IMODE(built["results"].stat().st_mode)
    assert mode == 0o600 and not reaper_readable(stat.S_IFREG | mode)


@needs_cc
def test_the_probe_never_overwrites_an_existing_output_file(built: dict[str, Path]) -> None:
    built["results"].write_bytes(b"precious\n")
    with loopback_server() as origin:
        assert _run([str(built["probe"]), origin]).returncode == 2
    assert built["results"].read_bytes() == b"precious\n"


@needs_cc
def test_the_probe_does_not_follow_a_symlink_at_the_output_path(
    built: dict[str, Path], tmp_path: Path
) -> None:
    built["results"].unlink(missing_ok=True)
    victim = tmp_path / "victim"
    victim.write_text("keep")
    built["results"].symlink_to(victim)
    try:
        with loopback_server() as origin:
            assert _run([str(built["probe"]), origin]).returncode == 2
        assert victim.read_text() == "keep"
    finally:
        built["results"].unlink(missing_ok=True)


@needs_cc
@pytest.mark.parametrize(
    "target",
    ["http://localhost:8080", "https://127.0.0.1:8080", "http://127.0.0.1", "http://127.0.0.1:0",
     "http://127.0.0.1:99999", "http://127.0.0.1:80/x", "http://1.2.3.4.5:80", "127.0.0.1:80",
     "http://127.0.0.1:8080 "],
)  # fmt: skip
def test_the_probe_refuses_anything_but_an_ip_literal_http_origin(
    built: dict[str, Path], target: str
) -> None:
    built["results"].unlink(missing_ok=True)
    assert _run([str(built["probe"]), target]).returncode == 0
    doc = json.loads(built["results"].read_text())
    assert doc == {"schema": hp.SCHEMA, "url": target, "error": "invalid_target"}


@needs_cc
def test_a_refused_connection_is_recorded_as_a_tool_error(built: dict[str, Path]) -> None:
    built["results"].unlink(missing_ok=True)
    import socket

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    url = f"http://127.0.0.1:{port}"  # nothing is listening any more
    assert _run([str(built["probe"]), url]).returncode == 0
    result = hp.parse_output(built["results"].read_bytes(), planned_url=url)
    assert result.record is not None and result.record.error == "connect_failed"


@needs_cc
def test_the_wrapper_refuses_a_relative_program_and_a_missing_one(built: dict[str, Path]) -> None:
    assert _run([str(built["wrapper"]), "cs-http-probe"]).returncode == 126
    assert _run([str(built["wrapper"])]).returncode == 126
    assert _run([str(built["wrapper"]), "/nonexistent/program"]).returncode == 127
