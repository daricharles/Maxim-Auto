"""ADR-020 §24 (Item 1): the claude-proxy upstream dispatcher. Host-free (httpx mock transport).

The proxy contract under test is the repository's ``claude_proxy.py``: ``POST /complete`` with
``{system_prompt, user_prompt, model}``, answering ``{message, latency}`` (200) or
``{error}`` (500).
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import httpx
import pytest

from app.core.config import Settings
from app.services.llm_manager.broker_runtime import (
    BrokerRuntimeService,
    BrokerUpstreamRequest,
    format_broker_bearer_token,
)
from app.services.llm_manager.claude_proxy_dispatcher import (
    ClaudeProxyConfig,
    ClaudeProxyDispatcher,
    DispatcherConfigError,
    DispatcherError,
    DispatchRevoked,
    DispatchTimeout,
    dispatcher_from_settings,
)
from app.services.llm_manager.tool_broker import ToolLLMBroker
from tests.test_real_launch_llm_broker import GRANT, provider

URL = "http://127.0.0.1:8765"
EXEC = "11111111-1111-4111-8111-111111111111"


def cfg(**over: Any) -> ClaudeProxyConfig:
    base: dict[str, Any] = {"base_url": URL, "provider_id": GRANT.provider_id, "max_retries": 1}
    base.update(over)
    return ClaudeProxyConfig(**base)


def req(**over: Any) -> BrokerUpstreamRequest:
    base: dict[str, Any] = {
        "execution_id": EXEC,
        "tool_id": "cs-http-probe",
        "provider_id": GRANT.provider_id,
        "model": "model-a",
        "dialect": "openai",
        "messages": ({"role": "system", "content": "be brief"}, {"role": "user", "content": "hi"}),
        "max_tokens": 64,
    }
    base.update(over)
    return BrokerUpstreamRequest(**base)


def dispatcher(handler: Any, config: ClaudeProxyConfig | None = None, **kw: Any) -> Any:
    return ClaudeProxyDispatcher(
        config or cfg(), transport=httpx.MockTransport(handler), sleep=_no_sleep, **kw
    )


async def _no_sleep(_s: float) -> None:
    return None


def ok(text: str = "hello") -> httpx.Response:
    return httpx.Response(200, json={"message": text, "latency": 0.1})


# -- the documented contract -----------------------------------------------------------------------


async def test_it_posts_the_documented_body_to_complete_and_records_provider_and_model() -> None:
    seen: list[httpx.Request] = []

    def handler(r: httpx.Request) -> httpx.Response:
        seen.append(r)
        return ok("  four chars  ")

    resp = await dispatcher(handler).complete(req())
    (r,) = seen
    assert r.method == "POST" and str(r.url) == URL + "/complete"
    assert json.loads(r.content) == {
        "system_prompt": "be brief",
        "user_prompt": "user: hi",
        "model": "model-a",
    }
    assert resp.content == "four chars"
    assert resp.provider_model == "model-a"  # the proxy returns no model: the requested one
    assert resp.prompt_tokens >= 1 and resp.completion_tokens >= 1


async def test_a_request_for_another_provider_is_refused_and_nothing_is_sent() -> None:
    calls: list[int] = []

    def handler(_r: httpx.Request) -> httpx.Response:
        calls.append(1)
        return ok()

    with pytest.raises(DispatcherError) as exc:
        await dispatcher(handler).complete(req(provider_id="someone-else"))
    assert exc.value.code == "provider_mismatch" and calls == []  # no fallback, no switch


# -- redaction -----------------------------------------------------------------------------------


async def test_secrets_are_redacted_again_before_sending_and_in_the_reply() -> None:
    sent: list[bytes] = []
    key = "sk-abcdefghijklmnop1234"

    def handler(r: httpx.Request) -> httpx.Response:
        sent.append(r.content)
        return ok(f"echo {key} and api_key=hunter2hunter2")

    out = await dispatcher(handler).complete(
        req(messages=({"role": "user", "content": f"key {key} api_key=hunter2hunter2"},))
    )
    assert key.encode() not in sent[0] and b"hunter2hunter2" not in sent[0]
    assert key not in out.content and "hunter2hunter2" not in out.content
    assert "[REDACTED]" in out.content


async def test_the_broker_redacts_secrets_and_the_lease_token_before_dispatch() -> None:
    sent: list[bytes] = []

    def handler(r: httpx.Request) -> httpx.Response:
        sent.append(r.content)
        return ok("fine")

    broker = ToolLLMBroker()
    lease = broker.issue_execution_token(
        execution_id=EXEC, tool_id="cs-http-probe", provider=provider(), model="model-a"
    )
    service = BrokerRuntimeService(broker=broker, dispatcher=dispatcher(handler))
    service.register_execution_redaction_secrets(EXEC, ("engagement-credential-9",))
    body = json.dumps(
        {
            "model": "model-a",
            "max_tokens": 32,
            "messages": [
                {
                    "role": "user",
                    "content": (
                        f"engagement-credential-9 {lease.token_secret} sk-abcdefghijklmnop1234"
                    ),
                }
            ],
        }
    ).encode()
    status, payload = await service.handle_request(
        method="POST",
        path="/v1/chat/completions",
        headers={"authorization": format_broker_bearer_token(lease)},
        raw_body=body,
        bound_execution_id=EXEC,
    )
    assert status == 200, payload
    wire = sent[0].decode()
    for secret in ("engagement-credential-9", lease.token_secret, "sk-abcdefghijklmnop1234"):
        assert secret not in wire
    assert payload["model"] == "model-a"


# -- timeout ---------------------------------------------------------------------------------


async def test_a_transport_timeout_is_a_timeout_error_and_is_not_retried() -> None:
    calls: list[int] = []

    def handler(_r: httpx.Request) -> httpx.Response:
        calls.append(1)
        raise httpx.ReadTimeout("slow")

    with pytest.raises(DispatchTimeout) as exc:
        await dispatcher(handler).complete(req())
    assert isinstance(exc.value, TimeoutError) and len(calls) == 1  # the broker maps it to 504


async def test_a_slow_proxy_is_cut_off_by_the_total_deadline() -> None:
    async def handler(_r: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return ok()

    started = asyncio.get_running_loop().time()
    with pytest.raises(DispatchTimeout):
        await dispatcher(handler, cfg(timeout_seconds=0.2)).complete(req())
    assert asyncio.get_running_loop().time() - started < 2


# -- bounded retries ----------------------------------------------------------------------------


async def test_a_failed_connect_is_retried_up_to_the_limit_then_fails_closed() -> None:
    calls: list[int] = []

    def handler(_r: httpx.Request) -> httpx.Response:
        calls.append(1)
        raise httpx.ConnectError("refused")

    with pytest.raises(DispatcherError) as exc:
        await dispatcher(handler, cfg(max_retries=2)).complete(req())
    assert exc.value.code == "upstream_unreachable" and len(calls) == 3


async def test_a_connect_failure_then_success_is_served() -> None:
    calls: list[int] = []

    def handler(_r: httpx.Request) -> httpx.Response:
        calls.append(1)
        if len(calls) == 1:
            raise httpx.ConnectError("refused")
        return ok("second try")

    assert (await dispatcher(handler).complete(req())).content == "second try"


async def test_a_proxy_error_reply_is_never_retried_because_the_proxy_retries_itself() -> None:
    calls: list[int] = []

    def handler(_r: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(500, json={"error": "claude CLI not found"})

    with pytest.raises(DispatcherError) as exc:
        await dispatcher(handler, cfg(max_retries=2)).complete(req())
    assert exc.value.code == "upstream_status_500" and len(calls) == 1
    assert "claude CLI" not in str(exc.value)  # proxy error text is not echoed to the tool


# -- malformed output and size limits ----------------------------------------------------------


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json=["message"]),
        httpx.Response(200, json={"latency": 1}),
        httpx.Response(200, json={"message": ""}),
        httpx.Response(200, json={"message": "   "}),
        httpx.Response(200, json={"message": 5}),
        httpx.Response(200, json={"message": "x", "error": "boom"}),
        httpx.Response(200, content=b"\xff\xfe"),
    ],
)
async def test_a_malformed_reply_fails_closed(response: httpx.Response) -> None:
    with pytest.raises(DispatcherError) as exc:
        await dispatcher(lambda _r: response).complete(req())
    assert exc.value.code == "response_malformed"


async def test_an_oversize_reply_is_refused_by_header_and_by_streamed_size() -> None:
    small = cfg(max_response_bytes=2048)
    big = httpx.Response(200, json={"message": "x" * 5000})
    with pytest.raises(DispatcherError) as by_header:
        await dispatcher(lambda _r: big, small).complete(req())
    assert by_header.value.code == "response_too_large"

    async def chunks() -> Any:
        for _ in range(10):
            yield b'{"message":"' + b"x" * 400

    streamed = httpx.Response(200, content=chunks())  # no content-length
    with pytest.raises(DispatcherError) as by_stream:
        await dispatcher(lambda _r: streamed, small).complete(req())
    assert by_stream.value.code == "response_too_large"


async def test_an_oversize_prompt_is_refused_before_anything_is_sent() -> None:
    calls: list[int] = []

    def handler(_r: httpx.Request) -> httpx.Response:
        calls.append(1)
        return ok()

    huge = ({"role": "user", "content": "a" * (129 * 1024)},)
    with pytest.raises(DispatcherError) as exc:
        await dispatcher(handler).complete(req(messages=huge))
    assert exc.value.code == "prompt_too_large" and calls == []


async def test_redirects_are_not_followed() -> None:
    hits: list[str] = []

    def handler(r: httpx.Request) -> httpx.Response:
        hits.append(str(r.url))
        return httpx.Response(302, headers={"location": "http://169.254.169.254/latest"})

    with pytest.raises(DispatcherError) as exc:
        await dispatcher(handler).complete(req())
    assert exc.value.code == "upstream_status_302" and hits == [URL + "/complete"]


# -- revoke on teardown -------------------------------------------------------------------------


async def test_revoking_an_execution_cancels_its_inflight_call_and_refuses_later_ones() -> None:
    started = asyncio.Event()

    async def handler(_r: httpx.Request) -> httpx.Response:
        started.set()
        await asyncio.sleep(30)
        return ok()

    d = dispatcher(handler)
    task = asyncio.ensure_future(d.complete(req()))
    await asyncio.wait_for(started.wait(), 2)
    assert d.revoke_execution(EXEC) == 1
    with pytest.raises(DispatchRevoked):
        await asyncio.wait_for(task, 2)
    with pytest.raises(DispatchRevoked):
        await d.complete(req())  # revoked executions stay refused
    other = "22222222-2222-4222-8222-222222222222"
    assert d.revoke_execution(other) == 0  # nothing in flight


async def test_revoking_one_execution_leaves_another_running() -> None:
    gate = asyncio.Event()
    started = asyncio.Event()

    async def handler(_r: httpx.Request) -> httpx.Response:
        started.set()
        await gate.wait()
        return ok("still served")

    d = dispatcher(handler)
    task = asyncio.ensure_future(d.complete(req()))
    await asyncio.wait_for(started.wait(), 2)
    assert d.revoke_execution("33333333-3333-4333-8333-333333333333") == 0
    gate.set()
    assert (await asyncio.wait_for(task, 2)).content == "still served"


async def test_a_caller_cancel_is_not_reported_as_a_revocation() -> None:
    started = asyncio.Event()

    async def handler(_r: httpx.Request) -> httpx.Response:
        started.set()
        await asyncio.sleep(30)
        return ok()

    task = asyncio.ensure_future(dispatcher(handler).complete(req()))
    await asyncio.wait_for(started.wait(), 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


# -- configuration (backend only, fail closed) ---------------------------------------------------


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"base_url": "ftp://127.0.0.1:8765"}, "url_scheme_or_host_invalid"),
        ({"base_url": "http://"}, "url_scheme_or_host_invalid"),
        (
            {"base_url": "http://u:p@127.0.0.1:8765"},
            "url_must_not_carry_credentials_query_or_fragment",
        ),
        (
            {"base_url": "http://127.0.0.1:8765?x=1"},
            "url_must_not_carry_credentials_query_or_fragment",
        ),
        ({"base_url": "http://127.0.0.1:8765/other"}, "url_path_must_be_empty"),
        ({"base_url": "http://127.0.0.1:99999"}, "url_port_invalid"),
        ({"base_url": "http://host.docker.internal:8765"}, "non_loopback_proxy_not_allowed"),
        ({"base_url": "http://10.0.0.5:8765"}, "non_loopback_proxy_not_allowed"),
        ({"provider_id": " "}, "provider_id_required"),
        ({"timeout_seconds": 0}, "timeout_out_of_range"),
        ({"timeout_seconds": 56}, "timeout_out_of_range"),
        ({"max_response_bytes": 0}, "response_limit_out_of_range"),
        ({"max_response_bytes": 2 * 1024 * 1024}, "response_limit_out_of_range"),
        ({"max_retries": 3}, "retries_out_of_range"),
        ({"max_retries": -1}, "retries_out_of_range"),
    ],
)
def test_an_unacceptable_configuration_is_refused(over: dict[str, Any], reason: str) -> None:
    with pytest.raises(DispatcherConfigError) as exc:
        cfg(**over)
    assert str(exc.value) == reason


def test_a_non_loopback_proxy_needs_an_explicit_operator_opt_in() -> None:
    c = cfg(base_url="http://host.docker.internal:8765", allow_non_loopback=True)
    assert c.endpoint == "http://host.docker.internal:8765/complete"
    assert cfg(base_url="http://localhost:8765/").endpoint == "http://localhost:8765/complete"


def test_settings_build_the_dispatcher_and_nothing_is_dispatched_when_unset() -> None:
    assert dispatcher_from_settings(Settings(_env_file=None)) is None
    built = dispatcher_from_settings(
        Settings(_env_file=None, llm_proxy_url=URL, llm_proxy_provider_id=GRANT.provider_id)
    )
    assert built is not None and built.config.endpoint == URL + "/complete"
    with pytest.raises(DispatcherConfigError):  # a URL without a provider id is not usable
        dispatcher_from_settings(Settings(_env_file=None, llm_proxy_url=URL))
    assert Settings(_env_file=None, llm_proxy_url=URL).safe_summary()["llm_proxy_configured"]


def test_only_the_real_launch_llm_lifecycle_constructs_the_dispatcher() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent / "app"
    users = [
        p.relative_to(root).as_posix()
        for p in root.rglob("*.py")
        if "claude_proxy_dispatcher" in p.read_text(encoding="utf-8")
        and p.name != "claude_proxy_dispatcher.py"
    ]
    assert users == ["services/real_launch/llm_broker.py"]  # the one production construction site
