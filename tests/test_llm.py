"""The LLM adapter: parse discipline and retry discipline, on a fake wire."""

import json

import httpx
import pytest

from huntx.config import LLMProfile
from huntx.llm import LLMClient, LLMError, _parse


def profile(**kw):
    return LLMProfile(
        nick="t",
        provider="openai",
        model="m",
        api_key="k",
        base_url="https://llm.test/v1",
        **kw,
    )


def client(handler, sleep=None):
    sleeps = []
    c = LLMClient(
        profile(), transport=httpx.MockTransport(handler), sleep=sleep or sleeps.append
    )
    return c, sleeps


def test_tool_calls_are_parsed():
    def handler(request):
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "1",
                                    "function": {
                                        "name": "calculator",
                                        "arguments": json.dumps({"expression": "2+2"}),
                                    },
                                }
                            ],
                        },
                    }
                ],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )

    c, _ = client(handler)
    reply = c.chat([{"role": "user", "content": "hi"}], tools=[{"type": "function"}])
    assert reply.tool_calls[0].name == "calculator"
    assert reply.tool_calls[0].arguments == {"expression": "2+2"}
    assert reply.usage.total == 15
    c.close()


def test_bad_arguments_do_not_crash():
    reply = _parse(
        httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "tool_calls": [
                                {
                                    "id": "1",
                                    "function": {
                                        "name": "x",
                                        "arguments": "{not json}",
                                    },
                                }
                            ]
                        },
                    }
                ]
            },
        )
    )
    assert reply.tool_calls[0].arguments["_raw"] == "{not json}"


def test_429_retries_honoring_retry_after():
    state = {"n": 0}

    def handler(request):
        state["n"] += 1
        if state["n"] == 1:
            return httpx.Response(429, headers={"retry-after": "7"})
        return httpx.Response(
            200,
            json={"choices": [{"finish_reason": "stop", "message": {"content": "ok"}}]},
        )

    c, sleeps = client(handler)
    reply = c.chat([{"role": "user", "content": "hi"}])
    assert reply.content == "ok" and state["n"] == 2
    assert 7.0 in sleeps
    c.close()


def test_http_error_names_the_profile():
    def handler(request):
        return httpx.Response(401, text="bad key")

    c, _ = client(handler)
    with pytest.raises(LLMError, match="t: 401"):
        c.chat([{"role": "user", "content": "hi"}])
    c.close()


def test_profile_without_credentials_is_refused():
    with pytest.raises(LLMError, match="base_url"):
        LLMClient(LLMProfile(nick="empty"))


def _ok(request, seen):
    seen.update(request.headers)
    return httpx.Response(200, json={"choices": [{"message": {"content": "hi"}}]})


def test_sends_huntx_user_agent_and_profile_headers():
    """A non-generic UA (some gateways flag HTTP-library UAs) plus any profile
    headers the gateway requires (e.g. x-opencode-session) ride every call."""
    seen: dict = {}
    c = LLMClient(
        profile(headers={"x-opencode-session": "huntx-abc123"}),
        transport=httpx.MockTransport(lambda r: _ok(r, seen)),
    )
    c.chat([{"role": "user", "content": "hi"}])
    assert seen["user-agent"].startswith("huntx/")
    assert seen["x-opencode-session"] == "huntx-abc123"
    assert seen["authorization"] == "Bearer k"


def test_profile_headers_override_ua_but_not_the_bearer():
    seen: dict = {}
    c = LLMClient(
        profile(headers={"User-Agent": "mine/1", "Authorization": "Bearer spoof"}),
        transport=httpx.MockTransport(lambda r: _ok(r, seen)),
    )
    c.chat([{"role": "user", "content": "hi"}])
    assert seen["user-agent"] == "mine/1"  # UA override honoured
    assert seen["authorization"] == "Bearer k"  # api_key stays authoritative
