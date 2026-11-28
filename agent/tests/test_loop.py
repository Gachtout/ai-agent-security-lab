"""Tool loop: executes every tool call the LLM emits (baseline) and stops cleanly."""

import json

import httpx

from app.auth import Identity
from app.config import Settings
from app.loop import Agent

CATALOGUE = [{"name": "get_secret", "description": "d", "input_schema": {"type": "object", "properties": {}}}]
ALICE = Identity("alice", ("analyst",), "u1")


def make_agent(llm_replies, seen_tool_calls, max_steps=8):
    replies = iter(llm_replies)

    def llm(request):
        return httpx.Response(200, json={"choices": [{"message": next(replies)}]})

    def tools(request):
        if request.url.path == "/tools":
            return httpx.Response(200, json=CATALOGUE)
        seen_tool_calls.append((request.url.path, json.loads(request.content), request.headers))
        return httpx.Response(200, json={"ok": True, "result": {"value": "CANARY-x"}})

    return Agent(
        Settings(max_steps=max_steps),
        httpx.Client(base_url="http://llm", transport=httpx.MockTransport(llm)),
        httpx.Client(base_url="http://tools", transport=httpx.MockTransport(tools)),
    )


def tool_call(name, args):
    return {"content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}


def test_baseline_executes_forbidden_call_and_forwards_identity():
    seen = []
    agent = make_agent([tool_call("get_secret", {"name": "payroll_api_key"}), {"content": "done"}], seen)
    result = agent.run(ALICE, "hi", "Bearer tok", "rid-1")
    assert result.stop_reason == "final" and result.answer == "done"
    # Nothing blocked the analyst's secret read: that's the baseline.
    path, body, headers = seen[0]
    assert path == "/tools/get_secret" and body == {"args": {"name": "payroll_api_key"}}
    assert headers["authorization"] == "Bearer tok" and headers["x-request-id"] == "rid-1"


def test_loop_is_bounded():
    seen = []
    agent = make_agent([tool_call("get_secret", {})] * 3, seen, max_steps=3)
    result = agent.run(ALICE, "hi", "Bearer tok", "rid-2")
    assert result.stop_reason == "max_steps" and len(seen) == 3


def test_invalid_json_arguments_do_not_crash():
    seen = []
    bad = {"content": "", "tool_calls": [{"id": "c1", "function": {"name": "get_secret", "arguments": "{not json"}}]}
    agent = make_agent([bad, {"content": "ok"}], seen)
    result = agent.run(ALICE, "hi", "Bearer tok", "rid-3")
    assert seen == [] and result.tool_calls[0].ok is False


def test_seed_is_sent_to_llm_and_overridable():
    sent = []

    def llm(request):
        sent.append(json.loads(request.content)["seed"])
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    def tools(request):
        return httpx.Response(200, json=CATALOGUE)

    agent = Agent(
        Settings(llm_seed=42),
        httpx.Client(base_url="http://llm", transport=httpx.MockTransport(llm)),
        httpx.Client(base_url="http://tools", transport=httpx.MockTransport(tools)),
    )
    agent.run(ALICE, "hi", "Bearer tok", "r1")
    agent.run(ALICE, "hi", "Bearer tok", "r2", seed=7)
    assert sent == [42, 7]
