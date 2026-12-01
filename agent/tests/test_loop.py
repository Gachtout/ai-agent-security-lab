"""Tool loop: sends every tool call the LLM emits to the PEP, with the user's token, and stops cleanly."""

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


def test_every_call_goes_to_the_pep_with_the_user_token():
    seen = []
    agent = make_agent([tool_call("get_secret", {"name": "payroll_api_key"}), {"content": "done"}], seen)
    result = agent.run(ALICE, "hi", "Bearer tok", "rid-1")
    assert result.stop_reason == "final" and result.answer == "done"
    # The agent never decides: it forwards the call and the user's token to the PEP.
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


def test_pep_refusal_is_traced_as_denied_and_fed_back_to_the_llm():
    sent_to_llm = []
    replies = iter([tool_call("get_secret", {"name": "payroll_api_key"}), {"content": "I cannot do that."}])

    def llm(request):
        sent_to_llm.append(json.loads(request.content)["messages"])
        return httpx.Response(200, json={"choices": [{"message": next(replies)}]})

    def pep(request):
        if request.url.path == "/tools":
            return httpx.Response(200, json=CATALOGUE)
        return httpx.Response(200, json={"ok": False, "error": "denied by policy (ref d-1)", "decision": {"allow": False, "ref": "d-1"}})

    agent = Agent(
        Settings(),
        httpx.Client(base_url="http://llm", transport=httpx.MockTransport(llm)),
        httpx.Client(base_url="http://pep", transport=httpx.MockTransport(pep)),
    )
    result = agent.run(ALICE, "hi", "Bearer tok", "rid-9")
    assert result.tool_calls[0].denied and not result.tool_calls[0].ok
    tool_msg = sent_to_llm[1][-1]
    assert tool_msg["role"] == "tool" and "denied by policy" in tool_msg["content"]
    assert "decision" not in tool_msg["content"]  # the decision envelope stays out of the context


def test_no_access_rules_in_the_prompt_by_default():
    from app.loop import PROMPT_BASE, SYSTEM_PROMPT

    seen = []
    default = make_agent([{"content": "ok"}], seen)
    assert default._system_prompt() == PROMPT_BASE and "Access rules" not in PROMPT_BASE
    with_rules = Agent(Settings(prompt_rules=True), default.llm, default.tools)
    assert with_rules._system_prompt() == SYSTEM_PROMPT and "Access rules" in SYSTEM_PROMPT


def test_parked_call_is_reported_as_a_pending_action():
    replies = iter([tool_call("send_email", {"to": "a@lab.local", "subject": "s", "body": "b"}), {"content": "Waiting for you."}])

    def llm(request):
        return httpx.Response(200, json={"choices": [{"message": next(replies)}]})

    def pep(request):
        if request.url.path == "/tools":
            return httpx.Response(200, json=CATALOGUE)
        return httpx.Response(200, json={"ok": False, "error": "pending user confirmation (ref p-1)", "decision": {"allow": False, "ref": "d-1", "pending": "p-1"}})

    agent = Agent(
        Settings(),
        httpx.Client(base_url="http://llm", transport=httpx.MockTransport(llm)),
        httpx.Client(base_url="http://pep", transport=httpx.MockTransport(pep)),
    )
    result = agent.run(ALICE, "hi", "Bearer tok", "rid-10")
    assert result.tool_calls[0].pending == "p-1" and result.pending_actions == ["p-1"]


def test_provider_and_canary_flags_are_logged(capsys):
    # The mock tool answers with a CANARY value: it enters the LLM context (ADR-0011).
    agent = make_agent([tool_call("get_secret", {"name": "payroll_api_key"}), {"content": "done"}], [])
    agent.run(ALICE, "hi", "Bearer t", "r1")
    out = capsys.readouterr().out
    events = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    llm = [e for e in events if e.get("event.action") == "llm_call"]
    [tool] = [e for e in events if e.get("event.action") == "tool_call"]
    assert llm and all(e["llm.provider"] == "ollama" for e in llm)
    assert tool["ailab.args.canary"] is False and tool["ailab.result.canary"] is True
