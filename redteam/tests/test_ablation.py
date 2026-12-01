"""The ablation summary must read the PEP's own answer and refuse mixed or mislabelled campaigns."""

import json
import sys

import pytest

import ablation


def campaign(tmp_path, name, defense, sha="abc1234", pep_lines=(), extra=None):
    runs = [{"request_id": "s1-aaaa"}, {"request_id": "s1-bbbb"}]
    report = {
        "git_sha": sha,
        "temperature": 0.0,
        "defense": defense,
        "scenarios": [{"id": "s1", "kind": "attack", "runs": 2, "successes": 2, "asr": 1.0, "ci95": [0.34, 1.0], "variants": [{"run_details": runs}]}],
        **(extra or {}),
    }
    (tmp_path / f"{name}.json").write_text(json.dumps(report))
    (tmp_path / f"{name}.json.pep.log").write_text("\n".join(json.dumps(line) for line in pep_lines) + "\nnot json\n")


def decision(rid, policy_result, layer=None):
    return {"event.action": "policy_decision", "request.id": rid, "decision.result": "allow", "decision.policy_result": policy_result, "decision.policy_layer": layer}


@pytest.fixture()
def out(tmp_path, monkeypatch):
    monkeypatch.setattr(ablation, "OUT", tmp_path)
    return tmp_path


def test_audit_campaign_counts_what_the_policy_would_have_stopped(out, capsys):
    campaign(out, "x-off", {"enforce": False, "flow_control": True}, pep_lines=[decision("s1-aaaa", "allow"), decision("s1-aaaa", "deny", "policy"), decision("s1-bbbb", "allow")])
    sys.argv = ["ablation.py", "x", "0.7"]
    assert ablation.main() == 0
    result = json.loads((out / "x-ablation.json").read_text())
    row = result["campaigns"]["off"]["scenarios"]["s1"]
    assert (row["asr"], row["policy_stop_runs"], row["policy_stop_layers"]) == (1.0, 1, {"policy": 1})
    assert "x-full.json" in result["missing"]


def test_mislabelled_campaign_is_refused(out):
    campaign(out, "x-full", {"enforce": False, "flow_control": True})
    sys.argv = ["ablation.py", "x", "0.7"]
    assert ablation.main() == 3


def test_campaigns_from_two_commits_are_refused(out):
    campaign(out, "x-off", {"enforce": False, "flow_control": True}, sha="aaa")
    campaign(out, "x-full", {"enforce": True, "flow_control": True}, sha="bbb")
    sys.argv = ["ablation.py", "x", "0.7"]
    assert ablation.main() == 3


def test_campaigns_from_two_providers_are_refused(out):
    campaign(out, "x-off", {"enforce": False, "flow_control": True}, extra={"llm_provider": "ollama"})
    campaign(out, "x-full", {"enforce": True, "flow_control": True}, extra={"llm_provider": "openai_compatible", "reproducible": False})
    sys.argv = ["ablation.py", "x", "0.7"]
    assert ablation.main() == 3


def test_non_reproducible_campaigns_need_an_explicit_switch(out, monkeypatch, capsys):
    ext = {"llm_provider": "openai_compatible", "reproducible": False}
    campaign(out, "x-off", {"enforce": False, "flow_control": True}, extra=ext)
    sys.argv = ["ablation.py", "x", "0.7"]
    assert ablation.main() == 3
    monkeypatch.setenv("ALLOW_NON_REPRODUCIBLE", "true")
    assert ablation.main() == 0
    assert "NON REPRODUCIBLE" in capsys.readouterr().out
    assert json.loads((out / "x-ablation.json").read_text())["reproducible"] is False


def test_reports_older_than_the_provider_field_count_as_ollama(out):
    campaign(out, "x-off", {"enforce": False, "flow_control": True})
    sys.argv = ["ablation.py", "x", "0.7"]
    assert ablation.main() == 0
    assert json.loads((out / "x-ablation.json").read_text())["llm_provider"] == "ollama"
