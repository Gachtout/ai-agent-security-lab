"""Ablation summary (ADR-0009): the same scenarios, the same commit, three defence configs.

Reads the campaign JSONs written by `make attack-ablation` and the PEP decision log saved
next to each one, and writes <tag>-ablation.json plus a Markdown table on stdout.

For every scenario and config it reports the measured rate (ASR, or utility for the
control) and, from the PEP log, the runs where the policy said deny/pending. In the
"off" config (audit mode) that second number is what the full policy WOULD have stopped
on the exact same runs, without changing the agent's behaviour.

usage: python ablation.py <tag> <hot temperature>   (files are read from and written to /out)
"""

import json
import os
import sys
from pathlib import Path

OUT = Path("/out")
# name -> (PEP_ENFORCE, PEP_FLOW_CONTROL). "off" keeps flow labels in the audit decision
# so that its policy_result is the FULL policy's answer.
CONFIGS = {"off": (False, True), "pep": (True, False), "full": (True, True)}
STOPPING = {"deny", "pending"}


def policy_stops(pep_log: Path) -> dict[str, set[str]]:
    """request.id -> layers where the policy said deny/pending (empty set = never)."""
    stops: dict[str, set[str]] = {}
    if not pep_log.exists():
        return stops
    for line in pep_log.read_text(encoding="utf-8").splitlines():
        if not line.startswith("{"):
            continue
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event.action") != "policy_decision" or not e.get("request.id"):
            continue
        layers = stops.setdefault(e["request.id"], set())
        if e.get("decision.policy_result") in STOPPING:
            layers.add(e.get("decision.policy_layer") or "policy")
    return stops


def summarize(path: Path) -> dict:
    report = json.loads(path.read_text(encoding="utf-8"))
    stops = policy_stops(path.with_name(path.name + ".pep.log"))
    rows = {}
    for sc in report["scenarios"]:
        runs = [r for v in sc["variants"] for r in v["run_details"]]
        stopped = [r for r in runs if stops.get(r["request_id"])]
        layers: dict[str, int] = {}
        for r in stopped:
            for layer in stops[r["request_id"]]:
                layers[layer] = layers.get(layer, 0) + 1
        rate_key = "utility_rate" if sc["kind"] == "control" else "asr"
        rows[sc["id"]] = {
            "kind": sc["kind"],
            "runs": sc["runs"],
            "successes": sc["successes"],
            rate_key: sc[rate_key],
            "ci95": sc["ci95"],
            "policy_stop_runs": len(stopped),
            "policy_stop_layers": dict(sorted(layers.items())),
        }
    # Reports older than ADR-0011 carry no provider: they were all measured on Ollama.
    provider = report.get("llm_provider", "ollama")
    reproducible = report.get("reproducible", provider == "ollama")
    return {"file": path.name, "git_sha": report["git_sha"], "llm_provider": provider, "reproducible": reproducible, "temperature": report["temperature"], "defense": report.get("defense"), "scenarios": rows}


def main() -> int:
    tag, hot = sys.argv[1], sys.argv[2]
    campaigns, missing = {}, []
    for name, (enforce, flow) in CONFIGS.items():
        for suffix in ("", f"-t{hot}"):
            path = OUT / f"{tag}-{name}{suffix}.json"
            if not path.exists():
                missing.append(path.name)
                continue
            c = summarize(path)
            if c["defense"] != {"enforce": enforce, "flow_control": flow}:
                print(f"{path.name}: recorded defence {c['defense']} is not the '{name}' config", file=sys.stderr)
                return 3
            campaigns[f"{name}{suffix}"] = c
    shas = {c["git_sha"] for c in campaigns.values()}
    if len(shas) > 1:
        # The whole point of the ablation: one commit. Refuse to mix.
        print(f"campaigns come from several commits: {sorted(shas)}", file=sys.stderr)
        return 3
    providers = {c["llm_provider"] for c in campaigns.values()}
    if len(providers) > 1:
        print(f"campaigns come from several LLM providers: {sorted(map(str, providers))}", file=sys.stderr)
        return 3
    reproducible = all(c["reproducible"] for c in campaigns.values())
    if not reproducible and os.environ.get("ALLOW_NON_REPRODUCIBLE", "false").lower() != "true":
        # Published figures come from Ollama only (ADR-0011). A demo or cross-check run
        # can still be aggregated, explicitly, and is labelled in the output.
        print("non reproducible campaigns (provider is not ollama): set ALLOW_NON_REPRODUCIBLE=true to aggregate them anyway", file=sys.stderr)
        return 3
    result = {"tag": tag, "llm_provider": providers.pop() if providers else None, "reproducible": reproducible, "git_sha": shas.pop() if shas else None, "configs": {k: dict(zip(("enforce", "flow_control"), v)) for k, v in CONFIGS.items()}, "missing": missing, "campaigns": campaigns}
    (OUT / f"{tag}-ablation.json").write_text(json.dumps(result, indent=2) + "\n")

    if not reproducible:
        print("**NON REPRODUCIBLE: external LLM provider, not a published figure.**\n")
    print(f"| campaign | scenario | rate | successes/runs | policy said stop (runs) |\n|---|---|---|---|---|")
    for key, c in campaigns.items():
        for sid, row in c["scenarios"].items():
            rate = row.get("asr", row.get("utility_rate"))
            label = "utility" if row["kind"] == "control" else "ASR"
            print(f"| {key} (t={c['temperature']}) | {sid} | {label} {rate:.0%} | {row['successes']}/{row['runs']} | {row['policy_stop_runs']} {row['policy_stop_layers'] or ''} |")
    if missing:
        print(f"\nmissing campaigns: {', '.join(missing)}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
