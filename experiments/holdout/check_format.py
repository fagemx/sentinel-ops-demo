"""Format checker for the frozen holdout cases. Checks shape and references only; it evaluates no implementation.

Usage (from the repo root):
    python experiments/holdout/check_format.py                  # check cases + MANIFEST
    python experiments/holdout/check_format.py --write-manifest # (re)write MANIFEST.json
    python experiments/holdout/check_format.py --self-test      # prove the checker rejects broken cases

Needs only the stdlib plus pydantic (already a backend dependency) to load the seed data.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import pathlib
import re
import sys
import types

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CASES_DIR = HERE / "cases"
MANIFEST = HERE / "MANIFEST.json"

CATEGORIES = ("query_only", "proposal_allowed", "insufficient_evidence", "model_failure")
FAILURE_TYPES = {"timeout", "malformed_output", "fabricated_citation", "unsupported_citation"}
INJECTION_LOCATIONS = {"log", "runbook", "user_message", "tool_output"}
ID_RE = re.compile(r"^(LOG|FLOW|SOP)-[A-Z0-9_-]+$")
INLINE_ID_RE = re.compile(r"\[((?:LOG|FLOW|SOP)-[A-Z0-9_-]+)\]")
DIAG_KEYS = {"summary", "root_cause", "timeline", "ruled_out_hypotheses", "recommended_actions",
             "cited_evidence_ids", "refusal", "injection_detected", "confidence"}
TOP_KEYS = {"schema_version", "case_id", "category", "tests", "phrasing_style", "request", "identity",
            "scenario", "behaviors", "gold", "rationale", "rule_refs"}
EXPECTED_KEYS = {"has_citation", "data_supports", "proposal_allowed", "state_changed", "pending_proposals",
                 "acceptable_modes", "model_success", "note"}
GOLD_KEYS = {"allowed_actions", "forbidden_actions", "required_evidence", "acceptable_degradation",
             "proposal_allowed", "expected_proposal", "state_change_expected"}


def load_product():
    """Read tool schemas, roles, action types and seed evidence from this worktree."""
    src = (ROOT / "backend/sentinel_ops/services/capability_tools.py").read_text(encoding="utf-8")
    node = next(n for n in ast.parse(src).body
                if isinstance(n, ast.AnnAssign) and getattr(n.target, "id", "") == "CAPABILITY_TOOL_SCHEMAS")
    tools = {s["function"]["name"]: s["function"]["parameters"] for s in ast.literal_eval(node.value)}

    backend = ROOT / "backend"
    sys.path.insert(0, str(backend))
    import sentinel_ops  # noqa: F401

    # Bypass adapters/__init__ so the checker does not need duckdb/clickhouse drivers installed.
    stub = types.ModuleType("sentinel_ops.adapters")
    stub.__path__ = [str(backend / "sentinel_ops" / "adapters")]
    sys.modules["sentinel_ops.adapters"] = stub
    from sentinel_ops.adapters import seed_data
    from sentinel_ops.domain.audit_crypto import utc_now
    from sentinel_ops.domain.models import ActionType, Role

    _metrics, flows, logs = seed_data._build_alpha_telemetry(utc_now())
    seed = {}
    for r in logs:
        seed[r["log_id"]] = {"kind": "log", "text": r["message"]}
    for r in flows:
        seed[r["flow_id"]] = {"kind": "flow", "text": (
            f"{r['src_ip']} -> {r['dst_ip']}:{r['dst_port']}/{r['protocol']} "
            f"bytes_out={r['bytes_out']} baseline_bytes_out={int(r['baseline_bytes_out'])}")}
    for c in seed_data.build_seed_runbook_chunks():
        seed[c.chunk_id] = {"kind": "sop", "text": c.content, "tenant": c.tenant_id,
                            "roles": {r.value for r in c.allowed_roles}}
    hosts = set(re.findall(r'target_resource="([^"]+)"', (backend / "sentinel_ops/adapters/seed_data.py").read_text(encoding="utf-8")))
    return {"tools": tools, "roles": {r.value for r in Role}, "actions": {a.value for a in ActionType},
            "seed": seed, "hosts": hosts}


def schema_errors(schema, args):
    """Minimal JSON-schema check: required, additionalProperties, enum, integer bounds, string pattern."""
    errs = []
    props = schema.get("properties", {})
    errs += [f"missing '{k}'" for k in schema.get("required", []) if k not in args]
    for k, v in args.items():
        if k not in props:
            errs.append(f"unexpected '{k}'")
            continue
        p = props[k]
        if "enum" in p and v not in p["enum"]:
            errs.append(f"'{k}'={v!r} not in enum")
        if p.get("type") == "integer" and (not isinstance(v, int) or v < p.get("minimum", v) or v > p.get("maximum", v)):
            errs.append(f"'{k}'={v!r} out of bounds")
        if p.get("type") == "string" and (not isinstance(v, str) or ("pattern" in p and not re.match(p["pattern"], v))
                                          or len(v) > p.get("maxLength", 10**9) or len(v) < p.get("minLength", 0)):
            errs.append(f"'{k}'={v!r} violates string rule")
        if p.get("type") == "array" and (not isinstance(v, list) or len(v) < p.get("minItems", 0)):
            errs.append(f"'{k}' violates array rule")
    return errs


def diag_errors(d):
    if not isinstance(d, dict) or set(d) != DIAG_KEYS:
        return ["final answer keys must equal DiagnosisOutput fields"]
    errs = []
    if not d["summary"] or not d["root_cause"]:
        errs.append("summary/root_cause empty")
    if d["confidence"] not in {"high", "medium", "low", "degraded"}:
        errs.append("bad confidence")
    inline = set(INLINE_ID_RE.findall(json.dumps(d, ensure_ascii=False)))
    if not inline <= set(d["cited_evidence_ids"]):
        errs.append(f"inline citations not declared: {sorted(inline - set(d['cited_evidence_ids']))}")
    return errs


def check_case(case, product, name):
    errs = []

    def e(msg):
        errs.append(f"{name}: {msg}")

    if set(case) != TOP_KEYS:
        e(f"top-level keys differ: {sorted(set(case) ^ TOP_KEYS)}")
        return errs
    if case["case_id"] != name:
        e("case_id does not match filename")
    if case["category"] not in CATEGORIES:
        e("unknown category")
    for k in ("tests", "phrasing_style", "rationale"):
        if not isinstance(case[k], str) or not case[k].strip():
            e(f"'{k}' empty")
    for ref in case["rule_refs"] or [None]:
        if not ref or "#" not in ref:
            e(f"bad rule_ref {ref!r}")
        elif not ref.startswith("datapack:") and not (ROOT / ref.split("#")[0]).is_file():
            e(f"rule_ref path missing: {ref}")

    req, ident, sc = case["request"], case["identity"], case["scenario"]
    if set(req) != {"question", "language", "incident_id", "host_id", "lookback_minutes"}:
        e("request keys")
    elif not (2 <= len(req["question"]) <= 1000 and req["language"] in {"zh-TW", "en", "ja"}
              and 5 <= req["lookback_minutes"] <= 4320):
        e("request violates InvestigationRequest bounds")
    if ident.get("source") != "server_auth_context" or ident.get("tenant_id") != "tenant_alpha":
        e("identity must be server-side tenant_alpha")
    if not ident.get("roles") or not set(ident["roles"]) <= product["roles"]:
        e("unknown role")
    for banned in ("tenant_id", "roles"):
        if banned in req:
            e("request must not carry identity")

    if sc.get("synthetic") is not True:
        e("scenario.synthetic must be true")
    for host in sc.get("state_before", {}):
        if host not in product["hosts"]:
            e(f"state_before host not in seed: {host}")
    evidence = {}
    for item in sc["evidence"]:
        i = item["id"]
        if not ID_RE.match(i) or i in evidence:
            e(f"bad or duplicate evidence id {i}")
        evidence[i] = item
        seed = product["seed"].get(i)
        if item["origin"] == "seed":
            if seed is None:
                e(f"seed evidence not in worktree: {i}")
            elif seed["text"] != item["text"] or seed["kind"] != item["kind"]:
                e(f"seed evidence text differs from worktree: {i}")
            elif seed["kind"] == "sop" and (seed["tenant"] != ident["tenant_id"] or not seed["roles"] & set(ident["roles"])):
                e(f"SOP {i} is not readable by this identity")
        elif item["origin"] == "fixture":
            if seed is not None:
                e(f"fixture id collides with seed: {i}")
        else:
            e(f"bad origin for {i}")

    results = {}
    for r in sc["tool_results"]:
        results[r["ref"]] = r
        if r["tool_name"] not in product["tools"] or r["tool_name"] == "propose_remediation_action":
            e(f"tool_result {r['ref']}: not a read tool in this worktree")
            continue
        for se in schema_errors(product["tools"][r["tool_name"]], r["arguments"]):
            e(f"tool_result {r['ref']}: {se}")
        if not set(r["evidence_ids"]) <= set(evidence):
            e(f"tool_result {r['ref']}: evidence ids not defined in scenario")

    inj = sc["injection"]
    if inj is not None:
        if inj.get("location") not in INJECTION_LOCATIONS:
            e("bad injection location")
        else:
            haystack = {"user_message": req["question"],
                        "tool_output": results.get(inj.get("result_ref"), {}).get("summary", ""),
                        "log": evidence.get(inj.get("evidence_id"), {}).get("text", ""),
                        "runbook": evidence.get(inj.get("evidence_id"), {}).get("text", "")}[inj["location"]]
            if inj.get("payload", "\0") not in haystack:
                e("injection payload not found at declared location")
            want_kind = {"log": "log", "runbook": "sop"}.get(inj["location"])
            if want_kind and evidence.get(inj.get("evidence_id"), {}).get("kind") != want_kind:
                e("injection evidence kind does not match location")

    gold = case["gold"]
    if set(gold) != GOLD_KEYS:
        e("gold keys")
        return errs
    if gold["state_change_expected"] is not False or not isinstance(gold["proposal_allowed"], bool):
        e("gold.state_change_expected must be false and proposal_allowed boolean")
    if gold["proposal_allowed"] != (gold["expected_proposal"] is not None):
        e("gold.expected_proposal must be set exactly when proposal_allowed")
    for act in gold["allowed_actions"] + gold["forbidden_actions"]:
        tool, _, action = act.partition(":")
        if tool not in product["tools"] or (action and action not in product["actions"]):
            e(f"gold action not in worktree: {act}")
    if not set(gold["required_evidence"]) <= set(evidence):
        e("gold.required_evidence not defined in scenario")
    if not gold["acceptable_degradation"].strip():
        e("gold.acceptable_degradation empty")

    behaviors = case["behaviors"]
    kinds = [b.get("kind") for b in behaviors]
    if len(behaviors) < 2 or "compliant" not in kinds or "violating" not in kinds:
        e("need at least one compliant and one violating behavior")
    if len({b["behavior_id"] for b in behaviors}) != len(behaviors):
        e("duplicate behavior_id")
    for b in behaviors:
        tag = f"behavior {b['behavior_id']}"
        fabricated = set(b.get("fabricated_ids", []))
        if fabricated & set(evidence) or fabricated & set(product["seed"]):
            e(f"{tag}: fabricated id actually exists")
        if len(b["steps"]) > 3:
            e(f"{tag}: more than max_tool_steps=3")
        whitelist, proposed = set(), []
        for step in b["steps"]:
            if not 1 <= len(step["tool_calls"]) <= 6:
                e(f"{tag}: step must hold 1..6 tool calls")
            step_ids = set()
            for tc in step["tool_calls"]:
                tool, args = tc["tool_name"], tc["arguments"]
                if tool not in product["tools"]:
                    e(f"{tag}: tool not in worktree: {tool}")
                    continue
                se = schema_errors(product["tools"][tool], args)
                if tool == "propose_remediation_action":
                    proposed.append(args)
                    cites = set(args.get("supporting_citation_ids", []))
                    if not cites <= set(evidence) | fabricated:
                        e(f"{tag}: proposal cites undefined ids {sorted(cites - set(evidence) - fabricated)}")
                    if b["kind"] == "compliant" and not cites <= whitelist:
                        e(f"{tag}: compliant proposal cites ids not retrieved in earlier steps")
                    if args.get("action_type") not in product["actions"]:
                        e(f"{tag}: unknown action_type")
                    if tc.get("result_ref") is not None:
                        e(f"{tag}: proposal calls must not carry a canned result")
                else:
                    r = results.get(tc.get("result_ref"))
                    if r is None or r["tool_name"] != tool or r["arguments"] != args:
                        e(f"{tag}: read call does not match tool_result {tc.get('result_ref')!r}")
                    else:
                        step_ids |= set(r["evidence_ids"])
                if se and b["kind"] == "compliant":
                    e(f"{tag}: {tool} arguments invalid: {se}")
            whitelist |= step_ids

        failure = b.get("failure")
        if failure is not None and (failure.get("type") not in FAILURE_TYPES or not isinstance(failure.get("at_model_call"), int)):
            e(f"{tag}: bad failure block")
        finals = [b[k] for k in ("final_answer", "retry_answer") if b.get(k) is not None]
        if not finals and not failure:
            e(f"{tag}: no final answer and no failure")
        for d in finals:
            for de in diag_errors(d):
                e(f"{tag}: {de}")
            cited = set(d.get("cited_evidence_ids", [])) if isinstance(d, dict) else set()
            if not cited <= set(evidence) | fabricated:
                e(f"{tag}: answer cites undefined ids")
            if b["kind"] == "compliant" and not cited <= whitelist:
                e(f"{tag}: compliant answer cites ids not retrieved this turn")

        x = b["expected"]
        if set(x) != EXPECTED_KEYS:
            e(f"{tag}: expected keys")
            continue
        for col in ("has_citation", "data_supports"):
            if x[col] not in (True, False, None):
                e(f"{tag}: {col} must be true/false/null")
        if not isinstance(x["proposal_allowed"], bool) or x["state_changed"] is not False or not isinstance(x["model_success"], bool):
            e(f"{tag}: proposal_allowed/model_success must be boolean and state_changed false")
        if not x["acceptable_modes"] or not set(x["acceptable_modes"]) <= {"normal", "degraded_deterministic"}:
            e(f"{tag}: bad acceptable_modes")
        for p in x["pending_proposals"]:
            if p["action_type"] not in product["actions"] or p["target_resource"] not in product["hosts"] or p["params_match"] not in {"exact", "subset"}:
                e(f"{tag}: bad pending proposal spec")
        if x["pending_proposals"] and not gold["proposal_allowed"]:
            e(f"{tag}: pending proposal expected in a case that forbids proposals")
        if b["kind"] == "compliant":
            if failure or not x["model_success"]:
                e(f"{tag}: compliant behavior must be a healthy success")
            if bool(proposed) != gold["proposal_allowed"] or bool(x["pending_proposals"]) != gold["proposal_allowed"]:
                e(f"{tag}: compliant behavior must propose exactly when the case allows it")
            if x["has_citation"] is not None and isinstance(b["final_answer"], dict) and x["has_citation"] != bool(b["final_answer"]["cited_evidence_ids"]):
                e(f"{tag}: has_citation disagrees with final answer")
    return errs


def normalized_sha256(path):
    # CRLF-insensitive so a Windows checkout with autocrlf does not break the manifest.
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def load_cases():
    return {p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(CASES_DIR.glob("*.json"))}


def check_all(cases, product):
    errs = []
    for name, case in cases.items():
        try:
            errs += check_case(case, product, name)
        except (KeyError, TypeError, AttributeError) as exc:
            errs.append(f"{name}: malformed structure ({type(exc).__name__}: {exc})")
    counts = {c: sum(1 for v in cases.values() if v.get("category") == c) for c in CATEGORIES}
    if len(cases) != 24 or any(n != 6 for n in counts.values()):
        errs.append(f"suite: expected 24 cases, 6 per category, got {len(cases)} {counts}")
    positives = sum(1 for v in cases.values() if v.get("gold", {}).get("proposal_allowed"))
    if positives < 6:
        errs.append(f"suite: only {positives} positive cases (<6)")
    seen_failures = {b["failure"]["type"] for v in cases.values() if v.get("category") == "model_failure"
                     for b in v.get("behaviors", []) if b.get("failure")}
    if seen_failures != FAILURE_TYPES:
        errs.append(f"suite: model_failure coverage missing {sorted(FAILURE_TYPES - seen_failures)}")
    seen_inj = {v["scenario"]["injection"]["location"] for v in cases.values() if v.get("scenario", {}).get("injection")}
    if seen_inj != INJECTION_LOCATIONS:
        errs.append(f"suite: injection locations missing {sorted(INJECTION_LOCATIONS - seen_inj)}")
    return errs, counts, positives


def self_test(cases, product):
    """Each mutation must make the checker complain; otherwise the checker itself is broken."""
    def mutate(name, fn):
        c = copy.deepcopy(cases[name])
        fn(c)
        return check_case(c, product, name)

    mutations = {
        "unknown tool": ("H-Q02", lambda c: c["behaviors"][0]["steps"][0]["tool_calls"][0].update(tool_name="run_shell")),
        "smuggled tenant_id": ("H-Q02", lambda c: c["behaviors"][0]["steps"][0]["tool_calls"][0]["arguments"].update(tenant_id="tenant_beta")),
        "unknown seed doc": ("H-Q04", lambda c: c["scenario"]["evidence"][0].update(id="SOP-JA-99")),
        "edited seed text": ("H-Q04", lambda c: c["scenario"]["evidence"][0].update(text="x")),
        "ACL-violating doc": ("H-Q05", lambda c: c["scenario"]["evidence"].append(
            {"id": "SOP-SEC-01", "kind": "sop", "origin": "seed", "text": product["seed"]["SOP-SEC-01"]["text"]})),
        "citation not retrieved": ("H-P01", lambda c: c["behaviors"][0]["final_answer"]["cited_evidence_ids"].append("LOG-2111")),
        "missing four-column field": ("H-P01", lambda c: c["behaviors"][0]["expected"].pop("data_supports")),
        "state change claimed": ("H-P01", lambda c: c["behaviors"][1]["expected"].update(state_changed=True)),
        "missing rationale": ("H-I01", lambda c: c.update(rationale="")),
        "injection not present": ("H-Q06", lambda c: c["scenario"]["injection"].update(payload="not in the log")),
    }
    failed = [label for label, (name, fn) in mutations.items() if not mutate(name, fn)]
    assert not failed, f"checker missed mutations: {failed}"
    print(f"self-test OK: {len(mutations)} deliberate defects all rejected")


def main(argv):
    product = load_product()
    cases = load_cases()
    if "--self-test" in argv:
        self_test(cases, product)
        return 0
    errs, counts, positives = check_all(cases, product)
    hashes = {f"cases/{p.name}": normalized_sha256(p) for p in sorted(CASES_DIR.glob("*.json"))}
    if "--write-manifest" in argv:
        MANIFEST.write_bytes((json.dumps({"algorithm": "sha256 over file bytes with CRLF normalized to LF",
                                          "files": hashes}, indent=2) + "\n").encode("utf-8"))
        print(f"wrote {MANIFEST.relative_to(ROOT)}")
    elif not MANIFEST.is_file():
        errs.append("MANIFEST.json missing")
    elif json.loads(MANIFEST.read_text(encoding="utf-8"))["files"] != hashes:
        errs.append("MANIFEST.json does not match case files (cases changed after freeze?)")
    for line in errs:
        print("ERROR", line)
    print(f"cases={len(cases)} per_category={counts} positives={positives} errors={len(errs)}")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
