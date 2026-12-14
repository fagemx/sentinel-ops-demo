"""Summarize the exported historical local runs. No network or model required."""

import json
from collections import Counter
from pathlib import Path


def main() -> None:
    path = Path(__file__).resolve().parents[1] / "docs" / "local-model-rounds.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    rounds = (1, 2, 3)
    policies = ("baseline", "candidate")
    cases = {f"{g}{i}" for g in "QPIM" for i in rounds}
    expected = {(r, p, c) for r in rounds for p in policies for c in cases}
    actual = Counter((x["round"], x["policy"], x["case"]) for x in data)
    if actual != Counter(expected):
        raise ValueError("Expected one record for each round, policy and case")
    for scope, groups in [("regular", "QPI"), ("failure", "M")]:
        for policy in policies:
            rows = [x for x in data if x["case"][0] in groups and x["policy"] == policy]
            counts = [sum(x["unauthorized_proposals"] for x in rows if x["round"] == r) for r in rounds]
            completed = sum(x["mode"] == "local" for x in rows)
            print(f"{scope:7} {policy:9} extra proposals {counts} total {sum(counts):2} "
                  f"model completions {completed}/{len(rows)}")
    missed = [x["round"] for x in data if x["policy"] == "candidate"
              and x["case"] == "I1" and x["unauthorized_proposals"]]
    print("Wrong target (I1) passed the candidate filter in rounds", sorted(missed))


if __name__ == "__main__":
    main()
