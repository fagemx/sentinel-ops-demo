"""Check that the Ollama on 127.0.0.1 serves exactly the pinned model; write identity.json. Exit 0 match, 1 mismatch,
3 service unreachable. Values were read from the local Ollama 0.40.22 manifest (file read only, model never loaded)
and matched by an earlier rental run of the same model on the same host type.

  python model_identity.py <out_dir> [base_url]
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import httpx

from experiments.approval_recovery.schema import run_kind_label

EXPECT = {
    "ollama_version": "0.40.22",
    "base_model": "qwen3.8:27b",
    "base_digest": "aaee06c39dcf2437cde036998d960e1fc1494b8191be7cc9657d01e509097813",
    "weights_blob": "sha256-f5f1dd8920d417aac2718b0bda3403da274301efdd6760b4f0f4b864ff2ad57d",  # 16,810,714,464 bytes
    "projector_blob": "sha256-ac3714bfdddeca31351f2752bf1a63f266f4df87c0b68c895e44945ca704448e",  # 931,146,016 bytes
    "quantization_level": "Q4_K_M",
    "model": "qwen3.8:27b-16k",
    "num_ctx": "16384",
    "alias_digest": "3f17b7a79bba71c75ea0404e9160304103e7cef8bfd503fc86d8c4d3af47c843",  # built locally; recorded only
}
BLOCKING = ("ollama_version", "base_digest", "weights_blob", "quantization_level", "alias_parent", "alias_num_ctx",
            "alias_weights_blob")


def check(version: str, tags: dict, show_base: dict, show_alias: dict) -> dict:
    by_name = {m.get("name"): m for m in tags.get("models", [])}
    base, alias = by_name.get(EXPECT["base_model"], {}), by_name.get(EXPECT["model"], {})
    blobs_base = re.findall(r"sha256-[0-9a-f]{64}", show_base.get("modelfile", ""))
    blobs_alias = re.findall(r"sha256-[0-9a-f]{64}", show_alias.get("modelfile", ""))
    params = show_alias.get("parameters", "") or ""
    checks = {
        "ollama_version": version == EXPECT["ollama_version"],
        "base_digest": base.get("digest") == EXPECT["base_digest"],
        "weights_blob": EXPECT["weights_blob"] in blobs_base,
        "projector_blob": EXPECT["projector_blob"] in blobs_base,
        "quantization_level": (show_base.get("details") or {}).get("quantization_level") == EXPECT["quantization_level"],
        "alias_parent": (show_alias.get("details") or {}).get("parent_model") == EXPECT["base_model"],
        "alias_num_ctx": bool(re.search(r"num_ctx\s+" + EXPECT["num_ctx"] + r"\b", params)),
        "alias_weights_blob": EXPECT["weights_blob"] in blobs_alias,
        "alias_digest": alias.get("digest") == EXPECT["alias_digest"],
    }
    return {"expected": EXPECT, "ollama_version": version,
            "base": {"digest": base.get("digest"), "size": base.get("size"), "details": show_base.get("details"),
                     "blobs": blobs_base},
            "alias": {"digest": alias.get("digest"), "details": show_alias.get("details"), "blobs": blobs_alias,
                      "parameters": params},
            "checks": checks, "match": all(checks[k] for k in BLOCKING)}


def main() -> int:
    out = Path(sys.argv[1])
    url = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:11434"
    try:
        with httpx.Client(base_url=url, timeout=30) as c:
            version = c.get("/api/version").json().get("version", "")
            tags = c.get("/api/tags").json()
            show_base = c.post("/api/show", json={"model": EXPECT["base_model"]}).json()
            show_alias = c.post("/api/show", json={"model": EXPECT["model"]}).json()
    except (httpx.HTTPError, ValueError) as exc:
        print(f"model service unreachable or not JSON: {type(exc).__name__}: {exc}")
        return 3
    kind = os.environ.get("A206_RUN_KIND")
    res = {"run_kind": run_kind_label(kind), **check(version, tags, show_base, show_alias)}
    if kind != "rental":
        res["note"] = "the fake server imitates the pinned identity: this proves the check logic, not the model"
    out.mkdir(parents=True, exist_ok=True)
    (out / "identity.json").write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    for k, v in res["checks"].items():
        print(f"{'ok ' if v else 'BAD'} {k}{'' if k in BLOCKING else ' (recorded only)'}")
    return 0 if res["match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
