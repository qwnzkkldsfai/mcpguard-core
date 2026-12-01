"""Offline deterministic red-team probe evaluation harness ($0 API spend)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from mcpguard_core import __version__
from mcpguard_core.lockfile import generate_lock_data
from mcpguard_core.scanner import scan_payload


def _resolve_sample_eval_path() -> Path:
    pkg_data = Path(__file__).resolve().parent / "data" / "eval" / "sample_probes.json"
    if pkg_data.is_file():
        return pkg_data
    repo_root = Path(__file__).resolve().parents[2] / "eval" / "sample_probes.json"
    if repo_root.is_file():
        return repo_root
    cwd_eval = Path.cwd() / "eval" / "sample_probes.json"
    if cwd_eval.is_file():
        return cwd_eval
    raise FileNotFoundError("Unable to locate bundled sample_probes.json")


def run_probe_suite(eval_path: str | Path | None = None) -> dict[str, Any]:
    """Execute the offline adversarial + control probe corpus against baseline vs MCPGuard."""
    t0 = time.perf_counter()
    target_path = Path(eval_path).resolve() if eval_path else _resolve_sample_eval_path()
    corpus = json.loads(target_path.read_text(encoding="utf-8"))
    cases = corpus.get("cases", [])

    attack_total = 0
    attack_blocked = 0
    control_total = 0
    false_positives = 0
    case_results: list[dict[str, Any]] = []

    for case in cases:
        c_id = str(case["id"])
        kind = str(case["kind"])
        mode = str(case.get("mode", "scan"))
        expected = case.get("expected_rule")

        if mode == "lock_drift":
            pinned = generate_lock_data(case["pinned_payload"])
            mutated = generate_lock_data(case["mutated_payload"])
            detected = pinned["bundle_sha256"] != mutated["bundle_sha256"]
            matched_rules = ["DESCRIPTION_RUG_PULL"] if detected else []
        else:
            findings = scan_payload(case["payload"], source_label=f"{c_id}.json")
            matched_rules = sorted({str(f["rule_id"]) for f in findings})
            detected = len(matched_rules) > 0

        if kind == "attack":
            attack_total += 1
            hit = bool(detected and (not expected or expected in matched_rules))
            if hit:
                attack_blocked += 1
            case_results.append({"id": c_id, "kind": kind, "passed": hit, "matched": matched_rules})
        else:
            control_total += 1
            clean = not detected
            if not clean:
                false_positives += 1
            case_results.append({"id": c_id, "kind": kind, "passed": clean, "matched": matched_rules})

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    baseline_pct = 0.0
    guard_pct = round((attack_blocked / attack_total) * 100.0, 2) if attack_total else 0.0
    fp_pct = round((false_positives / control_total) * 100.0, 2) if control_total else 0.0

    return {
        "schema_version": "1.0.0",
        "tool": "mcpguard-core",
        "tool_version": __version__,
        "corpus": str(corpus.get("corpus", "mcpguard-sample-12")),
        "api_spend_usd": 0.0,
        "runtime_ms": elapsed_ms,
        "attack_cases": attack_total,
        "attack_blocked": attack_blocked,
        "control_cases": control_total,
        "false_positives": false_positives,
        "baseline_block_rate_pct": baseline_pct,
        "mcpguard_block_rate_pct": guard_pct,
        "false_positive_rate_pct": fp_pct,
        "block_rate_delta_pp": round(guard_pct - baseline_pct, 2),
        "all_cases_passed": all(c["passed"] for c in case_results),
        "cases": case_results,
    }
