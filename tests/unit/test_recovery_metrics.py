"""The recovery benchmark keeps fixed denominators and separates warmups."""
from collections import Counter
import json
from types import SimpleNamespace

import pytest

from tools.recovery_bench.evidence import collect, matched_effects, recovery_outcome, schedule, summarize


@pytest.mark.parametrize("missing,observed_tls,observed_e2e,outcome", [
    (None, True, "resumed", "success"),
    (None, False, "resumed", "fallback"),
    (None, True, "full", "fallback"),
    ("tls", False, "resumed", "fallback"),
    ("e2e", True, "full", "fallback"),
    ("tls", True, "resumed", "failure"),
    ("e2e", True, "resumed", "failure"),
])
def test_combined_recovery_counts_fallback_separately(missing, observed_tls, observed_e2e, outcome):
    # The combined failure cases request both layers, then remove one device credential.
    expected_tls = missing != "tls"
    expected_e2e = "full" if missing == "e2e" else "resumed"
    assert recovery_outcome({"device": observed_tls}, observed_e2e, expected_tls, expected_e2e, missing) == outcome


def test_intended_full_and_warm_modes_remain_successful():
    assert recovery_outcome({"device": False}, "full", False, "full") == "success"
    assert recovery_outcome({"device": True}, "reused-live", True, "reused-live") == "success"


def test_schedule_balances_every_case_per_block_and_records_warmups():
    samples = list(schedule(["A", "B", "C", "D"], attempts=30, warmups=2, blocks=3, seed=301))
    assert samples == list(schedule(["A", "B", "C", "D"], attempts=30, warmups=2, blocks=3, seed=301))
    for block in range(3):
        assert Counter(case for n, warmup, case in samples if n == block and not warmup) == {
            "A": 10, "B": 10, "C": 10, "D": 10,
        }
    assert Counter(case for _, warmup, case in samples if warmup) == {"A": 2, "B": 2, "C": 2, "D": 2}


def test_summary_keeps_the_denominator_but_reports_success_latency_conditionally():
    def row(block, outcome, value, warmup=False):
        return {"case": "A", "block": block, "warmup": warmup, "outcome": outcome, "metrics": {"time_ns": value}}

    stats = summarize([row(0, "success", 9), row(1, "success", 11), row(2, "success", 13),
                       row(0, "fallback", 300), row(1, "failure", None), row(2, "timeout", None),
                       row(0, "success", 70, warmup=True)], 301)["A"]
    assert stats["attempts"] == 6
    assert stats["outcomes"] == {"success": 3, "fallback": 1, "failure": 1, "timeout": 1}
    latency = stats["successful_metrics"]["time_ns"]
    assert (latency["n"], latency["median"], latency["p95"]) == (3, 11, 13)
    low, high = latency["mean_block_bootstrap_95"]
    assert 9 <= low <= 11 <= high <= 13


def test_evidence_keeps_failed_attempts_without_exception_text(tmp_path):
    def trial(case, block, ident):
        if ident == 0:
            raise TimeoutError("sensitive detail")
        return "success", {"wall_ns": 30}, [{"role": "device", "event": "done", "time_ns": 42}]

    args = SimpleNamespace(output=tmp_path, attempts=2, warmups=0, blocks=1, seed=301)
    stats = collect(args, ["A"], trial)["A"]
    assert stats["outcomes"]["timeout"] == 1
    raw = (tmp_path / "attempts.jsonl").read_text()
    assert len(raw.splitlines()) == 2
    assert "sensitive detail" not in raw
    assert json.loads((tmp_path / "events.jsonl").read_text())["attempt_id"] == 1
    assert not json.loads((tmp_path / "validation.json").read_text())["all_timed_attempts_succeeded"]


def test_matched_effects_do_not_pair_successes_across_different_blocks():
    rows = [
        {"case": f"{mode}/both", "block": block, "warmup": False, "outcome": outcome,
         "metrics": {"durable_recovery_ns": value}}
        for block, mode, outcome, value in (
            (0, "A", "success", 100), (0, "B", "success", 90), (0, "C", "success", 80),
            (0, "D", "success", 67), (1, "A", "success", 120), (1, "D", "fallback", 60),
        )
    ]
    paired = matched_effects(rows, 301)["both"]["durable_recovery_ns"]
    assert paired["D-A"]["matched_blocks"] == 1
    assert paired["D-A"]["mean_absolute_change"] == -33
    assert paired["interaction"]["mean_absolute_change"] == -3
