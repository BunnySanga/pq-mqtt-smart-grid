"""Attempt accounting and reproducible aggregate statistics."""
from contextlib import ExitStack
import csv
import hashlib
import json
import math
import platform
import random
import sqlite3
import statistics
from importlib.metadata import version
from time import perf_counter_ns
from pathlib import Path
from traceback import extract_tb

from OpenSSL import SSL


def tree_hash(root, files):
    digest = hashlib.sha256()
    for file in sorted(files):
        digest.update(str(file.relative_to(root)).encode() + b"\0")
        digest.update(hashlib.sha256(file.read_bytes()).digest())
    return digest.hexdigest()


def manifest(root, args):
    tools = [root / "tools" / "bench_recovery_layers.py", *(root / "tools" / "recovery_bench").glob("*.py")]
    return {
        "schema_version": 1,
        "experiment": args.layer,
        "environment": args.environment,
        "platform": platform.platform(),
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "dependencies": {name: version(name) for name in ("cryptography", "pyOpenSSL", "paho-mqtt", "pytest")},
        "client_openssl": SSL.OpenSSL_version(0).decode(),
        "source_commit": args.source_commit,
        "runtime_sha256": tree_hash(root, (root / "pqgrid").rglob("*.py")),
        "benchmark_sha256": tree_hash(root, tools),
        "timed_attempts_per_case": args.attempts,
        "warmups_per_case": args.warmups,
        "blocks": args.blocks,
        "schedule_seed": args.seed,
        "quantile_method": "nearest rank",
        "uncertainty_method": "case-wise percentile bootstrap of successful block means (500 draws)",
    }


def write_json(path, value):
    with path.open("x") as output:
        json.dump(value, output, indent=2, sort_keys=True)
        output.write("\n")


def schedule(cases, attempts, warmups, blocks, seed):
    order = random.Random(seed)
    for block in range(blocks):
        for sample in range(-warmups if block == 0 else 0, attempts // blocks):
            cases = list(cases)
            order.shuffle(cases)
            for case in cases:
                yield block, sample < 0, case


def summarize(rows, seed):
    out = {}
    for case in sorted({row["case"] for row in rows}):
        case_rows = [row for row in rows if row["case"] == case and not row["warmup"]]
        successful = [row for row in case_rows if row["outcome"] == "success"]
        counts = {x: sum(row["outcome"] == x for row in case_rows)
                  for x in ("success", "fallback", "failure", "timeout")}
        metrics = {}
        for key in sorted({key for row in successful for key in row["metrics"]}):
            values = sorted(row["metrics"][key] for row in successful if row["metrics"].get(key) is not None)
            if values:
                blocks = {}
                for row in successful:
                    if row["metrics"].get(key) is not None:
                        blocks.setdefault(row["block"], []).append(row["metrics"][key])
                means = [statistics.mean(block) for block in blocks.values()]
                bootstrap = None
                if len(means) >= 3:
                    rng = random.Random(seed)
                    resampled = sorted(statistics.mean(rng.choices(means, k=len(means))) for _ in range(500))
                    bootstrap = [resampled[12], resampled[487]]
                metrics[key] = {"n": len(values), "mean": statistics.mean(values), "median": statistics.median(values),
                                "p95": values[math.ceil(0.95 * len(values)) - 1], "min": values[0], "max": values[-1],
                                "mean_block_bootstrap_95": bootstrap}
        out[case] = {"attempts": len(case_rows), "outcomes": counts, "successful_metrics": metrics}
    return out


def save_summary(directory, summary):
    write_json(directory / "summary.json", summary)
    with (directory / "summary.csv").open("x", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(("case", "metric", "attempts", "success", "fallback", "failure", "timeout",
                         "n", "mean", "median", "p95", "min", "max"))
        for case, entry in summary.items():
            counts = [entry["outcomes"][name] for name in ("success", "fallback", "failure", "timeout")]
            for metric, values in (entry["successful_metrics"] or {"": {}}).items():
                writer.writerow([case, metric, entry["attempts"], *counts,
                                 *(values.get(key) for key in ("n", "mean", "median", "p95", "min", "max"))])


def collect(args, cases, attempt):
    """The callback returns an outcome, metric dictionary and sanitized events for one attempt."""
    rows, event_count, resource_count = [], 0, 0
    with ExitStack() as scope:
        attempts = scope.enter_context((args.output / "attempts.jsonl").open("x"))
        events = scope.enter_context((args.output / "events.jsonl").open("x"))
        resources = None
        if getattr(args, "layer", None) == "resources":
            resources = scope.enter_context((args.output / "resources.jsonl").open("x"))
        for ident, (block, warmup, case) in enumerate(schedule(cases, args.attempts, args.warmups, args.blocks, args.seed)):
            started = perf_counter_ns()
            try:
                outcome, metrics, observations = attempt(case, block, ident)
                error_type = None
            except Exception as exc:
                # A failure retains its denominator. Exception strings can carry internal data.
                outcome = "timeout" if isinstance(exc, TimeoutError) else "failure"
                frame = extract_tb(exc.__traceback__)[-1]
                error_type = f"{type(exc).__name__} at {Path(frame.filename).name}:{frame.lineno}"
                if type(exc).__name__ == "WorkerError":
                    error_type += f" ({exc})"
                metrics, observations = {}, []
            row = dict(attempt_id=ident, case=case, block=block, warmup=warmup, outcome=outcome,
                       error_type=error_type, harness_elapsed_ns=perf_counter_ns() - started, metrics=metrics)
            rows.append(row)
            attempts.write(json.dumps(row) + "\n")
            attempts.flush()
            for observation in observations:
                item = json.dumps({"attempt_id": ident, **observation}) + "\n"
                if resources is not None and observation["event"] == "rss_sample":
                    resources.write(item)
                    resource_count += 1
                else:
                    events.write(item)
                    event_count += 1
            events.flush()
            if resources is not None:
                resources.flush()
    summary = summarize(rows, args.seed)
    save_summary(args.output, summary)
    write_json(args.output / "validation.json",
               {"events": event_count, "resource_samples": resource_count, "attempts": len(rows),
                "all_timed_attempts_succeeded": all(row["outcome"] == "success" for row in rows if not row["warmup"])})
    return summary
