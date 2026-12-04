#!/usr/bin/env python3
"""Run independent layers of the Objective 3 recovery evaluation."""
from argparse import ArgumentParser
from pathlib import Path
import shutil
import subprocess
import sys
import json

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tests" / "integration")]

from recovery_bench import e2e
from recovery_bench.evidence import manifest, write_json


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("layer", choices=("e2e", "tls", "combined", "resources", "failures", "storage", "fleet"))
    parser.add_argument("--output", type=Path, required=True, help="new evidence directory")
    parser.add_argument("--source-commit", required=True, help="revision used to build this testbed")
    parser.add_argument("--environment", choices=("docker", "native-mac", "native-linux"), required=True)
    parser.add_argument("--attempts", type=int, default=3, help="fixed timed attempts per case")
    parser.add_argument("--warmups", type=int, default=1, help="untimed attempts per case")
    parser.add_argument("--blocks", type=int, default=1)
    parser.add_argument("--seed", type=int, default=301)
    parser.add_argument("--attempt-timeout-s", type=float, default=30, help="wall-time limit including fixture setup")
    parser.add_argument("--campaign-budget-s", type=float, help="stop starting attempts after this wall-time budget")
    parser.add_argument("--workload", choices=("live", "queued", "warm"), default="live")
    parser.add_argument("--profile", action="store_true", help="separate timing run with TLS serialization spans")
    parser.add_argument("--observer", choices=("standard", "minimal"), default="standard")
    parser.add_argument("--component", choices=("combined", "tls"), default="combined",
                        help="scope of the separate resources run")
    args = parser.parse_args()
    if args.attempts < 1 or args.warmups < 0 or args.blocks < 1 or args.attempts % args.blocks:
        parser.error("attempts must be a positive multiple of blocks, with nonnegative warmups")
    if not 0 < args.attempt_timeout_s < float("inf") or (
            args.campaign_budget_s is not None and not 0 < args.campaign_budget_s < float("inf")):
        parser.error("time budgets must be positive and finite")
    broker_layers = ("tls", "combined", "resources", "failures", "fleet")
    if args.layer in broker_layers and not shutil.which("mosquitto"):
        parser.error(f"{args.layer} requires a real Mosquitto broker")
    if args.layer == "resources" and not Path("/proc/self/statm").exists():
        parser.error("resources requires Linux process memory accounting")
    if args.profile and args.layer != "combined":
        parser.error("--profile is only used for a separate combined diagnostic run")
    if args.component != "combined" and args.layer != "resources":
        parser.error("--component only applies to resources runs")
    args.output.mkdir(parents=True, exist_ok=False)
    run_manifest = manifest(ROOT, args)
    run_manifest["scope"] = "direct device/utility endpoints; no broker, MQTT or TLS"
    experiment = e2e
    if args.layer in broker_layers:
        run_manifest.update(
            openssl_cli=subprocess.run(["openssl", "version"], check=True, capture_output=True, text=True).stdout.strip(),
            broker_version=subprocess.run(["mosquitto", "-h"], capture_output=True, text=True).stdout.splitlines()[0],
        )
    if args.layer == "tls":
        from recovery_bench import tls as experiment
        run_manifest.update(
            scope="one isolated MQTT transport connection per role and case; no E2E",
            probe="client TLS handled separately from MQTT CONNACK and first successful SUBACK or retained device subscriptions",
            tls_stream_counts="relay running per-direction counters at client event boundaries; encrypted records may straddle a boundary",
            ticket_observation="first serialized candidate offered to production persistence; resumed probes confirm actual reuse",
            limitations=["client CPU scoped to measured adapter and cache calls",
                         "per-process RAM and broker CPU not measured by this subcommand"],
        )
    if args.layer in ("combined", "resources", "failures"):
        from recovery_bench import combined as experiment
        run_manifest.update(
            scope="fresh spawned endpoints and real Mosquitto; utility-first when both endpoints restart",
            workload=args.workload,
            tls_stream_counts="per-hop encrypted TCP stream bytes, measured once at the local relay; no TCP/IP framing",
            limitations=["forced recovery after graceful stop; utility-only uses normal resync hint before establishment",
                         "process and simulated flash measurements; the flash image survives via a host mapping"],
            profiling="TLS serialization spans" if args.profile else "disabled",
            observer=args.observer,
        )
    if args.layer == "resources":
        run_manifest["memory"] = ("Linux per-process RSS sampled during recovery (target 2 ms); Python tracemalloc "
                                  "separately counts Python allocations. Ignore this run's latency for timing comparisons.")
        if args.component == "tls":
            from recovery_bench import tls_resources as experiment
            run_manifest.update(
                scope="single isolated TLS client role in its own process, broker separate, no E2E traffic",
                limitations=["RSS endpoint samples bracket the connection probe; peaks are sampled, not exact",
                             "broker CPU is quantized by the OS clock tick",
                             "cache and flash counters cover this probe in the software stores"],
            )
    if args.layer == "failures":
        run_manifest["faults"] = ("One persisted device credential is absent at boot. Success means the affected "
                                  "layer establishes fully, the other resumes and the application ACK settles.")
    if args.layer == "storage":
        from recovery_bench import storage as experiment
        run_manifest["scope"] = ("Utility SQLite schema sizing from real enrollment record width, with synthetic "
                                 "unusable rows for scaling. The count represents database rows, not live clients.")
    if args.layer == "fleet":
        from recovery_bench import fleet as experiment
        run_manifest.update(
            scope="1, 10 or 100 DER test clients offered together to an isolated real broker and one utility",
            limitations=["client reconstruction, utility and the driver share one Python process",
                         "client worker pool is capped at 16; reported delay includes the offer queue",
                         "local single-broker diagnostic; no distributed capacity claim"],
        )
    write_json(args.output / "manifest.json", run_manifest)
    summary = experiment.run(args)
    bad = 0
    for case, result in summary.items():
        counts = result["outcomes"]
        print(case, counts)
        bad += result["attempts"] - counts["success"]
    validation = json.loads((args.output / "validation.json").read_text(encoding="utf-8"))
    return bool(bad or validation["completed_timed_attempts"] != validation["planned_timed_attempts"])


if __name__ == "__main__":
    sys.exit(main())
