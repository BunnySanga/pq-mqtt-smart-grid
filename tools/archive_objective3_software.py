#!/usr/bin/env python3
"""Archive a completed Objective 3 Docker campaign and prepare the local report."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import subprocess
import sys

STAGES = {"tls", "e2e", "tls-resources", "fleet", "credential-loss", "combined-resources",
          "profiling", "observer-standard", "observer-minimal", "primary"}
ALLOWED_FILES = {"attempts.jsonl", "events.jsonl", "resources.jsonl", "manifest.json", "summary.json",
                 "summary.csv", "matched-effects.json", "validation.json"}
SCENARIOS = {"device": {"device"}, "utility": {"utility"}, "both": {"device", "utility"}}
DIRECTIONS = ("to_broker", "from_broker")


def read_records(path):
    with path.open(encoding="utf-8") as source:
        for line in source:
            yield json.loads(line)


def require(condition, description, attempt=None):
    if not condition:
        detail = f" (attempt {attempt})" if attempt is not None else ""
        raise ValueError(description + detail)


def validate_primary(primary, *, attempts_per_case=1000, blocks=10, warmups_per_case=3):
    manifest = json.loads((primary / "manifest.json").read_text(encoding="utf-8"))
    validation = json.loads((primary / "validation.json").read_text(encoding="utf-8"))
    require(manifest["timed_attempts_per_case"] == attempts_per_case and manifest["blocks"] == blocks
            and manifest["warmups_per_case"] == warmups_per_case, "unexpected primary schedule")
    cases = {f"{mode}/{scenario}" for mode in "ABCD" for scenario in SCENARIOS}
    expected_timed = len(cases) * attempts_per_case
    require(validation["planned_timed_attempts"] == validation["completed_timed_attempts"] == expected_timed,
            "incomplete primary run")
    attempts = list(read_records(primary / "attempts.jsonl"))
    ids = {row["attempt_id"] for row in attempts}
    require(len(ids) == len(attempts), "duplicate primary attempt ID")
    planned = Counter({(block, case): attempts_per_case // blocks for block in range(blocks) for case in cases})
    require(Counter((row["block"], row["case"]) for row in attempts if not row["warmup"]) == planned,
            "primary per-block counts differ from the plan")
    expected_warmups = Counter({(0, case): warmups_per_case for case in cases}) if warmups_per_case else Counter()
    require(Counter((row["block"], row["case"]) for row in attempts if row["warmup"]) == expected_warmups,
            "primary warmup ledger differs from the plan")
    events = defaultdict(list)
    for event in read_records(primary / "events.jsonl"):
        require(event["attempt_id"] in ids, "event refers to an unknown attempt", event["attempt_id"])
        events[event["attempt_id"]].append(event)
    require(sum(map(len, events.values())) == validation["events"], "primary event count mismatch")

    for row in attempts:
        if row["outcome"] != "success":
            continue
        ident = row["attempt_id"]
        mode, scenario = row["case"].split("/")
        ledger = events[ident]
        timestamps = [event["time_ns"] for event in ledger]
        require(timestamps == sorted(timestamps), "primary event order", ident)
        observed = [e for e in ledger if e["event"] == "observed_modes"]
        require(len(observed) == 1 and observed[0]["tls_reused"] == {
            role: mode in "BD" for role in SCENARIOS[scenario]}, "unexpected observed TLS mode or role", ident)
        expected_e2e = "resumed" if mode in "CD" else "full"
        require(observed[0]["e2e"] == expected_e2e, "unexpected observed E2E mode", ident)
        workload = sha256(f"{ident}:primary".encode().ljust(64, b" ")).hexdigest()[:16]
        app = [e for e in ledger if e.get("workload") == workload]
        accepted = [e for e in app if e["event"] == "alert_accepted" and not e["duplicate"]]
        verified = [e for e in app if e["event"] == "alert_ack_verified"]
        settled = [e for e in app if e["event"] == "outbox_ack_durable"]
        require(len(accepted) == len(verified) == len(settled) == 1, "missing or extra application milestone", ident)
        require(accepted[0]["time_ns"] <= verified[0]["time_ns"] <= settled[0]["time_ns"],
                "application milestone order", ident)
        metrics = row["metrics"]
        streams = [metrics[f"{role}_{direction}_stream_bytes"]
                   for role in ("device", "utility") for direction in DIRECTIONS]
        require(min(streams) >= 0 and sum(streams) == metrics["total_both_links_stream_bytes"],
                "stream byte reconciliation", ident)
    return {"timed_attempts": expected_timed, "warmups": len(cases) * warmups_per_case, "outcomes": dict(
        Counter(row["outcome"] for row in attempts if not row["warmup"])), "recorded_events": validation["events"]}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("container")
    parser.add_argument("destination", type=Path, help="new local evidence directory")
    parser.add_argument("--pdf", type=Path, required=True, help="new local PDF file")
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", args.container):
        parser.error("invalid Docker container name")
    if args.destination.exists() or args.pdf.exists():
        parser.error("the archive and PDF must use new locations")
    exit_status = int(subprocess.check_output(["docker", "wait", args.container], text=True).strip())
    args.destination.mkdir(parents=True)
    with (args.destination / "docker-run.log").open("xb") as log:
        subprocess.run(["docker", "logs", args.container], stdout=log, stderr=subprocess.STDOUT, check=True)
    subprocess.run(["docker", "cp", f"{args.container}:/tmp/software-evaluation/.",
                    str(args.destination)], check=True)
    stage_paths = {path.name for path in args.destination.iterdir() if path.is_dir()}
    for name in stage_paths:
        require(name in STAGES, "unexpected archive stage")
        require(all(path.is_file() and not path.is_symlink() and path.name in ALLOWED_FILES
                    for path in (args.destination / name).iterdir()), "unexpected archive file")
    require(stage_paths == STAGES, f"campaign stopped with exit {exit_status} and missing stages: "
            f"{sorted(STAGES - stage_paths)}")
    receipt = validate_primary(args.destination / "primary")
    receipt["docker_exit_status"] = exit_status
    receipt["sha256"] = {}
    for path in sorted(p for p in args.destination.rglob("*") if p.is_file()):
        with path.open("rb") as source:
            receipt["sha256"][str(path.relative_to(args.destination))] = file_digest(source, "sha256").hexdigest()
    with (args.destination / "archive-verification.json").open("x", encoding="utf-8") as output:
        json.dump(receipt, output, indent=2, sort_keys=True)
        output.write("\n")
    report = Path(__file__).with_name("report_objective3_software.py")
    subprocess.run([sys.executable, str(report), str(args.destination), str(args.pdf)], check=True)
    print(f"Verified {receipt['timed_attempts']} timed attempts and wrote the local report.")


if __name__ == "__main__":
    main()
