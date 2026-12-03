#!/usr/bin/env python3
"""Render the Objective 3 software report from validated campaign artifacts."""
from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
import json
from statistics import mean, median
from xml.sax.saxutils import escape

from reportlab.lib.colors import HexColor, white
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

NAVY, SLATE, TEAL = (HexColor(value) for value in ("#14273B", "#455669", "#146B68"))
PALE, RULE = (HexColor(value) for value in ("#ECF4F4", "#CEDBE1"))
TITLE = ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=24, leading=27, textColor=NAVY, spaceAfter=10)
SUB = ParagraphStyle("sub", fontName="Helvetica-Bold", fontSize=13, leading=16, textColor=NAVY,
                     spaceBefore=11, spaceAfter=7)
BODY = ParagraphStyle("body", fontName="Helvetica", fontSize=10.5, leading=15, textColor=NAVY, spaceAfter=9)
NOTE = ParagraphStyle("note", parent=BODY, fontSize=8.5, leading=12, textColor=SLATE, spaceAfter=5)
TOP = ParagraphStyle("top", parent=NOTE, textColor=TEAL, spaceAfter=9)
COLHEAD = ParagraphStyle("column", parent=NOTE, fontName="Helvetica-Bold", textColor=white, spaceAfter=0)
TLS_CASES = ("device-full", "device-resumed", "utility-full", "utility-resumed")
SCENARIOS = ("device", "utility", "both")
MODES = "ABCD"
PRIMARY_CASES = tuple(f"{mode}/{scenario}" for scenario in SCENARIOS for mode in MODES)


def load(directory, name):
    return json.loads((directory / name).read_text(encoding="utf-8"))


def completed(directory, expected_cases, expected_n):
    manifest = load(directory, "manifest.json")
    summary = load(directory, "summary.json")
    check = load(directory, "validation.json")
    if manifest["timed_attempts_per_case"] != expected_n or set(summary) != set(expected_cases):
        raise ValueError(f"unexpected case set or sample budget in {directory.name}")
    if check["planned_timed_attempts"] != len(expected_cases) * expected_n:
        raise ValueError(f"incorrect validation budget in {directory.name}")
    if check["completed_timed_attempts"] != check["planned_timed_attempts"]:
        raise ValueError(f"incomplete fixed schedule in {directory.name}")
    with (directory / "attempts.jsonl").open(encoding="utf-8") as source:
        attempts = [json.loads(line) for line in source]
    if len({row["attempt_id"] for row in attempts}) != len(attempts):
        raise ValueError(f"duplicate attempt identifiers in {directory.name}")
    observed = Counter((r["case"], r["outcome"]) for r in attempts if not r["warmup"])
    if sum(observed.values()) != check["planned_timed_attempts"]:
        raise ValueError(f"raw timed-attempt count disagrees in {directory.name}")
    if any(summary[case]["attempts"] != expected_n or sum(summary[case]["outcomes"].values()) != expected_n
           for case in expected_cases):
        raise ValueError(f"incomplete per-case counts in {directory.name}")
    for case, row in summary.items():
        for outcome, count in row["outcomes"].items():
            if observed[case, outcome] != count:
                raise ValueError(f"summary and raw outcomes disagree in {directory.name}")
        successful = [item["metrics"] for item in attempts
                      if not item["warmup"] and item["case"] == case and item["outcome"] == "success"]
        for key, stats in row["successful_metrics"].items():
            values = [item[key] for item in successful if item.get(key) is not None]
            if len(values) != stats["n"] or median(values) != stats["median"] or mean(values) != stats["mean"]:
                raise ValueError(f"summary and raw metrics disagree in {directory.name}, {case}, {key}")
    return manifest, summary


def median_tls_process_cpu(directory):
    totals = {case: [] for case in TLS_CASES}
    with (directory / "attempts.jsonl").open(encoding="utf-8") as source:
        for line in source:
            row = json.loads(line)
            if row["warmup"] or row["outcome"] != "success":
                continue
            role = row["case"].split("-")[0]
            counters = row["metrics"]
            user = counters.get(f"{role}_user_cpu_ns")
            system = counters.get(f"{role}_system_cpu_ns")
            if user is not None and system is not None:
                totals[row["case"]].append(user + system)
    return {case: median(values) if values else None for case, values in totals.items()}


def val(summary, case, metric, statistic="median"):
    return summary[case]["successful_metrics"].get(metric, {}).get(statistic)


def num(value, digits=0, divisor=1):
    if value is None:
        return "n/a"
    return f"{value / divisor:,.{digits}f}"


def ms(value):
    return num(value, 3, 10**6)


def mib(value):
    return num(value, 2, 2**20)


def table(headers, rows, widths):
    result = Table([[Paragraph(escape(header), COLHEAD) for header in headers], *rows],
                   colWidths=widths, repeatRows=1, hAlign="LEFT")
    result.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [PALE, white]),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TEXTCOLOR", (0, 1), (-1, -1), NAVY),
        ("FONTSIZE", (0, 1), (-1, -1), 8.8),
        ("ALIGN", (1, 1), (-1, -1), "RIGHT"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LINEBELOW", (0, -1), (-1, -1), 0.4, RULE),
    ]))
    return result


def footer(canvas, doc):
    canvas.setStrokeColor(RULE)
    canvas.line(43, 47, A4[0] - 43, 47)
    canvas.setFont("Helvetica", 8.3)
    canvas.setFillColor(SLATE)
    canvas.drawString(43, 30, "PQ-MQTT Smart Grid  /  Objective 3")
    canvas.drawRightString(A4[0] - 43, 30, str(doc.page))


def components(tls, tls_resources, tls_process_cpu, e2e):
    tls_rows, resource_rows, e2e_rows = [], [], []
    for case in TLS_CASES:
        role, mode = case.split("-")
        tls_rows.append([f"{role} / {mode}", ms(val(tls, case, "tls_client_ns")),
                         ms(val(tls, case, "tls_client_ns", "p95")),
                         ms(val(tls, case, "client_start_to_connack_ns")),
                         ms(val(tls, case, "client_start_to_first_cache_save_return_ns")),
                         num(val(tls, case, "client_to_broker_stream_bytes_at_client_tls_complete")),
                         num(val(tls, case, "broker_to_client_stream_bytes_at_client_tls_complete"))])
        resource_rows.append([f"{role} / {mode}",
                              ms(tls_process_cpu[case]),
                              mib(val(tls_resources, case, f"{role}_rss_baseline_bytes")),
                              mib(val(tls_resources, case, f"{role}_rss_sampled_peak_bytes")),
                              mib(val(tls_resources, case, "broker_rss_sampled_peak_bytes")),
                              num(val(tls_resources, case, f"{role}_tls_cache_bytes"))])
    for case in ("full", "enrollment", "resume"):
        e2e_rows.append([case, num(val(e2e, case, "e2e_total_bytes")), ms(val(e2e, case, "exchange_wall_ns")),
                         ms(val(e2e, case, "exchange_wall_ns", "p95")),
                         ms(val(e2e, case, "device_cpu_ns_including_boot")),
                         ms(val(e2e, case, "utility_cpu_ns")),
                         num(val(e2e, case, "exchange_programmed_bytes"))])
    return [
        Paragraph("Broker-facing TLS", SUB),
        table(["Role / mode", "TLS ms", "TLS p95 ms", "CONNACK ms", "Cache write ms", "Client B", "Broker B"],
              tls_rows, [107, 55, 61, 72, 75, 61, 65]),
        Spacer(1, 7),
        Paragraph("100 attempts per role and mode. Stream bytes are directional and end at client TLS completion. "
                  "CONNACK and the first cache-write return are measured from connection start.", NOTE),
        Paragraph("TLS process resources", SUB),
        table(["Role / mode", "Client CPU ms", "Client base MiB", "Client peak MiB", "Broker peak MiB", "Cache B"],
              resource_rows, [105, 78, 77, 78, 83, 75]),
        Spacer(1, 7),
        Paragraph("30 separate resource attempts per cell. Client CPU sums user and system counters within each "
                  "attempt. RSS peaks are sampled. Broker CPU and additional store counters are in the raw summary.", NOTE),
        Paragraph("Direct endpoint establishment", SUB),
        table(["Mode", "Payload B", "Wall ms", "Wall p95 ms", "Device CPU ms", "Utility CPU ms", "Program B"],
              e2e_rows, [98, 69, 59, 61, 72, 73, 64]),
        Spacer(1, 7),
        Paragraph("100 attempts per mode. Direct E2E exchange excludes TLS and MQTT. Wall time starts after device "
                  "boot, device CPU includes boot, and programmed bytes are simulated flash operations.", NOTE),
    ]


def primary_pages(directory, primary, resources, fleet):
    primary_rows, allocation_rows = [], []
    effects = load(directory / "primary", "matched-effects.json")
    for case in PRIMARY_CASES:
        outcomes = primary[case]["outcomes"]
        primary_rows.append([case, str(outcomes["success"]), str(outcomes["fallback"]),
                             str(outcomes["failure"] + outcomes["timeout"]),
                             ms(val(primary, case, "durable_recovery_ns")),
                             ms(val(primary, case, "durable_recovery_ns", "p95")),
                             num(val(primary, case, "total_both_links_stream_bytes"), 1)])
        allocation_rows.append([case, mib(val(resources, case, "device_rss_sampled_peak_bytes")),
                                mib(val(resources, case, "utility_rss_sampled_peak_bytes")),
                                mib(val(resources, case, "broker_rss_sampled_peak_bytes")),
                                num(val(resources, case, "device_live_flash_bytes")),
                                num(val(resources, case, "device_programmed")),
                                num(val(resources, case, "utility_fenced_transactions"))])
    contrast_rows = []
    for scenario in SCENARIOS:
        for label in ("B-A", "C-A", "D-A", "interaction"):
            fields = effects.get(scenario, {})
            time = fields.get("durable_recovery_ns", {}).get(label, {})
            traffic = fields.get("total_both_links_stream_bytes", {}).get(label, {})
            interval = time.get("mean_block_bootstrap_95")
            contrast_rows.append([f"{scenario} / {label}", str(time.get("matched_blocks", 0)),
                                  ms(time.get("mean_absolute_change")),
                                  " to ".join(map(ms, interval)) if interval else "n/a",
                                  num(traffic.get("mean_absolute_change"), 1)])
    fleet_rows = [[case, num(val(fleet, case, "acknowledged_devices")),
                   num(val(fleet, case, "settled_per_second"), 2),
                   ms(val(fleet, case, "median_offered_through_ack_ns"))] for case in ("1", "10", "100")]
    return [
        PageBreak(), Paragraph("PRIMARY CAMPAIGN", TOP), Paragraph("Recovery through durable acknowledgement", TITLE),
        Paragraph("Four configurations across device-only, utility-only and both-endpoint restart. Each cell "
                  "contains 1,000 timed attempts. A and C use full TLS. B and D use resumed TLS. A and B use full "
                  "E2E. C and D use PSK_KEM resumption.", BODY),
        table(["Case", "Success", "Fallback", "Failed or timed out", "Median ms", "p95 ms", "Median stream B"],
              primary_rows, [80, 59, 62, 82, 65, 60, 88]),
        Spacer(1, 7),
        Paragraph("Latency and traffic summaries are conditional on recovery in the requested mode. Full outcome "
                  "counts and timeout records are preserved. The combined measurement includes process startup, "
                  "protected alert delivery, authenticated ACK, and completion of required writes.", NOTE),
        PageBreak(), Paragraph("MATCHED ANALYSIS", TOP), Paragraph("Changes relative to full recovery", TITLE),
        table(["Restart / effect", "Blocks", "Mean delta ms", "95% block interval ms", "Mean stream delta B"],
              contrast_rows, [133, 57, 104, 104, 98]),
        Spacer(1, 7),
        Paragraph("Matched block means compare successful observations within the same scheduling block. "
                  "The interaction is D minus B minus C plus A. The timing interval is a percentile bootstrap "
                  "of block contrasts. Byte differences are computed from per-attempt sums of the two TLS streams.", NOTE),
        PageBreak(), Paragraph("RESOURCE AND FLEET PROBES", TOP), Paragraph("Process resources and write cost", TITLE),
        table(["Case", "Device MiB", "Utility MiB", "Broker MiB", "Live flash B", "Program B", "Fenced tx"],
              allocation_rows, [80, 67, 67, 67, 73, 73, 69]),
        Spacer(1, 7),
        Paragraph("Thirty separate resource attempts per combined case. This table shows medians of sampled process "
                  "RSS peaks, modeled flash writes, and utility fenced transactions.", NOTE),
        Paragraph("Bounded fleet recovery", SUB),
        table(["Offered DER clients", "ACKed", "Settled per s", "Median offered to ACK ms"],
              fleet_rows, [128, 80, 120, 168]),
        Spacer(1, 7),
        Paragraph("Three local bursts per fleet size with up to 16 workers and one utility. Client, utility and driver "
                  "share one process in this diagnostic. The delay includes waiting in the queue.", NOTE),
    ]


def diagnostic_pages(primary, profile, standard, minimal, failures):
    summary = []
    for scenario in SCENARIOS:
        full, resumed = f"A/{scenario}", f"D/{scenario}"
        a = val(primary, full, "total_both_links_stream_bytes")
        d = val(primary, resumed, "total_both_links_stream_bytes")
        delta = 100 * (d - a) / a if a and d is not None else None
        summary.append([scenario, ms(val(primary, full, "durable_recovery_ns")),
                        ms(val(primary, resumed, "durable_recovery_ns")),
                        num(a, 1), num(d, 1), num(delta, 1)])
    diag = []
    for scenario in SCENARIOS:
        case = f"D/{scenario}"
        diag.append([scenario, ms(val(standard, case, "durable_recovery_ns")),
                     ms(val(minimal, case, "durable_recovery_ns")),
                     ms(val(profile, case, "device_tls_serialize_wall_ns")),
                     ms(val(profile, case, "utility_tls_serialize_wall_ns"))])
    loss = [
        [label, str(failures[case]["outcomes"]["success"]), ms(val(failures, case, "durable_recovery_ns")),
         num(val(failures, case, "total_both_links_stream_bytes"), 1)]
        for label, case in (("Device TLS cache", "missing-device-tls"), ("Device E2E credential", "missing-device-e2e"))
    ]
    return [
        PageBreak(), Paragraph("INTERPRETATION AND REPRODUCTION", TOP),
        Paragraph("Where the costs changed", TITLE),
        table(["Restart", "Full ms", "Resumed ms", "Full stream B", "Resumed stream B", "Change %"],
              summary, [110, 69, 77, 85, 86, 72]),
        Spacer(1, 7),
        Paragraph("Median successful A and D results. Matched block contrasts and their uncertainty are shown "
                  "separately. This loopback run includes no bandwidth or round-trip-delay emulation.", NOTE),
        Paragraph("Observer and persistence diagnostics", SUB),
        table(["Restart / D", "Standard ms", "Minimal ms", "Device serialize ms", "Utility serialize ms"],
              diag, [103, 88, 86, 111, 111]),
        Spacer(1, 7),
        Paragraph("Each observer or profiling run has ten attempts per cell. Both observer settings retain "
                  "the events needed to validate recovery. Serialization spans are measured in a separate "
                  "profiling run and describe only one operation within the connection.", NOTE),
        Paragraph("Independent credential loss", SUB),
        table(["Missing at boot", "Verified", "Durable ms", "Stream bytes"], loss, [163, 80, 111, 145]),
        Spacer(1, 7),
        Paragraph("Ten attempts per condition. With the TLS cache absent, E2E still resumes. With the E2E "
                  "credential absent, TLS still resumes. All other evidence is scoped to the labeled cases.", NOTE),
        Paragraph("Reproduction", SUB),
        Paragraph("The archive includes the Docker test log, source and environment manifests, raw attempts, "
                  "event ledgers, and summary tables. The primary run uses ten randomized blocks, three "
                  "warmups per cell, and a fixed attempt budget. The software results describe one local broker, "
                  "one utility writer and simulated device flash.", BODY),
    ]


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--components-only", action="store_true")
    args = parser.parse_args()
    timings, tls = completed(args.data / "tls", TLS_CASES, 100)
    resources_meta, tls_resources = completed(args.data / "tls-resources", TLS_CASES, 30)
    e2e_meta, e2e = completed(args.data / "e2e", ("full", "enrollment", "resume"), 100)
    manifests = [timings, resources_meta, e2e_meta]
    heading = "Component evaluation" if args.components_only else "Software recovery evaluation"
    story = [Paragraph("OBJECTIVE 3  /  SOFTWARE EVALUATION", TOP), Paragraph(heading, TITLE),
             Paragraph(f"Frozen source: {escape(timings['source_commit'][:12])}. "
                       f"Environment: {escape(timings['environment'])}, "
                       f"{escape(timings.get('broker_version', 'broker version unavailable'))}.", NOTE)]
    story += components(tls, tls_resources, median_tls_process_cpu(args.data / "tls-resources"), e2e)
    if not args.components_only:
        primary_meta, primary = completed(args.data / "primary", PRIMARY_CASES, 1000)
        combined_meta, resources = completed(args.data / "combined-resources", PRIMARY_CASES, 30)
        fleet_meta, fleet = completed(args.data / "fleet", ("1", "10", "100"), 3)
        profile_meta, profile = completed(args.data / "profiling", PRIMARY_CASES, 10)
        standard_meta, standard = completed(args.data / "observer-standard", PRIMARY_CASES, 10)
        minimal_meta, minimal = completed(args.data / "observer-minimal", PRIMARY_CASES, 10)
        failure_meta, failures = completed(args.data / "credential-loss", ("missing-device-e2e", "missing-device-tls"), 10)
        manifests.extend([primary_meta, combined_meta, fleet_meta, profile_meta, standard_meta, minimal_meta, failure_meta])
        story += primary_pages(args.data, primary, resources, fleet)
        story += diagnostic_pages(primary, profile, standard, minimal, failures)
    if len({(meta["source_commit"], meta["runtime_sha256"], meta["benchmark_sha256"])
            for meta in manifests}) != 1:
        raise ValueError("report inputs use different frozen builds")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("xb") as output:
        document = SimpleDocTemplate(output, pagesize=A4, leftMargin=43, rightMargin=43,
                                     topMargin=43, bottomMargin=59, title=f"Objective 3 - {heading}")
        document.build(story, onFirstPage=footer, onLaterPages=footer)


if __name__ == "__main__":
    main()
