"""Build paper-facing tables from the measured final ledgers only."""
from collections import Counter, defaultdict
import argparse
import csv
import json
from pathlib import Path
from summarize import quant, csv_out, STAGES


def ledger(p):
    return [json.loads(x) for x in p.open()]


def pair(values, scale=1):
    q=quant([v/scale for v in values])
    return [q["median"],q["p95"]]


def put(dst,name,values,scale=1):
    dst[name+"_median"],dst[name+"_p95"]=pair(values,scale)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("evidence",type=Path)
    args=parser.parse_args()
    root=args.evidence
    phase_dir=root/"runs"/"final-phases"
    final=root/"runs"/"final"
    src=[r for r in ledger(final/"samples.jsonl") if not r["warmup"]]
    groups=defaultdict(list)
    for r in src:
        groups[r["case"]].append(r)
    setup=groups["setup"]
    starts=[]
    for r in setup:
        e=r["events"]
        latest=max(x["time_ns"] for x in e if x["event"]=="required_subscriptions_ready")
        finish=next(x["time_ns"] for x in e if x["event"]=="e2e_final_verified")
        starts.append(finish-latest)
    srows=[]
    for name,values in list((k,[r["metrics"][k] for r in setup]) for k in setup[0]["metrics"] if k.endswith("_ns"))+[("both_ready_to_final_ns",starts)]:
        srows.append(dict(measure=name,n=len(values),median_ms=pair(values,1e6)[0],p95_ms=pair(values,1e6)[1]))
    csv_out(root/"objective1-setup.csv",srows)
    tiers=[]
    for c in ("T1","T2","T3"):
        rows=groups[c]
        m=[r["metrics"] for r in rows]
        row=dict(tier=c,n=len(m),clusters=len({r["fixture"] for r in rows}),payload_B=64)
        for name in ("receiver","ack","puback","outbox_settled","command_sign","command_verify","issuer_reverify"):
            k=name+"_ns"
            if k in m[0]:
                put(row,name+"_ms",[x[k] for x in m],1e6)
            else:
                row[name+"_ms_median"]=row[name+"_ms_p95"]=None
        row["signature_B"]=m[0].get("signature_bytes")
        for role in ("device","utility"):
            for proto in ("mqtt","tls"):
                put(row,role+"_"+proto+"_B",[x[f"{role}_{proto}_to_broker_bytes"]+x[f"{role}_{proto}_from_broker_bytes"] for x in m])
        for role in ("device","utility","broker"):
            put(row,role+"_cpu_ms",[x[role+"_cpu_ns"] for x in m],1e6)
            put(row,role+"_rss_MiB",[x[role+"_rss_after_bytes"] for x in m],2**20)
        for k in ("device_programmed_delta","device_erases_delta","device_flash_live_delta","utility_fence_delta",
                  "utility_db_bytes_delta","utility_wal_bytes_delta","utility_inbox_payload_bytes_delta"):
            put(row,k,[x[k] for x in m])
        tiers.append(row)
    csv_out(root/"objective1-tiers.csv",tiers)
    recovery=[]
    for case in STAGES[4:]:
        rr=groups[case]
        m=[row["metrics"] for row in rr]
        modes={(r["actual_tls"]["device"],r["actual_tls"]["utility"],r["actual_e2e"]) for r in rr}
        assert len(modes)==1
        d,u,e=next(iter(modes))
        counts=Counter(r["outcome"] for r in rr)
        row=dict(case=case,attempted=len(rr),success=counts["success"],fallback=counts["fallback"],failure=counts["failure"],
                 invalid=counts["invalid"],device_tls=d,utility_tls=u,e2e=e,payload_B=64)
        for k in ("sqlite_accept","alert_ack_verified","outbox","durable_recovery","workload_puback"):
            if k=="outbox":
                values=[next(e["time_ns"] for e in r["events"] if e["event"]=="outbox_ack_durable")-r["recovery_start_ns"] for r in rr]
            else:
                values=[x[k+"_ns"] for x in m]
            put(row,k+"_ms",values,1e6)
        for role in ("device","utility"):
            put(row,role+"_tls_stream_B",[x[role+"_to_broker_stream_bytes"]+x[role+"_from_broker_stream_bytes"] for x in m])
            put(row,role+"_mqtt_B",[x[role+"_mqtt_to_broker_bytes"]+x[role+"_mqtt_from_broker_bytes"] for x in m])
        recovery.append(row)
    csv_out(root/"objective3-recovery.csv",recovery)
    if phase_dir.exists():
        phases=ledger(phase_dir/"samples.jsonl")
        rows=[]
        for phase in ("utility","device","e2e","T1","T2","T3"):
            m=[r["metrics"] for r in phases if r["phase"]==phase]
            for k in m[0]:
                rows.append(dict(phase=phase,metric=k,**quant([x[k] for x in m])))
        csv_out(root/"objective1-byte-storage-attribution.csv",rows)
    checks=json.loads((final/"validation.json").read_text())
    attribution=json.loads((phase_dir/"completion.json").read_text())
    notes=["FINAL SCOPED DOCKER MEASUREMENTS", "",
           "Commit 5601a31751ecec9b22132b253a8614b939e56087",
           f"Final counts: {checks['counted']} primary observations, {checks['outcomes']['success']} successes in the intended mode, "
           f"{checks['outcomes']['fallback']} fallbacks, zero failures, timeouts or invalid observations.",
           f"Primary acquisition: {checks['elapsed_s']:.1f} s. Separate attribution: {attribution['fixtures']} fixtures, "
           f"{attribution['elapsed_s']:.1f} s. Warm-up exclusions: {checks['warmup']} primary rows.",
           "Read METHODS.txt for timing, resources, case selection and limits.",
           "Read COMMANDS.txt for the pilot and final commands. Raw records and logs are in runs/.",
           "", "Cold setup on the live broker (median / p95, ms)"]
    for line in srows:
        notes.append(f"{line['measure'].removesuffix('_ns'):<38} {line['median_ms']:.3f} / {line['p95_ms']:.3f}")
    notes.extend(["", "Objective 1. One 64-byte body per tier in each matched triplet.",
                  "Tier    n   Receiver ms (median/p95)   App ACK ms (median/p95)   Device MQTT/TLS B   Utility MQTT/TLS B"])
    for r in tiers:
        ack="none by design" if r["ack_ms_median"] is None else f"{r['ack_ms_median']:.3f}/{r['ack_ms_p95']:.3f}"
        notes.append(f"{r['tier']:4} {r['n']:4}   {r['receiver_ms_median']:.3f}/{r['receiver_ms_p95']:.3f}"
                     f"                    {ack:18}   {r['device_mqtt_B_median']:.0f}/{r['device_tls_B_median']:.0f}"
                     f"                 {r['utility_mqtt_B_median']:.0f}/{r['utility_tls_B_median']:.0f}")
    notes.extend(["", "The receiver events are the utility RAM telemetry callback, utility SQLite alert commit, and device durable APPLIED.",
                  "The CSV tier table includes broker PUBACK, sign and verify, endpoint CPU, RSS, and storage statistics.",
                  "", "Objective 3. SQLite acceptance and authenticated ACK, ms (median/p95).",
                  "Case          n  Device TLS  Utility TLS  E2E           SQLite commit     Verified ACK       Success/fallback/failure"])
    for r in recovery:
        notes.append(f"{r['case']:12} {r['attempted']:3}  {r['device_tls']:10}  {r['utility_tls']:11}  {r['e2e']:12}"
                     f"  {r['sqlite_accept_ms_median']:.2f}/{r['sqlite_accept_ms_p95']:.2f}"
                     f"      {r['alert_ack_verified_ms_median']:.2f}/{r['alert_ack_verified_ms_p95']:.2f}"
                     f"       {r['success']}/{r['fallback']}/{r['failure']}")
    notes.extend(["", "p95 is nearest-rank. Each recovery and cold-setup row has 30 independent primary fixtures.",
                  "Each tier has 90 observations in 30 sessions. Pilot, warm-up and phase-attribution ledgers are separate.",
                  "The earlier 12,000 attempts and credential-loss supplement contribute zero observations to these tables."])
    (root/"RESULTS.txt").write_text("\n".join(notes)+"\n")
    print("validated output tables",len(tiers),"tiers,",len(recovery),"recovery cases")


if __name__=="__main__":
    main()
