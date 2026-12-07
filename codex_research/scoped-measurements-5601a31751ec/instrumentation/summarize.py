"""Analyze only one declared stage at a time. Inputs are immutable JSONL measurements."""
import argparse
import collections
import csv
import hashlib
import json
import math
from pathlib import Path
import statistics as st

STAGES = ["setup","T1","T2","T3","queued/A","queued/B","queued/C","queued/D","live/A","live/D",
          "warm/D","loss-tls/D","loss-e2e/D"]


def csv_out(path, rows):
    if not rows:
        return
    with path.open("w",newline="") as stream:
        writer = csv.DictWriter(stream,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def quant(values):
    v=sorted(values)
    return dict(n=len(v),median=st.median(v),p95=v[math.ceil(.95*len(v))-1],minimum=v[0],maximum=v[-1])


def checked(row):
    if row["outcome"] not in ("success","fallback"):
        return
    m=row["metrics"]
    # All comparisons are tied to observed state; a declared case name alone never establishes mode.
    for r in ("device","utility"):
        s=row["after"][r]
        assert s["tls_version"]=="TLSv1.3" and s["required_ready"] and s["granted_filters"]
        assert s["policy_digest"] == row["after"]["device"]["policy_digest"]
    case=row["case"]
    if case in ("setup","T1","T2","T3"):
        assert row["outcome"]=="success"
    else:
        e=row["actual_e2e"]
        a=row["actual_tls"]
        assert 0<m["sqlite_accept_ns"]<=m["alert_ack_verified_ns"]<=m["durable_recovery_ns"]
        if case.startswith("loss-"):
            assert row["outcome"]=="fallback" and a["utility"]=="retained"
            assert (a["device"],e)==(("full","resumed") if case=="loss-tls/D" else ("resumed","full"))
        elif case=="warm/D":
            assert (a["device"],a["utility"],e)==("resumed","retained","reused-live")
        else:
            mode=case.split("/")[1]
            assert a["device"]==a["utility"]==("resumed" if mode in ("B","D") else "full")
            assert e==("resumed" if mode in ("C","D") else "full")


def main():
    p=argparse.ArgumentParser()
    p.add_argument("directory",type=Path)
    args=p.parse_args()
    directory=args.directory
    rows=[json.loads(l) for l in (directory/"samples.jsonl").open()]
    fixtures=[json.loads(l) for l in (directory/"fixtures.jsonl").open()]
    meta=json.loads((directory/"manifest.json").read_text())
    complete=json.loads((directory/"completion.json").read_text())
    buckets=collections.defaultdict(list)
    for row in rows:
        checked(row)
        if not row["warmup"]:
            buckets[row["case"]].append(row)
    assert set(buckets)==set(STAGES)
    assert len({(r["fixture"],r["case"],r["rep"]) for r in rows})==len(rows)
    if meta["settings"]["stage"]=="final":
        blocks=meta["settings"]["blocks"]
        expected={c:blocks*(meta["settings"]["tiers_per_block"] if c in ("T1","T2","T3") else 1) for c in STAGES}
        assert {k:len(v) for k,v in buckets.items()}==expected
    observed=collections.Counter()
    ids=[]
    metrics=[]
    for case in STAGES:
        selected=buckets[case]
        for row in selected:
            observed[case,row["outcome"]]+=1
            digest=row["after"]["device"]["policy_digest"]
            if row["rep"]==0 and case not in ("T1","T2","T3"):
                ids.append(dict(case=case,block=row["block"],fixture=row["fixture"],policy_sha256=digest,
                                workload_bytes=64,tls_group=row["after"]["device"]["tls_group"],
                                cipher=row["after"]["device"]["tls_cipher"],mqtt_version="5.0",qos=1,
                                tls_device=row.get("actual_tls",{}).get("device","full"),
                                tls_utility=row.get("actual_tls",{}).get("utility","full"),
                                e2e=row.get("actual_e2e","full"),outcome=row["outcome"]))
        by_outcome=collections.defaultdict(list)
        for row in selected:
            by_outcome[row["outcome"]].append(row)
        for outcome,group in by_outcome.items():
            keys=sorted(set().union(*(r["metrics"] for r in group)))
            for key in keys:
                values=[r["metrics"].get(key) for r in group]
                values=[v for v in values if isinstance(v,(float,int)) and not isinstance(v,bool)]
                if values:
                    metrics.append(dict(case=case,outcome=outcome,metric=key,**quant(values)))
    counts=[dict(case=c,attempted=len(buckets[c]),success=observed[c,"success"],fallback=observed[c,"fallback"],
                 failure=observed[c,"failure"],invalid=observed[c,"invalid"],timeout=observed[c,"timeout"],
                 warmup=sum(r["warmup"] and r["case"]==c for r in rows)) for c in STAGES]
    csv_out(directory/"metrics.csv",metrics)
    csv_out(directory/"counts.csv",counts)
    csv_out(directory/"policies-and-modes.csv",ids)
    # Pair results within the same randomized acquisition block. Each case has an independent synthetic PKI.
    contrasts=[]
    for base,changed in (("queued/A","queued/B"),("queued/A","queued/C"),("queued/A","queued/D"),
                         ("queued/B","queued/D"),("queued/C","queued/D"),("live/A","live/D")):
        for measure in ("sqlite_accept_ns","alert_ack_verified_ns","durable_recovery_ns","total_both_links_stream_bytes"):
            left={r["block"]:r["metrics"][measure] for r in buckets[base] if r["outcome"]=="success"}
            right={r["block"]:r["metrics"][measure] for r in buckets[changed] if r["outcome"]=="success"}
            vals=[right[b]-left[b] for b in left.keys() & right.keys()]
            if vals:
                contrasts.append(dict(base=base,comparison=changed,metric=measure,**quant(vals)))
    csv_out(directory/"matched-differences.csv",contrasts)
    times=[r["elapsed_s"] for r in fixtures]
    fact=dict(stage=meta["settings"]["stage"],elapsed_s=complete["elapsed_s"],rows=len(rows),
              counted=sum(len(v) for v in buckets.values()),warmup=len(rows)-sum(len(v) for v in buckets.values()),
              outcomes=dict(sum((collections.Counter(r["outcome"] for r in b) for b in buckets.values()),collections.Counter())),
              completed_fixtures=len(fixtures),fixture_time_s=quant(times),
              medians_per_fixture_s={c:st.median([r["elapsed_s"] for r in fixtures if r["case"]==c])
                                     for c in {r["case"] for r in fixtures}})
    (directory/"validation.json").write_text(json.dumps(fact,indent=2,sort_keys=True)+"\n")
    print(json.dumps(fact,sort_keys=True))


if __name__=="__main__":
    main()
