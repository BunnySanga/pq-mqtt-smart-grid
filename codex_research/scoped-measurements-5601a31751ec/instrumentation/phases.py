"""Independent byte and storage attribution. Sampling barriers stay out of the primary startup clock."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import os
import sqlite3
import time

import pqgrid
from observe import Fixture, ROLES
from recovery_bench import combined
from sample import a_state, enrich_states, event_list, network, settle_wire, states, tier


def objects(f):
    # Query read-only after the operation; physical device and SSD writes cannot be inferred from these bytes.
    with sqlite3.connect(f"file:{f.config['db']}?mode=ro",uri=True) as db:
        counts=db.execute("SELECT count(*),coalesce(sum(length(body)),0),coalesce(sum(length(sig)),0),"
                          "coalesce(sum(length(status)),0) FROM commands").fetchone()
        alerts=db.execute("SELECT count(*),coalesce(sum(length(payload)),0) FROM alert_inbox").fetchone()
    return dict(zip(("command_rows","command_body_bytes","command_signature_bytes","command_status_bytes",
                     "alert_rows","alert_payload_bytes"),(*counts,*alerts),strict=True))


def one_fixture(ident, raw):
    with ExitStack() as scope:
        f=Fixture(scope,"O1",enroll=False)
        for role in ROLES:
            f.boot(role)
        digest=lambda snaps:snaps["utility"]["state"]["policy_digest"]
        for phase in ("utility","device","e2e"):
            w0=f.stream_totals()
            a=states(f,"before")
            cpu=combined.process_cpu(f.broker.proc.pid)
            if phase=="e2e":
                f.call("device","establish")
            else:
                assert not f.call(phase,"connect")
                f.call(phase,"cache_ready")
            w1=settle_wire(f)
            b=states(f,"after")
            ev=event_list(b)
            m=network(a,b,w0,w1)
            m.update(enrich_states(a,b,f.broker.proc.pid,cpu))
            m["handshake_application_bytes"]=sum(e["payload_bytes"] for e in ev if e["event"]=="e2e_publish")
            if phase=="e2e":
                assert {e["message"] for e in ev if e["event"]=="e2e_publish"}=={"CH","SH","DF","NT"}
            else:
                assert b[phase]["state"]["required_ready"] and b[phase]["state"]["tls_reused"] is False
            raw.write(json.dumps(dict(fixture=ident,phase=phase,outcome="success",policy_digest=digest(b),metrics=m,
                                      before=a_state(a),after=a_state(b),events=ev),separators=(",",":"))+"\n")
        payload=combined.body(ident,"matched-storage")
        for k in ("T1","T2","T3"):
            a=objects(f)
            record=tier(f,k,payload)
            b=objects(f)
            changes={n:b[n]-a[n] for n in a}
            assert changes["alert_rows"]==int(k=="T2") and changes["command_rows"]==int(k=="T3")
            assert changes["command_signature_bytes"]==(3309 if k=="T3" else 0)
            raw.write(json.dumps(dict(fixture=ident,phase=k,outcome="success",policy_digest=digest(
                {r:{"state":s} for r,s in record["after"].items()}),metrics=changes),separators=(",",":"))+"\n")


def main():
    p=argparse.ArgumentParser()
    p.add_argument("stage",choices=["phase"])
    p.add_argument("directory",type=Path)
    p.add_argument("--fixtures",type=int,required=True)
    args=p.parse_args()
    args.directory.mkdir(exist_ok=False)
    assert Path(pqgrid.__file__).resolve()==Path("/candidate/pqgrid/__init__.py")
    started=time.monotonic()
    with (args.directory/"samples.jsonl").open("x",buffering=1) as data:
        for ident in range(args.fixtures):
            one_fixture(ident,data)
    result=dict(fixtures=args.fixtures,elapsed_s=time.monotonic()-started,product=pqgrid.__file__,
                commit="5601a31751ecec9b22132b253a8614b939e56087",archive_sha256=os.environ["SCOPED_ARCHIVE"])
    (args.directory/"completion.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result),flush=True)


if __name__=="__main__":
    main()
