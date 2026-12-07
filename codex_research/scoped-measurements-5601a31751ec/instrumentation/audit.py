"""Independent checks on the final denominators, matched bodies, transport bytes and archived files."""
from collections import Counter, defaultdict
import csv
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from summarize import quant


def raw(path):
    return [json.loads(line) for line in path.open()]


def git(*args):
    return subprocess.check_output(["git","--no-optional-locks",*args])


def main(root):
    commit="5601a31751ecec9b22132b253a8614b939e56087"
    # The evidence has its own commit. Resolve the measured source from the saved run.
    manifest = json.loads((root/"runs"/"final"/"manifest.json").read_text())
    assert manifest["commit"] == commit
    assert hashlib.sha256(git("archive","--format=tar",commit)).hexdigest() == manifest["archive"]
    historical="codex_research/objective3-layered"
    archive_tree=git("rev-parse",commit+":"+historical).decode().strip()
    assert archive_tree=="8c995d6a7f1eac1a924fd8972a2665be7229351d"
    files=0
    for item in git("ls-tree","-rz",commit,"--",historical).split(b"\0"):
        if not item: continue
        meta,path=item.split(b"\t",1)
        mode,kind,oid=meta.split()
        fp=Path(os.fsdecode(path))
        blob=fp.read_bytes() if mode!=b"120000" else os.fsencode(os.readlink(fp))
        assert kind==b"blob" and hashlib.sha1(b"blob "+str(len(blob)).encode()+b"\0"+blob).hexdigest().encode()==oid
        files+=1
    fixtures={}
    for phase,short in (("pilot","pilot-phases"),("final","final-phases")):
        path=root/"runs"/phase
        completed=json.loads((path/"completion.json").read_text())
        mainrows=raw(path/"samples.jsonl")
        assert completed["rows"]==Counter(x["case"] for x in mainrows)
        assert not any(r["outcome"] in ("invalid","timeout","failure") for r in mainrows)
        a=raw(root/"runs"/short/"samples.jsonl")
        batches=defaultdict(list)
        for x in a:
            batches[x["fixture"]].append(x)
        for rows in batches.values():
            assert len(rows)==6
            assert len({row["policy_digest"] for row in rows})==1
            records={row["phase"]:row["metrics"] for row in rows}
            for r in ("device","utility"):
                self_bytes=records[r]
                for direction in ("to_broker","from_broker"):
                    assert self_bytes[f"{r}_tls_{direction}_bytes"]>self_bytes[f"{r}_mqtt_{direction}_bytes"]>0
                assert records[r]["handshake_application_bytes"]==0
            assert records["e2e"]["handshake_application_bytes"]>0
            assert records["T1"]["alert_payload_bytes"]==records["T1"]["command_body_bytes"]==0
            assert records["T2"]["alert_payload_bytes"]==64
            assert records["T3"]["command_body_bytes"]==64 and records["T3"]["command_signature_bytes"]==3309
        fixtures[phase]=dict(rows=len(mainrows),phase_fixtures=len(batches),phase_observations=len(a))
    finalrows=[r for r in raw(root/"runs"/"final"/"samples.jsonl") if not r["warmup"]]
    triplets=defaultdict(dict)
    mode_counts=Counter()
    for r in finalrows:
        m=r["metrics"]
        assert m["payload_bytes"]==64
        assert r["after"]["device"]["policy_digest"]==r["after"]["utility"]["policy_digest"]
        if r["case"] in ("T1","T2","T3"):
            start,=[e for e in r["events"] if e["event"]=="operation_start"]
            triplets[r["fixture"],r["rep"]][r["case"]]=start["workload"]
            for role in ("device","utility"):
                for direction in ("to_broker","from_broker"):
                    assert m[f"{role}_tls_{direction}_bytes"]>=m[f"{role}_mqtt_{direction}_bytes"]>0
        if "actual_e2e" in r:
            mode_counts[(r["case"],r["actual_tls"]["device"],r["actual_tls"]["utility"],r["actual_e2e"],r["outcome"])]+=1
    assert len(triplets)==90
    for matched in triplets.values():
        assert set(matched)=={"T1","T2","T3"} and len(set(matched.values()))==1
    assert len(mode_counts)==9 and set(mode_counts.values())=={30}
    assert {r["after"]["device"]["tls_group"] for r in finalrows}=={r["after"]["utility"]["tls_group"] for r in finalrows}
    result=dict(commit=commit,archive_tree=archive_tree,archive_files_verified=files,raw_stage_counts=fixtures,
                matched_tier_triplets=len(triplets),primary_final_observations=len(finalrows),
                final_modes=[[*k,v] for k,v in sorted(mode_counts.items())],
                tls_ciphers=sorted({r["after"][role]["tls_cipher"] for r in finalrows for role in ("device","utility")}),
                tls_groups=sorted({r["after"][role]["tls_group"] for r in finalrows for role in ("device","utility")}),
                policy_digests=len({r["after"]["device"]["policy_digest"] for r in finalrows}))
    (root/"audit.json").write_text(json.dumps(result,indent=2)+"\n")
    print(json.dumps(result))


if __name__=="__main__":
    main(Path(sys.argv[1]))
