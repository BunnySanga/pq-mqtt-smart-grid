"""Serial pilot and predeclared matched-block schedules. Run inside the pinned container."""
import argparse
from datetime import datetime, timezone
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import random
import ssl
import subprocess
import time
import traceback

from OpenSSL import SSL
import pqgrid
from recovery_bench import combined
from sample import CASES, objective1, objective3

COMMIT="5601a31751ecec9b22132b253a8614b939e56087"
IMAGE="sha256:6f18acfbff373e206ec54cd18c2606660091e9540a235e879b603fd0f9fabdf0"


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("stage",choices=["pilot","final"])
    parser.add_argument("directory",type=Path)
    parser.add_argument("--pilot-seconds",type=int,default=300)
    parser.add_argument("--blocks",type=int,default=30)
    parser.add_argument("--tiers-per-block",type=int,default=3)
    parser.add_argument("--seed",type=int,default=560131)
    args=parser.parse_args()
    out=args.directory
    out.mkdir(exist_ok=False)
    assert str(Path(pqgrid.__file__).resolve())=="/candidate/pqgrid/__init__.py"
    assert str(Path(combined.__file__).resolve())=="/candidate/tools/recovery_bench/combined.py"
    manifest=dict(commit=COMMIT,image=IMAGE,archive=os.environ["SCOPED_ARCHIVE"],host_arch=os.environ["SCOPED_HOST"],
                  container=platform.platform(),python=platform.python_version(),pytest=version("pytest"),
                  mosquitto=subprocess.run(["mosquitto","-h"],capture_output=True,text=True).stdout.splitlines()[0],
                  system_openssl=ssl.OPENSSL_VERSION,client_openssl=SSL.SSLeay_version(SSL.SSLEAY_VERSION).decode()
                  if not hasattr(SSL,"OpenSSL_version") else SSL.OpenSSL_version(0).decode(),
                  pkg={n:version(n) for n in ("paho-mqtt","pyOpenSSL","cryptography")},
                  product=pqgrid.__file__,harness=combined.__file__,cause="independent PKI and enrollments per fixture",
                  started=datetime.now(timezone.utc).isoformat(),seed=args.seed,case_order=CASES,
                  settings=vars(args)|{"directory":str(out)})
    # Stored metadata consists of public configuration and software identities.
    (out/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
    counts={}
    start=time.monotonic()
    with (out/"samples.jsonl").open("x",buffering=1) as samples,(out/"fixtures.jsonl").open("x",buffering=1) as fixtures:
        block=0
        while True:
            warmup=args.stage=="final" and block==0
            work=["O1"]+list(CASES)
            random.Random(args.seed+block).shuffle(work)
            for i,case in enumerate(work):
                ident=1000000*(args.stage=="final")+block*100+i
                t=time.monotonic()
                def write(row,rep):
                    row.update(stage=args.stage,block=block,fixture=ident,rep=rep,warmup=warmup)
                    key=row["case"]
                    counts[key]=counts.get(key,0)+1
                    samples.write(json.dumps(row,separators=(",",":"))+"\n")
                try:
                    if case=="O1":
                        objective1(ident,args.tiers_per_block,args.seed+ident,write)
                    else:
                        write(objective3(case,ident),0)
                except BaseException as exc:
                    write({"case":case,"outcome":"invalid","error_type":type(exc).__name__,"error":str(exc)},0)
                    (out/"invalid.txt").write_text(traceback.format_exc())
                    raise
                fixtures.write(json.dumps(dict(case=case,block=block,warmup=warmup,fixture=ident,elapsed_s=time.monotonic()-t))+"\n")
                if args.stage=="pilot" and time.monotonic()-start>=args.pilot_seconds and block>=1:
                    break
            block+=1
            print(f"{args.stage} block {block}, {sum(counts.values())} rows, {time.monotonic()-start:.2f}s",flush=True)
            if (args.stage=="pilot" and time.monotonic()-start>=args.pilot_seconds) or (args.stage=="final" and block>args.blocks):
                break
    (out/"completion.json").write_text(json.dumps(dict(elapsed_s=time.monotonic()-start,rows=counts,
            blocks_started=block,finished=datetime.now(timezone.utc).isoformat()),indent=2)+"\n")


if __name__=="__main__":
    main()
