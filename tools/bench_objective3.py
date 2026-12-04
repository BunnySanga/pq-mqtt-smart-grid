#!/usr/bin/env python3
"""Reproducible local E2E recovery comparison. Prints JSON; never rewrites reports."""
import argparse
import dataclasses
import json
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from conftest import World, make_policy, replace_class
from pqgrid.e2e.handshake import UtilityEndpoint
from pqgrid.persistence.utility_db import open_utility
from pqgrid.policy import ResumeMode
from pqgrid.suite.sig import mldsa_public_bytes


def measure(mode, rounds, durable):
    w = World()
    w.policy = make_policy(w.u_static.pk, mldsa_public_bytes(w.cmd_sk),
                          classes=replace_class(w.policy, "smart_meter", resume=mode))
    with tempfile.TemporaryDirectory() as tmp:
        node = None
        if durable:
            node = open_utility(str(Path(tmp) / "utility.db"), w.policy, w.u_static, w.cmd_sk, lambda: w.t,
                                fence_path=str(Path(tmp) / "external.fence"))
            w.utility, w.registry, w.tickets = node.endpoint, node.endpoint.registry, node.tickets
        else:
            w.utility = UtilityEndpoint(w.policy, w.u_static, w.registry, clock=lambda: w.t, tickets=w.tickets)
        d = w.device(b"meter-0001", "smart_meter")
        samples, sizes = {}, {}
        for kind in ("full", "resume"):
            elapsed = []
            for i in range(rounds + 10):
                start = time.perf_counter_ns()
                hello = d.client_hello() if kind == "full" else d.resume_hello()
                reply = (w.utility.on_client_hello if kind == "full" else w.utility.on_resume_hello)(d.id, hello)
                (d.on_server_hello if kind == "full" else d.on_resume_server)(reply)
                df = d.finished()
                final = w.utility.on_finished(d.id, df).final
                d.on_final(final)
                if i >= 10:
                    elapsed.append((time.perf_counter_ns() - start) / 1e6)
                sizes[kind] = [len(x) for x in (hello, reply, df, final)]
            samples[kind] = {"median_ms": statistics.median(elapsed),
                             "p95_ms": sorted(elapsed)[max(0, int(len(elapsed) * .95) - 1)]}
        record = w.tickets.store.get(d.ticket.blob)
        result = {"mode": mode.value, "durable_utility": durable, "rounds": rounds,
                  "e2e_bytes": sizes, "local_wall_time": samples,
                  "current_credential_rows": len(w.tickets.store), "credential_record_bytes": len(record.encode())}
        if node:
            node.db.close()
        return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=200)
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("--iterations must be positive")
    print(json.dumps({"environment": platform.platform(), "python": platform.python_version(),
                      "scope": "local E2E only; excludes TCP/TLS/MQTT, network, MCU and device flash costs",
                      "results": [measure(mode, args.iterations, durable)
                                  for durable in (False, True)
                                  for mode in (ResumeMode.PSK_KEM, ResumeMode.PSK)]}, indent=2))
