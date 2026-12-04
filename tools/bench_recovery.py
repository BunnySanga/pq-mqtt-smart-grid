#!/usr/bin/env python3
"""Matched recovery measurements; emits new JSON, never overwrites historical reports.

NONE is the same-build, resumption-disabled control, not a fabricated old-version run.
Wall/CPU timing and Python allocation runs are separate. Real MQTT runs use durable
SQLite and the flash simulator. A counting TCP relay measures encrypted stream bytes,
not IP/TCP headers, retransmissions, network packet counts or physical radio energy.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import math
import os
import platform
import select
import socket
import statistics
import sys
import tempfile
import threading
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests"), str(ROOT / "tests/integration")]
from conftest import World, make_policy, replace_class
from pqgrid.e2e.handshake import DeviceEndpoint
from pqgrid.persistence.device import DeviceFlash, T_TICKET
from pqgrid.persistence.flash import FlashSim, RECORD_OVERHEAD
from pqgrid.persistence.utility_db import open_utility
from pqgrid.policy import ResumeMode
from pqgrid.suite.sig import mldsa_public_bytes


def distribution(values):
    values = sorted(values)
    return {"n": len(values), "median": statistics.median(values),
            "mean": statistics.mean(values), "p95": values[math.ceil(.95 * len(values)) - 1],
            "min": values[0], "max": values[-1]}


def summarize(rows):
    return {key: distribution([row[key] for row in rows]) for key in rows[0]}


def flash_counts(f):
    erases = sum(f.erase_counts)
    return f.ticks - erases * (f.page_size // f.ERASE_CHUNK), erases


def flash_live(store):
    return sum(RECORD_OVERHEAD + len(key) + len(raw)
               for (_, key), (_, raw) in store._live.items())


def local_case(mode, resume, rounds):
    w, f = World(), FlashSim()
    w.policy = make_policy(w.u_static.pk, mldsa_public_bytes(w.cmd_sk),
                          classes=replace_class(w.policy, "smart_meter", resume=mode))
    original = w.device(b"meter-0001", "smart_meter")
    with tempfile.TemporaryDirectory() as tmp:
        node = open_utility(str(Path(tmp) / "utility.db"), w.policy, w.u_static, w.cmd_sk,
                            lambda: w.t, fence_path=str(Path(tmp) / "utility.fence"))
        node.endpoint.registry.add(w.registry.get(original.id))

        def once(do_resume):
            programmed, erased = flash_counts(f)
            fence = node.db._read_fence()
            cpu, start = time.process_time_ns(), time.perf_counter_ns()
            d = DeviceEndpoint(original.id, original.dclass, w.policy, 1, original.static,
                               clock=lambda: w.t, flash=DeviceFlash(f, lambda: w.t))
            booted = time.perf_counter_ns()
            hello = d.resume_hello() if do_resume else d.client_hello()
            reply = (node.endpoint.on_resume_hello if do_resume else node.endpoint.on_client_hello)(d.id, hello)
            (d.on_resume_server if do_resume else d.on_server_hello)(reply)
            df = d.finished()
            final = node.endpoint.on_finished(d.id, df).final
            d.on_final(final)
            end, cpu_end = time.perf_counter_ns(), time.process_time_ns()
            assert d.confirmed
            programmed2, erased2 = flash_counts(f)
            sample = {"boot_and_e2e_ms": (end-start)/1e6, "e2e_only_ms": (end-booted)/1e6,
                      "boot_ms": (booted-start)/1e6, "process_cpu_ms": (cpu_end-cpu)/1e6,
                      "programmed_flash_bytes": programmed2-programmed, "erased_pages": erased2-erased,
                      "utility_fenced_transactions": node.db._read_fence()-fence}
            return d, sample, [len(x) for x in (hello, reply, df, final)]

        once(False)
        rows = []
        for i in range(rounds + 10):
            d, row, sizes = once(resume)
            if i >= 10:
                rows.append(row)
        # Allocations are measured separately so tracing does not distort latency.
        allocation = []
        for _ in range(5):
            tracemalloc.start()
            baseline, _ = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
            d, _, _ = once(resume)
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            allocation.append({"peak_increment_bytes": peak-baseline, "retained_increment_bytes": current-baseline})
        t = node.tickets.store.get(d.ticket.blob) if d.ticket else None
        tables = node.db.execute("SELECT name, sum(pgsize) FROM dbstat WHERE name LIKE '%pasr_credentials%' GROUP BY name")
        result = {"mode": mode.value, "resume": resume, "samples": summarize(rows),
                  "raw_samples": rows, "python_allocations": summarize(allocation),
                  "e2e_message_bytes": sizes, "e2e_total_bytes": sum(sizes),
                  "e2e_messages": 4, "e2e_round_trips_until_final_confirmation": 2,
                  "flash_live_bytes": flash_live(d.flash.store),
                  "device_e2e_credential_record_bytes": len(d.flash.store.get(T_TICKET) or b"") + (16 if d.ticket else 0),
                  "utility_credential_encoded_bytes": len(t.encode()) if t else 0,
                  "utility_current_credential_rows": len(node.tickets.store),
                  "utility_credential_table_and_index_pages_bytes": dict(tables),
                  "flash_reserved_bytes": len(f.mem)}
        node.db.close()
        return result


class CountingRelay:
    """Loopback counting relay; no simulated WAN delay and no plaintext decryption."""
    def __init__(self, target):
        self.target, self.connections, self.stop = target, [], threading.Event()
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(.1)
        self.port = self.listener.getsockname()[1]
        self.threads = []
        self.worker = threading.Thread(target=self.accept, daemon=True)
        self.worker.start()

    def accept(self):
        while not self.stop.is_set():
            try:
                a, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            b = socket.create_connection(("127.0.0.1", self.target))
            for s in (a, b):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                s.settimeout(5)
            record = [0, 0]
            self.connections.append(record)
            t = threading.Thread(target=self.pump, args=(a, b, record), daemon=True)
            self.threads.append(t)
            t.start()

    def pump(self, a, b, record):
        try:
            while not self.stop.is_set():
                ready, _, _ = select.select([a, b], [], [], .1)
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    index, dest = (0, b) if source is a else (1, a)
                    record[index] += len(data)
                    dest.sendall(data)
        except OSError:
            pass
        finally:
            a.close()
            b.close()

    def close(self):
        self.stop.set()
        self.listener.close()
        self.worker.join(2)
        for t in self.threads:
            t.join(2)


def network_case(kind, rounds):
    from harness import Broker, Plant
    from pqgrid.persistence.tls_cache import FlashTLSCache, SqlTLSCache
    mode = ResumeMode.NONE if kind == "disabled" else ResumeMode.PSK_KEM
    with tempfile.TemporaryDirectory() as tmp:
        broker = Broker(Path(tmp) / "broker")
        relay = CountingRelay(broker.port)
        broker.port = relay.port  # certificate still verifies localhost; cache port binding remains stable
        plant = Plant(broker, tmp)
        try:
            plant.policy = dataclasses.replace(plant.policy, classes=replace_class(plant.policy, "smart_meter", resume=mode))
            plant.node.endpoint.install_policy(plant.policy)
            plant.policy_art = plant.sign_policy(plant.policy)
            dev = plant.add(b"meter-0001", "smart_meter")
            plant.publish_acl()
            if kind == "disabled":
                plant.u.c._ssl_context.cache = None
                dev.mq.c._ssl_context.cache = None
            plant.u.start()
            dev.mq.connect()
            dev.mq.establish()
            assert dev.mq.flush(3) and plant.u.flush(3)
            rows = []
            warmups = 1 if kind == "credential_miss" else 3
            for i in range(rounds + warmups):
                dev.mq.disconnect()
                boot_programmed, boot_erased = flash_counts(dev.flash)
                boot_start = time.perf_counter_ns()
                if kind != "reuse_ram":
                    plant.u.stop()
                    plant.node.db.close()
                    plant.node = open_utility(plant.db_path, plant.policy, plant.u_static, plant.cmd_sk, time.time)
                    from pqgrid.mqtt.utility_node import UtilityMqtt
                    plant.u = UtilityMqtt(plant.node, broker.utility_ctx(), "localhost", broker.port)
                    plant.boot(dev)
                boot_ms = (time.perf_counter_ns() - boot_start) / 1e6
                if kind == "disabled":
                    plant.u.c._ssl_context.cache = None
                    dev.mq.c._ssl_context.cache = None
                if kind == "credential_miss":
                    # Same externally visible recovery case as lost committed NT:
                    # the device has a handle the utility no longer recognizes.
                    plant.node.tickets.invalidate(dev.did)
                first = len(relay.connections)
                programmed, erased = flash_counts(dev.flash)
                cpu, start = time.process_time_ns(), time.perf_counter_ns()
                if kind != "reuse_ram":
                    plant.u.start()
                utility_ready = time.perf_counter_ns()
                dev.mq.connect()
                mqtt_ready = time.perf_counter_ns()
                if kind != "reuse_ram":
                    dev.mq.establish()
                e2e_ready = time.perf_counter_ns()
                assert dev.d.confirmed and plant.node.endpoint.current_session(dev.did) is not None
                assert dev.mq.flush(3) and plant.u.flush(3)
                end, cpu_end = time.perf_counter_ns(), time.process_time_ns()
                resumed = dev.mq.tls_resumed()
                assert resumed == (kind != "disabled"), (kind, "device TLS unexpectedly full/resumed")
                assert bool(plant.u.c.socket().session_reused) == (kind in ("resumed", "credential_miss"))
                assert dev.mq.c.socket().get_group_name() == "X25519MLKEM768"
                assert plant.u.c.socket().get_group_name() == "X25519MLKEM768"
                programmed2, erased2 = flash_counts(dev.flash)
                streams = relay.connections[first:]
                row = {"utility_connect_ms": (utility_ready-start)/1e6,
                       "device_connect_ms": (mqtt_ready-utility_ready)/1e6,
                       "e2e_recovery_ms": (e2e_ready-mqtt_ready)/1e6,
                       "ready_ms": (e2e_ready-start)/1e6, "settled_ms": (end-start)/1e6,
                       "process_cpu_ms": (cpu_end-cpu)/1e6,
                       "encrypted_stream_upload_bytes": sum(s[0] for s in streams),
                       "encrypted_stream_download_bytes": sum(s[1] for s in streams),
                       "programmed_flash_bytes_after_boot": programmed2-programmed,
                       "erased_pages_after_boot": erased2-erased,
                       "restart_setup_ms": boot_ms,
                       "programmed_flash_bytes_including_boot": programmed2-boot_programmed,
                       "erased_pages_including_boot": erased2-boot_erased,
                       "new_tls_connections": len(streams)}
                row["restart_setup_and_ready_ms"] = row["restart_setup_ms"] + row["ready_ms"]
                row["encrypted_stream_total_bytes"] = row["encrypted_stream_upload_bytes"] + row["encrypted_stream_download_bytes"]
                if i >= warmups:
                    rows.append(row)
            assert not dev.mq.internal_errors and not plant.u.internal_errors
            return {"scenario": kind, "samples": summarize(rows), "raw_samples": rows,
                    "successes": len(rows), "attempts": rounds, "warmups": warmups, "device_tls_resumed": resumed,
                    "utility_tls_resumed": bool(plant.u.c.socket().session_reused),
                    "device_tls_cache_bytes": len(FlashTLSCache(dev.d.flash).load() or b""),
                    "utility_tls_cache_bytes": len(SqlTLSCache(plant.node.db).load() or b""),
                    "flash_live_bytes": flash_live(dev.d.flash.store),
                    "note": "reuse_ram reconnects only device TLS; other cases restart both endpoints. Readiness excludes boot, intentional backoff and fault recovery."}
        finally:
            plant.close()
            relay.close()
            broker.stop()


def source_digest():
    digest = hashlib.sha256()
    for p in sorted((ROOT / "pqgrid").rglob("*.py")):
        digest.update(str(p.relative_to(ROOT)).encode() + b"\0" + p.read_bytes())
    return digest.hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=100)
    parser.add_argument("--network-iterations", type=int, default=20)
    parser.add_argument("--network", action="store_true")
    args = parser.parse_args()
    if min(args.iterations, args.network_iterations) < 1:
        parser.error("iteration counts must be positive")
    import cryptography, OpenSSL, ssl
    output = {"source_sha256": source_digest(), "platform": platform.platform(),
              "python": platform.python_version(), "cryptography": cryptography.__version__,
              "pyopenssl": OpenSSL.__version__, "openssl_client": OpenSSL.SSL.OpenSSL_version(0).decode(),
              "openssl_system": ssl.OPENSSL_VERSION, "cpu_count": os.cpu_count(),
              "method": "same-build NONE/full control versus PSK_KEM/full, PSK_KEM/resume and PSK-only comparison; no existing reports changed",
              "limitations": ["Python tracemalloc excludes native crypto and OS allocations; not MCU RAM",
                              "FlashSim writes/erases are modeled counts, not hardware time or endurance",
                              "Loopback relay measures TLS stream bytes; no WAN, IP/TCP headers or radio energy",
                              "Broker CPU, fleet concurrency, percentiles beyond sample support and outage recovery unmeasured",
                              "No probabilistic security score or proof inferred from testing"],
              "local": [local_case(mode, resume, args.iterations) for mode, resume in
                        [(ResumeMode.NONE, False), (ResumeMode.PSK_KEM, False),
                         (ResumeMode.PSK_KEM, True), (ResumeMode.PSK, True)]]}
    if args.network:
        output["network"] = [network_case(kind, min(5, args.network_iterations) if kind == "credential_miss" else args.network_iterations)
                             for kind in ("disabled", "resumed", "reuse_ram", "credential_miss")]
    print(json.dumps(output, indent=2))
