"""Fixed local fleet batches against a fresh benchmark-owned broker."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import resource
import statistics
from tempfile import TemporaryDirectory
from threading import Event
from time import perf_counter_ns

from harness import Broker, Plant, wait_for
from pqgrid.mqtt import topics
from pqgrid.mqtt.device_node import TransportError
from pqgrid.wire import peek_tag

from .combined import process_cpu
from .evidence import collect

CASES = ("1", "10", "100")
MAX_PARALLEL = 16


def setup_failure(broker, device, connack_codes, exc, enrolled, offered):
    log_tail = Path(broker.log).read_text(errors="replace").splitlines()[-32:]
    flags = ("New connection", "New client connected", "Protocol error", "OpenSSL Error", "not authorised")
    event = {
        "role": "driver", "event": "enrollment_setup_failed", "time_ns": perf_counter_ns(),
        "device": device.did.decode(), "exception": type(exc).__name__, "connack_codes": connack_codes,
        "internal_callback_errors": len(device.mq.internal_errors),
        "device_callback_error_types": sorted({entry[1] for entry in device.mq.internal_errors}),
        "broker_recent_events": {flag: sum(flag in line for line in log_tail) for flag in flags},
        "broker_running": broker.proc.poll() is None,
    }
    if Path("/proc/self/fd").exists():
        event["runner_open_fds"] = len(os.listdir("/proc/self/fd"))
    timeout = isinstance(exc, TimeoutError) or isinstance(exc, TransportError) and str(exc) == "no CONNACK"
    return "timeout" if timeout else "failure", {"offered_devices": offered, "enrolled_before_failure": enrolled}, [event]


def attempt(case, block, ident):
    count = int(case)
    with ExitStack() as scope:
        directory = Path(scope.enter_context(TemporaryDirectory()))
        broker = Broker(directory / "broker")
        scope.callback(broker.stop)
        plant = Plant(broker, directory)
        scope.callback(plant.close)
        devices = [plant.add(f"der-{index:04d}".encode(), "der_ctrl") for index in range(count)]
        plant.publish_acl()
        plant.u.start()
        for enrolled, device in enumerate(devices):
            codes = []
            callback = device.mq.c.on_connect

            def observe_connack(paho, userdata, flags, reason, properties):
                codes.append(reason.value)
                callback(paho, userdata, flags, reason, properties)

            device.mq.c.on_connect = observe_connack
            try:
                device.mq.connect()
                device.mq.establish()
                if not device.mq.flush(3):
                    raise TimeoutError("initial device setup did not flush")
            except (TransportError, OSError) as exc:
                return setup_failure(broker, device, codes, exc, enrolled, count)
            finally:
                device.mq.c.on_connect = callback
            device.mq.disconnect()

        released = Event()
        offered = 0

        def recover(device):
            released.wait()
            started = perf_counter_ns()
            observed = []
            outcome, accepted_time, tls_reused = "failure", None, None
            try:
                plant.boot(device)
                paho_publish = device.mq._publish

                def publish(topic, payload):
                    if topic == topics.hs_up(device.did):
                        observed.append(peek_tag(payload))
                    return paho_publish(topic, payload)

                device.mq._publish = publish
                device.mq.connect(timeout=6)
                tls_reused = device.mq.tls_resumed()
                device.mq.establish()
                alert_id = device.mq.send_alert(b"fleet", b"authenticated recovery probe")
                if not wait_for(lambda: all(item[1] != alert_id for item in device.outbox.queued()),
                                timeout=8, step=0.002):
                    raise TimeoutError("fleet alert has no durable acknowledgement")
                accepted_time = perf_counter_ns()
                if b"RH" not in observed and b"CH" not in observed:
                    raise RuntimeError("E2E establishment was not observed")
                outcome = "success" if tls_reused and b"RH" in observed and b"CH" not in observed else "fallback"
            except TimeoutError:
                outcome = "timeout"
            except Exception:
                # Fixture failures are kept in the batch without logging opaque exceptions or credentials.
                outcome = "failure"
            return {"role": "device", "event": "fleet_device_outcome", "device": device.did.decode(),
                    "time_ns": perf_counter_ns(), "outcome": outcome, "queue_ns": started - offered,
                    "ack_through_ns": accepted_time - offered if accepted_time is not None else None,
                    "tls_reused": tls_reused, "e2e_resumed": b"RH" in observed and b"CH" not in observed}

        with ThreadPoolExecutor(max_workers=min(count, MAX_PARALLEL)) as executor:
            futures = [executor.submit(recover, device) for device in devices]
            broker_before = process_cpu(broker.proc.pid)
            cpu_before = resource.getrusage(resource.RUSAGE_SELF)
            offered = perf_counter_ns()
            released.set()
            events = [future.result() for future in futures]
            elapsed = perf_counter_ns() - offered
            cpu_after = resource.getrusage(resource.RUSAGE_SELF)
            broker_after = process_cpu(broker.proc.pid)
        acknowledgements = [event for event in events if event["ack_through_ns"] is not None]
        accepted = {did for did, _, dup in plant.u.alerts if not dup}
        additional = len(plant.u.alerts) - len(accepted)
        metrics = {
            "offered_devices": count,
            "worker_limit": min(count, MAX_PARALLEL),
            "acknowledged_devices": len(acknowledgements),
            "unique_accepted_devices": len(accepted),
            "duplicate_or_extra_accepts": additional,
            "batch_duration_ns": elapsed,
            "settled_per_second": len(acknowledgements) * 1e9 / elapsed,
            "client_utility_driver_cpu_ns": round(1e9 * (cpu_after.ru_utime + cpu_after.ru_stime
                                                        - cpu_before.ru_utime - cpu_before.ru_stime)),
            "broker_cpu_ns": broker_after - broker_before if broker_before is not None else None,
            "median_offered_through_ack_ns": statistics.median(e["ack_through_ns"] for e in acknowledgements)
            if acknowledgements else None,
            "maximum_offer_queue_ns": max(e["queue_ns"] for e in events),
        }
        unexpected = plant.u.internal_errors or any(device.mq.internal_errors for device in devices)
        results = {event["outcome"] for event in events}
        if additional or unexpected or "failure" in results:
            outcome = "failure"
        elif "timeout" in results:
            outcome = "timeout"
        elif len(accepted) != count:
            outcome = "failure"
        else:
            outcome = "fallback" if "fallback" in results else "success"
        return outcome, metrics, events


def run(args):
    return collect(args, CASES, attempt)
