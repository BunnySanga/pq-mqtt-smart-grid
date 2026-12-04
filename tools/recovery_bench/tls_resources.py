"""Cold client processes for isolated TLS CPU, memory and storage probes."""
from contextlib import ExitStack
import os
from time import perf_counter_ns

from .combined import Fixture, process_cpu
from .evidence import collect
from .resources import rss_bytes
from .tls import CASES


def attempt(case, block, ident):
    role, mode = case.split("-")
    resumed = mode == "resumed"
    with ExitStack() as scope:
        fixture = Fixture(scope, True, False, resources=True, enroll=False)
        fixture.boot(role)
        if resumed:
            if fixture.call(role, "connect"):
                raise RuntimeError("credential enrollment was not a full TLS connection")
            fixture.call(role, "cache_ready")
            fixture.workers.pop(role).close()
            fixture.boot(role)

        before = fixture.call(role, "snapshot", True)
        if bool(before["state"]["tls_cache_bytes"]) != resumed:
            raise RuntimeError("incorrect initial TLS cache state")
        pids = {role: fixture.workers[role].process.pid, "broker": fixture.broker.proc.pid}
        traffic_before = fixture.stream_totals()[role]
        baseline_rss = {name: rss_bytes(pid, fixture.sampler.page_size) for name, pid in pids.items()}
        before_broker_cpu = process_cpu(pids["broker"])
        fixture.sampler.start()
        started = perf_counter_ns()
        reused = fixture.call(role, "connect")
        fixture.call(role, "cache_ready")
        after = fixture.call(role, "snapshot")
        after_broker_cpu = process_cpu(pids["broker"])
        traffic_after = fixture.stream_totals()[role]
        last_rss = {name: rss_bytes(pid, fixture.sampler.page_size) for name, pid in pids.items()}
        samples = fixture.sampler.finish()

    metrics = {f"{role}_{key}": end - before["cpu"][key] for key, end in after["cpu"].items()}
    metrics["broker_cpu_ns"] = after_broker_cpu - before_broker_cpu
    metrics["broker_cpu_tick_ns"] = 1_000_000_000 // os.sysconf("SC_CLK_TCK")
    metrics["stream_to_broker_bytes"] = traffic_after[0] - traffic_before[0]
    metrics["stream_from_broker_bytes"] = traffic_after[1] - traffic_before[1]
    for name, pid in pids.items():
        series = [sample for sample in samples if sample["pid"] == pid and sample["time_ns"] >= started]
        indicators = [sample["rss_bytes"] for sample in series]
        if baseline_rss[name] is None or last_rss[name] is None:
            raise RuntimeError("process RSS unavailable")
        metrics[f"{name}_rss_baseline_bytes"] = baseline_rss[name]
        metrics[f"{name}_rss_retained_bytes"] = last_rss[name]
        metrics[f"{name}_rss_sampled_peak_bytes"] = max([baseline_rss[name], last_rss[name], *indicators])
        metrics[f"{name}_rss_samples_in_window"] = len(indicators)
        metrics[f"{name}_rss_sample_average_interval_ns"] = (
            (series[-1]["time_ns"] - series[0]["time_ns"]) / (len(series) - 1) if len(series) > 1 else None)
    old, state = before["state"], after["state"]
    for field in ("tls_cache_bytes", "python_current_bytes", "python_peak_bytes"):
        metrics[f"{role}_{field}"] = state[field]
    metrics.update({key: value for key, value in state.items() if key.startswith("cache_")})
    if role == "device":
        metrics["flash_programmed_bytes"] = state["programmed"] - old["programmed"]
        metrics["flash_erases"] = state["erases"] - old["erases"]
        metrics["flash_reserved_bytes"] = state["flash_reserved"]
    else:
        metrics["utility_fenced_transactions"] = state["fence"] - old["fence"]
        metrics.update({key: state[key] for key in ("db_bytes", "wal_bytes", "fence_bytes")})
    events = [event for event in after["events"] if event["time_ns"] >= started]
    if any(event["event"] == "e2e_publish" for event in events):
        raise RuntimeError("unexpected E2E traffic in TLS-only run")
    outcome = "success" if reused == resumed else "fallback" if resumed else "failure"
    return outcome, metrics, events + samples


def run(args):
    return collect(args, CASES, attempt)
