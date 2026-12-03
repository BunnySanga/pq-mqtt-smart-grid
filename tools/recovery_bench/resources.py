"""Separate Linux process resource observations."""
from collections import deque
import os
from pathlib import Path
from threading import Event, Lock, Thread
from time import perf_counter_ns


def rss_bytes(pid, page_size):
    try:
        return int(Path(f"/proc/{pid}/statm").read_text().split()[1]) * page_size
    except (FileNotFoundError, ProcessLookupError, IndexError):
        return None


class Sampler:
    def __init__(self, interval=0.002):
        self.interval = interval
        self.roles = {}
        self.samples = deque(maxlen=25_000)
        self.dropped = False
        self.lock = Lock()
        self.stop = Event()
        self.thread = Thread(target=self.run, daemon=True)
        self.page_size = os.sysconf("SC_PAGE_SIZE")

    def watch(self, role, pid):
        with self.lock:
            self.roles[role] = pid

    def start(self):
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            with self.lock:
                roles = tuple(self.roles.items())
            for role, pid in roles:
                size = rss_bytes(pid, self.page_size)
                if size is None:
                    continue
                if len(self.samples) == self.samples.maxlen:
                    self.dropped = True
                self.samples.append({"role": role, "event": "rss_sample", "time_ns": perf_counter_ns(),
                                     "pid": pid, "rss_bytes": size})
            self.stop.wait(self.interval)

    def finish(self):
        self.stop.set()
        if self.thread.ident is not None:
            self.thread.join(1)
        if self.dropped:
            raise RuntimeError("memory sample buffer overflow")
        return list(self.samples)
