"""Endpoint-only measurement with production protocol and durable stores."""
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns, thread_time_ns

from conftest import World, make_policy, replace_class
from pqgrid.e2e.handshake import DeviceEndpoint
from pqgrid.persistence.device import DeviceFlash, T_TICKET
from pqgrid.persistence.flash import FlashSim, record_size
from pqgrid.persistence.utility_db import open_utility
from pqgrid.policy import ResumeMode, validate
from pqgrid.suite.sig import mldsa_public_bytes
from pqgrid.wire import peek_tag

from .evidence import collect

CASES = {
    "full": (ResumeMode.NONE, (b"CH", b"SH", b"DF", b"FIN")),
    "enrollment": (ResumeMode.PSK_KEM, (b"CH", b"SH", b"DF", b"NT")),
    "resume": (ResumeMode.PSK_KEM, (b"RH", b"RS", b"DF", b"NT")),
}
DID = b"meter-0001"
DEVICE_CLASS = "smart_meter"


def flash_counts(flash):
    erases = sum(flash.erase_counts)
    return flash.ticks - erases * (flash.page_size // flash.ERASE_CHUNK), erases


class Fixture:
    def __init__(self, directory, mode):
        self.world = world = World()
        self.flash = FlashSim()
        world.policy = make_policy(world.u_static.pk, mldsa_public_bytes(world.cmd_sk),
                                   classes=replace_class(world.policy, DEVICE_CLASS, resume=mode))
        validate(world.policy)
        self.device = world.device(DID, DEVICE_CLASS)
        self.clock = lambda: world.t
        (directory / "fence").mkdir()
        self.utility = open_utility(str(directory / "utility.db"), world.policy, world.u_static, world.cmd_sk,
                                    self.clock, fence_path=str(directory / "fence" / "authority"))
        self.utility.endpoint.registry.add(world.registry.get(DID))

    def close(self):
        self.utility.db.close()

    def exchange(self, tags):
        events = []
        cpu_ns = {"device": 0, "utility": 0}

        def step(role, operation, fn, *args):
            started = perf_counter_ns()
            cpu_start = thread_time_ns()
            result = fn(*args)
            cpu_ns[role] += thread_time_ns() - cpu_start
            events.append(dict(role=role, event=operation, start_ns=started, end_ns=perf_counter_ns()))
            return result

        self.world.t += 1
        programmed, erases = flash_counts(self.flash)
        fence = self.utility.db._read_fence()
        device = step("device", "boot_complete", self.boot)
        after_boot = flash_counts(self.flash)
        utility = self.utility.endpoint
        resume = tags[0] == b"RH"
        if resume and not device.can_resume():
            raise RuntimeError("resume fixture was not enrolled")
        previous_ticket = device.ticket
        start = perf_counter_ns()
        hello = step("device", "hello_encoded", device.resume_hello if resume else device.client_hello)
        reply = step("utility", "hello_processed", utility.on_resume_hello if resume else utility.on_client_hello,
                     DID, hello)
        step("device", "server_reply_verified", device.on_resume_server if resume else device.on_server_hello, reply)
        df = step("device", "df_encoded", device.finished)
        final = step("utility", "df_processed_and_authority_committed", utility.on_finished, DID, df).final
        step("device", "final_verified_and_credential_stored", device.on_final, final)
        end = perf_counter_ns()
        messages = (hello, reply, df, final)
        if tuple(map(peek_tag, messages)) != tags or not device.confirmed:
            raise RuntimeError("unexpected E2E mode")
        if tags[-1] == b"NT" and (device.ticket is None or device.ticket == previous_ticket):
            raise RuntimeError("new E2E authority missing")
        if tags[-1] == b"NT" and self.utility.tickets.store.get(device.ticket.blob) is None:
            raise RuntimeError("current E2E authority missing from SQLite")

        after_exchange = flash_counts(self.flash)
        metrics = {
            "exchange_wall_ns": end - start,
            "e2e_total_bytes": sum(map(len, messages)),
            "e2e_messages": len(messages),
            "e2e_confirmation_round_trips": 2,
            "device_cpu_ns_including_boot": cpu_ns["device"],
            "utility_cpu_ns": cpu_ns["utility"],
            "device_boot_ns": events[0]["end_ns"] - events[0]["start_ns"],
            "boot_through_exchange_ns": end - events[0]["start_ns"],
            "device_cpu_including_boot_ns": cpu_ns["device"],
            "utility_dispatch_cpu_ns": cpu_ns["utility"],
            "e2e_payload_bytes": sum(map(len, messages)),
            "device_boot_programmed_bytes": after_boot[0] - programmed,
            "device_boot_erases": after_boot[1] - erases,
            "exchange_programmed_bytes": after_exchange[0] - after_boot[0],
            "exchange_erases": after_exchange[1] - after_boot[1],
            "utility_fenced_transactions": self.utility.db._read_fence() - fence,
            "device_reserved_flash_bytes": len(self.flash.mem),
            "device_live_flash_bytes": sum(record_size(len(key), len(raw))
                                           for (_, key), (_, raw) in device.flash.store._live.items()),
            "device_credential_bytes": len(device.flash.store.get(T_TICKET) or b""),
        }
        credential = self.utility.tickets.store.get(device.ticket.blob) if device.ticket else None
        metrics["utility_credential_bytes"] = len(credential.encode()) if credential else 0
        for tag, message in zip(tags, messages):
            metrics[f"{tag.decode()}_bytes"] = len(message)
        return "success", metrics, events

    def boot(self):
        return DeviceEndpoint(DID, DEVICE_CLASS, self.world.policy, 1, self.device.static, clock=self.clock,
                              flash=DeviceFlash(self.flash, self.clock))


def run(args):
    with ExitStack() as stack:
        current_block, fixtures = None, {}

        def attempt(case, block, ident):
            nonlocal current_block
            if block != current_block:
                stack.close()
                fixtures.clear()
                current_block = block
            mode, tags = CASES[case]
            if case == "enrollment":
                # Each measured enrollment starts without an earlier credential.
                with TemporaryDirectory() as temp:
                    fixture = Fixture(Path(temp), mode)
                    try:
                        return fixture.exchange(tags)
                    finally:
                        fixture.close()
            if case not in fixtures:
                temp = stack.enter_context(TemporaryDirectory())
                fixture = Fixture(Path(temp), mode)
                stack.callback(fixture.close)
                if case == "resume":
                    fixture.exchange(CASES["enrollment"][1])
                fixtures[case] = fixture
            return fixtures[case].exchange(tags)

        return collect(args, CASES, attempt)
