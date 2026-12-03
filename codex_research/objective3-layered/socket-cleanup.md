# Software evaluation follow-up: MQTT loop cleanup

The first expanded run completed 400 isolated TLS attempts, 300 direct E2E attempts and 120 isolated
TLS resource probes. It stopped at the fleet stage with six successful batches and three failed during
initial enrollment. These measurements and failures are retained as
[pre-fix evidence](software-8deb9a9/README.md).

The repeat reproduced the same pattern. Broker notices still recorded accepted clients, but the driver
did not see CONNACK. The two detailed enrollment diagnostics recorded 1,027 and 1,031 open descriptors.
Paho 2.1.0's Python loop waits using `select()` and creates a wakeup socket pair every time the loop
starts. The stopped loop left those sockets open for later object cleanup. During repeated fleet
fixture recreation, descriptors accumulated beyond the loop's selectable range.

At `f1cf2ab`, `ResumingClient` releases the wakeup pair when the network thread exits, before the
client advertises that the thread has stopped. The production TLS transport continues to follow Paho's
disconnect and reconnect handling. There is a regression for two successive loop lifetimes using real
socket pairs. The fixed-source trial passed 17 focused Docker tests and all nine local fleet batches,
including three 100-client bursts.

## Restarted campaign

The software campaign was restarted at `f1cf2ab8e88de27c6004729f2771a41bc0c0a6ab`, in Docker image
manifest `sha256:6f18acfbff373e206ec54cd18c2606660091e9540a235e879b603fd0f9fabdf0`.
The local container is `pqgrid-obj3-software-f1cf2ab` and writes its evidence under
`/tmp/software-evaluation` inside the container. Runs from before and after the production change
remain separate.

The stages run serially. The full Docker regression gates the component, resource, fleet and credential
loss diagnostics. The primary schedule is 1,000 timed attempts per A-D/restart cell, ten blocks,
three warmups per cell, scheduling seed 301, a 30-second attempt limit, and a six-hour primary wall
budget. Each completed attempt is retained. Hardware implementation is excluded.

The [fixed-build regression](software-f1cf2ab/README.md) passed 743 tests without skips and advanced
the campaign to component timing.
