# Fixed-build software campaign

Frozen source: `f1cf2ab8e88de27c6004729f2771a41bc0c0a6ab`. The
[Docker regression receipt](docker-test-results.txt) records **743 passed, zero skips** in 240.27 seconds.
It includes the F01 MQTT rollouts, cold TLS re-establishment, the socket-cleanup regression and
benchmark accounting tests.

See the [socket cleanup follow-up](../socket-cleanup.md) for the earlier fleet failure and why the
campaign was restarted on this production build. The
[expanded pre-fix component results](../software-8deb9a9/README.md) are a separate dataset.

The fixed schedule keeps isolated timings, resource probes, and the primary combined timing separate.
The primary uses 1,000 timed attempts in each of 12 cells. Final results will use the frozen
build's complete ledgers. The [software checklist](../../Objective3-Layered-Evaluation-Execution-Plan.md#software-evaluation-completion-checklist)
distinguishes this validated regression from the remaining campaign and final report.
