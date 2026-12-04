# Project instructions and documentation status

Updated: 3 December 2026. Scope approved by the user: **documentation and code implementation**.
Repository baseline: `7b7acfe3cb38c35cfb4550cc67240a3e33ae40c8`.

## Current design authority

Use [BalaMP-Master.md](BalaMP-Master.md) together with [docs/STATEFUL-PASR.md](docs/STATEFUL-PASR.md).
The latter defines the exact v3 recovery contract and operational limitations. Follow
[IMPLEMENTATION-ROADMAP.md §17](IMPLEMENTATION-ROADMAP.md) for current work status; earlier slice receipts
and historical documents preserve their original evidence context.

The chosen deployment is stateful per-device **PSK_KEM** recovery through MQTT, with standard TLS 1.3
hybrid resumption independently on both broker-facing connections. There is no operational 0-RTT and
no automatic downgrade to PSK-only. PSK remains an explicit comparison profile; the standalone Objective 1
repository remains its own NONE/full-handshake baseline.

## Rules for future changes

- Keep one current E2E credential per device. RH must not consume it; commit replacement only after fresh
  verified DF, using atomic parent-handle CAS, before accepted delivery and NT.
- Bind the complete canonical policy digest, identity, class, firmware, provisioning and lifetimes.
  Full authentication supersedes previous resumption authority; revocation blocks both authentication paths.
- Never persist live E2E traffic keys, nonce counters or ephemeral KEM private keys. TLS resumption credentials
  are separate secrets and must be context-bound, bounded and scrubbed like E2E credentials.
- A lost committed NT may require full authentication. A stale handle is not proof of a clone.
- Preserve the external restore fence outside the database rollback domain. Never reset it to trust an old
  backup. Reconcile authoritative revocations/registry before restoring service. The prototype is single-writer.
- Keep pyOpenSSL/cryptography/paho pinned and rerun real-broker cold-resumption tests on backend changes.
- Keep old reports and raw results unchanged. Label new results by code, environment and measurement scope.
  Never claim MCU energy, WAN latency, formal proof or superiority from a local byte/CPU measurement.

## Current review and validation

The follow-up review, fixes and matched resumption measurements are recorded in
[codex_research/Objective3-Review-and-Results.md](codex_research/Objective3-Review-and-Results.md).
The active dependency pin is cryptography **51.0.0** with pyOpenSSL **26.5.1**; official wheels use
OpenSSL **4.1.1**. Historical validation environments below are retained as evidence, not current requirements.

**Latest recorded full-suite result:** 743 tests passed with no skips in Docker (240.27 s) at `f1cf2ab`, including
real Mosquitto, F01 and the socket cleanup regression. The [fixed-build log](codex_research/objective3-layered/software-f1cf2ab/docker-test-results.txt)
records this run. The 741-test [software pilot log](codex_research/objective3-layered/software-pilot/README.md) and the earlier
723-test run describe preceding builds.

Additional invariants: flash record operations are serialized across TLS and application threads; a refused
MQTT CONNACK never means ready; unknown/stale handles are neutral `credential_misses`, not clone alarms;
TLS setup failure closes its socket, and clients explicitly offer only the configured hybrid groups.

### Measurement-plan audit and local F01 comparison

The [detailed execution plan](codex_research/Objective3-Layered-Evaluation-Execution-Plan.md) records the
methodology and current checklist. F01 was reconciled with the original Mac work in an isolated checkout and
integrated at `495d581`. Both endpoints enforce the active policy for raw telemetry. All 13 supplied cases
and both real-broker policy rollout cases passed.

The [software pilot evidence](codex_research/objective3-layered/software-pilot/README.md) contains separate
TLS tables for both roles, isolated full/enrollment/resumed E2E measurements, 360 combined attempts, and
queued-alert, warm-reuse, credential-loss, storage and diagnostic resource runs. The
[final Docker software evaluation](codex_research/objective3-layered/software-f1cf2ab/README.md)
records 12,000 timed attempts, with 11,998 verified recoveries and two pre-handshake Mosquitto
readiness failures. It includes the final PDF, raw ledgers and separate resource, fleet and
supplemental runs. Hardware is outside the current evaluation.

The [socket cleanup follow-up](codex_research/objective3-layered/socket-cleanup.md) records the fleet
enrollment failure found during expanded evaluation, the correction in the shared MQTT client, and the
campaign restarted on the corrected production code.

## Initial implementation validation (before the follow-up review)

| Check | Result and scope |
|---|---|
| Full regression suite | **706 passed**, no skips, in 342.40 s; includes real Mosquitto integration |
| Two additional security cases | Added afterward; focused stateful run **10 passed** (includes those two) |
| Final targeted rerun | **71 passed** after test-name/comment cleanup; sizes, resume, restart and stateful attacks |
| Restore/cache/capacity follow-up | **18 passed**; includes every programmed-byte interruption of TLS cache replacement and worst-case flash compaction |
| Focused mutation analysis | **13/13 protections detected**; 11 first pass, two additional cases closed the class/provisioning test gaps |
| Mutation target audit | All **232** current patterns resolve exactly once; the entire historical mutation campaign was not rerun |
| Existing reports/raw outputs | 14 blobs hash-identical to the pinned baseline; excluded markdown listed below |
| Local benchmark | 100 measured iterations + 10 warmups per mode/path; reproducible via `tools/bench_objective3.py` |

Environment: Linux x86_64, Python 3.12.16, cryptography 50.0.1, pyOpenSSL 26.5.1 (bundled OpenSSL 4.0.2),
paho-mqtt 2.1.0, pytest 9.1.1, Mosquitto 2.0.21; broker/system OpenSSL 3.5.9.
This is a **local substitute environment**, not a new canonical Docker or hardware validation run.
The Docker recipe is updated but was not built here.

Measured E2E results for the same `meter-0001 / smart_meter` identity, PSK_KEM mode:
full establishment **5,053 B**, resumption **2,757 B** (wire payload only). With durable SQLite and the fence,
local end-to-end handshake medians were **2.189 ms full** and **1.821 ms resumed**. These exclude network,
TCP/TLS/MQTT and device-flash cost; they are not reconnection latency claims. A current credential record is
242 encoded bytes plus database/index overhead. Raw new measurements:
[codex_research/stateful-pasr-local-benchmark.json](codex_research/stateful-pasr-local-benchmark.json).

Real-broker tests recreate the device/utility objects and TLS contexts, discard live E2E state, deserialize
credentials and verify resumption and a hybrid group on both TLS links. E2E stateful recovery then completes.

## Markdown status register

Every markdown file present in the pinned primary-repository tree is listed below. “Historical notice”
means the body stays a baseline record; the notice points to current behavior. Reports are excluded by request.

| File | Status |
|---|---|
| [BalaMP-Audit.md](BalaMP-Audit.md) | **Excluded; unchanged report** |
| [BalaMP-Master.md](BalaMP-Master.md) | Updated current design/implementation status; prior evidence labeled historical |
| [BalaMP-Rationale.md](BalaMP-Rationale.md) | Updated historical-scope notice; baseline body preserved |
| [BalaMP.md](BalaMP.md) | Updated historical-scope notice; baseline body preserved |
| [IMPLEMENTATION-ROADMAP.md](IMPLEMENTATION-ROADMAP.md) | Updated current design/implementation status; prior evidence labeled historical |
| [design-validation/README.md](design-validation/README.md) | Updated historical-scope notice; baseline body preserved |
| [design-validation/constrained-audit/README.md](design-validation/constrained-audit/README.md) | Updated historical-scope notice; baseline body preserved |
| [preparation/Chapter-01-The-Whole-Story.md](preparation/Chapter-01-The-Whole-Story.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-02-Smart-Grid-and-Its-Messages.md](preparation/Chapter-02-Smart-Grid-and-Its-Messages.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-03-MQTT-From-Zero.md](preparation/Chapter-03-MQTT-From-Zero.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-04-Symmetric-Cryptography.md](preparation/Chapter-04-Symmetric-Cryptography.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-05-Public-Key-Cryptography-and-TLS.md](preparation/Chapter-05-Public-Key-Cryptography-and-TLS.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-06-Quantum-Threat-and-PQC.md](preparation/Chapter-06-Quantum-Threat-and-PQC.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-07-Problem-Approach-and-Objectives.md](preparation/Chapter-07-Problem-Approach-and-Objectives.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-08-Architecture-and-Threat-Model.md](preparation/Chapter-08-Architecture-and-Threat-Model.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-09-Tiers-and-Signed-Policy.md](preparation/Chapter-09-Tiers-and-Signed-Policy.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-10-End-to-End-Handshake.md](preparation/Chapter-10-End-to-End-Handshake.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-11-ALERT-Tier.md](preparation/Chapter-11-ALERT-Tier.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-12-CONTROL-Tier.md](preparation/Chapter-12-CONTROL-Tier.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-13-Policy-Updates-and-Robustness.md](preparation/Chapter-13-Policy-Updates-and-Robustness.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-14-Code-Tour-and-Docker.md](preparation/Chapter-14-Code-Tour-and-Docker.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/Chapter-15-Results-Limits-and-Viva.md](preparation/Chapter-15-Results-Limits-and-Viva.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [preparation/README.md](preparation/README.md) | Updated scope/link consistency; Objective 3 previews corrected where relevant |
| [results/OBJECTIVE1-REPORT.md](results/OBJECTIVE1-REPORT.md) | **Excluded; unchanged report** |
| [results/objective1-scenarios.md](results/objective1-scenarios.md) | **Excluded; unchanged report** |
| [results/objective1.md](results/objective1.md) | **Excluded; unchanged report** |

New current files include `CLAUDE.md`, `docs/STATEFUL-PASR.md`,
`codex_research/Objective3-Review-and-Results.md`, the new `codex_research/objective3-review/` evidence,
`codex_research/Objective3-Stateful-PASR-Implementation-Map.md` and
`codex_research/stateful-pasr-file-status.csv`. The additional
`codex_research/Objective3-Layered-Metrics-Plan.md` records the measurement audit and outstanding experiments.
`codex_research/Objective3-Layered-Evaluation-Execution-Plan.md` adds the detailed work packages, proposed
file changes, resource methodology, evidence contract and acceptance checklists; all execution items remain pending.
The new `docs/history/PASR-v2.2.md` preserves the superseded
master PASR section explicitly as history. No existing report was rewritten.

## Code and other files

The complete per-path inventory is [stateful-pasr-file-status.csv](codex_research/stateful-pasr-file-status.csv).
The implementation map names every changed/new/deleted source, test and dependency file and its purpose.
Files not changed are recorded as unchanged, not asserted to have received a line-by-line audit.

| Scope | Updated / not updated |
|---|---|
| Current E2E, persistence, MQTT TLS, policy digest | Updated; exact paths in implementation map |
| Current production `pqgrid/pasr/stek.py` | Deleted; no longer used by the stateful path |
| Test and mutation assumptions | Updated for v3; old measurements remain historical |
| Dependencies / test Docker recipe | Updated for pinned pyOpenSSL backend |
| `design-validation/reference/` and its experiments | Unchanged historical comparator code |
| Existing `results/` and all nested experiment result directories | Unchanged |
| `BalaMP-Audit.md` | Unchanged excluded report |
| PDFs and externally supplied research reports | Unchanged; not rewritten |
| Standalone Objective 1 repository | Unchanged; its proposed README scope note has not been applied |
| Original saved documentation plan | Remains an original planning snapshot; this file records the later approval of code too |
| Referenced `EndSem-Report-and-PPT/` materials absent from this source tree | Not available here; not updated |

## Remaining release work

The user subsequently authorized security review, bug fixes, final comparison measurements and GitHub
publication. The previous rejected publication is superseded by that explicit request. Publish the reviewed
changes on a review branch; the separate Objective 1 repository remains unchanged.

Formal analysis of the custom E2E composition; target MCU RAM/energy/endurance; WAN and outage-scale tests;
production database/key protection; external-fence deployment and a trusted restore drill. A missing/mismatched
fence stops service, and the adjacent prototype fence cannot detect rollback of the entire directory.
The 32 KiB flash profile fits the stated worst case (12,022 B required, 12,068 B conservative bank capacity);
larger outboxes may require more flash. Durable TLS credentials are capped at 1,536 DER bytes.
