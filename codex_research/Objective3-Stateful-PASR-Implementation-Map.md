# Objective 3: implementation and file map

The approved implementation replaces sealed-ticket PASR with stateful per-device credentials and covers
both broker-facing TLS links. Current protocol: [STATEFUL-PASR.md](../docs/STATEFUL-PASR.md).
Validation, exclusions and every markdown status: [CLAUDE.md](../CLAUDE.md).

## Implementation order and outcome

1. Replace E2E sealed tickets with a current-credential lookup and atomic parent-handle rotation.
2. Bind complete policy contents and move credential commit from RH to verified DF.
3. Retain device credentials until NT; recover interrupted exchanges through bounded retries or full authentication.
4. Persist one credential/device and fence stale database restores independently of the backup.
5. Persist standard TLS session credentials for device and utility; require TLS 1.3 and fresh hybrid exchange.
6. Replace old test assumptions; add replay, policy collision, compromise, rollback, flash-cut and cold TLS tests.
7. Align all markdown with the implementation; preserve old reports and explicit historical comparisons.

## Exact changed source and validation files

| File | Action | Purpose |
|---|---|---|
| [docker/pqgrid-tests.Dockerfile](../docker/pqgrid-tests.Dockerfile) | Update | Pin and install the TLS backend dependency |
| [pqgrid/e2e/handshake.py](../pqgrid/e2e/handshake.py) | Update | v3 domain, full policy binding, commit-after-Finished and safe retries |
| [pqgrid/e2e/keys.py](../pqgrid/e2e/keys.py) | Update | v3 domain, full policy binding, commit-after-Finished and safe retries |
| [pqgrid/e2e/session.py](../pqgrid/e2e/session.py) | Update | v3 domain, full policy binding, commit-after-Finished and safe retries |
| [pqgrid/mqtt/client.py](../pqgrid/mqtt/client.py) | Add | Both broker-facing TLS connections and standard session serialization |
| [pqgrid/mqtt/device_node.py](../pqgrid/mqtt/device_node.py) | Update | Both broker-facing TLS connections and standard session serialization |
| [pqgrid/mqtt/tls.py](../pqgrid/mqtt/tls.py) | Update | Both broker-facing TLS connections and standard session serialization |
| [pqgrid/mqtt/utility_node.py](../pqgrid/mqtt/utility_node.py) | Update | Both broker-facing TLS connections and standard session serialization |
| [pqgrid/pasr/__init__.py](../pqgrid/pasr/__init__.py) | Update | Stateful per-device credential authority; retire E2E STEK |
| `pqgrid/pasr/stek.py` | Delete | Stateful per-device credential authority; retire E2E STEK |
| [pqgrid/pasr/tickets.py](../pqgrid/pasr/tickets.py) | Update | Stateful per-device credential authority; retire E2E STEK |
| [pqgrid/persistence/device.py](../pqgrid/persistence/device.py) | Update | Durable credentials, bounded TLS cache, CAS and restore fencing |
| [pqgrid/persistence/tls_cache.py](../pqgrid/persistence/tls_cache.py) | Add | Durable credentials, bounded TLS cache, CAS and restore fencing |
| [pqgrid/persistence/utility_db.py](../pqgrid/persistence/utility_db.py) | Update | Durable credentials, bounded TLS cache, CAS and restore fencing |
| [pqgrid/policy/model.py](../pqgrid/policy/model.py) | Update | Canonical policy digest |
| [requirements.txt](../requirements.txt) | Update | Pin and install the TLS backend dependency |
| [tests/integration/test_connect_properties.py](../tests/integration/test_connect_properties.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/integration/test_mqtt.py](../tests/integration/test_mqtt.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/integration/test_reprovision_mqtt.py](../tests/integration/test_reprovision_mqtt.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/integration/test_tls_resumption.py](../tests/integration/test_tls_resumption.py) | Add | Validate current behavior and attack/crash boundaries |
| [tests/security/test_chain_expiry.py](../tests/security/test_chain_expiry.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/security/test_flash_capacity.py](../tests/security/test_flash_capacity.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/security/test_handshake.py](../tests/security/test_handshake.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/security/test_hygiene.py](../tests/security/test_hygiene.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/security/test_reprovision.py](../tests/security/test_reprovision.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/security/test_restart.py](../tests/security/test_restart.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/security/test_restore_generation.py](../tests/security/test_restore_generation.py) | Add | Validate current behavior and attack/crash boundaries |
| [tests/security/test_resume.py](../tests/security/test_resume.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/security/test_stateful_rotation.py](../tests/security/test_stateful_rotation.py) | Add | Validate current behavior and attack/crash boundaries |
| [tests/security/test_time_freshness.py](../tests/security/test_time_freshness.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/unit/test_pasr.py](../tests/unit/test_pasr.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/unit/test_sizes.py](../tests/unit/test_sizes.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/unit/test_tls_cache.py](../tests/unit/test_tls_cache.py) | Add | Validate current behavior and attack/crash boundaries |
| [tests/unit/test_utility_db.py](../tests/unit/test_utility_db.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/unit/test_utility_loop.py](../tests/unit/test_utility_loop.py) | Update | Validate current behavior and attack/crash boundaries |
| [tests/unit/test_vectors.py](../tests/unit/test_vectors.py) | Update | Validate current behavior and attack/crash boundaries |
| [tools/bench_objective3.py](../tools/bench_objective3.py) | Add | Measure identical E2E fixtures with RAM and durable utility state |
| [tools/mutation_check.py](../tools/mutation_check.py) | Update | Update obsolete checks; retain explicit mutation pattern audit |

## Documentation and preserved material

All 22 non-report markdown files from the baseline were updated. Four markdown reports remain unchanged,
as do raw experiment results and historical reference implementations. The new operating contract and CLAUDE
register distinguish current behavior, old measurements and deployment work still required. The standalone
Objective 1 repository remains unchanged; its proposed README scope note has not been applied. See the CSV
for every primary-repository path, including unchanged source/PDF files.

## Deployment review

Additional evaluation requirements and the remaining TLS/E2E measurement gaps are recorded in
[Objective3-Layered-Metrics-Plan.md](Objective3-Layered-Metrics-Plan.md). This documentation audit changes
the plan, CLAUDE status, roadmap, protocol measurement note and file register; it does not implement or run
the additional benchmarks. The user's local F01 telemetry-policy implementation still needs to be reconciled.

The [detailed execution plan](Objective3-Layered-Evaluation-Execution-Plan.md), especially section 14,
maps the next runtime, harness, test and documentation work to specific paths. Those paths are planned work,
not additions to the implemented-file inventory above. It includes per-link TLS measurement, a fixed-attempt
sampling policy, application-level recovery completion, fault/load checks and final evidence gates.

Coordinate device and utility upgrades because v3 changes the key-schedule domain. Start with trusted current
registry/policy state and independent authentication; do not migrate old sealed tickets into current authority.
Keep the restore fence outside the database rollback domain. A fence mismatch requires trusted reconciliation,
not resetting the counter. Review the concrete limits and compromise recovery procedure in the operating contract.


## Follow-up review additions

| File | Action | Purpose |
|---|---|---|
| `pqgrid/persistence/flash.py` | Update | Serialize flash mutations/read snapshots across TLS capture and application threads |
| `pqgrid/errors.py` | Update | Remove the invalid claim that an unavailable handle proves cloning |
| `tests/security/test_adversarial_pasr_review.py` | Add | Forged handles, lost NT, invalid binders, expiry and provisioning races |
| `tests/security/test_review_flash_concurrency.py` | Add | Deterministic TLS/outbox and TLS/compaction race reproduction |
| `tests/unit/test_connect_refusal.py` | Add | Reject refused CONNACKs and close failed TLS transports |
| `tools/bench_recovery.py` | Add | Matched disabled/full/resumed/RAM-retained recovery, latency, CPU, allocation, storage, flash and encrypted byte measurements |
| `Objective3-Review-and-Results.md` | Add | Security review findings, limitations and final results |
| `objective3-review/` | Add | New raw samples, regression and mutation receipts |

Existing TLS, MQTT, cache, integration-test and dependency entries above also include the follow-up fixes.
The exact complete inventory is regenerated in `stateful-pasr-file-status.csv`.
