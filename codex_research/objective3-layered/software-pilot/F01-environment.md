# Objective 3 F01 integration baseline

- Original checkout: `main` at `7b7acfe3cb38c35cfb4550cc67240a3e33ae40c8`.
- PR #4 branch at integration: `objective3/stateful-pasr-reviewed` at `d1047f74b0cf1731080e3a91b0b05dde6be251c6`.
- Integration branch: `codex/objective3-f01` at `495d581667649e36cbd6241ac91d9b14691121ab`. The branch is under `integration/`.
- Production tree object (`HEAD:pqgrid`): `f0a98ec1b56b4b733c6aac028819ded7257579c2`.
- Existing recovery benchmark blob (`HEAD:tools/bench_recovery.py`): `8eb66eccea136e474f4bec8427440dfe56d35c0d`.
- `local-main.patch` is the complete tracked diff, including the local ignore rules. Its SHA-256 is `ef86112650a518b005903132937800f3d7f1acdfc1f899a819b82201474c471e`.
- `test_telemetry_policy.py` is the byte-for-byte copy of the untracked regression supplied in the original checkout. Its SHA-256 is `dd16d02aea31df0cf9825ea48b46f810006ed11bed7a05229cbbbbf960070022`.

## Docker test environment

Docker Desktop 29.9.1 on macOS 27.2.1 (26B131), Apple M3, 8 host CPU cores and 16 GiB host RAM. The Linux aarch64 engine reports 8 CPUs, 8,319,770,624 bytes of memory and the overlayfs storage driver. The run uses an isolated container's loopback, Mosquitto, ephemeral P-256 test certificates, SQLite and simulated NOR flash.

The test image uses the repository's Debian trixie validation base and test Dockerfile. It was built as `pqgrid-objective3-f01-tests` (image manifest list `sha256:1a79ee6ae8d079bb3abab6b5bc2c0cdd34d5b5b7ef96f0e052a1f53c956455d3`).

| Dependency | Docker test build |
|---|---|
| Mosquitto | 2.0.21-1 |
| Broker/system OpenSSL | 3.5.9, Debian package 3.5.9-1~deb13u1 |
| Client OpenSSL (pyOpenSSL backend) | 4.1.1 |
| Python / SQLite | 3.13.5 / 3.46.1 |
| cryptography / pyOpenSSL | 51.0.0 / 26.5.1 |
| paho-mqtt / pytest | 2.1.0 / 9.1.1 |
| Hybrid group observed by both rollout tests | X25519MLKEM768 |

## Reproduction

From the integration checkout, build the validation base with `design-validation/` as the context, then build the test image from the repository root:

```sh
docker build -t pqgrid-objective3-f01-base design-validation
docker build -f docker/pqgrid-tests.Dockerfile --build-arg BASE=pqgrid-objective3-f01-base -t pqgrid-objective3-f01-tests .
docker run --rm --network none pqgrid-objective3-f01-tests python -m pytest -o addopts= -ra tests/security/test_telemetry_policy.py tests/integration/test_telemetry_policy_mqtt.py
docker run --rm --network none pqgrid-objective3-f01-tests python -m pytest -o addopts= -ra
```

The isolated native macOS virtual environment passed the 13 supplied callback and sender cases. Docker provides the required real broker for the rollout cases.

| Docker validation | Result |
|---|---|
| Supplied regression and signed-policy rollout on full and resumed connections | 15 passed in 3.05 s |
| Complete test suite | 738 passed in 235.69 s, zero skips |
| Complete test suite with benchmark accounting tests at `99435af714dc1b62bbea04cd582ebb86c6572c97` | 741 passed in 234.40 s, zero skips |
