# Dependency review — 3 December 2026

This is a targeted review of the project's TLS/crypto dependencies and tested broker configuration, not an exhaustive scan of every OS package.

| Component | Review and action |
|---|---|
| cryptography 50.0.1 / bundled OpenSSL 4.0.2 | Replaced by cryptography 51.0.0 / bundled OpenSSL 4.1.1. The previous OpenSSL release is in the affected range for the September 2026 X.509 extension-cache concurrency and relative-CRLDP allocation advisories. No project-specific exploit of those library issues was demonstrated; using the patched library removes that known-version exposure. |
| pyOpenSSL 26.5.1 | Retained. Supports cryptography 51.x and includes per-connection callback exception handling fixes. Earlier DTLS-cookie and callback advisories were fixed in 26.0.0; this project uses TLS clients, not DTLS. |
| Mosquitto 2.0.21 / system OpenSSL 3.5.9 | Kept as the local comparison/test environment. The November 2026 Mosquitto password-check advisory includes this Mosquitto version; the documented triggering configuration uses password authentication with OpenSSL 4.0 FIPS and short passwords. This project's rendered broker profile uses mutual certificates/CN identity, no password file, and OpenSSL 3.5.9. This is an applicability judgment, not a general safety claim for that old broker release. Production should use a patched supported broker (2.0.23 or an equivalent vendor backport) and rerun transport tests. |
| December 2026 OpenSSL advisories | The client upgrade includes these fixes. The system 3.5.9 build does not implement the affected ECH/4.x ASN.1 paths; its remaining listed AES-SIV issue is outside this project's AES-GCM/ChaCha20-Poly1305 use. Use a maintained system release for deployment; this run did not rebuild the host OpenSSL or broker. |
| paho-mqtt 2.1.0 | API remains pinned because the project overrides its private TLS wrapper. Real broker tests exercise reconnect, authorization, persistence and both TLS links; this does not constitute a comprehensive upstream advisory scan. |

Sources (primary):

- [cryptography changelog](https://github.com/pyca/cryptography/blob/main/CHANGELOG.rst), release 51.0.0 dated 1 December 2026.
- [pyOpenSSL changelog](https://github.com/pyca/pyopenssl/blob/main/CHANGELOG.rst), release 26.5.1 dated 2 December 2026.
- [OpenSSL September advisory](https://openssl-library.org/news/secadv/20260929.txt), especially CVE-2026-84783 and CVE-2026-35189.
- [OpenSSL December advisory](https://openssl-library.org/news/secadv/20261201.txt).
- [Mosquitto password-check advisory](https://github.com/eclipse-mosquitto/mosquitto/security/advisories/GHSA-878w-672v-qwmf).

Runtime versions are captured in the final benchmark JSON. The canonical Docker image and a patched broker deployment were not built in this environment.
