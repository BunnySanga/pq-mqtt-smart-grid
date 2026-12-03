# Learning Guide: PCHC-MQTT from zero

> **Scope checked 2026-12-03.** Objective 1 explanations and measured results below describe the standalone
> baseline. For the full project's implemented stateful Objective 3 recovery, use
> [the current contract](../docs/STATEFUL-PASR.md) and [file/evidence status](../CLAUDE.md).
> Earlier TLS lifetimes and performance figures are observations from that baseline, not universal guarantees.


A step-by-step guide to our project for someone who starts knowing nothing about it. Each chapter builds on the one
before. Objective 1 (PCHC-MQTT) is covered in depth; Objectives 2 and 3 appear only as a preview, because they are next
semester's work. Everything is explained with **our** system: our devices (`meter-0001`, `der-0001`), our topics, our
code and our measured bytes.

**How to use it:** read one chapter, answer its "Check yourself" questions out loud, then go on to the next. Every
chapter ends with a word list and with the connection cost and per-message cost of what it describes.

## Chapters

| # | Chapter | Status |
|---|---|---|
| | **Part A: The world we work in** | |
| 1 | [The whole story in plain words](Chapter-01-The-Whole-Story.md) | Ready |
| 2 | [The smart grid and its messages](Chapter-02-Smart-Grid-and-Its-Messages.md) | Ready |
| 3 | [MQTT from zero](Chapter-03-MQTT-From-Zero.md) | Ready |
| | **Part B: The cryptography you need** | |
| 4 | [Symmetric cryptography: secrecy, integrity, AEAD, hashes, MACs, HKDF, sequence numbers](Chapter-04-Symmetric-Cryptography.md) | Ready |
| 5 | [Public-key cryptography and TLS 1.3: key exchange, KEMs, signatures, certificates](Chapter-05-Public-Key-Cryptography-and-TLS.md) | Ready |
| 6 | [The quantum threat and post-quantum cryptography: ML-KEM, ML-DSA, SLH-DSA, hybrids](Chapter-06-Quantum-Threat-and-PQC.md) | Ready |
| | **Part C: The problem and our approach** | |
| 7 | [The problem, our approach, and the objectives](Chapter-07-Problem-Approach-and-Objectives.md) | Ready |
| | **Part D: Objective 1 in depth** | |
| 8 | [The architecture and the threat model](Chapter-08-Architecture-and-Threat-Model.md) | Ready |
| 9 | [The tiers and the signed policy](Chapter-09-Tiers-and-Signed-Policy.md) | Ready |
| 10 | [The end-to-end handshake, step by step](Chapter-10-End-to-End-Handshake.md) | Ready |
| 11 | [The ALERT tier](Chapter-11-ALERT-Tier.md) | Ready |
| 12 | [The CONTROL tier: commands, GRANT and SETPOINT, broadcasts](Chapter-12-CONTROL-Tier.md) | Ready |
| 13 | [Policy updates and robustness](Chapter-13-Policy-Updates-and-Robustness.md) | Ready |
| | **Part E: How we built and proved it** | |
| 14 | [A tour of the code, with hands-on runs in Docker](Chapter-14-Code-Tour-and-Docker.md) | Ready |
| 15 | [Results, limitations, Objectives 2 and 3, and viva preparation](Chapter-15-Results-Limits-and-Viva.md) | Ready |

## Your questions, and where they are answered in full

Questions you asked while learning. Each got a short answer in chat; the chapters named here cover them properly.

| Question | Short answer | Covered in |
|---|---|---|
| Does a meter talk to the broker directly, or through other devices? | One TLS connection to the broker; the routers on the way cannot read it. Tiny meters sit behind a gateway | Ch 2 §2.3–2.4; Ch 8 §8.3 (the network attacker on the path) |
| Post-quantum keys are 37× and signatures 52× bigger, so how can an alert add only 73 B? | The key exchange is paid once per session; every message after that uses small symmetric cryptography. Signatures are paid only on commands | Ch 4 §4.2, §4.11–4.12; Ch 6 §6.11; Ch 11 §11.3 |
| What is in the connection cost, and why is it so long? | Four hybrid post-quantum objects are 92% of the 4,998 B handshake; the TLS connection adds its own hybrid key shares (50% of 4,695 B) | Ch 2 §2.9–2.10; Ch 5 §5.10; Ch 8 §8.10; Ch 10 §10.14; Ch 15 §15.4 |
| The "3 rules", why SLH-DSA, where ML-KEM and ML-DSA are used, the burden, and use today | Signed / strongest wins + default CONTROL / no downgrade. Each algorithm has one job. The burden is about +6.7 KB per cold start and +3.2 KB per command. Hybrid ML-KEM is already the default on the web | Ch 1 §1.9–1.10; Ch 6 §6.8–6.12; Ch 9 §9.8 |
| Messages are already encrypted, so why must the policy be signed, and why does the broker check it too? | Encryption protects each message; the signature protects the rulebook that chooses the protection and names the keys. Device, utility and broker each use the policy for a different job, so each checks it | Ch 8; Ch 9 §9.7 |
| Why is the signed policy 12 KB when it has only four rules? | 90% is the SLH-DSA signature (7,856 B) and the utility's two public keys (1,952 + 1,216 B). The rules and settings are under 800 B | Ch 2 §2.3; Ch 9 §9.10 |
| Why can't tiny C0/C1 meters run the design? | No modem, too little RAM (needs 16.7 KB at once; they have 6–16 KB), too little flash, too slow a processor. A gateway does the security for them | Ch 2 §2.3–2.4 |
| What is a "policy class", and how is it different from C0–C4? | C0–C4 says how big a chip is. A policy class (`smart_meter`, `der_ctrl`, `c2_meter`) is a named set of settings in the signed policy that every device of that kind must use | Ch 2 §2.3; Ch 9 §9.9 |

## Where the facts come from

Everything here matches the end-semester report (`EndSem-Report-and-PPT/`) and the Objective 1 results
(`objective 1/results/OBJECTIVE1-REPORT.md`). Numbers carry the same labels as the report:

- **[DOCKER]** measured in our testbed on a laptop (never a meter measurement);
- **[LIT]** taken from published measurements;
- **[ANALYTICAL]** calculated;
- **[SIM]** simulated (used only for the full project's previews in Chapter 15).

**About the code links.** The chapters link to the pinned standalone Objective 1 GitHub snapshot at
`c0b168fe9e7768f39f142f37bec6067b08aed652`; access requires permission to that repository. The `pqgrid/`
folder in this repository is the current full three-objective project. Objective 1's original measured
numbers belong to its pinned standalone code, not to the later v3 recovery implementation.
