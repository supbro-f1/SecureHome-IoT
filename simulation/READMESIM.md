# OMNeT++ simulation — Smart Home IoT authentication

This directory implements the simulation described in Appendix A of
[`../README.md`](../README.md) for the hybrid protocol of §5: **RSA-PSS + ECDH P-256 +
HKDF-SHA-256 + AES-128-GCM**, rotating pseudonyms, gateway credential
caching, TA tracing and revocation.

> **Honesty note — modelled, not measured, cryptography.**
> This is a *first working version* in the sense of README Appendix A: the
> message flow, state machines, queues, cache and attack decisions are
> simulated with **modelled** cryptographic outcomes (`sigValid`,
> `credValid`, `tagValid` — whether the sender held the key a real
> verification would need) and **assumed** CPU service times
> (`Common.h`: RSA-3072 sign 1900 µs / verify 140 µs, RSA-2048 sign
> 650 µs / verify 45 µs, ECDH 85 µs, AES-GCM 2 µs — desktop-class
> order-of-magnitude guesses, **not measurements**), scaled by
> `cpuSlowdown` (default 8× for constrained devices, 1× for the gateway).
> Accept/reject decisions and byte counts are exact for the modelled
> protocol; every delay/CPU number inherits the timing assumptions.
> Before quoting a number, replace the timings with a benchmark of the
> real implementation (future work, below) and re-run.

## Modules

| Module | File | Role (report) |
|---|---|---|
| `Medium` | `Medium.h/.cc` | Broadcast home radio: 30 m range, 6 Mbit/s, distance-dependent loss, **per-sender transmission serialization** (a small packet sent back-to-back cannot overtake a large one ahead of it). No MAC collisions — same simplification as CL-CPPA. |
| `TrustedAuthority` | `TrustedAuthority.h/.cc` | Registration, pseudonym-credential issuance (§5.2), protected pseudonym→identity mapping used only for tracing (§5.5), revocation (§5.6). Wired backhaul to the gateway; never on the radio, never contacted per session. |
| `HomeGateway` | `HomeGateway.cc` | Gateway verifier (§§5.3, 8): single CPU queue for challenge signing / M2 verification / data decryption; **cheap checks first** (pending challenge, nonce, revocation list, expiry, used pseudonym, cache lookup) before any RSA verification; credential cache keyed by a 4-byte tag; re-broadcasts the revocation list; reports implausible data to the TA. Also acts as the *NetworkMonitor*: it records per-kind decisions (`rx:<kind>:<result>` scalars), cache hits/misses, queue length and CPU utilisation. |
| `IoTDevice` | `IoTDevice.cc` | Constrained device (§5): full M1–M4 state machine on its own slowed CPU queue, session timeouts/retries, AES-GCM protected telemetry, and the two credential policies of §9.6 (`perSession` vs `shortLived`). One device may take the `misbehaving` insider role. |
| `Attacker` | `Attacker.cc` | Roles: `forger`, `replayer`, `modifier`, `rogueGateway`, and `flooder` (1 kHz unauthenticated REQ flood). Ground-truth labels are used **only** for counting, never for decisions. |

The suggested project layout is kept, with two deliberate deviations: statistics are
collected where they are produced (gateway/devices/TA) and aggregated by
`analyze_sim.py` — the monitor *function* without a separate
pass-through module — and attackers are one module type parameterised by
`role`, as in CL-CPPA.

## What was taken from CL-CPPA-VANETs — and what was not

Adopted (structure and method, from
<https://github.com/ZGxED/CL-CPPA-VANETs>): standalone broadcast medium
(no INET/Veins dependency), separate authority module, per-node CPU
queue with service times, attacker modules with statistics-only ground
truth, cheap-checks-before-expensive-crypto ordering, periodic
revocation-list broadcast (their RSU/CRL pattern, here at the gateway),
the cached-mode *tag* idea (see below), `omnetpp.ini` experiment
configs, and `analyze_sim.py` + `run_all.sh`.

Deliberately **not** copied, because they do not fit this model: the
certificateless Schnorr-like signature and batch verification (this
scheme is RSA-PSS signatures + ECDH by design, §5–6; RSA does not batch
that way), vehicle mobility/highway geometry, and the Sybil role (the
IoT attacker model of §7.1 has no per-epoch pseudonym cap).

Two improvements came out of the adaptation:

1. **Cached mode needs a tag.** A **4-byte cache tag** replaces the 808-byte credential + TA signature after a full presentation. With session-binding fields, RSA-3072 M2 is 1,305 B in full mode and 501 B in cached mode. The tag is issued in M3 and lets the gateway retrieve the validated credential. It saves 804 B on M2, at the cost of linkability while the short-lived credential is reused.
2. **Cheap-first verification order.** §5.3 lists TA-credential
   verification first; the gateway here checks pending challenge, nonce,
   revocation, expiry, used-pseudonym and cache *before* any RSA
   operation (CL-CPPA Phase C order), so forged/replayed/revoked traffic
   costs ~0.5 µs instead of an RSA verification. The `Attacks` results
   show the effect directly.

## Protocol flow as simulated

```
Device                     Gateway                      TA (off-radio)
  |--- REQ (request challenge, 32 B) --->|                |
  |<-- M1 {N_G, Q_G, SID, sigma_G} ------|                |
  |    verify sigma_G (device CPU)       |                |
  |<-- forged M1 (rogue gateway) --------|  (invalid signature rejected)
  |--- M2 {Cred/tag, N_G, SID, N_D, Q_D, sigma_D} ------->|
  |    signature binds both nonces, Q_G, Q_D and SID       |
  |<-- M3 {SID, TH, sigma_G2 [, cache tag]}-|              |
  |<-- M4 {SID, TH, ciphertext, IV, GCM tag}|              |
  |    SID + TH are authenticated as AES-GCM AAD            |
  |--- DATA {SID, TH, ciphertext, IV, tag} ->|            |
  |                                        |--- report implausible data --->|
  |                                        |<-- trace pseudonym, revoke ---|
  |<-- REVLIST (revoked pseudonyms) ------|   (gateway re-broadcasts)
```

Credential issuance (§5.2) and tracing (§5.5) run over protected
channels modelled as direct calls, not radio traffic — issuance is
offline per session policy, tracing only after a report. Plausibility
(reading = 999) is an *external* sensor-consistency check at the
gateway, not a cryptographic decision; cryptography correctly accepts
the misbehaving packet (`misbehaving:ok = 1`), and tracing/revocation
is what stops the device afterwards.

## Build and run

Needs OMNeT++ 6 (developed and run with **6.5.0**). No other library:
unlike CL-CPPA there is no OpenSSL-linked crypto library in this model
yet, so `opp_makemake` needs no extra include/link flags.

Linux / macOS / MSYS2:

```bash
OMNETPP_ROOT=~/tools/omnetpp-6.5.0 ./run_all.sh all    # build, run all experiments, summarise
OMNETPP_ROOT=~/tools/omnetpp-6.5.0 ./run_all.sh demo   # GUI (Qtenv) Demo scenario
```

Windows (OMNeT++ installer layout, tested with 6.5.0 at
`C:\omnetpp-6.5.0`): use the PowerShell wrapper, which runs the same
script inside the OMNeT++ MinGW/MSYS2 shell:

```powershell
.\run_all.ps1 all
.\run_all.ps1 demo     # opens Qtenv (needs a desktop session)
```

`run_all.sh` targets are `build|demo|attacks|rogue|dos|scale|rsa|slow|all`.
Run `./run_all.sh rogue` for the isolated rogue-gateway test, or
`./run_all.sh dos` for the flood/rate-limit experiment (Windows:
`./run_all.ps1 dos`). The `all` target includes both scenarios.
Raw results land in `results/`; the analyser writes
[`../results/simulation/summary.md`](../results/simulation/summary.md)
and PNG charts next to it.

## Experiments (`omnetpp.ini`, README Appendix A)

| Config | Question | Settings |
|---|---|---|
| `Demo` | GUI walkthrough | 8 devices, 1 attacker of each kind, 1 misbehaving device, short-lived credentials |
| `Attacks` | Replay / modification / device impersonation (+ insider tracing) | 20 devices, per-session pseudonyms, 3 repetitions, 60 s |
| `RogueGateway` | Gateway impersonation / mutual-authentication check | 1 device, 1 rogue gateway, 10 s; expect invalid M1 rejection and zero completed sessions |
| `DoS` | Unauthenticated challenge-request flood | 1 flooder sends at 1 kHz; gateway throttles each source to one challenge per 100 ms and records `rateLimitedRequests` |
| `Scale` | Device count + credential caching (§9.6 Modes A/B) | 5/10/20/40/80 devices × `perSession`/`shortLived`, RSA-3072, 2 reps |
| `CacheCompare` | Cache benefit isolated | 10/40 devices, short-lived reuse, cache on vs off |
| `RsaCompare` | RSA-2048 vs RSA-3072 | 20 devices, both key sizes, 2 reps |
| `SlowDevices` | What-if: constrained CPUs | `Scale` grid with device `cpuSlowdown = 30` (assumption) |

The gateway checks that every DATA packet's SID and transcript binding match the active session, and that SID/transcript are covered by the AES-GCM AAD. A packet from an older or different session is rejected and counted in the relevant decision counter. Revocation processing removes matching active sessions as well as cached credentials. Active sessions also expire after `sessionLifetime` (default 12 s); keep this aligned with `IoTDevice.sessionDuration`. Rate limiting uses the actual radio sender recorded by `Medium`, not the packet's claimed `originModule`. The device records `rogueGatewayRejects`; the rogue-gateway
attacker records `rogueGatewayChallengesSent`.

Metrics: authentication delay (`IoTDevice.authDelay`),
communication overhead (packet byte lengths from §9; the analyser
reports device-side bytes/session — REQ + M2 + data — so compare
*between* configs, not as a total-session figure), success rate and
attack rejection rate (gateway `rx:` matrix), gateway/device CPU
utilisation and queueing delay (`procDelay`, `queueLength`).

## Limitations and next steps

- Modelled crypto timings (see the honesty note). Next step per
  Appendix A: a small OpenSSL benchmark program (RSA-PSS sign/verify
  for 2048/3072, ECDH P-256, AES-128-GCM on this machine and, ideally, a
  constrained board), then replace the constants in `Common.h` — the
  simulation structure does not change. Implementing the *real*
  protocol in the modules (as CL-CPPA does with its library) is the
  step after that.
- Cryptographic operations remain modelled outcomes, not real signature
  verification or encryption. The rogue-gateway scenario validates the
  state-machine response to an invalid signature flag; it does not execute
  RSA-PSS verification.
- No MAC contention/collisions and no IP/MAC identifiers: the
  network-level unlinkability limits of §7.7 are therefore *not*
  modelled (pseudonym/tag linkability at the application layer is).
- Medium loss is a simple distance-based probability; the house is one
  broadcast domain (no walls/rooms, no multi-hop mesh).
- Revocation propagation has a trace delay (default 1 s) plus the
  gateway list; a revoked device keeps trying and is rejected cheaply —
  see `rx:revoked:*` and `credentialsRefusedRevoked` in the results.

### Protocol-hardening revision notes

- M2 now carries N_G and SID in addition to N_D, Q_D, the credential reference and device signature. Its signature is defined over a canonical transcript containing both nonces, both ephemeral ECDH public keys, the credential reference and SID.
- M3 carries the SHA-256 transcript digest (TH), and its signature binds TH to the SID. M4 and DATA carry SID + TH as AES-GCM AAD context; mismatched session context is rejected.
- Wire-size helpers in `Common.h` now calculate RSA-3072 full M2 = 1,305 B, cached M2 = 501 B, M3 = 432 B (436 B with cache tag), and M4 = 92 B. A full Mode-A exchange is 2,310 B; a later cached exchange is 1,510 B. These are application-layer estimates and exclude the initial REQ and lower-layer headers.
- Each DATA record is individually RSA-PSS signed as well as AES-GCM protected. With a 32-byte payload and RSA-3072, the modeled DATA packet is 500 B (SID + transcript digest + sequence + payload + IV + GCM tag + signature). Each record adds one RSA sign and one RSA verify; the handshake totals above exclude DATA.
- The simulation uses a deterministic transcript token and boolean verification outcomes for state-machine testing only. A production implementation must use canonical encoding, SHA-256, real RSA-PSS, ECDH, HKDF and AES-GCM.
- The checked-in `results/simulation/` summary was regenerated after the session-binding and packet-size changes. Re-run all experiments after any further model/code changes before citing the results.
- The DoS experiment models per-source REQ throttling; it does not model RF jamming, distributed source spoofing, or full network-stack queue exhaustion. Rate limiting is a mitigation, not a proof of availability.

The `replayer` also resends captured DATA records. Their original sequence number and transcript binding are unchanged, so the gateway rejects them as `replay` after the original record has been accepted. Every modeled DATA record carries an RSA-PSS signature outcome as well as its AES-GCM tag; tampering invalidates the tag and signed-record verification.
