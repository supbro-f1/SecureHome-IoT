# Real cryptography integration status

## Current verified state

The `crypto/` directory is a standalone OpenSSL 3.x C++17 library. It implements and self-tests:

- RSA key generation and RSA-PSS/SHA-256 sign/verify.
- ECDH P-256 shared-secret derivation.
- DER public-key serialization/parsing.
- HKDF-SHA-256 and SHA-256.
- AES-128-GCM encryption/decryption with AAD.
- OpenSSL CSPRNG-backed random bytes.

The GitHub Actions workflow builds this standalone library and runs its CTest self-test. This does **not** compile the OMNeT++ simulation or prove that the simulation uses these primitives.

## Not integrated yet — release blocker

The OMNeT++ modules still use modeled booleans and assumed CPU service times. In particular:

- `TrustedAuthority` does not yet issue an RSA-PSS-signed credential binding a pseudonym, expiry, serial, and device public key.
- `HomeGateway` does not yet hold and use a real RSA signing key, verify TA/device signatures, or create real ephemeral ECDH keys.
- `IoTDevice` does not yet hold a real device signing key or verify gateway signatures.
- M1/M2/M3 transcript binding is a string token, not a canonical length-prefixed SHA-256 digest.
- M4 and DATA are not encrypted/decrypted with AES-GCM; their acceptance still depends on flags.
- DATA non-repudiation signatures are modeled, not generated or verified.
- Attacker outcomes are currently represented by invalid flags rather than cryptographic forgery/tampering against actual ciphertexts and signatures.
- The OMNeT++ build does not currently link `securehome_crypto`.

Consequently, do not describe the current simulation as end-to-end cryptographic, and do not use its attack results as proof that real cryptographic attacks are rejected. The standalone primitive self-test is the only currently automated real-cryptography test.

## Required integration sequence

1. Add cryptographic credential types and canonical, unambiguous length-prefixed serialization. Include protocol version, pseudonym, device signing public key, serial, and expiry in the TA-signed credential.
2. Generate TA, gateway, and device RSA keys during controlled initialization/provisioning. Distribute only trusted public keys; never generate a new identity key on every session.
3. Sign M1 with the gateway key and verify it on the device. M1 must bind SID, gateway nonce, and gateway ephemeral ECDH public key.
4. Verify the TA credential and device M2 signature at the gateway. M2 must bind the credential reference, both nonces, SID, and both ephemeral ECDH public keys.
5. Generate fresh P-256 ECDH key pairs per session, derive the shared secret, hash the canonical transcript, and use HKDF with protocol/domain separation and transcript-derived context.
6. Sign M3 with the gateway key and verify SID plus transcript digest on the device.
7. Protect M4 and DATA using AES-GCM. Bind SID, transcript digest, direction, protocol version, and sequence number as AAD. Enforce nonce uniqueness per key and monotonic receive sequence numbers.
8. For DATA non-repudiation, sign the canonical record (session context, sequence, ciphertext, nonce, and GCM tag) with the device signing key; verify the signature after cheap session/replay checks and successful AEAD verification.
9. Replace all receiver trust decisions based on `sigValid`, `credValid`, and `tagValid` with actual verification results. Keep attack labels only for statistics. Never accept a packet because its ground-truth label or sender-provided boolean says it is valid.
10. Link OpenSSL into the OMNeT++ build, add end-to-end tests for honest M1–M4/DATA, invalid credential, invalid M1/M2/M3 signatures, replay, changed transcript/AAD/ciphertext/tag, expired/revoked credentials, and DATA sequence replay.
11. Keep simulated CPU service-time accounting separate from wall-clock OpenSSL execution. Benchmark cryptographic operations independently and label all assumed vs measured timings.
12. Run the full OMNeT++ experiment matrix and regenerate results only after the integrated modules compile and the end-to-end tests pass.

## Build status

- Standalone crypto CMake build/test: configured in CI; check the workflow run for the actual result.
- OMNeT++ build with OpenSSL-linked modules: **not yet implemented/verified**.
- End-to-end M1–M4/DATA crypto tests: **not yet implemented**.
- Full attack experiment results using real cryptographic verification: **not yet available**.

This file must be updated as each integration milestone is completed. A green standalone crypto self-test alone is not sufficient to mark the project complete.
