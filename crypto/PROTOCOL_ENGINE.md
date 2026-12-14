# Protocol cryptography engine

This directory contains OpenSSL-backed primitives and a protocol-level helper layer.

## Implemented in this branch

- TA-issued pseudonym credentials signed with RSA-PSS/SHA-256.
- Expiry-aware credential verification and tamper detection.
- Canonical, length-prefixed handshake transcript encoding.
- ECDH P-256 + HKDF-SHA-256 session-key derivation with session/domain separation.
- AES-128-GCM AAD binding to session ID, transcript hash and DATA sequence.
- Per-session monotonic sequence/replay guard.
- Negative tests for expired/tampered credentials, altered transcript signatures, wrong AAD, modified ciphertext and replayed sequence numbers.
- GitHub Actions workflow to build and run the OpenSSL tests.

## Important integration boundary

The helper layer is independently testable, but the current OMNeT++ modules (TrustedAuthority, HomeGateway, IoTDevice, and Attacker) have not yet been converted to carry these serialized credential/signature/key/ciphertext fields. Their current message decisions still use model flags in simulation/Common.h and their CPU service times remain simulation estimates. Therefore this branch does NOT claim that the end-to-end OMNeT++ simulation now executes real cryptography. Do not report the simulation as cryptographically integrated until the modules, NED build/link configuration, and end-to-end attack scenarios are migrated and run successfully.

## Build

```sh
cmake -S crypto -B crypto/build -DCMAKE_BUILD_TYPE=Release
cmake --build crypto/build --parallel
ctest --test-dir crypto/build --output-on-failure
```

Requires CMake 3.16+, C++17 and OpenSSL 3.0+
