# OpenSSL-backed cryptographic primitives

This C++17 library performs actual cryptographic operations through OpenSSL 3.x:
RSA-PSS/SHA-256 signatures, ECDH P-256, HKDF-SHA-256, SHA-256,
AES-128-GCM, and CSPRNG output. It is a real primitive implementation, not
a replacement for the OMNeT++ simulation state machines yet.

## Build and test

Requires OpenSSL 3.x development headers and CMake 3.16+.

```sh
cmake -S crypto -B build/crypto -DCMAKE_BUILD_TYPE=Release
cmake --build build/crypto --config Release
ctest --test-dir build/crypto --output-on-failure
```

The self-test checks valid and altered RSA-PSS signatures, matching ECDH
secrets, matching 16-byte HKDF outputs, AES-GCM round-trip, and tamper rejection.

## Integration status — read before presenting

The current OMNeT++ modules still use modelled `sigValid`, `credValid`,
and `tagValid` flags plus assumed CPU service-time constants. The new
library is currently standalone and is **not yet called by the M1-M4
simulation state machines**. Therefore do not claim that the OMNeT++ run
executes real cryptography until the integration milestone is complete.

The next integration step must provision trusted long-term signing keys,
have the TA issue signed pseudonymous credentials, generate fresh ephemeral
P-256 ECDH keys per session, sign a canonical transcript binding both
nonces/session ID/public keys/credential fields, derive the session key
with HKDF, and use AES-GCM with the session ID and transcript digest as AAD.
All protocol accept/reject decisions must use actual verification return
values; attacker ground-truth labels remain statistics-only.

Use a unique AES-GCM nonce for every encryption under a given key. The helper
generates a random 96-bit nonce, but production integration must also enforce
a per-key nonce uniqueness strategy and rotation limits. Keep OMNeT++ simulated
time separate from wall-clock cryptographic execution time.
