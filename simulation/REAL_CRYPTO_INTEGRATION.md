# Real cryptography integration status

The `crypto/` directory contains OpenSSL-backed implementations and a
standalone self-test for RSA-PSS, ECDH P-256, HKDF-SHA-256, SHA-256,
AES-128-GCM, and secure random bytes.

**The OMNeT++ simulation is not yet end-to-end cryptographic.** The existing
modules still use modelled validity flags and assumed CPU service times.
This commit provides the actual cryptographic component, but integration into
the Trusted Authority, IoT device, and gateway state machines remains a
separate required milestone. Do not present the current OMNeT++ simulation
as executing real cryptography until those state machines use these APIs and
the end-to-end M1-M4 and attack tests pass.
